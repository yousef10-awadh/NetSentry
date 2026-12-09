from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.api.deps import AuthPrincipal, require_permissions
from app.core.audit import add_audit_entry
from app.core.rbac_seed import seed_default_rbac
from app.core.security import hash_password
from app.infrastructure.database import get_db
from app.models.rbac import Role
from app.models.refresh_session import RefreshSession
from app.models.user import User
from app.schemas.user import RoleRead, UserCreate, UserRead, UserUpdate

router = APIRouter(tags=["Users & Roles"])


def _to_user_read(user: User, roles: list[str]) -> UserRead:
    return UserRead(
        id=user.id,
        email=user.email,
        display_name=user.display_name,
        is_active=user.is_active,
        roles=sorted(roles),
        created_at=user.created_at,
        updated_at=user.updated_at,
    )


@router.get(
    "/roles",
    response_model=list[RoleRead],
    dependencies=[Depends(require_permissions("users:read"))],
)
async def list_roles(
    session: Annotated[AsyncSession, Depends(get_db)],
):
    result = await session.scalars(
        select(Role).options(selectinload(Role.permissions)).order_by(Role.name.asc())
    )
    return [
        RoleRead(
            id=role.id,
            name=role.name,
            description=role.description,
            permissions=sorted(p.name for p in role.permissions),
        )
        for role in result.all()
    ]


@router.get(
    "/users",
    response_model=list[UserRead],
    dependencies=[Depends(require_permissions("users:read"))],
)
async def list_users(
    session: Annotated[AsyncSession, Depends(get_db)],
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
):
    result = await session.scalars(
        select(User)
        .options(selectinload(User.roles))
        .order_by(User.created_at.desc())
        .offset(offset)
        .limit(limit)
    )
    return [_to_user_read(u, [r.name for r in u.roles]) for u in result.all()]


@router.post(
    "/users",
    response_model=UserRead,
    status_code=status.HTTP_201_CREATED,
)
async def create_user(
    payload: UserCreate,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(require_permissions("users:manage"))],
):
    await seed_default_rbac(session)

    role = await session.scalar(select(Role).where(Role.name == payload.role))
    if role is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Role '{payload.role}' does not exist.",
        )

    user = User(
        email=str(payload.email).strip().lower(),
        display_name=payload.display_name,
        password_hash=hash_password(payload.password.get_secret_value()),
        is_active=True,
        roles=[role],
    )

    session.add(user)

    try:
        await session.flush()
        add_audit_entry(
            session,
            actor_user_id=principal.user.id,
            action="user.created",
            outcome="success",
            request=request,
            resource_type="user",
            resource_id=str(user.id),
            details={"email": user.email, "role": role.name},
        )
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user with this email already exists.",
        ) from exc

    await session.refresh(user)
    return _to_user_read(user, [role.name])


@router.get(
    "/users/{user_id}",
    response_model=UserRead,
    dependencies=[Depends(require_permissions("users:read"))],
)
async def get_user(
    user_id: UUID,
    session: Annotated[AsyncSession, Depends(get_db)],
):
    user = await session.scalar(
        select(User).options(selectinload(User.roles)).where(User.id == user_id)
    )

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found.",
        )

    return _to_user_read(user, [r.name for r in user.roles])


@router.patch(
    "/users/{user_id}",
    response_model=UserRead,
)
async def update_user(
    user_id: UUID,
    payload: UserUpdate,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(require_permissions("users:manage"))],
):
    user = await session.scalar(
        select(User).options(selectinload(User.roles)).where(User.id == user_id)
    )

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found.",
        )

    if user.id == principal.user.id:
        if payload.is_active is False:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Administrators cannot deactivate their own account.",
            )
        if payload.role is not None and payload.role != "admin":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Administrators cannot remove their own admin role.",
            )

    changed_fields: list[str] = []

    if payload.display_name is not None:
        user.display_name = payload.display_name
        changed_fields.append("display_name")

    if payload.is_active is not None:
        user.is_active = payload.is_active
        changed_fields.append("is_active")

        if payload.is_active is False:
            # Immediately revoke all active sessions for deactivated accounts.
            await session.execute(
                update(RefreshSession)
                .where(
                    RefreshSession.user_id == user.id,
                    RefreshSession.revoked_at.is_(None),
                )
                .values(revoked_at=datetime.now(UTC))
            )

    if payload.role is not None:
        new_role = await session.scalar(select(Role).where(Role.name == payload.role))
        if new_role is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Role '{payload.role}' does not exist.",
            )
        user.roles = [new_role]
        changed_fields.append("role")

    add_audit_entry(
        session,
        actor_user_id=principal.user.id,
        action="user.updated",
        outcome="success",
        request=request,
        resource_type="user",
        resource_id=str(user.id),
        details={"fields": sorted(changed_fields)},
    )

    await session.commit()
    await session.refresh(user)
    return _to_user_read(user, [r.name for r in user.roles])
