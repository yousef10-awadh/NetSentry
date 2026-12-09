from datetime import UTC, datetime, timedelta
from typing import Annotated
from uuid import UUID, uuid4

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Request,
    Response,
    status,
)
from fastapi.responses import JSONResponse
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.api.deps import AuthPrincipal, get_current_principal
from app.core.audit import add_audit_entry, request_ip, request_user_agent
from app.core.config import get_settings
from app.core.rate_limit import (
    clear_failed_login,
    enforce_login_rate_limit,
    record_failed_login,
)
from app.core.security import (
    DUMMY_PASSWORD_HASH,
    create_access_token,
    generate_refresh_token,
    hash_refresh_token,
    verify_password,
)
from app.infrastructure.database import get_db
from app.models.rbac import Role
from app.models.refresh_session import RefreshSession
from app.models.user import User
from app.schemas.auth import (
    AccessTokenResponse,
    AuthUserRead,
    LoginRequest,
    SessionRead,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])

REFRESH_COOKIE_NAME = "netsentry_refresh"


def utc_now() -> datetime:
    return datetime.now(UTC)


def set_refresh_cookie(
    response: Response,
    raw_token: str,
) -> None:
    settings = get_settings()

    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=raw_token,
        max_age=settings.jwt_refresh_token_days * 86400,
        httponly=True,
        secure=settings.refresh_cookie_secure,
        samesite="lax",
        path="/api/v1/auth",
    )


def clear_refresh_cookie(response: Response) -> None:
    settings = get_settings()

    response.delete_cookie(
        key=REFRESH_COOKIE_NAME,
        path="/api/v1/auth",
        secure=settings.refresh_cookie_secure,
        httponly=True,
        samesite="lax",
    )


def invalid_refresh_response() -> JSONResponse:
    response = JSONResponse(
        status_code=status.HTTP_401_UNAUTHORIZED,
        content={"detail": "Invalid refresh session."},
    )
    clear_refresh_cookie(response)
    return response


@router.post(
    "/login",
    response_model=AccessTokenResponse,
)
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    session: Annotated[AsyncSession, Depends(get_db)],
):
    email = str(payload.email).strip().lower()
    await enforce_login_rate_limit(request, email)
    plain_password = payload.password.get_secret_value()

    statement = (
        select(User)
        .options(selectinload(User.roles).selectinload(Role.permissions))
        .where(User.email == email)
    )

    user = await session.scalar(statement)

    # Verify a dummy hash when the user does not exist.
    # This reduces account-enumeration timing differences.
    stored_hash = user.password_hash if user is not None else DUMMY_PASSWORD_HASH

    password_valid = verify_password(
        plain_password,
        stored_hash,
    )

    if user is None or not password_valid or not user.is_active:
        add_audit_entry(
            session,
            actor_user_id=user.id if user else None,
            action="auth.login",
            outcome="failure",
            request=request,
            resource_type="authentication",
            details={"reason": "invalid_credentials"},
        )

        await session.commit()
        await record_failed_login(request, email)

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    now = utc_now()
    raw_refresh_token = generate_refresh_token()

    refresh_session = RefreshSession(
        user_id=user.id,
        family_id=uuid4(),
        token_hash=hash_refresh_token(raw_refresh_token),
        expires_at=now + timedelta(days=get_settings().jwt_refresh_token_days),
        ip_address=request_ip(request),
        user_agent=request_user_agent(request),
    )

    session.add(refresh_session)
    await session.flush()

    access_token = create_access_token(
        user_id=user.id,
        session_id=refresh_session.id,
    )

    add_audit_entry(
        session,
        actor_user_id=user.id,
        action="auth.login",
        outcome="success",
        request=request,
        resource_type="authentication",
        resource_id=str(refresh_session.id),
    )

    await session.commit()
    await clear_failed_login(request, email)

    set_refresh_cookie(
        response,
        raw_refresh_token,
    )

    return AccessTokenResponse(
        access_token=access_token,
        expires_in=get_settings().jwt_access_token_minutes * 60,
    )


@router.post(
    "/refresh",
    response_model=AccessTokenResponse,
)
async def refresh_access_token(
    request: Request,
    response: Response,
    session: Annotated[AsyncSession, Depends(get_db)],
):
    raw_token = request.cookies.get(REFRESH_COOKIE_NAME)

    if not raw_token:
        return invalid_refresh_response()

    token_hash = hash_refresh_token(raw_token)
    now = utc_now()

    failure = False
    new_raw_token: str | None = None
    new_access_token: str | None = None

    async with session.begin():
        old_session = await session.scalar(
            select(RefreshSession).where(RefreshSession.token_hash == token_hash).with_for_update()
        )

        if old_session is None:
            add_audit_entry(
                session,
                actor_user_id=None,
                action="auth.refresh",
                outcome="denied",
                request=request,
                resource_type="authentication",
                details={"reason": "unknown_refresh_token"},
            )
            failure = True

        elif old_session.revoked_at is not None or old_session.replaced_by_id is not None:
            await session.execute(
                update(RefreshSession)
                .where(
                    RefreshSession.family_id == old_session.family_id,
                    RefreshSession.revoked_at.is_(None),
                )
                .values(
                    revoked_at=now,
                    last_used_at=now,
                )
            )

            add_audit_entry(
                session,
                actor_user_id=old_session.user_id,
                action="auth.refresh_reuse_detected",
                outcome="denied",
                request=request,
                resource_type="authentication",
                resource_id=str(old_session.id),
                details={"reason": "refresh_token_reuse"},
            )

            failure = True

        elif old_session.expires_at <= now:
            await session.execute(
                update(RefreshSession)
                .where(
                    RefreshSession.family_id == old_session.family_id,
                    RefreshSession.revoked_at.is_(None),
                )
                .values(revoked_at=now)
            )

            add_audit_entry(
                session,
                actor_user_id=old_session.user_id,
                action="auth.refresh",
                outcome="denied",
                request=request,
                resource_type="authentication",
                resource_id=str(old_session.id),
                details={"reason": "expired_refresh_token"},
            )

            failure = True

        else:
            user = await session.get(
                User,
                old_session.user_id,
            )

            if user is None or not user.is_active:
                await session.execute(
                    update(RefreshSession)
                    .where(
                        RefreshSession.family_id == old_session.family_id,
                        RefreshSession.revoked_at.is_(None),
                    )
                    .values(revoked_at=now)
                )

                add_audit_entry(
                    session,
                    actor_user_id=old_session.user_id,
                    action="auth.refresh",
                    outcome="denied",
                    request=request,
                    resource_type="authentication",
                    resource_id=str(old_session.id),
                    details={"reason": "inactive_user"},
                )

                failure = True

            else:
                new_raw_token = generate_refresh_token()
                new_session_id = uuid4()

                next_session = RefreshSession(
                    id=new_session_id,
                    user_id=old_session.user_id,
                    family_id=old_session.family_id,
                    token_hash=hash_refresh_token(new_raw_token),
                    expires_at=now + timedelta(days=get_settings().jwt_refresh_token_days),
                    ip_address=request_ip(request),
                    user_agent=request_user_agent(request),
                )

                session.add(next_session)
                await session.flush()

                old_session.revoked_at = now
                old_session.last_used_at = now
                old_session.replaced_by_id = new_session_id

                add_audit_entry(
                    session,
                    actor_user_id=user.id,
                    action="auth.refresh",
                    outcome="success",
                    request=request,
                    resource_type="authentication",
                    resource_id=str(new_session_id),
                )

                await session.flush()

                new_access_token = create_access_token(
                    user_id=user.id,
                    session_id=new_session_id,
                )

    if failure:
        return invalid_refresh_response()

    if new_raw_token is None or new_access_token is None:
        return invalid_refresh_response()

    set_refresh_cookie(response, new_raw_token)

    return AccessTokenResponse(
        access_token=new_access_token,
        expires_in=get_settings().jwt_access_token_minutes * 60,
    )


@router.get(
    "/me",
    response_model=AuthUserRead,
)
async def read_current_user(
    principal: Annotated[
        AuthPrincipal,
        Depends(get_current_principal),
    ],
):
    return AuthUserRead(
        id=principal.user.id,
        email=principal.user.email,
        display_name=principal.user.display_name,
        is_active=principal.user.is_active,
        roles=sorted(principal.roles),
        permissions=sorted(principal.permissions),
    )


@router.get(
    "/sessions",
    response_model=list[SessionRead],
)
async def list_sessions(
    session: Annotated[AsyncSession, Depends(get_db)],
    principal: Annotated[
        AuthPrincipal,
        Depends(get_current_principal),
    ],
):
    now = utc_now()

    result = await session.scalars(
        select(RefreshSession)
        .where(
            RefreshSession.user_id == principal.user.id,
            RefreshSession.revoked_at.is_(None),
            RefreshSession.expires_at > now,
        )
        .order_by(RefreshSession.created_at.desc())
    )

    return [
        SessionRead(
            id=item.id,
            family_id=item.family_id,
            created_at=item.created_at,
            expires_at=item.expires_at,
            last_used_at=item.last_used_at,
            ip_address=item.ip_address,
            user_agent=item.user_agent,
            is_current=item.id == principal.refresh_session.id,
        )
        for item in result.all()
    ]


@router.post(
    "/logout",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def logout(
    request: Request,
    response: Response,
    session: Annotated[AsyncSession, Depends(get_db)],
    principal: Annotated[
        AuthPrincipal,
        Depends(get_current_principal),
    ],
):
    now = utc_now()

    await session.execute(
        update(RefreshSession)
        .where(
            RefreshSession.family_id == principal.refresh_session.family_id,
            RefreshSession.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )

    add_audit_entry(
        session,
        actor_user_id=principal.user.id,
        action="auth.logout",
        outcome="success",
        request=request,
        resource_type="authentication",
        resource_id=str(principal.refresh_session.id),
    )

    await session.commit()

    clear_refresh_cookie(response)
    return None


@router.delete(
    "/sessions/{session_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def revoke_session(
    session_id: UUID,
    request: Request,
    response: Response,
    session: Annotated[AsyncSession, Depends(get_db)],
    principal: Annotated[
        AuthPrincipal,
        Depends(get_current_principal),
    ],
):
    target = await session.scalar(
        select(RefreshSession)
        .where(
            RefreshSession.id == session_id,
            RefreshSession.user_id == principal.user.id,
        )
        .with_for_update()
    )

    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Session not found.",
        )

    now = utc_now()

    await session.execute(
        update(RefreshSession)
        .where(
            RefreshSession.family_id == target.family_id,
            RefreshSession.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )

    add_audit_entry(
        session,
        actor_user_id=principal.user.id,
        action="auth.session_revoked",
        outcome="success",
        request=request,
        resource_type="authentication",
        resource_id=str(target.id),
    )

    await session.commit()

    if target.family_id == principal.refresh_session.family_id:
        clear_refresh_cookie(response)

    return None


@router.post(
    "/sessions/revoke-all",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def revoke_all_sessions(
    request: Request,
    response: Response,
    session: Annotated[AsyncSession, Depends(get_db)],
    principal: Annotated[
        AuthPrincipal,
        Depends(get_current_principal),
    ],
):
    now = utc_now()

    await session.execute(
        update(RefreshSession)
        .where(
            RefreshSession.user_id == principal.user.id,
            RefreshSession.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )

    add_audit_entry(
        session,
        actor_user_id=principal.user.id,
        action="auth.sessions_revoked_all",
        outcome="success",
        request=request,
        resource_type="authentication",
        resource_id=str(principal.user.id),
    )

    await session.commit()

    clear_refresh_cookie(response)
    return None
