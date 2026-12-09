from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import (
    HTTPAuthorizationCredentials,
    HTTPBearer,
)
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.security import decode_access_token
from app.infrastructure.database import get_db
from app.models.rbac import Role
from app.models.refresh_session import RefreshSession
from app.models.user import User

bearer_scheme = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class AuthPrincipal:
    user: User
    refresh_session: RefreshSession

    @property
    def permissions(self) -> frozenset[str]:
        return frozenset(
            permission.name for role in self.user.roles for permission in role.permissions
        )

    @property
    def roles(self) -> frozenset[str]:
        return frozenset(role.name for role in self.user.roles)


def unauthorized() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required.",
        headers={"WWW-Authenticate": "Bearer"},
    )


async def get_current_principal(
    session: Annotated[AsyncSession, Depends(get_db)],
    credentials: Annotated[
        HTTPAuthorizationCredentials | None,
        Depends(bearer_scheme),
    ],
) -> AuthPrincipal:
    if credentials is None:
        raise unauthorized()

    if credentials.scheme.lower() != "bearer":
        raise unauthorized()

    try:
        payload = decode_access_token(credentials.credentials)

        user_id = UUID(payload["sub"])
        session_id = UUID(payload["sid"])

    except (
        jwt.InvalidTokenError,
        KeyError,
        TypeError,
        ValueError,
    ):
        raise unauthorized() from None

    now = datetime.now(UTC)

    user_statement = (
        select(User)
        .options(selectinload(User.roles).selectinload(Role.permissions))
        .where(User.id == user_id)
    )

    user = await session.scalar(user_statement)

    if user is None or not user.is_active:
        raise unauthorized()

    refresh_session = await session.get(
        RefreshSession,
        session_id,
    )

    if refresh_session is None:
        raise unauthorized()

    if refresh_session.user_id != user.id:
        raise unauthorized()

    if refresh_session.revoked_at is not None:
        raise unauthorized()

    if refresh_session.replaced_by_id is not None:
        raise unauthorized()

    if refresh_session.expires_at <= now:
        raise unauthorized()

    return AuthPrincipal(
        user=user,
        refresh_session=refresh_session,
    )


async def get_current_user(
    principal: Annotated[
        AuthPrincipal,
        Depends(get_current_principal),
    ],
) -> User:
    return principal.user


def require_permissions(*required_permissions: str):
    if not required_permissions:
        raise ValueError("At least one permission must be specified.")

    async def permission_checker(
        principal: Annotated[
            AuthPrincipal,
            Depends(get_current_principal),
        ],
    ) -> AuthPrincipal:
        missing = set(required_permissions) - principal.permissions

        if missing:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions.",
            )

        return principal

    return permission_checker
