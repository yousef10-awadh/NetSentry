from uuid import uuid4

from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.rbac_seed import seed_default_rbac
from app.core.security import hash_password
from app.models.rbac import Role, user_roles
from app.models.user import User


async def create_user_and_login(
    session: AsyncSession,
    client: AsyncClient,
    *,
    role_name: str = "admin",
    email: str | None = None,
    password: str = "NetSentry-Test-Password-2026!",
) -> tuple[User, str]:
    await seed_default_rbac(session)

    role = await session.scalar(select(Role).where(Role.name == role_name))
    assert role is not None, f"Role {role_name} was not seeded."

    user_email = email or f"{role_name}-{uuid4().hex[:8]}@example.com"
    user = User(
        email=user_email,
        display_name=f"Test {role_name.title()}",
        password_hash=hash_password(password),
        is_active=True,
    )
    session.add(user)
    await session.flush()

    await session.execute(
        pg_insert(user_roles).values(user_id=user.id, role_id=role.id).on_conflict_do_nothing()
    )
    await session.commit()

    response = await client.post(
        "/api/v1/auth/login",
        json={"email": user_email, "password": password},
    )
    assert response.status_code == 200, f"Test login failed: {response.text}"
    token = response.json()["access_token"]
    return user, token
