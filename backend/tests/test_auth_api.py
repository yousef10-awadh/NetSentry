from typing import Annotated

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker
from sqlalchemy.orm import selectinload

from app.core.security import hash_password
from app.infrastructure.database import engine, get_db
from app.main import app
from app.models.rbac import Permission, Role
from app.models.user import User

TEST_EMAIL = "auth-test@example.com"
TEST_PASSWORD = "NetSentry-Auth-Test-2026!"


@pytest_asyncio.fixture
async def auth_context():
    async with engine.connect() as connection:
        transaction = await connection.begin()

        session_factory = async_sessionmaker(
            bind=connection,
            expire_on_commit=False,
            join_transaction_mode="create_savepoint",
        )

        async def override_get_db():
            async with session_factory() as session:
                yield session

        app.dependency_overrides[get_db] = override_get_db

        try:
            async with session_factory() as session:
                permission = await session.scalar(
                    select(Permission).where(Permission.name == "networks:read")
                )

                if permission is None:
                    permission = Permission(
                        name="networks:read",
                        description="Read network inventory.",
                    )
                    session.add(permission)
                    await session.flush()

                role = await session.scalar(
                    select(Role)
                    .where(Role.name == "auth_test_viewer")
                    .options(selectinload(Role.permissions))
                )

                if role is None:
                    role = Role(
                        name="auth_test_viewer",
                        permissions=[permission],
                    )
                    session.add(role)
                elif all(
                    existing_permission.id != permission.id
                    for existing_permission in role.permissions
                ):
                    role.permissions.append(permission)

                user = User(
                    email=TEST_EMAIL,
                    display_name="Authentication Test User",
                    password_hash=hash_password(TEST_PASSWORD),
                    is_active=True,
                    roles=[role],
                )

                session.add(user)
                await session.commit()

            async with AsyncClient(
                transport=ASGITransport(app=app),
                base_url="http://test",
            ) as client:
                yield client, session_factory

        finally:
            app.dependency_overrides.pop(get_db, None)

            if transaction.is_active:
                await transaction.rollback()


@pytest.mark.asyncio
async def test_login_refresh_and_logout(auth_context):
    client, _ = auth_context

    # 1. Login
    login_response = await client.post(
        "/api/v1/auth/login",
        json={
            "email": TEST_EMAIL,
            "password": TEST_PASSWORD,
        },
    )

    assert login_response.status_code == 200, (
        f"Login failed with status {login_response.status_code}: {login_response.text}"
    )

    login_data = login_response.json()

    assert login_data["token_type"] == "bearer"
    assert login_data["expires_in"] > 0
    assert login_data["access_token"]

    old_access_token = login_data["access_token"]
    old_refresh_token = client.cookies.get("netsentry_refresh")

    assert old_refresh_token is not None

    # 2. Verify current user
    me_response = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {old_access_token}"},
    )

    assert me_response.status_code == 200

    me_data = me_response.json()

    assert me_data["email"] == TEST_EMAIL
    assert "auth_test_viewer" in me_data["roles"]
    assert "networks:read" in me_data["permissions"]

    # 3. Verify active sessions
    sessions_response = await client.get(
        "/api/v1/auth/sessions",
        headers={"Authorization": f"Bearer {old_access_token}"},
    )

    assert sessions_response.status_code == 200
    assert len(sessions_response.json()) == 1
    assert sessions_response.json()[0]["is_current"] is True

    # 4. Refresh token rotation
    refresh_response = await client.post("/api/v1/auth/refresh")

    assert refresh_response.status_code == 200

    new_access_token = refresh_response.json()["access_token"]
    new_refresh_token = client.cookies.get("netsentry_refresh")

    assert new_access_token != old_access_token
    assert new_refresh_token != old_refresh_token

    # 5. Previous access token must be invalid.
    old_token_response = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {old_access_token}"},
    )

    assert old_token_response.status_code == 401

    # 6. New access token must work.
    new_token_response = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {new_access_token}"},
    )

    assert new_token_response.status_code == 200

    # 7. Logout
    logout_response = await client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {new_access_token}"},
    )

    assert logout_response.status_code == 204

    # 8. The access token must no longer work.
    after_logout = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {new_access_token}"},
    )

    assert after_logout.status_code == 401


@pytest.mark.asyncio
async def test_invalid_login_returns_generic_error(auth_context):
    client, _ = auth_context

    response = await client.post(
        "/api/v1/auth/login",
        json={
            "email": TEST_EMAIL,
            "password": "Wrong-Password-2026!",
        },
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid email or password."


@pytest.mark.asyncio
async def test_refresh_token_reuse_revokes_family(auth_context):
    client, _ = auth_context

    login_response = await client.post(
        "/api/v1/auth/login",
        json={
            "email": TEST_EMAIL,
            "password": TEST_PASSWORD,
        },
    )

    assert login_response.status_code == 200

    first_refresh_token = client.cookies.get("netsentry_refresh")
    assert first_refresh_token is not None

    # First rotation: old token is replaced.
    refresh_response = await client.post("/api/v1/auth/refresh")

    assert refresh_response.status_code == 200

    second_access_token = refresh_response.json()["access_token"]
    second_refresh_token = client.cookies.get("netsentry_refresh")

    assert first_refresh_token != second_refresh_token

    # Replay the previous refresh token using a separate client.
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
        cookies={"netsentry_refresh": first_refresh_token},
    ) as replay_client:
        replay_response = await replay_client.post("/api/v1/auth/refresh")

    assert replay_response.status_code == 401

    # The complete token family should now be invalid.
    me_response = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {second_access_token}"},
    )

    assert me_response.status_code == 401


@pytest.mark.asyncio
async def test_permission_dependency(auth_context):
    from fastapi import Depends, FastAPI

    from app.api.deps import AuthPrincipal, require_permissions
    from app.infrastructure.database import get_db

    client, session_factory = auth_context

    login_response = await client.post(
        "/api/v1/auth/login",
        json={
            "email": TEST_EMAIL,
            "password": TEST_PASSWORD,
        },
    )

    assert login_response.status_code == 200
    access_token = login_response.json()["access_token"]

    test_app = FastAPI()

    async def override_get_db():
        async with session_factory() as session:
            yield session

    test_app.dependency_overrides[get_db] = override_get_db

    @test_app.get("/protected")
    async def protected(
        principal: Annotated[
            AuthPrincipal,
            Depends(require_permissions("networks:read")),
        ],
    ):
        return {"user_id": str(principal.user.id)}

    @test_app.get("/forbidden")
    async def forbidden(
        principal: Annotated[
            AuthPrincipal,
            Depends(require_permissions("scans:create")),
        ],
    ):
        return {"user_id": str(principal.user.id)}

    async with AsyncClient(
        transport=ASGITransport(app=test_app),
        base_url="http://test",
    ) as protected_client:
        headers = {"Authorization": f"Bearer {access_token}"}

        allowed_response = await protected_client.get("/protected", headers=headers)
        denied_response = await protected_client.get("/forbidden", headers=headers)

    assert allowed_response.status_code == 200
    assert denied_response.status_code == 403
