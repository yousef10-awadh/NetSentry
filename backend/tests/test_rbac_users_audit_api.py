import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.infrastructure.database import engine, get_db
from app.main import app
from tests.auth_helpers import create_user_and_login


class FakeRedis:
    def __init__(self) -> None:
        self._store: dict[str, int] = {}

    async def get(self, key: str) -> str | None:
        value = self._store.get(key)
        return str(value) if value is not None else None

    async def incr(self, key: str) -> int:
        self._store[key] = self._store.get(key, 0) + 1
        return self._store[key]

    async def expire(self, key: str, seconds: int) -> bool:
        return True

    async def delete(self, key: str) -> int:
        return 1 if self._store.pop(key, None) is not None else 0


@pytest_asyncio.fixture
async def api_context():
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
async def test_unauthenticated_requests_are_rejected(api_context):
    client, _ = api_context

    for path in (
        "/api/v1/networks",
        "/api/v1/events",
        "/api/v1/users",
        "/api/v1/roles",
        "/api/v1/audit",
    ):
        response = await client.get(path)
        assert response.status_code == 401, f"Expected 401 for {path}, got {response.status_code}"


@pytest.mark.asyncio
async def test_viewer_rbac_enforced_across_routes(api_context):
    client, session_factory = api_context

    async with session_factory() as session:
        _, viewer_token = await create_user_and_login(session, client, role_name="viewer")

    headers = {"Authorization": f"Bearer {viewer_token}"}

    # Allowed read endpoints
    assert (await client.get("/api/v1/networks", headers=headers)).status_code == 200
    assert (await client.get("/api/v1/events", headers=headers)).status_code == 200

    # Denied write / admin / audit endpoints
    create_net = await client.post(
        "/api/v1/networks",
        headers=headers,
        json={"name": "Viewer Net", "cidr": "192.168.99.0/24"},
    )
    assert create_net.status_code == 403
    assert (await client.get("/api/v1/users", headers=headers)).status_code == 403
    assert (await client.get("/api/v1/audit", headers=headers)).status_code == 403


@pytest.mark.asyncio
async def test_admin_user_management_lifecycle_and_session_revocation(api_context):
    client, session_factory = api_context

    async with session_factory() as session:
        _, admin_token = await create_user_and_login(session, client, role_name="admin")

    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    # List roles
    roles_resp = await client.get("/api/v1/roles", headers=admin_headers)
    assert roles_resp.status_code == 200
    role_names = {r["name"] for r in roles_resp.json()}
    assert {"admin", "operator", "analyst", "viewer"}.issubset(role_names)

    # Create operator user
    create_resp = await client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={
            "email": "operator-new@example.com",
            "display_name": "SOC Operator",
            "password": "Strong-Operator-Password-2026!",
            "role": "operator",
        },
    )
    assert create_resp.status_code == 201
    created_user = create_resp.json()
    assert created_user["roles"] == ["operator"]
    user_id = created_user["id"]

    # Operator logs in with a separate client
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as op_client:
        login_resp = await op_client.post(
            "/api/v1/auth/login",
            json={
                "email": "operator-new@example.com",
                "password": "Strong-Operator-Password-2026!",
            },
        )
        assert login_resp.status_code == 200
        op_headers = {"Authorization": f"Bearer {login_resp.json()['access_token']}"}
        assert (await op_client.get("/api/v1/auth/me", headers=op_headers)).status_code == 200

        # Admin deactivates operator -> active sessions must be revoked immediately
        patch_resp = await client.patch(
            f"/api/v1/users/{user_id}",
            headers=admin_headers,
            json={"is_active": False},
        )
        assert patch_resp.status_code == 200
        assert patch_resp.json()["is_active"] is False

        assert (await op_client.get("/api/v1/auth/me", headers=op_headers)).status_code == 401


@pytest.mark.asyncio
async def test_admin_cannot_deactivate_self(api_context):
    client, session_factory = api_context

    async with session_factory() as session:
        admin_user, admin_token = await create_user_and_login(session, client, role_name="admin")

    response = await client.patch(
        f"/api/v1/users/{admin_user.id}",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={"is_active": False},
    )
    assert response.status_code == 400


@pytest.mark.asyncio
async def test_audit_trail_records_and_filters_actions(api_context):
    client, session_factory = api_context

    async with session_factory() as session:
        _, admin_token = await create_user_and_login(session, client, role_name="admin")

    headers = {"Authorization": f"Bearer {admin_token}"}

    net_resp = await client.post(
        "/api/v1/networks",
        headers=headers,
        json={"name": "Audited Network", "cidr": "192.168.120.0/24"},
    )
    assert net_resp.status_code == 201

    audit_resp = await client.get(
        "/api/v1/audit",
        headers=headers,
        params={"action": "network.created", "outcome": "success"},
    )
    assert audit_resp.status_code == 200
    entries = audit_resp.json()
    assert len(entries) >= 1
    assert entries[0]["resource_id"] == net_resp.json()["id"]


@pytest.mark.asyncio
async def test_login_rate_limiting_returns_429(api_context):
    client, _ = api_context

    previous_redis = getattr(app.state, "redis", None)
    app.state.redis = FakeRedis()

    try:
        for _ in range(5):
            resp = await client.post(
                "/api/v1/auth/login",
                json={
                    "email": "ratelimit-target@example.com",
                    "password": "Wrong-Password-2026!",
                },
            )
            assert resp.status_code == 401

        blocked = await client.post(
            "/api/v1/auth/login",
            json={
                "email": "ratelimit-target@example.com",
                "password": "Wrong-Password-2026!",
            },
        )
        assert blocked.status_code == 429
        assert "Retry-After" in blocked.headers
    finally:
        if previous_redis is None:
            delattr(app.state, "redis")
        else:
            app.state.redis = previous_redis
