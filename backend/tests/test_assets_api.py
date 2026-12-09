import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.infrastructure.database import engine, get_db
from app.main import app
from tests.auth_helpers import create_user_and_login


@pytest_asyncio.fixture
async def api_client():
    async with engine.connect() as connection:
        transaction = await connection.begin()

        test_session_factory = async_sessionmaker(
            bind=connection,
            expire_on_commit=False,
            join_transaction_mode="create_savepoint",
        )

        async def override_get_db():
            async with test_session_factory() as session:
                yield session

        app.dependency_overrides[get_db] = override_get_db

        try:
            transport = ASGITransport(app=app)

            async with AsyncClient(
                transport=transport,
                base_url="http://test",
            ) as client:
                async with test_session_factory() as session:
                    _, token = await create_user_and_login(session, client, role_name="admin")
                client.headers["Authorization"] = f"Bearer {token}"
                yield client
        finally:
            app.dependency_overrides.pop(get_db, None)

            if transaction.is_active:
                await transaction.rollback()


@pytest.mark.asyncio
async def test_asset_inventory_workflow(api_client: AsyncClient):
    # 1. Create a network.
    network_response = await api_client.post(
        "/api/v1/networks",
        json={
            "name": "Integration Test Network",
            "cidr": "192.168.77.0/24",
            "description": "Temporary integration test",
        },
    )

    assert network_response.status_code == 201

    network = network_response.json()
    network_id = network["id"]

    # 2. Retrieve the network.
    response = await api_client.get(f"/api/v1/networks/{network_id}")

    assert response.status_code == 200
    assert response.json()["cidr"] == "192.168.77.0/24"

    # 3. Create an asset.
    asset_response = await api_client.post(
        f"/api/v1/networks/{network_id}/assets",
        json={
            "ip_address": "192.168.77.10",
            "hostname": "integration-host",
            "mac_address": "AA:BB:CC:DD:EE:10",
            "status": "unknown",
        },
    )

    assert asset_response.status_code == 201

    asset = asset_response.json()
    asset_id = asset["id"]

    # 4. Reject an IP outside the network.
    outside_response = await api_client.post(
        f"/api/v1/networks/{network_id}/assets",
        json={
            "ip_address": "10.10.10.10",
            "hostname": "outside-host",
        },
    )

    assert outside_response.status_code == 422

    # 5. Reject a duplicate IP.
    duplicate_response = await api_client.post(
        f"/api/v1/networks/{network_id}/assets",
        json={
            "ip_address": "192.168.77.10",
            "hostname": "duplicate-host",
        },
    )

    assert duplicate_response.status_code == 409

    # 6. Update selected asset fields.
    update_response = await api_client.patch(
        f"/api/v1/assets/{asset_id}",
        json={
            "hostname": "updated-host",
            "status": "active",
        },
    )

    assert update_response.status_code == 200

    updated_asset = update_response.json()

    assert updated_asset["hostname"] == "updated-host"
    assert updated_asset["status"] == "active"
    assert updated_asset["ip_address"] == "192.168.77.10"

    # 7. Reject an IP outside the network during update.
    invalid_update = await api_client.patch(
        f"/api/v1/assets/{asset_id}",
        json={"ip_address": "10.0.0.50"},
    )

    assert invalid_update.status_code == 422

    # 8. Filter assets by status.
    filtered_response = await api_client.get(
        f"/api/v1/networks/{network_id}/assets",
        params={"status": "active"},
    )

    assert filtered_response.status_code == 200
    assert len(filtered_response.json()) == 1
    assert filtered_response.json()[0]["id"] == asset_id

    # 9. Search by hostname.
    search_response = await api_client.get(
        f"/api/v1/networks/{network_id}/assets",
        params={"q": "updated-host"},
    )

    assert search_response.status_code == 200
    assert len(search_response.json()) == 1

    # 10. Verify pagination.
    pagination_response = await api_client.get(
        f"/api/v1/networks/{network_id}/assets",
        params={"limit": 1, "offset": 0},
    )

    assert pagination_response.status_code == 200
    assert len(pagination_response.json()) == 1
