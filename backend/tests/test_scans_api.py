import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.infrastructure.database import engine, get_db
from app.main import app
from tests.auth_helpers import create_user_and_login


@pytest_asyncio.fixture
async def api_client():
    try:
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

    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_scan_job_lifecycle_api(api_client: AsyncClient):
    # Create a registered network.
    network_response = await api_client.post(
        "/api/v1/networks",
        json={
            "name": "Scanner Integration Network",
            "cidr": "192.168.88.0/24",
        },
    )

    assert network_response.status_code == 201
    network_id = network_response.json()["id"]

    # Create a scan job.
    create_response = await api_client.post(
        f"/api/v1/networks/{network_id}/scans",
        json={"ports": [80, 443]},
    )

    assert create_response.status_code == 202

    job = create_response.json()
    job_id = job["id"]

    assert job["network_id"] == network_id
    assert job["status"] == "queued"
    assert job["scan_type"] == "tcp_connect"
    assert job["ports"] == [80, 443]
    assert job["discovered_hosts"] == 0

    # Retrieve the scan job.
    get_response = await api_client.get(f"/api/v1/scans/{job_id}")

    assert get_response.status_code == 200
    assert get_response.json()["id"] == job_id

    # List scans for the network.
    list_response = await api_client.get(f"/api/v1/networks/{network_id}/scans")

    assert list_response.status_code == 200
    assert len(list_response.json()) == 1

    # A second active scan for the same network must be rejected.
    duplicate_response = await api_client.post(
        f"/api/v1/networks/{network_id}/scans",
        json={"ports": [22]},
    )

    assert duplicate_response.status_code == 409

    # Cancel the queued scan job.
    cancel_response = await api_client.post(f"/api/v1/scans/{job_id}/cancel")
    assert cancel_response.status_code == 200
    assert cancel_response.json()["status"] == "cancelled"

    # Cancelling an already cancelled scan must return 409.
    cancel_again = await api_client.post(f"/api/v1/scans/{job_id}/cancel")
    assert cancel_again.status_code == 409


@pytest.mark.asyncio
async def test_scan_api_rejects_public_network(api_client: AsyncClient):
    network_response = await api_client.post(
        "/api/v1/networks",
        json={
            "name": "Public Test Network",
            "cidr": "8.8.8.0/24",
        },
    )

    assert network_response.status_code == 201

    network_id = network_response.json()["id"]

    scan_response = await api_client.post(
        f"/api/v1/networks/{network_id}/scans",
        json={"ports": [443]},
    )

    assert scan_response.status_code == 422
