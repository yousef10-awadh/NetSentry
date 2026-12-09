import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.infrastructure.database import engine, get_db
from app.main import app
from app.models.network import Network
from app.models.security_event import SecurityEvent
from tests.auth_helpers import create_user_and_login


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
                async with session_factory() as session:
                    _, token = await create_user_and_login(session, client, role_name="admin")
                client.headers["Authorization"] = f"Bearer {token}"
                yield client, session_factory
        finally:
            app.dependency_overrides.pop(get_db, None)
            if transaction.is_active:
                await transaction.rollback()


@pytest.mark.asyncio
async def test_security_events_list_and_acknowledge(api_context):
    client, session_factory = api_context

    async with session_factory() as session:
        network = Network(
            name="Events API Test Network",
            cidr="192.168.90.0/24",
        )

        session.add(network)
        await session.flush()

        event = SecurityEvent(
            network_id=network.id,
            event_type="port_opened",
            severity="medium",
            title="TCP port 8080 opened",
            description="A TCP port changed to open.",
            details={
                "ip_address": "192.168.90.10",
                "protocol": "tcp",
                "port": 8080,
                "previous_state": "closed",
                "current_state": "open",
            },
        )

        session.add(event)
        await session.flush()

        event_id = str(event.id)
        network_id = str(network.id)

        await session.commit()

    response = await client.get(
        "/api/v1/events",
        params={
            "network_id": network_id,
            "event_type": "port_opened",
            "acknowledged": False,
        },
    )

    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.json()[0]["event_type"] == "port_opened"

    response = await client.get(f"/api/v1/events/{event_id}")

    assert response.status_code == 200
    assert response.json()["details"]["port"] == 8080

    response = await client.post(f"/api/v1/events/{event_id}/acknowledge")

    assert response.status_code == 200
    assert response.json()["acknowledged"] is True
    assert response.json()["acknowledged_at"] is not None

    first_acknowledged_at = response.json()["acknowledged_at"]

    response = await client.post(f"/api/v1/events/{event_id}/acknowledge")

    assert response.status_code == 200
    assert response.json()["acknowledged"] is True
    assert response.json()["acknowledged_at"] == first_acknowledged_at


@pytest.mark.asyncio
async def test_security_event_not_found(api_context):
    client, _ = api_context

    response = await client.get("/api/v1/events/00000000-0000-0000-0000-000000000001")

    assert response.status_code == 404
