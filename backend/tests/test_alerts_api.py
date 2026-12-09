import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.infrastructure.database import engine, get_db
from app.main import app
from app.models.network import Network
from app.models.security_event import SecurityEvent
from app.modules.alerting.engine import evaluate_events_and_create_alerts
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
                yield client, session_factory
        finally:
            app.dependency_overrides.pop(get_db, None)
            if transaction.is_active:
                await transaction.rollback()


@pytest.mark.asyncio
async def test_alert_rule_matching_and_lifecycle(api_context):
    client, session_factory = api_context

    async with session_factory() as session:
        _, admin_token = await create_user_and_login(session, client, role_name="admin")

    headers = {"Authorization": f"Bearer {admin_token}"}

    # 1. Create an alert rule targeting port 3389 (RDP)
    rule_resp = await client.post(
        "/api/v1/alerts/rules",
        headers=headers,
        json={
            "name": "RDP Port Opened",
            "description": "Alert whenever TCP 3389 opens.",
            "event_type": "port_opened",
            "min_severity": "medium",
            "target_port": 3389,
            "alert_severity": "critical",
            "notification_channel": "log",
        },
    )
    assert rule_resp.status_code == 201
    rule_id = rule_resp.json()["id"]

    # 2. Simulate two security events: port 80 (non-matching) and port 3389 (matching)
    async with session_factory() as session:
        network = Network(name="Alert Test Net", cidr="192.168.150.0/24")
        session.add(network)
        await session.flush()

        ev_http = SecurityEvent(
            network_id=network.id,
            event_type="port_opened",
            severity="medium",
            title="TCP port 80 opened on 192.168.150.5",
            description="Port 80 is open.",
            details={"port": 80, "protocol": "tcp"},
        )
        ev_rdp = SecurityEvent(
            network_id=network.id,
            event_type="port_opened",
            severity="medium",
            title="TCP port 3389 opened on 192.168.150.5",
            description="RDP port 3389 is open.",
            details={"port": 3389, "protocol": "tcp"},
        )
        session.add_all([ev_http, ev_rdp])
        await session.flush()

        alerts = await evaluate_events_and_create_alerts(session, [ev_http, ev_rdp])
        assert len(alerts) == 1
        assert alerts[0].severity == "critical"
        assert alerts[0].notification_status == "sent"
        alert_id = str(alerts[0].id)
        await session.commit()

    # 3. List and filter alerts
    list_resp = await client.get(
        "/api/v1/alerts",
        headers=headers,
        params={"status": "open", "severity": "critical"},
    )
    assert list_resp.status_code == 200
    assert any(a["id"] == alert_id for a in list_resp.json())

    # 4. Lifecycle: open -> acknowledged -> resolved
    ack_resp = await client.post(f"/api/v1/alerts/{alert_id}/acknowledge", headers=headers)
    assert ack_resp.status_code == 200
    assert ack_resp.json()["status"] == "acknowledged"

    res_resp = await client.post(
        f"/api/v1/alerts/{alert_id}/resolve",
        headers=headers,
        json={"resolution_note": "RDP restricted to VPN."},
    )
    assert res_resp.status_code == 200
    assert res_resp.json()["status"] == "resolved"
    assert res_resp.json()["resolution_note"] == "RDP restricted to VPN."

    # 5. Cannot acknowledge a resolved alert
    ack_resolved = await client.post(f"/api/v1/alerts/{alert_id}/acknowledge", headers=headers)
    assert ack_resolved.status_code == 409

    # 6. Disable & delete rule
    patch_rule = await client.patch(
        f"/api/v1/alerts/rules/{rule_id}",
        headers=headers,
        json={"is_enabled": False},
    )
    assert patch_rule.status_code == 200
    assert patch_rule.json()["is_enabled"] is False

    del_rule = await client.delete(f"/api/v1/alerts/rules/{rule_id}", headers=headers)
    assert del_rule.status_code == 204


@pytest.mark.asyncio
async def test_viewer_cannot_manage_alert_rules(api_context):
    client, session_factory = api_context

    async with session_factory() as session:
        _, viewer_token = await create_user_and_login(session, client, role_name="viewer")

    headers = {"Authorization": f"Bearer {viewer_token}"}

    assert (await client.get("/api/v1/alerts", headers=headers)).status_code == 200
    assert (await client.get("/api/v1/alerts/rules", headers=headers)).status_code == 200

    denied = await client.post(
        "/api/v1/alerts/rules",
        headers=headers,
        json={"name": "Viewer Rule"},
    )
    assert denied.status_code == 403
