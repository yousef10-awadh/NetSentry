import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.infrastructure.database import engine, get_db
from app.main import app
from app.modules.scanner.adapters import (
    NmapAdapter,
    ScannerUnavailableError,
    ScapyAdapter,
    list_scanner_adapters,
)
from app.modules.scanner.engine import DiscoveryScopeError, PortState
from tests.auth_helpers import create_user_and_login

SAMPLE_NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="192.168.10.5" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/></port>
      <port protocol="tcp" portid="80"><state state="closed"/></port>
      <port protocol="tcp" portid="443"><state state="filtered"/></port>
    </ports>
  </host>
</nmaprun>
"""


def test_list_scanner_adapters_always_includes_builtin_tcp_connect():
    engines = {info.name: info for info in list_scanner_adapters()}
    assert set(engines.keys()) == {"tcp_connect", "nmap", "scapy"}
    assert engines["tcp_connect"].available is True


def test_nmap_adapter_parses_xml_into_standard_summary():
    summary = NmapAdapter.parse_nmap_xml(SAMPLE_NMAP_XML, "192.168.10.0/30", (22, 80, 443))
    assert summary.discovered_hosts == 1
    host = summary.hosts[0]
    assert host.ip_address == "192.168.10.5"
    assert host.open_ports == (22,)
    states = {obs.port: obs.state for obs in host.port_observations}
    assert states == {
        22: PortState.OPEN,
        80: PortState.CLOSED,
        443: PortState.NO_RESPONSE,
    }


@pytest.mark.asyncio
async def test_nmap_adapter_enforces_private_network_scope():
    adapter = NmapAdapter()
    with pytest.raises(DiscoveryScopeError):
        await adapter.scan("8.8.8.0/24", (80,))


@pytest.mark.asyncio
async def test_scapy_adapter_raises_clear_error_when_unavailable(monkeypatch):
    adapter = ScapyAdapter()
    monkeypatch.setattr(adapter, "is_available", lambda: (False, "Scapy not installed"))
    with pytest.raises(ScannerUnavailableError):
        await adapter.scan("192.168.10.0/30", (80,))


@pytest_asyncio.fixture
async def api_client():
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
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
                async with session_factory() as session:
                    _, token = await create_user_and_login(session, c, role_name="admin")
                c.headers["Authorization"] = f"Bearer {token}"
                yield c
        finally:
            app.dependency_overrides.pop(get_db, None)
            if transaction.is_active:
                await transaction.rollback()


@pytest.mark.asyncio
async def test_scan_engines_endpoint(api_client: AsyncClient):
    resp = await api_client.get("/api/v1/scans/engines")
    assert resp.status_code == 200
    engines = {e["name"]: e for e in resp.json()}
    assert engines["tcp_connect"]["available"] is True
    assert "nmap" in engines
    assert "scapy" in engines
