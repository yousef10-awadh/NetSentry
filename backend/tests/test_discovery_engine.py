import asyncio

import pytest

from app.modules.scanner.engine import (
    DiscoveryConfigurationError,
    DiscoveryPolicy,
    DiscoveryScopeError,
    PortState,
    TCPConnectDiscoveryEngine,
)


@pytest.fixture
def scanner():
    return TCPConnectDiscoveryEngine(
        DiscoveryPolicy(
            max_hosts=1024,
            max_ports=16,
            max_concurrency=20,
            connect_timeout=0.5,
        )
    )


@pytest.mark.asyncio
async def test_discovers_local_tcp_service(scanner):
    async def handle_client(reader, writer):
        try:
            await asyncio.sleep(0.2)
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(
        handle_client,
        host="127.0.0.1",
        port=0,
    )

    try:
        port = server.sockets[0].getsockname()[1]

        summary = await scanner.scan(
            "127.0.0.1/32",
            ports=[port],
        )

        assert summary.total_targets == 1
        assert summary.attempted_connections == 1
        assert summary.discovered_hosts == 1
        assert summary.hosts[0].ip_address == "127.0.0.1"
        assert summary.hosts[0].open_ports == (port,)
        assert summary.hosts[0].port_observations[0].port == port
        assert summary.hosts[0].port_observations[0].state == PortState.OPEN

    finally:
        server.close()
        await server.wait_closed()
        await asyncio.sleep(0)


@pytest.mark.asyncio
async def test_connection_refused_still_indicates_responsive_host(
    scanner,
    monkeypatch,
):
    async def fake_open_connection(host, port):
        raise ConnectionRefusedError("Simulated TCP connection refusal")

    monkeypatch.setattr(
        asyncio,
        "open_connection",
        fake_open_connection,
    )

    summary = await scanner.scan(
        "127.0.0.1/32",
        ports=[8080],
    )

    assert summary.total_targets == 1
    assert summary.attempted_connections == 1
    assert summary.discovered_hosts == 1
    assert summary.hosts[0].ip_address == "127.0.0.1"
    assert summary.hosts[0].open_ports == ()
    assert summary.hosts[0].port_observations[0].state == PortState.CLOSED


@pytest.mark.asyncio
async def test_rejects_public_network(scanner):
    with pytest.raises(DiscoveryScopeError):
        await scanner.scan(
            "8.8.8.0/24",
            ports=[443],
        )


@pytest.mark.asyncio
async def test_rejects_network_larger_than_policy(scanner):
    with pytest.raises(DiscoveryScopeError):
        await scanner.scan(
            "10.0.0.0/16",
            ports=[80],
        )


@pytest.mark.asyncio
async def test_rejects_invalid_cidr(scanner):
    with pytest.raises(DiscoveryConfigurationError):
        await scanner.scan(
            "192.168.50.10/24",
            ports=[80],
        )


@pytest.mark.parametrize(
    "ports",
    [
        [],
        [0],
        [65536],
        [80, 80],
        [True],
    ],
)
@pytest.mark.asyncio
async def test_rejects_invalid_port_configuration(scanner, ports):
    with pytest.raises(DiscoveryConfigurationError):
        await scanner.scan(
            "127.0.0.1/32",
            ports=ports,
        )


@pytest.mark.asyncio
async def test_rejects_too_many_ports(scanner):
    with pytest.raises(DiscoveryConfigurationError):
        await scanner.scan(
            "127.0.0.1/32",
            ports=list(range(1, 18)),
        )


@pytest.mark.asyncio
async def test_timeout_does_not_mark_host_as_discovered(
    scanner,
    monkeypatch,
):
    async def fake_open_connection(host, port):
        raise TimeoutError("Simulated connection timeout")

    monkeypatch.setattr(
        asyncio,
        "open_connection",
        fake_open_connection,
    )

    summary = await scanner.scan(
        "127.0.0.1/32",
        ports=[8080],
    )

    assert summary.total_targets == 1
    assert summary.attempted_connections == 1
    assert summary.discovered_hosts == 0
    assert summary.hosts == ()
