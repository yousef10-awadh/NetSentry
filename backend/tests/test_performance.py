import asyncio
import time

import pytest
from httpx import ASGITransport, AsyncClient

from app.main import app
from app.modules.scanner.engine import DiscoveryPolicy, TCPConnectDiscoveryEngine


@pytest.mark.asyncio
async def test_discovery_engine_concurrency_and_latency_budget():
    """Verify bounded async scanning completes a local loopback probe within budget."""
    server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
    open_port = server.sockets[0].getsockname()[1]

    async with server:
        scanner = TCPConnectDiscoveryEngine(
            DiscoveryPolicy(
                max_hosts=16,
                max_ports=16,
                max_concurrency=32,
                connect_timeout=0.3,
                allow_public_networks=False,
            )
        )
        start = time.perf_counter()
        summary = await scanner.scan("127.0.0.1/32", [open_port])
        elapsed = time.perf_counter() - start

    assert summary.discovered_hosts == 1
    assert summary.hosts[0].open_ports == (open_port,)
    assert elapsed < 2.0, f"Loopback discovery took too long: {elapsed:.2f}s"


@pytest.mark.asyncio
async def test_health_endpoint_throughput_latency():
    """Verify 25 concurrent health checks complete under 2 seconds."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        start = time.perf_counter()
        responses = await asyncio.gather(*(client.get("/api/v1/health") for _ in range(25)))
        elapsed = time.perf_counter() - start

    assert all(r.status_code == 200 for r in responses)
    assert elapsed < 2.0, f"25 concurrent health requests took {elapsed:.2f}s"
