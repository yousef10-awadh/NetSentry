import ipaddress
import uuid

import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.infrastructure.database import engine
from app.models.asset import Asset
from app.models.asset_port import AssetPort
from app.models.network import Network
from app.models.scan_job import ScanJob
from app.models.security_event import SecurityEvent
from app.modules.scanner.engine import (
    DiscoverySummary,
    HostResult,
    PortObservation,
    PortState,
)
from app.workers.scan_worker import persist_scan_result

TEST_WORKER_ID = "test-worker"


@pytest_asyncio.fixture
async def db_session():
    async with engine.connect() as connection:
        transaction = await connection.begin()

        session_factory = async_sessionmaker(
            bind=connection,
            expire_on_commit=False,
            join_transaction_mode="create_savepoint",
        )

        try:
            async with session_factory() as session:
                yield session
        finally:
            # Close the Session before rolling back the outer test transaction.
            if transaction.is_active:
                await transaction.rollback()


@pytest_asyncio.fixture
async def test_network(db_session):
    # Generate a unique private IPv4 address for this test.
    host_ip = str(ipaddress.IPv4Address(0x0A000000 | (uuid.uuid4().int & 0x00FFFFFF)))

    network = Network(
        name=f"Worker Integration Network {host_ip}",
        cidr=f"{host_ip}/32",
    )

    db_session.add(network)
    await db_session.flush()

    return network


@pytest_asyncio.fixture
async def running_job(db_session, test_network):
    job = ScanJob(
        network_id=test_network.id,
        scan_type="tcp_connect",
        status="running",
        worker_id=TEST_WORKER_ID,
        ports=[8080, 443],
    )

    db_session.add(job)
    await db_session.flush()

    return job


async def test_persist_scan_results_and_preserve_no_response_ports(
    db_session,
    running_job,
    test_network,
):
    test_ip = str(ipaddress.ip_network(test_network.cidr).network_address)

    # First scan: port 8080 is open and port 443 is closed.
    first_summary = DiscoverySummary(
        network=test_network.cidr,
        ports=(8080, 443),
        total_targets=1,
        attempted_connections=2,
        hosts=(
            HostResult(
                ip_address=test_ip,
                open_ports=(8080,),
                port_observations=(
                    PortObservation(port=8080, state=PortState.OPEN),
                    PortObservation(port=443, state=PortState.CLOSED),
                ),
            ),
        ),
    )

    await persist_scan_result(
        db_session,
        running_job.id,
        TEST_WORKER_ID,
        first_summary,
    )
    await db_session.flush()

    events = list(
        (
            await db_session.scalars(
                select(SecurityEvent).where(SecurityEvent.scan_job_id == running_job.id)
            )
        ).all()
    )

    assert len(events) == 2
    assert {event.event_type for event in events} == {
        "new_asset_detected",
        "port_opened",
    }

    asset = await db_session.scalar(
        select(Asset).where(
            Asset.network_id == running_job.network_id,
            Asset.ip_address == test_ip,
        )
    )

    assert asset is not None
    assert asset.status == "active"
    assert asset.first_seen is not None
    assert asset.last_seen is not None

    open_port = await db_session.scalar(
        select(AssetPort).where(
            AssetPort.asset_id == asset.id,
            AssetPort.port == 8080,
        )
    )

    assert open_port is not None
    assert open_port.state == "open"
    assert open_port.last_opened_at is not None

    closed_port = await db_session.scalar(
        select(AssetPort).where(
            AssetPort.asset_id == asset.id,
            AssetPort.port == 443,
        )
    )

    assert closed_port is not None
    assert closed_port.state == "closed"

    assert running_job.status == "completed"
    assert running_job.total_targets == 1
    assert running_job.attempted_connections == 2
    assert running_job.discovered_hosts == 1
    assert running_job.open_ports_count == 1
    assert running_job.finished_at is not None

    # Second scan: 8080 does not respond. Its previously known open state
    # and its last confirmed observation must not be overwritten.
    second_job = ScanJob(
        network_id=running_job.network_id,
        scan_type="tcp_connect",
        status="running",
        worker_id=TEST_WORKER_ID,
        ports=[8080, 443],
    )

    db_session.add(second_job)
    await db_session.flush()

    second_summary = DiscoverySummary(
        network=test_network.cidr,
        ports=(8080, 443),
        total_targets=1,
        attempted_connections=2,
        hosts=(
            HostResult(
                ip_address=test_ip,
                open_ports=(),
                port_observations=(
                    PortObservation(port=8080, state=PortState.NO_RESPONSE),
                    PortObservation(port=443, state=PortState.CLOSED),
                ),
            ),
        ),
    )

    await persist_scan_result(
        db_session,
        second_job.id,
        TEST_WORKER_ID,
        second_summary,
    )
    await db_session.flush()

    all_events = list(
        (
            await db_session.scalars(
                select(SecurityEvent).where(SecurityEvent.network_id == running_job.network_id)
            )
        ).all()
    )

    assert len(all_events) == 2
    await db_session.refresh(open_port)
    assert open_port.state == "open"
    assert second_job.status == "completed"

    # Third scan: a confirmed CLOSED result after OPEN must create port_closed.
    third_job = ScanJob(
        network_id=running_job.network_id,
        scan_type="tcp_connect",
        status="running",
        ports=[8080, 443],
        worker_id=TEST_WORKER_ID,
    )

    db_session.add(third_job)
    await db_session.flush()

    third_summary = DiscoverySummary(
        network=test_network.cidr,
        ports=(8080, 443),
        total_targets=1,
        attempted_connections=2,
        hosts=(
            HostResult(
                ip_address=test_ip,
                open_ports=(),
                port_observations=(
                    PortObservation(port=8080, state=PortState.CLOSED),
                    PortObservation(port=443, state=PortState.CLOSED),
                ),
            ),
        ),
    )

    await persist_scan_result(
        db_session,
        third_job.id,
        TEST_WORKER_ID,
        third_summary,
    )
    await db_session.flush()

    third_events = list(
        (
            await db_session.scalars(
                select(SecurityEvent).where(SecurityEvent.network_id == running_job.network_id)
            )
        ).all()
    )

    assert len(third_events) == 3

    closed_events = [event for event in third_events if event.event_type == "port_closed"]
    assert len(closed_events) == 1
    assert closed_events[0].details["port"] == 8080

    await db_session.refresh(open_port)
    assert open_port.state == "closed"
