from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import structlog
from sqlalchemy import case, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import get_settings
from app.core.logging import configure_logging
from app.infrastructure.database import AsyncSessionFactory
from app.infrastructure.database import engine as db_engine
from app.infrastructure.redis import create_redis_client
from app.models.asset import Asset
from app.models.asset_port import AssetPort
from app.models.network import Network
from app.models.scan_job import ScanJob
from app.models.security_event import SecurityEvent
from app.modules.alerting.engine import evaluate_events_and_create_alerts
from app.modules.monitoring.change_detection import (
    SecurityEventSeverity,
    SecurityEventType,
    detect_port_transition,
    identify_service,
)
from app.modules.scanner.adapters import get_scanner_adapter
from app.modules.scanner.engine import (
    DiscoveryCancelled,
    DiscoveryPolicy,
    DiscoverySummary,
    PortState,
    TCPConnectDiscoveryEngine,
)

logger = structlog.get_logger(__name__)


@dataclass(frozen=True, slots=True)
class ClaimedScanJob:
    id: UUID
    network_id: UUID
    network_cidr: str | None
    network_is_active: bool
    ports: tuple[int, ...]
    scan_type: str = "tcp_connect"


def utc_now() -> datetime:
    return datetime.now(UTC)


async def claim_next_job(
    session_factory: async_sessionmaker[AsyncSession],
    worker_id: str = "scan_worker",
) -> ClaimedScanJob | None:
    async with session_factory() as session:
        async with session.begin():
            statement = (
                select(ScanJob)
                .where(ScanJob.status == "queued")
                .order_by(
                    ScanJob.created_at.asc(),
                    ScanJob.id.asc(),
                )
                .limit(1)
                .with_for_update(skip_locked=True)
            )

            job = await session.scalar(statement)

            if job is None:
                return None

            network = await session.get(Network, job.network_id)

            now = utc_now()
            job.status = "running"
            job.worker_id = worker_id
            job.started_at = now
            job.heartbeat_at = now
            job.error_message = None

            return ClaimedScanJob(
                id=job.id,
                network_id=job.network_id,
                network_cidr=network.cidr if network else None,
                network_is_active=(network.is_active if network else False),
                ports=tuple(job.ports),
                scan_type=job.scan_type,
            )


async def persist_scan_result(
    session: AsyncSession,
    job_id: UUID,
    worker_id: str,
    summary: DiscoverySummary,
) -> None:
    """Persist scan results, service detection, security events, and alerts atomically."""

    job = await session.scalar(select(ScanJob).where(ScanJob.id == job_id).with_for_update())

    if job is None:
        raise RuntimeError("Scan job no longer exists.")

    if job.status != "running" or job.worker_id != worker_id:
        raise RuntimeError("Worker no longer owns this scan job.")

    if job.cancel_requested:
        raise DiscoveryCancelled("Scan cancellation was requested.")

    now = utc_now()
    asset_ids: dict[str, UUID] = {}
    new_asset_ips: set[str] = set()

    if summary.hosts:
        asset_values = [
            {
                "network_id": job.network_id,
                "ip_address": host.ip_address,
                "status": "active",
                "first_seen": now,
                "last_seen": now,
            }
            for host in summary.hosts
        ]

        asset_insert = pg_insert(Asset).values(asset_values)

        insert_result = await session.execute(
            asset_insert.on_conflict_do_nothing(
                constraint="uq_assets_network_ip",
            ).returning(Asset.id, Asset.ip_address)
        )

        inserted_rows = insert_result.all()
        new_asset_ips = {row.ip_address for row in inserted_rows}

        ips = [host.ip_address for host in summary.hosts]

        asset_result = await session.scalars(
            select(Asset).where(
                Asset.network_id == job.network_id,
                Asset.ip_address.in_(ips),
            )
        )

        assets_by_ip = {asset.ip_address: asset for asset in asset_result.all()}
        asset_ids = {ip_address: asset.id for ip_address, asset in assets_by_ip.items()}

        if len(asset_ids) != len(ips):
            raise RuntimeError("Failed to resolve all discovered assets.")

        await session.execute(
            update(Asset)
            .where(Asset.id.in_(list(asset_ids.values())))
            .values(
                status="active",
                last_seen=now,
                updated_at=now,
            )
        )

        events: list[SecurityEvent] = []

        for ip_address in new_asset_ips:
            events.append(
                SecurityEvent(
                    network_id=job.network_id,
                    asset_id=asset_ids[ip_address],
                    scan_job_id=job.id,
                    event_type=SecurityEventType.NEW_ASSET_DETECTED.value,
                    severity=SecurityEventSeverity.LOW.value,
                    title=f"New asset detected: {ip_address}",
                    description=f"NetSentry discovered a new asset at {ip_address}.",
                    details={"ip_address": ip_address},
                    occurred_at=now,
                )
            )

        existing_ports = await session.scalars(
            select(AssetPort).where(
                AssetPort.asset_id.in_(list(asset_ids.values())),
                AssetPort.protocol == "tcp",
                AssetPort.port.in_(summary.ports),
            )
        )

        previous_states = {(port.asset_id, port.port): port.state for port in existing_ports.all()}

        port_values: list[dict] = []

        for host in summary.hosts:
            asset_id = asset_ids[host.ip_address]

            for observation in host.port_observations:
                if observation.state == PortState.NO_RESPONSE:
                    continue

                key = (asset_id, observation.port)
                previous_state = previous_states.get(key)
                base_service = identify_service(observation.port)
                if observation.service_version and base_service:
                    if base_service.lower() in observation.service_version.lower():
                        service_name = observation.service_version[:100]
                    else:
                        service_name = f"{base_service} ({observation.service_version})"[:100]
                elif observation.service_version:
                    service_name = observation.service_version[:100]
                else:
                    service_name = base_service

                event_type = detect_port_transition(
                    previous_state,
                    observation.state,
                )

                if event_type == SecurityEventType.PORT_OPENED:
                    events.append(
                        SecurityEvent(
                            network_id=job.network_id,
                            asset_id=asset_id,
                            scan_job_id=job.id,
                            event_type=event_type.value,
                            severity=SecurityEventSeverity.MEDIUM.value,
                            title=f"TCP port {observation.port} opened on {host.ip_address}",
                            description=(
                                f"TCP port {observation.port} ({service_name or 'unknown'}) "
                                f"on {host.ip_address} is now open."
                            ),
                            details={
                                "ip_address": host.ip_address,
                                "protocol": "tcp",
                                "port": observation.port,
                                "service": service_name,
                                "previous_state": previous_state,
                                "current_state": "open",
                            },
                            occurred_at=now,
                        )
                    )

                elif event_type == SecurityEventType.PORT_CLOSED:
                    events.append(
                        SecurityEvent(
                            network_id=job.network_id,
                            asset_id=asset_id,
                            scan_job_id=job.id,
                            event_type=event_type.value,
                            severity=SecurityEventSeverity.INFO.value,
                            title=f"TCP port {observation.port} closed on {host.ip_address}",
                            description=(
                                f"TCP port {observation.port} on "
                                f"{host.ip_address} changed from open to closed."
                            ),
                            details={
                                "ip_address": host.ip_address,
                                "protocol": "tcp",
                                "port": observation.port,
                                "service": service_name,
                                "previous_state": "open",
                                "current_state": "closed",
                            },
                            occurred_at=now,
                        )
                    )

                port_values.append(
                    {
                        "asset_id": asset_id,
                        "protocol": "tcp",
                        "port": observation.port,
                        "state": observation.state.value,
                        "service_name": service_name,
                        "last_observed_at": now,
                        "last_opened_at": (now if observation.state == PortState.OPEN else None),
                    }
                )

        if port_values:
            port_insert = pg_insert(AssetPort).values(port_values)

            port_upsert = port_insert.on_conflict_do_update(
                constraint="uq_asset_ports_asset_protocol_port",
                set_={
                    "state": port_insert.excluded.state,
                    "service_name": port_insert.excluded.service_name,
                    "last_observed_at": now,
                    "last_opened_at": case(
                        (port_insert.excluded.state == "open", now),
                        else_=AssetPort.last_opened_at,
                    ),
                    "updated_at": now,
                },
            )

            await session.execute(port_upsert)

        if events:
            session.add_all(events)
            await session.flush()
            await evaluate_events_and_create_alerts(session, events)

    job.total_targets = summary.total_targets
    job.attempted_connections = summary.attempted_connections
    job.discovered_hosts = summary.discovered_hosts
    job.open_ports_count = sum(len(host.open_ports) for host in summary.hosts)

    job.status = "completed"
    job.finished_at = now
    job.error_message = None

    job.worker_id = None
    job.heartbeat_at = None
    job.lease_expires_at = None
    job.cancel_requested = False


async def mark_job_failed(
    session_factory: async_sessionmaker[AsyncSession],
    job_id: UUID,
    error_message: str,
) -> None:
    async with session_factory() as session:
        async with session.begin():
            job = await session.get(ScanJob, job_id, with_for_update=True)

            if job is None or job.status != "running":
                return

            job.status = "failed"
            job.finished_at = utc_now()
            job.error_message = error_message[:1000]


async def process_claimed_job(
    session_factory: async_sessionmaker[AsyncSession],
    scanner: TCPConnectDiscoveryEngine,
    claimed: ClaimedScanJob,
    worker_id: str = "scan_worker",
) -> None:
    try:
        if not claimed.network_is_active:
            raise RuntimeError("The registered network is missing or inactive.")

        if claimed.network_cidr is None:
            raise RuntimeError("Network CIDR is unavailable.")

        adapter = get_scanner_adapter(claimed.scan_type, policy=scanner.policy)

        normalized_cidr, normalized_ports = adapter.validate_scan(
            claimed.network_cidr,
            claimed.ports,
        )

        logger.info(
            "scan_job_started",
            scan_job_id=str(claimed.id),
            network_id=str(claimed.network_id),
            scan_type=claimed.scan_type,
            network=normalized_cidr,
            ports=list(normalized_ports),
        )

        port_profile = None
        if claimed.scan_type == "nmap":
            try:
                _rc = create_redis_client()
                port_profile = await _rc.get(f"netsentry:scan:profile:{claimed.id}")
                await _rc.aclose()
            except Exception:
                port_profile = None
        if claimed.scan_type == "nmap" and port_profile:
            summary = await adapter.scan(normalized_cidr, normalized_ports, port_profile=port_profile)
        else:
            summary = await adapter.scan(normalized_cidr, normalized_ports)

        async with session_factory() as session:
            async with session.begin():
                await persist_scan_result(session, claimed.id, worker_id, summary)

        logger.info(
            "scan_job_completed",
            scan_job_id=str(claimed.id),
            scan_type=claimed.scan_type,
            discovered_hosts=summary.discovered_hosts,
            attempted_connections=summary.attempted_connections,
        )

    except asyncio.CancelledError:
        raise

    except Exception as exc:
        logger.exception("scan_job_failed", scan_job_id=str(claimed.id))

        try:
            await mark_job_failed(session_factory, claimed.id, str(exc))
        except Exception:
            logger.exception("scan_job_failure_status_update_failed", scan_job_id=str(claimed.id))



AUTOSCAN_KEY_PREFIX = "netsentry:autoscan:"


async def trigger_due_autoscans(
    session_factory: async_sessionmaker[AsyncSession],
    redis_client,
) -> None:
    """Inspect Redis autoscan schedules and enqueue due ScanJobs safely."""
    now = datetime.now(UTC)
    keys = await redis_client.keys(f"{AUTOSCAN_KEY_PREFIX}*")
    for key in keys:
        raw = await redis_client.get(key)
        if not raw:
            continue
        try:
            cfg = json.loads(raw)
        except Exception:
            continue

        if not cfg.get("enabled"):
            continue

        next_run_raw = cfg.get("next_run_at")
        if next_run_raw:
            try:
                next_run_dt = datetime.fromisoformat(next_run_raw)
                if next_run_dt > now:
                    continue
            except Exception:
                pass

        network_id_str = cfg.get("network_id")
        if not network_id_str:
            continue

        interval_minutes = max(1, int(cfg.get("interval_minutes", 15)))
        scan_type = str(cfg.get("scan_type", "nmap"))
        ports = [int(p) for p in cfg.get("ports", [22, 80, 443, 445, 3389, 8080])]

        try:
            net_uuid = UUID(network_id_str)
        except Exception:
            continue

        async with session_factory() as session:
            network = await session.get(Network, net_uuid)
            if network is None or not network.is_active:
                continue

            active_job = await session.scalar(
                select(ScanJob.id).where(
                    ScanJob.network_id == net_uuid,
                    ScanJob.status.in_(["queued", "running"]),
                )
            )
            if active_job is None:
                job = ScanJob(
                    network_id=net_uuid,
                    scan_type=scan_type,
                    status="queued",
                    ports=ports,
                )
                session.add(job)
                try:
                    await session.commit()
                    logger.info(
                        "autoscan_job_enqueued",
                        network_id=network_id_str,
                        scan_type=scan_type,
                        interval_minutes=interval_minutes,
                    )
                except Exception:
                    await session.rollback()

        cfg["last_triggered_at"] = now.isoformat()
        cfg["next_run_at"] = (now + timedelta(minutes=interval_minutes)).isoformat()
        await redis_client.set(key, json.dumps(cfg))


async def run_worker(poll_interval: float = 1.0) -> None:
    settings = get_settings()
    configure_logging(settings.log_level)

    scanner = TCPConnectDiscoveryEngine(
        DiscoveryPolicy(
            max_hosts=1024,
            max_ports=1024,
            max_concurrency=64,
            connect_timeout=0.75,
            allow_public_networks=False,
        )
    )

    worker_id = f"scan_worker:{uuid4().hex}"
    redis_client = create_redis_client()
    last_schedule_check = 0.0
    logger.info("scan_worker_started", worker_id=worker_id)

    try:
        while True:
            loop_now = asyncio.get_running_loop().time()
            if loop_now - last_schedule_check >= 10.0:
                last_schedule_check = loop_now
                try:
                    await trigger_due_autoscans(AsyncSessionFactory, redis_client)
                except Exception:
                    logger.exception("autoscan_scheduler_tick_failed")

            try:
                job = await claim_next_job(AsyncSessionFactory, worker_id)
            except Exception:
                logger.exception("scan_worker_poll_failed")
                await asyncio.sleep(poll_interval)
                continue

            if job is None:
                await asyncio.sleep(poll_interval)
                continue

            await process_claimed_job(AsyncSessionFactory, scanner, job, worker_id)

    finally:
        await redis_client.aclose()
        await db_engine.dispose()
        logger.info("scan_worker_stopped")


def main() -> None:
    try:
        asyncio.run(run_worker())
    except KeyboardInterrupt:
        print("Scan worker stopped.")


if __name__ == "__main__":
    main()
