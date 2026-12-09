from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthPrincipal, require_permissions
from app.core.audit import add_audit_entry
from app.infrastructure.database import get_db
from app.models.network import Network
from app.models.scan_job import ScanJob
from app.modules.scanner.adapters import get_scanner_adapter, list_scanner_adapters
from app.modules.scanner.engine import DiscoveryError
from app.schemas.scan_job import ScanJobCreate, ScanJobRead, ScannerEngineRead

router = APIRouter(tags=["Scans"])


@router.get(
    "/scans/engines",
    response_model=list[ScannerEngineRead],
    dependencies=[Depends(require_permissions("scans:read"))],
)
async def list_scan_engines():
    return [
        ScannerEngineRead(
            name=info.name,  # type: ignore[arg-type]
            available=info.available,
            description=info.description,
            details=info.details,
        )
        for info in list_scanner_adapters()
    ]


@router.post(
    "/networks/{network_id}/scans",
    response_model=ScanJobRead,
    status_code=status.HTTP_202_ACCEPTED,
)
async def create_scan_job(
    network_id: UUID,
    payload: ScanJobCreate,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(require_permissions("scans:create"))],
):
    network = await session.get(Network, network_id)

    if network is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Network not found.",
        )

    if not network.is_active:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot scan an inactive network.",
        )

    adapter = get_scanner_adapter(payload.scan_type)
    available, reason = adapter.is_available()
    if not available:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Scanner engine '{payload.scan_type}' is unavailable: {reason}",
        )

    try:
        _, normalized_ports = adapter.validate_scan(
            network.cidr,
            payload.ports,
        )
    except DiscoveryError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc

    job = ScanJob(
        network_id=network.id,
        scan_type=payload.scan_type,
        status="queued",
        ports=list(normalized_ports),
    )

    session.add(job)

    try:
        await session.flush()
        add_audit_entry(
            session,
            actor_user_id=principal.user.id,
            action="scan.created",
            outcome="success",
            request=request,
            resource_type="scan_job",
            resource_id=str(job.id),
            details={
                "network_id": str(network.id),
                "scan_type": payload.scan_type,
                "ports": list(normalized_ports),
            },
        )
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A scan is already queued or running for this network.",
        ) from exc

    await session.refresh(job)
    if payload.port_profile != "custom":
        redis = getattr(request.app.state, "redis", None)
        if redis:
            await redis.setex(f"netsentry:scan:profile:{job.id}", 86400, payload.port_profile)
    return job


@router.get(
    "/scans/{scan_id}",
    response_model=ScanJobRead,
    dependencies=[Depends(require_permissions("scans:read"))],
)
async def get_scan_job(
    scan_id: UUID,
    session: Annotated[AsyncSession, Depends(get_db)],
):
    job = await session.get(ScanJob, scan_id)

    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan job not found.",
        )

    return job


@router.get(
    "/networks/{network_id}/scans",
    response_model=list[ScanJobRead],
    dependencies=[Depends(require_permissions("scans:read"))],
)
async def list_network_scans(
    network_id: UUID,
    session: Annotated[AsyncSession, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    network = await session.get(Network, network_id)

    if network is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Network not found.",
        )

    statement = (
        select(ScanJob)
        .where(ScanJob.network_id == network_id)
        .order_by(ScanJob.created_at.desc())
        .offset(offset)
        .limit(limit)
    )

    result = await session.scalars(statement)
    return list(result.all())


@router.post(
    "/scans/{scan_id}/cancel",
    response_model=ScanJobRead,
)
async def cancel_scan_job(
    scan_id: UUID,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(require_permissions("scans:cancel"))],
):
    job = await session.scalar(select(ScanJob).where(ScanJob.id == scan_id).with_for_update())

    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan job not found.",
        )

    if job.status in {"completed", "failed", "cancelled"}:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot cancel a scan job with status '{job.status}'.",
        )

    now = datetime.now(UTC)

    if job.status == "queued":
        job.status = "cancelled"
        job.finished_at = now
        job.cancel_requested = False
        action = "scan.cancelled"
    else:
        job.cancel_requested = True
        action = "scan.cancel_requested"

    add_audit_entry(
        session,
        actor_user_id=principal.user.id,
        action=action,
        outcome="success",
        request=request,
        resource_type="scan_job",
        resource_id=str(job.id),
    )

    await session.commit()
    await session.refresh(job)
    return job


class ScanHistoryRead(ScanJobRead):
    network_name: str | None = None
    network_cidr: str | None = None


@router.get(
    "/scans",
    response_model=list[ScanHistoryRead],
    dependencies=[Depends(require_permissions("scans:read"))],
)
async def list_all_scans_history(
    session: Annotated[AsyncSession, Depends(get_db)],
    network_id: Annotated[UUID | None, Query()] = None,
    status_filter: Annotated[str | None, Query(alias="status")] = None,
    scan_type: Annotated[str | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 200,
):
    stmt = (
        select(ScanJob, Network.name, Network.cidr)
        .outerjoin(Network, Network.id == ScanJob.network_id)
        .order_by(ScanJob.created_at.desc())
        .limit(limit)
    )
    if network_id is not None:
        stmt = stmt.where(ScanJob.network_id == network_id)
    if status_filter and status_filter != "all":
        stmt = stmt.where(ScanJob.status == status_filter)
    if scan_type and scan_type != "all":
        stmt = stmt.where(ScanJob.scan_type == scan_type)

    rows = (await session.execute(stmt)).all()
    out: list[ScanHistoryRead] = []
    for job, net_name, net_cidr in rows:
        base = ScanJobRead.model_validate(job).model_dump()
        out.append(ScanHistoryRead(**base, network_name=net_name, network_cidr=net_cidr))
    return out


@router.delete(
    "/scans/{scan_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def delete_scan_job(
    scan_id: UUID,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(require_permissions("scans:cancel"))],
):
    job = await session.get(ScanJob, scan_id)
    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan job not found.",
        )
    if job.status == "running":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot delete a running scan. Cancel it first.",
        )

    await session.delete(job)
    add_audit_entry(
        session,
        actor_user_id=principal.user.id,
        action="scan.deleted",
        outcome="success",
        request=request,
        resource_type="scan_job",
        resource_id=str(scan_id),
        details={"scan_type": job.scan_type, "status": job.status},
    )
    await session.commit()
    return None


@router.delete(
    "/scans",
)
async def clear_scan_history(
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(require_permissions("scans:cancel"))],
    status_filter: Annotated[str | None, Query(alias="status")] = None,
):
    stmt = delete(ScanJob).where(ScanJob.status != "running")
    if status_filter and status_filter in {"completed", "failed", "cancelled", "queued"}:
        stmt = stmt.where(ScanJob.status == status_filter)
    res = await session.execute(stmt)
    deleted_count = int(res.rowcount or 0)
    add_audit_entry(
        session,
        actor_user_id=principal.user.id,
        action="scan.history_cleared",
        outcome="success",
        request=request,
        resource_type="scan_job",
        details={"deleted": deleted_count, "status_filter": status_filter or "all_non_running"},
    )
    await session.commit()
    return {"deleted": deleted_count}
