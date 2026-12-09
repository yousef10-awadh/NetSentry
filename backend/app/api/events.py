from datetime import UTC, datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthPrincipal, require_permissions
from app.core.audit import add_audit_entry
from app.infrastructure.database import get_db
from app.models.security_event import SecurityEvent
from app.schemas.security_event import SecurityEventRead

router = APIRouter(
    prefix="/events",
    tags=["Security Events"],
)


@router.get(
    "",
    response_model=list[SecurityEventRead],
    dependencies=[Depends(require_permissions("events:read"))],
)
async def list_security_events(
    session: Annotated[AsyncSession, Depends(get_db)],
    network_id: UUID | None = None,
    asset_id: UUID | None = None,
    scan_job_id: UUID | None = None,
    event_type: Literal[
        "new_asset_detected",
        "port_opened",
        "port_closed",
    ]
    | None = None,
    severity: Literal[
        "info",
        "low",
        "medium",
        "high",
        "critical",
    ]
    | None = None,
    acknowledged: bool | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
):
    statement = select(SecurityEvent)

    if network_id is not None:
        statement = statement.where(SecurityEvent.network_id == network_id)

    if asset_id is not None:
        statement = statement.where(SecurityEvent.asset_id == asset_id)

    if scan_job_id is not None:
        statement = statement.where(SecurityEvent.scan_job_id == scan_job_id)

    if event_type is not None:
        statement = statement.where(SecurityEvent.event_type == event_type)

    if severity is not None:
        statement = statement.where(SecurityEvent.severity == severity)

    if acknowledged is not None:
        statement = statement.where(SecurityEvent.acknowledged == acknowledged)

    statement = (
        statement.order_by(
            SecurityEvent.occurred_at.desc(),
            SecurityEvent.id.desc(),
        )
        .offset(offset)
        .limit(limit)
    )

    result = await session.scalars(statement)
    return list(result.all())


@router.get(
    "/{event_id}",
    response_model=SecurityEventRead,
    dependencies=[Depends(require_permissions("events:read"))],
)
async def get_security_event(
    event_id: UUID,
    session: Annotated[AsyncSession, Depends(get_db)],
):
    event = await session.get(SecurityEvent, event_id)

    if event is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Security event not found.",
        )

    return event


@router.post(
    "/{event_id}/acknowledge",
    response_model=SecurityEventRead,
)
async def acknowledge_security_event(
    event_id: UUID,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(require_permissions("events:acknowledge"))],
):
    statement = select(SecurityEvent).where(SecurityEvent.id == event_id).with_for_update()

    event = await session.scalar(statement)

    if event is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Security event not found.",
        )

    if not event.acknowledged:
        event.acknowledged = True
        event.acknowledged_at = datetime.now(UTC)

        add_audit_entry(
            session,
            actor_user_id=principal.user.id,
            action="event.acknowledged",
            outcome="success",
            request=request,
            resource_type="security_event",
            resource_id=str(event.id),
        )

        await session.commit()
        await session.refresh(event)

    return event
