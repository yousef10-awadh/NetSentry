from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthPrincipal, require_permissions
from app.core.audit import add_audit_entry
from app.infrastructure.database import get_db
from app.models.alert import Alert, AlertRule
from app.schemas.alert import (
    AlertRead,
    AlertResolveRequest,
    AlertRuleCreate,
    AlertRuleRead,
    AlertRuleUpdate,
    AlertSeverity,
    AlertStatus,
)

router = APIRouter(prefix="/alerts", tags=["Alerting"])


@router.post(
    "/rules",
    response_model=AlertRuleRead,
    status_code=status.HTTP_201_CREATED,
)
async def create_alert_rule(
    payload: AlertRuleCreate,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(require_permissions("alerts:manage"))],
):
    rule = AlertRule(**payload.model_dump())
    session.add(rule)

    try:
        await session.flush()
        add_audit_entry(
            session,
            actor_user_id=principal.user.id,
            action="alert_rule.created",
            outcome="success",
            request=request,
            resource_type="alert_rule",
            resource_id=str(rule.id),
            details={"name": rule.name, "event_type": rule.event_type},
        )
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An alert rule with this name already exists.",
        ) from exc

    await session.refresh(rule)
    return rule


@router.get(
    "/rules",
    response_model=list[AlertRuleRead],
    dependencies=[Depends(require_permissions("alerts:read"))],
)
async def list_alert_rules(
    session: Annotated[AsyncSession, Depends(get_db)],
):
    result = await session.scalars(select(AlertRule).order_by(AlertRule.created_at.desc()))
    return list(result.all())


@router.patch(
    "/rules/{rule_id}",
    response_model=AlertRuleRead,
)
async def update_alert_rule(
    rule_id: UUID,
    payload: AlertRuleUpdate,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(require_permissions("alerts:manage"))],
):
    rule = await session.get(AlertRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert rule not found.")

    changes = payload.model_dump(exclude_unset=True)
    for field, value in changes.items():
        setattr(rule, field, value)

    add_audit_entry(
        session,
        actor_user_id=principal.user.id,
        action="alert_rule.updated",
        outcome="success",
        request=request,
        resource_type="alert_rule",
        resource_id=str(rule.id),
        details={"fields": sorted(changes.keys())},
    )

    await session.commit()
    await session.refresh(rule)
    return rule


@router.delete(
    "/rules/{rule_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def delete_alert_rule(
    rule_id: UUID,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(require_permissions("alerts:manage"))],
):
    rule = await session.get(AlertRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert rule not found.")

    add_audit_entry(
        session,
        actor_user_id=principal.user.id,
        action="alert_rule.deleted",
        outcome="success",
        request=request,
        resource_type="alert_rule",
        resource_id=str(rule.id),
        details={"name": rule.name},
    )

    await session.delete(rule)
    await session.commit()
    return None


@router.get(
    "",
    response_model=list[AlertRead],
    dependencies=[Depends(require_permissions("alerts:read"))],
)
async def list_alerts(
    session: Annotated[AsyncSession, Depends(get_db)],
    alert_status: Annotated[AlertStatus | None, Query(alias="status")] = None,
    severity: AlertSeverity | None = None,
    network_id: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    statement = select(Alert)

    if alert_status is not None:
        statement = statement.where(Alert.status == alert_status)
    if severity is not None:
        statement = statement.where(Alert.severity == severity)
    if network_id is not None:
        statement = statement.where(Alert.network_id == network_id)

    statement = (
        statement.order_by(Alert.created_at.desc(), Alert.id.desc()).offset(offset).limit(limit)
    )
    result = await session.scalars(statement)
    return list(result.all())


@router.get(
    "/{alert_id}",
    response_model=AlertRead,
    dependencies=[Depends(require_permissions("alerts:read"))],
)
async def get_alert(
    alert_id: UUID,
    session: Annotated[AsyncSession, Depends(get_db)],
):
    alert = await session.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    return alert


@router.post(
    "/{alert_id}/acknowledge",
    response_model=AlertRead,
)
async def acknowledge_alert(
    alert_id: UUID,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(require_permissions("alerts:manage"))],
):
    alert = await session.scalar(select(Alert).where(Alert.id == alert_id).with_for_update())
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")

    if alert.status == "resolved":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot acknowledge a resolved alert.",
        )

    if alert.status == "open":
        alert.status = "acknowledged"
        alert.acknowledged_at = datetime.now(UTC)

        add_audit_entry(
            session,
            actor_user_id=principal.user.id,
            action="alert.acknowledged",
            outcome="success",
            request=request,
            resource_type="alert",
            resource_id=str(alert.id),
        )
        await session.commit()
        await session.refresh(alert)

    return alert


@router.post(
    "/{alert_id}/resolve",
    response_model=AlertRead,
)
async def resolve_alert(
    alert_id: UUID,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(require_permissions("alerts:manage"))],
    payload: AlertResolveRequest | None = None,
):
    alert = await session.scalar(select(Alert).where(Alert.id == alert_id).with_for_update())
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")

    if alert.status != "resolved":
        now = datetime.now(UTC)
        alert.status = "resolved"
        alert.resolved_at = now
        if alert.acknowledged_at is None:
            alert.acknowledged_at = now
        if payload and payload.resolution_note:
            alert.resolution_note = payload.resolution_note.strip()

        add_audit_entry(
            session,
            actor_user_id=principal.user.id,
            action="alert.resolved",
            outcome="success",
            request=request,
            resource_type="alert",
            resource_id=str(alert.id),
            details={"resolution_note": alert.resolution_note},
        )
        await session.commit()
        await session.refresh(alert)

    return alert
