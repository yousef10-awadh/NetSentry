from collections.abc import Sequence

import httpx
import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alert import Alert, AlertRule
from app.models.security_event import SecurityEvent

logger = structlog.get_logger(__name__)

SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def rule_matches_event(rule: AlertRule, event: SecurityEvent) -> bool:
    if not rule.is_enabled:
        return False

    if rule.event_type != "*" and rule.event_type != event.event_type:
        return False

    if SEVERITY_RANK.get(event.severity, 0) < SEVERITY_RANK.get(rule.min_severity, 0):
        return False

    if rule.target_port is not None:
        event_port = event.details.get("port") if isinstance(event.details, dict) else None
        if event_port != rule.target_port:
            return False

    return True


async def dispatch_notification(rule: AlertRule, alert: Alert) -> str:
    if rule.notification_channel == "none":
        return "skipped"

    if rule.notification_channel == "log":
        logger.warning(
            "netsentry_alert_triggered",
            alert_id=str(alert.id),
            rule_name=rule.name,
            severity=alert.severity,
            title=alert.title,
            message=alert.message,
        )
        return "sent"

    if rule.notification_channel == "webhook" and rule.webhook_url:
        payload = {
            "alert_id": str(alert.id),
            "rule_name": rule.name,
            "severity": alert.severity,
            "status": alert.status,
            "title": alert.title,
            "message": alert.message,
        }
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                response = await client.post(rule.webhook_url, json=payload)
                response.raise_for_status()
            return "sent"
        except Exception:
            logger.exception(
                "alert_webhook_delivery_failed",
                alert_id=str(alert.id),
                rule_name=rule.name,
            )
            return "failed"

    return "skipped"


async def evaluate_events_and_create_alerts(
    session: AsyncSession,
    events: Sequence[SecurityEvent],
) -> list[Alert]:
    if not events:
        return []

    rules = list(
        (await session.scalars(select(AlertRule).where(AlertRule.is_enabled.is_(True)))).all()
    )
    if not rules:
        return []

    created_alerts: list[Alert] = []

    for event in events:
        for rule in rules:
            if not rule_matches_event(rule, event):
                continue

            alert = Alert(
                rule_id=rule.id,
                event_id=event.id,
                network_id=event.network_id,
                asset_id=event.asset_id,
                severity=rule.alert_severity,
                status="open",
                title=f"[{rule.name}] {event.title}"[:200],
                message=event.description[:1000],
                notification_status="pending",
            )
            session.add(alert)
            await session.flush()

            alert.notification_status = await dispatch_notification(rule, alert)
            created_alerts.append(alert)

    return created_alerts
