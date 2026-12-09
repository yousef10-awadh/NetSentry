import json
import os
import re
from datetime import UTC, datetime
from typing import Annotated, Literal
from uuid import uuid4

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthPrincipal, require_permissions
from app.infrastructure.database import get_db
from app.models.asset import Asset

router = APIRouter(tags=["SIEM Logs"])

SIEM_LOGS_KEY = "netsentry:siem:logs"
MAX_STORED_LOGS = 500
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


class LogIngestRequest(BaseModel):
    source_host: str = Field(min_length=1, max_length=128)
    source_ip: str | None = Field(default=None, max_length=45)
    facility: str = Field(default="syslog", max_length=40)
    raw_message: str = Field(min_length=1, max_length=2000)
    severity: Literal["info", "low", "medium", "high", "critical"] | None = None


class IngestedLogRead(BaseModel):
    id: str
    received_at: str
    source_host: str
    source_ip: str | None = None
    facility: str
    category: str
    severity: str
    summary: str
    raw_message: str
    correlated_asset_id: str | None = None


def classify_log_message(
    raw_message: str,
    explicit_severity: str | None = None,
) -> tuple[str, str, str]:
    """Classify a raw syslog/firewall/auth message into (category, severity, summary)."""
    lower = raw_message.lower()

    if any(k in lower for k in ("failed password", "invalid user", "authentication failure", "failed publickey")):
        return (
            "auth_brute_force",
            explicit_severity or "high",
            "Failed authentication / possible brute-force attempt detected",
        )
    if any(k in lower for k in ("sudo:", "session opened for user root", "su:", "privilege")):
        return (
            "privilege_escalation",
            explicit_severity or "high",
            "Privileged command or root session activity observed",
        )
    if any(k in lower for k in ("ufw block", "iptables", "firewall", "denied", "drop ")):
        return (
            "firewall_drop",
            explicit_severity or "medium",
            "Firewall blocked or dropped inbound/outbound traffic",
        )
    if any(k in lower for k in ("port scan", "syn scan", "nmap", "masscan")):
        return (
            "port_scan_detected",
            explicit_severity or "high",
            "Possible network reconnaissance / port scan activity logged",
        )
    if any(k in lower for k in ("error", "critical", "emerg", "panic", "segfault")):
        return (
            "system_error",
            explicit_severity or "medium",
            "System error or service fault reported",
        )
    return (
        "syslog_info",
        explicit_severity or "info",
        "Informational telemetry log ingested",
    )


@router.post(
    "/logs/ingest",
    response_model=IngestedLogRead,
    status_code=status.HTTP_201_CREATED,
)
async def ingest_log_entry(
    payload: LogIngestRequest,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db)],
    x_ingest_key: Annotated[str | None, Header(alias="X-Ingest-Key")] = None,
):
    """Ingest a structured or raw syslog message into NetSentry SIEM log stream.
    Accepts either X-Ingest-Key (if LOG_INGEST_KEY is configured) or a standard Bearer JWT.
    """
    configured_key = os.getenv("LOG_INGEST_KEY", "").strip()
    authorized_by_key = bool(configured_key and x_ingest_key and x_ingest_key == configured_key)

    if not authorized_by_key:
        auth_header = request.headers.get("authorization", "")
        if not auth_header.lower().startswith("bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required (Bearer token or valid X-Ingest-Key).",
            )

    extracted_ip = payload.source_ip
    if not extracted_ip:
        m = IPV4_RE.search(payload.raw_message)
        if m:
            extracted_ip = m.group(0)

    correlated_asset_id: str | None = None
    if extracted_ip:
        asset_id = await session.scalar(
            select(Asset.id).where(Asset.ip_address == extracted_ip).limit(1)
        )
        if asset_id:
            correlated_asset_id = str(asset_id)

    category, severity, summary = classify_log_message(payload.raw_message, payload.severity)

    record = IngestedLogRead(
        id=str(uuid4()),
        received_at=datetime.now(UTC).isoformat(),
        source_host=payload.source_host.strip(),
        source_ip=extracted_ip,
        facility=payload.facility.strip().lower(),
        category=category,
        severity=severity,
        summary=summary,
        raw_message=payload.raw_message.strip(),
        correlated_asset_id=correlated_asset_id,
    )

    redis = request.app.state.redis
    await redis.lpush(SIEM_LOGS_KEY, record.model_dump_json())
    await redis.ltrim(SIEM_LOGS_KEY, 0, MAX_STORED_LOGS - 1)
    return record


@router.get(
    "/logs",
    response_model=list[IngestedLogRead],
    dependencies=[Depends(require_permissions("events:read"))],
)
async def list_ingested_logs(
    request: Request,
    severity: Annotated[str | None, Query()] = None,
    category: Annotated[str | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
):
    redis = request.app.state.redis
    raw_items = await redis.lrange(SIEM_LOGS_KEY, 0, limit - 1)
    results: list[IngestedLogRead] = []
    for raw in raw_items:
        try:
            item = IngestedLogRead(**json.loads(raw))
        except Exception:
            continue
        if severity and severity != "all" and item.severity.lower() != severity.lower():
            continue
        if category and category != "all" and item.category.lower() != category.lower():
            continue
        results.append(item)
    return results


@router.delete(
    "/logs",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def clear_ingested_logs(
    request: Request,
    _principal: Annotated[AuthPrincipal, Depends(require_permissions("alerts:manage"))],
):
    redis = request.app.state.redis
    await redis.delete(SIEM_LOGS_KEY)
    return None
