import asyncio
import json
import urllib.parse
import urllib.request
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field, StrictInt, field_validator
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthPrincipal, require_permissions
from app.core.audit import add_audit_entry
from app.infrastructure.database import get_db
from app.models.network import Network
from app.models.refresh_session import RefreshSession
from app.modules.monitoring.oui import lookup_mac_vendor
from app.modules.scanner.adapters import get_scanner_adapter
from app.modules.scanner.engine import DEFAULT_TCP_PORTS, DiscoveryError

router = APIRouter(tags=["Monitoring"])

AUTOSCAN_KEY_PREFIX = "netsentry:autoscan:"


class UserPresenceItem(BaseModel):
    is_online: bool
    active_sessions: int
    last_activity_at: datetime | None = None


class AutoScanConfigUpdate(BaseModel):
    enabled: bool = True
    interval_minutes: int = Field(default=15, ge=1, le=1440)
    scan_type: Literal["tcp_connect", "nmap", "scapy"] = "nmap"
    ports: list[StrictInt] = Field(
        default_factory=lambda: list(DEFAULT_TCP_PORTS),
        min_length=1,
        max_length=32,
    )

    @field_validator("ports")
    @classmethod
    def validate_ports(cls, ports: list[int]) -> list[int]:
        if any(not 1 <= p <= 65535 for p in ports):
            raise ValueError("Ports must be between 1 and 65535.")
        if len(set(ports)) != len(ports):
            raise ValueError("Duplicate ports are not allowed.")
        return ports


class AutoScanConfigRead(BaseModel):
    network_id: UUID
    enabled: bool
    interval_minutes: int
    scan_type: str
    ports: list[int]
    last_triggered_at: str | None = None
    next_run_at: str | None = None


@router.get(
    "/users/presence",
    response_model=dict[str, UserPresenceItem],
    dependencies=[Depends(require_permissions("users:read"))],
)
async def get_users_presence(
    session: Annotated[AsyncSession, Depends(get_db)],
):
    """Return real-time online presence based on active non-revoked refresh sessions."""
    now = datetime.now(UTC)
    stmt = (
        select(
            RefreshSession.user_id,
            func.count(RefreshSession.id).label("active_sessions"),
            func.max(func.coalesce(RefreshSession.last_used_at, RefreshSession.created_at)).label(
                "last_activity_at"
            ),
        )
        .where(
            RefreshSession.revoked_at.is_(None),
            RefreshSession.expires_at > now,
        )
        .group_by(RefreshSession.user_id)
    )
    rows = (await session.execute(stmt)).all()
    return {
        str(row.user_id): UserPresenceItem(
            is_online=row.active_sessions > 0,
            active_sessions=int(row.active_sessions),
            last_activity_at=row.last_activity_at,
        )
        for row in rows
    }


@router.get(
    "/networks/{network_id}/autoscan",
    response_model=AutoScanConfigRead,
    dependencies=[Depends(require_permissions("scans:read"))],
)
async def get_network_autoscan(
    network_id: UUID,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db)],
):
    network = await session.get(Network, network_id)
    if network is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Network not found.",
        )

    redis = request.app.state.redis
    raw = await redis.get(f"{AUTOSCAN_KEY_PREFIX}{network_id}")
    if not raw:
        return AutoScanConfigRead(
            network_id=network_id,
            enabled=False,
            interval_minutes=15,
            scan_type="nmap",
            ports=list(DEFAULT_TCP_PORTS),
            last_triggered_at=None,
            next_run_at=None,
        )

    data = json.loads(raw)
    return AutoScanConfigRead(
        network_id=network_id,
        enabled=bool(data.get("enabled", False)),
        interval_minutes=int(data.get("interval_minutes", 15)),
        scan_type=str(data.get("scan_type", "nmap")),
        ports=[int(p) for p in data.get("ports", DEFAULT_TCP_PORTS)],
        last_triggered_at=data.get("last_triggered_at"),
        next_run_at=data.get("next_run_at"),
    )


@router.put(
    "/networks/{network_id}/autoscan",
    response_model=AutoScanConfigRead,
)
async def update_network_autoscan(
    network_id: UUID,
    payload: AutoScanConfigUpdate,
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

    adapter = get_scanner_adapter(payload.scan_type)
    available, reason = adapter.is_available()
    if payload.enabled and not available:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Scanner engine '{payload.scan_type}' is unavailable: {reason}",
        )

    try:
        _, normalized_ports = adapter.validate_scan(network.cidr, payload.ports)
    except DiscoveryError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc

    redis = request.app.state.redis
    key = f"{AUTOSCAN_KEY_PREFIX}{network_id}"
    existing_raw = await redis.get(key)
    existing = json.loads(existing_raw) if existing_raw else {}

    now = datetime.now(UTC)
    next_run = (now + timedelta(seconds=15)).isoformat() if payload.enabled else None

    record = {
        "network_id": str(network_id),
        "enabled": payload.enabled,
        "interval_minutes": payload.interval_minutes,
        "scan_type": payload.scan_type,
        "ports": list(normalized_ports),
        "last_triggered_at": existing.get("last_triggered_at"),
        "next_run_at": next_run,
    }
    await redis.set(key, json.dumps(record))

    add_audit_entry(
        session,
        actor_user_id=principal.user.id,
        action="autoscan.updated",
        outcome="success",
        request=request,
        resource_type="network",
        resource_id=str(network_id),
        details={
            "enabled": payload.enabled,
            "interval_minutes": payload.interval_minutes,
            "scan_type": payload.scan_type,
            "ports": list(normalized_ports),
        },
    )
    await session.commit()

    return AutoScanConfigRead(
        network_id=network_id,
        enabled=record["enabled"],
        interval_minutes=record["interval_minutes"],
        scan_type=record["scan_type"],
        ports=record["ports"],
        last_triggered_at=record["last_triggered_at"],
        next_run_at=record["next_run_at"],
    )


OUI_CACHE_PREFIX = "netsentry:oui:"
OUI_CACHE_TTL = 86400 * 30  # 30 days


class OuiResolveRequest(BaseModel):
    macs: list[str] = Field(default_factory=list, max_length=200)


def _fetch_mac_vendor_sync(prefix: str) -> str | None:
    """Query free public IEEE OUI lookup endpoints with tight timeout."""
    encoded = urllib.parse.quote(prefix)
    # 1. Primary: api.maclookup.app (JSON)
    try:
        req = urllib.request.Request(
            f"https://api.maclookup.app/v2/macs/{encoded}",
            headers={"User-Agent": "NetSentry/2.0"},
        )
        with urllib.request.urlopen(req, timeout=2.5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            company = str(data.get("company") or "").strip()
            if company:
                return company
    except Exception:
        pass

    # 2. Secondary: api.macvendors.com (plain text)
    try:
        req = urllib.request.Request(
            f"https://api.macvendors.com/{encoded}",
            headers={"User-Agent": "NetSentry/2.0"},
        )
        with urllib.request.urlopen(req, timeout=2.5) as resp:
            text = resp.read().decode("utf-8").strip()
            if text and "errors" not in text.lower():
                return text
    except Exception:
        pass

    return None


@router.post(
    "/oui/resolve",
    response_model=dict[str, str],
    dependencies=[Depends(require_permissions("assets:read"))],
)
async def resolve_mac_vendors(
    payload: OuiResolveRequest,
    request: Request,
):
    """Resolve MAC addresses to IEEE manufacturers with Redis caching and randomized-MAC detection."""
    redis = getattr(request.app.state, "redis", None)
    results: dict[str, str] = {}
    prefix_cache: dict[str, str | None] = {}

    for raw_mac in payload.macs:
        if not raw_mac:
            continue
        norm = raw_mac.strip().upper().replace("-", ":")
        parts = norm.split(":")
        if len(parts) < 3 or len(parts[0]) != 2:
            continue
        prefix = ":".join(parts[:3])

        # Check local dictionary first (handles Docker 02:42:AC too)
        local_hit = lookup_mac_vendor(norm)
        if local_hit:
            results[raw_mac] = local_hit
            continue

        # Detect IEEE Locally Administered / Randomized MAC (2nd hex nibble in 2,6,A,E)
        if parts[0][1] in {"2", "6", "A", "E"}:
            results[raw_mac] = "Private / Randomized MAC"
            continue

        if prefix in prefix_cache:
            if prefix_cache[prefix]:
                results[raw_mac] = prefix_cache[prefix]  # type: ignore[assignment]
            continue

        vendor: str | None = None
        if redis:
            try:
                cached = await redis.get(f"{OUI_CACHE_PREFIX}{prefix}")
                if cached is not None:
                    vendor = cached if cached != "__UNKNOWN__" else None
                    prefix_cache[prefix] = vendor
                    if vendor:
                        results[raw_mac] = vendor
                    continue
            except Exception:
                pass

        vendor = await asyncio.to_thread(_fetch_mac_vendor_sync, prefix)
        prefix_cache[prefix] = vendor
        if redis:
            try:
                await redis.setex(
                    f"{OUI_CACHE_PREFIX}{prefix}",
                    OUI_CACHE_TTL,
                    vendor or "__UNKNOWN__",
                )
            except Exception:
                pass
        if vendor:
            results[raw_mac] = vendor

    return results
