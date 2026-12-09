from uuid import UUID

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit_log import AuditLog


def request_ip(request: Request) -> str | None:
    # Do not trust X-Forwarded-For unless a trusted proxy is configured.
    return request.client.host if request.client else None


def request_user_agent(request: Request) -> str | None:
    return request.headers.get("user-agent", "")[:512] or None


def add_audit_entry(
    session: AsyncSession,
    *,
    actor_user_id: UUID | None,
    action: str,
    outcome: str,
    request: Request,
    resource_type: str,
    resource_id: str | None = None,
    details: dict | None = None,
) -> None:
    session.add(
        AuditLog(
            actor_user_id=actor_user_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            outcome=outcome,
            ip_address=request_ip(request),
            user_agent=request_user_agent(request),
            details=details or {},
        )
    )
