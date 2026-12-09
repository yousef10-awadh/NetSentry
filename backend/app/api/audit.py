from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require_permissions
from app.infrastructure.database import get_db
from app.models.audit_log import AuditLog
from app.schemas.audit import AuditLogRead, AuditOutcome

router = APIRouter(prefix="/audit", tags=["Audit Trail"])


@router.get(
    "",
    response_model=list[AuditLogRead],
    dependencies=[Depends(require_permissions("audit:read"))],
)
async def list_audit_logs(
    session: Annotated[AsyncSession, Depends(get_db)],
    actor_user_id: UUID | None = None,
    action: str | None = Query(default=None, max_length=100),
    resource_type: str | None = Query(default=None, max_length=64),
    outcome: AuditOutcome | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
):
    statement = select(AuditLog)

    if actor_user_id is not None:
        statement = statement.where(AuditLog.actor_user_id == actor_user_id)

    if action and action.strip():
        statement = statement.where(AuditLog.action == action.strip())

    if resource_type and resource_type.strip():
        statement = statement.where(AuditLog.resource_type == resource_type.strip())

    if outcome is not None:
        statement = statement.where(AuditLog.outcome == outcome)

    statement = (
        statement.order_by(
            AuditLog.created_at.desc(),
            AuditLog.id.desc(),
        )
        .offset(offset)
        .limit(limit)
    )

    result = await session.scalars(statement)
    return list(result.all())


@router.get(
    "/{audit_id}",
    response_model=AuditLogRead,
    dependencies=[Depends(require_permissions("audit:read"))],
)
async def get_audit_log(
    audit_id: UUID,
    session: Annotated[AsyncSession, Depends(get_db)],
):
    entry = await session.get(AuditLog, audit_id)

    if entry is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Audit log entry not found.",
        )

    return entry
