from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict

EventType = Literal[
    "new_asset_detected",
    "port_opened",
    "port_closed",
]

EventSeverity = Literal[
    "info",
    "low",
    "medium",
    "high",
    "critical",
]


class SecurityEventRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    network_id: UUID
    asset_id: UUID | None
    scan_job_id: UUID | None

    event_type: EventType
    severity: EventSeverity

    title: str
    description: str
    details: dict[str, Any]

    acknowledged: bool
    acknowledged_at: datetime | None

    occurred_at: datetime
    created_at: datetime
