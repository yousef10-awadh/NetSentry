from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

AlertEventType = Literal["*", "new_asset_detected", "port_opened", "port_closed"]
AlertSeverity = Literal["info", "low", "medium", "high", "critical"]
AlertStatus = Literal["open", "acknowledged", "resolved"]
NotificationChannel = Literal["none", "log", "webhook"]
NotificationStatus = Literal["pending", "sent", "failed", "skipped"]


class AlertRuleCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=500)
    event_type: AlertEventType = "*"
    min_severity: AlertSeverity = "low"
    target_port: int | None = Field(default=None, ge=1, le=65535)
    alert_severity: AlertSeverity = "medium"
    notification_channel: NotificationChannel = "log"
    webhook_url: str | None = Field(default=None, max_length=500)
    is_enabled: bool = True

    @field_validator("name")
    @classmethod
    def strip_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Rule name cannot be blank.")
        return cleaned

    @model_validator(mode="after")
    def validate_webhook(self):
        if self.notification_channel == "webhook":
            if not self.webhook_url or not self.webhook_url.startswith(("http://", "https://")):
                raise ValueError(
                    "webhook_url must start with http:// or https:// when channel is webhook."
                )
        return self


class AlertRuleUpdate(BaseModel):
    description: str | None = Field(default=None, max_length=500)
    min_severity: AlertSeverity | None = None
    alert_severity: AlertSeverity | None = None
    notification_channel: NotificationChannel | None = None
    webhook_url: str | None = Field(default=None, max_length=500)
    is_enabled: bool | None = None

    @model_validator(mode="after")
    def require_any_field(self):
        if not self.model_fields_set:
            raise ValueError("At least one field must be provided for update.")
        return self


class AlertRuleRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    description: str | None
    event_type: AlertEventType
    min_severity: AlertSeverity
    target_port: int | None
    alert_severity: AlertSeverity
    notification_channel: NotificationChannel
    webhook_url: str | None
    is_enabled: bool
    created_at: datetime
    updated_at: datetime


class AlertResolveRequest(BaseModel):
    resolution_note: str | None = Field(default=None, max_length=500)


class AlertRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    rule_id: UUID | None
    event_id: UUID | None
    network_id: UUID
    asset_id: UUID | None
    severity: AlertSeverity
    status: AlertStatus
    title: str
    message: str
    notification_status: NotificationStatus
    acknowledged_at: datetime | None
    resolved_at: datetime | None
    resolution_note: str | None
    created_at: datetime
    updated_at: datetime
