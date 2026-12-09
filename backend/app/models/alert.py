from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Uuid,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class AlertRule(Base):
    __tablename__ = "alert_rules"

    __table_args__ = (
        CheckConstraint(
            "event_type IN ('*', 'new_asset_detected', 'port_opened', 'port_closed')",
            name="ck_alert_rules_event_type",
        ),
        CheckConstraint(
            "min_severity IN ('info', 'low', 'medium', 'high', 'critical')",
            name="ck_alert_rules_min_severity",
        ),
        CheckConstraint(
            "alert_severity IN ('info', 'low', 'medium', 'high', 'critical')",
            name="ck_alert_rules_alert_severity",
        ),
        CheckConstraint(
            "notification_channel IN ('none', 'log', 'webhook')",
            name="ck_alert_rules_channel",
        ),
        CheckConstraint(
            "target_port IS NULL OR (target_port BETWEEN 1 AND 65535)",
            name="ck_alert_rules_target_port",
        ),
    )

    id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid4,
    )

    name: Mapped[str] = mapped_column(
        String(120),
        unique=True,
        nullable=False,
    )

    description: Mapped[str | None] = mapped_column(
        String(500),
        nullable=True,
    )

    event_type: Mapped[str] = mapped_column(
        String(64),
        default="*",
        server_default=text("'*'"),
        nullable=False,
    )

    min_severity: Mapped[str] = mapped_column(
        String(16),
        default="low",
        server_default=text("'low'"),
        nullable=False,
    )

    target_port: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
    )

    alert_severity: Mapped[str] = mapped_column(
        String(16),
        default="medium",
        server_default=text("'medium'"),
        nullable=False,
    )

    notification_channel: Mapped[str] = mapped_column(
        String(16),
        default="log",
        server_default=text("'log'"),
        nullable=False,
    )

    webhook_url: Mapped[str | None] = mapped_column(
        String(500),
        nullable=True,
    )

    is_enabled: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        server_default=text("true"),
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )


class Alert(Base):
    __tablename__ = "alerts"

    __table_args__ = (
        CheckConstraint(
            "severity IN ('info', 'low', 'medium', 'high', 'critical')",
            name="ck_alerts_severity",
        ),
        CheckConstraint(
            "status IN ('open', 'acknowledged', 'resolved')",
            name="ck_alerts_status",
        ),
        CheckConstraint(
            "notification_status IN ('pending', 'sent', 'failed', 'skipped')",
            name="ck_alerts_notification_status",
        ),
        Index("ix_alerts_status_created", "status", "created_at"),
        Index("ix_alerts_severity_created", "severity", "created_at"),
        Index("ix_alerts_network_created", "network_id", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid4,
    )

    rule_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("alert_rules.id", ondelete="SET NULL"),
        nullable=True,
    )

    event_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("security_events.id", ondelete="SET NULL"),
        nullable=True,
    )

    network_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("networks.id", ondelete="RESTRICT"),
        nullable=False,
    )

    asset_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("assets.id", ondelete="SET NULL"),
        nullable=True,
    )

    severity: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
    )

    status: Mapped[str] = mapped_column(
        String(16),
        default="open",
        server_default=text("'open'"),
        nullable=False,
    )

    title: Mapped[str] = mapped_column(
        String(200),
        nullable=False,
    )

    message: Mapped[str] = mapped_column(
        String(1000),
        nullable=False,
    )

    notification_status: Mapped[str] = mapped_column(
        String(16),
        default="skipped",
        server_default=text("'skipped'"),
        nullable=False,
    )

    acknowledged_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    resolved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    resolution_note: Mapped[str | None] = mapped_column(
        String(500),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )
