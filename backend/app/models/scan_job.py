from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    JSON,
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
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base

from .network import Network


class ScanJob(Base):
    __tablename__ = "scan_jobs"

    __table_args__ = (
        CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'failed', 'cancelled')",
            name="ck_scan_jobs_status",
        ),
        CheckConstraint(
            "attempts >= 0",
            name="ck_scan_jobs_attempts_nonnegative",
        ),
        Index(
            "ix_scan_jobs_status_created",
            "status",
            "created_at",
        ),
        Index(
            "uq_scan_jobs_one_active_per_network",
            "network_id",
            unique=True,
            postgresql_where=text("status IN ('queued', 'running')"),
        ),
        Index(
            "ix_scan_jobs_lease_expiry",
            "status",
            "lease_expires_at",
        ),
    )

    id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid4,
    )

    network_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("networks.id", ondelete="RESTRICT"),
        nullable=False,
    )

    scan_type: Mapped[str] = mapped_column(
        String(32),
        default="tcp_connect",
        nullable=False,
    )

    status: Mapped[str] = mapped_column(
        String(16),
        default="queued",
        nullable=False,
    )

    ports: Mapped[list[int]] = mapped_column(
        JSON,
        default=lambda: [22, 80, 443, 445, 3389, 8080, 8443],
        server_default=text("""'[22,80,443,445,3389,8080,8443]'::json"""),
        nullable=False,
    )

    total_targets: Mapped[int] = mapped_column(
        Integer,
        default=0,
        server_default=text("0"),
        nullable=False,
    )

    attempted_connections: Mapped[int] = mapped_column(
        Integer,
        default=0,
        server_default=text("0"),
        nullable=False,
    )

    discovered_hosts: Mapped[int] = mapped_column(
        Integer,
        default=0,
        server_default=text("0"),
        nullable=False,
    )

    open_ports_count: Mapped[int] = mapped_column(
        Integer,
        default=0,
        server_default=text("0"),
        nullable=False,
    )

    # Worker ownership and recovery
    worker_id: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )

    heartbeat_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    lease_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    attempts: Mapped[int] = mapped_column(
        Integer,
        default=0,
        server_default=text("0"),
        nullable=False,
    )

    cancel_requested: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        server_default=text("false"),
        nullable=False,
    )

    started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    finished_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    error_message: Mapped[str | None] = mapped_column(
        String(1000),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    network: Mapped["Network"] = relationship(
        back_populates="scan_jobs",
        lazy="raise",
    )
