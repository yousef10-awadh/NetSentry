from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .base import Base

if TYPE_CHECKING:
    from .asset import Asset

    asset: Mapped[Asset] = relationship(
        back_populates="ports",
        lazy="raise",
    )


class AssetPort(Base):
    __tablename__ = "asset_ports"

    __table_args__ = (
        UniqueConstraint(
            "asset_id",
            "protocol",
            "port",
            name="uq_asset_ports_asset_protocol_port",
        ),
        CheckConstraint(
            "port BETWEEN 1 AND 65535",
            name="ck_asset_ports_valid_port",
        ),
        CheckConstraint(
            "state IN ('open', 'closed')",
            name="ck_asset_ports_state",
        ),
        Index(
            "ix_asset_ports_state_port",
            "state",
            "port",
        ),
    )

    id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid4,
    )

    asset_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("assets.id", ondelete="CASCADE"),
        nullable=False,
    )

    protocol: Mapped[str] = mapped_column(
        String(8),
        default="tcp",
        server_default=text("'tcp'"),
        nullable=False,
    )

    port: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )

    state: Mapped[str] = mapped_column(
        String(8),
        nullable=False,
    )

    service_name: Mapped[str | None] = mapped_column(
        String(100),
        nullable=True,
    )

    first_observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    last_observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    last_opened_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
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

    asset: Mapped[Asset] = relationship(
        back_populates="ports",
        lazy="raise",
    )
