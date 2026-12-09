from __future__ import annotations

from typing import TYPE_CHECKING

from .asset_port import AssetPort

if TYPE_CHECKING:
    from .network import Network


from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    UniqueConstraint,
    Uuid,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


class Asset(Base):
    __tablename__ = "assets"

    __table_args__ = (
        UniqueConstraint(
            "network_id",
            "ip_address",
            name="uq_assets_network_ip",
        ),
        CheckConstraint(
            "status IN ('active', 'inactive', 'unknown')",
            name="ck_assets_status",
        ),
        Index(
            "ix_assets_network_last_seen",
            "network_id",
            "last_seen",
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

    ip_address: Mapped[str] = mapped_column(
        String(45),
        nullable=False,
    )

    hostname: Mapped[str | None] = mapped_column(
        String(253),
        nullable=True,
    )

    mac_address: Mapped[str | None] = mapped_column(
        String(17),
        nullable=True,
    )

    status: Mapped[str] = mapped_column(
        String(16),
        default="unknown",
        server_default=text("'unknown'"),
        nullable=False,
    )

    first_seen: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    last_seen: Mapped[datetime | None] = mapped_column(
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

    network: Mapped[Network] = relationship(
        back_populates="assets",
        lazy="raise",
    )
    ports: Mapped[list[AssetPort]] = relationship(
        back_populates="asset",
        cascade="all, delete-orphan",
        passive_deletes=True,
        lazy="raise",
    )
