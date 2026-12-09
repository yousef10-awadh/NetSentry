from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .asset import Asset
    from .scan_job import ScanJob


from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    Boolean,
    DateTime,
    String,
    UniqueConstraint,
    Uuid,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


class Network(Base):
    __tablename__ = "networks"

    __table_args__ = (UniqueConstraint("cidr", name="uq_networks_cidr"),)

    id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid4,
    )

    name: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
    )

    cidr: Mapped[str] = mapped_column(
        String(43),
        nullable=False,
    )

    description: Mapped[str | None] = mapped_column(
        String(500),
        nullable=True,
    )

    is_active: Mapped[bool] = mapped_column(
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

    assets: Mapped[list[Asset]] = relationship(
        back_populates="network",
        lazy="raise",
    )

    scan_jobs: Mapped[list[ScanJob]] = relationship(
        back_populates="network",
        lazy="raise",
    )
