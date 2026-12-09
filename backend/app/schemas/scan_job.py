from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StrictInt, field_validator

from app.modules.scanner.engine import DEFAULT_TCP_PORTS

ScanStatus = Literal[
    "queued",
    "running",
    "completed",
    "failed",
    "cancelled",
]

ScanEngineType = Literal[
    "tcp_connect",
    "nmap",
    "scapy",
]


class ScannerEngineRead(BaseModel):
    name: ScanEngineType
    available: bool
    description: str
    details: str


class ScanJobCreate(BaseModel):
    scan_type: ScanEngineType = "tcp_connect"
    port_profile: Literal["custom", "top_20", "top_100", "top_1000", "all"] = "custom"
    ports: list[StrictInt] = Field(
        default_factory=lambda: list(DEFAULT_TCP_PORTS),
        min_length=1,
        max_length=1024,
    )

    @field_validator("ports")
    @classmethod
    def validate_ports(cls, ports: list[int]) -> list[int]:
        if any(not 1 <= port <= 65535 for port in ports):
            raise ValueError("Ports must be between 1 and 65535.")

        if len(set(ports)) != len(ports):
            raise ValueError("Duplicate ports are not allowed.")

        return ports


class ScanJobRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    network_id: UUID
    scan_type: str
    status: ScanStatus
    ports: list[int]

    total_targets: int
    attempted_connections: int
    discovered_hosts: int
    open_ports_count: int

    attempts: int
    cancel_requested: bool
    heartbeat_at: datetime | None

    started_at: datetime | None
    finished_at: datetime | None
    error_message: str | None
    created_at: datetime
