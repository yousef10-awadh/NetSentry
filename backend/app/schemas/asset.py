import ipaddress
import re
from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

AssetStatus = Literal["active", "inactive", "unknown"]


class AssetPortRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    protocol: str
    port: int
    state: str
    service_name: str | None
    first_observed_at: datetime
    last_observed_at: datetime
    last_opened_at: datetime | None


class AssetCreate(BaseModel):
    ip_address: str = Field(min_length=2, max_length=45)
    hostname: str | None = Field(default=None, max_length=253)
    mac_address: str | None = Field(default=None, max_length=17)
    status: AssetStatus = "unknown"

    @field_validator("ip_address")
    @classmethod
    def validate_ip_address(cls, value: str) -> str:
        try:
            address = ipaddress.ip_address(value.strip())
        except ValueError as exc:
            raise ValueError("Invalid IPv4 or IPv6 address.") from exc

        if isinstance(address, ipaddress.IPv6Address) and address.scope_id:
            raise ValueError("Scoped IPv6 addresses are not supported.")

        return str(address)

    @field_validator("hostname")
    @classmethod
    def normalize_hostname(cls, value: str | None) -> str | None:
        if value is None:
            return None

        return value.strip() or None

    @field_validator("mac_address")
    @classmethod
    def validate_mac_address(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None

        normalized = value.strip().replace("-", ":").upper()

        if not re.fullmatch(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}", normalized):
            raise ValueError("Invalid MAC address. Expected format: AA:BB:CC:DD:EE:FF.")

        return normalized


class AssetRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    network_id: UUID
    ip_address: str
    hostname: str | None
    mac_address: str | None
    status: AssetStatus
    first_seen: datetime | None
    last_seen: datetime | None
    created_at: datetime
    updated_at: datetime
    ports: list[AssetPortRead] = Field(default_factory=list)


class AssetUpdate(BaseModel):
    ip_address: str | None = None
    hostname: str | None = Field(default=None, max_length=253)
    mac_address: str | None = Field(default=None, max_length=17)
    status: AssetStatus | None = None

    @field_validator("ip_address")
    @classmethod
    def validate_ip_address(cls, value: str | None) -> str | None:
        if value is None:
            return None

        try:
            address = ipaddress.ip_address(value.strip())
        except ValueError as exc:
            raise ValueError("Invalid IPv4 or IPv6 address.") from exc

        if isinstance(address, ipaddress.IPv6Address) and address.scope_id:
            raise ValueError("Scoped IPv6 addresses are not supported.")

        return str(address)

    @field_validator("hostname")
    @classmethod
    def normalize_hostname(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return value.strip() or None

    @field_validator("mac_address")
    @classmethod
    def validate_mac_address(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None

        normalized = value.strip().replace("-", ":").upper()

        if not re.fullmatch(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}", normalized):
            raise ValueError("Invalid MAC address.")

        return normalized

    @model_validator(mode="after")
    def validate_update_payload(self):
        if not self.model_fields_set:
            raise ValueError("At least one field must be provided.")

        if "ip_address" in self.model_fields_set and self.ip_address is None:
            raise ValueError("IP address cannot be null.")

        if "status" in self.model_fields_set and self.status is None:
            raise ValueError("Status cannot be null.")

        return self
