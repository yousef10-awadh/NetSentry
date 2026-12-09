import ipaddress
from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator


class NetworkCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    cidr: str = Field(min_length=3, max_length=43)
    description: str | None = Field(default=None, max_length=500)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Network name cannot be empty.")
        return value

    @field_validator("cidr")
    @classmethod
    def validate_cidr(cls, value: str) -> str:
        try:
            network = ipaddress.ip_network(value.strip(), strict=True)
        except ValueError as exc:
            raise ValueError(
                "Invalid CIDR. Use a valid network address, for example 192.168.1.0/24."
            ) from exc

        return str(network)

    @field_validator("description")
    @classmethod
    def normalize_description(cls, value: str | None) -> str | None:
        if value is None:
            return None

        return value.strip() or None


class NetworkRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    cidr: str
    description: str | None
    is_active: bool
    created_at: datetime
    updated_at: datetime
