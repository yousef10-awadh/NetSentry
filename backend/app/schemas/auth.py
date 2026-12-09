from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, SecretStr, field_validator


class LoginRequest(BaseModel):
    email: EmailStr
    password: SecretStr

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()


class AccessTokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class AuthUserRead(BaseModel):
    id: UUID
    email: EmailStr
    display_name: str
    is_active: bool
    roles: list[str]
    permissions: list[str]


class SessionRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    family_id: UUID
    created_at: datetime
    expires_at: datetime
    last_used_at: datetime | None
    ip_address: str | None
    user_agent: str | None
    is_current: bool
