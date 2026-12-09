from functools import lru_cache

from pydantic import SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "NetSentry"
    app_env: str = "development"
    debug: bool = False

    api_host: str = "127.0.0.1"
    api_port: int = 8000

    database_url: str
    redis_url: str

    log_level: str = "INFO"

    jwt_secret_key: SecretStr

    jwt_access_token_minutes: int = 15
    jwt_refresh_token_days: int = 14

    jwt_issuer: str = "netsentry"
    jwt_audience: str = "netsentry-api"

    refresh_cookie_secure: bool = True

    login_rate_limit_max_attempts: int = 5
    login_rate_limit_ip_max_attempts: int = 15
    login_rate_limit_window_seconds: int = 900

    cors_allowed_origins: list[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    @model_validator(mode="after")
    def validate_security_settings(self):
        secret = self.jwt_secret_key.get_secret_value()

        if len(secret.encode("utf-8")) < 32:
            raise ValueError("JWT_SECRET_KEY must contain at least 32 bytes.")

        if self.jwt_access_token_minutes < 5:
            raise ValueError("JWT access token lifetime must be at least 5 minutes.")

        if self.jwt_refresh_token_days < 1:
            raise ValueError("JWT refresh token lifetime must be at least 1 day.")

        if self.app_env.lower() in {"production", "prod"} and not self.refresh_cookie_secure:
            raise ValueError("Refresh cookie must use Secure in production.")

        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
