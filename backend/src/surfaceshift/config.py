"""Environment-based application configuration."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_LOCAL_ORIGIN_PREFIXES = (
    "http://localhost",
    "http://127.0.0.1",
    "http://[::1]",
    "https://localhost",
    "https://127.0.0.1",
    "https://[::1]",
)


class Settings(BaseSettings):
    """Typed runtime settings loaded from environment variables / `.env`."""

    model_config = SettingsConfigDict(
        env_prefix="SURFACESHIFT_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "SurfaceShift"
    env: Literal["development", "test", "production"] = "development"
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    log_format: Literal["json", "text"] = "json"
    database_url: str = "sqlite:///./data/surfaceshift.db"
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Discovery & DNS settings (Phase 1)
    ct_source_url: str = "https://crt.sh/?q=%25.{domain}&output=json"
    ct_timeout_seconds: float = Field(default=20.0, ge=1.0, le=120.0)
    ct_max_response_bytes: int = Field(default=5 * 1024 * 1024, ge=1024, le=25 * 1024 * 1024)
    ct_max_retries: int = Field(default=2, ge=0, le=5)
    ct_retry_backoff_seconds: float = Field(default=1.0, ge=0.0, le=30.0)
    dns_timeout_seconds: float = Field(default=5.0, ge=0.5, le=30.0)
    dns_lifetime_seconds: float = Field(default=10.0, ge=1.0, le=60.0)
    dns_nameservers: str = ""
    discovery_rate_limit_seconds: float = Field(default=0.25, ge=0.0, le=10.0)

    @property
    def dns_nameservers_list(self) -> list[str]:
        return [ns.strip() for ns in self.dns_nameservers.split(",") if ns.strip()]

    @field_validator("database_url")
    @classmethod
    def validate_database_url(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped.startswith("sqlite:///") and stripped != "sqlite://":
            raise ValueError(
                "Only local SQLite database URLs are supported in Phase 0."
            )
        return stripped

    @property
    def cors_origins_list(self) -> list[str]:
        origins = [item.strip() for item in self.cors_origins.split(",") if item.strip()]
        for origin in origins:
            if origin == "*":
                raise ValueError("Wildcard CORS origin '*' is not permitted.")
            if not origin.startswith(_LOCAL_ORIGIN_PREFIXES):
                raise ValueError(
                    f"Non-local CORS origin '{origin}' is not permitted in local-only mode."
                )
        return origins

    def ensure_sqlite_parent_dir(self) -> None:
        """Ensure the parent directory exists for file-backed SQLite URLs."""
        if not self.database_url.startswith("sqlite:///"):
            return
        raw_path = self.database_url.removeprefix("sqlite:///")
        if not raw_path or raw_path == ":memory:":
            return
        db_path = Path(raw_path)
        db_path.parent.mkdir(parents=True, exist_ok=True)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()
