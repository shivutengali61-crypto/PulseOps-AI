"""Environment-driven settings for PulseOps AI."""

from __future__ import annotations

import secrets
from functools import lru_cache
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "PulseOps AI"
    app_env: str = "development"
    debug: bool = False
    api_prefix: str = "/api/v1"

    # Storage (PostgreSQL primary, SQLite zero-infra fallback)
    database_url: str = "sqlite:///./pulseops.db"
    redis_url: str = ""

    # Security & Encryption
    jwt_secret_key: str = Field(default_factory=lambda: secrets.token_urlsafe(48))
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 720
    data_encryption_key: str = ""

    # CORS
    cors_origins: str = (
        "http://localhost:5173,http://127.0.0.1:5173,"
        "http://localhost:3000,http://127.0.0.1:3000,"
        "http://localhost:4173,http://127.0.0.1:4173"
    )

    # Monitoring engine safety & scheduling
    allow_private_monitor_targets: bool = False
    default_monitor_timeout_seconds: float = 8.0
    background_monitor_enabled: bool = True
    background_monitor_interval_seconds: int = 30
    seed_demo_data: bool = True
    data_retention_days: int = 30

    # Rate limiting (requests per window)
    rate_limit_requests: int = 240
    rate_limit_window_seconds: int = 60

    # Gemini AI (optional; deterministic evidence-backed fallback when unset)
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.0-flash"
    gemini_timeout_seconds: float = 15.0

    # Demo credentials (seeded only when seed_demo_data=True on fresh DB)
    demo_admin_email: str = "admin@pulseops.dev"
    demo_admin_password: str = "PulseOps!Admin2026"
    demo_analyst_email: str = "analyst@pulseops.dev"
    demo_analyst_password: str = "PulseOps!Analyst2026"

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def is_postgres(self) -> bool:
        return self.database_url.startswith("postgres")


@lru_cache
def get_settings() -> Settings:
    return Settings()
