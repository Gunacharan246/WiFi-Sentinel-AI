"""Application settings loaded from environment with secure defaults."""

from __future__ import annotations

import secrets
from functools import lru_cache
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_env: str = "development"
    app_name: str = "WiFi Sentinel AI"
    app_version: str = "1.0.0"
    log_level: str = "INFO"

    api_host: str = "127.0.0.1"
    api_port: int = 8000
    cors_origins: str = "http://127.0.0.1:8000,http://localhost:8000"

    jwt_secret_key: str = Field(default_factory=lambda: secrets.token_urlsafe(48))
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 15
    session_idle_timeout_minutes: int = 5
    max_login_attempts: int = 5
    lockout_minutes: int = 15

    database_url: str = "sqlite:///./wifi_sentinel.db"
    ai_models_dir: str = "../ai-engine/models"

    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
