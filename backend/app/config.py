from functools import lru_cache
from typing import Literal

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

INSECURE_DEFAULT_SECRET = "dev-insecure-secret-change-me"  # noqa: S105 (development default, rejected in production)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_prefix="PM_", extra="ignore")

    environment: Literal["development", "production", "test"] = "development"

    # --- Database ---
    database_url: str = "postgresql+psycopg://vault:vault@127.0.0.1:5433/vault"
    db_pool_size: int = 5
    db_max_overflow: int = 10
    db_pool_recycle_seconds: int = 1800

    # --- Secrets ---
    # Derives decoy prelogin salts. Must be a long random value in production.
    secret_key: str = INSECURE_DEFAULT_SECRET

    # --- HTTP ---
    # Host header allowlist. "*" is only accepted outside production.
    trusted_hosts: list[str] = ["*"]
    cors_origins: list[str] = []
    max_request_bytes: int = 1_000_000
    # OpenAPI docs at /api/docs; defaults to on outside production.
    enable_docs: bool | None = None
    serve_frontend: bool = True

    # --- Sessions & brute-force protection ---
    session_idle_minutes: int = 15
    session_max_hours: int = 12
    max_failed_logins: int = 5
    lockout_minutes: int = 15

    rate_limit_enabled: bool = True
    login_attempts_per_minute: int = 10  # per client IP (login + change-password)
    prelogin_requests_per_minute: int = 30  # per client IP
    registrations_per_hour: int = 10  # per client IP

    # --- Vault ---
    # KDF iterations handed to clients for unknown emails during prelogin.
    default_kdf_iterations: int = 600_000
    max_items_per_user: int = 10_000

    # --- Operations ---
    log_level: str = "INFO"
    log_json: bool | None = None  # defaults to JSON in production
    maintenance_interval_seconds: int = 600

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    @property
    def docs_enabled(self) -> bool:
        return self.enable_docs if self.enable_docs is not None else not self.is_production

    @property
    def json_logs(self) -> bool:
        return self.log_json if self.log_json is not None else self.is_production

    @model_validator(mode="after")
    def _validate_production(self) -> "Settings":
        if not self.is_production:
            return self
        problems = []
        if self.secret_key == INSECURE_DEFAULT_SECRET or len(self.secret_key) < 32:
            problems.append("PM_SECRET_KEY must be a random value of at least 32 characters")
        if not self.trusted_hosts or "*" in self.trusted_hosts:
            problems.append('PM_TRUSTED_HOSTS must list your domain(s), e.g. ["vault.example.com"]')
        if "*" in self.cors_origins:
            problems.append("PM_CORS_ORIGINS must not contain '*'")
        if problems:
            raise ValueError("Insecure production configuration: " + "; ".join(problems))
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
