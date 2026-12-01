from functools import lru_cache
from typing import Literal

from pydantic import AliasChoices, Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

INSECURE_DEFAULT_SECRET = "dev-insecure-secret-change-me"  # noqa: S105 (development default, rejected in production)


class Settings(BaseSettings):
    # populate_by_name: aliased fields (platform_auth_url) also accept their own name in code.
    model_config = SettingsConfigDict(env_file=".env", env_prefix="PM_", extra="ignore", populate_by_name=True)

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
    # Permit trusted_hosts=["*"] in production. Only for hosts whose own proxy picks the
    # public hostname (e.g. WorkflowHub), where the upstream Host header isn't predictable.
    allow_any_host: bool = False
    cors_origins: list[str] = []
    max_request_bytes: int = 1_000_000
    # OpenAPI docs at /api/docs; defaults to on outside production.
    enable_docs: bool | None = None
    serve_frontend: bool = True

    # --- Sign-in mode ---
    # "password": email + master password, vault keys never reach the server (zero-knowledge).
    # "platform": WorkflowHub signs users in; the server derives each user's vault key from
    #             secret_key, so there is no password at all but the server can read vaults.
    auth_mode: Literal["password", "platform"] = "password"
    # WorkflowHub's auth service (sets WFH_AUTH_SERVICE_URL when the app starts).
    platform_auth_url: str = Field(
        default="", validation_alias=AliasChoices("WFH_AUTH_SERVICE_URL", "PM_PLATFORM_AUTH_URL")
    )

    # Platform mode: put WorkflowHub's sign-in gate in front of the whole app (/api/auth/platform-config
    # tells the platform). Without it, the agent API is reachable by machines, and users are signed in
    # by the #sso_token that WorkflowHub's Open button adds, or by their WorkflowHub email and password.
    platform_gate: bool = True

    # Platform mode: comma-separated platform emails of the admins (see app/roles.py). Admins can
    # read and edit every vault and manage the machines; everyone else only has their own vault.
    admin_emails: str = ""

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

    # --- Linux machine management (password mode: each account; platform mode: admins) ---
    enrollment_token_minutes: int = 60
    max_hosts_per_user: int = 1_000
    agent_poll_seconds: int = 30  # sent to agents at enrollment
    agent_offline_after_seconds: int = 120  # no check-in for this long = offline
    agent_requests_per_minute: int = 30  # per machine
    enrollments_per_hour: int = 30  # per client IP

    # --- Operations ---
    log_level: str = "INFO"
    log_json: bool | None = None  # defaults to JSON in production
    maintenance_interval_seconds: int = 600

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    @property
    def admin_email_set(self) -> frozenset[str]:
        return frozenset(e.strip().lower() for e in self.admin_emails.split(",") if e.strip())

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
        if not self.trusted_hosts or ("*" in self.trusted_hosts and not self.allow_any_host):
            problems.append('PM_TRUSTED_HOSTS must list your domain(s), e.g. ["vault.example.com"]')
        if "*" in self.cors_origins:
            problems.append("PM_CORS_ORIGINS must not contain '*'")
        if problems:
            raise ValueError("Insecure production configuration: " + "; ".join(problems))
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
