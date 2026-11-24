import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.config import Settings, get_settings
from app.db import Base, engine
from app.middleware import install_middleware

from .conftest import b64


def test_migrations_match_models():
    """Fails if a model changed without a corresponding Alembic migration."""
    with engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn, opts={"compare_type": True}), Base.metadata)
    assert diff == []


def test_health_and_readiness(client):
    assert client.get("/api/health").json() == {"status": "ok"}
    assert client.get("/api/ready").json() == {"status": "ready"}


def test_request_id_is_generated_or_propagated(client):
    generated = client.get("/api/health").headers["X-Request-ID"]
    assert len(generated) == 32
    assert client.get("/api/health", headers={"X-Request-ID": "abc-123"}).headers["X-Request-ID"] == "abc-123"
    # Malformed IDs are replaced, not echoed back.
    assert client.get("/api/health", headers={"X-Request-ID": "bad id\x01"}).headers["X-Request-ID"] != "bad id\x01"


def test_security_headers(client):
    resp = client.get("/api/health")
    assert resp.headers["Cache-Control"] == "no-store"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert "camera=()" in resp.headers["Permissions-Policy"]
    assert "Strict-Transport-Security" not in resp.headers  # only in production


def test_oversized_body_is_rejected(client):
    big = "x" * (get_settings().max_request_bytes + 1)
    resp = client.post("/api/auth/prelogin", content=big, headers={"Content-Type": "application/json"})
    assert resp.status_code == 413


def test_login_rate_limit_per_ip(client, make_account, monkeypatch):
    acct = make_account()
    settings = get_settings()
    monkeypatch.setattr(settings, "rate_limit_enabled", True)
    monkeypatch.setattr(settings, "login_attempts_per_minute", 3)

    for _ in range(3):
        resp = client.post("/api/auth/login", json={"email": "someone-else@example.com", "auth_key": b64(32)})
        assert resp.status_code == 401
    # The 4th request from the same IP is throttled even with valid credentials.
    limited = client.post("/api/auth/login", json={"email": acct.email, "auth_key": acct.auth_key})
    assert limited.status_code == 429
    assert int(limited.headers["Retry-After"]) >= 1


def test_unhandled_errors_return_json_with_request_id():
    app = FastAPI()
    install_middleware(app, Settings(environment="test"))

    @app.get("/boom")
    def boom():
        raise RuntimeError("secret internals")

    resp = TestClient(app).get("/boom", headers={"X-Request-ID": "req-1"})
    assert resp.status_code == 500
    assert resp.json() == {"detail": "Internal server error", "request_id": "req-1"}
    assert "secret internals" not in resp.text


def test_production_sets_hsts():
    app = FastAPI()
    install_middleware(
        app, Settings(environment="production", secret_key="s" * 40, trusted_hosts=["vault.example.com"])
    )
    app.get("/api/x")(lambda: {})
    assert "max-age=" in TestClient(app).get("/api/x").headers["Strict-Transport-Security"]


@pytest.mark.parametrize(
    "overrides",
    [
        {"trusted_hosts": ["vault.example.com"]},  # default secret
        {"secret_key": "too-short", "trusted_hosts": ["vault.example.com"]},
        {"secret_key": "s" * 40},  # wildcard trusted hosts
        {"secret_key": "s" * 40, "trusted_hosts": ["vault.example.com"], "cors_origins": ["*"]},
    ],
)
def test_production_rejects_insecure_config(overrides):
    with pytest.raises(ValidationError, match="Insecure production configuration"):
        Settings(environment="production", **overrides)


def test_production_accepts_secure_config():
    s = Settings(environment="production", secret_key="s" * 40, trusted_hosts=["vault.example.com"])
    assert s.is_production and not s.docs_enabled and s.json_logs


def test_production_allows_any_host_only_when_opted_in():
    s = Settings(environment="production", secret_key="s" * 40, trusted_hosts=["*"], allow_any_host=True)
    assert s.trusted_hosts == ["*"]
