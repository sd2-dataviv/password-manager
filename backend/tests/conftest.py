import base64
import os
import uuid

import pytest

# Point the app at a dedicated test database *before* importing it.
TEST_DATABASE_URL = os.environ.get("PM_TEST_DATABASE_URL", "postgresql+psycopg://vault:vault@127.0.0.1:5433/vault_test")
os.environ["PM_DATABASE_URL"] = TEST_DATABASE_URL
os.environ["PM_SECRET_KEY"] = "test-secret-key"
os.environ["PM_ENVIRONMENT"] = "test"
# Individual tests opt in to rate limiting; otherwise repeated calls from "testclient" would trip it.
os.environ["PM_RATE_LIMIT_ENABLED"] = "false"

from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine, text  # noqa: E402
from sqlalchemy.engine import make_url  # noqa: E402


def _ensure_database(url: str) -> None:
    target = make_url(url)
    admin = create_engine(target.set(database="postgres"), isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        exists = conn.scalar(text("SELECT 1 FROM pg_database WHERE datname = :n"), {"n": target.database})
        if not exists:
            conn.execute(text(f'CREATE DATABASE "{target.database}"'))
    admin.dispose()


_ensure_database(TEST_DATABASE_URL)

from pathlib import Path  # noqa: E402

from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402

from app.db import engine  # noqa: E402
from app.main import app  # noqa: E402

ALEMBIC_INI = Path(__file__).resolve().parents[1] / "alembic.ini"


def alembic_config() -> Config:
    cfg = Config(str(ALEMBIC_INI))
    cfg.attributes["configure_logger"] = False
    return cfg


@pytest.fixture(scope="session", autouse=True)
def _schema():
    """Build the schema through the real migrations, then tear it down through them too."""
    with engine.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public"))
    command.upgrade(alembic_config(), "head")
    yield
    command.downgrade(alembic_config(), "base")


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c
    with engine.begin() as conn:
        conn.execute(text("TRUNCATE vault_items, sessions, users, rate_limit_buckets CASCADE"))


def b64(n: int) -> str:
    return base64.b64encode(os.urandom(n)).decode()


def envelope(ct_bytes: int = 48) -> str:
    return f"v1.{b64(12)}.{b64(ct_bytes)}"


class Account:
    def __init__(self, client: TestClient, email: str):
        self.client = client
        self.email = email
        self.auth_key = b64(32)
        self.registration = {
            "email": email,
            "kdf_salt": b64(16),
            "kdf_iterations": 600_000,
            "auth_key": self.auth_key,
            "protected_vault_key": envelope(),
        }
        resp = client.post("/api/auth/register", json=self.registration)
        assert resp.status_code == 201, resp.text
        self.token = resp.json()["token"]

    @property
    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"}

    def login(self) -> str:
        resp = self.client.post("/api/auth/login", json={"email": self.email, "auth_key": self.auth_key})
        assert resp.status_code == 200, resp.text
        return resp.json()["token"]

    def create_item(self) -> dict:
        resp = self.client.post(
            "/api/vault/items", json={"id": str(uuid.uuid4()), "data": envelope()}, headers=self.headers
        )
        assert resp.status_code == 201, resp.text
        return resp.json()


@pytest.fixture
def make_account(client):
    def _make(email: str = "alice@example.com") -> Account:
        return Account(client, email)

    return _make
