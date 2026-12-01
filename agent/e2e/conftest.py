"""Shared fixtures for the end-to-end tests: the real server and a throwaway Ubuntu machine.

Needs Docker and the development Postgres (docker compose up -d). Run from the backend venv:

    PM_E2E=1 PM_E2E_UBUNTU=24.04 python -m pytest ../agent/e2e -v

Each test module gets a fresh database (vault_e2e, wiped) and a fresh container; no other
database is touched. The tests play the browser's part with the same crypto the frontend uses.
"""

import base64
import hashlib
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

ROOT = Path(__file__).resolve().parents[2]
BACKEND = ROOT / "backend"
AGENT = ROOT / "agent"
DB_URL = os.environ.get("PM_E2E_DATABASE_URL", "postgresql+psycopg://vault:vault@127.0.0.1:5433/vault_e2e")
UBUNTU = os.environ.get("PM_E2E_UBUNTU", "24.04")
PORT = int(os.environ.get("PM_E2E_PORT", "8765"))
# Docker Desktop forwards host.docker.internal to the host's loopback; on Linux containers come
# in over the docker bridge, so the server has to listen beyond loopback there.
BIND = os.environ.get("PM_E2E_BIND", "0.0.0.0" if sys.platform == "linux" else "127.0.0.1")  # noqa: S104
# How a container reaches the server on this machine (host-gateway works on Linux and Docker Desktop).
SERVER_FROM_CONTAINER = f"http://host.docker.internal:{PORT}"


def pytest_collection_modifyitems(config, items):
    if os.environ.get("PM_E2E") != "1":
        skip = pytest.mark.skip(reason="set PM_E2E=1 to run end-to-end tests")
        for item in items:
            item.add_marker(skip)


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def spki(key) -> str:
    return b64(
        key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    )


def fingerprint(spki_b64: str) -> str:
    return "SHA256:" + b64(hashlib.sha256(base64.b64decode(spki_b64)).digest()).rstrip("=")


def sign_raw(key, message: bytes) -> str:
    r, s = decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA256())))
    return b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def run(*cmd: str, check: bool = True, **kwargs) -> subprocess.CompletedProcess:
    result = subprocess.run(cmd, capture_output=True, text=True, **kwargs)
    if check and result.returncode != 0:
        raise AssertionError(f"{' '.join(cmd)} failed ({result.returncode}):\n{result.stdout}\n{result.stderr}")
    return result


@pytest.fixture(scope="module")
def server():
    url = make_url(DB_URL)
    assert url.database and url.database.endswith("_e2e"), "refusing to wipe a database not named *_e2e"
    admin = create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        if not conn.scalar(text("SELECT 1 FROM pg_database WHERE datname = :n"), {"n": url.database}):
            conn.execute(text(f'CREATE DATABASE "{url.database}"'))
    admin.dispose()
    engine = create_engine(url)
    with engine.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public"))
    engine.dispose()

    env = {
        **os.environ,
        "PM_DATABASE_URL": DB_URL,
        "PM_SECRET_KEY": "e2e-secret-key-e2e-secret-key-e2e",
        "PM_ENVIRONMENT": "test",
        "PM_SERVE_FRONTEND": "false",
    }
    run(sys.executable, "-m", "alembic", "upgrade", "head", cwd=BACKEND, env=env)
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--host", BIND, "--port", str(PORT)],
        cwd=BACKEND,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    base = f"http://127.0.0.1:{PORT}"
    for _ in range(100):
        try:
            if httpx.get(f"{base}/api/ready").status_code == 200:
                break
        except httpx.HTTPError:
            pass
        time.sleep(0.2)
    else:
        proc.kill()
        raise AssertionError("server did not start")
    yield base
    proc.terminate()
    proc.wait(10)


@pytest.fixture(scope="module")
def machine():
    """A fresh Ubuntu container with the agent installed (not enrolled). Returns `sh(script)`."""
    tag = f"pm-agent-test:{UBUNTU}"
    run(
        "docker",
        "build",
        "-q",
        "-f",
        str(AGENT / "tests" / "Dockerfile"),
        "--build-arg",
        f"UBUNTU={UBUNTU}",
        "-t",
        tag,
        str(AGENT),
    )
    name = f"pm-e2e-{uuid.uuid4().hex[:8]}"
    run(
        "docker",
        "run",
        "-d",
        "--init",  # reaps orphans like a real init, so killed processes don't linger as zombies
        "--name",
        name,
        "--hostname",
        "web-01",
        "--add-host",
        "host.docker.internal:host-gateway",
        tag,
        "sleep",
        "infinity",
    )

    def sh(script: str, check: bool = True) -> subprocess.CompletedProcess:
        return run("docker", "exec", name, "sh", "-c", script, check=check)

    try:
        # Installed from the .deb package, as on real machines (dependencies are in the image).
        sh("sh /src/packaging/build-deb.sh /tmp/deb && dpkg -i /tmp/deb/pm-agent_*_all.deb")
        sh("printf '[agent]\\npoll_seconds = 10\\nallow_insecure_http = true\\n' > /etc/pm-agent/agent.conf")
        yield sh
    finally:
        run("docker", "rm", "-f", name, check=False)


class Browser:
    """Plays the admin's browser: the same crypto as the frontend, over the real API."""

    def __init__(self, server: str):
        self.api = httpx.Client(base_url=server, timeout=30)
        self.signing_key = ec.generate_private_key(ec.SECP256R1())
        self.fingerprint = fingerprint(spki(self.signing_key))

    def register(self, email: str = "admin@example.com") -> None:
        reg = self.api.post(
            "/api/auth/register",
            json={
                "email": email,
                "kdf_salt": b64(os.urandom(16)),
                "kdf_iterations": 600_000,
                "auth_key": b64(os.urandom(32)),
                "protected_vault_key": f"v1.{b64(os.urandom(12))}.{b64(os.urandom(48))}",
            },
        )
        assert reg.status_code == 201, reg.text
        self.api.headers["Authorization"] = f"Bearer {reg.json()['token']}"
        resp = self.api.put(
            "/api/signing-key",
            json={
                "public_key": spki(self.signing_key),
                "protected_private_key": f"v1.{b64(os.urandom(12))}.{b64(os.urandom(64))}",
            },
        )
        assert resp.status_code == 201, resp.text

    def enrollment_token(self, name: str = "web-01") -> str:
        return self.api.post("/api/hosts/enrollment-tokens", json={"name": name}).json()["token"]

    def trust(self, host: dict) -> None:
        message = f"pm:host-trust:v1\n{host['id']}\n{host['agent_public_key']}".encode()
        resp = self.api.post(f"/api/hosts/{host['id']}/trust", json={"signature": sign_raw(self.signing_key, message)})
        assert resp.status_code == 200, resp.text


@pytest.fixture
def browser(server):
    return Browser(server)
