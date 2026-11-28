"""End-to-end, milestone 1: the real server and the real agent inside an Ubuntu container.

Covers FR-1 (enroll + fingerprint confirmation), FR-2/FR-15 (real-state report), FR-3 (removal)
and FR-18 (audit log). Plays the browser's part with the same crypto the frontend uses.

Needs Docker and the development Postgres (docker compose up -d). Run from the backend venv:

    PM_E2E=1 PM_E2E_UBUNTU=24.04 python -m pytest ../agent/e2e -v

It creates and wipes its own database (vault_e2e); no other database is touched.
"""

import base64
import os
import re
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

pytestmark = pytest.mark.skipif(os.environ.get("PM_E2E") != "1", reason="set PM_E2E=1 to run end-to-end tests")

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


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def spki(key) -> str:
    return b64(
        key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    )


def fingerprint(spki_b64: str) -> str:
    import hashlib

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
        sh("cd /src && ./install.sh")
        sh("printf '[agent]\\npoll_seconds = 10\\nallow_insecure_http = true\\n' > /etc/pm-agent/agent.conf")
        # Local users the agent should report: an admin with sudo and a key, and a locked user.
        sh(
            "useradd -m -s /bin/bash -c 'Alice Doe' -G sudo alice && echo 'alice:Correct-horse-42' | chpasswd"
            " && useradd -m -s /bin/sh bob && echo 'bob:Battery-staple-42' | chpasswd && usermod -L bob"
            " && chage -E 2030-01-31 bob"
            " && install -d -o alice -g alice -m 700 /home/alice/.ssh"
            " && echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice@laptop'"
            "    > /home/alice/.ssh/authorized_keys && chown alice:alice /home/alice/.ssh/authorized_keys"
        )
        yield sh
    finally:
        run("docker", "rm", "-f", name, check=False)


def test_m1_enroll_confirm_report_remove(server, machine):
    api = httpx.Client(base_url=server, timeout=30)

    # --- The admin, in the browser ---------------------------------------------------------
    reg = api.post(
        "/api/auth/register",
        json={
            "email": "admin@example.com",
            "kdf_salt": b64(os.urandom(16)),
            "kdf_iterations": 600_000,
            "auth_key": b64(os.urandom(32)),
            "protected_vault_key": f"v1.{b64(os.urandom(12))}.{b64(os.urandom(48))}",
        },
    )
    assert reg.status_code == 201, reg.text
    api.headers["Authorization"] = f"Bearer {reg.json()['token']}"
    signing_key = ec.generate_private_key(ec.SECP256R1())
    admin_fp = fingerprint(spki(signing_key))
    resp = api.put(
        "/api/signing-key",
        json={
            "public_key": spki(signing_key),
            "protected_private_key": f"v1.{b64(os.urandom(12))}.{b64(os.urandom(64))}",
        },
    )
    assert resp.status_code == 201, resp.text
    token = api.post("/api/hosts/enrollment-tokens", json={"name": "web-01"}).json()

    # --- On the machine --------------------------------------------------------------------
    # A wrong admin fingerprint is refused without saving anything or using up the token.
    wrong = machine(
        f"pm-agent enroll --server {SERVER_FROM_CONTAINER} --token {token['token']} --admin-key SHA256:{'A' * 43}",
        check=False,
    )
    assert wrong.returncode == 1 and "different admin key" in wrong.stderr
    assert machine("test -e /var/lib/pm-agent/identity.json", check=False).returncode == 1
    assert api.get("/api/hosts").json() == []

    out = machine(
        f"echo {token['token']} | pm-agent enroll --server {SERVER_FROM_CONTAINER} --token - --admin-key {admin_fp}"
    ).stdout
    printed = re.search(r"Agent key fingerprint: (SHA256:\S+)", out).group(1)
    perms = machine("stat -c '%a %U' /var/lib/pm-agent /var/lib/pm-agent/identity.json /var/lib/pm-agent/agent_key.pem")
    assert perms.stdout.split("\n")[:3] == ["700 root", "600 root", "600 root"]

    # One polling cycle (the systemd service runs the same command).
    run_result = machine("timeout 12 pm-agent run", check=False)
    assert run_result.returncode == 124, run_result.stderr  # still running when stopped
    assert "Reported" in run_result.stderr

    # --- Back in the browser ---------------------------------------------------------------
    [host] = api.get("/api/hosts").json()
    assert host["name"] == "web-01" and host["hostname"] == "web-01"
    assert host["os_name"] == "Ubuntu" and host["os_version"] == UBUNTU
    assert host["online"] is True and host["trusted_at"] is None
    # What the machine printed is what the browser computes from the key the server holds.
    assert fingerprint(host["agent_public_key"]) == printed

    message = f"pm:host-trust:v1\n{host['id']}\n{host['agent_public_key']}".encode()
    trusted = api.post(f"/api/hosts/{host['id']}/trust", json={"signature": sign_raw(signing_key, message)})
    assert trusted.status_code == 200, trusted.text

    users = {u["name"]: u for u in api.get(f"/api/hosts/{host['id']}").json()["report"]["inventory"]["users"]}
    alice, bob = users["alice"], users["bob"]
    assert "sudo" in alice["groups"] and alice["gecos"] == "Alice Doe"
    assert alice["password_set"] and not alice["locked"] and alice["ssh_key_count"] == 1
    assert bob["locked"] and bob["account_expires"] == "2030-01-31" and "sudo" not in bob["groups"]
    assert "root" not in users

    status = machine("pm-agent status").stdout
    assert printed in status and admin_fp in status

    # --- Removal ---------------------------------------------------------------------------
    assert api.delete(f"/api/hosts/{host['id']}").status_code == 204
    gone = machine("timeout 12 pm-agent run", check=False)
    assert gone.returncode == 78, (gone.returncode, gone.stderr)  # systemd won't restart-loop on 78
    assert "removed" in gone.stderr
    assert machine("id alice").returncode == 0  # users stay on the machine

    actions = [e["action"] for e in api.get("/api/audit").json()]
    assert actions == [
        "host.removed",
        "host.trusted",
        "host.enrolled",
        "enrollment_token.created",
        "signing_key.created",
    ]
