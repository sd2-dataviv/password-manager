import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pm_agent import keys  # noqa: E402
from pm_agent.document import state_message  # noqa: E402

if sys.platform != "linux":  # pragma: no cover
    pytest.exit("pm-agent tests run on Linux (see agent/tests/Dockerfile)", returncode=0)


class FakeServer:
    """Stands in for the password manager's agent API and records every request."""

    def __init__(self):
        self.admin_key = keys.generate_agent_key()  # any P-256 key will do as the "admin" key
        self.admin_public_key = keys.public_key_b64(self.admin_key)
        self.requests: list[tuple[str, str, dict, dict | None]] = []
        self.responses: dict[tuple[str, str], tuple[int, dict | None, dict]] = {}
        self.respond("POST", "/api/agent/enroll", 201, self.enroll_body())
        self.respond("GET", "/api/agent/state", 204)
        self.respond("POST", "/api/agent/report", 204)

    def enroll_body(self, **overrides):
        return {
            "host_id": "8f0c2a5e-0000-4000-8000-000000000001",
            "name": "web-01",
            "agent_token": "pma_secret-token",
            "admin_public_key": self.admin_public_key,
            "poll_seconds": 30,
            **overrides,
        }

    def respond(self, method, path, status, body=None, headers=None):
        self.responses[(method, path)] = (status, body, headers or {})

    def calls(self, method, path):
        return [r for r in self.requests if r[0] == method and r[1] == path]


@pytest.fixture
def server():
    fake = FakeServer()

    class Handler(BaseHTTPRequestHandler):
        def _handle(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length)) if length else None
            fake.requests.append((self.command, self.path, dict(self.headers), body))
            status, payload, headers = fake.responses.get((self.command, self.path), (404, {"detail": "nope"}, {}))
            data = json.dumps(payload).encode() if payload is not None else b""
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            if data:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = _handle  # noqa: N815

        def log_message(self, *args):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    fake.url = f"http://127.0.0.1:{httpd.server_port}"
    yield fake
    httpd.shutdown()


def sign(admin_key, text: str) -> str:
    """Sign like the browser: raw r||s."""
    import base64

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    r, s = decode_dss_signature(admin_key.sign(state_message(text), ec.ECDSA(hashes.SHA256())))
    return base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode()


def make_doc(host_id: str, generation: int, users=(), deleted=(), groups=(), *, version: int = 2) -> str:
    doc = {
        "v": version,
        "host_id": host_id,
        "generation": generation,
        "issued_at": "2026-11-28T12:00:00Z",
        "users": list(users),
        "deleted": list(deleted),
    }
    if version >= 2:
        doc["groups"] = [g if isinstance(g, dict) else {"name": g, "gid": None} for g in groups]
    if version >= 3:  # milestone 4: adoption and re-apply, off unless a test sets them
        doc["users"] = [{"adopted": False, "reapply": None, **u} for u in doc["users"]]
        doc["groups"] = [{"reapply": None, **g} for g in doc["groups"]]
    return json.dumps(doc, separators=(",", ":"))


def doc_user(name: str, **overrides) -> dict:
    return {
        "name": name,
        "gecos": f"{name.title()} Test",
        "shell": "/bin/bash",
        "create_home": True,
        "locked": False,
        "password": None,
        "sudo": False,
        "groups": [],
        "ssh_keys": [],
        "expires": None,
        "max_days": None,
        "warn_days": None,
        **overrides,
    }


def doc_user_v1(name: str, **overrides) -> dict:
    v2_only = {"sudo", "groups", "ssh_keys", "expires", "max_days", "warn_days"}
    return {k: v for k, v in doc_user(name, **overrides).items() if k not in v2_only}


@pytest.fixture
def insecure_config(tmp_path):
    path = tmp_path / "agent.conf"
    path.write_text("[agent]\nallow_insecure_http = true\n")
    os.chmod(path, 0o644)
    return str(path)
