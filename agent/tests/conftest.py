import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fake_server import FakeServer, serving, sign  # noqa: E402, F401

if sys.platform != "linux":  # pragma: no cover
    pytest.exit("pm-agent tests run on Linux (see agent/tests/Dockerfile)", returncode=0)


@pytest.fixture
def server():
    with serving(FakeServer()) as fake:
        yield fake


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
