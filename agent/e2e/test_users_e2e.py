"""End-to-end, milestone 2: managing users through signed documents, checked with real SSH logins.

Covers FR-4 (create), FR-5/FR-6 (password set, must change at next login), FR-12 (lock blocks
passwords and SSH keys; unlock), FR-13 (delete, keep home, end sessions), FR-17 (rotation) and
FR-18 (audit). See conftest.py for how to run it.
"""

import base64
import json
import shlex
import sys
import uuid

import pytest
from conftest import AGENT, SERVER_FROM_CONTAINER, sign_raw
from cryptography.hazmat.primitives import serialization

sys.path.insert(0, str(AGENT))
from pm_agent import seal  # noqa: E402  (the browser's sealing is checked against this by vectors)

# SHA-512-crypt of "Correct-horse-battery-42" made by the browser code (frontend/src/lib/sha512crypt.ts),
# so a real login below proves PAM accepts the browser's hashes.
BROWSER_HASH = (
    "$6$rounds=50000$2KgXgZeXJ4a8tTj.$"
    "LTK7hXyOJng9dXYJDgP/G3TTpETQfcoV7al3ypPqxyPQZB7KjfEB854LZrIsqp71PrWSkqHcDuKk9HfSoP18N1"
)
SSH_OPTS = "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5"


V2_DEFAULTS = {"sudo": False, "groups": [], "ssh_keys": [], "expires": None, "max_days": None, "warn_days": None}
V3_DEFAULTS = {"adopted": False, "reapply": None}


class Publisher:
    """The browser's side: builds, seals, signs and publishes each generation.

    Version 1 documents are what milestone 2 browsers published; version 2 adds access (milestone 3).
    """

    def __init__(self, browser, host: dict, machine, *, version: int = 1):
        self.browser, self.host, self.machine, self.version = browser, host, machine, version
        self.agent_key = serialization.load_der_public_key(base64.b64decode(host["agent_public_key"]))
        self.generation = 0
        self.users: dict[str, dict] = {}
        self.deleted: list[dict] = []
        self.groups: dict[str, dict] = {}

    def password(self, name: str, password: str, *, force_change: bool, pw_hash: str | None = None) -> dict:
        if pw_hash is None:  # the container's glibc stands in for the browser here
            script = "import crypt, sys; print(crypt.crypt(sys.argv[1], crypt.mksalt(crypt.METHOD_SHA512)))"
            pw_hash = self.machine(f"python3 -W ignore -c {shlex.quote(script)} {shlex.quote(password)}").stdout.strip()
        pid = str(uuid.uuid4())
        sealed = seal.seal_hash(pw_hash, self.agent_key, self.host["id"], name, pid)
        return {"id": pid, "sealed_hash": sealed, "force_change": force_change}

    def put(self, name: str, **fields) -> None:
        base = self.users.get(name) or {"name": name, "gecos": "", "shell": "/bin/bash", "create_home": True}
        defaults = {
            "locked": False,
            "password": None,
            **(V2_DEFAULTS if self.version >= 2 else {}),
            **(V3_DEFAULTS if self.version >= 3 else {}),
        }
        self.users[name] = {**defaults, **base, **fields}

    def delete(self, name: str, *, remove_home: bool, kill_sessions: bool) -> None:
        del self.users[name]
        self.deleted.append(
            {"name": name, "remove_home": remove_home, "kill_sessions": kill_sessions, "since": self.generation + 1}
        )

    def publish(self) -> None:
        self.generation += 1
        body = {
            "v": self.version,
            "host_id": self.host["id"],
            "generation": self.generation,
            "issued_at": "2026-11-28T12:00:00Z",
            "users": list(self.users.values()),
            "deleted": self.deleted,
        }
        if self.version >= 2:
            body["groups"] = list(self.groups.values())
        doc = json.dumps(body)
        signature = sign_raw(self.browser.signing_key, b"pm:state:v1\n" + doc.encode())
        resp = self.browser.api.put(
            f"/api/hosts/{self.host['id']}/state",
            json={"generation": self.generation, "document": doc, "signature": signature},
        )
        assert resp.status_code == 201, resp.text

    def apply(self) -> dict:
        """Publish, let the agent run one cycle, and return the machine's report."""
        self.publish()
        report = self.check()
        assert report["applied_generation"] == self.generation, report
        return report

    def check(self) -> dict:
        """Let the agent run one cycle without publishing anything; return its report."""
        result = self.machine("timeout 6 pm-agent run", check=False)
        assert result.returncode == 124, result.stderr
        return self.browser.api.get(f"/api/hosts/{self.host['id']}").json()["report"]


def ssh_password(machine, user: str, password: str):
    return machine(
        f"sshpass -p {shlex.quote(password)} ssh {SSH_OPTS} -o PreferredAuthentications=password "
        f"-o PubkeyAuthentication=no {user}@127.0.0.1 whoami",
        check=False,
    )


def ssh_key(machine, user: str, key: str = "/root/test_key", command: str = "whoami"):
    return machine(
        f"ssh {SSH_OPTS} -o BatchMode=yes -o PasswordAuthentication=no -i {key} {user}@127.0.0.1 "
        + shlex.quote(command),
        check=False,
    )


def enroll(browser, machine, *, version: int = 1) -> Publisher:
    """Register, enroll the container, confirm its key, and return a publisher for it."""
    browser.register()
    machine(
        f"echo {browser.enrollment_token()} | pm-agent enroll --server {SERVER_FROM_CONTAINER} --token - "
        f"--admin-key {browser.fingerprint}"
    )
    assert machine("timeout 6 pm-agent run", check=False).returncode == 124
    [host] = browser.api.get("/api/hosts").json()
    browser.trust(host)
    return Publisher(browser, host, machine, version=version)


@pytest.fixture(scope="module")
def sshd(machine):
    machine(
        "mkdir -p /run/sshd && ssh-keygen -A"
        " && printf 'PasswordAuthentication yes\\nKbdInteractiveAuthentication no\\nUsePAM yes\\n'"
        "    > /etc/ssh/sshd_config.d/00-e2e.conf"
        # Containers have no audit login uid to set; real machines keep this "required".
        " && sed -i 's/^session\\s\\+required\\s\\+pam_loginuid.so/session optional pam_loginuid.so/' /etc/pam.d/sshd"
        " && /usr/sbin/sshd"
        " && ssh-keygen -q -t ed25519 -N '' -f /root/test_key"
    )
    return machine


def test_m2_users_end_to_end(browser, machine, sshd):
    pub = enroll(browser, machine)  # version 1 documents, as milestone 2 browsers sent them

    # --- FR-4/5/6: create two users -------------------------------------------------------
    pub.put("alice", gecos="Alice Doe", password=pub.password("alice", "", force_change=False, pw_hash=BROWSER_HASH))
    pub.put(
        "carol",
        create_home=False,
        password=pub.password("carol", "Carol-first-pass-1", force_change=True),
    )
    report = pub.apply()
    assert report["results"]["error"] is None
    assert {r["name"]: r["status"] for r in report["results"]["users"]} == {"alice": "applied", "carol": "applied"}
    users = {u["name"]: u for u in report["inventory"]["users"]}
    assert users["alice"]["managed"] and users["carol"]["managed"]
    assert users["alice"]["gecos"] == "Alice Doe" and users["alice"]["password_set"]

    assert ssh_password(sshd, "alice", "Correct-horse-battery-42").stdout.strip() == "alice"
    assert ssh_password(sshd, "alice", "Correct-horse-battery-43").returncode != 0
    forced = ssh_password(sshd, "carol", "Carol-first-pass-1")
    assert forced.returncode != 0 and "change" in (forced.stdout + forced.stderr).lower()  # must change first
    assert machine("test -d /home/carol", check=False).returncode == 1

    # An SSH key for alice, added on the machine.
    machine(
        "install -d -o alice -g alice -m 700 /home/alice/.ssh"
        " && install -o alice -g alice -m 600 /root/test_key.pub /home/alice/.ssh/authorized_keys"
    )
    assert ssh_key(sshd, "alice").stdout.strip() == "alice"

    # --- FR-12: locking stops passwords AND keys ------------------------------------------
    pub.put("alice", locked=True)
    pub.apply()
    assert ssh_password(sshd, "alice", "Correct-horse-battery-42").returncode != 0
    assert ssh_key(sshd, "alice").returncode != 0

    # --- FR-17 + unlock: a new password; the old one stops working ------------------------
    pub.put("alice", locked=False, password=pub.password("alice", "Rotated-password-77", force_change=False))
    pub.apply()
    assert ssh_password(sshd, "alice", "Correct-horse-battery-42").returncode != 0
    assert ssh_password(sshd, "alice", "Rotated-password-77").stdout.strip() == "alice"
    assert ssh_key(sshd, "alice").stdout.strip() == "alice"

    # --- FR-13: delete while logged in, ending the session but keeping the home ----------
    machine("nohup setpriv --reuid=alice --regid=alice --init-groups sleep 300 >/dev/null 2>&1 &")
    assert machine("pgrep -u alice sleep", check=False).returncode == 0
    pub.delete("alice", remove_home=False, kill_sessions=True)
    report = pub.apply()
    assert {r["name"]: r["status"] for r in report["results"]["users"]} == {"alice": "applied"}
    assert machine("id alice", check=False).returncode != 0
    assert machine("test -d /home/alice", check=False).returncode == 0  # decision Q4
    assert machine("pgrep -f '^sleep 300'", check=False).returncode == 1  # their session was ended
    assert "alice" not in {u["name"] for u in report["inventory"]["users"]}

    status = machine("pm-agent status").stdout
    assert "Applied generation:    4" in status and "carol" in status

    # --- FR-18: who asked for what, and what the machine did ------------------------------
    events = browser.api.get("/api/audit").json()
    trail = [(e["action"], e["target"], e["outcome"]) for e in events if e["action"].startswith(("user.", "changes."))]
    assert ("user.created", "alice", "requested") in trail and ("user.created", "carol", "requested") in trail
    assert ("user.deleted", "alice", "requested") in trail
    assert [e["details"]["changes"] for e in events if e["action"] == "user.updated"] == [
        ["unlocked", "password changed"],
        ["locked"],
    ]
    applied = [e for e in events if e["action"] == "changes.applied"]
    assert len(applied) == 4 and all(e["outcome"] == "success" for e in applied)
    assert "sealed" not in json.dumps(events) and "$6$" not in json.dumps(events)
