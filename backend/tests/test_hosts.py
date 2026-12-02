"""Linux machine management, milestone 1: signing key, enrollment, trust, reports, removal, audit.

Test names carry the requirement IDs they cover (docs/linux-user-management.md).
"""

import base64

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.config import Settings, get_settings
from app.db import engine
from app.fleet_crypto import fingerprint, trust_message
from app.main import app

from .conftest import envelope


def spki_b64(key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey) -> str:
    der = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(der).decode()


def sign_like_browser(key: ec.EllipticCurvePrivateKey, message: bytes) -> str:
    """Web Crypto returns raw r||s, not DER."""
    r, s = decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA256())))
    return base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode()


class Admin:
    """An account acting like the browser: owns the signing key, adds and trusts machines."""

    def __init__(self, client, account):
        self.client = client
        self.account = account
        self.headers = account.headers
        self.signing_key = ec.generate_private_key(ec.SECP256R1())

    def register_signing_key(self):
        resp = self.client.put(
            "/api/signing-key",
            json={"public_key": spki_b64(self.signing_key), "protected_private_key": envelope()},
            headers=self.headers,
        )
        assert resp.status_code == 201, resp.text
        return resp.json()

    def enrollment_token(self, name: str = "web-01") -> dict:
        resp = self.client.post("/api/hosts/enrollment-tokens", json={"name": name}, headers=self.headers)
        assert resp.status_code == 201, resp.text
        return resp.json()

    def trust(self, host: dict, signing_key: ec.EllipticCurvePrivateKey | None = None):
        sig = sign_like_browser(signing_key or self.signing_key, trust_message(host["id"], host["agent_public_key"]))
        return self.client.post(f"/api/hosts/{host['id']}/trust", json={"signature": sig}, headers=self.headers)


class Agent:
    def __init__(self, client, admin: Admin):
        self.client = client
        self.admin_fp = fingerprint(spki_b64(admin.signing_key))
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.public_key = spki_b64(self.key)
        self.token: str | None = None
        self.host_id: str | None = None

    def enroll(self, token: str, admin_fp: str | None = None, **overrides):
        body = {
            "token": token,
            "public_key": self.public_key,
            "admin_key_fingerprint": admin_fp or self.admin_fp,
            "hostname": "web-01.internal",
            "os_name": "Ubuntu",
            "os_version": "24.04",
            "agent_version": "0.1.0",
            **overrides,
        }
        resp = self.client.post("/api/agent/enroll", json=body)
        if resp.status_code == 201:
            data = resp.json()
            self.token, self.host_id = data["agent_token"], data["host_id"]
        return resp

    @property
    def headers(self):
        return {"Authorization": f"Bearer {self.token}"}

    def report(self, users: list[dict] | None = None):
        body = {
            "agent_version": "0.1.0",
            "os_name": "Ubuntu",
            "os_version": "24.04",
            "applied_generation": 0,
            "inventory": {"users": users if users is not None else [ALICE]},
        }
        return self.client.post("/api/agent/report", json=body, headers=self.headers)


ALICE = {
    "name": "alice",
    "uid": 1000,
    "gecos": "Alice Doe,,,",
    "home": "/home/alice",
    "shell": "/bin/bash",
    "groups": ["alice", "sudo", "docker"],
    "locked": False,
    "password_set": True,
    "account_expires": None,
    "password_max_days": 99999,
    "ssh_key_count": 2,
    "managed": False,
}


@pytest.fixture
def admin(client, make_account):
    a = Admin(client, make_account("admin@example.com"))
    a.register_signing_key()
    return a


@pytest.fixture
def enrolled(client, admin):
    """An admin plus an enrolled (not yet trusted) machine."""
    agent = Agent(client, admin)
    assert agent.enroll(admin.enrollment_token()["token"]).status_code == 201
    return admin, agent


def audit_actions(client, headers, **params) -> list[str]:
    resp = client.get("/api/audit", params=params, headers=headers)
    assert resp.status_code == 200
    return [e["action"] for e in resp.json()]


# --- Signing key ---------------------------------------------------------------------------


def test_signing_key_is_created_once(client, make_account):
    admin = Admin(client, make_account())
    assert client.get("/api/signing-key", headers=admin.headers).status_code == 404

    created = admin.register_signing_key()
    assert created["fingerprint"] == fingerprint(spki_b64(admin.signing_key))
    assert client.get("/api/signing-key", headers=admin.headers).json() == created

    # Agents pin the key, so it must not be replaceable through the API.
    again = client.put(
        "/api/signing-key",
        json={"public_key": spki_b64(ec.generate_private_key(ec.SECP256R1())), "protected_private_key": envelope()},
        headers=admin.headers,
    )
    assert again.status_code == 409
    assert client.get("/api/signing-key", headers=admin.headers).json() == created


@pytest.mark.parametrize(
    "public_key",
    [
        spki_b64(rsa.generate_private_key(public_exponent=65537, key_size=2048)),
        spki_b64(ec.generate_private_key(ec.SECP384R1())),
        base64.b64encode(b"x" * 91).decode(),
    ],
    ids=["rsa", "p384", "garbage"],
)
def test_signing_key_must_be_p256(client, make_account, public_key):
    acct = make_account()
    resp = client.put(
        "/api/signing-key", json={"public_key": public_key, "protected_private_key": envelope()}, headers=acct.headers
    )
    assert resp.status_code == 422


# --- Enrollment (FR-1) ---------------------------------------------------------------------


def test_fr1_enrollment_requires_signing_key(client, make_account):
    acct = make_account()
    resp = client.post("/api/hosts/enrollment-tokens", json={"name": "web-01"}, headers=acct.headers)
    assert resp.status_code == 409


def test_fr1_enroll_creates_untrusted_machine(client, admin):
    token = admin.enrollment_token("web-01")
    assert token["token"].startswith("pme_")
    assert token["used_at"] is None

    agent = Agent(client, admin)
    resp = agent.enroll(token["token"])
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["agent_token"].startswith("pma_")
    assert body["name"] == "web-01"
    # The agent checks this against the fingerprint in its enrollment command.
    assert body["admin_public_key"] == spki_b64(admin.signing_key)

    status = client.get(f"/api/hosts/enrollment-tokens/{token['id']}", headers=admin.headers).json()
    assert status["used_at"] is not None and status["host_id"] == body["host_id"]

    [host] = client.get("/api/hosts", headers=admin.headers).json()
    assert host["id"] == body["host_id"]
    assert host["hostname"] == "web-01.internal"
    assert host["agent_key_fingerprint"] == fingerprint(agent.public_key)
    assert host["trusted_at"] is None
    assert host["online"] is True
    assert host["user_count"] is None


def test_fr1_enrollment_token_is_single_use(client, admin):
    token = admin.enrollment_token()["token"]
    assert Agent(client, admin).enroll(token).status_code == 201
    assert Agent(client, admin).enroll(token).status_code == 401
    assert len(client.get("/api/hosts", headers=admin.headers).json()) == 1


def test_fr1_enrollment_token_expires(client, admin):
    token = admin.enrollment_token()
    with engine.begin() as conn:
        conn.execute(
            text("UPDATE enrollment_tokens SET expires_at = now() - interval '1 second' WHERE id = :id"),
            {"id": token["id"]},
        )
    assert Agent(client, admin).enroll(token["token"]).status_code == 401


def test_fr1_enroll_with_wrong_admin_key_keeps_the_token(client, admin):
    token = admin.enrollment_token()["token"]
    other = fingerprint(spki_b64(ec.generate_private_key(ec.SECP256R1())))
    resp = Agent(client, admin).enroll(token, admin_fp=other)
    assert resp.status_code == 409
    assert "different admin key" in resp.json()["detail"]
    assert client.get("/api/hosts", headers=admin.headers).json() == []
    assert Agent(client, admin).enroll(token).status_code == 201


def test_fr1_enroll_rejects_bad_input(client, admin):
    token = admin.enrollment_token()["token"]
    assert Agent(client, admin).enroll("pme_not-a-real-token").status_code == 401
    rsa_key = spki_b64(rsa.generate_private_key(public_exponent=65537, key_size=2048))
    assert Agent(client, admin).enroll(token, public_key=rsa_key).status_code == 422
    assert Agent(client, admin).enroll(token, hostname="web 01; rm -rf /").status_code == 422
    # None of those consumed the token.
    assert Agent(client, admin).enroll(token).status_code == 201


# --- Trust (fingerprint confirmation) ------------------------------------------------------


def test_trust_requires_admin_signature_over_agent_key(client, enrolled):
    admin, _ = enrolled
    [host] = client.get("/api/hosts", headers=admin.headers).json()

    assert admin.trust(host, signing_key=ec.generate_private_key(ec.SECP256R1())).status_code == 400
    swapped = {**host, "agent_public_key": spki_b64(ec.generate_private_key(ec.SECP256R1()))}
    assert admin.trust(swapped).status_code == 400

    resp = admin.trust(host)
    assert resp.status_code == 200, resp.text
    assert resp.json()["trusted_at"] is not None
    assert resp.json()["trust_signature"]
    assert admin.trust(host).status_code == 409


# --- Agent check-ins and reports (FR-2, FR-15 inventory) ------------------------------------


def test_fr2_agent_reports_real_state(client, enrolled):
    admin, agent = enrolled
    assert client.get("/api/agent/state", headers=agent.headers).status_code == 204
    assert agent.report().status_code == 204

    detail = client.get(f"/api/hosts/{agent.host_id}", headers=admin.headers).json()
    assert detail["user_count"] == 1
    assert detail["report"]["inventory"]["users"] == [{**ALICE, "password_warn_days": None, "ssh_keys": None}]

    bob = {**ALICE, "name": "bob", "uid": 1001, "locked": True, "account_expires": "2027-01-31"}
    assert agent.report([ALICE, bob]).status_code == 204
    # A second machine that hasn't reported yet: the list counts each machine's users separately.
    assert Agent(client, admin).enroll(admin.enrollment_token("db-01")["token"]).status_code == 201
    listed = {h["name"]: h["user_count"] for h in client.get("/api/hosts", headers=admin.headers).json()}
    assert listed == {"db-01": None, "web-01": 2}
    detail = client.get(f"/api/hosts/{agent.host_id}", headers=admin.headers).json()
    assert [u["name"] for u in detail["report"]["inventory"]["users"]] == ["alice", "bob"]
    assert detail["report"]["inventory"]["users"][1]["account_expires"] == "2027-01-31"


def test_fr2_machine_goes_offline_without_check_ins(client, enrolled):
    admin, agent = enrolled
    with engine.begin() as conn:
        conn.execute(
            text("UPDATE hosts SET last_seen_at = now() - interval '10 minutes' WHERE id = :id"), {"id": agent.host_id}
        )
    assert client.get("/api/hosts", headers=admin.headers).json()[0]["online"] is False
    client.get("/api/agent/state", headers=agent.headers)
    assert client.get("/api/hosts", headers=admin.headers).json()[0]["online"] is True


@pytest.mark.parametrize(
    "user",
    [
        {**ALICE, "name": "al;ice"},
        {**ALICE, "gecos": "Alice\nDoe"},
        {**ALICE, "uid": -1},
    ],
    ids=["name", "gecos-newline", "uid"],
)
def test_report_is_validated(client, enrolled, user):
    _, agent = enrolled
    assert agent.report([user]).status_code == 422


def test_agent_endpoints_require_agent_token(client, enrolled):
    admin, _ = enrolled
    assert client.get("/api/agent/state").status_code == 401
    assert client.get("/api/agent/state", headers={"Authorization": "Bearer pma_wrong"}).status_code == 401
    # An admin session token is not an agent token.
    assert client.get("/api/agent/state", headers=admin.headers).status_code == 401


def test_agent_token_cannot_use_admin_api(client, enrolled):
    _, agent = enrolled
    assert client.get("/api/hosts", headers=agent.headers).status_code == 401
    assert client.get("/api/vault/items", headers=agent.headers).status_code == 401


# --- Removal (FR-3) ------------------------------------------------------------------------


def test_fr3_removed_machine_loses_access(client, enrolled):
    admin, agent = enrolled
    agent.report()
    assert client.delete(f"/api/hosts/{agent.host_id}", headers=admin.headers).status_code == 204
    assert client.get("/api/hosts", headers=admin.headers).json() == []
    assert client.get("/api/agent/state", headers=agent.headers).status_code == 401
    assert client.delete(f"/api/hosts/{agent.host_id}", headers=admin.headers).status_code == 404


# --- Isolation between accounts ------------------------------------------------------------


def test_machines_are_private_to_their_account(client, enrolled, make_account):
    _, agent = enrolled
    other = Admin(client, make_account("mallory@example.com"))
    other.register_signing_key()
    assert client.get("/api/hosts", headers=other.headers).json() == []
    assert client.get(f"/api/hosts/{agent.host_id}", headers=other.headers).status_code == 404
    assert client.delete(f"/api/hosts/{agent.host_id}", headers=other.headers).status_code == 404
    host = {"id": agent.host_id, "agent_public_key": agent.public_key}
    assert other.trust(host).status_code == 404
    assert client.get("/api/audit", headers=other.headers).json()[0]["action"] == "signing_key.created"
    assert len(client.get("/api/audit", headers=other.headers).json()) == 1


# --- Audit log (FR-18) ---------------------------------------------------------------------


def test_fr18_audit_log_records_lifecycle(client, enrolled):
    admin, agent = enrolled
    [host] = client.get("/api/hosts", headers=admin.headers).json()
    admin.trust(host)
    client.delete(f"/api/hosts/{agent.host_id}", headers=admin.headers)

    events = client.get("/api/audit", headers=admin.headers).json()
    assert [e["action"] for e in events] == [
        "host.removed",
        "host.trusted",
        "host.enrolled",
        "enrollment_token.created",
        "signing_key.created",
    ]
    removed, trusted, enrolled_event = events[:3]
    assert removed["host_name"] == "web-01" and removed["host_id"] == agent.host_id
    assert enrolled_event["actor"] == "agent"
    assert enrolled_event["details"]["agent_key_fingerprint"] == fingerprint(agent.public_key)
    assert trusted["actor"] == "admin"
    assert all(e["request_id"] for e in events)

    # Entries outlive the machine and can be filtered by it.
    assert audit_actions(client, admin.headers, host_id=agent.host_id) == [
        "host.removed",
        "host.trusted",
        "host.enrolled",
    ]
    # Paging
    page = client.get("/api/audit", params={"limit": 2}, headers=admin.headers).json()
    rest = client.get("/api/audit", params={"before": page[-1]["id"]}, headers=admin.headers).json()
    assert [e["id"] for e in page + rest] == [e["id"] for e in events]


@pytest.mark.parametrize("statement", ["UPDATE audit_events SET action = 'x'", "DELETE FROM audit_events"])
def test_fr18_audit_log_is_append_only(client, admin, statement):
    with pytest.raises(DBAPIError, match="append-only"), engine.begin() as conn:
        conn.execute(text(statement))
    assert audit_actions(client, admin.headers) == ["signing_key.created"]


# --- Sign-in mode (decision Q1) ------------------------------------------------------------


# --- Rate limits ---------------------------------------------------------------------------


def test_agent_requests_are_rate_limited_per_machine(client, enrolled):
    _, agent = enrolled
    settings = Settings(rate_limit_enabled=True, agent_requests_per_minute=3)
    app.dependency_overrides[get_settings] = lambda: settings
    try:
        codes = [client.get("/api/agent/state", headers=agent.headers).status_code for _ in range(4)]
    finally:
        app.dependency_overrides.pop(get_settings, None)
    assert codes == [204, 204, 204, 429]


def test_enrollment_is_rate_limited_per_ip(client, admin):
    settings = Settings(rate_limit_enabled=True, enrollments_per_hour=2)
    app.dependency_overrides[get_settings] = lambda: settings
    try:
        codes = [Agent(client, admin).enroll("pme_guess-" + str(i)).status_code for i in range(3)]
    finally:
        app.dependency_overrides.pop(get_settings, None)
    assert codes == [401, 401, 429]


# --- Windows machines (milestone W1: reported, shown read-only) ----------------------------

WINDOWS_INVENTORY = {
    "os": "windows",
    "edition": "Professional",
    "remote_desktop": True,
    "users": [
        {
            "name": "Administrator",
            "sid": "S-1-5-21-1-2-3-500",
            "rid": 500,
            "disabled": True,
            "admin": True,
            "groups": ["Administrators"],
            "builtin": True,
        },
        {
            "name": "Priya Shah",
            "sid": "S-1-5-21-1-2-3-1001",
            "rid": 1001,
            "full_name": "Priya Shah",
            "admin": False,
            "groups": ["Remote Desktop Users", "Users"],
            "expires": "2027-03-01",
            "password_last_set": "2026-11-30T09:00:00+00:00",
            "microsoft_account": False,
        },
    ],
    "groups": [
        {"name": "Administrators", "sid": "S-1-5-32-544", "builtin": True, "members": ["Administrator"]},
        {"name": "Users", "sid": "S-1-5-32-545", "builtin": True, "members": ["Priya Shah"], "local_name": "Benutzer"},
    ],
    "policy": {"min_length": 8, "max_age_days": None, "min_age_days": 0, "history": 0},
    "limits": {"groups": ["Remote Desktop Users"], "protected": []},
}


def windows_report(agent, inventory=None):
    body = {
        "agent_version": "0.5.0",
        "os_name": "Windows 11 Pro",
        "os_version": "24H2 (build 26100.2033)",
        "applied_generation": 0,
        "inventory": inventory if inventory is not None else WINDOWS_INVENTORY,
    }
    return agent.client.post("/api/agent/report", json=body, headers=agent.headers)


@pytest.fixture
def windows(client, admin):
    agent = Agent(client, admin)
    resp = agent.enroll(
        admin.enrollment_token("desk-01")["token"], hostname="DESK-01", os_name="Windows 11 Pro", platform="windows"
    )
    assert resp.status_code == 201, resp.text
    return admin, agent


def test_w1_windows_machine_enrolls_and_reports(client, windows):
    admin, agent = windows
    assert windows_report(agent).status_code == 204

    [listed] = client.get("/api/hosts", headers=admin.headers).json()
    assert listed["platform"] == "windows" and listed["user_count"] == 2
    assert listed["sync"] == "synced"
    detail = client.get(f"/api/hosts/{agent.host_id}", headers=admin.headers).json()
    inv = detail["report"]["inventory"]
    assert inv["os"] == "windows" and inv["policy"]["min_length"] == 8
    assert [u["name"] for u in inv["users"]] == ["Administrator", "Priya Shah"]
    assert inv["users"][1]["expires"] == "2027-03-01"
    assert inv["groups"][1]["local_name"] == "Benutzer"
    events = client.get("/api/audit", params={"action": "host.enrolled"}, headers=admin.headers).json()
    assert events[0]["details"]["platform"] == "windows"


def test_w1_older_agents_are_ubuntu(client, enrolled):
    admin, agent = enrolled
    assert client.get(f"/api/hosts/{agent.host_id}", headers=admin.headers).json()["platform"] == "linux"


def test_w1_unknown_platform_is_rejected(client, admin):
    resp = Agent(client, admin).enroll(admin.enrollment_token()["token"], platform="macos")
    assert resp.status_code == 422


def test_w1_report_must_match_the_platform(client, enrolled, windows):
    _, linux_agent = enrolled
    _, windows_agent = windows
    assert windows_report(linux_agent).status_code == 422
    assert windows_agent.report().status_code == 422


@pytest.mark.parametrize(
    "change",
    [
        {"users": [{**WINDOWS_INVENTORY["users"][0], "name": "bad\nname"}]},
        {"users": [{**WINDOWS_INVENTORY["users"][0], "sid": "not-a-sid"}]},
        {"policy": {"min_length": -1}},
        {"os": "beos"},
    ],
    ids=["name-newline", "sid", "policy", "os"],
)
def test_w1_windows_report_is_validated(client, windows, change):
    _, agent = windows
    assert windows_report(agent, {**WINDOWS_INVENTORY, **change}).status_code == 422


def test_w1_windows_machines_cannot_be_changed_yet(client, windows):
    admin, agent = windows
    host = client.get(f"/api/hosts/{agent.host_id}", headers=admin.headers).json()
    assert admin.trust(host).status_code == 200
    body = {"generation": 1, "document": "{}", "signature": "A" * 86 + "=="}
    resp = client.put(f"/api/hosts/{agent.host_id}/state", json=body, headers=admin.headers)
    assert resp.status_code == 409
    assert "Windows" in resp.json()["detail"]
