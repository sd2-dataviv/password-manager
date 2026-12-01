"""Milestone 2: signed desired-state documents, agent results and their audit trail."""

import base64
import json
import os
import uuid

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from app.desired_state import state_message

from .test_hosts import ALICE, Admin, Agent, sign_like_browser


def sealed() -> str:
    b = lambda n: base64.b64encode(os.urandom(n)).decode()  # noqa: E731
    return f"v1.{b(91)}.{b(12)}.{b(130)}"


def user(name="alice", **overrides) -> dict:
    return {
        "name": name,
        "gecos": "Alice Doe",
        "shell": "/bin/bash",
        "create_home": True,
        "locked": False,
        "password": {"id": str(uuid.uuid4()), "sealed_hash": sealed(), "force_change": True},
        **overrides,
    }


def document(host_id: str, generation: int, users=(), deleted=(), groups=None) -> str:
    """Version 1 unless `groups` is given (then version 2)."""
    doc = {
        "v": 1 if groups is None else 2,
        "host_id": host_id,
        "generation": generation,
        "issued_at": "2026-11-28T12:00:00Z",
        "users": list(users),
        "deleted": list(deleted),
    }
    if groups is not None:
        doc["groups"] = list(groups)
    return json.dumps(doc, separators=(",", ":"))


ED25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice@laptop"
ED25519_FP = "SHA256:" + base64.b64encode(
    __import__("hashlib").sha256(base64.b64decode(ED25519.split()[1])).digest()
).decode().rstrip("=")


def user_v2(name="alice", **overrides) -> dict:
    return user(
        name,
        **{
            "sudo": False,
            "groups": [],
            "ssh_keys": [],
            "expires": None,
            "max_days": None,
            "warn_days": None,
            **overrides,
        },
    )


class Publisher:
    def __init__(self, client, admin: Admin, host_id: str):
        self.client, self.admin, self.host_id = client, admin, host_id

    def put(
        self, generation: int, users=(), deleted=(), *, groups=None, key=None, doc: str | None = None, host_id=None
    ):
        doc = doc if doc is not None else document(host_id or self.host_id, generation, users, deleted, groups)
        sig = sign_like_browser(key or self.admin.signing_key, state_message(doc))
        return self.client.put(
            f"/api/hosts/{self.host_id}/state",
            json={"generation": generation, "document": doc, "signature": sig},
            headers=self.admin.headers,
        )


@pytest.fixture
def trusted(client, make_account):
    """Admin, trusted machine, agent and a publisher for it."""
    admin = Admin(client, make_account("admin@example.com"))
    admin.register_signing_key()
    agent = Agent(client, admin)
    assert agent.enroll(admin.enrollment_token()["token"]).status_code == 201
    host = client.get(f"/api/hosts/{agent.host_id}", headers=admin.headers).json()
    assert admin.trust(host).status_code == 200
    return admin, agent, Publisher(client, admin, agent.host_id)


def actions(client, headers):
    return [(e["action"], e["target"], e["outcome"]) for e in client.get("/api/audit", headers=headers).json()]


# --- Publishing ----------------------------------------------------------------------------


def test_publish_and_fetch_state(client, trusted):
    admin, agent, pub = trusted
    assert client.get(f"/api/hosts/{agent.host_id}/state", headers=admin.headers).status_code == 404
    assert client.get("/api/agent/state", headers=agent.headers).status_code == 204

    resp = pub.put(1, [user()])
    assert resp.status_code == 201, resp.text
    state = client.get(f"/api/hosts/{agent.host_id}/state", headers=admin.headers).json()
    assert state["generation"] == 1
    assert json.loads(state["document"])["users"][0]["name"] == "alice"

    # The agent gets the exact signed bytes, then 304 once it has them.
    served = client.get("/api/agent/state", headers=agent.headers)
    assert served.status_code == 200
    assert served.json() == {"generation": 1, "document": state["document"], "signature": state["signature"]}
    cached = client.get("/api/agent/state", headers={**agent.headers, "If-None-Match": '"1"'})
    assert cached.status_code == 304

    [host] = client.get("/api/hosts", headers=admin.headers).json()
    assert host["desired_generation"] == 1 and host["applied_generation"] == 0


def test_generation_must_be_exactly_next(client, trusted):
    _, _, pub = trusted
    assert pub.put(2, [user()]).status_code == 409
    assert pub.put(1, [user()]).status_code == 201
    assert pub.put(1, [user()]).status_code == 409  # replay of an old generation
    assert pub.put(3, [user()]).status_code == 409
    assert pub.put(2, [user()]).status_code == 201


def test_unsigned_or_foreign_documents_are_rejected(client, trusted):
    """NFR-1: the server only stores what the admin signed."""
    admin, agent, pub = trusted
    assert pub.put(1, [user()], key=ec.generate_private_key(ec.SECP256R1())).status_code == 400
    # Signed, but for another machine.
    assert pub.put(1, [user()], host_id=str(uuid.uuid4())).status_code == 422
    # Signature over different bytes than uploaded.
    doc = document(agent.host_id, 1, [user()])
    sig = sign_like_browser(admin.signing_key, state_message(doc))
    resp = client.put(
        f"/api/hosts/{agent.host_id}/state",
        json={"generation": 1, "document": doc.replace("Alice", "Mallory"), "signature": sig},
        headers=admin.headers,
    )
    assert resp.status_code == 400
    assert client.get("/api/agent/state", headers=agent.headers).status_code == 204


@pytest.mark.parametrize(
    "bad",
    [
        user(name="root"),
        user(name="Alice"),
        user(name="al;ice"),
        user(gecos="Alice:0:0"),
        user(gecos="Alice\nDoe"),
        user(shell="bash"),
        user(shell="/bin/bash; rm -rf /"),
        user(extra_field=True),
        user(password={"id": str(uuid.uuid4()), "sealed_hash": "$6$plain$hash", "force_change": False}),
    ],
    ids=[
        "root",
        "uppercase",
        "metachar",
        "gecos-colon",
        "gecos-newline",
        "relative-shell",
        "shell-inject",
        "extra",
        "unsealed",
    ],
)
def test_document_structure_is_validated(client, trusted, bad):
    _, _, pub = trusted
    assert pub.put(1, [bad]).status_code == 422


def test_duplicate_usernames_are_rejected(client, trusted):
    _, _, pub = trusted
    assert pub.put(1, [user(), user()]).status_code == 422
    deleted = {"name": "alice", "remove_home": False, "kill_sessions": False, "since": 1}
    assert pub.put(1, [user()], [deleted]).status_code == 422


def test_untrusted_machine_cannot_get_state(client, make_account):
    admin = Admin(client, make_account("admin@example.com"))
    admin.register_signing_key()
    agent = Agent(client, admin)
    agent.enroll(admin.enrollment_token()["token"])
    pub = Publisher(client, admin, agent.host_id)
    assert pub.put(1, [user()]).status_code == 409


def test_other_accounts_cannot_publish(client, trusted, make_account):
    _, agent, _ = trusted
    mallory = Admin(client, make_account("mallory@example.com"))
    mallory.register_signing_key()
    assert Publisher(client, mallory, agent.host_id).put(1, [user()]).status_code == 404
    assert client.get(f"/api/hosts/{agent.host_id}/state", headers=mallory.headers).status_code == 404


# --- Audit of changes (FR-18) --------------------------------------------------------------


def test_fr18_changes_are_audited_without_hashes(client, trusted):
    admin, _, pub = trusted
    alice = user()
    bob = user("bob", gecos="Bob", password=None)
    pub.put(1, [alice, bob])
    rotated = {
        **alice,
        "locked": True,
        "password": {"id": str(uuid.uuid4()), "sealed_hash": sealed(), "force_change": False},
    }
    pub.put(2, [rotated], [{"name": "bob", "remove_home": True, "kill_sessions": False, "since": 2}])

    events = client.get("/api/audit", headers=admin.headers).json()
    by_target = [(e["action"], e["target"], e["outcome"]) for e in events[:4]]
    assert by_target == [
        ("user.deleted", "bob", "requested"),
        ("user.updated", "alice", "requested"),
        ("user.created", "bob", "requested"),
        ("user.created", "alice", "requested"),
    ]
    assert events[1]["details"]["changes"] == ["locked", "password changed"]
    assert events[0]["details"]["remove_home"] is True
    assert events[3]["details"]["password_set"] is True and events[3]["details"]["force_change"] is True
    assert "sealed" not in json.dumps(events) and "v1." not in json.dumps([e["details"] for e in events])


def test_dropping_a_password_is_described_not_a_crash(client, trusted):
    admin, _, pub = trusted
    alice = user()
    assert pub.put(1, [alice]).status_code == 201
    assert pub.put(2, [{**alice, "password": None}]).status_code == 201
    event = client.get("/api/audit", headers=admin.headers).json()[0]
    assert event["details"]["changes"] == ["password no longer managed"]


# --- Agent results -------------------------------------------------------------------------


def report_with(agent, results, generation=1):
    body = {
        "agent_version": "0.2.0",
        "os_name": "Ubuntu",
        "os_version": "24.04",
        "applied_generation": generation,
        "inventory": {"users": [{**ALICE, "managed": True}]},
        "results": results,
    }
    return agent.client.post("/api/agent/report", json=body, headers=agent.headers)


def test_results_are_stored_and_audited_once(client, trusted):
    admin, agent, pub = trusted
    pub.put(1, [user(), user("bob", password=None)])
    results = {
        "generation": 1,
        "users": [
            {"name": "alice", "status": "applied"},
            {"name": "bob", "status": "failed", "error": "useradd: user 'bob' already exists"},
        ],
    }
    assert report_with(agent, results).status_code == 204
    assert report_with(agent, results).status_code == 204  # unchanged: no second audit entry

    detail = client.get(f"/api/hosts/{agent.host_id}", headers=admin.headers).json()
    assert detail["applied_generation"] == 1
    assert detail["report"]["results"]["users"][1]["error"].startswith("useradd")
    assert detail["report"]["inventory"]["users"][0]["managed"] is True

    applied = [e for e in client.get("/api/audit", headers=admin.headers).json() if e["action"] == "changes.applied"]
    assert len(applied) == 1
    assert applied[0]["outcome"] == "failure" and applied[0]["actor"] == "agent"
    assert applied[0]["details"]["failed"] == {"bob": "useradd: user 'bob' already exists"}
    assert applied[0]["details"]["applied"] == ["alice"]

    # A retry that succeeds is a new outcome.
    report_with(agent, {"generation": 1, "users": [{"name": "bob", "status": "applied"}]})
    outcomes = [
        e["outcome"] for e in client.get("/api/audit", headers=admin.headers).json() if e["action"] == "changes.applied"
    ]
    assert outcomes == ["success", "failure"]


def test_document_level_failure_is_reported(client, trusted):
    admin, agent, pub = trusted
    pub.put(1, [user()])
    assert report_with(agent, {"generation": 1, "error": "signature check failed", "users": []}, 0).status_code == 204
    [event] = [e for e in client.get("/api/audit", headers=admin.headers).json() if e["action"] == "changes.applied"]
    assert event["outcome"] == "failure" and event["details"]["error"] == "signature check failed"


def test_removing_machine_removes_its_states(client, trusted):
    admin, agent, pub = trusted
    pub.put(1, [user()])
    assert client.delete(f"/api/hosts/{agent.host_id}", headers=admin.headers).status_code == 204
    assert client.get(f"/api/hosts/{agent.host_id}/state", headers=admin.headers).status_code == 404


# --- Version 2: access (milestone 3) -------------------------------------------------------


def test_version_2_documents_with_access_settings(client, trusted):
    admin, _, pub = trusted
    alice = user_v2(sudo=True, groups=["docker", "deploy"], ssh_keys=[ED25519], expires="2027-06-30", max_days=90)
    resp = pub.put(1, [alice], groups=[{"name": "deploy", "gid": None}])
    assert resp.status_code == 201, resp.text
    events = client.get("/api/audit", headers=admin.headers).json()
    created = next(e for e in events if e["action"] == "user.created")
    assert created["details"]["sudo"] is True and created["details"]["groups"] == ["docker", "deploy"]
    assert created["details"]["ssh_keys"] == [f"{ED25519_FP} (alice@laptop)"]
    assert created["details"]["expires"] == "2027-06-30"
    assert ("group.created", "deploy") in [(e["action"], e["target"]) for e in events]


def test_version_2_changes_are_described(client, trusted):
    admin, _, pub = trusted
    alice = user_v2(groups=["users"], ssh_keys=[ED25519], max_days=90)
    pub.put(1, [alice], groups=[{"name": "deploy", "gid": None}])
    changed = {**alice, "sudo": True, "groups": ["adm"], "ssh_keys": [], "expires": "2027-01-31", "max_days": None}
    assert pub.put(2, [changed], groups=[]).status_code == 201
    events = client.get("/api/audit", headers=admin.headers).json()
    updated = next(e for e in events if e["action"] == "user.updated")
    assert updated["details"]["changes"] == [
        "sudo granted",
        "added to adm",
        "removed from users",
        f"SSH key removed: {ED25519_FP} (alice@laptop)",
        "account expires: never → 2027-01-31",
        "password expires after: 90 days → never",
    ]
    assert ("group.deleted", "deploy") in [(e["action"], e["target"]) for e in events]
    assert "AAAAC3Nza" not in json.dumps(events)  # keys are identified by fingerprint


def test_version_1_document_followed_by_version_2(client, trusted):
    _, _, pub = trusted
    assert pub.put(1, [user()]).status_code == 201
    assert pub.put(2, [user_v2()], groups=[]).status_code == 201


@pytest.mark.parametrize(
    "bad",
    [
        {"groups": ["sudo"]},
        {"groups": ["users", "users"]},
        {"groups": ["Users"]},
        {"ssh_keys": [f'command="sh" {ED25519}']},
        {"ssh_keys": ["ssh-dss AAAAB3NzaC1kc3M="]},
        {"ssh_keys": [ED25519, ED25519.replace("alice@laptop", "again")]},
        {"ssh_keys": [ED25519 + "\nssh-ed25519 AAAA"]},
        {"expires": "2027-02-30"},
        {"max_days": 0},
        {"warn_days": -1},
    ],
)
def test_version_2_fields_are_validated(client, trusted, bad):
    _, _, pub = trusted
    assert pub.put(1, [user_v2(**bad)], groups=[]).status_code == 422


def test_version_2_groups_are_validated(client, trusted):
    _, _, pub = trusted
    for groups in ([{"name": "deploy", "gid": None}] * 2, [{"name": "deploy", "gid": 999}], [{"name": "Deploy"}]):
        assert pub.put(1, [], groups=groups).status_code == 422
    # Version 1 documents can't carry version 2 fields.
    doc = document(pub.host_id, 1, [user_v2()])
    assert pub.put(1, doc=doc).status_code == 422


def test_group_results_and_limits_are_stored(client, trusted):
    admin, agent, pub = trusted
    pub.put(1, [user_v2(groups=["deploy"])], groups=[{"name": "deploy", "gid": None}])
    body = {
        "agent_version": "0.3.0",
        "os_name": "Ubuntu",
        "os_version": "24.04",
        "applied_generation": 1,
        "inventory": {
            "users": [{**ALICE, "managed": True}],
            "groups": [{"name": "deploy", "gid": 1001, "members": ["alice"], "managed": True}],
            "limits": {"groups": ["sudo", "users"], "shells": ["/bin/bash"]},
        },
        "results": {
            "generation": 1,
            "users": [{"name": "alice", "status": "applied"}],
            "groups": [{"name": "deploy", "status": "failed", "error": "groupadd: boom"}],
        },
    }
    assert agent.client.post("/api/agent/report", json=body, headers=agent.headers).status_code == 204
    report = client.get(f"/api/hosts/{agent.host_id}", headers=admin.headers).json()["report"]
    assert report["inventory"]["limits"] == {"groups": ["sudo", "users"], "shells": ["/bin/bash"], "protected": []}
    assert report["inventory"]["groups"][0]["members"] == ["alice"]
    assert report["results"]["groups"][0]["error"] == "groupadd: boom"
    [event] = [e for e in client.get("/api/audit", headers=admin.headers).json() if e["action"] == "changes.applied"]
    assert event["outcome"] == "failure" and event["details"]["groups_failed"] == {"deploy": "groupadd: boom"}


# --- Version 3: adoption, drift and re-apply (milestone 4) ---------------------------------


def document_v3(host_id: str, generation: int, users=(), groups=()) -> str:
    users = [{"adopted": False, "reapply": None, **u} for u in users]
    groups = [{"gid": None, "reapply": None, **g} for g in groups]
    return document(host_id, generation, users, (), groups).replace('"v":2', '"v":3', 1)


def report_body(applied: int, inventory: dict, results=None) -> dict:
    return {
        "agent_version": "0.4.0",
        "os_name": "Ubuntu",
        "os_version": "24.04",
        "applied_generation": applied,
        "inventory": inventory,
        "results": results,
    }


def test_version_3_adoption_and_reapply_are_described(client, trusted):
    admin, _, pub = trusted
    alice = user_v2(adopted=True, password=None, ssh_keys=[ED25519])
    resp = pub.put(1, doc=document_v3(pub.host_id, 1, [alice], [{"name": "deploy"}]))
    assert resp.status_code == 201, resp.text
    second = document_v3(pub.host_id, 2, [{**alice, "shell": "/bin/sh", "reapply": 2}], [{"name": "deploy"}])
    assert pub.put(2, doc=second).status_code == 201
    third = document_v3(
        pub.host_id, 3, [{**alice, "shell": "/bin/sh", "reapply": 2}], [{"name": "deploy", "reapply": 3}]
    )
    assert pub.put(3, doc=third).status_code == 201
    events = client.get("/api/audit", headers=admin.headers).json()
    [adopted] = [e for e in events if e["action"] == "user.adopted"]
    assert adopted["target"] == "alice" and adopted["details"]["ssh_keys"] == [f"{ED25519_FP} (alice@laptop)"]
    changes = [e["details"]["changes"] for e in events if e["action"] == "user.updated"]
    assert changes[-1] == ["shell: /bin/bash → /bin/sh", "settings re-applied to the machine"]
    assert [e["target"] for e in events if e["action"] == "group.reapplied"] == ["deploy"]


@pytest.mark.parametrize("bad", [{"adopted": "yes"}, {"reapply": 0}])
def test_version_3_fields_are_validated(client, trusted, bad):
    _, _, pub = trusted
    assert pub.put(1, doc=document_v3(pub.host_id, 1, [user_v2(**bad)])).status_code == 422


def test_version_3_fields_need_version_3(client, trusted):
    _, _, pub = trusted
    assert pub.put(1, [user_v2(adopted=True)], groups=[]).status_code == 422
    assert pub.put(1, [user_v2()], groups=[{"name": "deploy", "gid": None, "reapply": 1}]).status_code == 422


def test_drift_is_stored_audited_and_summarised(client, trusted):
    admin, agent, pub = trusted
    pub.put(1, [user_v2(ssh_keys=[ED25519])], groups=[])
    hosts = client.get("/api/hosts", headers=admin.headers).json()
    assert hosts[0]["sync"] is None  # not reported yet

    def send(inventory, results=None):
        resp = agent.client.post("/api/agent/report", json=report_body(1, inventory, results), headers=agent.headers)
        assert resp.status_code == 204, resp.text
        return client.get("/api/hosts", headers=admin.headers).json()[0]["sync"]

    applied = {"generation": 1, "users": [{"name": "alice", "status": "applied"}]}
    inventory = {"users": [{**ALICE, "managed": True}], "groups": []}
    assert send(inventory, applied) == "synced"

    drift = {
        "users": {
            "alice": [
                {"field": "shell", "expected": "/bin/bash", "actual": "/bin/zsh"},
                {"field": "ssh_keys", "expected": [ED25519], "actual": []},
            ]
        },
        "groups": {"deploy": [{"field": "exists", "expected": True, "actual": False}]},
    }
    assert send({**inventory, "drift": drift}) == "drift"
    assert send({**inventory, "drift": drift}) == "drift"  # reported again: not audited twice
    events = [e for e in client.get("/api/audit", headers=admin.headers).json() if e["action"] == "drift.detected"]
    assert sorted((e["target"], e["details"]["kind"], e["outcome"]) for e in events) == [
        ("alice", "user", "drift"),
        ("deploy", "group", "drift"),
    ]
    [alice] = [e for e in events if e["target"] == "alice"]
    assert alice["details"]["items"][1] == {"field": "ssh_keys", "expected": [ED25519_FP], "actual": []}
    assert "AAAAC3Nza" not in json.dumps(events)  # keys by fingerprint only

    detail = client.get(f"/api/hosts/{agent.host_id}", headers=admin.headers).json()
    assert (
        detail["sync"] == "drift"
        and detail["report"]["inventory"]["drift"]["users"]["alice"][0]["actual"] == "/bin/zsh"
    )

    # A newer document not yet applied: pending. A failure at the applied generation: failed.
    pub.put(2, [user_v2(ssh_keys=[ED25519], shell="/bin/zsh")], groups=[])
    assert client.get("/api/hosts", headers=admin.headers).json()[0]["sync"] == "pending"
    failed = {"generation": 2, "users": [{"name": "alice", "status": "failed", "error": "boom"}]}
    resp = agent.client.post("/api/agent/report", json=report_body(2, inventory, failed), headers=agent.headers)
    assert resp.status_code == 204
    assert client.get("/api/hosts", headers=admin.headers).json()[0]["sync"] == "failed"
    refused = {"generation": 2, "error": "signature check failed", "users": []}
    agent.client.post("/api/agent/report", json=report_body(2, inventory, refused), headers=agent.headers)
    assert client.get("/api/hosts", headers=admin.headers).json()[0]["sync"] == "refused"


def test_reported_keys_and_bad_drift_are_validated(client, trusted):
    _, agent, _ = trusted
    good = {"users": [{**ALICE, "ssh_keys": [ED25519], "password_warn_days": 7}]}
    assert agent.client.post("/api/agent/report", json=report_body(0, good), headers=agent.headers).status_code == 204
    for inventory in (
        {"users": [{**ALICE, "ssh_keys": ["bad\nkey"]}]},
        {"users": [], "drift": {"users": {"alice": [{"field": "password", "expected": 1, "actual": 2}]}}},
        {"users": [], "drift": {"users": {"bad name": []}}},
    ):
        resp = agent.client.post("/api/agent/report", json=report_body(0, inventory), headers=agent.headers)
        assert resp.status_code == 422, inventory
