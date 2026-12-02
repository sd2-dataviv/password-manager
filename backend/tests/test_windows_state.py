"""Windows machines, milestone W2: publishing Windows documents, and their audit trail."""

import json
import uuid

import pytest

from app.desired_state import state_message

from .test_host_state import Publisher, actions, document, sealed, user
from .test_hosts import WINDOWS_INVENTORY, Admin, Agent, sign_like_browser, windows_report


def win_user(name="Priya", **overrides) -> dict:
    return {
        "name": name,
        "full_name": "Priya Shah",
        "description": "",
        "adopted": False,
        "disabled": False,
        "admin": False,
        "groups": ["Remote Desktop Users"],
        "expires": None,
        "password_never_expires": False,
        "password": {"id": str(uuid.uuid4()), "sealed": sealed(), "force_change": True},
        "reapply": None,
        **overrides,
    }


def win_document(host_id: str, generation: int, users=(), deleted=(), groups=(), **overrides) -> str:
    doc = {
        "v": 1,
        "os": "windows",
        "host_id": host_id,
        "generation": generation,
        "issued_at": "2026-12-02T12:00:00Z",
        "users": list(users),
        "deleted": list(deleted),
        "groups": list(groups),
        **overrides,
    }
    return json.dumps(doc, separators=(",", ":"))


class WindowsPublisher(Publisher):
    def put_windows(self, generation: int, users=(), deleted=(), groups=(), **overrides):
        doc = win_document(self.host_id, generation, users, deleted, groups, **overrides)
        return self.put(generation, doc=doc)


@pytest.fixture
def desk(client, make_account):
    """Admin, trusted Windows machine, its agent and a publisher."""
    admin = Admin(client, make_account("admin@example.com"))
    admin.register_signing_key()
    agent = Agent(client, admin)
    resp = agent.enroll(
        admin.enrollment_token("desk-01")["token"], hostname="DESK-01", os_name="Windows 11 Pro", platform="windows"
    )
    assert resp.status_code == 201, resp.text
    host = client.get(f"/api/hosts/{agent.host_id}", headers=admin.headers).json()
    assert admin.trust(host).status_code == 200
    return admin, agent, WindowsPublisher(client, admin, agent.host_id)


def test_w2_windows_document_is_published_and_served(client, desk):
    admin, agent, pub = desk
    resp = pub.put_windows(1, [win_user()])
    assert resp.status_code == 201, resp.text
    served = client.get("/api/agent/state", headers=agent.headers)
    assert served.status_code == 200
    assert json.loads(served.json()["document"])["os"] == "windows"
    assert client.get(f"/api/hosts/{agent.host_id}", headers=admin.headers).json()["desired_generation"] == 1


def test_w2_documents_must_match_the_platform(client, desk):
    admin, agent, pub = desk
    resp = pub.put(1, doc=document(agent.host_id, 1, [user()]))
    assert resp.status_code == 422
    assert "Ubuntu machine" in resp.json()["detail"]

    linux = Agent(client, admin)
    assert linux.enroll(admin.enrollment_token("web-01")["token"]).status_code == 201
    assert admin.trust(client.get(f"/api/hosts/{linux.host_id}", headers=admin.headers).json()).status_code == 200
    resp = Publisher(client, admin, linux.host_id).put(1, doc=win_document(linux.host_id, 1, [win_user()]))
    assert resp.status_code == 422
    assert "Windows machine" in resp.json()["detail"]


@pytest.mark.parametrize(
    "users, groups, deleted, overrides",
    [
        ([win_user("bad/name")], [], [], {}),
        ([win_user("trailing ")], [], [], {}),
        ([win_user("Administrator")], [], [], {}),
        ([win_user(groups=["Administrators"])], [], [], {}),
        ([win_user(groups=["users"])], [], [], {}),
        ([win_user(groups=["Remote Desktop Users", "remote desktop users"])], [], [], {}),
        ([win_user(), win_user("PRIYA")], [], [], {}),
        ([win_user()], [], [{"name": "priya", "remove_profile": False, "sign_out": False, "since": 1}], {}),
        ([win_user("devs")], [{"name": "Devs", "reapply": None}], [], {}),
        ([], [{"name": "has space", "reapply": None}], [], {}),
        ([win_user(full_name="a\nb")], [], [], {}),
        ([win_user(expires="2027-02-30")], [], [], {}),
        ([win_user(expires=0)], [], [], {}),
        ([win_user(disabled="no")], [], [], {}),
        ([win_user(password_never_expires=True)], [], [], {}),  # with force_change
        ([{k: v for k, v in win_user().items() if k != "reapply"}], [], [], {}),
        ([win_user(shell="/bin/bash")], [], [], {}),
        ([], [], [], {"v": 2}),
        ([], [], [], {"extra": True}),
    ],
)
def test_w2_windows_documents_are_validated(client, desk, users, groups, deleted, overrides):
    _, _, pub = desk
    assert pub.put_windows(1, users, deleted, groups, **overrides).status_code == 422


def test_w2_signature_is_still_required(client, desk, make_account):
    _, agent, pub = desk
    from cryptography.hazmat.primitives.asymmetric import ec

    doc = win_document(agent.host_id, 1, [win_user()])
    other = ec.generate_private_key(ec.SECP256R1())
    resp = client.put(
        f"/api/hosts/{agent.host_id}/state",
        json={"generation": 1, "document": doc, "signature": sign_like_browser(other, state_message(doc))},
        headers=pub.admin.headers,
    )
    assert resp.status_code == 400


def test_w2_changes_are_audited_in_windows_terms(client, desk):
    admin, agent, pub = desk
    pw = {"id": str(uuid.uuid4()), "sealed": sealed(), "force_change": False}
    assert (
        pub.put_windows(
            1, [win_user(password=pw), win_user("kiosk", password=None)], groups=[{"name": "devs", "reapply": None}]
        ).status_code
        == 201
    )
    changed = win_user(
        password={"id": str(uuid.uuid4()), "sealed": sealed(), "force_change": True},
        admin=True,
        disabled=True,
        groups=["devs"],
        expires="2027-06-30",
        description="Contractor",
    )
    gone = {"name": "kiosk", "remove_profile": True, "sign_out": True, "since": 2}
    assert pub.put_windows(2, [changed], [gone]).status_code == 201

    events = client.get("/api/audit", headers=admin.headers).json()
    by_action = {(e["action"], e["target"]): e for e in events if e["details"].get("generation")}
    created = by_action[("user.created", "Priya")]["details"]
    assert created["groups"] == ["Remote Desktop Users"] and created["password_set"] is True
    assert ("group.created", "devs") in by_action and ("group.deleted", "devs") in by_action
    updated = by_action[("user.updated", "Priya")]["details"]["changes"]
    assert updated == [
        "description: (none) → Contractor",
        "disabled",
        "password changed, must change at next sign-in",
        "made an administrator",
        "added to devs",
        "removed from Remote Desktop Users",
        "account expires: never → 2027-06-30",
    ]
    deleted = by_action[("user.deleted", "kiosk")]["details"]
    assert deleted == {"generation": 2, "remove_profile": True, "sign_out": True}
    assert "sealed" not in json.dumps(events)


def test_w2_results_are_stored_for_windows(client, desk):
    admin, agent, pub = desk
    assert pub.put_windows(1, [win_user()]).status_code == 201
    body = {
        "agent_version": "0.6.0",
        "os_name": "Windows 11 Pro",
        "os_version": "24H2 (build 26100.2033)",
        "applied_generation": 1,
        "inventory": {
            **WINDOWS_INVENTORY,
            "users": [{**WINDOWS_INVENTORY["users"][1], "name": "Priya", "managed": True}],
        },
        "results": {
            "generation": 1,
            "users": [{"name": "Priya", "status": "failed", "error": "the password doesn't meet the password policy"}],
            "groups": [],
        },
    }
    assert agent.client.post("/api/agent/report", json=body, headers=agent.headers).status_code == 204
    host = client.get(f"/api/hosts/{agent.host_id}", headers=admin.headers).json()
    assert host["applied_generation"] == 1
    assert ("changes.applied", None, "failure") in actions(client, admin.headers)
    assert windows_report(agent).status_code == 204  # older inventory shape still accepted


def test_w3_windows_drift_is_stored_audited_and_summarised(client, desk):
    admin, agent, pub = desk
    assert pub.put_windows(1, [win_user()]).status_code == 201
    priya = {**WINDOWS_INVENTORY["users"][1], "name": "Priya", "managed": True}
    drift = {"users": {"Priya": [{"field": "admin", "expected": False, "actual": True}]}, "groups": {}}
    body = {
        "agent_version": "0.7.0",
        "os_name": "Windows 11 Pro",
        "os_version": "24H2 (build 26100.2033)",
        "applied_generation": 1,
        "inventory": {**WINDOWS_INVENTORY, "users": [priya], "drift": drift},
        "results": {"generation": 1, "users": [{"name": "Priya", "status": "applied"}], "groups": []},
    }
    assert agent.client.post("/api/agent/report", json=body, headers=agent.headers).status_code == 204
    host = client.get(f"/api/hosts/{agent.host_id}", headers=admin.headers).json()
    assert host["sync"] == "drift"
    assert host["report"]["inventory"]["drift"] == drift
    assert ("drift.detected", "Priya", "drift") in actions(client, admin.headers)

    bad = {**body, "inventory": {**body["inventory"], "drift": {"users": {"Priya": [{"field": "shell"}]}}}}
    assert agent.client.post("/api/agent/report", json=bad, headers=agent.headers).status_code == 422


def test_w3_names_with_inner_spaces_can_be_adopted(client, desk):
    _, _, pub = desk
    assert pub.put_windows(1, [win_user("Priya Shah", adopted=True, password=None)]).status_code == 201
