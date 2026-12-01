"""The agent loop with desired-state documents: verify, apply, reject, retry, report."""

import pytest
from conftest import doc_user, make_doc, sign
from test_cli_service import enroll

from pm_agent import keys
from pm_agent.config import Config
from pm_agent.service import Agent
from pm_agent.storage import Store


def NO_DRIFT(*_args, **_kwargs):  # noqa: N802 (used like a constant)
    return {"users": {}, "groups": {}}


class FakeApplier:
    """Records what would be applied; results are scripted per call."""

    calls: list = []
    script: list = []

    def __init__(self, config, managed, open_hash, *, managed_groups=None):
        self.managed = managed
        self.group_results = []

    def apply(self, doc, on_progress=lambda: None):
        FakeApplier.calls.append(doc)
        for u in doc.users:
            self.managed.setdefault(u.name, {"uid": 1000 + len(self.managed)})
        on_progress()
        if FakeApplier.script:
            return FakeApplier.script.pop(0)
        return [{"name": u.name, "status": "applied"} for u in doc.users]


@pytest.fixture
def agent(server, insecure_config, tmp_path):
    FakeApplier.calls, FakeApplier.script = [], []
    state_dir = str(tmp_path / "state")
    assert enroll(server, insecure_config, state_dir) == 0
    store = Store(state_dir)
    clock = {"wall": 1_000_000.0}
    a = Agent(
        Config(allow_insecure_http=True, report_every_seconds=300),
        store,
        store.load_identity(),
        collect=lambda **_: {"users": [{"name": "alice", "uid": 1000}, {"name": "dave", "uid": 1001}]},
        os_release=lambda: ("Ubuntu", "24.04"),
        wall_clock=lambda: clock["wall"],
        applier_factory=FakeApplier,
        drift_check=NO_DRIFT,
    )
    a.clock_state = clock
    return a


def publish(server, agent, generation, users, *, key=None, host_id=None):
    text = make_doc(host_id or agent.identity.host_id, generation, users)
    server.respond(
        "GET",
        "/api/agent/state",
        200,
        {"generation": generation, "document": text, "signature": sign(key or server.admin_key, text)},
    )


def last_report(server):
    return server.calls("POST", "/api/agent/report")[-1][3]


def test_verified_document_is_applied_and_reported(server, agent):
    publish(server, agent, 1, [doc_user("alice")])
    agent.run_once()
    assert [d.generation for d in FakeApplier.calls] == [1]
    report = last_report(server)
    assert report["applied_generation"] == 1
    assert report["results"] == {"generation": 1, "users": [{"name": "alice", "status": "applied"}], "groups": []}
    # Users the agent manages are flagged; others (dave) are not.
    assert {u["name"]: u["managed"] for u in report["inventory"]["users"]} == {"alice": True, "dave": False}

    # The agent says which generation it has, and the same document isn't applied twice.
    agent.run_once()
    assert server.calls("GET", "/api/agent/state")[-1][2]["If-None-Match"] == '"1"'
    assert len(FakeApplier.calls) == 1
    # Even if a proxy drops If-None-Match and the same document comes back, it's not a "replay".
    assert "error" not in last_report(server)["results"]


def test_document_signed_by_another_key_is_rejected_and_reported_once(server, agent):
    publish(server, agent, 1, [doc_user("alice")], key=keys.generate_agent_key())
    agent.run_once()
    agent.run_once()
    assert FakeApplier.calls == []
    report = last_report(server)
    assert report["applied_generation"] == 0
    assert "pinned admin key" in report["results"]["error"]
    assert len(server.calls("POST", "/api/agent/report")) == 1


def test_document_for_another_machine_is_rejected(server, agent):
    publish(server, agent, 1, [doc_user("alice")], host_id="00000000-0000-4000-8000-000000000000")
    agent.run_once()
    assert FakeApplier.calls == []
    assert "different machine" in last_report(server)["results"]["error"]


def test_replayed_older_generation_is_rejected(server, agent):
    """A compromised server re-sending an old document (e.g. to undo a lock) is refused."""
    publish(server, agent, 1, [doc_user("alice", locked=False)])
    agent.run_once()
    publish(server, agent, 2, [doc_user("alice", locked=True)])
    agent.run_once()
    publish(server, agent, 1, [doc_user("alice", locked=False)])
    agent.run_once()
    assert [d.generation for d in FakeApplier.calls] == [1, 2]
    report = last_report(server)
    assert report["applied_generation"] == 2 and "replay" in report["results"]["error"]


def test_failures_are_retried_later_from_the_saved_document(server, agent):
    FakeApplier.script = [
        [{"name": "alice", "status": "failed", "error": "useradd: boom"}],
        [{"name": "alice", "status": "applied"}],
    ]
    publish(server, agent, 1, [doc_user("alice")])
    agent.run_once()
    assert last_report(server)["results"]["users"][0]["status"] == "failed"

    server.respond("GET", "/api/agent/state", 304)
    agent.run_once()  # not due yet
    assert len(FakeApplier.calls) == 1

    agent.clock_state["wall"] += 301
    agent.run_once()
    assert len(FakeApplier.calls) == 2 and FakeApplier.calls[1].generation == 1
    assert last_report(server)["results"]["users"] == [{"name": "alice", "status": "applied"}]


def test_state_survives_restart(server, agent, insecure_config):
    publish(server, agent, 1, [doc_user("alice")])
    agent.run_once()
    restarted = Agent(
        Config(allow_insecure_http=True),
        agent.store,
        agent.store.load_identity(),
        collect=lambda **_: {"users": []},
        os_release=lambda: ("Ubuntu", "24.04"),
        applier_factory=FakeApplier,
        drift_check=NO_DRIFT,
    )
    restarted.run_once()
    assert len(FakeApplier.calls) == 1
    state = agent.store.load_state()
    assert state["managed"] == {"alice": {"uid": 1000}} and state["applied_generation"] == 1
    assert "error" not in state["results"]


def test_drift_and_protected_users_are_reported(server, agent):
    """FR-15: drift is worked out from what was applied and sent with every report."""
    seen = []

    def check(managed, managed_groups, *, allowed_groups):
        seen.append((dict(managed), tuple(allowed_groups)))
        return {"users": {"alice": [{"field": "shell", "expected": "/bin/bash", "actual": "/bin/sh"}]}, "groups": {}}

    agent.drift_check = check
    agent.config = Config(allow_insecure_http=True, never_touch=("ops",))
    publish(server, agent, 1, [doc_user("alice")])
    agent.run_once()
    report = last_report(server)
    assert report["inventory"]["drift"]["users"]["alice"][0]["actual"] == "/bin/sh"
    assert report["inventory"]["limits"]["protected"] == ["ops"]
    assert seen[-1][0] == {"alice": {"uid": 1000}} and "sudo" in seen[-1][1]
