"""Enrollment, admin-key pinning, the polling loop and the HTTP client, against a fake server."""

import os
import threading

import pytest

from pm_agent import cli, keys
from pm_agent.config import Config
from pm_agent.http import ApiClient, ApiError, Unauthorized, normalize_server_url
from pm_agent.service import Agent
from pm_agent.storage import Store


def enroll(server, config_path, state_dir, *extra, admin_key=None):
    return cli.main(
        [
            "--config",
            config_path,
            "--state-dir",
            state_dir,
            "enroll",
            "--server",
            server.url,
            "--token",
            "pme_one-time",
            "--admin-key",
            admin_key or keys.fingerprint(server.admin_public_key),
            *extra,
        ]
    )


# --- Enrollment (FR-1) ---------------------------------------------------------------------


def test_fr1_enroll_pins_admin_key_and_prints_fingerprint(server, insecure_config, tmp_path, capsys):
    state_dir = str(tmp_path / "state")
    assert enroll(server, insecure_config, state_dir) == 0

    [(_, _, _, body)] = server.calls("POST", "/api/agent/enroll")
    assert body["token"] == "pme_one-time"
    assert body["admin_key_fingerprint"] == keys.fingerprint(server.admin_public_key)
    assert body["os_name"] == "Ubuntu"

    store = Store(state_dir)
    identity = store.load_identity()
    assert identity.agent_token == "pma_secret-token"
    assert identity.admin_public_key == server.admin_public_key
    agent_fp = keys.fingerprint(keys.public_key_b64(store.load_key()))
    assert agent_fp == keys.fingerprint(body["public_key"])
    assert agent_fp in capsys.readouterr().out


def test_fr1_enroll_aborts_when_server_admin_key_differs(server, insecure_config, tmp_path, capsys):
    """A compromised server substituting its own admin key is caught by the fingerprint pin."""
    other = keys.fingerprint(keys.public_key_b64(keys.generate_agent_key()))
    state_dir = str(tmp_path / "state")
    assert enroll(server, insecure_config, state_dir, admin_key=other) == 1
    assert "Do NOT trust this server" in capsys.readouterr().err
    assert Store(state_dir).load_identity() is None


def test_fr1_enroll_reports_server_side_pin_mismatch(server, insecure_config, tmp_path, capsys):
    server.respond(
        "POST", "/api/agent/enroll", 409, {"detail": "This enrollment command was made for a different admin key"}
    )
    state_dir = str(tmp_path / "state")
    assert enroll(server, insecure_config, state_dir) == 1
    assert "different admin key" in capsys.readouterr().err
    assert Store(state_dir).load_identity() is None


def test_fr1_enroll_rejects_invalid_admin_key_from_server(server, insecure_config, tmp_path):
    server.respond("POST", "/api/agent/enroll", 201, server.enroll_body(admin_public_key="garbage"))
    assert enroll(server, insecure_config, str(tmp_path / "state")) == 1


def test_enroll_refuses_to_replace_existing_enrollment(server, insecure_config, tmp_path):
    state_dir = str(tmp_path / "state")
    assert enroll(server, insecure_config, state_dir) == 0
    assert enroll(server, insecure_config, state_dir) == cli.EX_CONFIG
    assert enroll(server, insecure_config, state_dir, "--force") == 0


def test_enroll_reports_rejected_token(server, insecure_config, tmp_path, capsys):
    server.respond("POST", "/api/agent/enroll", 401, {"detail": "Enrollment token is invalid, used or expired"})
    assert enroll(server, insecure_config, str(tmp_path / "state")) == 1
    assert "invalid, used or expired" in capsys.readouterr().err


def test_enroll_requires_https_by_default(server, tmp_path):
    assert enroll(server, str(tmp_path / "missing.conf"), str(tmp_path / "state")) == 1
    assert server.calls("POST", "/api/agent/enroll") == []


def test_enroll_token_from_stdin(server, insecure_config, tmp_path, monkeypatch):
    import io

    monkeypatch.setattr("sys.stdin", io.StringIO("pme_from-stdin\n"))
    args = ["--config", insecure_config, "--state-dir", str(tmp_path / "s"), "enroll", "--server", server.url]
    fp = keys.fingerprint(server.admin_public_key)
    assert cli.main([*args, "--token", "-", "--admin-key", fp]) == 0
    assert server.calls("POST", "/api/agent/enroll")[0][3]["token"] == "pme_from-stdin"


# --- Polling loop --------------------------------------------------------------------------


@pytest.fixture
def enrolled_agent(server, insecure_config, tmp_path):
    state_dir = str(tmp_path / "state")
    assert enroll(server, insecure_config, state_dir) == 0
    store = Store(state_dir)
    now = [0.0]
    users = {"users": [{"name": "alice", "uid": 1000}]}
    agent = Agent(
        Config(allow_insecure_http=True, report_every_seconds=300),
        store,
        store.load_identity(),
        collect=lambda **_: users,
        os_release=lambda: ("Ubuntu", "24.04"),
        clock=lambda: now[0],
        drift_check=lambda *_a, **_k: {"users": {}, "groups": {}},
    )
    return agent, now, users


def test_reports_on_change_and_periodically(server, enrolled_agent):
    agent, now, users = enrolled_agent
    agent.run_once()
    agent.run_once()  # unchanged: no second report
    assert len(server.calls("GET", "/api/agent/state")) == 2
    reports = server.calls("POST", "/api/agent/report")
    assert len(reports) == 1
    headers, body = reports[0][2], reports[0][3]
    assert headers["Authorization"] == "Bearer pma_secret-token"
    assert body["inventory"] == users and body["applied_generation"] == 0

    users["users"].append({"name": "bob", "uid": 1001})
    agent.run_once()
    assert len(server.calls("POST", "/api/agent/report")) == 2

    now[0] += 301
    agent.run_once()
    assert len(server.calls("POST", "/api/agent/report")) == 3


def test_fr3_removed_machine_stops_the_agent(server, enrolled_agent):
    agent, _, _ = enrolled_agent
    server.respond("GET", "/api/agent/state", 401, {"detail": "Unknown or removed machine"})
    with pytest.raises(Unauthorized):
        agent.run_forever(threading.Event())


def test_nfr4_server_errors_back_off_and_retry(server, enrolled_agent, monkeypatch):
    agent, _, _ = enrolled_agent
    server.respond("GET", "/api/agent/state", 503, {"detail": "down"})
    waits = []
    stop = threading.Event()

    def fake_wait(seconds):
        waits.append(seconds)
        if len(waits) == 4:
            stop.set()
        return stop.is_set()

    monkeypatch.setattr(stop, "wait", fake_wait)
    monkeypatch.setattr("pm_agent.service.random.uniform", lambda a, b: 1.0)
    agent.run_forever(stop)
    assert waits == [30, 60, 120, 240]


def test_run_without_enrollment_exits_with_config_error(insecure_config, tmp_path):
    assert cli.main(["--config", insecure_config, "--state-dir", str(tmp_path), "run"]) == cli.EX_CONFIG


# --- HTTP client ---------------------------------------------------------------------------


def test_only_one_agent_runs_at_a_time(server, insecure_config, tmp_path, capsys):
    import fcntl

    state_dir = str(tmp_path / "state")
    assert enroll(server, insecure_config, state_dir) == 0
    with open(os.path.join(state_dir, "run.lock"), "w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)  # an agent already running
        assert cli.main(["--config", insecure_config, "--state-dir", state_dir, "run"]) == 78
    assert "already running" in capsys.readouterr().err


def test_redirects_are_refused_so_the_token_is_not_forwarded(server):
    server.respond("GET", "/api/agent/state", 302, None, {"Location": "http://attacker.invalid/steal"})
    client = ApiClient(server.url, "pma_secret-token", allow_insecure_http=True)
    with pytest.raises(ApiError, match="redirect"):
        client.request("GET", "/api/agent/state")


@pytest.mark.parametrize(
    "url",
    ["ftp://vault.example.com", "https://user:pw@vault.example.com", "https://vault.example.com/?x=1", "vault"],
)
def test_bad_server_urls_are_rejected(url):
    with pytest.raises(ApiError):
        normalize_server_url(url, allow_insecure_http=True)


def test_server_url_is_normalized():
    assert normalize_server_url("https://vault.example.com/") == "https://vault.example.com"
    assert normalize_server_url(" https://example.com/vault/ ") == "https://example.com/vault"
    with pytest.raises(ApiError, match="https"):
        normalize_server_url("http://vault.example.com")
