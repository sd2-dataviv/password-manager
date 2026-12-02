"""The Windows agent (milestone W1): inventory, protecting its files, enrollment and reporting.

These read this machine's accounts but never change them.
"""

import getpass
import json
import os
from datetime import date, datetime

import pytest
from fake_server import sign

from pm_agent import cli, keys, platform
from pm_agent.config import Config
from pm_agent.service import Agent
from pm_agent.storage import Identity
from pm_agent.windows import inventory, security, winapi

ADMINISTRATORS = "S-1-5-32-544"
REMOTE_DESKTOP_USERS = "S-1-5-32-555"


# --- Inventory (W-2, W-3) ------------------------------------------------------------------


@pytest.fixture(scope="module")
def inv():
    return inventory.collect(allowed_groups=("Remote Desktop Users",), protected=("backup",))


def test_inventory_shape_is_json_and_small(inv):
    text = json.dumps(inv)
    assert len(text) < 200_000
    assert inv["os"] == "windows"
    assert isinstance(inv["remote_desktop"], bool)
    assert inv["limits"] == {"groups": ["Remote Desktop Users"], "protected": ["backup"]}
    assert set(inv["policy"]) == {"min_length", "max_age_days", "min_age_days", "history"}


def test_inventory_lists_the_builtin_administrator(inv):
    [admin] = [u for u in inv["users"] if u["rid"] == 500]
    assert admin["sid"].startswith("S-1-5-21-") and admin["sid"].endswith("-500")
    assert admin["builtin"] is True
    assert admin["managed"] is False


def test_inventory_users_are_sorted_and_complete(inv):
    names = [u["name"] for u in inv["users"]]
    assert names == sorted(names, key=str.lower)
    for u in inv["users"]:
        assert u["builtin"] == (u["rid"] < 1000)
        assert u["microsoft_account"] in (True, False, None)
        for key in ("password_last_set", "last_logon"):
            if u[key] is not None:
                datetime.fromisoformat(u[key])
        if u["expires"] is not None:
            date.fromisoformat(u["expires"])


def test_inventory_groups_use_english_names_and_mark_admins(inv):
    by_sid = {g["sid"]: g for g in inv["groups"]}
    admins = by_sid[ADMINISTRATORS]
    assert admins["name"] == "Administrators" and admins["builtin"] is True
    assert by_sid[REMOTE_DESKTOP_USERS]["name"] == "Remote Desktop Users"
    for u in inv["users"]:
        assert u["admin"] == (u["name"] in admins["members"])
        assert ("Administrators" in u["groups"]) == u["admin"]


def test_inventory_current_user_is_listed():
    me = getpass.getuser()
    names = {u["name"].lower() for u in inventory.collect()["users"]}
    if me.lower() not in names:
        pytest.skip("signed in with a domain or Microsoft account that isn't a local user")
    assert me.lower() in names


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        (
            {
                "ProductName": "Windows 10 Pro",
                "CurrentBuildNumber": "26100",
                "UBR": "2033",
                "DisplayVersion": "24H2",
                "EditionID": "Professional",
            },
            ("Windows 11 Pro", "24H2 (build 26100.2033)", "Professional"),
        ),
        (
            {"ProductName": "Windows 10 Home", "CurrentBuildNumber": "19045", "UBR": "5011", "DisplayVersion": "22H2"},
            ("Windows 10 Home", "22H2 (build 19045.5011)", ""),
        ),
        (
            {"ProductName": "Windows 10 Pro", "CurrentBuildNumber": "17763", "ReleaseId": "1809"},
            ("Windows 10 Pro", "1809 (build 17763)", ""),
        ),
        ({}, ("Windows", "(build 0)", "")),
    ],
)
def test_describe_os(values, expected):
    assert inventory.describe_os(values) == expected


def test_os_release_names_this_windows():
    name, version = inventory.os_release()
    assert name.startswith("Windows ")
    assert "build" in version


def test_expiry_date():
    assert inventory.expiry_date(winapi.TIMEQ_FOREVER) is None
    assert inventory.expiry_date(0) is None
    stamp = int(datetime(2027, 3, 1, 0, 0).timestamp())  # local midnight, as Windows stores it
    assert inventory.expiry_date(stamp) == "2027-03-01"


def test_lookup_name_and_sid_round_trip():
    sid = winapi.lookup_name("Administrators")
    assert sid == ADMINISTRATORS
    _domain, name = winapi.lookup_sid(sid)
    assert name  # localized on non-English Windows, hence the English names in the inventory


# --- Protecting the agent's files (W-16) ---------------------------------------------------


def _my_sid() -> str:
    return winapi.lookup_name(f"{os.environ.get('USERDOMAIN', '.')}\\{getpass.getuser()}")


def test_protect_folder_replaces_inherited_permissions(tmp_path):
    folder = tmp_path / "pm-agent"
    folder.mkdir()
    me = _my_sid()
    # The real ACL is SYSTEM and Administrators only; the test adds itself so it can clean up.
    security.protect_folder(str(folder), sddl=f"{security.PRIVATE_FOLDER_SDDL}(A;OICI;FA;;;{me})")
    sddl = security.folder_sddl(str(folder))
    assert sddl.startswith("D:P")  # protected: nothing inherited from above
    assert sddl.count("(A;") == 3
    assert "(A;OICI;FA;;;SY)" in sddl and "(A;OICI;FA;;;BA)" in sddl and me in sddl

    child = folder / "agent_key.dpapi"
    child.write_bytes(b"x")
    child_sddl = security.folder_sddl(str(child))
    assert "(A;ID;FA;;;SY)" in child_sddl and "(A;ID;FA;;;BA)" in child_sddl


def test_dpapi_round_trip_and_tamper():
    secret = b"-----BEGIN PRIVATE KEY-----\nnot really\n-----END PRIVATE KEY-----\n"
    blob = security.dpapi_protect(secret)
    assert secret not in blob
    assert security.dpapi_unprotect(blob) == secret
    with pytest.raises(security.SecurityError):
        security.dpapi_unprotect(blob[:-8] + bytes(8))


def test_store_keeps_the_agent_key_encrypted(tmp_path):
    store = platform.make_store(str(tmp_path / "state"))
    key = keys.generate_agent_key()
    store.save_enrollment(_identity("http://127.0.0.1:1", keys.public_key_b64(key)), key)
    raw = (tmp_path / "state" / "agent_key.dpapi").read_bytes()
    assert b"PRIVATE KEY" not in raw
    assert not (tmp_path / "state" / "agent_key.pem").exists()
    assert keys.public_key_b64(store.load_key()) == keys.public_key_b64(key)


def test_lock_is_exclusive(tmp_path):
    path = tmp_path / "run.lock"
    with open(path, "w") as first, open(path, "w") as second:
        assert platform.lock_exclusive(first)
        assert not platform.lock_exclusive(second)


# --- Enrollment and reporting (W-1, W-2) ---------------------------------------------------


def _identity(url: str, admin_public_key: str) -> Identity:
    return Identity(
        server_url=url,
        host_id="8f0c2a5e-0000-4000-8000-000000000001",
        name="desk-01",
        agent_token="pma_secret-token",
        admin_public_key=admin_public_key,
        admin_key_fingerprint=keys.fingerprint(admin_public_key),
        enrolled_at="2026-12-02T10:00:00+00:00",
        poll_seconds=30,
    )


@pytest.fixture
def elevated(monkeypatch):
    """Pretend to be an administrator, and leave the test folder's permissions alone."""
    monkeypatch.setattr(platform, "is_privileged", lambda: True)
    monkeypatch.setattr(platform, "prepare", lambda config_path, state_dir: None)


def _enroll(server, config_path, state_dir):
    fingerprint = keys.fingerprint(server.admin_public_key)
    return cli.main(
        ["--config", config_path, "--state-dir", state_dir, "enroll", "--server", server.url]
        + ["--token", "pme_one-time", "--admin-key", fingerprint]
    )


def test_enroll_says_it_is_windows(server, insecure_config, tmp_path, elevated, capsys):
    state_dir = str(tmp_path / "state")
    assert _enroll(server, insecure_config, state_dir) == 0

    [(_, _, _, body)] = server.calls("POST", "/api/agent/enroll")
    assert body["platform"] == "windows"
    assert body["os_name"].startswith("Windows ")
    out = capsys.readouterr().out
    assert "Start-Service pm-agent" in out
    store = platform.make_store(state_dir)
    assert store.load_identity().name == "web-01"
    assert keys.fingerprint(keys.public_key_b64(store.load_key())) in out


def test_commands_need_an_administrator_shell(monkeypatch, insecure_config, tmp_path, capsys):
    monkeypatch.setattr(platform, "is_privileged", lambda: False)
    assert cli.main(["--config", insecure_config, "--state-dir", str(tmp_path), "status"]) == 1
    assert "administrator PowerShell" in capsys.readouterr().err


def test_run_without_enrollment_stops_the_service_cleanly(insecure_config, tmp_path, elevated, capsys):
    # WinSW restarts the agent after a non-zero exit; "not enrolled" must not loop.
    assert cli.main(["--config", insecure_config, "--state-dir", str(tmp_path / "state"), "run"]) == 0
    assert "not enrolled" in capsys.readouterr().err


def test_windows_config_errors_stop_the_service(tmp_path, elevated, capsys):
    conf = tmp_path / "agent.conf"
    conf.write_text("[safety]\nallowed_groups = Administrators\n")
    assert cli.main(["--config", str(conf), "--state-dir", str(tmp_path / "state"), "run"]) == 0
    assert "administrator switch" in capsys.readouterr().err


def _agent(server, tmp_path) -> Agent:
    config = Config(allow_insecure_http=True, never_touch=("backup",))
    store = platform.make_store(str(tmp_path / "state"))
    key = keys.generate_agent_key()
    store.save_enrollment(_identity(server.url, server.admin_public_key), key)
    return Agent(config, store, store.load_identity(), **platform.agent_options(config))


def test_run_once_reports_the_windows_inventory(server, tmp_path):
    agent = _agent(server, tmp_path)
    agent.run_once()

    [(_, _, headers, report)] = server.calls("POST", "/api/agent/report")
    assert headers["Authorization"] == "Bearer pma_secret-token"
    assert report["os_name"].startswith("Windows ")
    assert report["applied_generation"] == 0
    inv = report["inventory"]
    assert inv["os"] == "windows"
    assert inv["limits"] == {"groups": ["Remote Desktop Users"], "protected": ["backup"]}
    assert any(u["rid"] == 500 for u in inv["users"])

    agent.run_once()  # unchanged, and not yet due: no second report
    assert len(server.calls("POST", "/api/agent/report")) == 1


def test_documents_are_refused_and_change_nothing(server, tmp_path):
    """W1 only reports. A correctly signed document is still refused, once, with a clear reason."""
    agent = _agent(server, tmp_path)
    text = json.dumps({"v": 1, "os": "windows", "host_id": agent.identity.host_id, "generation": 1})
    server.respond(
        "GET",
        "/api/agent/state",
        200,
        {"generation": 1, "document": text, "signature": sign(server.admin_key, text)},
    )
    agent.run_once()
    agent.run_once()

    reports = server.calls("POST", "/api/agent/report")
    assert len(reports) == 1  # refused once; the second check-in changes nothing
    results = reports[0][3]["results"]
    assert results["generation"] == 1
    assert "only reports on Windows" in results["error"]
    assert reports[0][3]["applied_generation"] == 0
    assert agent.store.load_document() is None


def test_forged_documents_are_refused_for_their_signature(server, tmp_path):
    agent = _agent(server, tmp_path)
    other = keys.generate_agent_key()
    text = json.dumps({"v": 1, "os": "windows", "host_id": agent.identity.host_id, "generation": 1})
    server.respond("GET", "/api/agent/state", 200, {"generation": 1, "document": text, "signature": sign(other, text)})
    agent.run_once()
    [report] = server.calls("POST", "/api/agent/report")
    assert "only reports on Windows" not in report[3]["results"]["error"]
