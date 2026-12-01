# ruff: noqa: F811  (pytest fixtures imported from test_users are redefined as arguments)
"""Milestone 4 with the REAL tools, as root in a throwaway Ubuntu container: drift found after
changes made by hand (FR-15), resolving it by re-applying or accepting (FR-16), and adopting
existing users (FR-14)."""

import json
import os
import subprocess

import pytest
from conftest import doc_user, make_doc
from test_users import HOST, Harness, groups_of, names, passwd, sha512, shadow, ssh_key_lines  # noqa: F401

from pm_agent import document, drift, inventory, sshkeys
from pm_agent.config import Config

if os.geteuid() != 0:  # pragma: no cover
    pytest.skip("needs root (runs in the test container)", allow_module_level=True)

ALLOWED = Config().allowed_groups


def run(*cmd):
    subprocess.run(cmd, check=True, capture_output=True)


def found(h: Harness) -> dict:
    return drift.compute(h.managed, h.managed_groups, allowed_groups=h.config.allowed_groups)


def by_field(items) -> dict:
    return {i["field"]: (i["expected"], i["actual"]) for i in items}


def write_keys(user: str, text: str) -> None:
    home = passwd(user)[5]
    run("install", "-d", "-o", user, "-g", user, "-m", "700", f"{home}/.ssh")
    path = f"{home}/.ssh/authorized_keys"
    with open(path, "w") as f:
        f.write(text)
    run("chown", f"{user}:{user}", path)


def read_keys(user: str) -> str:
    with open(f"{passwd(user)[5]}/.ssh/authorized_keys") as f:
        return f.read()


# --- documents ------------------------------------------------------------------------------


def test_version_3_fields_are_strict():
    user = {**doc_user("alice"), "adopted": True, "reapply": 4}
    doc = document.parse(
        make_doc(HOST, 5, [user], groups=[{"name": "g1", "gid": None, "reapply": 2}], version=3), host_id=HOST
    )
    assert doc.users[0].adopted and doc.users[0].reapply == 4 and doc.groups[0].reapply == 2
    for bad in ({"adopted": 1}, {"reapply": 0}, {"reapply": "4"}):
        with pytest.raises(document.DocumentError):
            document.parse(make_doc(HOST, 5, [{**user, **bad}], version=3), host_id=HOST)
    # Version 2 documents can't carry them, and version 3 needs them.
    with pytest.raises(document.DocumentError, match="unknown"):
        document.parse(make_doc(HOST, 5, [user], version=2), host_id=HOST)
    v3 = json.loads(make_doc(HOST, 5, [doc_user("alice")], version=3))
    del v3["users"][0]["reapply"]
    with pytest.raises(document.DocumentError, match="missing"):
        document.parse(json.dumps(v3), host_id=HOST)


# --- drift (FR-15) ----------------------------------------------------------------------------


def test_no_drift_after_applying(names, ssh_key_lines):
    h, alice, team = Harness(), names(), names()
    pw = h.password("Correct-horse-battery-42")
    user = doc_user(
        alice, password=pw, sudo=True, groups=[team, "users"], ssh_keys=ssh_key_lines[:1], max_days=90, warn_days=10
    )
    h.apply([user], groups=[team])
    assert found(h) == {"users": {}, "groups": {}}
    h.apply([{**user, "locked": True}], groups=[team])
    assert found(h) == {"users": {}, "groups": {}}
    h.apply([{**user, "expires": "2031-01-31"}], groups=[team])
    assert found(h) == {"users": {}, "groups": {}}


def test_changes_made_by_hand_are_drift(names, ssh_key_lines):
    h, alice, team = Harness(), names(), names()
    pw = h.password("Correct-horse-battery-42")
    user = doc_user(alice, password=pw, sudo=True, groups=[team], ssh_keys=ssh_key_lines[:2], max_days=90)
    h.apply([user], groups=[team])
    run("usermod", "--shell", "/bin/sh", "--comment", "Someone Else", alice)
    run("usermod", "--lock", alice)
    run("chage", "--expiredate", "2030-06-30", "--maxdays", "30", "--warndays", "3", alice)
    run("gpasswd", "--delete", alice, "sudo")
    run("gpasswd", "--delete", alice, team)
    run("gpasswd", "--add", alice, "users")
    run("groupadd", f"h{alice}")  # not one the app may manage: never drift
    run("gpasswd", "--add", alice, f"h{alice}")
    text = read_keys(alice).replace(ssh_key_lines[1] + "\n", ssh_key_lines[2] + "\n")
    write_keys(alice, text)

    items = by_field(found(h)["users"][alice])
    assert items["shell"] == ("/bin/bash", "/bin/sh")
    assert items["gecos"] == (user["gecos"], "Someone Else")
    assert items["locked"] == (False, True)
    assert items["expires"] == (None, "2030-06-30")
    assert items["max_days"] == (90, 30)
    assert items["warn_days"] == (None, 3)
    assert items["sudo"] == (True, False)
    assert items["groups"] == ([team], ["users"])
    assert items["ssh_keys"] == (ssh_key_lines[:2], [ssh_key_lines[0], ssh_key_lines[2]])
    run("groupdel", f"h{alice}")


def test_lock_undone_by_hand_is_drift(names):
    h, alice = Harness(), names()
    user = doc_user(alice, password=h.password("Correct-horse-battery-42"), locked=True)
    h.apply([user])
    run("chage", "--expiredate", "-1", alice)  # SSH keys work again, though the password is locked
    assert by_field(found(h)["users"][alice]) == {"locked": (True, False)}


def test_deleted_and_recreated_users_and_groups(names):
    h, alice, bob, team = Harness(), names(), names(), names()
    h.apply([doc_user(alice), doc_user(bob)], groups=[team])
    uid = int(passwd(bob)[2])
    run("userdel", alice)
    run("userdel", bob)
    run("useradd", "--uid", str(uid + 50), bob)
    run("groupdel", team)
    assert found(h) == {
        "users": {
            alice: [{"field": "exists", "expected": True, "actual": False}],
            bob: [{"field": "uid", "expected": uid, "actual": uid + 50}],
        },
        "groups": {team: [{"field": "exists", "expected": True, "actual": False}]},
    }


# --- re-apply and accept (FR-16) ----------------------------------------------------------------


def test_reapply_makes_the_user_match_the_document(names, ssh_key_lines):
    h, alice, team = Harness(), names(), names()
    pw = h.password("Correct-horse-battery-42")
    user = doc_user(alice, password=pw, sudo=True, groups=[team], ssh_keys=ssh_key_lines[:1], max_days=90)
    h.apply([user], groups=[team], version=3)
    before = shadow(alice)[1]
    run("usermod", "--shell", "/bin/sh", alice)
    run("usermod", "--lock", alice)
    run("chage", "--maxdays", "30", "--expiredate", "2030-01-01", alice)
    run("gpasswd", "--delete", alice, "sudo")
    run("gpasswd", "--add", alice, "users")
    run("groupadd", f"h{alice}")
    run("gpasswd", "--add", alice, f"h{alice}")
    write_keys(alice, f"{ssh_key_lines[2]}\n")  # block gone, someone else's key instead

    # A new generation that changes nothing else doesn't touch the drift...
    h.apply([user], groups=[team], version=3)
    assert passwd(alice)[6] == "/bin/sh"
    # ...asking for a re-apply does.
    results = h.apply([{**user, "reapply": h.generation + 1}], groups=[team], version=3)
    assert results[alice]["status"] == "applied"
    assert passwd(alice)[6] == "/bin/bash"
    assert shadow(alice)[1] == before  # unlocked, same password
    assert shadow(alice)[4] == "90" and shadow(alice)[7] == ""
    assert {"sudo", team, f"h{alice}"} <= groups_of(alice) and "users" not in groups_of(alice)
    keys = read_keys(alice)
    assert ssh_key_lines[0] in keys and ssh_key_lines[2] in keys  # the hand-added key stays
    assert found(h) == {"users": {}, "groups": {}}
    # The same request isn't repeated by later generations.
    run("usermod", "--shell", "/bin/sh", alice)
    h.apply([{**user, "reapply": h.generation}], groups=[team], version=3)
    assert passwd(alice)[6] == "/bin/sh"
    run("groupdel", f"h{alice}")


def test_accepting_takes_the_machine_values(names):
    h, alice = Harness(), names()
    user = doc_user(alice, max_days=90)
    h.apply([user], version=3)
    run("usermod", "--shell", "/bin/sh", alice)
    run("chage", "--maxdays", "30", alice)
    run("gpasswd", "--add", alice, "users")
    items = by_field(found(h)["users"][alice])
    accepted = {**user, "shell": items["shell"][1], "max_days": items["max_days"][1], "groups": items["groups"][1]}
    h.apply([{**accepted, "reapply": h.generation + 1}], version=3)
    assert passwd(alice)[6] == "/bin/sh" and shadow(alice)[4] == "30" and "users" in groups_of(alice)
    assert found(h) == {"users": {}, "groups": {}}


def test_reapply_recreates_a_deleted_user_and_group(names):
    h, alice, team = Harness(), names(), names()
    pw = h.password("Correct-horse-battery-42", force_change=True)
    user = doc_user(alice, password=pw, groups=[team])
    h.apply([user], groups=[team], version=3)
    run("userdel", "--remove", alice)
    run("groupdel", team)
    results = h.apply([user], groups=[team], version=3)
    assert results[alice]["status"] == "failed" and "not re-created" in h.group_results[team]["error"]
    g = h.generation + 1
    results = h.apply([{**user, "reapply": g}], groups=[{"name": team, "gid": None, "reapply": g}], version=3)
    assert results[alice]["status"] == "applied" and h.group_results[team]["status"] == "applied"
    assert team in groups_of(alice)
    assert shadow(alice)[1].startswith("$6$") and shadow(alice)[2] == "0"  # password set, must change
    assert found(h) == {"users": {}, "groups": {}}


def test_stop_managing_users_and_groups_recreated_by_hand(names):
    h, alice, team = Harness(), names(), names()
    h.apply([doc_user(alice)], groups=[team])
    uid = int(passwd(alice)[2])
    gid = int(subprocess.run(["getent", "group", team], capture_output=True, text=True).stdout.split(":")[2])
    run("userdel", alice)
    run("useradd", "--uid", str(uid + 50), alice)
    run("groupdel", team)
    run("groupadd", "--gid", str(gid + 777), team)
    results = h.apply([], [{"name": alice, "remove_home": True, "kill_sessions": True, "since": h.generation + 1}])
    assert results[alice]["status"] == "applied" and h.group_results[team]["status"] == "applied"
    assert alice not in h.managed and team not in h.managed_groups
    assert int(passwd(alice)[2]) == uid + 50  # the new ones are left alone
    assert subprocess.run(["getent", "group", team], capture_output=True).returncode == 0


# --- adoption (FR-14) ---------------------------------------------------------------------------


def test_adopting_an_existing_user(names, ssh_key_lines):
    h, alice = Harness(), names()
    run("useradd", "--create-home", "--shell", "/bin/sh", "--comment", "Alice Existing", alice)
    subprocess.run(["chpasswd", "--encrypted"], input=f"{alice}:{sha512('Old-password-123')}\n", text=True, check=True)
    before = shadow(alice)[1]
    run("gpasswd", "--add", alice, "users")
    run("groupadd", f"h{alice}")
    run("gpasswd", "--add", alice, f"h{alice}")
    restricted = f'from="10.0.0.1" {ssh_key_lines[2]}'
    write_keys(alice, f"{ssh_key_lines[0]}\n{restricted}\n{ssh_key_lines[1]}\n")

    # What the app sees, and offers to adopt with.
    [reported] = [u for u in inventory.collect(extra_groups=ALLOWED)["users"] if u["name"] == alice]
    assert reported["ssh_keys"] == ssh_key_lines[:2]  # the restricted one isn't offered
    assert reported["ssh_key_count"] == 3

    user = doc_user(alice, gecos="Alice Existing", shell="/bin/sh", groups=["users"], ssh_keys=reported["ssh_keys"])
    results = h.apply([user], version=3)
    assert "adopt it" in results[alice]["error"]  # never taken over without being asked
    results = h.apply([{**user, "adopted": True}], version=3)
    assert results[alice]["status"] == "applied" and h.managed[alice]["adopted"]
    assert shadow(alice)[1] == before  # the password is kept
    assert {"users", f"h{alice}"} <= groups_of(alice)
    text = read_keys(alice)
    block, outside = sshkeys.parse_authorized_keys(text)
    assert block == ssh_key_lines[:2] and outside == [restricted]  # moved into the block, once
    assert found(h) == {"users": {}, "groups": {}}

    # From now on the app can remove them.
    h.apply([{**user, "adopted": True, "ssh_keys": [], "groups": []}], version=3)
    assert sshkeys.parse_authorized_keys(read_keys(alice)) == ([], [restricted])
    assert "users" not in groups_of(alice) and f"h{alice}" in groups_of(alice)
    run("groupdel", f"h{alice}")


def test_adoption_is_refused_for_protected_and_missing_users(names):
    alice, bob = names(), names()
    h = Harness(Config(never_touch=(alice,)))
    run("useradd", alice)
    results = h.apply([{**doc_user(alice), "adopted": True}, {**doc_user(bob), "adopted": True}], version=3)
    assert "protected" in results[alice]["error"]
    assert "does not exist" in results[bob]["error"] and passwd(bob) is None


def test_inventory_reports_warning_days_and_keeps_within_budget(names, ssh_key_lines, monkeypatch):
    alice = names()
    run("useradd", "--create-home", alice)
    run("chage", "--warndays", "12", alice)
    write_keys(alice, "\n".join(ssh_key_lines) + "\n")
    [u] = [u for u in inventory.collect()["users"] if u["name"] == alice]
    assert u["password_warn_days"] == 12 and u["ssh_keys"] == ssh_key_lines
    monkeypatch.setattr(inventory, "KEY_BUDGET_BYTES", 10)
    [u] = [u for u in inventory.collect()["users"] if u["name"] == alice]
    assert u["ssh_keys"] is None and u["ssh_key_count"] == 3
