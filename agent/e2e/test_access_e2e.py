"""End-to-end, milestone 3: access settings in version 2 documents, checked with real logins.

Covers FR-7 (sudo, used for real), FR-8 (allowed groups, hand-made memberships kept), FR-9 (a
group the app creates and deletes), FR-10 (SSH keys the app manages next to keys added by hand),
FR-11 (account expiry and password ageing) and FR-20 (agent.conf limits reported and enforced).
See conftest.py for how to run it.
"""

import datetime

from test_users_e2e import enroll, ssh_key, sshd  # noqa: F401  (sshd is a fixture)

PASSWORD = "Correct-horse-battery-42"
EPOCH = datetime.date(1970, 1, 1)


def shadow(machine, user: str) -> list[str]:
    """name:hash:lastchg:min:max:warn:inactive:expire:reserved"""
    return machine(f"getent shadow {user}").stdout.strip().split(":")


def groups_of(machine, user: str) -> set[str]:
    return set(machine(f"id -nG {user}").stdout.split())


def as_root(machine, user: str, key: str = "/root/test_key"):
    """Log in with a key, then use sudo with the user's password."""
    return ssh_key(machine, user, key, command=f"echo {PASSWORD} | sudo -S -k -p '' whoami")


def statuses(report: dict, kind: str = "users") -> dict[str, str]:
    return {r["name"]: r["status"] for r in report["results"][kind]}


def test_m3_access_end_to_end(browser, machine, sshd):  # noqa: F811
    pub = enroll(browser, machine, version=2)
    machine("ssh-keygen -q -t ed25519 -N '' -C hand@laptop -f /root/hand_key && groupadd handmade")
    managed_key = machine("cat /root/test_key.pub").stdout.strip()

    # --- FR-7/8/9/10/11: a user with sudo, groups (one the app creates), a key and ageing --
    pub.groups["deploy"] = {"name": "deploy", "gid": 2345}
    pub.put(
        "alice",
        password=pub.password("alice", PASSWORD, force_change=False),
        sudo=True,
        groups=["deploy", "users"],
        ssh_keys=[managed_key],
        max_days=90,
        warn_days=10,
    )
    pub.put("bob", groups=["docker"])  # allowed by agent.conf, but docker isn't installed
    report = pub.apply()
    assert report["results"]["error"] is None
    assert statuses(report) == {"alice": "applied", "bob": "failed"}
    [bob] = [r for r in report["results"]["users"] if r["name"] == "bob"]
    assert "docker does not exist" in bob["error"]
    assert machine("id bob", check=False).returncode != 0  # checked before anything was created
    assert statuses(report, "groups") == {"deploy": "applied"}

    assert machine("getent group deploy").stdout.strip() == "deploy:x:2345:alice"
    assert {"sudo", "deploy", "users"} <= groups_of(machine, "alice")
    assert ssh_key(sshd, "alice").stdout.strip() == "alice"  # no setup on the machine
    assert as_root(sshd, "alice").stdout.strip() == "root"
    assert machine("stat -c '%U %a' /home/alice/.ssh /home/alice/.ssh/authorized_keys").stdout.split() == [
        "alice",
        "700",
        "alice",
        "600",
    ]
    assert shadow(machine, "alice")[4:6] == ["90", "10"]

    # What the machine reports: its limits (FR-20) and the groups, with the app's marked.
    assert report["inventory"]["limits"]["groups"] == ["sudo", "docker", "adm", "users"]
    assert "/bin/bash" in report["inventory"]["limits"]["shells"]
    groups = {g["name"]: g for g in report["inventory"]["groups"]}
    assert groups["deploy"] == {"name": "deploy", "gid": 2345, "members": ["alice"], "managed": True}
    assert groups["sudo"]["managed"] is False and "alice" in groups["sudo"]["members"]
    assert "docker" not in groups

    # Changes made by hand on the machine: another key, another group.
    machine("cat /root/hand_key.pub >> /home/alice/.ssh/authorized_keys && gpasswd -a alice handmade")

    # --- Taking access away; what was added by hand stays --------------------------------
    pub.put("alice", sudo=False, groups=["adm"], ssh_keys=[])
    pub.put("bob", groups=[])
    report = pub.apply()
    assert statuses(report) == {"alice": "applied", "bob": "applied"}
    alice_groups = groups_of(machine, "alice")
    assert {"adm", "handmade"} <= alice_groups and not {"sudo", "deploy", "users"} & alice_groups
    assert ssh_key(sshd, "alice").returncode != 0
    assert ssh_key(sshd, "alice", "/root/hand_key").stdout.strip() == "alice"
    refused = as_root(sshd, "alice", "/root/hand_key")
    assert refused.stdout.strip() != "root" and "sudoers" in refused.stderr
    assert "hand@laptop" in machine("cat /home/alice/.ssh/authorized_keys").stdout

    # --- FR-11: an expiry date in the past stops every login; clearing it allows them again -
    pub.put("alice", expires="2020-01-01")
    pub.apply()
    assert shadow(machine, "alice")[7] == str((datetime.date(2020, 1, 1) - EPOCH).days)
    assert ssh_key(sshd, "alice", "/root/hand_key").returncode != 0
    pub.put("alice", expires=None, max_days=None, warn_days=None)
    pub.apply()
    assert shadow(machine, "alice")[4:8] == ["", "7", "", ""]  # no maximum age, default warning
    assert ssh_key(sshd, "alice", "/root/hand_key").stdout.strip() == "alice"

    # --- FR-9: deleting the app's group, members first ------------------------------------
    pub.put("bob", groups=["deploy"])
    pub.apply()
    assert machine("getent group deploy").stdout.strip() == "deploy:x:2345:bob"
    pub.put("bob", groups=[])
    del pub.groups["deploy"]
    report = pub.apply()
    assert statuses(report, "groups") == {"deploy": "applied"}
    assert machine("getent group deploy", check=False).returncode != 0
    assert "deploy" not in {g["name"] for g in report["inventory"]["groups"]}
    assert machine("getent group handmade").returncode == 0  # never the app's to delete

    # --- FR-18: the audit trail names keys by fingerprint and says what changed -----------
    events = browser.api.get("/api/audit").json()
    by_action = [(e["action"], e["target"]) for e in events]
    assert ("group.created", "deploy") in by_action and ("group.deleted", "deploy") in by_action
    [created] = [e for e in events if e["action"] == "user.created" and e["target"] == "alice"]
    assert created["details"]["sudo"] is True and created["details"]["groups"] == ["deploy", "users"]
    fingerprint = machine("ssh-keygen -l -f /root/test_key.pub").stdout.split()[1]
    assert created["details"]["ssh_keys"] == [f"{fingerprint} (root@web-01)"]
    changes = [e["details"]["changes"] for e in events if e["action"] == "user.updated" and e["target"] == "alice"]
    assert changes[-1] == [
        "sudo removed",
        "added to adm",
        "removed from deploy",
        "removed from users",
        f"SSH key removed: {fingerprint} (root@web-01)",
    ]
    applied = [e for e in events if e["action"] == "changes.applied"]
    assert [e["outcome"] for e in reversed(applied)] == ["failure"] + ["success"] * 5
    assert managed_key.split()[1] not in str(events)
