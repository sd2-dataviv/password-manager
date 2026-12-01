"""End-to-end, milestone 4: drift found on a real machine, resolved both ways, and adoption.

Covers FR-14 (adopt an existing user with their keys, then manage them), FR-15 (changes made by
hand reported, per user and per machine), FR-16 (re-apply or accept; nothing overwritten until
asked) and FR-18 (audit). The machine runs the agent installed from the .deb package. See
conftest.py for how to run it.
"""

from test_users_e2e import enroll, ssh_key, ssh_password, sshd  # noqa: F401  (sshd is a fixture)

PASSWORD = "Correct-horse-battery-42"


def drift_of(report: dict, name: str) -> dict:
    items = (report["inventory"].get("drift") or {}).get("users", {}).get(name, [])
    return {i["field"]: (i["expected"], i["actual"]) for i in items}


def shell_of(machine, user: str) -> str:
    return machine(f"getent passwd {user}").stdout.strip().split(":")[6]


def groups_of(machine, user: str) -> set[str]:
    return set(machine(f"id -nG {user}").stdout.split())


def test_m4_drift_and_adoption_end_to_end(browser, machine, sshd):  # noqa: F811
    pub = enroll(browser, machine, version=3)
    sync = lambda: browser.api.get("/api/hosts").json()[0]["sync"]  # noqa: E731
    assert machine("pm-agent --version").stdout.split() == ["pm-agent", "0.4.0"]
    managed_key = machine("cat /root/test_key.pub").stdout.strip()

    pub.put("alice", password=pub.password("alice", PASSWORD, force_change=False), ssh_keys=[managed_key])
    report = pub.apply()
    assert drift_of(report, "alice") == {} and sync() == "synced"

    # --- FR-15: changes made by hand are reported, and left alone -------------------------
    machine("usermod --shell /bin/sh alice && gpasswd --add alice sudo")
    report = pub.check()
    assert drift_of(report, "alice") == {"shell": ("/bin/bash", "/bin/sh"), "sudo": (False, True)}
    assert sync() == "drift"
    report = pub.check()  # nothing is overwritten while the admin hasn't decided
    assert shell_of(machine, "alice") == "/bin/sh" and "sudo" in groups_of(machine, "alice")

    # --- FR-16: re-apply the app's settings -------------------------------------------------
    pub.put("alice", reapply=pub.generation + 1)
    report = pub.apply()
    assert shell_of(machine, "alice") == "/bin/bash" and "sudo" not in groups_of(machine, "alice")
    assert drift_of(report, "alice") == {} and sync() == "synced"
    assert ssh_key(sshd, "alice").stdout.strip() == "alice"

    # --- FR-16: or accept the machine's values ----------------------------------------------
    machine("usermod --shell /bin/sh alice")
    assert drift_of(pub.check(), "alice") == {"shell": ("/bin/bash", "/bin/sh")}
    pub.put("alice", shell="/bin/sh", reapply=pub.generation + 1)
    report = pub.apply()
    assert shell_of(machine, "alice") == "/bin/sh" and drift_of(report, "alice") == {}

    # --- Deleted by hand: reported, then re-created with the same password -------------------
    machine("userdel alice")
    assert drift_of(pub.check(), "alice") == {"exists": (True, False)}
    pub.put("alice", reapply=pub.generation + 1)
    report = pub.apply()
    assert {r["name"]: r["status"] for r in report["results"]["users"]} == {"alice": "applied"}
    assert ssh_password(sshd, "alice", PASSWORD).stdout.strip() == "alice"

    # --- FR-14: adopt an existing user with their keys -------------------------------------
    machine(
        "ssh-keygen -q -t ed25519 -N '' -C bob@laptop -f /root/bob_key"
        " && useradd --create-home --shell /bin/bash --comment 'Bob Builder' bob"
        " && install -d -o bob -g bob -m 700 /home/bob/.ssh"
        " && install -o bob -g bob -m 600 /root/bob_key.pub /home/bob/.ssh/authorized_keys"
    )
    report = pub.check()
    [bob] = [u for u in report["inventory"]["users"] if u["name"] == "bob"]
    assert not bob["managed"] and bob["ssh_keys"] == [machine("cat /root/bob_key.pub").stdout.strip()]
    pub.put("bob", gecos="Bob Builder", adopted=True, ssh_keys=bob["ssh_keys"])
    report = pub.apply()
    assert {r["name"]: r["status"] for r in report["results"]["users"]} == {"bob": "applied"}
    assert [u["managed"] for u in report["inventory"]["users"] if u["name"] == "bob"] == [True]
    assert ssh_key(sshd, "bob", "/root/bob_key").stdout.strip() == "bob"
    assert "# BEGIN pm-agent" in machine("cat /home/bob/.ssh/authorized_keys").stdout
    # Now the app can take the key away.
    pub.put("bob", ssh_keys=[])
    pub.apply()
    assert ssh_key(sshd, "bob", "/root/bob_key").returncode != 0

    # --- FR-18: the trail ---------------------------------------------------------------------
    events = browser.api.get("/api/audit").json()
    trail = [(e["action"], e["target"]) for e in events]
    assert ("user.adopted", "bob") in trail
    detected = [e for e in events if e["action"] == "drift.detected" and e["target"] == "alice"]
    assert {i["field"] for e in detected for i in e["details"]["items"]} >= {"shell", "sudo", "exists"}
    updates = [e["details"]["changes"] for e in events if e["action"] == "user.updated" and e["target"] == "alice"]
    assert ["shell: /bin/bash → /bin/sh", "settings re-applied to the machine"] in updates
