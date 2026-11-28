"""End-to-end, milestone 1: the real server and the real agent inside an Ubuntu container.

Covers FR-1 (enroll + fingerprint confirmation), FR-2/FR-15 (real-state report), FR-3 (removal)
and FR-18 (audit log). See conftest.py for how to run it.
"""

import re

from conftest import SERVER_FROM_CONTAINER, UBUNTU, fingerprint, sign_raw


def test_m1_enroll_confirm_report_remove(browser, machine):
    # Local users the agent should report: an admin with sudo and a key, and a locked user.
    machine(
        "useradd -m -s /bin/bash -c 'Alice Doe' -G sudo alice && echo 'alice:Correct-horse-42' | chpasswd"
        " && useradd -m -s /bin/sh bob && echo 'bob:Battery-staple-42' | chpasswd && usermod -L bob"
        " && chage -E 2030-01-31 bob"
        " && install -d -o alice -g alice -m 700 /home/alice/.ssh"
        " && echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice@laptop'"
        "    > /home/alice/.ssh/authorized_keys && chown alice:alice /home/alice/.ssh/authorized_keys"
    )

    # --- The admin, in the browser ---------------------------------------------------------
    browser.register()
    api, signing_key, admin_fp = browser.api, browser.signing_key, browser.fingerprint
    token = api.post("/api/hosts/enrollment-tokens", json={"name": "web-01"}).json()

    # --- On the machine --------------------------------------------------------------------
    # A wrong admin fingerprint is refused without saving anything or using up the token.
    wrong = machine(
        f"pm-agent enroll --server {SERVER_FROM_CONTAINER} --token {token['token']} --admin-key SHA256:{'A' * 43}",
        check=False,
    )
    assert wrong.returncode == 1 and "different admin key" in wrong.stderr
    assert machine("test -e /var/lib/pm-agent/identity.json", check=False).returncode == 1
    assert api.get("/api/hosts").json() == []

    out = machine(
        f"echo {token['token']} | pm-agent enroll --server {SERVER_FROM_CONTAINER} --token - --admin-key {admin_fp}"
    ).stdout
    printed = re.search(r"Agent key fingerprint: (SHA256:\S+)", out).group(1)
    perms = machine("stat -c '%a %U' /var/lib/pm-agent /var/lib/pm-agent/identity.json /var/lib/pm-agent/agent_key.pem")
    assert perms.stdout.split("\n")[:3] == ["700 root", "600 root", "600 root"]

    # One polling cycle (the systemd service runs the same command).
    run_result = machine("timeout 12 pm-agent run", check=False)
    assert run_result.returncode == 124, run_result.stderr  # still running when stopped
    assert "Reported" in run_result.stderr

    # --- Back in the browser ---------------------------------------------------------------
    [host] = api.get("/api/hosts").json()
    assert host["name"] == "web-01" and host["hostname"] == "web-01"
    assert host["os_name"] == "Ubuntu" and host["os_version"] == UBUNTU
    assert host["online"] is True and host["trusted_at"] is None
    # What the machine printed is what the browser computes from the key the server holds.
    assert fingerprint(host["agent_public_key"]) == printed

    message = f"pm:host-trust:v1\n{host['id']}\n{host['agent_public_key']}".encode()
    trusted = api.post(f"/api/hosts/{host['id']}/trust", json={"signature": sign_raw(signing_key, message)})
    assert trusted.status_code == 200, trusted.text

    users = {u["name"]: u for u in api.get(f"/api/hosts/{host['id']}").json()["report"]["inventory"]["users"]}
    alice, bob = users["alice"], users["bob"]
    assert "sudo" in alice["groups"] and alice["gecos"] == "Alice Doe"
    assert alice["password_set"] and not alice["locked"] and alice["ssh_key_count"] == 1
    assert bob["locked"] and bob["account_expires"] == "2030-01-31" and "sudo" not in bob["groups"]
    assert "root" not in users

    status = machine("pm-agent status").stdout
    assert printed in status and admin_fp in status

    # --- Removal ---------------------------------------------------------------------------
    assert api.delete(f"/api/hosts/{host['id']}").status_code == 204
    gone = machine("timeout 12 pm-agent run", check=False)
    assert gone.returncode == 78, (gone.returncode, gone.stderr)  # systemd won't restart-loop on 78
    assert "removed" in gone.stderr
    assert machine("id alice").returncode == 0  # users stay on the machine

    actions = [e["action"] for e in api.get("/api/audit").json()]
    assert actions == [
        "host.removed",
        "host.trusted",
        "host.enrolled",
        "enrollment_token.created",
        "signing_key.created",
    ]
