"""Reading the machine's real state (FR-2, FR-15 inventory)."""

import os

from pm_agent import inventory

PASSWD = """\
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
alice:x:1000:1000:Alice Doe,,,:/home/alice:/bin/bash
bob:x:1001:1001:Bob:/home/bob:/bin/bash
carol:x:1002:1002::/home/carol:/bin/sh
evil;name:x:1003:1003::/home/evil:/bin/sh
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
svc:x:60001:60001::/srv:/bin/false
+nisuser::::::
"""
GROUP = """\
root:x:0:
sudo:x:27:alice
docker:x:999:alice,bob
alice:x:1000:
bob:x:1001:
carol:x:1002:
"""
SHADOW = """\
root:*:19000:0:99999:7:::
alice:$6$salt$hash:19000:0:90:7::20089:
bob:!$6$salt$hash:19000:0:99999:7:::
carol:!:19000::::::
"""


def make_root(tmp_path):
    etc = tmp_path / "etc"
    etc.mkdir()
    (etc / "passwd").write_text(PASSWD)
    (etc / "group").write_text(GROUP)
    (etc / "shadow").write_text(SHADOW)
    (etc / "os-release").write_text('NAME="Ubuntu"\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04 LTS"\n')
    for name, uid in (("alice", 1000), ("bob", 1001), ("carol", 1002)):
        home = tmp_path / "home" / name
        home.mkdir(parents=True)
        os.chown(home, uid, uid)
    return tmp_path


def write_keys(root, user, uid, text):
    ssh = root / "home" / user / ".ssh"
    ssh.mkdir()
    os.chown(ssh, uid, uid)
    path = ssh / "authorized_keys"
    path.write_text(text)
    os.chown(path, uid, uid)
    return path


def by_name(result):
    return {u["name"]: u for u in result["users"]}


def test_fr2_only_human_users_are_reported(tmp_path):
    users = by_name(inventory.collect(str(make_root(tmp_path))))
    # No root, system accounts, nobody, UIDs >= 60000, NIS entries or unreportable names.
    assert list(users) == ["alice", "bob", "carol"]


def test_fr2_groups_lock_and_expiry(tmp_path):
    users = by_name(inventory.collect(str(make_root(tmp_path))))
    alice, bob, carol = users["alice"], users["bob"], users["carol"]

    assert alice["groups"] == ["alice", "docker", "sudo"]
    assert alice["gecos"] == "Alice Doe,,,"
    assert alice["locked"] is False and alice["password_set"] is True
    assert alice["account_expires"] == "2025-01-01"
    assert alice["password_max_days"] == 90

    assert bob["groups"] == ["bob", "docker"]
    assert bob["locked"] is True and bob["password_set"] is True
    assert bob["account_expires"] is None

    # useradd without a password leaves "!": no password, which is not the same as locked by an admin.
    assert carol["password_set"] is False


def test_password_hashes_are_never_reported(tmp_path):
    result = inventory.collect(str(make_root(tmp_path)))
    assert "$6$" not in repr(result)


def test_ssh_keys_are_counted(tmp_path):
    root = make_root(tmp_path)
    write_keys(root, "alice", 1000, "# laptop\nssh-ed25519 AAAA alice@laptop\n\nssh-ed25519 BBBB alice@phone\n")
    users = by_name(inventory.collect(str(root)))
    assert users["alice"]["ssh_key_count"] == 2
    assert users["bob"]["ssh_key_count"] == 0


def test_symlinked_authorized_keys_is_not_followed(tmp_path):
    """A user could point ~/.ssh/authorized_keys at /etc/shadow; the agent must not read it."""
    root = make_root(tmp_path)
    ssh = root / "home" / "alice" / ".ssh"
    ssh.mkdir()
    os.chown(ssh, 1000, 1000)
    (ssh / "authorized_keys").symlink_to(root / "etc" / "shadow")
    assert by_name(inventory.collect(str(root)))["alice"]["ssh_key_count"] is None


def test_symlinked_ssh_directory_is_not_followed(tmp_path):
    root = make_root(tmp_path)
    (root / "home" / "alice" / ".ssh").symlink_to(root / "etc")
    assert by_name(inventory.collect(str(root)))["alice"]["ssh_key_count"] is None


def test_authorized_keys_owned_by_another_user_is_ignored(tmp_path):
    root = make_root(tmp_path)
    path = write_keys(root, "alice", 1000, "ssh-ed25519 AAAA x\n")
    os.chown(path, 1001, 1001)
    assert by_name(inventory.collect(str(root)))["alice"]["ssh_key_count"] is None


def test_control_characters_are_stripped(tmp_path):
    root = make_root(tmp_path)
    (root / "etc" / "passwd").write_text("dave:x:1005:1005:Dave\x1b[31m:/home/dave:/bin/bash\n")
    [dave] = inventory.collect(str(root))["users"]
    assert dave["gecos"] == "Dave[31m"


def test_os_release(tmp_path):
    assert inventory.os_release(str(make_root(tmp_path))) == ("Ubuntu", "24.04")
    assert inventory.os_release(str(tmp_path / "missing")) == ("Linux", "unknown")


def test_real_system_can_be_read():
    """Runs against the container's own /etc."""
    result = inventory.collect()
    assert all(1000 <= u["uid"] <= 59999 for u in result["users"])
    name, version = inventory.os_release()
    assert name == "Ubuntu" and version in ("22.04", "24.04")
