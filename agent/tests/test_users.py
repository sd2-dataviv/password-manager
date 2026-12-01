"""Applying documents with the REAL useradd/usermod/chpasswd/chage/userdel (tests run as root in a
throwaway Ubuntu container). Checks the results in /etc/passwd, /etc/shadow and on disk."""

import crypt  # deprecated in 3.12, still present on Ubuntu 22.04/24.04; only used to check hashes
import datetime
import os
import subprocess
import time
import uuid
import warnings

import pytest
from conftest import doc_user, doc_user_v1, make_doc

from pm_agent import document, seal, sshkeys
from pm_agent.config import Config
from pm_agent.users import Applier

warnings.filterwarnings("ignore", category=DeprecationWarning)

HOST = "8f0c2a5e-0000-4000-8000-000000000001"

if os.geteuid() != 0:  # pragma: no cover
    pytest.skip("needs root (runs in the test container)", allow_module_level=True)


def shadow(name):
    with open("/etc/shadow") as f:
        for line in f:
            parts = line.rstrip("\n").split(":")
            if parts[0] == name:
                return parts
    return None


def passwd(name):
    with open("/etc/passwd") as f:
        for line in f:
            parts = line.rstrip("\n").split(":")
            if parts[0] == name:
                return parts
    return None


def sha512(password: str) -> str:
    return crypt.crypt(password, crypt.mksalt(crypt.METHOD_SHA512))


def group_entry(name):
    with open("/etc/group") as f:
        for line in f:
            parts = line.rstrip("\n").split(":")
            if parts[0] == name:
                return parts
    return None


def groups_of(user):
    return set(subprocess.run(["id", "-nG", user], capture_output=True, text=True, check=True).stdout.split())


def days(iso: str) -> str:
    return str((datetime.date.fromisoformat(iso) - datetime.date(1970, 1, 1)).days)


@pytest.fixture
def names():
    """Unique user and group names, deleted afterwards whatever happens."""
    made = []

    def make():
        name = f"t{uuid.uuid4().hex[:10]}"
        made.append(name)
        return name

    yield make
    for name in made:
        subprocess.run(["userdel", "--remove", name], capture_output=True)
    for name in made:
        subprocess.run(["groupdel", name], capture_output=True)


@pytest.fixture(scope="module")
def ssh_key_lines(tmp_path_factory):
    """Three real ed25519 public keys."""
    lines = []
    for i in range(3):
        path = tmp_path_factory.mktemp("keys") / f"k{i}"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", f"key{i}", "-f", path], check=True)
        lines.append(path.with_suffix(".pub").read_text().strip())
    return lines


class Harness:
    """Plays successive generations through one Applier, like the agent does."""

    def __init__(self, config=None):
        self.managed = {}
        self.managed_groups = {}
        self.hashes = {}  # password id -> hash ("sealed" stand-in: sealing is tested separately)
        self.config = config or Config()
        self.generation = 0

    def password(self, pw: str, force_change=False):
        pid = str(uuid.uuid4())
        self.hashes[pid] = sha512(pw)
        return {"id": pid, "sealed_hash": "v1.AA==.AA==.AA==", "force_change": force_change}

    def _open(self, sealed, user, pid):
        if pid not in self.hashes:
            raise seal.SealError("password could not be decrypted")
        return self.hashes[pid]

    def apply(self, users=(), deleted=(), groups=(), *, version=2):
        self.generation += 1
        doc = document.parse(make_doc(HOST, self.generation, users, deleted, groups, version=version), host_id=HOST)
        applier = Applier(self.config, self.managed, self._open, managed_groups=self.managed_groups)
        results = {r["name"]: r for r in applier.apply(doc)}
        self.group_results = {r["name"]: r for r in applier.group_results}
        return results


def test_fr4_create_user(names):
    h = Harness()
    alice = names()
    results = h.apply([doc_user(alice, gecos="Alice Doe")])
    assert results[alice]["status"] == "applied"
    entry = passwd(alice)
    assert entry[4] == "Alice Doe" and entry[6] == "/bin/bash"
    assert 1000 <= int(entry[2]) <= 59999
    assert os.path.isdir(f"/home/{alice}")
    assert h.managed[alice]["uid"] == int(entry[2])
    # Applying the same desired state again changes nothing.
    assert h.apply([doc_user(alice, gecos="Alice Doe")]) == {}


def test_fr4_create_without_home_and_change_details(names):
    h = Harness()
    bob = names()
    h.apply([doc_user(bob, create_home=False)])
    assert not os.path.exists(f"/home/{bob}")
    results = h.apply([doc_user(bob, create_home=False, gecos="Robert", shell="/bin/sh")])
    assert results[bob]["status"] == "applied"
    assert passwd(bob)[4] == "Robert" and passwd(bob)[6] == "/bin/sh"


def test_fr5_fr6_password_is_set_and_must_be_changed(names):
    h = Harness()
    alice = names()
    pw = h.password("Correct-horse-battery-42", force_change=True)
    h.apply([doc_user(alice, password=pw)])
    entry = shadow(alice)
    assert crypt.crypt("Correct-horse-battery-42", entry[1]) == entry[1]
    assert entry[2] == "0"  # last change "0" = must change at next login


def test_fr17_rotation_applies_only_new_passwords(names):
    h = Harness()
    alice = names()
    first = h.password("First-password-123")
    h.apply([doc_user(alice, password=first)])
    before = shadow(alice)[1]
    assert h.apply([doc_user(alice, password=first)]) == {}  # same id: not re-applied
    assert shadow(alice)[1] == before

    second = h.password("Second-password-456")
    h.apply([doc_user(alice, password=second)])
    assert crypt.crypt("Second-password-456", shadow(alice)[1]) == shadow(alice)[1]


def test_fr12_lock_blocks_password_and_keys_then_unlock(names):
    h = Harness()
    alice = names()
    pw = h.password("Lock-me-please-123")
    h.apply([doc_user(alice, password=pw)])
    h.apply([doc_user(alice, password=pw, locked=True)])
    entry = shadow(alice)
    assert entry[1].startswith("!")  # password locked
    assert entry[7] == "0"  # account expired: SSH keys refused too

    h.apply([doc_user(alice, password=pw, locked=False)])
    entry = shadow(alice)
    assert not entry[1].startswith("!") and entry[7] == ""
    assert crypt.crypt("Lock-me-please-123", entry[1]) == entry[1]


def test_new_password_on_a_locked_user_keeps_it_locked(names):
    h = Harness()
    alice = names()
    h.apply([doc_user(alice, password=h.password("Old-password-123"), locked=True)])
    h.apply([doc_user(alice, password=h.password("New-password-456"), locked=True)])
    entry = shadow(alice)
    assert entry[1].startswith("!") and entry[7] == "0"


def test_unlock_and_new_password_together(names):
    h = Harness()
    alice = names()
    h.apply([doc_user(alice, password=h.password("Old-password-123"), locked=True)])
    h.apply([doc_user(alice, password=h.password("New-password-456"), locked=False)])
    entry = shadow(alice)
    assert not entry[1].startswith("!") and entry[7] == ""


def test_unlocking_a_user_without_password(names):
    h = Harness()
    carol = names()
    h.apply([doc_user(carol, locked=True)])
    results = h.apply([doc_user(carol, locked=False)])
    assert results[carol]["status"] == "applied"
    assert shadow(carol)[7] == ""


def test_fr13_delete_keeps_home_by_default(names):
    h = Harness()
    alice = names()
    h.apply([doc_user(alice)])
    results = h.apply([], [{"name": alice, "remove_home": False, "kill_sessions": False, "since": 2}])
    assert results[alice]["status"] == "applied"
    assert passwd(alice) is None
    assert os.path.isdir(f"/home/{alice}")  # decision Q4
    assert alice not in h.managed
    subprocess.run(["rm", "-rf", f"/home/{alice}"])


def test_fr13_delete_with_home(names):
    h = Harness()
    alice = names()
    h.apply([doc_user(alice)])
    h.apply([], [{"name": alice, "remove_home": True, "kill_sessions": False, "since": 2}])
    assert passwd(alice) is None and not os.path.exists(f"/home/{alice}")


def test_fr13_logged_in_user_needs_sessions_ended(names):
    h = Harness()
    alice = names()
    h.apply([doc_user(alice)])
    proc = subprocess.Popen(["setpriv", f"--reuid={alice}", f"--regid={alice}", "--init-groups", "sleep", "60"])
    try:
        time.sleep(0.3)
        results = h.apply([], [{"name": alice, "remove_home": True, "kill_sessions": False, "since": 2}])
        assert results[alice]["status"] == "failed" and "logged in" in results[alice]["error"]
        assert passwd(alice) is not None and alice in h.managed

        results = h.apply([], [{"name": alice, "remove_home": True, "kill_sessions": True, "since": 3}])
        assert results[alice]["status"] == "applied"
        assert passwd(alice) is None
    finally:
        proc.kill()
        proc.wait()


def test_user_removed_from_document_without_tombstone_is_deleted_keeping_home(names):
    """E.g. the machine was offline when the deletion was published and the tombstone was pruned."""
    h = Harness()
    alice = names()
    h.apply([doc_user(alice)])
    h.apply([])
    assert passwd(alice) is None and os.path.isdir(f"/home/{alice}")
    subprocess.run(["rm", "-rf", f"/home/{alice}"])


# --- Safety (NFR-2) ------------------------------------------------------------------------


def test_existing_unmanaged_user_is_never_taken_over(names):
    h = Harness()
    dave = names()
    subprocess.run(["useradd", "-m", dave], check=True)
    before = passwd(dave)
    results = h.apply([doc_user(dave, gecos="Hijacked", password=h.password("Hijack-attempt-1"))])
    assert results[dave]["status"] == "failed" and "already exists" in results[dave]["error"]
    assert passwd(dave) == before and dave not in h.managed

    # Nor deleted through a tombstone.
    assert h.apply([], [{"name": dave, "remove_home": True, "kill_sessions": True, "since": 2}]) == {}
    assert passwd(dave) == before


def test_system_and_reserved_accounts_are_refused():
    h = Harness()
    for name in ("root", "daemon", "sshd", "nobody"):
        results = h.apply([doc_user(name)])
        assert results[name]["status"] == "failed"
    assert passwd("root")[6] == "/bin/bash" and shadow("root")[1] in ("*", "!", "!*", "")


def test_never_touch_list_is_respected(names):
    ops = names()
    h = Harness(Config(never_touch=(ops,)))
    results = h.apply([doc_user(ops)])
    assert results[ops]["status"] == "failed" and "protected" in results[ops]["error"]
    assert passwd(ops) is None


def test_user_recreated_by_hand_is_left_alone(names):
    h = Harness()
    alice = names()
    h.apply([doc_user(alice)])
    subprocess.run(["userdel", alice], check=True)
    subprocess.run(["useradd", "-u", "4321", alice], check=True)  # same name, different person
    results = h.apply([doc_user(alice, locked=True)])
    assert results[alice]["status"] == "failed" and "re-created" in results[alice]["error"]
    assert shadow(alice)[7] != "0"  # not locked
    # Deleting it in the app only stops managing it (milestone 4): the other person stays.
    results = h.apply([], [{"name": alice, "remove_home": True, "kill_sessions": True, "since": 3}])
    assert results[alice]["status"] == "applied" and alice not in h.managed
    assert passwd(alice)[2] == "4321"


def test_user_deleted_by_hand_is_not_recreated(names):
    h = Harness()
    alice = names()
    h.apply([doc_user(alice)])
    subprocess.run(["userdel", alice], check=True)
    results = h.apply([doc_user(alice, gecos="Changed")])
    assert results[alice]["status"] == "failed" and "removed on the machine" in results[alice]["error"]
    assert passwd(alice) is None


def test_shell_must_be_allowed_and_installed(names):
    h = Harness(Config(allowed_shells=("/bin/bash", "/usr/bin/fish")))
    a, b = names(), names()
    results = h.apply([doc_user(a, shell="/bin/sh"), doc_user(b, shell="/usr/bin/fish")])
    assert "not allowed" in results[a]["error"]
    assert "not installed" in results[b]["error"]
    assert passwd(a) is None and passwd(b) is None


def test_one_failure_does_not_stop_the_others(names):
    h = Harness()
    a, b = names(), names()
    subprocess.run(["useradd", a], check=True)  # makes `a` fail
    results = h.apply([doc_user(a), doc_user(b)])
    assert results[a]["status"] == "failed" and results[b]["status"] == "applied"
    assert passwd(b) is not None


def test_failure_part_way_is_retried_from_there(names):
    h = Harness()
    alice = names()
    pw = h.password("Retry-password-123")
    real = h.hashes.pop(pw["id"])  # password can't be opened the first time
    results = h.apply([doc_user(alice, password=pw)])
    assert results[alice]["status"] == "failed"
    assert passwd(alice) is not None and h.managed[alice]["password_id"] is None  # user was created

    h.hashes[pw["id"]] = real
    h.generation -= 1  # a retry re-applies the same generation
    results = h.apply([doc_user(alice, password=pw)])
    assert results[alice]["status"] == "applied"
    assert crypt.crypt("Retry-password-123", shadow(alice)[1]) == shadow(alice)[1]


def test_version_1_record_then_version_2_unlock(names):
    """A user created and locked by agent 0.2 (no expiry recorded) is unlocked correctly by 0.3."""
    h = Harness()
    alice = names()
    pw = h.password("Old-version-pass-1")
    h.apply([doc_user_v1(alice, password=pw, locked=True)], version=1)
    h.managed[alice].pop("expiredate", None)  # as agent 0.2 left it
    h.apply([doc_user(alice, password=pw, locked=False)])
    entry = shadow(alice)
    assert not entry[1].startswith("!") and entry[7] == ""


# --- Milestone 3: access -------------------------------------------------------------------


def test_fr7_grant_and_revoke_sudo(names):
    h = Harness()
    alice = names()
    h.apply([doc_user(alice, sudo=True)])
    assert "sudo" in groups_of(alice)
    results = h.apply([doc_user(alice, sudo=False)])
    assert results[alice]["status"] == "applied" and "sudo" not in groups_of(alice)


def test_fr8_only_changed_memberships_are_touched(names):
    h = Harness()
    alice = names()
    h.apply([doc_user(alice, groups=["users"])])
    subprocess.run(["gpasswd", "--add", alice, "video"], check=True, capture_output=True)  # added by hand
    h.apply([doc_user(alice, groups=["adm"])])
    assert {"adm", "video"} <= groups_of(alice) and "users" not in groups_of(alice)
    assert h.apply([doc_user(alice, groups=["adm"])]) == {}  # nothing changed


def test_fr8_fr20_groups_must_be_allowed_and_exist(names):
    a, b = names(), names()
    h = Harness(Config(allowed_groups=("sudo", "users", "docker")))
    results = h.apply([doc_user(a, groups=["video"]), doc_user(b, groups=["docker"])])
    assert "not allowed" in results[a]["error"]
    assert "does not exist" in results[b]["error"]  # no docker installed in the test image
    assert passwd(a) is None and passwd(b) is None  # checked before anything was created

    h = Harness(Config(allowed_groups=("users",)))
    results = h.apply([doc_user(a, sudo=True)])
    assert "sudo is not allowed" in results[a]["error"]


def test_fr9_managed_groups_are_created_used_and_deleted(names):
    h = Harness()
    alice, deploy = names(), names()
    h.apply([doc_user(alice, groups=[deploy])], groups=[deploy])
    assert h.group_results[deploy]["status"] == "applied"
    gid = int(group_entry(deploy)[2])
    assert 1000 <= gid <= 59999 and h.managed_groups[deploy] == {"gid": gid}
    assert deploy in groups_of(alice)

    # The group goes after its members have been taken out of it.
    h.apply([doc_user(alice)])
    assert group_entry(deploy) is None and deploy not in h.managed_groups
    assert deploy not in groups_of(alice)


def test_fr9_existing_and_system_groups_are_never_taken_over(names):
    team = names()
    subprocess.run(["groupadd", team], check=True)
    h = Harness()
    h.apply([], groups=[team, "sudo"])
    assert "already exists" in h.group_results[team]["error"]
    assert "system group" in h.group_results["sudo"]["error"]
    assert h.managed_groups == {}


def test_fr9_a_primary_group_is_not_deleted(names):
    h = Harness()
    team, bob = names(), names()
    h.apply([], groups=[team])
    subprocess.run(["useradd", "-g", team, bob], check=True)
    h.apply([])
    assert "primary group" in h.group_results[team]["error"]
    assert group_entry(team) is not None and team in h.managed_groups


def authorized_keys(user):
    with open(f"/home/{user}/.ssh/authorized_keys") as f:
        return f.read()


def test_fr10_keys_are_managed_between_markers(names, ssh_key_lines):
    h = Harness()
    alice = names()
    k1, k2, own = ssh_key_lines
    h.apply([doc_user(alice, ssh_keys=[k1])])
    st = os.stat(f"/home/{alice}/.ssh/authorized_keys")
    assert (st.st_mode & 0o777, st.st_uid) == (0o600, int(passwd(alice)[2]))
    assert os.stat(f"/home/{alice}/.ssh").st_mode & 0o777 == 0o700
    assert authorized_keys(alice) == f"{sshkeys.BEGIN}\n{k1}\n{sshkeys.END}\n"

    # The user's own key, added by hand, survives every change.
    with open(f"/home/{alice}/.ssh/authorized_keys", "a") as f:
        f.write(f"{own}\n")
    h.apply([doc_user(alice, ssh_keys=[k1, k2])])
    assert authorized_keys(alice) == f"{own}\n{sshkeys.BEGIN}\n{k1}\n{k2}\n{sshkeys.END}\n"
    h.apply([doc_user(alice, ssh_keys=[])])
    assert authorized_keys(alice) == f"{own}\n"


def test_fr10_symlinks_in_the_home_directory_are_not_followed(names, ssh_key_lines):
    """The user owns their home, so they could point ~/.ssh files at /etc/shadow."""
    h = Harness()
    alice = names()
    h.apply([doc_user(alice)])
    with open("/etc/shadow") as f:
        before = f.read()
    uid = int(passwd(alice)[2])
    os.makedirs(f"/home/{alice}/.ssh", mode=0o700)
    os.chown(f"/home/{alice}/.ssh", uid, uid)
    os.symlink("/etc/shadow", f"/home/{alice}/.ssh/authorized_keys")
    os.lchown(f"/home/{alice}/.ssh/authorized_keys", uid, uid)
    results = h.apply([doc_user(alice, ssh_keys=[ssh_key_lines[0]])])
    assert results[alice]["status"] == "failed" and "symlink" in results[alice]["error"]

    os.remove(f"/home/{alice}/.ssh/authorized_keys")
    os.rmdir(f"/home/{alice}/.ssh")
    os.symlink("/root", f"/home/{alice}/.ssh")
    os.lchown(f"/home/{alice}/.ssh", uid, uid)
    results = h.apply([doc_user(alice, ssh_keys=[ssh_key_lines[0]])])
    assert results[alice]["status"] == "failed"
    with open("/etc/shadow") as f:
        assert f.read() == before
    assert not os.path.exists("/root/authorized_keys")


def test_fr10_keys_need_a_home_directory(names, ssh_key_lines):
    h = Harness()
    alice = names()
    results = h.apply([doc_user(alice, create_home=False, ssh_keys=[ssh_key_lines[0]])])
    assert results[alice]["status"] == "failed" and "no home directory" in results[alice]["error"]
    assert passwd(alice) is not None  # the user itself was created; keys are retried later


def test_fr11_expiry_and_password_aging(names):
    h = Harness()
    alice = names()
    h.apply([doc_user(alice, expires="2030-01-31", max_days=90, warn_days=14)])
    entry = shadow(alice)
    assert entry[7] == days("2030-01-31") and entry[4] == "90" and entry[5] == "14"

    # Locking expires the account now; unlocking brings the chosen date back (not "never").
    h.apply([doc_user(alice, expires="2030-01-31", max_days=90, warn_days=14, locked=True)])
    assert shadow(alice)[7] == "0"
    h.apply([doc_user(alice, expires="2030-01-31", max_days=90, warn_days=14)])
    assert shadow(alice)[7] == days("2030-01-31")

    h.apply([doc_user(alice)])
    entry = shadow(alice)
    assert entry[7] == "" and entry[4] in ("", "-1") and entry[5] == "7"
