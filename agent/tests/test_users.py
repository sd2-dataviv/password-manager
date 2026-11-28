"""Applying documents with the REAL useradd/usermod/chpasswd/chage/userdel (tests run as root in a
throwaway Ubuntu container). Checks the results in /etc/passwd, /etc/shadow and on disk."""

import crypt  # deprecated in 3.12, still present on Ubuntu 22.04/24.04; only used to check hashes
import os
import subprocess
import time
import uuid
import warnings

import pytest
from conftest import doc_user, make_doc

from pm_agent import document, seal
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


@pytest.fixture
def names():
    """Unique usernames, deleted afterwards whatever happens."""
    made = []

    def make():
        name = f"t{uuid.uuid4().hex[:10]}"
        made.append(name)
        return name

    yield make
    for name in made:
        subprocess.run(["userdel", "--remove", name], capture_output=True)


class Harness:
    """Plays successive generations through one Applier, like the agent does."""

    def __init__(self, config=None):
        self.managed = {}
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

    def apply(self, users=(), deleted=()):
        self.generation += 1
        doc = document.parse(make_doc(HOST, self.generation, users, deleted), host_id=HOST)
        applier = Applier(self.config, self.managed, self._open)
        return {r["name"]: r for r in applier.apply(doc)}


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
    results = h.apply([], [{"name": alice, "remove_home": True, "kill_sessions": True, "since": 3}])
    assert results[alice]["status"] == "failed"
    assert passwd(alice) is not None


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
