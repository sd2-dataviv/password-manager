"""Windows milestone W2, the parts that don't need Windows: the document, sealed passwords and the
applier's decisions (run against a fake machine). They run with the Ubuntu suite and on Windows."""

from __future__ import annotations

import json
import uuid

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from pm_agent import seal
from pm_agent.config import Config
from pm_agent.document import DocumentError
from pm_agent.document import parse as parse_ubuntu
from pm_agent.windows import document as wdoc
from pm_agent.windows.applier import Account, AccountError, WindowsApplier, random_password

HOST = "8f0c2a5e-0000-4000-8000-000000000001"
ADMINISTRATORS = "S-1-5-32-544"
RDU = "S-1-5-32-555"
MACHINE = "S-1-5-21-1-2-3"


# --- documents -----------------------------------------------------------------------------


def _user(name="alice", **over) -> dict:
    user = {
        "name": name,
        "full_name": "Alice A",
        "description": "",
        "adopted": False,
        "disabled": False,
        "admin": False,
        "groups": [],
        "expires": None,
        "password_never_expires": False,
        "password": None,
        "reapply": None,
    }
    user.update(over)
    return user


def _doc(users=(), deleted=(), groups=(), generation=1, **over) -> str:
    data = {
        "v": 1,
        "os": "windows",
        "host_id": HOST,
        "generation": generation,
        "issued_at": "2026-12-02T10:00:00Z",
        "users": list(users),
        "deleted": list(deleted),
        "groups": list(groups),
    }
    data.update(over)
    return json.dumps(data)


def test_windows_document_parses():
    doc = wdoc.parse(
        _doc(
            users=[_user(groups=["Remote Desktop Users", "devs"], expires="2027-01-31", admin=True)],
            deleted=[{"name": "bob", "remove_profile": True, "sign_out": False, "since": 3}],
            groups=[{"name": "devs", "reapply": None}],
        ),
        host_id=HOST,
    )
    assert doc.generation == 1
    [alice] = doc.users
    assert alice.groups == ("devs", "Remote Desktop Users")
    assert alice.admin and alice.expires == "2027-01-31"
    assert doc.deleted[0].remove_profile and not doc.deleted[0].sign_out
    assert doc.groups[0].name == "devs"


@pytest.mark.parametrize(
    "text, message",
    [
        (_doc(os="linux"), "for an Ubuntu machine"),
        (json.dumps({"v": 1, "host_id": HOST, "generation": 1, "users": [], "deleted": []}), "Ubuntu machine"),
        (_doc(v=2), "unsupported document version"),
        (_doc(host_id=str(uuid.uuid4())), "different machine"),
        (_doc(extra=1), "unknown"),
        (_doc(users=[_user(), _user("ALICE")]), "only once"),
        (
            _doc(users=[_user()], deleted=[{"name": "Alice", "remove_profile": False, "sign_out": False, "since": 1}]),
            "only once",
        ),
        (_doc(users=[_user("devs")], groups=[{"name": "DEVS", "reapply": None}]), "share one"),
        (_doc(users=[_user("Administrator")]), "built-in account"),
        (_doc(users=[_user(groups=["Administrators"])]), "admin setting"),
        (_doc(users=[_user(groups=["users"])]), "admin setting"),
        (_doc(users=[_user("bad/name")]), "users[0].name"),
        (_doc(users=[_user("trailing ")]), "users[0].name"),
        (_doc(users=[_user("trailing.")]), "users[0].name"),
        (_doc(users=[_user(full_name="a\nb")]), "full_name"),
        (_doc(groups=[{"name": "has space", "reapply": None}]), "groups[0].name"),
        (_doc(users=[_user(password={"id": "x", "sealed": "v1.a.b.c", "force_change": False})]), "password.id"),
    ],
)
def test_windows_document_is_strict(text, message):
    with pytest.raises(DocumentError) as err:
        wdoc.parse(text, host_id=HOST)
    assert message in str(err.value)


def test_ubuntu_agent_refuses_windows_documents():
    with pytest.raises(DocumentError, match="for a Windows machine"):
        parse_ubuntu(_doc(), host_id=HOST)


# --- sealed passwords ----------------------------------------------------------------------


@pytest.fixture(scope="module")
def agent_key():
    return ec.generate_private_key(ec.SECP256R1())


def _seal(key, value, user="alice", pid="11111111-1111-4111-8111-111111111111", label=seal.WINDOWS_PASSWORD_LABEL):
    return seal.seal_hash(value, key.public_key(), HOST, user, pid, label)


def test_open_password_round_trip(agent_key):
    pid = "11111111-1111-4111-8111-111111111111"
    for value in ("correct horse", "Ünïcødé-pässwörd-✓", "x" * 256):
        assert seal.open_password(_seal(agent_key, value), agent_key, HOST, "alice", pid) == value


def test_open_password_is_bound_to_label_user_and_id(agent_key):
    pid = "11111111-1111-4111-8111-111111111111"
    sealed = _seal(agent_key, "secret-1")
    with pytest.raises(seal.SealError):
        seal.open_password(sealed, agent_key, HOST, "bob", pid)
    with pytest.raises(seal.SealError):
        seal.open_password(sealed, agent_key, HOST, "alice", "22222222-2222-4222-8222-222222222222")
    # An Ubuntu hash can never be taken for a Windows password, nor the other way round.
    with pytest.raises(seal.SealError):
        seal.open_password(_seal(agent_key, "secret-1", label=seal.HASH_LABEL), agent_key, HOST, "alice", pid)
    with pytest.raises(seal.SealError):
        seal.open_hash(sealed, agent_key, HOST, "alice", pid)


@pytest.mark.parametrize("value", ["", "x" * 257, "tab\there", "new\nline"])
def test_open_password_refuses_invalid_passwords(agent_key, value):
    with pytest.raises(seal.SealError, match="not a valid password"):
        seal.open_password(_seal(agent_key, value), agent_key, HOST, "alice", "11111111-1111-4111-8111-111111111111")


def test_random_password_has_every_character_type():
    value = random_password()
    assert len(value) == 32
    assert any(c.islower() for c in value) and any(c.isupper() for c in value)
    assert any(c.isdigit() for c in value) and any(not c.isalnum() for c in value)


# --- the applier, against a fake machine ---------------------------------------------------


class FakeMachine:
    """Just enough of windows/accounts.WindowsAccounts, with names compared case-insensitively."""

    def __init__(self):
        self.next_rid = 1001
        self.users: dict[str, dict] = {}
        self.groups: dict[str, dict] = {
            "administrators": {"name": "Administrators", "sid": ADMINISTRATORS, "members": set()},
            "users": {"name": "Users", "sid": "S-1-5-32-545", "members": set()},
            "remote desktop users": {"name": "Remote Desktop Users", "sid": RDU, "members": set()},
        }
        self.session_list: dict[str, list[int]] = {}
        self.profiles: set[str] = set()
        self.log: list[tuple] = []
        self.fail: dict[str, str] = {}

    def add(self, name, rid=None, admin=False, microsoft=False, disabled=False):
        rid = rid or self._rid()
        sid = f"{MACHINE}-{rid}"
        self.users[name.casefold()] = {
            "name": name,
            "sid": sid,
            "rid": rid,
            "full_name": "",
            "description": "",
            "disabled": disabled,
            "never_expires": False,
            "must_change": False,
            "expires": None,
            "microsoft": microsoft,
            "password": None,
        }
        self.profiles.add(sid)
        if admin:
            self.groups["administrators"]["members"].add(sid)
        return sid

    def _rid(self):
        self.next_rid += 1
        return self.next_rid

    def _check(self, op):
        if op in self.fail:
            raise AccountError(self.fail[op])

    def _u(self, name):
        u = self.users.get(name.casefold())
        if u is None:
            raise AccountError("the account doesn't exist")
        return u

    def get(self, name):
        u = self.users.get(name.casefold())
        if u is None:
            return None
        return Account(
            name=u["name"],
            sid=u["sid"],
            rid=u["rid"],
            full_name=u["full_name"],
            description=u["description"],
            disabled=u["disabled"],
            password_never_expires=u["never_expires"],
            must_change_password=u["must_change"],
            expires=u["expires"],
            microsoft_account=u["microsoft"],
        )

    def create(self, name, password, full_name, description):
        self._check("create")
        sid = self.add(name)
        self.profiles.discard(sid)  # no profile until the first sign-in
        self.users[name.casefold()].update(full_name=full_name, description=description, password=password)
        self.groups["users"]["members"].add(sid)
        self.log.append(("create", name))

    def set_password(self, name, password):
        self._check("set_password")
        self._u(name)["password"] = password
        self.log.append(("set_password", name))

    def set_full_name(self, name, value):
        self._u(name)["full_name"] = value

    def set_description(self, name, value):
        self._u(name)["description"] = value

    def set_disabled(self, name, value):
        self._u(name)["disabled"] = value
        self.log.append(("disabled", name, value))

    def set_password_never_expires(self, name, on):
        self._u(name)["never_expires"] = on

    def set_must_change_password(self, name, on):
        self._u(name)["must_change"] = on

    def set_expires(self, name, value):
        self._u(name)["expires"] = value

    def delete(self, name):
        u = self.users.pop(name.casefold())
        for g in self.groups.values():
            g["members"].discard(u["sid"])
        self.log.append(("delete", name))

    def group_sid(self, name):
        g = self.groups.get(name.casefold())
        return g["sid"] if g else None

    def members(self, group):
        return set(self.groups[group.casefold()]["members"])

    def add_member(self, group, sid):
        self._check("add_member")
        g = self.groups.get(group.casefold())
        if g is None:
            raise AccountError("the group doesn't exist")
        g["members"].add(sid)
        self.log.append(("add_member", g["name"], sid))

    def remove_member(self, group, sid):
        self.groups[group.casefold()]["members"].discard(sid)
        self.log.append(("remove_member", group, sid))

    def create_group(self, name):
        sid = f"{MACHINE}-{self._rid()}"
        self.groups[name.casefold()] = {"name": name, "sid": sid, "members": set()}
        self.log.append(("create_group", name))
        return sid

    def delete_group(self, name):
        del self.groups[name.casefold()]
        self.log.append(("delete_group", name))

    def enabled_admins(self):
        enabled = {u["sid"] for u in self.users.values() if not u["disabled"]}
        return self.groups["administrators"]["members"] & enabled

    def sessions(self, name):
        return list(self.session_list.get(name.casefold(), []))

    def sign_out(self, session_id):
        for ids in self.session_list.values():
            if session_id in ids:
                ids.remove(session_id)
        self.log.append(("sign_out", session_id))

    def delete_profile(self, sid):
        self.profiles.discard(sid)
        self.log.append(("delete_profile", sid))


PID1 = "11111111-1111-4111-8111-111111111111"
PID2 = "22222222-2222-4222-8222-222222222222"


@pytest.fixture
def machine():
    m = FakeMachine()
    m.add("Administrator", rid=500, disabled=True)
    m.add("owner", admin=True)
    return m


class Harness:
    def __init__(self, machine, agent_key, config=None, protected=("owner",)):
        self.machine = machine
        self.key = agent_key
        self.config = config or Config(allowed_groups=("Remote Desktop Users",), never_touch=("backup",))
        self.managed: dict = {}
        self.managed_groups: dict = {}
        self.protected = protected
        self.generation = 0

    def seal(self, user, value, pid=PID1):
        return {"id": pid, "sealed": _seal(self.key, value, user, pid), "force_change": False}

    def apply(self, users=(), deleted=(), groups=()):
        self.generation += 1
        doc = wdoc.parse(_doc(users, deleted, groups, generation=self.generation), host_id=HOST)
        applier = WindowsApplier(
            self.config,
            self.managed,
            lambda sealed, user, pid: seal.open_password(sealed, self.key, HOST, user, pid),
            accounts=self.machine,
            managed_groups=self.managed_groups,
            protected=self.protected,
            sleep=lambda s: None,
        )
        results = applier.apply(doc)
        return {r["name"]: r for r in results}, {r["name"]: r for r in applier.group_results}


@pytest.fixture
def h(machine, agent_key):
    return Harness(machine, agent_key)


def test_create_with_password_and_settings(h):
    user = _user(
        full_name="Alice A",
        description="Front desk",
        groups=["Remote Desktop Users"],
        expires="2027-03-01",
        password={**h.seal("alice", "S3cret-pass!"), "force_change": True},
    )
    results, _ = h.apply([user])
    assert results == {"alice": {"name": "alice", "status": "applied"}}
    u = h.machine.users["alice"]
    assert u["password"] == "S3cret-pass!"
    assert u["must_change"] and u["expires"] == "2027-03-01" and u["description"] == "Front desk"
    assert u["sid"] in h.machine.groups["remote desktop users"]["members"]
    assert u["sid"] in h.machine.groups["users"]["members"]
    assert u["sid"] not in h.machine.groups["administrators"]["members"]
    assert h.managed["alice"]["sid"] == u["sid"]
    assert h.managed["alice"]["password_id"] == PID1
    assert "S3cret" not in json.dumps(h.managed)  # the password is never stored

    # Applying the same document again changes nothing.
    h.machine.log.clear()
    assert h.apply([user]) == ({}, {})
    assert h.machine.log == []


def test_created_without_a_password_gets_one_nobody_knows(h):
    h.apply([_user()])
    password = h.machine.users["alice"]["password"]
    assert len(password) == 32
    assert h.managed["alice"]["password_id"] is None


def test_password_change_and_policy_failure(h):
    h.apply([_user(password=h.seal("alice", "first-Pass1"))])
    h.machine.fail["set_password"] = "the password doesn't meet this machine's password policy"
    results, _ = h.apply([_user(password=h.seal("alice", "short", PID2))])
    assert results["alice"]["status"] == "failed"
    assert "password policy" in results["alice"]["error"]
    assert h.machine.users["alice"]["password"] == "first-Pass1"
    assert h.managed["alice"]["password_id"] == PID1  # retried next time
    del h.machine.fail["set_password"]
    results, _ = h.apply([_user(password=h.seal("alice", "second-Pass2", PID2))])
    assert results["alice"]["status"] == "applied"
    assert h.machine.users["alice"]["password"] == "second-Pass2"


def test_password_sealed_for_another_user_fails(h):
    results, _ = h.apply([_user(password=h.seal("bob", "x-Pass-123"))])
    assert results["alice"]["status"] == "failed"
    assert "decrypted" in results["alice"]["error"]


def test_force_change_with_never_expires_is_refused(h):
    pw = {**h.seal("alice", "S3cret-pass!"), "force_change": True}
    results, _ = h.apply([_user(password=pw, password_never_expires=True)])
    assert "can't be combined" in results["alice"]["error"]
    assert "alice" not in h.machine.users


def test_admin_switch_and_last_admin_rule(h):
    h.apply([_user(admin=True)])
    sid = h.machine.users["alice"]["sid"]
    assert sid in h.machine.groups["administrators"]["members"]
    results, _ = h.apply([_user(admin=False)])
    assert results["alice"]["status"] == "applied"
    assert sid not in h.machine.groups["administrators"]["members"]

    # alice the only enabled admin: she can't be demoted, disabled or deleted.
    h.apply([_user(admin=True)])
    h.machine.groups["administrators"]["members"].discard(h.machine.users["owner"]["sid"])
    for change in ({"admin": False}, {"disabled": True}):
        results, _ = h.apply([_user(**{"admin": True, **change})])
        assert "only enabled administrator" in results["alice"]["error"]
    results, _ = h.apply([], deleted=[{"name": "alice", "remove_profile": False, "sign_out": False, "since": 1}])
    assert "only enabled administrator" in results["alice"]["error"]
    assert "alice" in h.machine.users and not h.machine.users["alice"]["disabled"]


def test_groups_must_be_allowed_and_exist(h):
    results, _ = h.apply([_user(groups=["Backup Operators"])])
    assert "not allowed by agent.conf" in results["alice"]["error"]
    assert "alice" not in h.machine.users
    h.config = Config(allowed_groups=("Remote Desktop Users", "Hyper-V Administrators"))
    results, _ = h.apply([_user(groups=["Hyper-V Administrators"])])
    assert "does not exist on this machine" in results["alice"]["error"]


def test_group_memberships_change_only_what_changed(h):
    h.apply([_user(groups=["devs", "Remote Desktop Users"])], groups=[{"name": "devs", "reapply": None}])
    sid = h.machine.users["alice"]["sid"]
    assert sid in h.machine.groups["devs"]["members"]
    h.machine.log.clear()
    results, _ = h.apply([_user(groups=["devs"])], groups=[{"name": "devs", "reapply": None}])
    assert results["alice"]["status"] == "applied"
    assert h.machine.log == [("remove_member", "Remote Desktop Users", sid)]


def test_app_groups_are_created_and_deleted(h):
    _, groups = h.apply([], groups=[{"name": "devs", "reapply": None}])
    assert groups == {"devs": {"name": "devs", "status": "applied"}}
    sid = h.managed_groups["devs"]["sid"]
    assert h.machine.groups["devs"]["sid"] == sid
    _, groups = h.apply([])
    assert groups["devs"]["status"] == "applied"
    assert "devs" not in h.machine.groups and h.managed_groups == {}


def test_app_cant_take_over_existing_or_builtin_groups(h):
    h.machine.create_group("finance")
    _, groups = h.apply([], groups=[{"name": "finance", "reapply": None}, {"name": "Guests", "reapply": None}])
    assert "already exists" in groups["finance"]["error"]
    assert "built-in group" in groups["Guests"]["error"]


@pytest.mark.parametrize(
    "name, setup, message",
    [
        ("owner", None, "protected"),
        ("backup", lambda m: m.add("backup"), "protected"),
        ("svc", lambda m: m.add("svc", rid=999), "built-in account"),
        ("msuser", lambda m: m.add("msuser", microsoft=True), "Microsoft account"),
        ("unknown", lambda m: m.add("unknown", microsoft=None), "Microsoft account"),
        ("dave", lambda m: m.add("dave"), "isn't managed by the app"),
    ],
)
def test_accounts_the_app_must_not_touch(h, name, setup, message):
    if setup:
        setup(h.machine)
    adopted = message != "isn't managed by the app" and name not in ("owner", "backup")
    results, _ = h.apply([_user(name, adopted=adopted)])
    assert message in results[name]["error"]
    assert name not in h.managed


def test_adopt_keeps_the_password_and_takes_over(h):
    sid = h.machine.add("dave")
    h.machine.users["dave"]["password"] = "his own"
    results, _ = h.apply([_user("dave", adopted=True, full_name="Dave D", groups=["Remote Desktop Users"])])
    assert results["dave"]["status"] == "applied"
    assert h.managed["dave"]["sid"] == sid
    assert h.machine.users["dave"]["password"] == "his own"
    assert h.machine.users["dave"]["full_name"] == "Dave D"
    assert sid in h.machine.groups["remote desktop users"]["members"]


def test_adopting_a_missing_account_fails(h):
    results, _ = h.apply([_user("ghost", adopted=True)])
    assert "does not exist" in results["ghost"]["error"]


def test_recreated_account_is_left_alone(h):
    h.apply([_user()])
    h.machine.delete("alice")
    h.machine.add("alice")  # same name, new SID
    results, _ = h.apply([_user(full_name="changed")])
    assert "SID changed" in results["alice"]["error"]
    assert h.machine.users["alice"]["full_name"] == ""


def test_removed_by_hand_is_not_recreated_until_reapplied(h):
    h.apply([_user()])
    old = h.managed["alice"]["sid"]
    h.machine.delete("alice")
    results, _ = h.apply([_user()])
    assert "removed on the machine" in results["alice"]["error"]
    results, _ = h.apply([_user(reapply=1)])
    assert results["alice"]["status"] == "applied"
    assert h.managed["alice"]["sid"] != old


def test_reapply_makes_the_account_match_again(h):
    h.apply([_user(groups=["Remote Desktop Users"])])
    h.machine.users["alice"]["full_name"] = "edited by hand"
    h.machine.users["alice"]["disabled"] = True
    assert h.apply([_user(groups=["Remote Desktop Users"])]) == ({}, {})  # drift is not undone silently
    results, _ = h.apply([_user(groups=["Remote Desktop Users"], reapply=7)])
    assert results["alice"]["status"] == "applied"
    assert h.machine.users["alice"]["full_name"] == "Alice A"
    assert not h.machine.users["alice"]["disabled"]
    assert h.managed["alice"]["reapplied"] == 7
    assert h.apply([_user(groups=["Remote Desktop Users"], reapply=7)]) == ({}, {})


def test_case_change_keeps_one_record(h):
    h.apply([_user("alice")])
    results, _ = h.apply([_user("Alice", full_name="New")])
    assert results["Alice"]["status"] == "applied"
    assert list(h.managed) == ["Alice"]


def test_delete_keeps_the_profile_unless_asked(h):
    h.apply([_user(), _user("bob")])
    for name in ("alice", "bob"):
        h.machine.profiles.add(h.machine.users[name]["sid"])
    alice, bob = h.machine.users["alice"]["sid"], h.machine.users["bob"]["sid"]
    results, _ = h.apply(
        [],
        deleted=[
            {"name": "alice", "remove_profile": False, "sign_out": False, "since": 2},
            {"name": "bob", "remove_profile": True, "sign_out": False, "since": 2},
        ],
    )
    assert {r["status"] for r in results.values()} == {"applied"}
    assert "alice" not in h.machine.users and "bob" not in h.machine.users
    assert alice in h.machine.profiles and bob not in h.machine.profiles
    assert h.machine.log.index(("delete_profile", bob)) < h.machine.log.index(("delete", "bob"))
    assert h.managed == {}


def test_delete_signed_in_account_needs_sign_out(h):
    h.apply([_user()])
    h.machine.session_list["alice"] = [3]
    gone = {"name": "alice", "remove_profile": False, "sign_out": False, "since": 2}
    results, _ = h.apply([], deleted=[gone])
    assert "signed in" in results["alice"]["error"]
    assert "alice" in h.machine.users
    results, _ = h.apply([], deleted=[{**gone, "sign_out": True}])
    assert results["alice"]["status"] == "applied"
    assert ("sign_out", 3) in h.machine.log and "alice" not in h.machine.users


def test_delete_never_touches_a_recreated_account(h):
    h.apply([_user()])
    h.machine.delete("alice")
    h.machine.add("alice")
    results, _ = h.apply([])
    assert results["alice"]["status"] == "applied"  # stops managing it
    assert "alice" in h.machine.users and h.managed == {}


def test_one_failure_does_not_stop_the_rest(h):
    h.machine.add("dave")
    results, _ = h.apply([_user("dave"), _user("erin")])
    assert results["dave"]["status"] == "failed"
    assert results["erin"]["status"] == "applied"


def test_create_failure_leaves_nothing_managed(h):
    h.machine.fail["create"] = "access denied (the agent must run as LocalSystem)"
    results, _ = h.apply([_user()])
    assert "access denied" in results["alice"]["error"]
    assert h.managed == {}


# --- drift (W-14) --------------------------------------------------------------------------

from pm_agent.windows import drift as wdrift  # noqa: E402


def _inventory(machine: FakeMachine) -> dict:
    """What windows/inventory.py would report for the fake machine (the fields drift reads)."""
    users = []
    for u in machine.users.values():
        groups = [g["name"] for g in machine.groups.values() if u["sid"] in g["members"]]
        users.append(
            {
                "name": u["name"],
                "sid": u["sid"],
                "full_name": u["full_name"],
                "description": u["description"],
                "disabled": u["disabled"],
                "admin": u["sid"] in machine.groups["administrators"]["members"],
                "groups": groups,
                "expires": u["expires"],
                "password_never_expires": u["never_expires"],
            }
        )
    groups = [{"name": g["name"], "sid": g["sid"]} for g in machine.groups.values()]
    return {"users": users, "groups": groups}


def _drift(h) -> dict:
    return wdrift.compute(h.managed, h.managed_groups, _inventory(h.machine), allowed_groups=h.config.allowed_groups)


def test_no_drift_after_applying(h):
    h.apply(
        [_user(groups=["devs", "Remote Desktop Users"], admin=True, expires="2027-01-01", description="d")],
        groups=[{"name": "devs", "reapply": None}],
    )
    assert _drift(h) == {"users": {}, "groups": {}}


def test_hand_changes_are_drift(h):
    h.apply([_user(groups=["Remote Desktop Users"])], groups=[{"name": "devs", "reapply": None}])
    u = h.machine.users["alice"]
    u.update(full_name="Changed", disabled=True, never_expires=True, expires="2026-12-31")
    h.machine.groups["administrators"]["members"].add(u["sid"])
    h.machine.groups["remote desktop users"]["members"].discard(u["sid"])
    h.machine.groups["devs"]["members"].add(u["sid"])
    h.machine.groups["backup operators"] = {"name": "Backup Operators", "sid": "S-1-5-32-551", "members": {u["sid"]}}
    items = {i["field"]: (i["expected"], i["actual"]) for i in _drift(h)["users"]["alice"]}
    assert items == {
        "full_name": ("Alice A", "Changed"),
        "disabled": (False, True),
        "password_never_expires": (False, True),
        "admin": (False, True),
        "expires": (None, "2026-12-31"),
        "groups": (["Remote Desktop Users"], ["devs"]),  # Backup Operators isn't the app's business
    }


def test_password_changes_are_not_drift(h):
    h.apply([_user(password=h.seal("alice", "First-pass-1"))])
    h.machine.users["alice"].update(password="changed by the user", must_change=True)
    assert _drift(h)["users"] == {}


def test_deleted_or_recreated_is_drift(h):
    h.apply([_user(), _user("bob")], groups=[{"name": "devs", "reapply": None}])
    h.machine.delete("alice")
    h.machine.delete("bob")
    h.machine.add("bob")
    h.machine.delete_group("devs")
    found = _drift(h)
    assert found["users"]["alice"] == [{"field": "exists", "expected": True, "actual": False}]
    assert found["users"]["bob"][0]["field"] == "sid"
    assert found["groups"]["devs"] == [{"field": "exists", "expected": True, "actual": False}]


def test_unknown_settings_are_not_drift_until_applied(h):
    h.machine.add("dave")
    h.managed["dave"] = {"sid": h.machine.users["dave"]["sid"], "adopted": True}
    unknown = {"full_name": None, "description": None, "disabled": None, "expires": "?", "never_expires": None}
    h.managed["dave"].update(unknown, admin=None)
    h.machine.users["dave"]["disabled"] = True
    assert _drift(h)["users"] == {}


def test_reapply_clears_drift_and_accepting_records_the_machine(h):
    h.apply([_user(groups=["Remote Desktop Users"])])
    h.machine.users["alice"]["full_name"] = "By hand"
    assert _drift(h)["users"]["alice"]
    h.apply([_user(groups=["Remote Desktop Users"], reapply=5)])  # re-apply: the app's value wins
    assert h.machine.users["alice"]["full_name"] == "Alice A" and _drift(h)["users"] == {}
    h.machine.users["alice"]["full_name"] = "By hand"
    h.apply([_user(full_name="By hand", groups=["Remote Desktop Users"], reapply=6)])  # accept
    assert _drift(h)["users"] == {}


def test_adopted_account_has_no_drift(h):
    sid = h.machine.add("Priya Shah")
    h.machine.groups["remote desktop users"]["members"].add(sid)
    h.machine.users["priya shah"]["full_name"] = "Priya"
    results, _ = h.apply([_user("Priya Shah", adopted=True, full_name="Priya", groups=["Remote Desktop Users"])])
    assert results["Priya Shah"]["status"] == "applied"
    assert _drift(h)["users"] == {}
