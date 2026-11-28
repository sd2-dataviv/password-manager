"""Signed documents and sealed password hashes (NFR-1)."""

import json
import uuid

import pytest
from conftest import doc_user, doc_user_v1, make_doc, sign

from pm_agent import document, keys, seal

HOST = "8f0c2a5e-0000-4000-8000-000000000001"
HASH = "$6$saltsalt$" + "a" * 86


@pytest.fixture
def admin_key():
    return keys.generate_agent_key()


def test_valid_document_verifies_and_parses(admin_key):
    pid = str(uuid.uuid4())
    text = make_doc(
        HOST,
        3,
        [doc_user("alice", password={"id": pid, "sealed_hash": "v1.AAAA.BBBB.CCCC", "force_change": True})],
        [{"name": "bob", "remove_home": True, "kill_sessions": False, "since": 2}],
    )
    document.verify_signature(admin_key.public_key(), text, sign(admin_key, text))
    doc = document.parse(text, host_id=HOST)
    assert doc.generation == 3
    assert doc.users[0].name == "alice" and doc.users[0].password.id == pid
    assert doc.deleted[0].remove_home is True


def test_signature_from_another_key_is_rejected(admin_key):
    text = make_doc(HOST, 1, [doc_user("alice")])
    other = keys.generate_agent_key()
    with pytest.raises(document.DocumentError, match="pinned admin key"):
        document.verify_signature(admin_key.public_key(), text, sign(other, text))


def test_any_change_to_the_text_breaks_the_signature(admin_key):
    text = make_doc(HOST, 1, [doc_user("alice")])
    sig = sign(admin_key, text)
    with pytest.raises(document.DocumentError):
        document.verify_signature(admin_key.public_key(), text.replace('"locked":false', '"locked":true'), sig)


def test_document_for_another_machine_is_rejected():
    with pytest.raises(document.DocumentError, match="different machine"):
        document.parse(make_doc(str(uuid.uuid4()), 1), host_id=HOST)


@pytest.mark.parametrize(
    "user",
    [
        doc_user("root;id"),
        doc_user("Alice"),
        doc_user("alice", gecos="x:0:0"),
        doc_user("alice", shell="bash"),
        doc_user("alice", locked="yes"),
        doc_user("alice", locked=1),
        doc_user("alice", admin=True),  # a field from a newer version: reject, don't ignore
        doc_user("alice", groups=["sudo"]),
        doc_user("alice", groups=["docker", "docker"]),
        doc_user("alice", groups=["Docker"]),
        doc_user("alice", expires="2027-02-30"),
        doc_user("alice", expires="tomorrow"),
        doc_user("alice", max_days=0),
        doc_user("alice", warn_days=-1),
        doc_user(
            "alice",
            ssh_keys=['command="sh" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'],
        ),
        doc_user("alice", ssh_keys=["ssh-dss AAAAB3NzaC1kc3M="]),
        doc_user("alice", password={"id": "not-a-uuid", "sealed_hash": "v1.A.B.C", "force_change": False}),
    ],
    ids=[
        "metachar",
        "uppercase",
        "gecos-colon",
        "relative-shell",
        "string-bool",
        "int-bool",
        "unknown-field",
        "sudo-as-group",
        "duplicate-group",
        "uppercase-group",
        "impossible-date",
        "not-a-date",
        "zero-max-days",
        "negative-warn-days",
        "key-with-options",
        "dsa-key",
        "bad-id",
    ],
)
def test_strict_parsing(user):
    with pytest.raises(document.DocumentError):
        document.parse(make_doc(HOST, 1, [user]), host_id=HOST)


def test_duplicate_keys_and_names_are_rejected():
    text = make_doc(HOST, 1, [doc_user("alice")])
    with pytest.raises(document.DocumentError, match="duplicate key"):
        document.parse(text.replace('"v":2', '"v":2,"v":2'), host_id=HOST)
    with pytest.raises(document.DocumentError, match="only once"):
        document.parse(make_doc(HOST, 1, [doc_user("alice"), doc_user("alice")]), host_id=HOST)


def test_newer_document_version_is_rejected():
    data = json.loads(make_doc(HOST, 1))
    data["v"] = 3
    with pytest.raises(document.DocumentError, match="version"):
        document.parse(json.dumps(data), host_id=HOST)


def test_version_1_documents_still_parse_with_no_access_settings():
    doc = document.parse(make_doc(HOST, 1, [doc_user_v1("alice")], version=1), host_id=HOST)
    alice = doc.users[0]
    assert (alice.sudo, alice.groups, alice.ssh_keys, alice.expires, alice.max_days) == (False, (), (), None, None)
    assert doc.groups == ()
    # ...but version 1 can't carry version 2 fields, and version 2 must carry all of them.
    with pytest.raises(document.DocumentError):
        document.parse(make_doc(HOST, 1, [doc_user("alice")], version=1), host_id=HOST)
    with pytest.raises(document.DocumentError):
        document.parse(make_doc(HOST, 1, [doc_user_v1("alice")], version=2), host_id=HOST)


def test_version_2_access_settings_and_groups():
    key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice@laptop"
    user = doc_user(
        "alice", sudo=True, groups=["users", "deploy"], ssh_keys=[key], expires="2027-06-30", max_days=90, warn_days=7
    )
    doc = document.parse(make_doc(HOST, 1, [user], groups=["deploy", {"name": "ops", "gid": 4000}]), host_id=HOST)
    alice = doc.users[0]
    assert alice.groups == ("deploy", "users") and alice.all_groups == {"sudo", "deploy", "users"}
    assert alice.ssh_keys == (key,) and alice.expires == "2027-06-30"
    assert (alice.max_days, alice.warn_days) == (90, 7)
    assert doc.groups == (document.Group("deploy", None), document.Group("ops", 4000))
    for bad in (["deploy", "deploy"], [{"name": "ops", "gid": 999}], [{"name": "Ops", "gid": None}]):
        with pytest.raises(document.DocumentError):
            document.parse(make_doc(HOST, 1, [], groups=bad), host_id=HOST)


# --- Sealing -------------------------------------------------------------------------------


def test_seal_round_trip():
    agent = keys.generate_agent_key()
    pid = str(uuid.uuid4())
    sealed = seal.seal_hash(HASH, agent.public_key(), HOST, "alice", pid)
    assert HASH not in sealed
    assert seal.open_hash(sealed, agent, HOST, "alice", pid) == HASH


@pytest.mark.parametrize("field", ["host", "user", "password_id", "agent_key"])
def test_sealed_hash_is_bound_to_machine_user_and_password(field):
    agent = keys.generate_agent_key()
    pid = str(uuid.uuid4())
    sealed = seal.seal_hash(HASH, agent.public_key(), HOST, "alice", pid)
    args = {"host": HOST, "user": "alice", "password_id": pid, "agent_key": agent}
    args[field] = keys.generate_agent_key() if field == "agent_key" else str(uuid.uuid4())
    with pytest.raises(seal.SealError):
        seal.open_hash(sealed, args["agent_key"], args["host"], args["user"], args["password_id"])


def test_only_sha512_crypt_hashes_are_accepted():
    agent = keys.generate_agent_key()
    pid = str(uuid.uuid4())
    for bad in ["plaintext-password", "$1$md5$abcdefghijklmnopqrstuv", "$6$salt$short", HASH + "\nroot::0:0"]:
        sealed = seal.seal_hash(bad, agent.public_key(), HOST, "alice", pid)
        with pytest.raises(seal.SealError, match="not a SHA-512-crypt"):
            seal.open_hash(sealed, agent, HOST, "alice", pid)


# Sealed in the browser (frontend/src/lib/seal.ts) to this throwaway agent key; the hash is the
# browser's SHA-512-crypt of "Correct-horse-battery-42" (frontend/src/lib/sha512crypt.ts).
BROWSER = {
    "pkcs8": "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgkqZk4hxBB4l2ilEjv2aWxX11U3GEQUfY/Ubdu84m+oahRANCAARupDKz"
    "SeIluQb52UK76wK7Cj3BTh5W+tIjUVYJzzYewYyqTMh7osMi1VPOnofxTuzokq8jPgSRRh3sNMUQr9o3",
    "password_id": "3b241101-e2bb-4255-8caf-4136c566a962",
    "sealed": "v1.MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEYjfctKoHqfVhFAsnNrOOmp1eQ7iavhUVF50MImomS4NUdMP+F0vjWJsm0kfXDOGw"
    "uILJiNAbyHcWnDYPardEaQ==.vLJ/GY6MrXnUJjC4.fPbvfdm8Drf5aMAqygr/uzd3dvyMXQXTB7tu9KWSJQkoLT/3NVRVulr4YHEQqKa4uSe62ZGL"
    "c3dhkGW3VGel8pqZOdh+aL9aSog4dopEVclSm/C9U76koH9WWfR85vwFaG15yzAJmP5SOH3HFfDg2vatMCn+x2LhmW8F8RScdHDYYoTQkdDm",
}


def test_opens_hash_sealed_by_the_browser_and_glibc_accepts_it():
    import base64
    import warnings

    from cryptography.hazmat.primitives import serialization

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        import crypt  # removed in Python 3.13; Ubuntu 22.04/24.04 ship 3.10/3.12

    agent = serialization.load_der_private_key(base64.b64decode(BROWSER["pkcs8"]), password=None)
    value = seal.open_hash(BROWSER["sealed"], agent, HOST, "alice", BROWSER["password_id"])
    assert value.startswith("$6$rounds=50000$")
    assert crypt.crypt("Correct-horse-battery-42", value) == value
    assert crypt.crypt("Correct-horse-battery-43", value) != value
