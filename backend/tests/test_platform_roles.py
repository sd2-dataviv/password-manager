"""Platform mode roles (app/roles.py): admins by email, shared machines, every vault, assigned passwords."""

import uuid

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from app.config import Settings, get_settings
from app.main import app
from app.routers import platform_auth

from .conftest import b64, envelope
from .test_hosts import spki_b64
from .test_platform import USERS, auth_url, bearer, sign_in  # noqa: F401  (auth_url is a fixture)


@pytest.fixture
def roles(auth_url):  # noqa: F811
    # Alice and Bob are admins (case doesn't matter); the user without an email is not.
    settings = Settings(
        auth_mode="platform", platform_auth_url=auth_url, admin_emails=" ALICE@example.com,bob@example.com "
    )
    app.dependency_overrides[get_settings] = lambda: settings
    platform_auth._cache.clear()
    yield settings
    app.dependency_overrides.pop(get_settings, None)


def passphrase_key() -> dict:
    return {
        "public_key": spki_b64(ec.generate_private_key(ec.SECP256R1())),
        "protected_private_key": envelope(),
        "kdf_salt": b64(16),
        "kdf_iterations": 600_000,
    }


def test_roles_come_from_admin_emails(client, roles):
    assert sign_in(client, "tok-alice")["role"] == "admin"  # Alice@Example.com
    assert sign_in(client, "tok-bob")["role"] == "admin"
    assert sign_in(client, "tok-noemail")["role"] == "user"


def test_only_admins_manage_machines_and_see_activity(client, roles):
    user = bearer(sign_in(client, "tok-noemail"))
    for method, path in [
        ("get", "/api/hosts"),
        ("get", "/api/signing-key"),
        ("get", "/api/audit"),
        ("post", "/api/hosts/enrollment-tokens"),
        ("get", "/api/admin/users"),
    ]:
        assert getattr(client, method)(path, headers=user).status_code == 403, path
    admin = bearer(sign_in(client, "tok-alice"))
    assert client.get("/api/hosts", headers=admin).json() == []
    assert client.get("/api/signing-key", headers=admin).status_code == 404  # none yet


def test_admins_share_one_set_of_machines(client, roles):
    alice = bearer(sign_in(client, "tok-alice"))
    bob = bearer(sign_in(client, "tok-bob"))
    key = passphrase_key()
    created = client.put("/api/signing-key", json=key, headers=alice)
    assert created.status_code == 201, created.text
    shared = client.get("/api/signing-key", headers=bob).json()
    assert (shared["public_key"], shared["kdf_salt"], shared["kdf_iterations"]) == (
        key["public_key"],
        key["kdf_salt"],
        600_000,
    )
    token = client.post("/api/hosts/enrollment-tokens", json={"name": "web-01"}, headers=bob)
    assert token.status_code == 201
    # The agent API is open in platform mode (agents authenticate with their own tokens).
    assert client.get("/api/agent/state").status_code == 401
    trail = client.get("/api/audit", headers=alice).json()
    assert [(e["action"], e["actor_email"]) for e in trail] == [
        ("enrollment_token.created", "bob@example.com"),
        ("signing_key.created", "alice@example.com"),
    ]


def test_platform_signing_key_must_be_passphrase_protected(client, roles):
    admin = bearer(sign_in(client, "tok-alice"))
    plain = {"public_key": spki_b64(ec.generate_private_key(ec.SECP256R1())), "protected_private_key": envelope()}
    resp = client.put("/api/signing-key", json=plain, headers=admin)
    assert resp.status_code == 422 and "passphrase" in resp.json()["detail"]


def test_password_mode_signing_key_takes_no_passphrase(client, make_account):
    acct = make_account()
    resp = client.put("/api/signing-key", json=passphrase_key(), headers=acct.headers)
    assert resp.status_code == 422


def test_admins_read_and_edit_every_vault_and_it_is_logged(client, roles):
    user_session = sign_in(client, "tok-noemail")
    user = bearer(user_session)
    item_id = str(uuid.uuid4())
    assert client.post("/api/vault/items", json={"id": item_id, "data": envelope()}, headers=user).status_code == 201

    admin = bearer(sign_in(client, "tok-alice"))
    listed = {u["email"]: u for u in client.get("/api/admin/users", headers=admin).json()}
    assert set(listed) == {"alice@example.com", "user-44@workflowhub.invalid"}  # no organization account
    target = listed["user-44@workflowhub.invalid"]
    assert (target["role"], target["item_count"], target["assigned_count"]) == ("user", 1, 0)

    vault = client.get(f"/api/admin/users/{target['id']}/vault", headers=admin).json()
    assert vault["vault_key"] == user_session["vault_key"]  # the same key the user's browser uses
    assert [i["id"] for i in vault["items"]] == [item_id]
    changed = client.put(
        f"/api/admin/users/{target['id']}/items/{item_id}", json={"data": envelope(), "revision": 1}, headers=admin
    )
    assert changed.status_code == 200 and changed.json()["revision"] == 2
    assert client.delete(f"/api/admin/users/{target['id']}/items/{item_id}", headers=admin).status_code == 204
    assert client.get("/api/vault/items", headers=user).json() == []

    trail = [(e["action"], e["actor_email"], e["target"]) for e in client.get("/api/audit", headers=admin).json()]
    who = ("alice@example.com", "user-44@workflowhub.invalid")
    assert trail == [
        ("vault.item_deleted", *who),
        ("vault.item_updated", *who),
        ("vault.opened", *who),
    ]


def test_assigned_passwords_are_read_only_for_their_owner(client, roles):
    user = bearer(sign_in(client, "tok-noemail"))
    admin = bearer(sign_in(client, "tok-alice"))
    [target] = [u for u in client.get("/api/admin/users", headers=admin).json() if u["role"] == "user"]
    item_id = str(uuid.uuid4())
    ref = "machine:8f0c:alice"
    given = client.post(
        f"/api/admin/users/{target['id']}/items",
        json={"id": item_id, "data": envelope(), "assigned": True, "assigned_ref": ref},
        headers=admin,
    )
    assert given.status_code == 201 and given.json()["assigned_by"] == "alice@example.com"

    [mine] = client.get("/api/vault/items", headers=user).json()
    assert mine["assigned_by"] == "alice@example.com"
    edit = client.put(f"/api/vault/items/{item_id}", json={"data": envelope(), "revision": 1}, headers=user)
    assert edit.status_code == 403 and "alice@example.com" in edit.json()["detail"]
    assert client.delete(f"/api/vault/items/{item_id}", headers=user).status_code == 403

    copies = client.get("/api/admin/assigned", params={"ref": ref}, headers=admin).json()
    assert [(c["email"], c["item_id"], c["revision"]) for c in copies] == [(target["email"], item_id, 1)]

    # The admin can hand it over: then it is the user's own, to change or delete.
    released = client.put(
        f"/api/admin/users/{target['id']}/items/{item_id}",
        json={"data": envelope(), "revision": 1, "assigned": False},
        headers=admin,
    )
    assert released.json()["assigned_by"] is None
    assert client.get("/api/admin/assigned", params={"ref": ref}, headers=admin).json() == []
    assert client.delete(f"/api/vault/items/{item_id}", headers=user).status_code == 204


def test_users_cannot_create_assigned_items_themselves(client, roles):
    user = bearer(sign_in(client, "tok-noemail"))
    item_id = str(uuid.uuid4())
    body = {"id": item_id, "data": envelope(), "assigned": True, "assigned_ref": "x"}
    assert client.post("/api/vault/items", json=body, headers=user).status_code == 201
    [item] = client.get("/api/vault/items", headers=user).json()
    assert item["assigned_by"] is None  # the extra fields are ignored


def test_reserved_platform_ids_cannot_sign_in(client, roles):
    USERS["tok-sneaky"] = {"sub": "__organization__", "email": "alice@example.com"}
    try:
        resp = client.post("/api/auth/platform-session", json={"token": "tok-sneaky"})
    finally:
        del USERS["tok-sneaky"]
    assert resp.status_code == 401


def test_admin_rights_follow_the_platform_email(client, roles):
    USERS["tok-dave"] = {"sub": "50", "email": "dave@example.com"}
    try:
        assert sign_in(client, "tok-dave")["role"] == "user"
        USERS["tok-dave"] = {"sub": "50", "email": "bob@example.com"}  # changed on the platform
        platform_auth._cache.clear()
        # bob@example.com is still free in this test, so the account takes it over: now an admin.
        assert sign_in(client, "tok-dave")["role"] == "admin"
    finally:
        del USERS["tok-dave"]
