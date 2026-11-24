from datetime import timedelta

from sqlalchemy import update

from app.db import SessionLocal
from app.models import AuthSession, utcnow

from .conftest import b64, envelope


def test_register_returns_session_and_account(client, make_account):
    acct = make_account("Alice@Example.com ")
    resp = client.get("/api/auth/me", headers=acct.headers)
    assert resp.status_code == 200
    assert resp.json()["email"] == "alice@example.com"  # normalised


def test_register_duplicate_email_is_rejected_case_insensitively(client, make_account):
    acct = make_account("alice@example.com")
    body = {**acct.registration, "email": "ALICE@example.com", "auth_key": b64(32)}
    assert client.post("/api/auth/register", json=body).status_code == 409


def test_register_validates_crypto_parameters(client):
    base = {
        "email": "bob@example.com",
        "kdf_salt": b64(16),
        "kdf_iterations": 600_000,
        "auth_key": b64(32),
        "protected_vault_key": envelope(),
    }
    assert client.post("/api/auth/register", json={**base, "kdf_iterations": 1000}).status_code == 422
    assert client.post("/api/auth/register", json={**base, "auth_key": "short"}).status_code == 422
    assert client.post("/api/auth/register", json={**base, "kdf_salt": b64(8)}).status_code == 422
    assert client.post("/api/auth/register", json={**base, "protected_vault_key": "plaintext"}).status_code == 422
    assert client.post("/api/auth/register", json={**base, "email": "not-an-email"}).status_code == 422


def test_prelogin_returns_real_params_for_known_user(client, make_account):
    acct = make_account()
    resp = client.post("/api/auth/prelogin", json={"email": acct.email})
    assert resp.json() == {"kdf_salt": acct.registration["kdf_salt"], "kdf_iterations": 600_000}


def test_prelogin_returns_stable_decoy_for_unknown_user(client):
    first = client.post("/api/auth/prelogin", json={"email": "ghost@example.com"}).json()
    second = client.post("/api/auth/prelogin", json={"email": "ghost@example.com"}).json()
    other = client.post("/api/auth/prelogin", json={"email": "ghost2@example.com"}).json()
    assert first == second
    assert first["kdf_salt"] != other["kdf_salt"]
    assert len(first["kdf_salt"]) == 24


def test_login_success_and_failure(client, make_account):
    acct = make_account()
    token = acct.login()
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 200

    bad = client.post("/api/auth/login", json={"email": acct.email, "auth_key": b64(32)})
    assert bad.status_code == 401
    unknown = client.post("/api/auth/login", json={"email": "nobody@example.com", "auth_key": b64(32)})
    assert unknown.status_code == 401
    assert bad.json()["detail"] == unknown.json()["detail"]


def test_login_locks_out_after_repeated_failures(client, make_account):
    acct = make_account()
    for _ in range(5):
        assert client.post("/api/auth/login", json={"email": acct.email, "auth_key": b64(32)}).status_code == 401
    locked = client.post("/api/auth/login", json={"email": acct.email, "auth_key": acct.auth_key})
    assert locked.status_code == 429
    assert "Retry-After" in locked.headers


def test_logout_revokes_token(client, make_account):
    acct = make_account()
    assert client.post("/api/auth/logout", headers=acct.headers).status_code == 204
    assert client.get("/api/auth/me", headers=acct.headers).status_code == 401


def test_requests_without_valid_token_are_rejected(client):
    assert client.get("/api/vault/items").status_code == 401
    assert client.get("/api/vault/items", headers={"Authorization": "Bearer nope"}).status_code == 401


def test_idle_session_expires(client, make_account):
    acct = make_account()
    with SessionLocal() as db:
        db.execute(update(AuthSession).values(last_seen_at=utcnow() - timedelta(minutes=16)))
        db.commit()
    assert client.get("/api/auth/me", headers=acct.headers).status_code == 401


def test_change_password_rotates_credentials_and_revokes_other_sessions(client, make_account):
    acct = make_account()
    other_token = acct.login()
    new_auth_key = b64(32)
    new_salt = b64(16)
    new_protected = envelope()

    wrong = client.post(
        "/api/auth/change-password",
        headers=acct.headers,
        json={
            "current_auth_key": b64(32),
            "new_kdf_salt": new_salt,
            "new_kdf_iterations": 700_000,
            "new_auth_key": new_auth_key,
            "new_protected_vault_key": new_protected,
        },
    )
    assert wrong.status_code == 403

    ok = client.post(
        "/api/auth/change-password",
        headers=acct.headers,
        json={
            "current_auth_key": acct.auth_key,
            "new_kdf_salt": new_salt,
            "new_kdf_iterations": 700_000,
            "new_auth_key": new_auth_key,
            "new_protected_vault_key": new_protected,
        },
    )
    assert ok.status_code == 204

    # Current session survives; the other device is signed out.
    assert client.get("/api/auth/me", headers=acct.headers).status_code == 200
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {other_token}"}).status_code == 401

    # Old auth key no longer works; new one does and returns the new key material.
    assert client.post("/api/auth/login", json={"email": acct.email, "auth_key": acct.auth_key}).status_code == 401
    resp = client.post("/api/auth/login", json={"email": acct.email, "auth_key": new_auth_key})
    assert resp.status_code == 200
    account = resp.json()["account"]
    assert account["kdf_salt"] == new_salt
    assert account["kdf_iterations"] == 700_000
    assert account["protected_vault_key"] == new_protected
