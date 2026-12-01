"""PM_AUTH_MODE=platform: WorkflowHub sign-in against a fake auth service."""

import base64
import json
import threading
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from app.config import Settings, get_settings
from app.main import app
from app.routers import platform_auth

from .conftest import b64, envelope

# token -> user info the fake auth service returns
USERS = {
    "tok-alice": {"sub": "42", "email": "Alice@Example.com", "full_name": "Alice"},
    "tok-alice-2": {"sub": "42", "email": "alice@example.com", "full_name": "Alice"},
    "tok-bob": {"sub": "43", "email": "bob@example.com", "full_name": "Bob"},
    "tok-noemail": {"sub": "44"},
}
# email/password -> the platform token the fake auth service's /users/login hands out
PASSWORDS = {("alice@example.com", "alice-platform-pw"): "tok-alice"}


class _FakeAuth(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        info = USERS.get(self.headers.get("X-Auth-Token", ""))
        if self.path != "/api/tokens/details" or info is None:
            self.send_response(401)
            self.end_headers()
            return
        body = json.dumps(info).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        sent = json.loads(self.rfile.read(length) or b"{}")
        token = PASSWORDS.get((sent.get("email"), sent.get("password")))
        if self.path != "/api/users/login" or token is None:
            body, code = b'{"detail": "Invalid credentials"}', 401
        else:
            body, code = json.dumps({"access_token": token, "token_type": "bearer"}).encode(), 200
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def auth_url():
    server = HTTPServer(("127.0.0.1", 0), _FakeAuth)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/api"
    server.shutdown()


@pytest.fixture
def platform_mode(auth_url):
    settings = Settings(auth_mode="platform", platform_auth_url=auth_url)
    app.dependency_overrides[get_settings] = lambda: settings
    platform_auth._cache.clear()
    yield settings
    app.dependency_overrides.pop(get_settings, None)


def sign_in(client, token: str) -> dict:
    resp = client.post("/api/auth/platform-session", json={"token": token})
    assert resp.status_code == 200, resp.text
    return resp.json()


def bearer(session: dict) -> dict[str, str]:
    return {"Authorization": f"Bearer {session['token']}"}


def test_platform_routes_do_not_exist_in_password_mode(client):
    assert client.get("/api/auth/platform-config").status_code == 404
    assert client.post("/api/auth/platform-session", json={"token": "tok-alice"}).status_code == 404
    login = {"email": "alice@example.com", "password": "alice-platform-pw"}
    assert client.post("/api/auth/platform-login", json=login).status_code == 404


def test_platform_config_turns_on_the_gate(client, platform_mode):
    assert client.get("/api/auth/platform-config").json() == {"sso_enabled": True, "platform": True}


def test_platform_config_can_turn_off_the_gate(client, platform_mode):
    platform_mode.platform_gate = False
    assert client.get("/api/auth/platform-config").json() == {"sso_enabled": False, "platform": True}


def test_email_and_password_sign_in_reaches_the_same_account(client, platform_mode):
    by_token = sign_in(client, "tok-alice")
    login = {"email": " alice@example.com ", "password": "alice-platform-pw"}
    resp = client.post("/api/auth/platform-login", json=login)
    assert resp.status_code == 200, resp.text
    by_password = resp.json()
    assert by_password["email"] == by_token["email"] and by_password["vault_key"] == by_token["vault_key"]
    assert client.get("/api/auth/me", headers=bearer(by_password)).status_code == 200
    # Our own session token, never the platform's.
    assert by_password["token"] != "tok-alice"


def test_wrong_platform_password_is_401(client, platform_mode):
    login = {"email": "alice@example.com", "password": "wrong"}
    resp = client.post("/api/auth/platform-login", json=login)
    assert resp.status_code == 401 and resp.json()["detail"] == "Wrong email or password"


def test_platform_login_with_unreachable_auth_service_is_503(client, platform_mode):
    platform_mode.platform_auth_url = "http://127.0.0.1:9/api"
    login = {"email": "alice@example.com", "password": "alice-platform-pw"}
    assert client.post("/api/auth/platform-login", json=login).status_code == 503


def test_a_reloaded_page_resumes_its_session(client, platform_mode):
    session = sign_in(client, "tok-alice")
    resumed = client.get("/api/auth/platform-session", headers=bearer(session))
    assert resumed.status_code == 200, resumed.text
    assert resumed.json() == {k: session[k] for k in ("idle_timeout_seconds", "email", "vault_key", "role")}

    assert client.get("/api/auth/platform-session").status_code == 401
    assert client.post("/api/auth/logout", headers=bearer(session)).status_code == 204
    assert client.get("/api/auth/platform-session", headers=bearer(session)).status_code == 401


def test_password_routes_do_not_exist_in_platform_mode(client, platform_mode):
    assert client.post("/api/auth/prelogin", json={"email": "a@b.test"}).status_code == 404
    body = {
        "email": "a@b.test",
        "kdf_salt": b64(16),
        "kdf_iterations": 600_000,
        "auth_key": b64(32),
        "protected_vault_key": envelope(),
    }
    assert client.post("/api/auth/register", json=body).status_code == 404
    assert client.post("/api/auth/login", json={"email": "a@b.test", "auth_key": b64(32)}).status_code == 404


def test_sign_in_creates_user_and_returns_a_working_session(client, platform_mode):
    session = sign_in(client, "tok-alice")
    assert session["email"] == "alice@example.com"
    assert len(base64.b64decode(session["vault_key"])) == 32

    me = client.get("/api/auth/me", headers=bearer(session))
    assert me.status_code == 200 and me.json()["email"] == "alice@example.com"

    item = {"id": str(uuid.uuid4()), "data": envelope()}
    assert client.post("/api/vault/items", json=item, headers=bearer(session)).status_code == 201


def test_same_platform_user_gets_same_account_and_key(client, platform_mode):
    first = sign_in(client, "tok-alice")
    item = {"id": str(uuid.uuid4()), "data": envelope()}
    client.post("/api/vault/items", json=item, headers=bearer(first))

    second = sign_in(client, "tok-alice-2")  # new platform token, same user
    assert second["vault_key"] == first["vault_key"]
    items = client.get("/api/vault/items", headers=bearer(second)).json()
    assert [i["id"] for i in items] == [item["id"]]


def test_users_are_isolated(client, platform_mode):
    alice = sign_in(client, "tok-alice")
    bob = sign_in(client, "tok-bob")
    assert alice["vault_key"] != bob["vault_key"]
    client.post("/api/vault/items", json={"id": str(uuid.uuid4()), "data": envelope()}, headers=bearer(alice))
    assert client.get("/api/vault/items", headers=bearer(bob)).json() == []


def test_missing_email_gets_a_placeholder(client, platform_mode):
    assert sign_in(client, "tok-noemail")["email"] == "user-44@workflowhub.invalid"


def test_rejected_token_is_401(client, platform_mode):
    assert client.post("/api/auth/platform-session", json={"token": "forged"}).status_code == 401


def test_unreachable_auth_service_is_503(client, platform_mode):
    platform_mode.platform_auth_url = "http://127.0.0.1:9/api"  # nothing listens on port 9
    assert client.post("/api/auth/platform-session", json={"token": "tok-alice"}).status_code == 503


def test_unconfigured_auth_service_is_503(client, platform_mode):
    platform_mode.platform_auth_url = ""
    assert client.post("/api/auth/platform-session", json={"token": "tok-alice"}).status_code == 503
