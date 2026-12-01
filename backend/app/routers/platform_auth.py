"""WorkflowHub sign-in (PM_AUTH_MODE=platform): no master password.

The browser gets a platform token (from WorkflowHub's gate, or the #sso_token its Open button adds)
and posts it here; we ask the platform's auth service who owns it, find or create our user row, and
return an app session plus the user's vault key. Without the gate (PM_PLATFORM_GATE=false) a user
can also sign in with their WorkflowHub email and password, which we pass to the auth service, and
a reloaded page resumes its app session. The platform token itself is never kept.

The vault key is derived on the server from PM_SECRET_KEY, so this mode is NOT zero-knowledge:
the server can read vaults.
"""

import hashlib
import json
import logging
import threading
import time
import urllib.error
import urllib.request

from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from ..config import Settings
from ..deps import AppSettings, Current, DbSession, platform_mode_only
from ..models import User
from ..ratelimit import rate_limit
from ..roles import role_of
from ..security import platform_vault_key
from .auth import create_session

router = APIRouter(prefix="/api/auth", tags=["platform-auth"])
log = logging.getLogger("password_manager.platform_auth")

_CACHE_SECONDS = 60
_cache: dict[str, tuple[float, dict]] = {}
_cache_lock = threading.Lock()


def _unauthorized() -> HTTPException:
    return HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or expired platform session")


def verify_platform_token(token: str, settings: Settings) -> dict:
    """Ask WorkflowHub's auth service who owns `token`. Cached briefly; tokens are never logged."""
    if not settings.platform_auth_url:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Platform sign-in is not configured")

    key = hashlib.sha256(token.encode()).hexdigest()
    now = time.monotonic()
    with _cache_lock:
        hit = _cache.get(key)
        if hit and hit[0] > now:
            return hit[1]

    url = settings.platform_auth_url.rstrip("/") + "/tokens/details"
    if not url.startswith(("http://", "https://")):
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Platform sign-in is misconfigured")
    headers = {"X-Auth-Token": token, "Accept": "application/json"}
    request = urllib.request.Request(url, headers=headers)  # noqa: S310 (scheme checked above)
    try:
        with urllib.request.urlopen(request, timeout=8) as response:  # noqa: S310 (scheme checked above)
            info = json.load(response)
    except urllib.error.HTTPError as exc:
        log.warning("Platform rejected a token (HTTP %s)", exc.code)
        raise _unauthorized() from None
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        log.exception("Platform auth service unavailable")
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Auth service unavailable") from None

    if not isinstance(info, dict) or not str(info.get("sub") or "").strip():
        raise _unauthorized()
    with _cache_lock:
        if len(_cache) > 1000:
            _cache.clear()
        _cache[key] = (now + _CACHE_SECONDS, info)
    return info


def _free_email(db: DbSession, email: str | None, user: User | None) -> str | None:
    """The platform email, if no other account uses it."""
    email = (email or "").strip().lower()[:254]
    if not email:
        return None
    owner = db.scalar(select(User.id).where(User.email == email))
    return email if owner is None or (user is not None and owner == user.id) else None


def _find_or_create_user(db: DbSession, platform_id: str, email: str | None) -> User:
    user = db.scalar(select(User).where(User.platform_id == platform_id))
    if user is not None:
        # Follow email changes on the platform: admin rights are granted by email (app/roles.py).
        fresh = _free_email(db, email, user)
        if fresh and fresh != user.email:
            user.email = fresh
            db.commit()
        return user
    email = _free_email(db, email, None) or f"user-{platform_id}@workflowhub.invalid"[:254]
    user = User(platform_id=platform_id, email=email)
    db.add(user)
    try:
        db.commit()
    except IntegrityError:  # the same user's first two requests raced; use the winner's row
        db.rollback()
        user = db.scalar(select(User).where(User.platform_id == platform_id))
        if user is None:
            raise
    return user


def platform_login_token(email: str, password: str, settings: Settings) -> str:
    """Sign in to WorkflowHub's auth service with an email and password; returns a platform token."""
    if not settings.platform_auth_url:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Platform sign-in is not configured")
    url = settings.platform_auth_url.rstrip("/") + "/users/login"
    if not url.startswith(("http://", "https://")):
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Platform sign-in is misconfigured")
    payload = json.dumps({"email": email, "password": password}).encode()
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    request = urllib.request.Request(url, data=payload, headers=headers, method="POST")  # noqa: S310
    try:
        with urllib.request.urlopen(request, timeout=10) as response:  # noqa: S310 (scheme checked above)
            data = json.load(response)
    except urllib.error.HTTPError as exc:
        if exc.code >= 500:
            log.warning("Platform auth service failed a sign-in (HTTP %s)", exc.code)
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Auth service unavailable") from None
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Wrong email or password") from None
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        log.exception("Platform auth service unavailable")
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Auth service unavailable") from None
    token = data.get("access_token") if isinstance(data, dict) else None
    if not isinstance(token, str) or not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Wrong email or password")
    return token


@router.get("/platform-config", dependencies=[platform_mode_only])
def platform_config(settings: AppSettings) -> dict[str, bool]:
    """Public. `sso_enabled` tells WorkflowHub whether to put its sign-in gate in front of the app;
    `platform` tells our own frontend that this is platform mode, gate or not."""
    return {"sso_enabled": settings.platform_gate, "platform": True}


class PlatformSessionRequest(BaseModel):
    token: str = Field(min_length=1, max_length=8192)


class PlatformLoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=1024)


class PlatformAccountResponse(BaseModel):
    idle_timeout_seconds: int
    email: str
    # base64 raw AES-256 key for the browser's existing item encryption.
    vault_key: str
    # "admin" (PM_ADMIN_EMAILS) or "user". The server checks it again on every request.
    role: str


class PlatformSessionResponse(PlatformAccountResponse):
    token: str


def _account(user: User, settings: Settings) -> PlatformAccountResponse:
    return PlatformAccountResponse(
        idle_timeout_seconds=settings.session_idle_minutes * 60,
        email=user.email,
        vault_key=platform_vault_key(user.id.bytes, settings.secret_key),
        role=role_of(user, settings),
    )


def _start_platform_session(token: str, db: DbSession, settings: Settings) -> PlatformSessionResponse:
    info = verify_platform_token(token, settings)
    platform_id = str(info["sub"]).strip()[:128]
    if platform_id.startswith("__"):  # reserved for the organization account (app/roles.py)
        raise _unauthorized()
    user = _find_or_create_user(db, platform_id, info.get("email"))
    account = _account(user, settings)
    return PlatformSessionResponse(token=create_session(db, user, settings), **account.model_dump())


@router.post(
    "/platform-session",
    response_model=PlatformSessionResponse,
    dependencies=[platform_mode_only, rate_limit("prelogin", "prelogin_requests_per_minute", 60)],
)
def platform_session(body: PlatformSessionRequest, db: DbSession, settings: AppSettings) -> PlatformSessionResponse:
    return _start_platform_session(body.token, db, settings)


@router.post(
    "/platform-login",
    response_model=PlatformSessionResponse,
    dependencies=[platform_mode_only, rate_limit("login", "login_attempts_per_minute", 60)],
)
def platform_login(body: PlatformLoginRequest, db: DbSession, settings: AppSettings) -> PlatformSessionResponse:
    """Opened without the gate and without #sso_token: the user's WorkflowHub email and password."""
    token = platform_login_token(body.email.strip(), body.password, settings)
    return _start_platform_session(token, db, settings)


@router.get("/platform-session", response_model=PlatformAccountResponse, dependencies=[platform_mode_only])
def resume_platform_session(current: Current, settings: AppSettings) -> PlatformAccountResponse:
    """A reloaded page continues its app session (same idle and absolute limits) instead of signing in again."""
    return _account(current.user, settings)
