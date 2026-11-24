"""WorkflowHub sign-in (PM_AUTH_MODE=platform): no email form and no master password.

The platform's gate signs the user in before the page loads and hands the browser a platform
token. The browser posts it here; we ask the platform's auth service who owns it, find or create
our user row, and return an app session plus the user's vault key. The vault key is derived on
the server from PM_SECRET_KEY, so this mode is NOT zero-knowledge: the server can read vaults.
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
from ..deps import AppSettings, DbSession, platform_mode_only
from ..models import User
from ..ratelimit import rate_limit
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


def _find_or_create_user(db: DbSession, platform_id: str, email: str | None) -> User:
    user = db.scalar(select(User).where(User.platform_id == platform_id))
    if user is not None:
        return user
    email = (email or "").strip().lower()[:254]
    if not email or db.scalar(select(User.id).where(User.email == email)) is not None:
        email = f"user-{platform_id}@workflowhub.invalid"[:254]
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


@router.get("/platform-config", dependencies=[platform_mode_only])
def platform_config() -> dict[str, bool]:
    """Public. {"sso_enabled": true} tells WorkflowHub to put its sign-in gate in front of the app."""
    return {"sso_enabled": True}


class PlatformSessionRequest(BaseModel):
    token: str = Field(min_length=1, max_length=8192)


class PlatformSessionResponse(BaseModel):
    token: str
    idle_timeout_seconds: int
    email: str
    # base64 raw AES-256 key for the browser's existing item encryption.
    vault_key: str


@router.post(
    "/platform-session",
    response_model=PlatformSessionResponse,
    dependencies=[platform_mode_only, rate_limit("prelogin", "prelogin_requests_per_minute", 60)],
)
def platform_session(body: PlatformSessionRequest, db: DbSession, settings: AppSettings) -> PlatformSessionResponse:
    info = verify_platform_token(body.token, settings)
    user = _find_or_create_user(db, str(info["sub"]).strip()[:128], info.get("email"))
    return PlatformSessionResponse(
        token=create_session(db, user, settings),
        idle_timeout_seconds=settings.session_idle_minutes * 60,
        email=user.email,
        vault_key=platform_vault_key(user.id.bytes, settings.secret_key),
    )
