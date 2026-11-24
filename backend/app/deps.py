from dataclasses import dataclass
from datetime import timedelta
from typing import Annotated

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import Settings, get_settings
from .db import get_db
from .models import AuthSession, User, utcnow
from .security import hash_token

_bearer = HTTPBearer(auto_error=False)
# Avoid a DB write on every request; idle tracking only needs coarse precision.
_TOUCH_INTERVAL = timedelta(seconds=30)

DbSession = Annotated[Session, Depends(get_db)]
AppSettings = Annotated[Settings, Depends(get_settings)]


@dataclass
class CurrentSession:
    session: AuthSession
    user: User


def _unauthorized(detail: str) -> HTTPException:
    return HTTPException(status.HTTP_401_UNAUTHORIZED, detail, headers={"WWW-Authenticate": "Bearer"})


def get_current_session(
    db: DbSession,
    settings: AppSettings,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> CurrentSession:
    if credentials is None:
        raise _unauthorized("Not authenticated")

    auth_session = db.scalar(select(AuthSession).where(AuthSession.token_hash == hash_token(credentials.credentials)))
    now = utcnow()
    if auth_session is None:
        raise _unauthorized("Session is invalid or has expired")

    idle_limit = timedelta(minutes=settings.session_idle_minutes)
    if auth_session.expires_at <= now or now - auth_session.last_seen_at > idle_limit:
        db.delete(auth_session)
        db.commit()
        raise _unauthorized("Session is invalid or has expired")

    if now - auth_session.last_seen_at > _TOUCH_INTERVAL:
        auth_session.last_seen_at = now
        db.commit()

    return CurrentSession(session=auth_session, user=auth_session.user)


Current = Annotated[CurrentSession, Depends(get_current_session)]


def _require_mode(mode: str):
    def check(settings: AppSettings) -> None:
        # 404, not 403: in the other mode these routes simply don't exist.
        if settings.auth_mode != mode:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Not Found")

    return Depends(check)


password_mode_only = _require_mode("password")
platform_mode_only = _require_mode("platform")
