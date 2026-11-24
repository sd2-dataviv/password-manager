import math
from datetime import timedelta

from fastapi import APIRouter, HTTPException, Response, status
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError

from ..config import Settings
from ..deps import AppSettings, Current, DbSession, password_mode_only
from ..models import AuthSession, User, utcnow
from ..ratelimit import rate_limit
from ..schemas import (
    AccountOut,
    ChangePasswordRequest,
    LoginRequest,
    MeResponse,
    PreloginRequest,
    PreloginResponse,
    RegisterRequest,
    SessionResponse,
)
from ..security import (
    auth_hash_needs_rehash,
    decoy_salt,
    hash_auth_key,
    new_session_token,
    verify_auth_key,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])

INVALID_CREDENTIALS = "Invalid email or master password"


def create_session(db: DbSession, user: User, settings: Settings) -> str:
    """Store a new session for `user` (committing any pending changes) and return its bearer token."""
    token, token_hash = new_session_token()
    now = utcnow()
    db.add(
        AuthSession(
            user_id=user.id,
            token_hash=token_hash,
            created_at=now,
            last_seen_at=now,
            expires_at=now + timedelta(hours=settings.session_max_hours),
        )
    )
    db.commit()
    return token


def _start_session(db: DbSession, user: User, settings: Settings) -> SessionResponse:
    return SessionResponse(
        token=create_session(db, user, settings),
        idle_timeout_seconds=settings.session_idle_minutes * 60,
        account=AccountOut.model_validate(user),
    )


def _ensure_not_locked(user: User | None) -> None:
    if user is None or user.locked_until is None:
        return
    remaining = (user.locked_until - utcnow()).total_seconds()
    if remaining > 0:
        minutes = math.ceil(remaining / 60)
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            f"Too many failed attempts. Try again in {minutes} minute{'s' if minutes != 1 else ''}.",
            headers={"Retry-After": str(math.ceil(remaining))},
        )


def _record_failure(db: DbSession, user: User, settings: Settings) -> None:
    user.failed_logins += 1
    if user.failed_logins >= settings.max_failed_logins:
        user.locked_until = utcnow() + timedelta(minutes=settings.lockout_minutes)
        user.failed_logins = 0
    db.commit()


@router.post(
    "/prelogin",
    response_model=PreloginResponse,
    dependencies=[password_mode_only, rate_limit("prelogin", "prelogin_requests_per_minute", 60)],
)
def prelogin(body: PreloginRequest, db: DbSession, settings: AppSettings) -> PreloginResponse:
    user = db.scalar(select(User).where(User.email == body.email))
    if user is not None and user.kdf_salt and user.kdf_iterations:
        return PreloginResponse(kdf_salt=user.kdf_salt, kdf_iterations=user.kdf_iterations)
    return PreloginResponse(
        kdf_salt=decoy_salt(body.email, settings.secret_key),
        kdf_iterations=settings.default_kdf_iterations,
    )


@router.post(
    "/register",
    response_model=SessionResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[password_mode_only, rate_limit("register", "registrations_per_hour", 3600)],
)
def register(body: RegisterRequest, db: DbSession, settings: AppSettings) -> SessionResponse:
    if db.scalar(select(User.id).where(User.email == body.email)) is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "An account with this email already exists")

    user = User(
        email=body.email,
        kdf_salt=body.kdf_salt,
        kdf_iterations=body.kdf_iterations,
        auth_hash=hash_auth_key(body.auth_key),
        protected_vault_key=body.protected_vault_key,
    )
    db.add(user)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "An account with this email already exists") from None
    return _start_session(db, user, settings)


@router.post(
    "/login",
    response_model=SessionResponse,
    dependencies=[password_mode_only, rate_limit("login", "login_attempts_per_minute", 60)],
)
def login(body: LoginRequest, db: DbSession, settings: AppSettings) -> SessionResponse:
    # Row lock serialises concurrent attempts so the failure counter can't be raced.
    user = db.scalar(select(User).where(User.email == body.email).with_for_update())
    _ensure_not_locked(user)

    if not verify_auth_key(user.auth_hash if user else None, body.auth_key) or user is None:
        if user is not None:
            _record_failure(db, user, settings)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, INVALID_CREDENTIALS)

    user.failed_logins = 0
    user.locked_until = None
    if auth_hash_needs_rehash(user.auth_hash):
        user.auth_hash = hash_auth_key(body.auth_key)
    return _start_session(db, user, settings)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(current: Current, db: DbSession) -> Response:
    db.delete(current.session)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/me", response_model=MeResponse)
def me(current: Current, settings: AppSettings) -> MeResponse:
    return MeResponse(email=current.user.email, idle_timeout_seconds=settings.session_idle_minutes * 60)


@router.post(
    "/change-password",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[password_mode_only, rate_limit("login", "login_attempts_per_minute", 60)],
)
def change_password(body: ChangePasswordRequest, current: Current, db: DbSession, settings: AppSettings) -> Response:
    user = db.scalar(select(User).where(User.id == current.user.id).with_for_update())
    if user is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Account no longer exists")
    _ensure_not_locked(user)

    if not verify_auth_key(user.auth_hash, body.current_auth_key):
        _record_failure(db, user, settings)
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Current master password is incorrect")

    user.kdf_salt = body.new_kdf_salt
    user.kdf_iterations = body.new_kdf_iterations
    user.auth_hash = hash_auth_key(body.new_auth_key)
    user.protected_vault_key = body.new_protected_vault_key
    user.failed_logins = 0
    # Sign out every other device; they hold keys derived from the old password.
    db.execute(delete(AuthSession).where(AuthSession.user_id == user.id, AuthSession.id != current.session.id))
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
