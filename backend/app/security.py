import base64
import hashlib
import hmac
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

_hasher = PasswordHasher()  # Argon2id with library defaults
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(32))


def hash_auth_key(auth_key: str) -> str:
    return _hasher.hash(auth_key)


def verify_auth_key(stored_hash: str | None, auth_key: str) -> bool:
    """Constant-work verification: unknown users are checked against a dummy hash."""
    try:
        _hasher.verify(stored_hash or _DUMMY_HASH, auth_key)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False
    return stored_hash is not None


def auth_hash_needs_rehash(stored_hash: str) -> bool:
    return _hasher.check_needs_rehash(stored_hash)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_session_token() -> tuple[str, str]:
    """Return (raw token for the client, hash to store)."""
    token = secrets.token_urlsafe(32)
    return token, hash_token(token)


def platform_vault_key(user_id: bytes, secret_key: str) -> str:
    """Platform mode: the user's 256-bit vault key (base64), derived so nothing extra is stored.

    Changing PM_SECRET_KEY changes every key and makes existing vault items unreadable.
    """
    digest = hmac.new(secret_key.encode(), b"pm:platform-vault-key:v1:" + user_id, hashlib.sha256).digest()
    return base64.b64encode(digest).decode()


def decoy_salt(email: str, secret_key: str) -> str:
    """Deterministic fake salt so prelogin responses don't reveal whether an email exists."""
    digest = hmac.new(secret_key.encode(), f"prelogin:{email}".encode(), hashlib.sha256).digest()
    return base64.b64encode(digest[:16]).decode()
