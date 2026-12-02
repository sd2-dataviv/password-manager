"""Opening passwords the admin's browser sealed to this machine's key.

    v1.<ephemeral ECDH P-256 public key (DER SPKI)>.<12-byte IV>.<AES-256-GCM ciphertext>

    key = HKDF-SHA256(ECDH(ephemeral, agent key), salt = 32 zero bytes, info = "<label>\\n<host id>")
    AAD = "<label>\\n<host id>\\n<username>\\n<password id>"

Ubuntu machines get a SHA-512-crypt hash (label "pm:seal:v1"). Windows can only set a password,
not a hash, so Windows machines get the password itself (label "pm:seal:winpw:v1",
docs/windows-user-management.md 5.1). The labels keep one from ever being accepted as the other.
Binding the machine, user and password id into the encryption means a sealed value can't be moved
to another machine or user. Must match frontend/src/lib/seal.ts.
"""

from __future__ import annotations

import base64
import binascii
import re

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# SHA-512-crypt as produced by the browser (and by `openssl passwd -6`).
HASH_RE = re.compile(r"^\$6\$(rounds=[1-9][0-9]{3,8}\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}$")


HASH_LABEL = "pm:seal:v1"
WINDOWS_PASSWORD_LABEL = "pm:seal:winpw:v1"  # noqa: S105 (a domain-separation label)
# Windows accepts passwords up to 256 characters (with LM hashes off, the default).
MAX_WINDOWS_PASSWORD = 256
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class SealError(ValueError):
    pass


def _info(host_id: str, label: str = HASH_LABEL) -> bytes:
    return f"{label}\n{host_id}".encode()


def aad(host_id: str, username: str, password_id: str, label: str = HASH_LABEL) -> bytes:
    return f"{label}\n{host_id}\n{username}\n{password_id}".encode()


def _key(shared: bytes, host_id: str, label: str = HASH_LABEL) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"\x00" * 32, info=_info(host_id, label)).derive(shared)


def _open(
    sealed: str, agent_key: ec.EllipticCurvePrivateKey, host_id: str, username: str, password_id: str, label: str
) -> bytes:
    parts = sealed.split(".")
    if len(parts) != 4 or parts[0] != "v1":
        raise SealError("unsupported sealed hash format")
    try:
        ephemeral_der, iv, ciphertext = (base64.b64decode(p, validate=True) for p in parts[1:])
        ephemeral = serialization.load_der_public_key(ephemeral_der)
    except (binascii.Error, ValueError, TypeError) as exc:
        raise SealError("sealed hash is malformed") from exc
    if not isinstance(ephemeral, ec.EllipticCurvePublicKey) or not isinstance(ephemeral.curve, ec.SECP256R1):
        raise SealError("sealed hash uses an unsupported key")
    if len(iv) != 12:
        raise SealError("sealed hash is malformed")
    key = _key(agent_key.exchange(ec.ECDH(), ephemeral), host_id, label)
    try:
        return AESGCM(key).decrypt(iv, ciphertext, aad(host_id, username, password_id, label))
    except InvalidTag:
        raise SealError("password could not be decrypted (not sealed for this machine and user)") from None


def open_hash(sealed: str, agent_key: ec.EllipticCurvePrivateKey, host_id: str, username: str, password_id: str) -> str:
    plaintext = _open(sealed, agent_key, host_id, username, password_id, HASH_LABEL)
    value = plaintext.decode("ascii", errors="replace")
    if not HASH_RE.match(value):
        raise SealError("decrypted value is not a SHA-512-crypt hash")
    return value


def open_password(
    sealed: str, agent_key: ec.EllipticCurvePrivateKey, host_id: str, username: str, password_id: str
) -> str:
    """A Windows account's password. Never logged, stored or reported by the caller."""
    plaintext = _open(sealed, agent_key, host_id, username, password_id, WINDOWS_PASSWORD_LABEL)
    try:
        value = plaintext.decode("utf-8")
    except UnicodeDecodeError:
        raise SealError("decrypted value is not a valid password") from None
    if not 1 <= len(value) <= MAX_WINDOWS_PASSWORD or _CONTROL.search(value):
        raise SealError("decrypted value is not a valid password")
    return value


def seal_hash(
    value: str,
    agent_public_key: ec.EllipticCurvePublicKey,
    host_id: str,
    username: str,
    password_id: str,
    label: str = HASH_LABEL,
) -> str:
    """The browser's side, for tests and tooling."""
    import os

    ephemeral = ec.generate_private_key(ec.SECP256R1())
    key = _key(ephemeral.exchange(ec.ECDH(), agent_public_key), host_id, label)
    iv = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(iv, value.encode(), aad(host_id, username, password_id, label))
    spki = ephemeral.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731
    return f"v1.{b64(spki)}.{b64(iv)}.{b64(ciphertext)}"
