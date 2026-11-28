"""Opening password hashes the admin's browser sealed to this machine's key.

    v1.<ephemeral ECDH P-256 public key (DER SPKI)>.<12-byte IV>.<AES-256-GCM ciphertext>

    key = HKDF-SHA256(ECDH(ephemeral, agent key), salt = 32 zero bytes, info = "pm:seal:v1\\n<host id>")
    AAD = "pm:seal:v1\\n<host id>\\n<username>\\n<password id>"

Binding the machine, user and password id into the encryption means a sealed hash can't be
moved to another machine or user. Must match frontend/src/lib/seal.ts.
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


class SealError(ValueError):
    pass


def _info(host_id: str) -> bytes:
    return f"pm:seal:v1\n{host_id}".encode()


def aad(host_id: str, username: str, password_id: str) -> bytes:
    return f"pm:seal:v1\n{host_id}\n{username}\n{password_id}".encode()


def _key(shared: bytes, host_id: str) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"\x00" * 32, info=_info(host_id)).derive(shared)


def open_hash(sealed: str, agent_key: ec.EllipticCurvePrivateKey, host_id: str, username: str, password_id: str) -> str:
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
    key = _key(agent_key.exchange(ec.ECDH(), ephemeral), host_id)
    try:
        plaintext = AESGCM(key).decrypt(iv, ciphertext, aad(host_id, username, password_id))
    except InvalidTag:
        raise SealError("password could not be decrypted (not sealed for this machine and user)") from None
    value = plaintext.decode("ascii", errors="replace")
    if not HASH_RE.match(value):
        raise SealError("decrypted value is not a SHA-512-crypt hash")
    return value


def seal_hash(
    value: str, agent_public_key: ec.EllipticCurvePublicKey, host_id: str, username: str, password_id: str
) -> str:
    """The browser's side, for tests and tooling."""
    import os

    ephemeral = ec.generate_private_key(ec.SECP256R1())
    key = _key(ephemeral.exchange(ec.ECDH(), agent_public_key), host_id)
    iv = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(iv, value.encode(), aad(host_id, username, password_id))
    spki = ephemeral.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731
    return f"v1.{b64(spki)}.{b64(iv)}.{b64(ciphertext)}"
