"""Public-key checks for machine management. The server verifies signatures but never signs."""

import base64
import binascii
import hashlib
import uuid

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.serialization import load_der_public_key


class InvalidKey(ValueError):
    pass


def load_p256_public_key(spki_b64: str) -> ec.EllipticCurvePublicKey:
    """Parse base64 DER SubjectPublicKeyInfo and require a P-256 key."""
    try:
        key = load_der_public_key(base64.b64decode(spki_b64, validate=True))
    except (ValueError, binascii.Error, TypeError) as exc:
        raise InvalidKey("Not a valid public key") from exc
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise InvalidKey("Public key must be an EC P-256 key")
    return key


def fingerprint(spki_b64: str) -> str:
    """SSH-style fingerprint: SHA256:<unpadded base64 of SHA-256(DER SPKI)>."""
    digest = hashlib.sha256(base64.b64decode(spki_b64)).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def trust_message(host_id: uuid.UUID, agent_public_key: str) -> bytes:
    """What the admin signs to confirm a machine's key. Must match frontend/src/lib/fleet.ts."""
    return f"pm:host-trust:v1\n{host_id}\n{agent_public_key}".encode()


def verify_signature(public_key: ec.EllipticCurvePublicKey, signature_b64: str, message: bytes) -> bool:
    """Verify a Web Crypto ECDSA P-256/SHA-256 signature (raw 64-byte r||s, base64)."""
    try:
        raw = base64.b64decode(signature_b64, validate=True)
    except (ValueError, binascii.Error):
        return False
    if len(raw) != 64:
        return False
    der = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
    try:
        public_key.verify(der, message, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True
