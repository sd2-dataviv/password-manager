"""Desired-state documents: signature check, then strict parsing.

Nothing in a document is looked at before its signature has been verified against the admin key
pinned at enrollment. Parsing is deliberately strict (exact types, no unknown or duplicate keys),
so a document from a newer app version is rejected rather than half-applied.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import uuid
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
# Full name only: no ":" (passwd field separator), "," (GECOS sub-fields) or control characters.
GECOS_RE = re.compile(r"^[^:,\x00-\x1f\x7f]{0,128}$")
SHELL_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,254}$")
SEALED_RE = re.compile(r"^v1\.[A-Za-z0-9+/]+={0,2}\.[A-Za-z0-9+/]+={0,2}\.[A-Za-z0-9+/]+={0,2}$")
MAX_DOCUMENT_BYTES = 500_000


class DocumentError(ValueError):
    pass


@dataclass(frozen=True)
class Password:
    id: str
    sealed_hash: str
    force_change: bool


@dataclass(frozen=True)
class User:
    name: str
    gecos: str
    shell: str
    create_home: bool
    locked: bool
    password: Password | None


@dataclass(frozen=True)
class Deleted:
    name: str
    remove_home: bool
    kill_sessions: bool
    since: int


@dataclass(frozen=True)
class Document:
    host_id: str
    generation: int
    users: tuple[User, ...]
    deleted: tuple[Deleted, ...]


def state_message(document: str) -> bytes:
    """What the admin signs. Must match the backend (desired_state.py) and the browser."""
    return b"pm:state:v1\n" + document.encode()


def verify_signature(admin_key: ec.EllipticCurvePublicKey, document: str, signature_b64: str) -> None:
    """Raise DocumentError unless `signature_b64` (raw 64-byte r||s) signs `document`."""
    try:
        raw = base64.b64decode(signature_b64, validate=True)
    except (binascii.Error, ValueError, TypeError) as exc:
        raise DocumentError("signature is not valid base64") from exc
    if len(raw) != 64:
        raise DocumentError("signature has the wrong length")
    der = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
    try:
        admin_key.verify(der, state_message(document), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise DocumentError("signature check failed: not signed by the pinned admin key") from None


def _no_duplicates(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise DocumentError("duplicate key in document")
    return dict(pairs)


def _object(value, where: str, keys: set[str]) -> dict:
    if not isinstance(value, dict):
        raise DocumentError(f"{where} must be an object")
    if set(value) != keys:
        unknown, missing = set(value) - keys, keys - set(value)
        detail = f"unknown {sorted(unknown)}" if unknown else f"missing {sorted(missing)}"
        raise DocumentError(f"{where}: {detail} (is this agent up to date?)")
    return value


def _bool(value, where: str) -> bool:
    if type(value) is not bool:
        raise DocumentError(f"{where} must be true or false")
    return value


def _int(value, where: str) -> int:
    if type(value) is not int or value < 1:
        raise DocumentError(f"{where} must be a positive integer")
    return value


def _match(value, pattern: re.Pattern, where: str) -> str:
    if not isinstance(value, str) or not pattern.match(value):
        raise DocumentError(f"{where} is not valid")
    return value


def _password(value, where: str) -> Password | None:
    if value is None:
        return None
    obj = _object(value, where, {"id", "sealed_hash", "force_change"})
    try:
        pid = str(uuid.UUID(obj["id"]))
    except (ValueError, TypeError, AttributeError):
        raise DocumentError(f"{where}.id is not valid") from None
    return Password(
        id=pid,
        sealed_hash=_match(obj["sealed_hash"], SEALED_RE, f"{where}.sealed_hash"),
        force_change=_bool(obj["force_change"], f"{where}.force_change"),
    )


def parse(document: str, *, host_id: str) -> Document:
    """Parse an already signature-checked document and check it is meant for this machine."""
    if len(document.encode()) > MAX_DOCUMENT_BYTES:
        raise DocumentError("document is too large")
    try:
        data = json.loads(document, object_pairs_hook=_no_duplicates)
    except ValueError as exc:
        if isinstance(exc, DocumentError):
            raise
        raise DocumentError("document is not valid JSON") from exc
    top = _object(data, "document", {"v", "host_id", "generation", "issued_at", "users", "deleted"})
    if top["v"] != 1 or type(top["v"]) is not int:
        raise DocumentError("unsupported document version (is this agent up to date?)")
    if top["host_id"] != host_id:
        raise DocumentError("document is for a different machine")
    generation = _int(top["generation"], "generation")
    if not isinstance(top["users"], list) or not isinstance(top["deleted"], list):
        raise DocumentError("users and deleted must be lists")

    users = []
    for i, raw in enumerate(top["users"]):
        where = f"users[{i}]"
        obj = _object(raw, where, {"name", "gecos", "shell", "create_home", "locked", "password"})
        users.append(
            User(
                name=_match(obj["name"], USERNAME_RE, f"{where}.name"),
                gecos=_match(obj["gecos"], GECOS_RE, f"{where}.gecos"),
                shell=_match(obj["shell"], SHELL_RE, f"{where}.shell"),
                create_home=_bool(obj["create_home"], f"{where}.create_home"),
                locked=_bool(obj["locked"], f"{where}.locked"),
                password=_password(obj["password"], f"{where}.password"),
            )
        )
    deleted = []
    for i, raw in enumerate(top["deleted"]):
        where = f"deleted[{i}]"
        obj = _object(raw, where, {"name", "remove_home", "kill_sessions", "since"})
        deleted.append(
            Deleted(
                name=_match(obj["name"], USERNAME_RE, f"{where}.name"),
                remove_home=_bool(obj["remove_home"], f"{where}.remove_home"),
                kill_sessions=_bool(obj["kill_sessions"], f"{where}.kill_sessions"),
                since=_int(obj["since"], f"{where}.since"),
            )
        )
    names = [u.name for u in users] + [d.name for d in deleted]
    if len(names) != len(set(names)):
        raise DocumentError("each username may appear only once")
    return Document(host_id=host_id, generation=generation, users=tuple(users), deleted=tuple(deleted))
