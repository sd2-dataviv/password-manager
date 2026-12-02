"""Desired-state documents: signature check, then strict parsing.

Nothing in a document is looked at before its signature has been verified against the admin key
pinned at enrollment. Parsing is deliberately strict (exact types, no unknown or duplicate keys),
so a document from a newer app version is rejected rather than half-applied.

Version 1 (milestone 2) has users with name, gecos, shell, create_home, locked and password.
Version 2 (milestone 3) adds managed groups and, per user, sudo, groups, SSH keys, account
expiry and password aging. Version 3 (milestone 4) adds, per user, `adopted` (take over an
existing user) and, per user and group, `reapply` (the generation in which the admin asked to make
the machine match the document again, after drift). All are accepted; an older version means
"none of the newer settings".
"""

from __future__ import annotations

import base64
import binascii
import datetime
import json
import re
import uuid
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from . import sshkeys

USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
# Full name only: no ":" (passwd field separator), "," (GECOS sub-fields) or control characters.
GECOS_RE = re.compile(r"^[^:,\x00-\x1f\x7f]{0,128}$")
SHELL_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,254}$")
SEALED_RE = re.compile(r"^v1\.[A-Za-z0-9+/]+={0,2}\.[A-Za-z0-9+/]+={0,2}\.[A-Za-z0-9+/]+={0,2}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
MAX_DOCUMENT_BYTES = 1_000_000  # the server accepts at most 1 MB per request
MAX_DAYS = 99_999
GID_MIN, GID_MAX = 1000, 59999
SUPPORTED_VERSIONS = (1, 2, 3)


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
    sudo: bool = False
    groups: tuple[str, ...] = ()  # supplementary groups besides sudo, sorted
    ssh_keys: tuple[str, ...] = ()
    expires: str | None = None  # YYYY-MM-DD
    max_days: int | None = None
    warn_days: int | None = None
    adopted: bool = False
    reapply: int | None = None

    @property
    def all_groups(self) -> frozenset[str]:
        return frozenset(self.groups) | ({"sudo"} if self.sudo else set())


@dataclass(frozen=True)
class Group:
    name: str
    gid: int | None
    reapply: int | None = None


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
    groups: tuple[Group, ...] = ()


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


def _int(value, where: str, low: int = 1, high: int | None = None) -> int:
    if type(value) is not int or value < low or (high is not None and value > high):
        raise DocumentError(f"{where} must be a whole number from {low}" + (f" to {high}" if high else ""))
    return value


def _optional_int(value, where: str, low: int, high: int) -> int | None:
    return None if value is None else _int(value, where, low, high)


def _match(value, pattern: re.Pattern, where: str) -> str:
    if not isinstance(value, str) or not pattern.match(value):
        raise DocumentError(f"{where} is not valid")
    return value


def _list(value, where: str, limit: int) -> list:
    if not isinstance(value, list):
        raise DocumentError(f"{where} must be a list")
    if len(value) > limit:
        raise DocumentError(f"{where} has too many entries")
    return value


def _date(value, where: str) -> str | None:
    if value is None:
        return None
    _match(value, DATE_RE, where)
    try:
        datetime.date.fromisoformat(value)
    except ValueError:
        raise DocumentError(f"{where} is not a valid date") from None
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


_V1_USER = {"name", "gecos", "shell", "create_home", "locked", "password"}
_V2_USER = _V1_USER | {"sudo", "groups", "ssh_keys", "expires", "max_days", "warn_days"}
_V3_USER = _V2_USER | {"adopted", "reapply"}


def _user(raw, where: str, version: int) -> User:
    obj = _object(raw, where, _V3_USER if version >= 3 else _V2_USER if version >= 2 else _V1_USER)
    base = {
        "name": _match(obj["name"], USERNAME_RE, f"{where}.name"),
        "gecos": _match(obj["gecos"], GECOS_RE, f"{where}.gecos"),
        "shell": _match(obj["shell"], SHELL_RE, f"{where}.shell"),
        "create_home": _bool(obj["create_home"], f"{where}.create_home"),
        "locked": _bool(obj["locked"], f"{where}.locked"),
        "password": _password(obj["password"], f"{where}.password"),
    }
    if version < 2:
        return User(**base)

    groups = [_match(g, USERNAME_RE, f"{where}.groups") for g in _list(obj["groups"], f"{where}.groups", 64)]
    if len(groups) != len(set(groups)):
        raise DocumentError(f"{where}.groups lists a group twice")
    if "sudo" in groups:
        raise DocumentError(f"{where}.groups: use the sudo setting for sudo")
    keys = []
    for i, key in enumerate(_list(obj["ssh_keys"], f"{where}.ssh_keys", sshkeys.MAX_KEYS)):
        if not isinstance(key, str):
            raise DocumentError(f"{where}.ssh_keys[{i}] must be text")
        keys.append(key)
    try:
        sshkeys.check_keys(tuple(keys))
    except sshkeys.SshKeyError as exc:
        raise DocumentError(f"{where}: {exc}") from None
    return User(
        **base,
        sudo=_bool(obj["sudo"], f"{where}.sudo"),
        groups=tuple(sorted(groups)),
        ssh_keys=tuple(keys),
        expires=_date(obj["expires"], f"{where}.expires"),
        max_days=_optional_int(obj["max_days"], f"{where}.max_days", 1, MAX_DAYS),
        warn_days=_optional_int(obj["warn_days"], f"{where}.warn_days", 0, MAX_DAYS),
        **(
            {
                "adopted": _bool(obj["adopted"], f"{where}.adopted"),
                "reapply": _optional_int(obj["reapply"], f"{where}.reapply", 1, 2**53),
            }
            if version >= 3
            else {}
        ),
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
    if not isinstance(data, dict):
        raise DocumentError("document must be an object")
    if "os" in data:
        raise DocumentError("this document is for a Windows machine, not Ubuntu")
    version = data.get("v")
    if type(version) is not int or version not in SUPPORTED_VERSIONS:
        raise DocumentError("unsupported document version (is this agent up to date?)")
    keys = {"v", "host_id", "generation", "issued_at", "users", "deleted"} | ({"groups"} if version >= 2 else set())
    top = _object(data, "document", keys)
    if top["host_id"] != host_id:
        raise DocumentError("document is for a different machine")
    generation = _int(top["generation"], "generation")

    users = [_user(raw, f"users[{i}]", version) for i, raw in enumerate(_list(top["users"], "users", 1000))]
    deleted = []
    for i, raw in enumerate(_list(top["deleted"], "deleted", 1000)):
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
    groups = []
    for i, raw in enumerate(_list(top.get("groups", []), "groups", 200)):
        where = f"groups[{i}]"
        obj = _object(raw, where, {"name", "gid", "reapply"} if version >= 3 else {"name", "gid"})
        groups.append(
            Group(
                name=_match(obj["name"], USERNAME_RE, f"{where}.name"),
                gid=_optional_int(obj["gid"], f"{where}.gid", GID_MIN, GID_MAX),
                reapply=_optional_int(obj.get("reapply"), f"{where}.reapply", 1, 2**53),
            )
        )

    names = [u.name for u in users] + [d.name for d in deleted]
    if len(names) != len(set(names)):
        raise DocumentError("each username may appear only once")
    group_names = [g.name for g in groups]
    if len(group_names) != len(set(group_names)):
        raise DocumentError("each group may appear only once")
    return Document(
        host_id=host_id, generation=generation, users=tuple(users), deleted=tuple(deleted), groups=tuple(groups)
    )
