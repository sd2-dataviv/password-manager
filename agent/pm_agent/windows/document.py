"""Desired-state documents for Windows machines (docs/windows-user-management.md 3.2).

Signed and checked exactly like the Ubuntu documents (pm_agent/document.py), with their own shape:
the required top-level `"os": "windows"` means an Ubuntu agent refuses them and a Windows agent
refuses Ubuntu documents. Parsing is as strict: exact types, no unknown or duplicate keys.

Windows names are case-insensitive, so names that differ only in case count as the same.
"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass

from ..document import (
    MAX_DOCUMENT_BYTES,
    SEALED_RE,
    DocumentError,
    _bool,
    _date,
    _int,
    _list,
    _match,
    _no_duplicates,
    _object,
    _optional_int,
)

SUPPORTED_VERSIONS = (1,)
# Stricter than Windows: no character Windows treats specially, no trailing "." or space. Inner
# spaces are allowed, as in "Priya Shah", so such accounts can be adopted.
USERNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9 ._-]{0,18}[A-Za-z0-9_-])?$")
# Groups a user may be in: built-in ones by English name ("Remote Desktop Users"), or the app's.
GROUP_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9 ._-]{0,62}[A-Za-z0-9_-])?$")
# Groups the app creates: no spaces.
APP_GROUP_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,62}[A-Za-z0-9_-])?$")
TEXT_RE = re.compile(r"^[^\x00-\x1f\x7f]{0,256}$")
# Always handled by their own settings (admin) or for every account (Users).
IMPLICIT_GROUPS = frozenset({"administrators", "users"})
# Built-in accounts and names Windows reserves; the agent also refuses every RID below 1000.
RESERVED_USERNAMES = frozenset(
    "administrator guest defaultaccount wdagutilityaccount system localsystem localservice networkservice "
    "everyone administrators users guests".split()
)


@dataclass(frozen=True)
class Password:
    id: str
    sealed: str
    force_change: bool


@dataclass(frozen=True)
class User:
    name: str
    full_name: str
    description: str
    adopted: bool
    disabled: bool
    admin: bool
    groups: tuple[str, ...]  # sorted, case kept as written
    expires: str | None  # YYYY-MM-DD
    password_never_expires: bool
    password: Password | None
    reapply: int | None


@dataclass(frozen=True)
class Group:
    name: str
    reapply: int | None


@dataclass(frozen=True)
class Deleted:
    name: str
    remove_profile: bool
    sign_out: bool
    since: int


@dataclass(frozen=True)
class Document:
    host_id: str
    generation: int
    users: tuple[User, ...]
    deleted: tuple[Deleted, ...]
    groups: tuple[Group, ...]


def _unique(names: list[str], what: str) -> None:
    folded = [n.casefold() for n in names]
    if len(folded) != len(set(folded)):
        raise DocumentError(f"each {what} may appear only once (names are not case-sensitive on Windows)")


def _password(value, where: str) -> Password | None:
    if value is None:
        return None
    obj = _object(value, where, {"id", "sealed", "force_change"})
    try:
        pid = str(uuid.UUID(obj["id"]))
    except (ValueError, TypeError, AttributeError):
        raise DocumentError(f"{where}.id is not valid") from None
    return Password(
        id=pid,
        sealed=_match(obj["sealed"], SEALED_RE, f"{where}.sealed"),
        force_change=_bool(obj["force_change"], f"{where}.force_change"),
    )


_USER_KEYS = {
    "name",
    "full_name",
    "description",
    "adopted",
    "disabled",
    "admin",
    "groups",
    "expires",
    "password_never_expires",
    "password",
    "reapply",
}


def _user(raw, where: str) -> User:
    obj = _object(raw, where, _USER_KEYS)
    name = _match(obj["name"], USERNAME_RE, f"{where}.name")
    if name.casefold() in RESERVED_USERNAMES:
        raise DocumentError(f"{where}.name: {name} is a built-in account")
    groups = [_match(g, GROUP_RE, f"{where}.groups") for g in _list(obj["groups"], f"{where}.groups", 64)]
    _unique(groups, f"group in {where}.groups")
    if any(g.casefold() in IMPLICIT_GROUPS for g in groups):
        raise DocumentError(f"{where}.groups: use the admin setting for Administrators; Users is always included")
    return User(
        name=name,
        full_name=_match(obj["full_name"], TEXT_RE, f"{where}.full_name"),
        description=_match(obj["description"], TEXT_RE, f"{where}.description"),
        adopted=_bool(obj["adopted"], f"{where}.adopted"),
        disabled=_bool(obj["disabled"], f"{where}.disabled"),
        admin=_bool(obj["admin"], f"{where}.admin"),
        groups=tuple(sorted(groups, key=str.casefold)),
        expires=_date(obj["expires"], f"{where}.expires"),
        password_never_expires=_bool(obj["password_never_expires"], f"{where}.password_never_expires"),
        password=_password(obj["password"], f"{where}.password"),
        reapply=_optional_int(obj["reapply"], f"{where}.reapply", 1, 2**53),
    )


def parse(document: str, *, host_id: str) -> Document:
    """Parse an already signature-checked Windows document and check it is meant for this machine."""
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
    if data.get("os") != "windows":
        raise DocumentError("this document is for an Ubuntu machine, not Windows")
    version = data.get("v")
    if type(version) is not int or version not in SUPPORTED_VERSIONS:
        raise DocumentError("unsupported document version (is this agent up to date?)")
    top = _object(data, "document", {"v", "os", "host_id", "generation", "issued_at", "users", "deleted", "groups"})
    if top["host_id"] != host_id:
        raise DocumentError("document is for a different machine")
    generation = _int(top["generation"], "generation")

    users = [_user(raw, f"users[{i}]") for i, raw in enumerate(_list(top["users"], "users", 1000))]
    deleted = []
    for i, raw in enumerate(_list(top["deleted"], "deleted", 1000)):
        where = f"deleted[{i}]"
        obj = _object(raw, where, {"name", "remove_profile", "sign_out", "since"})
        deleted.append(
            Deleted(
                name=_match(obj["name"], USERNAME_RE, f"{where}.name"),
                remove_profile=_bool(obj["remove_profile"], f"{where}.remove_profile"),
                sign_out=_bool(obj["sign_out"], f"{where}.sign_out"),
                since=_int(obj["since"], f"{where}.since"),
            )
        )
    groups = []
    for i, raw in enumerate(_list(top["groups"], "groups", 200)):
        where = f"groups[{i}]"
        obj = _object(raw, where, {"name", "reapply"})
        groups.append(
            Group(
                name=_match(obj["name"], APP_GROUP_RE, f"{where}.name"),
                reapply=_optional_int(obj["reapply"], f"{where}.reapply", 1, 2**53),
            )
        )

    _unique([u.name for u in users] + [d.name for d in deleted], "account")
    _unique([g.name for g in groups], "group")
    _unique([u.name for u in users] + [g.name for g in groups], "name (an account and a group can't share one)")
    return Document(
        host_id=host_id, generation=generation, users=tuple(users), deleted=tuple(deleted), groups=tuple(groups)
    )
