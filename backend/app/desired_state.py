"""Desired-state documents: checking uploads and describing changes for the audit log.

The admin's browser signs the exact document text; agents verify that signature before parsing
anything. The server checks it too (so it never stores or serves a document the admin didn't
sign) and validates the structure so the audit log can say what changed. It never sees password
hashes in the clear: they are sealed to each machine's key.
"""

import json
from typing import Any

from pydantic import ValidationError

from .fleet_schemas import DesiredState, DocUser


class InvalidDocument(ValueError):
    pass


def state_message(document: str) -> bytes:
    """What the admin signs. Must match frontend/src/lib/hostState.ts and the agent."""
    return b"pm:state:v1\n" + document.encode()


def parse_document(document: str) -> DesiredState:
    try:
        data = json.loads(document)
    except ValueError as exc:
        raise InvalidDocument("Document is not valid JSON") from exc
    try:
        return DesiredState.model_validate(data)
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(str(p) for p in first["loc"])
        raise InvalidDocument(f"Invalid document at {where or 'top level'}: {first['msg']}") from exc


def _user_changes(old: DocUser, new: DocUser) -> list[str]:
    changes = []
    if old.gecos != new.gecos:
        changes.append(f"full name: {old.gecos or '(none)'} → {new.gecos or '(none)'}")
    if old.shell != new.shell:
        changes.append(f"shell: {old.shell} → {new.shell}")
    if old.locked != new.locked:
        changes.append("locked" if new.locked else "unlocked")
    old_pw = old.password.id if old.password else None
    new_pw = new.password.id if new.password else None
    if new.password is None and old_pw is not None:
        changes.append("password no longer managed")  # the machine keeps the last one set
    elif old_pw != new_pw:
        changes.append("password changed" + (", must change at next login" if new.password.force_change else ""))
    return changes


def describe_changes(old: DesiredState | None, new: DesiredState) -> list[tuple[str, str, dict[str, Any]]]:
    """(action, username, details) for each user the new document changes. Never includes hashes."""
    before = {u.name: u for u in old.users} if old else {}
    after = {u.name: u for u in new.users}
    deleted = {d.name: d for d in new.deleted}
    events: list[tuple[str, str, dict[str, Any]]] = []

    for name, user in after.items():
        if name not in before:
            events.append(
                (
                    "user.created",
                    name,
                    {
                        "generation": new.generation,
                        "full_name": user.gecos,
                        "shell": user.shell,
                        "create_home": user.create_home,
                        "locked": user.locked,
                        "password_set": user.password is not None,
                        "force_change": bool(user.password and user.password.force_change),
                    },
                )
            )
        elif changes := _user_changes(before[name], user):
            events.append(("user.updated", name, {"generation": new.generation, "changes": changes}))

    for name in before.keys() - after.keys():
        tombstone = deleted.get(name)
        events.append(
            (
                "user.deleted",
                name,
                {
                    "generation": new.generation,
                    "remove_home": bool(tombstone and tombstone.remove_home),
                    "kill_sessions": bool(tombstone and tombstone.kill_sessions),
                },
            )
        )
    return sorted(events, key=lambda e: e[1])
