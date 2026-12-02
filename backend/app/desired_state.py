"""Desired-state documents: checking uploads and describing changes for the audit log.

The admin's browser signs the exact document text; agents verify that signature before parsing
anything. The server checks it too (so it never stores or serves a document the admin didn't
sign) and validates the structure so the audit log can say what changed. It never sees password
hashes in the clear: they are sealed to each machine's key.
"""

import base64
import binascii
import hashlib
import json
from typing import Any

from pydantic import ValidationError

from .fleet_schemas import DesiredState, DocUser, WindowsDesiredState, WindowsDocUser


class InvalidDocument(ValueError):
    pass


def state_message(document: str) -> bytes:
    """What the admin signs. Must match frontend/src/lib/hostState.ts and the agent."""
    return b"pm:state:v1\n" + document.encode()


def parse_document(document: str, platform: str = "linux") -> DesiredState | WindowsDesiredState:
    """Validate a document for a machine of this platform ("linux" or "windows")."""
    try:
        data = json.loads(document)
    except ValueError as exc:
        raise InvalidDocument("Document is not valid JSON") from exc
    windows = platform == "windows"
    if isinstance(data, dict) and ("os" in data) != windows:
        raise InvalidDocument(
            "This document is for an Ubuntu machine" if windows else "This document is for a Windows machine"
        )
    try:
        return (WindowsDesiredState if windows else DesiredState).model_validate(data)
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(str(p) for p in first["loc"])
        raise InvalidDocument(f"Invalid document at {where or 'top level'}: {first['msg']}") from exc


def key_fingerprint(line: str) -> str:
    """SHA256 fingerprint of an authorized_keys line, as `ssh-keygen -l` shows it."""
    try:
        blob = base64.b64decode(line.split(" ")[1], validate=True)
    except (binascii.Error, IndexError, ValueError):
        return "(invalid key)"
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def _key_label(line: str) -> str:
    parts = line.split(" ", 2)
    comment = f" ({parts[2]})" if len(parts) > 2 and parts[2] else ""
    return f"{key_fingerprint(line)}{comment}"


def _days(value: int | None) -> str:
    return "never" if value is None else f"{value} days"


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
    if old.sudo != new.sudo:
        changes.append("sudo granted" if new.sudo else "sudo removed")
    changes += [f"added to {g}" for g in sorted(set(new.groups) - set(old.groups))]
    changes += [f"removed from {g}" for g in sorted(set(old.groups) - set(new.groups))]
    old_keys, new_keys = {key_fingerprint(k): k for k in old.ssh_keys}, {key_fingerprint(k): k for k in new.ssh_keys}
    changes += [f"SSH key added: {_key_label(new_keys[fp])}" for fp in sorted(new_keys.keys() - old_keys.keys())]
    changes += [f"SSH key removed: {_key_label(old_keys[fp])}" for fp in sorted(old_keys.keys() - new_keys.keys())]
    if old.expires != new.expires:
        changes.append(f"account expires: {old.expires or 'never'} → {new.expires or 'never'}")
    if old.max_days != new.max_days:
        changes.append(f"password expires after: {_days(old.max_days)} → {_days(new.max_days)}")
    if old.warn_days != new.warn_days:
        changes.append(f"password expiry warning: {_days(old.warn_days)} → {_days(new.warn_days)}")
    if new.reapply is not None and old.reapply != new.reapply:
        changes.append("settings re-applied to the machine")
    return changes


def describe_changes(old, new) -> list[tuple[str, str, dict[str, Any]]]:
    """(action, username, details) for each user the new document changes. Never includes hashes."""
    if isinstance(new, WindowsDesiredState):
        return _describe_windows(old, new)
    before = {u.name: u for u in old.users} if old else {}
    after = {u.name: u for u in new.users}
    deleted = {d.name: d for d in new.deleted}
    events: list[tuple[str, str, dict[str, Any]]] = []

    for name, user in after.items():
        if name not in before:
            events.append(
                (
                    "user.adopted" if user.adopted else "user.created",
                    name,
                    {
                        "generation": new.generation,
                        "full_name": user.gecos,
                        "shell": user.shell,
                        "create_home": user.create_home,
                        "locked": user.locked,
                        "password_set": user.password is not None,
                        "force_change": bool(user.password and user.password.force_change),
                        "sudo": user.sudo,
                        "groups": user.groups,
                        "ssh_keys": [_key_label(k) for k in user.ssh_keys],
                        "expires": user.expires.isoformat() if user.expires else None,
                        "max_days": user.max_days,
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
    old_groups = {g.name for g in old.groups} if old else set()
    new_groups = {g.name: g for g in new.groups}
    for name in sorted(new_groups.keys() - old_groups):
        events.append(("group.created", name, {"generation": new.generation, "gid": new_groups[name].gid}))
    for name in sorted(old_groups - new_groups.keys()):
        events.append(("group.deleted", name, {"generation": new.generation}))
    old_reapply = {g.name: g.reapply for g in old.groups} if old else {}
    for name in sorted(new_groups.keys() & old_groups):
        if new_groups[name].reapply is not None and new_groups[name].reapply != old_reapply.get(name):
            events.append(("group.reapplied", name, {"generation": new.generation}))
    return sorted(events, key=lambda e: (e[0].startswith("group."), e[1]))


# --- Windows -----------------------------------------------------------------------------------


def _windows_user_changes(old: WindowsDocUser, new: WindowsDocUser) -> list[str]:
    changes = []
    if old.name != new.name:
        changes.append(f"name: {old.name} → {new.name}")
    if old.full_name != new.full_name:
        changes.append(f"full name: {old.full_name or '(none)'} → {new.full_name or '(none)'}")
    if old.description != new.description:
        changes.append(f"description: {old.description or '(none)'} → {new.description or '(none)'}")
    if old.disabled != new.disabled:
        changes.append("disabled" if new.disabled else "enabled")
    old_pw = old.password.id if old.password else None
    if new.password is None and old_pw is not None:
        changes.append("password no longer managed")  # the machine keeps the last one set
    elif new.password is not None and old_pw != new.password.id:
        changes.append("password changed" + (", must change at next sign-in" if new.password.force_change else ""))
    if old.password_never_expires != new.password_never_expires:
        changes.append("password never expires" if new.password_never_expires else "password expires by policy")
    if old.admin != new.admin:
        changes.append("made an administrator" if new.admin else "administrator rights removed")
    before, after = {g.casefold(): g for g in old.groups}, {g.casefold(): g for g in new.groups}
    changes += [f"added to {after[g]}" for g in sorted(after.keys() - before.keys())]
    changes += [f"removed from {before[g]}" for g in sorted(before.keys() - after.keys())]
    if old.expires != new.expires:
        changes.append(f"account expires: {old.expires or 'never'} → {new.expires or 'never'}")
    if new.reapply is not None and old.reapply != new.reapply:
        changes.append("settings re-applied to the machine")
    return changes


def _describe_windows(
    old: WindowsDesiredState | None, new: WindowsDesiredState
) -> list[tuple[str, str, dict[str, Any]]]:
    before = {u.name.casefold(): u for u in old.users} if old else {}
    after = {u.name.casefold(): u for u in new.users}
    deleted = {d.name.casefold(): d for d in new.deleted}
    events: list[tuple[str, str, dict[str, Any]]] = []
    for key, user in after.items():
        if key not in before:
            events.append(
                (
                    "user.adopted" if user.adopted else "user.created",
                    user.name,
                    {
                        "generation": new.generation,
                        "full_name": user.full_name,
                        "description": user.description,
                        "disabled": user.disabled,
                        "password_set": user.password is not None,
                        "force_change": bool(user.password and user.password.force_change),
                        "password_never_expires": user.password_never_expires,
                        "admin": user.admin,
                        "groups": user.groups,
                        "expires": user.expires,
                    },
                )
            )
        elif changes := _windows_user_changes(before[key], user):
            events.append(("user.updated", user.name, {"generation": new.generation, "changes": changes}))
    for key in before.keys() - after.keys():
        tombstone = deleted.get(key)
        events.append(
            (
                "user.deleted",
                before[key].name,
                {
                    "generation": new.generation,
                    "remove_profile": bool(tombstone and tombstone.remove_profile),
                    "sign_out": bool(tombstone and tombstone.sign_out),
                },
            )
        )
    old_groups = {g.name.casefold(): g for g in old.groups} if old else {}
    new_groups = {g.name.casefold(): g for g in new.groups}
    for key in sorted(new_groups.keys() - old_groups.keys()):
        events.append(("group.created", new_groups[key].name, {"generation": new.generation}))
    for key in sorted(old_groups.keys() - new_groups.keys()):
        events.append(("group.deleted", old_groups[key].name, {"generation": new.generation}))
    for key in sorted(new_groups.keys() & old_groups.keys()):
        if new_groups[key].reapply is not None and new_groups[key].reapply != old_groups[key].reapply:
            events.append(("group.reapplied", new_groups[key].name, {"generation": new.generation}))
    return sorted(events, key=lambda e: (e[0].startswith("group."), e[1].casefold()))
