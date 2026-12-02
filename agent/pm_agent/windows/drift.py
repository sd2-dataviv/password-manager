"""Drift on Windows (W-14): where the machine no longer matches what the agent last applied.

The counterpart of pm_agent/drift.py, worked out from the inventory the agent reports anyway
(windows/inventory.py), so it costs no extra Windows calls. Compared with each managed account's
record (what was last applied), not with the newest document: a change that failed to apply is a
failure, not drift. Nothing is changed here; the admin decides in the app.

Not compared: passwords and "must change at next sign-in" (people change their own passwords),
and memberships of groups the app may not manage (anything outside allowed_groups and the app's
own groups), which are the machine owner's business. Settings whose applied value isn't known
yet (None, or "?" for the expiry) are skipped until they are applied.
"""

from __future__ import annotations

from collections.abc import Iterable

from .applier import UNKNOWN

ADMINISTRATORS = "administrators"
USERS = "users"

# (field in the report, key in the account's record, key in the inventory)
_SETTINGS = (
    ("full_name", "full_name", "full_name"),
    ("description", "description", "description"),
    ("disabled", "disabled", "disabled"),
    ("password_never_expires", "never_expires", "password_never_expires"),
    ("admin", "admin", "admin"),
)


def _item(field: str, expected, actual) -> dict:
    return {"field": field, "expected": expected, "actual": actual}


def user_drift(record: dict, local: dict | None, manageable: set[str]) -> list[dict]:
    """Drift items for one managed account; `manageable` holds casefolded group names."""
    if local is None:
        return [_item("exists", True, False)]
    if local.get("sid") != record.get("sid"):
        return [_item("sid", record.get("sid"), local.get("sid"))]  # deleted and re-created by hand
    items = []
    for field, key, reported in _SETTINGS:
        expected = record.get(key)
        if expected is not None and expected != local.get(reported):
            items.append(_item(field, expected, local.get(reported)))
    expires = record.get("expires", UNKNOWN)
    if expires != UNKNOWN and expires != local.get("expires"):
        items.append(_item("expires", expires, local.get("expires")))
    if record.get("groups") is not None:
        applied = {g.casefold(): g for g in record["groups"]}
        member_of = {g.casefold(): g for g in local.get("groups", ()) if g.casefold() in manageable}
        if applied.keys() != member_of.keys():
            items.append(
                _item(
                    "groups",
                    sorted(applied.values(), key=str.casefold),
                    sorted(member_of.values(), key=str.casefold),
                )
            )
    return items


def compute(
    managed: dict[str, dict], managed_groups: dict[str, dict], inventory: dict, *, allowed_groups: Iterable[str]
) -> dict:
    """{"users": {name: [items]}, "groups": {name: [items]}}, only where there is drift."""
    users_by_name = {u["name"].casefold(): u for u in inventory.get("users", ())}
    groups_by_name = {g["name"].casefold(): g for g in inventory.get("groups", ())}
    manageable = {g.casefold() for g in (*allowed_groups, *managed_groups)} - {ADMINISTRATORS, USERS}
    users = {}
    for name, record in sorted(managed.items()):
        if items := user_drift(record, users_by_name.get(name.casefold()), manageable):
            users[name] = items
    groups = {}
    for name, record in sorted(managed_groups.items()):
        local = groups_by_name.get(name.casefold())
        if local is None:
            groups[name] = [_item("exists", True, False)]
        elif local.get("sid") != record.get("sid"):
            groups[name] = [_item("sid", record.get("sid"), local.get("sid"))]
    return {"users": users, "groups": groups}
