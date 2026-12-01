"""Drift (FR-15): where the machine no longer matches what the agent last applied.

Compared with the agent's record of each managed user and group (what it last applied), not with
the newest document: a change that failed to apply is reported as a failure, not as drift.
Nothing is changed here. The admin decides in the app whether to re-apply the document or accept
the machine's values (FR-16, decision Q2), and either way sends a newly signed document.

Passwords are not compared: users changing their own password is expected. Group memberships
are compared only for groups the app may manage (allowed in agent.conf, or created by the app),
in both directions, so sudo or docker granted by hand shows up. Only the managed block of
authorized_keys is compared; keys added outside it are the user's own.
"""

from __future__ import annotations

import datetime
import os
from collections.abc import Iterable

from . import inventory, sshkeys
from .users import DEFAULT_WARN_DAYS, has_password, read_local_groups, read_local_users

_EPOCH = datetime.date(1970, 1, 1)
NO_MAX_AGE = (None, -1, 99_999)  # how "password never expires" can look in /etc/shadow


def _item(field: str, expected, actual) -> dict:
    return {"field": field, "expected": expected, "actual": actual}


def _shadow(root: str) -> dict[str, list[str]]:
    rows = {}
    with open(os.path.join(root, "etc/shadow"), encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.rstrip("\n").split(":")
            if len(parts) >= 8:
                rows.setdefault(parts[0], parts)
    return rows


def _number(value: str) -> int | None:
    try:
        return int(value) if value else None
    except ValueError:
        return None


def _expiry_date(applied: str) -> str | None:
    """What chage --expiredate was given ("-1", "0" or a date), as a date or None (never)."""
    if applied == "-1":
        return None
    if applied == "0":
        return _EPOCH.isoformat()
    return applied


def _shadow_expiry(row: list[str]) -> str:
    """The shadow expiry field in the form chage --expiredate takes."""
    days = _number(row[7])
    if days is None or days < 0:
        return "-1"
    if days == 0:
        return "0"
    return (_EPOCH + datetime.timedelta(days=days)).isoformat()


def user_drift(name: str, record: dict, *, allowed_groups: Iterable[str], root: str = "/") -> list[dict]:
    local = read_local_users(root).get(name)
    if local is None:
        return [_item("exists", True, False)]
    if local.uid != record.get("uid"):
        return [_item("uid", record.get("uid"), local.uid)]  # deleted and re-created by hand
    row = _shadow(root).get(name, [name, "", "", "", "", "", "", "", ""])
    items = []

    for field, actual in (("gecos", local.gecos), ("shell", local.shell)):
        if field in record and record[field] is not None and record[field] != actual:
            items.append(_item(field, record[field], actual))

    # Locked means password locked AND account expired (FR-12), so check both.
    expiry = _shadow_expiry(row)
    locked = record.get("locked")
    password_locked = local.pw_hash.startswith("!") or not has_password(local.pw_hash)
    if locked is True and not (password_locked and expiry == "0"):
        items.append(_item("locked", True, False))
    elif locked is False:
        if has_password(local.pw_hash) and local.pw_hash.startswith("!"):
            items.append(_item("locked", False, True))
        applied = record.get("expiredate") or "-1"
        if applied not in ("?", expiry):
            items.append(_item("expires", _expiry_date(applied), _expiry_date(expiry)))

    # A setting never applied was left at its default (None): useradd's, which means the same.
    if record.get("max_days") != "?":
        expected, actual = record.get("max_days"), _number(row[4])
        if (expected in NO_MAX_AGE) != (actual in NO_MAX_AGE) or (expected not in NO_MAX_AGE and expected != actual):
            items.append(_item("max_days", expected, None if actual in NO_MAX_AGE else actual))
    if record.get("warn_days") != "?":
        expected, actual = record.get("warn_days"), _number(row[5])
        if (DEFAULT_WARN_DAYS if expected is None else expected) != (DEFAULT_WARN_DAYS if actual is None else actual):
            items.append(_item("warn_days", expected, actual))

    manageable = set(allowed_groups) | set(record.get("manageable_groups", ()))
    member_of = {g.name for g in read_local_groups(root).values() if name in g.members} & manageable
    applied_groups = set(record.get("groups") or ())
    if ("sudo" in applied_groups) != ("sudo" in member_of):
        items.append(_item("sudo", "sudo" in applied_groups, "sudo" in member_of))
    expected_groups, actual_groups = sorted(applied_groups - {"sudo"}), sorted(member_of - {"sudo"})
    if expected_groups != actual_groups:
        items.append(_item("groups", expected_groups, actual_groups))

    if record.get("ssh_keys") is not None:
        text = inventory.read_authorized_keys(local.home, local.uid) if local.home.startswith("/") else None
        if text is not None:
            block, _outside = sshkeys.parse_authorized_keys(text)
            if block is None:
                items.append(_item("ssh_keys", record["ssh_keys"], None))  # markers damaged by hand
            else:
                keys = sshkeys.valid_keys(block)
                if sorted(keys) != sorted(record["ssh_keys"]) or len(keys) != len(block):
                    items.append(_item("ssh_keys", record["ssh_keys"], keys))
    return items


def compute(
    managed: dict[str, dict], managed_groups: dict[str, dict], *, allowed_groups: Iterable[str], root: str = "/"
) -> dict:
    """{"users": {name: [drift items]}, "groups": {name: [drift items]}}, only where there is drift."""
    users = {}
    if managed:
        allowed = set(allowed_groups) | set(managed_groups)
        for name in sorted(managed):
            record = {**managed[name], "manageable_groups": allowed}
            if items := user_drift(name, record, allowed_groups=allowed_groups, root=root):
                users[name] = items
    groups = {}
    if managed_groups:
        local = read_local_groups(root)
        for name, record in sorted(managed_groups.items()):
            group = local.get(name)
            if group is None:
                groups[name] = [_item("exists", True, False)]
            elif group.gid != record.get("gid"):
                groups[name] = [_item("gid", record.get("gid"), group.gid)]
    return {"users": users, "groups": groups}
