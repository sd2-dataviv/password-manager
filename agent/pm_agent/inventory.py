"""The machine's real state: local human users and their access (FR-2, FR-15).

Read straight from /etc/passwd, /etc/group and /etc/shadow, so only local accounts are seen
(not LDAP/SSSD). Password hashes are never reported: only whether a password is set or locked.
Public SSH keys are reported (so a user can be adopted with their keys), within a size budget.
"""

from __future__ import annotations

import os
import re
import stat
from datetime import date, timedelta

from . import sshkeys

HUMAN_UID_MIN = 1000
HUMAN_UID_MAX = 59999
# Names the server accepts in reports (see backend fleet_schemas.LinuxName).
_REPORTABLE_NAME = re.compile(r"^[A-Za-z0-9._][A-Za-z0-9._-]{0,31}\$?$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_EPOCH = date(1970, 1, 1)
MAX_AUTHORIZED_KEYS_BYTES = 1_000_000
# Reports must stay well under the server's 1 MB request limit.
KEY_BUDGET_BYTES = 400_000


def _path(root: str, absolute: str) -> str:
    return os.path.join(root, absolute.lstrip("/"))


def _read_colon_file(path: str, fields: int) -> list[list[str]]:
    rows = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line or line.startswith(("#", "+", "-")):  # skip NIS compat entries
                continue
            parts = line.split(":")
            if len(parts) >= fields:
                rows.append(parts)
    return rows


def _clean(text: str, limit: int) -> str:
    return _CONTROL.sub("", text)[:limit]


def _int(value: str) -> int | None:
    try:
        return int(value)
    except ValueError:
        return None


def read_authorized_keys(home: str, uid: int) -> str | None:
    """~/.ssh/authorized_keys; "" if absent, None if it is not safe to read.

    The home directory is writable by its user, so refuse symlinks and files owned by anyone
    other than the user or root.
    """
    ssh_dir = os.path.join(home, ".ssh")
    try:
        st = os.lstat(ssh_dir)
    except FileNotFoundError:
        return ""
    except OSError:
        return None
    if not stat.S_ISDIR(st.st_mode) or st.st_uid not in (uid, 0):
        return None

    try:
        fd = os.open(
            os.path.join(ssh_dir, "authorized_keys"),
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
        )
    except FileNotFoundError:
        return ""
    except OSError:
        return None  # includes ELOOP for a symlink
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid not in (uid, 0):
            return None
        data = os.read(fd, MAX_AUTHORIZED_KEYS_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_AUTHORIZED_KEYS_BYTES:
        return None
    return data.decode("utf-8", errors="replace")


def collect(root: str = "/", *, extra_groups: tuple[str, ...] = ()) -> dict:
    """Human users, plus the groups the app may use: those with a GID in the human range and the
    `extra_groups` the local config allows (such as sudo or docker)."""
    passwd = _read_colon_file(_path(root, "/etc/passwd"), 7)
    group_rows = _read_colon_file(_path(root, "/etc/group"), 4)
    try:
        shadow = {row[0]: row for row in _read_colon_file(_path(root, "/etc/shadow"), 8)}
    except PermissionError:
        shadow = {}

    group_by_gid: dict[int, str] = {}
    members: dict[str, set[str]] = {}
    for name, _pw, gid, users in (row[:4] for row in group_rows):
        gid_int = _int(gid)
        if gid_int is not None:
            group_by_gid.setdefault(gid_int, name)
        for user in filter(None, users.split(",")):
            members.setdefault(user.strip(), set()).add(name)

    users = []
    seen = set()
    key_budget = KEY_BUDGET_BYTES
    for name, _pw, uid_s, gid_s, gecos, home, shell in (row[:7] for row in passwd):
        uid, gid = _int(uid_s), _int(gid_s)
        if uid is None or not HUMAN_UID_MIN <= uid <= HUMAN_UID_MAX:
            continue
        if not _REPORTABLE_NAME.match(name) or name in seen:
            continue
        seen.add(name)

        groups = set(members.get(name, ()))
        if gid is not None and gid in group_by_gid:
            groups.add(group_by_gid[gid])
        groups = {g for g in groups if _REPORTABLE_NAME.match(g)}

        entry = shadow.get(name)
        pw_hash = entry[1] if entry else ""
        expire_days = _int(entry[7]) if entry and entry[7] else None
        max_days = _int(entry[4]) if entry and entry[4] else None
        warn_days = _int(entry[5]) if entry and entry[5] else None

        text = read_authorized_keys(_path(root, home), uid) if home.startswith("/") else None
        key_count = keys = None
        if text is not None:
            lines = [line.strip() for line in text.splitlines()]
            key_count = sum(1 for line in lines if line and not line.startswith("#"))
            # Keys without options, wherever they are in the file (adopting a user keeps them).
            keys = sshkeys.valid_keys(lines)
            size = sum(len(k) for k in keys)
            if size > key_budget:
                keys = None  # over budget: shown as unknown rather than cut short
            else:
                key_budget -= size

        users.append(
            {
                "name": name,
                "uid": uid,
                "gecos": _clean(gecos, 256),
                "home": _clean(home, 4096),
                "shell": _clean(shell, 4096),
                "groups": sorted(groups)[:256],
                "locked": pw_hash.startswith("!"),
                "password_set": pw_hash.lstrip("!") not in ("", "*"),
                "account_expires": (_EPOCH + timedelta(days=expire_days)).isoformat()
                if expire_days is not None and expire_days >= 0
                else None,
                "password_max_days": max_days if max_days is not None and 0 <= max_days <= 99999 else None,
                "password_warn_days": warn_days if warn_days is not None and 0 <= warn_days <= 99999 else None,
                "ssh_key_count": key_count,
                "ssh_keys": keys,
            }
        )
    users.sort(key=lambda u: (u["uid"], u["name"]))

    primary: dict[int, set[str]] = {}
    for row in passwd:
        gid = _int(row[3])
        if gid is not None:
            primary.setdefault(gid, set()).add(row[0])
    groups = []
    seen_groups = set()
    for name, _pw, gid_s, member_s in (row[:4] for row in group_rows):
        gid = _int(gid_s)
        if gid is None or name in seen_groups or not _REPORTABLE_NAME.match(name):
            continue
        in_range = HUMAN_UID_MIN <= gid <= HUMAN_UID_MAX
        # A user's own private group (same name, their primary GID) is not worth listing.
        if in_range and name in primary.get(gid, set()):
            continue
        if not in_range and name not in extra_groups:
            continue
        seen_groups.add(name)
        members = sorted({m.strip() for m in member_s.split(",") if _REPORTABLE_NAME.match(m.strip())})
        groups.append({"name": name, "gid": gid, "members": members[:2000]})
    groups.sort(key=lambda g: (g["gid"], g["name"]))
    return {"users": users, "groups": groups[:500]}


def os_release(root: str = "/") -> tuple[str, str]:
    """(NAME, VERSION_ID) from /etc/os-release, e.g. ("Ubuntu", "24.04")."""
    values = {}
    try:
        with open(_path(root, "/etc/os-release"), encoding="utf-8") as f:
            for line in f:
                key, sep, value = line.strip().partition("=")
                if sep:
                    values[key] = value.strip().strip('"')
    except OSError:
        pass
    return _clean(values.get("NAME", "Linux"), 64), _clean(values.get("VERSION_ID", "unknown"), 32)
