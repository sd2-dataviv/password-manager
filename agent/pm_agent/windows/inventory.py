"""A Windows machine's real state: local accounts, local groups and the password policy (W-2, W-14).

Built-in groups are named by their English name, found through their well-known SID, so the
report is the same on a German or French Windows (where Administrators is "Administratoren").
Nothing secret is reported: no password data, and for Microsoft-linked accounts only the fact
that they are linked (not the Microsoft account's email address).
"""

from __future__ import annotations

import re
import time
import winreg
from datetime import date, datetime, timezone

from . import winapi

# Well-known built-in local groups: SID -> English name (as written in agent.conf and documents).
WELL_KNOWN_GROUPS = {
    "S-1-5-32-544": "Administrators",
    "S-1-5-32-545": "Users",
    "S-1-5-32-546": "Guests",
    "S-1-5-32-547": "Power Users",
    "S-1-5-32-551": "Backup Operators",
    "S-1-5-32-552": "Replicator",
    "S-1-5-32-555": "Remote Desktop Users",
    "S-1-5-32-556": "Network Configuration Operators",
    "S-1-5-32-558": "Performance Monitor Users",
    "S-1-5-32-559": "Performance Log Users",
    "S-1-5-32-562": "Distributed COM Users",
    "S-1-5-32-568": "IIS_IUSRS",
    "S-1-5-32-569": "Cryptographic Operators",
    "S-1-5-32-573": "Event Log Readers",
    "S-1-5-32-578": "Hyper-V Administrators",
    "S-1-5-32-579": "Access Control Assistance Operators",
    "S-1-5-32-580": "Remote Management Users",
    "S-1-5-32-583": "Device Owners",
}
ADMINISTRATORS_SID = "S-1-5-32-544"
# Built-in accounts (Administrator 500, Guest 501, DefaultAccount 503, WDAGUtilityAccount 504, ...).
FIRST_ORDINARY_RID = 1000
# Windows Home has no Remote Desktop host, so Remote Desktop Users membership does nothing there.
HOME_EDITIONS = {"Core", "CoreN", "CoreSingleLanguage", "CoreCountrySpecific"}
FIRST_WINDOWS_11_BUILD = 22000

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _clean(text: str, limit: int) -> str:
    return _CONTROL.sub("", text or "")[:limit]


def _timestamp(seconds: int) -> str | None:
    """Seconds since 1970 (UTC) as ISO 8601; None for 0 (never)."""
    if not seconds:
        return None
    return datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat(timespec="seconds")


def expiry_date(acct_expires: int) -> str | None:
    """The account's expiry as the first day it no longer works (machine time), like Ubuntu's
    `chage -E`; None if it never expires. Windows shows the same instant as "end of" the day before."""
    if acct_expires in (winapi.TIMEQ_FOREVER, 0):
        return None
    return date.fromtimestamp(acct_expires).isoformat()


def _registry() -> dict[str, str]:
    values: dict[str, str] = {}
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as key:
        for name in ("ProductName", "DisplayVersion", "ReleaseId", "CurrentBuildNumber", "UBR", "EditionID"):
            try:
                values[name] = str(winreg.QueryValueEx(key, name)[0])
            except OSError:
                pass
    return values


def describe_os(values: dict[str, str]) -> tuple[str, str, str]:
    """(os name, os version, edition id), e.g. ("Windows 11 Pro", "24H2 (build 26100.2033)", "Professional").

    Windows 11 still says "Windows 10" in ProductName; the build number tells them apart."""
    build = values.get("CurrentBuildNumber", "0")
    product = values.get("ProductName", "Windows")
    if build.isdigit() and int(build) >= FIRST_WINDOWS_11_BUILD:
        product = product.replace("Windows 10", "Windows 11")
    release = values.get("DisplayVersion") or values.get("ReleaseId") or ""
    full_build = f"{build}.{values['UBR']}" if values.get("UBR") else build
    version = f"{release} (build {full_build})".strip()
    # hosts.os_version is 32 characters.
    return _clean(product, 64), _clean(version, 32), _clean(values.get("EditionID", ""), 64)


def os_release() -> tuple[str, str]:
    name, version, _edition = describe_os(_registry())
    return name, version


def _group_sid(name: str) -> str | None:
    try:
        return winapi.lookup_name(name)
    except winapi.WindowsError_:
        return None


def collect(*, allowed_groups=(), protected=(), now: float | None = None) -> dict:
    """Everything the report's inventory needs. `allowed_groups` and `protected` come from agent.conf."""
    now = time.time() if now is None else now
    _name, _version, edition = describe_os(_registry())

    accounts = []
    sid_to_name: dict[str, str] = {}
    for raw in winapi.users():
        sid, microsoft = winapi.user_identity(raw.name)
        sid_to_name[sid] = raw.name
        accounts.append((raw, sid, microsoft))

    groups = []
    memberships: dict[str, list[str]] = {sid: [] for sid in sid_to_name}
    for raw in winapi.local_groups():
        sid = _group_sid(raw.name)
        english = WELL_KNOWN_GROUPS.get(sid or "")
        name = english or raw.name
        try:
            member_sids = [s for s, _kind in winapi.group_member_sids(raw.name)]
        except winapi.WindowsError_:
            member_sids = []
        members = sorted((sid_to_name[s] for s in member_sids if s in sid_to_name), key=str.lower)
        for s in member_sids:
            if s in memberships:
                memberships[s].append(name)
        group = {
            "name": _clean(name, 256),
            "sid": sid or "",
            "builtin": bool(sid and sid.startswith("S-1-5-32-")),
            "members": members,
            "managed": False,
        }
        if english and english != raw.name:
            group["local_name"] = _clean(raw.name, 256)  # what this Windows calls it
        groups.append(group)
    admins = next((g for g in groups if g["sid"] == ADMINISTRATORS_SID), None)
    admin_names = {n.lower() for n in admins["members"]} if admins else set()

    users = []
    for raw, sid, microsoft in accounts:
        users.append(
            {
                "name": _clean(raw.name, 20),
                "sid": sid,
                "rid": raw.rid,
                "full_name": _clean(raw.full_name, 256),
                "description": _clean(raw.comment, 256),
                "disabled": bool(raw.flags & winapi.UF_ACCOUNTDISABLE),
                "locked_out": bool(raw.flags & winapi.UF_LOCKOUT),
                "admin": raw.name.lower() in admin_names,
                "groups": sorted(set(memberships.get(sid, [])), key=str.lower),
                "expires": expiry_date(raw.acct_expires),
                "password_never_expires": bool(raw.flags & winapi.UF_DONT_EXPIRE_PASSWD),
                "password_required": not raw.flags & winapi.UF_PASSWD_NOTREQD,
                "must_change_password": raw.password_expired,
                "password_last_set": _timestamp(int(now) - raw.password_age) if raw.password_age else None,
                "last_logon": _timestamp(raw.last_logon),
                "microsoft_account": microsoft,
                "builtin": raw.rid < FIRST_ORDINARY_RID,
                "managed": False,
            }
        )
    users.sort(key=lambda u: u["name"].lower())
    groups.sort(key=lambda g: g["name"].lower())

    policy = winapi.password_policy()
    return {
        "os": "windows",
        "edition": edition,
        "remote_desktop": edition not in HOME_EDITIONS,
        "users": users,
        "groups": groups,
        "policy": {
            "min_length": policy.min_length,
            "max_age_days": None if policy.max_age == winapi.TIMEQ_FOREVER else policy.max_age // 86400,
            "min_age_days": policy.min_age // 86400,
            "history": policy.history,
        },
        "limits": {"groups": list(allowed_groups), "protected": list(protected)},
    }
