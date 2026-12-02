"""Thin ctypes bindings for the Windows account APIs the agent uses.

Every buffer the system allocates is freed here; callers get plain Python values.
"""

from __future__ import annotations

import ctypes
import sys
from collections.abc import Iterator
from ctypes import wintypes as wt
from dataclasses import dataclass

if sys.platform != "win32":  # pragma: no cover - imported only on Windows
    raise ImportError("pm_agent.windows.winapi is Windows-only")

netapi32 = ctypes.WinDLL("netapi32", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
wtsapi32 = ctypes.WinDLL("wtsapi32", use_last_error=True)
userenv = ctypes.WinDLL("userenv", use_last_error=True)

NERR_SUCCESS = 0
ERROR_MORE_DATA = 234
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_NONE_MAPPED = 1332
MAX_PREFERRED_LENGTH = 0xFFFFFFFF
FILTER_NORMAL_ACCOUNT = 0x0002
TIMEQ_FOREVER = 0xFFFFFFFF

UF_SCRIPT = 0x0001
UF_ACCOUNTDISABLE = 0x0002
UF_NORMAL_ACCOUNT = 0x0200
USER_PRIV_USER = 1
UF_LOCKOUT = 0x0010
UF_PASSWD_NOTREQD = 0x0020
UF_DONT_EXPIRE_PASSWD = 0x10000

# Errors the agent turns into plain messages (pm_agent/windows/accounts.py).
ERROR_ACCESS_DENIED = 5
ERROR_FILE_NOT_FOUND = 2
ERROR_PATH_NOT_FOUND = 3
ERROR_PASSWORD_RESTRICTION = 1325
ERROR_NO_SUCH_ALIAS = 1376
ERROR_MEMBER_NOT_IN_ALIAS = 1377
ERROR_MEMBER_IN_ALIAS = 1378
ERROR_ALIAS_EXISTS = 1379
NERR_GROUP_NOT_FOUND = 2220
NERR_USER_NOT_FOUND = 2221
NERR_GROUP_EXISTS = 2223
NERR_USER_EXISTS = 2224
NERR_PASSWORD_TOO_SHORT = 2245
NERR_LAST_ADMIN = 2452

SID_TYPE_USER = 1
SID_TYPE_ALIAS = 4  # a local group
SID_TYPE_WELL_KNOWN_GROUP = 5


class WindowsError_(Exception):  # noqa: N801 (not the builtin alias)
    def __init__(self, what: str, code: int):
        super().__init__(f"{what} failed: {ctypes.FormatError(code).strip()} (error {code})")
        self.code = code


class USER_INFO_3(ctypes.Structure):  # noqa: N801 (Windows name)
    _fields_ = [
        ("name", wt.LPWSTR),
        ("password", wt.LPWSTR),
        ("password_age", wt.DWORD),
        ("priv", wt.DWORD),
        ("home_dir", wt.LPWSTR),
        ("comment", wt.LPWSTR),
        ("flags", wt.DWORD),
        ("script_path", wt.LPWSTR),
        ("auth_flags", wt.DWORD),
        ("full_name", wt.LPWSTR),
        ("usr_comment", wt.LPWSTR),
        ("parms", wt.LPWSTR),
        ("workstations", wt.LPWSTR),
        ("last_logon", wt.DWORD),
        ("last_logoff", wt.DWORD),
        ("acct_expires", wt.DWORD),
        ("max_storage", wt.DWORD),
        ("units_per_week", wt.DWORD),
        ("logon_hours", ctypes.c_void_p),
        ("bad_pw_count", wt.DWORD),
        ("num_logons", wt.DWORD),
        ("logon_server", wt.LPWSTR),
        ("country_code", wt.DWORD),
        ("code_page", wt.DWORD),
        ("user_id", wt.DWORD),
        ("primary_group_id", wt.DWORD),
        ("profile", wt.LPWSTR),
        ("home_dir_drive", wt.LPWSTR),
        ("password_expired", wt.DWORD),
    ]


class USER_INFO_24(ctypes.Structure):  # noqa: N801
    _fields_ = [
        ("internet_identity", wt.BOOL),
        ("flags", wt.DWORD),
        ("internet_provider_name", wt.LPWSTR),
        ("internet_principal_name", wt.LPWSTR),
        ("user_sid", ctypes.c_void_p),
    ]


class USER_INFO_1(ctypes.Structure):  # noqa: N801
    _fields_ = [
        ("name", wt.LPWSTR),
        ("password", wt.LPWSTR),
        ("password_age", wt.DWORD),
        ("priv", wt.DWORD),
        ("home_dir", wt.LPWSTR),
        ("comment", wt.LPWSTR),
        ("flags", wt.DWORD),
        ("script_path", wt.LPWSTR),
    ]


class USER_INFO_TEXT(ctypes.Structure):  # noqa: N801 (levels 1003 password, 1007 comment, 1011 full name)
    _fields_ = [("value", wt.LPWSTR)]


class USER_INFO_DWORD(ctypes.Structure):  # noqa: N801 (levels 1008 flags, 1017 acct_expires)
    _fields_ = [("value", wt.DWORD)]


class LOCALGROUP_INFO_1(ctypes.Structure):  # noqa: N801
    _fields_ = [("name", wt.LPWSTR), ("comment", wt.LPWSTR)]


class LOCALGROUP_MEMBERS_INFO_0(ctypes.Structure):  # noqa: N801
    _fields_ = [("sid", ctypes.c_void_p)]


class WTS_SESSION_INFOW(ctypes.Structure):  # noqa: N801
    _fields_ = [("session_id", wt.DWORD), ("station_name", wt.LPWSTR), ("state", ctypes.c_int)]


class LOCALGROUP_MEMBERS_INFO_2(ctypes.Structure):  # noqa: N801
    _fields_ = [("sid", ctypes.c_void_p), ("sidusage", wt.DWORD), ("domainandname", wt.LPWSTR)]


class USER_MODALS_INFO_0(ctypes.Structure):  # noqa: N801
    _fields_ = [
        ("min_passwd_len", wt.DWORD),
        ("max_passwd_age", wt.DWORD),
        ("min_passwd_age", wt.DWORD),
        ("force_logoff", wt.DWORD),
        ("password_hist_len", wt.DWORD),
    ]


_LPBYTE_P = ctypes.POINTER(ctypes.c_void_p)
_DWORD_P = ctypes.POINTER(wt.DWORD)
_DWORD_PTR_P = ctypes.POINTER(ctypes.c_size_t)

netapi32.NetApiBufferFree.argtypes = [ctypes.c_void_p]
netapi32.NetApiBufferFree.restype = wt.DWORD
netapi32.NetUserEnum.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, _LPBYTE_P, wt.DWORD, _DWORD_P, _DWORD_P, _DWORD_P]
netapi32.NetUserEnum.restype = wt.DWORD
netapi32.NetUserGetInfo.argtypes = [wt.LPCWSTR, wt.LPCWSTR, wt.DWORD, _LPBYTE_P]
netapi32.NetUserGetInfo.restype = wt.DWORD
netapi32.NetLocalGroupEnum.argtypes = [wt.LPCWSTR, wt.DWORD, _LPBYTE_P, wt.DWORD, _DWORD_P, _DWORD_P, _DWORD_PTR_P]
netapi32.NetLocalGroupEnum.restype = wt.DWORD
netapi32.NetLocalGroupGetMembers.argtypes = [
    wt.LPCWSTR,
    wt.LPCWSTR,
    wt.DWORD,
    _LPBYTE_P,
    wt.DWORD,
    _DWORD_P,
    _DWORD_P,
    _DWORD_PTR_P,
]
netapi32.NetLocalGroupGetMembers.restype = wt.DWORD
netapi32.NetUserModalsGet.argtypes = [wt.LPCWSTR, wt.DWORD, _LPBYTE_P]
netapi32.NetUserModalsGet.restype = wt.DWORD

advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wt.LPWSTR)]
advapi32.ConvertSidToStringSidW.restype = wt.BOOL
advapi32.ConvertStringSidToSidW.argtypes = [wt.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
advapi32.ConvertStringSidToSidW.restype = wt.BOOL
advapi32.LookupAccountNameW.argtypes = [
    wt.LPCWSTR,
    wt.LPCWSTR,
    ctypes.c_void_p,
    _DWORD_P,
    wt.LPWSTR,
    _DWORD_P,
    _DWORD_P,
]
advapi32.LookupAccountNameW.restype = wt.BOOL
advapi32.LookupAccountSidW.argtypes = [
    wt.LPCWSTR,
    ctypes.c_void_p,
    wt.LPWSTR,
    _DWORD_P,
    wt.LPWSTR,
    _DWORD_P,
    _DWORD_P,
]
advapi32.LookupAccountSidW.restype = wt.BOOL
kernel32.LocalFree.argtypes = [ctypes.c_void_p]
kernel32.LocalFree.restype = ctypes.c_void_p
kernel32.GetComputerNameW.argtypes = [wt.LPWSTR, _DWORD_P]
kernel32.GetComputerNameW.restype = wt.BOOL

netapi32.NetUserAdd.argtypes = [wt.LPCWSTR, wt.DWORD, ctypes.c_void_p, _DWORD_P]
netapi32.NetUserAdd.restype = wt.DWORD
netapi32.NetUserSetInfo.argtypes = [wt.LPCWSTR, wt.LPCWSTR, wt.DWORD, ctypes.c_void_p, _DWORD_P]
netapi32.NetUserSetInfo.restype = wt.DWORD
netapi32.NetUserDel.argtypes = [wt.LPCWSTR, wt.LPCWSTR]
netapi32.NetUserDel.restype = wt.DWORD
netapi32.NetLocalGroupAdd.argtypes = [wt.LPCWSTR, wt.DWORD, ctypes.c_void_p, _DWORD_P]
netapi32.NetLocalGroupAdd.restype = wt.DWORD
netapi32.NetLocalGroupDel.argtypes = [wt.LPCWSTR, wt.LPCWSTR]
netapi32.NetLocalGroupDel.restype = wt.DWORD
for _fn in (netapi32.NetLocalGroupAddMembers, netapi32.NetLocalGroupDelMembers):
    _fn.argtypes = [wt.LPCWSTR, wt.LPCWSTR, wt.DWORD, ctypes.c_void_p, wt.DWORD]
    _fn.restype = wt.DWORD

wtsapi32.WTSEnumerateSessionsW.argtypes = [wt.HANDLE, wt.DWORD, wt.DWORD, _LPBYTE_P, _DWORD_P]
wtsapi32.WTSEnumerateSessionsW.restype = wt.BOOL
wtsapi32.WTSQuerySessionInformationW.argtypes = [wt.HANDLE, wt.DWORD, ctypes.c_int, _LPBYTE_P, _DWORD_P]
wtsapi32.WTSQuerySessionInformationW.restype = wt.BOOL
wtsapi32.WTSLogoffSession.argtypes = [wt.HANDLE, wt.DWORD, wt.BOOL]
wtsapi32.WTSLogoffSession.restype = wt.BOOL
wtsapi32.WTSFreeMemory.argtypes = [ctypes.c_void_p]
wtsapi32.WTSFreeMemory.restype = None
userenv.DeleteProfileW.argtypes = [wt.LPCWSTR, wt.LPCWSTR, wt.LPCWSTR]
userenv.DeleteProfileW.restype = wt.BOOL

WTS_CURRENT_SERVER_HANDLE = None
WTS_USER_NAME = 5
WTS_DOMAIN_NAME = 7


def _check(status: int, what: str) -> None:
    if status not in (NERR_SUCCESS, ERROR_MORE_DATA):
        raise WindowsError_(what, status)


def sid_to_string(psid) -> str:
    out = wt.LPWSTR()
    if not advapi32.ConvertSidToStringSidW(psid, ctypes.byref(out)):
        raise WindowsError_("ConvertSidToStringSid", ctypes.get_last_error())
    try:
        return out.value or ""
    finally:
        kernel32.LocalFree(out)


def lookup_sid(sid: str) -> tuple[str, str] | None:
    """(domain, name) for a SID string such as S-1-5-32-544, in this Windows' language; None if unknown."""
    psid = ctypes.c_void_p()
    if not advapi32.ConvertStringSidToSidW(sid, ctypes.byref(psid)):
        raise WindowsError_("ConvertStringSidToSid", ctypes.get_last_error())
    try:
        name = ctypes.create_unicode_buffer(256)
        domain = ctypes.create_unicode_buffer(256)
        n, d, use = wt.DWORD(256), wt.DWORD(256), wt.DWORD()
        if not advapi32.LookupAccountSidW(
            None, psid, name, ctypes.byref(n), domain, ctypes.byref(d), ctypes.byref(use)
        ):
            code = ctypes.get_last_error()
            if code == ERROR_NONE_MAPPED:
                return None
            raise WindowsError_("LookupAccountSid", code)
        return domain.value, name.value
    finally:
        kernel32.LocalFree(psid)


def lookup_name(name: str) -> str | None:
    """SID string for an account or group name on this machine; None if no such account."""
    sid = ctypes.create_string_buffer(256)
    domain = ctypes.create_unicode_buffer(256)
    cb, cch, use = wt.DWORD(256), wt.DWORD(256), wt.DWORD()
    if not advapi32.LookupAccountNameW(None, name, sid, ctypes.byref(cb), domain, ctypes.byref(cch), ctypes.byref(use)):
        code = ctypes.get_last_error()
        if code == ERROR_NONE_MAPPED:
            return None
        raise WindowsError_("LookupAccountName", code)
    return sid_to_string(sid)


def _enumerate(call, struct, what: str) -> Iterator:
    """Drive a Net*Enum-style call that pages with ERROR_MORE_DATA; yields struct copies' fields."""
    resume = None
    while True:
        buf = ctypes.c_void_p()
        read, total = wt.DWORD(), wt.DWORD()
        status, resume = call(buf, read, total, resume)
        _check(status, what)
        try:
            if buf.value:
                array = ctypes.cast(buf, ctypes.POINTER(struct))
                for i in range(read.value):
                    yield array[i]
        finally:
            if buf.value:
                netapi32.NetApiBufferFree(buf)
        if status != ERROR_MORE_DATA:
            return


@dataclass(frozen=True)
class RawUser:
    name: str
    full_name: str
    comment: str
    flags: int
    rid: int
    password_age: int
    password_expired: bool
    last_logon: int
    acct_expires: int


def users() -> list[RawUser]:
    def call(buf, read, total, resume):
        handle = wt.DWORD(resume or 0)
        status = netapi32.NetUserEnum(
            None,
            3,
            FILTER_NORMAL_ACCOUNT,
            ctypes.byref(buf),
            MAX_PREFERRED_LENGTH,
            ctypes.byref(read),
            ctypes.byref(total),
            ctypes.byref(handle),
        )
        return status, handle.value

    out = []
    for u in _enumerate(call, USER_INFO_3, "NetUserEnum"):
        out.append(
            RawUser(
                name=u.name or "",
                full_name=u.full_name or "",
                comment=u.comment or "",
                flags=u.flags,
                rid=u.user_id,
                password_age=u.password_age,
                password_expired=bool(u.password_expired),
                last_logon=u.last_logon,
                acct_expires=u.acct_expires,
            )
        )
    return out


def user_identity(name: str) -> tuple[str, bool | None]:
    """(SID string, linked to a Microsoft account?) for a local account. The link is None when
    Windows won't say."""
    buf = ctypes.c_void_p()
    status = netapi32.NetUserGetInfo(None, name, 24, ctypes.byref(buf))
    if status == NERR_SUCCESS and buf.value:
        try:
            info = ctypes.cast(buf, ctypes.POINTER(USER_INFO_24)).contents
            return sid_to_string(info.user_sid), bool(info.internet_identity)
        finally:
            netapi32.NetApiBufferFree(buf)
    sid = lookup_name(name)
    if sid is None:
        raise WindowsError_(f"NetUserGetInfo({name})", status)
    return sid, None


@dataclass(frozen=True)
class RawGroup:
    name: str
    comment: str


def local_groups() -> list[RawGroup]:
    def call(buf, read, total, resume):
        handle = ctypes.c_size_t(resume or 0)
        status = netapi32.NetLocalGroupEnum(
            None,
            1,
            ctypes.byref(buf),
            MAX_PREFERRED_LENGTH,
            ctypes.byref(read),
            ctypes.byref(total),
            ctypes.byref(handle),
        )
        return status, handle.value

    return [RawGroup(g.name or "", g.comment or "") for g in _enumerate(call, LOCALGROUP_INFO_1, "NetLocalGroupEnum")]


def group_member_sids(group: str) -> list[tuple[str, int]]:
    """(SID string, SID type) of each member of a local group."""

    def call(buf, read, total, resume):
        handle = ctypes.c_size_t(resume or 0)
        status = netapi32.NetLocalGroupGetMembers(
            None,
            group,
            2,
            ctypes.byref(buf),
            MAX_PREFERRED_LENGTH,
            ctypes.byref(read),
            ctypes.byref(total),
            ctypes.byref(handle),
        )
        return status, handle.value

    what = f"NetLocalGroupGetMembers({group})"
    return [(sid_to_string(m.sid), m.sidusage) for m in _enumerate(call, LOCALGROUP_MEMBERS_INFO_2, what)]


@dataclass(frozen=True)
class RawPolicy:
    min_length: int
    max_age: int
    min_age: int
    history: int


def password_policy() -> RawPolicy:
    buf = ctypes.c_void_p()
    _check(netapi32.NetUserModalsGet(None, 0, ctypes.byref(buf)), "NetUserModalsGet")
    try:
        m = ctypes.cast(buf, ctypes.POINTER(USER_MODALS_INFO_0)).contents
        return RawPolicy(m.min_passwd_len, m.max_passwd_age, m.min_passwd_age, m.password_hist_len)
    finally:
        netapi32.NetApiBufferFree(buf)


# --- Changing accounts (milestone W2) ------------------------------------------------------
# Passwords are passed straight to Windows and never kept, logged or put in an error message.


def computer_name() -> str:
    buf = ctypes.create_unicode_buffer(64)
    size = wt.DWORD(64)
    if not kernel32.GetComputerNameW(buf, ctypes.byref(size)):
        raise WindowsError_("GetComputerName", ctypes.get_last_error())
    return buf.value


@dataclass(frozen=True)
class RawAccount:
    name: str
    full_name: str
    comment: str
    flags: int
    rid: int
    password_expired: bool
    acct_expires: int


def get_user(name: str) -> RawAccount | None:
    """One local account (level 3), or None if there is no such account."""
    buf = ctypes.c_void_p()
    status = netapi32.NetUserGetInfo(None, name, 3, ctypes.byref(buf))
    if status == NERR_USER_NOT_FOUND:
        return None
    _check(status, f"NetUserGetInfo({name})")
    try:
        u = ctypes.cast(buf, ctypes.POINTER(USER_INFO_3)).contents
        return RawAccount(
            name=u.name or "",
            full_name=u.full_name or "",
            comment=u.comment or "",
            flags=u.flags,
            rid=u.user_id,
            password_expired=bool(u.password_expired),
            acct_expires=u.acct_expires,
        )
    finally:
        netapi32.NetApiBufferFree(buf)


def add_user(name: str, password: str, comment: str, flags: int) -> None:
    info = USER_INFO_1(name, password, 0, USER_PRIV_USER, None, comment, flags | UF_SCRIPT, None)
    _check(netapi32.NetUserAdd(None, 1, ctypes.byref(info), None), "NetUserAdd")


def _set(name: str, level: int, info: ctypes.Structure, what: str) -> None:
    _check(netapi32.NetUserSetInfo(None, name, level, ctypes.byref(info), None), what)


def set_password(name: str, password: str) -> None:
    _set(name, 1003, USER_INFO_TEXT(password), "Setting the password")


def set_comment(name: str, comment: str) -> None:
    _set(name, 1007, USER_INFO_TEXT(comment), "Setting the description")


def set_full_name(name: str, full_name: str) -> None:
    _set(name, 1011, USER_INFO_TEXT(full_name), "Setting the full name")


def set_flags(name: str, flags: int) -> None:
    _set(name, 1008, USER_INFO_DWORD(flags | UF_SCRIPT), "Setting the account flags")


def set_acct_expires(name: str, value: int) -> None:
    _set(name, 1017, USER_INFO_DWORD(value), "Setting the expiry date")


def set_password_expired(name: str, expired: bool) -> None:
    """*User must change password at next sign-in*: only settable through level 3 (or 4)."""
    buf = ctypes.c_void_p()
    _check(netapi32.NetUserGetInfo(None, name, 3, ctypes.byref(buf)), f"NetUserGetInfo({name})")
    try:
        info = ctypes.cast(buf, ctypes.POINTER(USER_INFO_3)).contents
        info.password_expired = 1 if expired else 0
        info.password = None  # unchanged
        _check(netapi32.NetUserSetInfo(None, name, 3, buf, None), "Setting must-change-password")
    finally:
        netapi32.NetApiBufferFree(buf)


def delete_user(name: str) -> None:
    _check(netapi32.NetUserDel(None, name), "NetUserDel")


def add_group(name: str, comment: str) -> None:
    info = LOCALGROUP_INFO_1(name, comment)
    _check(netapi32.NetLocalGroupAdd(None, 1, ctypes.byref(info), None), "NetLocalGroupAdd")


def delete_group(name: str) -> None:
    _check(netapi32.NetLocalGroupDel(None, name), "NetLocalGroupDel")


def _with_sid(sid: str, fn):
    psid = ctypes.c_void_p()
    if not advapi32.ConvertStringSidToSidW(sid, ctypes.byref(psid)):
        raise WindowsError_("ConvertStringSidToSid", ctypes.get_last_error())
    try:
        return fn(psid)
    finally:
        kernel32.LocalFree(psid)


def add_member(group: str, member_sid: str) -> None:
    """Add to a local group by SID; already a member is fine."""

    def call(psid):
        member = LOCALGROUP_MEMBERS_INFO_0(psid)
        status = netapi32.NetLocalGroupAddMembers(None, group, 0, ctypes.byref(member), 1)
        if status != ERROR_MEMBER_IN_ALIAS:
            _check(status, f"Adding to {group}")

    _with_sid(member_sid, call)


def remove_member(group: str, member_sid: str) -> None:
    """Remove from a local group by SID; not a member is fine."""

    def call(psid):
        member = LOCALGROUP_MEMBERS_INFO_0(psid)
        status = netapi32.NetLocalGroupDelMembers(None, group, 0, ctypes.byref(member), 1)
        if status != ERROR_MEMBER_NOT_IN_ALIAS:
            _check(status, f"Removing from {group}")

    _with_sid(member_sid, call)


def _session_text(session_id: int, kind: int) -> str:
    buf, size = ctypes.c_void_p(), wt.DWORD()
    if not wtsapi32.WTSQuerySessionInformationW(
        WTS_CURRENT_SERVER_HANDLE, session_id, kind, ctypes.byref(buf), ctypes.byref(size)
    ):
        return ""
    try:
        return ctypes.wstring_at(buf.value) if buf.value else ""
    finally:
        wtsapi32.WTSFreeMemory(buf)


def sessions() -> list[tuple[int, str, str]]:
    """(session id, domain, user name) of every session with a signed-in user, connected or not."""
    buf, count = ctypes.c_void_p(), wt.DWORD()
    if not wtsapi32.WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, ctypes.byref(buf), ctypes.byref(count)):
        raise WindowsError_("WTSEnumerateSessions", ctypes.get_last_error())
    try:
        array = ctypes.cast(buf, ctypes.POINTER(WTS_SESSION_INFOW))
        ids = [array[i].session_id for i in range(count.value)]
    finally:
        wtsapi32.WTSFreeMemory(buf)
    out = []
    for sid in ids:
        user = _session_text(sid, WTS_USER_NAME)
        if user:
            out.append((sid, _session_text(sid, WTS_DOMAIN_NAME), user))
    return out


def log_off(session_id: int) -> None:
    if not wtsapi32.WTSLogoffSession(WTS_CURRENT_SERVER_HANDLE, session_id, True):
        raise WindowsError_("WTSLogoffSession", ctypes.get_last_error())


def delete_profile(sid: str) -> bool:
    """Delete the profile folder and its registry entry. False if the account had no profile."""
    if userenv.DeleteProfileW(sid, None, None):
        return True
    code = ctypes.get_last_error()
    if code in (ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND):
        return False
    raise WindowsError_("DeleteProfile", code)
