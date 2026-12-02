"""Thin ctypes bindings for the Windows account APIs the agent uses. Read-only in milestone W1.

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

NERR_SUCCESS = 0
ERROR_MORE_DATA = 234
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_NONE_MAPPED = 1332
MAX_PREFERRED_LENGTH = 0xFFFFFFFF
FILTER_NORMAL_ACCOUNT = 0x0002
TIMEQ_FOREVER = 0xFFFFFFFF

UF_ACCOUNTDISABLE = 0x0002
UF_LOCKOUT = 0x0010
UF_PASSWD_NOTREQD = 0x0020
UF_DONT_EXPIRE_PASSWD = 0x10000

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


class LOCALGROUP_INFO_1(ctypes.Structure):  # noqa: N801
    _fields_ = [("name", wt.LPWSTR), ("comment", wt.LPWSTR)]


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
