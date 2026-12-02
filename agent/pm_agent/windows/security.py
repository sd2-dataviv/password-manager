"""Protecting the agent's files on Windows: a locked-down folder ACL, and DPAPI for the private key.

The agent runs as LocalSystem, so it can always re-apply the ACL; it does on every start. The
ACL is the Windows equivalent of root-owned 0700/0600 files on Ubuntu.
"""

from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes as wt

if sys.platform != "win32":  # pragma: no cover
    raise ImportError("pm_agent.windows.security is Windows-only")

advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
shell32 = ctypes.WinDLL("shell32", use_last_error=True)

SDDL_REVISION_1 = 1
SE_FILE_OBJECT = 1
DACL_SECURITY_INFORMATION = 0x00000004
PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
CRYPTPROTECT_UI_FORBIDDEN = 0x1
CRYPTPROTECT_LOCAL_MACHINE = 0x4

# Protected (no inheritance from above); full control for SYSTEM and Administrators only, on the
# folder and everything created in it.
PRIVATE_FOLDER_SDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
# Agent's own entropy for DPAPI, so other programs' blobs and ours can't be swapped.
_ENTROPY = b"pm-agent:agent-key:v1"


class DATA_BLOB(ctypes.Structure):  # noqa: N801
    _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
    wt.LPCWSTR,
    wt.DWORD,
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.POINTER(wt.ULONG),
]
advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wt.BOOL
advapi32.GetSecurityDescriptorDacl.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(wt.BOOL),
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.POINTER(wt.BOOL),
]
advapi32.GetSecurityDescriptorDacl.restype = wt.BOOL
advapi32.SetNamedSecurityInfoW.argtypes = [
    wt.LPWSTR,
    wt.DWORD,
    wt.DWORD,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_void_p,
]
advapi32.SetNamedSecurityInfoW.restype = wt.DWORD
advapi32.GetNamedSecurityInfoW.argtypes = [
    wt.LPCWSTR,
    wt.DWORD,
    wt.DWORD,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.c_void_p,
    ctypes.POINTER(ctypes.c_void_p),
]
advapi32.GetNamedSecurityInfoW.restype = wt.DWORD
advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
    ctypes.c_void_p,
    wt.DWORD,
    wt.DWORD,
    ctypes.POINTER(wt.LPWSTR),
    ctypes.POINTER(wt.ULONG),
]
advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = wt.BOOL
crypt32.CryptProtectData.argtypes = [
    ctypes.POINTER(DATA_BLOB),
    wt.LPCWSTR,
    ctypes.POINTER(DATA_BLOB),
    ctypes.c_void_p,
    ctypes.c_void_p,
    wt.DWORD,
    ctypes.POINTER(DATA_BLOB),
]
crypt32.CryptProtectData.restype = wt.BOOL
crypt32.CryptUnprotectData.argtypes = [
    ctypes.POINTER(DATA_BLOB),
    ctypes.POINTER(wt.LPWSTR),
    ctypes.POINTER(DATA_BLOB),
    ctypes.c_void_p,
    ctypes.c_void_p,
    wt.DWORD,
    ctypes.POINTER(DATA_BLOB),
]
crypt32.CryptUnprotectData.restype = wt.BOOL
kernel32.LocalFree.argtypes = [ctypes.c_void_p]
kernel32.LocalFree.restype = ctypes.c_void_p


class SecurityError(Exception):
    pass


def _fail(what: str, code: int | None = None) -> SecurityError:
    code = ctypes.get_last_error() if code is None else code
    return SecurityError(f"{what} failed: {ctypes.FormatError(code).strip()} (error {code})")


def is_admin() -> bool:
    """True when running elevated (an administrator PowerShell, or as SYSTEM)."""
    try:
        return bool(shell32.IsUserAnAdmin())
    except OSError:
        return False


def protect_folder(path: str, *, sddl: str = PRIVATE_FOLDER_SDDL) -> None:
    """Replace the folder's DACL (and so its files', through inheritance) with `sddl`."""
    sd = ctypes.c_void_p()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, ctypes.byref(sd), None):
        raise _fail("ConvertStringSecurityDescriptorToSecurityDescriptor")
    try:
        present, defaulted, dacl = wt.BOOL(), wt.BOOL(), ctypes.c_void_p()
        if not advapi32.GetSecurityDescriptorDacl(
            sd, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted)
        ):
            raise _fail("GetSecurityDescriptorDacl")
        info = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
        status = advapi32.SetNamedSecurityInfoW(path, SE_FILE_OBJECT, info, None, None, dacl, None)
        if status:
            raise _fail(f"Setting the permissions of {path}", status)
    finally:
        kernel32.LocalFree(sd)


def folder_sddl(path: str) -> str:
    """The DACL of `path` in SDDL form (for checks and tests)."""
    dacl, sd = ctypes.c_void_p(), ctypes.c_void_p()
    status = advapi32.GetNamedSecurityInfoW(
        path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, None, None, ctypes.byref(dacl), None, ctypes.byref(sd)
    )
    if status:
        raise _fail(f"Reading the permissions of {path}", status)
    try:
        text, length = wt.LPWSTR(), wt.ULONG()
        if not advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, ctypes.byref(text), ctypes.byref(length)
        ):
            raise _fail("ConvertSecurityDescriptorToStringSecurityDescriptor")
        try:
            return text.value or ""
        finally:
            kernel32.LocalFree(text)
    finally:
        kernel32.LocalFree(sd)


def _blob(data: bytes) -> tuple[DATA_BLOB, ctypes.Array]:
    buf = ctypes.create_string_buffer(data, len(data))
    return DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf


def _take(blob: DATA_BLOB) -> bytes:
    try:
        return ctypes.string_at(blob.pbData, blob.cbData)
    finally:
        kernel32.LocalFree(blob.pbData)


def dpapi_protect(data: bytes) -> bytes:
    """Encrypt for this machine (DPAPI, machine scope): useless if copied to another machine."""
    data_in, _keep = _blob(data)
    entropy, _keep2 = _blob(_ENTROPY)
    out = DATA_BLOB()
    flags = CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN
    if not crypt32.CryptProtectData(
        ctypes.byref(data_in), "pm-agent key", ctypes.byref(entropy), None, None, flags, ctypes.byref(out)
    ):
        raise _fail("CryptProtectData")
    return _take(out)


def dpapi_unprotect(data: bytes) -> bytes:
    data_in, _keep = _blob(data)
    entropy, _keep2 = _blob(_ENTROPY)
    out = DATA_BLOB()
    if not crypt32.CryptUnprotectData(
        ctypes.byref(data_in), None, ctypes.byref(entropy), None, None, CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out)
    ):
        raise _fail("CryptUnprotectData (was the agent's folder copied from another machine?)")
    return _take(out)
