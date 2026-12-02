"""The agent's view of this machine's local accounts and groups, over winapi.py.

What windows/applier.py needs, in plain Python terms: names in, simple values out, and failures as
AccountError with a message an admin can act on. Kept separate so the applier can be tested with
a fake machine (agent/tests_windows).
"""

from __future__ import annotations

import time
from datetime import date

from . import winapi
from .applier import Account, AccountError
from .inventory import WELL_KNOWN_GROUPS

USERS_SID = "S-1-5-32-545"
_ENGLISH_TO_SID = {name.casefold(): sid for sid, name in WELL_KNOWN_GROUPS.items()}

_MESSAGES = {
    winapi.ERROR_ACCESS_DENIED: "access denied (the agent must run as LocalSystem)",
    winapi.ERROR_PASSWORD_RESTRICTION: "the password doesn't meet this machine's password policy",
    winapi.NERR_PASSWORD_TOO_SHORT: "the password doesn't meet this machine's password policy",
    winapi.NERR_USER_EXISTS: "an account with this name already exists",
    winapi.NERR_GROUP_EXISTS: "a group or account with this name already exists",
    winapi.ERROR_ALIAS_EXISTS: "a group with this name already exists",
    winapi.NERR_USER_NOT_FOUND: "the account doesn't exist",
    winapi.NERR_GROUP_NOT_FOUND: "the group doesn't exist",
    winapi.ERROR_NO_SUCH_ALIAS: "the group doesn't exist",
    winapi.NERR_LAST_ADMIN: "Windows refused: this is the last administrator account",
}


def _call(fn, *args):
    try:
        return fn(*args)
    except winapi.WindowsError_ as exc:
        raise AccountError(_MESSAGES.get(exc.code, str(exc))) from None


def _expiry_seconds(value: str | None) -> int:
    """The start of that day, machine time (as `net user /expires` sets it); "never" otherwise."""
    if value is None:
        return winapi.TIMEQ_FOREVER
    return int(time.mktime(date.fromisoformat(value).timetuple()))


def _expiry_date(seconds: int) -> str | None:
    if seconds in (winapi.TIMEQ_FOREVER, 0):
        return None
    return date.fromtimestamp(seconds).isoformat()


class WindowsAccounts:
    def __init__(self):
        self._computer = winapi.computer_name().casefold()

    # --- accounts ----------------------------------------------------------------------------

    def get(self, name: str) -> Account | None:
        raw = _call(winapi.get_user, name)
        if raw is None:
            return None
        sid, microsoft = _call(winapi.user_identity, raw.name)
        return Account(
            name=raw.name,
            sid=sid,
            rid=raw.rid,
            full_name=raw.full_name,
            description=raw.comment,
            disabled=bool(raw.flags & winapi.UF_ACCOUNTDISABLE),
            password_never_expires=bool(raw.flags & winapi.UF_DONT_EXPIRE_PASSWD),
            must_change_password=raw.password_expired,
            expires=_expiry_date(raw.acct_expires),
            microsoft_account=microsoft,
        )

    def create(self, name: str, password: str, full_name: str, description: str) -> None:
        _call(winapi.add_user, name, password, description, winapi.UF_NORMAL_ACCOUNT)
        try:
            if full_name:
                _call(winapi.set_full_name, name, full_name)
            self.add_member("Users", self.get(name).sid)  # so it can sign in (decision in design 3.1)
        except AccountError:
            _call(winapi.delete_user, name)  # half-created: undo
            raise

    def set_password(self, name: str, password: str) -> None:
        _call(winapi.set_password, name, password)

    def set_full_name(self, name: str, value: str) -> None:
        _call(winapi.set_full_name, name, value)

    def set_description(self, name: str, value: str) -> None:
        _call(winapi.set_comment, name, value)

    def _set_flag(self, name: str, flag: int, on: bool) -> None:
        raw = _call(winapi.get_user, name)
        if raw is None:
            raise AccountError("the account doesn't exist")
        flags = raw.flags | flag if on else raw.flags & ~flag
        if flags != raw.flags:
            _call(winapi.set_flags, name, flags)

    def set_disabled(self, name: str, disabled: bool) -> None:
        self._set_flag(name, winapi.UF_ACCOUNTDISABLE, disabled)

    def set_password_never_expires(self, name: str, on: bool) -> None:
        self._set_flag(name, winapi.UF_DONT_EXPIRE_PASSWD, on)

    def set_must_change_password(self, name: str, on: bool) -> None:
        _call(winapi.set_password_expired, name, on)

    def set_expires(self, name: str, value: str | None) -> None:
        _call(winapi.set_acct_expires, name, _expiry_seconds(value))

    def delete(self, name: str) -> None:
        _call(winapi.delete_user, name)

    # --- groups ------------------------------------------------------------------------------

    def group_sid(self, name: str) -> str | None:
        """SID of a local group, by English name for built-in groups; None if there is none."""
        known = _ENGLISH_TO_SID.get(name.casefold())
        if known:
            return known if _call(winapi.lookup_sid, known) else None
        sid = _call(winapi.lookup_name, name)
        # Local groups have this machine's SID prefix (S-1-5-21-...); anything else isn't one of ours.
        return sid if sid and sid.startswith("S-1-5-21-") and self._is_group(name) else None

    def _is_group(self, name: str) -> bool:
        return any(g.name.casefold() == name.casefold() for g in _call(winapi.local_groups))

    def _local_name(self, group: str) -> str:
        """What this Windows calls the group (built-in names are translated)."""
        known = _ENGLISH_TO_SID.get(group.casefold())
        if not known:
            return group
        found = _call(winapi.lookup_sid, known)
        if not found:
            raise AccountError(f"the {group} group doesn't exist on this machine")
        return found[1]

    def members(self, group: str) -> set[str]:
        """SIDs of the members of a local group."""
        return {sid for sid, _kind in _call(winapi.group_member_sids, self._local_name(group))}

    def add_member(self, group: str, sid: str) -> None:
        _call(winapi.add_member, self._local_name(group), sid)

    def remove_member(self, group: str, sid: str) -> None:
        _call(winapi.remove_member, self._local_name(group), sid)

    def create_group(self, name: str) -> str:
        _call(winapi.add_group, name, "Managed by the password manager")
        sid = _call(winapi.lookup_name, name)
        if not sid:
            raise AccountError("the group was created but can't be found")
        return sid

    def delete_group(self, name: str) -> None:
        _call(winapi.delete_group, name)

    def enabled_admins(self) -> set[str]:
        """SIDs of enabled local accounts in Administrators."""
        members = self.members("Administrators")
        out = set()
        for raw in _call(winapi.users):
            if raw.flags & winapi.UF_ACCOUNTDISABLE:
                continue
            sid, _ms = _call(winapi.user_identity, raw.name)
            if sid in members:
                out.add(sid)
        return out

    # --- sessions and profiles ---------------------------------------------------------------

    def sessions(self, name: str) -> list[int]:
        """Sessions where this local account is signed in (connected or disconnected)."""
        return [
            sid
            for sid, domain, user in _call(winapi.sessions)
            if user.casefold() == name.casefold() and domain.casefold() == self._computer
        ]

    def sign_out(self, session_id: int) -> None:
        _call(winapi.log_off, session_id)

    def delete_profile(self, sid: str) -> None:
        _call(winapi.delete_profile, sid)
