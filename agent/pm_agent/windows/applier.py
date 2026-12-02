"""Applying a Windows document (milestone W2): the Windows counterpart of users.Applier.

The same shape as on Ubuntu: deleted accounts first, then the app's groups, then each account, then
groups that are no longer wanted; one result per account or group that changed or failed; a failed
step leaves the rest of the document going. Each managed account's record (in state.json) holds
what was last applied, and its SID, so an account deleted and re-created by hand is never taken
over (the counterpart of the UID check on Ubuntu).

Safety rules (docs/windows-user-management.md 5.3), whatever a signed document says:
- built-in accounts (RID < 1000), Microsoft accounts, `never_touch` and the account that enrolled
  the machine are never changed;
- accounts only join groups allowed in agent.conf, Administrators (through the admin setting),
  or groups the app created;
- the machine always keeps at least one enabled administrator account.

This module talks to Windows only through `accounts` (windows/accounts.py, or a fake in tests).
"""

from __future__ import annotations

import logging
import secrets
import string
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from ..config import Config
from ..seal import SealError
from .document import Deleted, Document, Group, User

log = logging.getLogger("pm_agent")

FIRST_ORDINARY_RID = 1000
UNKNOWN = "?"  # a setting whose applied value isn't known (adopted or re-applied accounts)
# Built-in groups by English name; their SIDs are fixed (windows/inventory.py WELL_KNOWN_GROUPS).
BUILTIN_GROUP_NAMES = frozenset(
    name.casefold()
    for name in (
        "Access Control Assistance Operators",
        "Administrators",
        "Backup Operators",
        "Cryptographic Operators",
        "Device Owners",
        "Distributed COM Users",
        "Event Log Readers",
        "Guests",
        "Hyper-V Administrators",
        "IIS_IUSRS",
        "Network Configuration Operators",
        "Performance Log Users",
        "Performance Monitor Users",
        "Power Users",
        "Remote Desktop Users",
        "Remote Management Users",
        "Replicator",
        "System Managed Accounts Group",
        "Users",
    )
)
SIGN_OUT_SECONDS = 15


class AccountError(Exception):
    """A step failed; the message is shown to the admin."""


ApplyError = AccountError


@dataclass(frozen=True)
class Account:
    name: str
    sid: str
    rid: int
    full_name: str
    description: str
    disabled: bool
    password_never_expires: bool
    must_change_password: bool
    expires: str | None
    microsoft_account: bool | None


def random_password() -> str:
    """For an account created without a password: nobody knows it, so nobody can sign in with
    it until the admin sets one. Long and of every character type, so any password policy takes it."""
    alphabet = string.ascii_letters + string.digits + "!#%*+-=?@^_"
    while True:
        value = "".join(secrets.choice(alphabet) for _ in range(32))
        if (
            any(c.islower() for c in value)
            and any(c.isupper() for c in value)
            and any(c.isdigit() for c in value)
            and any(not c.isalnum() for c in value)
        ):
            return value


class WindowsApplier:
    """Applies one Windows document. `managed` and `managed_groups` (state.json, keyed by name as
    the document writes it) are updated in place as steps succeed."""

    def __init__(
        self,
        config: Config,
        managed: dict[str, dict],
        open_password: Callable[[str, str, str], str],
        *,
        accounts,
        managed_groups: dict[str, dict] | None = None,
        protected: Iterable[str] = (),
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.config = config
        self.managed = managed
        self.managed_groups = managed_groups if managed_groups is not None else {}
        self.open_password = open_password  # (sealed, username, password_id) -> password
        self.accounts = accounts
        self.protected = {n.casefold() for n in (*config.never_touch, *protected)}
        self.sleep = sleep
        self.clock = clock
        self.group_results: list[dict] = []
        self._allowed_groups: dict[str, str] = {}  # casefolded -> as written

    # --- entry point -----------------------------------------------------------------------

    def apply(self, doc: Document, on_progress: Callable[[], None] = lambda: None) -> list[dict]:
        results = []
        tombstones = {d.name.casefold(): d for d in doc.deleted}
        wanted = {u.name.casefold() for u in doc.users}
        wanted_groups = {g.name.casefold() for g in doc.groups}
        self._allowed_groups = {g.casefold(): g for g in self.config.allowed_groups}
        self._allowed_groups.update({g.name.casefold(): g.name for g in doc.groups})
        self.group_results = []

        for name in sorted(n for n in self.managed if n.casefold() not in wanted):
            t = tombstones.get(name.casefold())
            results.append(self._step(name, lambda n=name, t=t: self._delete(n, t)))
            on_progress()
        for group in doc.groups:
            self.group_results.append(self._step(group.name, lambda g=group: self._ensure_group(g)))
            on_progress()
        for user in doc.users:
            results.append(self._step(user.name, lambda u=user: self._apply_user(u)))
            on_progress()
        for name in sorted(n for n in self.managed_groups if n.casefold() not in wanted_groups):
            self.group_results.append(self._step(name, lambda n=name: self._delete_group(n)))
            on_progress()
        self.group_results = [r for r in self.group_results if r is not None]
        return [r for r in results if r is not None]

    def _step(self, name: str, fn: Callable[[], bool]) -> dict | None:
        try:
            changed = fn()
        except (AccountError, SealError) as exc:
            log.warning("%s: %s", name, exc)
            return {"name": name, "status": "failed", "error": str(exc)[:500]}
        except OSError as exc:
            log.exception("%s: unexpected error", name)
            return {"name": name, "status": "failed", "error": f"unexpected error: {exc}"[:500]}
        return {"name": name, "status": "applied"} if changed else None

    # --- checks ----------------------------------------------------------------------------

    def _record_key(self, name: str) -> str | None:
        """The key `name` is managed under (names are case-insensitive), or None."""
        return next((k for k in self.managed if k.casefold() == name.casefold()), None)

    def _check_name(self, name: str) -> None:
        if name.casefold() in self.protected:
            raise AccountError(f"{name} is protected on this machine and can't be managed")

    def _check_account(self, local: Account) -> None:
        if local.rid < FIRST_ORDINARY_RID:
            raise AccountError(f"{local.name} is a built-in account and can't be managed")
        if local.microsoft_account is not False:
            raise AccountError(
                f"{local.name} is signed in with a Microsoft account"
                if local.microsoft_account
                else f"Windows won't say whether {local.name} uses a Microsoft account, so it is left alone"
            )

    def _check_ownership(self, name: str, local: Account, record: dict) -> None:
        if local.sid != record["sid"]:
            raise AccountError(f"{name} was deleted and re-created on the machine (its SID changed); leaving it alone")
        self._check_account(local)

    def _check_groups(self, user: User) -> None:
        not_allowed = [g for g in user.groups if g.casefold() not in self._allowed_groups]
        if not_allowed:
            raise AccountError(f"group {', '.join(not_allowed)} is not allowed by agent.conf on this machine")
        missing = [
            g for g in user.groups if g.casefold() not in self._app_groups() and self.accounts.group_sid(g) is None
        ]
        if missing:
            raise AccountError(f"group {', '.join(missing)} does not exist on this machine")

    def _app_groups(self) -> set[str]:
        return {n.casefold() for n in self.managed_groups}

    def _keep_an_admin(self, local: Account, what: str) -> None:
        """Refuse a change that would leave no enabled administrator account (design 5.3)."""
        admins = self.accounts.enabled_admins()
        if local.sid in admins and not admins - {local.sid}:
            raise AccountError(f"can't {what} {local.name}: it is the only enabled administrator account here")

    # --- create / update -------------------------------------------------------------------

    def _apply_user(self, user: User) -> bool:
        self._check_name(user.name)
        if user.password and user.password.force_change and user.password_never_expires:
            raise AccountError("“must change password” can't be combined with “password never expires”")
        self._check_groups(user)

        key = self._record_key(user.name)
        record = self.managed.get(key) if key else None
        local = self.accounts.get(user.name)
        reapply = record is not None and user.reapply is not None and record.get("reapplied") != user.reapply
        changed = False
        if record is None and local is not None:
            if not user.adopted:
                raise AccountError(
                    f"an account named {local.name} already exists on this machine and isn't managed by the app "
                    "(adopt it in the app to manage it)"
                )
            record = self._adopt(user.name, local)
            changed = True
        elif record is None or (local is None and reapply):
            if user.adopted and record is None:
                raise AccountError(f"{user.name} does not exist on this machine, so it can't be adopted")
            if key:
                del self.managed[key]
            record = self._create(user)
            local = self.accounts.get(user.name)
            changed = True
        elif local is None:
            raise AccountError(f"{user.name} was removed on the machine by someone else; it was not re-created")
        else:
            self._check_ownership(user.name, local, record)
            if key != user.name:  # the app changed the name's case: keep one record
                self.managed[user.name] = self.managed.pop(key)
            if reapply:
                self._forget_applied(record)
                changed = True
        if local is None:
            raise AccountError(f"{user.name} was created but can't be found")

        if record.get("full_name") != user.full_name:
            self.accounts.set_full_name(user.name, user.full_name)
            record["full_name"] = user.full_name
            changed = True
        if record.get("description") != user.description:
            self.accounts.set_description(user.name, user.description)
            record["description"] = user.description
            changed = True

        # Before the password: "must change at next sign-in" can't be set while it never expires.
        if record.get("never_expires") != user.password_never_expires:
            self.accounts.set_password_never_expires(user.name, user.password_never_expires)
            record["never_expires"] = user.password_never_expires
            changed = True

        if user.password and record.get("password_id") != user.password.id:
            password = self.open_password(user.password.sealed, user.name, user.password.id)
            self.accounts.set_password(user.name, password)
            del password
            if user.password.force_change:
                self.accounts.set_must_change_password(user.name, True)
            record["password_id"] = user.password.id
            changed = True

        if record.get("disabled") != user.disabled:
            if user.disabled:
                self._keep_an_admin(local, "disable")
            self.accounts.set_disabled(user.name, user.disabled)
            record["disabled"] = user.disabled
            changed = True

        if record.get("expires", UNKNOWN) != user.expires:
            self.accounts.set_expires(user.name, user.expires)
            record["expires"] = user.expires
            changed = True

        changed |= self._apply_admin(user, local, record)
        changed |= self._apply_groups(user, local, record)
        if user.reapply is not None:
            record["reapplied"] = user.reapply
        return changed

    def _apply_admin(self, user: User, local: Account, record: dict) -> bool:
        if record.get("admin") == user.admin:
            return False
        if user.admin:
            self.accounts.add_member("Administrators", local.sid)
        else:
            self._keep_an_admin(local, "remove administrator rights from")
            self.accounts.remove_member("Administrators", local.sid)
        record["admin"] = user.admin
        return True

    def _apply_groups(self, user: User, local: Account, record: dict) -> bool:
        """Add or remove only the memberships that changed; others the account has are left alone."""
        applied = {g.casefold(): g for g in record.get("groups") or ()}
        wanted = {g.casefold(): g for g in user.groups}
        if applied.keys() == wanted.keys():
            if sorted(applied.values()) != sorted(wanted.values()):
                record["groups"] = sorted(wanted.values(), key=str.casefold)  # only the case differs
            return False
        for key in sorted(wanted.keys() - applied.keys()):
            self.accounts.add_member(wanted[key], local.sid)
            applied[key] = wanted[key]
            record["groups"] = sorted(applied.values(), key=str.casefold)
        for key in sorted(applied.keys() - wanted.keys()):
            if key in self._app_groups() or self.accounts.group_sid(applied[key]) is not None:
                self.accounts.remove_member(applied[key], local.sid)
            del applied[key]
            record["groups"] = sorted(applied.values(), key=str.casefold)
        return True

    def _forget_applied(self, record: dict) -> None:
        """Make every setting look unapplied, so the whole account is made to match the document.
        Memberships start from the machine's, so groups the document doesn't list are left."""
        record.update(full_name=None, description=None, disabled=None, expires=UNKNOWN, never_expires=None, admin=None)
        sid = record["sid"]
        record["groups"] = sorted(
            (g for g in self._allowed_groups.values() if self._is_member(g, sid)), key=str.casefold
        )

    def _is_member(self, group: str, sid: str) -> bool:
        if group.casefold() not in self._app_groups() and self.accounts.group_sid(group) is None:
            return False
        return sid in self.accounts.members(group)

    def _adopt(self, name: str, local: Account) -> dict:
        """Take over an existing account. Its password is kept unless the document sets one."""
        self._check_account(local)
        record = {"sid": local.sid, "password_id": None, "adopted": True}
        self._forget_applied(record)
        self.managed[name] = record
        log.info("Adopted account %s (%s)", name, local.sid)
        return record

    def _create(self, user: User) -> dict:
        # Created with a password nobody knows; the document's own (if any) is set right after,
        # so a password the machine's policy refuses leaves an account nobody can sign in to.
        self.accounts.create(user.name, random_password(), user.full_name, user.description)
        local = self.accounts.get(user.name)
        if local is None:
            raise AccountError("Windows reported success but the account does not exist")
        if local.rid < FIRST_ORDINARY_RID:  # can't happen, but never manage a built-in account
            raise AccountError(f"Windows gave {user.name} a built-in RID ({local.rid})")
        record = {
            "sid": local.sid,
            "full_name": user.full_name,
            "description": user.description,
            "password_id": None,
            "disabled": False,
            "never_expires": False,
            "expires": None,
            "admin": False,
            "groups": [],
        }
        self.managed[user.name] = record
        log.info("Created account %s (%s)", user.name, local.sid)
        return record

    # --- managed groups --------------------------------------------------------------------

    def _ensure_group(self, group: Group) -> bool:
        folded = group.name.casefold()
        if folded in BUILTIN_GROUP_NAMES or folded in {g.casefold() for g in self.config.allowed_groups}:
            raise AccountError(f"{group.name} is a built-in group and can't be created by the app")
        key = next((k for k in self.managed_groups if k.casefold() == folded), None)
        record = self.managed_groups.get(key) if key else None
        sid = self.accounts.group_sid(group.name)
        if record is not None and sid is None and group.reapply not in (None, record.get("reapplied")):
            del self.managed_groups[key]  # deleted by hand; the admin asked to re-create it
            record = None
        if record is None:
            if sid is not None or self.accounts.get(group.name) is not None:
                raise AccountError(
                    f"a group or account named {group.name} already exists on this machine and isn't managed by the app"
                )
            sid = self.accounts.create_group(group.name)
            self.managed_groups[group.name] = {"sid": sid}
            if group.reapply is not None:
                self.managed_groups[group.name]["reapplied"] = group.reapply
            log.info("Created group %s (%s)", group.name, sid)
            return True
        if sid is None:
            raise AccountError(f"group {group.name} was removed on the machine by someone else; it was not re-created")
        if sid != record["sid"]:
            raise AccountError(f"group {group.name} was re-created on the machine; leaving it alone")
        if group.reapply is not None:
            record["reapplied"] = group.reapply
        return False

    def _delete_group(self, name: str) -> bool:
        record = self.managed_groups[name]
        if self.accounts.group_sid(name) != record["sid"]:
            # Gone, or re-created by hand: the app stops managing it and leaves the new one alone.
            del self.managed_groups[name]
            return True
        self.accounts.delete_group(name)
        del self.managed_groups[name]
        log.info("Deleted group %s", name)
        return True

    # --- delete ----------------------------------------------------------------------------

    def _delete(self, name: str, tombstone: Deleted | None) -> bool:
        record = self.managed[name]
        local = self.accounts.get(name)
        if local is None or local.sid != record["sid"]:
            # Already gone, or re-created by hand: the app stops managing it and leaves the new one alone.
            del self.managed[name]
            return True
        self._check_name(name)
        self._check_ownership(name, local, record)
        self._keep_an_admin(local, "delete")
        sign_out = bool(tombstone and tombstone.sign_out)
        remove_profile = bool(tombstone and tombstone.remove_profile)
        if self.accounts.sessions(name):
            if not sign_out:
                raise AccountError(f'{name} is signed in; delete with "sign them out first"')
            for session in self.accounts.sessions(name):
                self.accounts.sign_out(session)
            deadline = self.clock() + SIGN_OUT_SECONDS
            while self.accounts.sessions(name):
                if self.clock() > deadline:
                    raise AccountError(f"{name} could not be signed out; try again")
                self.sleep(0.5)
        # The profile first, while its account still exists: if that fails, nothing is lost and
        # the next attempt does both.
        if remove_profile:
            self.accounts.delete_profile(local.sid)
        self.accounts.delete(name)
        del self.managed[name]
        log.info("Deleted account %s%s", name, " and its profile" if remove_profile else "")
        return True
