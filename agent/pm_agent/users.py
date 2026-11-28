"""Applying a verified desired-state document to the local users (FR-4-6, FR-12, FR-13, FR-17).

Safety rules (NFR-2), checked for every user before anything is run:
  * only users this agent created are changed or deleted ("managed"); an existing user with the
    same name is never taken over (adopting existing users comes in milestone 4)
  * never root, system accounts (UID < 1000 or > 59999), reserved names or the local never_touch list
  * a managed user whose UID changed (deleted and re-created by hand) is left alone
  * shells must be allowed by the local config and listed in /etc/shells

Only what the admin changed since the last applied document is applied, so a later edit to one
setting never silently overwrites a hand-made change to another (drift handling: milestone 4).
Each step's success is recorded straight away, so a failure part-way is retried from that point.
"""

from __future__ import annotations

import logging
import os
import time
from collections.abc import Callable
from dataclasses import dataclass

from . import seal
from .config import Config
from .document import Document, User
from .inventory import HUMAN_UID_MAX, HUMAN_UID_MIN
from .runner import CommandError, Runner

log = logging.getLogger("pm_agent")

RESERVED = frozenset(
    "root daemon bin sys sync games man lp mail news uucp proxy www-data backup list irc gnats nobody "
    "systemd-network systemd-resolve systemd-timesync messagebus syslog sshd _apt polkitd".split()
)


class ApplyError(Exception):
    pass


@dataclass(frozen=True)
class LocalUser:
    name: str
    uid: int
    pw_hash: str


def read_local_users(root: str = "/") -> dict[str, LocalUser]:
    """All local accounts (not only human ones), so name clashes with system users are caught."""
    shadow: dict[str, str] = {}
    with open(os.path.join(root, "etc/shadow"), encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.rstrip("\n").split(":")
            if len(parts) >= 2:
                shadow[parts[0]] = parts[1]
    users = {}
    with open(os.path.join(root, "etc/passwd"), encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.rstrip("\n").split(":")
            if len(parts) >= 7 and parts[2].isdigit():
                users.setdefault(parts[0], LocalUser(parts[0], int(parts[2]), shadow.get(parts[0], "")))
    return users


def read_shells(root: str = "/") -> set[str]:
    try:
        with open(os.path.join(root, "etc/shells"), encoding="utf-8") as f:
            return {line.strip() for line in f if line.strip().startswith("/")}
    except FileNotFoundError:
        return set()


def processes_of(uid: int) -> list[int]:
    """Live PIDs whose real or effective UID is `uid` (zombies hold nothing, so they don't count).
    /proc/<pid>/status is readable without ptrace rights."""
    pids = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/status", encoding="ascii", errors="replace") as f:
                for line in f:
                    if line.startswith("State:") and line.split()[1] in ("Z", "X"):
                        break
                    if line.startswith("Uid:"):
                        real, effective = line.split()[1:3]
                        if int(real) == uid or int(effective) == uid:
                            pids.append(int(entry))
                        break
        except (FileNotFoundError, ProcessLookupError, PermissionError, ValueError):
            continue  # process exited meanwhile
    return pids


def _has_password(pw_hash: str) -> bool:
    return pw_hash.lstrip("!") not in ("", "*")


class Applier:
    """Applies one document. `managed` (from state.json) is updated in place as steps succeed."""

    def __init__(
        self,
        config: Config,
        managed: dict[str, dict],
        open_hash: Callable[[str, str, str], str],
        *,
        runner: Runner | None = None,
        root: str = "/",
    ):
        self.config = config
        self.managed = managed
        self.open_hash = open_hash  # (sealed, username, password_id) -> hash
        self.runner = runner or Runner()
        self.root = root

    # --- entry point -----------------------------------------------------------------------

    def apply(self, doc: Document, on_progress: Callable[[], None] = lambda: None) -> list[dict]:
        """Returns per-user results for users that changed or failed."""
        results = []
        tombstones = {d.name: d for d in doc.deleted}
        wanted = {u.name for u in doc.users}

        for name in sorted(set(self.managed) - wanted):
            t = tombstones.get(name)
            results.append(
                self._step(
                    name, lambda n=name, t=t: self._delete(n, bool(t and t.remove_home), bool(t and t.kill_sessions))
                )
            )
            on_progress()
        for user in doc.users:
            results.append(self._step(user.name, lambda u=user: self._apply_user(u)))
            on_progress()
        return [r for r in results if r is not None]

    def _step(self, name: str, fn: Callable[[], bool]) -> dict | None:
        try:
            changed = fn()
        except (ApplyError, CommandError, seal.SealError) as exc:
            log.warning("%s: %s", name, exc)
            return {"name": name, "status": "failed", "error": str(exc)[:500]}
        except OSError as exc:
            log.exception("%s: unexpected error", name)
            return {"name": name, "status": "failed", "error": f"unexpected error: {exc}"[:500]}
        return {"name": name, "status": "applied"} if changed else None

    # --- checks ----------------------------------------------------------------------------

    def _check_name(self, name: str) -> None:
        if name in RESERVED or name in self.config.never_touch:
            raise ApplyError(f"{name} is protected on this machine and can't be managed")

    def _local(self, name: str) -> LocalUser | None:
        return read_local_users(self.root).get(name)

    def _check_ownership(self, name: str, local: LocalUser, record: dict) -> None:
        if local.uid != record["uid"]:
            raise ApplyError(
                f"{name} was deleted and re-created on the machine (UID {record['uid']} is now {local.uid}); "
                "leaving it alone"
            )
        if not HUMAN_UID_MIN <= local.uid <= HUMAN_UID_MAX:
            raise ApplyError(f"{name} has UID {local.uid}, outside the range the agent may change")

    # --- create / update -------------------------------------------------------------------

    def _apply_user(self, user: User) -> bool:
        self._check_name(user.name)
        if user.shell not in self.config.allowed_shells:
            raise ApplyError(f"shell {user.shell} is not allowed by /etc/pm-agent/agent.conf")
        if user.shell not in read_shells(self.root):
            raise ApplyError(f"shell {user.shell} is not installed (not in /etc/shells)")

        local = self._local(user.name)
        record = self.managed.get(user.name)
        changed = False
        if record is None:
            if local is not None:
                raise ApplyError(
                    f"a user named {user.name} already exists on this machine and isn't managed by the app"
                )
            record = self._create(user)
            changed = True
            local = self._local(user.name)
        elif local is None:
            raise ApplyError(f"{user.name} was removed on the machine by someone else; it was not re-created")
        else:
            self._check_ownership(user.name, local, record)
        assert local is not None

        if record.get("gecos") != user.gecos:
            self.runner.run(["usermod", "--comment", user.gecos, "--", user.name])
            record["gecos"] = user.gecos
            changed = True
        if record.get("shell") != user.shell:
            self.runner.run(["usermod", "--shell", user.shell, "--", user.name])
            record["shell"] = user.shell
            changed = True

        if user.password and record.get("password_id") != user.password.id:
            pw_hash = self.open_hash(user.password.sealed_hash, user.name, user.password.id)
            # Hash on stdin, so it never appears in the process list or in errors.
            self.runner.run(["chpasswd", "--encrypted"], stdin=f"{user.name}:{pw_hash}\n")
            if user.password.force_change:
                self.runner.run(["chage", "--lastday", "0", "--", user.name])
            record["password_id"] = user.password.id
            if user.locked:
                record["locked"] = None  # the new hash has no "!" marker: lock again below
            changed = True
            local = self._local(user.name)

        if record.get("locked") != user.locked:
            self._set_locked(user.name, user.locked, local.pw_hash if local else "")
            record["locked"] = user.locked
            changed = True
        return changed

    def _create(self, user: User) -> dict:
        args = ["useradd", "--comment", user.gecos, "--shell", user.shell, "--user-group"]
        args.append("--create-home" if user.create_home else "--no-create-home")
        self.runner.run([*args, "--", user.name])
        local = self._local(user.name)
        if local is None:
            raise ApplyError("useradd reported success but the user does not exist")
        if not HUMAN_UID_MIN <= local.uid <= HUMAN_UID_MAX:
            self.runner.run(["userdel", "--", user.name])
            raise ApplyError(f"useradd picked UID {local.uid}, outside {HUMAN_UID_MIN}-{HUMAN_UID_MAX}; undone")
        record = {"uid": local.uid, "gecos": user.gecos, "shell": user.shell, "password_id": None, "locked": False}
        self.managed[user.name] = record
        log.info("Created user %s (UID %d)", user.name, local.uid)
        return record

    def _set_locked(self, name: str, locked: bool, pw_hash: str) -> None:
        """Locked = password locked AND account expired, so SSH keys stop working too (FR-12)."""
        if locked:
            self.runner.run(["usermod", "--lock", "--", name])
            self.runner.run(["chage", "--expiredate", "0", "--", name])
        else:
            self.runner.run(["chage", "--expiredate", "-1", "--", name])
            # usermod refuses to unlock an account that has no password; nothing to unlock then.
            if pw_hash.startswith("!") and _has_password(pw_hash):
                self.runner.run(["usermod", "--unlock", "--", name])

    # --- delete ----------------------------------------------------------------------------

    def _delete(self, name: str, remove_home: bool, kill_sessions: bool) -> bool:
        record = self.managed[name]
        local = self._local(name)
        if local is None:
            del self.managed[name]  # already gone
            return True
        self._check_name(name)
        self._check_ownership(name, local, record)
        # userdel's own "user is logged in" check silently passes where it can't inspect other
        # processes (e.g. containers), so check here; otherwise processes would outlive the user.
        if processes_of(local.uid):
            if not kill_sessions:
                raise ApplyError(f'{name} is logged in or has running processes; delete with "end their sessions"')
            self.runner.run(["pkill", "--signal", "KILL", "--uid", str(local.uid)], ok_codes=(0, 1))
            deadline = time.monotonic() + 10
            while processes_of(local.uid):
                if time.monotonic() > deadline:
                    raise ApplyError(f"{name}'s processes did not stop; try again")
                time.sleep(0.1)
        try:
            self.runner.run(["userdel", *(["--remove"] if remove_home else []), "--", name])
        except CommandError as exc:
            if exc.returncode == 8:
                raise ApplyError(f'{name} is logged in; delete with "end their sessions"') from None
            raise
        del self.managed[name]
        log.info("Deleted user %s%s", name, " and their home directory" if remove_home else "")
        return True
