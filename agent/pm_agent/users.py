"""Applying a verified desired-state document to the local users and groups (FR-4 to FR-13, FR-17).

Safety rules (NFR-2), checked before anything is run:
  * only users and groups this agent created are changed or deleted ("managed"); an existing
    user is taken over only when the signed document says so (`adopted`, FR-14), and an
    existing group never
  * never root, system accounts (UID < 1000 or > 59999), reserved names or the never_touch list
  * a managed user or group whose UID/GID changed (deleted and re-created by hand) is left alone
  * shells must be allowed by the local config and listed in /etc/shells
  * group memberships are only ever added or removed for groups the local config allows, or
    that the agent created; other memberships are never touched (FR-8, FR-20)
  * SSH keys are written as the user, so a symlink planted in a home directory can't redirect
    the write anywhere the user couldn't write anyway

Only what the admin changed since the last applied document is applied, so a later edit to one
setting never silently overwrites a hand-made change to another. Hand-made changes are reported as
drift (drift.py); when the admin resolves it, the document asks for a `reapply` and the user (or
group) is then made to match the document in full, including re-creating it if it was deleted.
Each step's success is recorded straight away, so a failure part-way is retried from that point.
"""

from __future__ import annotations

import logging
import os
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass

from . import seal, sshkeys
from .config import Config
from .document import Document, Group, User
from .inventory import HUMAN_UID_MAX, HUMAN_UID_MIN
from .runner import CommandError, Runner

log = logging.getLogger("pm_agent")

RESERVED = frozenset(
    "root daemon bin sys sync games man lp mail news uucp proxy www-data backup list irc gnats nobody "
    "systemd-network systemd-resolve systemd-timesync messagebus syslog sshd _apt polkitd".split()
)
DEFAULT_WARN_DAYS = 7  # PASS_WARN_AGE in Ubuntu's /etc/login.defs
UNKNOWN = "?"  # a recorded setting to apply again whatever its value (re-apply, adoption)


class ApplyError(Exception):
    pass


@dataclass(frozen=True)
class LocalUser:
    name: str
    uid: int
    pw_hash: str
    gid: int = -1
    home: str = ""
    gecos: str = ""
    shell: str = ""


@dataclass(frozen=True)
class LocalGroup:
    name: str
    gid: int
    members: tuple[str, ...]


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
            if len(parts) >= 7 and parts[2].isdigit() and parts[3].isdigit():
                users.setdefault(
                    parts[0],
                    LocalUser(
                        parts[0], int(parts[2]), shadow.get(parts[0], ""), int(parts[3]), parts[5], parts[4], parts[6]
                    ),
                )
    return users


def read_local_groups(root: str = "/") -> dict[str, LocalGroup]:
    groups = {}
    with open(os.path.join(root, "etc/group"), encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.rstrip("\n").split(":")
            if len(parts) >= 4 and parts[2].isdigit():
                members = tuple(m for m in parts[3].split(",") if m)
                groups.setdefault(parts[0], LocalGroup(parts[0], int(parts[2]), members))
    return groups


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


def has_password(pw_hash: str) -> bool:
    return pw_hash.lstrip("!") not in ("", "*")


class Applier:
    """Applies one document. `managed` and `managed_groups` (from state.json) are updated in place
    as steps succeed. After apply(), `group_results` holds the per-group results."""

    def __init__(
        self,
        config: Config,
        managed: dict[str, dict],
        open_hash: Callable[[str, str, str], str],
        *,
        managed_groups: dict[str, dict] | None = None,
        runner: Runner | None = None,
        root: str = "/",
    ):
        self.config = config
        self.managed = managed
        self.managed_groups = managed_groups if managed_groups is not None else {}
        self.open_hash = open_hash  # (sealed, username, password_id) -> hash
        self.runner = runner or Runner()
        self.root = root
        self.group_results: list[dict] = []
        self._allowed_groups: frozenset[str] = frozenset()

    # --- entry point -----------------------------------------------------------------------

    def apply(self, doc: Document, on_progress: Callable[[], None] = lambda: None) -> list[dict]:
        """Returns per-user results for users that changed or failed."""
        results = []
        tombstones = {d.name: d for d in doc.deleted}
        wanted = {u.name for u in doc.users}
        wanted_groups = {g.name for g in doc.groups}
        self._allowed_groups = frozenset(self.config.allowed_groups) | wanted_groups
        self.group_results = []

        # Users first out, groups first in: a group is created before members are added, and
        # deleted only after its members have been removed.
        for name in sorted(set(self.managed) - wanted):
            t = tombstones.get(name)
            results.append(
                self._step(
                    name, lambda n=name, t=t: self._delete(n, bool(t and t.remove_home), bool(t and t.kill_sessions))
                )
            )
            on_progress()
        for group in doc.groups:
            self.group_results.append(self._step(group.name, lambda g=group: self._ensure_group(g)))
            on_progress()
        for user in doc.users:
            results.append(self._step(user.name, lambda u=user: self._apply_user(u)))
            on_progress()
        for name in sorted(set(self.managed_groups) - wanted_groups):
            self.group_results.append(self._step(name, lambda n=name: self._delete_group(n)))
            on_progress()
        self.group_results = [r for r in self.group_results if r is not None]
        return [r for r in results if r is not None]

    def _step(self, name: str, fn: Callable[[], bool]) -> dict | None:
        try:
            changed = fn()
        except (ApplyError, CommandError, seal.SealError, sshkeys.SshKeyError) as exc:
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

    def _check_groups(self, user: User) -> None:
        """Every group the user should be in must be allowed here and exist, before anything runs."""
        not_allowed = sorted(user.all_groups - self._allowed_groups)
        if not_allowed:
            raise ApplyError(f"group {', '.join(not_allowed)} is not allowed by /etc/pm-agent/agent.conf")
        existing = read_local_groups(self.root)
        missing = sorted(g for g in user.all_groups if g not in existing)
        if missing:
            raise ApplyError(f"group {', '.join(missing)} does not exist on this machine")

    # --- create / update -------------------------------------------------------------------

    def _apply_user(self, user: User) -> bool:
        self._check_name(user.name)
        if user.shell not in self.config.allowed_shells:
            raise ApplyError(f"shell {user.shell} is not allowed by /etc/pm-agent/agent.conf")
        if user.shell not in read_shells(self.root):
            raise ApplyError(f"shell {user.shell} is not installed (not in /etc/shells)")
        self._check_groups(user)
        sshkeys.check_keys(user.ssh_keys)

        local = self._local(user.name)
        record = self.managed.get(user.name)
        reapply = record is not None and user.reapply is not None and record.get("reapplied") != user.reapply
        changed = False
        if record is None and local is not None:
            if not user.adopted:
                raise ApplyError(
                    f"a user named {user.name} already exists on this machine and isn't managed by the app "
                    "(adopt it in the app to manage it)"
                )
            record = self._adopt(user.name, local)
            changed = True
        elif record is None or (local is None and reapply):
            if user.adopted and record is None:
                raise ApplyError(f"{user.name} does not exist on this machine, so it can't be adopted")
            self.managed.pop(user.name, None)
            record = self._create(user)
            changed = True
            local = self._local(user.name)
        elif local is None:
            raise ApplyError(f"{user.name} was removed on the machine by someone else; it was not re-created")
        else:
            self._check_ownership(user.name, local, record)
            if reapply:
                self._forget_applied(user.name, record)
                changed = True
        assert local is not None
        # Records from before expiry was managed separately: a locked account was expired ("0").
        applied_expiry = record.get("expiredate") or ("-1" if record.get("locked") is False else "0")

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
                record["locked"] = None  # the new hash has no "!" marker: lock it again below
            changed = True
            local = self._local(user.name)

        # Locked = password locked AND account expired, so SSH keys stop working too (FR-12).
        # Unlocking restores the chosen expiry date rather than clearing it.
        if record.get("locked") != user.locked:
            self._set_password_lock(user.name, user.locked, local.pw_hash if local else "")
            record["locked"] = user.locked
            changed = True
        expiry = "0" if user.locked else (user.expires or "-1")
        if applied_expiry != expiry:
            self.runner.run(["chage", "--expiredate", expiry, "--", user.name])
            changed = True
        record["expiredate"] = expiry

        if record.get("max_days") != user.max_days:
            max_days = -1 if user.max_days is None else user.max_days  # -1: never expires
            self.runner.run(["chage", "--maxdays", str(max_days), "--", user.name])
            record["max_days"] = user.max_days
            changed = True
        if record.get("warn_days") != user.warn_days:
            warn = DEFAULT_WARN_DAYS if user.warn_days is None else user.warn_days
            self.runner.run(["chage", "--warndays", str(warn), "--", user.name])
            record["warn_days"] = user.warn_days
            changed = True

        changed |= self._apply_groups(user, record)
        changed |= self._apply_keys(user, record, local)
        if user.reapply is not None:
            record["reapplied"] = user.reapply
        return changed

    def _forget_applied(self, name: str, record: dict) -> None:
        """Make every setting look unapplied, so the whole user is made to match the document.
        Group memberships start from the machine's, so ones the document doesn't list are removed."""
        record.update(
            gecos=None,
            shell=None,
            locked=None,
            expiredate=UNKNOWN,
            max_days=UNKNOWN,
            warn_days=UNKNOWN,
            ssh_keys=None,
            groups=sorted(g.name for g in read_local_groups(self.root).values() if name in g.members),
        )
        record["groups"] = sorted(set(record["groups"]) & self._allowed_groups)

    def _adopt(self, name: str, local: LocalUser) -> dict:
        """Take over an existing user (FR-14). Its password is kept unless the document sets one."""
        if not HUMAN_UID_MIN <= local.uid <= HUMAN_UID_MAX:
            raise ApplyError(f"{name} has UID {local.uid}, outside the range the agent may change")
        record = {"uid": local.uid, "password_id": None, "adopted": True}
        self._forget_applied(name, record)
        self.managed[name] = record
        log.info("Adopted user %s (UID %d)", name, local.uid)
        return record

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
        record = {
            "uid": local.uid,
            "gecos": user.gecos,
            "shell": user.shell,
            "password_id": None,
            "locked": False,
            "expiredate": "-1",
        }
        self.managed[user.name] = record
        log.info("Created user %s (UID %d)", user.name, local.uid)
        return record

    def _set_password_lock(self, name: str, locked: bool, pw_hash: str) -> None:
        if locked:
            self.runner.run(["usermod", "--lock", "--", name])
        elif pw_hash.startswith("!") and has_password(pw_hash):
            # usermod refuses to unlock an account that has no password; nothing to unlock then.
            self.runner.run(["usermod", "--unlock", "--", name])

    def _apply_groups(self, user: User, record: dict) -> bool:
        """Add or remove only the memberships that changed (FR-7, FR-8). gpasswd edits one
        membership at a time, so groups the user joined some other way are left alone."""
        applied = set(record.get("groups") or ())
        wanted = user.all_groups
        if applied == wanted:
            return False
        for group in sorted(wanted - applied):
            self.runner.run(["gpasswd", "--add", user.name, group])
            applied.add(group)
            record["groups"] = sorted(applied)
        for group in sorted(applied - wanted):
            if group in read_local_groups(self.root):
                self.runner.run(["gpasswd", "--delete", user.name, group], ok_codes=(0, 3))  # 3: not a member
            applied.discard(group)
            record["groups"] = sorted(applied)
        return True

    def _apply_keys(self, user: User, record: dict, local: LocalUser) -> bool:
        """Rewrite the managed block of ~/.ssh/authorized_keys, as the user (FR-10)."""
        if list(user.ssh_keys) == record.get("ssh_keys", []):
            return False
        if not local.home.startswith("/") or not os.path.isdir(os.path.join(self.root, local.home.lstrip("/"))):
            if not user.ssh_keys:
                record["ssh_keys"] = []  # no home, so no keys to remove either
                return False
            raise ApplyError(f"{user.name} has no home directory, so SSH keys can't be added")
        self.runner.run(
            [
                "setpriv",
                f"--reuid={local.uid}",
                f"--regid={local.gid}",
                "--init-groups",
                "--",
                sys.executable,
                "-I",
                "-c",
                sshkeys.WRITER,
                local.home,
                sshkeys.BEGIN,
                sshkeys.END,
            ],
            stdin="".join(f"{key}\n" for key in user.ssh_keys),
        )
        record["ssh_keys"] = list(user.ssh_keys)
        return True

    # --- managed groups (FR-9) -------------------------------------------------------------

    def _ensure_group(self, group: Group) -> bool:
        if group.name in RESERVED or group.name in self.config.allowed_groups:
            raise ApplyError(f"{group.name} is a system group and can't be created by the app")
        local = read_local_groups(self.root).get(group.name)
        record = self.managed_groups.get(group.name)
        if record is not None and local is None and group.reapply not in (None, record.get("reapplied")):
            del self.managed_groups[group.name]  # deleted by hand; the admin asked to re-create it
            record = None
        if record is None:
            if local is not None:
                raise ApplyError(
                    f"a group named {group.name} already exists on this machine and isn't managed by the app"
                )
            args = ["groupadd", *(["--gid", str(group.gid)] if group.gid is not None else []), "--", group.name]
            self.runner.run(args)
            local = read_local_groups(self.root).get(group.name)
            if local is None:
                raise ApplyError("groupadd reported success but the group does not exist")
            if not HUMAN_UID_MIN <= local.gid <= HUMAN_UID_MAX:
                self.runner.run(["groupdel", "--", group.name])
                raise ApplyError(f"groupadd picked GID {local.gid}, outside {HUMAN_UID_MIN}-{HUMAN_UID_MAX}; undone")
            self.managed_groups[group.name] = {"gid": local.gid}
            if group.reapply is not None:
                self.managed_groups[group.name]["reapplied"] = group.reapply
            log.info("Created group %s (GID %d)", group.name, local.gid)
            return True
        if local is None:
            raise ApplyError(f"group {group.name} was removed on the machine by someone else; it was not re-created")
        if local.gid != record["gid"]:
            raise ApplyError(f"group {group.name} was re-created on the machine (GID {local.gid}); leaving it alone")
        if group.gid is not None and group.gid != local.gid:
            raise ApplyError(f"group {group.name} has GID {local.gid}; a group's GID can't be changed")
        if group.reapply is not None:
            record["reapplied"] = group.reapply
        return False

    def _delete_group(self, name: str) -> bool:
        record = self.managed_groups[name]
        local = read_local_groups(self.root).get(name)
        if local is None or local.gid != record["gid"]:
            # Gone, or re-created by hand: the app stops managing it and leaves the new one alone.
            del self.managed_groups[name]
            return True
        try:
            self.runner.run(["groupdel", "--", name])
        except CommandError as exc:
            if exc.returncode == 8:
                raise ApplyError(f"{name} is some user's primary group, so it can't be deleted") from None
            raise
        del self.managed_groups[name]
        log.info("Deleted group %s", name)
        return True

    # --- delete ----------------------------------------------------------------------------

    def _delete(self, name: str, remove_home: bool, kill_sessions: bool) -> bool:
        record = self.managed[name]
        local = self._local(name)
        if local is None or local.uid != record["uid"]:
            # Already gone, or re-created by hand: the app stops managing it and leaves the new one alone.
            del self.managed[name]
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
