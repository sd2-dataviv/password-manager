r"""Local settings in /etc/pm-agent/agent.conf (INI), or C:\ProgramData\pm-agent\agent.conf on
Windows. Only root (Administrators on Windows) can change them, so they bound what the server can
ask for (FR-20, W-18)."""

from __future__ import annotations

import configparser
import os
import re
import stat
import sys
from dataclasses import dataclass

WINDOWS = sys.platform == "win32"
if WINDOWS:
    _ROOT = os.path.join(os.environ.get("ProgramData") or r"C:\ProgramData", "pm-agent")
    DEFAULT_CONFIG_PATH = os.path.join(_ROOT, "agent.conf")
    DEFAULT_STATE_DIR = os.path.join(_ROOT, "state")
else:
    DEFAULT_CONFIG_PATH = "/etc/pm-agent/agent.conf"
    DEFAULT_STATE_DIR = "/var/lib/pm-agent"

LINUX_DEFAULT_GROUPS = ("sudo", "docker", "adm", "users")
# Administrators is not a group here: it has its own switch per account (decision W-Q3).
WINDOWS_DEFAULT_GROUPS = ("Remote Desktop Users",)
LINUX_DEFAULT_SHELLS = ("/bin/bash", "/bin/sh", "/usr/bin/bash", "/usr/bin/zsh", "/usr/bin/fish")

_NAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
# Characters Windows refuses in account and group names; and not only dots or spaces.
_WINDOWS_GROUP_RE = re.compile(r'^(?![. ]+$)[^\x00-\x1f\x7f"/\\\[\]:;|=,+*?<>]{1,256}$')
_WINDOWS_USER_RE = re.compile(r'^(?![. ]+$)[^\x00-\x1f\x7f"/\\\[\]:;|=,+*?<>]{1,20}$')


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Config:
    poll_seconds: int = 30
    report_every_seconds: int = 300
    # Development only: lets the agent talk to an http:// server.
    allow_insecure_http: bool = False
    # Extra CA bundle for a server with a private certificate authority.
    ca_file: str | None = None
    allowed_groups: tuple[str, ...] = WINDOWS_DEFAULT_GROUPS if WINDOWS else LINUX_DEFAULT_GROUPS
    allowed_shells: tuple[str, ...] = () if WINDOWS else LINUX_DEFAULT_SHELLS
    never_touch: tuple[str, ...] = ()


def _list(value: str) -> tuple[str, ...]:
    return tuple(item.strip() for item in value.replace("\n", ",").split(",") if item.strip())


def _check_permissions(path: str) -> None:
    """The file decides what the agent may do, so only root may be able to change it."""
    st = os.stat(path)
    if st.st_uid != 0 or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise ConfigError(f"{path} must be owned by root and not writable by group or others")


def load_config(path: str = DEFAULT_CONFIG_PATH, *, check_permissions: bool = True, windows: bool = WINDOWS) -> Config:
    defaults = Config(
        allowed_groups=WINDOWS_DEFAULT_GROUPS if windows else LINUX_DEFAULT_GROUPS,
        allowed_shells=() if windows else LINUX_DEFAULT_SHELLS,
    )
    if not os.path.exists(path):
        return defaults
    # On Windows the agent re-applies its folder's Administrators-only ACL instead (platform.prepare).
    if check_permissions and not windows:
        _check_permissions(path)

    parser = configparser.ConfigParser(interpolation=None)
    try:
        with open(path, encoding="utf-8") as f:
            parser.read_file(f)
    except (OSError, configparser.Error, UnicodeDecodeError) as exc:
        raise ConfigError(f"Cannot read {path}: {exc}") from exc

    agent = parser["agent"] if parser.has_section("agent") else {}
    safety = parser["safety"] if parser.has_section("safety") else {}
    try:
        poll = int(agent.get("poll_seconds", defaults.poll_seconds))
        report_every = int(agent.get("report_every_seconds", defaults.report_every_seconds))
        insecure = parser.getboolean("agent", "allow_insecure_http", fallback=False)
    except ValueError as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    if not 10 <= poll <= 3600:
        raise ConfigError(f"{path}: poll_seconds must be between 10 and 3600")
    if not poll <= report_every <= 86400:
        raise ConfigError(f"{path}: report_every_seconds must be between poll_seconds and 86400")

    groups = _list(safety.get("allowed_groups", ",".join(defaults.allowed_groups)))
    shells = _list(safety.get("allowed_shells", ",".join(defaults.allowed_shells)))
    never = _list(safety.get("never_touch", ""))
    if windows:
        for name in groups:
            if not _WINDOWS_GROUP_RE.match(name):
                raise ConfigError(f"{path}: invalid group name {name!r}")
            if name.casefold() == "administrators":
                raise ConfigError(f"{path}: Administrators is set per account (administrator switch), not here")
        for name in never:
            if not _WINDOWS_USER_RE.match(name):
                raise ConfigError(f"{path}: invalid account name {name!r}")
        shells = ()
    else:
        for name in (*groups, *never):
            if not _NAME_RE.match(name):
                raise ConfigError(f"{path}: invalid user or group name {name!r}")
    for shell in shells:
        if not shell.startswith("/"):
            raise ConfigError(f"{path}: shells must be absolute paths, got {shell!r}")

    return Config(
        poll_seconds=poll,
        report_every_seconds=report_every,
        allow_insecure_http=insecure,
        ca_file=agent.get("ca_file") or None,
        allowed_groups=groups,
        allowed_shells=shells,
        never_touch=never,
    )
