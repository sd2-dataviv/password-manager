"""What differs between the Ubuntu and the Windows agent, decided once at start-up."""

from __future__ import annotations

import os
import signal
import sys

from .config import Config
from .storage import Store

WINDOWS = sys.platform == "win32"
NAME = "windows" if WINDOWS else "linux"

# Exit code for "nothing to do until someone acts" (not enrolled, removed from the app, another
# agent running, bad agent.conf): the service must stop, not restart in a loop. The systemd unit
# has RestartPreventExitStatus=78; WinSW restarts only after a non-zero exit.
EX_STOP = 0 if WINDOWS else 78

PRIVILEGE_HINT = "must be run from an administrator PowerShell" if WINDOWS else "must be run as root (use sudo)"
START_HINT = "Start-Service pm-agent" if WINDOWS else "sudo systemctl enable --now pm-agent"
RESTART_HINT = "Restart-Service pm-agent" if WINDOWS else "sudo systemctl restart pm-agent"
STOP_SIGNALS = (signal.SIGINT, signal.SIGBREAK) if WINDOWS else (signal.SIGTERM, signal.SIGINT)


def is_privileged() -> bool:
    if WINDOWS:
        from .windows.security import is_admin

        return is_admin()
    return os.geteuid() == 0


def os_release() -> tuple[str, str]:
    if WINDOWS:
        from .windows.inventory import os_release as windows_release

        return windows_release()
    from .inventory import os_release as linux_release

    return linux_release()


def prepare(config_path: str, state_dir: str) -> None:
    """Windows: make the agent's folder SYSTEM- and Administrators-only. Re-applied on every start,
    the equivalent of the root-only /etc/pm-agent and /var/lib/pm-agent on Ubuntu."""
    if not WINDOWS:
        return
    from .windows.security import protect_folder

    root = os.path.dirname(os.path.abspath(config_path))
    os.makedirs(root, exist_ok=True)
    protect_folder(root)
    state = os.path.abspath(state_dir)
    if not state.startswith(root + os.sep):
        os.makedirs(state, exist_ok=True)
        protect_folder(state)


def make_store(state_dir: str) -> Store:
    if WINDOWS:
        from .windows.security import dpapi_protect, dpapi_unprotect

        return Store(state_dir, key_codec=(dpapi_protect, dpapi_unprotect), key_filename="agent_key.dpapi")
    return Store(state_dir)


def lock_exclusive(handle) -> bool:
    """Take an exclusive, non-blocking lock on an open file; False if another process holds it."""
    if WINDOWS:
        import msvcrt

        try:
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            return False
        return True
    import fcntl

    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return False
    return True


def agent_options(config: Config, store) -> dict:
    """Extra keyword arguments for service.Agent on this platform."""
    if not WINDOWS:
        return {}
    from .windows.agent import agent_options as windows_options

    return windows_options(config, store)
