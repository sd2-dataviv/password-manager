"""How the shared polling loop (service.Agent) runs on Windows (milestone W2: reports and applies).

The loop, signatures, replay protection and reports are the same as on Ubuntu; what differs is the
document (windows/document.py), how it is applied (windows/applier.py), what the sealed password
holds (the password itself, seal.open_password) and the inventory (windows/inventory.py).
"""

from __future__ import annotations

import getpass

from .. import seal
from ..config import Config
from ..storage import Store
from . import document, drift, inventory

OWNER_KEY = "owner"


def enrolling_user() -> str | None:
    """The account that ran `pm-agent enroll` (an administrator PowerShell): the machine's owner,
    who the app must never lock out (design 5.3)."""
    try:
        name = getpass.getuser()
    except (OSError, KeyError):
        return None
    return name if name and not name.endswith("$") else None  # never the machine account (SYSTEM)


def record_owner(store: Store) -> None:
    owner = enrolling_user()
    if owner:
        state = store.load_state()
        state[OWNER_KEY] = owner
        store.save_state(state)


def protected_names(config: Config, state: dict) -> list[str]:
    owner = state.get(OWNER_KEY)
    names = list(config.never_touch)
    if owner and owner.casefold() not in {n.casefold() for n in names}:
        names.append(owner)
    return names


def mark_managed(inv: dict, state: dict) -> dict:
    """Mark the accounts and groups the app manages: same name and the SID it created or adopted."""
    users = {n.casefold(): r.get("sid") for n, r in state.get("managed", {}).items()}
    groups = {n.casefold(): r.get("sid") for n, r in state.get("managed_groups", {}).items()}
    for u in inv["users"]:
        u["managed"] = bool(u["sid"]) and users.get(u["name"].casefold()) == u["sid"]
    for g in inv["groups"]:
        g["managed"] = bool(g["sid"]) and groups.get(g["name"].casefold()) == g["sid"]
    return inv


def agent_options(config: Config, store: Store) -> dict:
    from .accounts import WindowsAccounts
    from .applier import WindowsApplier

    owner_state = store.load_state()  # the owner is recorded once, at enrollment

    def make_applier(config, managed, open_password, *, managed_groups):
        return WindowsApplier(
            config,
            managed,
            open_password,
            accounts=WindowsAccounts(),
            managed_groups=managed_groups,
            protected=protected_names(config, owner_state),
        )

    def report(state: dict) -> dict:
        inv = inventory.collect(allowed_groups=config.allowed_groups, protected=protected_names(config, state))
        mark_managed(inv, state)
        # Where managed accounts and groups no longer match what was applied (W-14); the admin decides.
        inv["drift"] = drift.compute(
            state.get("managed", {}), state.get("managed_groups", {}), inv, allowed_groups=config.allowed_groups
        )
        return inv

    return {
        "os_release": inventory.os_release,
        "report_inventory": report,
        "parse": document.parse,
        "applier_factory": make_applier,
        "open_secret": seal.open_password,
    }
