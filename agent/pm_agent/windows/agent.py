"""How the shared polling loop (service.Agent) runs on Windows.

Milestone W1 only reports: any document is refused (and reported once), so nothing on the machine
is changed. Applying Windows documents arrives in W2.
"""

from __future__ import annotations

from ..config import Config
from ..document import DocumentError
from . import inventory


def refuse_documents(text: str, *, host_id: str):
    raise DocumentError("this agent version only reports on Windows; it can't change accounts yet")


def agent_options(config: Config) -> dict:
    return {
        "os_release": inventory.os_release,
        "report_inventory": lambda state: inventory.collect(
            allowed_groups=config.allowed_groups, protected=config.never_touch
        ),
        "parse": refuse_documents,
    }
