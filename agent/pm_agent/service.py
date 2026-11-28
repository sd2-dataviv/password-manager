"""The polling loop: check in, (from milestone 2) apply signed changes, report real state."""

from __future__ import annotations

import hashlib
import json
import logging
import random
import threading
import time
from collections.abc import Callable

from . import __version__, inventory
from .config import Config
from .http import ApiClient, ApiError, Unauthorized
from .storage import Identity, Store

log = logging.getLogger("pm_agent")

MAX_BACKOFF_SECONDS = 300


def _digest(value: dict) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


class Agent:
    def __init__(
        self,
        config: Config,
        store: Store,
        identity: Identity,
        *,
        client: ApiClient | None = None,
        collect: Callable[[], dict] = inventory.collect,
        os_release: Callable[[], tuple[str, str]] = inventory.os_release,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.config = config
        self.store = store
        self.identity = identity
        self.client = client or ApiClient(
            identity.server_url,
            identity.agent_token,
            allow_insecure_http=config.allow_insecure_http,
            ca_file=config.ca_file,
        )
        self.collect = collect
        self.os_release = os_release
        self.clock = clock
        self._last_report_digest: str | None = None
        self._last_report_at: float | None = None

    def run_once(self) -> None:
        """One check-in. Raises Unauthorized if the machine was removed, ApiError on other failures."""
        status, _document = self.client.request("GET", "/api/agent/state")
        if status == 200:
            # Signed desired-state documents arrive in milestone 2; this version only reports.
            log.warning("Server sent a desired-state document; this agent version cannot apply it yet")

        state = self.store.load_state()
        os_name, os_version = self.os_release()
        report = {
            "agent_version": __version__,
            "os_name": os_name,
            "os_version": os_version,
            "applied_generation": int(state.get("applied_generation", 0)),
            "inventory": self.collect(),
        }
        digest = _digest(report)
        now = self.clock()
        due = self._last_report_at is None or now - self._last_report_at >= self.config.report_every_seconds
        if digest != self._last_report_digest or due:
            self.client.request("POST", "/api/agent/report", report)
            self._last_report_digest, self._last_report_at = digest, now
            log.info("Reported %d local users", len(report["inventory"]["users"]))

    def run_forever(self, stop: threading.Event) -> None:
        """Poll until `stop` is set. Unauthorized (machine removed) propagates to the caller."""
        poll = self.config.poll_seconds
        backoff = poll
        log.info("pm-agent %s running for %s (%s)", __version__, self.identity.name, self.identity.host_id)
        while not stop.is_set():
            try:
                self.run_once()
                delay = poll
                backoff = poll
            except Unauthorized:
                raise
            except Exception as exc:
                if isinstance(exc, ApiError):
                    log.warning("Check-in failed: %s (retrying in about %ds)", exc, backoff)
                else:
                    log.exception("Unexpected error (retrying in about %ds)", backoff)
                delay = backoff
                backoff = min(backoff * 2, MAX_BACKOFF_SECONDS)
            # +-20% jitter so a fleet does not poll in lockstep (NFR-3).
            stop.wait(delay * random.uniform(0.8, 1.2))  # noqa: S311 (timing jitter, not security)
