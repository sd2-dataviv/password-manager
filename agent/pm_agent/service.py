"""The polling loop: check in, apply newly signed changes, report real state and results."""

from __future__ import annotations

import hashlib
import json
import logging
import random
import threading
import time
from collections.abc import Callable

from . import __version__, document, drift, inventory, keys, seal, users
from .config import Config
from .http import ApiClient, ApiError, Unauthorized
from .storage import Identity, Store
from .users import Applier

log = logging.getLogger("pm_agent")

MAX_BACKOFF_SECONDS = 300


def _digest(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


class Agent:
    def __init__(
        self,
        config: Config,
        store: Store,
        identity: Identity,
        *,
        client: ApiClient | None = None,
        collect: Callable[..., dict] = inventory.collect,
        os_release: Callable[[], tuple[str, str]] = inventory.os_release,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
        applier_factory: Callable[..., Applier] = Applier,
        drift_check: Callable[..., dict] = drift.compute,
        report_inventory: Callable[[dict], dict] | None = None,
        parse: Callable[..., document.Document] = document.parse,
        open_secret: Callable[..., str] = seal.open_hash,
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
        self.wall_clock = wall_clock
        self.applier_factory = applier_factory
        self.drift_check = drift_check
        # Windows: the whole inventory (with limits) for a saved state; None means Ubuntu's below.
        self.report_inventory = report_inventory
        self.parse = parse
        # Ubuntu: a sealed SHA-512-crypt hash; Windows: the sealed password itself.
        self.open_secret = open_secret
        self.admin_key = keys.load_p256_public_key(identity.admin_public_key)
        self.agent_key = store.load_key()
        self._last_report_digest: str | None = None
        self._last_report_at: float | None = None

    # --- desired state ---------------------------------------------------------------------

    def _open_hash(self, sealed: str, username: str, password_id: str) -> str:
        return self.open_secret(sealed, self.agent_key, self.identity.host_id, username, password_id)

    def _reject(self, state: dict, text: str, generation, reason: str) -> None:
        log.error("Rejected desired state: %s", reason)
        applied = int(state.get("applied_generation", 0))
        gen = generation if type(generation) is int and generation >= 1 else max(applied, 1)
        state["rejected"] = hashlib.sha256(text.encode()).hexdigest()
        state["results"] = {"generation": gen, "error": reason, "users": []}
        self.store.save_state(state)

    def _receive(self, state: dict, body: dict) -> None:
        text, signature, generation = body.get("document"), body.get("signature"), body.get("generation")
        if not isinstance(text, str) or not isinstance(signature, str):
            return self._reject(state, repr(body)[:1000], generation, "malformed response from the server")
        if state.get("rejected") == hashlib.sha256(text.encode()).hexdigest():
            return  # already rejected and reported
        applied = int(state.get("applied_generation", 0))
        saved = self.store.load_document()
        if applied and saved and saved.get("document") == text and saved.get("generation") == applied:
            return self._retry_if_due(state)  # the document we already have (e.g. If-None-Match was dropped)
        try:
            document.verify_signature(self.admin_key, text, signature)
            doc = self.parse(text, host_id=self.identity.host_id)
            if doc.generation != generation:
                raise document.DocumentError("generation does not match the document")
            if doc.generation <= applied:
                raise document.DocumentError(
                    f"generation {doc.generation} is not newer than the applied {applied} (possible replay)"
                )
        except document.DocumentError as exc:
            return self._reject(state, text, generation, str(exc))
        self.store.save_document({"generation": doc.generation, "document": text, "signature": signature})
        self._apply(state, doc)

    def _retry_if_due(self, state: dict) -> None:
        retry_at = state.get("retry_at")
        if retry_at is None or self.wall_clock() < retry_at:
            return
        saved = self.store.load_document()
        if not saved:
            state["retry_at"] = None
            return
        # Re-verify: the file is ours, but checking costs nothing.
        try:
            document.verify_signature(self.admin_key, saved["document"], saved["signature"])
            doc = self.parse(saved["document"], host_id=self.identity.host_id)
        except document.DocumentError as exc:
            state["retry_at"] = None
            return self._reject(state, saved["document"], saved.get("generation"), str(exc))
        log.info("Retrying failed changes from generation %d", doc.generation)
        self._apply(state, doc)

    def _apply(self, state: dict, doc: document.Document) -> None:
        managed = state.setdefault("managed", {})
        managed_groups = state.setdefault("managed_groups", {})
        applier = self.applier_factory(self.config, managed, self._open_hash, managed_groups=managed_groups)
        results = applier.apply(doc, on_progress=lambda: self.store.save_state(state))
        group_results = getattr(applier, "group_results", [])
        failed = [r for r in [*results, *group_results] if r["status"] == "failed"]
        state["applied_generation"] = doc.generation
        state["results"] = {"generation": doc.generation, "users": results, "groups": group_results}
        state["retry_at"] = self.wall_clock() + self.config.report_every_seconds if failed else None
        state.pop("rejected", None)
        self.store.save_state(state)
        log.info(
            "Applied generation %d: %d changed, %d failed", doc.generation, len(results) - len(failed), len(failed)
        )

    # --- one check-in ----------------------------------------------------------------------

    def run_once(self) -> None:
        """One check-in. Raises Unauthorized if the machine was removed, ApiError on other failures."""
        state = self.store.load_state()
        applied = int(state.get("applied_generation", 0))
        headers = {"If-None-Match": f'"{applied}"'} if applied else {}
        status, body = self.client.request("GET", "/api/agent/state", headers=headers)
        if status == 200 and body is not None:
            self._receive(state, body)
        else:
            self._retry_if_due(state)

        state = self.store.load_state()
        inv = self.report_inventory(state) if self.report_inventory else self._linux_inventory(state)
        os_name, os_version = self.os_release()
        report = {
            "agent_version": __version__,
            "os_name": os_name,
            "os_version": os_version,
            "applied_generation": int(state.get("applied_generation", 0)),
            "inventory": inv,
            "results": state.get("results"),
        }
        digest = _digest(report)
        now = self.clock()
        due = self._last_report_at is None or now - self._last_report_at >= self.config.report_every_seconds
        if digest != self._last_report_digest or due:
            self.client.request("POST", "/api/agent/report", report)
            self._last_report_digest, self._last_report_at = digest, now
            log.info("Reported %d local users", len(inv["users"]))

    def _linux_inventory(self, state: dict) -> dict:
        managed = state.get("managed", {})
        managed_groups = state.get("managed_groups", {})
        inv = self.collect(extra_groups=self.config.allowed_groups)
        for u in inv["users"]:
            u["managed"] = u["name"] in managed and managed[u["name"]].get("uid") == u["uid"]
        for g in inv.get("groups", []):
            g["managed"] = g["name"] in managed_groups and managed_groups[g["name"]].get("gid") == g["gid"]
        # What this machine's agent.conf allows, so the app only offers what can be applied.
        installed = users.read_shells()
        inv["limits"] = {
            "groups": list(self.config.allowed_groups),
            "shells": [s for s in self.config.allowed_shells if s in installed],
            "protected": list(self.config.never_touch),
        }
        # Where the machine no longer matches what was applied (FR-15); the admin decides.
        inv["drift"] = self.drift_check(managed, managed_groups, allowed_groups=self.config.allowed_groups)
        return inv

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
