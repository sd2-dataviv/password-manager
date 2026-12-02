r"""Agent state on disk, in /var/lib/pm-agent (mode 0700), or C:\ProgramData\pm-agent\state on
Windows (SYSTEM and Administrators only, key encrypted with DPAPI). Every write is atomic."""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Callable
from dataclasses import asdict, dataclass

from . import keys

_POSIX = os.name == "posix"


@dataclass(frozen=True)
class Identity:
    server_url: str
    host_id: str
    name: str
    # Secret: identifies this machine to the server. Grants no power to change it.
    agent_token: str
    # Pinned at enrollment; only changes signed by this key will ever be applied.
    admin_public_key: str
    admin_key_fingerprint: str
    enrolled_at: str
    poll_seconds: int


class Store:
    def __init__(
        self,
        directory: str,
        *,
        key_codec: tuple[Callable[[bytes], bytes], Callable[[bytes], bytes]] | None = None,
        key_filename: str = "agent_key.pem",
    ):
        self.directory = directory
        # Windows: (DPAPI protect, unprotect), so a copy of the folder is useless on another machine.
        self._encode_key, self._decode_key = key_codec or (lambda b: b, lambda b: b)
        self.key_path = os.path.join(directory, key_filename)
        self.identity_path = os.path.join(directory, "identity.json")
        self.state_path = os.path.join(directory, "state.json")
        # The last signed document received (re-verified before any retry).
        self.document_path = os.path.join(directory, "document.json")

    def ensure_directory(self) -> None:
        os.makedirs(self.directory, mode=0o700, exist_ok=True)
        if _POSIX:  # on Windows the folder's ACL protects it (platform.prepare)
            os.chmod(self.directory, 0o700)

    def _write(self, path: str, data: bytes) -> None:
        """Write a private (0600) file atomically: temp file in the same directory, fsync, rename."""
        self.ensure_directory()
        fd, tmp = tempfile.mkstemp(dir=self.directory, prefix=".tmp-")
        try:
            if _POSIX:
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
            raise
        if not _POSIX:  # Windows can't open a directory to fsync it; the rename is enough there
            return
        dir_fd = os.open(self.directory, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    def _read_json(self, path: str) -> dict | None:
        try:
            with open(path, encoding="utf-8") as f:
                return json.load(f)
        except FileNotFoundError:
            return None

    # --- Identity and key ------------------------------------------------------------------

    def load_identity(self) -> Identity | None:
        data = self._read_json(self.identity_path)
        return Identity(**data) if data is not None else None

    def save_enrollment(self, identity: Identity, key) -> None:
        """Key first, identity last: the identity file existing means enrollment completed."""
        self._write(self.key_path, self._encode_key(keys.private_key_pem(key)))
        self.save_state({})
        self._write(self.identity_path, json.dumps(asdict(identity), indent=2).encode())

    def load_key(self):
        with open(self.key_path, "rb") as f:
            return keys.load_private_key_pem(self._decode_key(f.read()))

    def forget(self) -> None:
        for path in (self.identity_path, self.state_path, self.document_path, self.key_path):
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass

    # --- Progress --------------------------------------------------------------------------

    def load_state(self) -> dict:
        return self._read_json(self.state_path) or {}

    def save_state(self, state: dict) -> None:
        self._write(self.state_path, json.dumps(state, indent=2, sort_keys=True).encode())

    def load_document(self) -> dict | None:
        return self._read_json(self.document_path)

    def save_document(self, signed: dict) -> None:
        self._write(self.document_path, json.dumps(signed).encode())
