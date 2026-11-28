"""Runs the system's user-management commands. Always an argument list, never a shell."""

from __future__ import annotations

import subprocess
from collections.abc import Sequence

# A fixed, minimal environment: no inherited PATH, locale or LD_* variables.
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
TIMEOUT_SECONDS = 120


class CommandError(Exception):
    def __init__(self, args: Sequence[str], returncode: int, stderr: str):
        detail = " ".join(line.strip() for line in stderr.strip().splitlines()[-2:]) or f"exit code {returncode}"
        super().__init__(f"{args[0]}: {detail}"[:500])
        self.returncode = returncode


class Runner:
    def run(self, args: Sequence[str], *, stdin: str | None = None, ok_codes: Sequence[int] = (0,)) -> str:
        """Run a command; return stdout. `stdin` carries secrets (password hashes), so it is never
        logged or included in errors."""
        try:
            result = subprocess.run(
                list(args),
                input=stdin,
                capture_output=True,
                text=True,
                env=ENV,
                timeout=TIMEOUT_SECONDS,
                check=False,
            )
        except FileNotFoundError:
            raise CommandError(args, 127, f"{args[0]} is not installed") from None
        except subprocess.TimeoutExpired:
            raise CommandError(args, -1, "timed out") from None
        if result.returncode not in ok_codes:
            raise CommandError(args, result.returncode, result.stderr)
        return result.stdout
