"""pm-agent command line: enroll, run, status. The same on Ubuntu and Windows (see platform.py)."""

from __future__ import annotations

import argparse
import logging
import os
import signal
import socket
import sys
import threading
from datetime import datetime, timezone

from . import __version__, keys, platform
from .config import DEFAULT_CONFIG_PATH, DEFAULT_STATE_DIR, ConfigError, load_config
from .http import ApiClient, ApiError, Unauthorized
from .service import Agent
from .storage import Identity, Store

# The service stops (no restart loop) on this code: 78 for systemd, 0 for WinSW (platform.py).
EX_STOP = platform.EX_STOP
# Interactive commands that can't go ahead: 78 on Ubuntu as before; on Windows a plain failure.
EX_CONFIG = 1 if platform.WINDOWS else 78


def _fail(message: str, code: int = 1) -> int:
    print(f"pm-agent: {message}", file=sys.stderr)
    return code


def _read_token(value: str) -> str:
    """`--token -` reads the token from stdin, keeping it out of shell history and `ps`."""
    return sys.stdin.readline().strip() if value == "-" else value.strip()


def cmd_enroll(args, config, store: Store) -> int:
    existing = store.load_identity()
    if existing is not None and not args.force:
        return _fail(f"already enrolled as {existing.name!r}; use --force to enroll again", EX_CONFIG)
    if not keys.FINGERPRINT_RE.match(args.admin_key):
        return _fail("--admin-key must look like SHA256:<43 characters>")
    token = _read_token(args.token)

    key = keys.generate_agent_key()
    public_key = keys.public_key_b64(key)
    os_name, os_version = platform.os_release()
    try:
        client = ApiClient(args.server, allow_insecure_http=config.allow_insecure_http, ca_file=config.ca_file)
        _status, body = client.request(
            "POST",
            "/api/agent/enroll",
            {
                "token": token,
                "public_key": public_key,
                "admin_key_fingerprint": args.admin_key,
                "hostname": socket.gethostname()[:253],
                "os_name": os_name,
                "os_version": os_version,
                "agent_version": __version__,
                "platform": platform.NAME,
            },
        )
    except Unauthorized as exc:
        return _fail(f"enrollment rejected: {exc}. Create a new command in the password manager.")
    except ApiError as exc:
        return _fail(f"enrollment failed: {exc}")

    # Pin the admin key: it must be exactly the one whose fingerprint the admin gave us.
    body = body or {}
    admin_public_key = str(body.get("admin_public_key", ""))
    try:
        keys.load_p256_public_key(admin_public_key)
        server_fingerprint = keys.fingerprint(admin_public_key)
    except (keys.InvalidKey, ValueError):
        server_fingerprint = ""
    if not keys.fingerprints_match(server_fingerprint, args.admin_key):
        return _fail(
            "the server's admin key does not match --admin-key. Do NOT trust this server.\n"
            f"  expected: {args.admin_key}\n  received: {server_fingerprint or '(invalid key)'}\n"
            "Nothing was saved. Remove the machine in the password manager and check the server."
        )

    identity = Identity(
        server_url=client.base,
        host_id=str(body["host_id"]),
        name=str(body["name"]),
        agent_token=str(body["agent_token"]),
        admin_public_key=admin_public_key,
        admin_key_fingerprint=server_fingerprint,
        enrolled_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        poll_seconds=int(body.get("poll_seconds", 30)),
    )
    store.save_enrollment(identity, key)
    if platform.WINDOWS:
        from .windows.agent import record_owner

        record_owner(store)
    print(
        f'Enrolled as "{identity.name}" (machine id {identity.host_id}).\n\n'
        f"  Agent key fingerprint: {keys.fingerprint(public_key)}\n\n"
        "Enter this fingerprint in the password manager to finish adding the machine.\n"
        f"Then start the agent:  {platform.START_HINT}"
    )
    return 0


def cmd_run(args, config, store: Store) -> int:
    identity = store.load_identity()
    if identity is None:
        return _fail("not enrolled; run `pm-agent enroll` first", EX_STOP)
    # Only one agent may apply changes: two would race on the same users and report over each
    # other (e.g. an old process left running after an upgrade). The lock is released on exit.
    store.ensure_directory()
    lock = open(os.path.join(store.directory, "run.lock"), "w")  # held until the process exits
    if not platform.lock_exclusive(lock):
        return _fail(f"another pm-agent is already running (stop it, or `{platform.RESTART_HINT}`)", EX_STOP)
    agent = Agent(config, store, identity, **platform.agent_options(config, store))
    stop = threading.Event()
    for sig in platform.STOP_SIGNALS:
        signal.signal(sig, lambda *_: stop.set())
    try:
        agent.run_forever(stop)
    except Unauthorized:
        return _fail(
            "the server no longer recognises this machine (it was removed). Enroll it again to reconnect.",
            EX_STOP,
        )
    return 0


def cmd_status(args, config, store: Store) -> int:
    identity = store.load_identity()
    if identity is None:
        print("Not enrolled.")
        return 1
    state = store.load_state()
    print(
        f"Name:                  {identity.name}\n"
        f"Machine id:            {identity.host_id}\n"
        f"Server:                {identity.server_url}\n"
        f"Enrolled:              {identity.enrolled_at}\n"
        f"Agent key fingerprint: {keys.fingerprint(keys.public_key_b64(store.load_key()))}\n"
        f"Admin key fingerprint: {identity.admin_key_fingerprint}\n"
        f"Applied generation:    {state.get('applied_generation', 0)}\n"
        f"Managed users:        {', '.join(sorted(state.get('managed', {}))) or '(none)'}"
    )
    if (state.get("results") or {}).get("error"):
        print(f"Last document rejected: {state['results']['error']}")
    for r in (state.get("results") or {}).get("users", []):
        if r["status"] == "failed":
            print(f"Failed: {r['name']}: {r['error']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pm-agent", description="Password manager agent for local users on Ubuntu and Windows."
    )
    parser.add_argument("--version", action="version", version=f"pm-agent {__version__}")
    parser.add_argument("--config", default=DEFAULT_CONFIG_PATH, help=argparse.SUPPRESS)
    parser.add_argument("--state-dir", default=DEFAULT_STATE_DIR, help=argparse.SUPPRESS)
    sub = parser.add_subparsers(dest="command", required=True)

    enroll = sub.add_parser("enroll", help="connect this machine to the password manager")
    enroll.add_argument("--server", required=True, help="password manager URL, e.g. https://vault.example.com")
    enroll.add_argument("--token", required=True, help="one-time enrollment token ('-' reads it from stdin)")
    enroll.add_argument("--admin-key", required=True, help="admin key fingerprint shown with the command")
    enroll.add_argument("--force", action="store_true", help="replace an existing enrollment")
    enroll.set_defaults(func=cmd_enroll)

    sub.add_parser("run", help="run the agent (used by the service)").set_defaults(func=cmd_run)
    sub.add_parser("status", help="show this machine's enrollment").set_defaults(func=cmd_status)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    if not platform.is_privileged():
        return _fail(platform.PRIVILEGE_HINT)
    stop_code = EX_STOP if args.command == "run" else EX_CONFIG
    try:
        platform.prepare(args.config, args.state_dir)
        config = load_config(args.config)
    except (ConfigError, OSError) as exc:
        return _fail(str(exc), stop_code)
    return args.func(args, config, platform.make_store(args.state_dir))
