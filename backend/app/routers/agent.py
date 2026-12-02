"""API used by pm-agent on each Ubuntu or Windows machine. Agents authenticate with their own bearer token,
which lets them read their machine's state and report back, and nothing else."""

import hmac
import uuid
from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select

from .. import audit
from ..deps import AppSettings, DbSession
from ..desired_state import key_fingerprint
from ..fleet_crypto import InvalidKey, fingerprint, load_p256_public_key
from ..fleet_schemas import AgentEnrollRequest, AgentEnrollResponse, AgentReport, WindowsInventory
from ..models import AdminSigningKey, EnrollmentToken, Host, HostReport, HostState, utcnow
from ..ratelimit import hit, rate_limit
from ..security import hash_token, new_session_token

router = APIRouter(prefix="/api/agent", tags=["agent"])

AGENT_TOKEN_PREFIX = "pma_"  # noqa: S105 (public prefix, not a secret)
_bearer = HTTPBearer(auto_error=False)
# Record check-ins at most this often; "online" only needs coarse precision.
_SEEN_INTERVAL = timedelta(seconds=10)


def _unauthorized() -> HTTPException:
    return HTTPException(
        status.HTTP_401_UNAUTHORIZED, "Unknown or removed machine", headers={"WWW-Authenticate": "Bearer"}
    )


def get_current_host(
    request: Request,
    db: DbSession,
    settings: AppSettings,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> Host:
    if credentials is None or not credentials.credentials.startswith(AGENT_TOKEN_PREFIX):
        raise _unauthorized()
    host = db.scalar(select(Host).where(Host.token_hash == hash_token(credentials.credentials)))
    if host is None:
        raise _unauthorized()

    if settings.rate_limit_enabled:
        retry_after = hit(db, f"agent:{host.id}", settings.agent_requests_per_minute, 60)
        if retry_after is not None:
            raise HTTPException(
                status.HTTP_429_TOO_MANY_REQUESTS, "Too many requests", headers={"Retry-After": str(retry_after)}
            )

    now = utcnow()
    ip = request.client.host if request.client else None
    if now - host.last_seen_at > _SEEN_INTERVAL or host.last_seen_ip != ip:
        host.last_seen_at = now
        host.last_seen_ip = ip
        db.commit()
    return host


CurrentHost = Annotated[Host, Depends(get_current_host)]


@router.post(
    "/enroll",
    response_model=AgentEnrollResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[rate_limit("agent-enroll", "enrollments_per_hour", 3600)],
)
def enroll(body: AgentEnrollRequest, db: DbSession, settings: AppSettings, request: Request) -> AgentEnrollResponse:
    """Exchange a one-time enrollment token for this machine's identity and agent token."""
    try:
        load_p256_public_key(body.public_key)
    except InvalidKey as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None

    now = utcnow()
    token = db.scalar(
        select(EnrollmentToken).where(EnrollmentToken.token_hash == hash_token(body.token)).with_for_update()
    )
    # One message for unknown, used and expired tokens alike.
    if token is None or token.used_at is not None or token.expires_at <= now:
        db.rollback()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Enrollment token is invalid, used or expired")
    signing_key = db.get(AdminSigningKey, token.user_id)
    if signing_key is None:  # cannot happen through the API; tokens require a signing key
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "The account has no signing key")
    # A mistyped or mixed-up command fails here without using up the token. (The agent checks
    # the returned key itself too, in case the server is lying.)
    if not hmac.compare_digest(signing_key.fingerprint, body.admin_key_fingerprint):
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "This enrollment command was made for a different admin key")

    raw, _ = new_session_token()
    agent_token = AGENT_TOKEN_PREFIX + raw
    host = Host(
        id=uuid.uuid4(),
        user_id=token.user_id,
        name=token.name,
        hostname=body.hostname,
        platform=body.platform,
        os_name=body.os_name,
        os_version=body.os_version,
        agent_version=body.agent_version,
        agent_public_key=body.public_key,
        agent_key_fingerprint=fingerprint(body.public_key),
        token_hash=hash_token(agent_token),
        enrolled_at=now,
        last_seen_at=now,
        last_seen_ip=request.client.host if request.client else None,
    )
    db.add(host)
    db.flush()
    token.used_at = now
    token.host_id = host.id
    audit.record(
        db,
        user_id=token.user_id,
        actor="agent",
        action="host.enrolled",
        host=host,
        details={
            "hostname": host.hostname,
            "platform": host.platform,
            "os": f"{host.os_name} {host.os_version}",
            "agent_version": host.agent_version,
            "agent_key_fingerprint": host.agent_key_fingerprint,
        },
        request=request,
    )
    db.commit()
    return AgentEnrollResponse(
        host_id=host.id,
        name=host.name,
        agent_token=agent_token,
        admin_public_key=signing_key.public_key,
        poll_seconds=settings.agent_poll_seconds,
    )


@router.get("/state", response_model=None)
def get_state(host: CurrentHost, db: DbSession, request: Request) -> Response | dict:
    """The machine's latest signed desired-state document.

    204 when there is none (or the machine isn't confirmed yet); 304 when the agent already has
    this generation (it sends it as If-None-Match).
    """
    if host.trusted_at is None:
        return Response(status_code=status.HTTP_204_NO_CONTENT)
    state = db.scalar(
        select(HostState).where(HostState.host_id == host.id).order_by(HostState.generation.desc()).limit(1)
    )
    if state is None:
        return Response(status_code=status.HTTP_204_NO_CONTENT)
    etag = f'"{state.generation}"'
    if request.headers.get("if-none-match") == etag:
        return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers={"ETag": etag})
    return {"generation": state.generation, "document": state.document, "signature": state.signature}


def _audit_results(db: DbSession, host: Host, results: dict, request: Request) -> None:
    failed = {u["name"]: u.get("error") for u in results["users"] if u["status"] == "failed"}
    applied = sorted(u["name"] for u in results["users"] if u["status"] == "applied")
    groups = results.get("groups") or []
    groups_failed = {g["name"]: g.get("error") for g in groups if g["status"] == "failed"}
    groups_applied = sorted(g["name"] for g in groups if g["status"] == "applied")
    audit.record(
        db,
        user_id=host.user_id,
        actor="agent",
        action="changes.applied",
        host=host,
        outcome="failure" if failed or groups_failed or results.get("error") else "success",
        details={
            "generation": results["generation"],
            "error": results.get("error"),
            "applied": applied,
            "failed": failed,
            "groups_applied": groups_applied,
            "groups_failed": groups_failed,
        },
        request=request,
    )


def sync_status(inventory: dict, results: dict | None, applied_generation: int) -> str:
    """The machine's overall status at the generation it has applied."""
    current = results is not None and results.get("generation") == applied_generation
    if current and results.get("error"):
        return "refused"
    if current and any(r["status"] == "failed" for r in [*results["users"], *(results.get("groups") or [])]):
        return "failed"
    drift = inventory.get("drift") or {}
    if drift.get("users") or drift.get("groups"):
        return "drift"
    return "synced"


def _drift_summary(item: dict) -> dict:
    """An audit-friendly drift item: keys by fingerprint, never whole key lists."""
    if item["field"] != "ssh_keys":
        return item

    def fingerprints(keys):
        return None if keys is None else sorted(key_fingerprint(k) for k in keys if isinstance(k, str))

    return {"field": "ssh_keys", "expected": fingerprints(item["expected"]), "actual": fingerprints(item["actual"])}


def _audit_drift(db: DbSession, host: Host, old: dict, new: dict, request: Request) -> None:
    """One entry each time a user's or group's drift appears or changes (FR-15, FR-18)."""
    for kind in ("users", "groups"):
        before = (old.get("drift") or {}).get(kind) or {}
        for name, items in sorted(((new.get("drift") or {}).get(kind) or {}).items()):
            if before.get(name) == items:
                continue
            audit.record(
                db,
                user_id=host.user_id,
                actor="agent",
                action="drift.detected",
                host=host,
                target=name,
                outcome="drift",
                details={"kind": kind[:-1], "items": [_drift_summary(i) for i in items]},
                request=request,
            )


@router.post("/report", status_code=status.HTTP_204_NO_CONTENT)
def report(body: AgentReport, host: CurrentHost, db: DbSession, request: Request) -> Response:
    """The machine's real state (FR-15) and how applying the latest document went. Overwrites the
    previous report; a change in the results is recorded in the audit log."""
    kind = "windows" if isinstance(body.inventory, WindowsInventory) else "linux"
    if kind != host.platform:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            f"This machine was added as {host.platform}; enroll it again to change that",
        )
    host.agent_version = body.agent_version
    host.os_name = body.os_name
    host.os_version = body.os_version
    host.applied_generation = body.applied_generation
    inventory = body.inventory.model_dump(mode="json")
    results = body.results.model_dump(mode="json") if body.results else None
    existing = db.get(HostReport, host.id)
    if existing is None:
        db.add(
            HostReport(
                host_id=host.id,
                received_at=utcnow(),
                applied_generation=body.applied_generation,
                inventory=inventory,
                results=results,
                sync_status=sync_status(inventory, results, body.applied_generation),
            )
        )
        changed = results is not None
        _audit_drift(db, host, {}, inventory, request)
    else:
        changed = results is not None and results != existing.results
        _audit_drift(db, host, existing.inventory or {}, inventory, request)
        existing.received_at = utcnow()
        existing.applied_generation = body.applied_generation
        existing.inventory = inventory
        if results is not None:
            existing.results = results
        stored = existing.results
        existing.sync_status = sync_status(inventory, stored, body.applied_generation)
    if changed:
        _audit_results(db, host, results, request)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
