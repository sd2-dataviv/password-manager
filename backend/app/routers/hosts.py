"""Admin API for Linux machine management (docs/linux-user-management.md).

Password mode: each account manages its own machines. Platform mode: admins only, sharing the
organization's machines, signing key and activity log (app/roles.py).
"""

import uuid
from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from .. import audit
from ..deps import AppSettings, Current, DbSession
from ..desired_state import InvalidDocument, describe_changes, parse_document, state_message
from ..fleet_crypto import InvalidKey, fingerprint, load_p256_public_key, trust_message, verify_signature
from ..fleet_schemas import (
    AuditEventOut,
    EnrollmentTokenCreate,
    EnrollmentTokenCreated,
    EnrollmentTokenOut,
    HostDetail,
    HostOut,
    HostReportOut,
    SigningKeyCreate,
    SigningKeyOut,
    StateOut,
    StateUpload,
    TrustRequest,
)
from ..models import AdminSigningKey, AuditEvent, EnrollmentToken, Host, HostReport, HostState, utcnow
from ..roles import FleetOwner
from ..security import hash_token, new_session_token

router = APIRouter(prefix="/api", tags=["machines"])

ENROLLMENT_TOKEN_PREFIX = "pme_"  # noqa: S105 (public prefix, not a secret)


def _signing_key(db: DbSession, user_id: uuid.UUID) -> AdminSigningKey | None:
    return db.get(AdminSigningKey, user_id)


def _owned_host(db: DbSession, user_id: uuid.UUID, host_id: uuid.UUID, *, lock: bool = False) -> Host:
    stmt = select(Host).where(Host.id == host_id, Host.user_id == user_id)
    host = db.scalar(stmt.with_for_update() if lock else stmt)
    if host is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Machine not found")
    return host


_UNSET = object()


def _host_out(
    host: Host,
    settings: AppSettings,
    model: type[HostOut] = HostOut,
    *,
    user_count=_UNSET,
    report_status=_UNSET,
    **extra,
) -> HostOut:
    if user_count is _UNSET or report_status is _UNSET:
        report = host.report
        user_count = len(report.inventory.get("users", [])) if report else None
        report_status = report.sync_status if report else None
    if report_status is None:
        sync = None  # not reported yet (or reported before milestone 4: shown once it reports again)
    elif host.desired_generation > host.applied_generation:
        sync = "pending"
    else:
        sync = report_status
    return model(
        id=host.id,
        name=host.name,
        hostname=host.hostname,
        platform=host.platform,
        os_name=host.os_name,
        os_version=host.os_version,
        agent_version=host.agent_version,
        agent_public_key=host.agent_public_key,
        agent_key_fingerprint=host.agent_key_fingerprint,
        trust_signature=host.trust_signature,
        trusted_at=host.trusted_at,
        applied_generation=host.applied_generation,
        desired_generation=host.desired_generation,
        enrolled_at=host.enrolled_at,
        last_seen_at=host.last_seen_at,
        last_seen_ip=host.last_seen_ip,
        online=utcnow() - host.last_seen_at < timedelta(seconds=settings.agent_offline_after_seconds),
        user_count=user_count,
        sync=sync,
        **extra,
    )


# --- Signing key ---------------------------------------------------------------------------


@router.get("/signing-key", response_model=SigningKeyOut)
def get_signing_key(current: Current, owner: FleetOwner, db: DbSession) -> AdminSigningKey:
    key = _signing_key(db, owner)
    if key is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No signing key yet")
    return key


@router.put("/signing-key", response_model=SigningKeyOut, status_code=status.HTTP_201_CREATED)
def create_signing_key(
    body: SigningKeyCreate, current: Current, owner: FleetOwner, db: DbSession, settings: AppSettings, request: Request
) -> AdminSigningKey:
    """Register the admin's public signing key. Only once: agents pin it, so it cannot be replaced here."""
    # Platform mode: the server can read vault keys, so the private key must be protected by the
    # admins' signing passphrase instead (app/roles.py). Password mode: by the vault key.
    if settings.auth_mode == "platform" and body.kdf_salt is None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Protect the signing key with a passphrase")
    if settings.auth_mode == "password" and body.kdf_salt is not None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "The signing key is protected by your vault key")
    try:
        load_p256_public_key(body.public_key)
    except InvalidKey as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None
    key = AdminSigningKey(
        user_id=owner,
        public_key=body.public_key,
        fingerprint=fingerprint(body.public_key),
        protected_private_key=body.protected_private_key,
        kdf_salt=body.kdf_salt,
        kdf_iterations=body.kdf_iterations,
        created_at=utcnow(),
    )
    db.add(key)
    audit.record(
        db,
        user_id=owner,
        actor="admin",
        actor_email=current.user.email,
        action="signing_key.created",
        details={"fingerprint": key.fingerprint},
        request=request,
    )
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "A signing key already exists") from None
    return key


# --- Enrollment ----------------------------------------------------------------------------


def _token_out(token: EnrollmentToken) -> EnrollmentTokenOut:
    return EnrollmentTokenOut(
        id=token.id, name=token.name, expires_at=token.expires_at, used_at=token.used_at, host_id=token.host_id
    )


@router.post("/hosts/enrollment-tokens", response_model=EnrollmentTokenCreated, status_code=status.HTTP_201_CREATED)
def create_enrollment_token(
    body: EnrollmentTokenCreate,
    current: Current,
    owner: FleetOwner,
    db: DbSession,
    settings: AppSettings,
    request: Request,
) -> EnrollmentTokenCreated:
    if _signing_key(db, owner) is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "Create a signing key before adding machines")
    hosts = db.scalar(select(func.count()).select_from(Host).where(Host.user_id == owner))
    if hosts is not None and hosts >= settings.max_hosts_per_user:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Machine limit reached")

    raw, _ = new_session_token()
    token_value = ENROLLMENT_TOKEN_PREFIX + raw
    now = utcnow()
    token = EnrollmentToken(
        id=uuid.uuid4(),
        user_id=owner,
        name=body.name,
        token_hash=hash_token(token_value),
        created_at=now,
        expires_at=now + timedelta(minutes=settings.enrollment_token_minutes),
    )
    db.add(token)
    audit.record(
        db,
        user_id=owner,
        actor="admin",
        actor_email=current.user.email,
        action="enrollment_token.created",
        details={"name": body.name, "expires_at": token.expires_at.isoformat()},
        request=request,
    )
    db.commit()
    return EnrollmentTokenCreated(**_token_out(token).model_dump(), token=token_value)


@router.get("/hosts/enrollment-tokens/{token_id}", response_model=EnrollmentTokenOut)
def get_enrollment_token(token_id: uuid.UUID, current: Current, owner: FleetOwner, db: DbSession) -> EnrollmentTokenOut:
    token = db.scalar(select(EnrollmentToken).where(EnrollmentToken.id == token_id, EnrollmentToken.user_id == owner))
    if token is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Enrollment token not found")
    return _token_out(token)


# --- Hosts ---------------------------------------------------------------------------------


@router.get("/hosts", response_model=list[HostOut])
def list_hosts(current: Current, owner: FleetOwner, db: DbSession, settings: AppSettings) -> list[HostOut]:
    # One query; the database counts users so whole inventories aren't loaded (NFR-6: 500+ machines).
    user_count = func.jsonb_array_length(HostReport.inventory["users"])
    rows = db.execute(
        select(Host, user_count, HostReport.sync_status)
        .outerjoin(HostReport, HostReport.host_id == Host.id)
        .where(Host.user_id == owner)
        .order_by(func.lower(Host.name), Host.id)
    )
    return [
        _host_out(host, settings, user_count=count, report_status=report_status) for host, count, report_status in rows
    ]


@router.get("/hosts/{host_id}", response_model=HostDetail)
def get_host(host_id: uuid.UUID, current: Current, owner: FleetOwner, db: DbSession, settings: AppSettings) -> HostOut:
    host = _owned_host(db, owner, host_id)
    report: HostReport | None = host.report
    report_out = (
        HostReportOut.model_validate(
            {
                "received_at": report.received_at,
                "applied_generation": report.applied_generation,
                "inventory": report.inventory,
                "results": report.results,
            }
        )
        if report
        else None
    )
    return _host_out(host, settings, HostDetail, report=report_out)


# --- Desired state (signed in the browser) ------------------------------------------------


def _latest_state(db: DbSession, host_id: uuid.UUID) -> HostState | None:
    return db.scalar(select(HostState).where(HostState.host_id == host_id).order_by(HostState.generation.desc()))


@router.get("/hosts/{host_id}/state", response_model=StateOut)
def get_state(host_id: uuid.UUID, current: Current, owner: FleetOwner, db: DbSession) -> HostState:
    """The latest signed document. The browser checks its own signature before building on it."""
    _owned_host(db, owner, host_id)
    state = _latest_state(db, host_id)
    if state is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No users are managed on this machine yet")
    return state


@router.put("/hosts/{host_id}/state", response_model=StateOut, status_code=status.HTTP_201_CREATED)
def put_state(
    host_id: uuid.UUID, body: StateUpload, current: Current, owner: FleetOwner, db: DbSession, request: Request
) -> HostState:
    """Publish the next generation. It must be signed by the admin key and be exactly current + 1."""
    host = _owned_host(db, owner, host_id, lock=True)  # serializes concurrent publishes
    if host.platform != "linux":
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "Windows machines can't be changed from the app yet")
    if host.trusted_at is None:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "Confirm the machine's fingerprint first")
    signing_key = _signing_key(db, owner)
    if signing_key is None or not verify_signature(
        load_p256_public_key(signing_key.public_key), body.signature, state_message(body.document)
    ):
        db.rollback()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid signature")
    try:
        new = parse_document(body.document)
    except InvalidDocument as exc:
        db.rollback()
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None
    if new.host_id != host.id or new.generation != body.generation:
        db.rollback()
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Document is for another machine or generation")

    previous = _latest_state(db, host.id)
    current_generation = previous.generation if previous else 0
    if body.generation != current_generation + 1:
        db.rollback()
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "This machine was changed elsewhere in the meantime. Reload it and try again.",
        )

    state = HostState(
        host_id=host.id,
        generation=body.generation,
        document=body.document,
        signature=body.signature,
        created_at=utcnow(),
    )
    db.add(state)
    host.desired_generation = body.generation
    old = parse_document(previous.document) if previous else None
    for action, username, details in describe_changes(old, new):
        audit.record(
            db,
            user_id=owner,
            actor="admin",
            actor_email=current.user.email,
            action=action,
            host=host,
            target=username,
            outcome="requested",
            details=details,
            request=request,
        )
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "This generation was already published") from None
    return state


@router.post("/hosts/{host_id}/trust", response_model=HostOut)
def trust_host(
    host_id: uuid.UUID,
    body: TrustRequest,
    current: Current,
    owner: FleetOwner,
    db: DbSession,
    settings: AppSettings,
    request: Request,
) -> HostOut:
    """The admin confirmed the agent key fingerprint shown on the machine, and signed the key."""
    host = _owned_host(db, owner, host_id, lock=True)
    if host.trusted_at is not None:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "Machine is already trusted")
    signing_key = _signing_key(db, owner)
    if signing_key is None or not verify_signature(
        load_p256_public_key(signing_key.public_key), body.signature, trust_message(host.id, host.agent_public_key)
    ):
        db.rollback()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid signature")
    host.trust_signature = body.signature
    host.trusted_at = utcnow()
    audit.record(
        db,
        user_id=owner,
        actor="admin",
        actor_email=current.user.email,
        action="host.trusted",
        host=host,
        details={"agent_key_fingerprint": host.agent_key_fingerprint},
        request=request,
    )
    db.commit()
    return _host_out(host, settings)


@router.delete("/hosts/{host_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_host(host_id: uuid.UUID, current: Current, owner: FleetOwner, db: DbSession, request: Request) -> Response:
    """Forget the machine. Its agent token stops working; users already on the machine stay."""
    host = _owned_host(db, owner, host_id, lock=True)
    audit.record(
        db,
        user_id=owner,
        actor="admin",
        actor_email=current.user.email,
        action="host.removed",
        host=host,
        details={"hostname": host.hostname},
        request=request,
    )
    db.delete(host)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# --- Audit log -----------------------------------------------------------------------------


@router.get("/audit", response_model=list[AuditEventOut])
def list_audit_events(
    current: Current,
    owner: FleetOwner,
    db: DbSession,
    host_id: uuid.UUID | None = None,
    before: Annotated[int | None, Query(ge=1, description="Return events with an id below this (paging)")] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[AuditEvent]:
    stmt = select(AuditEvent).where(AuditEvent.user_id == owner)
    if host_id is not None:
        stmt = stmt.where(AuditEvent.host_id == host_id)
    if before is not None:
        stmt = stmt.where(AuditEvent.id < before)
    return list(db.scalars(stmt.order_by(AuditEvent.id.desc()).limit(limit)))
