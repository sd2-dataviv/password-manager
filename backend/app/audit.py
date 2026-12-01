"""Append-only audit log of machine-management actions (FR-18)."""

import uuid
from typing import Any

from fastapi import Request
from sqlalchemy.orm import Session

from .logging_config import request_id_var
from .models import AuditEvent, Host


def record(
    db: Session,
    *,
    user_id: uuid.UUID,
    actor: str,
    action: str,
    actor_email: str | None = None,
    host: Host | None = None,
    target: str | None = None,
    outcome: str = "success",
    details: dict[str, Any] | None = None,
    request: Request | None = None,
) -> AuditEvent:
    """Add an audit entry to the current transaction; it commits (or rolls back) with the change."""
    event = AuditEvent(
        user_id=user_id,
        actor=actor,
        actor_email=actor_email,
        action=action,
        host_id=host.id if host else None,
        host_name=host.name if host else None,
        target=target,
        outcome=outcome,
        details=details or {},
        request_id=request_id_var.get(),
        ip=request.client.host if request and request.client else None,
    )
    db.add(event)
    return event
