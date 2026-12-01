"""Who may do what.

Password mode: every account is its own admin. It owns its vault and its machines, and nobody
else can see either.

Platform (WorkflowHub) mode: everyone signs in through WorkflowHub.
- Admins are the platform users whose email is listed in PM_ADMIN_EMAILS. This is checked on
  every request, so removing an email takes effect on the next deploy. Admins can read and edit
  every user's vault (the server holds platform vault keys anyway), give users read-only
  passwords, and share one set of machines.
- Everyone else has their own vault, plus the read-only passwords assigned to them.

The shared machines, their signing key and the activity log belong to one ORGANIZATION
account: a users row nobody can sign in as. Keeping them on a users row lets the machine
tables keep their simple per-account ownership in both modes.
"""

import uuid
from typing import Annotated

from fastapi import Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .config import Settings
from .deps import AppSettings, Current, DbSession
from .models import User

# WorkflowHub user ids are its own ("42", ...); this one can never come from a platform token,
# because platform sign-in refuses ids starting with "__".
ORGANIZATION_PLATFORM_ID = "__organization__"
ORGANIZATION_EMAIL = "organization@workflowhub.invalid"


def is_platform_admin(user: User, settings: Settings) -> bool:
    return (
        settings.auth_mode == "platform"
        and user.platform_id is not None
        and user.platform_id != ORGANIZATION_PLATFORM_ID
        and user.email.lower() in settings.admin_email_set
    )


def role_of(user: User, settings: Settings) -> str:
    """Password mode: "owner". Platform mode: "admin" or "user"."""
    if settings.auth_mode == "password":
        return "owner"
    return "admin" if is_platform_admin(user, settings) else "user"


def organization_id(db: Session) -> uuid.UUID:
    """The organization account's id, created the first time it is needed."""
    found = db.scalar(select(User.id).where(User.platform_id == ORGANIZATION_PLATFORM_ID))
    if found is not None:
        return found
    org = User(platform_id=ORGANIZATION_PLATFORM_ID, email=ORGANIZATION_EMAIL)
    db.add(org)
    try:
        db.commit()
    except IntegrityError:  # two first requests raced: use the winner's row
        db.rollback()
        return db.scalar(select(User.id).where(User.platform_id == ORGANIZATION_PLATFORM_ID))
    return org.id


def require_platform_admin(current: Current, settings: AppSettings) -> None:
    if not is_platform_admin(current.user, settings):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only admins can do this")


def fleet_owner(current: Current, db: DbSession, settings: AppSettings) -> uuid.UUID:
    """The account whose machines, signing key and activity log this request works on."""
    if settings.auth_mode == "password":
        return current.user.id
    require_platform_admin(current, settings)
    return organization_id(db)


FleetOwner = Annotated[uuid.UUID, Depends(fleet_owner)]
platform_admin_only = Depends(require_platform_admin)
