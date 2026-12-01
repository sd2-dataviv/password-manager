"""Platform mode, admins only: every user's vault, and the passwords admins give to users.

The browser does the encryption, as everywhere else: to read or change a user's vault the admin's
browser fetches that user's vault key (which the server derives in platform mode anyway). Every
such access is recorded in the activity log, without any of the vault's contents.
"""

import uuid
from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, ConfigDict, StringConstraints
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from .. import audit
from ..deps import AppSettings, Current, DbSession, platform_mode_only
from ..models import User, VaultItem, utcnow
from ..roles import ORGANIZATION_PLATFORM_ID, organization_id, platform_admin_only, role_of
from ..schemas import EncryptedData, ItemCreate, ItemOut, ItemUpdate
from ..security import platform_vault_key

router = APIRouter(prefix="/api/admin", tags=["admin"], dependencies=[platform_mode_only, platform_admin_only])

AssignedRef = Annotated[str, StringConstraints(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9:._@-]+$")]


class AdminUserOut(BaseModel):
    id: uuid.UUID
    email: str
    role: str
    item_count: int
    assigned_count: int
    created_at: datetime


class AdminItemOut(ItemOut):
    model_config = ConfigDict(from_attributes=True)

    assigned_ref: str | None = None


class AdminVaultOut(BaseModel):
    user: AdminUserOut
    # base64 raw AES-256 key: the browser decrypts and encrypts this user's items with it.
    vault_key: str
    items: list[AdminItemOut]


class AdminItemCreate(ItemCreate):
    # Assigned items are read-only for their owner.
    assigned: bool = False
    assigned_ref: AssignedRef | None = None


class AdminItemUpdate(ItemUpdate):
    data: EncryptedData
    # None leaves it as it is.
    assigned: bool | None = None


class AssignedCopy(BaseModel):
    user_id: uuid.UUID
    email: str
    item_id: uuid.UUID
    revision: int


def _target(db: DbSession, user_id: uuid.UUID) -> User:
    user = db.get(User, user_id)
    if user is None or user.platform_id is None or user.platform_id == ORGANIZATION_PLATFORM_ID:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")
    return user


def _item(db: DbSession, user: User, item_id: uuid.UUID) -> VaultItem:
    item = db.scalar(select(VaultItem).where(VaultItem.id == item_id, VaultItem.user_id == user.id).with_for_update())
    if item is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Item not found")
    return item


def _counts(db: DbSession) -> dict[uuid.UUID, tuple[int, int]]:
    rows = db.execute(
        select(VaultItem.user_id, func.count(), func.count(VaultItem.assigned_by)).group_by(VaultItem.user_id)
    )
    return {user_id: (total, assigned) for user_id, total, assigned in rows}


def _user_out(user: User, settings: AppSettings, counts: tuple[int, int]) -> AdminUserOut:
    return AdminUserOut(
        id=user.id,
        email=user.email,
        role=role_of(user, settings),
        item_count=counts[0],
        assigned_count=counts[1],
        created_at=user.created_at,
    )


def _audit(db: DbSession, current: Current, action: str, user: User, request: Request, **details) -> None:
    audit.record(
        db,
        user_id=organization_id(db),
        actor="admin",
        actor_email=current.user.email,
        action=action,
        target=user.email[:64],
        details={"email": user.email, **details},
        request=request,
    )


@router.get("/users", response_model=list[AdminUserOut])
def list_users(db: DbSession, settings: AppSettings) -> list[AdminUserOut]:
    counts = _counts(db)
    users = db.scalars(
        select(User)
        .where(User.platform_id.is_not(None), User.platform_id != ORGANIZATION_PLATFORM_ID)
        .order_by(func.lower(User.email))
    )
    return [_user_out(u, settings, counts.get(u.id, (0, 0))) for u in users]


@router.get("/users/{user_id}/vault", response_model=AdminVaultOut)
def open_vault(
    user_id: uuid.UUID,
    current: Current,
    db: DbSession,
    settings: AppSettings,
    request: Request,
    purpose: Annotated[Literal["view", "assign"], Query()] = "view",
) -> AdminVaultOut:
    """A user's vault key and items. Recorded in the activity log every time."""
    user = _target(db, user_id)
    items = list(db.scalars(select(VaultItem).where(VaultItem.user_id == user.id).order_by(VaultItem.created_at)))
    _audit(db, current, "vault.opened", user, request, purpose=purpose)
    db.commit()
    assigned = sum(1 for i in items if i.assigned_by is not None)
    return AdminVaultOut(
        user=_user_out(user, settings, (len(items), assigned)),
        vault_key=platform_vault_key(user.id.bytes, settings.secret_key),
        items=[AdminItemOut.model_validate(i) for i in items],
    )


@router.post("/users/{user_id}/items", response_model=AdminItemOut, status_code=status.HTTP_201_CREATED)
def create_item(
    user_id: uuid.UUID, body: AdminItemCreate, current: Current, db: DbSession, settings: AppSettings, request: Request
) -> VaultItem:
    user = _target(db, user_id)
    count = db.scalar(select(func.count()).select_from(VaultItem).where(VaultItem.user_id == user.id))
    if count is not None and count >= settings.max_items_per_user:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Vault item limit reached")
    now = utcnow()
    item = VaultItem(
        id=body.id,
        user_id=user.id,
        data=body.data,
        revision=1,
        created_at=now,
        updated_at=now,
        assigned_by=current.user.email if body.assigned else None,
        assigned_ref=body.assigned_ref if body.assigned else None,
    )
    db.add(item)
    _audit(db, current, "vault.item_created", user, request, item=str(item.id), assigned=body.assigned)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "An item with this id already exists") from None
    return item


@router.put("/users/{user_id}/items/{item_id}", response_model=AdminItemOut)
def update_item(
    user_id: uuid.UUID, item_id: uuid.UUID, body: AdminItemUpdate, current: Current, db: DbSession, request: Request
) -> VaultItem:
    user = _target(db, user_id)
    item = _item(db, user, item_id)
    if item.revision != body.revision:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "This item was changed in the meantime. Reload and try again.")
    item.data = body.data
    item.revision += 1
    item.updated_at = utcnow()
    if body.assigned is True and item.assigned_by is None:
        item.assigned_by = current.user.email
    elif body.assigned is False:
        item.assigned_by = item.assigned_ref = None
    _audit(db, current, "vault.item_updated", user, request, item=str(item.id), assigned=item.assigned_by is not None)
    db.commit()
    return item


@router.delete("/users/{user_id}/items/{item_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_item(user_id: uuid.UUID, item_id: uuid.UUID, current: Current, db: DbSession, request: Request) -> Response:
    user = _target(db, user_id)
    item = _item(db, user, item_id)
    _audit(db, current, "vault.item_deleted", user, request, item=str(item.id), assigned=item.assigned_by is not None)
    db.delete(item)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/assigned", response_model=list[AssignedCopy])
def find_assigned(ref: Annotated[AssignedRef, Query()], db: DbSession) -> list[AssignedCopy]:
    """Who was given the password for `ref` (for example a machine user), so it can be kept current."""
    rows = db.execute(
        select(VaultItem.user_id, User.email, VaultItem.id, VaultItem.revision)
        .join(User, User.id == VaultItem.user_id)
        .where(VaultItem.assigned_ref == ref, VaultItem.assigned_by.is_not(None))
        .order_by(User.email)
    )
    return [AssignedCopy(user_id=u, email=e, item_id=i, revision=r) for u, e, i, r in rows]
