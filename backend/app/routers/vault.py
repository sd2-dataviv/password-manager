import uuid

from fastapi import APIRouter, HTTPException, Response, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from ..deps import AppSettings, Current, DbSession
from ..models import VaultItem, utcnow
from ..schemas import ItemCreate, ItemOut, ItemUpdate

router = APIRouter(prefix="/api/vault", tags=["vault"])


def _get_owned_item(db: DbSession, user_id: uuid.UUID, item_id: uuid.UUID) -> VaultItem:
    item = db.scalar(select(VaultItem).where(VaultItem.id == item_id, VaultItem.user_id == user_id).with_for_update())
    if item is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Item not found")
    if item.assigned_by is not None:
        db.rollback()
        detail = f"This password was given to you by {item.assigned_by}; only an admin can change it."
        raise HTTPException(status.HTTP_403_FORBIDDEN, detail)
    return item


@router.get("/items", response_model=list[ItemOut])
def list_items(current: Current, db: DbSession) -> list[VaultItem]:
    return list(
        db.scalars(select(VaultItem).where(VaultItem.user_id == current.user.id).order_by(VaultItem.created_at))
    )


@router.post("/items", response_model=ItemOut, status_code=status.HTTP_201_CREATED)
def create_item(body: ItemCreate, current: Current, db: DbSession, settings: AppSettings) -> VaultItem:
    count = db.scalar(select(func.count()).select_from(VaultItem).where(VaultItem.user_id == current.user.id))
    if count is not None and count >= settings.max_items_per_user:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Vault item limit reached")

    now = utcnow()
    item = VaultItem(id=body.id, user_id=current.user.id, data=body.data, revision=1, created_at=now, updated_at=now)
    db.add(item)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "An item with this id already exists") from None
    return item


@router.put("/items/{item_id}", response_model=ItemOut)
def update_item(item_id: uuid.UUID, body: ItemUpdate, current: Current, db: DbSession) -> VaultItem:
    item = _get_owned_item(db, current.user.id, item_id)
    if item.revision != body.revision:
        db.rollback()
        raise HTTPException(
            status.HTTP_409_CONFLICT, "This item was changed on another device. Reload your vault and try again."
        )
    item.data = body.data
    item.revision += 1
    item.updated_at = utcnow()
    db.commit()
    return item


@router.delete("/items/{item_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_item(item_id: uuid.UUID, current: Current, db: DbSession) -> Response:
    item = _get_owned_item(db, current.user.id, item_id)
    db.delete(item)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
