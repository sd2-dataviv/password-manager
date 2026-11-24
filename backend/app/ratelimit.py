"""Per-client-IP rate limiting backed by PostgreSQL.

Counters live in the database, so limits hold across multiple uvicorn workers and app replicas.
Behind a reverse proxy, run uvicorn with --proxy-headers so request.client is the real client IP.
"""

from datetime import UTC, datetime

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from .deps import AppSettings, DbSession
from .models import RateLimitBucket, utcnow


def hit(db: Session, key: str, limit: int, window_seconds: int, now: datetime | None = None) -> int | None:
    """Count one request. Returns seconds until the window resets if the limit is exceeded, else None."""
    now = now or utcnow()
    epoch = int(now.timestamp())
    start = epoch - epoch % window_seconds
    stmt = (
        insert(RateLimitBucket)
        .values(key=key, window_start=datetime.fromtimestamp(start, tz=UTC), count=1)
        .on_conflict_do_update(
            index_elements=[RateLimitBucket.key, RateLimitBucket.window_start],
            set_={"count": RateLimitBucket.count + 1},
        )
        .returning(RateLimitBucket.count)
    )
    count = db.execute(stmt).scalar_one()
    db.commit()
    if count > limit:
        return max(1, start + window_seconds - epoch)
    return None


def rate_limit(scope: str, limit_setting: str, window_seconds: int):
    """Route dependency limiting requests per client IP. `limit_setting` names a Settings attribute."""

    def dependency(request: Request, db: DbSession, settings: AppSettings) -> None:
        if not settings.rate_limit_enabled:
            return
        client_ip = request.client.host if request.client else "unknown"
        retry_after = hit(db, f"{scope}:{client_ip}", getattr(settings, limit_setting), window_seconds)
        if retry_after is not None:
            raise HTTPException(
                status.HTTP_429_TOO_MANY_REQUESTS,
                "Too many requests. Please wait a moment and try again.",
                headers={"Retry-After": str(retry_after)},
            )

    return Depends(dependency)
