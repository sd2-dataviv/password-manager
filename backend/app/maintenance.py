"""Periodic housekeeping: purge expired sessions, enrollment tokens and stale rate-limit counters.

Runs in every worker; the deletes are idempotent, so concurrent runs are harmless.
"""

import asyncio
import logging
from datetime import timedelta

from sqlalchemy import delete, or_

from .config import Settings
from .db import SessionLocal
from .models import AuthSession, EnrollmentToken, RateLimitBucket, utcnow

log = logging.getLogger("password_manager.maintenance")


def purge_expired(settings: Settings) -> tuple[int, int]:
    now = utcnow()
    idle_cutoff = now - timedelta(minutes=settings.session_idle_minutes)
    with SessionLocal() as db:
        sessions = db.execute(
            delete(AuthSession).where(or_(AuthSession.expires_at <= now, AuthSession.last_seen_at < idle_cutoff))
        ).rowcount
        buckets = db.execute(
            delete(RateLimitBucket).where(RateLimitBucket.window_start < now - timedelta(days=1))
        ).rowcount
        # Used tokens stay a day as a record of which token enrolled which machine.
        db.execute(delete(EnrollmentToken).where(EnrollmentToken.expires_at < now - timedelta(days=1)))
        db.commit()
    return sessions, buckets


async def maintenance_loop(settings: Settings) -> None:
    while True:
        try:
            sessions, buckets = await asyncio.to_thread(purge_expired, settings)
            if sessions or buckets:
                log.info("Purged %d expired sessions and %d rate-limit buckets", sessions, buckets)
        except Exception:
            log.exception("Maintenance run failed")
        await asyncio.sleep(settings.maintenance_interval_seconds)
