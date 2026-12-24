"""Daily housekeeping inside the server: audit anchor, retention purge, expired sign-in data.

Runs in a background thread. Every process wakes up once an hour; an advisory lock and the last
audited purge make sure only one of them cleans, and only once a day.
"""

from __future__ import annotations

import logging
import time
from datetime import timedelta

from sqlalchemy import delete, select, text
from sqlalchemy.orm import Session as DbSession
from sqlalchemy.orm import sessionmaker

from audidash_server import audit_guard, clock
from audidash_server.models import ApiToken, AuditEntry, LoginCode, Session
from audidash_server.services import retention, watch
from audidash_server.settings import Settings

logger = logging.getLogger(__name__)

INTERVAL = timedelta(days=1)
POLL_SECONDS = 3600.0
SETTLE_SECONDS = 3000.0  # under one poll: the second cycle may clean
LONG_GAP = timedelta(days=7)
_STARTED = time.monotonic()
_LOCK_KEY = 0x41554450  # "AUDP"; the audit chain uses its own key


def _alone(db: DbSession) -> bool:
    """Whether this process may clean now. SQLite (development) has a single process."""
    if db.get_bind().dialect.name != "postgresql":
        return True
    return bool(db.scalar(text("SELECT pg_try_advisory_xact_lock(:k)"), {"k": _LOCK_KEY}))


def _due(db: DbSession) -> bool:
    query = select(AuditEntry.seq).where(
        AuditEntry.action == retention.PURGE_ACTION, AuditEntry.at > clock.now() - INTERVAL
    )
    return db.scalars(query.limit(1)).first() is None


def drop_expired_sign_ins(db: DbSession, settings: Settings) -> None:
    """Sessions (with their IP and browser), API tokens and CLI codes nobody can use any more."""
    now = clock.now()
    oldest = now - timedelta(hours=settings.session_absolute_hours)
    db.execute(delete(Session).where(Session.created_at < oldest))
    db.execute(delete(ApiToken).where(ApiToken.expires_at <= now))
    db.execute(delete(LoginCode).where(LoginCode.expires_at <= now))


def _advance_anchor(db: DbSession, settings: Settings) -> None:
    """Once a day by the file's own age; a log that fails the check is reported every hour."""
    age = audit_guard.anchor_age(settings.data_dir)
    if age is not None and age < INTERVAL.total_seconds():
        return
    if not audit_guard.advance(db, settings):
        watch.report_broken_audit_log(db)
        db.commit()


def uptime() -> float:
    return time.monotonic() - _STARTED


def _settled(db: DbSession) -> bool:
    """Deleting cannot be undone, so the first cleaning and the one after a long gap wait an hour.

    A gap of a week may be a machine that woke up with a wrong clock; the first start after an
    upgrade gives time to turn the cleaning off.
    """
    if uptime() >= SETTLE_SECONDS:
        return True
    query = select(AuditEntry.seq).where(
        AuditEntry.action == retention.PURGE_ACTION, AuditEntry.at > clock.now() - LONG_GAP
    )
    if db.scalars(query.limit(1)).first() is not None:
        return True
    logger.warning("first cleaning in a while: old data will be deleted in about an hour")
    return False


def run_once(maker: sessionmaker[DbSession], settings: Settings) -> int:
    """Clean if it is time to (1) or do nothing (0)."""
    try:
        with maker() as db:
            _advance_anchor(db, settings)
    except Exception:  # noqa: BLE001 - a problem with the anchor must not stop the cleaning
        logger.exception("the audit anchor could not be moved")
    if not settings.retention_auto:
        with maker() as db:
            drop_expired_sign_ins(db, settings)  # not history: nobody can use them any more
            db.commit()
        return 0
    with maker() as db:
        if not _alone(db) or not _due(db) or not _settled(db):
            return 0
        drop_expired_sign_ins(db, settings)
        retention.purge_and_record(db, settings.retention_days, automatic=True)
        db.commit()
    return 1
