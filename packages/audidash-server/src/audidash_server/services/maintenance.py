"""Daily housekeeping inside the server: audit anchor, retention purge, expired sign-in data.

Runs in a background thread. Every process wakes up once an hour; an advisory lock and the last
audited purge make sure only one of them cleans, and only once a day.
"""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy import delete, select, text
from sqlalchemy.orm import Session as DbSession
from sqlalchemy.orm import sessionmaker

from audidash_server import audit_guard, clock
from audidash_server.models import ApiToken, AuditEntry, LoginCode, Session
from audidash_server.services import retention
from audidash_server.settings import Settings

INTERVAL = timedelta(days=1)
POLL_SECONDS = 3600.0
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


def _drop_expired_sign_ins(db: DbSession, settings: Settings) -> None:
    """Sessions (with their IP and browser), API tokens and CLI codes nobody can use any more."""
    now = clock.now()
    oldest = now - timedelta(hours=settings.session_absolute_hours)
    db.execute(delete(Session).where(Session.created_at < oldest))
    db.execute(delete(ApiToken).where(ApiToken.expires_at <= now))
    db.execute(delete(LoginCode).where(LoginCode.expires_at <= now))


def _advance_anchor(db: DbSession, settings: Settings) -> None:
    """Once a day by the file's own age; a log that fails the check is reported every hour."""
    age = audit_guard.anchor_age(settings.data_dir)
    if age is None or age >= INTERVAL.total_seconds():
        audit_guard.advance(db, settings)


def run_once(maker: sessionmaker[DbSession], settings: Settings) -> int:
    """Clean if it is time to (1) or do nothing (0)."""
    with maker() as db:
        _advance_anchor(db, settings)
        if not settings.retention_auto:
            return 0
        if not _alone(db) or not _due(db):
            return 0
        _drop_expired_sign_ins(db, settings)
        retention.purge_and_record(db, settings.retention_days, automatic=True)
        db.commit()
    return 1
