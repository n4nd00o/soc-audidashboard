"""Tell the alert channels when the dashboard itself looks attacked.

Once a minute this reads the audit log, away from the sign-in, so nothing here changes how long a
request takes. Messages go to third parties: they carry a count, never a name or an address. Each
kind is told once per quiet time, on the record of the audit log (which also has it when there is
no channel), so an attack cannot be turned into a flood of messages.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, or_, select, text
from sqlalchemy.orm import Session as DbSession
from sqlalchemy.orm import sessionmaker

from audidash_server import audit, clock
from audidash_server.models import AlertChannel, AlertDelivery, AuditEntry, User
from audidash_server.settings import Settings

ACTION = "security.alert"
POLL_SECONDS = 60.0
WINDOW = timedelta(minutes=15)
QUIET = timedelta(hours=1)
AUDIT_QUIET = timedelta(days=1)  # stays broken until someone looks into it
FAILED_CHECKS = 15  # wrong passwords or codes; one address is cut at 20 per window
REFUSALS = 5  # different routes refused to people signed in; repeated ones count once
_LOCK_KEY = 0x41554457  # "AUDW"
_NOWHERE = str(uuid.UUID(int=0))


def build_payload(title: str) -> dict[str, Any]:
    """Same shape as an alert about findings, so every channel can show it."""
    return {
        "event": ACTION,
        "asset": "painel",
        "asset_id": _NOWHERE,
        "plugin": "audidash",
        "run_id": _NOWHERE,
        "total": 1,
        "counts": {"critical": 1},
        "findings": [{"title": title, "severity": "critical"}],
    }


def _told(db: DbSession, kind: str, since: datetime) -> bool:
    query = select(AuditEntry.seq).where(
        AuditEntry.action == ACTION, AuditEntry.at > since, AuditEntry.target == kind
    )
    return db.scalars(query.limit(1)).first() is not None


def report(db: DbSession, kind: str, title: str, count: int, quiet: timedelta = QUIET) -> int:
    """Queue `title` for every enabled channel, unless told lately (0). Does not commit."""
    now = clock.now()
    if _told(db, kind, now - quiet):
        return 0
    channels = db.scalars(select(AlertChannel.id).where(AlertChannel.enabled.is_(True))).all()
    for channel_id in channels:
        db.add(AlertDelivery(channel_id=channel_id, payload=build_payload(title), status="pending",
                             attempts=0, next_attempt_at=now, created_at=now))  # fmt: skip
    audit.record(
        db,
        action=ACTION,
        actor_user_id=None,
        actor_device_id=None,
        target=kind,
        details={"count": count, "channels": len(channels)},
    )
    return 1


def report_broken_audit_log(db: DbSession) -> int:
    title = "O registro de auditoria não passou na conferência: pode ter sido alterado"
    return report(db, "audit-log", title, 1, AUDIT_QUIET)


def _count(db: DbSession, *conditions: Any) -> int:
    recent = AuditEntry.at > clock.now() - WINDOW
    return db.scalar(select(func.count()).select_from(AuditEntry).where(recent, *conditions)) or 0


def _failed_checks(db: DbSession) -> int:
    failures = AuditEntry.action.endswith("_failure", autoescape=True)
    count = _count(db, or_(AuditEntry.action == "login.failure", failures))
    if count < FAILED_CHECKS:
        return 0
    return report(db, "sign-in", f"{count} tentativas de entrada com falha em 15 minutos", count)


def _refusals(db: DbSession) -> int:
    count = _count(db, AuditEntry.action == "access.denied")
    if count < REFUSALS:
        return 0
    return report(db, "access", f"{count} acessos negados a contas do painel em 15 minutos", count)


def _locked_accounts(db: DbSession) -> int:
    query = select(func.count()).select_from(User).where(User.locked_until > clock.now())
    count = db.scalar(query) or 0
    if count == 0:
        return 0
    noun = "conta bloqueada" if count == 1 else "contas bloqueadas"
    return report(db, "locked", f"{count} {noun} por errar a senha ou o código várias vezes", count)


def _alone(db: DbSession) -> bool:
    """Whether this process may look now. SQLite (development) has a single process."""
    if db.get_bind().dialect.name != "postgresql":
        return True
    return bool(db.scalar(text("SELECT pg_try_advisory_xact_lock(:k)"), {"k": _LOCK_KEY}))


def run_once(maker: sessionmaker[DbSession], _settings: Settings) -> int:
    """How many kinds of attack were told in this look."""
    with maker() as db:
        if not _alone(db):
            return 0
        told = _failed_checks(db) + _refusals(db) + _locked_accounts(db)
        db.commit()
    return told
