"""Retention purge: drop runs and findings that aged out of ``retention_days``."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session as DbSession

from audidash_server import audit, clock
from audidash_server.models import AlertDelivery, FindingEvent, FindingRecord, Run

PURGE_ACTION = "retention.purge"


@dataclass(frozen=True)
class PurgeResult:
    cutoff: datetime
    runs: int
    findings: int
    events: int
    alert_deliveries: int = 0


def purge(db: DbSession, retention_days: int, *, dry_run: bool = False) -> PurgeResult:
    """Delete runs received, and findings last seen, before ``now - retention_days``.

    Sent and failed alert deliveries created before the cutoff go too (pending ones stay).

    Runs age by the server's ``received_at``, never the client-reported ``finished_at``: a
    device with a skewed clock must not get its uploads purged early (or kept forever).

    Does not commit. Events of purged findings are removed explicitly (not only via the FK
    cascade, which SQLite does not enforce by default); references to purged runs are nulled.
    """
    cutoff = clock.now() - timedelta(days=retention_days)
    old_findings = select(FindingRecord.id).where(FindingRecord.last_seen < cutoff)
    old_runs = select(Run.id).where(Run.received_at < cutoff)
    events = (
        db.scalar(
            select(func.count())
            .select_from(FindingEvent)
            .where(FindingEvent.finding_id.in_(old_findings))
        )
        or 0
    )
    findings = (
        db.scalar(
            select(func.count()).select_from(FindingRecord).where(FindingRecord.last_seen < cutoff)
        )
        or 0
    )
    runs = db.scalar(select(func.count()).select_from(Run).where(Run.received_at < cutoff)) or 0
    old_alerts = (
        AlertDelivery.status.in_(("sent", "failed")),
        AlertDelivery.created_at < cutoff,
    )
    alerts = db.scalar(select(func.count()).select_from(AlertDelivery).where(*old_alerts)) or 0
    if not dry_run:
        db.execute(delete(AlertDelivery).where(*old_alerts))
        db.execute(
            update(AlertDelivery).where(AlertDelivery.run_id.in_(old_runs)).values(run_id=None)
        )
        db.execute(delete(FindingEvent).where(FindingEvent.finding_id.in_(old_findings)))
        db.execute(delete(FindingRecord).where(FindingRecord.last_seen < cutoff))
        db.execute(
            update(FindingRecord)
            .where(FindingRecord.last_run_id.in_(old_runs))
            .values(last_run_id=None)
        )
        db.execute(
            update(FindingEvent).where(FindingEvent.run_id.in_(old_runs)).values(run_id=None)
        )
        db.execute(delete(Run).where(Run.received_at < cutoff))
    return PurgeResult(
        cutoff=cutoff, runs=runs, findings=findings, events=events, alert_deliveries=alerts
    )


def purge_and_record(db: DbSession, retention_days: int, *, automatic: bool) -> PurgeResult:
    """Purge and audit it in the same transaction (caller commits)."""
    result = purge(db, retention_days)
    audit.record(
        db,
        action=PURGE_ACTION,
        actor_user_id=None,
        actor_device_id=None,
        target="retention",
        details={
            "cutoff": result.cutoff.isoformat(),
            "retention_days": retention_days,
            "runs": result.runs,
            "findings": result.findings,
            "events": result.events,
            "alert_deliveries": result.alert_deliveries,
            "automatic": automatic,
        },
    )
    return result
