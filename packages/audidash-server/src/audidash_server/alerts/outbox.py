"""Queue alerts in the ingest transaction: nothing is queued unless the run is stored."""

from __future__ import annotations

import uuid
from collections import Counter
from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Any

from audidash_core.findings import Severity
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from audidash_server.models import AlertChannel, AlertDelivery, AlertSettings, FindingRecord

DEFAULT_MIN_SEVERITY = Severity.critical
MAX_LISTED = 10
MAX_PER_CHANNEL_HOUR = 20  # flood control: a device uploading many runs cannot spam
_ORDER = [Severity.info, Severity.low, Severity.medium, Severity.high, Severity.critical]


def min_severity(db: DbSession) -> Severity:
    """The configured alert limit (critical when never set)."""
    settings = db.get(AlertSettings, 1)
    return settings.min_severity if settings is not None else DEFAULT_MIN_SEVERITY


def at_or_above(severity: Severity, limit: Severity) -> bool:
    return _ORDER.index(severity) >= _ORDER.index(limit)


def _recent(db: DbSession, channel_id: uuid.UUID, at: datetime) -> int:
    since = at - timedelta(hours=1)
    query = (
        select(func.count())
        .select_from(AlertDelivery)
        .where(AlertDelivery.channel_id == channel_id, AlertDelivery.created_at >= since)
    )
    return db.scalar(query) or 0


def build_payload(
    *, asset_name: str, asset_id: uuid.UUID, plugin_id: str, run_id: uuid.UUID,
    findings: Sequence[FindingRecord],
) -> dict[str, Any]:  # fmt: skip
    """The message data: titles and severities only, never evidence or recommendations."""
    ordered = sorted(findings, key=lambda f: (-_ORDER.index(f.severity), f.title))
    return {
        "asset": asset_name,
        "asset_id": str(asset_id),
        "plugin": plugin_id,
        "run_id": str(run_id),
        "total": len(ordered),
        "counts": dict(Counter(str(f.severity) for f in ordered)),
        "findings": [{"title": f.title, "severity": str(f.severity)} for f in ordered[:MAX_LISTED]],
    }


def enqueue(
    db: DbSession,
    *,
    asset_name: str,
    asset_id: uuid.UUID,
    plugin_id: str,
    run_id: uuid.UUID,
    opened: Sequence[FindingRecord],
    at: datetime,
) -> int:
    """Queue one delivery per enabled channel for the ``opened`` findings at or above the limit.

    Does not commit (the caller's ingest transaction does). Returns how many were queued.
    """
    limit = min_severity(db)
    alerting = [f for f in opened if at_or_above(f.severity, limit)]
    if not alerting:
        return 0
    channels = [
        channel_id
        for channel_id in db.scalars(select(AlertChannel.id).where(AlertChannel.enabled.is_(True)))
        if _recent(db, channel_id, at) < MAX_PER_CHANNEL_HOUR
    ]
    payload = build_payload(
        asset_name=asset_name,
        asset_id=asset_id,
        plugin_id=plugin_id,
        run_id=run_id,
        findings=alerting,
    )
    for channel_id in channels:
        db.add(
            AlertDelivery(
                channel_id=channel_id,
                run_id=run_id,
                payload=payload,
                status="pending",
                attempts=0,
                next_attempt_at=at,
                created_at=at,
            )
        )
    return len(channels)


TEST_ASSET_ID = uuid.UUID(int=0)


def sample_payload() -> dict[str, Any]:
    """The payload of the dashboard's "Enviar alerta de teste" button."""
    return {
        "asset": "teste",
        "asset_id": str(TEST_ASSET_ID),
        "plugin": "audidash",
        "run_id": str(TEST_ASSET_ID),
        "total": 1,
        "counts": {"info": 1},
        "findings": [{"title": "Alerta de teste do AudiDashboard", "severity": "info"}],
    }
