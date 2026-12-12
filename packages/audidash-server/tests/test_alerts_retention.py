"""Retention also purges old finished alert deliveries; pending ones are kept."""

from datetime import UTC, datetime, timedelta
from typing import Any

from audidash_server import clock
from audidash_server.models import AlertChannel, AlertChannelKind, AlertDelivery
from audidash_server.services import retention
from sqlalchemy import select

NOW = datetime(2026, 12, 12, 12, 0, tzinfo=UTC)


def _delivery(channel: AlertChannel, status: str, age_days: int) -> AlertDelivery:
    when = NOW - timedelta(days=age_days)
    return AlertDelivery(
        channel_id=channel.id,
        payload={"asset": "srv1"},
        status=status,
        attempts=1,
        next_attempt_at=when,
        created_at=when,
    )


def test_old_sent_and_failed_deliveries_are_purged(db_session: Any, monkeypatch: Any) -> None:
    monkeypatch.setattr(clock, "now", lambda: NOW)
    channel = AlertChannel(name="ops", kind=AlertChannelKind.slack, target_enc="x", enabled=True)
    db_session.add(channel)
    db_session.flush()
    rows = {
        "old-sent": _delivery(channel, "sent", 400),
        "old-failed": _delivery(channel, "failed", 400),
        "old-pending": _delivery(channel, "pending", 400),
        "new-sent": _delivery(channel, "sent", 10),
    }
    db_session.add_all(rows.values())
    db_session.commit()

    preview = retention.purge(db_session, 365, dry_run=True)
    assert preview.alert_deliveries == 2
    assert len(db_session.scalars(select(AlertDelivery)).all()) == 4

    result = retention.purge(db_session, 365)
    db_session.commit()
    assert result.alert_deliveries == 2
    kept = {row.id for row in db_session.scalars(select(AlertDelivery))}
    assert kept == {rows["old-pending"].id, rows["new-sent"].id}
