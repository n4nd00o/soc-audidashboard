"""The audit log as JSON Lines, one entry per line, hashes included (backup, SIEM, evidence)."""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from audidash_server.models import AuditEntry


def _row(entry: AuditEntry) -> dict[str, Any]:
    return {
        "seq": int(entry.seq),
        "at": entry.at.astimezone(UTC).isoformat(timespec="microseconds"),
        "actor_user_id": str(entry.actor_user_id) if entry.actor_user_id else None,
        "actor_device_id": str(entry.actor_device_id) if entry.actor_device_id else None,
        "action": entry.action,
        "target": entry.target,
        "details": entry.details,
        "prev_hash": entry.prev_hash,
        "row_hash": entry.row_hash,
        "seal": entry.seal,
    }


def lines(db: DbSession, after_seq: int = 0) -> Iterator[str]:
    """Entries after `after_seq` in chain order. ASCII only: no character can break a line."""
    query = select(AuditEntry).where(AuditEntry.seq > after_seq).order_by(AuditEntry.seq)
    for entry in db.scalars(query.execution_options(yield_per=1000)):
        yield json.dumps(_row(entry), sort_keys=True, separators=(",", ":"))
