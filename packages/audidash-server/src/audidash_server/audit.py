"""Tamper-evident audit log: every entry commits to the previous one with SHA-256.

`record()` only adds the entry to the caller's transaction (it never commits), so the audited
action and its audit row become durable atomically. Chain order is the `seq` order.

The chain alone detects modified, deleted (except trailing) and reordered rows. The seal and the
anchor of audit_guard.py cover a rewrite of the whole table and a cut at the end.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from datetime import UTC, datetime
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sqlalchemy import select, text
from sqlalchemy.orm import Session as DbSession

from audidash_server import clock
from audidash_server.models import AuditEntry

GENESIS_HASH = "0" * 64
# Arbitrary application-wide key for the PostgreSQL advisory lock that serializes writers.
_CHAIN_LOCK_KEY = 0x41554449  # "AUDI"
SEAL_KEY_OPTION = "audidash_audit_key"  # engine option set by db.open_engine
_FORBIDDEN_KEY_PARTS = ("password", "secret", "token", "totp", "code", "evidence")


def _check_details(value: Any) -> None:
    """Reject keys that look like secrets, at any nesting depth."""
    if isinstance(value, dict):
        for key, inner in value.items():
            lowered = str(key).lower()
            if any(part in lowered for part in _FORBIDDEN_KEY_PARTS):
                raise ValueError(f"audit details key {key!r} may carry a secret")
            _check_details(inner)
    elif isinstance(value, list | tuple):
        for inner in value:
            _check_details(inner)


def _canonical(
    *,
    at: datetime,
    actor_user_id: uuid.UUID | None,
    actor_device_id: uuid.UUID | None,
    action: str,
    target: str | None,
    details: dict[str, Any],
) -> str:
    payload = {
        "at": at.astimezone(UTC).isoformat(timespec="microseconds"),
        "actor_user_id": str(actor_user_id) if actor_user_id is not None else None,
        "actor_device_id": str(actor_device_id) if actor_device_id is not None else None,
        "action": action,
        "target": target,
        "details": details,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _row_hash(prev_hash: str, canonical: str) -> str:
    return hashlib.sha256((prev_hash + canonical).encode()).hexdigest()


def seal_key(secret_key: str) -> bytes:
    """HKDF-SHA256(secret_key): the audit key, independent from every other use of it."""
    kdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"audidash-audit-seal")
    return kdf.derive(secret_key.encode("utf-8"))


def seal(key: bytes, row_hash: str) -> str:
    return hmac.new(key, row_hash.encode("ascii"), hashlib.sha256).hexdigest()


def _seal_for(db: DbSession, row_hash: str) -> str | None:
    key = db.get_bind().get_execution_options().get(SEAL_KEY_OPTION)
    return seal(key, row_hash) if isinstance(key, bytes) else None


def _entry_hash(entry: AuditEntry) -> str:
    return _row_hash(
        entry.prev_hash,
        _canonical(
            at=entry.at,
            actor_user_id=entry.actor_user_id,
            actor_device_id=entry.actor_device_id,
            action=entry.action,
            target=entry.target,
            details=entry.details,
        ),
    )


def _lock_chain(db: DbSession) -> None:
    # PostgreSQL: a transaction-scoped advisory lock makes read-last/insert serial across
    # writers. SQLite (dev only) has a single writer; concurrent writers fail with
    # SQLITE_BUSY instead of forking the chain.
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _CHAIN_LOCK_KEY})


def record(
    db: DbSession,
    *,
    action: str,
    actor_user_id: uuid.UUID | None,
    actor_device_id: uuid.UUID | None,
    target: str,
    details: dict[str, Any],
) -> AuditEntry:
    """Append an entry to the chain inside the caller's transaction (no commit)."""
    _check_details(details)
    at = clock.now()
    if at.tzinfo is None:
        at = at.replace(tzinfo=UTC)
    _lock_chain(db)
    db.flush()  # make this transaction's own earlier entries visible to the read below
    last = db.scalars(select(AuditEntry).order_by(AuditEntry.seq.desc()).limit(1)).first()
    prev_hash = last.row_hash if last is not None else GENESIS_HASH
    canonical = _canonical(
        at=at,
        actor_user_id=actor_user_id,
        actor_device_id=actor_device_id,
        action=action,
        target=target,
        details=details,
    )
    row_hash = _row_hash(prev_hash, canonical)
    entry = AuditEntry(
        at=at,
        actor_user_id=actor_user_id,
        actor_device_id=actor_device_id,
        action=action,
        target=target,
        details=details,
        prev_hash=prev_hash,
        row_hash=row_hash,
        seal=_seal_for(db, row_hash),
    )
    db.add(entry)
    db.flush()
    return entry


def _seal_ok(entry: AuditEntry, key: bytes) -> bool:
    # Bytes: compare_digest refuses text outside ASCII, and this comes from the database.
    expected = seal(key, entry.row_hash).encode()
    return entry.seal is not None and hmac.compare_digest(entry.seal.encode(), expected)


def verify_chain(
    db: DbSession, *, key: bytes | None = None, legacy_hash: str = GENESIS_HASH
) -> int | None:
    """The first `seq` whose link, content or (with `key`) seal is wrong, None when intact.

    `legacy_hash` is the hash of the last entry written before seals existed. Entries may lack a
    seal only up to exactly that one: its number would prove nothing, since whoever writes to the
    database chooses it, but its hash commits to everything before it.
    """
    expected_prev = GENESIS_HASH
    legacy = key is not None and legacy_hash != GENESIS_HASH
    seq = 0
    rows = db.scalars(select(AuditEntry).order_by(AuditEntry.seq).execution_options(yield_per=1000))
    for entry in rows:
        seq = int(entry.seq)
        if seq <= 0 or entry.prev_hash != expected_prev or entry.row_hash != _entry_hash(entry):
            return seq
        if key is not None and (entry.seal is not None if legacy else not _seal_ok(entry, key)):
            return seq
        expected_prev = entry.row_hash
        legacy = legacy and entry.row_hash != legacy_hash
    return seq if legacy else None  # the old entries we know about are not there
