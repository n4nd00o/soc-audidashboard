"""Check the audit log against secrets and facts kept outside the database.

The SHA-256 chain (audit.py) shows a changed row only while the rest is left alone: whoever can
write to the whole database can rebuild every hash, or cut the newest entries. Two things they
cannot reach close that:

* a seal on each entry, an HMAC with a key derived from ``AUDIDASH_SECRET_KEY``;
* an anchor file in the data folder with an entry that must still be there. It is created
  when the server starts and moves forward once a day, only over a log that passes the check.
  Entries newer than the anchor can still be cut unnoticed until it moves.
"""

from __future__ import annotations

import json
import logging
import os
import re
import secrets
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from audidash_server import audit
from audidash_server.models import AuditEntry
from audidash_server.settings import Settings

logger = logging.getLogger(__name__)

ANCHOR_FILE = "audit-anchor.json"
MAX_ANCHOR_BYTES = 1024


class AnchorError(ValueError):
    """The anchor file exists but does not say anything we can trust."""


@dataclass(frozen=True)
class Anchor:
    legacy_hash: str  # the last entry without a seal (older versions); genesis when none
    seq: int  # this entry must exist...
    row_hash: str  # ...with this hash; seq 0 and the genesis hash mean an empty log


@dataclass(frozen=True)
class Verdict:
    total: int
    unprotected: int = 0
    bad_seq: int | None = None
    cut: bool = False  # the anchored entry is gone: the end of the log was removed
    anchor_problem: bool = False
    anchored: bool = True  # False: nothing outside the database vouches for old or cut entries

    @property
    def ok(self) -> bool:
        return self.bad_seq is None and not self.cut and not self.anchor_problem


def _is_hash(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _load(data_dir: Path) -> Anchor | None:
    path = data_dir / ANCHOR_FILE
    try:
        with path.open("rb") as handle:
            data = json.loads(handle.read(MAX_ANCHOR_BYTES))
        anchor = Anchor(**data)
    except FileNotFoundError:
        return None
    except (OSError, ValueError, TypeError) as exc:
        raise AnchorError(type(exc).__name__) from None
    hashes = (anchor.legacy_hash, anchor.row_hash)
    if type(anchor.seq) is not int or anchor.seq < 0 or not all(_is_hash(h) for h in hashes):
        raise AnchorError("unexpected values")
    return anchor


def anchor_age(data_dir: Path) -> float | None:
    """Seconds since the anchor last moved, None when there is no anchor yet."""
    try:
        return time.time() - (data_dir / ANCHOR_FILE).stat().st_mtime
    except FileNotFoundError:
        return None


def _save(data_dir: Path, anchor: Anchor) -> None:
    data_dir.mkdir(parents=True, exist_ok=True)
    temp = data_dir / f".{ANCHOR_FILE}.{secrets.token_hex(8)}.tmp"
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        json.dump(asdict(anchor), handle)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temp, data_dir / ANCHOR_FILE)


def _last(db: DbSession) -> tuple[int, str]:
    row = db.execute(
        select(AuditEntry.seq, AuditEntry.row_hash).order_by(AuditEntry.seq.desc()).limit(1)
    ).first()
    return (int(row.seq), row.row_hash) if row is not None else (0, audit.GENESIS_HASH)


def _legacy_hash(db: DbSession) -> str:
    """The last entry without a seal, according to the database itself (first start only)."""
    query = select(AuditEntry.row_hash).where(AuditEntry.seal.is_(None))
    return db.scalar(query.order_by(AuditEntry.seq.desc()).limit(1)) or audit.GENESIS_HASH


def _is_cut(db: DbSession, anchor: Anchor) -> bool:
    if anchor.seq == 0:
        return False
    found = db.scalar(select(AuditEntry.row_hash).where(AuditEntry.seq == anchor.seq))
    return found != anchor.row_hash


def _check(db: DbSession, settings: Settings, anchor: Anchor | None) -> Verdict:
    legacy_hash = anchor.legacy_hash if anchor is not None else _legacy_hash(db)
    key = audit.seal_key(settings.secret_key.get_secret_value())
    counted = select(func.count()).select_from(AuditEntry)
    return Verdict(
        total=db.scalar(counted) or 0,
        unprotected=db.scalar(counted.where(AuditEntry.seal.is_(None))) or 0,
        bad_seq=audit.verify_chain(db, key=key, legacy_hash=legacy_hash),
        cut=anchor is not None and _is_cut(db, anchor),
        anchored=anchor is not None,
    )


def check(db: DbSession, settings: Settings) -> Verdict:
    """The whole log against its hashes, its seals and the anchor."""
    try:
        anchor = _load(settings.data_dir)
    except AnchorError:
        return Verdict(total=0, anchor_problem=True)
    return _check(db, settings, anchor)


def advance(db: DbSession, settings: Settings) -> bool:
    """Create the anchor, or move it to the newest entry if the log passes the check."""
    try:
        anchor = _load(settings.data_dir)
    except AnchorError as exc:
        logger.error("the audit anchor file is damaged (%s): kept as it is", exc)
        return False
    seq, row_hash = _last(db)  # before the check: entries written meanwhile wait for the next move
    legacy_hash = anchor.legacy_hash if anchor is not None else _legacy_hash(db)
    if not _check(db, settings, anchor).ok:
        logger.error("the audit log does not pass its integrity check: the anchor stays put")
        return False
    _save(settings.data_dir, Anchor(legacy_hash, seq, row_hash))
    return True


def accept_restore(db: DbSession, settings: Settings) -> bool:
    """After restoring a backup: anchor what is there, if its hashes and seals are right."""
    try:
        anchor = _load(settings.data_dir)
    except AnchorError:
        anchor = None
    legacy_hash = anchor.legacy_hash if anchor is not None else _legacy_hash(db)
    verdict = _check(db, settings, Anchor(legacy_hash, 0, audit.GENESIS_HASH))
    if not verdict.ok:
        return False
    audit.record(
        db,
        action="audit.restore_accepted",
        actor_user_id=None,
        actor_device_id=None,
        target="audit",
        details={"entries": verdict.total},
    )
    db.commit()
    _save(settings.data_dir, Anchor(legacy_hash, *_last(db)))
    return True
