"""Move everything the server key protects to a new key, in one transaction.

Protected data: TOTP secrets, alert channel targets and audit seals. Each item is tried with the
new key first, so running this again, or over data written with both keys, is safe. The passwords
(Argon2id), sessions and API tokens do not depend on this key; sign-in forms open at that moment do.
"""

from __future__ import annotations

import hmac
from collections.abc import Callable
from dataclasses import dataclass

from sqlalchemy import select, update
from sqlalchemy.orm import Session as DbSession

from audidash_server import audit
from audidash_server.alerts.secrets import TargetUnreadable, decrypt_target, encrypt_target
from audidash_server.auth.totp import decrypt_totp_secret, encrypt_totp_secret
from audidash_server.models import AlertChannel, AuditEntry, User
from audidash_server.settings import Settings

BATCH = 1000


class WrongKeyError(ValueError):
    """Neither the current key nor the previous ones open anything stored here."""


@dataclass(frozen=True)
class Rotation:
    authenticators: int = 0
    channels: int = 0
    entries: int = 0
    unreadable: int = 0  # authenticators and channels no known key opens, left as they were
    kept: int = 0  # already under the current key

    @property
    def changed(self) -> bool:
        return bool(self.authenticators or self.channels or self.entries)


def _opens(decrypt: Callable[[str, str], str], token: str, key: str) -> str | None:
    try:
        return decrypt(token, key)
    except (ValueError, TargetUnreadable):
        return None


def _moved(
    token: str,
    keys: list[str],
    decrypt: Callable[[str, str], str],
    encrypt: Callable[[str, str], str],
) -> str | None:
    """`token` under the current key (keys[0]): the same text if it already is, None if lost."""
    if _opens(decrypt, token, keys[0]) is not None:
        return token
    for key in keys[1:]:
        value = _opens(decrypt, token, key)
        if value is not None:
            return encrypt(value, keys[0])
    return None


def _authenticators(db: DbSession, keys: list[str]) -> tuple[int, int, int]:
    moved = lost = kept = 0
    query = select(User).where(User.totp_secret_enc.is_not(None)).with_for_update()
    for user in db.scalars(query):
        token = user.totp_secret_enc or ""
        fresh = _moved(token, keys, decrypt_totp_secret, encrypt_totp_secret)
        lost, kept = lost + (fresh is None), kept + (fresh == token)
        if fresh is not None and fresh != token:
            user.totp_secret_enc = fresh
            moved += 1
    return moved, lost, kept


def _channels(db: DbSession, keys: list[str]) -> tuple[int, int, int]:
    moved = lost = kept = 0
    for channel in db.scalars(select(AlertChannel).with_for_update()):
        fresh = _moved(channel.target_enc, keys, decrypt_target, encrypt_target)
        lost, kept = lost + (fresh is None), kept + (fresh == channel.target_enc)
        if fresh is not None and fresh != channel.target_enc:
            channel.target_enc = fresh
            moved += 1
    return moved, lost, kept


def _matches(seal: str | None, key: bytes, row_hash: str) -> bool:
    return seal is not None and hmac.compare_digest(
        seal.encode(), audit.seal(key, row_hash).encode()
    )


def _seals(db: DbSession, keys: list[bytes]) -> tuple[int, int, int]:
    """Seal again what an older key sealed. A wrong seal stays wrong: it is evidence."""
    moved = lost = kept = 0
    after = None
    while True:
        query = select(AuditEntry.seq, AuditEntry.row_hash, AuditEntry.seal)
        query = query.where(AuditEntry.seal.is_not(None)).order_by(AuditEntry.seq).limit(BATCH)
        rows = db.execute(query if after is None else query.where(AuditEntry.seq > after)).all()
        if not rows:
            return moved, lost, kept
        fresh = []
        for seq, row_hash, seal in rows:
            if _matches(seal, keys[0], row_hash):
                if after is None and not (moved or lost or kept):
                    return 0, 0, 1  # the first one moved in an earlier run, so all of them did
                kept += 1
            elif any(_matches(seal, key, row_hash) for key in keys[1:]):
                fresh.append({"seq": seq, "seal": audit.seal(keys[0], row_hash)})
            else:
                lost += 1
        if fresh:
            db.execute(update(AuditEntry), fresh)
        moved += len(fresh)
        after = rows[-1].seq


def rotate(db: DbSession, settings: Settings) -> Rotation:
    """Move everything to the current key and audit it (caller commits)."""
    keys = [k.get_secret_value() for k in (settings.secret_key, *settings.previous_keys)]
    if len(keys) == 1:
        return Rotation()
    audit.lock_chain(db)
    users, lost_users, kept_users = _authenticators(db, keys)
    channels, lost_channels, kept_channels = _channels(db, keys)
    entries, lost_entries, kept_entries = _seals(db, [audit.seal_key(k) for k in keys])
    lost = lost_users + lost_channels
    kept = kept_users + kept_channels + kept_entries
    result = Rotation(users, channels, entries, lost, kept)
    if (lost or lost_entries) and not (result.changed or kept):
        raise WrongKeyError("nenhuma das chaves conhecidas abre os dados deste banco")
    if result.changed:
        audit.record(
            db,
            action="server.key_change",
            actor_user_id=None,
            actor_device_id=None,
            target="server",
            details={
                "authenticators": users,
                "channels": channels,
                "entries": entries,
                "unreadable": lost,
            },
        )
    return result
