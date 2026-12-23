"""Move everything the server key protects to a new key, in one transaction.

Protected data: TOTP secrets, alert channel targets and audit seals. The passwords (Argon2id),
sessions and API tokens do not depend on this key.

A file in the data folder names the key the data is under. Only that key, and newer ones, are
accepted when moving: a leaked key that was already replaced cannot give a forged audit entry a
valid seal at the next restart. A wrong seal is never replaced.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass

from pydantic import SecretStr
from sqlalchemy import select, text, update
from sqlalchemy.orm import Session as DbSession

from audidash_server import audit
from audidash_server.alerts.secrets import TargetUnreadable, decrypt_target, encrypt_target
from audidash_server.auth.totp import decrypt_totp_secret, encrypt_totp_secret
from audidash_server.models import AlertChannel, AuditEntry, User
from audidash_server.settings import Settings

BATCH = 1000
KEY_ID_FILE = "server-key-id"
WAIT_SECONDS = 15.0  # a stopped server's connections take a moment to go away


class ServerRunningError(ValueError):
    """Something else is using the database: it would keep writing with the old key."""


class WrongKeyError(ValueError):
    """Neither the current key nor the previous ones open anything stored here."""


@dataclass(frozen=True)
class Rotation:
    authenticators: int = 0
    channels: int = 0
    entries: int = 0
    unreadable: int = 0  # authenticators and channels no accepted key opens, left as they were
    unproven: int = 0  # audit entries whose seal no accepted key made, left as they were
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
                kept += 1
            elif any(_matches(seal, key, row_hash) for key in keys[1:]):
                fresh.append({"seq": seq, "seal": audit.seal(keys[0], row_hash)})
            else:
                lost += 1
        if fresh:
            db.execute(update(AuditEntry), fresh)
        moved += len(fresh)
        after = rows[-1].seq


def _key_id(key: str) -> str:
    """Names a key without revealing it."""
    return hmac.new(audit.seal_key(key), b"audidash-key-id", hashlib.sha256).hexdigest()


def _keys(settings: Settings) -> list[str]:
    return [k.get_secret_value() for k in (settings.secret_key, *settings.previous_keys)]


def _recorded(settings: Settings) -> str | None:
    try:
        return (settings.data_dir / KEY_ID_FILE).read_text(encoding="ascii").strip()
    except FileNotFoundError:
        return None
    except UnicodeDecodeError:
        return ""  # names no key: treated like a key we do not have


def in_use(settings: Settings) -> Settings:
    """The settings with the key the data is under now: a new key waits until the data moves."""
    recorded = _recorded(settings)
    for key in _keys(settings)[1:]:
        if recorded is not None and hmac.compare_digest(recorded, _key_id(key)):
            return settings.model_copy(update={"secret_key": SecretStr(key)})
    return settings


def finish(settings: Settings) -> None:
    """Record, after the commit, that the data is under the current key."""
    current = _key_id(settings.secret_key.get_secret_value())
    if _recorded(settings) == current:
        return
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    temp = settings.data_dir / f".{KEY_ID_FILE}.{secrets.token_hex(8)}.tmp"
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        handle.write(current)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temp, settings.data_dir / KEY_ID_FILE)


def _accepted(settings: Settings, *, after_restore: bool) -> list[str]:
    """The current key plus the ones that may open data: none older than the key in use."""
    keys, recorded = _keys(settings), _recorded(settings)
    if recorded is None or after_restore:
        return keys
    for index, key in enumerate(keys):
        if hmac.compare_digest(recorded, _key_id(key)):
            return keys[: index + 1]
    raise WrongKeyError(
        "a chave do servidor mudou e a anterior não foi informada (AUDIDASH_SECRET_KEY_PREVIOUS)"
    )


def _others_connected(db: DbSession) -> int:
    """Other clients of this database (PostgreSQL; the development database has one process)."""
    if db.get_bind().dialect.name != "postgresql":
        return 0
    query = """SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
               AND backend_type = 'client backend' AND pid <> pg_backend_pid()"""
    return int(db.scalar(text(query)) or 0)


def require_stopped_server(db: DbSession, settings: Settings) -> None:
    """Refuse to move data under a running server, which would go on with the old key."""
    current = _key_id(settings.secret_key.get_secret_value())
    if not settings.previous_keys or _recorded(settings) == current:
        return
    deadline = time.monotonic() + WAIT_SECONDS
    while _others_connected(db):
        db.rollback()
        if time.monotonic() >= deadline:
            raise ServerRunningError("o banco está em uso: pare o servidor antes de trocar a chave")
        time.sleep(1.0)
    db.rollback()


def rotate(db: DbSession, settings: Settings, *, after_restore: bool = False) -> Rotation:
    """Move everything to the current key and audit it; commit, then call `finish`.

    `after_restore`: the database went back to before a key change, so the recorded key does not
    describe it. Only the operator can say so, because every older key is accepted then.
    """
    keys = _accepted(settings, after_restore=after_restore)
    audit.lock_chain(db)
    users, lost_users, kept_users = _authenticators(db, keys)
    channels, lost_channels, kept_channels = _channels(db, keys)
    lost = lost_users + lost_channels
    if len(keys) == 1 and _recorded(settings) is not None:
        return Rotation(unreadable=lost)  # nothing to move; the seals are for `audit verify`
    entries, unproven, kept_entries = _seals(db, [audit.seal_key(k) for k in keys])
    result = Rotation(
        users, channels, entries, lost, unproven, kept_users + kept_channels + kept_entries
    )
    if (lost or unproven) and not (result.changed or result.kept):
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
                "unproven": unproven,
                "after_restore": after_restore,
            },
        )
    return result
