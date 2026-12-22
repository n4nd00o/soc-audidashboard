"""One-time login codes: how an SSO user (no password) signs the CLI or the desktop app in.

A signed-in dashboard user asks for a code; it is shown once, stored as a SHA-256 hash, valid
for :data:`TTL` and replaces the user's previous code. The CLI or the desktop app trades it,
over the device's mTLS, for the usual short-lived API token; the code is consumed atomically,
so it works once.
"""

from __future__ import annotations

import hashlib
import secrets
import uuid
from datetime import timedelta
from typing import Any, cast

from sqlalchemy import CursorResult, delete, select
from sqlalchemy.orm import Session as DbSession

from audidash_server import clock
from audidash_server.models import LoginCode, User

TTL = timedelta(minutes=5)
ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"  # no 0/O, 1/I/L
LENGTH = 8
MAX_INPUT = 32


def normalise(code: str) -> str:
    """Upper case, dashes and spaces removed (what the user may type)."""
    return "".join(ch for ch in code.upper() if ch not in "- ")


def _digest(code: str) -> str:
    return hashlib.sha256(normalise(code).encode("ascii", "replace")).hexdigest()


def issue(db: DbSession, user_id: uuid.UUID) -> str:
    """A new code for ``user_id`` (the previous one is dropped); shown as ``XXXX-XXXX``."""
    raw = "".join(secrets.choice(ALPHABET) for _ in range(LENGTH))
    db.execute(delete(LoginCode).where(LoginCode.user_id == user_id))
    db.execute(delete(LoginCode).where(LoginCode.expires_at <= clock.now()))  # housekeeping
    db.add(LoginCode(user_id=user_id, code_sha256=_digest(raw), expires_at=clock.now() + TTL))
    return f"{raw[:4]}-{raw[4:]}"


def redeem(db: DbSession, code: str) -> User | None:
    """The active user the code belongs to, consuming the code; None when it is not valid."""
    if len(code) > MAX_INPUT:
        return None
    row = db.scalars(select(LoginCode).where(LoginCode.code_sha256 == _digest(code))).first()
    if row is None:
        return None
    # The account first, like a reset does: whichever comes second sees what the other did.
    user = db.get(User, row.user_id, with_for_update=True, populate_existing=True)
    consumed = db.execute(
        delete(LoginCode).where(LoginCode.id == row.id, LoginCode.expires_at > clock.now())
    )
    if not cast("CursorResult[Any]", consumed).rowcount or user is None or user.disabled:
        return None
    return user
