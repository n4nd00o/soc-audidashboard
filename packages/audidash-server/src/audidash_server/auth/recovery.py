"""Getting a person back in: temporary passwords and the reset of a lost password or TOTP.

A temporary password is always invented here, shown once, valid for :data:`TEMPORARY_TTL` and only
good for choosing another one. Callers audit and commit.
"""

from __future__ import annotations

import secrets
import uuid
from datetime import timedelta

from sqlalchemy import delete, update
from sqlalchemy.orm import Session as DbSession

from audidash_server import clock
from audidash_server.auth.login_codes import ALPHABET
from audidash_server.auth.passwords import hash_password
from audidash_server.models import ApiToken, EnrollmentToken, LoginCode, Session, User

TEMPORARY_TTL = timedelta(hours=24)
_GROUPS, _GROUP_CHARS = 4, 5  # about 99 bits, easy to read out and type


def temporary_password() -> str:
    groups = (
        "".join(secrets.choice(ALPHABET) for _ in range(_GROUP_CHARS)) for _ in range(_GROUPS)
    )
    return "-".join(groups)


def set_temporary_password(user: User) -> str:
    """Replace the password with a temporary one and return it, to be shown once."""
    password = temporary_password()
    user.password_hash = hash_password(password)
    user.must_change_password = True
    user.password_expires_at = clock.now() + TEMPORARY_TTL
    user.failed_logins = 0
    user.locked_until = None
    return password


def set_own_password(user: User, password: str) -> None:
    """A password the person chose (already validated): no deadline and no forced change."""
    user.password_hash = hash_password(password)
    user.must_change_password = False
    user.password_expires_at = None


def end_access(db: DbSession, user_id: uuid.UUID, keep: uuid.UUID | None = None) -> None:
    """Drop every session (except `keep`), API token and login code of the user."""
    sessions = delete(Session).where(Session.user_id == user_id)
    if keep is not None:
        sessions = sessions.where(Session.id != keep)
    db.execute(sessions)
    db.execute(delete(ApiToken).where(ApiToken.user_id == user_id))
    db.execute(delete(LoginCode).where(LoginCode.user_id == user_id))


def end_everything(db: DbSession, user_id: uuid.UUID) -> None:
    """:func:`end_access`, and the invites the person made that nobody used yet."""
    end_access(db, user_id)
    now = clock.now()
    db.execute(
        update(EnrollmentToken)
        .where(
            EnrollmentToken.created_by == user_id,
            EnrollmentToken.used_at.is_(None),
            EnrollmentToken.expires_at > now,
        )
        .values(expires_at=now)
        .execution_options(synchronize_session=False)
    )


def reset_access(db: DbSession, user: User, *, second_factor: bool) -> str:
    """Temporary password, no open access and, with `second_factor`, a new TOTP enrolment.

    The TOTP is never reset alone: whoever knew the password could then enrol their own device.
    """
    # Lock and re-read first: values loaded earlier may be stale, and a column that seems to have
    # its new value already would be left out of the UPDATE.
    db.refresh(user, with_for_update=True)
    password = set_temporary_password(user)
    if second_factor:
        user.totp_secret_enc = None
        user.totp_last_step = None
    db.flush()
    end_everything(db, user.id)
    return password
