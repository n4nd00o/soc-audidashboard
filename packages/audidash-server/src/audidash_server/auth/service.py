"""Password + TOTP verification shared by the dashboard login form and the API token endpoint.

One code path, so lockout, timing equalization, replay protection and auditing cannot drift
between the two front doors. Rate limiting stays with the callers (it needs the request).

Transaction contract: every failure path records its audit row and COMMITS here. On success
the counters are reset, the TOTP step is claimed and the `login.success` row is added, but
nothing is committed: the caller adds its session/token row and commits once.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
import uuid
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from sqlalchemy import delete, or_, select, update
from sqlalchemy.orm import Session as DbSession

from audidash_server import audit, clock
from audidash_server.auth import passwords
from audidash_server.auth.lockout import (
    MAX_FAILED_LOGINS,
    clear_failures_if_unlocked,
    record_failure,
)
from audidash_server.auth.totp import decrypt_totp_secret, totp_match_step
from audidash_server.models import Session, User
from audidash_server.textguard import NUL

logger = logging.getLogger(__name__)

MAX_USERNAME_CHARS = 64
MAX_FAILED_CHECKS = 3  # wrong confirmations before the session itself is ended
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f]")


class LoginOutcome(StrEnum):
    ok = "ok"
    invalid = "invalid"
    # Correct password, but the account has no TOTP yet (only reported when TOTP is required).
    totp_not_enrolled = "totp_not_enrolled"
    # Right credentials, but the temporary password is past its deadline.
    password_expired = "password_expired"  # noqa: S105  # nosec B105
    # Right credentials, but the password is a temporary one (only reported to the API).
    password_change_required = "password_change_required"  # noqa: S105  # nosec B105


@dataclass(frozen=True)
class LoginResult:
    outcome: LoginOutcome
    user: User | None = None
    totp_enrolled: bool = False


def audit_username(username: str) -> str:
    """Bounded, control-character-free copy of a submitted username for the audit log."""
    return _CONTROL_CHARS.sub("?", username[:MAX_USERNAME_CHARS])


def _unknown_username(username: str, secret_key: str) -> str:
    """A stand-in for a name no account has: people type passwords and e-mails there by mistake."""
    key = b"audidash/unknown-user:" + secret_key.encode("utf-8")
    digest = hmac.new(key, username.encode("utf-8", "replace"), hashlib.sha256).hexdigest()
    return f"(desconhecido {digest[:12]})"


def _totp_step(user: User, code: str, secret_key: str) -> int | None:
    """Matching, not-yet-used TOTP step for an enrolled user, else None."""
    if user.totp_secret_enc is None:
        return None
    try:
        secret = decrypt_totp_secret(user.totp_secret_enc, secret_key)
    except ValueError:
        logger.warning("TOTP data of user %s cannot be decrypted (server key changed?)", user.id)
        return None
    step = totp_match_step(secret, code)
    if step is None or (user.totp_last_step is not None and step <= user.totp_last_step):
        return None
    return step


def _claim_totp_step(db: DbSession, user: User, step: int) -> bool:
    """Atomically record `step` as used; False if it (or a later one) was already used."""
    result = db.execute(
        update(User)
        .where(User.id == user.id)
        .where(or_(User.totp_last_step.is_(None), User.totp_last_step < step))
        .values(totp_last_step=step)
        .execution_options(synchronize_session=False)
    )
    claimed: int = getattr(result, "rowcount", 0)
    if claimed == 1:
        user.totp_last_step = step
    return claimed == 1


def _policy_refusal(user: User, now: datetime, *, api: bool) -> LoginOutcome | None:
    """Why right credentials are still not enough, if so.

    Enrolling TOTP and choosing a password only happen in the dashboard, so the API waits.
    """
    if user.password_expires_at is not None and user.password_expires_at <= now:
        return LoginOutcome.password_expired
    if not api:
        return None
    if user.totp_secret_enc is None:
        return LoginOutcome.totp_not_enrolled
    return LoginOutcome.password_change_required if user.must_change_password else None


def authenticate(
    db: DbSession,
    *,
    username: str,
    password: str,
    totp_code: str,
    secret_key: str,
    actor_device_id: uuid.UUID | None = None,
    require_totp: bool = False,
    ip: str | None = None,
) -> LoginResult:
    """Check credentials with lockout, timing equalization, TOTP replay guard and auditing."""

    user: User | None = None

    def shown_username() -> str:
        known = user is not None
        return audit_username(username) if known else _unknown_username(username, secret_key)

    def audit_failure(reason: str = "invalid") -> None:
        audit.record(
            db,
            action="login.failure",
            actor_user_id=None,
            actor_device_id=actor_device_id,
            target="login",
            details={"username": shown_username(), "reason": reason, "ip": ip or "unknown"},
        )

    def fail_rolled_back() -> LoginResult:
        """Race losers: their transaction was rolled back; still leave an audit row."""
        db.rollback()
        audit_failure()
        db.commit()
        return LoginResult(LoginOutcome.invalid)

    def fail_counted(user_id: uuid.UUID | None) -> LoginResult:
        """Every failure path does the same DB work: one counted UPDATE and a commit."""
        if record_failure(db, user_id, now):
            logger.warning("account %s locked after %d failures", user_id, MAX_FAILED_LOGINS)
        # Same transaction as the counter UPDATE; never says which factor failed.
        audit_failure()
        db.commit()
        return LoginResult(LoginOutcome.invalid)

    now = clock.now()
    # A NUL-bearing name cannot exist (PostgreSQL would reject the query): plain failure.
    if len(username) <= MAX_USERNAME_CHARS and NUL not in username:
        user = db.scalars(select(User).where(User.username == username)).first()
    # An SSO account has no password: it signs in through its identity provider only.
    if user is None or user.disabled or user.auth_source != "local":
        passwords.verify_password(passwords.dummy_hash(), password)  # equalize timing
        return fail_counted(None)

    verified = user.password_hash
    password_ok = passwords.verify_password(verified, password)
    enrolled = user.totp_secret_enc is not None
    step = _totp_step(user, totp_code, secret_key) if enrolled else None
    if user.locked_until is not None and user.locked_until > now:
        return fail_counted(None)  # attempts while locked are not counted
    if not password_ok or (enrolled and step is None):
        return fail_counted(user.id)
    refusal = _policy_refusal(user, now, api=require_totp)
    if refusal is not None:
        audit_failure(refusal.value)
        db.commit()
        return LoginResult(refusal, user)

    if not clear_failures_if_unlocked(db, user.id, now, verified):
        return fail_rolled_back()  # locked, or the password changed, in the meantime
    if passwords.needs_rehash(user.password_hash):
        user.password_hash = passwords.hash_password(password)
    if step is not None and not _claim_totp_step(db, user, step):
        return fail_rolled_back()  # a concurrent login consumed this code first
    audit.record(
        db,
        action="login.success",
        actor_user_id=user.id,
        actor_device_id=actor_device_id,
        target=user.username,
        details={"second_factor_enrolled": enrolled, "ip": ip or "unknown"},
    )
    return LoginResult(LoginOutcome.ok, user, enrolled)


def _hold_password(db: DbSession, user_id: uuid.UUID, verified_hash: str) -> bool:
    """Lock the user row, only if the password that was checked is still the current one."""
    result = db.execute(
        update(User)
        .where(User.id == user_id, User.password_hash == verified_hash)
        .values(password_hash=verified_hash)
        .execution_options(synchronize_session=False)
    )
    return int(getattr(result, "rowcount", 0)) == 1


def _count_failed_check(db: DbSession, session_id: uuid.UUID) -> None:
    """Count a wrong confirmation on this session and end it at the limit."""
    count = db.execute(
        update(Session)
        .where(Session.id == session_id)
        .values(failed_checks=Session.failed_checks + 1)
        .returning(Session.failed_checks)
        .execution_options(synchronize_session=False)
    ).scalar_one_or_none()
    if count is not None and count >= MAX_FAILED_CHECKS:
        logger.warning("session %s ended after %d failed confirmations", session_id, count)
        db.execute(
            delete(Session)
            .where(Session.id == session_id)
            .execution_options(synchronize_session=False)
        )


def confirm_identity(
    db: DbSession,
    user: User,
    session_id: uuid.UUID,
    *,
    password: str | None,
    totp_code: str | None,
    secret_key: str,
    failure_action: str,
    ip: str | None = None,
) -> bool:
    """Check a signed-in user's password and TOTP again (None skips one of them, never both).

    Failures count against the session, not the account: whoever holds a stolen session gets a few
    guesses and loses it, but cannot lock the owner out. A failure is audited and committed here
    (the session may be gone afterwards); on success nothing is committed yet.
    """
    user_id, username, verified = user.id, user.username, user.password_hash
    if password is None and totp_code is None:
        raise ValueError("nothing to confirm")
    password_ok = password is None or passwords.verify_password(verified, password)
    step = None if totp_code is None else _totp_step(user, totp_code, secret_key)
    if password_ok and (totp_code is None or step is not None):
        held = _hold_password(db, user_id, verified)
        if held and (step is None or _claim_totp_step(db, user, step)):
            return True
        db.rollback()  # a concurrent request changed the password or used this code first
    _count_failed_check(db, session_id)
    audit.record(
        db,
        action=failure_action,
        actor_user_id=user_id,
        actor_device_id=None,
        target=username,
        details={"ip": ip or "unknown"},
    )
    db.commit()
    return False
