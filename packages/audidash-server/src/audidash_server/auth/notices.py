"""What a person sees after signing in: the last access and what happened to the account since."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from audidash_server import clock
from audidash_server.auth.service import audit_username
from audidash_server.models import AuditEntry, Session, User

PASSWORD_ACTIONS = ("user.password_change", "user.access_reset")
FACTOR_SET = "user.second_factor_set"


def _failed_sign_ins(db: DbSession, user: User, since: datetime) -> int:
    query = select(func.count()).select_from(AuditEntry)
    query = query.where(
        AuditEntry.action == "login.failure",
        AuditEntry.at > since,
        AuditEntry.details["username"].as_string() == audit_username(user.username),
    )
    return db.scalar(query) or 0


def _since(db: DbSession, user: User, since: datetime) -> dict[str, Any]:
    changes = list(
        db.scalars(
            select(AuditEntry).where(
                AuditEntry.action.in_((*PASSWORD_ACTIONS, FACTOR_SET)),
                AuditEntry.at > since,
                AuditEntry.target == user.username,
            )
        )
    )
    return {
        "last_at": since.strftime("%Y-%m-%d %H:%M"),
        "last_ip": user.last_login_ip or "desconhecido",
        "failed": _failed_sign_ins(db, user, since),
        "password_changed": any(c.action in PASSWORD_ACTIONS for c in changes),
        "factor_changed": any(
            c.action == FACTOR_SET or c.details.get("second_factor_reset") is True for c in changes
        ),
    }


def record_sign_in(db: DbSession, user: User, sess: Session, ip: str | None) -> None:
    """Attach the notice to a new dashboard session and remember this sign-in (caller commits)."""
    if user.last_login_at is not None:
        sess.notice = _since(db, user, user.last_login_at)
    user.last_login_at = clock.now()
    user.last_login_ip = ip
