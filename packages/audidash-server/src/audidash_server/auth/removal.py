"""Removing an account for good: the row stays so the history adds up, who it was does not.

Runs, decisions and devices point to the row, and the audit log is append-only and sealed, so the
row is emptied instead of deleted. Entries already in the audit log keep the old name: they are the
record of who did what (docs/compliance/lgpd.md). Callers audit and commit.
"""

from __future__ import annotations

from sqlalchemy import delete
from sqlalchemy.orm import Session as DbSession

from audidash_server.auth.recovery import end_access
from audidash_server.models import EnrollmentToken, Role, User

REMOVED = "removed"  # auth_source: neither the password nor the SSO sign-in accepts it
NO_PASSWORD = "!removed"  # noqa: S105  # nosec B105 - a marker, not a secret
_PREFIX = "removido:"  # ":" is not allowed in the names an administrator types


def remove_account(db: DbSession, user: User) -> None:
    """Empty a disabled account. Who still belongs to a mapped SSO group can sign in as new."""
    db.refresh(user, with_for_update=True)
    if not user.disabled:
        raise ValueError("only a disabled account can be removed")
    end_access(db, user.id)
    db.execute(delete(EnrollmentToken).where(EnrollmentToken.created_by == user.id))
    user.username = f"{_PREFIX}{user.id.hex[:12]}"
    user.auth_source, user.password_hash = REMOVED, NO_PASSWORD
    user.role = Role.viewer
    user.totp_secret_enc = user.totp_last_step = None
    user.sso_issuer = user.sso_subject = None
    user.last_login_at = user.last_login_ip = None
    user.failed_logins, user.locked_until = 0, None
    user.must_change_password, user.password_expires_at = False, None
    db.flush()
