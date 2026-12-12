"""SSO accounts: the role from the identity provider's groups, and provisioning by (iss, sub).

An account is linked by the issuer and the subject, never by e-mail (an address can be
reassigned to someone else). The role is recomputed at every sign-in from the configured
groups; with no mapped group the sign-in is refused (there is no permissive default).
"""

from __future__ import annotations

import hashlib
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from audidash_server import clock
from audidash_server.models import Role, User
from audidash_server.settings import Settings

MAX_USERNAME = 64
# Never a valid password hash: an SSO account cannot sign in with a password.
NO_PASSWORD = "!sso"  # noqa: S105  # nosec B105 - a marker, not a secret
_PRECEDENCE = (Role.admin, Role.analyst, Role.viewer)


def _names(raw: str) -> set[str]:
    return {part.strip() for part in raw.split(",") if part.strip()}


def role_for(claims: dict[str, Any], settings: Settings) -> Role | None:
    """The highest role whose groups the user belongs to, or None when no group is mapped."""
    value = claims.get(settings.oidc_groups_claim)
    raw = [value] if isinstance(value, str) else value if isinstance(value, list) else []
    groups = {group for group in raw if isinstance(group, str)}
    mapping = {
        Role.admin: _names(settings.oidc_admin_groups),
        Role.analyst: _names(settings.oidc_analyst_groups),
        Role.viewer: _names(settings.oidc_viewer_groups),
    }
    return next((role for role in _PRECEDENCE if groups & mapping[role]), None)


def _username(db: DbSession, claims: dict[str, Any], subject: str) -> str:
    """A readable, unique display name: the e-mail (or preferred name) when free."""
    base = ""
    for key in ("email", "preferred_username", "name"):
        value = claims.get(key)
        if isinstance(value, str) and value.strip():
            base = "".join(ch for ch in value.strip() if ch.isprintable())[:MAX_USERNAME]
            break
    digest = hashlib.sha256(subject.encode()).hexdigest()
    base = base or f"sso-{digest[:12]}"
    if db.scalars(select(User.id).where(User.username == base)).first() is None:
        return base
    return f"{base[: MAX_USERNAME - 9]}-{digest[:8]}"


def find_or_create(
    db: DbSession, claims: dict[str, Any], role: Role, issuer: str
) -> tuple[User, bool]:
    """The SSO user for ``(issuer, sub)`` with ``role`` applied; ``(user, created)``."""
    subject = str(claims["sub"])
    user = db.scalars(
        select(User).where(User.sso_issuer == issuer, User.sso_subject == subject)
    ).first()
    if user is not None:
        user.role = role
        return user, False
    user = User(
        id=uuid.uuid4(),
        username=_username(db, claims, subject),
        password_hash=NO_PASSWORD,
        totp_secret_enc=None,
        role=role,
        failed_logins=0,
        created_at=clock.now(),
        auth_source="sso",
        sso_issuer=issuer,
        sso_subject=subject,
    )
    db.add(user)
    return user, True
