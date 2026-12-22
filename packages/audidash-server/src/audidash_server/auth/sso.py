"""SSO accounts: the role from the identity provider's groups, and provisioning by (iss, sub).

An account is linked by the issuer and the subject, never by e-mail (an address can be
reassigned to someone else). The role is recomputed at every sign-in from the configured
groups; with no mapped group the sign-in is refused (there is no permissive default).
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession

from audidash_server import clock
from audidash_server.auth.oidc import LEEWAY_S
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


def _free(db: DbSession, name: str) -> bool:
    return db.scalars(select(User.id).where(User.username == name)).first() is None


def _username(db: DbSession, claims: dict[str, Any], subject: str, attempt: int) -> str:
    """A readable, unique display name: the verified e-mail (or preferred name) when free."""
    base = ""
    email_ok = claims.get("email_verified") is not False
    keys = ("email", "preferred_username", "name") if email_ok else ("preferred_username", "name")
    for key in keys:
        value = claims.get(key)
        if isinstance(value, str) and value.strip():
            base = "".join(ch for ch in value.strip() if ch.isprintable())[:MAX_USERNAME]
            break
    digest = hashlib.sha256(subject.encode()).hexdigest()
    base = base or f"sso-{digest[:12]}"
    if attempt == 0 and _free(db, base):
        return base
    width = 8 + 8 * attempt
    return f"{base[: MAX_USERNAME - width - 1]}-{digest[:width]}"


def _active_admins(db: DbSession) -> int:
    query = select(User.id).where(User.role == Role.admin, User.disabled.is_(False))
    return len(db.scalars(query.with_for_update()).all())


def apply_role(db: DbSession, user: User, role: Role) -> bool:
    """Set ``role``; the last active admin is never demoted. True when the admin role was kept."""
    if user.role is Role.admin and role is not Role.admin and _active_admins(db) <= 1:
        return True
    user.role = role
    return False


def find(db: DbSession, issuer: str, subject: str) -> User | None:
    return db.scalars(
        select(User).where(User.sso_issuer == issuer, User.sso_subject == subject)
    ).first()


def create(db: DbSession, claims: dict[str, Any], role: Role, issuer: str) -> User:
    """A new SSO user; a concurrent first sign-in or a name taken meanwhile is retried."""
    subject = str(claims["sub"])
    for attempt in range(3):
        user = User(
            id=uuid.uuid4(),
            username=_username(db, claims, subject, attempt),
            password_hash=NO_PASSWORD,
            totp_secret_enc=None,
            role=role,
            failed_logins=0,
            created_at=clock.now(),
            auth_source="sso",
            sso_issuer=issuer,
            sso_subject=subject,
        )
        try:
            with db.begin_nested():
                db.add(user)
        except IntegrityError:
            existing = find(db, issuer, subject)
            if existing is not None:  # the concurrent sign-in created it
                return existing
            continue  # the name was taken: a longer suffix next time
        return user
    raise RuntimeError("cannot create the SSO user")


MAX_AGE_S = 300  # an older sign-in at the provider proves nothing about now

# RFC 8176 `amr` values by kind of factor; two different kinds make a second factor.
_FACTORS = (
    frozenset({"pwd", "pin", "kba"}),
    frozenset({"otp", "hwk", "swk", "sc", "sms", "tel"}),
    frozenset({"fpt", "face", "iris", "retina", "vbm"}),
)


def accepted_acr(settings: Settings) -> list[str]:
    return [v.strip() for v in settings.oidc_mfa_acr_values.split(",") if v.strip()]


def second_factor(claims: dict[str, Any], settings: Settings) -> bool:
    """Whether the provider states that this sign-in used more than one factor."""
    acr = claims.get("acr")
    if isinstance(acr, str) and acr in accepted_acr(settings):
        return True
    amr = claims.get("amr")
    if not isinstance(amr, list):
        return False
    methods = {m for m in amr if isinstance(m, str)}
    return "mfa" in methods or sum(bool(methods & kind) for kind in _FACTORS) > 1


def signed_in_at(claims: dict[str, Any], now: datetime) -> datetime | None:
    """When the person last proved who they are at the provider, if it says so."""
    value = claims.get("auth_time")
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return None
    age = now.timestamp() - value
    if not -LEEWAY_S <= age <= MAX_AGE_S:
        return None  # in the future, or too old to matter
    return now - timedelta(seconds=max(age, 0))
