"""Enrolment invites: one pasted text instead of four values typed by hand.

The dashboard's "Novo token de inscrição" shows ``audidash-invite:v1:<base64url(JSON)>`` holding
the dashboard and API URLs, the CA SHA-256 fingerprint, the single-use token, the device name
and when the token expires. The invite is exactly as sensitive as the token inside it. Decoding
validates everything strictly; enrolment still checks the CA against the fingerprint before the
token leaves the machine.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import urlsplit

PREFIX = "audidash-invite:v1:"
MAX_LENGTH = 4096
KEYS = frozenset({"api", "ca_sha256", "dashboard", "expires", "name", "token"})
DAMAGED = "the invite is damaged; copy it again from the dashboard"
_FINGERPRINT = re.compile(r"[0-9a-f]{64}")
_TOKEN = re.compile(r"[A-Za-z0-9_-]{1,256}")
_HOST_PORT = re.compile(r"[A-Za-z0-9.\-\[\]:]+")


class InviteError(ValueError):
    """The text is not a valid, unexpired invite (the message never contains the token)."""


@dataclass(frozen=True)
class Invite:
    dashboard: str
    api: str
    ca_sha256: str
    name: str
    expires: datetime
    token: str = field(repr=False)


def _https(value: object, what: str) -> str:
    if not isinstance(value, str):
        raise InviteError(f"{what} is missing")
    parts = urlsplit(value)
    if (
        parts.scheme != "https"
        or not parts.netloc
        or "@" in parts.netloc
        or parts.query
        or parts.fragment
        or not _HOST_PORT.fullmatch(parts.netloc)
    ):
        raise InviteError(f"{what} must be an https:// address without credentials")
    return value.rstrip("/")


def _payload(text: str) -> dict[str, object]:
    text = text.strip()
    if len(text) > MAX_LENGTH or not text.startswith(PREFIX):
        raise InviteError("not an AudiDashboard invite")
    body = text[len(PREFIX) :]
    try:
        raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
        data = json.loads(raw.decode("utf-8"))
    except (binascii.Error, ValueError):
        raise InviteError(DAMAGED) from None
    if not isinstance(data, dict) or set(data) != KEYS:
        raise InviteError(DAMAGED)
    return data


def _expires(value: object, now: datetime) -> datetime:
    try:
        when = datetime.fromisoformat(str(value))
    except ValueError:
        raise InviteError(DAMAGED) from None
    if when.tzinfo is None:
        raise InviteError(DAMAGED)
    if when <= now:
        raise InviteError("the invite has expired; ask for a new one")
    return when


def _check_name(name: object) -> str:
    if not isinstance(name, str) or not name.strip() or len(name) > 128:
        raise InviteError("the device name in the invite is invalid")
    if any(not ch.isprintable() for ch in name):
        raise InviteError("the device name in the invite is invalid")
    return name


def decode(text: str, *, now: datetime | None = None) -> Invite:
    """The invite in ``text``; :class:`InviteError` when it is malformed or expired."""
    data = _payload(text)
    fingerprint, token = data["ca_sha256"], data["token"]
    if not isinstance(fingerprint, str) or not _FINGERPRINT.fullmatch(fingerprint):
        raise InviteError("the CA fingerprint in the invite is invalid")
    if not isinstance(token, str) or not _TOKEN.fullmatch(token):
        raise InviteError("the token in the invite is invalid")
    return Invite(
        dashboard=_https(data["dashboard"], "the dashboard address"),
        api=_https(data["api"], "the API address"),
        ca_sha256=fingerprint,
        name=_check_name(data["name"]),
        expires=_expires(data["expires"], now or datetime.now(UTC)),
        token=token,
    )
