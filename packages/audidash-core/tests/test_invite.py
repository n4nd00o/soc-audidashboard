"""The enrolment invite: one pasted text with the server addresses, CA fingerprint and token."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime
from typing import Any

import pytest
from audidash_core.client import invite

FP = "ab" * 32
# Same vector as packages/audidash-server/tests/test_invite.py: the two sides must agree.
VECTOR_FIELDS = {
    "api": "https://soc.example:9443",
    "ca_sha256": FP,
    "dashboard": "https://soc.example:8443",
    "expires": "2030-01-01T00:00:00+00:00",
    "name": "notebook da ana",
    "token": "tok-EN_123",
}
VECTOR = (
    "audidash-invite:v1:eyJhcGkiOiJodHRwczovL3NvYy5leGFtcGxlOjk0NDMiLCJjYV9zaGEyNTYiOiJhYmFiYWJ"
    "hYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiIiwiZGFzaGJvY"
    "XJkIjoiaHR0cHM6Ly9zb2MuZXhhbXBsZTo4NDQzIiwiZXhwaXJlcyI6IjIwMzAtMDEtMDFUMDA6MDA6MDArMDA6MDA"
    "iLCJuYW1lIjoibm90ZWJvb2sgZGEgYW5hIiwidG9rZW4iOiJ0b2stRU5fMTIzIn0"
)
NOW = datetime(2026, 12, 13, tzinfo=UTC)


def _make(**changes: Any) -> str:
    fields = {**VECTOR_FIELDS, **changes}
    raw = json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()
    return "audidash-invite:v1:" + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def test_the_shared_vector_decodes() -> None:
    assert _make() == VECTOR
    parsed = invite.decode("  " + VECTOR + "\n", now=NOW)
    assert parsed.dashboard == "https://soc.example:8443"
    assert parsed.api == "https://soc.example:9443"
    assert parsed.ca_sha256 == FP
    assert parsed.token == "tok-EN_123"  # noqa: S105 - test vector
    assert parsed.name == "notebook da ana"
    assert "tok-EN_123" not in repr(parsed)  # the token is a secret


@pytest.mark.parametrize(
    "text",
    [
        "",
        "audidash-invite:v2:" + VECTOR.split(":", 2)[2],
        "audidash-invite:v1:%%%",
        "audidash-invite:v1:" + base64.urlsafe_b64encode(b"[1]").decode(),
        _make(extra="x"),
        _make(dashboard="http://soc.example:8443"),
        _make(api="https://user:pw@soc.example:9443"),
        _make(ca_sha256="zz" * 32),
        _make(token=""),
        _make(token="a b"),  # noqa: S106 - test vector
        _make(name="\x07bell"),
        _make(expires="not a date"),
        _make(expires="2026-01-01T00:00:00+00:00"),  # expired
        "audidash-invite:v1:" + "A" * 5000,
    ],
)
def test_bad_invites_are_refused(text: str) -> None:
    with pytest.raises(invite.InviteError):
        invite.decode(text, now=NOW)
