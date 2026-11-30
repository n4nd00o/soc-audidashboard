"""Pieces shared by the provider brokers: keyring reads and OAuth token plumbing.

Nothing here logs, formats or re-raises a secret, a token or a provider message: failures are
the fixed ``BrokerError`` subclasses of ``errors``.
"""

import json
import sys
import time
import urllib.parse
from collections.abc import Callable, Collection, Mapping
from typing import Any

import keyring.errors
from audidash_sdk.errors import CloudHttpError
from audidash_sdk.http import HttpClient, Response, fixture_mode_on

from audidash_core import credentials
from audidash_core.cloud.errors import (
    CloudAuthFailed,
    CloudCredentialsMissing,
    CloudTokenFailed,
    safe_code,
)

TOKEN_TIMEOUT_S = 15.0
TOKEN_TOTAL_TIMEOUT_S = 45.0
MAX_TOKEN_LIFETIME_S = 3600
MIN_TOKEN_LEFT_S = 60  # a token that expires sooner is useless for an audit
_AUTH_STATUSES = frozenset({400, 401, 403})
Clock = Callable[[], float]


def read_secret(asset_id: str, name: str) -> str:
    """The stored value of ``name``; ``CloudCredentialsMissing`` when absent or empty."""
    value = read_optional(asset_id, name)
    if value is None:
        raise CloudCredentialsMissing
    return value


def read_optional(asset_id: str, name: str) -> str | None:
    """The stored value of ``name``, or None when it is absent or empty.

    Any keyring failure becomes ``CloudCredentialsMissing`` (no backend detail escapes).
    """
    try:
        stored = credentials.get_credential(asset_id, name)
    except (
        credentials.CredentialsBackendUnavailable,
        keyring.errors.KeyringError,
        OSError,
        ValueError,
        RuntimeError,
    ):
        raise CloudCredentialsMissing from None
    value = stored.get_secret_value() if stored is not None else ""
    return value or None


def make_http(hosts: Collection[str]) -> HttpClient:
    """The restricted client of a broker. A packaged (frozen) app never honours the test-only
    fixture mode, so an environment variable can not redirect a token request."""
    if getattr(sys, "frozen", False) and fixture_mode_on():
        raise CloudTokenFailed
    return HttpClient(hosts, timeout=TOKEN_TIMEOUT_S, total_timeout=TOKEN_TOTAL_TIMEOUT_S)


def json_body(response: Response) -> dict[str, Any]:
    """The response body as an object; an empty dict when it is not one."""
    try:
        parsed = json.loads(response.body)
    except ValueError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def request_json(
    http: HttpClient,
    method: str,
    url: str,
    *,
    headers: Mapping[str, str] | None = None,
    form: Mapping[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    """One request; ``(status, JSON object or {})``. Transport failures: ``CloudTokenFailed``."""
    sent = {"Accept": "application/json", **(headers or {})}
    body: bytes | None = None
    if form is not None:
        sent["Content-Type"] = "application/x-www-form-urlencoded"
        body = urllib.parse.urlencode(form).encode("utf-8")
    try:
        response = http.request(method, url, sent, body)
    except CloudHttpError:
        raise CloudTokenFailed from None
    return response.status, json_body(response)


def post_token_form(http: HttpClient, url: str, form: Mapping[str, str]) -> dict[str, Any]:
    """POST an OAuth token request. 400/401/403 mean the credentials were refused."""
    status, body = request_json(http, "POST", url, form=form)
    if 200 <= status < 300:
        return body
    code = safe_code(body.get("error"))
    if status in _AUTH_STATUSES:
        raise CloudAuthFailed(code)
    raise CloudTokenFailed(code)


def read_token(body: Mapping[str, Any], now: Clock = time.time) -> tuple[str, int]:
    """``(access_token, expires_at epoch seconds)`` of a token answer.

    ``CloudTokenFailed`` when it is malformed or expires within ``MIN_TOKEN_LEFT_S``.
    """
    token = body.get("access_token")
    lifetime = body.get("expires_in")
    if isinstance(lifetime, str) and lifetime.isascii() and lifetime.isdigit():
        lifetime = int(lifetime)
    if not isinstance(token, str) or not token:
        raise CloudTokenFailed
    if isinstance(lifetime, bool) or not isinstance(lifetime, int):
        raise CloudTokenFailed
    if lifetime < MIN_TOKEN_LEFT_S:
        raise CloudTokenFailed
    return token, int(now()) + min(lifetime, MAX_TOKEN_LIFETIME_S)


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}
