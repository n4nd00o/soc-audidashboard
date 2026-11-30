"""Pieces shared by the provider brokers: keyring reads and OAuth token plumbing.

Nothing here logs, formats or re-raises a secret, a token or a provider message: failures are
the fixed ``BrokerError`` subclasses of ``errors``.
"""

import json
import time
import urllib.parse
from collections.abc import Callable, Mapping
from typing import Any

from audidash_sdk.errors import CloudHttpError
from audidash_sdk.http import HttpClient, Response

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
_AUTH_STATUSES = frozenset({400, 401, 403})
Clock = Callable[[], float]


def read_secret(asset_id: str, name: str) -> str:
    """The stored value of ``name``; ``CloudCredentialsMissing`` when absent or empty."""
    value = read_optional(asset_id, name)
    if value is None:
        raise CloudCredentialsMissing
    return value


def read_optional(asset_id: str, name: str) -> str | None:
    """The stored value of ``name``, or None when it is absent or empty."""
    stored = credentials.get_credential(asset_id, name)
    value = stored.get_secret_value() if stored is not None else ""
    return value or None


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
    """``(access_token, expires_at epoch seconds)`` of a token answer; CloudTokenFailed if bad."""
    token = body.get("access_token")
    lifetime = body.get("expires_in")
    if isinstance(lifetime, str) and lifetime.isascii() and lifetime.isdigit():
        lifetime = int(lifetime)
    if not isinstance(token, str) or not token:
        raise CloudTokenFailed
    if isinstance(lifetime, bool) or not isinstance(lifetime, int) or lifetime <= 0:
        raise CloudTokenFailed
    return token, int(now()) + min(lifetime, MAX_TOKEN_LIFETIME_S)


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}
