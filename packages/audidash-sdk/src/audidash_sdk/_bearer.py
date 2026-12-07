"""Bearer-token requests with bounded retry, error mapping and pagination (Azure and GCP).

Pagination never returns a silently partial inventory: hitting the page cap, a repeated
next-URL (a loop) or the aggregate byte cap raises :class:`PaginationLimit`.
"""

import json
import re
import time
import urllib.parse
from collections.abc import Callable, Collection, Mapping
from typing import Any

from audidash_sdk._credentials import CloudToken
from audidash_sdk._retry import MAX_ATTEMPTS, RETRY_BUDGET_S, is_retryable_status, retry_delay
from audidash_sdk.errors import (
    CloudAccessDenied,
    HttpError,
    PaginationLimit,
    TransportError,
)
from audidash_sdk.http import HttpClient, Response, json_object

__all__ = ["BearerClient", "merge_pages", "with_query"]

DEFAULT_MAX_PAGES = 100
DEFAULT_MAX_TOTAL_BYTES = 64 * 1024 * 1024
_DENIED = frozenset({401, 403})
_ERROR_CODE = re.compile(r"[A-Za-z0-9_.-]{1,80}")
_LINK_KEYS = ("nextLink", "@odata.nextLink", "nextPageToken")
_OWNED_HEADERS = frozenset({"authorization", "accept"})

NextUrl = Callable[[str, dict[str, Any]], str | None]


def with_query(url: str, updates: Mapping[str, str]) -> str:
    """``url`` with the query parameters ``updates`` added (or replaced); ``$`` stays literal."""
    parts = urllib.parse.urlsplit(url)
    pairs = [(k, v) for k, v in urllib.parse.parse_qsl(parts.query, True) if k not in updates]
    pairs.extend(updates.items())
    query = urllib.parse.urlencode(pairs, safe="$", quote_via=urllib.parse.quote)
    return urllib.parse.urlunsplit(parts._replace(query=query))


def _provider_code(body: bytes) -> str:
    """The provider's short error code (never its free-text message), if it looks safe."""
    try:
        parsed = json.loads(body)
    except ValueError:
        return ""
    error = parsed.get("error") if isinstance(parsed, dict) else None
    if isinstance(error, dict):
        code = error.get("code")
        error = code if isinstance(code, str) else error.get("status")
    if isinstance(error, str) and _ERROR_CODE.fullmatch(error):
        return error
    return ""


def _merge_value(first: Any, later: Any) -> Any:
    if isinstance(first, list) and isinstance(later, list):
        return [*first, *later]
    if isinstance(first, dict) and isinstance(later, dict):
        merged = dict(first)
        for key, value in later.items():
            merged[key] = _merge_value(merged[key], value) if key in merged else value
        return merged
    return first


def merge_pages(pages: list[dict[str, Any]]) -> dict[str, Any]:
    """The first page with the later pages merged in: lists are appended and dicts (such as
    GCP ``aggregatedList`` ``items``, keyed by zone) are merged key by key, recursively."""
    merged = dict(pages[0])
    for page in pages[1:]:
        for key, value in page.items():
            merged[key] = _merge_value(merged[key], value) if key in merged else value
    for key in _LINK_KEYS:
        merged.pop(key, None)
    return merged


class BearerClient:
    """JSON requests with ``Authorization: Bearer``; 401/403 raise :class:`CloudAccessDenied`;
    429, 5xx (except 501/505) and transport failures are retried (3 tries, waits under 10 s)."""

    def __init__(
        self,
        allowed_hosts: Collection[str],
        *,
        http: HttpClient | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        max_pages: int = DEFAULT_MAX_PAGES,
        max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    ) -> None:
        self._http = http or HttpClient(allowed_hosts)
        self._sleep = sleep
        self._clock = clock
        self._max_pages = max_pages
        self._max_total_bytes = max_total_bytes

    def _attempt(
        self, method: str, url: str, headers: Mapping[str, str], body: bytes | None
    ) -> Response | TransportError:
        try:
            return self._http.request(method, url, headers, body)
        except TransportError as exc:
            return exc

    def _fetch(
        self,
        url: str,
        token: CloudToken,
        *,
        method: str = "GET",
        body: bytes | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> Response:
        extra = dict(headers or {})
        if any(name.lower() in _OWNED_HEADERS for name in extra):
            raise ValueError("Authorization and Accept are set by the client")
        sent = {"Authorization": f"Bearer {token.access_token}", "Accept": "application/json"}
        sent.update(extra)
        if body is not None:
            sent["Content-Type"] = "application/json"
        started = self._clock()
        for attempt in range(MAX_ATTEMPTS):
            outcome = self._attempt(method, url, sent, body)
            if isinstance(outcome, Response) and 200 <= outcome.status < 300:
                return outcome
            status = outcome.status if isinstance(outcome, Response) else None
            retryable = status is None or is_retryable_status(status)
            last = attempt == MAX_ATTEMPTS - 1
            delay = retry_delay(
                outcome.headers.get("retry-after") if isinstance(outcome, Response) else None,
                attempt,
            )
            if not retryable or last or self._clock() - started + delay > RETRY_BUDGET_S:
                break
            self._sleep(delay)
        if isinstance(outcome, TransportError):
            raise outcome
        code = _provider_code(outcome.body)
        if outcome.status in _DENIED:
            raise CloudAccessDenied(outcome.status, code)
        raise HttpError(outcome.status, code)

    def get_json(
        self, url: str, token: CloudToken, headers: Mapping[str, str] | None = None
    ) -> dict[str, Any]:
        """One GET; the JSON object of the response."""
        return json_object(self._fetch(url, token, headers=headers))

    def post_json(
        self,
        url: str,
        token: CloudToken,
        payload: Mapping[str, Any],
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """One JSON POST. Callers must have checked that the endpoint is a read-only query."""
        body = json.dumps(dict(payload)).encode("utf-8")
        return json_object(self._fetch(url, token, method="POST", body=body, headers=headers))

    def get_all(
        self,
        url: str,
        token: CloudToken,
        advance: NextUrl,
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """GET every page (``advance(current_url, page)`` gives the next URL or None).

        Raises :class:`PaginationLimit` instead of returning partial data.
        """
        pages: list[dict[str, Any]] = []
        seen = {url}
        total = 0
        current: str | None = url
        while current is not None:
            if len(pages) >= self._max_pages:
                raise PaginationLimit(f"more than {self._max_pages} pages")
            response = self._fetch(current, token, headers=headers)
            total += len(response.body)
            if total > self._max_total_bytes:
                raise PaginationLimit(f"pages add up to more than {self._max_total_bytes} bytes")
            page = json_object(response)
            pages.append(page)
            current = advance(current, page)
            if current is not None:
                if current in seen:
                    raise PaginationLimit("pagination loop: a page link repeated")
                seen.add(current)
        return merge_pages(pages)
