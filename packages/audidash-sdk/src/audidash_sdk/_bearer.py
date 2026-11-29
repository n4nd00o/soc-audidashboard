"""Bearer-token GETs with bounded retry, error mapping and pagination (Azure and GCP)."""

import json
import re
import time
import urllib.parse
from collections.abc import Callable, Collection, Mapping
from typing import Any

from audidash_sdk._credentials import CloudToken
from audidash_sdk.errors import CloudAccessDenied, HttpError
from audidash_sdk.http import HttpClient, Response, json_object

__all__ = ["BearerClient", "with_query"]

MAX_ATTEMPTS = 3
RETRY_BUDGET_S = 10.0
MAX_DELAY_S = 3.0
_BASE_DELAY_S = 0.5
DEFAULT_MAX_PAGES = 100
_DENIED = frozenset({401, 403})
_ERROR_CODE = re.compile(r"[A-Za-z0-9_.-]{1,80}")
_LINK_KEYS = ("nextLink", "@odata.nextLink", "nextPageToken")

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
        error = error.get("code") or error.get("status")
    if isinstance(error, str) and _ERROR_CODE.fullmatch(error):
        return error
    return ""


def _retry_delay(response: Response, attempt: int) -> float:
    header = response.headers.get("retry-after", "")
    if header.isdigit():
        return min(float(header), MAX_DELAY_S)
    return min(_BASE_DELAY_S * 2.0**attempt, MAX_DELAY_S)


def merge_pages(pages: list[dict[str, Any]]) -> dict[str, Any]:
    """The first page with the list values of the following pages appended."""
    merged = dict(pages[0])
    for page in pages[1:]:
        for key, value in page.items():
            if isinstance(value, list) and isinstance(merged.get(key), list):
                merged[key] = [*merged[key], *value]
            elif key not in merged:
                merged[key] = value
    for key in _LINK_KEYS:
        merged.pop(key, None)
    return merged


class BearerClient:
    """GET JSON with ``Authorization: Bearer``; 401/403 raise :class:`CloudAccessDenied`;
    429 and 5xx are retried (3 tries, backoff capped so the waits total under 10 s)."""

    def __init__(
        self,
        allowed_hosts: Collection[str],
        *,
        http: HttpClient | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        max_pages: int = DEFAULT_MAX_PAGES,
    ) -> None:
        self._http = http or HttpClient(allowed_hosts)
        self._sleep = sleep
        self._clock = clock
        self._max_pages = max_pages

    def _fetch(self, url: str, token: CloudToken) -> Response:
        headers = {"Authorization": f"Bearer {token.access_token}", "Accept": "application/json"}
        started = self._clock()
        for attempt in range(MAX_ATTEMPTS):
            response = self._http.request("GET", url, headers)
            if 200 <= response.status < 300:
                return response
            retryable = response.status == 429 or response.status >= 500
            if not retryable or attempt == MAX_ATTEMPTS - 1:
                break
            delay = _retry_delay(response, attempt)
            if self._clock() - started + delay > RETRY_BUDGET_S:
                break
            self._sleep(delay)
        code = _provider_code(response.body)
        if response.status in _DENIED:
            raise CloudAccessDenied(response.status, code)
        raise HttpError(response.status, code)

    def get_json(self, url: str, token: CloudToken) -> dict[str, Any]:
        """One GET; the JSON object of the response."""
        return json_object(self._fetch(url, token))

    def get_all(self, url: str, token: CloudToken, advance: NextUrl) -> dict[str, Any]:
        """GET every page (``advance(current_url, page)`` gives the next URL or None)."""
        pages: list[dict[str, Any]] = []
        current: str | None = url
        while current is not None and len(pages) < self._max_pages:
            page = self.get_json(current, token)
            pages.append(page)
            current = advance(current, page)
        return merge_pages(pages)
