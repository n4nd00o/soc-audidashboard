"""GCP helpers (stdlib only): googleapis.com GETs with a bearer token.

The token comes from the ``gcp_token`` credential:
``{"access_token", "expires_at", "scope", "project_id"}``.
"""

import time
from collections.abc import Callable, Mapping
from typing import Any

from audidash_sdk._bearer import BearerClient, with_query
from audidash_sdk._credentials import CloudToken, token_from_input
from audidash_sdk.errors import CloudAccessDenied
from audidash_sdk.http import GCP_HOSTS, HttpClient

__all__ = ["CloudAccessDenied", "GcpClient", "gcp_token_from_input"]

_NAME = "gcp_token"


def gcp_token_from_input(data: Mapping[str, Any]) -> CloudToken:
    return token_from_input(data, _NAME, "project_id")


def _next_page(current: str, page: dict[str, Any]) -> str | None:
    token = page.get("nextPageToken")
    if not isinstance(token, str) or not token:
        return None
    return with_query(current, {"pageToken": token})


class GcpClient:
    """Read-only GCP REST calls; ``nextPageToken`` pages are merged."""

    def __init__(
        self,
        token: CloudToken,
        *,
        http: HttpClient | None = None,
        sleep: Callable[[float], None] = time.sleep,
        max_pages: int = 100,
    ) -> None:
        self._token = token
        self._bearer = BearerClient(GCP_HOSTS, http=http, sleep=sleep, max_pages=max_pages)

    @classmethod
    def from_input(cls, data: Mapping[str, Any], **kwargs: Any) -> "GcpClient":
        return cls(gcp_token_from_input(data), **kwargs)

    @property
    def project_id(self) -> str | None:
        return self._token.scope_id

    def gcp_get(self, url: str, params: Mapping[str, str] | None = None) -> dict[str, Any]:
        """GET a googleapis.com URL, following ``nextPageToken``."""
        full = with_query(url, params) if params else url
        return self._bearer.get_all(full, self._token, _next_page)
