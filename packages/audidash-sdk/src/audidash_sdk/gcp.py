"""GCP helpers (stdlib only): googleapis.com GETs with a bearer token.

The token comes from the ``gcp_token`` credential:
``{"access_token", "expires_at", "scope", "project_id"}``.
"""

import re
import time
import urllib.parse
from collections.abc import Callable, Mapping
from typing import Any

from audidash_sdk._bearer import BearerClient, with_query
from audidash_sdk._credentials import CloudToken, token_from_input
from audidash_sdk.errors import CloudAccessDenied
from audidash_sdk.http import GCP_HOSTS, HttpClient

__all__ = ["CloudAccessDenied", "GcpClient", "gcp_token_from_input"]

_NAME = "gcp_token"
# Read-only POST methods: they query (IAM policies, permissions, asset search) and never mutate.
_READ_ONLY_POST = re.compile(
    r"/[A-Za-z0-9/._~@-]+:(getIamPolicy|testIamPermissions|searchAllResources|searchAllIamPolicies)"
)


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

    def gcp_get(
        self,
        url: str,
        params: Mapping[str, str] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """GET a googleapis.com URL, following ``nextPageToken``."""
        full = with_query(url, params) if params else url
        return self._bearer.get_all(full, self._token, _next_page, headers)

    def gcp_post_json(self, url: str, payload: Mapping[str, Any]) -> dict[str, Any]:
        """POST a read-only query to googleapis.com. The URL path must end in one of
        ``:getIamPolicy``, ``:testIamPermissions``, ``:searchAllResources`` or
        ``:searchAllIamPolicies``; anything else raises ValueError. Not paginated."""
        path = urllib.parse.urlsplit(url).path
        if not _READ_ONLY_POST.fullmatch(path) or ".." in path:
            raise ValueError("POST path is not on the read-only allowlist")
        return self._bearer.post_json(url, self._token, payload)
