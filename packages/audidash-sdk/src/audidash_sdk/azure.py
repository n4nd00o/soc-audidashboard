"""Azure helpers (stdlib only): ARM and Microsoft Graph GETs with a bearer token.

Tokens come from the ``azure_arm_token`` and ``azure_graph_token`` credentials; each is
``{"access_token", "expires_at", "scope"}`` and the ARM one also carries ``subscription_id``.
"""

import re
import time
import urllib.parse
from collections.abc import Callable, Mapping
from typing import Any

from audidash_sdk._bearer import BearerClient, with_query
from audidash_sdk._credentials import CloudToken, token_from_input
from audidash_sdk.errors import CloudAccessDenied, CredentialError, HostNotAllowed
from audidash_sdk.http import HttpClient

__all__ = [
    "AzureClient",
    "CloudAccessDenied",
    "azure_arm_token_from_input",
    "azure_graph_token_from_input",
]

ARM_HOST = "management.azure.com"
GRAPH_HOST = "graph.microsoft.com"
ARM_BASE = f"https://{ARM_HOST}"
GRAPH_BASE = f"https://{GRAPH_HOST}"
_ARM_NAME = "azure_arm_token"
_GRAPH_NAME = "azure_graph_token"
# A path, not a query or fragment: no ``?``, ``#``, backslash or leading ``//``.
_PATH = re.compile(r"/(?!/)[\x21-\x22\x24-\x3e\x40-\x5b\x5d-\x7e]*")
# The only POST endpoint that is a read-only query (Azure Resource Graph).
_READ_ONLY_POSTS = frozenset({"/providers/Microsoft.ResourceGraph/resources"})


def azure_arm_token_from_input(data: Mapping[str, Any]) -> CloudToken:
    return token_from_input(data, _ARM_NAME, "subscription_id")


def azure_graph_token_from_input(data: Mapping[str, Any]) -> CloudToken:
    return token_from_input(data, _GRAPH_NAME)


def _check_path(path: str) -> str:
    if not _PATH.fullmatch(path):
        raise ValueError("path must start with a single '/' and hold only printable ASCII")
    if any(part in ("..", ".") or part.lower() in ("%2e%2e", "%2e") for part in path.split("/")):
        raise ValueError("path must not contain dot segments")
    return path


def _same_host_next_link(key: str) -> Callable[[str, dict[str, Any]], str | None]:
    def advance(current: str, page: dict[str, Any]) -> str | None:
        link = page.get(key)
        if not isinstance(link, str) or not link:
            return None
        if urllib.parse.urlsplit(link).hostname != urllib.parse.urlsplit(current).hostname:
            raise HostNotAllowed("nextLink to another host refused")
        return link

    return advance


class AzureClient:
    """Read-only ARM and Graph calls; ``None`` tokens fail with :class:`CredentialError`."""

    def __init__(
        self,
        arm: CloudToken | None = None,
        graph: CloudToken | None = None,
        *,
        http: HttpClient | None = None,
        sleep: Callable[[float], None] = time.sleep,
        max_pages: int = 100,
    ) -> None:
        self._arm = arm
        self._graph = graph
        # One client per host: the ARM token never reaches Graph, nor the Graph token ARM.
        self._arm_client = BearerClient((ARM_HOST,), http=http, sleep=sleep, max_pages=max_pages)
        self._graph_client = BearerClient(
            (GRAPH_HOST,), http=http, sleep=sleep, max_pages=max_pages
        )

    @classmethod
    def from_input(cls, data: Mapping[str, Any], **kwargs: Any) -> "AzureClient":
        """Build from the run payload: each token that is present is loaded."""
        credentials = data.get("credentials")
        present = credentials if isinstance(credentials, Mapping) else {}
        arm = azure_arm_token_from_input(data) if present.get(_ARM_NAME) else None
        graph = azure_graph_token_from_input(data) if present.get(_GRAPH_NAME) else None
        if arm is None and graph is None:
            raise CredentialError(f"no Azure token: {_ARM_NAME} / {_GRAPH_NAME} missing")
        return cls(arm, graph, **kwargs)

    @property
    def subscription_id(self) -> str | None:
        return self._arm.scope_id if self._arm else None

    def arm_get(
        self,
        path: str,
        api_version: str,
        params: Mapping[str, str] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """GET an ARM resource (``nextLink`` pages merged into ``value``)."""
        if self._arm is None:
            raise CredentialError(f"credential {_ARM_NAME} is not available")
        query = {**(params or {}), "api-version": api_version}
        url = with_query(ARM_BASE + _check_path(path), query)
        return self._arm_client.get_all(url, self._arm, _same_host_next_link("nextLink"), headers)

    def arm_post_json(
        self, path: str, api_version: str, payload: Mapping[str, Any]
    ) -> dict[str, Any]:
        """POST a read-only ARM query. Only ``/providers/Microsoft.ResourceGraph/resources``
        is on the allowlist; any other path raises ValueError. Not paginated: the caller
        passes ``$skipToken`` in the payload options and loops itself."""
        if self._arm is None:
            raise CredentialError(f"credential {_ARM_NAME} is not available")
        if _check_path(path) not in _READ_ONLY_POSTS:
            raise ValueError("POST path is not on the read-only allowlist")
        url = with_query(ARM_BASE + path, {"api-version": api_version})
        return self._arm_client.post_json(url, self._arm, payload)

    def graph_get(
        self,
        path: str,
        params: Mapping[str, str] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """GET a Microsoft Graph resource (``@odata.nextLink`` pages merged into ``value``).

        ``headers`` carries extras such as ``ConsistencyLevel: eventual``.
        """
        if self._graph is None:
            raise CredentialError(f"credential {_GRAPH_NAME} is not available")
        url = with_query(GRAPH_BASE + _check_path(path), params or {})
        advance = _same_host_next_link("@odata.nextLink")
        return self._graph_client.get_all(url, self._graph, advance, headers)
