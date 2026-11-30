"""A restricted, stdlib-only HTTPS client for the cloud plugins.

* TLS is always verified (``ssl.create_default_context()``) and only ``https://`` is spoken.
* Every URL (and every redirect target) must match a host allowlist: exact hosts and
  ``*.suffix`` patterns. IP literals, userinfo and non-default ports are refused.
* At most ``MAX_REDIRECTS`` redirects are followed, and only to the same host.
* A request has a socket timeout and an overall deadline. The body is read incrementally and a
  response above ``max_bytes`` raises :class:`ResponseTooLarge`: nothing truncated is returned,
  so a caller can never mistake a partial answer for a complete one.
* Errors never contain the Authorization header, the query string or the request body.

Test hook, honoured only when ``AUDIDASH_FIXTURE_MODE=1``: ``AUDIDASH_FIXTURE_BASE_URL``
(``https://127.0.0.1:<port>``) redirects the connection of every request to that loopback
server: the allowlist check and the Host header still use the logical host, but the TLS
handshake (SNI and certificate name check) targets 127.0.0.1, so the fixture certificate must
cover that IP address. Also
``AUDIDASH_FIXTURE_CA`` (a PEM path) adds a CA to the trust store. Fixture mode also allows IP
literals and explicit ports. Without ``AUDIDASH_FIXTURE_MODE=1`` all three are ignored.
"""

import http.client
import ipaddress
import json
import os
import ssl
import time
import urllib.parse
import xml.etree.ElementTree as ET  # noqa: S405  # nosec B405
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

from audidash_sdk.errors import (
    CloudAccessDenied,
    CloudHttpError,
    HostNotAllowed,
    HttpError,
    RedirectRefused,
    ResponseTooLarge,
    TransportError,
)

__all__ = [
    "AWS_HOSTS",
    "AZURE_BROKER_HOSTS",
    "AZURE_HOSTS",
    "GCP_HOSTS",
    "CloudAccessDenied",
    "CloudHttpError",
    "HostNotAllowed",
    "HttpClient",
    "HttpError",
    "RedirectRefused",
    "Response",
    "ResponseTooLarge",
    "TransportError",
    "fixture_mode_on",
    "fixture_target",
    "host_allowed",
    "json_object",
    "safe_parse_xml",
    "tls_context",
]

AWS_HOSTS: tuple[str, ...] = ("*.amazonaws.com", "sts.amazonaws.com")
AZURE_HOSTS: tuple[str, ...] = ("management.azure.com", "graph.microsoft.com")
# login.microsoftonline.com is only for the core's token broker, never for a plugin.
AZURE_BROKER_HOSTS: tuple[str, ...] = (*AZURE_HOSTS, "login.microsoftonline.com")
GCP_HOSTS: tuple[str, ...] = ("*.googleapis.com", "oauth2.googleapis.com")

DEFAULT_TIMEOUT_S = 20.0
DEFAULT_TOTAL_TIMEOUT_S = 60.0
DEFAULT_MAX_BYTES = 8 * 1024 * 1024
MAX_REDIRECTS = 3
_CHUNK = 8 * 1024
_MIN_SOCKET_TIMEOUT_S = 0.1
_BODY_HEADERS = frozenset({"content-type", "content-length", "transfer-encoding"})
_BODILESS_STATUSES = frozenset({204, 304})
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_KEEP_METHOD_STATUSES = frozenset({307, 308})
_FIXTURE_HOST = "127.0.0.1"


@dataclass(frozen=True)
class Response:
    """A complete response. ``headers`` keys are lower-case; ``repr`` hides the body."""

    status: int
    headers: Mapping[str, str]
    body: bytes = field(repr=False)

    def __repr__(self) -> str:
        return f"Response(status={self.status}, body=<{len(self.body)} bytes>)"


def fixture_mode_on() -> bool:
    return os.environ.get("AUDIDASH_FIXTURE_MODE") == "1"


def fixture_target() -> tuple[str, int] | None:
    """The loopback ``(host, port)`` to connect to, or None (mode off or no base URL set)."""
    base = os.environ.get("AUDIDASH_FIXTURE_BASE_URL", "")
    if not fixture_mode_on() or not base:
        return None
    try:
        parts = urllib.parse.urlsplit(base)
        port = parts.port
    except ValueError:
        raise HostNotAllowed("invalid fixture base URL") from None
    valid = (
        parts.scheme == "https"
        and parts.hostname == _FIXTURE_HOST
        and port is not None
        and "@" not in parts.netloc
        and parts.path in ("", "/")
        and not parts.query
        and not parts.fragment
    )
    if not valid or port is None:
        raise HostNotAllowed("fixture base URL must be https://127.0.0.1:<port>")
    return _FIXTURE_HOST, port


@lru_cache(maxsize=4)
def _context(extra_ca: str | None) -> ssl.SSLContext:
    context = ssl.create_default_context()
    if extra_ca:
        try:
            context.load_verify_locations(cafile=extra_ca)
        except (OSError, ssl.SSLError):
            raise TransportError("cannot load the fixture CA file") from None
    return context


def tls_context() -> ssl.SSLContext:
    """A verifying context; trusts ``AUDIDASH_FIXTURE_CA`` too, in fixture mode only."""
    extra = os.environ.get("AUDIDASH_FIXTURE_CA") if fixture_mode_on() else None
    return _context(extra or None)


def host_allowed(host: str, patterns: Collection[str]) -> bool:
    """True when ``host`` equals a pattern or matches ``*.suffix`` (at least one label)."""
    name = host.lower().rstrip(".")
    for pattern in patterns:
        pat = pattern.lower()
        if pat.startswith("*."):
            if name.endswith(pat[1:]) and len(name) > len(pat) - 1:
                return True
        elif name == pat:
            return True
    return False


def _check_headers(headers: Mapping[str, str]) -> None:
    """Refuse control characters (header injection); the value is never put in the message."""
    for key, value in headers.items():
        if any((ord(ch) < 32 and ch != "\t") or ord(ch) == 127 for ch in key + value):
            raise TransportError("invalid header: control character")


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


@dataclass(frozen=True)
class _Target:
    host: str
    port: int | None
    path_query: str


def _check_url(url: str, allowed_hosts: Collection[str]) -> _Target:
    """Validate ``url`` against the allowlist and the structural rules; no network use."""
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError:
        raise HostNotAllowed("invalid URL") from None
    host = (parts.hostname or "").lower()
    if parts.scheme != "https":
        raise HostNotAllowed("only https URLs are allowed")
    if not host:
        raise HostNotAllowed("URL has no host")
    if "@" in parts.netloc:
        raise HostNotAllowed("userinfo in the URL is not allowed")
    lenient = fixture_mode_on()
    if _is_ip_literal(host) and not lenient:
        raise HostNotAllowed("IP literal hosts are not allowed")
    if port not in (None, 443) and not lenient:
        raise HostNotAllowed("non-default ports are not allowed")
    if not host_allowed(host, allowed_hosts):
        raise HostNotAllowed(f"host {host} is not in the allowlist")
    path_query = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    return _Target(host, port, path_query)


def safe_parse_xml(data: bytes) -> ET.Element:
    """Parse XML after refusing any DOCTYPE/ENTITY; strips namespaces from the tags."""
    lowered = data.lower()
    if (
        b"\x00" in data
        or data[:2] in (b"\xff\xfe", b"\xfe\xff")
        or b"<!doctype" in lowered
        or b"<!entity" in lowered
    ):
        raise HttpError(0, "XML with a DOCTYPE or ENTITY declaration is refused")
    try:
        root = ET.fromstring(data)  # noqa: S314  # nosec B314
    except ET.ParseError:
        raise HttpError(0, "malformed XML") from None
    for element in root.iter():
        element.tag = element.tag.rsplit("}", 1)[-1]
    return root


class HttpClient:
    """Allowlisted HTTPS client; see the module docstring for the guarantees."""

    def __init__(
        self,
        allowed_hosts: Collection[str],
        *,
        timeout: float = DEFAULT_TIMEOUT_S,
        max_bytes: int = DEFAULT_MAX_BYTES,
        total_timeout: float = DEFAULT_TOTAL_TIMEOUT_S,
    ) -> None:
        self.allowed_hosts = tuple(allowed_hosts)
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.total_timeout = total_timeout

    def request(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
        *,
        allowed_hosts: Collection[str] | None = None,
    ) -> Response:
        """Send one request (any status is returned) and follow same-host redirects."""
        hosts = tuple(allowed_hosts) if allowed_hosts is not None else self.allowed_hosts
        target = _check_url(url, hosts)
        origin = target.host
        sent = dict(headers or {})
        deadline = time.monotonic() + self.total_timeout
        for hop in range(MAX_REDIRECTS + 1):
            response = self._once(method, target, sent, body, deadline)
            location = response.headers.get("location")
            if response.status not in _REDIRECT_STATUSES or not location:
                return response
            if hop == MAX_REDIRECTS:
                raise RedirectRefused(f"more than {MAX_REDIRECTS} redirects")
            target = _redirect_target(target, location, hosts, origin)
            if response.status not in _KEEP_METHOD_STATUSES:
                method, body = ("HEAD" if method == "HEAD" else "GET"), None
                sent = {k: v for k, v in sent.items() if k.lower() not in _BODY_HEADERS}
        raise RedirectRefused("redirect loop")  # pragma: no cover - the loop returns or raises

    def _once(
        self,
        method: str,
        target: _Target,
        headers: Mapping[str, str],
        body: bytes | None,
        deadline: float,
    ) -> Response:
        _check_headers(headers)
        connect_host, connect_port = fixture_target() or (target.host, target.port or 443)
        sent = dict(headers)
        if not any(key.lower() == "host" for key in sent):
            suffix = f":{target.port}" if target.port not in (None, 443) else ""
            sent["Host"] = f"{target.host}{suffix}"
        connection = http.client.HTTPSConnection(
            connect_host, connect_port, timeout=self._budget(deadline), context=tls_context()
        )
        try:
            connection.request(method, target.path_query, body=body, headers=sent)
            self._arm_socket(connection, deadline)
            raw = connection.getresponse()
            data = self._read(raw, connection, method, deadline)
            return Response(raw.status, _lower_headers(raw.getheaders()), data)
        except (OSError, http.client.HTTPException) as exc:
            raise TransportError(f"request to {target.host} failed: {type(exc).__name__}") from None
        except ValueError:  # http.client's message would echo the offending header value
            raise TransportError("invalid header or request") from None
        finally:
            connection.close()

    def _budget(self, deadline: float) -> float:
        """The socket timeout for the next blocking call: bounded by what is left overall."""
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TransportError("overall deadline exceeded")
        return max(_MIN_SOCKET_TIMEOUT_S, min(self.timeout, remaining))

    def _arm_socket(self, connection: http.client.HTTPSConnection, deadline: float) -> None:
        if connection.sock is not None:
            connection.sock.settimeout(self._budget(deadline))

    def _read(
        self,
        raw: http.client.HTTPResponse,
        connection: http.client.HTTPSConnection,
        method: str,
        deadline: float,
    ) -> bytes:
        declared_text = raw.getheader("Content-Length")
        declared = int(declared_text) if declared_text and declared_text.isdigit() else None
        if declared is not None and declared > self.max_bytes:
            raise ResponseTooLarge(f"response is larger than {self.max_bytes} bytes")
        chunks: list[bytes] = []
        size = 0
        while True:
            self._arm_socket(connection, deadline)
            chunk = raw.read1(min(_CHUNK, self.max_bytes + 1 - size))
            if not chunk:
                break
            size += len(chunk)
            if size > self.max_bytes:
                raise ResponseTooLarge(f"response is larger than {self.max_bytes} bytes")
            chunks.append(chunk)
        bodiless = method == "HEAD" or raw.status in _BODILESS_STATUSES
        if declared is not None and not bodiless and size != declared:
            raise TransportError("truncated response")
        return b"".join(chunks)

    def _checked(self, response: Response) -> Response:
        if not 200 <= response.status < 300:
            raise HttpError(response.status)
        return response

    def get_json(self, url: str, headers: Mapping[str, str] | None = None) -> dict[str, Any]:
        """GET a JSON object; non-2xx raises :class:`HttpError`."""
        response = self._checked(self.request("GET", url, headers))
        return json_object(response)

    def post_form(
        self, url: str, data: Mapping[str, str], headers: Mapping[str, str] | None = None
    ) -> Response:
        """POST ``application/x-www-form-urlencoded``; non-2xx raises :class:`HttpError`."""
        merged = {**(headers or {}), "Content-Type": "application/x-www-form-urlencoded"}
        body = urllib.parse.urlencode(data).encode("utf-8")
        return self._checked(self.request("POST", url, merged, body))

    def get_xml(self, url: str, headers: Mapping[str, str] | None = None) -> ET.Element:
        """GET an XML document (namespaces stripped); non-2xx raises :class:`HttpError`."""
        return safe_parse_xml(self._checked(self.request("GET", url, headers)).body)


def json_object(response: Response) -> dict[str, Any]:
    try:
        parsed = json.loads(response.body)
    except ValueError:
        raise HttpError(response.status, "response is not valid JSON") from None
    if not isinstance(parsed, dict):
        raise HttpError(response.status, "response is not a JSON object")
    return parsed


def _lower_headers(pairs: list[tuple[str, str]]) -> dict[str, str]:
    merged: dict[str, str] = {}
    for key, value in pairs:
        name = key.lower()
        merged[name] = f"{merged[name]}, {value}" if name in merged else value
    return merged


def _redirect_target(
    current: _Target, location: str, allowed_hosts: Collection[str], origin: str
) -> _Target:
    port = f":{current.port}" if current.port not in (None, 443) else ""
    absolute = urllib.parse.urljoin(f"https://{current.host}{port}{current.path_query}", location)
    try:
        target = _check_url(absolute, allowed_hosts)
    except HostNotAllowed as exc:
        raise RedirectRefused(f"redirect refused: {exc}") from None
    if target.host != origin:
        raise RedirectRefused("redirect to another host refused")
    return target
