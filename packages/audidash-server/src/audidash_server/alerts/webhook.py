"""POST an alert to a webhook without letting the URL reach the server's own network.

- only ``https://`` URLs without credentials;
- the host is resolved once and **every** address must be public (not private, loopback,
  link-local, multicast, reserved or unspecified) unless private destinations are explicitly
  allowed; the connection then goes to that resolved address (no second lookup, so no DNS
  rebinding), with TLS verified against the real host name;
- redirects are not followed (a 3xx is a failure) and the response body is discarded;
- errors name the host only: a webhook URL's path holds its token; with private destinations
  allowed they stay generic, so the history cannot be used to probe internal ports;
- the lookup has its own timeout and the whole send a total deadline (a server that trickles
  bytes cannot hold the worker);
- a 429 carries its ``Retry-After`` (capped) for the retry schedule.
"""

from __future__ import annotations

import contextlib
import http.client
import ipaddress
import json
import socket
import ssl
import threading
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as LookupTimeout
from typing import Any
from urllib.parse import urlsplit

TIMEOUT_S = 10.0
TOTAL_DEADLINE_S = 20.0  # below the delivery lease
DNS_TIMEOUT_S = 5.0
MAX_RETRY_AFTER_S = 3600
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_IPV4_COMPATIBLE = ipaddress.ip_network("::/96")


class WebhookError(RuntimeError):
    """The alert could not be delivered (the message never carries the URL's path)."""

    def __init__(self, message: str, *, retry_after: int | None = None) -> None:
        super().__init__(message)
        self.retry_after = retry_after


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS to a fixed IP address, with SNI and certificate checks for the real host."""

    def __init__(self, host: str, address: str, port: int, *, context: ssl.SSLContext) -> None:
        # Every network operation also fits in the total deadline (a timer alone cannot
        # interrupt a blocked recv on every platform).
        super().__init__(host, port, timeout=min(TIMEOUT_S, TOTAL_DEADLINE_S), context=context)
        self._address = address
        self._ssl_context = context

    def connect(self) -> None:
        sock = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = sock  # visible to the deadline timer during the TLS handshake too
        self.sock = self._ssl_context.wrap_socket(sock, server_hostname=self.host)


def _is_public(address: str) -> bool:
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        elif ip in _NAT64:  # a NAT64 gateway would reach the embedded IPv4 address
            ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        elif ip in _IPV4_COMPATIBLE:  # deprecated ::a.b.c.d form
            return False
    return ip.is_global and not ip.is_multicast


def _parse(url: str) -> tuple[str, int, str]:
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        raise WebhookError("the webhook URL must be https:// without credentials")
    path = parts.path or "/"
    if parts.query:
        path += f"?{parts.query}"
    try:
        port = parts.port or 443
    except ValueError as exc:
        raise WebhookError("the webhook URL has an invalid port") from exc
    return parts.hostname, port, path


def validate_url(url: str) -> None:
    """Raise :class:`WebhookError` unless ``url`` is an acceptable webhook URL (no lookup)."""
    _parse(url)


def _resolve(host: str, port: int, *, allow_private: bool) -> str:
    pool = ThreadPoolExecutor(max_workers=1)
    try:
        future = pool.submit(socket.getaddrinfo, host, port, type=socket.SOCK_STREAM)
        infos = future.result(timeout=DNS_TIMEOUT_S)
    except (OSError, LookupTimeout) as exc:
        raise WebhookError(f"cannot resolve {host}") from exc
    finally:
        pool.shutdown(wait=False)
    addresses = sorted({str(info[4][0]) for info in infos})
    if not addresses:
        raise WebhookError(f"cannot resolve {host}")
    if not allow_private and not all(_is_public(address) for address in addresses):
        raise WebhookError(f"{host} resolves to a private address; refused")
    return addresses[0]


def _abort(connection: http.client.HTTPSConnection) -> None:
    sock = connection.sock
    if sock is not None:
        with contextlib.suppress(OSError):
            sock.shutdown(socket.SHUT_RDWR)
        sock.close()


def _retry_after(response: http.client.HTTPResponse) -> int | None:
    raw = response.getheader("Retry-After", "")
    return min(int(raw), MAX_RETRY_AFTER_S) if raw.isdigit() else None


def _post(
    connection: http.client.HTTPSConnection, path: str, data: bytes
) -> http.client.HTTPResponse:
    """POST within :data:`TOTAL_DEADLINE_S`: a timer closes the socket when time runs out."""
    timer = threading.Timer(TOTAL_DEADLINE_S, _abort, args=(connection,))
    timer.daemon = True
    timer.start()
    try:
        connection.request(
            "POST",
            path,
            body=data,
            headers={"Content-Type": "application/json", "User-Agent": "AudiDashboard-Alerts"},
        )
        # The body is never read: with `Connection: close` the timer could not stop a slow one.
        return connection.getresponse()
    finally:
        timer.cancel()


def send_webhook(
    url: str,
    body: dict[str, Any],
    *,
    allow_private: bool,
    ssl_context: ssl.SSLContext | None = None,
) -> None:
    """POST ``body`` as JSON; raises :class:`WebhookError` unless the answer is 2xx."""
    host, port, path = _parse(url)
    address = _resolve(host, port, allow_private=allow_private)
    context = ssl_context or ssl.create_default_context()
    data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    connection = _PinnedHTTPSConnection(host, address, port, context=context)
    generic = f"delivery to {host} failed"
    try:
        response = _post(connection, path, data)
    except (OSError, http.client.HTTPException) as exc:
        detail = generic if allow_private else f"cannot reach {host}: {type(exc).__name__}"
        raise WebhookError(detail) from None
    finally:
        connection.close()
    if not 200 <= response.status < 300:
        detail = generic if allow_private else f"{host} answered {response.status}"
        retry = _retry_after(response) if response.status == 429 else None
        raise WebhookError(detail, retry_after=retry)
