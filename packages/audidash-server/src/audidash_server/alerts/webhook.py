"""POST an alert to a webhook without letting the URL reach the server's own network.

- only ``https://`` URLs without credentials;
- the host is resolved once and **every** address must be public (not private, loopback,
  link-local, multicast, reserved or unspecified) unless private destinations are explicitly
  allowed; the connection then goes to that resolved address (no second lookup, so no DNS
  rebinding), with TLS verified against the real host name;
- redirects are not followed (a 3xx is a failure) and the response body is discarded;
- errors name the host only: a webhook URL's path holds its token.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import socket
import ssl
from typing import Any
from urllib.parse import urlsplit

TIMEOUT_S = 10.0
_MAX_BODY = 64 * 1024


class WebhookError(RuntimeError):
    """The alert could not be delivered (the message never carries the URL's path)."""


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS to a fixed IP address, with SNI and certificate checks for the real host."""

    def __init__(self, host: str, address: str, port: int, *, context: ssl.SSLContext) -> None:
        super().__init__(host, port, timeout=TIMEOUT_S, context=context)
        self._address = address
        self._ssl_context = context

    def connect(self) -> None:
        sock = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = self._ssl_context.wrap_socket(sock, server_hostname=self.host)


def _is_public(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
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
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise WebhookError(f"cannot resolve {host}") from exc
    addresses = sorted({str(info[4][0]) for info in infos})
    if not addresses:
        raise WebhookError(f"cannot resolve {host}")
    if not allow_private and not all(_is_public(address) for address in addresses):
        raise WebhookError(f"{host} resolves to a private address; refused")
    return addresses[0]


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
    try:
        connection.request(
            "POST",
            path,
            body=data,
            headers={"Content-Type": "application/json", "User-Agent": "AudiDashboard-Alerts"},
        )
        response = connection.getresponse()
        response.read(_MAX_BODY)
    except (OSError, http.client.HTTPException) as exc:
        raise WebhookError(f"cannot reach {host}: {type(exc).__name__}") from None
    finally:
        connection.close()
    if not 200 <= response.status < 300:
        raise WebhookError(f"{host} answered {response.status}")
