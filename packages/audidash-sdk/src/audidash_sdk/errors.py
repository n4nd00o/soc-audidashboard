"""Typed errors shared by the restricted HTTP client and the provider helpers.

Messages are built only from the status code, the host name and fixed text: never from the
Authorization header, the query string (it may carry a signature) or the request body.
"""

__all__ = [
    "CloudAccessDenied",
    "CloudHttpError",
    "CredentialError",
    "HostNotAllowed",
    "HttpError",
    "PaginationLimit",
    "RedirectRefused",
    "ResponseTooLarge",
    "TransportError",
]


class CloudHttpError(Exception):
    """Base class of every error raised by the restricted HTTP client."""


class HostNotAllowed(CloudHttpError):
    """The URL (or a redirect target) is not an allowed https host."""


class RedirectRefused(CloudHttpError):
    """A redirect went to another host, to plain http, or past the redirect limit."""


class ResponseTooLarge(CloudHttpError):
    """The response body exceeded the cap; nothing is returned (the call raises)."""


class TransportError(CloudHttpError):
    """The request failed below HTTP: DNS, TCP, TLS verification, timeout, protocol."""


class HttpError(CloudHttpError):
    """The server answered with a non-success status (or an unusable body)."""

    def __init__(self, status: int, message: str = "") -> None:
        self.status = status
        super().__init__(f"HTTP {status}" + (f": {message}" if message else ""))


class CloudAccessDenied(HttpError):
    """The credentials were rejected (401) or lack permission (403)."""


class PaginationLimit(CloudHttpError):
    """A paginated listing hit a cap (pages, bytes) or looped: the inventory would be partial."""


class CredentialError(ValueError):
    """A credential the plugin needs is missing or malformed; the message names it only."""
