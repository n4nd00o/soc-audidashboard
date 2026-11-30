"""AWS error responses: parsing and the typed errors (stdlib only)."""

import json

from audidash_sdk.errors import CloudAccessDenied, HttpError
from audidash_sdk.http import safe_parse_xml

__all__ = [
    "AwsAccessDenied",
    "AwsError",
    "AwsExpiredToken",
    "AwsSignatureMismatch",
    "THROTTLE_CODES",
    "error_fields",
    "parse_aws_error",
]

_DENIED_CODES = frozenset(
    {
        "AccessDenied",
        "AccessDeniedException",
        "UnauthorizedOperation",
        "UnauthorizedAccess",
        "AuthFailure",
        "Forbidden",
    }
)
_EXPIRED_CODES = frozenset({"ExpiredToken", "ExpiredTokenException"})
_SIGNATURE_CODES = frozenset({"SignatureDoesNotMatch"})
THROTTLE_CODES = frozenset(
    {"Throttling", "ThrottlingException", "RequestLimitExceeded", "SlowDown", "TooManyRequests"}
)
_MAX_MESSAGE = 300


class AwsError(HttpError):
    """An AWS error response: ``code`` and ``message`` are the provider's own."""

    def __init__(self, code: str, message: str, status: int = 0) -> None:
        self.code = code
        self.message = message[:_MAX_MESSAGE]
        super().__init__(status, f"{code}: {self.message}")


class AwsAccessDenied(AwsError, CloudAccessDenied):
    """AccessDenied, UnauthorizedOperation, AuthFailure and any other 401/403."""


class AwsExpiredToken(AwsError):
    """The session token has expired (the broker must mint a new one)."""


class AwsSignatureMismatch(AwsError):
    """SignatureDoesNotMatch: the secret key or the request signing is wrong."""


def error_fields(body: bytes) -> tuple[str, str]:
    text = body.lstrip()
    if text.startswith(b"{"):
        try:
            data = json.loads(text)
        except ValueError:
            return "", ""
        if isinstance(data, dict):
            kind = str(data.get("__type") or data.get("code") or "")
            message = str(data.get("message") or data.get("Message") or "")
            return kind.rsplit("#", 1)[-1], message
        return "", ""
    try:
        root = safe_parse_xml(body)
    except HttpError:
        return "", ""
    return root.findtext(".//Code") or "", root.findtext(".//Message") or ""


def parse_aws_error(status: int, body: bytes) -> AwsError:
    """Build the error for a non-2xx response (XML query/S3/EC2 or JSON bodies).

    A 401/403 is access denied unless the code says the token expired or the signature is
    wrong; denial codes also count on other statuses (JSON services answer 400).
    """
    code, message = error_fields(body)
    if code in _EXPIRED_CODES:
        return AwsExpiredToken(code, message, status)
    if code in _SIGNATURE_CODES:
        return AwsSignatureMismatch(code, message, status)
    denied = code in _DENIED_CODES or status in (401, 403)
    if not code:
        code = "AccessDenied" if denied else "UnknownError"
    return (AwsAccessDenied if denied else AwsError)(code, message, status)
