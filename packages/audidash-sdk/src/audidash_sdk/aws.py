"""AWS helpers (stdlib only): SigV4 signing and the query, JSON 1.1 and S3 protocols.

Plugins only read: ``query_api`` / ``json_api`` / ``s3_get`` issue List*, Get* and Describe*
style calls. The session comes from the ``aws_session`` credential.
"""

import json
import re
import urllib.parse
import xml.etree.ElementTree as ET  # noqa: S405  # nosec B405
from collections.abc import Callable, Iterator, Mapping
from datetime import UTC, datetime
from typing import Any

from audidash_sdk._credentials import (
    check_not_expired,
    credential_dict,
    optional_string,
    string_field,
)
from audidash_sdk._sigv4 import AwsSession, SigningSteps, sign, signing_steps
from audidash_sdk.errors import CloudAccessDenied, CredentialError, HttpError
from audidash_sdk.http import AWS_HOSTS, HttpClient, Response, json_object, safe_parse_xml

__all__ = [
    "AwsAccessDenied",
    "AwsClient",
    "AwsError",
    "AwsSession",
    "SigningSteps",
    "aws_session_from_input",
    "endpoint_host",
    "parse_aws_error",
    "sign",
    "signing_steps",
]

_GLOBAL_SERVICES = frozenset({"iam", "route53", "cloudfront", "organizations"})
_GLOBAL_REGION = "us-east-1"
_DENIED_CODES = frozenset(
    {
        "AccessDenied",
        "AccessDeniedException",
        "UnauthorizedOperation",
        "UnauthorizedAccess",
        "Forbidden",
    }
)
_MAX_MESSAGE = 300
_DEFAULT_MAX_PAGES = 50
_BUCKET = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_QUERY_CONTENT_TYPE = "application/x-www-form-urlencoded; charset=utf-8"


class AwsError(HttpError):
    """An AWS error response: ``code`` and ``message`` are the provider's own."""

    def __init__(self, code: str, message: str, status: int = 0) -> None:
        self.code = code
        self.message = message[:_MAX_MESSAGE]
        super().__init__(status, f"{code}: {self.message}")


class AwsAccessDenied(AwsError, CloudAccessDenied):
    """AccessDenied, UnauthorizedOperation and friends."""


def _error_fields(body: bytes) -> tuple[str, str]:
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
    """Build the error for a non-2xx response (XML query/S3/EC2 or JSON bodies)."""
    code, message = _error_fields(body)
    denied = code in _DENIED_CODES or (not code and status == 403)
    if not code:
        code = "AccessDenied" if denied else "UnknownError"
    return (AwsAccessDenied if denied else AwsError)(code, message, status)


def endpoint_host(service: str, region: str) -> tuple[str, str]:
    """``(host, signing region)``: global services use one host and sign for us-east-1."""
    if service in _GLOBAL_SERVICES:
        return f"{service}.amazonaws.com", _GLOBAL_REGION
    return f"{service}.{region}.amazonaws.com", region


def _string_list(value: Any, name: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(r, str) and r for r in value):
        raise CredentialError(f"credential {name}: field regions must be a list of strings")
    return tuple(value)


def aws_session_from_input(data: Mapping[str, Any]) -> AwsSession:
    """The ``aws_session`` credential of the run payload (dict or its JSON string)."""
    name = "aws_session"
    value = credential_dict(data, name)
    expires = value.get("expires_at")
    if expires is not None:
        if isinstance(expires, bool) or not isinstance(expires, str | int | float):
            raise CredentialError(f"credential {name}: field expires_at is invalid")
        check_not_expired(expires, name)
    return AwsSession(
        string_field(value, "access_key_id", name),
        string_field(value, "secret_access_key", name),
        optional_string(value, "session_token", name),
        _string_list(value.get("regions"), name),
    )


def _next_token(root: ET.Element) -> tuple[str, str] | None:
    marker = root.findtext(".//Marker")
    if marker and root.findtext(".//IsTruncated") != "false":
        return "Marker", marker
    for tag in ("NextToken", "nextToken"):
        token = root.findtext(f".//{tag}")
        if token:
            return "NextToken", token
    return None


class AwsClient:
    """Signed, read-only calls with one session. ``now`` is injectable for tests."""

    def __init__(
        self,
        session: AwsSession,
        *,
        http: HttpClient | None = None,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        self._session = session
        self._http = http or HttpClient(AWS_HOSTS)
        self._now = now or (lambda: datetime.now(UTC))

    def _send(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes,
        region: str,
        service: str,
    ) -> Response:
        signed = sign(method, url, headers, body, region, service, self._session, self._now())
        response = self._http.request(method, url, signed, body or None)
        if not 200 <= response.status < 300:
            raise parse_aws_error(response.status, response.body)
        return response

    def query_api(
        self,
        service: str,
        region: str,
        action: str,
        params: Mapping[str, str],
        version: str,
        *,
        host: str | None = None,
    ) -> ET.Element:
        """One call of the query protocol (IAM, EC2, STS, RDS...); the parsed XML root."""
        default_host, sign_region = endpoint_host(service, region)
        form = {"Action": action, "Version": version, **params}
        body = urllib.parse.urlencode(form, quote_via=urllib.parse.quote).encode("utf-8")
        url = f"https://{host or default_host}/"
        response = self._send(
            "POST", url, {"Content-Type": _QUERY_CONTENT_TYPE}, body, sign_region, service
        )
        return safe_parse_xml(response.body)

    def query_api_pages(
        self,
        service: str,
        region: str,
        action: str,
        params: Mapping[str, str],
        version: str,
        *,
        host: str | None = None,
        max_pages: int = _DEFAULT_MAX_PAGES,
    ) -> Iterator[ET.Element]:
        """Every page of a call: follows ``Marker`` (``IsTruncated``) and ``NextToken``."""
        current = dict(params)
        seen_tokens: set[str] = set()
        for _ in range(max_pages):
            root = self.query_api(service, region, action, current, version, host=host)
            yield root
            following = _next_token(root)
            if following is None or following[1] in seen_tokens:
                return
            seen_tokens.add(following[1])
            current = {**params, following[0]: following[1]}

    def json_api(
        self,
        service: str,
        region: str,
        target: str,
        payload: Mapping[str, Any],
        *,
        json_version: str = "1.1",
        host: str | None = None,
    ) -> dict[str, Any]:
        """One call of an ``X-Amz-Target`` JSON service (CloudTrail, KMS...)."""
        default_host, sign_region = endpoint_host(service, region)
        headers = {
            "Content-Type": f"application/x-amz-json-{json_version}",
            "X-Amz-Target": target,
        }
        body = json.dumps(dict(payload)).encode("utf-8")
        response = self._send(
            "POST", f"https://{host or default_host}/", headers, body, sign_region, service
        )
        return json_object(response)

    def s3_get(
        self, bucket: str, subresource: str = "", *, region: str = "us-east-1", key: str = ""
    ) -> Response:
        """GET a bucket (or object) subresource such as ``policy`` or ``publicAccessBlock``.

        Buckets whose name has no dot use the virtual-host style, the others the path style.
        """
        if not _BUCKET.match(bucket):
            raise ValueError("invalid bucket name")
        quoted_key = urllib.parse.quote(key, safe="/-_.~")
        if "." in bucket:
            host = f"s3.{region}.amazonaws.com"
            path = f"/{bucket}" + (f"/{quoted_key}" if key else "")
        else:
            host, path = f"{bucket}.s3.{region}.amazonaws.com", f"/{quoted_key}"
        query = f"?{subresource}" if subresource else ""
        return self._send("GET", f"https://{host}{path}{query}", {}, b"", region, "s3")
