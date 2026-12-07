"""AWS helpers (stdlib only): SigV4 signing and the query, JSON 1.1 and S3 protocols.

Plugins only read: ``query_api`` / ``json_api`` refuse any action but List*, Get*, Describe* and
``GenerateCredentialReport``, and ``s3_get`` only issues GETs. The session comes from the
``aws_session`` credential. Signed requests go only to ``{service}.{region}.amazonaws.com`` and
``{service}.amazonaws.com``; S3 is always path-style, so a bucket name never becomes a host name.
"""

import json
import re
import time
import urllib.parse
import xml.etree.ElementTree as ET  # noqa: S405  # nosec B405
from collections.abc import Callable, Iterator, Mapping
from datetime import UTC, datetime
from typing import Any

from audidash_sdk._aws_actions import check_broker_call, check_read
from audidash_sdk._aws_errors import (
    THROTTLE_CODES,
    AwsAccessDenied,
    AwsError,
    AwsExpiredToken,
    AwsSignatureMismatch,
    error_fields,
    parse_aws_error,
)
from audidash_sdk._credentials import (
    check_not_expired,
    credential_dict,
    optional_string,
    string_field,
)
from audidash_sdk._retry import MAX_ATTEMPTS, RETRY_BUDGET_S, is_retryable_status, retry_delay
from audidash_sdk._sigv4 import AwsSession, SigningSteps, sign, signing_steps
from audidash_sdk.errors import (
    CredentialError,
    HostNotAllowed,
    PaginationLimit,
    TransportError,
)
from audidash_sdk.http import AWS_HOSTS, HttpClient, Response, json_object, safe_parse_xml

__all__ = [
    "AwsAccessDenied",
    "AwsClient",
    "AwsError",
    "AwsExpiredToken",
    "AwsSession",
    "AwsSignatureMismatch",
    "SigningSteps",
    "aws_query",
    "aws_session_from_input",
    "endpoint_host",
    "is_bucket_name",
    "parse_aws_error",
    "sign",
    "signing_steps",
]

_GLOBAL_SERVICES = frozenset({"iam", "route53", "cloudfront", "organizations"})
_GLOBAL_REGION = "us-east-1"
_REGION = re.compile(r"[a-z]{2}(-[a-z]+)+-\d")
_SERVICE = re.compile(r"[a-z0-9-]{2,40}")
# Old us-east-1 buckets may have upper case, underscores and up to 255 characters.
_BUCKET = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{1,253}[A-Za-z0-9]")
_S3_SUBRESOURCES = frozenset(
    {
        "",
        "acl",
        "policy",
        "policyStatus",
        "publicAccessBlock",
        "encryption",
        "location",
        "versioning",
        "logging",
        "lifecycle",
        "cors",
        "tagging",
        "replication",
        "website",
        "notification",
        "ownershipControls",
        "accelerate",
        "requestPayment",
        "object-lock",
    }
)
_DEFAULT_MAX_PAGES = 50
_DEFAULT_MAX_TOTAL_BYTES = 64 * 1024 * 1024
_QUERY_CONTENT_TYPE = "application/x-www-form-urlencoded; charset=utf-8"


def _check_region(region: str) -> str:
    if not _REGION.fullmatch(region):
        raise ValueError("invalid AWS region")
    return region


def is_bucket_name(name: str) -> bool:
    """True for a name ``s3_get`` accepts."""
    return _BUCKET.fullmatch(name) is not None


def endpoint_host(service: str, region: str) -> tuple[str, str]:
    """``(host, signing region)``: global services use one host and sign for us-east-1."""
    if not _SERVICE.fullmatch(service):
        raise ValueError("invalid AWS service name")
    _check_region(region)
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
    """The ``aws_session`` credential of the run payload (dict or its JSON string).

    An optional ``expires_at`` (epoch seconds or ISO-8601) is checked before any request.
    """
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
    """The continuation token, read only from the ``*Result`` element (or the root for
    protocols without one, such as EC2): a ``Marker`` nested inside a member is data."""
    scope = next((child for child in root if child.tag.endswith("Result")), root)
    marker = scope.findtext("Marker")
    if marker and scope.findtext("IsTruncated") != "false":
        return "Marker", marker
    for tag in ("NextToken", "nextToken"):
        token = scope.findtext(tag)
        if token:
            return "NextToken", token
    return None


def _throttled(response: Response) -> bool:
    if is_retryable_status(response.status):
        return True
    if response.status < 400:
        return False
    return error_fields(response.body)[0] in THROTTLE_CODES


class AwsClient:
    """Signed, read-only calls with one session. ``now`` and ``sleep`` are injectable."""

    def __init__(
        self,
        session: AwsSession,
        *,
        http: HttpClient | None = None,
        now: Callable[[], datetime] | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._session = session
        self._http = http or HttpClient(AWS_HOSTS)
        self._now = now or (lambda: datetime.now(UTC))
        self._sleep = sleep
        self._clock = clock

    def _exchange(
        self,
        method: str,
        host: str,
        path_query: str,
        headers: Mapping[str, str],
        body: bytes,
        region: str,
        service: str,
    ) -> Response:
        """Sign and send, retrying throttling, 5xx (not 501/505) and transport errors."""
        url = f"https://{host}{path_query}"
        started = self._clock()
        last: Response | None = None
        for attempt in range(MAX_ATTEMPTS):
            signed = sign(method, url, headers, body, region, service, self._session, self._now())
            retry_after: str | None = None
            try:
                response = self._http.request(
                    method, url, signed, body or None, allowed_hosts=(host,)
                )
            except TransportError:
                if attempt == MAX_ATTEMPTS - 1:
                    raise
            else:
                last = response
                if not _throttled(response) or attempt == MAX_ATTEMPTS - 1:
                    return response
                retry_after = response.headers.get("retry-after")
            delay = retry_delay(retry_after, attempt)
            if self._clock() - started + delay > RETRY_BUDGET_S:
                if last is not None:
                    return last
                raise TransportError("retry budget exhausted")
            self._sleep(delay)
        raise TransportError("retries exhausted")  # pragma: no cover - the loop returns

    def _send(
        self,
        method: str,
        host: str,
        path_query: str,
        headers: Mapping[str, str],
        body: bytes,
        region: str,
        service: str,
    ) -> Response:
        response = self._exchange(method, host, path_query, headers, body, region, service)
        if not 200 <= response.status < 300:
            raise parse_aws_error(response.status, response.body)
        return response

    def _host(self, service: str, region: str, override: str | None) -> tuple[str, str]:
        host, sign_region = endpoint_host(service, region)
        if override is not None:
            allowed = {f"{service}.{region}.amazonaws.com", f"{service}.amazonaws.com"}
            if override not in allowed:
                raise HostNotAllowed("host does not match the service and region")
            host = override
        return host, sign_region

    def _query(
        self,
        service: str,
        region: str,
        action: str,
        params: Mapping[str, str],
        version: str,
        host: str | None,
    ) -> tuple[ET.Element, int]:
        target, sign_region = self._host(service, region, host)
        form = {"Action": action, "Version": version, **params}
        body = urllib.parse.urlencode(form, quote_via=urllib.parse.quote).encode("utf-8")
        response = self._send(
            "POST", target, "/", {"Content-Type": _QUERY_CONTENT_TYPE}, body, sign_region, service
        )
        return safe_parse_xml(response.body), len(response.body)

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
        check_read(action, params)
        return self._query(service, region, action, params, version, host)[0]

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
        max_total_bytes: int = _DEFAULT_MAX_TOTAL_BYTES,
    ) -> Iterator[ET.Element]:
        """Every page of a call: follows ``Marker`` (``IsTruncated``) and ``NextToken``.

        Raises :class:`PaginationLimit` (never a silently partial listing) when more pages
        remain after ``max_pages``, when a token repeats, or when the pages exceed the byte cap.
        """
        check_read(action, params)
        current = dict(params)
        seen_tokens: set[str] = set()
        total = 0
        for _ in range(max_pages):
            root, size = self._query(service, region, action, current, version, host)
            total += size
            if total > max_total_bytes:
                raise PaginationLimit(f"pages add up to more than {max_total_bytes} bytes")
            yield root
            following = _next_token(root)
            if following is None:
                return
            if following[1] in seen_tokens:
                raise PaginationLimit("pagination loop: a continuation token repeated")
            seen_tokens.add(following[1])
            current = {**params, following[0]: following[1]}
        raise PaginationLimit(f"more than {max_pages} pages")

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
        check_read(target)
        endpoint, sign_region = self._host(service, region, host)
        headers = {
            "Content-Type": f"application/x-amz-json-{json_version}",
            "X-Amz-Target": target,
        }
        body = json.dumps(dict(payload)).encode("utf-8")
        response = self._send("POST", endpoint, "/", headers, body, sign_region, service)
        return json_object(response)

    def _s3(self, bucket: str, subresource: str, region: str, key: str) -> Response:
        quoted_key = urllib.parse.quote(key, safe="/-_.~")
        path = f"/{bucket}" + (f"/{quoted_key}" if key else "")
        query = f"?{subresource}" if subresource else ""
        host = f"s3.{region}.amazonaws.com"
        return self._exchange("GET", host, path + query, {}, b"", region, "s3")

    def s3_get(
        self, bucket: str, subresource: str = "", *, region: str = "us-east-1", key: str = ""
    ) -> Response:
        """GET a bucket (or object) read-only subresource such as ``policy`` or
        ``publicAccessBlock`` (only the names in ``_S3_SUBRESOURCES`` are accepted).

        Always path-style (``s3.{region}.amazonaws.com/{bucket}``). A bucket in another region
        answers 301 with ``x-amz-bucket-region``: the call is retried once there.
        """
        if not is_bucket_name(bucket):
            raise ValueError("invalid bucket name")
        if subresource not in _S3_SUBRESOURCES:
            raise ValueError("S3 subresource is not on the read-only allowlist")
        _check_region(region)
        response = self._s3(bucket, subresource, region, key)
        actual = response.headers.get("x-amz-bucket-region", "")
        moved = response.status == 301 and "location" not in response.headers
        if moved and _REGION.fullmatch(actual) and actual != region:
            response = self._s3(bucket, subresource, actual, key)
        if not 200 <= response.status < 300:
            raise parse_aws_error(response.status, response.body)
        return response

    def s3_list_buckets(self, *, region: str = _GLOBAL_REGION) -> ET.Element:
        """``ListBuckets`` (GET ``/`` on the regional S3 endpoint): the parsed XML root."""
        _check_region(region)
        response = self._exchange("GET", f"s3.{region}.amazonaws.com", "/", {}, b"", region, "s3")
        if not 200 <= response.status < 300:
            raise parse_aws_error(response.status, response.body)
        return safe_parse_xml(response.body)


def aws_query(
    session: AwsSession,
    service: str,
    region: str,
    action: str,
    params: Mapping[str, str],
    version: str,
    *,
    host: str | None = None,
    http: HttpClient | None = None,
    now: Callable[[], datetime] | None = None,
) -> ET.Element:
    """The core token broker's signed STS calls: ``GetSessionToken``, ``AssumeRole`` and
    ``GetCallerIdentity``. Anything else raises ValueError."""
    check_broker_call(service, action, params)
    client = AwsClient(session, http=http, now=now)
    return client._query(service, region, action, params, version, host)[0]
