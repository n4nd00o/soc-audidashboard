"""AWS Signature Version 4 with ``hmac``/``hashlib`` only."""

import hashlib
import hmac
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime

__all__ = ["UNSIGNED_PAYLOAD", "AwsSession", "SigningSteps", "sign", "signing_steps"]

_ALGORITHM = "AWS4-HMAC-SHA256"
_UNRESERVED = "-_.~"
_PAYLOAD_HEADER = "x-amz-content-sha256"
UNSIGNED_PAYLOAD = "UNSIGNED-PAYLOAD"
# Set by the signer itself: a caller-supplied value could contradict what is signed.
_SIGNER_HEADERS = frozenset({"host", "x-amz-date", "x-amz-security-token", "authorization"})


@dataclass(frozen=True)
class AwsSession:
    """Short-lived AWS credentials and the regions to audit. ``repr`` masks the secrets."""

    access_key_id: str
    secret_access_key: str = field(repr=False)
    session_token: str | None = field(default=None, repr=False)
    regions: tuple[str, ...] = ()

    def __repr__(self) -> str:
        token = "***" if self.session_token else None
        return (
            f"AwsSession(access_key_id={self.access_key_id!r}, secret_access_key='***', "
            f"session_token={token!r}, regions={self.regions!r})"
        )

    __str__ = __repr__


@dataclass(frozen=True)
class SigningSteps:
    """Every intermediate value of one signature (the SigV4 test suite checks them)."""

    canonical_request: str
    string_to_sign: str
    signature: str
    headers: dict[str, str]


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hmac(key: bytes, text: str) -> bytes:
    return hmac.new(key, text.encode("utf-8"), hashlib.sha256).digest()


def _encode(text: str) -> str:
    return urllib.parse.quote(text, safe=_UNRESERVED)


def _canonical_path(raw_path: str, service: str) -> str:
    if service == "s3":  # S3 is encoded once, segment by segment, and not normalised
        segments = (_encode(urllib.parse.unquote(part)) for part in (raw_path or "/").split("/"))
        return "/".join(segments)
    kept: list[str] = []
    for segment in raw_path.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if kept:
                kept.pop()
            continue
        kept.append(segment)
    path = "/" + "/".join(kept)
    if kept and raw_path.endswith("/"):
        path += "/"
    return urllib.parse.quote(path, safe="/" + _UNRESERVED)  # second encoding pass


def _canonical_query(raw_query: str) -> str:
    pairs = []
    for item in raw_query.split("&"):
        if not item:
            continue
        name, _, value = item.partition("=")
        pairs.append(
            (
                _encode(urllib.parse.unquote_plus(name)),
                _encode(urllib.parse.unquote_plus(value)),
            )
        )
    return "&".join(f"{name}={value}" for name, value in sorted(pairs))


def _host_header(parts: urllib.parse.SplitResult) -> str:
    host = (parts.hostname or "").lower()
    return f"{host}:{parts.port}" if parts.port not in (None, 443) else host


def _collapse(value: str) -> str:
    return " ".join(value.split())


def _checked_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """A copy of the caller's headers, refusing what the signer sets and ambiguous input."""
    out: dict[str, str] = {}
    seen: set[str] = set()
    for key, value in headers.items():
        name = key.lower()
        if name in seen:
            raise ValueError("duplicate header (names differ only in case)")
        seen.add(name)
        if name in _SIGNER_HEADERS:
            raise ValueError(f"header {name} is set by the signer")
        if name == _PAYLOAD_HEADER and value != UNSIGNED_PAYLOAD:
            raise ValueError(f"header {_PAYLOAD_HEADER} may only be {UNSIGNED_PAYLOAD}")
        if any((ord(ch) < 32 and ch != "	") or ord(ch) == 127 for ch in key + value):
            raise ValueError("control character in a header")
        out[key] = value
    return out


def signing_steps(
    method: str,
    url: str,
    headers: Mapping[str, str],
    body: bytes,
    region: str,
    service: str,
    creds: AwsSession,
    now: datetime,
) -> SigningSteps:
    """Sign a request; the result carries the final headers and every intermediate value."""
    if now.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    moment = now.astimezone(UTC)
    amz_date = moment.strftime("%Y%m%dT%H%M%SZ")
    date = amz_date[:8]
    parts = urllib.parse.urlsplit(url)

    out = _checked_headers(headers)
    lowered = {key.lower() for key in out}
    out["Host"] = _host_header(parts)
    out["X-Amz-Date"] = amz_date
    if creds.session_token:
        out["X-Amz-Security-Token"] = creds.session_token
    if _PAYLOAD_HEADER in lowered:
        payload_hash = UNSIGNED_PAYLOAD
    else:
        payload_hash = _sha256_hex(body)
        if service == "s3":
            out[_PAYLOAD_HEADER] = payload_hash

    canonical = {key.lower(): _collapse(value) for key, value in out.items()}
    canonical.pop("authorization", None)
    names = sorted(canonical)
    signed_headers = ";".join(names)
    canonical_request = "\n".join(
        [
            method.upper(),
            _canonical_path(parts.path, service),
            _canonical_query(parts.query),
            "".join(f"{name}:{canonical[name]}\n" for name in names),
            signed_headers,
            payload_hash,
        ]
    )
    scope = f"{date}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join(
        [_ALGORITHM, amz_date, scope, _sha256_hex(canonical_request.encode("utf-8"))]
    )
    key = _hmac(("AWS4" + creds.secret_access_key).encode("utf-8"), date)
    for part in (region, service, "aws4_request"):
        key = _hmac(key, part)
    signature = hmac.new(key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    out["Authorization"] = (
        f"{_ALGORITHM} Credential={creds.access_key_id}/{scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    return SigningSteps(canonical_request, string_to_sign, signature, out)


def sign(
    method: str,
    url: str,
    headers: Mapping[str, str],
    body: bytes,
    region: str,
    service: str,
    creds: AwsSession,
    now: datetime,
) -> dict[str, str]:
    """The headers to send: the given ones plus Host, X-Amz-Date, the session token (when
    there is one), ``x-amz-content-sha256`` (S3) and Authorization."""
    return signing_steps(method, url, headers, body, region, service, creds, now).headers
