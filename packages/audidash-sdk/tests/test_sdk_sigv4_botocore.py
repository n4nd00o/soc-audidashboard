"""Differential test: our SigV4 signer against botocore's ``SigV4Auth`` / ``S3SigV4Auth``.

botocore is a dev-only dependency of the repository (never of the SDK). A fixed timestamp is
injected by patching ``botocore.auth.get_current_datetime``.

Inputs are in canonical encoded form wherever botocore does not re-encode: botocore uses the
URL query exactly as given (no decode/re-encode) and does not unquote S3 paths, so the URL
queries below are already percent-encoded with upper-case hex and sorted-comparable.

Deliberate divergences (not asserted equal):
* our signer decodes and re-encodes the query (``+`` means a space, as AWS decodes it) while
  botocore trusts the caller's encoding;
* our signer refuses headers it owns (Host, X-Amz-Date, X-Amz-Security-Token, Authorization,
  a non-UNSIGNED x-amz-content-sha256) and CR/LF in values, which botocore would sign as given.
"""

import random
import urllib.parse
from datetime import UTC, datetime
from typing import Any
from unittest.mock import patch

import pytest
from audidash_sdk._sigv4 import AwsSession, signing_steps
from botocore.auth import S3SigV4Auth, SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials

NOW = datetime(2026, 11, 29, 12, 34, 56, tzinfo=UTC)
AK, SK = "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
TOKEN = "IQoJb3JpZ2luX2VjEAk/+=sessionTokenValue"  # noqa: S105 - test fixture
FORM = {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"}
EMPTY: dict[str, str] = {}


def botocore_headers(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes,
    region: str,
    service: str,
    token: str | None,
    *,
    unsigned_payload: bool = False,
) -> dict[str, str]:
    request = AWSRequest(method=method, url=url, data=body or None, headers=dict(headers))
    if unsigned_payload:
        request.context["payload_signing_enabled"] = False
    creds = Credentials(AK, SK, token)
    auth_class = S3SigV4Auth if service == "s3" else SigV4Auth
    with patch("botocore.auth.get_current_datetime", return_value=NOW):
        auth_class(creds, service, region).add_auth(request)
    return {k.lower(): str(v) for k, v in request.headers.items()}


def ours(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes,
    region: str,
    service: str,
    token: str | None,
    *,
    unsigned_payload: bool = False,
) -> dict[str, str]:
    sent = dict(headers)
    if unsigned_payload:
        sent["x-amz-content-sha256"] = "UNSIGNED-PAYLOAD"
    session = AwsSession(AK, SK, token)
    steps = signing_steps(method, url, sent, body, region, service, session, NOW)
    return {k.lower(): v for k, v in steps.headers.items()}


def assert_same(*args: Any, unsigned_payload: bool = False) -> None:
    if unsigned_payload:
        # botocore's S3 signer only skips payload signing when a checksum header is present
        args = (*args[:2], {**args[2], "Content-MD5": "abc="}, *args[3:])
    theirs = botocore_headers(*args, unsigned_payload=unsigned_payload)
    mine = ours(*args, unsigned_payload=unsigned_payload)
    assert mine["authorization"] == theirs["authorization"]
    assert mine["x-amz-date"] == theirs["x-amz-date"]
    assert mine.get("x-amz-security-token") == theirs.get("x-amz-security-token")
    if args[5] == "s3":
        assert mine["x-amz-content-sha256"] == theirs["x-amz-content-sha256"]


def q(value: str) -> str:
    return urllib.parse.quote(value, safe="-_.~")


def qp(path: str) -> str:
    return urllib.parse.quote(path, safe="/-_.~")


def form(**pairs: str) -> bytes:
    return "&".join(f"{q(k)}={q(v)}" for k, v in pairs.items()).encode()


# (method, url, headers, body, region, service, token)
CASES: dict[str, tuple[Any, ...]] = {
    "iam-listusers": (
        "POST",
        "https://iam.amazonaws.com/",
        FORM,
        form(Action="ListUsers", Version="2010-05-08"),
        "us-east-1",
        "iam",
        None,
    ),
    "iam-token": (
        "POST",
        "https://iam.amazonaws.com/",
        FORM,
        form(Action="GetAccountSummary", Version="2010-05-08"),
        "us-east-1",
        "iam",
        TOKEN,
    ),
    "ec2-describe": (
        "POST",
        "https://ec2.eu-west-1.amazonaws.com/",
        FORM,
        form(Action="DescribeInstances", Version="2016-11-15", **{"Filter.1.Name": "a b"}),
        "eu-west-1",
        "ec2",
        TOKEN,
    ),
    "sts-identity": (
        "POST",
        "https://sts.us-east-1.amazonaws.com/",
        FORM,
        form(Action="GetCallerIdentity", Version="2011-06-15"),
        "us-east-1",
        "sts",
        None,
    ),
    "sts-token-unicode-body": (
        "POST",
        "https://sts.amazonaws.com/",
        FORM,
        form(Action="AssumeRole", RoleSessionName="sessao-é", Version="2011-06-15"),
        "us-east-1",
        "sts",
        TOKEN,
    ),
    "get-vanilla": (
        "GET",
        "https://example.amazonaws.com/",
        EMPTY,
        b"",
        "us-east-1",
        "service",
        None,
    ),
    "get-query-order": (
        "GET",
        "https://example.amazonaws.com/?Param1=value1&Param2=value2",
        EMPTY,
        b"",
        "us-east-1",
        "service",
        None,
    ),
    "get-empty-query-value": (
        "GET",
        "https://example.amazonaws.com/?Param1=&Param2=x",
        EMPTY,
        b"",
        "us-east-1",
        "service",
        None,
    ),
    "get-duplicate-query-keys": (
        "GET",
        "https://example.amazonaws.com/?a=1&a=2&b=3",
        EMPTY,
        b"",
        "us-east-1",
        "service",
        None,
    ),
    "get-space-path": (
        "GET",
        f"https://example.amazonaws.com{qp('/a b/c')}",
        EMPTY,
        b"",
        "us-east-1",
        "service",
        None,
    ),
    "get-tilde-path": (
        "GET",
        f"https://example.amazonaws.com{qp('/a~b/c')}",
        EMPTY,
        b"",
        "us-east-1",
        "service",
        None,
    ),
    "get-utf8-path": (
        "GET",
        f"https://example.amazonaws.com{qp('/ሴ')}",
        EMPTY,
        b"",
        "us-east-1",
        "service",
        None,
    ),
    "get-slash-dot-slash": (
        "GET",
        "https://example.amazonaws.com/./",
        EMPTY,
        b"",
        "us-east-1",
        "service",
        None,
    ),
    "get-slash-pointless-dot": (
        "GET",
        "https://example.amazonaws.com/./foo",
        EMPTY,
        b"",
        "us-east-1",
        "service",
        None,
    ),
    "get-relative-relative": (
        "GET",
        "https://example.amazonaws.com/foo/bar/../..",
        EMPTY,
        b"",
        "us-east-1",
        "service",
        None,
    ),
    "get-double-slash": (
        "GET",
        "https://example.amazonaws.com//foo//bar/",
        EMPTY,
        b"",
        "us-east-1",
        "service",
        None,
    ),
    "get-encoded-slash": (
        "GET",
        "https://example.amazonaws.com/a%2Fb/c",
        EMPTY,
        b"",
        "us-east-1",
        "service",
        None,
    ),
    "get-empty-query-key": (
        "GET",
        "https://example.amazonaws.com/?=value1",
        EMPTY,
        b"",
        "us-east-1",
        "service",
        None,
    ),
    "get-normalize-path": (
        "GET",
        "https://example.amazonaws.com/./foo/../bar//baz/./",
        EMPTY,
        b"",
        "us-east-1",
        "service",
        None,
    ),
    "get-header-inner-whitespace": (
        "GET",
        "https://example.amazonaws.com/",
        {"My-Header1": "  a   b   c  "},
        b"",
        "us-east-1",
        "service",
        None,
    ),
    "get-header-tab": (
        "GET",
        "https://example.amazonaws.com/",
        {"My-Header1": "a\t\tb"},
        b"",
        "us-east-1",
        "service",
        None,
    ),
    "get-nondefault-port": (
        "GET",
        "https://example.amazonaws.com:8443/",
        EMPTY,
        b"",
        "us-east-1",
        "service",
        None,
    ),
    "post-form-vanilla": (
        "POST",
        "https://example.amazonaws.com/",
        FORM,
        b"Param1=value1",
        "us-east-1",
        "service",
        None,
    ),
    "post-sts-token": (
        "POST",
        "https://example.amazonaws.com/",
        FORM,
        b"Param1=value1",
        "us-east-1",
        "service",
        TOKEN,
    ),
    "post-json": (
        "POST",
        "https://cloudtrail.us-east-1.amazonaws.com/",
        {"Content-Type": "application/x-amz-json-1.1", "X-Amz-Target": "A.B.DescribeTrails"},
        b'{"includeShadowTrails": true}',
        "us-east-1",
        "cloudtrail",
        TOKEN,
    ),
    "s3-get-object-range": (
        "GET",
        "https://examplebucket.s3.amazonaws.com/test.txt",
        {"Range": "bytes=0-9"},
        b"",
        "us-east-1",
        "s3",
        None,
    ),
    "s3-lifecycle": (
        "GET",
        "https://examplebucket.s3.amazonaws.com/?lifecycle",
        EMPTY,
        b"",
        "us-east-1",
        "s3",
        None,
    ),
    "s3-policy-token": (
        "GET",
        "https://my-bucket.s3.eu-west-1.amazonaws.com/?policy",
        EMPTY,
        b"",
        "eu-west-1",
        "s3",
        TOKEN,
    ),
    "s3-path-style-dotted": (
        "GET",
        "https://s3.us-east-1.amazonaws.com/my.dotted.bucket?acl",
        EMPTY,
        b"",
        "us-east-1",
        "s3",
        None,
    ),
    "s3-key-with-space-and-unicode": (
        "GET",
        f"https://my-bucket.s3.amazonaws.com{qp('/dir one/é~.txt')}",
        EMPTY,
        b"",
        "us-east-1",
        "s3",
        None,
    ),
    "s3-encoded-slash-in-key": (
        "GET",
        "https://my-bucket.s3.amazonaws.com/a%2Fb",
        EMPTY,
        b"",
        "us-east-1",
        "s3",
        None,
    ),
    "s3-double-slash-not-normalised": (
        "GET",
        "https://my-bucket.s3.amazonaws.com//a/./b",
        EMPTY,
        b"",
        "us-east-1",
        "s3",
        None,
    ),
    "s3-subresource-with-value": (
        "GET",
        "https://my-bucket.s3.amazonaws.com/?versions&prefix=a%2Fb&max-keys=5",
        EMPTY,
        b"",
        "us-east-1",
        "s3",
        TOKEN,
    ),
    "s3-put-body-signed": (
        "POST",
        "https://my-bucket.s3.amazonaws.com/?delete",
        {"Content-MD5": "abc="},
        b"<Delete/>",
        "us-east-1",
        "s3",
        None,
    ),
}


@pytest.mark.parametrize("name", sorted(CASES))
def test_signature_matches_botocore(name: str) -> None:
    assert_same(*CASES[name])


@pytest.mark.parametrize(
    "name", ["s3-get-object-range", "s3-lifecycle", "s3-policy-token", "s3-put-body-signed"]
)
def test_unsigned_payload_matches_botocore_for_s3(name: str) -> None:
    assert_same(*CASES[name], unsigned_payload=True)


# ---- seeded fuzz ----------------------------------------------------------------------------

_SEGMENTS = ["a", "b c", "~x", "é", "..", ".", "", "a%2Fb", "x-y_z.w", "日本", "%25", "A B"]
_VALUES = ["", "v", "a b", "é", "~", "a/b", "x=y", "1&2", "%", "+"]
_SERVICES = [("iam", "us-east-1"), ("ec2", "eu-west-1"), ("sts", "us-east-1"), ("rds", "sa-east-1")]


def _fuzz_case(rng: random.Random) -> tuple[Any, ...]:
    service, region = rng.choice(_SERVICES)
    raw = "/".join(rng.choice(_SEGMENTS) for _ in range(rng.randint(0, 5)))
    # canonical encoded form: botocore does not re-encode what it is given
    path = "/" + "/".join(
        seg if "%" in seg and seg.startswith(("a%2F", "%25")) else q(seg) for seg in raw.split("/")
    )
    pairs = sorted(
        (q(rng.choice(_VALUES)), q(rng.choice(_VALUES))) for _ in range(rng.randint(0, 3))
    )
    query = "&".join(f"{k}={v}" for k, v in pairs)
    url = f"https://{service}.{region}.amazonaws.com{path}" + (f"?{query}" if query else "")
    headers = {
        f"X-Fuzz-{n}": " ".join(rng.choice(["a", "b", "é"]) for _ in range(3))
        for n in range(rng.randint(0, 2))
    }
    body = form(Action="X", Version="1", Value=rng.choice(_VALUES)) if rng.random() < 0.5 else b""
    method = "POST" if body else "GET"
    return (
        method,
        url,
        headers | (FORM if body else {}),
        body,
        region,
        service,
        rng.choice([None, TOKEN]),
    )


def test_seeded_fuzz_matches_botocore() -> None:
    rng = random.Random(20261129)  # noqa: S311 - deterministic test input
    for _ in range(250):
        case = _fuzz_case(rng)
        assert_same(*case)


def test_s3_fuzz_matches_botocore() -> None:
    rng = random.Random(7)  # noqa: S311 - deterministic test input
    for _ in range(100):
        key = "/".join(
            q(rng.choice(["a", "b c", "é", "~", "x.y", ""])) for _ in range(rng.randint(0, 4))
        )
        sub = rng.choice(["", "?policy", "?acl", "?versioning", "?publicAccessBlock"])
        url = f"https://my-bucket.s3.us-east-1.amazonaws.com/{key}{sub}"
        assert_same("GET", url, {}, b"", "us-east-1", "s3", rng.choice([None, TOKEN]))


def test_multiline_header_values_are_refused_unlike_botocore() -> None:
    """Deliberate divergence (``get-header-value-multiline`` of the AWS suite): obs-fold
    values contain CR/LF, which would allow header injection, so the signer refuses them."""
    with pytest.raises(ValueError, match="control"):
        ours("GET", "https://example.amazonaws.com/", {"My-Header1": "value1\n  value2"}, b"",
             "us-east-1", "service", None)  # fmt: skip
