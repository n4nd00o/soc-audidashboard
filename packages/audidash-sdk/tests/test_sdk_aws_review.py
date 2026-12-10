import urllib.parse
from datetime import UTC, datetime
from typing import Any

import pytest
from audidash_sdk.aws import (
    AwsAccessDenied,
    AwsClient,
    AwsError,
    AwsExpiredToken,
    AwsSession,
    AwsSignatureMismatch,
    aws_query,
    endpoint_host,
    parse_aws_error,
)
from audidash_sdk.errors import HostNotAllowed, TransportError
from audidash_sdk.http import Response
from tls_fixture import FakeServer, Reply, Seen, fixture_mode, tls_server  # noqa: F401

NOW = datetime(2026, 11, 29, 12, 0, 0, tzinfo=UTC)
SESSION = AwsSession("AKIDTEST", "SECRETKEYVALUE", "TOKENVALUE123", ("us-east-1",))


class Sleeps:
    def __init__(self) -> None:
        self.calls: list[float] = []

    def __call__(self, seconds: float) -> None:
        self.calls.append(seconds)


def aws(sleeps: Sleeps | None = None, **kwargs: Any) -> AwsClient:
    return AwsClient(SESSION, now=lambda: NOW, sleep=sleeps or Sleeps(), **kwargs)


def err(code: str, message: str = "m") -> bytes:
    return f"<Error><Code>{code}</Code><Message>{message}</Message></Error>".encode()


# ---- input validation -----------------------------------------------------------------------


@pytest.mark.parametrize(
    "region",
    [
        "",
        "us-east",
        "US-EAST-1",
        "us-east-1.evil.com",
        "us-east-1/../x",
        "a-b-1",
        "us_east_1",
        "us-east-12",
    ],
)
def test_invalid_regions_are_rejected_before_any_request(
    fixture_mode: FakeServer, region: str
) -> None:
    with pytest.raises(ValueError, match="region"):
        aws().query_api("ec2", region, "DescribeRegions", {}, "v")
    with pytest.raises(ValueError, match="region"):
        endpoint_host("ec2", region)
    assert fixture_mode.seen == []


@pytest.mark.parametrize("region", ["us-east-1", "eu-west-3", "ap-southeast-2", "us-gov-west-1"])
def test_valid_regions_are_accepted(region: str) -> None:
    assert endpoint_host("ec2", region)[0] == f"ec2.{region}.amazonaws.com"


@pytest.mark.parametrize(
    "service", ["", "a", "EC2", "ec2.evil", "ec2/x", "x" * 41, "ec 2", "ec2@evil"]
)
def test_invalid_services_are_rejected(service: str) -> None:
    with pytest.raises(ValueError, match="service"):
        endpoint_host(service, "us-east-1")


@pytest.mark.parametrize(
    "subresource", ["delete", "uploads?x=1", "policy&acl", "../x", "acl\r\nX: y", "POLICY", " acl"]
)
def test_s3_subresources_outside_the_allowlist_are_rejected(
    fixture_mode: FakeServer, subresource: str
) -> None:
    with pytest.raises(ValueError, match="subresource"):
        aws().s3_get("my-bucket", subresource)
    assert fixture_mode.seen == []


@pytest.mark.parametrize(
    "subresource",
    ["", "acl", "policy", "policyStatus", "publicAccessBlock", "encryption", "location",
     "versioning", "logging", "lifecycle", "tagging", "ownershipControls"],
)  # fmt: skip
def test_s3_read_only_subresources_are_accepted(fixture_mode: FakeServer, subresource: str) -> None:
    fixture_mode.route("/my-bucket", Reply(200, b"<R/>"))
    aws().s3_get("my-bucket", subresource)


def test_bucket_names_must_fullmatch_with_no_trailing_newline() -> None:
    with pytest.raises(ValueError, match="bucket"):
        aws().s3_get("my-bucket\n")


def test_signed_requests_go_only_to_the_expected_aws_hosts(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/", Reply(200, b"<R/>"))
    for host in ("evil.amazonaws.com", "iam.amazonaws.com.evil.io", "s3.amazonaws.com"):
        with pytest.raises(HostNotAllowed):
            aws().query_api("ec2", "us-east-1", "GetA", {}, "v", host=host)
    aws().query_api("ec2", "us-east-1", "GetA", {}, "v", host="ec2.amazonaws.com")
    aws().query_api("ec2", "us-east-1", "GetA", {}, "v", host="ec2.us-east-1.amazonaws.com")
    assert len(fixture_mode.seen) == 2


# ---- retry and error semantics --------------------------------------------------------------


@pytest.mark.parametrize(
    ("status", "code"),
    [(400, "Throttling"), (400, "ThrottlingException"), (503, "RequestLimitExceeded"),
     (503, "SlowDown"), (500, "InternalError"), (503, "ServiceUnavailable")],
)  # fmt: skip
def test_throttling_and_server_errors_are_retried(
    fixture_mode: FakeServer, status: int, code: str
) -> None:
    replies = iter([Reply(status, err(code)), Reply(status, err(code)), Reply(200, b"<R/>")])
    fixture_mode.route("/", lambda _s: next(replies))
    sleeps = Sleeps()
    root = aws(sleeps).query_api("ec2", "us-east-1", "GetA", {}, "v")
    assert root.tag == "R"
    assert len(fixture_mode.seen) == 3
    assert len(sleeps.calls) == 2 and all(0 < d <= 3 for d in sleeps.calls)
    # each attempt is signed afresh with the (injected) clock
    assert all("authorization" in seen.headers for seen in fixture_mode.seen)


def test_persistent_throttling_stops_after_three_tries(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/", Reply(400, err("Throttling", "slow down")))
    with pytest.raises(AwsError) as caught:
        aws().query_api("ec2", "us-east-1", "GetA", {}, "v")
    assert caught.value.code == "Throttling"
    assert len(fixture_mode.seen) == 3


@pytest.mark.parametrize("status", [501, 505])
def test_501_and_505_are_not_retried(fixture_mode: FakeServer, status: int) -> None:
    fixture_mode.route("/", Reply(status, err("NotImplemented")))
    with pytest.raises(AwsError):
        aws().query_api("ec2", "us-east-1", "GetA", {}, "v")
    assert len(fixture_mode.seen) == 1


def test_other_client_errors_are_not_retried(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/", Reply(400, err("ValidationError")))
    with pytest.raises(AwsError):
        aws().query_api("ec2", "us-east-1", "GetA", {}, "v")
    assert len(fixture_mode.seen) == 1


def test_transport_errors_are_retried() -> None:
    class Flaky:
        calls = 0

        def request(self, *_a: Any, **_k: Any) -> Response:
            Flaky.calls += 1
            if Flaky.calls < 3:
                raise TransportError("reset")
            return Response(200, {}, b"<R/>")

    client = AwsClient(SESSION, http=Flaky(), now=lambda: NOW, sleep=Sleeps())  # type: ignore[arg-type]
    assert client.query_api("ec2", "us-east-1", "GetA", {}, "v").tag == "R"
    assert Flaky.calls == 3


def test_a_retry_budget_is_respected(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/", Reply(503, err("SlowDown")))
    ticks = iter([0.0, 0.0, 9.9, 30.0])
    client = AwsClient(SESSION, now=lambda: NOW, sleep=Sleeps(), clock=lambda: next(ticks))
    with pytest.raises(AwsError):
        client.query_api("ec2", "us-east-1", "GetA", {}, "v")
    assert len(fixture_mode.seen) == 2


@pytest.mark.parametrize(
    ("status", "code", "kind"),
    [
        (403, "AccessDenied", AwsAccessDenied),
        (403, "AuthFailure", AwsAccessDenied),
        (403, "UnauthorizedAccess", AwsAccessDenied),
        (400, "UnauthorizedAccess", AwsAccessDenied),
        (403, "InvalidClientTokenId", AwsAccessDenied),
        (401, "SomethingElse", AwsAccessDenied),
        (403, "ExpiredToken", AwsExpiredToken),
        (400, "ExpiredTokenException", AwsExpiredToken),
        (403, "SignatureDoesNotMatch", AwsSignatureMismatch),
    ],
)
def test_error_types_follow_status_and_code(status: int, code: str, kind: type) -> None:
    error = parse_aws_error(status, err(code))
    assert type(error) is kind
    assert error.code == code


def test_expired_and_mismatched_signatures_are_not_plain_access_denied() -> None:
    assert not isinstance(parse_aws_error(403, err("ExpiredToken")), AwsAccessDenied)
    assert not isinstance(parse_aws_error(403, err("SignatureDoesNotMatch")), AwsAccessDenied)
    assert isinstance(parse_aws_error(403, err("ExpiredToken")), AwsError)


# ---- S3 bucket in another region ------------------------------------------------------------


def test_s3_301_without_location_retries_once_in_the_bucket_region(
    fixture_mode: FakeServer,
) -> None:
    def route(seen: Seen) -> Reply:
        if "eu-west-1/s3/aws4_request" in seen.headers["authorization"]:
            return Reply(200, b"<Policy/>")
        return Reply(301, err("PermanentRedirect"), {"x-amz-bucket-region": "eu-west-1"})

    fixture_mode.route("/my-bucket", route)
    response = aws().s3_get("my-bucket", "policy")
    assert response.body == b"<Policy/>"
    assert [s.headers["host"] for s in fixture_mode.seen] == [
        "s3.us-east-1.amazonaws.com",
        "s3.eu-west-1.amazonaws.com",
    ]


def test_s3_redirect_region_must_be_valid_and_is_followed_only_once(
    fixture_mode: FakeServer,
) -> None:
    fixture_mode.route(
        "/my-bucket", Reply(301, err("PermanentRedirect"), {"x-amz-bucket-region": "evil.com/x"})
    )
    with pytest.raises(AwsError) as caught:
        aws().s3_get("my-bucket", "policy")
    assert caught.value.code == "PermanentRedirect"
    assert len(fixture_mode.seen) == 1
    fixture_mode.seen.clear()
    fixture_mode.route(
        "/my-bucket", Reply(301, err("PermanentRedirect"), {"x-amz-bucket-region": "eu-west-1"})
    )
    with pytest.raises(AwsError):
        aws().s3_get("my-bucket", "policy")
    assert len(fixture_mode.seen) == 2


# ---- pagination tokens come from the Result element only ------------------------------------


def test_nested_marker_inside_a_member_is_not_a_pagination_token(fixture_mode: FakeServer) -> None:
    body = (
        b"<R><ListUsersResult><Users><member><Marker>zzz</Marker></member></Users>"
        b"<IsTruncated>false</IsTruncated></ListUsersResult></R>"
    )
    fixture_mode.route("/", Reply(200, body))
    assert len(list(aws().query_api_pages("iam", "us-east-1", "ListUsers", {}, "v"))) == 1


def test_token_directly_under_the_result_element_is_used(fixture_mode: FakeServer) -> None:
    def route(seen: Seen) -> Reply:
        marker = dict(urllib.parse.parse_qsl(seen.body.decode())).get("Marker")
        tail = (
            b"<IsTruncated>false</IsTruncated>"
            if marker
            else (b"<IsTruncated>true</IsTruncated><Marker>m1</Marker>")
        )
        return Reply(200, b"<R><ListUsersResult><Users/>" + tail + b"</ListUsersResult></R>")

    fixture_mode.route("/", route)
    assert len(list(aws().query_api_pages("iam", "us-east-1", "ListUsers", {}, "v"))) == 2


def test_a_nested_next_token_is_ignored_but_a_root_level_one_is_used(
    fixture_mode: FakeServer,
) -> None:
    fixture_mode.route(
        "/", Reply(200, b"<R><set><item><nextToken>deep</nextToken></item></set></R>")
    )
    assert len(list(aws().query_api_pages("ec2", "us-east-1", "GetA", {}, "v"))) == 1


# ---- standalone signed query helper ---------------------------------------------------------


def test_aws_query_signs_a_sts_call_without_an_aws_client(fixture_mode: FakeServer) -> None:
    fixture_mode.route(
        "/",
        Reply(
            200,
            b"<GetCallerIdentityResponse><GetCallerIdentityResult>"
            b"<Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>",
        ),
    )
    root = aws_query(
        SESSION, "sts", "us-east-1", "GetCallerIdentity", {}, "2011-06-15", now=lambda: NOW
    )
    assert root.findtext(".//Account") == "123456789012"
    seen = fixture_mode.seen[0]
    assert seen.headers["host"] == "sts.us-east-1.amazonaws.com"
    assert "Action=GetCallerIdentity" in seen.body.decode()
    assert "/us-east-1/sts/aws4_request" in seen.headers["authorization"]
    assert seen.headers["x-amz-security-token"] == "TOKENVALUE123"


def test_aws_query_supports_a_global_sts_host_and_errors(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/", Reply(403, err("AccessDenied")))
    with pytest.raises(AwsAccessDenied):
        aws_query(
            AwsSession("A", "S"), "sts", "us-east-1", "GetSessionToken", {"DurationSeconds": "900"},
            "2011-06-15", host="sts.amazonaws.com", now=lambda: NOW,
        )  # fmt: skip
    assert fixture_mode.seen[0].headers["host"] == "sts.amazonaws.com"
    assert "x-amz-security-token" not in fixture_mode.seen[0].headers
