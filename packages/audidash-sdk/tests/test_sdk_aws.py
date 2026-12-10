import json
import urllib.parse
from datetime import UTC, datetime

import pytest
from audidash_sdk.aws import (
    AwsAccessDenied,
    AwsClient,
    AwsError,
    AwsSession,
    aws_session_from_input,
    endpoint_host,
    parse_aws_error,
)
from audidash_sdk.errors import CloudAccessDenied, CredentialError, HttpError, PaginationLimit
from tls_fixture import FakeServer, Reply, Seen, fixture_mode, tls_server  # noqa: F401

NOW = datetime(2026, 11, 29, 12, 0, 0, tzinfo=UTC)
SESSION = AwsSession("AKIDTEST", "SECRETKEYVALUE", "TOKENVALUE123", ("us-east-1", "eu-west-1"))


def aws() -> AwsClient:
    return AwsClient(SESSION, now=lambda: NOW)


def form(seen: Seen) -> dict[str, str]:
    return dict(urllib.parse.parse_qsl(seen.body.decode()))


def iam_page(names: list[str], marker: str | None) -> bytes:
    users = "".join(f"<member><UserName>{n}</UserName></member>" for n in names)
    tail = (
        f"<IsTruncated>true</IsTruncated><Marker>{marker}</Marker>"
        if marker
        else ("<IsTruncated>false</IsTruncated>")
    )
    return (
        '<ListUsersResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><ListUsersResult>'
        f"<Users>{users}</Users>{tail}</ListUsersResult></ListUsersResponse>"
    ).encode()


# ---- endpoints and credentials ----------------------------------------------------------------


def test_endpoint_host_is_global_for_iam_and_regional_otherwise() -> None:
    assert endpoint_host("iam", "eu-west-1") == ("iam.amazonaws.com", "us-east-1")
    assert endpoint_host("ec2", "eu-west-1") == ("ec2.eu-west-1.amazonaws.com", "eu-west-1")
    assert endpoint_host("sts", "us-east-1") == ("sts.us-east-1.amazonaws.com", "us-east-1")


def test_session_from_input_accepts_a_dict_or_its_json_string() -> None:
    body = {
        "access_key_id": "AKIDTEST",
        "secret_access_key": "S",
        "session_token": "T",
        "regions": ["us-east-1", "sa-east-1"],
    }
    for value in (body, json.dumps(body)):
        session = aws_session_from_input({"credentials": {"aws_session": value}})
        assert session == AwsSession("AKIDTEST", "S", "T", ("us-east-1", "sa-east-1"))


def test_session_from_input_defaults_token_and_regions() -> None:
    session = aws_session_from_input(
        {"credentials": {"aws_session": {"access_key_id": "A", "secret_access_key": "S"}}}
    )
    assert (session.session_token, session.regions) == (None, ())


@pytest.mark.parametrize(
    "data",
    [
        {},
        {"credentials": {}},
        {"credentials": None},
        {"credentials": {"aws_session": ""}},
        {"credentials": {"aws_session": "not json SECRETJUNK"}},
        {"credentials": {"aws_session": "[1]"}},
        {"credentials": {"aws_session": {"access_key_id": "A"}}},
        {"credentials": {"aws_session": {"access_key_id": "", "secret_access_key": "S"}}},
        {"credentials": {"aws_session": {"access_key_id": 1, "secret_access_key": "S"}}},
        {"credentials": {"aws_session": {"access_key_id": "A", "secret_access_key": "S",
                                         "session_token": 5}}},
        {"credentials": {"aws_session": {"access_key_id": "A", "secret_access_key": "S",
                                         "regions": "us-east-1"}}},
        {"credentials": {"aws_session": {"access_key_id": "A", "secret_access_key": "S",
                                         "regions": [1]}}},
    ],
)  # fmt: skip
def test_session_from_input_rejects_missing_or_malformed_values(data: dict[str, object]) -> None:
    with pytest.raises(CredentialError) as caught:
        aws_session_from_input(data)
    assert "SECRETJUNK" not in str(caught.value)
    assert "aws_session" in str(caught.value)


# ---- query protocol -------------------------------------------------------------------------


def test_query_api_signs_and_posts_the_form(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/", Reply(200, iam_page(["alice"], None)))
    root = aws().query_api("iam", "us-east-1", "ListUsers", {"MaxItems": "100"}, "2010-05-08")
    assert root.tag == "ListUsersResponse"
    assert root.findtext(".//UserName") == "alice"
    seen = fixture_mode.seen[0]
    assert form(seen) == {"Action": "ListUsers", "Version": "2010-05-08", "MaxItems": "100"}
    assert seen.headers["host"] == "iam.amazonaws.com"
    assert seen.headers["x-amz-date"] == "20261129T120000Z"
    assert seen.headers["x-amz-security-token"] == "TOKENVALUE123"
    assert seen.headers["authorization"].startswith(
        "AWS4-HMAC-SHA256 Credential=AKIDTEST/20261129/us-east-1/iam/aws4_request, "
    )
    assert "SECRETKEYVALUE" not in str(seen.headers)


def test_query_api_uses_regional_hosts(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/", Reply(200, b"<R/>"))
    aws().query_api("ec2", "eu-west-1", "DescribeRegions", {}, "2016-11-15")
    assert fixture_mode.seen[0].headers["host"] == "ec2.eu-west-1.amazonaws.com"
    assert "/eu-west-1/ec2/aws4_request" in fixture_mode.seen[0].headers["authorization"]


def test_query_api_pages_follow_marker_until_not_truncated(fixture_mode: FakeServer) -> None:
    def route(seen: Seen) -> Reply:
        marker = form(seen).get("Marker")
        pages = {
            None: iam_page(["a"], "m1"),
            "m1": iam_page(["b"], "m2"),
            "m2": iam_page(["c"], None),
        }
        return Reply(200, pages[marker])

    fixture_mode.route("/", route)
    pages = list(aws().query_api_pages("iam", "us-east-1", "ListUsers", {}, "2010-05-08"))
    assert [p.findtext(".//UserName") for p in pages] == ["a", "b", "c"]
    assert [form(s).get("Marker") for s in fixture_mode.seen] == [None, "m1", "m2"]


def test_query_api_pages_follow_next_token(fixture_mode: FakeServer) -> None:
    def route(seen: Seen) -> Reply:
        token = form(seen).get("NextToken")
        if token is None:
            return Reply(200, b"<R><item>1</item><nextToken>t2</nextToken></R>")
        return Reply(200, b"<R><item>2</item></R>")

    fixture_mode.route("/", route)
    pages = list(aws().query_api_pages("ec2", "us-east-1", "DescribeInstances", {}, "2016-11-15"))
    assert [p.findtext("item") for p in pages] == ["1", "2"]


def test_query_api_pages_without_truncation_flag_use_marker_like_rds(
    fixture_mode: FakeServer,
) -> None:
    def route(seen: Seen) -> Reply:
        if form(seen).get("Marker") is None:
            return Reply(200, b"<R><Marker>x</Marker></R>")
        return Reply(200, b"<R></R>")

    fixture_mode.route("/", route)
    assert len(list(aws().query_api_pages("rds", "us-east-1", "DescribeDBInstances", {}, "v"))) == 2


def test_query_api_pages_raise_on_a_repeated_token(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/", Reply(200, iam_page(["a"], "same")))
    pages = aws().query_api_pages("iam", "us-east-1", "ListUsers", {}, "v")
    with pytest.raises(PaginationLimit, match="loop"):
        list(pages)


def test_query_api_pages_raise_instead_of_returning_a_partial_listing(
    fixture_mode: FakeServer,
) -> None:
    counter = iter(range(100))
    fixture_mode.route("/", lambda _s: Reply(200, iam_page(["a"], f"m{next(counter)}")))
    limited = aws().query_api_pages("iam", "us-east-1", "ListUsers", {}, "v", max_pages=3)
    with pytest.raises(PaginationLimit, match="3 pages"):
        list(limited)
    assert len(fixture_mode.seen) == 3


def test_query_api_pages_cap_the_aggregate_bytes(fixture_mode: FakeServer) -> None:
    counter = iter(range(100))
    fixture_mode.route("/", lambda _s: Reply(200, iam_page(["a" * 300], f"m{next(counter)}")))
    pages = aws().query_api_pages("iam", "us-east-1", "ListUsers", {}, "v", max_total_bytes=1000)
    with pytest.raises(PaginationLimit, match="bytes"):
        list(pages)


# ---- errors ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("body", "code"),
    [
        (b"<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code>"
         b"<Message>nope</Message></Error></ErrorResponse>", "AccessDenied"),
        (b"<Response><Errors><Error><Code>UnauthorizedOperation</Code>"
         b"<Message>nope</Message></Error></Errors></Response>", "UnauthorizedOperation"),
        (b"<Error><Code>AccessDenied</Code><Message>nope</Message></Error>", "AccessDenied"),
        (b'{"__type":"com.amazon#AccessDeniedException","message":"nope"}',
         "AccessDeniedException"),
    ],
)  # fmt: skip
def test_access_denied_codes_map_to_aws_access_denied(body: bytes, code: str) -> None:
    error = parse_aws_error(403, body)
    assert isinstance(error, AwsAccessDenied)
    assert isinstance(error, CloudAccessDenied)
    assert isinstance(error, AwsError)
    assert (error.code, error.message, error.status) == (code, "nope", 403)


def test_other_errors_keep_code_and_message() -> None:
    error = parse_aws_error(
        400,
        b"<ErrorResponse><Error><Code>NoSuchEntity</Code><Message>x</Message></Error></ErrorResponse>",
    )
    assert type(error) is AwsError
    assert (error.code, str(error)) == ("NoSuchEntity", "HTTP 400: NoSuchEntity: x")


def test_unparsable_error_bodies_fall_back_to_the_status() -> None:
    assert type(parse_aws_error(500, b"<html>oops")) is AwsError
    assert parse_aws_error(500, b"").code == "UnknownError"
    assert isinstance(parse_aws_error(403, b"garbage"), AwsAccessDenied)
    assert isinstance(parse_aws_error(500, b"<!DOCTYPE x><a/>"), AwsError)


def test_long_error_messages_are_truncated() -> None:
    error = parse_aws_error(
        400, b"<Error><Code>X</Code><Message>" + b"m" * 5000 + b"</Message></Error>"
    )
    assert len(error.message) <= 300


def test_query_api_raises_the_parsed_error(fixture_mode: FakeServer) -> None:
    fixture_mode.route(
        "/",
        Reply(
            403,
            b"<ErrorResponse><Error><Code>AccessDenied</Code><Message>m</Message></Error></ErrorResponse>",
        ),
    )
    with pytest.raises(AwsAccessDenied) as caught:
        aws().query_api("iam", "us-east-1", "ListUsers", {}, "v")
    assert "TOKENVALUE123" not in repr(caught.value) + str(caught.value)


# ---- JSON 1.1 -------------------------------------------------------------------------------


def test_json_api_sends_target_and_returns_the_object(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/", Reply(200, b'{"trailList": [{"Name": "t"}]}'))
    out = aws().json_api(
        "cloudtrail",
        "us-east-1",
        "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.DescribeTrails",
        {"includeShadowTrails": True},
    )
    assert out == {"trailList": [{"Name": "t"}]}
    seen = fixture_mode.seen[0]
    assert seen.headers["host"] == "cloudtrail.us-east-1.amazonaws.com"
    assert seen.headers["content-type"] == "application/x-amz-json-1.1"
    assert seen.headers["x-amz-target"].endswith("CloudTrail_20131101.DescribeTrails")
    assert json.loads(seen.body) == {"includeShadowTrails": True}
    assert "x-amz-target" in seen.headers["authorization"]


def test_json_api_maps_errors_and_rejects_non_objects(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/", Reply(400, b'{"__type":"AccessDeniedException","Message":"no"}'))
    with pytest.raises(AwsAccessDenied) as caught:
        aws().json_api("cloudtrail", "us-east-1", "X.GetY", {})
    assert caught.value.message == "no"
    fixture_mode.route("/", Reply(200, b"[1]"))
    with pytest.raises(HttpError):
        aws().json_api("cloudtrail", "us-east-1", "X.GetY", {})
    fixture_mode.route("/", Reply(200, b"{broken"))
    with pytest.raises(HttpError):
        aws().json_api("cloudtrail", "us-east-1", "X.GetY", {})


# ---- S3 -------------------------------------------------------------------------------------


def test_s3_get_always_uses_path_style_so_bucket_names_never_become_hostnames(
    fixture_mode: FakeServer,
) -> None:
    fixture_mode.route("/my-bucket", Reply(200, b"<Policy/>"))
    response = aws().s3_get("my-bucket", "policyStatus")
    assert response.body == b"<Policy/>"
    seen = fixture_mode.seen[0]
    assert (seen.method, seen.path) == ("GET", "/my-bucket?policyStatus")
    assert seen.headers["host"] == "s3.us-east-1.amazonaws.com"
    assert seen.headers["x-amz-content-sha256"].startswith("e3b0c442")
    assert "/us-east-1/s3/aws4_request" in seen.headers["authorization"]


def test_s3_get_dotted_bucket_and_regional_host(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/my.dotted.bucket", Reply(200, b"x"))
    aws().s3_get("my.dotted.bucket", "acl", region="eu-west-1")
    seen = fixture_mode.seen[0]
    assert seen.path == "/my.dotted.bucket?acl"
    assert seen.headers["host"] == "s3.eu-west-1.amazonaws.com"


def test_s3_get_without_subresource_and_with_a_key(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/my-bucket/folder/a%20b.txt", Reply(200, b"x"))
    aws().s3_get("my-bucket", key="folder/a b.txt")
    assert fixture_mode.seen[0].path == "/my-bucket/folder/a%20b.txt"


def test_s3_get_raises_the_parsed_xml_error(fixture_mode: FakeServer) -> None:
    fixture_mode.route(
        "/my-bucket",
        Reply(404, b"<Error><Code>NoSuchBucketPolicy</Code><Message>none</Message></Error>"),
    )
    with pytest.raises(AwsError) as caught:
        aws().s3_get("my-bucket", "policy")
    assert caught.value.code == "NoSuchBucketPolicy"
    fixture_mode.route(
        "/my-bucket", Reply(403, b"<Error><Code>AccessDenied</Code><Message>m</Message></Error>")
    )
    with pytest.raises(AwsAccessDenied):
        aws().s3_get("my-bucket", "policy")


@pytest.mark.parametrize("bucket", ["", "..", "a", "bad/slash", "x" * 256, "has space"])
def test_s3_get_rejects_invalid_bucket_names(bucket: str) -> None:
    with pytest.raises(ValueError, match="bucket"):
        aws().s3_get(bucket)


def test_s3_get_accepts_the_names_of_old_buckets(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/Old_Bucket.Name", Reply(200, b"<R/>"))
    assert aws().s3_get("Old_Bucket.Name", "acl").status == 200


def test_s3_list_buckets_gets_the_service_root_and_parses_the_xml(
    fixture_mode: FakeServer,
) -> None:
    xml = b'<ListAllMyBucketsResult xmlns="x"><Buckets><Bucket><Name>b1</Name></Bucket></Buckets>'
    fixture_mode.route("/", Reply(200, xml + b"</ListAllMyBucketsResult>"))
    root = aws().s3_list_buckets()
    assert [n.text for n in root.iter("Name")] == ["b1"]
    seen = fixture_mode.seen[0]
    assert (seen.method, seen.path) == ("GET", "/")
    assert seen.headers["host"] == "s3.us-east-1.amazonaws.com"


def test_s3_list_buckets_maps_access_denied_and_rejects_a_bad_region(
    fixture_mode: FakeServer,
) -> None:
    denied = b"<Error><Code>AccessDenied</Code><Message>x</Message></Error>"
    fixture_mode.route("/", Reply(403, denied))
    with pytest.raises(AwsAccessDenied):
        aws().s3_list_buckets()
    with pytest.raises(ValueError):
        aws().s3_list_buckets(region="not a region")
