"""SigV4 against AWS vectors.

AWS test-suite values (recalled; cross-checked by the botocore differential test in
``test_sdk_sigv4_botocore.py``): ``get-vanilla``, ``get-vanilla-query-order-key-case`` and
``post-x-www-form-urlencoded`` of the AWS Signature V4 test suite, and the two S3 documentation
examples ("GET Object" with a Range header and "GET Bucket lifecycle"). They were written from
memory of the published vectors and the implementation reproduces them, which is strong
evidence (every digit depends on the whole chain) but not a copy of the AWS files.

Derived vectors (session token, ``UNSIGNED-PAYLOAD``, path encoding, query and header
normalisation): expected strings are written by hand from the specification and the signatures
come from an independent reference chain (``_reference_signature``) in this file.
"""

import hashlib
import hmac
from datetime import UTC, datetime

import pytest
from audidash_sdk._sigv4 import AwsSession, sign, signing_steps

SUITE_KEY = AwsSession("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY")
SUITE_NOW = datetime(2015, 8, 30, 12, 36, 0, tzinfo=UTC)
EMPTY_SHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
S3_KEY = AwsSession("AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
S3_NOW = datetime(2013, 5, 24, 0, 0, 0, tzinfo=UTC)


def _hmac(key: bytes, text: str) -> bytes:
    return hmac.new(key, text.encode(), hashlib.sha256).digest()


def _reference_signature(
    secret: str, date: str, region: str, service: str, string_to_sign: str
) -> str:
    key = _hmac(("AWS4" + secret).encode(), date)
    for part in (region, service, "aws4_request"):
        key = _hmac(key, part)
    return hmac.new(key, string_to_sign.encode(), hashlib.sha256).hexdigest()


# ---- official: AWS SigV4 test suite ---------------------------------------------------------


def test_get_vanilla_matches_the_official_vector() -> None:
    steps = signing_steps(
        "GET", "https://example.amazonaws.com/", {}, b"",
        "us-east-1", "service", SUITE_KEY, SUITE_NOW,
    )  # fmt: skip
    assert steps.canonical_request == (
        "GET\n/\n\nhost:example.amazonaws.com\nx-amz-date:20150830T123600Z\n\n"
        f"host;x-amz-date\n{EMPTY_SHA}"
    )
    assert steps.string_to_sign == (
        "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/service/aws4_request\n"
        "bb579772317eb040ac9ed261061d46c1f17a8133879d6129b6e1c25292927e63"
    )
    assert steps.signature == "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
    assert steps.headers["Authorization"] == (
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, "
        "SignedHeaders=host;x-amz-date, "
        "Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
    )


def test_get_vanilla_adds_the_host_header_when_missing() -> None:
    headers = sign(
        "GET", "https://example.amazonaws.com/", {}, b"", "us-east-1", "service", SUITE_KEY,
        SUITE_NOW,
    )  # fmt: skip
    assert headers["Host"] == "example.amazonaws.com"
    assert headers["X-Amz-Date"] == "20150830T123600Z"
    assert headers["Authorization"].endswith(
        "Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
    )


def test_get_vanilla_query_order_key_case_matches_the_official_vector() -> None:
    steps = signing_steps(
        "GET", "https://example.amazonaws.com/?Param2=value2&Param1=value1",
        {}, b"", "us-east-1", "service", SUITE_KEY, SUITE_NOW,
    )  # fmt: skip
    assert steps.canonical_request.splitlines()[2] == "Param1=value1&Param2=value2"
    assert steps.signature == "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"


def test_post_x_www_form_urlencoded_matches_the_official_vector() -> None:
    steps = signing_steps(
        "POST", "https://example.amazonaws.com/",
        {"Content-Type": "application/x-www-form-urlencoded"},
        b"Param1=value1", "us-east-1", "service", SUITE_KEY, SUITE_NOW,
    )  # fmt: skip
    payload_hash = hashlib.sha256(b"Param1=value1").hexdigest()
    assert steps.canonical_request == (
        "POST\n/\n\ncontent-type:application/x-www-form-urlencoded\n"
        "host:example.amazonaws.com\nx-amz-date:20150830T123600Z\n\n"
        f"content-type;host;x-amz-date\n{payload_hash}"
    )
    assert steps.signature == "ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a"


# ---- official: S3 documentation examples ----------------------------------------------------


def test_s3_get_object_with_range_matches_the_documented_example() -> None:
    steps = signing_steps(
        "GET", "https://examplebucket.s3.amazonaws.com/test.txt",
        {"Range": "bytes=0-9"}, b"",
        "us-east-1", "s3", S3_KEY, S3_NOW,
    )  # fmt: skip
    assert steps.canonical_request == (
        "GET\n/test.txt\n\nhost:examplebucket.s3.amazonaws.com\nrange:bytes=0-9\n"
        f"x-amz-content-sha256:{EMPTY_SHA}\nx-amz-date:20130524T000000Z\n\n"
        f"host;range;x-amz-content-sha256;x-amz-date\n{EMPTY_SHA}"
    )
    assert steps.signature == "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
    assert steps.headers["x-amz-content-sha256"] == EMPTY_SHA


def test_s3_get_bucket_lifecycle_matches_the_documented_example() -> None:
    steps = signing_steps(
        "GET", "https://examplebucket.s3.amazonaws.com/?lifecycle",
        {}, b"", "us-east-1", "s3", S3_KEY, S3_NOW,
    )  # fmt: skip
    assert steps.canonical_request.splitlines()[2] == "lifecycle="
    assert steps.signature == "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"


# ---- derived from the specification ---------------------------------------------------------


def test_session_token_is_added_and_signed() -> None:
    session = AwsSession("AKIDEXAMPLE", SUITE_KEY.secret_access_key, "TOKEN/+=")
    steps = signing_steps(
        "GET", "https://example.amazonaws.com/", {}, b"",
        "us-east-1", "service", session, SUITE_NOW,
    )  # fmt: skip
    assert steps.headers["X-Amz-Security-Token"] == "TOKEN/+="
    assert steps.canonical_request == (
        "GET\n/\n\nhost:example.amazonaws.com\nx-amz-date:20150830T123600Z\n"
        "x-amz-security-token:TOKEN/+=\n\n"
        f"host;x-amz-date;x-amz-security-token\n{EMPTY_SHA}"
    )
    expected = _reference_signature(
        session.secret_access_key, "20150830", "us-east-1", "service", steps.string_to_sign
    )
    assert steps.signature == expected
    assert "TOKEN" not in steps.headers["Authorization"]


def test_unsigned_payload_header_is_used_as_the_payload_hash() -> None:
    steps = signing_steps(
        "GET", "https://examplebucket.s3.amazonaws.com/?policy",
        {"x-amz-content-sha256": "UNSIGNED-PAYLOAD"},
        b"", "us-east-1", "s3", S3_KEY, S3_NOW,
    )  # fmt: skip
    assert steps.canonical_request == (
        "GET\n/\npolicy=\nhost:examplebucket.s3.amazonaws.com\n"
        "x-amz-content-sha256:UNSIGNED-PAYLOAD\nx-amz-date:20130524T000000Z\n\n"
        "host;x-amz-content-sha256;x-amz-date\nUNSIGNED-PAYLOAD"
    )
    assert steps.signature == _reference_signature(
        S3_KEY.secret_access_key, "20130524", "us-east-1", "s3", steps.string_to_sign
    )


def test_non_s3_services_double_encode_the_path_and_s3_encodes_once() -> None:
    other = signing_steps(
        "GET", "https://h.amazonaws.com/a%20b/c", {}, b"", "us-east-1", "service", SUITE_KEY,
        SUITE_NOW,
    )  # fmt: skip
    assert other.canonical_request.splitlines()[1] == "/a%2520b/c"
    s3 = signing_steps(
        "GET", "https://h.amazonaws.com/a%20b/c", {}, b"", "us-east-1", "s3", SUITE_KEY, SUITE_NOW
    )
    assert s3.canonical_request.splitlines()[1] == "/a%20b/c"


def test_non_s3_paths_are_normalised_but_s3_paths_are_not() -> None:
    other = signing_steps(
        "GET", "https://h.amazonaws.com//a/./b/../c/", {}, b"", "r", "service", SUITE_KEY, SUITE_NOW
    )
    assert other.canonical_request.splitlines()[1] == "/a/c/"
    s3 = signing_steps(
        "GET", "https://h.amazonaws.com//a/./b", {}, b"", "r", "s3", SUITE_KEY, SUITE_NOW
    )
    assert s3.canonical_request.splitlines()[1] == "//a/./b"


def test_query_is_decoded_reencoded_and_sorted_by_name_then_value() -> None:
    steps = signing_steps(
        "GET", "https://h.amazonaws.com/?b=2&a=z%20y&a=a&c&d=%7Ex+y", {}, b"", "r", "service",
        SUITE_KEY, SUITE_NOW,
    )  # fmt: skip
    assert steps.canonical_request.splitlines()[2] == "a=a&a=z%20y&b=2&c=&d=~x%20y"


def test_header_values_are_trimmed_and_inner_spaces_collapsed() -> None:
    steps = signing_steps(
        "GET", "https://h.amazonaws.com/", {"X-Custom": "  a   b  "}, b"", "r", "service",
        SUITE_KEY, SUITE_NOW,
    )  # fmt: skip
    assert "x-custom:a b\n" in steps.canonical_request


def test_non_default_port_is_part_of_the_signed_host() -> None:
    steps = signing_steps(
        "GET", "https://h.amazonaws.com:8443/", {}, b"", "r", "service", SUITE_KEY, SUITE_NOW
    )
    assert "host:h.amazonaws.com:8443\n" in steps.canonical_request


def test_naive_datetime_is_rejected() -> None:
    with pytest.raises(ValueError, match="timezone"):
        sign("GET", "https://h.amazonaws.com/", {}, b"", "r", "service", SUITE_KEY,
             datetime(2015, 8, 30, 12, 36))  # fmt: skip


def test_session_repr_never_shows_secrets() -> None:
    session = AwsSession("AKIDEXAMPLE", "SECRETKEYVALUE", "SESSIONTOKENVALUE", ("us-east-1",))
    text = repr(session) + str(session)
    assert "SECRETKEYVALUE" not in text
    assert "SESSIONTOKENVALUE" not in text
    assert "AKIDEXAMPLE" in text


@pytest.mark.parametrize(
    "headers",
    [
        {"Host": "evil.example.com"},
        {"host": "evil.example.com"},
        {"X-Amz-Date": "20200101T000000Z"},
        {"x-amz-security-token": "X"},
        {"Authorization": "AWS4-HMAC-SHA256 forged"},
        {"x-amz-content-sha256": "0" * 64},
        {"X-A": "a", "x-a": "b"},
        {"X-A": "line\r\nInjected: yes"},
        {"X-A": "nul\x00"},
    ],
)
def test_headers_the_signer_owns_or_that_are_ambiguous_are_rejected(
    headers: dict[str, str],
) -> None:
    with pytest.raises(ValueError, match="header|control") as caught:
        sign("GET", "https://h.amazonaws.com/", headers, b"", "r", "service", SUITE_KEY, SUITE_NOW)
    assert "Injected" not in str(caught.value)


def test_payload_hash_is_always_computed_from_the_body() -> None:
    steps = signing_steps(
        "POST", "https://h.amazonaws.com/", {}, b"abc", "r", "service", SUITE_KEY, SUITE_NOW
    )
    assert steps.canonical_request.splitlines()[-1] == hashlib.sha256(b"abc").hexdigest()


def test_tab_in_a_header_value_is_allowed_and_collapsed() -> None:
    steps = signing_steps(
        "GET",
        "https://h.amazonaws.com/",
        {"X-A": "a\tb"},
        b"",
        "r",
        "service",
        SUITE_KEY,
        SUITE_NOW,
    )
    assert "x-a:a b\n" in steps.canonical_request
