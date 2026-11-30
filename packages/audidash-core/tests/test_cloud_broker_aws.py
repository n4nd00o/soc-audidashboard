import json
import re
import urllib.parse

import pytest
from audidash_core import credentials
from audidash_core.cloud.broker import broker
from audidash_core.cloud.errors import (
    BrokerError,
    CloudAuthFailed,
    CloudCredentialsMissing,
    CloudIdentityMismatch,
    CloudTokenFailed,
)
from cloud_fixture import FakeServer, Reply, Seen, fixture_mode, tls_server  # noqa: F401
from pydantic import SecretStr

ASSET = "asset-aws"
ACCOUNT = "123456789012"
LONG_KEY = "AKIALONGTERM00000001"
LONG_SECRET = "long-term-secret-VALUE-0001"  # noqa: S105 - test fixture
TEMP_KEY = "ASIATEMP000000000001"
TEMP_SECRET = "temp-secret-VALUE-0001"  # noqa: S105 - test fixture
TEMP_TOKEN = "temp-token-VALUE-0001"  # noqa: S105 - test fixture
EXTERNAL_ID = "external-id-VALUE"
ROLE = "arn:aws:iam::123456789012:role/audit"
Call = tuple[str, dict[str, str], Seen]


def _xml(action: str, body: str) -> Reply:
    text = (
        f'<{action}Response xmlns="https://sts.amazonaws.com/doc/2011-06-15/">'
        f"<{action}Result>{body}</{action}Result></{action}Response>"
    )
    return Reply(200, text.encode(), {"Content-Type": "text/xml"})


def _error(status: int, code: str) -> Reply:
    text = (
        f"<ErrorResponse><Error><Type>Sender</Type><Code>{code}</Code>"
        "<Message>m</Message></Error></ErrorResponse>"
    )
    return Reply(status, text.encode(), {"Content-Type": "text/xml"})


_CREDS = (
    f"<Credentials><AccessKeyId>{TEMP_KEY}</AccessKeyId><SecretAccessKey>{TEMP_SECRET}"
    f"</SecretAccessKey><SessionToken>{TEMP_TOKEN}</SessionToken>"
    "<Expiration>2099-01-01T00:00:00Z</Expiration></Credentials>"
)


def _sts(
    server: FakeServer, *, account: str = ACCOUNT, fail: dict[str, Reply] | None = None
) -> list[Call]:
    calls: list[Call] = []

    def route(seen: Seen) -> Reply:
        form = {k: v[0] for k, v in urllib.parse.parse_qs(seen.body.decode()).items()}
        action = form["Action"]
        calls.append((action, form, seen))
        if fail and action in fail:
            return fail[action]
        if action == "GetCallerIdentity":
            return _xml(action, f"<Account>{account}</Account><Arn>arn:x</Arn>")
        return _xml(action, _CREDS)

    server.route("/", route)
    return calls


def _store(**names: str) -> None:
    for name, value in names.items():
        credentials.set_credential(ASSET, name, SecretStr(value))


def _mint(regions: tuple[str, ...] = ("us-east-1",)) -> dict[str, SecretStr]:
    return broker("aws", ASSET, ACCOUNT, regions, {"aws_session"})


@pytest.fixture
def stored() -> None:
    _store(aws_access_key_id=LONG_KEY, aws_secret_access_key=LONG_SECRET)


def test_nothing_is_minted_and_the_keyring_untouched_without_needs(
    fixture_mode: FakeServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_a: object, **_k: object) -> None:
        raise AssertionError("the keyring must not be read")

    monkeypatch.setattr(credentials, "get_credential", boom)
    assert broker("aws", ASSET, ACCOUNT, ("us-east-1",), set()) == {}
    assert fixture_mode.seen == []


def test_get_session_token_then_identity_check_returns_a_session(
    fixture_mode: FakeServer, stored: None
) -> None:
    calls = _sts(fixture_mode)

    minted = _mint(("eu-west-1", "us-east-1"))

    assert [c[0] for c in calls] == ["GetSessionToken", "GetCallerIdentity"]
    assert calls[0][1]["DurationSeconds"] == "900"
    assert LONG_KEY in calls[0][2].headers["authorization"]
    assert "x-amz-security-token" not in calls[0][2].headers
    assert TEMP_KEY in calls[1][2].headers["authorization"]
    assert calls[1][2].headers["x-amz-security-token"] == TEMP_TOKEN
    assert set(minted) == {"aws_session"}
    session = json.loads(minted["aws_session"].get_secret_value())
    assert session == {
        "access_key_id": TEMP_KEY,
        "secret_access_key": TEMP_SECRET,
        "session_token": TEMP_TOKEN,
        "regions": ["eu-west-1", "us-east-1"],
        "expires_at": 4070908800,
    }
    assert LONG_SECRET not in minted["aws_session"].get_secret_value()


def test_assume_role_carries_the_external_id_a_short_duration_and_a_random_name(
    fixture_mode: FakeServer, stored: None
) -> None:
    calls = _sts(fixture_mode)
    _store(aws_role_arn=ROLE, aws_external_id=EXTERNAL_ID)

    _mint()
    _mint()

    assume = [form for action, form, _ in calls if action == "AssumeRole"]
    assert len(assume) == 2
    assert assume[0]["RoleArn"] == ROLE
    assert assume[0]["ExternalId"] == EXTERNAL_ID
    assert assume[0]["DurationSeconds"] == "900"
    assert re.fullmatch(r"audidash-[0-9a-f]{16}", assume[0]["RoleSessionName"])
    assert assume[0]["RoleSessionName"] != assume[1]["RoleSessionName"]
    assert "GetSessionToken" not in [c[0] for c in calls]


def test_assume_role_without_an_external_id_sends_none(
    fixture_mode: FakeServer, stored: None
) -> None:
    calls = _sts(fixture_mode)
    _store(aws_role_arn=ROLE)

    _mint()

    assert "ExternalId" not in calls[0][1]


def test_another_account_is_refused_and_no_session_returned(
    fixture_mode: FakeServer, stored: None
) -> None:
    _sts(fixture_mode, account="999999999999")

    with pytest.raises(CloudIdentityMismatch) as raised:
        _mint()

    assert raised.value.reason == "cloud_identity_mismatch"
    assert "999999999999" not in str(raised.value)


@pytest.mark.parametrize("code", ["InvalidClientTokenId", "SignatureDoesNotMatch", "AccessDenied"])
def test_rejected_credentials_are_an_auth_failure(
    fixture_mode: FakeServer, stored: None, code: str
) -> None:
    _sts(fixture_mode, fail={"GetSessionToken": _error(403, code)})

    with pytest.raises(CloudAuthFailed) as raised:
        _mint()

    assert str(raised.value) == f"cloud_auth_failed: {code}"


def test_a_failed_role_assumption_is_an_auth_failure(
    fixture_mode: FakeServer, stored: None
) -> None:
    _sts(fixture_mode, fail={"AssumeRole": _error(403, "AccessDenied")})
    _store(aws_role_arn=ROLE)

    with pytest.raises(CloudAuthFailed):
        _mint()


def test_a_provider_failure_or_malformed_answer_is_a_token_failure(
    fixture_mode: FakeServer, stored: None
) -> None:
    _sts(fixture_mode, fail={"GetSessionToken": _error(400, "RegionDisabledException")})
    with pytest.raises(CloudTokenFailed, match="RegionDisabledException"):
        _mint()

    _sts(fixture_mode, fail={"GetSessionToken": _xml("GetSessionToken", "<Credentials/>")})
    with pytest.raises(CloudTokenFailed):
        _mint()

    _sts(fixture_mode, fail={"GetSessionToken": Reply(200, b"not xml")})
    with pytest.raises(CloudTokenFailed):
        _mint()


def test_a_bad_expiration_is_a_token_failure(fixture_mode: FakeServer, stored: None) -> None:
    bad = _CREDS.replace("2099-01-01T00:00:00Z", "tomorrow")
    _sts(fixture_mode, fail={"GetSessionToken": _xml("GetSessionToken", bad)})
    with pytest.raises(CloudTokenFailed):
        _mint()


def test_a_network_failure_is_a_token_failure(
    fixture_mode: FakeServer, stored: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AUDIDASH_FIXTURE_BASE_URL", "https://127.0.0.1:1")
    monkeypatch.setattr("audidash_sdk.aws.MAX_ATTEMPTS", 1)

    with pytest.raises(CloudTokenFailed):
        _mint()


def test_missing_long_term_keys_are_reported_by_name_only(fixture_mode: FakeServer) -> None:
    _store(aws_access_key_id=LONG_KEY)

    with pytest.raises(CloudCredentialsMissing) as raised:
        _mint()

    assert fixture_mode.seen == []
    assert str(raised.value) == "cloud_credentials_missing"


@pytest.mark.parametrize("pinned", ["12345", "abcdefghijkl", ""])
def test_a_malformed_pinned_id_is_refused_before_any_call(
    fixture_mode: FakeServer, stored: None, pinned: str
) -> None:
    with pytest.raises(ValueError, match="invalid"):
        broker("aws", ASSET, pinned, ("us-east-1",), {"aws_session"})
    assert fixture_mode.seen == []


def test_no_secret_reaches_any_exception_text_or_repr(
    fixture_mode: FakeServer, stored: None
) -> None:
    _store(aws_role_arn=ROLE, aws_external_id=EXTERNAL_ID)
    secrets = (LONG_KEY, LONG_SECRET, TEMP_SECRET, TEMP_TOKEN, EXTERNAL_ID)
    scenarios = [
        {"AssumeRole": _error(403, "AccessDenied")},
        {"AssumeRole": _error(403, "Bad Code With Spaces and secret " + LONG_SECRET)},
        {"GetCallerIdentity": _xml("GetCallerIdentity", "<Account>999999999999</Account>")},
    ]
    for fail in scenarios:
        _sts(fixture_mode, fail=fail)
        with pytest.raises(BrokerError) as raised:
            _mint()
        text = f"{raised.value!s} {raised.value!r} {raised.value.args!r}"
        assert not any(secret in text for secret in secrets)
