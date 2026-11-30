"""Review fixes of the broker: exception mapping, expiry margin, tenant binding, key-file reads."""

import base64
import json
import os
import sys
from pathlib import Path

import keyring.errors
import pytest
from audidash_core import credentials
from audidash_core.cloud import gcp_broker
from audidash_core.cloud.broker import broker
from audidash_core.cloud.errors import (
    CloudAuthFailed,
    CloudCredentialsMissing,
    CloudIdentityMismatch,
    CloudTokenFailed,
    UnsupportedCredential,
)
from cloud_fixture import FakeServer, Reply, fixture_mode, tls_server  # noqa: F401
from cryptography.hazmat.primitives.asymmetric import rsa
from pydantic import SecretStr
from test_cloud_broker_aws import ACCOUNT, LONG_KEY, LONG_SECRET, ROLE, _sts
from test_cloud_broker_azure import ARM_SCOPE, SUBSCRIPTION, TENANT, Azure
from test_cloud_broker_azure import _json as azure_json
from test_cloud_broker_azure import _store as store_azure
from test_cloud_broker_gcp import PROJECT, Gcp, _store, _write_key, rsa_key  # noqa: F401

ASSET = "asset-aws"
AZURE_ASSET = "asset-azure"
DOMAIN = "contoso.onmicrosoft.com"
OTHER_TENANT = "99999999-9999-9999-9999-999999999999"


def _aws_keys() -> None:
    credentials.set_credential(ASSET, "aws_access_key_id", SecretStr(LONG_KEY))
    credentials.set_credential(ASSET, "aws_secret_access_key", SecretStr(LONG_SECRET))


def _aws(**kwargs: object) -> dict[str, SecretStr]:
    return broker("aws", ASSET, ACCOUNT, ("us-east-1",), {"aws_session"}, **kwargs)  # type: ignore[arg-type]


def _jwt(claims: dict[str, object]) -> str:
    def part(data: dict[str, object]) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()

    return f"{part({'alg': 'none'})}.{part(claims)}.sig"


# ---------------------------------------------------------------- exception mapping


def test_an_unsupported_name_is_its_own_error_but_a_bad_id_is_a_plain_value_error() -> None:
    with pytest.raises(UnsupportedCredential):
        broker("aws", ASSET, ACCOUNT, (), {"gcp_token"})
    with pytest.raises(ValueError, match="invalid") as raised:
        broker("aws", ASSET, "nope", (), {"aws_session"})
    assert not isinstance(raised.value, UnsupportedCredential)
    assert issubclass(UnsupportedCredential, ValueError)


@pytest.mark.parametrize(
    "error", [OSError("disk"), keyring.errors.KeyringError("x"), RuntimeError("boom")]
)
def test_a_keyring_failure_never_escapes_the_broker(
    monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    def fail(*_a: object) -> None:
        raise error

    monkeypatch.setattr(credentials, "get_credential", fail)

    with pytest.raises(CloudCredentialsMissing) as raised:
        _aws()
    assert str(raised.value) == "cloud_credentials_missing"


def test_a_signing_failure_is_an_auth_failure_without_details() -> None:
    class Broken:
        def sign(self, *_a: object) -> bytes:
            raise ValueError("secret key detail")

    key = gcp_broker.ServiceAccountKey("a@b", "kid", Broken())  # type: ignore[arg-type]

    with pytest.raises(CloudAuthFailed) as raised:
        gcp_broker.sign_assertion(key, 1_000_000)
    assert "detail" not in str(raised.value)


# ---------------------------------------------------------------- fixture mode


@pytest.mark.parametrize(
    ("provider", "pinned", "need"),
    [
        ("aws", ACCOUNT, "aws_session"),
        ("azure", SUBSCRIPTION, "azure_arm_token"),
        ("gcp", PROJECT, "gcp_token"),
    ],
)
def test_a_frozen_app_refuses_fixture_mode(
    fixture_mode: FakeServer, monkeypatch: pytest.MonkeyPatch, provider: str, pinned: str, need: str
) -> None:
    monkeypatch.setattr(sys, "frozen", True, raising=False)

    with pytest.raises(CloudTokenFailed):
        broker(provider, "any-asset", pinned, (), {need})  # type: ignore[arg-type]

    assert fixture_mode.seen == []


# ---------------------------------------------------------------- expiry margin and clock


def test_a_token_with_under_a_minute_left_is_refused(fixture_mode: FakeServer) -> None:
    store_azure()
    fake = Azure(fixture_mode)
    fake.token_reply[ARM_SCOPE] = azure_json(200, {"access_token": "t" * 20, "expires_in": 59})
    with pytest.raises(CloudTokenFailed):
        broker("azure", "asset-azure", SUBSCRIPTION, (), {"azure_arm_token"})

    fake.token_reply[ARM_SCOPE] = azure_json(200, {"access_token": "t" * 20, "expires_in": 61})
    assert "azure_arm_token" in broker(
        "azure", "asset-azure", SUBSCRIPTION, (), {"azure_arm_token"}
    )


def test_the_injected_clock_decides_the_expiry_of_aws_credentials(
    fixture_mode: FakeServer,
) -> None:
    _aws_keys()
    _sts(fixture_mode)
    expiry = 4070908800  # 2099-01-01T00:00:00Z, the fake STS expiration

    assert "aws_session" in _aws(now=lambda: expiry - 3600)
    with pytest.raises(CloudTokenFailed):
        _aws(now=lambda: expiry - 30)


# ---------------------------------------------------------------- aws input rules


@pytest.mark.parametrize(
    "arn",
    [
        "arn:aws:iam::123:role/x",
        "arn:aws:iam::123456789012:user/x",
        "arn:aws-cn:iam::123456789012:role/x",
        "arn:aws:iam::123456789012:role/" + "a" * 513,
        "arn:aws:iam::123456789012:role/bad space",
    ],
)
def test_a_malformed_role_arn_is_refused_before_any_request(
    fixture_mode: FakeServer, arn: str
) -> None:
    _aws_keys()
    credentials.set_credential(ASSET, "aws_role_arn", SecretStr(arn))

    with pytest.raises(CloudCredentialsMissing):
        _aws()
    assert fixture_mode.seen == []


def test_an_empty_role_arn_is_unset_and_does_not_assume_a_role(fixture_mode: FakeServer) -> None:
    _aws_keys()
    calls = _sts(fixture_mode)
    credentials.set_credential(ASSET, "aws_role_arn", SecretStr(""))

    _aws()

    assert [c[0] for c in calls] == ["GetSessionToken", "GetCallerIdentity"]


def test_the_external_id_may_be_two_characters_but_not_one(fixture_mode: FakeServer) -> None:
    _aws_keys()
    calls = _sts(fixture_mode)
    credentials.set_credential(ASSET, "aws_role_arn", SecretStr(ROLE))
    with pytest.raises(credentials.SecretTooShort):
        credentials.set_credential(ASSET, "aws_external_id", SecretStr("a"))
    credentials.set_credential(ASSET, "aws_external_id", SecretStr("ab"))

    assert "aws_session" in _aws()
    assert calls[0][1]["ExternalId"] == "ab"


def test_an_external_id_over_1224_characters_is_refused(fixture_mode: FakeServer) -> None:
    _aws_keys()
    credentials.set_credential(ASSET, "aws_role_arn", SecretStr(ROLE))
    credentials.set_credential(ASSET, "aws_external_id", SecretStr("x" * 1225))

    with pytest.raises(CloudCredentialsMissing):
        _aws()
    assert fixture_mode.seen == []


# ---------------------------------------------------------------- azure tenant binding


def _azure(*needs: str) -> dict[str, SecretStr]:
    return broker("azure", "asset-azure", SUBSCRIPTION, (), set(needs))


@pytest.mark.parametrize(
    "reply",
    [
        azure_json(
            200,
            {
                "subscriptionId": SUBSCRIPTION,
                "tenantId": OTHER_TENANT,
            },
        ),
        azure_json(200, {"subscriptionId": SUBSCRIPTION}),
        azure_json(200, {"subscriptionId": SUBSCRIPTION, "tenantId": 5}),
    ],
)
def test_a_subscription_of_another_tenant_is_a_mismatch_and_no_graph_token_is_minted(
    fixture_mode: FakeServer, reply: Reply
) -> None:
    store_azure()
    fake = Azure(fixture_mode)
    fake.subscription_reply = reply

    with pytest.raises(CloudIdentityMismatch):
        _azure("azure_arm_token", "azure_graph_token")

    assert [f["scope"] for f in fake.forms] == [ARM_SCOPE]


def test_a_domain_tenant_is_resolved_from_the_tid_claim(fixture_mode: FakeServer) -> None:
    store_azure(DOMAIN)
    fake = Azure(fixture_mode, DOMAIN)
    fake.token_reply[ARM_SCOPE] = azure_json(
        200, {"access_token": _jwt({"tid": TENANT.upper()}), "expires_in": 3599}
    )

    assert "azure_arm_token" in _azure("azure_arm_token")


@pytest.mark.parametrize(
    "token", ["not-a-jwt", "a.b.c", "a." + "!!!" + ".c", _jwt({"tid": "other"}), _jwt({})]
)
def test_a_domain_tenant_needs_a_matching_tid(fixture_mode: FakeServer, token: str) -> None:
    store_azure(DOMAIN)
    fake = Azure(fixture_mode, DOMAIN)
    fake.token_reply[ARM_SCOPE] = azure_json(200, {"access_token": token, "expires_in": 3599})

    with pytest.raises((CloudTokenFailed, CloudIdentityMismatch)):
        _azure("azure_arm_token")


# ---------------------------------------------------------------- gcp key file and hosts


def test_the_gcp_hosts_are_exactly_the_two_endpoints() -> None:
    assert gcp_broker.GCP_BROKER_HOSTS == (
        "oauth2.googleapis.com",
        "cloudresourcemanager.googleapis.com",
    )


def test_the_key_file_is_opened_without_following_links_or_blocking(
    fixture_mode: FakeServer,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    rsa_key: rsa.RSAPrivateKey,
) -> None:
    flags: list[int] = []
    real_open = os.open

    def spy(path: object, mode: int, *args: int) -> int:
        flags.append(mode)
        return real_open(path, mode, *args)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "open", spy)
    _store(_write_key(tmp_path, rsa_key))
    Gcp(fixture_mode, rsa_key)

    _mint_gcp()

    assert flags
    for name in ("O_NOFOLLOW", "O_NONBLOCK"):
        if hasattr(os, name):
            assert flags[0] & getattr(os, name)


def _mint_gcp() -> dict[str, SecretStr]:
    return broker("gcp", "asset-gcp", PROJECT, (), {"gcp_token"})


def test_a_deeply_nested_key_file_is_refused_not_a_crash(
    fixture_mode: FakeServer, tmp_path: Path
) -> None:
    bomb = tmp_path / "bomb.json"
    bomb.write_text("[" * 60000, encoding="utf-8")
    credentials.set_credential("asset-gcp", "gcp_service_account_key", SecretStr(str(bomb)))

    with pytest.raises(CloudCredentialsMissing):
        _mint_gcp()
    assert fixture_mode.seen == []
