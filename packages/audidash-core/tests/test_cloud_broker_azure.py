import base64
import json
import time
import urllib.parse

import pytest
from audidash_core import credentials
from audidash_core.cloud.broker import broker
from audidash_core.cloud.errors import (
    BrokerError,
    CloudAuthFailed,
    CloudCredentialsMissing,
    CloudIdentityMismatch,
    CloudPermissionDenied,
    CloudTokenFailed,
)
from cloud_fixture import (  # noqa: F401
    FakeServer,
    Reply,
    Seen,
    fixture_mode,
    tls_server,
)
from cloud_fixture import (
    unreachable as _unreachable,
)
from pydantic import SecretStr

ASSET = "asset-azure"
TENANT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
CLIENT_ID = "cccccccc-1111-2222-3333-444444444444"
CLIENT_SECRET = "azure-client-secret-VALUE-0001"  # noqa: S105 - test fixture
SUBSCRIPTION = "1111aaaa-2222-3333-4444-55555555bbbb"
ARM_TOKEN = "arm-access-token-VALUE-0001"  # noqa: S105 - test fixture
GRAPH_TOKEN = "graph-access-token-VALUE-0001"  # noqa: S105 - test fixture
ARM_SCOPE = "https://management.azure.com/.default"
GRAPH_SCOPE = "https://graph.microsoft.com/.default"
TOKEN_PATH = f"/{TENANT}/oauth2/v2.0/token"


def _json(status: int, body: object) -> Reply:
    return Reply(status, json.dumps(body).encode(), {"Content-Type": "application/json"})


class Azure:
    """A fake login endpoint plus the ARM subscription lookup, recording every request."""

    def __init__(self, server: FakeServer, tenant: str = TENANT) -> None:
        self.forms: list[dict[str, str]] = []
        self.gets: list[Seen] = []
        self.token_reply: dict[str, Reply] = {}
        self.subscription_reply: Reply = _json(
            200, {"subscriptionId": SUBSCRIPTION, "tenantId": TENANT}
        )
        server.route(f"/{tenant}/oauth2/v2.0/token", self._token)
        server.route(f"/subscriptions/{SUBSCRIPTION}", self._subscription)

    def _token(self, seen: Seen) -> Reply:
        form = {k: v[0] for k, v in urllib.parse.parse_qs(seen.body.decode()).items()}
        self.forms.append(form)
        scope = form.get("scope", "")
        if scope in self.token_reply:
            return self.token_reply[scope]
        token = ARM_TOKEN if scope == ARM_SCOPE else GRAPH_TOKEN
        return _json(200, {"access_token": token, "expires_in": 3599, "token_type": "Bearer"})

    def _subscription(self, seen: Seen) -> Reply:
        self.gets.append(seen)
        return self.subscription_reply


def _store(tenant: str = TENANT) -> None:
    for name, value in {
        "azure_tenant_id": tenant,
        "azure_client_id": CLIENT_ID,
        "azure_client_secret": CLIENT_SECRET,
    }.items():
        credentials.set_credential(ASSET, name, SecretStr(value))


def _mint(*needs: str, pinned: str = SUBSCRIPTION) -> dict[str, SecretStr]:
    return broker("azure", ASSET, pinned, (), set(needs))


@pytest.fixture
def azure(fixture_mode: FakeServer) -> Azure:
    _store()
    return Azure(fixture_mode)


def _payload(minted: dict[str, SecretStr], name: str) -> dict[str, object]:
    parsed = json.loads(minted[name].get_secret_value())
    assert isinstance(parsed, dict)
    return parsed


def test_the_arm_token_is_minted_after_the_subscription_check(azure: Azure) -> None:
    minted = _mint("azure_arm_token")

    assert len(azure.forms) == 1
    assert azure.forms[0] == {
        "grant_type": "client_credentials",
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "scope": ARM_SCOPE,
    }
    assert azure.gets[0].headers["authorization"] == f"Bearer {ARM_TOKEN}"
    assert azure.gets[0].path == f"/subscriptions/{SUBSCRIPTION}?api-version=2022-12-01"
    assert set(minted) == {"azure_arm_token"}
    arm = _payload(minted, "azure_arm_token")
    assert arm["access_token"] == ARM_TOKEN
    assert arm["scope"] == ARM_SCOPE
    assert arm["subscription_id"] == SUBSCRIPTION
    assert isinstance(arm["expires_at"], int)
    assert abs(arm["expires_at"] - (time.time() + 3599)) < 30
    assert CLIENT_SECRET not in minted["azure_arm_token"].get_secret_value()


def test_the_graph_token_is_requested_only_when_needed(azure: Azure) -> None:
    _mint("azure_arm_token")
    assert [f["scope"] for f in azure.forms] == [ARM_SCOPE]

    azure.forms.clear()
    minted = _mint("azure_arm_token", "azure_graph_token")

    assert [f["scope"] for f in azure.forms] == [ARM_SCOPE, GRAPH_SCOPE]
    graph = _payload(minted, "azure_graph_token")
    assert graph["access_token"] == GRAPH_TOKEN
    assert graph["scope"] == GRAPH_SCOPE
    assert "subscription_id" not in graph


def test_a_graph_only_need_still_verifies_the_subscription_but_returns_only_graph(
    azure: Azure,
) -> None:
    minted = _mint("azure_graph_token")

    assert set(minted) == {"azure_graph_token"}
    assert len(azure.gets) == 1
    assert ARM_TOKEN not in minted["azure_graph_token"].get_secret_value()


def test_no_graph_token_is_requested_when_the_subscription_is_wrong(azure: Azure) -> None:
    azure.subscription_reply = _json(404, {"error": {"code": "SubscriptionNotFound"}})

    with pytest.raises(CloudIdentityMismatch):
        _mint("azure_arm_token", "azure_graph_token")

    assert [f["scope"] for f in azure.forms] == [ARM_SCOPE]


@pytest.mark.parametrize(
    "reply",
    [
        _json(404, {}),
        _json(200, {"subscriptionId": "99999999-9999-9999-9999-999999999999"}),
        _json(200, {}),
        _json(200, {"subscriptionId": 5}),
    ],
)
def test_another_subscription_is_an_identity_mismatch(azure: Azure, reply: Reply) -> None:
    azure.subscription_reply = reply

    with pytest.raises(CloudIdentityMismatch) as raised:
        _mint("azure_arm_token")

    assert raised.value.reason == "cloud_identity_mismatch"
    assert ARM_TOKEN not in str(raised.value)


def test_the_subscription_id_matches_case_insensitively(azure: Azure) -> None:
    azure.subscription_reply = _json(
        200, {"subscriptionId": SUBSCRIPTION.upper(), "tenantId": TENANT.upper()}
    )

    assert "azure_arm_token" in _mint("azure_arm_token", pinned=SUBSCRIPTION.upper())


def test_a_rejected_arm_token_is_an_auth_failure_and_a_provider_error_a_token_failure(
    azure: Azure,
) -> None:
    azure.subscription_reply = _json(401, {})
    with pytest.raises(CloudAuthFailed):
        _mint("azure_arm_token")

    azure.subscription_reply = _json(403, {})
    with pytest.raises(CloudPermissionDenied):
        _mint("azure_arm_token")

    azure.subscription_reply = _json(503, {})
    with pytest.raises(CloudTokenFailed):
        _mint("azure_arm_token")


@pytest.mark.parametrize("status", [400, 401])
def test_refused_client_credentials_are_an_auth_failure_with_the_provider_code(
    azure: Azure, status: int
) -> None:
    azure.token_reply[ARM_SCOPE] = _json(
        status, {"error": "invalid_client", "error_description": "x"}
    )

    with pytest.raises(CloudAuthFailed) as raised:
        _mint("azure_arm_token")

    assert str(raised.value) == "cloud_auth_failed: invalid_client"
    assert azure.gets == []


def test_an_unavailable_or_malformed_token_endpoint_is_a_token_failure(azure: Azure) -> None:
    bad_answers = [
        _json(500, {}),
        _json(200, {"expires_in": 3599}),
        _json(200, {"access_token": ARM_TOKEN}),
        _json(200, {"access_token": ARM_TOKEN, "expires_in": 0}),
        _json(200, {"access_token": "", "expires_in": 3599}),
        _json(200, {"access_token": ARM_TOKEN, "expires_in": True}),
        Reply(200, b"<html>"),
    ]
    for reply in bad_answers:
        azure.token_reply[ARM_SCOPE] = reply
        with pytest.raises(CloudTokenFailed):
            _mint("azure_arm_token")


def test_a_string_lifetime_is_accepted(azure: Azure) -> None:
    azure.token_reply[ARM_SCOPE] = _json(200, {"access_token": ARM_TOKEN, "expires_in": "3599"})

    assert "azure_arm_token" in _mint("azure_arm_token")


def test_a_network_failure_is_a_token_failure(
    azure: Azure, monkeypatch: pytest.MonkeyPatch
) -> None:
    _unreachable(monkeypatch)

    with pytest.raises(CloudTokenFailed):
        _mint("azure_arm_token")


def test_a_domain_tenant_is_accepted(fixture_mode: FakeServer) -> None:
    _store("contoso.onmicrosoft.com")
    fake = Azure(fixture_mode, "contoso.onmicrosoft.com")
    claims = base64.urlsafe_b64encode(json.dumps({"tid": TENANT}).encode()).rstrip(b"=").decode()
    fake.token_reply[ARM_SCOPE] = _json(200, {"access_token": f"h.{claims}.s", "expires_in": 3599})

    assert "azure_arm_token" in _mint("azure_arm_token")
    assert len(fake.forms) == 1


@pytest.mark.parametrize(
    "tenant",
    ["../evil", "a/b", "x?y=1", "x#frag", "tenant id", "a" * 300, ".hidden", "..", "a b.com", "-x"],
)
def test_a_tenant_that_could_alter_the_url_is_refused(
    fixture_mode: FakeServer, tenant: str
) -> None:
    _store(tenant)
    fake = Azure(fixture_mode)

    with pytest.raises(CloudCredentialsMissing):
        _mint("azure_arm_token")

    assert fake.forms == []
    assert fixture_mode.seen == []


def test_missing_credentials_are_reported_without_a_request(fixture_mode: FakeServer) -> None:
    credentials.set_credential(ASSET, "azure_tenant_id", SecretStr(TENANT))

    with pytest.raises(CloudCredentialsMissing):
        _mint("azure_arm_token")

    assert fixture_mode.seen == []


def test_a_foreign_provider_name_or_bad_subscription_is_a_value_error(azure: Azure) -> None:
    with pytest.raises(ValueError, match="unsupported"):
        _mint("gcp_token")
    with pytest.raises(ValueError, match="invalid"):
        _mint("azure_arm_token", pinned="../subscriptions")
    assert azure.forms == []


def test_no_secret_or_token_reaches_any_exception_text_or_repr(azure: Azure) -> None:
    secrets_ = (CLIENT_SECRET, CLIENT_ID, ARM_TOKEN, GRAPH_TOKEN)
    azure.token_reply[ARM_SCOPE] = _json(400, {"error": f"bad {CLIENT_SECRET}"})
    scenarios: list[tuple[str, Reply]] = [
        ("token", azure.token_reply[ARM_SCOPE]),
        ("mismatch", _json(404, {})),
        ("denied", _json(401, {})),
    ]
    for kind, reply in scenarios:
        if kind == "token":
            pass
        else:
            azure.token_reply.clear()
            azure.subscription_reply = reply
        with pytest.raises(BrokerError) as raised:
            _mint("azure_arm_token", "azure_graph_token")
        text = f"{raised.value!s} {raised.value!r} {raised.value.args!r}"
        assert not any(secret in text for secret in secrets_)
