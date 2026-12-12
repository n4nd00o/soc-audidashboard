import json
import logging
import threading
import time
from collections.abc import Collection, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import keyring
import keyring.errors
import pytest
from audidash_core import credentials
from audidash_core.catalog import Trust
from audidash_core.client import cloud, remote
from audidash_core.client.api import AssetInfo
from audidash_core.client.cloud import CloudServiceError, approved_for
from audidash_core.client.remote import RemoteServiceError
from audidash_core.cloud.errors import (
    CloudAuthFailed,
    CloudIdentityMismatch,
    UnsupportedCredential,
)
from audidash_core.cloud.targets import CloudSettings, get_settings, save_settings
from audidash_core.manifest import (
    BROKER_SECRET_NAMES,
    EPHEMERAL_CREDENTIAL_NAMES,
    PluginManifest,
    load_manifest,
    manifest_sha256,
    read_manifest_bytes,
)
from audidash_core.runner import RunInput, RunResult, RunStatus
from audidash_core.scoring import Criticality
from audidash_core.testing import InMemoryKeyring
from cloud_fixture import FakeServer, Reply, Seen, fixture_mode, tls_server  # noqa: F401
from pydantic import SecretStr
from test_runner import make_plugin

ASSET_ID = "0b9f3c1e-1111-4222-8333-444455556666"
ACCOUNT = "123456789012"
SUBSCRIPTION = "1111aaaa-2222-3333-4444-55555555bbbb"
SESSION_TOKEN = "minted-session-token-VALUE-0001"  # noqa: S105 - test fixture
BODY = """\
sess = json.loads(payload["credentials"]["aws_session"])
emit(
    [finding(evidence="saw " + sess["session_token"])],
    ["names:" + ",".join(sorted(payload["credentials"]))],
)
"""
Broker = list[tuple[str, str, str, tuple[str, ...], frozenset[str]]]
Plugin = tuple[Path, PluginManifest, str]
SESSION_APPROVED = frozenset({"aws_session"})


def _asset(address: str | None = ACCOUNT, asset_type: str = "aws") -> AssetInfo:
    return AssetInfo.model_validate(
        {
            "id": ASSET_ID,
            "name": "prod",
            "address": address,
            "asset_type": asset_type,
            "criticality": Criticality.medium.value,
        }
    )


def _plugin(tmp_path: Path, body: str = BODY, **overrides: Any) -> Plugin:
    fields: dict[str, Any] = {
        "targets": ["aws"],
        "connection": "cloud_api",
        "credentials": ["aws_session"],
    }
    fields.update(overrides)
    plugin_dir = tmp_path / "demo-plugin"
    if not plugin_dir.exists():
        plugin_dir = make_plugin(tmp_path, body, **fields)
    manifest = load_manifest(plugin_dir)
    return plugin_dir, manifest, manifest_sha256(read_manifest_bytes(plugin_dir))


def _configure(tmp_path: Path, settings: CloudSettings | None = None) -> None:
    default = CloudSettings(provider="aws", pinned_id=ACCOUNT)
    save_settings(tmp_path / "cfg", ASSET_ID, settings or default)


class FakeBroker:
    """Stands in for ``broker`` and records how the façade called it."""

    def __init__(self, minted: dict[str, SecretStr] | None = None, error: Exception | None = None):
        self.calls: Broker = []
        self.minted = minted if minted is not None else {}
        self.error = error

    def __call__(
        self,
        provider: str,
        asset_id: str,
        pinned_id: str,
        regions: Sequence[str],
        needs: Collection[str],
    ) -> dict[str, SecretStr]:
        self.calls.append((provider, asset_id, pinned_id, tuple(regions), frozenset(needs)))
        if self.error is not None:
            raise self.error
        return self.minted


def _session(token: str = SESSION_TOKEN, lifetime_s: int = 3000) -> dict[str, SecretStr]:
    document = {"session_token": token, "expires_at": int(time.time()) + lifetime_s}
    return {"aws_session": SecretStr(json.dumps(document))}


def _run(
    tmp_path: Path,
    asset: AssetInfo | None,
    fake: FakeBroker | None = None,
    *,
    plugin: Plugin | None = None,
    run_input: RunInput | None = None,
    approved: frozenset[str] = SESSION_APPROVED,
) -> RunResult:
    plugin_dir, manifest, digest = plugin or _plugin(tmp_path)
    with pytest.MonkeyPatch.context() as patch:
        if fake is not None:
            patch.setattr(cloud, "_broker", lambda: fake)
        return cloud.run_cloud_for_asset(
            plugin_dir,
            run_input or RunInput(target="prod", target_type="aws"),
            asset,
            directory=tmp_path / "cfg",
            manifest=manifest,
            manifest_sha256=digest,
            approved_credentials=approved,
        )


def _blocked(result: RunResult, reason: str) -> None:
    assert (result.status, result.reason) == (RunStatus.blocked, reason), result


def test_a_plugin_that_is_not_cloud_api_is_blocked(tmp_path: Path) -> None:
    fake = FakeBroker()
    plugin = _plugin(tmp_path, connection="local", targets=["local"], credentials=[])
    _configure(tmp_path)

    _blocked(_run(tmp_path, _asset(), fake, plugin=plugin), "cloud_provider_mismatch")
    assert fake.calls == []


def test_a_run_without_an_asset_is_not_configured(tmp_path: Path) -> None:
    _blocked(_run(tmp_path, None, FakeBroker()), "cloud_not_configured")


@pytest.mark.parametrize("asset_type", ["linux", "m365", "network"])
def test_a_non_cloud_asset_is_a_provider_mismatch(tmp_path: Path, asset_type: str) -> None:
    fake = FakeBroker()
    _configure(tmp_path)

    _blocked(_run(tmp_path, _asset(asset_type=asset_type), fake), "cloud_provider_mismatch")
    assert fake.calls == []


def test_a_plugin_for_another_provider_is_a_provider_mismatch(tmp_path: Path) -> None:
    fake = FakeBroker()
    _configure(tmp_path, CloudSettings(provider="azure", pinned_id=SUBSCRIPTION))

    _blocked(_run(tmp_path, _asset(SUBSCRIPTION, "azure"), fake), "cloud_provider_mismatch")
    assert fake.calls == []


def test_a_run_input_for_another_target_type_is_a_provider_mismatch(tmp_path: Path) -> None:
    fake = FakeBroker()
    _configure(tmp_path)

    result = _run(tmp_path, _asset(), fake, run_input=RunInput(target="x", target_type="gcp"))

    _blocked(result, "cloud_provider_mismatch")


def test_an_asset_without_a_target_or_an_address_is_not_configured(tmp_path: Path) -> None:
    fake = FakeBroker()
    _blocked(_run(tmp_path, _asset(), fake), "cloud_not_configured")
    _configure(tmp_path)
    _blocked(_run(tmp_path, _asset(address=None), fake), "cloud_not_configured")
    assert fake.calls == []


def test_a_saved_target_of_another_provider_is_a_provider_mismatch(tmp_path: Path) -> None:
    fake = FakeBroker()
    _configure(tmp_path, CloudSettings(provider="gcp", pinned_id="my-project-01"))

    _blocked(_run(tmp_path, _asset(), fake), "cloud_provider_mismatch")
    assert fake.calls == []


@pytest.mark.parametrize("address", ["999999999999", "not-an-account"])
def test_a_changed_address_is_blocked_before_the_broker(tmp_path: Path, address: str) -> None:
    fake = FakeBroker()
    _configure(tmp_path)

    _blocked(_run(tmp_path, _asset(address), fake), "cloud_address_changed")
    assert fake.calls == []


def test_a_damaged_targets_file_is_not_configured_and_never_raises(tmp_path: Path) -> None:
    fake = FakeBroker()
    (tmp_path / "cfg").mkdir()
    (tmp_path / "cfg" / "cloud_targets.json").write_text("{broken", encoding="utf-8")

    _blocked(_run(tmp_path, _asset(), fake), "cloud_not_configured")
    assert fake.calls == []


def test_the_broker_gets_only_the_ephemeral_names_of_the_manifest(tmp_path: Path) -> None:
    fake = FakeBroker(_session())
    _configure(tmp_path, CloudSettings(provider="aws", pinned_id=ACCOUNT, regions=("eu-west-1",)))
    plugin = _plugin(tmp_path, credentials=["aws_session", "api_token"])

    result = _run(tmp_path, _asset(), fake, plugin=plugin)

    assert fake.calls == [("aws", ASSET_ID, ACCOUNT, ("eu-west-1",), frozenset({"aws_session"}))]
    assert result.status is RunStatus.ok, result


def test_a_plugin_with_no_ephemeral_credentials_still_runs(tmp_path: Path) -> None:
    fake = FakeBroker()
    _configure(tmp_path)
    body = 'emit(warnings=["names:" + ",".join(sorted(payload["credentials"]))])\n'

    result = _run(
        tmp_path,
        _asset(),
        fake,
        plugin=_plugin(tmp_path, body, credentials=[]),
        approved=frozenset(),
    )

    assert result.status is RunStatus.ok, result
    assert result.warnings == ["names:"]


def test_a_name_of_another_provider_is_a_provider_mismatch(tmp_path: Path) -> None:
    fake = FakeBroker()
    _configure(tmp_path)
    plugin = _plugin(tmp_path, credentials=["azure_arm_token"])

    result = _run(tmp_path, _asset(), fake, plugin=plugin, approved=frozenset({"azure_arm_token"}))

    _blocked(result, "cloud_provider_mismatch")
    assert fake.calls == []


# ---------------------------------------------------------------- consent gate


def test_a_credential_that_is_not_approved_is_never_minted(tmp_path: Path) -> None:
    fake = FakeBroker(_session())
    _configure(tmp_path)

    result = _run(tmp_path, _asset(), fake, approved=frozenset())

    _blocked(result, "cloud_credentials_not_approved")
    assert fake.calls == []


def test_an_approval_of_other_names_does_not_cover_the_needed_one(tmp_path: Path) -> None:
    fake = FakeBroker(_session())
    _configure(tmp_path)

    result = _run(tmp_path, _asset(), fake, approved=frozenset({"gcp_token"}))

    _blocked(result, "cloud_credentials_not_approved")


@pytest.mark.parametrize("trust", [Trust.official, Trust.verified])
def test_trusted_plugins_are_approved_for_all_their_declared_ephemeral_names(
    trust: Trust,
) -> None:
    declared = ["aws_session", "azure_arm_token", "api_token", "gcp_token"]

    approved = approved_for(trust, declared, [])

    assert approved == {"aws_session", "azure_arm_token", "gcp_token"}


def test_a_community_plugin_gets_only_what_the_user_consented_to() -> None:
    declared = ["aws_session", "azure_arm_token", "api_token"]

    assert approved_for(Trust.community, declared, []) == frozenset()
    assert approved_for(Trust.community, declared, ["azure_arm_token", "api_token"]) == {
        "azure_arm_token"
    }
    # consent to a name the plugin never declared grants nothing
    assert approved_for(Trust.community, declared, ["gcp_token"]) == frozenset()


def test_the_approval_is_always_a_subset_of_the_ephemeral_names() -> None:
    approved = approved_for(Trust.community, list(BROKER_SECRET_NAMES), list(BROKER_SECRET_NAMES))

    assert approved == frozenset()
    assert approved_for(Trust.official, ["aws_session"], []) <= EPHEMERAL_CREDENTIAL_NAMES


# ---------------------------------------------------------------- failures


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (CloudIdentityMismatch(), "cloud_identity_mismatch"),
        (CloudAuthFailed("InvalidClientTokenId"), "cloud_auth_failed"),
        (credentials.CredentialsBackendUnavailable("x"), "cloud_credentials_missing"),
        (UnsupportedCredential("unsupported"), "cloud_provider_mismatch"),
        (ValueError("bad"), "cloud_token_failed"),
        (OSError("disk detail"), "cloud_token_failed"),
        (keyring.errors.KeyringError("backend detail"), "cloud_token_failed"),
        (RuntimeError("boom"), "cloud_token_failed"),
    ],
)
def test_a_broker_failure_blocks_the_run_with_its_reason(
    tmp_path: Path, error: Exception, reason: str
) -> None:
    _configure(tmp_path)

    _blocked(_run(tmp_path, _asset(), FakeBroker(error=error)), reason)


def test_an_unexpected_failure_is_logged_by_type_only(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    _configure(tmp_path)
    caplog.set_level(logging.DEBUG)

    _run(tmp_path, _asset(), FakeBroker(error=RuntimeError("secret-detail-VALUE")))

    assert "RuntimeError" in caplog.text
    assert "secret-detail-VALUE" not in caplog.text


# ---------------------------------------------------------------- pin, target, timeout


def test_a_swapped_plugin_yaml_makes_no_provider_call(tmp_path: Path) -> None:
    fake = FakeBroker(_session())
    _configure(tmp_path)
    plugin = _plugin(tmp_path)
    manifest_file = plugin[0] / "plugin.yaml"
    manifest_file.write_text(
        manifest_file.read_text(encoding="utf-8").replace("Demo plugin", "Swapped"),
        encoding="utf-8",
    )

    result = _run(tmp_path, _asset(), fake, plugin=plugin)

    assert result.status is RunStatus.blocked
    assert result.reason is not None
    assert result.reason.startswith("integrity:")
    assert fake.calls == []


def test_an_unreadable_plugin_yaml_makes_no_provider_call(tmp_path: Path) -> None:
    fake = FakeBroker(_session())
    _configure(tmp_path)
    plugin = _plugin(tmp_path)
    (plugin[0] / "plugin.yaml").unlink()

    result = _run(tmp_path, _asset(), fake, plugin=plugin)

    assert result.status is RunStatus.blocked
    assert fake.calls == []


def test_the_run_target_is_forced_to_the_pinned_account(tmp_path: Path) -> None:
    _configure(tmp_path)
    run_input = RunInput(target="somewhere-else", target_type="aws")

    result = _run(tmp_path, _asset(), FakeBroker(_session()), run_input=run_input)

    assert result.status is RunStatus.ok, result
    assert result.target == ACCOUNT


def _spy_on_the_run(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    seen: dict[str, Any] = {}

    def fake_run(plugin_dir: Path, run_input: RunInput, timeout_s: int, **kw: Any) -> RunResult:
        seen["timeout_s"] = timeout_s
        now = datetime.now(UTC)
        return RunResult(
            plugin_id="p",
            plugin_version="0.1.0",
            target=run_input.target,
            status=RunStatus.ok,
            reason=None,
            findings=[],
            warnings=["from-plugin"],
            started_at=now,
            finished_at=now,
            stderr_tail="",
        )

    monkeypatch.setattr(cloud, "run_plugin", fake_run)
    return seen


def test_the_timeout_never_outlives_the_tokens(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = _spy_on_the_run(monkeypatch)
    _configure(tmp_path)

    result = _run(tmp_path, _asset(), FakeBroker(_session(lifetime_s=200)))

    assert 150 <= seen["timeout_s"] <= 170
    assert result.warnings[0] == "from-plugin"
    assert "timeout" in result.warnings[-1]


def test_a_long_lived_token_leaves_the_timeout_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = _spy_on_the_run(monkeypatch)
    _configure(tmp_path)

    result = _run(tmp_path, _asset(), FakeBroker(_session(lifetime_s=3000)))

    assert seen["timeout_s"] == 300
    assert result.warnings == ["from-plugin"]


def test_a_token_about_to_expire_is_not_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = _spy_on_the_run(monkeypatch)
    _configure(tmp_path)

    result = _run(tmp_path, _asset(), FakeBroker(_session(lifetime_s=20)))

    _blocked(result, "cloud_token_failed")
    assert seen == {}


def test_the_minted_token_reaches_the_plugin_and_is_scrubbed_from_its_output(
    tmp_path: Path,
) -> None:
    _configure(tmp_path)
    leaked = RunInput(
        target="prod",
        target_type="aws",
        credentials={"aws_secret_access_key": SecretStr("long-term-secret-VALUE-9999")},
    )

    result = _run(tmp_path, _asset(), FakeBroker(_session()), run_input=leaked)

    assert result.status is RunStatus.ok, result
    assert result.warnings == ["names:aws_session"]
    dump = result.model_dump_json()
    assert SESSION_TOKEN not in dump
    assert "[REDACTED:credential]" in result.findings[0].evidence


def test_a_real_aws_run_end_to_end(tmp_path: Path, fixture_mode: FakeServer) -> None:
    def sts(seen: Seen) -> Reply:
        action = seen.body.decode().split("Action=")[1].split("&")[0]
        if action == "GetCallerIdentity":
            inner = f"<Account>{ACCOUNT}</Account>"
        else:
            inner = (
                "<Credentials><AccessKeyId>ASIAEND2END00000001</AccessKeyId>"
                "<SecretAccessKey>end-to-end-secret-VALUE</SecretAccessKey>"
                f"<SessionToken>{SESSION_TOKEN}</SessionToken>"
                "<Expiration>2099-01-01T00:00:00Z</Expiration></Credentials>"
            )
        body = f"<{action}Response><{action}Result>{inner}</{action}Result></{action}Response>"
        return Reply(200, body.encode(), {"Content-Type": "text/xml"})

    fixture_mode.route("/", sts)
    credentials.set_credential(ASSET_ID, "aws_access_key_id", SecretStr("AKIAEND2END0000001"))
    credentials.set_credential(ASSET_ID, "aws_secret_access_key", SecretStr("long-term-VALUE-1"))
    _configure(tmp_path)
    plugin_dir, manifest, digest = _plugin(tmp_path)

    result = cloud.run_cloud_for_asset(
        plugin_dir,
        RunInput(target="prod", target_type="aws"),
        _asset(),
        directory=tmp_path / "cfg",
        manifest=manifest,
        manifest_sha256=digest,
        approved_credentials=SESSION_APPROVED,
        cancel_event=threading.Event(),
    )

    assert result.status is RunStatus.ok, result
    assert SESSION_TOKEN not in result.model_dump_json()
    assert "long-term-VALUE-1" not in result.model_dump_json()


def test_the_public_signature_has_no_broker_seam() -> None:
    assert "broker_fn" not in cloud.run_cloud_for_asset.__kwdefaults__  # type: ignore[operator]
    assert cloud.resolve_asset is remote.resolve_asset


# ---------------------------------------------------------------- settings helpers


def test_saving_a_target_pins_the_account_from_the_asset_address(tmp_path: Path) -> None:
    change = cloud.set_cloud_target(tmp_path, _asset(), regions=["eu-west-1"])

    saved = CloudSettings(provider="aws", pinned_id=ACCOUNT, regions=("eu-west-1",))
    assert (change.current, change.previous) == (saved, None)
    assert cloud.get_cloud_target(tmp_path, ASSET_ID) == saved
    assert get_settings(tmp_path, ASSET_ID) == saved


def test_saving_again_reports_the_previous_pin(tmp_path: Path) -> None:
    first = cloud.set_cloud_target(tmp_path, _asset("111111111111"))

    second = cloud.set_cloud_target(tmp_path, _asset("222222222222"))

    assert second.previous == first.current
    assert (second.previous.pinned_id, second.current.pinned_id) == ("111111111111", "222222222222")


def test_aws_regions_default_and_other_providers_have_none(tmp_path: Path) -> None:
    assert cloud.set_cloud_target(tmp_path, _asset()).current.regions == ("us-east-1",)
    gcp = cloud.set_cloud_target(tmp_path, _asset("my-project-01", "gcp")).current
    assert (gcp.provider, gcp.regions) == ("gcp", ())


@pytest.mark.parametrize(
    ("address", "asset_type", "regions", "message"),
    [
        (None, "aws", None, "não tem endereço"),
        ("garbage", "aws", None, "12 dígitos"),
        ("garbage", "azure", None, "GUID"),
        ("Garbage", "gcp", None, "projeto"),
        (ACCOUNT, "linux", None, "provedor de nuvem"),
        (ACCOUNT, "aws", ["not a region"], "região"),
        ("my-project-01", "gcp", ["us-east-1"], "somente à AWS"),
    ],
)
def test_an_unusable_target_is_refused_with_a_specific_message(
    tmp_path: Path, address: str | None, asset_type: str, regions: list[str] | None, message: str
) -> None:
    with pytest.raises(CloudServiceError, match=message) as raised:
        cloud.set_cloud_target(tmp_path, _asset(address, asset_type), regions=regions)

    assert raised.value.invalid_input
    assert isinstance(raised.value, RemoteServiceError)
    assert not (tmp_path / "cloud_targets.json").exists()


def test_deleting_a_target_reports_whether_there_was_one(tmp_path: Path) -> None:
    cloud.set_cloud_target(tmp_path, _asset())

    assert cloud.delete_cloud_target(tmp_path, ASSET_ID) is True
    assert cloud.delete_cloud_target(tmp_path, ASSET_ID) is False
    assert cloud.get_cloud_target(tmp_path, ASSET_ID) is None


def test_the_credential_names_of_each_provider_are_listed_for_the_uis() -> None:
    assert cloud.cloud_credential_names("aws") == [
        "aws_access_key_id",
        "aws_secret_access_key",
        "aws_role_arn",
        "aws_external_id",
    ]
    assert cloud.cloud_credential_names("azure") == [
        "azure_tenant_id",
        "azure_client_id",
        "azure_client_secret",
    ]
    assert cloud.cloud_credential_names("gcp") == ["gcp_service_account_key"]
    with pytest.raises(ValueError, match="provider"):
        cloud.cloud_credential_names("m365")
    union = {n for p in ("aws", "azure", "gcp") for n in cloud.cloud_credential_names(p)}
    assert union == BROKER_SECRET_NAMES


# ---------------------------------------------------------------- credentials helpers


def test_a_broker_secret_is_stored_and_listed_by_name() -> None:
    cloud.set_cloud_credential(ASSET_ID, "aws_access_key_id", SecretStr("AKIAEXAMPLE0000001"))
    cloud.set_cloud_credential(ASSET_ID, "azure_tenant_id", SecretStr("ab"))
    credentials.set_credential(ASSET_ID, "ssh_password", SecretStr("a-login-password"))

    assert cloud.list_cloud_credential_names(ASSET_ID) == ["aws_access_key_id", "azure_tenant_id"]
    assert cloud.delete_cloud_credential(ASSET_ID, "aws_access_key_id") is True
    assert cloud.delete_cloud_credential(ASSET_ID, "aws_access_key_id") is False


@pytest.mark.parametrize("name", ["ssh_password", "aws_session", "api_token", "../x"])
def test_only_broker_secret_names_are_accepted(name: str) -> None:
    with pytest.raises(CloudServiceError) as raised:
        cloud.set_cloud_credential(ASSET_ID, name, SecretStr("a-long-enough-value"))
    assert raised.value.invalid_input


def test_a_short_secret_is_refused_but_a_short_identifier_is_kept() -> None:
    with pytest.raises(CloudServiceError, match="curto"):
        cloud.set_cloud_credential(ASSET_ID, "azure_client_secret", SecretStr("abc"))
    cloud.set_cloud_credential(ASSET_ID, "azure_client_id", SecretStr("abc"))


def test_the_gcp_key_is_stored_as_a_resolved_path_with_a_privacy_advice(tmp_path: Path) -> None:
    key = tmp_path / "sa.json"
    key.write_text("{}", encoding="utf-8")

    advice = cloud.set_cloud_credential(ASSET_ID, "gcp_service_account_key", SecretStr(str(key)))

    stored = credentials.get_credential(ASSET_ID, "gcp_service_account_key")
    assert stored is not None
    assert stored.get_secret_value() == str(key.resolve())
    assert advice is not None
    assert "diretório privado" in advice
    assert cloud.set_cloud_credential(ASSET_ID, "azure_client_id", SecretStr("abc")) is None


def test_a_gcp_key_path_must_be_a_small_regular_file(tmp_path: Path) -> None:
    big = tmp_path / "big.json"
    big.write_bytes(b"x" * (64 * 1024 + 1))
    for path in (tmp_path / "missing.json", tmp_path, big):
        with pytest.raises(CloudServiceError) as raised:
            cloud.set_cloud_credential(ASSET_ID, "gcp_service_account_key", SecretStr(str(path)))
        assert raised.value.invalid_input
    assert credentials.get_credential(ASSET_ID, "gcp_service_account_key") is None


def test_an_unavailable_keyring_is_reported_without_details() -> None:
    memory = keyring.get_keyring()
    assert isinstance(memory, InMemoryKeyring)
    memory.fail_with = RuntimeError("backend says: secret-detail")

    with pytest.raises(CloudServiceError) as raised:
        cloud.set_cloud_credential(ASSET_ID, "aws_access_key_id", SecretStr("AKIAEXAMPLE0000001"))

    assert "secret-detail" not in str(raised.value)


def test_without_isolation_a_cloud_run_is_blocked_unless_allowed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from audidash_core import sandbox

    monkeypatch.setattr(sandbox, "current", lambda: None)
    _configure(tmp_path)
    plugin = _plugin(tmp_path, "emit()\n", credentials=[])

    blocked = _run(tmp_path, _asset(), FakeBroker(), plugin=plugin, approved=frozenset())
    _blocked(blocked, "sandbox_unavailable")

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(cloud, "_broker", FakeBroker)
        allowed = cloud.run_cloud_for_asset(
            plugin[0],
            RunInput(target="prod", target_type="aws"),
            _asset(),
            directory=tmp_path / "cfg",
            manifest=plugin[1],
            manifest_sha256=plugin[2],
            approved_credentials=frozenset(),
            allow_unsandboxed=True,
        )
    assert allowed.status is RunStatus.ok, allowed
    assert allowed.sandboxed is False
