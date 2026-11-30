"""Cloud broker secret names are reserved like the transport login ones."""

from pathlib import Path

import pytest
from audidash_core import credentials
from audidash_core.manifest import (
    BROKER_SECRET_NAMES,
    EPHEMERAL_CREDENTIAL_NAMES,
    ManifestError,
    load_manifest,
)
from audidash_core.runner import RunInput, RunStatus, run_local
from pydantic import SecretStr
from test_runner import make_plugin

ASSET = "asset-1"


def test_the_name_sets_are_exactly_the_documented_ones() -> None:
    assert {"aws_access_key_id", "aws_secret_access_key", "aws_role_arn", "aws_external_id"} <= (
        BROKER_SECRET_NAMES
    )
    assert {"azure_tenant_id", "azure_client_id", "azure_client_secret"} <= BROKER_SECRET_NAMES
    assert "gcp_service_account_key" in BROKER_SECRET_NAMES
    assert EPHEMERAL_CREDENTIAL_NAMES == {
        "aws_session",
        "azure_arm_token",
        "azure_graph_token",
        "gcp_token",
    }
    assert BROKER_SECRET_NAMES.isdisjoint(EPHEMERAL_CREDENTIAL_NAMES)
    assert credentials.BROKER_SECRET_NAMES is BROKER_SECRET_NAMES


@pytest.mark.parametrize("name", sorted(BROKER_SECRET_NAMES))
def test_a_manifest_cannot_list_a_broker_secret(tmp_path: Path, name: str) -> None:
    plugin = make_plugin(tmp_path, "emit()\n", credentials=[name])
    with pytest.raises(ManifestError, match="credentials"):
        load_manifest(plugin)


@pytest.mark.parametrize("name", sorted(EPHEMERAL_CREDENTIAL_NAMES))
def test_a_manifest_may_list_an_ephemeral_credential(tmp_path: Path, name: str) -> None:
    assert load_manifest(make_plugin(tmp_path, "emit()\n", credentials=[name])).credentials == [
        name
    ]


def test_a_broker_secret_never_reaches_a_plugin_payload(tmp_path: Path) -> None:
    body = 'emit(warnings=["names:" + ",".join(sorted(payload["credentials"]))])\n'
    plugin = make_plugin(tmp_path, body, credentials=["gcp_token"])
    creds = {
        "gcp_token": SecretStr("t" * 20),
        "aws_secret_access_key": SecretStr("s" * 20),
        "azure_client_secret": SecretStr("c" * 20),
    }
    result = run_local(
        plugin,
        RunInput(target="p", target_type="local", credentials=creds),  # type: ignore[arg-type]
    )
    assert result.status is RunStatus.ok, result
    assert result.warnings == ["names:gcp_token"]


def test_a_short_identifier_is_stored_but_a_short_secret_is_refused() -> None:
    credentials.set_credential(ASSET, "azure_tenant_id", SecretStr("ab"))
    assert credentials.get_credential(ASSET, "azure_tenant_id") == SecretStr("ab")
    with pytest.raises(credentials.SecretTooShort):
        credentials.set_credential(ASSET, "azure_client_secret", SecretStr("ab"))
