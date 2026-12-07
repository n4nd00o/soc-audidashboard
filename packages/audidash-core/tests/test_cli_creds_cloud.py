import getpass
from collections.abc import Callable
from pathlib import Path

import pytest
from audidash_core import cli_server, credentials
from audidash_core.client.api import AssetInfo
from cli_cloud_support import (  # noqa: F401 - fixtures and helpers
    ACCOUNT,
    AWS_ID,
    AZ_ID,
    GCP_ID,
    LINUX_ID,
    OTHER_ACCOUNT,
    SECRET,
    SUBSCRIPTION,
    TOKEN,
    answers,
    cfg,
    make_asset,
    no_prompt,
    no_tty,
    pin,
    run_cli,
    tty,
)
from pydantic import SecretStr

# ------------------------------------------------------------------ creds


def _no_getpass(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(_prompt: str = "") -> str:
        raise AssertionError("a visible value must not use getpass")

    monkeypatch.setattr(getpass, "getpass", refuse)


def test_creds_set_reads_a_secret_name_with_getpass_and_never_prints_it(
    cfg: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(getpass, "getpass", lambda _prompt="": SECRET)
    monkeypatch.setattr("builtins.input", no_prompt)

    code, out, err = run_cli(["creds", "set", "prod-aws", "aws_secret_access_key"], capsys)

    assert code == 0
    assert SECRET not in out + err
    stored = credentials.get_credential(AWS_ID, "aws_secret_access_key")
    assert stored is not None and stored.get_secret_value() == SECRET


@pytest.mark.parametrize(
    ("name", "asset", "asset_id", "value"),
    [
        ("aws_role_arn", "prod-aws", AWS_ID, "arn:aws:iam::123456789012:role/audit"),
        ("azure_tenant_id", "prod-az", AZ_ID, "2222bbbb-3333-4444-5555-66666666cccc"),
        ("azure_client_id", "prod-az", AZ_ID, "3333cccc-4444-5555-6666-77777777dddd"),
    ],
)
def test_creds_set_reads_a_non_secret_name_with_a_visible_prompt(
    cfg: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    name: str,
    asset: str,
    asset_id: str,
    value: str,
) -> None:
    _no_getpass(monkeypatch)
    monkeypatch.setattr("builtins.input", answers(f"  {value}  "))

    code, _, _ = run_cli(["creds", "set", asset, name], capsys)

    stored = credentials.get_credential(asset_id, name)
    assert code == 0 and stored is not None and stored.get_secret_value() == value


def test_creds_set_gcp_key_asks_for_the_path_and_prints_the_advice(
    cfg: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    key = tmp_path / "sa.json"
    key.write_text('{"type": "service_account"}', encoding="utf-8")
    _no_getpass(monkeypatch)
    monkeypatch.setattr("builtins.input", answers(str(key)))

    code, out, err = run_cli(["creds", "set", "prod-gcp", "gcp_service_account_key"], capsys)

    stored = credentials.get_credential(GCP_ID, "gcp_service_account_key")
    assert code == 0 and stored is not None
    assert stored.get_secret_value() == str(key.resolve())
    assert "diretório privado" in out + err


def test_creds_set_gcp_key_rejects_a_missing_file(
    cfg: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("builtins.input", answers(str(tmp_path / "missing.json")))

    code, _, err = run_cli(["creds", "set", "prod-gcp", "gcp_service_account_key"], capsys)

    assert code == 2 and "caminho" in err
    assert credentials.list_credentials(GCP_ID) == []


@pytest.mark.parametrize(
    ("asset", "name"),
    [
        ("prod-aws", "azure_client_secret"),  # another provider's name
        ("prod-gcp", "aws_role_arn"),
        ("prod-aws", "ssh_password"),  # a transport name on a cloud asset
        ("srv-01", "aws_role_arn"),  # a cloud name on a host asset
    ],
)
def test_creds_set_validates_the_name_against_the_asset_type(
    cfg: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    asset: str,
    name: str,
) -> None:
    monkeypatch.setattr(getpass, "getpass", lambda _prompt="": SECRET)
    monkeypatch.setattr("builtins.input", no_prompt)

    code, _, err = run_cli(["creds", "set", asset, name], capsys)

    assert code == 2 and err.strip()
    assert credentials.list_credentials(AWS_ID) == []
    assert credentials.list_credentials(GCP_ID) == []


def test_creds_list_and_rm_work_for_cloud_names(
    cfg: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(getpass, "getpass", lambda _prompt="": SECRET)
    assert run_cli(["creds", "set", "prod-aws", "aws_access_key_id"], capsys)[0] == 0

    code, out, _ = run_cli(["creds", "list", "prod-aws"], capsys)
    assert code == 0 and "aws_access_key_id" in out and SECRET not in out

    assert run_cli(["creds", "rm", "prod-aws", "aws_access_key_id"], capsys)[0] == 0
    assert run_cli(["creds", "rm", "prod-aws", "aws_access_key_id"], capsys)[0] == 1
    assert credentials.list_credentials(AWS_ID) == []


@pytest.mark.parametrize(
    ("asset", "name"),
    [("prod-aws", "azure_client_secret"), ("prod-aws", "ssh_password"), ("srv-01", "aws_role_arn")],
)
def test_creds_rm_validates_the_name_against_the_asset_type(
    cfg: Path, capsys: pytest.CaptureFixture[str], asset: str, name: str
) -> None:
    code, _, err = run_cli(["creds", "rm", asset, name], capsys)

    assert code == 2 and err.strip()


def _server_down(_directory: Path) -> list[AssetInfo]:
    raise cli_server.ServerCliError("servidor inacessível")


def _asset_deleted(_directory: Path) -> list[AssetInfo]:
    return []


def _type_changed(_directory: Path) -> list[AssetInfo]:
    return [make_asset(AWS_ID, "prod-aws", "srv-02.example.com", "linux")]


@pytest.mark.parametrize("listing", [_server_down, _asset_deleted, _type_changed])
def test_a_stored_secret_can_always_be_removed(
    cfg: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    listing: Callable[[Path], list[AssetInfo]],
) -> None:
    credentials.set_credential(AWS_ID, "aws_secret_access_key", SecretStr(SECRET))
    monkeypatch.setattr(cli_server, "_list_assets", listing)

    code, out, err = run_cli(["creds", "rm", AWS_ID, "aws_secret_access_key"], capsys)

    assert code == 0, err
    assert credentials.list_credentials(AWS_ID) == []
    assert SECRET not in out + err


def test_removing_a_missing_secret_offline_says_there_is_none(
    cfg: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli_server, "_list_assets", _server_down)

    code, _, err = run_cli(["creds", "rm", AWS_ID, "aws_role_arn"], capsys)

    assert code == 1 and "não tem a credencial" in err
