import base64
import getpass
import json
from collections.abc import Callable, Collection, Iterator, Sequence
from pathlib import Path
from typing import Any

import keyring
import pytest
from audidash_core import cli_server, credentials
from audidash_core.cli import main
from audidash_core.client import cloud
from audidash_core.client import config as client_config
from audidash_core.client.api import AssetInfo
from audidash_core.cloud.targets import CloudSettings, get_settings, save_settings
from audidash_core.testing import InMemoryKeyring
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import SecretStr
from test_runner import make_plugin

AWS_ID = "0b9f3c1e-1111-4222-8333-444455556666"
AZ_ID = "0b9f3c1e-2222-4222-8333-444455556666"
GCP_ID = "0b9f3c1e-3333-4222-8333-444455556666"
LINUX_ID = "0b9f3c1e-4444-4222-8333-444455556666"
ACCOUNT = "123456789012"
OTHER_ACCOUNT = "210987654321"
SUBSCRIPTION = "1111aaaa-2222-3333-4444-55555555bbbb"
SECRET = "AKIA-very-secret-access-key-value"  # noqa: S105 - test fixture value
TOKEN = "minted-session-token-VALUE-0001"  # noqa: S105 - test fixture value


def _asset(id_: str, name: str, address: str | None, kind: str) -> AssetInfo:
    return AssetInfo.model_validate(
        {"id": id_, "name": name, "address": address, "asset_type": kind, "criticality": "medium"}
    )


ASSETS = [
    _asset(AWS_ID, "prod-aws", ACCOUNT, "aws"),
    _asset(AZ_ID, "prod-az", SUBSCRIPTION, "azure"),
    _asset(GCP_ID, "prod-gcp", "my-project-123", "gcp"),
    _asset(LINUX_ID, "srv-01", "srv-01.example.com", "linux"),
]


@pytest.fixture
def cfg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    directory = tmp_path / "cfg"
    monkeypatch.setattr(client_config, "default_config_dir", lambda: directory)
    monkeypatch.setattr(cli_server, "_list_assets", lambda _directory: ASSETS)
    memory = InMemoryKeyring()
    previous = keyring.get_keyring()
    keyring.set_keyring(memory)
    yield directory
    keyring.set_keyring(previous)


class _Tty:
    def __init__(self, tty: bool = True) -> None:
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


@pytest.fixture(autouse=True)
def tty(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.stdin", _Tty())


def _no_tty(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.stdin", _Tty(False))


def _answers(*answers: str) -> Callable[[str], str]:
    queue = list(answers)

    def answer(_prompt: str = "") -> str:
        return queue.pop(0)

    return answer


def _no_prompt(_prompt: str = "") -> str:
    raise AssertionError("no prompt expected")


def _run(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _pin(cfg: Path, asset_id: str, **fields: Any) -> None:
    data: dict[str, Any] = {"provider": "aws", "pinned_id": ACCOUNT}
    data.update(fields)
    save_settings(cfg, asset_id, CloudSettings(**data))


# ------------------------------------------------------------------ cloud set / show / rm


@pytest.mark.parametrize(
    ("name", "asset_id", "provider", "pinned"),
    [
        ("prod-aws", AWS_ID, "aws", ACCOUNT),
        ("prod-az", AZ_ID, "azure", SUBSCRIPTION),
        ("prod-gcp", GCP_ID, "gcp", "my-project-123"),
    ],
)
def test_cloud_set_pins_the_address_of_the_asset(
    cfg: Path,
    capsys: pytest.CaptureFixture[str],
    name: str,
    asset_id: str,
    provider: str,
    pinned: str,
) -> None:
    code, out, _ = _run(["cloud", "set", name], capsys)

    settings = get_settings(cfg, asset_id)
    assert code == 0 and settings is not None
    assert (settings.provider, settings.pinned_id) == (provider, pinned)
    assert pinned in out


def test_cloud_set_saves_the_regions(cfg: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = _run(["cloud", "set", "prod-aws", "--regions", "us-east-1, eu-west-1"], capsys)

    settings = get_settings(cfg, AWS_ID)
    assert code == 0 and settings is not None
    assert settings.regions == ("us-east-1", "eu-west-1")
    assert "eu-west-1" in out


def test_cloud_set_rejects_regions_outside_aws(
    cfg: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, _, err = _run(["cloud", "set", "prod-az", "--regions", "us-east-1"], capsys)

    assert code == 2 and "AWS" in err
    assert get_settings(cfg, AZ_ID) is None


def test_cloud_set_rejects_an_invalid_region(cfg: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, _, err = _run(["cloud", "set", "prod-aws", "--regions", "not a region"], capsys)

    assert code == 2 and "região" in err
    assert get_settings(cfg, AWS_ID) is None


def test_cloud_set_rejects_an_asset_that_is_not_a_cloud_provider(
    cfg: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, _, err = _run(["cloud", "set", "srv-01"], capsys)

    assert code == 2 and "nuvem" in err


def test_cloud_set_unknown_asset(cfg: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, _, err = _run(["cloud", "set", "nope"], capsys)

    assert code == 2 and "prod-aws" in err


def test_cloud_set_the_same_pin_needs_no_confirmation(
    cfg: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _pin(cfg, AWS_ID)
    monkeypatch.setattr("builtins.input", _no_prompt)

    code, _, _ = _run(["cloud", "set", "prod-aws", "--regions", "sa-east-1"], capsys)

    settings = get_settings(cfg, AWS_ID)
    assert code == 0 and settings is not None and settings.regions == ("sa-east-1",)


def _repin_setup(cfg: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _pin(cfg, AWS_ID, pinned_id=OTHER_ACCOUNT)  # the server asset now says ACCOUNT


def test_cloud_set_repin_shows_old_and_new_and_saves_after_a_yes(
    cfg: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _repin_setup(cfg, monkeypatch)
    monkeypatch.setattr("builtins.input", _answers("s"))

    code, out, err = _run(["cloud", "set", "prod-aws"], capsys)

    settings = get_settings(cfg, AWS_ID)
    assert code == 0 and settings is not None and settings.pinned_id == ACCOUNT
    shown = out + err
    assert f"{OTHER_ACCOUNT} → {ACCOUNT}" in shown
    assert "[s/N]" in err


@pytest.mark.parametrize("answer", ["", "n", "no"])
def test_cloud_set_repin_declined_keeps_the_old_pin(
    cfg: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], answer: str
) -> None:
    _repin_setup(cfg, monkeypatch)
    monkeypatch.setattr("builtins.input", _answers(answer))

    code, _, _ = _run(["cloud", "set", "prod-aws"], capsys)

    settings = get_settings(cfg, AWS_ID)
    assert code == 1 and settings is not None and settings.pinned_id == OTHER_ACCOUNT


def test_cloud_set_repin_yes_flag_is_not_enough(
    cfg: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _repin_setup(cfg, monkeypatch)
    _no_tty(monkeypatch)
    monkeypatch.setattr("builtins.input", _no_prompt)

    code, _, err = _run(["cloud", "set", "prod-aws", "--yes"], capsys)

    settings = get_settings(cfg, AWS_ID)
    assert code == 1 and settings is not None and settings.pinned_id == OTHER_ACCOUNT
    assert "interativ" in err


def test_cloud_set_repin_with_a_closed_stdin_changes_nothing(
    cfg: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _repin_setup(cfg, monkeypatch)

    def closed(_prompt: str = "") -> str:
        raise EOFError

    monkeypatch.setattr("builtins.input", closed)

    code, _, _ = _run(["cloud", "set", "prod-aws"], capsys)

    settings = get_settings(cfg, AWS_ID)
    assert code == 1 and settings is not None and settings.pinned_id == OTHER_ACCOUNT


def test_cloud_show_and_rm(cfg: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _pin(cfg, AWS_ID, regions=("eu-west-1",))

    code, out, _ = _run(["cloud", "show", "prod-aws"], capsys)
    assert code == 0 and ACCOUNT in out and "aws" in out and "eu-west-1" in out

    assert _run(["cloud", "rm", "prod-aws"], capsys)[0] == 0
    assert get_settings(cfg, AWS_ID) is None
    assert _run(["cloud", "rm", "prod-aws"], capsys)[0] == 1
    code, _, err = _run(["cloud", "show", "prod-aws"], capsys)
    assert code == 1 and "não configurad" in err


def test_cloud_show_warns_when_the_address_no_longer_matches_the_pin(
    cfg: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _pin(cfg, AWS_ID, pinned_id=OTHER_ACCOUNT)

    code, out, _ = _run(["cloud", "show", "prod-aws"], capsys)

    assert code == 0 and OTHER_ACCOUNT in out and "diferente" in out.lower()


def test_cloud_show_with_a_damaged_file_is_a_one_line_error(
    cfg: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg.mkdir(parents=True)
    (cfg / "cloud_targets.json").write_text("garbage", encoding="utf-8")

    code, _, err = _run(["cloud", "show", "prod-aws"], capsys)

    assert code == 1 and err.strip()


# ------------------------------------------------------------------ creds


def _no_getpass(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(_prompt: str = "") -> str:
        raise AssertionError("a visible value must not use getpass")

    monkeypatch.setattr(getpass, "getpass", refuse)


def test_creds_set_reads_a_secret_name_with_getpass_and_never_prints_it(
    cfg: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(getpass, "getpass", lambda _prompt="": SECRET)
    monkeypatch.setattr("builtins.input", _no_prompt)

    code, out, err = _run(["creds", "set", "prod-aws", "aws_secret_access_key"], capsys)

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
    monkeypatch.setattr("builtins.input", _answers(f"  {value}  "))

    code, _, _ = _run(["creds", "set", asset, name], capsys)

    stored = credentials.get_credential(asset_id, name)
    assert code == 0 and stored is not None and stored.get_secret_value() == value


def test_creds_set_gcp_key_asks_for_the_path_and_prints_the_advice(
    cfg: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    key = tmp_path / "sa.json"
    key.write_text('{"type": "service_account"}', encoding="utf-8")
    _no_getpass(monkeypatch)
    monkeypatch.setattr("builtins.input", _answers(str(key)))

    code, out, err = _run(["creds", "set", "prod-gcp", "gcp_service_account_key"], capsys)

    stored = credentials.get_credential(GCP_ID, "gcp_service_account_key")
    assert code == 0 and stored is not None
    assert stored.get_secret_value() == str(key.resolve())
    assert "diretório privado" in out + err


def test_creds_set_gcp_key_rejects_a_missing_file(
    cfg: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("builtins.input", _answers(str(tmp_path / "missing.json")))

    code, _, err = _run(["creds", "set", "prod-gcp", "gcp_service_account_key"], capsys)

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
    monkeypatch.setattr("builtins.input", _no_prompt)

    code, _, err = _run(["creds", "set", asset, name], capsys)

    assert code == 2 and err.strip()
    assert credentials.list_credentials(AWS_ID) == []
    assert credentials.list_credentials(GCP_ID) == []


def test_creds_list_and_rm_work_for_cloud_names(
    cfg: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(getpass, "getpass", lambda _prompt="": SECRET)
    assert _run(["creds", "set", "prod-aws", "aws_access_key_id"], capsys)[0] == 0

    code, out, _ = _run(["creds", "list", "prod-aws"], capsys)
    assert code == 0 and "aws_access_key_id" in out and SECRET not in out

    assert _run(["creds", "rm", "prod-aws", "aws_access_key_id"], capsys)[0] == 0
    assert _run(["creds", "rm", "prod-aws", "aws_access_key_id"], capsys)[0] == 1
    assert credentials.list_credentials(AWS_ID) == []


# ------------------------------------------------------------------ run


class FakeBroker:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, frozenset[str]]] = []

    def __call__(
        self,
        provider: str,
        asset_id: str,
        pinned_id: str,
        regions: Sequence[str],
        needs: Collection[str],
    ) -> dict[str, SecretStr]:
        import time

        self.calls.append((provider, pinned_id, frozenset(needs)))
        document = {"session_token": TOKEN, "expires_at": int(time.time()) + 3000}
        return {name: SecretStr(json.dumps(document)) for name in needs}


BODY = """\
emit([finding()], ["names:" + ",".join(sorted(payload["credentials"]))])
"""


def _plugins(tmp_path: Path, *, official: bool = False, **overrides: Any) -> list[str]:
    root = tmp_path / "plugins"
    fields: dict[str, Any] = {
        "id": "cloud-demo",
        "targets": ["aws"],
        "connection": "cloud_api",
        "credentials": ["aws_session"],
    }
    fields.update(overrides)
    make_plugin(root, BODY, name="cloud-demo", **fields)
    argv = ["run", "cloud-demo", "--plugins-dir", str(root), "--asset", "prod-aws"]
    if not official:
        return argv
    from audidash_core.catalog import build_index, sign_index

    key = Ed25519PrivateKey.generate()
    index = build_index(root)
    (root / "index.json").write_bytes(index)
    (root / "index.sig").write_bytes(base64.b64encode(sign_index(index, key)))
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    (tmp_path / "catalog.pub").write_bytes(base64.b64encode(raw))
    return [*argv, "--public-key", str(tmp_path / "catalog.pub")]


@pytest.fixture
def broker(monkeypatch: pytest.MonkeyPatch) -> FakeBroker:
    fake = FakeBroker()
    monkeypatch.setattr(cloud, "_broker", lambda: fake)
    return fake


def _skip_review(monkeypatch: pytest.MonkeyPatch) -> None:
    """The community-plugin source review is covered by test_cli; skip its prompt here."""
    monkeypatch.setattr("audidash_core.cli_run.confirm_plugin", lambda *_a, **_k: True)


def test_official_cloud_plugin_runs_without_a_consent_prompt(
    cfg: Path,
    tmp_path: Path,
    broker: FakeBroker,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _pin(cfg, AWS_ID)
    monkeypatch.setattr("builtins.input", _no_prompt)

    code, out, err = _run(_plugins(tmp_path, official=True), capsys)

    assert code == 0, err
    assert broker.calls == [("aws", ACCOUNT, frozenset({"aws_session"}))]
    assert "Status: ok" in out and "names:aws_session" in out
    assert TOKEN not in out + err


def test_community_plugin_asks_per_credential_in_portuguese(
    cfg: Path,
    tmp_path: Path,
    broker: FakeBroker,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _pin(cfg, AWS_ID)
    _skip_review(monkeypatch)
    monkeypatch.setattr("builtins.input", _answers("s"))

    code, out, err = _run(_plugins(tmp_path), capsys)

    assert code == 0, err
    assert (
        "O plugin cloud-demo (community) quer receber aws_session "
        "(token temporário de AWS). Permitir? [s/N] "
    ) in err
    assert broker.calls == [("aws", ACCOUNT, frozenset({"aws_session"}))]
    assert "Status: ok" in out


def test_community_plugin_declined_is_blocked_with_the_portuguese_reason(
    cfg: Path,
    tmp_path: Path,
    broker: FakeBroker,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _pin(cfg, AWS_ID)
    _skip_review(monkeypatch)
    monkeypatch.setattr("builtins.input", _answers(""))

    code, out, _ = _run(_plugins(tmp_path), capsys)

    assert code == 1 and broker.calls == []
    assert "Status: blocked" in out and "não aprovad" in out


def test_yes_does_not_grant_the_credential_consent(
    cfg: Path,
    tmp_path: Path,
    broker: FakeBroker,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _pin(cfg, AWS_ID)
    monkeypatch.setattr("builtins.input", _no_prompt)
    _no_tty(monkeypatch)

    code, out, err = _run([*_plugins(tmp_path), "--yes"], capsys)

    assert code == 1 and broker.calls == []
    assert "não aprovad" in out
    assert "--yes" in err and "interativ" in err


def test_yes_with_a_terminal_still_asks_for_the_credential_consent(
    cfg: Path,
    tmp_path: Path,
    broker: FakeBroker,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _pin(cfg, AWS_ID)
    monkeypatch.setattr("builtins.input", _answers("n"))

    code, _, err = _run([*_plugins(tmp_path), "--yes"], capsys)

    assert code == 1 and broker.calls == [] and "Permitir? [s/N]" in err


def test_json_keeps_stdout_clean_and_prompts_go_to_stderr(
    cfg: Path,
    tmp_path: Path,
    broker: FakeBroker,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _pin(cfg, AWS_ID)
    _skip_review(monkeypatch)
    monkeypatch.setattr("builtins.input", _answers("s"))

    code, out, err = _run([*_plugins(tmp_path), "--json"], capsys)

    assert code == 0, err
    assert json.loads(out)["status"] == "ok"
    assert "Permitir?" in err and "Permitir?" not in out
    assert TOKEN not in out + err


def test_upload_sends_a_finished_cloud_run(
    cfg: Path,
    tmp_path: Path,
    broker: FakeBroker,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _pin(cfg, AWS_ID)
    sent: list[str] = []

    def upload(plan: Any, result: Any, *, json_mode: bool) -> int:
        sent.append(plan.asset.name)
        return 0

    monkeypatch.setattr(cli_server, "upload_result", upload)

    code, _, err = _run([*_plugins(tmp_path, official=True), "--upload"], capsys)

    assert code == 0, err
    assert sent == ["prod-aws"]


def test_a_cloud_plugin_needs_an_asset(
    cfg: Path,
    tmp_path: Path,
    broker: FakeBroker,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    argv = _plugins(tmp_path, official=True)
    argv = [a for a in argv if a not in ("--asset", "prod-aws")]

    code, _, err = _run(argv, capsys)

    assert code == 2 and "--asset" in err and broker.calls == []


def test_a_cloud_run_without_a_saved_target_is_blocked_with_the_reason(
    cfg: Path, tmp_path: Path, broker: FakeBroker, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = _run(_plugins(tmp_path, official=True), capsys)

    assert code == 1 and broker.calls == []
    assert "Status: blocked" in out and "alvo de nuvem" in out


def test_a_cloud_run_on_an_asset_of_another_provider_is_refused(
    cfg: Path,
    tmp_path: Path,
    broker: FakeBroker,
    capsys: pytest.CaptureFixture[str],
) -> None:
    argv = _plugins(tmp_path, official=True)
    argv[argv.index("prod-aws")] = "srv-01"

    code, _, err = _run(argv, capsys)

    assert code == 2 and "target types" in err and broker.calls == []
