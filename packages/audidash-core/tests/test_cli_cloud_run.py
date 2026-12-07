import base64
import json
import sys
from collections.abc import Collection, Sequence
from pathlib import Path
from typing import Any

import pytest
from audidash_core import cli_server
from audidash_core.client import cloud
from audidash_core.runner import RunResult, run_plugin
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
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import SecretStr
from test_runner import make_plugin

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
    pin(cfg, AWS_ID)
    monkeypatch.setattr("builtins.input", no_prompt)

    code, out, err = run_cli(_plugins(tmp_path, official=True), capsys)

    assert code == 0, err
    assert broker.calls == [("aws", ACCOUNT, frozenset({"aws_session"}))]
    assert "Status: ok" in out and "names:aws_session" in out
    assert TOKEN not in out + err


def test_a_cloud_plugin_runs_with_the_interpreter_for_plugins(
    cfg: Path,
    tmp_path: Path,
    broker: FakeBroker,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A frozen app has no Python of its own: the detected one must reach the runner."""
    pin(cfg, AWS_ID)
    detected = Path(sys.executable)
    seen: list[Path | None] = []

    def spy(*args: Any, **kwargs: Any) -> RunResult:
        seen.append(kwargs.get("python"))
        return run_plugin(*args, **kwargs)

    monkeypatch.setattr(cloud, "run_plugin", spy)

    code, _, err = run_cli(_plugins(tmp_path, official=True), capsys)

    assert code == 0, err
    assert seen == [detected]


def test_community_plugin_asks_per_credential_in_portuguese(
    cfg: Path,
    tmp_path: Path,
    broker: FakeBroker,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pin(cfg, AWS_ID)
    _skip_review(monkeypatch)
    monkeypatch.setattr("builtins.input", answers("s"))

    code, out, err = run_cli(_plugins(tmp_path), capsys)

    assert code == 0, err
    assert (
        "O plugin cloud-demo (community) quer receber aws_session "
        "(token temporário de AWS). Permitir? [s/N] "
    ) in err
    assert broker.calls == [("aws", ACCOUNT, frozenset({"aws_session"}))]
    assert "Status: ok" in out


def test_the_real_reach_of_a_token_is_shown_once_before_the_questions(
    cfg: Path,
    tmp_path: Path,
    broker: FakeBroker,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pin(cfg, AWS_ID)
    _skip_review(monkeypatch)
    monkeypatch.setattr("builtins.input", answers("n"))

    _, out, err = run_cli([*_plugins(tmp_path), "--json"], capsys)

    assert err.count("tudo que a identidade configurada alcança") == 1
    assert "sem isolamento" in err and "sem isolamento" not in out
    assert err.index("sem isolamento") < err.index("Permitir?")


def test_community_plugin_declined_is_blocked_with_the_portuguese_reason(
    cfg: Path,
    tmp_path: Path,
    broker: FakeBroker,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pin(cfg, AWS_ID)
    _skip_review(monkeypatch)
    monkeypatch.setattr("builtins.input", answers(""))

    code, out, _ = run_cli(_plugins(tmp_path), capsys)

    assert code == 1 and broker.calls == []
    assert "Status: blocked" in out and "não aprovad" in out


def test_yes_does_not_grant_the_credential_consent(
    cfg: Path,
    tmp_path: Path,
    broker: FakeBroker,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pin(cfg, AWS_ID)
    monkeypatch.setattr("builtins.input", no_prompt)
    no_tty(monkeypatch)

    code, out, err = run_cli([*_plugins(tmp_path), "--yes"], capsys)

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
    pin(cfg, AWS_ID)
    monkeypatch.setattr("builtins.input", answers("n"))

    code, _, err = run_cli([*_plugins(tmp_path), "--yes"], capsys)

    assert code == 1 and broker.calls == [] and "Permitir? [s/N]" in err


def test_json_keeps_stdout_clean_and_prompts_go_to_stderr(
    cfg: Path,
    tmp_path: Path,
    broker: FakeBroker,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pin(cfg, AWS_ID)
    _skip_review(monkeypatch)
    monkeypatch.setattr("builtins.input", answers("s"))

    code, out, err = run_cli([*_plugins(tmp_path), "--json"], capsys)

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
    pin(cfg, AWS_ID)
    sent: list[str] = []

    def upload(plan: Any, result: Any, *, json_mode: bool) -> int:
        sent.append(plan.asset.name)
        return 0

    monkeypatch.setattr(cli_server, "upload_result", upload)

    code, _, err = run_cli([*_plugins(tmp_path, official=True), "--upload"], capsys)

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

    code, _, err = run_cli(argv, capsys)

    assert code == 2 and "--asset" in err and "nuvem" in err and broker.calls == []


def test_a_cloud_run_without_a_saved_target_is_blocked_with_the_reason(
    cfg: Path, tmp_path: Path, broker: FakeBroker, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = run_cli(_plugins(tmp_path, official=True), capsys)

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

    code, _, err = run_cli(argv, capsys)

    assert code == 2 and "target types" in err and broker.calls == []


def test_a_community_plugin_without_declared_tokens_asks_nothing(
    cfg: Path,
    tmp_path: Path,
    broker: FakeBroker,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pin(cfg, AWS_ID)
    _skip_review(monkeypatch)
    monkeypatch.setattr("builtins.input", no_prompt)

    code, out, err = run_cli(_plugins(tmp_path, credentials=[]), capsys)

    assert code == 0, err
    assert "Permitir?" not in err and "Status: ok" in out


def test_a_target_type_that_differs_from_the_asset_is_a_usage_error(
    cfg: Path, tmp_path: Path, broker: FakeBroker, capsys: pytest.CaptureFixture[str]
) -> None:
    argv = [*_plugins(tmp_path, official=True), "--target-type", "gcp"]

    code, _, err = run_cli(argv, capsys)

    assert code == 2 and "--target-type" in err and broker.calls == []


@pytest.mark.parametrize("asset", ["prod-az", "prod-gcp", "srv-01"])
def test_an_asset_of_a_type_the_plugin_does_not_list_is_a_usage_error(
    cfg: Path, tmp_path: Path, broker: FakeBroker, capsys: pytest.CaptureFixture[str], asset: str
) -> None:
    argv = _plugins(tmp_path, official=True)
    argv[argv.index("prod-aws")] = asset

    code, _, err = run_cli(argv, capsys)

    assert code == 2 and "supports target types: aws" in err and broker.calls == []


@pytest.mark.parametrize(
    ("saved", "label"),
    [(None, "alvo de nuvem"), ("changed", "identificador da conta")],
)
def test_a_run_that_cannot_start_asks_for_no_consent(
    cfg: Path,
    tmp_path: Path,
    broker: FakeBroker,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    saved: str | None,
    label: str,
) -> None:
    if saved:
        pin(cfg, AWS_ID, pinned_id=OTHER_ACCOUNT)  # the asset address is ACCOUNT
    _skip_review(monkeypatch)
    monkeypatch.setattr("builtins.input", no_prompt)

    code, out, err = run_cli(_plugins(tmp_path), capsys)

    assert code == 1 and broker.calls == []
    assert "Status: blocked" in out and label in out and "Permitir?" not in err
