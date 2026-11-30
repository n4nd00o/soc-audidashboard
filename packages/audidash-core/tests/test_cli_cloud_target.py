from pathlib import Path

import pytest
from audidash_core.client import cloud
from audidash_core.cloud.targets import get_settings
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
    code, out, _ = run_cli(["cloud", "set", name], capsys)

    settings = get_settings(cfg, asset_id)
    assert code == 0 and settings is not None
    assert (settings.provider, settings.pinned_id) == (provider, pinned)
    assert pinned in out


def test_cloud_set_saves_the_regions(cfg: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run_cli(
        ["cloud", "set", "prod-aws", "--regions", "us-east-1, eu-west-1"], capsys
    )

    settings = get_settings(cfg, AWS_ID)
    assert code == 0 and settings is not None
    assert settings.regions == ("us-east-1", "eu-west-1")
    assert "eu-west-1" in out


def test_cloud_set_rejects_regions_outside_aws(
    cfg: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, _, err = run_cli(["cloud", "set", "prod-az", "--regions", "us-east-1"], capsys)

    assert code == 2 and "AWS" in err
    assert get_settings(cfg, AZ_ID) is None


def test_cloud_set_rejects_an_invalid_region(cfg: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, _, err = run_cli(["cloud", "set", "prod-aws", "--regions", "not a region"], capsys)

    assert code == 2 and "região" in err
    assert get_settings(cfg, AWS_ID) is None


def test_cloud_set_rejects_an_asset_that_is_not_a_cloud_provider(
    cfg: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, _, err = run_cli(["cloud", "set", "srv-01"], capsys)

    assert code == 2 and "nuvem" in err


def test_cloud_set_unknown_asset(cfg: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, _, err = run_cli(["cloud", "set", "nope"], capsys)

    assert code == 2 and "prod-aws" in err


def test_cloud_set_the_same_pin_needs_no_confirmation(
    cfg: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    pin(cfg, AWS_ID)
    monkeypatch.setattr("builtins.input", no_prompt)

    code, _, _ = run_cli(["cloud", "set", "prod-aws", "--regions", "sa-east-1"], capsys)

    settings = get_settings(cfg, AWS_ID)
    assert code == 0 and settings is not None and settings.regions == ("sa-east-1",)


def _repin_setup(cfg: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pin(cfg, AWS_ID, pinned_id=OTHER_ACCOUNT)  # the server asset now says ACCOUNT


def test_cloud_set_repin_shows_old_and_new_and_saves_after_a_yes(
    cfg: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _repin_setup(cfg, monkeypatch)
    monkeypatch.setattr("builtins.input", answers("s"))

    code, out, err = run_cli(["cloud", "set", "prod-aws"], capsys)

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
    monkeypatch.setattr("builtins.input", answers(answer))

    code, _, _ = run_cli(["cloud", "set", "prod-aws"], capsys)

    settings = get_settings(cfg, AWS_ID)
    assert code == 1 and settings is not None and settings.pinned_id == OTHER_ACCOUNT


def test_cloud_set_repin_yes_flag_is_not_enough(
    cfg: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _repin_setup(cfg, monkeypatch)
    no_tty(monkeypatch)
    monkeypatch.setattr("builtins.input", no_prompt)

    code, _, err = run_cli(["cloud", "set", "prod-aws", "--yes"], capsys)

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

    code, _, _ = run_cli(["cloud", "set", "prod-aws"], capsys)

    settings = get_settings(cfg, AWS_ID)
    assert code == 1 and settings is not None and settings.pinned_id == OTHER_ACCOUNT


def test_cloud_show_and_rm(cfg: Path, capsys: pytest.CaptureFixture[str]) -> None:
    pin(cfg, AWS_ID, regions=("eu-west-1",))

    code, out, _ = run_cli(["cloud", "show", "prod-aws"], capsys)
    assert code == 0 and ACCOUNT in out and "aws" in out and "eu-west-1" in out

    assert run_cli(["cloud", "rm", "prod-aws"], capsys)[0] == 0
    assert get_settings(cfg, AWS_ID) is None
    assert run_cli(["cloud", "rm", "prod-aws"], capsys)[0] == 1
    code, _, err = run_cli(["cloud", "show", "prod-aws"], capsys)
    assert code == 1 and "não configurad" in err


def test_cloud_show_warns_when_the_address_no_longer_matches_the_pin(
    cfg: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pin(cfg, AWS_ID, pinned_id=OTHER_ACCOUNT)

    code, out, _ = run_cli(["cloud", "show", "prod-aws"], capsys)

    assert code == 0 and OTHER_ACCOUNT in out and "diferente" in out.lower()


def test_cloud_show_with_a_damaged_file_is_a_one_line_error(
    cfg: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg.mkdir(parents=True)
    (cfg / "cloud_targets.json").write_text("garbage", encoding="utf-8")

    code, _, err = run_cli(["cloud", "show", "prod-aws"], capsys)

    assert code == 1 and err.strip()


def test_a_concurrent_repin_during_the_confirmation_changes_nothing(
    cfg: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    pin(cfg, AWS_ID, pinned_id=OTHER_ACCOUNT)
    third = "111111111111"

    def confirm_then_race(*_args: object) -> bool:
        pin(cfg, AWS_ID, pinned_id=third)  # another process re-pins while the user decides
        return True

    monkeypatch.setattr("audidash_core.cli_cloud._confirm_repin", confirm_then_race)

    code, _, err = run_cli(["cloud", "set", "prod-aws"], capsys)

    settings = get_settings(cfg, AWS_ID)
    assert code == 1 and "mudou desde a leitura" in err
    assert settings is not None and settings.pinned_id == third


def test_a_concurrent_first_save_is_not_overwritten(
    cfg: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    real = cloud.get_cloud_target

    def read_then_race(directory: Path, asset_id: str) -> object:
        seen = real(directory, asset_id)
        pin(cfg, AWS_ID, pinned_id=OTHER_ACCOUNT)  # saved by someone else after our read
        return seen

    monkeypatch.setattr(cloud, "get_cloud_target", read_then_race)

    code, _, err = run_cli(["cloud", "set", "prod-aws"], capsys)

    settings = get_settings(cfg, AWS_ID)
    assert code == 1 and "mudou desde a leitura" in err
    assert settings is not None and settings.pinned_id == OTHER_ACCOUNT


def test_the_repin_warning_goes_to_stderr(
    cfg: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    pin(cfg, AWS_ID, pinned_id=OTHER_ACCOUNT)
    monkeypatch.setattr("builtins.input", answers("n"))

    _, out, err = run_cli(["cloud", "set", "prod-aws"], capsys)

    assert "ATENÇÃO" in err and "ATENÇÃO" not in out
