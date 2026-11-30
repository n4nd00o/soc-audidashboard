"""Shared fixtures and helpers of the cloud CLI tests."""

from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import keyring
import pytest
from audidash_core import cli_server
from audidash_core.cli import main
from audidash_core.client import config as client_config
from audidash_core.client.api import AssetInfo
from audidash_core.cloud.targets import CloudSettings, save_settings
from audidash_core.testing import InMemoryKeyring

AWS_ID = "0b9f3c1e-1111-4222-8333-444455556666"
AZ_ID = "0b9f3c1e-2222-4222-8333-444455556666"
GCP_ID = "0b9f3c1e-3333-4222-8333-444455556666"
LINUX_ID = "0b9f3c1e-4444-4222-8333-444455556666"
ACCOUNT = "123456789012"
OTHER_ACCOUNT = "210987654321"
SUBSCRIPTION = "1111aaaa-2222-3333-4444-55555555bbbb"
SECRET = "AKIA-very-secret-access-key-value"  # noqa: S105 - test fixture value
TOKEN = "minted-session-token-VALUE-0001"  # noqa: S105 - test fixture value


def make_asset(id_: str, name: str, address: str | None, kind: str) -> AssetInfo:
    return AssetInfo.model_validate(
        {"id": id_, "name": name, "address": address, "asset_type": kind, "criticality": "medium"}
    )


ASSETS = [
    make_asset(AWS_ID, "prod-aws", ACCOUNT, "aws"),
    make_asset(AZ_ID, "prod-az", SUBSCRIPTION, "azure"),
    make_asset(GCP_ID, "prod-gcp", "my-project-123", "gcp"),
    make_asset(LINUX_ID, "srv-01", "srv-01.example.com", "linux"),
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


class Tty:
    def __init__(self, tty: bool = True) -> None:
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


@pytest.fixture(autouse=True)
def tty(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.stdin", Tty())


def no_tty(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.stdin", Tty(False))


def answers(*answers: str) -> Callable[[str], str]:
    queue = list(answers)

    def answer(_prompt: str = "") -> str:
        return queue.pop(0)

    return answer


def no_prompt(_prompt: str = "") -> str:
    raise AssertionError("no prompt expected")


def run_cli(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def pin(cfg: Path, asset_id: str, **fields: Any) -> None:
    data: dict[str, Any] = {"provider": "aws", "pinned_id": ACCOUNT}
    data.update(fields)
    save_settings(cfg, asset_id, CloudSettings(**data))
