import json
import os
import stat
import sys
import threading
from pathlib import Path

import pytest
from audidash_core.client.config import ClientError
from audidash_core.client.remote_targets import (
    AddressChanged,
    RemoteSettings,
    default_connection,
    get_settings,
    load_settings,
    remove_settings,
    save_settings,
    to_target,
)
from audidash_core.manifest import TargetType
from pydantic import ValidationError

ASSET = "0b9f3c1e-1111-4222-8333-444455556666"


def _ssh(**extra: object) -> RemoteSettings:
    return RemoteSettings(connection="ssh", host="srv-01.example.com", user="auditor", **extra)


def test_nothing_is_configured_in_an_empty_directory(tmp_path: Path) -> None:
    assert get_settings(tmp_path, ASSET) is None
    assert load_settings(tmp_path) == {}


def test_settings_round_trip(tmp_path: Path) -> None:
    saved = _ssh(port=2222, ssh_agent=True)

    save_settings(tmp_path, ASSET, saved)

    assert get_settings(tmp_path, ASSET) == saved


def test_saving_keeps_the_other_assets(tmp_path: Path) -> None:
    save_settings(tmp_path, ASSET, _ssh())
    save_settings(
        tmp_path, "other-asset", RemoteSettings(connection="winrm", host="10.0.0.5", user="Admin")
    )

    assert set(load_settings(tmp_path)) == {ASSET, "other-asset"}


def test_remove_reports_whether_something_was_removed(tmp_path: Path) -> None:
    save_settings(tmp_path, ASSET, _ssh())

    assert remove_settings(tmp_path, ASSET) is True
    assert remove_settings(tmp_path, ASSET) is False
    assert get_settings(tmp_path, ASSET) is None


def test_the_file_holds_no_secret_field(tmp_path: Path) -> None:
    save_settings(tmp_path, ASSET, _ssh())

    text = (tmp_path / "remote_targets.json").read_text(encoding="utf-8")

    assert "password" not in text
    assert "passphrase" not in text
    assert json.loads(text)["targets"][ASSET]["user"] == "auditor"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
def test_the_file_is_private(tmp_path: Path) -> None:
    save_settings(tmp_path, ASSET, _ssh())

    mode = stat.S_IMODE(os.stat(tmp_path / "remote_targets.json").st_mode)

    assert mode == 0o600


def test_no_temporary_file_is_left_behind(tmp_path: Path) -> None:
    save_settings(tmp_path, ASSET, _ssh())

    assert sorted(p.name for p in tmp_path.iterdir()) == [
        "remote_targets.json",
        "remote_targets.lock",
    ]


@pytest.mark.parametrize("content", ["not json", "[]", '{"targets": []}', '{"targets": {"a": 1}}'])
def test_a_damaged_file_is_reported_not_overwritten(tmp_path: Path, content: str) -> None:
    path = tmp_path / "remote_targets.json"
    path.write_text(content, encoding="utf-8")

    with pytest.raises(ClientError):
        load_settings(tmp_path)
    with pytest.raises(ClientError):
        save_settings(tmp_path, ASSET, _ssh())

    assert path.read_text(encoding="utf-8") == content


@pytest.mark.parametrize("asset_id", ["", "../x", "a b", "x" * 200])
def test_an_invalid_asset_id_is_refused(tmp_path: Path, asset_id: str) -> None:
    with pytest.raises(ClientError):
        save_settings(tmp_path, asset_id, _ssh())


def test_settings_reject_ssh_agent_on_winrm() -> None:
    with pytest.raises(ValidationError):
        RemoteSettings(connection="winrm", host="10.0.0.5", user="Admin", ssh_agent=True)


def test_settings_reject_an_empty_user() -> None:
    with pytest.raises(ValidationError):
        RemoteSettings(connection="ssh", host="h.example", user="")


def test_settings_reject_a_secret_field() -> None:
    with pytest.raises(ValidationError):
        RemoteSettings.model_validate({"connection": "ssh", "user": "a", "password": "hunter22"})


def test_defaults_follow_the_asset_type() -> None:
    assert default_connection(TargetType.linux) == "ssh"
    assert default_connection(TargetType.windows) == "winrm"
    assert default_connection(TargetType.web) is None


def test_target_takes_the_host_from_the_asset_address_and_default_port() -> None:
    target = to_target(_ssh(), "Srv-01.example.com")

    assert (target.host, target.port, target.connection) == ("srv-01.example.com", 22, "ssh")


def test_winrm_target_defaults_to_the_https_port() -> None:
    target = to_target(
        RemoteSettings(connection="winrm", host="10.0.0.5", user="Admin"), "10.0.0.5"
    )

    assert target.port == 5986


def test_an_explicit_port_wins() -> None:
    assert to_target(_ssh(port=2200), "srv-01.example.com").port == 2200


@pytest.mark.parametrize("address", [None, "", "bad host!"])
def test_an_unusable_address_is_refused(address: str | None) -> None:
    with pytest.raises(ValueError, match="address"):
        to_target(_ssh(), address)


def test_the_host_and_default_port_are_pinned_when_saved(tmp_path: Path) -> None:
    save_settings(tmp_path, ASSET, _ssh())

    saved = get_settings(tmp_path, ASSET)

    assert saved is not None and (saved.host, saved.port) == ("srv-01.example.com", 22)
    assert (
        json.loads((tmp_path / "remote_targets.json").read_text())["targets"][ASSET]["port"] == 22
    )


def test_another_address_is_refused() -> None:
    with pytest.raises(AddressChanged):
        to_target(_ssh(), "evil.example.net")


def test_the_same_address_in_another_spelling_is_accepted() -> None:
    assert to_target(_ssh(), "SRV-01.Example.com").host == "srv-01.example.com"


def test_concurrent_saves_do_not_lose_entries(tmp_path: Path) -> None:
    names = [f"asset-{i}" for i in range(20)]
    threads = [threading.Thread(target=save_settings, args=(tmp_path, n, _ssh())) for n in names]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert set(load_settings(tmp_path)) == set(names)
    assert (tmp_path / "remote_targets.lock").exists()
