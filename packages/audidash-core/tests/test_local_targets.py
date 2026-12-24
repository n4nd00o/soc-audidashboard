"""The address each local plugin ran against, remembered on this computer."""

from pathlib import Path

import pytest
from audidash_core.client import local_targets
from audidash_core.client.config import ClientError, ConfigError

ASSET = "0b0f7f9e-6a4e-4a53-9a0a-0c8d4c1f3a11"


def test_the_first_address_is_remembered_and_a_new_one_is_told(tmp_path: Path) -> None:
    assert local_targets.changed_from(tmp_path, ASSET, "srv1", "a.local") is None
    local_targets.remember(tmp_path, ASSET, "srv1", "a.local")
    assert local_targets.changed_from(tmp_path, ASSET, "srv1", "a.local") is None
    assert local_targets.changed_from(tmp_path, ASSET, "srv1", "b.local") == "a.local"
    local_targets.remember(tmp_path, ASSET, "srv1", "b.local")
    assert local_targets.changed_from(tmp_path, ASSET, "srv1", "b.local") is None


@pytest.mark.parametrize("body", ["{", '{"targets": 3}', '{"targets": {"x": 1}}', "[]"])
def test_a_damaged_file_is_an_error_not_a_fresh_start(tmp_path: Path, body: str) -> None:
    (tmp_path / local_targets.FILE).write_text(body, encoding="utf-8")
    with pytest.raises(ConfigError):
        local_targets.changed_from(tmp_path, ASSET, "srv1", "a.local")


def test_only_asset_ids_are_keys(tmp_path: Path) -> None:
    with pytest.raises(ClientError):
        local_targets.remember(tmp_path, "../x", "srv1", "a.local")


@pytest.mark.parametrize(("asset_id", "name"), [("other-id", "srv1"), (ASSET, "renamed")])
def test_neither_a_new_id_nor_a_new_name_hides_a_changed_address(
    tmp_path: Path, asset_id: str, name: str
) -> None:
    """The server chooses both: either of them pointing elsewhere is a change."""
    local_targets.remember(tmp_path, ASSET, "srv1", "a.local")
    assert local_targets.changed_from(tmp_path, asset_id, name, "b.local") == "a.local"
    assert local_targets.changed_from(tmp_path, asset_id, name, "a.local") is None
