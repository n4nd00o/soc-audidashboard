"""The address each local plugin ran against, remembered on this computer."""

from pathlib import Path

import pytest
from audidash_core.client import local_targets
from audidash_core.client.config import ClientError, ConfigError

ASSET = "0b0f7f9e-6a4e-4a53-9a0a-0c8d4c1f3a11"


def test_the_first_address_is_remembered_and_a_new_one_is_told(tmp_path: Path) -> None:
    assert local_targets.changed_from(tmp_path, ASSET, "a.local") is None
    local_targets.remember(tmp_path, ASSET, "a.local")
    assert local_targets.changed_from(tmp_path, ASSET, "a.local") is None
    assert local_targets.changed_from(tmp_path, ASSET, "b.local") == "a.local"
    local_targets.remember(tmp_path, ASSET, "b.local")
    assert local_targets.changed_from(tmp_path, ASSET, "b.local") is None


@pytest.mark.parametrize("body", ["{", '{"targets": 3}', '{"targets": {"x": 1}}', "[]"])
def test_a_damaged_file_is_an_error_not_a_fresh_start(tmp_path: Path, body: str) -> None:
    (tmp_path / local_targets.FILE).write_text(body, encoding="utf-8")
    with pytest.raises(ConfigError):
        local_targets.changed_from(tmp_path, ASSET, "a.local")


def test_only_asset_ids_are_keys(tmp_path: Path) -> None:
    with pytest.raises(ClientError):
        local_targets.remember(tmp_path, "../x", "a.local")
