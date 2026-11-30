import json
import os
import stat
import sys
from pathlib import Path

import pytest
from audidash_core.client.config import ClientError
from audidash_core.cloud.targets import (
    CloudAddressChanged,
    CloudSettings,
    check_address,
    get_settings,
    load_settings,
    normalize_pinned_id,
    proposed_pin,
    remove_settings,
    repins,
    save_settings,
)
from pydantic import ValidationError

ASSET = "0b9f3c1e-1111-4222-8333-444455556666"
SUBSCRIPTION = "1111aaaa-2222-3333-4444-55555555bbbb"


def _aws(**extra: object) -> CloudSettings:
    return CloudSettings(provider="aws", pinned_id="123456789012", **extra)


def test_nothing_is_configured_in_an_empty_directory(tmp_path: Path) -> None:
    assert get_settings(tmp_path, ASSET) is None
    assert load_settings(tmp_path) == {}


def test_settings_round_trip_and_are_stored_as_cloud_targets_json(tmp_path: Path) -> None:
    saved = _aws(regions=("eu-west-1", "us-east-1"))

    save_settings(tmp_path, ASSET, saved)

    assert get_settings(tmp_path, ASSET) == saved
    body = json.loads((tmp_path / "cloud_targets.json").read_text(encoding="utf-8"))
    assert body["targets"][ASSET] == {
        "provider": "aws",
        "pinned_id": "123456789012",
        "regions": ["eu-west-1", "us-east-1"],
    }


def test_aws_regions_default_to_us_east_1() -> None:
    assert _aws().regions == ("us-east-1",)


@pytest.mark.parametrize("region", ["", "US-EAST-1", "us-east", "../x", "us-east-1\n", "x" * 90])
def test_an_invalid_region_is_refused(region: str) -> None:
    with pytest.raises(ValidationError):
        _aws(regions=(region,))


def test_regions_are_aws_only_unique_and_bounded() -> None:
    with pytest.raises(ValidationError):
        CloudSettings(provider="gcp", pinned_id="my-project-01", regions=("us-east-1",))
    with pytest.raises(ValidationError):
        _aws(regions=("us-east-1", "us-east-1"))
    with pytest.raises(ValidationError):
        _aws(regions=tuple(f"aa-bb-{n}" for n in range(1, 40)))


@pytest.mark.parametrize(
    ("provider", "value", "expected"),
    [
        ("aws", "123456789012", "123456789012"),
        ("azure", SUBSCRIPTION.upper(), SUBSCRIPTION),
        ("gcp", "my-project-01", "my-project-01"),
    ],
)
def test_the_pinned_id_comes_from_the_address(provider: str, value: str, expected: str) -> None:
    assert normalize_pinned_id(provider, value) == expected  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("provider", "value"),
    [
        ("aws", "12345678901"),
        ("aws", "1234567890123"),
        ("aws", "12345678901a"),
        ("aws", "\u0661" * 12),
        ("azure", "not-a-guid"),
        ("azure", SUBSCRIPTION + "\n"),
        ("gcp", "My-Project"),
        ("gcp", "abc"),
        ("gcp", "1project-x"),
        ("gcp", "project-"),
        ("gcp", "p" * 31),
    ],
)
def test_an_address_that_is_no_valid_id_is_refused(provider: str, value: str) -> None:
    with pytest.raises(ValueError, match="invalid"):
        normalize_pinned_id(provider, value)  # type: ignore[arg-type]


def test_settings_require_a_canonical_pinned_id() -> None:
    with pytest.raises(ValidationError):
        CloudSettings(provider="azure", pinned_id=SUBSCRIPTION.upper())
    with pytest.raises(ValidationError):
        CloudSettings(provider="aws", pinned_id="nope")
    with pytest.raises(ValidationError):
        CloudSettings(provider="m365", pinned_id="x")
    with pytest.raises(ValidationError):
        CloudSettings.model_validate(
            {"provider": "aws", "pinned_id": "123456789012", "secret": "x"}
        )


def test_an_unchanged_address_passes_the_check() -> None:
    check_address(_aws(), "123456789012")
    check_address(CloudSettings(provider="azure", pinned_id=SUBSCRIPTION), SUBSCRIPTION.upper())


@pytest.mark.parametrize("address", ["999999999999", "garbage", "123456789012 "])
def test_a_changed_address_is_refused(address: str) -> None:
    with pytest.raises(CloudAddressChanged):
        check_address(_aws(), address)


def test_an_asset_without_an_address_is_not_a_changed_address() -> None:
    with pytest.raises(ValueError, match="no address") as raised:
        check_address(_aws(), None)
    assert not isinstance(raised.value, CloudAddressChanged)


def test_saving_keeps_the_other_assets_and_remove_reports(tmp_path: Path) -> None:
    save_settings(tmp_path, ASSET, _aws())
    save_settings(tmp_path, "other", CloudSettings(provider="gcp", pinned_id="my-project-01"))

    assert set(load_settings(tmp_path)) == {ASSET, "other"}
    assert remove_settings(tmp_path, ASSET) is True
    assert remove_settings(tmp_path, ASSET) is False
    assert set(load_settings(tmp_path)) == {"other"}


def test_a_damaged_file_is_reported_and_never_overwritten(tmp_path: Path) -> None:
    path = tmp_path / "cloud_targets.json"
    path.write_text("{not json", encoding="utf-8")

    with pytest.raises(ClientError):
        load_settings(tmp_path)
    with pytest.raises(ClientError):
        save_settings(tmp_path, ASSET, _aws())

    assert path.read_text(encoding="utf-8") == "{not json"


@pytest.mark.parametrize(
    "body", ['{"targets": 3}', '{"targets": {"a": {"provider": "aws"}}}', "[]"]
)
def test_a_structurally_wrong_file_is_reported(tmp_path: Path, body: str) -> None:
    (tmp_path / "cloud_targets.json").write_text(body, encoding="utf-8")
    with pytest.raises(ClientError):
        load_settings(tmp_path)


def test_an_invalid_asset_id_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ClientError):
        save_settings(tmp_path, "../evil", _aws())


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_the_file_is_owner_only(tmp_path: Path) -> None:
    save_settings(tmp_path, ASSET, _aws())
    mode = stat.S_IMODE(os.stat(tmp_path / "cloud_targets.json").st_mode)
    assert mode == 0o600


@pytest.mark.parametrize(
    ("kind", "address", "expected"),
    [
        ("aws", "123456789012", ("aws", "123456789012")),
        ("azure", SUBSCRIPTION.upper(), ("azure", SUBSCRIPTION)),
        ("gcp", "my-project-123", ("gcp", "my-project-123")),
        ("aws", "not-an-account", None),
        ("aws", None, None),
        ("aws", "", None),
        ("linux", "123456789012", None),
    ],
)
def test_proposed_pin_is_what_saving_would_pin(
    kind: str, address: str | None, expected: tuple[str, str] | None
) -> None:
    assert proposed_pin(kind, address) == expected


def test_repins_only_when_an_existing_pin_would_change() -> None:
    assert not repins(None, ("aws", "123456789012"))
    assert not repins(_aws(), None)
    assert not repins(_aws(), ("aws", "123456789012"))
    assert repins(_aws(), ("aws", "210987654321"))
    assert repins(_aws(), ("azure", SUBSCRIPTION))
