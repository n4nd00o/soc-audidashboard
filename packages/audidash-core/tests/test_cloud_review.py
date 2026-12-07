import threading
from pathlib import Path
from typing import Any

import pytest
from audidash_core.client import cloud
from audidash_core.client.cloud import CloudServiceError, preflight_cloud
from audidash_core.cloud.targets import (
    CloudSettings,
    TargetChanged,
    get_settings,
    replace_settings,
    save_settings,
)
from audidash_core.manifest import load_manifest
from audidash_core.runner import RunInput, RunStatus
from test_cloud_facade import (
    ACCOUNT,
    ASSET_ID,
    SESSION_APPROVED,
    FakeBroker,
    _asset,
    _configure,
    _plugin,
    _session,
)

OTHER = "210987654321"


def _call(tmp_path: Path, broker: FakeBroker, event: threading.Event) -> Any:
    plugin_dir, manifest, digest = _plugin(tmp_path)
    return cloud.run_cloud_for_asset(
        plugin_dir,
        RunInput(target="prod", target_type="aws"),
        _asset(),
        directory=tmp_path / "cfg",
        manifest=manifest,
        manifest_sha256=digest,
        approved_credentials=SESSION_APPROVED,
        cancel_event=event,
    )


def _no_spawn(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a: object, **_k: object) -> None:
        raise AssertionError("the plugin must not be spawned")

    monkeypatch.setattr(cloud, "run_plugin", boom)


# ------------------------------------------------------------------ cancel


def test_a_cancel_set_before_minting_mints_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = FakeBroker(_session())
    monkeypatch.setattr(cloud, "_broker", lambda: fake)
    _no_spawn(monkeypatch)
    _configure(tmp_path)
    event = threading.Event()
    event.set()

    result = _call(tmp_path, fake, event)

    assert (result.status, result.reason) == (RunStatus.error, "cancelled")
    assert fake.calls == []


def test_a_cancel_set_while_the_broker_runs_never_spawns_the_plugin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    event = threading.Event()

    class Cancelling(FakeBroker):
        def __call__(self, *args: Any) -> Any:
            event.set()
            return super().__call__(*args)

    fake = Cancelling(_session())
    monkeypatch.setattr(cloud, "_broker", lambda: fake)
    _no_spawn(monkeypatch)
    _configure(tmp_path)

    result = _call(tmp_path, fake, event)

    assert (result.status, result.reason) == (RunStatus.error, "cancelled")
    assert len(fake.calls) == 1


# ------------------------------------------------------------------ compare-and-set


def test_replace_settings_refuses_a_stale_expectation(tmp_path: Path) -> None:
    save_settings(tmp_path, ASSET_ID, CloudSettings(provider="aws", pinned_id=ACCOUNT))

    with pytest.raises(TargetChanged):
        replace_settings(
            tmp_path, ASSET_ID, CloudSettings(provider="aws", pinned_id=OTHER), expected=None
        )

    stored = get_settings(tmp_path, ASSET_ID)
    assert stored is not None and stored.pinned_id == ACCOUNT


def test_replace_settings_writes_when_the_expectation_holds(tmp_path: Path) -> None:
    old = CloudSettings(provider="aws", pinned_id=ACCOUNT)
    save_settings(tmp_path, ASSET_ID, old)
    new = CloudSettings(provider="aws", pinned_id=OTHER)

    assert replace_settings(tmp_path, ASSET_ID, new, expected=old) == old
    assert get_settings(tmp_path, ASSET_ID) == new


def test_set_cloud_target_with_a_stale_previous_changes_nothing(tmp_path: Path) -> None:
    shown = CloudSettings(provider="aws", pinned_id=ACCOUNT)
    save_settings(tmp_path, ASSET_ID, shown)
    # a concurrent change between the read and the save
    changed = CloudSettings(provider="aws", pinned_id=OTHER)
    save_settings(tmp_path, ASSET_ID, changed)

    with pytest.raises(CloudServiceError, match="mudou desde a leitura"):
        cloud.set_cloud_target(tmp_path, _asset(ACCOUNT), expected_previous=shown)

    assert get_settings(tmp_path, ASSET_ID) == changed


def test_set_cloud_target_with_a_matching_previous_saves(tmp_path: Path) -> None:
    shown = CloudSettings(provider="aws", pinned_id=OTHER)
    save_settings(tmp_path, ASSET_ID, shown)

    change = cloud.set_cloud_target(tmp_path, _asset(ACCOUNT), expected_previous=shown)

    assert change.previous == shown and change.current.pinned_id == ACCOUNT


def test_set_cloud_target_expecting_nothing_refuses_an_existing_target(tmp_path: Path) -> None:
    save_settings(tmp_path, ASSET_ID, CloudSettings(provider="aws", pinned_id=OTHER))

    with pytest.raises(CloudServiceError):
        cloud.set_cloud_target(tmp_path, _asset(ACCOUNT), expected_previous=None)


# ------------------------------------------------------------------ preflight


def _manifest(tmp_path: Path, **over: Any) -> Any:
    return load_manifest(_plugin(tmp_path, **over)[0])


def test_preflight_passes_for_a_runnable_cloud_plugin(tmp_path: Path) -> None:
    _configure(tmp_path)

    assert preflight_cloud(_asset(), _manifest(tmp_path), tmp_path / "cfg") is None


def test_preflight_without_a_target_is_not_configured(tmp_path: Path) -> None:
    assert (
        preflight_cloud(_asset(), _manifest(tmp_path), tmp_path / "cfg") == "cloud_not_configured"
    )


def test_preflight_without_an_asset_is_not_configured(tmp_path: Path) -> None:
    assert preflight_cloud(None, _manifest(tmp_path), tmp_path) == "cloud_not_configured"


def test_preflight_with_a_changed_address(tmp_path: Path) -> None:
    _configure(tmp_path, CloudSettings(provider="aws", pinned_id=OTHER))

    assert (
        preflight_cloud(_asset(), _manifest(tmp_path), tmp_path / "cfg") == "cloud_address_changed"
    )


def test_preflight_with_an_asset_of_another_type(tmp_path: Path) -> None:
    _configure(tmp_path)

    reason = preflight_cloud(_asset(asset_type="linux"), _manifest(tmp_path), tmp_path / "cfg")

    assert reason == "cloud_provider_mismatch"


def test_preflight_of_a_plugin_that_is_not_cloud(tmp_path: Path) -> None:
    manifest = _manifest(tmp_path, connection="local", targets=["local"], credentials=[])

    assert preflight_cloud(_asset(), manifest, tmp_path) == "cloud_provider_mismatch"
