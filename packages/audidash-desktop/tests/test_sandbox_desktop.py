"""The desktop app shows whether plugins run isolated and applies the no-isolation policy."""

from pathlib import Path

import pytest
from audidash_core import sandbox
from audidash_core.messages import UNSANDBOXED_COMMUNITY, UNSANDBOXED_RAN, UNSANDBOXED_WARNING
from audidash_core.runner import RunStatus
from audidash_core.testing import PassthroughSandbox
from audidash_desktop.catalog_model import CatalogModel
from audidash_desktop.pages.settings import SettingsPanel
from PySide6.QtCore import QSettings, Qt
from pytestqt.qtbot import QtBot
from test_run_page import (  # noqa: F401 - isolated is a fixture used by name
    confirm,
    isolated,
    make_page,
    make_plugin,
    run_to_end,
    sign_all,
)


class _AppContainer(PassthroughSandbox):
    name = "AppContainer"
    protects_keyring = True


def _settings_panel(qtbot: QtBot, settings: QSettings, isolated: Path) -> SettingsPanel:
    panel = SettingsPanel(settings, CatalogModel(settings))
    qtbot.addWidget(panel)
    return panel


def test_settings_show_an_active_sandbox(
    qtbot: QtBot, settings: QSettings, isolated: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sandbox, "current", _AppContainer)
    panel = _settings_panel(qtbot, settings, isolated)
    assert "AppContainer" in panel.sandbox_label.text()
    assert panel.sandbox_label.textFormat() == Qt.TextFormat.PlainText


def test_settings_show_a_missing_sandbox(
    qtbot: QtBot, settings: QSettings, isolated: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sandbox, "current", lambda: None)
    panel = _settings_panel(qtbot, settings, isolated)
    text = panel.sandbox_label.text()
    assert text.startswith("Indisponível")
    assert "community" in text


def test_run_page_warns_before_an_unisolated_official_run(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "plugins"
    make_plugin(root)
    sign_all(root, monkeypatch)
    monkeypatch.setattr(sandbox, "current", lambda: None)
    page, _ = make_page(qtbot, settings, root, isolated)
    assert page.sandbox_label.text() == UNSANDBOXED_WARNING
    assert page.sandbox_label.textFormat() == Qt.TextFormat.PlainText

    page.target_edit.setText("host-01")
    result = run_to_end(qtbot, page, confirm(qtbot, page))
    assert result.status is RunStatus.ok, result
    assert result.sandboxed is False
    assert page.sandbox_label.text() == UNSANDBOXED_RAN


def test_run_page_says_community_plugins_cannot_run_unisolated(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "plugins"
    make_plugin(root)
    monkeypatch.setattr(sandbox, "current", lambda: None)
    page, _ = make_page(qtbot, settings, root, isolated)
    assert page.sandbox_label.text() == UNSANDBOXED_COMMUNITY


def test_run_page_is_quiet_when_plugins_run_isolated(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "plugins"
    make_plugin(root)
    monkeypatch.setattr(sandbox, "current", _AppContainer)
    page, _ = make_page(qtbot, settings, root, isolated)
    assert page.sandbox_label.text() == ""


class _FilesOnly(PassthroughSandbox):
    name = "Landlock"
    protects_keyring = False


def test_a_files_only_sandbox_is_announced(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from audidash_core.messages import KEYRING_UNPROTECTED

    root = tmp_path / "plugins"
    make_plugin(root)
    monkeypatch.setattr(sandbox, "current", _FilesOnly)
    page, _ = make_page(qtbot, settings, root, isolated)
    assert page.sandbox_label.text() == KEYRING_UNPROTECTED
    panel = _settings_panel(qtbot, settings, isolated)
    assert "Landlock" in panel.sandbox_label.text()
    assert "chaveiro" in panel.sandbox_label.text()
