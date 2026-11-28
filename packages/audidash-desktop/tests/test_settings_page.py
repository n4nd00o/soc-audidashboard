import threading
from pathlib import Path

import pytest
from audidash_desktop.catalog_model import CatalogModel
from audidash_desktop.interpreter import InterpreterCheck
from audidash_desktop.main_window import MainWindow
from audidash_desktop.pages.account import AccountPage
from audidash_desktop.pages.settings import SettingsPanel
from audidash_desktop.paths import PLUGINS_DIR_KEY, PYTHON_PATH_KEY
from PySide6.QtCore import QSettings, Qt
from PySide6.QtWidgets import QFileDialog, QLabel
from pytestqt.qtbot import QtBot


@pytest.fixture(autouse=True)
def isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    monkeypatch.setattr("audidash_desktop.catalog_model.default_config_dir", lambda: cfg)
    return cfg


def make_panel(qtbot: QtBot, settings: QSettings) -> tuple[SettingsPanel, CatalogModel]:
    model = CatalogModel(settings)
    panel = SettingsPanel(settings, model)
    qtbot.addWidget(panel)
    return panel, model


# ---------------------------------------------------------------- plugins dir


def test_plugins_dir_is_stored_and_catalog_reloaded(
    qtbot: QtBot, settings: QSettings, tmp_path: Path
) -> None:
    panel, model = make_panel(qtbot, settings)
    plugins = tmp_path / "my-plugins"
    plugins.mkdir()
    with qtbot.waitSignal(model.changed, timeout=2000):
        panel.set_plugins_dir(plugins)
    assert settings.value(PLUGINS_DIR_KEY) == str(plugins)
    assert str(plugins) in panel.plugins_label.text()
    assert model.directory == plugins


def test_choose_button_uses_file_dialog(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    panel, model = make_panel(qtbot, settings)
    plugins = tmp_path / "chosen"
    plugins.mkdir()
    monkeypatch.setattr(QFileDialog, "getExistingDirectory", lambda *_a, **_k: str(plugins))
    panel.choose_plugins_button.click()
    assert model.directory == plugins
    monkeypatch.setattr(QFileDialog, "getExistingDirectory", lambda *_a, **_k: "")
    panel.choose_plugins_button.click()  # cancelled: unchanged
    assert model.directory == plugins


# ---------------------------------------------------------------- python


def test_valid_interpreter_is_validated_off_thread_and_stored(
    qtbot: QtBot, settings: QSettings, monkeypatch: pytest.MonkeyPatch
) -> None:
    threads: list[int] = []

    def check(path: str) -> InterpreterCheck:
        threads.append(threading.get_ident())
        return InterpreterCheck(True, "3.12.4", "Python 3.12.4 válido.")

    monkeypatch.setattr("audidash_desktop.pages.settings.check_interpreter", check)
    panel, _ = make_panel(qtbot, settings)
    panel.python_edit.setText("/usr/bin/python3")
    panel.validate_button.click()
    qtbot.waitUntil(lambda: settings.value(PYTHON_PATH_KEY) == "/usr/bin/python3", timeout=3000)
    assert threads and threads[0] != threading.get_ident()
    assert "3.12.4" in panel.python_status.text()


def test_invalid_interpreter_is_not_stored(
    qtbot: QtBot, settings: QSettings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "audidash_desktop.pages.settings.check_interpreter",
        lambda _p: InterpreterCheck(False, None, "Python 3.11 é antigo (precisa 3.12+)"),
    )
    panel, _ = make_panel(qtbot, settings)
    settings.setValue(PYTHON_PATH_KEY, "/old/python")
    panel.python_edit.setText("/usr/bin/python3")
    panel.validate_button.click()
    qtbot.waitUntil(lambda: "antigo" in panel.python_status.text(), timeout=3000)
    assert settings.value(PYTHON_PATH_KEY) == "/old/python"  # previous good value kept


def test_empty_path_clears_the_setting(qtbot: QtBot, settings: QSettings) -> None:
    panel, _ = make_panel(qtbot, settings)
    settings.setValue(PYTHON_PATH_KEY, "/old/python")
    panel.python_edit.setText("  ")
    panel.validate_button.click()
    assert settings.value(PYTHON_PATH_KEY) is None
    assert "PATH" in panel.python_status.text()


def test_detect_fills_and_stores_found_interpreter(
    qtbot: QtBot, settings: QSettings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "audidash_desktop.pages.settings.detect_interpreter", lambda: "/usr/bin/python3.12"
    )
    monkeypatch.setattr(
        "audidash_desktop.pages.settings.check_interpreter",
        lambda _p: InterpreterCheck(True, "3.12.1", ""),
    )
    panel, _ = make_panel(qtbot, settings)
    panel.detect_button.click()
    qtbot.waitUntil(lambda: panel.python_edit.text() == "/usr/bin/python3.12", timeout=3000)
    qtbot.waitUntil(lambda: settings.value(PYTHON_PATH_KEY) == "/usr/bin/python3.12", timeout=3000)


def test_detect_reports_when_nothing_found(
    qtbot: QtBot, settings: QSettings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("audidash_desktop.pages.settings.detect_interpreter", lambda: None)
    panel, _ = make_panel(qtbot, settings)
    panel.detect_button.click()
    qtbot.waitUntil(lambda: "Nenhum" in panel.python_status.text(), timeout=3000)
    assert settings.value(PYTHON_PATH_KEY) is None


def test_choose_python_picks_a_file_then_validates_and_stores_it(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    chosen = str(tmp_path / "python3.13")
    checked: list[str] = []

    def check(path: str) -> InterpreterCheck:
        checked.append(path)
        return InterpreterCheck(True, "3.13.1", "Python 3.13.1 válido.")

    monkeypatch.setattr("audidash_desktop.pages.settings.check_interpreter", check)
    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *_a, **_k: (chosen, ""))
    panel, _ = make_panel(qtbot, settings)
    assert panel.choose_python_button.text() == "Escolher…"
    panel.choose_python_button.click()
    assert panel.python_edit.text() == chosen
    qtbot.waitUntil(lambda: settings.value(PYTHON_PATH_KEY) == chosen, timeout=3000)
    assert checked == [chosen]  # validated exactly like a typed path


def test_choose_python_cancelled_or_invalid_keeps_previous_value(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "audidash_desktop.pages.settings.check_interpreter",
        lambda _p: InterpreterCheck(False, None, "O arquivo informado não parece ser um Python."),
    )
    settings.setValue(PYTHON_PATH_KEY, "/old/python")
    panel, _ = make_panel(qtbot, settings)
    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *_a, **_k: ("", ""))
    panel.choose_python_button.click()  # cancelled: nothing changes
    assert panel.python_edit.text() == "/old/python"
    monkeypatch.setattr(
        QFileDialog, "getOpenFileName", lambda *_a, **_k: (str(tmp_path / "notepad"), "")
    )
    panel.choose_python_button.click()
    qtbot.waitUntil(lambda: "não parece" in panel.python_status.text(), timeout=3000)
    assert settings.value(PYTHON_PATH_KEY) == "/old/python"


def test_stored_path_is_shown_on_start(qtbot: QtBot, settings: QSettings) -> None:
    settings.setValue(PYTHON_PATH_KEY, "/opt/py/python3")
    panel, _ = make_panel(qtbot, settings)
    assert panel.python_edit.text() == "/opt/py/python3"


def test_panel_labels_are_plain_text(qtbot: QtBot, settings: QSettings) -> None:
    panel, _ = make_panel(qtbot, settings)
    for label in panel.findChildren(QLabel):
        assert label.textFormat() == Qt.TextFormat.PlainText


# ---------------------------------------------------------------- theme + window


def test_theme_selector_changes_window_theme(
    qtbot: QtBot, settings: QSettings, tmp_path: Path
) -> None:
    win = MainWindow(settings=settings, config_dir=tmp_path)
    qtbot.addWidget(win)
    panel = win.settings_panel
    assert panel.theme_combo.currentData() == "dark"
    panel.theme_combo.setCurrentIndex(panel.theme_combo.findData("light"))
    assert win.theme_mode == "light"
    assert settings.value("theme") == "light"
    win.toggle_theme()  # toolbar toggle keeps the selector in sync
    assert panel.theme_combo.currentData() == "dark"


def test_settings_live_inside_account_page_and_nav_is_unchanged(
    qtbot: QtBot, settings: QSettings, tmp_path: Path
) -> None:
    win = MainWindow(settings=settings, config_dir=tmp_path)
    qtbot.addWidget(win)
    assert list(win.pages) == ["catalog", "targets", "run", "results", "account"]
    account = win.pages["account"]
    assert isinstance(account, AccountPage)
    assert win.settings_panel.parentWidget() is not None
    assert account.isAncestorOf(win.settings_panel)
