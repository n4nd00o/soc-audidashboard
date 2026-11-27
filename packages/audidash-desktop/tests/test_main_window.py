import pytest
from audidash_desktop.app import main
from audidash_desktop.main_window import MainWindow
from PySide6.QtCore import QSettings, Qt
from PySide6.QtWidgets import QApplication, QListWidget, QStackedWidget
from pytestqt.qtbot import QtBot

LABELS = ["Catálogo", "Alvos", "Executar", "Resultados", "Conta"]
KEYS = ["catalog", "targets", "run", "results", "account"]


def test_window_has_five_nav_entries_in_order(qtbot: QtBot, settings: QSettings) -> None:
    win = MainWindow(settings=settings)
    qtbot.addWidget(win)
    assert win.windowTitle() == "SOC AudiDashboard"
    nav = win.findChild(QListWidget)
    assert nav is not None
    assert [nav.item(i).text() for i in range(nav.count())] == LABELS
    assert list(win.pages) == KEYS
    assert nav.focusPolicy() != Qt.FocusPolicy.NoFocus


def test_nav_selection_switches_page(qtbot: QtBot, settings: QSettings) -> None:
    win = MainWindow(settings=settings)
    qtbot.addWidget(win)
    nav = win.findChild(QListWidget)
    stack = win.findChild(QStackedWidget)
    assert nav is not None
    assert stack is not None
    nav.setCurrentRow(3)
    assert stack.currentWidget() is win.pages["results"]


def test_theme_toggle_persists(qtbot: QtBot, settings: QSettings) -> None:
    win = MainWindow(settings=settings)
    qtbot.addWidget(win)
    assert win.theme_mode == "dark"
    win.toggle_theme()
    assert str(win.theme_mode) == "light"
    assert settings.value("theme") == "light"
    again = MainWindow(settings=settings)
    qtbot.addWidget(again)
    assert again.theme_mode == "light"
    again.toggle_theme()
    assert settings.value("theme") == "dark"


def test_invalid_stored_theme_falls_back_to_dark(qtbot: QtBot, settings: QSettings) -> None:
    settings.setValue("theme", "neon")
    win = MainWindow(settings=settings)
    qtbot.addWidget(win)
    assert win.theme_mode == "dark"


def test_version_flag(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*_: object) -> None:
        raise AssertionError("--version must not create a QApplication")

    monkeypatch.setattr("audidash_desktop.app.QApplication", forbidden)
    assert main(["--version"]) == 0
    assert capsys.readouterr().out.strip() == "audidash-desktop 0.2.0a1"


def test_main_runs_event_loop(
    qtbot: QtBot, settings: QSettings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(QApplication, "exec", lambda: 7)
    assert main([], settings=settings) == 7
