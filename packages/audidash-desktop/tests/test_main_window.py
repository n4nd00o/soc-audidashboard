from pathlib import Path

import pytest
from audidash_desktop.app import main
from audidash_desktop.logging_setup import shutdown_logging
from audidash_desktop.main_window import MainWindow
from PySide6.QtCore import QSettings, Qt
from PySide6.QtWidgets import QApplication, QListWidget, QStackedWidget
from pytestqt.qtbot import QtBot

LABELS = ["Catálogo", "Alvos", "Executar", "Resultados", "Conta"]
KEYS = ["catalog", "targets", "run", "results", "account"]


def test_window_has_five_nav_entries_in_order(
    qtbot: QtBot, settings: QSettings, tmp_path: Path
) -> None:
    win = MainWindow(settings=settings, config_dir=tmp_path)
    qtbot.addWidget(win)
    assert win.windowTitle() == "SOC AudiDashboard"
    nav = win.findChild(QListWidget)
    assert nav is not None
    assert [nav.item(i).text() for i in range(nav.count())] == LABELS
    assert list(win.pages) == KEYS
    assert nav.focusPolicy() != Qt.FocusPolicy.NoFocus


def test_nav_selection_switches_page(qtbot: QtBot, settings: QSettings, tmp_path: Path) -> None:
    win = MainWindow(settings=settings, config_dir=tmp_path)
    qtbot.addWidget(win)
    nav = win.findChild(QListWidget)
    stack = win.findChild(QStackedWidget)
    assert nav is not None
    assert stack is not None
    nav.setCurrentRow(3)
    assert stack.currentWidget() is win.pages["results"]


def test_theme_toggle_persists(qtbot: QtBot, settings: QSettings, tmp_path: Path) -> None:
    win = MainWindow(settings=settings, config_dir=tmp_path)
    qtbot.addWidget(win)
    assert win.theme_mode == "dark"
    win.toggle_theme()
    assert str(win.theme_mode) == "light"
    assert settings.value("theme") == "light"
    again = MainWindow(settings=settings, config_dir=tmp_path)
    qtbot.addWidget(again)
    assert again.theme_mode == "light"
    again.toggle_theme()
    assert settings.value("theme") == "dark"


def test_invalid_stored_theme_falls_back_to_dark(
    qtbot: QtBot, settings: QSettings, tmp_path: Path
) -> None:
    settings.setValue("theme", "neon")
    win = MainWindow(settings=settings, config_dir=tmp_path)
    qtbot.addWidget(win)
    assert win.theme_mode == "dark"


def test_version_flag(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*_: object) -> None:
        raise AssertionError("--version must not create a QApplication")

    monkeypatch.setattr("audidash_desktop.app.QApplication", forbidden)
    assert main(["--version"]) == 0
    assert capsys.readouterr().out.strip() == "audidash-desktop 0.8.0rc1"


def test_main_runs_event_loop(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(QApplication, "exec", lambda: 7)
    try:
        assert main([], settings=settings, config_dir=tmp_path) == 7
    finally:
        shutdown_logging()
    assert (tmp_path / "logs" / "desktop.log").exists()


# ---------------------------------------------------------------- --self-test


def _no_event_loop(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden() -> int:
        raise AssertionError("--self-test must not enter the event loop")

    monkeypatch.setattr(QApplication, "exec", forbidden)


def test_self_test_builds_the_window_and_finds_official_plugins(
    qtbot: QtBot, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_event_loop(monkeypatch)
    built: list[MainWindow] = []
    real_init = MainWindow.__init__

    def spy(self: MainWindow, *args: object, **kwargs: object) -> None:
        real_init(self, *args, **kwargs)  # type: ignore[arg-type]
        built.append(self)

    monkeypatch.setattr(MainWindow, "__init__", spy)
    assert main(["--self-test"]) == 0
    assert capsys.readouterr().out.strip() == "self-test ok"
    assert len(built) == 1


def test_self_test_sets_the_offscreen_platform_only_when_unset(
    qtbot: QtBot, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_event_loop(monkeypatch)
    monkeypatch.delenv("QT_QPA_PLATFORM", raising=False)
    assert main(["--self-test"]) == 0
    import os

    assert os.environ["QT_QPA_PLATFORM"] == "offscreen"
    monkeypatch.setenv("QT_QPA_PLATFORM", "minimal")
    assert main(["--self-test"]) == 0
    assert os.environ["QT_QPA_PLATFORM"] == "minimal"


def test_self_test_fails_without_the_packaged_key(
    qtbot: QtBot, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_event_loop(monkeypatch)
    monkeypatch.setattr("audidash_desktop.app.packaged_public_key", lambda: None)
    assert main(["--self-test"]) == 1
    err = capsys.readouterr().err.strip()
    assert err.startswith("self-test failed:") and "key" in err
    assert "\n" not in err


def test_self_test_covers_the_remote_transports(
    qtbot: QtBot, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_event_loop(monkeypatch)
    from audidash_core.remote import winrm

    assert main(["--self-test"]) == 0
    monkeypatch.setattr(winrm, "ALLOWED_AUTH", ())
    assert main(["--self-test"]) == 1
    err = capsys.readouterr().err.strip()
    assert err.startswith("self-test failed:") and "winrm" in err


def test_self_test_fails_without_official_plugins(
    qtbot: QtBot,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    _no_event_loop(monkeypatch)
    empty = tmp_path / "plugins"
    empty.mkdir()
    monkeypatch.setattr("audidash_desktop.app.bundled_plugins_dir", lambda: empty)
    assert main(["--self-test"]) == 1
    assert "official" in capsys.readouterr().err
    monkeypatch.setattr("audidash_desktop.app.bundled_plugins_dir", lambda: None)
    assert main(["--self-test"]) == 1
    assert "plugins" in capsys.readouterr().err
