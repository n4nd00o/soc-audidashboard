"""Shutdown of background service threads: never let Qt destroy a running QThread (abort)."""

import logging
import threading
from collections.abc import Iterator

import pytest
from audidash_desktop import workers
from audidash_desktop.workers import run_in_thread, shutdown_workers
from PySide6.QtCore import QThread
from pytestqt.qtbot import QtBot


class _FlushSpy(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.flushed = 0

    def emit(self, record: logging.LogRecord) -> None:
        pass

    def flush(self) -> None:
        self.flushed += 1


@pytest.fixture
def exits(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    codes: list[int] = []
    monkeypatch.setattr("audidash_desktop.workers.os._exit", codes.append)
    return codes


@pytest.fixture
def flush_spy() -> Iterator[_FlushSpy]:
    spy = _FlushSpy()
    root = logging.getLogger()
    root.addHandler(spy)
    yield spy
    root.removeHandler(spy)


def test_finished_threads_shut_down_without_exiting(qtbot: QtBot, exits: list[int]) -> None:
    done: list[object] = []
    run_in_thread(lambda: 42, on_ok=done.append, on_err=done.append)
    qtbot.waitUntil(lambda: done == [42], timeout=3000)
    shutdown_workers(timeout_ms=2000)
    assert exits == []


def test_stuck_thread_logs_flushes_and_exits_cleanly(
    qtbot: QtBot,
    exits: list[int],
    flush_spy: _FlushSpy,
    caplog: pytest.LogCaptureFixture,
) -> None:
    release = threading.Event()
    run_in_thread(release.wait, on_ok=lambda _r: None, on_err=lambda _m: None)
    try:
        with caplog.at_level("WARNING"):
            shutdown_workers(timeout_ms=50)
        assert exits == [0]  # os._exit, not a Qt abort while the QThread still runs
        assert flush_spy.flushed >= 1  # logs were flushed before exiting
        assert "still running" in caplog.text
    finally:
        release.set()
        qtbot.waitUntil(lambda: not workers._ACTIVE, timeout=3000)


def test_extra_stuck_threads_also_force_the_clean_exit(
    exits: list[int], flush_spy: _FlushSpy
) -> None:
    class _Running(QThread):
        def isRunning(self) -> bool:  # noqa: N802 - Qt override
            return True

    thread = _Running()
    shutdown_workers(timeout_ms=10, extra=[thread])
    assert exits == [0]
    shutdown_workers(timeout_ms=10, extra=[QThread()])  # never started: not running
    assert exits == [0]


def test_window_close_hands_stuck_plugin_threads_to_the_shutdown(
    qtbot: QtBot, settings: object, tmp_path: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pathlib import Path

    from audidash_desktop.main_window import MainWindow
    from PySide6.QtCore import QSettings

    assert isinstance(settings, QSettings) and isinstance(tmp_path, Path)
    calls: list[list[QThread]] = []
    marker = QThread()
    monkeypatch.setattr(
        "audidash_desktop.main_window.shutdown_workers",
        lambda **kwargs: calls.append(list(kwargs["extra"])),
    )
    win = MainWindow(settings=settings, config_dir=tmp_path)
    qtbot.addWidget(win)
    monkeypatch.setattr(win.run_page, "stuck_workers", lambda: [marker])
    win.close()
    assert calls == [[marker]]
