"""Review Focus 1: secrets typed into the GUI never persist, are logged or stay on screen."""

import logging
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from audidash_core.client import service
from audidash_core.client.api import ApiError
from audidash_core.runner import RunResult, RunStatus
from audidash_desktop.dialogs.enroll import EnrollDialog
from audidash_desktop.dialogs.login import LoginDialog
from audidash_desktop.history import HistoryStore
from audidash_desktop.logging_setup import configure_logging, shutdown_logging
from audidash_desktop.main_window import MainWindow
from PySide6.QtCore import QSettings
from PySide6.QtWidgets import (
    QAbstractButton,
    QApplication,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QTextEdit,
    QWidget,
)
from pytestqt.qtbot import QtBot

PASSWORD = "Pw-Zx9Qv7Lm2Kd4Tn"  # noqa: S105 - test value
TOTP = "938217"
TOKEN = "enr-Tk8Yh3Wc5Rb1Jf6Ug"  # noqa: S105 - test value
SECRETS = (PASSWORD, TOTP, TOKEN)
PEM = "-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n"
FINGERPRINT = "ab" * 32


@pytest.fixture
def log_file(tmp_path: Path) -> Iterator[Path]:
    path = configure_logging(tmp_path)
    assert path is not None
    yield path
    shutdown_logging()


def widget_texts() -> list[str]:
    texts: list[str] = []
    for widget in QApplication.allWidgets():
        try:
            texts.append(widget.windowTitle())
            texts.append(widget.toolTip())
            if isinstance(widget, QLabel | QAbstractButton | QLineEdit):
                texts.append(widget.text())
            if isinstance(widget, QLineEdit):
                texts.append(widget.placeholderText())
            if isinstance(widget, QPlainTextEdit | QTextEdit):
                texts.append(widget.toPlainText())
        except RuntimeError:  # C++ object already deleted
            continue
    return texts


def assert_no_secret(settings: QSettings, tmp_path: Path, log_file: Path) -> None:
    settings.sync()
    store = Path(settings.fileName())
    stored = store.read_bytes().decode("utf-8", "replace") if store.exists() else ""
    logged = log_file.read_text(encoding="utf-8")
    files = "".join(
        p.read_bytes().decode("utf-8", "replace") for p in tmp_path.rglob("*") if p.is_file()
    )
    on_screen = "\n".join(widget_texts())
    for secret in SECRETS:
        assert secret not in stored, "QSettings"
        assert secret not in logged, "log file"
        assert secret not in files, "files under config dir"
        assert secret not in on_screen, "widget text"
    assert "history" not in stored


def track_finished(dlg: LoginDialog | EnrollDialog) -> list[int]:
    """Result codes, recorded before the page schedules the dialog for deletion."""
    codes: list[int] = []
    dlg.finished.connect(codes.append)
    return codes


def drive_login(qtbot: QtBot, dlg: LoginDialog, *, accept: bool) -> None:
    finished = track_finished(dlg)
    dlg.username_edit.setText("ana")
    dlg.password_edit.setText(PASSWORD)
    dlg.totp_edit.setText(TOTP)
    dlg.submit_button.click()
    if accept:
        qtbot.waitUntil(lambda: bool(finished), timeout=3000)
    else:
        qtbot.waitUntil(lambda: bool(dlg.error_label.text()), timeout=3000)


def drive_enroll(qtbot: QtBot, dlg: EnrollDialog, *, fail: bool) -> None:
    finished = track_finished(dlg)
    dlg.dashboard_edit.setText("https://painel.example.org")
    dlg.api_edit.setText("https://api.example.org")
    dlg.name_edit.setText("laptop")
    dlg.fingerprint_edit.setText(FINGERPRINT)
    dlg.verify_button.click()
    qtbot.waitUntil(lambda: dlg.next_button.isEnabled(), timeout=3000)
    dlg.next_button.click()
    dlg.token_edit.setText(TOKEN)
    dlg.enroll_button.click()
    if fail:
        qtbot.waitUntil(
            lambda: bool(dlg.step2_status.text()) and dlg.enroll_button.isEnabled(), timeout=3000
        )
    else:
        qtbot.waitUntil(lambda: bool(finished), timeout=3000)


def test_no_secret_persisted_or_logged(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    log_file: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    log = logging.getLogger("audidash_desktop.test")

    def fake_login(user: str, password: str, totp: str, **_k: Any) -> object:
        if password != PASSWORD or totp != TOTP:
            raise AssertionError("login received unexpected values")
        log.info("login ok for %s", user)
        return object()

    def fake_enroll(req: Any, token: str, **_k: Any) -> object:
        if token != TOKEN:
            raise AssertionError("enroll received unexpected token")
        log.info("enrolled %s", req.device_name)
        return object()

    monkeypatch.setattr(service, "login", fake_login)
    monkeypatch.setattr(service, "enroll", fake_enroll)
    monkeypatch.setattr(service, "fetch_server_ca", lambda *_a, **_k: (PEM, FINGERPRINT))

    win = MainWindow(settings=settings, config_dir=tmp_path)
    qtbot.addWidget(win)
    win.show()

    # Successful login, then a failing one.
    login = win.account_page.open_login()
    drive_login(qtbot, login, accept=True)

    monkeypatch.setattr(
        service, "login", lambda *_a, **_k: (_ for _ in ()).throw(ApiError("refused", 401))
    )
    login2 = win.account_page.open_login()
    drive_login(qtbot, login2, accept=False)
    assert login2.password_edit.text() == "" and login2.totp_edit.text() == ""

    # Successful enrolment, then a failing one.
    enroll = win.account_page.open_enroll()
    drive_enroll(qtbot, enroll, fail=False)
    monkeypatch.setattr(
        service, "enroll", lambda *_a, **_k: (_ for _ in ()).throw(ApiError("refused", 410))
    )
    enroll2 = win.account_page.open_enroll()
    drive_enroll(qtbot, enroll2, fail=True)
    assert enroll2.token_edit.text() == ""

    # Something real in the history, written next to everything else.
    now = datetime.now(UTC)
    result = RunResult(
        plugin_id="demo",
        plugin_version="0.1.0",
        target="host-01",
        status=RunStatus.ok,
        reason=None,
        findings=[],
        warnings=[],
        started_at=now,
        finished_at=now,
        stderr_tail="",
    )
    HistoryStore(tmp_path).save(result, "web-01")

    assert_no_secret(settings, tmp_path, log_file)


def test_secret_detector_actually_detects(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, log_file: Path
) -> None:
    """Guard against a vacuous check: a secret left in a widget is found."""
    leaky = QLineEdit()
    qtbot.addWidget(leaky)
    leaky.setText(TOKEN)
    with pytest.raises(AssertionError, match="widget text"):
        assert_no_secret(settings, tmp_path, log_file)
    leaky.clear()
    assert isinstance(leaky, QWidget)
    assert_no_secret(settings, tmp_path, log_file)
