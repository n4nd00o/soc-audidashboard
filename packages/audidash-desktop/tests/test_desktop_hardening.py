"""Carry-over hardening from the Task 2-6 reviews."""

import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from audidash_core.catalog import Trust, load_catalog
from audidash_core.client import service
from audidash_core.client.api import ApiError, AssetInfo, UploadSummary
from audidash_core.client.service import SessionStatus
from audidash_core.findings import Category, Finding, Severity
from audidash_core.manifest import TargetType
from audidash_core.runner import RunResult, RunStatus
from audidash_core.scoring import Criticality
from audidash_desktop.assets_model import AssetsModel
from audidash_desktop.catalog_model import CatalogModel
from audidash_desktop.dialogs.enroll import EnrollDialog
from audidash_desktop.dialogs.login import LoginDialog
from audidash_desktop.dialogs.review import OVERSIZE_BANNER, RunConfirmDialog
from audidash_desktop.main_window import MainWindow
from audidash_desktop.pages.account import AccountPage
from audidash_desktop.pages.catalog import MAX_DISPLAY_BYTES
from audidash_desktop.pages.results import ResultsPage
from audidash_desktop.pages.run import RunPage
from audidash_desktop.theme import ThemeTokens
from audidash_desktop.widgets.param_form import plain_tooltip
from audidash_desktop.workers import ServiceWorker
from PySide6.QtCore import QCoreApplication, QEvent, QSettings
from PySide6.QtGui import Qt as QtGuiQt
from PySide6.QtWidgets import QLineEdit
from pytestqt.qtbot import QtBot
from test_run_page import make_plugin

NOW = datetime(2026, 1, 1, tzinfo=UTC)
PEM = "-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n"
FP = "ab" * 32


@pytest.fixture(autouse=True)
def isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    monkeypatch.setattr("audidash_desktop.catalog_model.default_config_dir", lambda: cfg)
    monkeypatch.setattr(
        service, "session_status", lambda _d: SessionStatus(False, None, None, None)
    )
    return cfg


def logged_in(monkeypatch: pytest.MonkeyPatch) -> None:
    until = datetime.now(UTC) + timedelta(hours=1)
    monkeypatch.setattr(
        service,
        "session_status",
        lambda _d: SessionStatus(True, "dev-1", "https://p.example", until),
    )


# ---------------------------------------------------------------- 1. undo


def test_totp_clear_then_undo_does_not_restore_the_code(qtbot: QtBot, tmp_path: Path) -> None:
    dlg = LoginDialog(tmp_path)
    qtbot.addWidget(dlg)
    qtbot.keyClicks(dlg.totp_edit, "123456")  # type: ignore[no-untyped-call]
    dlg.totp_edit.clear()
    dlg.totp_edit.undo()
    assert dlg.totp_edit.text() == ""


@pytest.mark.parametrize("field", ["password_edit"])
def test_password_clear_then_undo_does_not_restore(
    qtbot: QtBot, tmp_path: Path, field: str
) -> None:
    dlg = LoginDialog(tmp_path)
    qtbot.addWidget(dlg)
    edit: QLineEdit = getattr(dlg, field)
    qtbot.keyClicks(edit, "s3cretpw")  # type: ignore[no-untyped-call]
    edit.clear()
    edit.undo()
    assert edit.text() == ""


def test_enrollment_token_clear_then_undo_does_not_restore(qtbot: QtBot, tmp_path: Path) -> None:
    dlg = EnrollDialog(tmp_path)
    qtbot.addWidget(dlg)
    qtbot.keyClicks(dlg.token_edit, "tok-123456")  # type: ignore[no-untyped-call]
    dlg.token_edit.clear()
    dlg.token_edit.undo()
    assert dlg.token_edit.text() == ""


def test_totp_still_accepts_only_six_digits(qtbot: QtBot, tmp_path: Path) -> None:
    dlg = LoginDialog(tmp_path)
    qtbot.addWidget(dlg)
    qtbot.keyClicks(dlg.totp_edit, "12a3456789")  # type: ignore[no-untyped-call]
    assert dlg.totp_edit.text() == "123456"


# ---------------------------------------------------------------- 2. account


def enrolled_status(monkeypatch: pytest.MonkeyPatch, calls: list[int]) -> None:
    def status(_d: Path) -> SessionStatus:
        calls.append(1)
        return SessionStatus(True, "d", "https://p.example", None)

    monkeypatch.setattr(service, "session_status", status)


def test_enroll_finishing_after_dialog_closed_still_refreshes_status(
    qtbot: QtBot, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    gate = threading.Event()
    started = threading.Event()

    def slow_enroll(*_a: Any, **_k: Any) -> object:
        started.set()
        gate.wait(5)
        return object()

    monkeypatch.setattr(service, "fetch_server_ca", lambda *_a, **_k: (PEM, FP))
    monkeypatch.setattr(service, "enroll", slow_enroll)
    page = AccountPage(tmp_path)
    qtbot.addWidget(page)
    calls: list[int] = []
    enrolled_status(monkeypatch, calls)

    dlg = page.open_enroll()
    dlg.dashboard_edit.setText("https://painel.example.org")
    dlg.api_edit.setText("https://api.example.org")
    dlg.name_edit.setText("laptop")
    dlg.fingerprint_edit.setText(FP)
    dlg.verify_button.click()
    qtbot.waitUntil(lambda: dlg.next_button.isEnabled(), timeout=3000)
    dlg.next_button.click()
    dlg.token_edit.setText("tok-abc")
    dlg.enroll_button.click()
    qtbot.waitUntil(started.is_set, timeout=3000)

    dlg.reject()
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    before = len(calls)
    gate.set()
    qtbot.waitUntil(lambda: len(calls) > before, timeout=3000)
    assert "cadastrado" in page.status_label.text()


def test_login_finishing_after_dialog_closed_still_refreshes_status(
    qtbot: QtBot, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    gate = threading.Event()
    started = threading.Event()

    def slow_login(*_a: Any, **_k: Any) -> object:
        started.set()
        gate.wait(5)
        return object()

    monkeypatch.setattr(service, "login", slow_login)
    page = AccountPage(tmp_path)
    qtbot.addWidget(page)
    calls: list[int] = []
    enrolled_status(monkeypatch, calls)
    dlg = page.open_login()
    dlg.username_edit.setText("ana")
    dlg.password_edit.setText("pw")
    dlg.totp_edit.setText("123456")
    dlg.submit_button.click()
    qtbot.waitUntil(started.is_set, timeout=3000)
    dlg.reject()
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    before = len(calls)
    gate.set()
    qtbot.waitUntil(lambda: len(calls) > before, timeout=3000)


def test_sync_button_stays_disabled_while_syncing_even_after_refresh(
    qtbot: QtBot, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    gate = threading.Event()
    started = threading.Event()

    def slow_sync(**_k: Any) -> frozenset[str]:
        started.set()
        gate.wait(5)
        return frozenset()

    monkeypatch.setattr(service, "sync_verified", slow_sync)
    enrolled_status(monkeypatch, [])
    page = AccountPage(tmp_path)
    qtbot.addWidget(page)
    assert page.sync_button.isEnabled()
    page.sync_button.click()
    qtbot.waitUntil(started.is_set, timeout=3000)
    page.refresh_status()
    assert not page.sync_button.isEnabled()
    page.sync_verified()  # re-entry while running is ignored
    with qtbot.waitSignal(page.synced, timeout=3000):
        gate.set()
    assert page.sync_button.isEnabled()


def test_main_window_sync_reloads_the_real_catalog_model(
    qtbot: QtBot, settings: QSettings, tmp_path: Path
) -> None:
    win = MainWindow(settings=settings, config_dir=tmp_path)
    qtbot.addWidget(win)
    with qtbot.waitSignal(win.catalog_model.changed, timeout=2000):
        win.account_page.synced.emit()


def test_main_window_never_touches_default_config_dir(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden() -> Path:
        raise AssertionError("default_config_dir must not be used when config_dir is given")

    for module in ("assets_model", "pages.account", "pages.results", "pages.run"):
        monkeypatch.setattr(f"audidash_desktop.{module}.default_config_dir", forbidden)
    win = MainWindow(settings=settings, config_dir=tmp_path)
    qtbot.addWidget(win)
    assert win.account_page._dir == tmp_path
    assert win.results_page.store.path.parent == tmp_path


# ---------------------------------------------------------------- 3. messages


def test_worker_translates_known_client_errors(qtbot: QtBot) -> None:
    def refuse() -> None:
        raise ApiError("raw english", 429)

    worker = ServiceWorker(refuse)
    with qtbot.waitSignal(worker.failed, timeout=1000) as blocker:
        worker.run()
    assert "Muitas" in blocker.args[0]
    assert "raw english" not in blocker.args[0]


def test_login_dialog_shows_translated_error(
    qtbot: QtBot, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*_a: Any, **_k: Any) -> None:
        raise ApiError("invalid credentials", 401)

    monkeypatch.setattr(service, "login", refuse)
    dlg = LoginDialog(tmp_path)
    qtbot.addWidget(dlg)
    dlg.username_edit.setText("ana")
    dlg.password_edit.setText("pw")
    dlg.totp_edit.setText("123456")
    dlg.submit_button.click()
    qtbot.waitUntil(lambda: "Credenciais" in dlg.error_label.text(), timeout=3000)


def test_sync_not_enrolled_error_is_translated(
    qtbot: QtBot, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(**_k: Any) -> None:
        raise service.NotEnrolledError("not enrolled")

    monkeypatch.setattr(service, "sync_verified", boom)
    enrolled_status(monkeypatch, [])
    page = AccountPage(tmp_path)
    qtbot.addWidget(page)
    boxes: list[str] = []
    monkeypatch.setattr(page, "_show_error", lambda text: boxes.append(text))
    page.sync_button.click()
    qtbot.waitUntil(lambda: bool(boxes), timeout=3000)
    assert "cadastrado" in boxes[0]
    assert "not enrolled" not in boxes[0]


# ---------------------------------------------------------------- 4. review cap


def community_entry(tmp_path: Path) -> Any:
    root = tmp_path / "plugins"
    root.mkdir()
    make_plugin(root)
    entries = load_catalog(root, None, frozenset())
    assert entries[0].trust is Trust.community
    return entries[0]


def test_oversize_source_is_not_runnable_and_shows_banner(qtbot: QtBot, tmp_path: Path) -> None:
    entry = community_entry(tmp_path)
    big = b"x = 1\n" * (MAX_DISPLAY_BYTES // 6 + 100)
    dlg = RunConfirmDialog(entry, {"run.py": big}, ThemeTokens.for_mode("dark"))
    qtbot.addWidget(dlg)
    dlg.show()
    assert dlg.oversize_banner.isVisible()
    assert OVERSIZE_BANNER in dlg.oversize_banner.text()
    assert dlg.code_view is not None
    assert len(dlg.code_view.toPlainText().encode()) < len(big)
    assert dlg.review_check is not None
    assert not dlg.review_check.isEnabled()
    assert not dlg.run_button.isEnabled()
    dlg.review_check.setChecked(True)
    assert not dlg.reviewed()
    dlg.accept()
    assert dlg.result() != dlg.DialogCode.Accepted


def test_small_source_is_still_runnable_after_review(qtbot: QtBot, tmp_path: Path) -> None:
    entry = community_entry(tmp_path)
    dlg = RunConfirmDialog(entry, {"run.py": b"x = 1\n"}, ThemeTokens.for_mode("dark"))
    qtbot.addWidget(dlg)
    dlg.show()
    assert not dlg.oversize_banner.isVisible()
    assert dlg.review_check is not None
    dlg.review_check.setChecked(True)
    assert dlg.run_button.isEnabled()
    assert dlg.reviewed()


# ---------------------------------------------------------------- 5. tooltip


def test_plain_tooltip_renders_ampersand_and_stays_escaped() -> None:
    tip = plain_tooltip("a & b <b>x</b>")
    assert QtGuiQt.mightBeRichText(tip)  # Qt renders it as rich text, so entities are decoded
    assert "&amp;" in tip
    assert "&lt;b&gt;" in tip
    assert "<b>" not in tip
    assert "<img" not in plain_tooltip("<img src='file:///x'>")


def test_plain_tooltip_escapes_control_characters() -> None:
    assert "\x1b" not in plain_tooltip("a\x1b[31mb")


# ---------------------------------------------------------------- 6. results


def finding(**over: Any) -> Finding:
    data: dict[str, Any] = {
        "id": "F-1",
        "title": "Title",
        "severity": Severity.high,
        "category": Category.misconfiguration,
        "target": "host-01",
    }
    data.update(over)
    return Finding(**data)


def result(findings: list[Finding] | None = None, **over: Any) -> RunResult:
    data: dict[str, Any] = {
        "plugin_id": "demo-plugin",
        "plugin_version": "0.1.0",
        "target": "host-01",
        "status": RunStatus.ok,
        "reason": None,
        "findings": findings or [],
        "warnings": [],
        "started_at": NOW,
        "finished_at": NOW,
        "stderr_tail": "",
    }
    data.update(over)
    return RunResult(**data)


def asset() -> AssetInfo:
    return AssetInfo(
        id="a1",
        name="web-01",
        address="host-01",  # the run target: Reenviar requires them to match
        asset_type=TargetType.linux,
        criticality=Criticality.high,
    )


def results_page(qtbot: QtBot, cfg: Path) -> ResultsPage:
    model = AssetsModel(cfg)
    model.assets = [asset()]
    page = ResultsPage(model, directory=cfg)
    qtbot.addWidget(page)
    return page


def test_finding_detail_escapes_control_characters(qtbot: QtBot, isolated: Path) -> None:
    page = results_page(qtbot, isolated)
    page.on_run_finished(
        result(
            [
                finding(
                    evidence="ev \x1b[31mred\x07",
                    recommendation="rec \x1b]0;title\x07",
                    references=["https://x.example/\x1b[2J"],
                )
            ]
        ),
        "web-01",
    )
    page.findings_table.selectRow(0)
    text = page.detail_view.toPlainText()
    assert "Evidência" in text and "Recomendação" in text and "Referências" in text
    assert "\x1b" not in text and "\x07" not in text
    assert "\\x1b" in text


def test_non_summary_upload_result_is_a_failure(
    qtbot: QtBot, isolated: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    logged_in(monkeypatch)
    page = results_page(qtbot, isolated)
    page.on_run_finished(result(), "web-01")
    entry = page.current_entry()
    assert entry is not None
    page._uploading.add(entry.key)
    page._on_resent(entry.key, object())
    refreshed = page.current_entry()
    assert refreshed is not None
    assert not refreshed.uploaded
    assert "Falha" in page.status_label.text()
    assert entry.key not in page._uploading


def test_resend_disabled_while_run_page_uploads_that_entry(
    qtbot: QtBot, isolated: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    logged_in(monkeypatch)
    page = results_page(qtbot, isolated)
    run = result()
    page.on_run_finished(run, "web-01")
    assert page.resend_button.isEnabled()
    page.on_upload_started(run)
    assert not page.resend_button.isEnabled()
    page.on_upload_failed(run)
    assert page.resend_button.isEnabled()
    page.on_upload_started(run)
    page.on_run_uploaded(run)
    entry = page.current_entry()
    assert entry is not None and entry.uploaded
    assert not page._uploading


def test_fresh_entries_are_pruned_when_history_drops_them(qtbot: QtBot, isolated: Path) -> None:
    page = results_page(qtbot, isolated)
    run = result()
    page.on_run_finished(run, "web-01")
    assert len(page._fresh) == 1
    page.store.clear()
    page.refresh()
    assert page._fresh == {}


def test_run_page_announces_upload_start_and_failure(
    qtbot: QtBot, settings: QSettings, isolated: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    logged_in(monkeypatch)
    catalog = CatalogModel(settings)
    assets = AssetsModel(isolated)
    page = RunPage(catalog, assets, directory=isolated)
    qtbot.addWidget(page)
    run = result()
    page._pending = (asset(), True)
    monkeypatch.setattr(
        service, "upload", lambda *_a, **_k: (_ for _ in ()).throw(ApiError("x", 401))
    )
    with (
        qtbot.waitSignal(page.upload_started, timeout=2000) as started,
        qtbot.waitSignal(page.upload_failed, timeout=3000) as failed,
    ):
        page._on_result(run)
    assert started.args == [run]
    assert failed.args == [run]

    page._pending = (asset(), True)
    monkeypatch.setattr(
        service,
        "upload",
        lambda *_a, **_k: UploadSummary(
            run_id="r", new=0, updated=0, auto_resolved=0, asset_score=1.0
        ),
    )
    with qtbot.waitSignal(page.uploaded, timeout=3000) as done:
        page._on_result(run)
    assert done.args == [run]


def test_main_window_wires_run_upload_to_results(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    logged_in(monkeypatch)
    win = MainWindow(settings=settings, config_dir=tmp_path)
    qtbot.addWidget(win)
    win.assets_model.assets = [asset()]
    run = result()
    win.results_page.on_run_finished(run, "web-01")
    win.run_page.upload_started.emit(run)
    assert not win.results_page.resend_button.isEnabled()
    win.run_page.upload_failed.emit(run)
    assert win.results_page.resend_button.isEnabled()
