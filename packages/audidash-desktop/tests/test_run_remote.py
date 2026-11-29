import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import pytest
from audidash_core.client import remote, service
from audidash_core.client.service import SessionStatus
from audidash_core.runner import HostKeyInfo, RunResult, RunStatus
from audidash_desktop.dialogs.host_key import HostKeyChangedDialog, HostKeyDialog
from audidash_desktop.pages.run import REMOTE_NEEDS_ASSET, RunPage
from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QMessageBox, QPushButton, QWidget
from pytestqt.qtbot import QtBot
from test_run_page import (
    assets_spy,  # noqa: F401 - fixture
    confirm,
    load_assets,
    logged_in,
    make_page,
    make_plugin,
)

FP = "SHA256:Zm9vYmFyZm9vYmFy"
OLD = "SHA256:b2xkb2xkb2xkb2xk"
RUN_TIMEOUT_MS = 15_000


@pytest.fixture(autouse=True)
def isolated(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> Path:
    cfg = tmp_path_factory.mktemp("cfg")
    monkeypatch.setattr("audidash_desktop.catalog_model.default_config_dir", lambda: cfg)
    monkeypatch.setattr(
        service, "session_status", lambda _d: SessionStatus(False, None, None, None)
    )
    return cfg


def remote_plugin(root: Path, **over: Any) -> Path:
    fields: dict[str, Any] = {
        "runtime": "bash",
        "execution": "remote",
        "connection": "ssh",
        "targets": ["linux"],
        "permissions": ["read-only"],
        "parameters": {},
    }
    fields.update(over)
    return make_plugin(root, plugin_id="linux-demo", **fields)


def _result(
    status: RunStatus = RunStatus.ok,
    reason: str | None = None,
    host_key: HostKeyInfo | None = None,
    privilege: Literal["user", "root"] | None = "user",
) -> RunResult:
    now = datetime.now(UTC)
    return RunResult(
        plugin_id="linux-demo",
        plugin_version="0.1.0",
        target="10.0.0.5",
        status=status,
        reason=reason,
        findings=[],
        warnings=[],
        started_at=now,
        finished_at=now,
        stderr_tail="",
        privilege=privilege,
        host_key=host_key,
    )


def _unknown() -> RunResult:
    info = HostKeyInfo(host="10.0.0.5", port=22, key_type="ssh-ed25519", fingerprint=FP)
    return _result(RunStatus.blocked, "host_key_unknown", info)


def _changed() -> RunResult:
    info = HostKeyInfo(
        host="10.0.0.5", port=22, key_type="ssh-ed25519", fingerprint=FP, expected=OLD
    )
    return _result(RunStatus.blocked, "host_key_changed", info)


class FakeRemote:
    """Scripted ``run_remote_for_asset`` and ``trust_host_key`` (they run in worker threads)."""

    def __init__(self, *results: RunResult) -> None:
        self.results = list(results)
        self.calls: list[dict[str, Any]] = []
        self.threads: list[int] = []
        self.trusted: list[HostKeyInfo] = []
        self.trust_error: Exception | None = None
        self.gate: threading.Event | None = None  # when set, trust waits for it
        self.entered = threading.Event()

    def run(self, *args: Any, **kwargs: Any) -> RunResult:
        self.calls.append({"args": args, **kwargs})
        self.threads.append(threading.get_ident())
        return self.results.pop(0)

    def trust(self, info: HostKeyInfo, *, confirmed: bool, **kwargs: Any) -> None:
        assert confirmed is True
        self.threads.append(threading.get_ident())
        if self.gate is not None:
            self.entered.set()
            assert self.gate.wait(10)
        if self.trust_error is not None:
            raise self.trust_error
        self.trusted.append(info)


def _install(monkeypatch: pytest.MonkeyPatch, fake: FakeRemote) -> None:
    monkeypatch.setattr(remote, "run_remote_for_asset", fake.run)
    monkeypatch.setattr(remote, "trust_host_key", fake.trust)


def _page(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
    **over: Any,
) -> RunPage:
    logged_in(monkeypatch)
    remote_plugin(tmp_path, **over)
    page, assets = make_page(qtbot, settings, tmp_path, isolated)
    load_assets(qtbot, assets)
    page.asset_combo.setCurrentIndex(1)  # web-01 (linux, 10.0.0.5)
    return page


def _start(qtbot: QtBot, page: RunPage) -> None:
    dialog = confirm(qtbot, page)
    dialog.run_button.click()


def _button(parent: QWidget, text: str) -> QPushButton:
    found = [b for b in parent.findChildren(QPushButton) if b.text() == text]
    assert len(found) == 1, [b.text() for b in parent.findChildren(QPushButton)]
    return found[0]


def test_a_remote_plugin_needs_a_server_asset(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
    assets_spy: Any,  # noqa: F811
) -> None:
    page = _page(qtbot, settings, tmp_path, isolated, monkeypatch)
    page.asset_combo.setCurrentIndex(0)
    page.target_edit.setText("host-01")

    page.start_run()

    assert page.confirm_dialog is None
    assert page.error_label.text() == REMOTE_NEEDS_ASSET


def test_a_remote_run_goes_through_the_service_off_the_gui_thread(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
    assets_spy: Any,  # noqa: F811
) -> None:
    fake = FakeRemote(_result())
    _install(monkeypatch, fake)
    page = _page(qtbot, settings, tmp_path, isolated, monkeypatch)
    dialog = confirm(qtbot, page)

    with qtbot.waitSignal(page.run_finished, timeout=RUN_TIMEOUT_MS) as blocker:
        dialog.run_button.click()

    assert blocker.args[0].status is RunStatus.ok
    assert fake.threads and fake.threads[0] != threading.get_ident()
    call = fake.calls[0]
    assert call["directory"] == isolated
    assert call["args"][2].name == "web-01"
    assert call["args"][1].target == "10.0.0.5"


def test_unknown_host_key_asks_trusts_and_reruns_once(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
    assets_spy: Any,  # noqa: F811
) -> None:
    fake = FakeRemote(_unknown(), _result())
    _install(monkeypatch, fake)
    page = _page(qtbot, settings, tmp_path, isolated, monkeypatch)
    finished: list[object] = []
    page.run_finished.connect(lambda result, _asset: finished.append(result))
    _start(qtbot, page)

    qtbot.waitUntil(lambda: isinstance(page.host_keys.dialog, HostKeyDialog), timeout=5000)
    assert finished == []  # the blocked result is not reported yet
    assert page.running  # nothing else can be started meanwhile
    dialog = page.host_keys.dialog
    assert isinstance(dialog, HostKeyDialog)
    assert FP in dialog.fingerprint_label.text()
    with qtbot.waitSignal(page.run_finished, timeout=RUN_TIMEOUT_MS) as blocker:
        _button(dialog, "Confiar e continuar").click()

    assert blocker.args[0].status is RunStatus.ok
    assert [i.fingerprint for i in fake.trusted] == [FP]
    assert len(fake.calls) == 2
    assert fake.threads[1] != threading.get_ident()  # the trust step is off the GUI thread


def test_cancelling_the_host_key_dialog_reports_the_blocked_run(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
    assets_spy: Any,  # noqa: F811
) -> None:
    fake = FakeRemote(_unknown())
    _install(monkeypatch, fake)
    page = _page(qtbot, settings, tmp_path, isolated, monkeypatch)
    _start(qtbot, page)
    qtbot.waitUntil(lambda: isinstance(page.host_keys.dialog, HostKeyDialog), timeout=5000)
    dialog = page.host_keys.dialog
    assert dialog is not None

    with qtbot.waitSignal(page.run_finished, timeout=5000) as blocker:
        _button(dialog, "Cancelar").click()

    result = blocker.args[0]
    assert result.reason == "host_key_unknown"
    assert fake.trusted == [] and len(fake.calls) == 1
    assert not page.running
    assert "chave do host desconhecida" in page.status_label.text()


def test_the_retry_happens_only_once(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
    assets_spy: Any,  # noqa: F811
) -> None:
    fake = FakeRemote(_unknown(), _unknown())
    _install(monkeypatch, fake)
    page = _page(qtbot, settings, tmp_path, isolated, monkeypatch)
    _start(qtbot, page)
    qtbot.waitUntil(lambda: isinstance(page.host_keys.dialog, HostKeyDialog), timeout=5000)
    dialog = page.host_keys.dialog
    assert dialog is not None

    with qtbot.waitSignal(page.run_finished, timeout=RUN_TIMEOUT_MS) as blocker:
        _button(dialog, "Confiar e continuar").click()

    assert blocker.args[0].reason == "host_key_unknown"
    assert len(fake.calls) == 2 and len(fake.trusted) == 1
    assert page.host_keys.dialog is None


def test_a_trust_failure_is_shown_and_nothing_reruns(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
    assets_spy: Any,  # noqa: F811
) -> None:
    fake = FakeRemote(_unknown())
    fake.trust_error = remote.RemoteServiceError("a chave apresentada agora difere da confirmada")
    _install(monkeypatch, fake)
    page = _page(qtbot, settings, tmp_path, isolated, monkeypatch)
    _start(qtbot, page)
    qtbot.waitUntil(lambda: isinstance(page.host_keys.dialog, HostKeyDialog), timeout=5000)
    dialog = page.host_keys.dialog
    assert dialog is not None

    _button(dialog, "Confiar e continuar").click()

    qtbot.waitUntil(lambda: "difere" in page.status_label.text(), timeout=5000)
    assert len(fake.calls) == 1
    assert not page.running


def test_a_changed_key_shows_the_warning_without_a_trust_option(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
    assets_spy: Any,  # noqa: F811
) -> None:
    fake = FakeRemote(_changed())
    _install(monkeypatch, fake)
    page = _page(qtbot, settings, tmp_path, isolated, monkeypatch)
    _start(qtbot, page)
    qtbot.waitUntil(lambda: isinstance(page.host_keys.dialog, HostKeyChangedDialog), timeout=5000)
    dialog = page.host_keys.dialog
    assert isinstance(dialog, HostKeyChangedDialog)
    assert OLD in dialog.fingerprint_label.text() and FP in dialog.fingerprint_label.text()

    with qtbot.waitSignal(page.run_finished, timeout=5000) as blocker:
        _button(dialog, "Fechar").click()

    assert blocker.args[0].reason == "host_key_changed"
    assert fake.trusted == [] and len(fake.calls) == 1


def test_a_root_plugin_asks_before_the_review_dialog(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
    assets_spy: Any,  # noqa: F811
) -> None:
    fake = FakeRemote(_result(privilege="root"))
    _install(monkeypatch, fake)
    page = _page(qtbot, settings, tmp_path, isolated, monkeypatch, privilege="root")

    page.start_run()

    box = page.root_box
    assert isinstance(box, QMessageBox)
    assert "root (sudo -n)" in box.text()
    assert box.defaultButton().text() == "Cancelar"
    qtbot.waitUntil(box.isVisible, timeout=2000)
    execute = [b for b in box.buttons() if b.text() == "Executar como root"][0]
    execute.click()
    assert page.confirm_dialog is not None
    qtbot.waitUntil(page.confirm_dialog.isVisible, timeout=2000)
    assert fake.calls == []


def test_declining_the_root_confirmation_runs_nothing(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
    assets_spy: Any,  # noqa: F811
) -> None:
    fake = FakeRemote(_result(privilege="root"))
    _install(monkeypatch, fake)
    page = _page(qtbot, settings, tmp_path, isolated, monkeypatch, privilege="root")
    page.start_run()
    box = page.root_box
    assert box is not None

    [b for b in box.buttons() if b.text() == "Cancelar"][0].click()

    assert page.confirm_dialog is None
    assert fake.calls == []
    assert page.run_button.isEnabled()


def test_cancel_stops_a_running_remote_run(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
    assets_spy: Any,  # noqa: F811
) -> None:
    started = threading.Event()

    def run(*args: Any, **kwargs: Any) -> RunResult:
        started.set()
        assert kwargs["cancel_event"].wait(10)
        return _result(RunStatus.error, "cancelled")

    monkeypatch.setattr(remote, "run_remote_for_asset", run)
    page = _page(qtbot, settings, tmp_path, isolated, monkeypatch)
    _start(qtbot, page)
    qtbot.waitUntil(started.is_set, timeout=5000)
    qtbot.waitUntil(page.cancel_button.isEnabled, timeout=5000)

    with qtbot.waitSignal(page.run_finished, timeout=RUN_TIMEOUT_MS) as blocker:
        page.cancel_button.click()

    assert blocker.args[0].reason == "cancelled"


def test_a_not_configured_asset_is_reported_in_portuguese(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
    assets_spy: Any,  # noqa: F811
) -> None:
    _install(monkeypatch, FakeRemote(_result(RunStatus.blocked, "remote_not_configured")))
    page = _page(qtbot, settings, tmp_path, isolated, monkeypatch)
    dialog = confirm(qtbot, page)

    with qtbot.waitSignal(page.run_finished, timeout=RUN_TIMEOUT_MS):
        dialog.run_button.click()

    assert "não configurada" in page.status_label.text()
    assert "remote_not_configured" not in page.status_label.text()


def test_a_service_error_is_shown_as_its_own_message(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
    assets_spy: Any,  # noqa: F811
) -> None:
    def run(*args: Any, **kwargs: Any) -> RunResult:
        raise remote.RemoteServiceError("arquivo de configuração danificado")

    monkeypatch.setattr(remote, "run_remote_for_asset", run)
    page = _page(qtbot, settings, tmp_path, isolated, monkeypatch)
    _start(qtbot, page)

    qtbot.waitUntil(lambda: "danificado" in page.status_label.text(), timeout=5000)
    qtbot.waitUntil(lambda: not page.running, timeout=5000)


def _open_trust_dialog(qtbot: QtBot, page: RunPage) -> HostKeyDialog:
    _start(qtbot, page)
    qtbot.waitUntil(lambda: isinstance(page.host_keys.dialog, HostKeyDialog), timeout=5000)
    dialog = page.host_keys.dialog
    assert isinstance(dialog, HostKeyDialog)
    qtbot.addWidget(dialog)
    return dialog


def test_cancel_with_the_dialog_open_reports_the_blocked_run_and_trusts_nothing(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
    assets_spy: Any,  # noqa: F811
) -> None:
    fake = FakeRemote(_unknown())
    _install(monkeypatch, fake)
    page = _page(qtbot, settings, tmp_path, isolated, monkeypatch)
    page.show()
    dialog = _open_trust_dialog(qtbot, page)
    trust_button = dialog.trust_button

    with qtbot.waitSignal(page.run_finished, timeout=5000) as blocker:
        page.cancel_button.click()
    trust_button.click()  # a late click on the (closed) dialog

    assert blocker.args[0].reason == "host_key_unknown"
    qtbot.wait(100)
    assert fake.trusted == [] and len(fake.calls) == 1
    assert not page.running


def test_cancel_while_trusting_does_not_rerun(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
    assets_spy: Any,  # noqa: F811
) -> None:
    fake = FakeRemote(_unknown())
    fake.gate = threading.Event()
    _install(monkeypatch, fake)
    page = _page(qtbot, settings, tmp_path, isolated, monkeypatch)
    page.show()
    dialog = _open_trust_dialog(qtbot, page)
    dialog.trust_button.click()
    qtbot.waitUntil(fake.entered.is_set, timeout=5000)
    assert page.running

    page.cancel_button.click()
    with qtbot.waitSignal(page.run_finished, timeout=5000) as blocker:
        fake.gate.set()

    assert blocker.args[0].reason == "host_key_unknown"
    assert len(fake.calls) == 1
    assert not page.running


def test_closing_the_page_while_trusting_never_starts_a_new_run(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
    assets_spy: Any,  # noqa: F811
) -> None:
    fake = FakeRemote(_unknown(), _result())
    fake.gate = threading.Event()
    _install(monkeypatch, fake)
    page = _page(qtbot, settings, tmp_path, isolated, monkeypatch)
    page.show()
    finished: list[object] = []
    page.run_finished.connect(lambda result, _asset: finished.append(result))
    dialog = _open_trust_dialog(qtbot, page)
    dialog.trust_button.click()
    qtbot.waitUntil(fake.entered.is_set, timeout=5000)

    page.close()
    fake.gate.set()
    qtbot.wait(300)

    assert len(fake.calls) == 1
    assert finished == []
    assert page.worker is None


def test_closing_the_page_with_the_dialog_open_reports_nothing(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
    assets_spy: Any,  # noqa: F811
) -> None:
    fake = FakeRemote(_unknown(), _result())
    _install(monkeypatch, fake)
    page = _page(qtbot, settings, tmp_path, isolated, monkeypatch)
    page.show()
    finished: list[object] = []
    page.run_finished.connect(lambda result, _asset: finished.append(result))
    dialog = _open_trust_dialog(qtbot, page)
    trust_button = dialog.trust_button

    page.close()
    trust_button.click()
    qtbot.wait(200)

    assert page.host_keys.dialog is None
    assert finished == [] and fake.trusted == [] and len(fake.calls) == 1


def test_a_changed_key_on_the_retry_run_shows_the_warning(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
    assets_spy: Any,  # noqa: F811
) -> None:
    fake = FakeRemote(_unknown(), _changed())
    _install(monkeypatch, fake)
    page = _page(qtbot, settings, tmp_path, isolated, monkeypatch)
    page.show()
    dialog = _open_trust_dialog(qtbot, page)

    dialog.trust_button.click()

    qtbot.waitUntil(lambda: isinstance(page.host_keys.dialog, HostKeyChangedDialog), timeout=5000)
    changed = page.host_keys.dialog
    assert isinstance(changed, HostKeyChangedDialog)
    with qtbot.waitSignal(page.run_finished, timeout=5000) as blocker:
        _button(changed, "Fechar").click()
    assert blocker.args[0].reason == "host_key_changed"
    assert len(fake.calls) == 2 and len(fake.trusted) == 1


def test_the_root_box_is_cleared_after_it_closes(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
    assets_spy: Any,  # noqa: F811
) -> None:
    _install(monkeypatch, FakeRemote(_result(privilege="root")))
    page = _page(qtbot, settings, tmp_path, isolated, monkeypatch, privilege="root")
    page.show()
    page.start_run()
    box = page.root_box
    assert box is not None

    [b for b in box.buttons() if b.text() == "Cancelar"][0].click()

    assert page.root_box is None
    assert page.confirm_dialog is None
