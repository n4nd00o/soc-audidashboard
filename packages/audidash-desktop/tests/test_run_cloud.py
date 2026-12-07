import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from audidash_core.client import cloud, service
from audidash_core.client.api import AssetInfo
from audidash_core.client.service import SessionStatus
from audidash_core.cloud.targets import CloudSettings, save_settings
from audidash_core.manifest import TargetType
from audidash_core.messages import REASON_LABELS
from audidash_core.runner import RunResult, RunStatus
from audidash_core.scoring import Criticality
from audidash_desktop.dialogs.cloud_consent import CloudConsentDialog
from audidash_desktop.pages.run import CLOUD_NEEDS_ASSET, RunPage
from PySide6.QtCore import QSettings, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QCheckBox
from pytestqt.qtbot import QtBot
from test_run_page import confirm, load_assets, logged_in, make_page, make_plugin, sign_all

AWS_ID = "0b9f3c1e-1111-4222-8333-444455556666"
LINUX_ID = "0b9f3c1e-4444-4222-8333-444455556666"
ACCOUNT = "123456789012"
RUN_TIMEOUT_MS = 15_000
APPROVED = frozenset({"aws_session"})

ASSETS = [
    AssetInfo(
        id=AWS_ID,
        name="prod-aws",
        address=ACCOUNT,
        asset_type=TargetType.aws,
        criticality=Criticality.high,
    ),
    AssetInfo(
        id=LINUX_ID,
        name="web-01",
        address="10.0.0.5",
        asset_type=TargetType.linux,
        criticality=Criticality.low,
    ),
]


@pytest.fixture(autouse=True)
def isolated(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> Path:
    cfg = tmp_path_factory.mktemp("cfg")
    monkeypatch.setattr("audidash_desktop.catalog_model.default_config_dir", lambda: cfg)
    monkeypatch.setattr(
        service, "session_status", lambda _d: SessionStatus(False, None, None, None)
    )
    monkeypatch.setattr(service, "list_assets", lambda *_a, **_k: list(ASSETS))
    return cfg


def _result(status: RunStatus = RunStatus.ok, reason: str | None = None) -> RunResult:
    now = datetime.now(UTC)
    return RunResult(
        plugin_id="cloud-demo",
        plugin_version="0.1.0",
        target=ACCOUNT,
        status=status,
        reason=reason,
        findings=[],
        warnings=[],
        started_at=now,
        finished_at=now,
        stderr_tail="",
    )


class FakeCloud:
    """Scripted ``run_cloud_for_asset``; it runs in the worker thread."""

    def __init__(self, *results: RunResult, block: bool = False) -> None:
        self.results = list(results) or [_result()]
        self.calls: list[dict[str, Any]] = []
        self.threads: list[int] = []
        self.block = block
        self.started = threading.Event()
        self.cancel_seen = False

    def run(self, *args: Any, **kwargs: Any) -> RunResult:
        self.calls.append({"args": args, **kwargs})
        self.threads.append(threading.get_ident())
        self.started.set()
        if self.block:
            event = kwargs["cancel_event"]
            self.cancel_seen = event.wait(10)
            return _result(RunStatus.error, "cancelled")
        return self.results.pop(0)


def _install(monkeypatch: pytest.MonkeyPatch, fake: FakeCloud) -> None:
    monkeypatch.setattr(cloud, "run_cloud_for_asset", fake.run)


def _page(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    official: bool = False,
    asset_row: int = 1,
    configured: bool = True,
    **over: Any,
) -> RunPage:
    logged_in(monkeypatch)
    if configured:
        save_settings(isolated, AWS_ID, CloudSettings(provider="aws", pinned_id=ACCOUNT))
    fields: dict[str, Any] = {
        "runtime": "python",
        "execution": "local",
        "connection": "cloud_api",
        "targets": ["aws"],
        "credentials": ["aws_session"],
        "permissions": ["read-only"],
        "parameters": {},
    }
    fields.update(over)
    make_plugin(tmp_path, plugin_id="cloud-demo", **fields)
    if official:
        sign_all(tmp_path, monkeypatch)
    page, assets = make_page(qtbot, settings, tmp_path, isolated)
    load_assets(qtbot, assets)
    page.asset_combo.setCurrentIndex(asset_row)  # row 0 is the free target
    return page


def _consent(page: RunPage) -> CloudConsentDialog:
    dialog = page.cloud.dialog
    assert dialog is not None, page.error_label.text()
    return dialog


# ------------------------------------------------------------------ preconditions


def test_a_cloud_plugin_needs_a_server_asset(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    page = _page(qtbot, settings, tmp_path, isolated, monkeypatch, asset_row=0)

    page.start_run()

    assert page.confirm_dialog is None
    assert page.error_label.text() == CLOUD_NEEDS_ASSET


def test_a_cloud_plugin_refuses_an_asset_of_another_type(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    page = _page(qtbot, settings, tmp_path, isolated, monkeypatch, asset_row=2)  # linux

    page.start_run()

    assert page.confirm_dialog is None
    assert "aws" in page.error_label.text()


# ------------------------------------------------------------------ official / verified


def test_an_official_plugin_runs_in_the_worker_without_a_consent_dialog(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeCloud()
    _install(monkeypatch, fake)
    page = _page(qtbot, settings, tmp_path, isolated, monkeypatch, official=True)
    dialog = confirm(qtbot, page)

    with qtbot.waitSignal(page.run_finished, timeout=RUN_TIMEOUT_MS) as blocker:
        dialog.run_button.click()

    assert page.cloud.dialog is None
    assert len(fake.calls) == 1
    call = fake.calls[0]
    assert call["approved_credentials"] == APPROVED
    assert call["directory"] == isolated
    assert call["args"][2].id == AWS_ID  # the server asset
    assert call["args"][1].target_type is TargetType.aws
    assert fake.threads[0] != threading.get_ident()  # never on the GUI thread
    assert blocker.args[0].status is RunStatus.ok


def test_a_cloud_run_uses_the_configured_interpreter(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeCloud()
    _install(monkeypatch, fake)
    chosen = tmp_path / "python-for-plugins"
    monkeypatch.setattr("audidash_desktop.runner_bridge.python_for_plugins", lambda _c: chosen)
    page = _page(qtbot, settings, tmp_path, isolated, monkeypatch, official=True)
    dialog = confirm(qtbot, page)

    with qtbot.waitSignal(page.run_finished, timeout=RUN_TIMEOUT_MS):
        dialog.run_button.click()

    assert fake.calls[0].get("python") == chosen


# ------------------------------------------------------------------ community consent


def _community_dialog(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
    fake: FakeCloud,
) -> tuple[RunPage, CloudConsentDialog]:
    _install(monkeypatch, fake)
    page = _page(qtbot, settings, tmp_path, isolated, monkeypatch)
    confirm(qtbot, page).run_button.click()
    return page, _consent(page)


def test_a_community_plugin_asks_for_each_declared_credential_unchecked(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeCloud()
    page, dialog = _community_dialog(qtbot, settings, tmp_path, isolated, monkeypatch, fake)

    assert list(dialog.checks) == ["aws_session"]
    assert all(not box.isChecked() for box in dialog.checks.values())
    assert "cloud-demo" in dialog.intro_label.text() and "AWS" in dialog.intro_label.text()
    assert dialog.cancel_button.isDefault() and not dialog.allow_button.isDefault()
    assert fake.calls == []  # nothing runs before the answer
    dialog.reject()


def test_cancelling_the_consent_runs_nothing(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeCloud()
    page, dialog = _community_dialog(qtbot, settings, tmp_path, isolated, monkeypatch, fake)

    dialog.cancel_button.click()

    assert fake.calls == [] and page.worker is None and page.cloud.dialog is None
    assert page.run_button.isEnabled()


def test_allowing_a_checked_credential_runs_with_exactly_that_approval(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeCloud()
    page, dialog = _community_dialog(qtbot, settings, tmp_path, isolated, monkeypatch, fake)
    dialog.checks["aws_session"].setChecked(True)

    with qtbot.waitSignal(page.run_finished, timeout=RUN_TIMEOUT_MS):
        dialog.allow_button.click()

    assert fake.calls[0]["approved_credentials"] == APPROVED


def test_allow_stays_disabled_until_a_token_is_ticked(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    page, dialog = _community_dialog(qtbot, settings, tmp_path, isolated, monkeypatch, FakeCloud())
    assert not dialog.allow_button.isEnabled()

    dialog.checks["aws_session"].setChecked(True)
    assert dialog.allow_button.isEnabled()
    dialog.checks["aws_session"].setChecked(False)
    assert not dialog.allow_button.isEnabled()
    dialog.reject()


@pytest.mark.parametrize("how", ["escape", "window_close", "enter"])
def test_escape_the_window_x_and_enter_never_accept_the_consent(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
    how: str,
) -> None:
    fake = FakeCloud()
    page, dialog = _community_dialog(qtbot, settings, tmp_path, isolated, monkeypatch, fake)
    dialog.checks["aws_session"].setChecked(True)  # even with a box ticked

    if how == "escape":
        QTest.keyClick(dialog, Qt.Key.Key_Escape)
    elif how == "enter":
        QTest.keyClick(dialog, Qt.Key.Key_Return)
    else:
        dialog.close()

    qtbot.waitUntil(lambda: page.cloud.dialog is None, timeout=2000)
    assert fake.calls == [] and page.worker is None


def test_a_community_plugin_without_declared_tokens_asks_nothing(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeCloud()
    _install(monkeypatch, fake)
    page = _page(qtbot, settings, tmp_path, isolated, monkeypatch, credentials=[])
    dialog = confirm(qtbot, page)

    with qtbot.waitSignal(page.run_finished, timeout=RUN_TIMEOUT_MS):
        dialog.run_button.click()

    assert page.cloud.dialog is None
    assert fake.calls[0]["approved_credentials"] == frozenset()


@pytest.mark.parametrize(
    ("setup", "reason"),
    [("none", "cloud_not_configured"), ("moved", "cloud_address_changed")],
)
def test_a_run_that_cannot_start_asks_for_no_consent(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
    setup: str,
    reason: str,
) -> None:
    if setup == "moved":
        save_settings(isolated, AWS_ID, CloudSettings(provider="aws", pinned_id="210987654321"))
    page = _page(qtbot, settings, tmp_path, isolated, monkeypatch, configured=False)
    dialog = confirm(qtbot, page)

    with qtbot.waitSignal(page.run_finished, timeout=RUN_TIMEOUT_MS) as blocker:
        dialog.run_button.click()

    assert page.cloud.dialog is None  # the real façade reported it, nothing was asked
    assert blocker.args[0].reason == reason
    assert REASON_LABELS[reason] in page.status_label.text()


def test_closing_the_page_during_a_cloud_run_drops_the_late_signals(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeCloud(block=True)
    _install(monkeypatch, fake)
    page = _page(qtbot, settings, tmp_path, isolated, monkeypatch, official=True)
    finished: list[object] = []
    page.run_finished.connect(lambda *args: finished.append(args))
    confirm(qtbot, page).run_button.click()
    qtbot.waitUntil(fake.started.is_set, timeout=5000)

    page.shutdown()  # cancels and waits for the worker
    qtbot.wait(300)  # let any queued signal arrive

    assert fake.cancel_seen
    assert finished == []


def test_closing_the_page_closes_a_pending_consent(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeCloud()
    page, dialog = _community_dialog(qtbot, settings, tmp_path, isolated, monkeypatch, fake)

    page.shutdown()

    qtbot.waitUntil(lambda: page.cloud.dialog is None, timeout=2000)
    assert fake.calls == []


def test_the_consent_texts_are_plain(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from PySide6.QtWidgets import QLabel

    page, dialog = _community_dialog(qtbot, settings, tmp_path, isolated, monkeypatch, FakeCloud())

    labels = dialog.findChildren(QLabel)

    assert labels and all(label.textFormat() == Qt.TextFormat.PlainText for label in labels)
    assert all(isinstance(box, QCheckBox) for box in dialog.checks.values())
    dialog.reject()


def test_the_consent_states_the_real_reach_of_a_token(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from PySide6.QtWidgets import QLabel

    page, dialog = _community_dialog(qtbot, settings, tmp_path, isolated, monkeypatch, FakeCloud())

    text = " ".join(label.text() for label in dialog.findChildren(QLabel))

    assert "tudo que a identidade configurada alcança" in text and "sem isolamento" in text
    assert "apenas para a conta fixada" not in text
    dialog.reject()


# ------------------------------------------------------------------ results and cancel


@pytest.mark.parametrize(
    "reason",
    [
        "cloud_not_configured",
        "cloud_address_changed",
        "cloud_identity_mismatch",
        "cloud_auth_failed",
        "cloud_token_failed",
        "cloud_permission_denied",
        "cloud_provider_mismatch",
        "cloud_credentials_not_approved",
        "cloud_credentials_missing",
    ],
)
def test_blocked_reasons_use_the_shared_portuguese_labels(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
    reason: str,
) -> None:
    _install(monkeypatch, FakeCloud(_result(RunStatus.blocked, reason)))
    page = _page(qtbot, settings, tmp_path, isolated, monkeypatch, official=True)
    dialog = confirm(qtbot, page)

    with qtbot.waitSignal(page.run_finished, timeout=RUN_TIMEOUT_MS):
        dialog.run_button.click()

    assert REASON_LABELS[reason] in page.status_label.text()
    assert "bloqueado" in page.status_label.text()


def test_a_cloud_run_can_be_cancelled(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeCloud(block=True)
    _install(monkeypatch, fake)
    page = _page(qtbot, settings, tmp_path, isolated, monkeypatch, official=True)
    dialog = confirm(qtbot, page)
    dialog.run_button.click()
    qtbot.waitUntil(fake.started.is_set, timeout=5000)
    assert page.running and page.cancel_button.isEnabled()

    with qtbot.waitSignal(page.run_finished, timeout=RUN_TIMEOUT_MS):
        page.cancel_button.click()

    assert fake.cancel_seen
    assert not page.running
