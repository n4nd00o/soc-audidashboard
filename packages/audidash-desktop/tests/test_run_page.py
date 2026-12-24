import base64
import sys
import textwrap
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml
from audidash_core.catalog import Trust, build_index, sign_index
from audidash_core.client import service
from audidash_core.client.api import AssetInfo, UploadSummary
from audidash_core.client.config import ClientError
from audidash_core.client.service import SessionStatus
from audidash_core.manifest import TargetType, compute_hashes
from audidash_core.runner import RunResult, RunStatus
from audidash_core.scoring import Criticality
from audidash_desktop.assets_model import AssetsModel
from audidash_desktop.catalog_model import CatalogModel
from audidash_desktop.dialogs.review import REVIEW_CHECK_TEXT, RunConfirmDialog
from audidash_desktop.main_window import MainWindow
from audidash_desktop.pages.catalog import CatalogPage
from audidash_desktop.pages.run import PYTHON_NOT_FOUND, RunPage
from audidash_desktop.pages.targets import TargetsPage
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from PySide6.QtCore import QSettings, Qt
from PySide6.QtWidgets import QCheckBox, QLabel, QLineEdit, QSpinBox, QTableWidget
from pytestqt.qtbot import QtBot

BIDI = "‮"
RUN_TIMEOUT_MS = 30_000

_PRELUDE = """\
import json, sys
payload = json.loads(sys.stdin.read())
def emit(findings=(), warnings=()):
    sys.stdout.write(json.dumps({"findings": list(findings), "warnings": list(warnings)}))
"""

EMIT_ONE = """\
emit([{"id": "DEMO-1", "title": "Demo", "severity": "high",
       "category": "misconfiguration", "target": payload["target"]}],
     [json.dumps(payload["parameters"], sort_keys=True)])
"""


@pytest.fixture(autouse=True)
def isolated(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Never read the developer's real config dir; no session unless a test sets one."""
    cfg = tmp_path_factory.mktemp("cfg")
    monkeypatch.setattr("audidash_desktop.catalog_model.default_config_dir", lambda: cfg)
    monkeypatch.setattr(
        service, "session_status", lambda _d: SessionStatus(False, None, None, None)
    )
    return cfg


def make_plugin(
    root: Path,
    plugin_id: str = "demo-plugin",
    body: str = EMIT_ONE,
    **over: Any,
) -> Path:
    plugin_dir = root / plugin_id
    plugin_dir.mkdir(parents=True)
    (plugin_dir / "run.py").write_text(_PRELUDE + textwrap.dedent(body), encoding="utf-8")
    data: dict[str, Any] = {
        "id": plugin_id,
        "name": "Demo",
        "version": "0.1.0",
        "author": "tester",
        "license": "Apache-2.0",
        "description": "Demo plugin",
        "runtime": "python",
        "execution": "local",
        "entrypoint": "run.py",
        "files": compute_hashes(plugin_dir, ["run.py"]),
        "targets": ["local", "linux"],
        "connection": "local",
        "permissions": ["read-only", "network-scan"],
        "parameters": {
            "port": {"type": "integer", "default": 22, "description": "Porta"},
            "deep": {"type": "boolean", "default": True},
            "ports": {"type": "list", "description": "Portas"},
            "label": {"type": "string", "description": "<b>x</b><img src='file:///c:/x.png'>"},
            "retries": {"type": "integer"},
            "force": {"type": "boolean"},
        },
    }
    data.update(over)
    (plugin_dir / "plugin.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")
    return plugin_dir


def sign_all(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    key = Ed25519PrivateKey.generate()
    index = build_index(root)
    (root / "index.json").write_bytes(index)
    (root / "index.sig").write_bytes(base64.b64encode(sign_index(index, key)))
    monkeypatch.setattr(
        "audidash_desktop.catalog_model.packaged_public_key", lambda: key.public_key()
    )


def logged_in(monkeypatch: pytest.MonkeyPatch) -> None:
    until = datetime.now(UTC) + timedelta(hours=1)
    monkeypatch.setattr(
        service,
        "session_status",
        lambda _d: SessionStatus(True, "dev-1", "https://p.example", until),
    )


ASSETS = [
    AssetInfo(
        id="a1",
        name="web-01",
        address="10.0.0.5",
        asset_type=TargetType.linux,
        criticality=Criticality.high,
    ),
    AssetInfo(
        id="a2",
        name="<b>noaddr</b>",
        address=None,
        asset_type=TargetType.local,
        criticality=Criticality.low,
    ),
]


class Spy:
    def __init__(self) -> None:
        self.calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
        self.thread_ids: list[int] = []

    def record(self, args: tuple[Any, ...], kwargs: dict[str, Any]) -> None:
        self.calls.append((args, kwargs))
        self.thread_ids.append(threading.get_ident())


@pytest.fixture
def assets_spy(monkeypatch: pytest.MonkeyPatch) -> Spy:
    spy = Spy()

    def fake(*args: Any, **kwargs: Any) -> list[AssetInfo]:
        spy.record(args, kwargs)
        return list(ASSETS)

    monkeypatch.setattr(service, "list_assets", fake)
    return spy


@pytest.fixture
def upload_spy(monkeypatch: pytest.MonkeyPatch) -> Spy:
    spy = Spy()

    def fake(*args: Any, **kwargs: Any) -> UploadSummary:
        spy.record(args, kwargs)
        return UploadSummary(run_id="r1", new=1, updated=0, auto_resolved=2, asset_score=42.5)

    monkeypatch.setattr(service, "upload", fake)
    return spy


@pytest.fixture
def run_spy(monkeypatch: pytest.MonkeyPatch) -> Spy:
    import audidash_desktop.runner_bridge as bridge
    from audidash_core import runner

    spy = Spy()
    real = runner.run_local

    def wrapped(*args: Any, **kwargs: Any) -> RunResult:
        spy.record(args, kwargs)
        return real(*args, **kwargs)

    monkeypatch.setattr(bridge, "run_local", wrapped)
    return spy


def make_page(
    qtbot: QtBot, settings: QSettings, root: Path, cfg: Path
) -> tuple[RunPage, AssetsModel]:
    settings.setValue("plugins_dir", str(root))
    catalog = CatalogModel(settings)
    catalog.reload()
    assets = AssetsModel(cfg)
    page = RunPage(catalog, assets, directory=cfg, settings=settings)
    qtbot.addWidget(page)
    return page, assets


def load_assets(qtbot: QtBot, assets: AssetsModel) -> None:
    with qtbot.waitSignal(assets.changed, timeout=5000):
        assets.refresh()
    qtbot.waitUntil(lambda: not assets.loading, timeout=5000)


def confirm(qtbot: QtBot, page: RunPage, *, tick: bool = True) -> RunConfirmDialog:
    page.start_run()
    dialog = page.confirm_dialog
    assert dialog is not None, page.error_label.text()
    if dialog.review_check is not None and tick:
        dialog.review_check.setChecked(True)
    return dialog


def run_to_end(qtbot: QtBot, page: RunPage, dialog: RunConfirmDialog) -> RunResult:
    with qtbot.waitSignal(page.run_finished, timeout=RUN_TIMEOUT_MS) as blocker:
        dialog.run_button.click()
    result = blocker.args[0]
    assert isinstance(result, RunResult)
    return result


# ------------------------------------------------------------------ trust gates


def test_official_plugin_shows_permissions_confirmation(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "plugins"
    make_plugin(root, name="<i>Demo</i>")
    sign_all(root, monkeypatch)
    page, _ = make_page(qtbot, settings, root, isolated)
    assert page.trust_label.text() == "Confiança: Oficial"
    page.target_edit.setText("host-01")
    dialog = confirm(qtbot, page)
    assert dialog.review_check is None  # no source review for official plugins
    assert dialog.code_view is None
    assert dialog.run_button.isEnabled()
    summary = dialog.summary_view.toPlainText()
    assert "network-scan" in summary
    assert "read-only" in summary
    assert "<i>Demo</i>" in summary  # literal, plain text
    assert dialog.notice_label.textFormat() == Qt.TextFormat.PlainText
    result = run_to_end(qtbot, page, dialog)
    assert result.status is RunStatus.ok
    assert result.trust == Trust.official.value
    assert "Status: concluído" in page.status_label.text()


def test_cancelling_confirmation_does_not_run(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, isolated: Path, run_spy: Spy
) -> None:
    make_plugin(tmp_path)
    page, _ = make_page(qtbot, settings, tmp_path, isolated)
    page.target_edit.setText("host-01")
    dialog = confirm(qtbot, page)
    dialog.reject()
    qtbot.wait(100)
    assert run_spy.calls == []
    assert page.run_button.isEnabled()


def test_community_requires_review_checkbox(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, isolated: Path, run_spy: Spy
) -> None:
    make_plugin(tmp_path, body=f"# {BIDI} hidden\n" + EMIT_ONE)
    page, _ = make_page(qtbot, settings, tmp_path, isolated)
    assert page.trust_label.text() == "Confiança: Comunidade"
    page.target_edit.setText("host-01")
    dialog = confirm(qtbot, page, tick=False)
    assert dialog.review_check is not None
    assert dialog.review_check.text() == REVIEW_CHECK_TEXT
    assert dialog.code_view is not None
    source = dialog.code_view.toPlainText()
    assert "===== run.py =====" in source
    assert BIDI not in source
    assert "\\u202e" in source
    assert dialog.trojan_banner.isVisibleTo(dialog)
    assert not dialog.run_button.isEnabled()
    dialog.run_button.click()  # disabled: nothing happens
    dialog.accept()  # even forcing accept() must not run without the tick
    qtbot.wait(200)
    assert run_spy.calls == []
    dialog = confirm(qtbot, page, tick=False)
    dialog.review_check.setChecked(True)  # type: ignore[union-attr]
    assert dialog.run_button.isEnabled()
    result = run_to_end(qtbot, page, dialog)
    assert result.status is RunStatus.ok
    ((_, kwargs),) = run_spy.calls
    entry = page.current_entry()
    assert entry is not None
    assert kwargs["expected_manifest"] == entry.manifest
    assert kwargs["expected_manifest_sha256"] == entry.manifest_sha256


def test_tampered_file_after_review_is_blocked(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plugin = make_plugin(tmp_path)
    page, _ = make_page(qtbot, settings, tmp_path, isolated)
    page.target_edit.setText("host-01")
    dialog = confirm(qtbot, page)
    (plugin / "run.py").write_text(_PRELUDE + "emit()\n# swapped\n", encoding="utf-8")
    # Bypass the pre-launch re-check to prove the runner pin is the backstop (TOCTOU window).
    monkeypatch.setattr("audidash_desktop.pages.run_confirm.integrity_ok", lambda *_: True)
    result = run_to_end(qtbot, page, dialog)
    assert result.status is RunStatus.blocked
    assert result.reason is not None
    assert result.reason.startswith("integrity")
    assert "bloqueado" in page.status_label.text()
    assert "integrity" in page.status_label.text()


def test_integrity_failure_refuses_before_review(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, isolated: Path, run_spy: Spy
) -> None:
    plugin = make_plugin(tmp_path)
    (plugin / "run.py").write_text("print('tampered')\n", encoding="utf-8")
    page, _ = make_page(qtbot, settings, tmp_path, isolated)
    page.target_edit.setText("host-01")
    page.start_run()
    assert page.confirm_dialog is None
    assert "não será executado" in page.error_label.text()
    assert run_spy.calls == []


BIG_COMMENT = "# " + "x" * (512 * 1024) + chr(10)


def test_oversize_community_plugin_is_refused_before_review(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, isolated: Path, run_spy: Spy
) -> None:
    make_plugin(tmp_path, body=BIG_COMMENT + EMIT_ONE)
    page, _ = make_page(qtbot, settings, tmp_path, isolated)
    page.target_edit.setText("host-01")
    page.start_run()
    assert page.confirm_dialog is None
    assert "512 KiB" in page.error_label.text()
    assert "não será executado" in page.error_label.text()
    assert run_spy.calls == []


def test_oversize_official_plugin_still_confirms_and_runs(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "plugins"
    make_plugin(root, body=BIG_COMMENT + EMIT_ONE)
    sign_all(root, monkeypatch)
    page, _ = make_page(qtbot, settings, root, isolated)
    page.target_edit.setText("host-01")
    dialog = confirm(qtbot, page)
    assert dialog.review_check is None  # permissions summary only: size does not block
    result = run_to_end(qtbot, page, dialog)
    assert result.status is RunStatus.ok  # the runner verified every file in full


def test_start_run_reads_plugin_sources_with_bounded_reads(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    make_plugin(tmp_path)
    page, _ = make_page(qtbot, settings, tmp_path, isolated)
    page.target_edit.setText("host-01")

    def unbounded(_self: Path) -> bytes:
        raise AssertionError("whole-file read on the GUI thread")

    monkeypatch.setattr(Path, "read_bytes", unbounded)
    page.start_run()
    assert page.confirm_dialog is not None, page.error_label.text()


# ------------------------------------------------------------------ threads


def test_run_local_executes_off_gui_thread(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, isolated: Path, run_spy: Spy
) -> None:
    make_plugin(tmp_path)
    page, _ = make_page(qtbot, settings, tmp_path, isolated)
    page.target_edit.setText("host-01")
    run_to_end(qtbot, page, confirm(qtbot, page))
    assert run_spy.thread_ids
    assert run_spy.thread_ids[0] != threading.get_ident()


def test_list_assets_executes_off_gui_thread(
    qtbot: QtBot, isolated: Path, assets_spy: Spy, monkeypatch: pytest.MonkeyPatch
) -> None:
    logged_in(monkeypatch)
    model = AssetsModel(isolated)
    page = TargetsPage(model)
    qtbot.addWidget(page)
    with qtbot.waitSignal(model.changed, timeout=5000):
        page.refresh_button.click()
    qtbot.waitUntil(lambda: not model.loading, timeout=5000)
    assert assets_spy.thread_ids
    assert assets_spy.thread_ids[0] != threading.get_ident()
    ((_, kwargs),) = assets_spy.calls
    assert kwargs == {"directory": isolated}  # never a transport
    table = page.findChild(QTableWidget)
    assert table is not None
    assert table.rowCount() == 2
    headers = [
        table.model().headerData(i, Qt.Orientation.Horizontal) for i in range(table.columnCount())
    ]
    assert headers == ["Nome", "Endereço", "Tipo", "Criticidade"]
    cells = [[table.item(r, c) for c in range(2)] for r in range(2)]
    texts = {a.text(): b.text() for a, b in cells if a is not None and b is not None}
    assert texts == {"web-01": "10.0.0.5", "<b>noaddr</b>": "-"}


def test_targets_page_not_enrolled_message(qtbot: QtBot, isolated: Path, assets_spy: Spy) -> None:
    model = AssetsModel(isolated)
    page = TargetsPage(model)
    qtbot.addWidget(page)
    page.refresh_button.click()
    assert assets_spy.calls == []
    assert "não cadastrado" in page.message_label.text()
    assert page.message_label.textFormat() == Qt.TextFormat.PlainText


def test_targets_page_error_is_plain_text(
    qtbot: QtBot, isolated: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    logged_in(monkeypatch)

    def boom(**_: Any) -> list[AssetInfo]:
        raise ClientError("<b>servidor indisponível</b>")

    monkeypatch.setattr(service, "list_assets", boom)
    model = AssetsModel(isolated)
    page = TargetsPage(model)
    qtbot.addWidget(page)
    page.refresh_button.click()
    qtbot.waitUntil(lambda: not model.loading, timeout=5000)
    assert "<b>servidor indisponível</b>" in page.message_label.text()
    assert page.message_label.textFormat() == Qt.TextFormat.PlainText


def test_cancel_stops_sleeping_plugin(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, isolated: Path
) -> None:
    make_plugin(tmp_path, body="import time\ntime.sleep(60)\nemit()\n")
    page, _ = make_page(qtbot, settings, tmp_path, isolated)
    page.target_edit.setText("host-01")
    dialog = confirm(qtbot, page)
    dialog.run_button.click()
    qtbot.waitUntil(lambda: page.cancel_button.isEnabled(), timeout=5000)
    assert page.progress.isVisible() or page.progress.isVisibleTo(page)
    assert not page.run_button.isEnabled()
    qtbot.wait(1000)  # let the interpreter start sleeping
    started = time.monotonic()
    with qtbot.waitSignal(page.run_finished, timeout=5000) as blocker:
        page.cancel_button.click()
    assert time.monotonic() - started < 5
    result = blocker.args[0]
    assert result.status is RunStatus.error
    assert result.reason == "cancelled"
    assert "cancelad" in page.status_label.text()
    assert page.run_button.isEnabled()
    assert not page.cancel_button.isEnabled()


# ------------------------------------------------------------------ targets + upload


def test_upload_disabled_without_session(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, isolated: Path
) -> None:
    make_plugin(tmp_path)
    page, _ = make_page(qtbot, settings, tmp_path, isolated)
    assert not page.upload_check.isEnabled()
    assert page.target_edit.isEnabled()  # free target in local-only mode


def test_upload_needs_asset_not_free_text(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    assets_spy: Spy,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    logged_in(monkeypatch)
    make_plugin(tmp_path)
    page, assets = make_page(qtbot, settings, tmp_path, isolated)
    load_assets(qtbot, assets)
    assert page.asset_combo.count() == 3  # free target + 2 assets
    assert not page.upload_check.isEnabled()  # free text selected
    page.asset_combo.setCurrentIndex(1)
    assert page.upload_check.isEnabled()
    assert not page.target_edit.isEnabled()
    page.asset_combo.setCurrentIndex(0)
    assert not page.upload_check.isEnabled()
    assert not page.upload_check.isChecked()


def test_run_on_asset_uploads_in_worker(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    assets_spy: Spy,
    upload_spy: Spy,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    logged_in(monkeypatch)
    make_plugin(tmp_path)
    page, assets = make_page(qtbot, settings, tmp_path, isolated)
    load_assets(qtbot, assets)
    page.asset_combo.setCurrentIndex(1)  # web-01 / 10.0.0.5 / linux
    assert page.target_type_combo.currentData() == TargetType.linux
    page.upload_check.setChecked(True)
    dialog = confirm(qtbot, page)
    with qtbot.waitSignal(page.run_finished, timeout=RUN_TIMEOUT_MS) as blocker:
        dialog.run_button.click()
    result, asset_name = blocker.args
    assert asset_name == "web-01"
    assert result.target == "10.0.0.5"
    qtbot.waitUntil(lambda: bool(upload_spy.calls), timeout=5000)
    qtbot.waitUntil(lambda: "Enviado" in page.upload_label.text(), timeout=5000)
    ((args, kwargs),) = upload_spy.calls
    assert args[1] == "web-01"
    assert kwargs == {"directory": isolated}
    assert upload_spy.thread_ids[0] != threading.get_ident()
    assert "1 novo(s)" in page.upload_label.text()
    assert "42.5" in page.upload_label.text()


def test_an_address_the_server_changed_is_shown_before_the_run(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    assets_spy: Spy,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    logged_in(monkeypatch)
    make_plugin(tmp_path)
    page, assets = make_page(qtbot, settings, tmp_path, isolated)
    load_assets(qtbot, assets)
    page.asset_combo.setCurrentIndex(1)
    first = confirm(qtbot, page)
    assert "10.0.0.5" in first.target_label.text() and first.address_banner.isHidden()
    run_to_end(qtbot, page, first)

    moved = [a.model_copy(update={"address": "10.9.9.9"}) for a in ASSETS]
    monkeypatch.setattr(service, "list_assets", lambda *_, **__: moved)
    load_assets(qtbot, assets)
    page.asset_combo.setCurrentIndex(1)
    second = confirm(qtbot, page)
    assert not second.address_banner.isHidden()
    assert "10.0.0.5" in second.address_banner.text() and "10.9.9.9" in second.address_banner.text()
    second.reject()
    third = confirm(qtbot, page)  # saying no does not accept the new address
    assert not third.address_banner.isHidden()
    third.reject()


def test_asset_without_address_uses_name_as_target(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    assets_spy: Spy,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    logged_in(monkeypatch)
    make_plugin(tmp_path)
    page, assets = make_page(qtbot, settings, tmp_path, isolated)
    load_assets(qtbot, assets)
    page.asset_combo.setCurrentIndex(2)
    result = run_to_end(qtbot, page, confirm(qtbot, page))
    assert result.target == "<b>noaddr</b>"


def test_upload_failure_shown_as_plain_text(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    assets_spy: Spy,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    logged_in(monkeypatch)

    def boom(*_: Any, **__: Any) -> UploadSummary:
        raise ClientError("<i>rejeitado</i>")

    monkeypatch.setattr(service, "upload", boom)
    make_plugin(tmp_path)
    page, assets = make_page(qtbot, settings, tmp_path, isolated)
    load_assets(qtbot, assets)
    page.asset_combo.setCurrentIndex(1)
    page.upload_check.setChecked(True)
    run_to_end(qtbot, page, confirm(qtbot, page))
    qtbot.waitUntil(lambda: "<i>rejeitado</i>" in page.upload_label.text(), timeout=5000)
    assert page.upload_label.textFormat() == Qt.TextFormat.PlainText


def test_failed_run_is_not_uploaded(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    assets_spy: Spy,
    upload_spy: Spy,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    logged_in(monkeypatch)
    make_plugin(tmp_path, body="sys.exit(3)\n")
    page, assets = make_page(qtbot, settings, tmp_path, isolated)
    load_assets(qtbot, assets)
    page.asset_combo.setCurrentIndex(1)
    page.upload_check.setChecked(True)
    result = run_to_end(qtbot, page, confirm(qtbot, page))
    assert result.status is RunStatus.error
    qtbot.wait(200)
    assert upload_spy.calls == []
    assert "Não enviado" in page.upload_label.text()


# ------------------------------------------------------------------ form + validation


def test_param_form_widgets_and_typed_values(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, isolated: Path
) -> None:
    make_plugin(tmp_path)
    page, _ = make_page(qtbot, settings, tmp_path, isolated)
    form = page.param_form
    port, deep, ports, label = (form.widgets[k] for k in ("port", "deep", "ports", "label"))
    assert isinstance(port, QSpinBox)
    assert isinstance(deep, QCheckBox)
    assert isinstance(ports, QLineEdit)
    assert isinstance(label, QLineEdit)
    assert port.value() == 22
    assert port.maximum() >= 65535
    port.setValue(8080)
    ports.setText("22, 80")
    label.setText("a=b")
    assert form.values() == {"port": 8080, "deep": True, "ports": [22, 80], "label": "a=b"}
    label.setText("")
    ports.setText("")
    assert form.values() == {"port": 8080, "deep": True}


def test_params_reach_plugin(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, isolated: Path
) -> None:
    make_plugin(tmp_path)
    page, _ = make_page(qtbot, settings, tmp_path, isolated)
    page.target_edit.setText("host-01")
    page.param_form.widgets["ports"].setText("1,2")  # type: ignore[attr-defined]
    result = run_to_end(qtbot, page, confirm(qtbot, page))
    assert result.warnings[0] == '{"deep": true, "port": 22, "ports": [1, 2]}'


def test_param_errors_shown_as_plain_text(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, isolated: Path, run_spy: Spy
) -> None:
    make_plugin(tmp_path)
    page, _ = make_page(qtbot, settings, tmp_path, isolated)
    page.target_edit.setText("host-01")
    page.param_form.widgets["label"].setText("<b>x</b>\x00")  # type: ignore[attr-defined]
    page.start_run()
    assert page.confirm_dialog is None
    text = page.error_label.text()
    assert "label" in text
    assert page.error_label.textFormat() == Qt.TextFormat.PlainText
    assert run_spy.calls == []


@pytest.mark.parametrize("target", ["", "   ", "a\x00b", "x" * 256, "evil‮"])
def test_invalid_free_target_rejected(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, isolated: Path, target: str, run_spy: Spy
) -> None:
    make_plugin(tmp_path)
    page, _ = make_page(qtbot, settings, tmp_path, isolated)
    page.target_edit.setText(target)
    page.start_run()
    assert page.confirm_dialog is None
    assert page.error_label.text()
    assert run_spy.calls == []


def test_run_result_labels_are_plain_text(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, isolated: Path
) -> None:
    make_plugin(tmp_path)
    page, _ = make_page(qtbot, settings, tmp_path, isolated)
    for label in page.findChildren(QLabel):
        assert label.textFormat() == Qt.TextFormat.PlainText, label.objectName()


def test_no_plugins_disables_run(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, isolated: Path
) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    page, _ = make_page(qtbot, settings, empty, isolated)
    assert page.plugin_combo.count() == 0
    assert not page.run_button.isEnabled()


# ------------------------------------------------------------------ wiring


def test_main_window_shares_catalog_between_pages(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, isolated: Path
) -> None:
    make_plugin(tmp_path, "aaa-plugin")
    make_plugin(tmp_path, "bbb-plugin")
    settings.setValue("plugins_dir", str(tmp_path))
    win = MainWindow(settings=settings, config_dir=isolated)
    qtbot.addWidget(win)
    run_page = win.pages["run"]
    catalog_page = win.pages["catalog"]
    assert isinstance(run_page, RunPage)
    assert isinstance(catalog_page, CatalogPage)
    assert isinstance(win.pages["targets"], TargetsPage)
    assert run_page.plugin_combo.count() == catalog_page.table.rowCount() == 2
    make_plugin(tmp_path, "ccc-plugin")
    catalog_page.reload()
    assert run_page.plugin_combo.count() == 3


def test_worker_receives_result_signal_type(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, isolated: Path
) -> None:
    make_plugin(tmp_path)
    page, _ = make_page(qtbot, settings, tmp_path, isolated)
    page.target_edit.setText("host-01")
    received: list[tuple[object, object]] = []
    page.run_finished.connect(lambda r, a: received.append((r, a)))
    run_to_end(qtbot, page, confirm(qtbot, page))
    assert len(received) == 1
    assert received[0][1] is None  # free target: no asset name


def test_two_consecutive_runs(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, isolated: Path
) -> None:
    make_plugin(tmp_path)
    page, _ = make_page(qtbot, settings, tmp_path, isolated)
    page.target_edit.setText("host-01")
    first = run_to_end(qtbot, page, confirm(qtbot, page))
    qtbot.wait(50)
    assert page.confirm_dialog is None
    second = run_to_end(qtbot, page, confirm(qtbot, page))
    assert first.status is second.status is RunStatus.ok


# ------------------------------------------------------------------ fix round 1


def test_param_tooltip_is_escaped(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, isolated: Path
) -> None:
    make_plugin(tmp_path)
    page, _ = make_page(qtbot, settings, tmp_path, isolated)
    tip = page.param_form.widgets["label"].toolTip()
    assert "&lt;b&gt;x&lt;/b&gt;" in tip
    assert "<b>" not in tip
    assert "<img" not in tip


def test_params_without_default_omitted_until_set(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, isolated: Path
) -> None:
    make_plugin(tmp_path)
    page, _ = make_page(qtbot, settings, tmp_path, isolated)
    form = page.param_form
    assert set(form.set_checks) == {"retries", "force"}  # only no-default int/bool
    retries, force = form.widgets["retries"], form.widgets["force"]
    assert isinstance(retries, QSpinBox)
    assert isinstance(force, QCheckBox)
    assert not retries.isEnabled()
    assert not force.isEnabled()
    retries.setValue(5)
    force.setChecked(True)
    assert "retries" not in form.values()
    assert "force" not in form.values()
    form.set_checks["retries"].setChecked(True)
    assert retries.isEnabled()
    form.set_checks["force"].setChecked(True)
    values = form.values()
    assert values["retries"] == 5
    assert values["force"] is True
    form.set_checks["force"].setChecked(False)
    assert "force" not in form.values()


def test_unset_params_do_not_reach_plugin(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, isolated: Path
) -> None:
    make_plugin(tmp_path)
    page, _ = make_page(qtbot, settings, tmp_path, isolated)
    page.target_edit.setText("host-01")
    result = run_to_end(qtbot, page, confirm(qtbot, page))
    assert result.warnings[0] == '{"deep": true, "port": 22}'


def _click_and_settle(qtbot: QtBot, dialog: RunConfirmDialog) -> None:
    dialog.run_button.click()
    qtbot.wait(200)


def test_tamper_after_review_refused_at_launch(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, isolated: Path, run_spy: Spy
) -> None:
    plugin = make_plugin(tmp_path)
    page, _ = make_page(qtbot, settings, tmp_path, isolated)
    page.target_edit.setText("host-01")
    dialog = confirm(qtbot, page)
    (plugin / "run.py").write_text(_PRELUDE + "emit()\n# swapped\n", encoding="utf-8")
    _click_and_settle(qtbot, dialog)
    assert run_spy.calls == []
    assert page.worker is None
    assert "revisão" in page.error_label.text()


def test_manifest_change_after_review_refused_at_launch(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, isolated: Path, run_spy: Spy
) -> None:
    plugin = make_plugin(tmp_path)
    page, _ = make_page(qtbot, settings, tmp_path, isolated)
    page.target_edit.setText("host-01")
    dialog = confirm(qtbot, page)
    manifest = plugin / "plugin.yaml"
    manifest.write_text(
        manifest.read_text(encoding="utf-8").replace("Demo plugin", "Other"), encoding="utf-8"
    )
    page.catalog.reload()
    _click_and_settle(qtbot, dialog)
    assert run_spy.calls == []
    assert "revisão" in page.error_label.text()


def test_plugin_removed_after_review_refused(
    qtbot: QtBot, settings: QSettings, tmp_path: Path, isolated: Path, run_spy: Spy
) -> None:
    import shutil

    plugin = make_plugin(tmp_path)
    page, _ = make_page(qtbot, settings, tmp_path, isolated)
    page.target_edit.setText("host-01")
    dialog = confirm(qtbot, page)
    shutil.rmtree(plugin)
    page.catalog.reload()
    _click_and_settle(qtbot, dialog)
    assert run_spy.calls == []
    assert "revisão" in page.error_label.text()


def test_trust_change_after_review_refused(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    run_spy: Spy,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    make_plugin(tmp_path)
    page, _ = make_page(qtbot, settings, tmp_path, isolated)
    page.target_edit.setText("host-01")
    dialog = confirm(qtbot, page)  # reviewed as community
    sign_all(tmp_path, monkeypatch)
    page.catalog.reload()  # now official: not what was confirmed
    _click_and_settle(qtbot, dialog)
    assert run_spy.calls == []
    assert "revisão" in page.error_label.text()


class _StuckWorker:
    def __init__(self) -> None:
        self.cancelled = False

    def cancel(self) -> None:
        self.cancelled = True

    def wait(self, _ms: int) -> bool:
        return False


def test_shutdown_keeps_reference_to_stuck_worker(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    import audidash_desktop.pages.run_worker as run_mod

    make_plugin(tmp_path)
    page, _ = make_page(qtbot, settings, tmp_path, isolated)
    from typing import cast

    from audidash_desktop.runner_bridge import RunWorker

    stuck = _StuckWorker()
    as_worker = cast(RunWorker, stuck)
    page.worker = as_worker
    with caplog.at_level("WARNING"):
        page.shutdown()
    assert stuck.cancelled
    assert page.worker is as_worker
    assert as_worker in run_mod.STUCK_WORKERS
    assert page.stuck_workers() == [as_worker]  # handed to shutdown_workers on close
    assert "did not finish" in caplog.text
    run_mod.STUCK_WORKERS.discard(as_worker)
    page.worker = None


# ------------------------------------------------------------------ frozen interpreter policy


def test_run_is_disabled_with_message_when_no_python_for_python_plugins(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "plugins"
    make_plugin(root)
    sign_all(root, monkeypatch)
    seen: list[Any] = []

    def none_found(configured: Path | None) -> None:
        seen.append(configured)

    monkeypatch.setattr("audidash_desktop.pages.run.python_for_plugins", none_found)
    settings.setValue("python_path", "/opt/py/python3")
    page, _ = make_page(qtbot, settings, root, isolated)
    assert page.run_button.isEnabled()  # optimistic until the check answers
    page.refresh_python()
    qtbot.waitUntil(lambda: not page.python_available, timeout=5000)
    assert not page.run_button.isEnabled()
    assert page.python_label.text() == PYTHON_NOT_FOUND
    assert "Python 3.12+" in PYTHON_NOT_FOUND
    assert seen == [Path("/opt/py/python3")]  # the configured path from QSettings is used


def test_run_is_enabled_again_once_python_is_found(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "plugins"
    make_plugin(root)
    sign_all(root, monkeypatch)
    page, _ = make_page(qtbot, settings, root, isolated)
    page.python_available = False
    page._update_buttons()
    assert not page.run_button.isEnabled()
    page.refresh_python()  # not frozen: the running interpreter is always usable
    qtbot.waitUntil(lambda: page.python_available, timeout=5000)
    assert page.run_button.isEnabled()
    assert page.python_label.text() == ""


def test_missing_python_does_not_block_non_python_plugins(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "plugins"
    make_plugin(root, runtime="bash", entrypoint="run.py")
    sign_all(root, monkeypatch)
    page, _ = make_page(qtbot, settings, root, isolated)
    page.python_available = False
    page._update_buttons()
    assert page.run_button.isEnabled()
    assert page.python_label.text() == ""


def test_worker_runs_with_the_policy_interpreter_not_a_frozen_executable(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
    run_spy: Spy,
) -> None:
    root = tmp_path / "plugins"
    make_plugin(root)
    sign_all(root, monkeypatch)
    page, _ = make_page(qtbot, settings, root, isolated)
    page.target_edit.setText("host-01")
    dialog = confirm(qtbot, page)
    run_to_end(qtbot, page, dialog)
    assert run_spy.calls[0][1]["python"] == Path(sys.executable)


def test_stale_python_probe_result_is_ignored(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "plugins"
    make_plugin(root)
    sign_all(root, monkeypatch)
    page, _ = make_page(qtbot, settings, root, isolated)
    page.refresh_python()  # probe 1 in flight
    page.refresh_python()  # probe 2 supersedes it
    page._on_python_checked(None, 1)  # late answer of probe 1
    assert page.python_available
    page._on_python_checked(None, 2)
    assert not page.python_available


def test_worker_does_not_probe_python_for_non_python_plugins(
    qtbot: QtBot,
    settings: QSettings,
    tmp_path: Path,
    isolated: Path,
    monkeypatch: pytest.MonkeyPatch,
    run_spy: Spy,
) -> None:
    probes: list[Any] = []
    monkeypatch.setattr(
        "audidash_desktop.runner_bridge.python_for_plugins", lambda c: probes.append(c)
    )
    root = tmp_path / "plugins"
    make_plugin(root, runtime="bash", entrypoint="run.py")
    sign_all(root, monkeypatch)
    page, _ = make_page(qtbot, settings, root, isolated)
    page.target_edit.setText("host-01")
    dialog = confirm(qtbot, page)
    with qtbot.waitSignal(page.run_finished, timeout=RUN_TIMEOUT_MS):
        dialog.run_button.click()
    assert probes == []
    assert run_spy.calls[0][1]["python"] is None
