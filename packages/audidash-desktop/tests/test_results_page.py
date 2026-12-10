import json
import sys
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml
from audidash_core.client import service
from audidash_core.client.api import AssetInfo, UploadSummary
from audidash_core.client.service import SessionStatus
from audidash_core.findings import Category, Finding, FindingStatus, Severity
from audidash_core.manifest import TargetType, compute_hashes
from audidash_core.runner import RunInput, RunResult, RunStatus, run_local
from audidash_core.scoring import Criticality, ScoredFinding, asset_score, band
from audidash_desktop import history
from audidash_desktop.assets_model import AssetsModel
from audidash_desktop.history import MAX_RUNS, HistoryStore
from audidash_desktop.main_window import MainWindow
from audidash_desktop.pages import results as results_mod
from audidash_desktop.pages.results import ResultsPage, sorted_findings
from audidash_desktop.theme import ThemeTokens
from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QFileDialog, QMessageBox, QTableWidget, QTableWidgetItem
from pytestqt.qtbot import QtBot

NOW = datetime(2026, 1, 1, tzinfo=UTC)
SECRET = "hunter2-very-secret-value"  # noqa: S105 - test value


@pytest.fixture(autouse=True)
def isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Never touch the developer's real config dir; no session unless a test sets one."""
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    monkeypatch.setattr(results_mod, "default_config_dir", lambda: cfg)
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


def finding(fid: str, severity: Severity, **over: Any) -> Finding:
    data: dict[str, Any] = {
        "id": fid,
        "title": f"Title {fid}",
        "severity": severity,
        "category": Category.misconfiguration,
        "target": "host-01",
    }
    data.update(over)
    return Finding(**data)


def make_result(findings: list[Finding] | None = None, **over: Any) -> RunResult:
    data: dict[str, Any] = {
        "plugin_id": "demo-plugin",
        "plugin_version": "0.1.0",
        "target": "host-01",
        "status": RunStatus.ok,
        "reason": None,
        "findings": findings if findings is not None else [],
        "warnings": [],
        "started_at": NOW,
        "finished_at": NOW,
        "stderr_tail": "",
    }
    data.update(over)
    return RunResult(**data)


def item(table: QTableWidget, row: int, col: int) -> QTableWidgetItem:
    found = table.item(row, col)
    assert found is not None
    return found


def cell(table: QTableWidget, row: int, col: int) -> str:
    return item(table, row, col).text()


def color(table: QTableWidget, row: int) -> str:
    return item(table, row, 0).foreground().color().name()


def asset(name: str = "web-01", criticality: Criticality = Criticality.high) -> AssetInfo:
    return AssetInfo(
        id="a1",
        name=name,
        address="host-01",  # the run target: Reenviar requires them to match
        asset_type=TargetType.linux,
        criticality=criticality,
    )


def make_page(qtbot: QtBot, cfg: Path, assets: list[AssetInfo] | None = None) -> ResultsPage:
    model = AssetsModel(cfg)
    model.assets = list(assets or [])
    page = ResultsPage(model, directory=cfg)
    qtbot.addWidget(page)
    return page


def expected_score(result: RunResult, criticality: Criticality) -> str:
    scored = [ScoredFinding(f.severity, f.category, FindingStatus.open) for f in result.findings]
    score = asset_score(scored, criticality)
    return f"{score:.1f}"


# ------------------------------------------------------------------ scoring / rendering


def test_score_matches_scoring_module_for_known_asset(qtbot: QtBot, isolated: Path) -> None:
    result = make_result(
        [finding("F-1", Severity.high), finding("F-2", Severity.critical, category="suspicious")]
    )
    HistoryStore(isolated).save(result, "web-01")
    page = make_page(qtbot, isolated, [asset(criticality=Criticality.high)])
    text = page.score_label.text()
    score = float(expected_score(result, Criticality.high))
    assert f"{score:.1f}" in text
    assert {"low": "Baixo", "moderate": "Moderado", "high": "Alto", "critical": "Crítico"}[
        band(score).value
    ] in text
    assert "criticidade: alta" in text
    assert "presumida" not in text


def test_unknown_asset_presumes_medium_criticality(qtbot: QtBot, isolated: Path) -> None:
    result = make_result([finding("F-1", Severity.high)])
    HistoryStore(isolated).save(result, None)
    page = make_page(qtbot, isolated)
    text = page.score_label.text()
    assert expected_score(result, Criticality.medium) in text
    assert "criticidade presumida: média" in text


def test_findings_sorted_by_severity_with_colored_labels(qtbot: QtBot, isolated: Path) -> None:
    result = make_result(
        [
            finding("B-1", Severity.low),
            finding("A-2", Severity.critical),
            finding("A-1", Severity.critical),
            finding("C-1", Severity.info),
            finding("D-1", Severity.high),
            finding("E-1", Severity.medium),
        ]
    )
    assert [f.id for f in sorted_findings(result.findings)] == [
        "A-1",
        "A-2",
        "D-1",
        "E-1",
        "B-1",
        "C-1",
    ]
    HistoryStore(isolated).save(result, None)
    page = make_page(qtbot, isolated)
    table = page.findings_table
    labels = [cell(table, r, 0) for r in range(table.rowCount())]
    assert labels == ["Crítica", "Crítica", "Alta", "Média", "Baixa", "Info"]
    tokens = ThemeTokens.for_mode("dark")
    assert color(table, 0) == tokens.sev_critical
    assert color(table, 2) == tokens.sev_high
    assert color(table, 5) == tokens.sev_info


def test_evidence_is_rendered_as_plain_text(qtbot: QtBot, isolated: Path) -> None:
    evil = finding(
        "F-1",
        Severity.high,
        title="<i>t</i>",
        evidence="<b>bold</b><img src='file:///c:/x.png'>",
        recommendation="<a href='http://x'>fix</a>",
        references=["<u>ref</u>"],
    )
    HistoryStore(isolated).save(make_result([evil], plugin_id="<b>plug</b>"), None)
    page = make_page(qtbot, isolated)
    page.findings_table.selectRow(0)
    text = page.detail_view.toPlainText()
    assert "<b>bold</b><img src='file:///c:/x.png'>" in text
    assert "<a href='http://x'>fix</a>" in text
    assert "<u>ref</u>" in text
    assert page.detail_view.isReadOnly()
    assert "<b>plug</b>" in cell(page.runs_table, 0, 0)
    assert cell(page.findings_table, 0, 2) == "<i>t</i>"
    assert page.runs_table.toolTip() == ""
    assert item(page.runs_table, 0, 0).toolTip() == ""


def test_list_columns_and_uploaded_flag(qtbot: QtBot, isolated: Path) -> None:
    store = HistoryStore(isolated)
    store.save(make_result(), None, uploaded=True)
    store.save(make_result(status=RunStatus.error, reason="boom"), None)
    page = make_page(qtbot, isolated)
    assert page.runs_table.rowCount() == 2
    # newest first
    assert cell(page.runs_table, 0, 2) == "erro"
    assert cell(page.runs_table, 0, 4) == "não"
    assert cell(page.runs_table, 1, 2) == "concluído"
    assert cell(page.runs_table, 1, 4) == "sim"
    assert cell(page.runs_table, 1, 1) == "host-01"
    assert cell(page.runs_table, 0, 0) == "demo-plugin 0.1.0"


# ------------------------------------------------------------------ history store


def test_history_keeps_at_most_50_dropping_oldest(isolated: Path) -> None:
    store = HistoryStore(isolated)
    for i in range(MAX_RUNS + 5):
        store.save(make_result(target=f"t-{i:03d}"), None)
    entries = store.load_all()
    assert len(entries) == MAX_RUNS
    assert len(list((isolated / "history").glob("*.json"))) == MAX_RUNS
    targets = [e.result.target for e in entries]
    assert targets[0] == f"t-{MAX_RUNS + 4:03d}"  # newest first
    assert "t-000" not in targets
    assert f"t-{4:03d}" not in targets
    assert f"t-{5:03d}" in targets


def test_runs_saved_in_the_same_instant_keep_their_order(isolated: Path) -> None:
    """A coarse clock (Windows) can give two saves the same time: the newest must stay newest."""
    instant = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)
    store = HistoryStore(isolated, clock=lambda: instant)
    for i in range(MAX_RUNS + 5):
        store.save(make_result(target=f"t-{i:03d}"), None)
    targets = [e.result.target for e in store.load_all()]
    assert targets == [f"t-{i:03d}" for i in range(MAX_RUNS + 4, 4, -1)]


def test_corrupt_and_oversized_files_are_skipped(
    isolated: Path, caplog: pytest.LogCaptureFixture
) -> None:
    store = HistoryStore(isolated)
    store.save(make_result(target="good"), None)
    folder = isolated / "history"
    stamp = "20200101T000000000000Z"
    (folder / f"{stamp}-{'a' * 32}.json").write_text("{not json", encoding="utf-8")
    (folder / f"{stamp}-{'b' * 32}.json").write_text('{"result": {}}', encoding="utf-8")
    big = folder / f"{stamp}-{'c' * 32}.json"
    big.write_bytes(b" " * (history.MAX_FILE_BYTES + 1))
    (folder / "notes.json").write_text("{}", encoding="utf-8")
    with caplog.at_level("WARNING"):
        entries = store.load_all()
    assert [e.result.target for e in entries] == ["good"]
    assert any("skipped" in r.message for r in caplog.records)


def test_clear_removes_every_file(isolated: Path) -> None:
    store = HistoryStore(isolated)
    for _ in range(3):
        store.save(make_result(), None)
    store.clear()
    assert list((isolated / "history").glob("*.json")) == []
    assert store.load_all() == []


def test_clear_button_asks_confirmation(qtbot: QtBot, isolated: Path) -> None:
    store = HistoryStore(isolated)
    store.save(make_result(), None)
    page = make_page(qtbot, isolated)
    page.clear_button.click()
    box = page.confirm_box
    assert box is not None
    box.button(QMessageBox.StandardButton.No).click()
    qtbot.wait(50)
    assert len(store.load_all()) == 1
    page.clear_button.click()
    box = page.confirm_box
    assert box is not None
    box.button(QMessageBox.StandardButton.Yes).click()
    qtbot.waitUntil(lambda: page.runs_table.rowCount() == 0, timeout=3000)
    assert list((isolated / "history").glob("*.json")) == []
    assert page.empty_label.isVisibleTo(page)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
def test_history_files_are_private(isolated: Path) -> None:
    HistoryStore(isolated).save(make_result(), None)
    (path,) = (isolated / "history").glob("*.json")
    assert path.stat().st_mode & 0o777 == 0o600


def test_history_rejects_path_traversal_keys(isolated: Path) -> None:
    store = HistoryStore(isolated)
    assert store.get("../../device") is None
    assert store.raw_json("..\\x") is None
    assert store.mark_uploaded("../x") is False


_ECHO_PLUGIN = """\
import json, sys
payload = json.loads(sys.stdin.read())
creds = json.dumps(payload["credentials"])
sys.stdout.write(json.dumps({"findings": [{
    "id": "ECHO-1", "title": "echo", "severity": "low", "category": "misconfiguration",
    "target": payload["target"], "evidence": creds, "item_key": creds}],
    "warnings": [creds]}))
"""


def test_credentials_never_reach_history_files(isolated: Path, tmp_path: Path) -> None:
    plugin = tmp_path / "echo-plugin"
    plugin.mkdir()
    (plugin / "run.py").write_text(_ECHO_PLUGIN, encoding="utf-8")
    manifest = {
        "id": "echo-plugin",
        "name": "Echo",
        "version": "0.1.0",
        "author": "tester",
        "license": "Apache-2.0",
        "description": "Echoes its input",
        "runtime": "python",
        "execution": "local",
        "entrypoint": "run.py",
        "files": compute_hashes(plugin, ["run.py"]),
        "targets": ["linux"],
        "connection": "local",
        "permissions": ["read-only"],
    }
    (plugin / "plugin.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    run_input = RunInput.model_validate(
        {"target": "host-01", "target_type": "linux", "credentials": {"password": SECRET}}
    )
    result = run_local(plugin, run_input, 30)
    assert result.status is RunStatus.ok
    HistoryStore(isolated).save(result, "web-01")
    files = list((isolated / "history").glob("*"))
    assert files
    for path in files:
        assert SECRET not in path.read_text(encoding="utf-8")
    assert "credentials" not in files[0].read_text(encoding="utf-8")


# ------------------------------------------------------------------ export / re-upload


def test_export_writes_valid_stored_json(
    qtbot: QtBot, isolated: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = make_result([finding("F-1", Severity.high, evidence="<b>x</b>")])
    HistoryStore(isolated).save(result, None)
    page = make_page(qtbot, isolated)
    target = tmp_path / "out.json"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (str(target), ""))
    page.export_button.click()
    assert RunResult.model_validate(json.loads(target.read_text(encoding="utf-8"))) == result


def test_export_cancelled_writes_nothing(
    qtbot: QtBot, isolated: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    HistoryStore(isolated).save(make_result(), None)
    page = make_page(qtbot, isolated)
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: ("", ""))
    page.export_button.click()
    assert list(tmp_path.glob("*.json")) == []


class UploadSpy:
    def __init__(self) -> None:
        self.thread_ids: list[int] = []
        self.calls: list[tuple[Any, ...]] = []


@pytest.fixture
def upload_spy(monkeypatch: pytest.MonkeyPatch) -> UploadSpy:
    spy = UploadSpy()

    def fake(*args: Any, **kwargs: Any) -> UploadSummary:
        spy.thread_ids.append(threading.get_ident())
        spy.calls.append(args)
        return UploadSummary(run_id="r1", new=1, updated=0, auto_resolved=0, asset_score=12.5)

    monkeypatch.setattr(service, "upload", fake)
    return spy


def test_resend_runs_in_worker_and_flips_uploaded(
    qtbot: QtBot, isolated: Path, monkeypatch: pytest.MonkeyPatch, upload_spy: UploadSpy
) -> None:
    logged_in(monkeypatch)
    store = HistoryStore(isolated)
    result = make_result([finding("F-1", Severity.high)])
    store.save(result, "web-01")
    page = make_page(qtbot, isolated, [asset()])
    assert page.resend_button.isEnabled()
    page.resend_button.click()
    assert not page.resend_button.isEnabled()  # no double click while in flight
    qtbot.waitUntil(lambda: cell(page.runs_table, 0, 4) == "sim", timeout=5000)
    assert upload_spy.thread_ids and upload_spy.thread_ids[0] != threading.get_ident()
    assert upload_spy.calls[0][1] == "web-01"
    assert store.load_all()[0].uploaded is True
    assert not page.resend_button.isEnabled()


def test_resend_disabled_without_session_asset_or_when_uploaded(
    qtbot: QtBot, isolated: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = HistoryStore(isolated)
    store.save(make_result(), "web-01")
    page = make_page(qtbot, isolated, [asset()])
    assert not page.resend_button.isEnabled()  # not logged in
    logged_in(monkeypatch)
    page.assets.changed.emit()
    assert page.resend_button.isEnabled()
    page.assets.assets = []
    page.assets.changed.emit()
    assert not page.resend_button.isEnabled()  # asset unknown
    page.assets.assets = [asset()]
    store.clear()
    store.save(make_result(), "web-01", uploaded=True)
    page.refresh()
    assert not page.resend_button.isEnabled()  # already uploaded
    store.save(make_result(), None)
    page.refresh()
    assert not page.resend_button.isEnabled()  # free target: no asset to upload to


def test_resend_requires_the_run_target_to_be_the_assets_address_or_name(
    qtbot: QtBot, isolated: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    logged_in(monkeypatch)
    store = HistoryStore(isolated)
    store.save(make_result(target="evil.example"), "web-01")  # history edited / mislabeled
    page = make_page(qtbot, isolated, [asset()])
    assert not page.resend_button.isEnabled()
    page.resend()  # forcing it does nothing either
    assert page.status_label.text() == ""
    store.clear()
    store.save(make_result(target="web-01"), "web-01")  # target given by the asset's name
    page.refresh()
    assert page.resend_button.isEnabled()
    store.clear()
    store.save(make_result(target="host-01"), "web-01")  # target given by its address
    page.refresh()
    assert page.resend_button.isEnabled()


def test_resend_failure_keeps_run_not_uploaded(
    qtbot: QtBot, isolated: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from audidash_core.client.config import ClientError

    def boom(*a: Any, **k: Any) -> UploadSummary:
        raise ClientError("servidor indisponível")

    monkeypatch.setattr(service, "upload", boom)
    logged_in(monkeypatch)
    store = HistoryStore(isolated)
    store.save(make_result(), "web-01")
    page = make_page(qtbot, isolated, [asset()])
    page.resend_button.click()
    qtbot.waitUntil(lambda: "servidor indisponível" in page.status_label.text(), timeout=5000)
    assert store.load_all()[0].uploaded is False
    assert page.resend_button.isEnabled()


# ------------------------------------------------------------------ wiring


def test_run_finished_saves_and_uploaded_marks(qtbot: QtBot, isolated: Path) -> None:
    page = make_page(qtbot, isolated)
    result = make_result([finding("F-1", Severity.low)])
    page.on_run_finished(result, "web-01")
    assert page.runs_table.rowCount() == 1
    assert cell(page.runs_table, 0, 4) == "não"
    page.on_run_uploaded(result)
    assert cell(page.runs_table, 0, 4) == "sim"
    assert HistoryStore(isolated).load_all()[0].asset == "web-01"


def test_main_window_wires_results_page(qtbot: QtBot, settings: QSettings, isolated: Path) -> None:
    window = MainWindow(settings, config_dir=isolated)
    qtbot.addWidget(window)
    assert isinstance(window.pages["results"], ResultsPage)
    result = make_result()
    window.run_page.run_finished.emit(result, None)
    page = window.results_page
    assert page.runs_table.rowCount() == 1
    window.run_page.uploaded.emit(result)
    assert cell(page.runs_table, 0, 4) == "sim"
