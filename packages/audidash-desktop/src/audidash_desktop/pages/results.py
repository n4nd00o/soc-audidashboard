"""Resultados page: local run history (last 50), findings with scoring, export and re-upload.

Everything shown comes from plugins or the server, so it is plain text only: table items, plain
labels and a read-only ``QPlainTextEdit`` (no rich text, no data in tooltips).
"""

import logging
from functools import partial
from pathlib import Path

from audidash_core.cli_format import clean, clean_line
from audidash_core.client import service
from audidash_core.client.api import AssetInfo, UploadSummary
from audidash_core.client.config import default_config_dir
from audidash_core.findings import Finding, FindingStatus, Severity
from audidash_core.runner import RunResult, RunStatus
from audidash_core.scoring import Criticality, ScoredFinding, asset_score, band
from PySide6.QtCore import Qt
from PySide6.QtGui import QBrush, QColor, QShowEvent
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFileDialog,
    QHBoxLayout,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from audidash_desktop.assets_model import AssetsModel
from audidash_desktop.dialogs.common import plain_label, show_error
from audidash_desktop.history import HistoryEntry, HistoryStore
from audidash_desktop.pages.run import BAND_LABELS, STATUS_LABELS
from audidash_desktop.theme import ThemeMode, ThemeTokens
from audidash_desktop.workers import run_in_thread

log = logging.getLogger(__name__)

SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.critical,
    Severity.high,
    Severity.medium,
    Severity.low,
    Severity.info,
)
SEVERITY_LABELS: dict[Severity, str] = {
    Severity.critical: "Crítica",
    Severity.high: "Alta",
    Severity.medium: "Média",
    Severity.low: "Baixa",
    Severity.info: "Info",
}
CRITICALITY_LABELS: dict[Criticality, str] = {
    Criticality.low: "baixa",
    Criticality.medium: "média",
    Criticality.high: "alta",
}
ASSUMED_CRITICALITY = "criticidade presumida: média"
NO_SCORE_TEXT = "Pontuação indisponível: a execução não terminou com sucesso."
EMPTY_TEXT = "Nenhuma execução registrada ainda."
CLEAR_CONFIRM_TEXT = (
    "Apagar todo o histórico local de execuções? Esta ação não pode ser desfeita "
    "(os dados já enviados ao servidor não são afetados)."
)
SAVE_FAILED_TEXT = "Não foi possível salvar a execução no histórico local."
EXPORT_FAILED_TEXT = "Não foi possível salvar o arquivo."
RUN_COLUMNS = ("Plugin", "Alvo", "Status", "Data", "Enviado")
FINDING_COLUMNS = ("Severidade", "ID", "Título", "Categoria")
DATE_FORMAT = "%d/%m/%Y %H:%M"


def sorted_findings(findings: list[Finding]) -> list[Finding]:
    """Most severe first, then by id."""
    rank = {sev: i for i, sev in enumerate(SEVERITY_ORDER)}
    return sorted(findings, key=lambda f: (rank[f.severity], f.id))


def score_text(result: RunResult, criticality: Criticality | None) -> str:
    """Asset score + band (``audidash_core.scoring``); a missing criticality is presumed medium."""
    if result.status is not RunStatus.ok:
        return NO_SCORE_TEXT
    used = criticality if criticality is not None else Criticality.medium
    scored = [ScoredFinding(f.severity, f.category, FindingStatus.open) for f in result.findings]
    score = asset_score(scored, used)
    note = (
        ASSUMED_CRITICALITY if criticality is None else f"criticidade: {CRITICALITY_LABELS[used]}"
    )
    return f"Pontuação do ativo: {score:.1f} ({BAND_LABELS[band(score)]}) — {note}"


def finding_detail(finding: Finding) -> str:
    parts = [clean_line(finding.title)]
    if finding.evidence:
        parts.append("Evidência:\n" + clean(finding.evidence))
    if finding.recommendation:
        parts.append("Recomendação:\n" + clean(finding.recommendation))
    if finding.references:
        parts.append("Referências:\n" + "\n".join(clean_line(r) for r in finding.references))
    return "\n\n".join(parts)


def _item(text: str) -> QTableWidgetItem:
    item = QTableWidgetItem(clean_line(text))
    item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
    return item


class ResultsPage(QWidget):
    def __init__(
        self,
        assets: AssetsModel,
        directory: Path | None = None,
        mode: ThemeMode = "dark",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.assets = assets
        self._dir = directory if directory is not None else default_config_dir()
        self.store = HistoryStore(self._dir)
        self._tokens = ThemeTokens.for_mode(mode)
        self._entries: list[HistoryEntry] = []
        self._findings: list[Finding] = []
        # id(result) -> (result, key): ties a finished run to its history file until it is uploaded.
        self._fresh: dict[int, tuple[RunResult, str]] = {}
        # History keys with an upload in flight: our own Reenviar or the Run page's automatic one.
        self._uploading: set[str] = set()
        self.confirm_box: QMessageBox | None = None
        self._build_ui()
        self.assets.changed.connect(self._update_buttons)
        self.refresh()

    # ------------------------------------------------------------------ UI

    def _build_ui(self) -> None:
        title = plain_label("Resultados")
        title.setObjectName("pageTitle")
        self.runs_table = self._table(RUN_COLUMNS, "Execuções")
        self.findings_table = self._table(FINDING_COLUMNS, "Achados")
        self.detail_view = QPlainTextEdit()
        self.detail_view.setReadOnly(True)
        self.detail_view.setAccessibleName("Detalhe do achado")
        self.score_label = plain_label()
        self.status_label = plain_label()
        self.empty_label = plain_label(EMPTY_TEXT)
        self.export_button = QPushButton("Exportar JSON")
        self.resend_button = QPushButton("Reenviar")
        self.clear_button = QPushButton("Limpar histórico")

        buttons = QHBoxLayout()
        buttons.addWidget(self.export_button)
        buttons.addWidget(self.resend_button)
        buttons.addStretch(1)
        buttons.addWidget(self.clear_button)

        lower = QSplitter(Qt.Orientation.Horizontal)
        lower.addWidget(self.findings_table)
        lower.addWidget(self.detail_view)
        lower.setStretchFactor(0, 3)
        lower.setStretchFactor(1, 2)

        layout = QVBoxLayout(self)
        layout.addWidget(title)
        layout.addWidget(self.empty_label)
        layout.addWidget(self.runs_table, 2)
        layout.addWidget(self.score_label)
        layout.addWidget(lower, 3)
        layout.addLayout(buttons)
        layout.addWidget(self.status_label)

        self.runs_table.itemSelectionChanged.connect(self._on_run_selected)
        self.findings_table.itemSelectionChanged.connect(self._on_finding_selected)
        self.export_button.clicked.connect(self.export_json)
        self.resend_button.clicked.connect(self.resend)
        self.clear_button.clicked.connect(self.ask_clear)

    @staticmethod
    def _table(columns: tuple[str, ...], name: str) -> QTableWidget:
        table = QTableWidget(0, len(columns))
        table.setHorizontalHeaderLabels(list(columns))
        table.setAccessibleName(name)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.verticalHeader().setVisible(False)
        table.horizontalHeader().setStretchLastSection(True)
        return table

    def set_theme(self, mode: ThemeMode) -> None:
        self._tokens = ThemeTokens.for_mode(mode)
        self._fill_findings()

    def showEvent(self, event: QShowEvent) -> None:  # noqa: N802 - Qt override
        super().showEvent(event)
        self.refresh()

    # ------------------------------------------------------------------ history

    def refresh(self) -> None:
        """Reload the list from disk (local IO on the GUI thread: at most 50 small files)."""
        selected = self.current_entry()
        self._entries = self.store.load_all()
        present = {e.key for e in self._entries}
        self._fresh = {k: v for k, v in self._fresh.items() if v[1] in present}
        self._uploading &= present
        table = self.runs_table
        table.blockSignals(True)
        table.setRowCount(len(self._entries))
        for row, entry in enumerate(self._entries):
            r = entry.result
            cells = (
                f"{r.plugin_id} {r.plugin_version}",
                r.target,
                STATUS_LABELS[r.status],
                entry.saved_at.astimezone().strftime(DATE_FORMAT),
                "sim" if entry.uploaded else "não",
            )
            for col, text in enumerate(cells):
                table.setItem(row, col, _item(text))
        table.blockSignals(False)
        self.empty_label.setVisible(not self._entries)
        keys = [e.key for e in self._entries]
        if selected is not None and selected.key in keys:
            table.selectRow(keys.index(selected.key))
        elif self._entries:
            table.selectRow(0)
        else:
            table.clearSelection()
        self._on_run_selected()

    def on_run_finished(self, result: object, asset: object) -> None:
        """Save a finished run (``RunPage.run_finished``)."""
        if not isinstance(result, RunResult):
            return
        name = asset if isinstance(asset, str) else None
        try:
            entry = self.store.save(result, name)
        except OSError as exc:
            log.error("history save failed: %s", type(exc).__name__)
            self.status_label.setText(SAVE_FAILED_TEXT)
            return
        self._fresh[id(result)] = (result, entry.key)
        self.refresh()

    def on_upload_started(self, result: object) -> None:
        """The Run page is uploading this run: Reenviar must not start a second upload."""
        known = self._fresh.get(id(result))
        if known is not None:
            self._uploading.add(known[1])
            self._update_buttons()

    def on_upload_failed(self, result: object) -> None:
        """The Run page's upload failed: the entry may be re-sent manually again."""
        known = self._fresh.get(id(result))
        if known is not None:
            self._uploading.discard(known[1])
            self._update_buttons()

    def on_run_uploaded(self, result: object) -> None:
        """Mark the run's history file as uploaded (``RunPage.uploaded``)."""
        known = self._fresh.pop(id(result), None)
        if known is not None:
            self._uploading.discard(known[1])
            self._mark_uploaded(known[1])

    def _mark_uploaded(self, key: str) -> None:
        try:
            self.store.mark_uploaded(key)
        except OSError as exc:
            log.error("history update failed: %s", type(exc).__name__)
        self.refresh()

    # ------------------------------------------------------------------ selection

    def current_entry(self) -> HistoryEntry | None:
        row = self.runs_table.currentRow()
        return self._entries[row] if 0 <= row < len(self._entries) else None

    def _asset_for(self, entry: HistoryEntry) -> AssetInfo | None:
        if entry.asset is None:
            return None
        return next((a for a in self.assets.assets if a.name == entry.asset), None)

    def _resend_asset(self, entry: HistoryEntry) -> AssetInfo | None:
        """The entry's asset, only when the run really targeted it (its address or name)."""
        asset = self._asset_for(entry)
        if asset is None or entry.result.target not in (asset.address, asset.name):
            return None
        return asset

    def _on_run_selected(self) -> None:
        entry = self.current_entry()
        self._findings = sorted_findings(entry.result.findings) if entry else []
        self._fill_findings()
        if entry is None:
            self.score_label.setText("")
        else:
            asset = self._asset_for(entry)
            self.score_label.setText(
                score_text(entry.result, asset.criticality if asset is not None else None)
            )
        self._update_buttons()

    def _fill_findings(self) -> None:
        table = self.findings_table
        table.blockSignals(True)
        table.setRowCount(len(self._findings))
        for row, finding in enumerate(self._findings):
            severity = _item(SEVERITY_LABELS[finding.severity])
            severity.setForeground(QBrush(QColor(self._severity_color(finding.severity))))
            table.setItem(row, 0, severity)
            table.setItem(row, 1, _item(finding.id))
            table.setItem(row, 2, _item(finding.title))
            table.setItem(row, 3, _item(finding.category.value))
        table.blockSignals(False)
        table.clearSelection()
        self.detail_view.setPlainText("")

    def _severity_color(self, severity: Severity) -> str:
        tokens = self._tokens
        return {
            Severity.critical: tokens.sev_critical,
            Severity.high: tokens.sev_high,
            Severity.medium: tokens.sev_medium,
            Severity.low: tokens.sev_low,
            Severity.info: tokens.sev_info,
        }[severity]

    def _on_finding_selected(self) -> None:
        row = self.findings_table.currentRow()
        if 0 <= row < len(self._findings) and self.findings_table.selectedItems():
            self.detail_view.setPlainText(finding_detail(self._findings[row]))
        else:
            self.detail_view.setPlainText("")

    def _update_buttons(self) -> None:
        entry = self.current_entry()
        self.export_button.setEnabled(entry is not None)
        self.clear_button.setEnabled(bool(self._entries))
        can_resend = (
            entry is not None
            and not entry.uploaded
            and entry.key not in self._uploading
            and entry.result.status is RunStatus.ok
            and self._resend_asset(entry) is not None
            and self.assets.logged_in()
        )
        self.resend_button.setEnabled(can_resend)

    # ------------------------------------------------------------------ actions

    def export_json(self) -> None:
        entry = self.current_entry()
        if entry is None:
            return
        suggested = f"{clean_line(entry.result.plugin_id)}-{entry.key[:15]}.json"
        path, _ = QFileDialog.getSaveFileName(self, "Exportar JSON", suggested, "JSON (*.json)")
        if path:
            self.export_to(entry, Path(path))

    def export_to(self, entry: HistoryEntry, path: Path) -> None:
        data = self.store.raw_json(entry.key)
        try:
            if data is None:
                raise OSError("history entry vanished")
            path.write_bytes(data)
        except OSError as exc:
            log.error("export failed: %s", type(exc).__name__)
            self.status_label.setText(EXPORT_FAILED_TEXT)
            return
        self.status_label.setText("Exportado.")

    def resend(self) -> None:
        entry = self.current_entry()
        if entry is None or not self.resend_button.isEnabled():
            return
        asset = self._resend_asset(entry)
        if asset is None:
            return
        key = entry.key
        self._uploading.add(key)
        self.status_label.setText("Enviando ao servidor…")
        self._update_buttons()
        run_in_thread(
            service.upload,
            entry.result,
            asset.name,
            directory=self._dir,
            on_ok=partial(self._on_resent, key),
            on_err=partial(self._on_resend_failed, key),
        )

    def _on_resent(self, key: str, summary: object) -> None:
        if not isinstance(summary, UploadSummary):
            self._on_resend_failed(key, "resposta inesperada do servidor")
            return
        self._uploading.discard(key)
        self.status_label.setText(f"Enviado: pontuação do ativo {summary.asset_score:.1f}.")
        self._mark_uploaded(key)

    def _on_resend_failed(self, key: str, message: str) -> None:
        self._uploading.discard(key)
        self.status_label.setText(clean_line(f"Falha no envio: {message}"))
        self._update_buttons()

    def ask_clear(self) -> None:
        """Confirm, then delete every history file (non-blocking, plain-text box)."""
        box = QMessageBox(
            QMessageBox.Icon.Warning,
            "Limpar histórico",
            CLEAR_CONFIRM_TEXT,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            self,
        )
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.setDefaultButton(QMessageBox.StandardButton.No)
        box.finished.connect(self._on_clear_answer)
        self.confirm_box = box
        box.open()

    def _on_clear_answer(self, code: int) -> None:
        box, self.confirm_box = self.confirm_box, None
        if box is not None:
            box.deleteLater()
        if code != QMessageBox.StandardButton.Yes.value:
            return
        try:
            self.store.clear()
        except OSError as exc:
            log.error("history clear failed: %s", type(exc).__name__)
            show_error(self, "Não foi possível apagar o histórico.")
        self._fresh.clear()
        self.refresh()
