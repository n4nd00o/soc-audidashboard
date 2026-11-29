"""Executar page: choose plugin, target and parameters; confirm; run isolated in a worker.

Every run shows the permissions summary first; community plugins also need a full source
review with an explicit tick. The run is pinned to the reviewed manifest (``RunWorker``), never
blocks the GUI thread and can be cancelled (the runner kills the plugin's process tree).
"""

import logging
from functools import partial
from pathlib import Path

from audidash_core.catalog import CatalogEntry, Trust
from audidash_core.cli_format import clean_line
from audidash_core.client import service
from audidash_core.client.api import AssetInfo, UploadSummary
from audidash_core.client.config import default_config_dir
from audidash_core.findings import FindingStatus
from audidash_core.interpreter import python_for_plugins
from audidash_core.manifest import (
    Execution,
    ManifestError,
    Runtime,
    TargetType,
    read_manifest,
)
from audidash_core.messages import REASON_LABELS as CORE_REASON_LABELS
from audidash_core.params import ParameterError
from audidash_core.runner import RunInput, RunResult, RunStatus
from audidash_core.scoring import Band, Criticality, ScoredFinding, asset_score, band
from PySide6.QtCore import QSettings, Signal
from PySide6.QtGui import QCloseEvent, QShowEvent
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from audidash_desktop.assets_model import AssetsModel
from audidash_desktop.catalog_model import CatalogModel
from audidash_desktop.dialogs.common import plain_label
from audidash_desktop.dialogs.review import RunConfirmDialog
from audidash_desktop.pages.catalog import (
    TRUST_LABELS,
    badge_color,
    integrity_ok,
    read_for_display,
)
from audidash_desktop.pages.run_remote import (
    TRUSTING_TEXT,
    WAITING_TEXT,
    HostKeyFlow,
    root_confirm_box,
)
from audidash_desktop.paths import configured_python
from audidash_desktop.runner_bridge import RunWorker
from audidash_desktop.theme import ThemeMode, ThemeTokens
from audidash_desktop.widgets.param_form import ParamForm
from audidash_desktop.workers import run_in_thread

MAX_TARGET_CHARS = 255
SHUTDOWN_WAIT_MS = 5000
FREE_TARGET_TEXT = "Alvo livre (somente local)"
STATUS_LABELS: dict[RunStatus, str] = {
    RunStatus.ok: "concluído",
    RunStatus.error: "erro",
    RunStatus.timeout: "tempo esgotado",
    RunStatus.blocked: "bloqueado",
}
PYTHON_NOT_FOUND = "Python 3.12+ não encontrado — configure em Conta › Configurações"
REASON_LABELS = {**CORE_REASON_LABELS, "python_not_found": PYTHON_NOT_FOUND}
BAND_LABELS: dict[Band, str] = {
    Band.low: "Baixo",
    Band.moderate: "Moderado",
    Band.high: "Alto",
    Band.critical: "Crítico",
}
INTEGRITY_REFUSED = "Arquivos diferentes do manifesto — o plugin não será executado."
UNREADABLE_REFUSED = "Não foi possível ler o código do plugin — o plugin não será executado."
OVERSIZE_REFUSED = (
    "Arquivo do plugin acima de 512 KiB: plugins da comunidade precisam ser revisados por "
    "completo — o plugin não será executado."
)
NOT_UPLOADED = "Não enviado: a execução não terminou com sucesso."
REMOTE_NEEDS_ASSET = (
    "Plugins remotos precisam de um alvo do servidor (aba Alvos): escolha um ativo na lista."
)
CHANGED_SINCE_REVIEW = (
    "O plugin mudou desde a revisão (confiança, manifesto ou arquivos) — o plugin não será "
    "executado. Revise-o novamente."
)

log = logging.getLogger(__name__)

# Run threads that did not stop at shutdown: a running QThread must never be destroyed.
_STUCK_WORKERS: set[RunWorker] = set()


class TargetError(ValueError):
    """Invalid run target (PT-BR, one line)."""


def validate_target(text: str) -> str:
    """Non-empty, at most 255 chars, no control or invisible characters."""
    if not text:
        raise TargetError("Informe o alvo.")
    if len(text) > MAX_TARGET_CHARS:
        raise TargetError(f"O alvo deve ter no máximo {MAX_TARGET_CHARS} caracteres.")
    if clean_line(text) != text:
        raise TargetError("O alvo contém caracteres de controle ou invisíveis.")
    return text


def run_summary(result: RunResult, criticality: Criticality) -> str:
    """CLI-like PT-BR summary (plain text; plugin-derived parts are cleaned)."""
    status = f"Status: {STATUS_LABELS[result.status]}"
    if result.reason:
        status += f" ({clean_line(REASON_LABELS.get(result.reason, result.reason))})"
    lines = [
        clean_line(f"Plugin: {result.plugin_id} {result.plugin_version}  Alvo: {result.target}"),
        status,
    ]
    if result.status is RunStatus.ok:
        scored = [
            ScoredFinding(f.severity, f.category, FindingStatus.open) for f in result.findings
        ]
        score = asset_score(scored, criticality)
        lines.append(
            f"{len(result.findings)} achado(s), {len(result.warnings)} aviso(s) — "
            f"pontuação do ativo {score:.1f} ({BAND_LABELS[band(score)]})"
        )
    return "\n".join(lines)


def upload_summary(summary: UploadSummary) -> str:
    return (
        f"Enviado: {summary.new} novo(s), {summary.updated} atualizado(s), "
        f"{summary.auto_resolved} resolvido(s) automaticamente — pontuação do ativo "
        f"{summary.asset_score:.1f} ({BAND_LABELS[band(summary.asset_score)]})"
    )


class RunPage(QWidget):
    # (RunResult, asset name or None) — consumed by the Resultados page.
    run_finished = Signal(object, object)
    # The RunResult (same object as in run_finished) after the server accepted its upload.
    uploaded = Signal(object)
    # The RunResult when its automatic upload starts / fails (so Resultados leaves it alone).
    upload_started = Signal(object)
    upload_failed = Signal(object)

    def __init__(
        self,
        catalog: CatalogModel,
        assets: AssetsModel,
        directory: Path | None = None,
        mode: ThemeMode = "dark",
        parent: QWidget | None = None,
        settings: QSettings | None = None,
    ) -> None:
        super().__init__(parent)
        self._settings = settings
        # Frozen app without a usable system Python: Python plugins cannot run (see refresh_python).
        self.python_available = True
        self._python_generation = 0
        self.catalog = catalog
        self.assets = assets
        self._dir = directory if directory is not None else default_config_dir()
        self._tokens = ThemeTokens.for_mode(mode)
        self.confirm_dialog: RunConfirmDialog | None = None
        self.worker: RunWorker | None = None
        self._pending: tuple[AssetInfo | None, bool] = (None, False)
        self._last_run: tuple[CatalogEntry, RunInput] | None = None
        self.host_keys = HostKeyFlow(self)
        self.root_box: QMessageBox | None = None
        self._root_ok = False
        self._entries: list[CatalogEntry] = []
        self._asset_list: list[AssetInfo] = []
        self._build_ui()
        self.catalog.changed.connect(self._on_catalog_changed)
        self.assets.changed.connect(self._on_assets_changed)
        self._on_catalog_changed()
        self._on_assets_changed()

    # ------------------------------------------------------------------ UI

    def _build_ui(self) -> None:
        title = plain_label("Executar")
        title.setObjectName("pageTitle")
        self.plugin_combo = QComboBox()
        self.plugin_combo.setAccessibleName("Plugin")
        self.trust_label = plain_label()
        self.asset_combo = QComboBox()
        self.asset_combo.setAccessibleName("Alvo do servidor")
        self.target_edit = QLineEdit()
        self.target_edit.setMaxLength(MAX_TARGET_CHARS + 1)
        self.target_edit.setPlaceholderText("endereço ou nome do alvo")
        self.target_edit.setAccessibleName("Alvo livre")
        self.target_type_combo = QComboBox()
        self.target_type_combo.setAccessibleName("Tipo de alvo")
        self.param_form = ParamForm()
        params_box = QGroupBox("Parâmetros")
        QVBoxLayout(params_box).addWidget(self.param_form)
        self.upload_check = QCheckBox("Enviar ao servidor")
        self.run_button = QPushButton("Executar…")
        self.cancel_button = QPushButton("Cancelar")
        self.cancel_button.setEnabled(False)
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setAccessibleName("Execução em andamento")
        self.progress.hide()
        self.python_label = plain_label()
        self.error_label = plain_label()
        self.status_label = plain_label()
        self.upload_label = plain_label()

        form = QFormLayout()
        form.addRow(plain_label("Plugin"), self.plugin_combo)
        form.addRow(plain_label(""), self.trust_label)
        form.addRow(plain_label("Alvo"), self.asset_combo)
        form.addRow(plain_label("Alvo livre"), self.target_edit)
        form.addRow(plain_label("Tipo de alvo"), self.target_type_combo)
        buttons = QHBoxLayout()
        buttons.addWidget(self.upload_check)
        buttons.addStretch(1)
        buttons.addWidget(self.cancel_button)
        buttons.addWidget(self.run_button)
        layout = QVBoxLayout(self)
        layout.addWidget(title)
        layout.addLayout(form)
        layout.addWidget(params_box)
        layout.addLayout(buttons)
        layout.addWidget(self.progress)
        layout.addWidget(self.python_label)
        layout.addWidget(self.error_label)
        layout.addWidget(self.status_label)
        layout.addWidget(self.upload_label)
        layout.addStretch(1)

        self.plugin_combo.currentIndexChanged.connect(self._on_plugin_changed)
        self.asset_combo.currentIndexChanged.connect(self._on_asset_changed)
        self.run_button.clicked.connect(self.start_run)
        self.cancel_button.clicked.connect(self.cancel_run)

    def set_theme(self, mode: ThemeMode) -> None:
        self._tokens = ThemeTokens.for_mode(mode)
        self._paint_trust()

    def showEvent(self, event: QShowEvent) -> None:  # noqa: N802 - Qt override
        super().showEvent(event)
        self.refresh_python()
        if not self.assets.loaded:
            self.assets.refresh()
        self._update_upload()

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802 - Qt override
        self.shutdown()
        super().closeEvent(event)

    # ------------------------------------------------------------------ state

    @property
    def running(self) -> bool:
        return self.worker is not None or self.host_keys.busy

    def current_entry(self) -> CatalogEntry | None:
        index = self.plugin_combo.currentIndex()
        return self._entries[index] if 0 <= index < len(self._entries) else None

    def current_asset(self) -> AssetInfo | None:
        index = self.asset_combo.currentIndex() - 1  # row 0 is the free target
        return self._asset_list[index] if 0 <= index < len(self._asset_list) else None

    def _on_catalog_changed(self) -> None:
        previous = self.current_entry()
        self._entries = list(self.catalog.entries)
        self.plugin_combo.blockSignals(True)
        self.plugin_combo.clear()
        for entry in self._entries:
            m = entry.manifest
            self.plugin_combo.addItem(clean_line(f"{m.id} {m.version} — {m.name}"))
        ids = [e.manifest.id for e in self._entries]
        if previous is not None and previous.manifest.id in ids:
            self.plugin_combo.setCurrentIndex(ids.index(previous.manifest.id))
        self.plugin_combo.blockSignals(False)
        self._on_plugin_changed()

    def _on_assets_changed(self) -> None:
        previous = self.current_asset()
        self._asset_list = list(self.assets.assets)
        self.asset_combo.blockSignals(True)
        self.asset_combo.clear()
        self.asset_combo.addItem(FREE_TARGET_TEXT)
        for asset in self._asset_list:
            self.asset_combo.addItem(
                clean_line(f"{asset.name} ({asset.address or 'sem endereço'})")
            )
        names = [a.name for a in self._asset_list]
        if previous is not None and previous.name in names:
            self.asset_combo.setCurrentIndex(names.index(previous.name) + 1)
        self.asset_combo.blockSignals(False)
        self._on_asset_changed()

    def _on_plugin_changed(self) -> None:
        entry = self.current_entry()
        self.target_type_combo.clear()
        self.param_form.set_manifest(entry.manifest if entry else None)
        if entry is not None:
            for target_type in entry.manifest.targets:
                self.target_type_combo.addItem(target_type.value, target_type.value)
        self._paint_trust()
        self._select_asset_type()
        self._update_buttons()

    def _paint_trust(self) -> None:
        entry = self.current_entry()
        if entry is None:
            self.trust_label.setText("")
            self.trust_label.setStyleSheet("")
            return
        self.trust_label.setText(f"Confiança: {TRUST_LABELS[entry.trust]}")
        color = badge_color(self._tokens, entry.trust)
        self.trust_label.setStyleSheet(f"color: {color}; font-weight: bold;")

    def _on_asset_changed(self) -> None:
        self.target_edit.setEnabled(self.current_asset() is None and not self.running)
        self._select_asset_type()
        self._update_upload()

    def _select_asset_type(self) -> None:
        asset = self.current_asset()
        if asset is None:
            return
        index = self.target_type_combo.findData(asset.asset_type.value)
        if index >= 0:
            self.target_type_combo.setCurrentIndex(index)

    def _update_upload(self) -> None:
        allowed = not self.running and self.current_asset() is not None and self.assets.logged_in()
        self.upload_check.setEnabled(allowed)
        if not allowed:
            self.upload_check.setChecked(False)

    def refresh_python(self) -> None:
        """Re-check (off the GUI thread) that a Python for Python plugins exists."""
        self._python_generation += 1
        generation = self._python_generation
        run_in_thread(
            python_for_plugins,
            self._configured_python(),
            on_ok=lambda path: self._on_python_checked(path, generation),
            on_err=lambda _message: self._on_python_checked(None, generation),
        )

    def _configured_python(self) -> Path | None:
        return configured_python(self._settings) if self._settings is not None else None

    def _on_python_checked(self, path: object, generation: int | None = None) -> None:
        if generation is not None and generation != self._python_generation:
            return  # a newer probe was started (e.g. the setting changed): ignore this answer
        self.python_available = path is not None
        self._update_buttons()

    def _python_missing_for(self, entry: CatalogEntry | None) -> bool:
        return (
            entry is not None
            and entry.manifest.runtime is Runtime.python
            and not self.python_available
        )

    def _update_buttons(self) -> None:
        entry = self.current_entry()
        missing = self._python_missing_for(entry)
        self.python_label.setText(PYTHON_NOT_FOUND if missing else "")
        self.run_button.setEnabled(entry is not None and not self.running and not missing)
        self.cancel_button.setEnabled(self.running)
        self.plugin_combo.setEnabled(not self.running)
        self.asset_combo.setEnabled(not self.running)
        self.target_edit.setEnabled(self.current_asset() is None and not self.running)
        self.progress.setVisible(self.running)

    # ------------------------------------------------------------------ run

    def _fail(self, message: str) -> None:
        self.error_label.setText(message)

    def _target(self) -> tuple[str, AssetInfo | None]:
        asset = self.current_asset()
        if asset is not None:
            # As in the CLI: run against the asset's address (its name if it has none).
            return validate_target(asset.address or asset.name), asset
        return validate_target(self.target_edit.text().strip()), None

    def start_run(self) -> None:
        """Validate the form, then open the confirmation (and review) dialog."""
        if self.confirm_dialog is not None:
            self.confirm_dialog.close()
        self.confirm_dialog = None
        self._root_ok = False
        self.error_label.setText("")
        entry = self.current_entry()
        if entry is None or self.running:
            return
        try:
            target, asset = self._target()
            params = self.param_form.values()
        except TargetError as exc:
            self._fail(str(exc))
            return
        except ParameterError as exc:
            self._fail(clean_line(f"Parâmetros inválidos: {exc}"))
            return
        if entry.manifest.execution is Execution.remote and asset is None:
            self._fail(REMOTE_NEEDS_ASSET)
            return
        try:
            target_type = TargetType(self.target_type_combo.currentData())
        except ValueError:
            self._fail("Selecione o tipo de alvo.")
            return
        try:
            # Bounded reads (512 KiB per file): a huge file can never freeze the GUI thread.
            files, oversize = read_for_display(entry)
        except OSError:
            self._fail(UNREADABLE_REFUSED)
            return
        if oversize and entry.trust is Trust.community:
            self._fail(OVERSIZE_REFUSED)  # a community review needs the whole source
            return
        if not integrity_ok(entry.manifest, files, oversize):
            # Only bytes matching the pinned hashes may be shown as the plugin's source.
            # Oversize files (official/verified) are verified in full by the runner.
            self._fail(INTEGRITY_REFUSED)
            return
        run_input = RunInput(target=target, target_type=target_type, parameters=params)
        upload = self.upload_check.isEnabled() and self.upload_check.isChecked()
        review_files = files if entry.trust is Trust.community else None
        dialog = RunConfirmDialog(entry, review_files, self._tokens, self)
        dialog.accepted.connect(lambda: self._launch(entry, run_input, asset, upload))
        dialog.finished.connect(lambda _code, d=dialog: self._forget_dialog(d))
        self.confirm_dialog = dialog
        if entry.manifest.privilege == "root":
            self._confirm_root_first(entry, dialog)
        else:
            dialog.open()

    def _root_accepted(self, dialog: RunConfirmDialog) -> None:
        self._root_ok = True
        dialog.open()

    def _confirm_root_first(self, entry: CatalogEntry, dialog: RunConfirmDialog) -> None:
        """A root plugin needs its own confirmation before the usual review dialog."""
        box = root_confirm_box(entry, self)
        box.accepted.connect(lambda: self._root_accepted(dialog))
        box.rejected.connect(lambda: self._forget_dialog(dialog))
        self.root_box = box
        box.open()

    def _forget_dialog(self, dialog: RunConfirmDialog) -> None:
        if self.confirm_dialog is dialog:
            self.confirm_dialog = None
        dialog.deleteLater()

    def _still_as_reviewed(self, entry: CatalogEntry) -> bool:
        """The shared catalog's current entry for this id is exactly what was confirmed."""
        matches = [e for e in self.catalog.entries if e.manifest.id == entry.manifest.id]
        if len(matches) != 1:
            return False
        current = matches[0]
        if (
            current.trust is not entry.trust
            or current.manifest_sha256 != entry.manifest_sha256
            or current.manifest != entry.manifest
            or current.path != entry.path
        ):
            return False
        try:
            _, on_disk_sha = read_manifest(entry.path)
            files, oversize = read_for_display(entry)
        except (ManifestError, OSError):
            return False
        if oversize and entry.trust is Trust.community:
            return False
        return on_disk_sha == entry.manifest_sha256 and integrity_ok(
            entry.manifest, files, oversize
        )

    def _launch(
        self, entry: CatalogEntry, run_input: RunInput, asset: AssetInfo | None, upload: bool
    ) -> None:
        if self.running:
            return
        # The runner pin still blocks later swaps; this refuses early with a clear message.
        if not self._still_as_reviewed(entry):
            self._fail(CHANGED_SINCE_REVIEW)
            return
        self.status_label.setText("Executando…")
        self.upload_label.setText("")
        self.host_keys.reset()
        self._pending = (asset, upload)
        self._last_run = (entry, run_input)
        self._start_worker(entry, run_input, asset)

    def _start_worker(
        self, entry: CatalogEntry, run_input: RunInput, asset: AssetInfo | None
    ) -> None:
        worker = RunWorker(
            entry,
            run_input,
            configured_python=self._configured_python(),
            asset=asset,
            config_dir=self._dir,
            root_confirmed=self._root_ok,
        )
        # Bound methods of this GUI-thread widget: the signals are delivered queued.
        worker.result_ready.connect(self._on_result)
        worker.failed.connect(self._on_run_failed)
        self.worker = worker
        self._update_buttons()
        self._update_upload()
        worker.start()

    def _retry_after_trust(self) -> None:
        """The user trusted the host key: run once more, still as reviewed."""
        last, (asset, _upload) = self._last_run, self._pending
        if last is None or not self._still_as_reviewed(last[0]):
            self._fail(CHANGED_SINCE_REVIEW)
            self._update_buttons()
            return
        self.status_label.setText("Executando…")
        self._start_worker(last[0], last[1], asset)

    def _present_blocked(self, result: RunResult) -> None:
        asset, upload = self._pending
        self._update_buttons()
        self._update_upload()
        self._present(result, asset, upload)

    def _host_key_failed(self, message: str) -> None:
        self.status_label.setText(clean_line(f"Não foi possível confiar na chave: {message}"))
        self._update_buttons()

    def cancel_run(self) -> None:
        if self.worker is None and self.host_keys.busy:
            self.host_keys.cancel()
            self.status_label.setText("Cancelando…")
            return
        if self.worker is not None:
            self.cancel_button.setEnabled(False)
            self.status_label.setText("Cancelando…")
            self.worker.cancel()

    def _finish(self) -> None:
        worker, self.worker = self.worker, None
        if worker is not None:
            worker.wait(SHUTDOWN_WAIT_MS)  # result already emitted: the thread is ending
            worker.deleteLater()
        self._update_buttons()
        self._update_upload()

    def _on_run_failed(self, message: str) -> None:
        self._finish()
        self.status_label.setText(message)

    def _on_result(self, result: object) -> None:
        asset, upload = self._pending
        self._finish()
        if not isinstance(result, RunResult):
            return
        handled = self.host_keys.handle(
            result,
            retry=self._retry_after_trust,
            done=lambda: self._present_blocked(result),
            failed=self._host_key_failed,
            trusting=lambda: self.status_label.setText(TRUSTING_TEXT),
        )
        if handled:
            self.status_label.setText(WAITING_TEXT)
            self._update_buttons()
            return
        self._present(result, asset, upload)

    def _present(self, result: RunResult, asset: AssetInfo | None, upload: bool) -> None:
        criticality = asset.criticality if asset is not None else Criticality.medium
        self.status_label.setText(run_summary(result, criticality))
        asset_name = asset.name if asset is not None else None
        self.run_finished.emit(result, asset_name)
        if not upload or asset is None:
            return
        if result.status is not RunStatus.ok:
            self.upload_label.setText(NOT_UPLOADED)
            return
        self.upload_label.setText("Enviando ao servidor…")
        self.upload_started.emit(result)
        run_in_thread(
            service.upload,
            result,
            asset.name,
            directory=self._dir,
            on_ok=partial(self._on_uploaded, result=result),
            on_err=partial(self._on_upload_failed, result=result),
        )

    def _on_uploaded(self, summary: object, result: RunResult | None = None) -> None:
        if isinstance(summary, UploadSummary):
            self.upload_label.setText(upload_summary(summary))
            if result is not None:
                self.uploaded.emit(result)
        elif result is not None:
            self._on_upload_failed("resposta inesperada do servidor", result=result)

    def _on_upload_failed(self, message: str, result: RunResult | None = None) -> None:
        self.upload_label.setText(clean_line(f"Falha no envio: {message}"))
        if result is not None:
            self.upload_failed.emit(result)

    @staticmethod
    def stuck_workers() -> list[RunWorker]:
        """Plugin run threads that outlived ``shutdown`` (still referenced, maybe running)."""
        return list(_STUCK_WORKERS)

    def shutdown(self) -> None:
        """Cancel a running plugin and wait for its thread (window close)."""
        worker = self.worker
        if worker is None:
            return
        worker.cancel()
        if not worker.wait(SHUTDOWN_WAIT_MS):
            # Keep the reference: destroying a running QThread aborts the process.
            log.warning("plugin run thread did not finish before shutdown")
            _STUCK_WORKERS.add(worker)
