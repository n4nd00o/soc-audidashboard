"""Executar page: choose plugin, target and parameters; confirm; run isolated in a worker.

Every run shows the permissions summary first; community plugins also need a full source
review with an explicit tick. The run is pinned to the reviewed manifest (``RunWorker``), never
blocks the GUI thread and can be cancelled (the runner kills the plugin's process tree).
"""

from pathlib import Path

from audidash_core.catalog import CatalogEntry, Trust
from audidash_core.cli_format import clean_line
from audidash_core.client import local_targets
from audidash_core.client.api import AssetInfo
from audidash_core.client.config import ClientError, default_config_dir
from audidash_core.interpreter import python_for_plugins
from audidash_core.manifest import Execution, Runtime, TargetType
from audidash_core.messages import UNSANDBOXED_RAN
from audidash_core.params import ParameterError
from audidash_core.runner import RunInput, RunResult
from PySide6.QtCore import QSettings, Qt, Signal
from PySide6.QtGui import QCloseEvent, QShowEvent
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QLabel,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QWidget,
)

from audidash_desktop.assets_model import AssetsModel
from audidash_desktop.catalog_model import CatalogModel
from audidash_desktop.dialogs.review import RunConfirmDialog
from audidash_desktop.pages.catalog import TRUST_LABELS, badge_color
from audidash_desktop.pages.run_cloud import CloudFlow, asset_problem, is_cloud
from audidash_desktop.pages.run_confirm import review_files, still_as_reviewed
from audidash_desktop.pages.run_labels import (
    BAND_LABELS,
    CLOUD_NEEDS_ASSET,
    MAX_TARGET_CHARS,
    PYTHON_NOT_FOUND,
    REASON_LABELS,
    REMOTE_NEEDS_ASSET,
    STATUS_LABELS,
    TargetError,
    run_summary,
    sandbox_note,
    validate_target,
)
from audidash_desktop.pages.run_remote import (
    HostKeyFlow,
    root_confirm_box,
)
from audidash_desktop.pages.run_ui import build_ui, fill_assets
from audidash_desktop.pages.run_worker import STUCK_WORKERS as _STUCK_WORKERS
from audidash_desktop.pages.run_worker import RunController
from audidash_desktop.paths import configured_python
from audidash_desktop.runner_bridge import RunWorker
from audidash_desktop.theme import ThemeMode, ThemeTokens
from audidash_desktop.widgets.param_form import ParamForm
from audidash_desktop.workers import run_in_thread

__all__ = [
    "BAND_LABELS",
    "CLOUD_NEEDS_ASSET",
    "MAX_TARGET_CHARS",
    "PYTHON_NOT_FOUND",
    "REASON_LABELS",
    "REMOTE_NEEDS_ASSET",
    "STATUS_LABELS",
    "RunPage",
    "TargetError",
    "run_summary",
    "validate_target",
]


class RunPage(QWidget):
    # (RunResult, asset name or None) — consumed by the Resultados page.
    run_finished = Signal(object, object)
    # The RunResult (same object as in run_finished) after the server accepted its upload.
    uploaded = Signal(object)
    # The RunResult when its automatic upload starts / fails (so Resultados leaves it alone).
    upload_started = Signal(object)
    upload_failed = Signal(object)

    # Widgets created by ``build_ui``.
    plugin_combo: QComboBox
    asset_combo: QComboBox
    target_type_combo: QComboBox
    target_edit: QLineEdit
    param_form: ParamForm
    upload_check: QCheckBox
    run_button: QPushButton
    cancel_button: QPushButton
    progress: QProgressBar
    trust_label: QLabel
    sandbox_label: QLabel
    python_label: QLabel
    error_label: QLabel
    status_label: QLabel
    upload_label: QLabel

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
        self.controller = RunController(self)
        self._pending: tuple[AssetInfo | None, bool] = (None, False)
        self._last_run: tuple[CatalogEntry, RunInput] | None = None
        self.host_keys = HostKeyFlow(self)
        self.cloud = CloudFlow(self, self._launch, self._dir)
        self._approved: frozenset[str] = frozenset()  # the cloud tokens this run may mint
        self.root_box: QMessageBox | None = None
        self._root_ok = False
        self._entries: list[CatalogEntry] = []
        self.asset_list: list[AssetInfo] = []
        build_ui(self)
        self.catalog.changed.connect(self._on_catalog_changed)
        self.assets.changed.connect(self._on_assets_changed)
        self._on_catalog_changed()
        self._on_assets_changed()

    # ------------------------------------------------------------------ UI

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
        return self.asset_list[index] if 0 <= index < len(self.asset_list) else None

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
        fill_assets(self)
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
        self.sandbox_label.setText(sandbox_note(entry))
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
        if is_cloud(entry) and (reason := asset_problem(entry, self.current_asset())):
            self._fail(reason)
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
        if is_cloud(entry) and asset is not None:
            target_type = asset.asset_type  # the provider follows the asset
        files, problem = review_files(entry)
        if files is None:
            self._fail(problem or "")
            return
        shown = files if entry.trust is Trust.community else None
        run_input = RunInput(target=target, target_type=target_type, parameters=params)
        upload = self.upload_check.isEnabled() and self.upload_check.isChecked()
        pinned_here = asset if entry.manifest.execution is not Execution.remote else None
        if is_cloud(entry):
            pinned_here = None  # like remote plugins, it has its own pinned target
        try:
            before = self._address_before(pinned_here, target)
        except ClientError as exc:
            self._fail(clean_line(str(exc)))
            return
        dialog = RunConfirmDialog(
            entry, shown, self._tokens, self, target=target, target_before=before
        )
        dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        dialog.accepted.connect(
            lambda: self._accepted(entry, run_input, asset, upload, pinned_here)
        )
        dialog.finished.connect(self._confirm_finished)
        self.confirm_dialog = dialog
        if entry.manifest.privilege == "root":
            self._confirm_root_first(entry)
        else:
            dialog.open()

    def _address_before(self, asset: AssetInfo | None, target: str) -> str | None:
        if asset is None:
            return None
        return local_targets.changed_from(self._dir, asset.id, asset.name, target)

    def _accepted(
        self,
        entry: CatalogEntry,
        run_input: RunInput,
        asset: AssetInfo | None,
        upload: bool,
        pinned_here: AssetInfo | None,
    ) -> None:
        if pinned_here is not None:
            try:
                local_targets.remember(
                    self._dir, pinned_here.id, pinned_here.name, run_input.target
                )
            except ClientError as exc:
                self._fail(clean_line(str(exc)))
                return
        self.cloud.begin(entry, run_input, asset, upload)

    def _root_accepted(self) -> None:
        self._root_ok = True
        if self.confirm_dialog is not None:
            self.confirm_dialog.open()

    def _confirm_root_first(self, entry: CatalogEntry) -> None:
        """A root plugin needs its own confirmation before the usual review dialog."""
        box = root_confirm_box(entry, self)
        box.accepted.connect(self._root_accepted)
        box.rejected.connect(self._root_declined)
        box.finished.connect(self._root_box_finished)
        self.root_box = box
        box.open()

    def _root_declined(self) -> None:
        dialog, self.confirm_dialog = self.confirm_dialog, None
        if dialog is not None:
            dialog.deleteLater()  # never opened: no finished signal will delete it

    def _root_box_finished(self, _code: int) -> None:
        self.root_box = None

    def _confirm_finished(self, _code: int) -> None:
        self.confirm_dialog = None

    def _still_as_reviewed(self, entry: CatalogEntry) -> bool:
        return still_as_reviewed(self.catalog.entries, entry)

    # ------------------------------------------------------------------ worker lifecycle

    @property
    def worker(self) -> RunWorker | None:
        return self.controller.worker

    @worker.setter
    def worker(self, value: RunWorker | None) -> None:
        self.controller.worker = value

    def _launch(
        self,
        entry: CatalogEntry,
        run_input: RunInput,
        asset: AssetInfo | None,
        upload: bool,
        approved: frozenset[str] = frozenset(),
    ) -> None:
        self._approved = approved
        self.controller.launch(entry, run_input, asset, upload)

    def cancel_run(self) -> None:
        self.controller.cancel()

    def _on_run_failed(self, message: str) -> None:
        self.controller.on_failed(message)

    def _on_result(self, result: object) -> None:
        if isinstance(result, RunResult) and result.sandboxed is False:
            self.sandbox_label.setText(UNSANDBOXED_RAN)
        self.controller.on_result(result)

    @staticmethod
    def stuck_workers() -> list[RunWorker]:
        """Plugin run threads that outlived ``shutdown`` (still referenced, maybe running)."""
        return list(_STUCK_WORKERS)

    def shutdown(self) -> None:
        """Cancel a running plugin and wait for its thread (window close)."""
        self.controller.shutdown()
