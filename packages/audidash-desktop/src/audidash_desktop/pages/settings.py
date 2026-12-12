"""Configurações (a section of the Conta page): plugins, Python, theme and isolation state.

The interpreter path is validated in a worker (``<python> --version``, >= 3.12) and only stored
once valid. Nothing here is a secret, but the QSettings keys are the only thing persisted.
"""

from pathlib import Path

from audidash_core import sandbox
from audidash_core.messages import sandbox_summary
from audidash_core.remote.hostkeys import HostKeyStore
from PySide6.QtCore import QSettings, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from audidash_desktop.catalog_model import CatalogModel
from audidash_desktop.dialogs.common import ERROR_STYLE, OK_STYLE, plain_label
from audidash_desktop.interpreter import InterpreterCheck, check_interpreter, detect_interpreter
from audidash_desktop.paths import PYTHON_PATH_KEY
from audidash_desktop.theme import THEME_MODES, ThemeMode
from audidash_desktop.widgets.hostkeys_section import HostKeysSection
from audidash_desktop.workers import run_in_thread

THEME_LABELS: dict[str, str] = {"dark": "Escuro", "light": "Claro"}
NO_PLUGINS_DIR = "Diretório de plugins: (automático)"
PYTHON_CLEARED = "Nenhum caminho salvo: o Python será procurado no PATH."
NOT_FOUND = "Nenhum Python 3.12 ou superior encontrado. Informe o caminho manualmente."
CHECKING = "Verificando…"


class SettingsPanel(QWidget):
    theme_changed = Signal(str)

    def __init__(
        self,
        settings: QSettings,
        catalog: CatalogModel,
        theme: ThemeMode = "dark",
        parent: QWidget | None = None,
        host_key_store: HostKeyStore | None = None,
    ) -> None:
        super().__init__(parent)
        self._settings = settings
        self._catalog = catalog
        self._generation = 0

        self.plugins_label = plain_label()
        self.choose_plugins_button = QPushButton("Escolher…")
        self.choose_plugins_button.clicked.connect(self.choose_plugins_dir)
        plugins_row = QHBoxLayout()
        plugins_row.addWidget(self.plugins_label, 1)
        plugins_row.addWidget(self.choose_plugins_button)

        stored = settings.value(PYTHON_PATH_KEY)
        self.python_edit = QLineEdit(stored if isinstance(stored, str) else "")
        self.python_edit.setPlaceholderText("Caminho do Python 3.12+ (vazio = procurar no PATH)")
        self.detect_button = QPushButton("Detectar")
        self.choose_python_button = QPushButton("Escolher…")
        self.choose_python_button.clicked.connect(self.choose_python)
        self.validate_button = QPushButton("Validar e salvar")
        self.detect_button.clicked.connect(self.detect_python)
        self.validate_button.clicked.connect(self.validate_python)
        self.python_edit.returnPressed.connect(self.validate_python)
        self.python_status = plain_label()
        python_row = QHBoxLayout()
        python_row.addWidget(self.python_edit, 1)
        python_row.addWidget(self.detect_button)
        python_row.addWidget(self.choose_python_button)
        python_row.addWidget(self.validate_button)

        self.theme_combo = QComboBox()
        for mode in THEME_MODES:
            self.theme_combo.addItem(THEME_LABELS[mode], mode)
        self.set_theme_display(theme)
        self.theme_combo.currentIndexChanged.connect(self._on_theme_index)

        backend = sandbox.current()  # no loopback probe here: it starts a process
        summary = (
            sandbox_summary(backend.name, protects_keyring=backend.protects_keyring)
            if backend
            else sandbox_summary(None, protects_keyring=False)
        )
        self.sandbox_label = plain_label(summary)
        self.sandbox_label.setWordWrap(True)

        form = QFormLayout()
        form.addRow(plain_label("Plugins"), plugins_row)
        form.addRow(plain_label("Python"), python_row)
        form.addRow(plain_label(""), self.python_status)
        form.addRow(plain_label("Tema"), self.theme_combo)
        form.addRow(plain_label("Isolamento"), self.sandbox_label)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addLayout(form)
        self.host_keys = HostKeysSection(host_key_store)
        layout.addWidget(self.host_keys)

        self._catalog.changed.connect(self._show_plugins_dir)
        self._show_plugins_dir()

    # ------------------------------------------------------------------ plugins dir

    def _show_plugins_dir(self) -> None:
        directory = self._catalog.directory
        self.plugins_label.setText(
            NO_PLUGINS_DIR if directory is None else f"Diretório de plugins: {directory}"
        )

    def set_plugins_dir(self, path: Path) -> None:
        self._catalog.set_plugins_dir(path)  # stores "plugins_dir" and reloads the catalog

    def choose_plugins_dir(self) -> None:
        chosen = QFileDialog.getExistingDirectory(self, "Escolher diretório de plugins")
        if chosen:
            self.set_plugins_dir(Path(chosen))

    # ------------------------------------------------------------------ python

    def _set_status(self, text: str, *, ok: bool = False) -> None:
        self.python_status.setText(text)
        self.python_status.setStyleSheet(OK_STYLE if ok else ERROR_STYLE)

    def _store_python(self, path: str) -> None:
        self._settings.setValue(PYTHON_PATH_KEY, path)
        self._settings.sync()

    def validate_python(self) -> None:
        path = self.python_edit.text().strip()
        self._generation += 1
        if not path:
            self._settings.remove(PYTHON_PATH_KEY)
            self._settings.sync()
            self._set_status(PYTHON_CLEARED, ok=True)
            return
        self._set_status(CHECKING, ok=True)
        generation = self._generation
        run_in_thread(
            check_interpreter,
            path,
            on_ok=lambda check: self._on_checked(generation, path, check),
            on_err=lambda message: self._on_check_failed(generation, message),
        )

    def _on_checked(self, generation: int, path: str, check: object) -> None:
        if generation != self._generation or not isinstance(check, InterpreterCheck):
            return
        if check.ok:
            self._store_python(path)
        self._set_status(check.message, ok=check.ok)

    def _on_check_failed(self, generation: int, message: str) -> None:
        if generation == self._generation:
            self._set_status(message)

    def choose_python(self) -> None:
        """Pick the interpreter with a file dialog; it is then validated like a typed path."""
        chosen, _filter = QFileDialog.getOpenFileName(self, "Escolher o Python 3.12+")
        if not chosen:
            return
        self.python_edit.setText(chosen)
        self.validate_python()

    def detect_python(self) -> None:
        self._generation += 1
        generation = self._generation
        self.detect_button.setEnabled(False)
        self._set_status("Procurando…", ok=True)
        run_in_thread(
            detect_interpreter,
            on_ok=lambda found: self._on_detected(generation, found),
            on_err=lambda message: self._on_detect_failed(generation, message),
        )

    def _on_detected(self, generation: int, found: object) -> None:
        self.detect_button.setEnabled(True)
        if generation != self._generation:
            return
        if not isinstance(found, str) or not found:
            self._set_status(NOT_FOUND)
            return
        self.python_edit.setText(found)
        self.validate_python()  # validated again in a worker, then stored

    def _on_detect_failed(self, generation: int, message: str) -> None:
        self.detect_button.setEnabled(True)
        if generation == self._generation:
            self._set_status(message)

    # ------------------------------------------------------------------ theme

    def set_theme_display(self, mode: ThemeMode) -> None:
        """Reflect the window's theme without emitting ``theme_changed``."""
        self.theme_combo.blockSignals(True)
        self.theme_combo.setCurrentIndex(max(0, self.theme_combo.findData(mode)))
        self.theme_combo.blockSignals(False)

    def _on_theme_index(self, _index: int) -> None:
        mode = self.theme_combo.currentData()
        if isinstance(mode, str):
            self.theme_changed.emit(mode)
