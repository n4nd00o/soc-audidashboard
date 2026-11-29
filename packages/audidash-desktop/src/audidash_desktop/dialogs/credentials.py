"""Login credentials of one asset ("Credenciais…"), kept only in the operating system keyring.

The dialog shows the NAMES of the stored credentials with delete buttons and never a value:
the value field is masked (the ``ssh_key`` entry is a key file PATH picked from disk) and is
cleared as soon as it is submitted. Every keyring call runs in a worker thread.
"""

from pathlib import Path

from audidash_core.client import remote
from audidash_core.client.api import AssetInfo
from audidash_core.manifest import TRANSPORT_SECRET_NAMES
from pydantic import SecretStr
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from audidash_desktop.dialogs.common import ERROR_STYLE, OK_STYLE, plain_label
from audidash_desktop.workers import run_in_thread

NAME_LABELS = dict(
    [
        ("ssh_password", "Senha SSH"),
        ("ssh_key", "Arquivo de chave SSH (caminho)"),
        ("ssh_key_passphrase", "Senha da chave SSH"),
        ("winrm_password", "Senha WinRM"),
    ]
)
NO_CREDENTIALS = "Nenhuma credencial cadastrada."
SAVED_TEXT = "Credencial salva no chaveiro do sistema."
DELETED_TEXT = "Credencial removida."


class CredentialsDialog(QDialog):
    def __init__(self, asset: AssetInfo, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._asset = asset
        self.setWindowTitle("Credenciais")
        self._build_ui()
        self.name_combo.currentIndexChanged.connect(self._on_name)
        self._on_name()
        self.refresh()

    def _build_ui(self) -> None:
        self.name_combo = QComboBox()
        for name in sorted(TRANSPORT_SECRET_NAMES):
            self.name_combo.addItem(NAME_LABELS.get(name, name), name)
        self.value_edit = QLineEdit()
        self.value_edit.setAccessibleName("Valor da credencial")
        self.choose_key_button = QPushButton("Escolher arquivo…")
        self.choose_key_button.clicked.connect(self._pick_key)
        self.save_button = QPushButton("Salvar")
        self.save_button.clicked.connect(self.save)
        self.status_label = plain_label()
        self.names_layout = QVBoxLayout()
        self.empty_label = plain_label(NO_CREDENTIALS)
        close = QPushButton("Fechar")
        close.clicked.connect(self.accept)

        value_row = QHBoxLayout()
        value_row.addWidget(self.value_edit, 1)
        value_row.addWidget(self.choose_key_button)
        form = QFormLayout()
        form.addRow(plain_label("Credencial"), self.name_combo)
        form.addRow(plain_label("Valor"), value_row)
        layout = QVBoxLayout(self)
        layout.addWidget(plain_label(f"Ativo: {self._asset.name}"))
        layout.addWidget(plain_label("Credenciais cadastradas (os valores nunca são exibidos):"))
        layout.addLayout(self.names_layout)
        layout.addWidget(self.empty_label)
        layout.addLayout(form)
        layout.addWidget(self.save_button)
        layout.addWidget(self.status_label)
        layout.addWidget(close)

    # ------------------------------------------------------------------ list

    def name_labels(self) -> list[QLabel]:
        return [w for w in self.findChildren(QLabel) if w.objectName() == "credentialName"]

    def refresh(self) -> None:
        run_in_thread(
            remote.list_credential_names,
            self._asset.id,
            on_ok=self._show_names,
            on_err=self._fail,
        )

    def _show_names(self, names: object) -> None:
        while self.names_layout.count():
            item = self.names_layout.takeAt(0)
            widget = item.widget() if item is not None else None
            if widget is not None:
                widget.setParent(None)
                widget.deleteLater()
        shown = [n for n in names if isinstance(n, str)] if isinstance(names, list) else []
        self.empty_label.setVisible(not shown)
        for name in shown:
            self.names_layout.addWidget(self._row(name))

    def _row(self, name: str) -> QWidget:
        row = QWidget()
        label = plain_label(name)
        label.setObjectName("credentialName")
        delete = QPushButton("Excluir")
        delete.setAccessibleName(f"Excluir {name}")
        delete.clicked.connect(lambda: self.delete(name))
        layout = QHBoxLayout(row)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(label, 1)
        layout.addWidget(delete)
        return row

    # ------------------------------------------------------------------ form

    def _name(self) -> str:
        return str(self.name_combo.currentData())

    def _on_name(self) -> None:
        is_key = self._name() == "ssh_key"
        self.value_edit.clear()  # a typed password must never reappear as visible text
        mode = QLineEdit.EchoMode.Normal if is_key else QLineEdit.EchoMode.Password
        self.value_edit.setEchoMode(mode)
        self.value_edit.setPlaceholderText("caminho do arquivo da chave" if is_key else "")
        self.choose_key_button.setEnabled(is_key)

    def _pick_key(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Arquivo de chave privada SSH")
        if path:
            self.set_key_file(Path(path))

    def set_key_file(self, path: Path) -> None:
        """Put the PATH of the key file in the value field (the file itself is never read here)."""
        self.value_edit.setText(str(path))

    def _status(self, text: str, *, ok: bool = False) -> None:
        self.status_label.setText(text)
        self.status_label.setStyleSheet(OK_STYLE if ok else ERROR_STYLE)

    def _fail(self, message: str) -> None:
        self._status(message)

    def save(self) -> None:
        value = SecretStr(self.value_edit.text())
        run_in_thread(
            remote.set_credential,
            self._asset.id,
            self._name(),
            value,
            on_ok=self._saved,
            on_err=self._fail,
        )

    def _saved(self, _result: object) -> None:
        self.value_edit.clear()  # cleared only once stored; after a failure it stays masked
        self._status(SAVED_TEXT, ok=True)
        self.refresh()

    def delete(self, name: str) -> None:
        run_in_thread(
            remote.delete_credential,
            self._asset.id,
            name,
            on_ok=self._deleted,
            on_err=self._fail,
        )

    def _deleted(self, _result: object) -> None:
        self._status(DELETED_TEXT, ok=True)
        self.refresh()
