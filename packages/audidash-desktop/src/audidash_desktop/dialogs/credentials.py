"""Credentials of one asset ("Credenciais…"), kept only in the operating system keyring.

Host assets store their SSH/WinRM logins; aws, azure and gcp assets store the long-lived
provider secrets the token broker reads (the names come from ``cloud_credential_names``). The
dialog shows the NAMES of the stored credentials with delete buttons and never a value: the
value field is masked except for the entries that are not secret (an IAM role ARN, an Azure
tenant or client id) and for the key FILE entries (``ssh_key``, ``gcp_service_account_key``),
which hold a path picked from disk. The field is cleared as soon as a save succeeds. Every
keyring call runs in a worker thread.
"""

from collections.abc import Callable
from pathlib import Path
from typing import NamedTuple

from audidash_core.cli_format import clean_line
from audidash_core.client import cloud, remote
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
        ("aws_access_key_id", "AWS: id da chave de acesso"),
        ("aws_secret_access_key", "AWS: chave de acesso secreta"),
        ("aws_role_arn", "AWS: ARN do papel (opcional)"),
        ("aws_external_id", "AWS: id externo (opcional)"),
        ("azure_tenant_id", "Azure: id do diretório (tenant)"),
        ("azure_client_id", "Azure: id do aplicativo (client)"),
        ("azure_client_secret", "Azure: segredo do aplicativo"),
        ("gcp_service_account_key", "GCP: arquivo da chave da conta de serviço (caminho)"),
    ]
)
KEY_FILE_NAMES = frozenset({"ssh_key", "gcp_service_account_key"})
VISIBLE_NAMES = KEY_FILE_NAMES | {"aws_role_arn", "azure_tenant_id", "azure_client_id"}
CLOUD_PROVIDERS = frozenset({"aws", "azure", "gcp"})
NO_CREDENTIALS = "Nenhuma credencial cadastrada."
SAVED_TEXT = "Credencial salva no chaveiro do sistema."
DELETED_TEXT = "Credencial removida."


class _Backend(NamedTuple):
    """The service calls (and the names a form offers) for one kind of asset."""

    names: list[str]
    list_names: Callable[[str], list[str]]
    store: Callable[[str, str, SecretStr], str | None]  # returns an advice to show, if any
    delete: Callable[[str, str], bool]


def _backend(asset: AssetInfo) -> _Backend:
    provider = asset.asset_type.value
    if provider in CLOUD_PROVIDERS:
        return _Backend(
            cloud.cloud_credential_names(provider),
            cloud.list_cloud_credential_names,
            cloud.set_cloud_credential,
            cloud.delete_cloud_credential,
        )
    return _Backend(
        sorted(TRANSPORT_SECRET_NAMES),
        remote.list_credential_names,
        remote.set_credential,
        remote.delete_credential,
    )


class CredentialsDialog(QDialog):
    def __init__(self, asset: AssetInfo, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._asset = asset
        self._backend = _backend(asset)
        self.setWindowTitle("Credenciais")
        self._build_ui()
        self.name_combo.currentIndexChanged.connect(self._on_name)
        self._on_name()
        self.refresh()

    def _build_ui(self) -> None:
        self.name_combo = QComboBox()
        for name in self._backend.names:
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
        layout.addWidget(plain_label(clean_line(f"Ativo: {self._asset.name}")))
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
            self._backend.list_names,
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

    def _on_delete_clicked(self) -> None:
        button = self.sender()
        name = button.property("credential") if button is not None else None
        if isinstance(name, str):
            self.delete(name)

    def _row(self, name: str) -> QWidget:
        row = QWidget()
        label = plain_label(clean_line(name))
        label.setObjectName("credentialName")
        delete = QPushButton("Excluir")
        delete.setAccessibleName(clean_line(f"Excluir {name}"))
        delete.setProperty("credential", name)
        delete.clicked.connect(self._on_delete_clicked)  # bound slot: no closure over self
        layout = QHBoxLayout(row)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(label, 1)
        layout.addWidget(delete)
        return row

    # ------------------------------------------------------------------ form

    def _name(self) -> str:
        return str(self.name_combo.currentData())

    def _on_name(self) -> None:
        name = self._name()
        is_key = name in KEY_FILE_NAMES
        self.value_edit.clear()  # a typed password must never reappear as visible text
        visible = name in VISIBLE_NAMES
        mode = QLineEdit.EchoMode.Normal if visible else QLineEdit.EchoMode.Password
        self.value_edit.setEchoMode(mode)
        self.value_edit.setPlaceholderText("caminho do arquivo da chave" if is_key else "")
        self.choose_key_button.setEnabled(is_key)

    def _pick_key(self) -> None:
        title = "Arquivo da chave" if self._name() == "gcp_service_account_key" else "Chave SSH"
        path, _ = QFileDialog.getOpenFileName(self, title)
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

    def _lock_form(self, locked: bool) -> None:
        """While a save runs, its late answer must not clear another secret being typed."""
        for widget in (self.name_combo, self.value_edit, self.save_button):
            widget.setEnabled(not locked)
        self.choose_key_button.setEnabled(not locked and self._name() in KEY_FILE_NAMES)

    def save(self) -> None:
        value = SecretStr(self.value_edit.text())
        self._lock_form(True)
        run_in_thread(
            self._backend.store,
            self._asset.id,
            self._name(),
            value,
            on_ok=self._saved,
            on_err=self._save_failed,
        )

    def _save_failed(self, message: str) -> None:
        self._lock_form(False)
        self._fail(message)

    def _saved(self, advice: object) -> None:
        self._lock_form(False)
        self.value_edit.clear()  # cleared only once stored; after a failure it stays masked
        extra = f" {advice}" if isinstance(advice, str) and advice else ""
        self._status(clean_line(SAVED_TEXT + extra), ok=True)
        self.refresh()

    def delete(self, name: str) -> None:
        run_in_thread(
            self._backend.delete,
            self._asset.id,
            name,
            on_ok=self._deleted,
            on_err=self._fail,
        )

    def _deleted(self, _result: object) -> None:
        self._status(DELETED_TEXT, ok=True)
        self.refresh()
