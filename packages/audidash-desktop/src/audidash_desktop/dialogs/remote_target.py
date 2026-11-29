"""Per-asset remote connection settings ("Conexão remota…"): SSH or WinRM, never a secret.

The server stores no connection settings; they live in a local file (``remote_targets.json``).
Logins (passwords, key passphrases) are handled by the credentials dialog and the OS keyring.
"""

from pathlib import Path
from typing import Literal

from audidash_core.cli_format import clean_line
from audidash_core.client.api import AssetInfo
from audidash_core.client.config import ClientError
from audidash_core.client.remote_targets import (
    RemoteSettings,
    default_connection,
    get_settings,
    remove_settings,
    save_settings,
)
from audidash_core.remote.target import DEFAULT_PORTS
from pydantic import ValidationError
from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLineEdit,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from audidash_desktop.dialogs.common import ERROR_STYLE, OK_STYLE, plain_label
from audidash_desktop.messages import client_error_text

MAX_PORT = 65535
MAX_PEM_BYTES = 256 * 1024
INVALID_TEXT = "Configuração inválida: confira o usuário, a porta e o arquivo de CA."
CA_LOADED = "CA: arquivo carregado"
CA_NONE = "CA: nenhuma (usa as autoridades do sistema)"
CA_UNREADABLE = "Não foi possível ler o arquivo de CA."

Connection = Literal["ssh", "winrm"]


class RemoteTargetDialog(QDialog):
    saved = Signal()

    def __init__(self, asset: AssetInfo, directory: Path, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._asset = asset
        self._dir = directory
        self._ca_pem: str | None = None
        self.setWindowTitle("Conexão remota")
        self._build_ui()
        self._load()
        self.connection_combo.currentIndexChanged.connect(self._on_connection)
        self._on_connection()

    def _build_ui(self) -> None:
        asset = self._asset
        self.connection_combo = QComboBox()
        self.connection_combo.addItem("SSH (Linux)", "ssh")
        self.connection_combo.addItem("WinRM (Windows)", "winrm")
        self.host_edit = QLineEdit(self._asset.address or "")
        self.host_edit.setAccessibleName("Host fixado")
        self.user_edit = QLineEdit()
        self.user_edit.setAccessibleName("Usuário")
        self.port_spin = QSpinBox()
        self.port_spin.setRange(0, MAX_PORT)
        self.agent_check = QCheckBox("Usar o agente SSH")
        self.choose_ca_button = QPushButton("Escolher arquivo de CA…")
        self.choose_ca_button.clicked.connect(self._pick_ca)
        self.clear_ca_button = QPushButton("Limpar")
        self.clear_ca_button.clicked.connect(lambda: self._set_ca(None))
        self.ca_label = plain_label(CA_NONE)
        self.auth_combo = QComboBox()
        self.auth_combo.addItem("Negotiate (Kerberos ou NTLM)", "negotiate")
        self.auth_combo.addItem("Somente Kerberos", "kerberos")
        self._build_buttons()

        ca_row = QHBoxLayout()
        ca_row.addWidget(self.choose_ca_button)
        ca_row.addWidget(self.clear_ca_button)
        form = QFormLayout()
        form.addRow(plain_label("Ativo"), plain_label(clean_line(f"{asset.name}")))
        form.addRow(plain_label("Host (fixado)"), self.host_edit)
        form.addRow(plain_label("Conexão"), self.connection_combo)
        form.addRow(plain_label("Usuário"), self.user_edit)
        form.addRow(plain_label("Porta"), self.port_spin)
        form.addRow(plain_label(""), self.agent_check)
        form.addRow(plain_label("WinRM"), self.ca_label)
        form.addRow(plain_label(""), ca_row)
        form.addRow(plain_label("Autenticação"), self.auth_combo)
        buttons = QHBoxLayout()
        buttons.addWidget(self.remove_button)
        buttons.addStretch(1)
        buttons.addWidget(self.cancel_button)
        buttons.addWidget(self.save_button)
        layout = QVBoxLayout(self)
        layout.addLayout(form)
        layout.addWidget(self.status_label)
        layout.addLayout(buttons)

    def _build_buttons(self) -> None:
        self.status_label = plain_label()
        self.save_button = QPushButton("Salvar")
        self.save_button.setDefault(True)
        self.remove_button = QPushButton("Remover")
        self.cancel_button = QPushButton("Cancelar")
        self.save_button.clicked.connect(self.save)
        self.remove_button.clicked.connect(self.remove)
        self.cancel_button.clicked.connect(self.reject)

    # ------------------------------------------------------------------ state

    def _load(self) -> None:
        try:
            current = get_settings(self._dir, self._asset.id)
        except ClientError as exc:
            self._status(client_error_text(exc))
            current = None
        self.remove_button.setEnabled(current is not None)
        if current is None:
            guess = default_connection(self._asset.asset_type)
            self.connection_combo.setCurrentIndex(max(0, self.connection_combo.findData(guess)))
            return
        self.connection_combo.setCurrentIndex(self.connection_combo.findData(current.connection))
        self.host_edit.setText(current.host)
        self.user_edit.setText(current.user)
        self.port_spin.setValue(current.port or 0)
        self.agent_check.setChecked(current.ssh_agent)
        self.auth_combo.setCurrentIndex(self.auth_combo.findData(current.winrm_auth))
        self._set_ca(current.winrm_ca_pem)

    def _connection(self) -> Connection:
        return "winrm" if self.connection_combo.currentData() == "winrm" else "ssh"

    def _on_connection(self) -> None:
        connection = self._connection()
        ssh = connection == "ssh"
        self.agent_check.setEnabled(ssh)
        if not ssh:
            self.agent_check.setChecked(False)
        for widget in (self.choose_ca_button, self.clear_ca_button, self.auth_combo):
            widget.setEnabled(not ssh)
        self.port_spin.setSpecialValueText(f"padrão ({DEFAULT_PORTS[connection]})")

    def _status(self, text: str, *, ok: bool = False) -> None:
        self.status_label.setText(text)
        self.status_label.setStyleSheet(OK_STYLE if ok else ERROR_STYLE)

    def _set_ca(self, pem: str | None) -> None:
        self._ca_pem = pem
        self.ca_label.setText(CA_LOADED if pem else CA_NONE)

    def _pick_ca(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Arquivo de CA (PEM)")
        if path:
            self.set_ca_file(Path(path))

    def set_ca_file(self, path: Path) -> None:
        """Read the PEM text of the CA (bounded); validity is checked when saving."""
        try:
            if path.stat().st_size > MAX_PEM_BYTES:
                raise OSError("too large")
            self._set_ca(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError):
            self._status(CA_UNREADABLE)

    # ------------------------------------------------------------------ actions

    def _settings(self) -> RemoteSettings:
        return RemoteSettings(
            connection=self._connection(),
            host=self.host_edit.text().strip(),
            user=self.user_edit.text(),
            port=self.port_spin.value() or None,
            ssh_agent=self.agent_check.isChecked(),
            winrm_ca_pem=self._ca_pem,
            winrm_auth="kerberos" if self.auth_combo.currentData() == "kerberos" else "negotiate",
        )

    def save(self) -> None:
        try:
            save_settings(self._dir, self._asset.id, self._settings())
        except ValidationError:
            self._status(INVALID_TEXT)
            return
        except ClientError as exc:
            self._status(client_error_text(exc))
            return
        self.saved.emit()
        self.accept()

    def remove(self) -> None:
        try:
            remove_settings(self._dir, self._asset.id)
        except ClientError as exc:
            self._status(client_error_text(exc))
            return
        self.saved.emit()
        self.accept()
