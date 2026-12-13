"""Login dialog: username, password and TOTP, or a one-time code from the dashboard (SSO).

The call runs in a worker thread; secrets leave the widgets as soon as they are read."""

from collections.abc import Callable
from pathlib import Path

from audidash_core.client import service
from PySide6.QtCore import QRegularExpression, Signal
from PySide6.QtGui import QRegularExpressionValidator
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from audidash_desktop.dialogs.common import ERROR_STYLE, plain_label
from audidash_desktop.workers import run_in_thread

TOTP_LENGTH = 6


class LoginDialog(QDialog):
    logged_in = Signal()

    def __init__(
        self,
        directory: Path,
        parent: QWidget | None = None,
        on_success: Callable[[], None] | None = None,
    ) -> None:
        super().__init__(parent)
        self._dir = directory
        self._on_success = on_success
        self.setWindowTitle("Entrar")
        self.username_edit = QLineEdit()
        self.password_edit = QLineEdit()
        self.password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.totp_edit = QLineEdit()
        # Not undoable once cleared, and never echoed back when the field is re-entered.
        self.totp_edit.setEchoMode(QLineEdit.EchoMode.PasswordEchoOnEdit)
        self.totp_edit.setMaxLength(TOTP_LENGTH)
        self.totp_edit.setValidator(
            QRegularExpressionValidator(QRegularExpression(rf"\d{{0,{TOTP_LENGTH}}}"))
        )
        self.code_edit = QLineEdit()
        self.code_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.code_edit.setMaxLength(32)
        self.code_edit.setPlaceholderText("XXXX-XXXX (dashboard › Acesso pela CLI)")
        self.error_label = plain_label()
        self.error_label.setStyleSheet(ERROR_STYLE)
        self.submit_button = QPushButton("Entrar")
        self.submit_button.clicked.connect(self.submit)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Cancel)
        buttons.rejected.connect(self.reject)
        buttons.addButton(self.submit_button, QDialogButtonBox.ButtonRole.AcceptRole)

        form = QFormLayout()
        form.addRow("Usuário", self.username_edit)
        form.addRow("Senha", self.password_edit)
        form.addRow("Código TOTP (6 dígitos)", self.totp_edit)
        form.addRow(plain_label("Ou, com conta corporativa (SSO):"))
        form.addRow("Código de login", self.code_edit)
        layout = QVBoxLayout(self)
        layout.addLayout(form)
        layout.addWidget(self.error_label)
        layout.addWidget(buttons)

    def submit(self) -> None:
        code = self.code_edit.text().strip()
        self.code_edit.clear()
        if code:
            self.password_edit.clear()
            self.totp_edit.clear()
            self._start(service.login_with_code, code)
            return
        username = self.username_edit.text().strip()
        password = self.password_edit.text()
        totp = self.totp_edit.text()
        # Secrets leave the widgets as soon as they are captured, whatever the outcome.
        self.password_edit.clear()
        self.totp_edit.clear()
        if not username or not password or len(totp) != TOTP_LENGTH:
            self.error_label.setText("Informe usuário, senha e o código TOTP de 6 dígitos.")
            return
        self._start(service.login, username, password, totp)

    def _start(self, call: Callable[..., object], *args: str) -> None:
        self.error_label.setText("")
        self.submit_button.setEnabled(False)
        run_in_thread(call, *args, directory=self._dir, on_ok=self._on_ok, on_err=self._on_err)

    def _on_ok(self, _grant: object) -> None:
        if self._on_success is not None:
            # Page-level hook first: it must run even if this dialog was closed (and destroyed)
            # while the call was running; the workers drop the RuntimeError the widgets raise then.
            self._on_success()
        self.submit_button.setEnabled(True)
        self.logged_in.emit()
        self.accept()

    def _on_err(self, message: str) -> None:
        self.submit_button.setEnabled(True)
        self.error_label.setText(message)
