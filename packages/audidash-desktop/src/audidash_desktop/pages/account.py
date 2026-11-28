"""Conta page: enrolment/session status, enrol, login and verified-allowlist sync."""

from pathlib import Path

from audidash_core.client import service
from audidash_core.client.config import default_config_dir
from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QGroupBox,
    QHBoxLayout,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from audidash_desktop.dialogs.common import plain_label, show_error
from audidash_desktop.dialogs.enroll import EnrollDialog
from audidash_desktop.dialogs.login import LoginDialog
from audidash_desktop.workers import run_in_thread

NOT_ENROLLED = "Dispositivo não cadastrado"
ALREADY_ENROLLED_HINT = (
    "Este dispositivo já está cadastrado. Para substituir a identidade use a linha de comando: "
    "audidash enroll --force."
)
DATE_FORMAT = "%d/%m/%Y %H:%M"


class AccountPage(QWidget):
    synced = Signal()

    def __init__(self, directory: Path | None = None, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._dir = directory if directory is not None else default_config_dir()
        self._dialogs: list[QWidget] = []
        self.last_error: str | None = None
        self._syncing = False
        title = plain_label("Conta")
        title.setObjectName("pageTitle")
        self.status_label = plain_label()
        self.device_label = plain_label()
        self.dashboard_label = plain_label()
        self.session_label = plain_label()
        self.message_label = plain_label()
        self.enroll_hint = plain_label()
        self.enroll_button = QPushButton("Cadastrar dispositivo…")
        self.login_button = QPushButton("Entrar…")
        self.sync_button = QPushButton("Sincronizar plugins verificados")
        self.enroll_button.clicked.connect(self.open_enroll)
        self.login_button.clicked.connect(self.open_login)
        self.sync_button.clicked.connect(self.sync_verified)

        buttons = QHBoxLayout()
        for button in (self.enroll_button, self.login_button, self.sync_button):
            buttons.addWidget(button)
        buttons.addStretch(1)
        layout = QVBoxLayout(self)
        layout.addWidget(title)
        for label in (self.status_label, self.device_label, self.dashboard_label):
            layout.addWidget(label)
        layout.addWidget(self.session_label)
        layout.addLayout(buttons)
        layout.addWidget(self.enroll_hint)
        layout.addWidget(self.message_label)
        self._layout = layout
        layout.addStretch(1)
        self.refresh_status()

    def add_section(self, title: str, widget: QWidget) -> None:
        """Append a titled section (e.g. Configurações) below the account actions."""
        box = QGroupBox(title)
        inner = QVBoxLayout(box)
        inner.addWidget(widget)
        self._layout.insertWidget(self._layout.count() - 1, box)

    # ------------------------------------------------------------------ status

    def refresh_status(self) -> None:
        status = service.session_status(self._dir)  # local files only, never raises
        self.login_button.setEnabled(status.enrolled)
        # Replacing an identity (--force) is deliberately CLI-only: no force path in the GUI.
        self.enroll_button.setEnabled(not status.enrolled)
        hint = ALREADY_ENROLLED_HINT if status.enrolled else ""
        self.enroll_hint.setText(hint)
        self.enroll_hint.setVisible(bool(hint))
        self.enroll_button.setToolTip(hint)
        self.sync_button.setEnabled(status.enrolled and not self._syncing)
        if not status.enrolled:
            self.status_label.setText(NOT_ENROLLED)
            self.device_label.setText("")
            self.dashboard_label.setText("")
            self.session_label.setText("")
            return
        self.status_label.setText("Dispositivo cadastrado")
        self.device_label.setText(f"Dispositivo: {status.device_id or ''}")
        self.dashboard_label.setText(f"Painel: {status.dashboard_url or ''}")
        if status.token_valid_until is None:
            self.session_label.setText("Sessão expirada ou não iniciada — faça login")
        else:
            until = status.token_valid_until.strftime(DATE_FORMAT)
            self.session_label.setText(f"Sessão válida até {until}")

    # ------------------------------------------------------------------ actions

    def _open_dialog(self, dialog: EnrollDialog | LoginDialog) -> None:
        self._dialogs.append(dialog)
        dialog.finished.connect(lambda _r, d=dialog: self._forget(d))
        dialog.open()

    def _forget(self, dialog: QWidget) -> None:
        if dialog in self._dialogs:
            self._dialogs.remove(dialog)
        dialog.deleteLater()

    def open_enroll(self) -> EnrollDialog:
        # The page-level hook still runs if the dialog was closed while the call was running.
        dialog = EnrollDialog(self._dir, self, on_success=self.refresh_status)
        self._open_dialog(dialog)
        return dialog

    def open_login(self) -> LoginDialog:
        dialog = LoginDialog(self._dir, self, on_success=self.refresh_status)
        self._open_dialog(dialog)
        return dialog

    def _show_error(self, text: str) -> QMessageBox:
        return show_error(self, text)

    def sync_verified(self) -> None:
        if self._syncing:
            return
        self._syncing = True
        self.sync_button.setEnabled(False)
        self.message_label.setText("Sincronizando…")
        run_in_thread(
            service.sync_verified,
            directory=self._dir,
            on_ok=self._on_synced,
            on_err=self._on_sync_failed,
        )

    def _on_synced(self, hashes: object) -> None:
        self._syncing = False
        count = len(hashes) if isinstance(hashes, frozenset) else 0
        self.message_label.setText(f"{count} plugin(s) verificado(s) sincronizado(s).")
        self.last_error = None
        self.refresh_status()
        self.synced.emit()

    def _on_sync_failed(self, message: str) -> None:
        self._syncing = False
        self.last_error = message
        self.message_label.setText(message)
        self.refresh_status()
        self._show_error(message)
