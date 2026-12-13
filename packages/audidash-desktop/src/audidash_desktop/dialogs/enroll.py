"""Two-step enrolment wizard.

Step 1 fetches the server CA (no secret involved) and either compares it with the fingerprint
the user typed or asks for an explicit "insecure first contact" confirmation. Only then does
step 2 accept the enrolment token. Editing any step-1 field discards the verification.
"""

import hmac
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from audidash_core.client import identity, invite, service
from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from audidash_desktop.dialogs.common import ERROR_STYLE, OK_STYLE, plain_label
from audidash_desktop.workers import run_in_thread

MISMATCH_TEXT = "Impressão digital diferente — possível interceptação. O token NÃO foi enviado."
BAD_FINGERPRINT_TEXT = "A impressão digital deve ter 64 caracteres hexadecimais (SHA-256)."
BAD_URL_TEXT = "As URLs do painel e da API devem usar https:// e não conter credenciais."
BAD_NAME_TEXT = "O nome do dispositivo deve ter de 1 a 128 caracteres imprimíveis."
CONFIRM_TEXT = (
    "Confirmo que conferi esta impressão digital com o administrador (primeiro contato inseguro)"
)


@dataclass(frozen=True)
class _Verified:
    """Snapshot taken when the CA was fetched; step 2 only ever uses this, not live fields."""

    dashboard_url: str
    api_url: str
    device_name: str
    ca_pem: str
    fingerprint: str
    secure: bool


class EnrollDialog(QDialog):
    enrolled = Signal()

    def __init__(
        self,
        directory: Path,
        parent: QWidget | None = None,
        on_success: Callable[[], None] | None = None,
    ) -> None:
        super().__init__(parent)
        self._dir = directory
        self._on_success = on_success
        self._verified: _Verified | None = None
        self._generation = 0
        self.setWindowTitle("Cadastrar dispositivo")
        self._stack = QStackedWidget()
        self._stack.addWidget(self._build_step1())
        self._stack.addWidget(self._build_step2())
        layout = QVBoxLayout(self)
        layout.addWidget(self._stack)
        for edit in (self.dashboard_edit, self.api_edit, self.name_edit, self.fingerprint_edit):
            edit.textChanged.connect(self._invalidate)
        self.confirm_box.toggled.connect(self._update_next)

    # ------------------------------------------------------------------ UI

    def _build_step1(self) -> QWidget:
        page = QWidget()
        self.dashboard_edit = QLineEdit()
        self.dashboard_edit.setPlaceholderText("https://painel.exemplo.org")
        self.api_edit = QLineEdit()
        self.api_edit.setPlaceholderText("https://api.exemplo.org")
        self.name_edit = QLineEdit()
        self.fingerprint_edit = QLineEdit()
        self.fingerprint_edit.setPlaceholderText("SHA-256 da CA (opcional, recomendado)")
        self.invite_edit = QLineEdit()
        self.invite_edit.setEchoMode(QLineEdit.EchoMode.Password)  # carries the token
        self.invite_edit.setPlaceholderText("Cole o convite do painel (Dispositivos)")
        self.use_invite_button = QPushButton("Usar convite")
        self.use_invite_button.clicked.connect(self.apply_invite)
        self.clear_invite_button = QPushButton("Limpar convite")
        self.clear_invite_button.clicked.connect(self.clear_invite)
        self.invite_status = plain_label()
        self.verify_button = QPushButton("Verificar servidor")
        self.verify_button.clicked.connect(self.verify_server)
        self.step1_status = plain_label()
        self.fetched_label = plain_label()
        self.fetched_label.hide()
        self.confirm_box = QCheckBox(CONFIRM_TEXT)
        self.confirm_box.hide()
        self.next_button = QPushButton("Avançar")
        self.next_button.setEnabled(False)
        self.next_button.clicked.connect(self._go_step2)

        invite_row = QHBoxLayout()
        invite_row.addWidget(self.invite_edit, 1)
        invite_row.addWidget(self.use_invite_button)
        invite_row.addWidget(self.clear_invite_button)
        form = QFormLayout()
        form.addRow("Convite (recomendado)", invite_row)
        form.addRow(self.invite_status)
        form.addRow(plain_label("Ou preencha à mão:"))
        form.addRow("URL do painel", self.dashboard_edit)
        form.addRow("URL da API", self.api_edit)
        form.addRow("Nome do dispositivo", self.name_edit)
        form.addRow("Impressão digital da CA", self.fingerprint_edit)
        buttons = QHBoxLayout()
        buttons.addWidget(self.verify_button)
        buttons.addStretch(1)
        buttons.addWidget(self.next_button)
        layout = QVBoxLayout(page)
        layout.addLayout(form)
        layout.addWidget(self.step1_status)
        layout.addWidget(self.fetched_label)
        layout.addWidget(self.confirm_box)
        layout.addLayout(buttons)
        return page

    def _build_step2(self) -> QWidget:
        page = QWidget()
        self.token_edit = QLineEdit()
        self.token_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.enroll_button = QPushButton("Cadastrar")
        self.enroll_button.clicked.connect(self.submit)
        back = QPushButton("Voltar")
        back.clicked.connect(lambda: self._stack.setCurrentIndex(0))
        self.step2_status = plain_label()
        form = QFormLayout()
        form.addRow("Token de cadastro", self.token_edit)
        buttons = QHBoxLayout()
        buttons.addWidget(back)
        buttons.addStretch(1)
        buttons.addWidget(self.enroll_button)
        layout = QVBoxLayout(page)
        layout.addLayout(form)
        layout.addWidget(self.step2_status)
        layout.addLayout(buttons)
        return page

    def apply_invite(self) -> None:
        """Fill and lock the step-1 fields and the token from a pasted invite."""
        text = self.invite_edit.text()
        self.invite_edit.clear()  # the invite carries the token: never keep it in the widget
        try:
            parsed = invite.decode(text)
        except invite.InviteError as exc:
            self._set_status(self.invite_status, f"Convite inválido: {exc}.")
            return
        fields = (
            (self.dashboard_edit, parsed.dashboard),
            (self.api_edit, parsed.api),
            (self.name_edit, parsed.name),
            (self.fingerprint_edit, parsed.ca_sha256),
        )
        for edit, value in fields:
            edit.setText(value)
            edit.setReadOnly(True)
        self.token_edit.setText(parsed.token)
        self._set_status(
            self.invite_status, "Convite aplicado. Clique em Verificar servidor.", ok=True
        )

    def clear_invite(self) -> None:
        """Forget an applied invite: unlock and empty the fields, drop the token."""
        for edit in (self.dashboard_edit, self.api_edit, self.name_edit, self.fingerprint_edit):
            edit.setReadOnly(False)
            edit.clear()
        self.token_edit.clear()
        self.invite_edit.clear()
        self.invite_status.setText("")

    def done(self, result: int) -> None:
        """Never keep the token in the widget once the wizard closes, whatever the outcome."""
        self.token_edit.clear()
        self.invite_edit.clear()
        super().done(result)

    @staticmethod
    def _set_status(label: QLabel, text: str, *, ok: bool = False) -> None:
        label.setText(text)
        label.setStyleSheet(OK_STYLE if ok else ERROR_STYLE)

    # ------------------------------------------------------------------ step 1

    def _invalidate(self) -> None:
        self._generation += 1
        self._verified = None
        self.fetched_label.hide()
        self.confirm_box.hide()
        self.confirm_box.setChecked(False)
        self.step1_status.setText("")
        self.verify_button.setEnabled(True)
        self._stack.setCurrentIndex(0)
        self._update_next()

    def _update_next(self) -> None:
        v = self._verified
        self.next_button.setEnabled(v is not None and (v.secure or self.confirm_box.isChecked()))

    def verify_server(self) -> None:
        dashboard = self.dashboard_edit.text().strip()
        api = self.api_edit.text().strip()
        name = self.name_edit.text()
        typed = self.fingerprint_edit.text().strip()
        try:
            dashboard = service.validate_https_url(dashboard, "dashboard URL")
            api = service.validate_https_url(api, "API URL")
        except service.ServiceError:
            self._set_status(self.step1_status, BAD_URL_TEXT)
            return
        try:
            service.validate_device_name(name)
        except service.ServiceError:
            self._set_status(self.step1_status, BAD_NAME_TEXT)
            return
        expected = identity.normalize_fingerprint(typed) if typed else None
        if typed and expected is None:
            self._set_status(self.step1_status, BAD_FINGERPRINT_TEXT)
            return
        self._verified = None
        self._update_next()
        self.verify_button.setEnabled(False)
        self._set_status(self.step1_status, "Buscando a CA do servidor…", ok=True)
        generation = self._generation

        def done(result: object) -> None:
            if generation == self._generation:
                self._on_ca(result, dashboard, api, name, expected)

        def failed(message: str) -> None:
            if generation == self._generation:
                self.verify_button.setEnabled(True)
                self._set_status(self.step1_status, message)

        run_in_thread(service.fetch_server_ca, dashboard, on_ok=done, on_err=failed)

    def _on_ca(
        self, result: object, dashboard: str, api: str, name: str, expected: str | None
    ) -> None:
        self.verify_button.setEnabled(True)
        if not (isinstance(result, tuple) and len(result) == 2):
            self._set_status(self.step1_status, "Resposta inesperada do servidor.")
            return
        ca_pem, fetched = str(result[0]), str(result[1]).lower()
        self.fetched_label.setText(f"Impressão digital da CA do servidor (SHA-256): {fetched}")
        self.fetched_label.show()
        if expected is not None:
            if not hmac.compare_digest(fetched, expected):
                self._set_status(self.step1_status, MISMATCH_TEXT)
                return
            self._verified = _Verified(dashboard, api, name, ca_pem, expected, secure=True)
            self._set_status(self.step1_status, "Impressão digital conferida.", ok=True)
        else:
            self._verified = _Verified(dashboard, api, name, ca_pem, fetched, secure=False)
            self.confirm_box.show()
            self._set_status(
                self.step1_status,
                "Nenhuma impressão digital informada: confira a acima com o administrador.",
            )
        self._update_next()

    def _go_step2(self) -> None:
        if self.next_button.isEnabled():
            self._stack.setCurrentIndex(1)

    # ------------------------------------------------------------------ step 2

    def submit(self) -> None:
        token = self.token_edit.text()
        self.token_edit.clear()  # the secret never lingers in the widget
        v = self._verified
        if v is None or not (v.secure or self.confirm_box.isChecked()):
            self._set_status(self.step2_status, "Verifique o servidor antes de enviar o token.")
            return
        if not token.strip():
            self._set_status(self.step2_status, "Informe o token de cadastro.")
            return
        req = service.EnrollRequest(
            v.dashboard_url, v.api_url, v.device_name, v.fingerprint if v.secure else None
        )
        self.enroll_button.setEnabled(False)
        self._set_status(self.step2_status, "Cadastrando…", ok=True)
        confirmed = None if v.secure else v.fingerprint
        run_in_thread(
            service.enroll,
            req,
            token,
            ca_pem=v.ca_pem,
            directory=self._dir,
            confirmed_fingerprint=confirmed,
            on_ok=self._on_enrolled,
            on_err=self._on_failed,
        )

    def _on_enrolled(self, _result: object) -> None:
        if self._on_success is not None:
            # Page-level hook first: it must run even if this dialog was closed (and destroyed)
            # while the call was running; the workers drop the RuntimeError the widgets raise then.
            self._on_success()
        self.token_edit.clear()
        self.enroll_button.setEnabled(True)
        self.enrolled.emit()
        self.accept()

    def _on_failed(self, message: str) -> None:
        self.token_edit.clear()
        self.enroll_button.setEnabled(True)
        self._set_status(self.step2_status, message)
