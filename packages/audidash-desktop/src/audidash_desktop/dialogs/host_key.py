"""Host key dialogs of a blocked remote run (plain text only, never rich text).

``HostKeyDialog`` asks the user to trust a first-seen SSH host key: the host, port, key type and
SHA-256 fingerprint are shown in a selectable monospace label so they can be compared with the
value the administrator gave out of band. "Cancelar" is the default button. A CHANGED key has no
trust button at all (``HostKeyChangedDialog``): the old key must be removed first.
"""

from audidash_core.cli_format import clean_line
from audidash_core.runner import HostKeyInfo
from PySide6.QtCore import Qt
from PySide6.QtGui import QFontDatabase
from PySide6.QtWidgets import QDialog, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget

from audidash_desktop.dialogs.common import ERROR_STYLE, plain_label

UNKNOWN_TITLE = "Chave de host desconhecida"
UNKNOWN_INTRO = (
    "É a primeira conexão com este alvo. Confira a impressão digital abaixo com o administrador "
    "do servidor antes de confiar: confiar numa chave falsa permite interceptar a conexão."
)
CHANGED_TITLE = "A chave do host mudou"
CHANGED_INTRO = (
    "ATENÇÃO: o alvo apresentou uma chave diferente da confiável. Isto pode ser uma interceptação "
    "(man-in-the-middle). Nada foi enviado ao alvo."
)
CHANGED_HINT = (
    "Se a mudança for legítima, remova a chave antiga em Configurações › Chaves de host "
    "conhecidas e execute novamente."
)


def _endpoint(info: HostKeyInfo) -> str:
    return clean_line(f"{info.host}:{info.port}")


def _facts_label(lines: list[str]) -> QLabel:
    label = plain_label("\n".join(clean_line(line) for line in lines))
    label.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
    label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    label.setWordWrap(True)
    return label


class HostKeyDialog(QDialog):
    """Trust-on-first-use confirmation: accepted only through "Confiar e continuar"."""

    def __init__(self, info: HostKeyInfo, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(UNKNOWN_TITLE)
        self.setModal(True)
        self.fingerprint_label = _facts_label(
            [
                f"Alvo (host fixado na conexão do ativo): {_endpoint(info)}",
                f"Tipo da chave: {info.key_type or 'desconhecido'}",
                f"SHA-256: {info.fingerprint}",
            ]
        )
        self.trust_button = QPushButton("Confiar e continuar")
        self.trust_button.setAutoDefault(False)
        self.cancel_button = QPushButton("Cancelar")
        self.cancel_button.setDefault(True)
        self.trust_button.clicked.connect(self.accept)
        self.cancel_button.clicked.connect(self.reject)
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        buttons.addWidget(self.trust_button)
        buttons.addWidget(self.cancel_button)
        layout = QVBoxLayout(self)
        layout.addWidget(plain_label(UNKNOWN_INTRO))
        layout.addWidget(self.fingerprint_label)
        layout.addLayout(buttons)


class HostKeyChangedDialog(QDialog):
    """Warning for a changed host key: both fingerprints, no way to trust it from here."""

    def __init__(self, info: HostKeyInfo, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(CHANGED_TITLE)
        self.setModal(True)
        intro = plain_label(CHANGED_INTRO)
        intro.setStyleSheet(ERROR_STYLE)
        self.fingerprint_label = _facts_label(
            [
                f"Alvo (host fixado na conexão do ativo): {_endpoint(info)}",
                f"Tipo da chave: {info.key_type or 'desconhecido'}",
                f"Esperada: {info.expected or 'desconhecida'}",
                f"Recebida: {info.fingerprint}",
            ]
        )
        self.hint_label = plain_label(CHANGED_HINT)
        self.close_button = QPushButton("Fechar")
        self.close_button.setDefault(True)
        self.close_button.clicked.connect(self.reject)
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        buttons.addWidget(self.close_button)
        layout = QVBoxLayout(self)
        layout.addWidget(intro)
        layout.addWidget(self.fingerprint_label)
        layout.addWidget(self.hint_label)
        layout.addLayout(buttons)
