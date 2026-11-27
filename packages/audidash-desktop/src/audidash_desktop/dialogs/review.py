"""Pre-run confirmation: permissions summary for every tier, full source review for community.

Everything shown is plain text; sources are escaped by ``render_source`` (as in the CLI) and the
bytes shown are the ones the caller already checked against the manifest hashes.
"""

from audidash_core.catalog import CatalogEntry, Trust
from audidash_core.cli_format import has_invisible_chars, render_source
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QHBoxLayout,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from audidash_desktop.dialogs.common import plain_label
from audidash_desktop.pages.catalog import TROJAN_BANNER, TRUST_LABELS, format_details
from audidash_desktop.theme import ThemeTokens
from audidash_desktop.widgets.code_view import CodeView

ETHICAL_NOTICE = (
    "AVISO: use o AudiDashboard apenas em infraestrutura que você está autorizado a auditar. "
    "Varreduras não autorizadas podem ser ilegais."
)
REVIEW_CHECK_TEXT = "Revisei o código e quero executar"
COMMUNITY_TEXT = (
    "Plugin da comunidade (não revisado pelos mantenedores). Leia todo o código abaixo "
    "antes de executar."
)
_BANNER_STYLE = (
    "background-color: {bg}; color: {fg}; border: 1px solid {border}; "
    "border-radius: 4px; padding: 6px;"
)


class RunConfirmDialog(QDialog):
    """Accepts only via the Run button, which community plugins unlock with the review tick."""

    def __init__(
        self,
        entry: CatalogEntry,
        files: dict[str, bytes] | None,
        tokens: ThemeTokens,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.entry = entry
        self.setWindowTitle("Confirmar execução")
        self.resize(820, 620)
        self.notice_label = plain_label(ETHICAL_NOTICE)
        self.trust_label = plain_label(f"Confiança: {TRUST_LABELS[entry.trust]}")
        self.summary_view = QPlainTextEdit()
        self.summary_view.setReadOnly(True)
        self.summary_view.setPlainText(format_details(entry))
        self.summary_view.setAccessibleName("Resumo de permissões")

        self.trojan_banner = plain_label(TROJAN_BANNER)
        self.trojan_banner.setStyleSheet(
            _BANNER_STYLE.format(
                bg=tokens.error_bg, fg=tokens.error_text, border=tokens.error_border
            )
        )
        self.trojan_banner.hide()
        self.code_view: CodeView | None = None
        self.review_check: QCheckBox | None = None

        self.run_button = QPushButton("Executar")
        self.cancel_button = QPushButton("Cancelar")
        self.run_button.clicked.connect(self.accept)
        self.cancel_button.clicked.connect(self.reject)

        layout = QVBoxLayout(self)
        layout.addWidget(self.notice_label)
        layout.addWidget(self.trust_label)
        layout.addWidget(self.summary_view, 1)
        if entry.trust is Trust.community:
            self._add_review(layout, files or {}, tokens)
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        buttons.addWidget(self.cancel_button)
        buttons.addWidget(self.run_button)
        layout.addLayout(buttons)
        self.cancel_button.setDefault(True)

    def _add_review(
        self, layout: QVBoxLayout, files: dict[str, bytes], tokens: ThemeTokens
    ) -> None:
        layout.addWidget(plain_label(COMMUNITY_TEXT))
        self.trojan_banner.setVisible(has_invisible_chars(files))
        layout.addWidget(self.trojan_banner)
        self.code_view = CodeView(self.entry.manifest.runtime.value, tokens)
        self.code_view.setPlainText(render_source(files))
        layout.addWidget(self.code_view, 2)
        self.review_check = QCheckBox(REVIEW_CHECK_TEXT)
        self.review_check.toggled.connect(self.run_button.setEnabled)
        layout.addWidget(self.review_check)
        self.run_button.setEnabled(False)

    def reviewed(self) -> bool:
        """True when the run may proceed (community plugins need the explicit tick)."""
        return self.review_check is None or self.review_check.isChecked()

    def accept(self) -> None:
        if not self.reviewed():
            return
        super().accept()
