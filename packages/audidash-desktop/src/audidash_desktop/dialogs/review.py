"""Pre-run confirmation: permissions summary for every tier, full source review for community.

Everything shown is plain text; sources are escaped by ``render_source`` (as in the CLI) and the
bytes shown are the ones the caller already checked against the manifest hashes.
"""

from audidash_core.catalog import CatalogEntry, Trust
from audidash_core.cli_format import clean_line, has_invisible_chars, render_source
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
from audidash_desktop.pages.catalog import (
    TROJAN_BANNER,
    TRUNCATED_MARK,
    TRUST_LABELS,
    cap_for_display,
    format_details,
)
from audidash_desktop.theme import ThemeTokens
from audidash_desktop.widgets.code_view import CodeView

ETHICAL_NOTICE = (
    "AVISO: use o AudiDashboard apenas em infraestrutura que você está autorizado a auditar. "
    "Varreduras não autorizadas podem ser ilegais."
)
OVERSIZE_BANNER = (
    "Algum arquivo é grande demais para ser revisado por completo aqui (limite de 512 KiB "
    "por arquivo): este plugin não pode ser executado."
)
ADDRESS_CHANGED = (
    "O endereço deste ativo mudou no servidor: era {before}, agora é {now}. Só execute se você "
    "sabe o motivo da mudança."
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
        *,
        target: str = "",
        target_before: str | None = None,
    ) -> None:
        super().__init__(parent)
        self.entry = entry
        self.setWindowTitle("Confirmar execução")
        self.resize(820, 620)
        self.notice_label = plain_label(ETHICAL_NOTICE)
        self.trust_label = plain_label(f"Confiança: {TRUST_LABELS[entry.trust]}")
        self.target_label = plain_label(clean_line(f"Alvo: {target}"))
        self.target_label.setVisible(bool(target))
        self.address_banner = plain_label(
            clean_line(ADDRESS_CHANGED.format(before=target_before, now=target))
        )
        self.address_banner.setStyleSheet(
            _BANNER_STYLE.format(
                bg=tokens.error_bg, fg=tokens.error_text, border=tokens.error_border
            )
        )
        self.address_banner.setVisible(target_before is not None)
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
        self.oversize_banner = plain_label(OVERSIZE_BANNER)
        self.oversize_banner.setStyleSheet(self.trojan_banner.styleSheet())
        self.oversize_banner.hide()
        self._oversize = False
        self.code_view: CodeView | None = None
        self.review_check: QCheckBox | None = None

        self.run_button = QPushButton("Executar")
        self.cancel_button = QPushButton("Cancelar")
        self.run_button.clicked.connect(self.accept)
        self.cancel_button.clicked.connect(self.reject)

        layout = QVBoxLayout(self)
        layout.addWidget(self.notice_label)
        layout.addWidget(self.trust_label)
        layout.addWidget(self.target_label)
        layout.addWidget(self.address_banner)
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
        layout.addWidget(self.oversize_banner)
        shown, cut = cap_for_display(files)
        self._oversize = bool(cut)
        self.oversize_banner.setVisible(self._oversize)
        self.code_view = CodeView(self.entry.manifest.runtime.value, tokens)
        parts = []
        for rel, data in shown.items():
            parts.append(render_source({rel: data}))
            if rel in cut:
                parts.append(TRUNCATED_MARK)
        self.code_view.setPlainText(chr(10).join(parts))
        layout.addWidget(self.code_view, 2)
        self.review_check = QCheckBox(REVIEW_CHECK_TEXT)
        # An unreviewable (truncated) source can never be confirmed.
        self.review_check.setEnabled(not self._oversize)
        self.review_check.toggled.connect(
            lambda on: self.run_button.setEnabled(on and not self._oversize)
        )
        layout.addWidget(self.review_check)
        self.run_button.setEnabled(False)

    def reviewed(self) -> bool:
        """True when the run may proceed (community plugins need the explicit tick)."""
        if self._oversize:
            return False
        return self.review_check is None or self.review_check.isChecked()

    def accept(self) -> None:
        if not self.reviewed():
            return
        super().accept()
