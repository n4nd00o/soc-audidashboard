"""Catálogo page: plugin list with trust badges, details and escaped source review.

The catalog (a shared ``CatalogModel``) is loaded on the GUI thread: it is fast local IO and
involves no network.
Every plugin-derived string is rendered as plain text (never rich text).
"""

import hashlib
from pathlib import Path

from audidash_core.catalog import CatalogEntry, Trust
from audidash_core.cli_format import (
    clean_line,
    has_invisible_chars,
    render_source,
)
from audidash_core.manifest import PluginManifest
from PySide6.QtCore import QSettings, Qt
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from audidash_desktop.catalog_model import CatalogModel
from audidash_desktop.theme import ThemeMode, ThemeTokens
from audidash_desktop.widgets.code_view import CodeView

HEADERS = ["ID", "Versão", "Confiança", "Runtime", "Alvos"]
EMPTY_TEXT = "Nenhum diretório de plugins encontrado"
TRUST_LABELS: dict[Trust, str] = {
    Trust.official: "Oficial",
    Trust.verified: "Verificado",
    Trust.community: "Comunidade",
}
TROJAN_BANNER = (
    "ATENÇÃO: o código contém caracteres Unicode invisíveis ou de direção de texto "
    "(exibidos escapados como \\uXXXX); o código pode se comportar de forma diferente "
    "do que parece (CVE-2021-42574)."
)
STALE_HINT = "Lista de plugins verificados desatualizada — sincronize na aba Conta"
TRUNCATED_MARK = "[arquivo truncado na visualização]"
MAX_DISPLAY_BYTES = 512 * 1024
INTEGRITY_BANNER = "Atenção: arquivos diferentes do manifesto — o plugin não será executado."
TRUNCATED_BANNER = (
    "Arquivo acima de 512 KiB: truncado na visualização. A integridade completa de todos os "
    "arquivos é conferida antes de executar."
)
TRUNCATED_COMMUNITY_BANNER = (
    "Arquivo acima de 512 KiB: truncado na visualização. Plugins da comunidade precisam ser "
    "revisados por completo — o plugin não será executado."
)

_BANNER_STYLE = (
    "background-color: {bg}; color: {fg}; border: 1px solid {border}; "
    "border-radius: 4px; padding: 6px;"
)


def _plain_label(text: str = "") -> QLabel:
    label = QLabel(text)
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setWordWrap(True)
    return label


def _item(text: str) -> QTableWidgetItem:
    item = QTableWidgetItem(clean_line(text))
    item.setFlags(Qt.ItemFlag.ItemIsSelectable | Qt.ItemFlag.ItemIsEnabled)
    return item


def badge_color(tokens: ThemeTokens, trust: Trust) -> str:
    """Theme colour of a trust badge (always shown next to the PT-BR text label)."""
    return {
        Trust.official: tokens.band_low,
        Trust.verified: tokens.accent,
        Trust.community: tokens.band_moderate,
    }[trust]


def format_details(entry: CatalogEntry) -> str:
    """PT-BR plain-text summary of a manifest, including permissions and parameters."""
    m = entry.manifest
    lines = [
        f"ID: {m.id}",
        f"Nome: {clean_line(m.name)}",
        f"Versão: {m.version}",
        f"Confiança: {TRUST_LABELS[entry.trust]}",
        f"Autor: {clean_line(m.author)}",
        f"Licença: {clean_line(m.license)}",
        f"Runtime: {m.runtime.value}",
        f"Execução: {m.execution.value}",
        f"Conexão: {m.connection.value}",
        f"Alvos: {', '.join(t.value for t in m.targets)}",
        f"Descrição: {clean_line(m.description)}",
        "",
        "Permissões:",
        *(f"  - {clean_line(p)}" for p in m.permissions),
    ]
    if m.parameters:
        lines += ["", "Parâmetros:"]
        lines += [
            f"  {clean_line(name)} ({spec.type}): {clean_line(spec.description)}"
            for name, spec in m.parameters.items()
        ]
    return "\n".join(lines)


class CatalogPage(QWidget):
    def __init__(
        self, settings: QSettings, mode: ThemeMode = "dark", model: CatalogModel | None = None
    ) -> None:
        super().__init__()
        self._tokens = ThemeTokens.for_mode(mode)
        self._entries: list[CatalogEntry] = []
        self._build_ui()
        self.model = model if model is not None else CatalogModel(settings, self)
        self.model.changed.connect(self._render)
        if model is None:
            self.model.reload()
        else:
            self._render()

    # ------------------------------------------------------------------ UI

    def _build_ui(self) -> None:
        title = _plain_label("Catálogo")
        title.setObjectName("pageTitle")
        self.dir_label = _plain_label()
        self.choose_button = QPushButton("Escolher diretório de plugins…")
        self.choose_button.clicked.connect(self._choose_dir)
        self.empty_label = _plain_label(EMPTY_TEXT)
        self.stale_label = _plain_label(STALE_HINT)
        self.stale_label.hide()

        header = QHBoxLayout()
        header.addWidget(title)
        header.addStretch(1)
        header.addWidget(self.choose_button)

        self.table = QTableWidget(0, len(HEADERS))
        self.table.setHorizontalHeaderLabels(HEADERS)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setAccessibleName("Lista de plugins")
        self.table.itemSelectionChanged.connect(self._on_selection)

        self.details_view = QPlainTextEdit()
        self.details_view.setReadOnly(True)
        self.details_view.setAccessibleName("Detalhes do plugin")

        self.trojan_banner = _plain_label(TROJAN_BANNER)
        self.integrity_banner = _plain_label(INTEGRITY_BANNER)
        self.truncated_banner = _plain_label(TRUNCATED_BANNER)
        self.trojan_banner.hide()
        self.integrity_banner.hide()
        self.truncated_banner.hide()
        self.code_view = CodeView("python", self._tokens)
        code_tab = QWidget()
        code_layout = QVBoxLayout(code_tab)
        code_layout.setContentsMargins(0, 0, 0, 0)
        code_layout.addWidget(self.integrity_banner)
        code_layout.addWidget(self.truncated_banner)
        code_layout.addWidget(self.trojan_banner)
        code_layout.addWidget(self.code_view, 1)

        self.tabs = QTabWidget()
        self.tabs.addTab(self.details_view, "Detalhes")
        self.tabs.addTab(code_tab, "Código")

        self.content = QSplitter(Qt.Orientation.Horizontal)
        self.content.addWidget(self.table)
        self.content.addWidget(self.tabs)
        self.content.setStretchFactor(0, 2)
        self.content.setStretchFactor(1, 3)

        layout = QVBoxLayout(self)
        layout.addLayout(header)
        layout.addWidget(self.dir_label)
        layout.addWidget(self.empty_label)
        layout.addWidget(self.stale_label)
        layout.addWidget(self.content, 1)
        self._style_banners()

    def _style_banners(self) -> None:
        t = self._tokens
        style = _BANNER_STYLE.format(bg=t.error_bg, fg=t.error_text, border=t.error_border)
        self.trojan_banner.setStyleSheet(style)
        self.integrity_banner.setStyleSheet(style)
        self.truncated_banner.setStyleSheet(style)

    def set_theme(self, mode: ThemeMode) -> None:
        self._tokens = ThemeTokens.for_mode(mode)
        self._style_banners()
        self._paint_badges()
        self._on_selection()

    # ---------------------------------------------------------------- data

    def reload(self) -> None:
        self.model.reload()

    def _render(self) -> None:
        directory = self.model.directory
        has_dir = directory is not None
        self.empty_label.setVisible(not has_dir)
        self.content.setVisible(has_dir)
        self.dir_label.setVisible(has_dir)
        self.stale_label.hide()
        self.table.setRowCount(0)
        self._entries = []
        self._clear_details()
        if directory is None:
            return
        self.dir_label.setText(f"Diretório de plugins: {directory}")
        self.stale_label.setVisible(self.model.stale)
        self._entries = list(self.model.entries)
        self.table.setRowCount(len(self._entries))
        for row, entry in enumerate(self._entries):
            m = entry.manifest
            values = [
                m.id,
                m.version,
                TRUST_LABELS[entry.trust],
                m.runtime.value,
                ", ".join(t.value for t in m.targets),
            ]
            for col, value in enumerate(values):
                self.table.setItem(row, col, _item(value))
        self._paint_badges()

    def _badge_color(self, trust: Trust) -> str:
        return badge_color(self._tokens, trust)

    def _paint_badges(self) -> None:
        for row, entry in enumerate(self._entries):
            item = self.table.item(row, 2)
            if item is not None:
                item.setForeground(QBrush(QColor(self._badge_color(entry.trust))))

    def set_plugins_dir(self, path: Path) -> None:
        self.model.set_plugins_dir(path)

    def _choose_dir(self) -> None:
        chosen = QFileDialog.getExistingDirectory(self, "Escolher diretório de plugins")
        if chosen:
            self.set_plugins_dir(Path(chosen))

    # ----------------------------------------------------------- selection

    def _clear_details(self) -> None:
        self.details_view.clear()
        self.code_view.clear()
        self.trojan_banner.hide()
        self.integrity_banner.hide()
        self.truncated_banner.hide()

    def _on_selection(self) -> None:
        model = self.table.selectionModel()
        rows = model.selectedRows() if model is not None else []
        if not rows or rows[0].row() >= len(self._entries):
            self._clear_details()
            return
        entry = self._entries[rows[0].row()]
        self.details_view.setPlainText(format_details(entry))
        self._show_source(entry)

    def _show_source(self, entry: CatalogEntry) -> None:
        self.code_view.set_language(entry.manifest.runtime.value, self._tokens)
        try:
            files, truncated = read_for_display(entry)
        except OSError as exc:
            self.code_view.setPlainText(clean_line(f"Não foi possível ler o código: {exc}"))
            self.integrity_banner.show()
            self.trojan_banner.hide()
            self.truncated_banner.hide()
            return
        self.integrity_banner.setVisible(not integrity_ok(entry.manifest, files, truncated))
        # Only a community review needs the whole source; other tiers are just cut in the view.
        self.truncated_banner.setText(
            TRUNCATED_COMMUNITY_BANNER if entry.trust is Trust.community else TRUNCATED_BANNER
        )
        self.truncated_banner.setVisible(bool(truncated))
        self.trojan_banner.setVisible(has_invisible_chars(files))
        parts = []
        for rel, data in files.items():
            parts.append(render_source({rel: data}))
            if rel in truncated:
                parts.append(TRUNCATED_MARK)
        self.code_view.setPlainText(chr(10).join(parts))


def cap_for_display(files: dict[str, bytes]) -> tuple[dict[str, bytes], set[str]]:
    """Each file capped at MAX_DISPLAY_BYTES; returns (capped files, names that were cut)."""
    capped = {rel: data[:MAX_DISPLAY_BYTES] for rel, data in files.items()}
    return capped, {rel for rel, data in files.items() if len(data) > MAX_DISPLAY_BYTES}


def integrity_ok(manifest: PluginManifest, files: dict[str, bytes], truncated: set[str]) -> bool:
    """``files`` (from ``read_for_display``) are exactly the manifest's, each matching its
    sha256; the ``truncated`` ones cannot be hashed here and are left to the runner, which
    verifies every file in full before running."""
    return files.keys() == manifest.files.keys() and all(
        hashlib.sha256(files[rel]).hexdigest() == expected
        for rel, expected in manifest.files.items()
        if rel not in truncated
    )


def read_for_display(entry: CatalogEntry) -> tuple[dict[str, bytes], set[str]]:
    """Manifest-listed files, each capped at MAX_DISPLAY_BYTES; returns (files, truncated).

    Bounded reads, so a huge plugin file can never freeze the GUI thread."""
    files: dict[str, bytes] = {}
    truncated: set[str] = set()
    for rel in sorted(entry.manifest.files):
        with (entry.path / rel).open("rb") as handle:
            data = handle.read(MAX_DISPLAY_BYTES + 1)
        if len(data) > MAX_DISPLAY_BYTES:
            data = data[:MAX_DISPLAY_BYTES]
            truncated.add(rel)
        files[rel] = data
    return files, truncated
