"""Settings section "Chaves de host conhecidas": the SSH host keys the user chose to trust.

Entries can be removed one host at a time ("Remover") or all at once ("Limpar todas", after a
confirmation, which also repairs a damaged file). Host names come from asset addresses, so every
cell is plain text.
"""

from audidash_core.cli_format import clean_line
from audidash_core.client import remote
from audidash_core.client.remote import HostKeyView, RemoteServiceError
from audidash_core.remote.hostkeys import HostKeyStore
from PySide6.QtCore import Qt
from PySide6.QtGui import QShowEvent
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from audidash_desktop.dialogs.common import ERROR_STYLE, plain_label

HEADERS = ["Host", "Porta", "Tipo", "Impressão digital (SHA-256)"]
CLEAR_QUESTION = (
    "Remover TODAS as chaves de host conhecidas? Cada alvo será tratado como novo e pedirá "
    "confirmação da impressão digital na próxima conexão."
)


def _item(text: str) -> QTableWidgetItem:
    item = QTableWidgetItem(clean_line(text))
    item.setFlags(Qt.ItemFlag.ItemIsSelectable | Qt.ItemFlag.ItemIsEnabled)
    return item


class HostKeysSection(QWidget):
    def __init__(self, store: HostKeyStore | None = None, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._store = store if store is not None else HostKeyStore()
        self._views: list[HostKeyView] = []
        self.message_label = plain_label()
        self.message_label.setStyleSheet(ERROR_STYLE)
        self.table = QTableWidget(0, len(HEADERS))
        self.table.setHorizontalHeaderLabels(HEADERS)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setAccessibleName("Chaves de host conhecidas")
        self.remove_button = QPushButton("Remover")
        self.clear_button = QPushButton("Limpar todas")
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        buttons.addWidget(self.remove_button)
        buttons.addWidget(self.clear_button)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(plain_label("Chaves de host conhecidas"))
        layout.addWidget(self.message_label)
        layout.addWidget(self.table)
        layout.addLayout(buttons)
        self.table.itemSelectionChanged.connect(self._update_buttons)
        self.remove_button.clicked.connect(self.remove_selected)
        self.clear_button.clicked.connect(self.clear_all)
        self.refresh()

    def showEvent(self, event: QShowEvent) -> None:  # noqa: N802 - Qt override
        super().showEvent(event)
        self.refresh()

    def refresh(self) -> None:
        try:
            self._views = remote.list_host_keys(self._store)
            self._show_message("")
        except RemoteServiceError as exc:
            self._views = []
            self._show_message(str(exc))
        self.table.setRowCount(len(self._views))
        for row, view in enumerate(self._views):
            values = [view.host, str(view.port), view.key_type, view.fingerprint]
            for col, value in enumerate(values):
                self.table.setItem(row, col, _item(value))
        self._update_buttons()

    def _show_message(self, text: str) -> None:
        self.message_label.setText(clean_line(text))
        self.message_label.setVisible(bool(text))

    def _selected(self) -> HostKeyView | None:
        selection = self.table.selectionModel()
        rows = selection.selectedRows() if selection is not None else []
        index = rows[0].row() if rows else -1
        return self._views[index] if 0 <= index < len(self._views) else None

    def _update_buttons(self) -> None:
        self.remove_button.setEnabled(self._selected() is not None)

    def remove_selected(self) -> None:
        view = self._selected()
        if view is None:
            return
        try:
            remote.forget_host_key(view.host, view.port, store=self._store)
        except RemoteServiceError as exc:
            self._show_message(str(exc))
            return
        self.refresh()

    def clear_all(self) -> None:
        answer = QMessageBox.question(
            self,
            "Limpar chaves de host",
            CLEAR_QUESTION,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            remote.reset_host_keys(store=self._store)
        except RemoteServiceError as exc:
            self._show_message(str(exc))
            return
        self.refresh()
