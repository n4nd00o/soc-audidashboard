"""Alvos page: the server's assets (loaded off the GUI thread), shown as plain text."""

from audidash_core.cli_format import clean_line
from PySide6.QtCore import Qt
from PySide6.QtGui import QShowEvent
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from audidash_desktop.assets_model import AssetsModel
from audidash_desktop.dialogs.common import plain_label

HEADERS = ["Nome", "Endereço", "Tipo", "Criticidade"]
CRITICALITY_LABELS = {"low": "Baixa", "medium": "Média", "high": "Alta"}


def _item(text: str) -> QTableWidgetItem:
    item = QTableWidgetItem(clean_line(text))
    item.setFlags(Qt.ItemFlag.ItemIsSelectable | Qt.ItemFlag.ItemIsEnabled)
    return item


class TargetsPage(QWidget):
    def __init__(self, model: AssetsModel, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.model = model
        title = plain_label("Alvos")
        title.setObjectName("pageTitle")
        self.refresh_button = QPushButton("Atualizar")
        self.refresh_button.clicked.connect(self.model.refresh)
        self.message_label = plain_label()
        self.table = QTableWidget(0, len(HEADERS))
        self.table.setHorizontalHeaderLabels(HEADERS)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setAccessibleName("Alvos do servidor")

        header = QHBoxLayout()
        header.addWidget(title)
        header.addStretch(1)
        header.addWidget(self.refresh_button)
        layout = QVBoxLayout(self)
        layout.addLayout(header)
        layout.addWidget(self.message_label)
        layout.addWidget(self.table, 1)
        self.model.changed.connect(self._render)
        self._render()

    def showEvent(self, event: QShowEvent) -> None:  # noqa: N802 - Qt override
        super().showEvent(event)
        if not self.model.loaded:
            self.model.refresh()

    def _render(self) -> None:
        self.refresh_button.setEnabled(not self.model.loading)
        self.message_label.setText(self.model.message or "")
        self.message_label.setVisible(bool(self.model.message))
        assets = self.model.assets
        self.table.setRowCount(len(assets))
        for row, asset in enumerate(assets):
            values = [
                asset.name,
                asset.address or "-",
                asset.asset_type.value,
                CRITICALITY_LABELS.get(asset.criticality.value, asset.criticality.value),
            ]
            for col, value in enumerate(values):
                self.table.setItem(row, col, _item(value))
