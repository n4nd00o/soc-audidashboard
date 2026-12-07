"""Alvos page: the server's assets (loaded off the GUI thread), shown as plain text."""

from audidash_core.cli_format import clean_line
from audidash_core.client import cloud
from audidash_core.client.api import AssetInfo
from audidash_core.client.config import ClientError
from audidash_core.client.remote_targets import get_settings
from audidash_core.cloud.targets import CloudAddressChanged, check_address
from PySide6.QtCore import Qt
from PySide6.QtGui import QShowEvent
from PySide6.QtWidgets import (
    QAbstractItemView,
    QDialog,
    QHBoxLayout,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from audidash_desktop.assets_model import AssetsModel
from audidash_desktop.dialogs.cloud_target import CloudTargetDialog
from audidash_desktop.dialogs.common import plain_label
from audidash_desktop.dialogs.credentials import CredentialsDialog
from audidash_desktop.dialogs.remote_target import RemoteTargetDialog

HEADERS = ["Nome", "Endereço", "Tipo", "Criticidade"]
CLOUD_TYPES = frozenset({"aws", "azure", "gcp"})
CRITICALITY_LABELS = {"low": "Baixa", "medium": "Média", "high": "Alta"}


def _item(text: str) -> QTableWidgetItem:
    item = QTableWidgetItem(clean_line(text))
    item.setFlags(Qt.ItemFlag.ItemIsSelectable | Qt.ItemFlag.ItemIsEnabled)
    return item


class TargetsPage(QWidget):
    def __init__(self, model: AssetsModel, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.model = model
        self.dialog: QDialog | None = None
        title = plain_label("Alvos")
        title.setObjectName("pageTitle")
        self.refresh_button = QPushButton("Atualizar")
        self.refresh_button.clicked.connect(self.model.refresh)
        self.message_label = plain_label()
        self.remote_button = QPushButton("Conexão remota…")
        self.cloud_button = QPushButton("Conexão de nuvem…")
        self.credentials_button = QPushButton("Credenciais…")
        self.remote_label = plain_label()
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
        actions = QHBoxLayout()
        actions.addWidget(self.remote_label, 1)
        actions.addWidget(self.remote_button)
        actions.addWidget(self.cloud_button)
        actions.addWidget(self.credentials_button)
        layout.addLayout(actions)
        self.table.itemSelectionChanged.connect(self._on_selection)
        self.remote_button.clicked.connect(self._open_remote)
        self.cloud_button.clicked.connect(self._open_cloud)
        self.credentials_button.clicked.connect(self._open_credentials)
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
        self._on_selection()
        for row, asset in enumerate(assets):
            values = [
                asset.name,
                asset.address or "-",
                asset.asset_type.value,
                CRITICALITY_LABELS.get(asset.criticality.value, asset.criticality.value),
            ]
            for col, value in enumerate(values):
                self.table.setItem(row, col, _item(value))

    # ------------------------------------------------------------------ remote connection

    def selected_asset(self) -> AssetInfo | None:
        rows = self.table.selectionModel().selectedRows() if self.table.selectionModel() else []
        index = rows[0].row() if rows else -1
        return self.model.assets[index] if 0 <= index < len(self.model.assets) else None

    def _on_selection(self) -> None:
        asset = self.selected_asset()
        is_cloud = asset is not None and asset.asset_type.value in CLOUD_TYPES
        self.remote_button.setEnabled(asset is not None and not is_cloud)
        self.cloud_button.setEnabled(is_cloud)
        self.credentials_button.setEnabled(asset is not None)
        self.remote_label.setText(self._remote_summary(asset))

    def _cloud_summary(self, asset: AssetInfo) -> str:
        try:
            settings = cloud.get_cloud_target(self.model.directory, asset.id)
        except ClientError:
            return "Conexão de nuvem: arquivo de configuração danificado"
        if settings is None:
            return "Conexão de nuvem: não configurada"
        text = f"Conexão de nuvem: {settings.provider}, id fixado {settings.pinned_id}"
        try:
            check_address(settings, asset.address)
        except (CloudAddressChanged, ValueError):
            text += " — o endereço do ativo é diferente do id fixado: salve de novo"
        return clean_line(text)

    def _remote_summary(self, asset: AssetInfo | None) -> str:
        if asset is None:
            return ""
        if asset.asset_type.value in CLOUD_TYPES:
            return self._cloud_summary(asset)
        try:
            settings = get_settings(self.model.directory, asset.id)
        except ClientError:
            return "Conexão remota: arquivo de configuração danificado"
        if settings is None:
            return "Conexão remota: não configurada"
        port = settings.port or "padrão"
        return clean_line(
            f"Conexão remota: {settings.connection}, usuário {settings.user}, porta {port}"
        )

    def _open_remote(self) -> None:
        asset = self.selected_asset()
        if asset is None:
            return
        dialog = RemoteTargetDialog(asset, self.model.directory, self)
        dialog.saved.connect(self._on_selection)
        self._show(dialog)

    def _open_cloud(self) -> None:
        asset = self.selected_asset()
        if asset is None:
            return
        dialog = CloudTargetDialog(asset, self.model.directory, self)
        dialog.saved.connect(self._on_selection)
        self._show(dialog)

    def _open_credentials(self) -> None:
        asset = self.selected_asset()
        if asset is not None:
            self._show(CredentialsDialog(asset, self))

    def _show(self, dialog: QDialog) -> None:
        if self.dialog is not None:
            self.dialog.close()
        self.dialog = dialog
        # Deleted by Qt when closed; only a bound method (no closure over the dialog) listens,
        # so no Python wrapper outlives the C++ object (that combination aborted the process).
        dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        dialog.finished.connect(self._dialog_finished)
        dialog.open()

    def _dialog_finished(self, _code: int) -> None:
        self.dialog = None
