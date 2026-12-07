"""Per-asset cloud connection ("Conexão de nuvem…"): provider and the PINNED account id.

The provider follows the asset type and the pinned id is the asset's address when it is saved:
the token broker only ever mints tokens for that account. Changing an already pinned id is the
one edit that can point stored credentials at another account, so it needs a confirmation that
shows ``old → new`` and defaults to "Cancelar". Nothing secret lives here (the provider logins
are in the credentials dialog and the OS keyring).
"""

from pathlib import Path

from audidash_core.cli_format import clean_line
from audidash_core.client import cloud, service
from audidash_core.client.api import AssetInfo
from audidash_core.client.config import ClientError
from audidash_core.cloud.targets import (
    UNCHECKED,
    CloudSettings,
    Unchecked,
    proposed_pin,
    repins,
)
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QDialog,
    QFormLayout,
    QHBoxLayout,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from audidash_desktop.dialogs.common import ERROR_STYLE, plain_label
from audidash_desktop.messages import client_error_text
from audidash_desktop.workers import run_in_thread

PROVIDER_LABELS = {"aws": "AWS", "azure": "Azure", "gcp": "GCP"}
NO_PIN_TEXT = (
    "O endereço do ativo não é um id de conta válido (AWS: 12 dígitos; Azure: GUID da "
    "assinatura; GCP: id do projeto). Corrija o endereço no servidor."
)
CHANGED_TEXT = (
    "O ativo mudou no servidor. Confira o provedor e o id fixado e clique em Salvar de novo."
)
REGIONS_HINT = "Regiões separadas por vírgula (exemplo: us-east-1, eu-west-1)"
REPIN_TITLE = "Trocar o id fixado"
REPIN_NOTE = (
    "As credenciais guardadas para este ativo passarão a valer para a nova conta. Confirme só "
    "se o endereço do ativo no servidor está correto."
)


def _split_regions(text: str) -> list[str]:
    return [part.strip() for part in text.split(",") if part.strip()]


class CloudTargetDialog(QDialog):
    saved = Signal()

    def __init__(self, asset: AssetInfo, directory: Path, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._asset = asset
        self._dir = directory
        self._pin = proposed_pin(asset.asset_type.value, asset.address)
        self.confirm_box: QMessageBox | None = None
        self._previous: CloudSettings | None = None
        self._closed = False
        self.setWindowTitle("Conexão de nuvem")
        self._build_ui()
        self._load()

    def _build_ui(self) -> None:
        self.provider_label = plain_label()
        self.pinned_label = plain_label()
        self.pinned_label.setWordWrap(False)
        self.pinned_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        mono = QFont("monospace")
        mono.setStyleHint(QFont.StyleHint.Monospace)
        mono.setFixedPitch(True)
        self.pinned_label.setFont(mono)
        self.regions_edit = QLineEdit()
        self.regions_edit.setAccessibleName("Regiões AWS")
        self.regions_edit.setPlaceholderText(REGIONS_HINT)
        self.status_label = plain_label()
        self.save_button = QPushButton("Salvar")
        self.save_button.setDefault(True)
        self.remove_button = QPushButton("Remover")
        self.cancel_button = QPushButton("Cancelar")
        self.save_button.clicked.connect(self.save)
        self.remove_button.clicked.connect(self.remove)
        self.cancel_button.clicked.connect(self.reject)

        form = QFormLayout()
        form.addRow(plain_label("Ativo"), plain_label(clean_line(self._asset.name)))
        form.addRow(plain_label("Provedor"), self.provider_label)
        form.addRow(plain_label("Id fixado"), self.pinned_label)
        self._regions_row = plain_label("Regiões")
        form.addRow(self._regions_row, self.regions_edit)
        buttons = QHBoxLayout()
        buttons.addWidget(self.remove_button)
        buttons.addStretch(1)
        buttons.addWidget(self.cancel_button)
        buttons.addWidget(self.save_button)
        layout = QVBoxLayout(self)
        layout.addLayout(form)
        layout.addWidget(self.status_label)
        layout.addLayout(buttons)

    # ------------------------------------------------------------------ state

    def _status(self, text: str) -> None:
        self.status_label.setText(text)
        self.status_label.setStyleSheet(ERROR_STYLE)

    def _read_previous(self) -> CloudSettings | None | Unchecked:
        """The saved target, None when there is none, or ``UNCHECKED`` after a shown failure."""
        try:
            return cloud.get_cloud_target(self._dir, self._asset.id)
        except ClientError as exc:
            self._status(client_error_text(exc))
            return UNCHECKED

    def _is_aws(self) -> bool:
        return self._asset.asset_type.value == "aws"

    def _show_asset(self) -> None:
        """Put the provider and the account that "Salvar" would pin on screen."""
        provider = self._asset.asset_type.value
        self.provider_label.setText(PROVIDER_LABELS.get(provider, clean_line(provider)))
        self.pinned_label.setText(self._pin[1] if self._pin else "-")
        self.regions_edit.setVisible(self._is_aws())
        self._regions_row.setVisible(self._is_aws())

    def _load(self) -> None:
        self._show_asset()
        current = self._read_previous()
        shown = current if isinstance(current, CloudSettings) else None
        self.remove_button.setEnabled(shown is not None)
        regions = shown.regions if shown and shown.regions else ("us-east-1",)
        self.regions_edit.setText(", ".join(regions))
        if self._pin is None:
            self.save_button.setEnabled(False)
            self._status(NO_PIN_TEXT)

    # ------------------------------------------------------------------ actions

    def _fetch_fresh(self) -> AssetInfo:
        """The asset as the server lists it NOW (runs in a worker thread)."""
        assets = service.list_assets(directory=self._dir)
        return cloud.resolve_asset(assets, self._asset.id)

    def done(self, result: int) -> None:
        self._closed = True  # a refresh still in flight must not save anything
        super().done(result)

    def save(self) -> None:
        """Refresh the asset (its address may have changed since the list was loaded), then pin."""
        self.save_button.setEnabled(False)
        run_in_thread(self._fetch_fresh, on_ok=self._on_fresh, on_err=self._on_refresh_failed)

    def _on_refresh_failed(self, message: str) -> None:
        self.save_button.setEnabled(True)
        self._status(message)

    def _on_fresh(self, fresh: object) -> None:
        if self._closed:
            return
        if not isinstance(fresh, AssetInfo):
            self._on_refresh_failed("Resposta inesperada do servidor.")
            return
        self.save_button.setEnabled(True)
        shown = (self._asset.asset_type, self._pin)
        self._asset = fresh
        self._pin = proposed_pin(fresh.asset_type.value, fresh.address)
        if (fresh.asset_type, self._pin) != shown:  # never pin what the user has not seen
            self._show_asset()
            self._status(CHANGED_TEXT if self._pin else NO_PIN_TEXT)
            return
        if self._pin is None:
            self._status(NO_PIN_TEXT)
            return
        previous = self._read_previous()
        if isinstance(previous, Unchecked):
            return  # a damaged file: the message is shown and nothing is committed
        self._previous = previous
        if previous is not None and repins(previous, self._pin):
            self._ask_repin(previous, self._pin)
            return
        self._commit()

    def _ask_repin(self, previous: CloudSettings, proposed: tuple[str, str]) -> None:
        self.save_button.setEnabled(False)
        provider, new_pin = proposed
        text = f"{previous.pinned_id} → {new_pin}\n\n{REPIN_NOTE}"
        if previous.provider != provider:
            old, new = PROVIDER_LABELS[previous.provider], PROVIDER_LABELS[provider]
            text = f"Provedor: {old} → {new}\n{text}"
        box = QMessageBox(QMessageBox.Icon.Warning, REPIN_TITLE, text, parent=self)
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        box.addButton("Fixar o novo id", QMessageBox.ButtonRole.AcceptRole)
        cancel = box.addButton("Cancelar", QMessageBox.ButtonRole.RejectRole)
        box.setDefaultButton(cancel)
        box.setEscapeButton(cancel)
        # Bound methods only: no closure keeps the box alive past its deletion.
        box.accepted.connect(self._commit)
        box.finished.connect(self._repin_finished)
        self.confirm_box = box
        box.open()

    def _repin_finished(self, _code: int) -> None:
        self.confirm_box = None
        self.save_button.setEnabled(self._pin is not None)

    def _commit(self) -> None:
        regions = _split_regions(self.regions_edit.text()) if self._is_aws() else None
        try:
            cloud.set_cloud_target(
                self._dir, self._asset, regions=regions, expected_previous=self._previous
            )
        except ClientError as exc:
            self._status(client_error_text(exc))
            return
        self.saved.emit()
        self.accept()

    def remove(self) -> None:
        try:
            cloud.delete_cloud_target(self._dir, self._asset.id)
        except ClientError as exc:
            self._status(client_error_text(exc))
            return
        self.saved.emit()
        self.accept()
