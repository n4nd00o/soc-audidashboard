"""Widgets and layout of the Executar page (attributes are set on the page itself)."""

from typing import Any, Protocol

from audidash_core.cli_format import clean_line
from audidash_core.client.api import AssetInfo
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLineEdit,
    QProgressBar,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from audidash_desktop.assets_model import AssetsModel
from audidash_desktop.dialogs.common import plain_label
from audidash_desktop.pages.run_labels import FREE_TARGET_TEXT, MAX_TARGET_CHARS
from audidash_desktop.widgets.param_form import ParamForm


def _build_inputs(page: Any) -> None:
    page.plugin_combo = QComboBox()
    page.plugin_combo.setAccessibleName("Plugin")
    page.trust_label = plain_label()
    page.sandbox_label = plain_label()
    page.sandbox_label.setWordWrap(True)
    page.asset_combo = QComboBox()
    page.asset_combo.setAccessibleName("Alvo do servidor")
    page.target_edit = QLineEdit()
    page.target_edit.setMaxLength(MAX_TARGET_CHARS + 1)
    page.target_edit.setPlaceholderText("endereço ou nome do alvo")
    page.target_edit.setAccessibleName("Alvo livre")
    page.target_type_combo = QComboBox()
    page.target_type_combo.setAccessibleName("Tipo de alvo")
    page.param_form = ParamForm()
    page.upload_check = QCheckBox("Enviar ao servidor")
    page.run_button = QPushButton("Executar…")
    page.cancel_button = QPushButton("Cancelar")
    page.cancel_button.setEnabled(False)
    page.progress = QProgressBar()
    page.progress.setRange(0, 0)
    page.progress.setAccessibleName("Execução em andamento")
    page.progress.hide()
    page.python_label = plain_label()
    page.error_label = plain_label()
    page.status_label = plain_label()
    page.upload_label = plain_label()


def _build_layout(page: Any) -> None:
    title = plain_label("Executar")
    title.setObjectName("pageTitle")
    params_box = QGroupBox("Parâmetros")
    QVBoxLayout(params_box).addWidget(page.param_form)
    form = QFormLayout()
    form.addRow(plain_label("Plugin"), page.plugin_combo)
    form.addRow(plain_label(""), page.trust_label)
    form.addRow(plain_label(""), page.sandbox_label)
    form.addRow(plain_label("Alvo"), page.asset_combo)
    form.addRow(plain_label("Alvo livre"), page.target_edit)
    form.addRow(plain_label("Tipo de alvo"), page.target_type_combo)
    buttons = QHBoxLayout()
    buttons.addWidget(page.upload_check)
    buttons.addStretch(1)
    buttons.addWidget(page.cancel_button)
    buttons.addWidget(page.run_button)
    layout = QVBoxLayout(page)
    layout.addWidget(title)
    layout.addLayout(form)
    layout.addWidget(params_box)
    layout.addLayout(buttons)
    for widget in (
        page.progress,
        page.python_label,
        page.error_label,
        page.status_label,
        page.upload_label,
    ):
        layout.addWidget(widget)
    layout.addStretch(1)


def build_ui(page: QWidget) -> None:
    """Create every widget of the page and wire the buttons and combos to its handlers."""
    _build_inputs(page)
    _build_layout(page)
    page.plugin_combo.currentIndexChanged.connect(page._on_plugin_changed)  # type: ignore[attr-defined]
    page.asset_combo.currentIndexChanged.connect(page._on_asset_changed)  # type: ignore[attr-defined]
    page.run_button.clicked.connect(page.start_run)  # type: ignore[attr-defined]
    page.cancel_button.clicked.connect(page.cancel_run)  # type: ignore[attr-defined]


class AssetsHost(Protocol):
    """What ``fill_assets`` needs from the page (no private attribute)."""

    assets: AssetsModel
    asset_combo: QComboBox
    asset_list: list[AssetInfo]

    def current_asset(self) -> AssetInfo | None: ...


def fill_assets(page: AssetsHost) -> None:
    """Reload the asset combo from the model, keeping the selected asset (by name) if it stays."""
    previous = page.current_asset()
    page.asset_list = list(page.assets.assets)
    page.asset_combo.blockSignals(True)
    page.asset_combo.clear()
    page.asset_combo.addItem(FREE_TARGET_TEXT)
    for asset in page.asset_list:
        page.asset_combo.addItem(clean_line(f"{asset.name} ({asset.address or 'sem endereço'})"))
    names = [a.name for a in page.asset_list]
    if previous is not None and previous.name in names:
        page.asset_combo.setCurrentIndex(names.index(previous.name) + 1)
    page.asset_combo.blockSignals(False)
