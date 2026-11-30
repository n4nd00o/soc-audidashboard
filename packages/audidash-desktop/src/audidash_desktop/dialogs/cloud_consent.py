"""Consent of a community plugin to receive short-lived cloud tokens, one checkbox per token.

A community plugin only receives the ephemeral credentials its manifest declares AND the user
ticked here; every box starts unchecked and the default button is "Cancelar". Nothing secret is
shown: the dialog names the credentials, never a value.
"""

from audidash_core.catalog import CatalogEntry
from audidash_core.cli_format import clean_line
from audidash_core.manifest import TargetType
from PySide6.QtWidgets import QCheckBox, QDialog, QHBoxLayout, QPushButton, QVBoxLayout, QWidget

from audidash_desktop.dialogs.common import plain_label

PROVIDER_LABELS = {"aws": "AWS", "azure": "Azure", "gcp": "GCP"}
TITLE = "Credenciais de nuvem"
NOTE = (
    "O plugin só recebe o que você marcar. Os tokens são temporários e valem apenas para a "
    "conta fixada deste ativo; as chaves de longa duração nunca são entregues ao plugin."
)
CHECK_TEXT = "Permitir {name} (token temporário de {provider})"


class CloudConsentDialog(QDialog):
    """Accepts only through "Permitir e executar"; ``consented()`` is what was ticked."""

    def __init__(
        self,
        entry: CatalogEntry,
        names: list[str],
        kind: TargetType,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        provider = PROVIDER_LABELS.get(kind.value, kind.value)
        manifest = entry.manifest
        self.setWindowTitle(TITLE)
        self.intro_label = plain_label(
            clean_line(
                f"O plugin {manifest.id} (comunidade) quer receber credenciais de nuvem "
                f"{provider}. Marque o que deseja permitir."
            )
        )
        self.checks = {
            name: QCheckBox(CHECK_TEXT.format(name=clean_line(name), provider=provider))
            for name in names
        }
        self.allow_button = QPushButton("Permitir e executar")
        self.allow_button.setEnabled(False)  # until at least one token is ticked
        self.allow_button.setAutoDefault(False)
        self.cancel_button = QPushButton("Cancelar")
        self.allow_button.clicked.connect(self.accept)
        self.cancel_button.clicked.connect(self.reject)
        self.cancel_button.setDefault(True)
        for box in self.checks.values():
            box.toggled.connect(self._update_allow)

        buttons = QHBoxLayout()
        buttons.addStretch(1)
        buttons.addWidget(self.cancel_button)
        buttons.addWidget(self.allow_button)
        layout = QVBoxLayout(self)
        layout.addWidget(self.intro_label)
        for box in self.checks.values():
            layout.addWidget(box)
        layout.addWidget(plain_label(NOTE))
        layout.addLayout(buttons)

    def _update_allow(self) -> None:
        self.allow_button.setEnabled(bool(self.consented()))

    def consented(self) -> frozenset[str]:
        return frozenset(name for name, box in self.checks.items() if box.isChecked())
