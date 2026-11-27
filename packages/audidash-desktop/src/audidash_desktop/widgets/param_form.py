"""Parameter form built from a manifest's ParameterSpec entries.

string -> QLineEdit, integer -> QSpinBox, boolean -> QCheckBox, list -> comma-separated
QLineEdit. Values are converted by ``audidash_core.params.convert_params`` (as in the CLI).
"""

from audidash_core.cli_format import clean_line
from audidash_core.manifest import ParameterSpec, PluginManifest
from audidash_core.params import ParameterError, convert_params
from PySide6.QtWidgets import QCheckBox, QFormLayout, QLineEdit, QSpinBox, QWidget

from audidash_desktop.dialogs.common import plain_label

INT_MIN = -(2**31)
INT_MAX = 2**31 - 1
MAX_TEXT_CHARS = 4096


def _widget_for(spec: ParameterSpec) -> QWidget:
    default = spec.default
    if spec.type == "integer":
        spin = QSpinBox()
        spin.setRange(INT_MIN, INT_MAX)
        if isinstance(default, int) and not isinstance(default, bool):
            spin.setValue(max(INT_MIN, min(INT_MAX, default)))
        return spin
    if spec.type == "boolean":
        check = QCheckBox()
        check.setChecked(default is True)
        return check
    edit = QLineEdit()
    edit.setMaxLength(MAX_TEXT_CHARS)
    if spec.type == "list" and isinstance(default, list):
        edit.setText(", ".join(str(v) for v in default))
    elif spec.type == "string" and isinstance(default, str):
        edit.setText(default)
    if spec.type == "list":
        edit.setPlaceholderText("valores separados por vírgula")
    return edit


class ParamForm(QWidget):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._layout = QFormLayout(self)
        self._manifest: PluginManifest | None = None
        self.widgets: dict[str, QWidget] = {}

    def set_manifest(self, manifest: PluginManifest | None) -> None:
        while self._layout.rowCount():
            self._layout.removeRow(0)
        self.widgets = {}
        self._manifest = manifest
        if manifest is None:
            return
        for name, spec in manifest.parameters.items():
            widget = _widget_for(spec)
            widget.setAccessibleName(clean_line(name))
            if spec.description:
                widget.setToolTip(clean_line(spec.description))
            self.widgets[name] = widget
            label = plain_label(f"{clean_line(name)} ({spec.type})")
            self._layout.addRow(label, widget)

    def raw_values(self) -> dict[str, str]:
        """Strings as typed; empty text fields are left out (the plugin uses its default)."""
        raw: dict[str, str] = {}
        for name, widget in self.widgets.items():
            if isinstance(widget, QSpinBox):
                raw[name] = str(widget.value())
            elif isinstance(widget, QCheckBox):
                raw[name] = "true" if widget.isChecked() else "false"
            elif isinstance(widget, QLineEdit) and widget.text().strip():
                raw[name] = widget.text()
        return raw

    def values(self) -> dict[str, object]:
        """Typed parameters; raises ParameterError (one plain-text line) on bad input."""
        if self._manifest is None:
            return {}
        raw = self.raw_values()
        for name, value in raw.items():
            if clean_line(value) != value:
                raise ParameterError(
                    f"valor inválido para {clean_line(name)!r}: caracteres de controle "
                    "ou invisíveis não são permitidos"
                )
        return convert_params(self._manifest, raw)
