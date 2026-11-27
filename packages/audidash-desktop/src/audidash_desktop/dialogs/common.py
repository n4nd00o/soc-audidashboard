"""Small shared widget helpers for dialogs (plain-text only)."""

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel, QMessageBox, QWidget

ERROR_STYLE = "color: #d32f2f;"
OK_STYLE = "color: #2e7d32;"


def plain_label(text: str = "") -> QLabel:
    label = QLabel(text)
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setWordWrap(True)
    return label


def show_error(parent: QWidget | None, text: str) -> QMessageBox:
    """Non-blocking plain-text error box."""
    box = QMessageBox(QMessageBox.Icon.Warning, "Erro", text, QMessageBox.StandardButton.Ok, parent)
    box.setTextFormat(Qt.TextFormat.PlainText)
    box.open()
    return box
