"""Left navigation list."""

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QListWidget, QWidget


class NavList(QListWidget):
    """Keyboard-accessible vertical navigation (arrow keys, Tab focus)."""

    def __init__(self, labels: list[str], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("nav")
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setFixedWidth(180)
        self.setAccessibleName("Navegação principal")
        self.addItems(labels)
