"""Application entry point (``audidash-desktop``)."""

import sys
from collections.abc import Sequence
from pathlib import Path

from audidash_core.client.config import default_config_dir
from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication

from audidash_desktop import __version__
from audidash_desktop.logging_setup import configure_logging
from audidash_desktop.main_window import SETTINGS_APP, SETTINGS_ORG, MainWindow


def main(
    argv: Sequence[str] | None = None,
    settings: QSettings | None = None,
    config_dir: Path | None = None,
) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if "--version" in args:
        print(f"audidash-desktop {__version__}")
        return 0
    app = QApplication.instance() or QApplication([sys.argv[0], *args])
    app.setOrganizationName(SETTINGS_ORG)
    app.setApplicationName(SETTINGS_APP)
    configure_logging(config_dir if config_dir is not None else default_config_dir())
    window = MainWindow(settings=settings, config_dir=config_dir)
    window.show()
    return int(QApplication.exec())
