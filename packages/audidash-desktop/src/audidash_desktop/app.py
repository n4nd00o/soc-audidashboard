"""Application entry point (``audidash-desktop``)."""

import os
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

from audidash_core.catalog import Trust, packaged_public_key
from audidash_core.client.config import default_config_dir
from audidash_core.remote import ssh as remote_ssh  # imported so PyInstaller bundles paramiko
from audidash_core.remote import winrm as remote_winrm  # ... and pypsrp
from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication

from audidash_desktop import __version__
from audidash_desktop.logging_setup import configure_logging
from audidash_desktop.main_window import SETTINGS_APP, SETTINGS_ORG, MainWindow
from audidash_desktop.paths import PLUGINS_DIR_KEY, bundled_plugins_dir

# Hidden flag for the release smoke test: proves the packaged app starts Qt and finds its trust
# root and its signed catalog, without showing a window or touching the user's settings.
SELF_TEST_FLAG = "--self-test"


def _check_window(app_dir: Path, plugins: Path) -> str | None:
    """Build the main window on throwaway settings; the failure reason, or None when fine."""
    settings = QSettings(str(app_dir / "self-test.ini"), QSettings.Format.IniFormat)
    settings.setValue(PLUGINS_DIR_KEY, str(plugins))
    window = MainWindow(settings=settings, config_dir=app_dir / "config")
    try:
        entries = window.catalog_model.entries
        if not any(entry.trust is Trust.official for entry in entries):
            return f"no official plugin in {plugins} ({len(entries)} entries)"
        return None
    finally:
        window.close()
        window.deleteLater()
        settings.sync()


def _check_remote_transports() -> str | None:
    """The SSH and WinRM stacks (paramiko, pypsrp and their crypto) import and are usable."""
    if not remote_ssh.disabled_algorithms(frozenset())["keys"]:
        return "ssh transport: weak host key algorithms are not disabled"
    if "negotiate" not in remote_winrm.ALLOWED_AUTH:
        return "winrm transport: negotiate authentication is unavailable"
    return None


def self_test() -> str | None:
    """Run the packaged-app self-test; the one-line failure reason, or None on success."""
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")  # before the QApplication exists
    if QApplication.instance() is None:
        QApplication([sys.argv[0]])
    try:
        if packaged_public_key() is None:
            return "packaged catalog key missing"
    except (ValueError, OSError) as exc:
        return f"packaged catalog key unreadable: {exc}"
    transports = _check_remote_transports()
    if transports is not None:
        return transports
    plugins = bundled_plugins_dir()
    if plugins is None:
        return "bundled plugins directory missing"
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        return _check_window(Path(tmp), plugins)


def _self_test_exit() -> int:
    try:
        reason = self_test()
    except Exception as exc:  # noqa: BLE001 - any failure is a failed self-test
        reason = f"{type(exc).__name__}: {exc}"
    if reason is None:
        print("self-test ok")  # a windowed Windows exe has no stdout: print is then a no-op
        return 0
    print(f"self-test failed: {' '.join(reason.split())}", file=sys.stderr)
    return 1


def main(
    argv: Sequence[str] | None = None,
    settings: QSettings | None = None,
    config_dir: Path | None = None,
) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if "--version" in args:
        print(f"audidash-desktop {__version__}")
        return 0
    if SELF_TEST_FLAG in args:
        return _self_test_exit()
    app = QApplication.instance() or QApplication([sys.argv[0], *args])
    app.setOrganizationName(SETTINGS_ORG)
    app.setApplicationName(SETTINGS_APP)
    configure_logging(config_dir if config_dir is not None else default_config_dir())
    window = MainWindow(settings=settings, config_dir=config_dir)
    window.show()
    return int(QApplication.exec())
