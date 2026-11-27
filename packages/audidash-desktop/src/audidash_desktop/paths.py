"""Resolution of the plugins directory."""

import sys
from pathlib import Path

from PySide6.QtCore import QSettings

PLUGINS_DIR_KEY = "plugins_dir"


def _bundled_dir() -> Path | None:
    """``plugins/`` inside the frozen bundle."""
    if not getattr(sys, "frozen", False):
        return None
    candidate = Path(getattr(sys, "_MEIPASS", "")) / "plugins"
    return candidate if candidate.is_dir() else None


def _repo_dir() -> Path | None:
    """Nearest ``plugins/`` above this package (development checkout)."""
    for parent in Path(__file__).resolve().parents:
        candidate = parent / "plugins"
        if candidate.is_dir():
            return candidate
    return None


def plugins_dir(settings: QSettings) -> Path | None:
    """Configured directory if it exists, else bundled (frozen) or repo (dev), else None."""
    configured = settings.value(PLUGINS_DIR_KEY)
    if isinstance(configured, str) and configured:
        path = Path(configured)
        if path.is_dir():
            return path
    return _bundled_dir() or _repo_dir()
