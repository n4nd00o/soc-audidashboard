"""Resolution of the plugins directory."""

import sys
from pathlib import Path

from PySide6.QtCore import QSettings

PLUGINS_DIR_KEY = "plugins_dir"
PYTHON_PATH_KEY = "python_path"


def configured_python(settings: QSettings) -> Path | None:
    """The Python the user configured for running Python plugins (Settings), if any."""
    stored = settings.value(PYTHON_PATH_KEY)
    return Path(stored) if isinstance(stored, str) and stored else None


def _bundled_dir() -> Path | None:
    """``plugins/`` inside the frozen bundle."""
    if not getattr(sys, "frozen", False):
        return None
    candidate = Path(getattr(sys, "_MEIPASS", "")) / "plugins"
    return candidate if candidate.is_dir() else None


def _is_repo_root(root: Path) -> bool:
    return (
        (root / "plugins").is_dir()
        and (root / "packages" / "audidash-core").is_dir()
        and (root / "pyproject.toml").is_file()
    )


def _repo_dir(start: Path | None = None) -> Path | None:
    """``plugins/`` of the development checkout containing this package, never when frozen."""
    if getattr(sys, "frozen", False):
        return None
    for parent in (start or Path(__file__)).resolve().parents:
        if _is_repo_root(parent):
            return parent / "plugins"
    return None


def plugins_dir(settings: QSettings) -> Path | None:
    """Configured directory if it exists, else bundled (frozen) or repo (dev), else None."""
    configured = settings.value(PLUGINS_DIR_KEY)
    if isinstance(configured, str) and configured:
        path = Path(configured)
        if path.is_dir():
            return path
    return _bundled_dir() or _repo_dir()


def bundled_plugins_dir() -> Path | None:
    """The catalog shipped with the app: bundled (frozen) or repo (dev); ignores the settings."""
    return _bundled_dir() or _repo_dir()
