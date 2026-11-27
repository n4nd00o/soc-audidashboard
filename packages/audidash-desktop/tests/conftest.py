import os

# Must be set before any Qt import so the tests run headless.
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from collections.abc import Iterator  # noqa: E402
from pathlib import Path  # noqa: E402

import pytest  # noqa: E402
from PySide6.QtCore import QSettings  # noqa: E402


@pytest.fixture
def settings(tmp_path: Path) -> Iterator[QSettings]:
    """A QSettings scoped to a temp file, never the developer's real settings."""
    store = QSettings(str(tmp_path / "desktop.ini"), QSettings.Format.IniFormat)
    yield store
    store.sync()
