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


@pytest.fixture(autouse=True)
def _isolated_user_files(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> Iterator[None]:
    """Never touch the developer's real config dir (known_hosts, remote_targets.json) or keyring."""
    import keyring
    from audidash_core.testing import InMemoryKeyring, prepare_sandbox_for_tests

    config = tmp_path_factory.mktemp("user-config")
    monkeypatch.setattr(
        "audidash_core.client.config.user_config_dir", lambda *_a, **_k: str(config)
    )
    memory = InMemoryKeyring()
    previous = keyring.get_keyring()
    keyring.set_keyring(memory)
    prepare_sandbox_for_tests(tmp_path_factory, monkeypatch)
    yield
    keyring.set_keyring(previous)
