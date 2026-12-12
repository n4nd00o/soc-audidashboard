"""Core tests never read or write the developer's real config directory or keyring."""

from collections.abc import Iterator

import keyring
import pytest
from audidash_core.testing import InMemoryKeyring, prepare_sandbox_for_tests


@pytest.fixture(autouse=True)
def _isolated_user_files(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> Iterator[None]:
    """The default config dir (known_hosts, remote_targets.json, tokens) and the keyring."""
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
