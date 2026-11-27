"""Plugin catalog shared by the Catálogo and Executar pages (so both always agree).

Loading is fast local IO with no network, so it runs on the GUI thread. Trust comes only from
``audidash_core.catalog`` (packaged key + cached verified allowlist).
"""

import logging
from pathlib import Path

from audidash_core.catalog import CatalogEntry, load_catalog, packaged_public_key
from audidash_core.client.config import default_config_dir
from audidash_core.client.service import cached_verified
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from PySide6.QtCore import QObject, QSettings, Signal

from audidash_desktop.paths import PLUGINS_DIR_KEY, plugins_dir

logger = logging.getLogger(__name__)


class CatalogModel(QObject):
    """Current plugins directory, its entries and whether the verified list was stale."""

    changed = Signal()

    def __init__(
        self, settings: QSettings, parent: QObject | None = None, config_dir: Path | None = None
    ) -> None:
        super().__init__(parent)
        self._settings = settings
        self._config_dir = config_dir
        self.directory: Path | None = None
        self.entries: list[CatalogEntry] = []
        self.stale = False

    @staticmethod
    def _key() -> Ed25519PublicKey | None:
        try:
            return packaged_public_key()
        except (ValueError, OSError) as exc:
            logger.warning("ignoring malformed packaged public key: %s", exc)
            return None

    def reload(self) -> None:
        self.directory = plugins_dir(self._settings)
        self.entries = []
        self.stale = False
        if self.directory is not None:
            verified, self.stale = cached_verified(
                self._config_dir if self._config_dir is not None else default_config_dir()
            )
            self.entries = load_catalog(self.directory, self._key(), verified)
        self.changed.emit()

    def set_plugins_dir(self, path: Path) -> None:
        self._settings.setValue(PLUGINS_DIR_KEY, str(path))
        self._settings.sync()
        self.reload()
