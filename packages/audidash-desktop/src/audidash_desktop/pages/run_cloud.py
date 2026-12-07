"""Cloud-run helpers of the Executar page: the preconditions and the per-credential consent.

A ``cloud_api`` plugin runs on a server asset of the provider's type (its pinned account is the
target). Official and verified plugins receive the short-lived tokens they declare; for a
community plugin ``CloudFlow`` first asks which of them to allow (all unchecked, default
"Cancelar"). ``approved_for`` stays the only policy: the page computes nothing itself.
"""

from collections.abc import Callable
from pathlib import Path

from audidash_core.catalog import CatalogEntry, Trust
from audidash_core.client import cloud
from audidash_core.client.api import AssetInfo
from audidash_core.manifest import EPHEMERAL_CREDENTIAL_NAMES, Connection
from audidash_core.runner import RunInput
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QWidget

from audidash_desktop.dialogs.cloud_consent import CloudConsentDialog
from audidash_desktop.pages.run_labels import CLOUD_NEEDS_ASSET, CLOUD_WRONG_ASSET

Launch = Callable[[CatalogEntry, RunInput, AssetInfo | None, bool, frozenset[str]], None]


def is_cloud(entry: CatalogEntry) -> bool:
    return entry.manifest.connection is Connection.cloud_api


def declared_tokens(entry: CatalogEntry) -> list[str]:
    """The ephemeral credentials the manifest declares, in a stable order."""
    return sorted(frozenset(entry.manifest.credentials) & EPHEMERAL_CREDENTIAL_NAMES)


def asset_problem(entry: CatalogEntry, asset: AssetInfo | None) -> str:
    """A PT-BR reason the run cannot start ("" when it can): it needs an asset of the right type."""
    if asset is None:
        return CLOUD_NEEDS_ASSET
    if asset.asset_type not in entry.manifest.targets:
        return CLOUD_WRONG_ASSET.format(types=", ".join(t.value for t in entry.manifest.targets))
    return ""


class CloudFlow:
    """The consent dialog and the launch that follows it (bound methods only, no closures)."""

    def __init__(self, parent: QWidget, launch: Launch, directory: Path) -> None:
        self._parent = parent
        self._launch = launch
        self._dir = directory
        self.dialog: CloudConsentDialog | None = None
        self._pending: tuple[CatalogEntry, RunInput, AssetInfo | None, bool] | None = None

    def begin(
        self, entry: CatalogEntry, run_input: RunInput, asset: AssetInfo | None, upload: bool
    ) -> None:
        """After the run confirmation: launch at once, or ask first (community plugins)."""
        if not is_cloud(entry):
            self._launch(entry, run_input, asset, upload, frozenset())
            return
        names = declared_tokens(entry)
        # A run that is going to be blocked anyway asks for nothing: the façade reports why.
        blocked = cloud.preflight_cloud(asset, entry.manifest, self._dir) is not None
        if blocked or entry.trust is not Trust.community or not names:
            declared = entry.manifest.credentials
            approved = frozenset() if blocked else cloud.approved_for(entry.trust, declared, ())
            self._launch(entry, run_input, asset, upload, approved)
            return
        self.close()
        dialog = CloudConsentDialog(entry, names, run_input.target_type, self._parent)
        dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        dialog.accepted.connect(self._accepted)
        dialog.finished.connect(self._finished)
        self._pending = (entry, run_input, asset, upload)
        self.dialog = dialog
        dialog.open()

    def _accepted(self) -> None:
        dialog, pending = self.dialog, self._pending
        if dialog is None or pending is None:
            return
        entry, run_input, asset, upload = pending
        approved = cloud.approved_for(entry.trust, entry.manifest.credentials, dialog.consented())
        self._launch(entry, run_input, asset, upload, approved)

    def _finished(self, _code: int) -> None:
        self.dialog = None
        self._pending = None

    def close(self) -> None:
        if self.dialog is not None:
            self.dialog.close()
        self.dialog = None
        self._pending = None

    shutdown = close
