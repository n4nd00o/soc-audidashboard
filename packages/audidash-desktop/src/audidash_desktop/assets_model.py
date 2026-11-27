"""Server assets shared by the Alvos and Executar pages; loaded in a worker thread."""

from datetime import UTC, datetime
from pathlib import Path

from audidash_core.client import service
from audidash_core.client.api import AssetInfo
from audidash_core.client.config import default_config_dir
from PySide6.QtCore import QObject, Signal

from audidash_desktop.workers import run_in_thread

NOT_ENROLLED_TEXT = (
    "Dispositivo não cadastrado — modo somente local: use um alvo livre na aba Executar."
)
NO_SESSION_TEXT = (
    "Sessão expirada ou não iniciada — faça login na aba Conta para listar os alvos do servidor."
)
LOADING_TEXT = "Carregando alvos…"
LOAD_FAILED_PREFIX = "Não foi possível carregar os alvos: "


def has_valid_session(directory: Path) -> bool:
    """Enrolled with an unexpired token (local files only, never raises)."""
    status = service.session_status(directory)
    until = status.token_valid_until
    return status.enrolled and until is not None and until > datetime.now(UTC)


class AssetsModel(QObject):
    """Last loaded asset list plus a PT-BR status message (``None`` when all is well)."""

    changed = Signal()

    def __init__(self, directory: Path | None = None, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.directory = directory if directory is not None else default_config_dir()
        self.assets: list[AssetInfo] = []
        self.message: str | None = None
        self.loading = False
        self.loaded = False

    def logged_in(self) -> bool:
        return has_valid_session(self.directory)

    def refresh(self) -> None:
        """Reload from the server in a worker; offline states only set a message."""
        if self.loading:
            return
        self.loaded = True
        status = service.session_status(self.directory)
        if not status.enrolled:
            self._set([], NOT_ENROLLED_TEXT)
            return
        if not self.logged_in():
            self._set([], NO_SESSION_TEXT)
            return
        self.loading = True
        self.message = LOADING_TEXT
        self.changed.emit()
        run_in_thread(
            service.list_assets,
            directory=self.directory,
            on_ok=self._on_loaded,
            on_err=self._on_failed,
        )

    def _set(self, assets: list[AssetInfo], message: str | None) -> None:
        self.loading = False
        self.assets = assets
        self.message = message
        self.changed.emit()

    def _on_loaded(self, assets: object) -> None:
        items = [a for a in assets if isinstance(a, AssetInfo)] if isinstance(assets, list) else []
        self._set(items, None)

    def _on_failed(self, message: str) -> None:
        self._set([], LOAD_FAILED_PREFIX + message)
