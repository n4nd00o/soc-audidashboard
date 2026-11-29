"""Remote-run helpers of the Executar page: the root confirmation and the host-key decision.

``HostKeyFlow`` takes over a remote run that was blocked on an SSH host key. For an unknown key it
asks the user (default "Cancelar"); only an explicit "Confiar e continuar" trusts the key, in a
worker thread (the target is contacted again to read the key), and then re-runs exactly once.
A changed key only shows a warning: it can never be trusted from here.
"""

from collections.abc import Callable

from audidash_core.catalog import CatalogEntry
from audidash_core.cli_format import clean_line
from audidash_core.client import remote
from audidash_core.runner import RunResult
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QDialog, QMessageBox, QWidget

from audidash_desktop.dialogs.host_key import HostKeyChangedDialog, HostKeyDialog
from audidash_desktop.workers import run_in_thread

ROOT_TITLE = "Executar como root"
ROOT_TEXT = (
    "Este plugin executa como root (sudo -n) no alvo: ele terá acesso total ao sistema remoto, "
    "dentro do que o manifesto declara. Só continue se você está autorizado a auditar este alvo."
)
TRUSTING_TEXT = "Confiando na chave do host…"
WAITING_TEXT = "Aguardando a decisão sobre a chave do host…"


def root_confirm_box(entry: CatalogEntry, parent: QWidget) -> QMessageBox:
    """Non-blocking confirmation; ``accepted`` only through "Executar como root"."""
    manifest = entry.manifest
    text = f"{clean_line(manifest.id)}\n\n{ROOT_TEXT}"
    box = QMessageBox(QMessageBox.Icon.Warning, ROOT_TITLE, text, parent=parent)
    box.setTextFormat(Qt.TextFormat.PlainText)
    box.addButton("Executar como root", QMessageBox.ButtonRole.AcceptRole)
    cancel = box.addButton("Cancelar", QMessageBox.ButtonRole.RejectRole)
    box.setDefaultButton(cancel)
    box.setEscapeButton(cancel)
    return box


class HostKeyFlow:
    """Dialogs and the single trust-and-retry step after a host-key-blocked remote run."""

    def __init__(self, parent: QWidget) -> None:
        self._parent = parent
        self._retried = False
        self._cancelled = False
        self.busy = False
        self.dialog: QDialog | None = None

    def reset(self) -> None:
        """A new user-started run: the one retry is available again."""
        self._retried = False
        self._cancelled = False

    def cancel(self) -> None:
        """Cancel pressed while the key is being trusted: do not re-run afterwards."""
        self._cancelled = True

    def handle(
        self,
        result: RunResult,
        *,
        retry: Callable[[], None],
        done: Callable[[], None],
        failed: Callable[[str], None],
        trusting: Callable[[], None],
    ) -> bool:
        """True when the result is being handled here (``done`` or ``retry`` will follow)."""
        info = result.host_key
        if info is None:
            return False
        if result.reason == "host_key_changed":
            changed = HostKeyChangedDialog(info, self._parent)
            self._open(changed)
            changed.finished.connect(lambda _code: self._end(done))
            return True
        if result.reason != "host_key_unknown" or self._retried:
            return False
        dialog = HostKeyDialog(info, self._parent)
        self._open(dialog)
        dialog.accepted.connect(lambda: self._trust(result, retry, done, failed, trusting))
        dialog.rejected.connect(lambda: self._end(done))
        return True

    def _open(self, dialog: QDialog) -> None:
        self.busy = True
        self.dialog = dialog
        dialog.finished.connect(lambda _code: self._forget(dialog))
        dialog.open()

    def _forget(self, dialog: QDialog) -> None:
        if self.dialog is dialog:
            self.dialog = None

    def _end(self, done: Callable[[], None]) -> None:
        self.busy = False
        done()

    def _trust(
        self,
        result: RunResult,
        retry: Callable[[], None],
        done: Callable[[], None],
        failed: Callable[[str], None],
        trusting: Callable[[], None],
    ) -> None:
        info = result.host_key
        if info is None:
            return
        self._retried = True
        trusting()
        run_in_thread(
            remote.trust_host_key,
            info,
            confirmed=True,
            on_ok=lambda _: self._trusted(retry, done),
            on_err=lambda message: self._trust_failed(message, failed),
        )

    def _trusted(self, retry: Callable[[], None], done: Callable[[], None]) -> None:
        self.busy = False
        if self._cancelled:
            done()
            return
        retry()

    def _trust_failed(self, message: str, failed: Callable[[str], None]) -> None:
        self.busy = False
        failed(message)
