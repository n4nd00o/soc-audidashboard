"""Remote-run helpers of the Executar page: the root confirmation and the host-key decision.

``HostKeyFlow`` takes over a remote run that was blocked on an SSH host key. For an unknown key it
asks the user (default "Cancelar"); only an explicit "Confiar e continuar" trusts the key, in a
worker thread (the target is contacted again to read the key), and then re-runs exactly once.
A changed key only shows a warning: it can never be trusted from here.
"""

from collections.abc import Callable
from dataclasses import dataclass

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
    box.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
    box.addButton("Executar como root", QMessageBox.ButtonRole.AcceptRole)
    cancel = box.addButton("Cancelar", QMessageBox.ButtonRole.RejectRole)
    box.setDefaultButton(cancel)
    box.setEscapeButton(cancel)
    return box


class HostKeyFlow:
    """Dialogs and the single trust-and-retry step after a host-key-blocked remote run.

    Dialogs are deleted on close and referenced only through bound methods (never lambdas that
    capture the dialog): a closure holding the dialog while ``deleteLater`` runs from its own
    ``finished`` signal left a Python wrapper of a destroyed widget and aborted the process.
    """

    def __init__(self, parent: QWidget) -> None:
        self._parent = parent
        self._retried = False
        self._cancelled = False
        self._closed = False
        self._settled = False
        self._callbacks: _Callbacks | None = None
        self.busy = False
        self.dialog: QDialog | None = None

    def reset(self) -> None:
        """A new user-started run: the one retry is available again."""
        self._retried = False
        self._cancelled = False

    def cancel(self) -> None:
        """Cancel pressed: reject an open dialog (the blocked result is then reported); while
        the key is being trusted, mark the flow so it does not re-run afterwards."""
        if self.dialog is not None:
            self.dialog.reject()
            return
        self._cancelled = True

    def shutdown(self) -> None:
        """The page is closing: nothing may start or be reported from here on."""
        self._closed = True
        self._cancelled = True
        self.busy = False
        if self.dialog is not None:
            self.dialog.reject()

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
        if info is None or self._closed:
            return False
        if result.reason == "host_key_changed":
            self._show(
                HostKeyChangedDialog(info, self._parent), result, retry, done, failed, trusting
            )
            return True
        if result.reason != "host_key_unknown" or self._retried:
            return False
        self._show(HostKeyDialog(info, self._parent), result, retry, done, failed, trusting)
        return True

    def _show(
        self,
        dialog: QDialog,
        result: RunResult,
        retry: Callable[[], None],
        done: Callable[[], None],
        failed: Callable[[str], None],
        trusting: Callable[[], None],
    ) -> None:
        self._callbacks = _Callbacks(result, retry, done, failed, trusting)
        self._settled = False
        self.busy = True
        self.dialog = dialog
        dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        if isinstance(dialog, HostKeyDialog):
            dialog.accepted.connect(self._on_accepted)
        dialog.rejected.connect(self._on_rejected)
        dialog.finished.connect(self._on_finished)
        dialog.open()

    def _on_finished(self, _code: int) -> None:
        self.dialog = None

    def _on_rejected(self) -> None:
        """Cancelar, Fechar, Esc or the window X: report the blocked run, trust nothing."""
        self._settled = True
        self.busy = False
        calls = self._callbacks
        if calls is not None and not self._closed:
            calls.done()

    def _on_accepted(self) -> None:
        calls = self._callbacks
        if calls is None or self._settled or self._cancelled or self._closed:
            return  # a late click after Cancelar/close must trust nothing
        self._settled = True
        self._retried = True
        calls.trusting()
        run_in_thread(
            remote.trust_host_key,
            calls.result.host_key,
            confirmed=True,
            on_ok=self._trusted,
            on_err=self._trust_failed,
        )

    def _trusted(self, _result: object) -> None:
        calls = self._callbacks
        self.busy = False
        if calls is None or self._closed:
            return
        if self._cancelled:
            calls.done()
            return
        calls.retry()

    def _trust_failed(self, message: str) -> None:
        calls = self._callbacks
        self.busy = False
        if calls is not None and not self._closed:
            calls.failed(message)


@dataclass(frozen=True)
class _Callbacks:
    result: RunResult
    retry: Callable[[], None]
    done: Callable[[], None]
    failed: Callable[[str], None]
    trusting: Callable[[], None]
