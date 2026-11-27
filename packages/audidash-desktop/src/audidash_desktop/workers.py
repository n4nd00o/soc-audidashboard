"""Run blocking service calls off the GUI thread.

Only the PT-BR text of a ``ClientError`` (see ``messages``) reaches the UI;
anything else becomes a generic message and only the exception type name is logged.
"""

import logging
from collections.abc import Callable
from typing import Any

from audidash_core.client.config import ClientError
from PySide6.QtCore import QObject, QThread, Signal, Slot

from audidash_desktop.messages import client_error_text

log = logging.getLogger(__name__)

UNEXPECTED_ERROR = "Erro inesperado. Tente novamente."
SHUTDOWN_WAIT_MS = 5000


class ServiceWorker(QObject):
    """Runs one zero-argument callable; lives in a worker thread."""

    finished = Signal(object)
    failed = Signal(str)

    def __init__(self, fn: Callable[[], Any]) -> None:
        super().__init__()
        self._fn = fn

    @Slot()
    def run(self) -> None:
        try:
            result = self._fn()
        except ClientError as exc:
            self.failed.emit(client_error_text(exc))
            return
        except Exception as exc:
            log.error("service call failed: %s", type(exc).__name__)
            self.failed.emit(UNEXPECTED_ERROR)
            return
        self.finished.emit(result)


class _Job(QObject):
    """GUI-thread owner of one thread + worker; delivers results via queued slots."""

    def __init__(
        self, fn: Callable[[], Any], on_ok: Callable[[Any], None], on_err: Callable[[str], None]
    ) -> None:
        super().__init__()
        self._on_ok = on_ok
        self._on_err = on_err
        self.qthread = QThread()
        self._worker = ServiceWorker(fn)
        self._worker.moveToThread(self.qthread)
        self.qthread.started.connect(self._worker.run)
        self._worker.finished.connect(self._ok)
        self._worker.failed.connect(self._err)
        self._worker.finished.connect(self.qthread.quit)
        self._worker.failed.connect(self.qthread.quit)
        self.qthread.finished.connect(self._cleanup)

    def start(self) -> None:
        self.qthread.start()

    @Slot(object)
    def _ok(self, result: object) -> None:
        self._deliver(self._on_ok, result)

    @Slot(str)
    def _err(self, message: str) -> None:
        self._deliver(self._on_err, message)

    @staticmethod
    def _deliver(callback: Callable[[Any], None], value: object) -> None:
        try:
            callback(value)
        except RuntimeError:
            # The widget that asked for the result was destroyed meanwhile.
            log.debug("worker result dropped: receiver gone")

    @Slot()
    def _cleanup(self) -> None:
        _ACTIVE.discard(self)
        self._worker.deleteLater()
        self.qthread.deleteLater()
        self.deleteLater()


# Strong references until each thread has finished (a GC'd running QThread crashes).
_ACTIVE: set[_Job] = set()


def run_in_thread(
    fn: Callable[..., Any],
    *args: Any,
    on_ok: Callable[[Any], None],
    on_err: Callable[[str], None],
    **kwargs: Any,
) -> None:
    """Call ``fn(*args, **kwargs)`` in a QThread; ``on_ok``/``on_err`` run in the GUI thread."""
    job = _Job(lambda: fn(*args, **kwargs), on_ok, on_err)
    _ACTIVE.add(job)
    job.start()


def shutdown_workers(timeout_ms: int = SHUTDOWN_WAIT_MS) -> None:
    """Ask running threads to finish and wait for them (network calls cannot be cancelled)."""
    for job in list(_ACTIVE):
        job.qthread.quit()
        if not job.qthread.wait(timeout_ms):
            log.warning("a service thread did not finish before shutdown")
