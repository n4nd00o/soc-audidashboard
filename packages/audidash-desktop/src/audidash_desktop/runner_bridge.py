"""Plugin runs in a QThread, pinned to the reviewed manifest, cancellable from the GUI."""

import logging
import threading
from pathlib import Path

from audidash_core.catalog import CatalogEntry
from audidash_core.interpreter import python_for_plugins
from audidash_core.manifest import Runtime
from audidash_core.runner import DEFAULT_TIMEOUT_S, RunInput, run_local
from PySide6.QtCore import QObject, QThread, Signal

log = logging.getLogger(__name__)


class RunWorker(QThread):
    """Runs one ``run_local`` call; ``result_ready(RunResult)`` fires from the worker thread
    and is delivered queued to receivers living in the GUI thread."""

    result_ready = Signal(object)
    failed = Signal(str)

    def __init__(
        self,
        entry: CatalogEntry,
        run_input: RunInput,
        timeout_s: int = DEFAULT_TIMEOUT_S,
        parent: QObject | None = None,
        configured_python: Path | None = None,
    ) -> None:
        super().__init__(parent)
        self._entry = entry
        self._input = run_input
        self._timeout_s = timeout_s
        self._configured_python = configured_python
        self._cancel = threading.Event()

    def cancel(self) -> None:
        """Ask the runner to kill the plugin's process tree (thread-safe)."""
        self._cancel.set()

    def run(self) -> None:
        entry = self._entry
        try:
            # Frozen apps never run plugins with their own executable: system Python or None.
            python = (
                python_for_plugins(self._configured_python)
                if entry.manifest.runtime is Runtime.python
                else None
            )
            # Pin what was reviewed: plugin.yaml or file swaps after the review are blocked.
            result = run_local(
                entry.path,
                self._input,
                self._timeout_s,
                expected_manifest=entry.manifest,
                expected_manifest_sha256=entry.manifest_sha256,
                cancel_event=self._cancel,
                python=python,
            )
        except Exception as exc:  # run_local never raises; this is a last-resort guard
            log.error("plugin run failed: %s", type(exc).__name__)
            self.failed.emit("Erro inesperado ao executar o plugin.")
            return
        self.result_ready.emit(result.model_copy(update={"trust": entry.trust.value}))
