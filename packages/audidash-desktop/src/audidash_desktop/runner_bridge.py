"""Plugin runs in a QThread, pinned to the reviewed manifest, cancellable from the GUI.

Local plugins run through ``run_local``; remote ones through the shared client service, which
resolves the asset's connection settings and credentials; cloud ones through the cloud façade,
which mints the short-lived tokens the user approved. Connecting never happens in the GUI
thread.
"""

import logging
import threading
from pathlib import Path

from audidash_core import sandbox
from audidash_core.catalog import CatalogEntry
from audidash_core.client import cloud, remote
from audidash_core.client.api import AssetInfo
from audidash_core.client.config import ClientError, default_config_dir
from audidash_core.interpreter import python_for_plugins
from audidash_core.manifest import Connection, Execution, Runtime
from audidash_core.runner import DEFAULT_TIMEOUT_S, RunInput, run_local
from audidash_core.runner_common import RunResult
from PySide6.QtCore import QObject, QThread, Signal

from audidash_desktop.messages import client_error_text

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
        asset: AssetInfo | None = None,
        config_dir: Path | None = None,
        root_confirmed: bool = False,
        approved_credentials: frozenset[str] = frozenset(),
    ) -> None:
        super().__init__(parent)
        self._entry = entry
        self._input = run_input
        self._timeout_s = timeout_s
        self._configured_python = configured_python
        self._asset = asset
        self._root_confirmed = root_confirmed
        self._approved = approved_credentials
        self._config_dir = config_dir if config_dir is not None else default_config_dir()
        self._cancel = threading.Event()

    def cancel(self) -> None:
        """Ask the runner to kill the plugin's process tree (thread-safe)."""
        self._cancel.set()

    def _python(self) -> Path | None:
        """Frozen apps never run plugins with their own executable: system Python or None."""
        if self._entry.manifest.runtime is not Runtime.python:
            return None
        return python_for_plugins(self._configured_python)

    def _run_remote(self) -> RunResult:
        entry = self._entry
        return remote.run_remote_for_asset(
            entry.path,
            self._input,
            self._asset,
            directory=self._config_dir,
            manifest=entry.manifest,
            manifest_sha256=entry.manifest_sha256,
            cancel_event=self._cancel,
            timeout_s=self._timeout_s,
            root_confirmed=self._root_confirmed,
        )

    def _run_cloud(self) -> RunResult:
        entry = self._entry
        return cloud.run_cloud_for_asset(
            entry.path,
            self._input,
            self._asset,
            directory=self._config_dir,
            manifest=entry.manifest,
            manifest_sha256=entry.manifest_sha256,
            approved_credentials=self._approved,
            cancel_event=self._cancel,
            timeout_s=self._timeout_s,
            python=self._python(),
            allow_unsandboxed=sandbox.may_run_unsandboxed(entry.trust),
        )

    def _run_local(self) -> RunResult:
        entry = self._entry
        # Pin what was reviewed: plugin.yaml or file swaps after the review are blocked.
        return run_local(
            entry.path,
            self._input,
            self._timeout_s,
            expected_manifest=entry.manifest,
            expected_manifest_sha256=entry.manifest_sha256,
            cancel_event=self._cancel,
            python=self._python(),
            allow_unsandboxed=sandbox.may_run_unsandboxed(entry.trust),
        )

    def run(self) -> None:
        entry = self._entry
        try:
            if entry.manifest.connection is Connection.cloud_api:
                result = self._run_cloud()
            elif entry.manifest.execution is Execution.remote:
                result = self._run_remote()
            else:
                result = self._run_local()
        except ClientError as exc:
            self.failed.emit(client_error_text(exc))
            return
        except Exception as exc:  # the runners never raise; this is a last-resort guard
            log.error("plugin run failed: %s", type(exc).__name__)
            self.failed.emit("Erro inesperado ao executar o plugin.")
            return
        self.result_ready.emit(result.model_copy(update={"trust": entry.trust.value}))
