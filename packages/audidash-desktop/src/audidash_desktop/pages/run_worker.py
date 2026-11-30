"""Worker lifecycle of the Executar page: start, cancel, finish, host-key retry and shutdown.

The controller owns the ``RunWorker`` (a QThread) of the page and everything that happens when
it ends. A closing page never starts or reports anything new.
"""

import logging
from typing import Any

from audidash_core.catalog import CatalogEntry
from audidash_core.cli_format import clean_line
from audidash_core.client.api import AssetInfo
from audidash_core.runner import RunInput, RunResult
from audidash_core.scoring import Criticality

from audidash_desktop.pages.run_labels import CHANGED_SINCE_REVIEW, run_summary
from audidash_desktop.pages.run_remote import TRUSTING_TEXT, WAITING_TEXT
from audidash_desktop.pages.run_upload import begin_upload
from audidash_desktop.runner_bridge import RunWorker

SHUTDOWN_WAIT_MS = 5000
log = logging.getLogger(__name__)

# Run threads that did not stop at shutdown: a running QThread must never be destroyed.
STUCK_WORKERS: set[RunWorker] = set()


class RunController:
    """Drives one page's runs; ``page`` is the ``RunPage`` (its widgets, signals and state)."""

    def __init__(self, page: Any) -> None:
        self.page = page
        self.worker: RunWorker | None = None
        self.closing = False

    def launch(
        self, entry: CatalogEntry, run_input: RunInput, asset: AssetInfo | None, upload: bool
    ) -> None:
        page = self.page
        if page.running or self.closing:
            return
        # The runner pin still blocks later swaps; this refuses early with a clear message.
        if not page._still_as_reviewed(entry):
            page._fail(CHANGED_SINCE_REVIEW)
            return
        page.status_label.setText("Executando…")
        page.upload_label.setText("")
        page.host_keys.reset()
        page._pending = (asset, upload)
        page._last_run = (entry, run_input)
        self.start_worker(entry, run_input, asset)

    def start_worker(
        self, entry: CatalogEntry, run_input: RunInput, asset: AssetInfo | None
    ) -> None:
        page = self.page
        if self.closing:
            return
        worker = RunWorker(
            entry,
            run_input,
            configured_python=page._configured_python(),
            asset=asset,
            config_dir=page._dir,
            root_confirmed=page._root_ok,
            approved_credentials=page._approved,
        )
        # Bound methods of this GUI-thread widget: the signals are delivered queued.
        worker.result_ready.connect(page._on_result)
        worker.failed.connect(page._on_run_failed)
        self.worker = worker
        page._update_buttons()
        page._update_upload()
        worker.start()

    def retry_after_trust(self) -> None:
        """The user trusted the host key: run once more, still as reviewed."""
        page = self.page
        last, (asset, _upload) = page._last_run, page._pending
        if self.closing:
            return
        if last is None or not page._still_as_reviewed(last[0]):
            page._fail(CHANGED_SINCE_REVIEW)
            page._update_buttons()
            return
        page.status_label.setText("Executando…")
        self.start_worker(last[0], last[1], asset)

    def present_blocked(self, result: RunResult) -> None:
        page = self.page
        asset, upload = page._pending
        page._update_buttons()
        page._update_upload()
        self.present(result, asset, upload)

    def host_key_failed(self, message: str) -> None:
        page = self.page
        page.status_label.setText(clean_line(f"Não foi possível confiar na chave: {message}"))
        page._update_buttons()

    def cancel(self) -> None:
        page = self.page
        if self.worker is None and page.host_keys.busy:
            page.host_keys.cancel()
            page.status_label.setText("Cancelando…")
            return
        if self.worker is not None:
            page.cancel_button.setEnabled(False)
            page.status_label.setText("Cancelando…")
            self.worker.cancel()

    def finish(self) -> None:
        page = self.page
        worker, self.worker = self.worker, None
        if worker is not None:
            worker.wait(SHUTDOWN_WAIT_MS)  # result already emitted: the thread is ending
            worker.deleteLater()
        page._update_buttons()
        page._update_upload()

    def on_failed(self, message: str) -> None:
        self.finish()
        self.page.status_label.setText(message)

    def on_result(self, result: object) -> None:
        page = self.page
        asset, upload = page._pending
        self.finish()
        if not isinstance(result, RunResult) or self.closing:
            return
        handled = page.host_keys.handle(
            result,
            retry=self.retry_after_trust,
            done=lambda: self.present_blocked(result),
            failed=self.host_key_failed,
            trusting=lambda: page.status_label.setText(TRUSTING_TEXT),
        )
        if handled:
            page.status_label.setText(WAITING_TEXT)
            page._update_buttons()
            return
        self.present(result, asset, upload)

    def present(self, result: RunResult, asset: AssetInfo | None, upload: bool) -> None:
        page = self.page
        criticality = asset.criticality if asset is not None else Criticality.medium
        page.status_label.setText(run_summary(result, criticality))
        asset_name = asset.name if asset is not None else None
        page.run_finished.emit(result, asset_name)
        begin_upload(page, result, asset, upload)

    def shutdown(self) -> None:
        """Cancel a running plugin and wait for its thread (window close)."""
        self.closing = True
        self.page.host_keys.shutdown()
        self.page.cloud.shutdown()
        worker = self.worker
        if worker is None:
            return
        worker.cancel()
        if not worker.wait(SHUTDOWN_WAIT_MS):
            # Keep the reference: destroying a running QThread aborts the process.
            log.warning("plugin run thread did not finish before shutdown")
            STUCK_WORKERS.add(worker)
