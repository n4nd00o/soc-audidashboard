"""Upload of a finished run from the Executar page (worker thread, plain-text feedback)."""

from functools import partial
from typing import Any

from audidash_core.cli_format import clean_line
from audidash_core.client import service
from audidash_core.client.api import AssetInfo, UploadSummary
from audidash_core.runner import RunResult, RunStatus

from audidash_desktop.pages.run_labels import NOT_UPLOADED, upload_summary
from audidash_desktop.workers import run_in_thread


def begin_upload(page: Any, result: RunResult, asset: AssetInfo | None, upload: bool) -> None:
    """Send ``result`` when the user asked for it and the run finished ok."""
    if not upload or asset is None:
        return
    if result.status is not RunStatus.ok:
        page.upload_label.setText(NOT_UPLOADED)
        return
    page.upload_label.setText("Enviando ao servidor…")
    page.upload_started.emit(result)
    run_in_thread(
        service.upload,
        result,
        asset.name,
        directory=page._dir,
        on_ok=partial(on_uploaded, page, result=result),
        on_err=partial(on_upload_failed, page, result=result),
    )


def on_uploaded(page: Any, summary: object, result: RunResult | None = None) -> None:
    if isinstance(summary, UploadSummary):
        page.upload_label.setText(upload_summary(summary))
        if result is not None:
            page.uploaded.emit(result)
    elif result is not None:
        on_upload_failed(page, "resposta inesperada do servidor", result=result)


def on_upload_failed(page: Any, message: str, result: RunResult | None = None) -> None:
    page.upload_label.setText(clean_line(f"Falha no envio: {message}"))
    if result is not None:
        page.upload_failed.emit(result)
