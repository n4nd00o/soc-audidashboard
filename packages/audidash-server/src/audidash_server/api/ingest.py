"""POST /api/v1/runs (mTLS + bearer, analyst/admin): upload one run result."""

from __future__ import annotations

import uuid
from typing import Any

from audidash_core.findings import MAX_ITEM_KEY_CHARS, MAX_REFERENCE_CHARS, Finding
from audidash_core.runner import RunResult
from audidash_core.sanitizer import MAX_EVIDENCE_CHARS, redact, redact_capped, sanitize_finding
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.concurrency import run_in_threadpool

from audidash_server.api.deps import Db, Writer
from audidash_server.api.errors import sanitized_errors
from audidash_server.body_limit import UPLOAD_LIMIT
from audidash_server.services.ingest import IngestError, ingest_run
from audidash_server.textguard import nul_path

router = APIRouter(prefix="/api/v1")

MAX_BODY_BYTES = UPLOAD_LIMIT


def _redacted_finding(finding: Finding) -> Finding:
    clean = sanitize_finding(finding)  # title, evidence, recommendation
    item_key = None if clean.item_key is None else redact(clean.item_key)[:MAX_ITEM_KEY_CHARS]
    references = [redact(r)[:MAX_REFERENCE_CHARS] for r in clean.references]
    return clean.model_copy(update={"item_key": item_key, "references": references})


def redacted(result: RunResult) -> RunResult:
    """``result`` with every free-text field redacted again, whatever the client did."""
    return result.model_copy(
        update={
            "findings": [_redacted_finding(f) for f in result.findings],
            "reason": None if result.reason is None else redact_capped(result.reason, 2000),
            "warnings": [redact_capped(w, 2000) for w in result.warnings],
            "stderr_tail": redact_capped(result.stderr_tail, MAX_EVIDENCE_CHARS),
        }
    )


class IngestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: uuid.UUID
    asset: str = Field(min_length=1, max_length=128)
    result: RunResult


async def read_limited_body(request: Request, limit: int = MAX_BODY_BYTES) -> bytes:
    """Request body, refusing (413) anything over `limit` bytes before or while reading it."""
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            size = int(declared)
        except ValueError:
            raise HTTPException(status_code=400, detail="invalid Content-Length") from None
        if size > limit:
            raise HTTPException(status_code=413, detail="request body too large")
    chunks: list[bytes] = []
    received = 0
    async for chunk in request.stream():
        received += len(chunk)
        if received > limit:
            raise HTTPException(status_code=413, detail="request body too large")
        chunks.append(chunk)
    return b"".join(chunks)


def _redact_and_ingest(db: Any, *, result: RunResult, **kwargs: Any) -> Any:
    """Redaction is CPU work on up to 5 MB: done in the worker thread, never on the event loop."""
    return ingest_run(db, result=redacted(result), **kwargs)  # defence in depth


@router.post("/runs", status_code=201)
async def upload_run(
    request: Request,
    db: Db,
    principal: Writer,
) -> JSONResponse:
    media_type = request.headers.get("content-type", "").partition(";")[0].strip().lower()
    if media_type != "application/json":
        raise HTTPException(status_code=415, detail="Content-Type must be application/json")
    raw = await read_limited_body(request)
    try:
        body = IngestRequest.model_validate_json(raw)
    except ValidationError as exc:
        return JSONResponse({"detail": sanitized_errors(exc.errors())}, status_code=422)
    nul_field = nul_path(body.model_dump())
    if nul_field is not None:  # PostgreSQL text cannot hold NUL: reject before any query
        detail = f"{nul_field} must not contain NUL (0x00) characters"
        return JSONResponse({"detail": detail}, status_code=422)
    try:
        outcome = await run_in_threadpool(
            _redact_and_ingest,
            db,
            run_id=body.run_id,
            asset_name=body.asset,
            result=body.result,
            device=principal.device,
            user=principal.user,
        )
    except IngestError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None
    return JSONResponse(outcome.summary, status_code=201 if outcome.created else 200)
