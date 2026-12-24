"""The privacy notice: what is kept, for how long and who sees it. Open, to be read before use."""

from __future__ import annotations

from fastapi import APIRouter, Request
from starlette.responses import Response

from audidash_server.auth.routes import render
from audidash_server.settings import Settings

router = APIRouter()


@router.get("/privacy")
def page(request: Request) -> Response:
    settings: Settings = request.app.state.settings
    context = {"days": settings.retention_days, "automatic": settings.retention_auto}
    return render(request, "privacy.html", context)
