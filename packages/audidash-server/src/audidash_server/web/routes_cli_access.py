"""Acesso pela CLI: a signed-in user gets a one-time login code for the CLI or the desktop."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session as DbSession
from starlette.responses import Response

from audidash_server import audit
from audidash_server.auth import login_codes
from audidash_server.auth.csrf import csrf_protect
from audidash_server.auth.routes import render
from audidash_server.auth.sessions import current_session, current_user
from audidash_server.auth.stepup import recent_confirmation
from audidash_server.db import get_session
from audidash_server.models import Session, User
from audidash_server.proxy import client_ip
from audidash_server.web.layout import page_context

router = APIRouter(prefix="/cli-access", dependencies=[Depends(csrf_protect)])

Db = Annotated[DbSession, Depends(get_session)]
CurrentUser = Annotated[User, Depends(current_user)]
CurrentSession = Annotated[Session, Depends(current_session)]


def _page(request: Request, user: User, sess: Session, code: str | None = None) -> Response:
    minutes = int(login_codes.TTL.total_seconds() // 60)
    context = page_context(user, sess, "cli_access", code=code, ttl_minutes=minutes)
    return render(request, "cli_access.html", context)


@router.get("")
def page(request: Request, user: CurrentUser, sess: CurrentSession) -> Response:
    return _page(request, user, sess)


@router.post("/code", dependencies=[Depends(recent_confirmation("/cli-access"))])
def new_code(request: Request, db: Db, user: CurrentUser, sess: CurrentSession) -> Response:
    code = login_codes.issue(db, user.id)
    audit.record(
        db,
        action="login.code.issue",
        actor_user_id=user.id,
        actor_device_id=None,
        target=user.username,
        details={"ip": client_ip(request) or "unknown"},
    )
    db.commit()
    response = _page(request, user, sess, code)
    response.headers["Cache-Control"] = "no-store"
    return response
