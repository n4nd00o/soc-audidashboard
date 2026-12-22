"""Prove the second factor again before a critical action (auth/stepup.py)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import update
from sqlalchemy.orm import Session as DbSession
from starlette.responses import Response

from audidash_server import audit, clock
from audidash_server.auth import service
from audidash_server.auth.csrf import csrf_protect
from audidash_server.auth.ratelimit import LoginRateLimiter
from audidash_server.auth.routes import render
from audidash_server.auth.sessions import current_session, current_user
from audidash_server.auth.stepup import CONFIRM_URL, is_recent, return_page
from audidash_server.db import get_session
from audidash_server.models import Session, User
from audidash_server.proxy import client_ip
from audidash_server.web.forms import Form, form_text
from audidash_server.web.layout import page_context

router = APIRouter(prefix=CONFIRM_URL, dependencies=[Depends(csrf_protect)])

Db = Annotated[DbSession, Depends(get_session)]
CurrentUser = Annotated[User, Depends(current_user)]
CurrentSession = Annotated[Session, Depends(current_session)]

WRONG_MESSAGE = "Código incorreto. Cada código do autenticador só vale uma vez."
SSO_MESSAGE = "Esta conta confirma no provedor corporativo."
LIMIT_MESSAGE = "Muitas tentativas. Aguarde alguns minutos."


def _page(
    request: Request, user: User, sess: Session, page: str, *, status: int = 200, error: str = ""
) -> Response:
    local = user.auth_source == "local"
    context = page_context(user, sess, "", next_page=page, local=local, error=error)
    return render(request, "confirm.html", context, status_code=status)


@router.get("")
def form(request: Request, user: CurrentUser, sess: CurrentSession) -> Response:
    page = return_page(request.query_params.get("next", ""))
    if is_recent(sess):
        return RedirectResponse(page, status_code=303)
    return _page(request, user, sess, page)


@router.post("")
def confirm(
    request: Request, db: Db, user: CurrentUser, sess: CurrentSession, form: Form
) -> Response:
    page = return_page(form_text(form, "next"))
    if user.auth_source != "local":
        return _page(request, user, sess, page, status=409, error=SSO_MESSAGE)
    limiter: LoginRateLimiter = request.app.state.login_limiter
    ip = client_ip(request)
    if not limiter.hit(ip or "unknown"):
        return _page(request, user, sess, page, status=429, error=LIMIT_MESSAGE)
    user_id, session_id = user.id, sess.id
    if not service.confirm_identity(
        db,
        user,
        session_id,
        password=None,
        totp_code=form_text(form, "totp"),
        secret_key=request.app.state.settings.secret_key.get_secret_value(),
        failure_action="identity.confirm_failure",
        ip=ip,
    ):
        db.expire_all()  # the third miss ends the session
        kept, owner = db.get(Session, session_id), db.get(User, user_id)
        if kept is None or owner is None:
            return RedirectResponse("/login", status_code=303)
        return _page(request, owner, kept, page, status=401, error=WRONG_MESSAGE)
    confirmed = db.execute(
        update(Session)
        .where(Session.id == session_id)
        .values(confirmed_at=clock.now(), failed_checks=0)
        .execution_options(synchronize_session=False)
    )
    if getattr(confirmed, "rowcount", 0) != 1:  # ended by a concurrent request
        db.rollback()
        return RedirectResponse("/login", status_code=303)
    audit.record(
        db,
        action="identity.confirm",
        actor_user_id=user_id,
        actor_device_id=None,
        target=user.username,
        details={"ip": ip or "unknown"},
    )
    db.commit()
    return RedirectResponse(page, status_code=303)
