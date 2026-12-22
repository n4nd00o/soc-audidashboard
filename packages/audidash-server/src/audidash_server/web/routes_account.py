"""Minha conta: change the own password, see and end the own sessions."""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session as DbSession
from starlette.responses import RedirectResponse, Response

from audidash_server import audit, clock
from audidash_server.auth import service
from audidash_server.auth.csrf import csrf_protect
from audidash_server.auth.passwords import (
    MAX_LENGTH,
    MIN_LENGTH,
    WeakPasswordError,
    hash_password,
    validate_password,
)
from audidash_server.auth.ratelimit import LoginRateLimiter
from audidash_server.auth.routes import render
from audidash_server.auth.sessions import (
    ACCOUNT_URL,
    SESSION_COOKIE,
    create_session,
    current_session,
    current_user,
    set_cookie,
)
from audidash_server.db import get_session
from audidash_server.models import ApiToken, LoginCode, Session, User
from audidash_server.proxy import client_ip
from audidash_server.settings import Settings
from audidash_server.web.forms import Form, form_text
from audidash_server.web.layout import page_context

router = APIRouter(prefix=ACCOUNT_URL, dependencies=[Depends(csrf_protect)])

Db = Annotated[DbSession, Depends(get_session)]
CurrentUser = Annotated[User, Depends(current_user)]
CurrentSession = Annotated[Session, Depends(current_session)]

WRONG_MESSAGE = "Senha atual ou código incorreto. Cada código do autenticador só vale uma vez."
MISMATCH_MESSAGE = "As duas senhas novas não são iguais."
SAME_MESSAGE = "A senha nova deve ser diferente da atual."
SSO_MESSAGE = "A senha desta conta é gerida pelo provedor corporativo."
LIMIT_MESSAGE = "Muitas tentativas. Aguarde alguns minutos."


def _own_sessions(db: DbSession, user: User, settings: Settings) -> list[Session]:
    """The user's live, complete sessions, most recently used first."""
    now = clock.now()
    hours = settings.session_absolute_hours
    if user.auth_source == "sso":
        hours = min(hours, settings.sso_session_hours)
    query = select(Session).where(
        Session.user_id == user.id,
        Session.mfa_pending.is_(False),
        Session.last_seen_at >= now - timedelta(minutes=settings.session_idle_minutes),
        Session.created_at >= now - timedelta(hours=hours),
    )
    return list(db.scalars(query.order_by(Session.last_seen_at.desc())))


def _page(
    request: Request, db: DbSession, user: User, sess: Session, *, status: int = 200, **extra: Any
) -> Response:
    tokens = select(func.count()).select_from(ApiToken)
    tokens = tokens.where(ApiToken.user_id == user.id, ApiToken.expires_at > clock.now())
    context = page_context(
        user,
        sess,
        "account",
        forced=user.must_change_password,
        local=user.auth_source == "local",
        sessions=_own_sessions(db, user, request.app.state.settings),
        current_id=sess.id,
        api_tokens=db.scalar(tokens) or 0,
        min_length=MIN_LENGTH,
        max_length=MAX_LENGTH,
        **extra,
    )
    return render(request, "account.html", context, status_code=status)


def _end_access(db: DbSession, user_id: uuid.UUID, keep: uuid.UUID | None = None) -> None:
    """Drop every session (except `keep`), API token and login code of the user."""
    sessions = delete(Session).where(Session.user_id == user_id)
    if keep is not None:
        sessions = sessions.where(Session.id != keep)
    db.execute(sessions)
    db.execute(delete(ApiToken).where(ApiToken.user_id == user_id))
    db.execute(delete(LoginCode).where(LoginCode.user_id == user_id))


def _record(db: DbSession, user: User, action: str, request: Request, **details: str) -> None:
    audit.record(
        db,
        action=action,
        actor_user_id=user.id,
        actor_device_id=None,
        target=user.username,
        details={"ip": client_ip(request) or "unknown", **details},
    )


def _new_password_problem(user: User, current: str, new: str, confirm: str) -> str | None:
    if new != confirm:
        return MISMATCH_MESSAGE
    if new == current:
        return SAME_MESSAGE
    try:
        validate_password(new, user.username)
    except WeakPasswordError as exc:
        return str(exc)
    return None


@router.get("")
def page(request: Request, db: Db, user: CurrentUser, sess: CurrentSession) -> Response:
    return _page(request, db, user, sess, changed=request.query_params.get("changed") == "1")


@router.post("/password")
def change_password(
    request: Request, db: Db, user: CurrentUser, sess: CurrentSession, form: Form
) -> Response:
    if user.auth_source != "local":
        return _page(request, db, user, sess, status=409, error=SSO_MESSAGE)
    limiter: LoginRateLimiter = request.app.state.login_limiter
    ip = client_ip(request)
    if not limiter.hit(ip or "unknown"):
        return _page(request, db, user, sess, status=429, error=LIMIT_MESSAGE)
    current, new = form_text(form, "current"), form_text(form, "new")
    problem = _new_password_problem(user, current, new, form_text(form, "confirm"))
    if problem:
        return _page(request, db, user, sess, status=422, error=problem)
    settings: Settings = request.app.state.settings
    # The forced change comes right after a sign-in that already used this code.
    code = None if user.must_change_password else form_text(form, "totp")
    if not service.confirm_identity(
        db,
        user,
        password=current,
        totp_code=code,
        secret_key=settings.secret_key.get_secret_value(),
        failure_action="user.password_change_failure",
        ip=ip,
    ):
        return _page(request, db, user, sess, status=401, error=WRONG_MESSAGE)
    user.password_hash = hash_password(new)
    user.must_change_password = False
    _record(db, user, "user.password_change", request)
    _end_access(db, user.id)
    token, _ = create_session(db, user, ip, user_agent=request.headers.get("user-agent"))
    db.commit()
    response = RedirectResponse(f"{ACCOUNT_URL}?changed=1", status_code=303)
    set_cookie(response, SESSION_COOKIE, token)
    return response


@router.post("/sessions/end-others")
def end_others(request: Request, db: Db, user: CurrentUser, sess: CurrentSession) -> Response:
    _end_access(db, user.id, keep=sess.id)
    _record(db, user, "session.end", request, scope="others")
    db.commit()
    return RedirectResponse(ACCOUNT_URL, status_code=303)


@router.post("/sessions/{session_id}/end")
def end_one(
    session_id: uuid.UUID, request: Request, db: Db, user: CurrentUser, sess: CurrentSession
) -> Response:
    target = db.get(Session, session_id)
    if target is None or target.user_id != user.id or target.id == sess.id:
        raise HTTPException(status_code=404, detail="Sessão não encontrada")
    db.delete(target)
    _record(db, user, "session.end", request, scope="one")
    db.commit()
    return RedirectResponse(ACCOUNT_URL, status_code=303)
