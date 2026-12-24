"""Minha conta: change the own password, see and end the own sessions, take the own data."""

from __future__ import annotations

import json
import uuid
from datetime import timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession
from starlette.responses import RedirectResponse, Response

from audidash_server import audit, clock
from audidash_server.auth import service
from audidash_server.auth.csrf import csrf_protect
from audidash_server.auth.passwords import (
    MAX_LENGTH,
    MIN_LENGTH,
    WeakPasswordError,
    validate_password,
)
from audidash_server.auth.ratelimit import LoginRateLimiter
from audidash_server.auth.recovery import end_access, set_own_password
from audidash_server.auth.routes import render
from audidash_server.auth.sessions import (
    ACCOUNT_URL,
    SESSION_COOKIE,
    create_session,
    current_session,
    current_user,
    set_cookie,
)
from audidash_server.auth.stepup import recent_confirmation
from audidash_server.db import get_session
from audidash_server.models import ApiToken, Session, User
from audidash_server.proxy import client_ip
from audidash_server.services import own_data
from audidash_server.settings import Settings
from audidash_server.web.forms import Form, form_text
from audidash_server.web.layout import page_context

router = APIRouter(prefix=ACCOUNT_URL, dependencies=[Depends(csrf_protect)])

Db = Annotated[DbSession, Depends(get_session)]
CurrentUser = Annotated[User, Depends(current_user)]
CurrentSession = Annotated[Session, Depends(current_session)]

NOT_ENDED_MESSAGE = "Senha incorreta. Nenhum acesso foi encerrado."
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


def _refused(
    request: Request, db: DbSession, user_id: uuid.UUID, session_id: uuid.UUID, message: str
) -> Response:
    """The page with an error, or the login when the session is gone (guesses, double click)."""
    db.expire_all()  # the check may have deleted the session
    sess, user = db.get(Session, session_id), db.get(User, user_id)
    if sess is None or user is None:
        return RedirectResponse("/login", status_code=303)
    return _page(request, db, user, sess, status=401, error=message)


def _confirmed(
    request: Request,
    db: DbSession,
    user: User,
    sess: Session,
    *,
    password: str,
    code: str | None,
    action: str,
) -> bool:
    settings: Settings = request.app.state.settings
    return service.confirm_identity(
        db,
        user,
        sess.id,
        password=password,
        totp_code=code,
        secret_key=settings.secret_key.get_secret_value(),
        failure_action=f"{action}_failure",
        ip=client_ip(request),
    )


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
    # The forced change comes right after a sign-in that already used this code.
    code = None if user.must_change_password else form_text(form, "totp")
    action = "user.password_change"
    user_id, session_id = user.id, sess.id
    if not _confirmed(request, db, user, sess, password=current, code=code, action=action):
        return _refused(request, db, user_id, session_id, WRONG_MESSAGE)
    set_own_password(user, new)
    _record(db, user, action, request)
    notice, confirmed_at = sess.notice, sess.confirmed_at if code is None else clock.now()
    end_access(db, user_id)
    token, row = create_session(
        db, user, ip, user_agent=request.headers.get("user-agent"), confirmed_at=confirmed_at
    )
    row.notice = notice
    db.commit()
    response = RedirectResponse(f"{ACCOUNT_URL}?changed=1", status_code=303)
    set_cookie(response, SESSION_COOKIE, token)
    return response


@router.post("/data", dependencies=[Depends(recent_confirmation(ACCOUNT_URL))])
def download_own_data(request: Request, db: Db, user: CurrentUser) -> Response:
    """Everything kept about this person, as a file. A stolen session alone does not get it."""
    _record(db, user, "account.data_export", request)
    db.commit()
    body = json.dumps(own_data.collect(db, user), ensure_ascii=False, indent=2)
    headers = {"Content-Disposition": 'attachment; filename="audidash-meus-dados.json"'}
    return Response(body, media_type="application/json", headers=headers)


@router.post("/notice/dismiss")
def dismiss_notice(db: Db, sess: CurrentSession) -> Response:
    sess.notice = None
    db.commit()
    return RedirectResponse("/", status_code=303)


def _end(
    request: Request,
    db: DbSession,
    user: User,
    sess: Session,
    password: str,
    target: Session | None,
) -> Response:
    """End `target`, or everything but this session. A local account confirms its password."""
    user_id, session_id = user.id, sess.id
    limiter: LoginRateLimiter = request.app.state.login_limiter
    if user.auth_source == "local":
        if not limiter.hit(client_ip(request) or "unknown"):
            return _page(request, db, user, sess, status=429, error=LIMIT_MESSAGE)
        if not _confirmed(
            request, db, user, sess, password=password, code=None, action="session.end"
        ):
            return _refused(request, db, user_id, session_id, NOT_ENDED_MESSAGE)
    if target is None:
        end_access(db, user_id, keep=session_id)
    else:
        db.delete(target)
    sess.failed_checks = 0
    _record(db, user, "session.end", request, scope="others" if target is None else "one")
    db.commit()
    return RedirectResponse(ACCOUNT_URL, status_code=303)


@router.post("/sessions/end-others")
def end_others(
    request: Request, db: Db, user: CurrentUser, sess: CurrentSession, form: Form
) -> Response:
    return _end(request, db, user, sess, form_text(form, "current"), None)


@router.post("/sessions/{session_id}/end")
def end_one(
    session_id: uuid.UUID,
    request: Request,
    db: Db,
    user: CurrentUser,
    sess: CurrentSession,
    form: Form,
) -> Response:
    target = db.get(Session, session_id)
    if target is None or target.user_id != user.id or target.id == sess.id:
        raise HTTPException(status_code=404, detail="Sessão não encontrada")
    return _end(request, db, user, sess, form_text(form, "current"), target)
