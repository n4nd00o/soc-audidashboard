"""First-run page: create the first administrator (``/setup``), then enrol TOTP as usual."""

from __future__ import annotations

import logging
import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession
from starlette.responses import Response

from audidash_server import audit, clock
from audidash_server.auth import first_admin
from audidash_server.auth.csrf import check_login_csrf, issue_login_csrf, set_login_csrf_cookie
from audidash_server.auth.passwords import (
    USERNAME_RE,
    WeakPasswordError,
    hash_password,
    validate_password,
)
from audidash_server.auth.ratelimit import LoginRateLimiter
from audidash_server.auth.sessions import SESSION_COOKIE, create_session, set_cookie
from audidash_server.db import get_session
from audidash_server.models import Role, User
from audidash_server.proxy import client_ip
from audidash_server.settings import Settings

logger = logging.getLogger(__name__)
router = APIRouter()
Db = Annotated[DbSession, Depends(get_session)]
FormStr = Annotated[str, Form()]

WRONG_CODE = "Código de instalação inválido."
BAD_USERNAME = "Nome de usuário inválido (3 a 64 caracteres: letras, números, _ . -)."
MISMATCH = "As senhas não conferem."
EXPIRED = "O formulário expirou. Recarregue a página e tente novamente."
RATE_LIMITED = "Muitas tentativas. Aguarde alguns minutos e tente novamente."


def _settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


def _page(
    request: Request, *, error: str | None = None, username: str = "", status_code: int = 200
) -> Response:
    token, fresh = issue_login_csrf(request)
    response: Response = request.app.state.templates.TemplateResponse(
        request,
        "setup.html",
        {"login_csrf": token, "error": error, "username": username},
        status_code=status_code,
    )
    if fresh is not None:
        set_login_csrf_cookie(response, fresh)
    return response


@router.get("/setup")
def setup_form(request: Request, db: Db) -> Response:
    if not first_admin.needs_setup(db):
        return Response(status_code=404)
    first_admin.ensure_code(_settings(request).data_dir)
    return _page(request)


def _problem(username: str, password: str, confirm: str) -> str | None:
    if not USERNAME_RE.match(username):
        return BAD_USERNAME
    if password != confirm:
        return MISMATCH
    try:
        validate_password(password, username)
    except WeakPasswordError as exc:
        return str(exc)
    return None


def _create(db: DbSession, username: str, password: str) -> User | None:
    """The admin, or None when someone else finished the setup at the same time."""
    user = User(
        id=uuid.uuid4(),
        username=username,
        password_hash=hash_password(password),
        totp_secret_enc=None,  # enrolled right after, on /totp/setup
        role=Role.admin,
        failed_logins=0,
        created_at=clock.now(),
    )
    first_admin.lock_setup(db)  # PostgreSQL: one setup at a time until commit
    try:
        with db.begin_nested():
            db.add(user)
            db.flush()
    except IntegrityError:  # the same name, created by a concurrent setup
        db.rollback()
        return None
    if first_admin.user_count(db) != 1:
        db.rollback()
        return None
    audit.record(
        db,
        action="setup.admin_created",
        actor_user_id=user.id,
        actor_device_id=None,
        target=username,
        details={"via": "web"},
    )
    return user


@router.post("/setup")
def setup_submit(  # nosec B107
    request: Request,
    db: Db,
    code: FormStr = "",
    username: FormStr = "",
    password: FormStr = "",
    confirm: FormStr = "",
    csrf_token: FormStr = "",
) -> Response:
    if not first_admin.needs_setup(db):
        return Response(status_code=404)
    if not check_login_csrf(request, csrf_token):
        return _page(request, error=EXPIRED, status_code=403)
    limiter: LoginRateLimiter = request.app.state.login_limiter
    ip = client_ip(request)
    if not limiter.hit(ip or "unknown"):
        return _page(request, error=RATE_LIMITED, status_code=429)
    data_dir = _settings(request).data_dir
    shown = username[:64] if USERNAME_RE.match(username[:64]) else ""
    if not first_admin.code_matches(data_dir, code):
        return _page(request, error=WRONG_CODE, username=shown, status_code=400)
    problem = _problem(username, password, confirm)
    if problem is not None:
        return _page(request, error=problem, username=shown, status_code=400)
    user = _create(db, username, password)
    if user is None:
        return Response(status_code=404)
    token, _ = create_session(
        db, user, ip, pending=True, user_agent=request.headers.get("user-agent")
    )
    db.commit()
    try:
        first_admin.discard_code(data_dir)
    except OSError:  # the code is useless now that an account exists; keep the session
        logger.warning("could not remove the used installation code file")
    response = RedirectResponse("/totp/setup", status_code=303)
    set_cookie(response, SESSION_COOKIE, token)
    return response
