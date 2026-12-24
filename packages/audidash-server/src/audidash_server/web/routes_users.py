"""Users page (admin only): create, change role, disable/enable and reset access.

Temporary passwords are invented by the server and shown once, on the answer that made them.
"""

from __future__ import annotations

import re
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession
from starlette.responses import RedirectResponse, Response

from audidash_server import audit, clock
from audidash_server.auth.csrf import csrf_protect
from audidash_server.auth.passwords import dummy_hash
from audidash_server.auth.rbac import require_role
from audidash_server.auth.recovery import (
    TEMPORARY_TTL,
    end_everything,
    reset_access,
    set_temporary_password,
)
from audidash_server.auth.removal import REMOVED, remove_account
from audidash_server.auth.routes import render
from audidash_server.auth.sessions import current_session, current_user
from audidash_server.auth.stepup import recent_confirmation
from audidash_server.db import get_session
from audidash_server.models import Role, Session, User
from audidash_server.textguard import without_nul
from audidash_server.web.forms import Form, form_text
from audidash_server.web.layout import page_context

# Any new, changed or restored account can outlive a stolen session.
CRITICAL = [Depends(recent_confirmation("/users"))]
router = APIRouter(prefix="/users", dependencies=[require_role(Role.admin), Depends(csrf_protect)])

Db = Annotated[DbSession, Depends(get_session)]
CurrentUser = Annotated[User, Depends(current_user)]
CurrentSession = Annotated[Session, Depends(current_session)]

USERNAME = re.compile(r"[A-Za-z0-9_.-]{3,64}")
ROLE_LABELS = {Role.admin: "Administrador", Role.analyst: "Analista", Role.viewer: "Visualizador"}
USERNAME_MESSAGE = (
    "Usuário inválido: use de 3 a 64 caracteres entre letras, números, '_', '.' e '-'."
)
ROLE_MESSAGE = "Perfil inválido."
DUPLICATE_MESSAGE = "Já existe um usuário com esse nome."
SELF_RESET_MESSAGE = "Para a sua conta, use a página Minha conta."
SSO_RESET_MESSAGE = "O acesso desta conta é gerido pelo provedor corporativo."
SELF_MESSAGE = "Você não pode alterar o próprio perfil nem desativar a própria conta."
LAST_ADMIN_MESSAGE = "Deve restar pelo menos um administrador ativo."
REMOVE_ACTIVE_MESSAGE = "Desative a conta antes de remover."
REMOVE_NAME_MESSAGE = "O nome digitado não é o desta conta. Nada foi removido."


def _see_other(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def _render_page(
    request: Request,
    db: DbSession,
    user: User,
    sess: Session,
    *,
    status_code: int = 200,
    error: str | None = None,
    **extra: Any,
) -> Response:
    query = select(User).where(User.auth_source != REMOVED).order_by(User.username)
    users = list(db.scalars(query))
    context = page_context(
        user,
        sess,
        "users",
        users=users,
        roles=list(Role),
        role_labels=ROLE_LABELS,
        error=error,
        form_username=extra.pop("form_username", ""),
        form_role=extra.pop("form_role", Role.viewer.value),
        **extra,
    )
    return render(request, "users/list.html", context, status_code=status_code)


def _show_once(
    request: Request, db: DbSession, user: User, sess: Session, username: str, password: str
) -> Response:
    hours = int(TEMPORARY_TTL.total_seconds() // 3600)
    issued = {"username": username, "password": password, "hours": hours}
    return _render_page(request, db, user, sess, issued=issued)


def _active_admins(db: DbSession) -> int:
    """Count active admins, row-locking them so concurrent demotions serialise (PostgreSQL)."""
    query = select(User.id).where(User.role == Role.admin, User.disabled.is_(False))
    return len(db.scalars(query.with_for_update()).all())


def _get_user(db: DbSession, user_id: uuid.UUID) -> User:
    """The account to act on, locked and read again: another administrator may be changing it.

    Every administrator is locked with it, always in the same order, because the last-admin guard
    locks them next: two administrators acting on each other cannot end up waiting for each other.
    """
    query = select(User).where(or_(User.id == user_id, User.role == Role.admin))
    query = query.order_by(User.id).with_for_update().execution_options(populate_existing=True)
    target = next((row for row in db.scalars(query).all() if row.id == user_id), None)
    if target is None or target.auth_source == REMOVED:
        raise HTTPException(status_code=404, detail="Usuário não encontrado")
    return target


def _removes_last_admin(db: DbSession, target: User) -> bool:
    return target.role is Role.admin and not target.disabled and _active_admins(db) <= 1


def _new_user(username: str, role: Role) -> User:
    return User(
        id=uuid.uuid4(),
        username=username,
        password_hash=dummy_hash(),  # matches nothing; the caller sets the temporary one
        totp_secret_enc=None,  # enrols TOTP on first login (existing flow)
        role=role,
        failed_logins=0,
        created_at=clock.now(),
    )


@router.get("")
def list_page(request: Request, db: Db, user: CurrentUser, sess: CurrentSession) -> Response:
    return _render_page(request, db, user, sess)


@router.post("", dependencies=CRITICAL)
def create(
    request: Request, db: Db, user: CurrentUser, sess: CurrentSession, form: Form
) -> Response:
    username = form_text(form, "username").strip()
    role_raw = form_text(form, "role")

    def fail(message: str, code: int = 422) -> Response:
        return _render_page(
            request,
            db,
            user,
            sess,
            status_code=code,
            error=message,
            form_username=without_nul(username)[:64],
            form_role=role_raw,
        )

    if not USERNAME.fullmatch(username):
        return fail(USERNAME_MESSAGE)
    try:
        role = Role(role_raw)
    except ValueError:
        return fail(ROLE_MESSAGE)
    if db.scalars(select(User.id).where(User.username == username)).first() is not None:
        return fail(DUPLICATE_MESSAGE, 409)
    new = _new_user(username, role)
    password = set_temporary_password(new)
    db.add(new)
    try:
        db.flush()
    except IntegrityError:  # lost a race with a concurrent create of the same username
        db.rollback()
        return fail(DUPLICATE_MESSAGE, 409)
    audit.record(
        db,
        action="user.create",
        actor_user_id=user.id,
        actor_device_id=None,
        target=username,
        details={"role": role.value, "user_id": str(new.id), "via": "dashboard"},
    )
    db.commit()
    return _show_once(request, db, user, sess, username, password)


@router.post("/{user_id}/role", dependencies=CRITICAL)
def change_role(
    user_id: uuid.UUID,
    request: Request,
    db: Db,
    user: CurrentUser,
    sess: CurrentSession,
    form: Form,
) -> Response:
    target = _get_user(db, user_id)
    try:
        role = Role(form_text(form, "role"))
    except ValueError:
        return _render_page(request, db, user, sess, status_code=422, error=ROLE_MESSAGE)
    if target.id == user.id:
        return _render_page(request, db, user, sess, status_code=409, error=SELF_MESSAGE)
    if role is not Role.admin and _removes_last_admin(db, target):
        return _render_page(request, db, user, sess, status_code=409, error=LAST_ADMIN_MESSAGE)
    if role is target.role:
        return _see_other("/users")
    before = target.role
    target.role = role
    if before is Role.admin:
        end_everything(db, target.id)
    audit.record(
        db,
        action="user.role_change",
        actor_user_id=user.id,
        actor_device_id=None,
        target=target.username,
        details={"user_id": str(target.id), "from": before.value, "to": role.value},
    )
    db.commit()
    return _see_other("/users")


@router.post("/{user_id}/disable", dependencies=CRITICAL)
def disable(
    user_id: uuid.UUID, request: Request, db: Db, user: CurrentUser, sess: CurrentSession
) -> Response:
    target = _get_user(db, user_id)
    if target.id == user.id:
        return _render_page(request, db, user, sess, status_code=409, error=SELF_MESSAGE)
    if _removes_last_admin(db, target):
        return _render_page(request, db, user, sess, status_code=409, error=LAST_ADMIN_MESSAGE)
    if not target.disabled:
        target.disabled = True
        end_everything(db, target.id)
        audit.record(
            db,
            action="user.disable",
            actor_user_id=user.id,
            actor_device_id=None,
            target=target.username,
            details={"user_id": str(target.id)},
        )
        db.commit()
    return _see_other("/users")


@router.post("/{user_id}/enable", dependencies=CRITICAL)
def enable(user_id: uuid.UUID, db: Db, user: CurrentUser) -> Response:
    target = _get_user(db, user_id)
    if target.disabled:
        target.disabled = False
        end_everything(db, target.id)  # whatever was open before it was disabled
        audit.record(
            db,
            action="user.enable",
            actor_user_id=user.id,
            actor_device_id=None,
            target=target.username,
            details={"user_id": str(target.id)},
        )
        db.commit()
    return _see_other("/users")


@router.post("/{user_id}/reset", dependencies=CRITICAL)
def reset(
    user_id: uuid.UUID,
    request: Request,
    db: Db,
    user: CurrentUser,
    sess: CurrentSession,
    form: Form,
) -> Response:
    target = _get_user(db, user_id)
    if target.id == user.id:
        return _render_page(request, db, user, sess, status_code=409, error=SELF_RESET_MESSAGE)
    if target.auth_source != "local":
        return _render_page(request, db, user, sess, status_code=409, error=SSO_RESET_MESSAGE)
    second_factor = form_text(form, "second_factor") == "1"
    password = reset_access(db, target, second_factor=second_factor)
    audit.record(
        db,
        action="user.access_reset",
        actor_user_id=user.id,
        actor_device_id=None,
        target=target.username,
        details={
            "user_id": str(target.id),
            "second_factor_reset": second_factor,
            "via": "dashboard",
        },
    )
    db.commit()
    return _show_once(request, db, user, sess, target.username, password)


@router.post("/{user_id}/remove", dependencies=CRITICAL)
def remove(
    user_id: uuid.UUID,
    request: Request,
    db: Db,
    user: CurrentUser,
    sess: CurrentSession,
    form: Form,
) -> Response:
    target = _get_user(db, user_id)
    if form_text(form, "username").strip() != target.username.strip():
        return _render_page(request, db, user, sess, status_code=422, error=REMOVE_NAME_MESSAGE)
    try:
        remove_account(db, target)
    except ValueError:  # active, or enabled by someone else a moment ago
        db.rollback()
        return _render_page(request, db, user, sess, status_code=409, error=REMOVE_ACTIVE_MESSAGE)
    audit.record(
        db,
        action="user.remove",
        actor_user_id=user.id,
        actor_device_id=None,
        target=target.username,
        details={"user_id": str(target.id)},
    )
    db.commit()
    return _see_other("/users")
