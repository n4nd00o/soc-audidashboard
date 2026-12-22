"""Alertas page (admin only): the severity limit, channels and the recent delivery history.

A channel's target (webhook URL or e-mail recipients) is encrypted at rest and only ever shown
masked; audit entries name the channel and its kind, never the target.
"""

from __future__ import annotations

import re
import uuid
from typing import Annotated, Any

from audidash_core.findings import Severity
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession
from starlette.responses import RedirectResponse, Response

from audidash_server import audit, clock
from audidash_server.alerts import outbox
from audidash_server.alerts.secrets import (
    TargetUnreadable,
    decrypt_target,
    encrypt_target,
    mask_target,
)
from audidash_server.alerts.smtp import valid_address
from audidash_server.alerts.webhook import WebhookError, validate_url
from audidash_server.auth.csrf import csrf_protect
from audidash_server.auth.rbac import require_role
from audidash_server.auth.routes import render
from audidash_server.auth.sessions import current_session, current_user
from audidash_server.auth.stepup import recent_confirmation
from audidash_server.db import get_session
from audidash_server.models import (
    AlertChannel,
    AlertChannelKind,
    AlertDelivery,
    AlertSettings,
    Role,
    Session,
    User,
)
from audidash_server.textguard import without_nul
from audidash_server.web.forms import Form, form_text
from audidash_server.web.layout import page_context

# Whoever silences or redirects the alerts hides an attack.
CRITICAL = [Depends(recent_confirmation("/alerts"))]
router = APIRouter(prefix="/alerts", dependencies=[require_role(Role.admin), Depends(csrf_protect)])

Db = Annotated[DbSession, Depends(get_session)]
CurrentUser = Annotated[User, Depends(current_user)]
CurrentSession = Annotated[Session, Depends(current_session)]

NAME = re.compile(r"[A-Za-z0-9 _.-]{1,64}")
MAX_RECIPIENTS = 10
MAX_URL = 2048
HISTORY = 50
LIMITS = {Severity.critical: "Somente crítico", Severity.high: "Alto e crítico"}
KIND_LABELS = {
    AlertChannelKind.slack: "Slack / Mattermost",
    AlertChannelKind.teams: "Microsoft Teams (Workflows)",
    AlertChannelKind.discord: "Discord",
    AlertChannelKind.webhook: "Webhook genérico (JSON)",
    AlertChannelKind.email: "E-mail",
}
STATUS_LABELS = {
    "pending": "Pendente",
    "sending": "Enviando",
    "sent": "Enviado",
    "failed": "Falhou",
}
NAME_MESSAGE = "Nome inválido: use de 1 a 64 letras, números, espaço, '_', '.' ou '-'."
KIND_MESSAGE = "Tipo de canal inválido."
URL_MESSAGE = "Endereço inválido: use uma URL https:// sem usuário e senha."
EMAIL_MESSAGE = f"Destinatários inválidos: até {MAX_RECIPIENTS} e-mails separados por vírgula."
DUPLICATE_MESSAGE = "Já existe um canal com esse nome."
LIMIT_MESSAGE = "Limite inválido."
DISABLED_MESSAGE = "Ative o canal antes de enviar um alerta de teste."


def _see_other() -> RedirectResponse:
    return RedirectResponse("/alerts", status_code=303)


def _secret(request: Request) -> str:
    return str(request.app.state.settings.secret_key.get_secret_value())


def _masked(channel: AlertChannel, secret_key: str) -> str:
    try:
        return mask_target(decrypt_target(channel.target_enc, secret_key))
    except TargetUnreadable:
        return "(ilegível: a chave do servidor mudou)"


def _render_page(
    request: Request,
    db: DbSession,
    user: User,
    sess: Session,
    *,
    status_code: int = 200,
    error: str | None = None,
    **form: str,
) -> Response:
    channels = list(db.scalars(select(AlertChannel).order_by(AlertChannel.name)))
    names = {c.id: c.name for c in channels}
    history = db.scalars(
        select(AlertDelivery).order_by(AlertDelivery.created_at.desc()).limit(HISTORY)
    ).all()
    key = _secret(request)
    context = page_context(
        user,
        sess,
        "alerts",
        limit=outbox.min_severity(db),
        limits=LIMITS,
        channels=[(c, _masked(c, key)) for c in channels],
        kinds=KIND_LABELS,
        history=[(d, names.get(d.channel_id, "?")) for d in history],
        status_labels=STATUS_LABELS,
        smtp_configured=bool(request.app.state.settings.smtp_host),
        error=error,
        form_name=form.get("name", ""),
        form_kind=form.get("kind", AlertChannelKind.slack.value),
    )
    return render(request, "alerts/list.html", context, status_code=status_code)


@router.get("")
def page(request: Request, db: Db, user: CurrentUser, sess: CurrentSession) -> Response:
    return _render_page(request, db, user, sess)


@router.post("/settings", dependencies=CRITICAL)
def set_limit(
    request: Request, db: Db, user: CurrentUser, sess: CurrentSession, form: Form
) -> Response:
    raw = form_text(form, "min_severity")
    limit = next((s for s in LIMITS if s.value == raw), None)
    if limit is None:
        return _render_page(request, db, user, sess, status_code=422, error=LIMIT_MESSAGE)
    db.merge(AlertSettings(id=1, min_severity=limit))
    audit.record(
        db,
        action="alert.settings",
        actor_user_id=user.id,
        actor_device_id=None,
        target="min_severity",
        details={"min_severity": limit.value},
    )
    db.commit()
    return _see_other()


def _target(kind: AlertChannelKind, raw: str) -> str | None:
    """The normalised target, or None when it is not valid for ``kind``."""
    value = raw.strip()
    if kind is AlertChannelKind.email:
        recipients = [part.strip() for part in value.split(",") if part.strip()]
        ok = 0 < len(recipients) <= MAX_RECIPIENTS and all(map(valid_address, recipients))
        return ",".join(recipients) if ok else None
    if len(value) > MAX_URL or any(char.isspace() for char in value):
        return None
    try:
        validate_url(value)
    except WebhookError:
        return None
    return value


def _create(request: Request, db: DbSession, user: User, name: str, kind: AlertChannelKind,
            target: str) -> bool:  # fmt: skip
    """Store the channel; False when the name is taken."""
    channel = AlertChannel(
        name=name,
        kind=kind,
        target_enc=encrypt_target(target, _secret(request)),
        enabled=True,
        created_at=clock.now(),
    )
    db.add(channel)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        return False
    _record(db, user, "alert.channel.create", channel, kind=kind.value)
    db.commit()
    return True


@router.post("/channels", dependencies=CRITICAL)
def add_channel(
    request: Request, db: Db, user: CurrentUser, sess: CurrentSession, form: Form
) -> Response:
    name = form_text(form, "name").strip()
    kind_raw = form_text(form, "kind")

    def fail(message: str, code: int = 422) -> Response:
        return _render_page(
            request, db, user, sess, status_code=code, error=message,
            name=without_nul(name)[:64], kind=kind_raw,
        )  # fmt: skip

    if not NAME.fullmatch(name):
        return fail(NAME_MESSAGE)
    try:
        kind = AlertChannelKind(kind_raw)
    except ValueError:
        return fail(KIND_MESSAGE)
    target = _target(kind, form_text(form, "target"))
    if target is None:
        return fail(EMAIL_MESSAGE if kind is AlertChannelKind.email else URL_MESSAGE)
    if not _create(request, db, user, name, kind, target):
        return fail(DUPLICATE_MESSAGE, 409)
    return _see_other()


def _channel(db: DbSession, channel_id: uuid.UUID) -> AlertChannel:
    channel = db.get(AlertChannel, channel_id)
    if channel is None:
        raise HTTPException(status_code=404, detail="Canal não encontrado")
    return channel


def _record(db: DbSession, user: User, action: str, channel: AlertChannel, **details: Any) -> None:
    audit.record(
        db,
        action=action,
        actor_user_id=user.id,
        actor_device_id=None,
        target=channel.name,
        details={"channel_id": str(channel.id), **details},
    )


@router.post("/channels/{channel_id}/toggle", dependencies=CRITICAL)
def toggle_channel(channel_id: uuid.UUID, db: Db, user: CurrentUser) -> Response:
    channel = _channel(db, channel_id)
    channel.enabled = not channel.enabled
    _record(db, user, "alert.channel.toggle", channel, enabled=channel.enabled)
    db.commit()
    return _see_other()


@router.post("/channels/{channel_id}/delete", dependencies=CRITICAL)
def delete_channel(channel_id: uuid.UUID, db: Db, user: CurrentUser) -> Response:
    channel = _channel(db, channel_id)
    _record(db, user, "alert.channel.delete", channel, kind=channel.kind.value)
    # Explicit: SQLite does not enforce ON DELETE CASCADE by default.
    db.execute(delete(AlertDelivery).where(AlertDelivery.channel_id == channel.id))
    db.delete(channel)
    db.commit()
    return _see_other()


@router.post("/channels/{channel_id}/test")
def send_test(
    channel_id: uuid.UUID, request: Request, db: Db, user: CurrentUser, sess: CurrentSession
) -> Response:
    channel = _channel(db, channel_id)
    if not channel.enabled:
        return _render_page(request, db, user, sess, status_code=409, error=DISABLED_MESSAGE)
    now = clock.now()
    db.add(
        AlertDelivery(
            channel_id=channel.id,
            payload=outbox.sample_payload(),
            status="pending",
            attempts=0,
            next_attempt_at=now,
            created_at=now,
        )
    )
    _record(db, user, "alert.channel.test", channel)
    db.commit()
    return _see_other()
