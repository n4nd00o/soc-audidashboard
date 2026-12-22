"""Deliver queued alerts: claim atomically, send, retry with backoff, give up, report safely.

A delivery is claimed with a guarded ``UPDATE`` (pending and due, or a lease left by a worker
that died), so several server processes never send the same alert twice. A failure is retried
after :data:`BACKOFF_S`; after :data:`MAX_ATTEMPTS` the delivery is ``failed``. The stored error
is the alert modules' own message, which names a host at most: a webhook URL holds a token.
"""

from __future__ import annotations

import logging
import threading
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any, cast

from sqlalchemy import CursorResult, or_, select, update
from sqlalchemy.orm import Session as DbSession
from sqlalchemy.orm import sessionmaker
from sqlalchemy.orm.exc import ObjectDeletedError, StaleDataError

from audidash_server import clock
from audidash_server.alerts.compose import render_email, render_webhook
from audidash_server.alerts.secrets import TargetUnreadable, decrypt_target
from audidash_server.alerts.smtp import EmailConfig, EmailError, send_email
from audidash_server.alerts.webhook import WebhookError, send_webhook
from audidash_server.models import AlertChannel, AlertChannelKind, AlertDelivery
from audidash_server.settings import Settings

log = logging.getLogger(__name__)

BACKOFF_S = (60, 300, 1800, 7200, 43200)  # 1 min, 5 min, 30 min, 2 h, 12 h
MAX_ATTEMPTS = len(BACKOFF_S) + 1
LEASE_S = 300  # a claim older than this belongs to a worker that died
BATCH = 20
_SAFE_ERRORS = (WebhookError, EmailError)


class _Permanent(Exception):
    """A failure that retrying cannot fix."""


class _Postpone(Exception):
    """Not now and not a failure (the channel was disabled meanwhile): try again later."""


POSTPONE_S = 60


def claim(db: DbSession, delivery_id: uuid.UUID, now: datetime) -> bool:
    """Take ``delivery_id`` for this worker; False when another one has it or it is not due."""
    result = db.execute(
        update(AlertDelivery)
        .where(
            AlertDelivery.id == delivery_id,
            AlertDelivery.status.in_(("pending", "sending")),
            AlertDelivery.next_attempt_at <= now,
        )
        .values(
            status="sending",
            attempts=AlertDelivery.attempts + 1,
            next_attempt_at=now + timedelta(seconds=LEASE_S),
        )
        .execution_options(synchronize_session=False)
    )
    return bool(cast("CursorResult[Any]", result).rowcount)


def _due(db: DbSession, now: datetime) -> list[uuid.UUID]:
    query = (
        select(AlertDelivery.id)
        .join(AlertChannel, AlertChannel.id == AlertDelivery.channel_id)
        .where(
            or_(AlertDelivery.status == "pending", AlertDelivery.status == "sending"),
            AlertDelivery.next_attempt_at <= now,
            AlertChannel.enabled.is_(True),  # a disabled channel keeps its alerts waiting
        )
        .order_by(AlertDelivery.next_attempt_at)
        .limit(BATCH)
    )
    return list(db.scalars(query))


def _email_config(settings: Settings) -> EmailConfig:
    return EmailConfig(
        host=settings.smtp_host,
        port=settings.smtp_port,
        tls=settings.smtp_tls,
        sender=settings.smtp_from,
        username=settings.smtp_username,
        password=settings.smtp_password,
    )


def _send(channel: AlertChannel, payload: dict[str, object], settings: Settings) -> None:
    if not channel.enabled:
        raise _Postpone("canal desativado")
    try:
        target = decrypt_target(channel.target_enc, settings.secret_key.get_secret_value())
    except TargetUnreadable as exc:
        raise _Permanent("target unreadable: was the secret key changed?") from exc
    dashboard = settings.public_dashboard_url
    if channel.kind is AlertChannelKind.email:
        subject, body = render_email(payload, dashboard)
        recipients = [part.strip() for part in target.split(",") if part.strip()]
        send_email(_email_config(settings), recipients, subject, body)
        return
    body_json = render_webhook(channel.kind, payload, dashboard)
    send_webhook(target, body_json, allow_private=settings.alerts_allow_private_webhooks)


def _finish(row: AlertDelivery, now: datetime, error: Exception | None) -> None:
    """Record the outcome; ``now`` is taken after the send, so a slow send keeps its backoff."""
    if error is None:
        row.status, row.sent_at, row.last_error = "sent", now, None
        return
    if isinstance(error, _Postpone):
        row.status, row.attempts = "pending", max(0, row.attempts - 1)
        row.next_attempt_at = now + timedelta(seconds=POSTPONE_S)
        return
    message = str(error) if isinstance(error, (*_SAFE_ERRORS, _Permanent)) else type(error).__name__
    row.last_error = message[:255]
    if isinstance(error, _Permanent) or row.attempts >= MAX_ATTEMPTS:
        row.status = "failed"
        return
    row.status = "pending"
    delay = BACKOFF_S[row.attempts - 1]
    retry_after = getattr(error, "retry_after", None)
    if isinstance(retry_after, int) and retry_after > delay:  # the service asked to wait more
        delay = retry_after
    row.next_attempt_at = now + timedelta(seconds=delay)


def deliver_one(maker: sessionmaker[DbSession], delivery_id: uuid.UUID, settings: Settings) -> bool:
    """Claim, send and record one delivery; True when this worker processed it."""
    now = clock.now()
    with maker() as db:
        if not claim(db, delivery_id, now):
            return False
        db.commit()
        row = db.get(AlertDelivery, delivery_id)
        channel = db.get(AlertChannel, row.channel_id) if row is not None else None
        if row is None or channel is None:
            return False
        error: Exception | None = None
        try:
            _send(channel, dict(row.payload), settings)
        except Exception as exc:  # noqa: BLE001 - every failure is recorded, never raised
            error = exc
            log.warning("alert delivery %s failed: %s", delivery_id, type(exc).__name__)
        _finish(row, clock.now(), error)
        try:
            db.commit()
        except (StaleDataError, ObjectDeletedError):  # the channel was removed meanwhile
            db.rollback()
            return False
        return True


def run_once(maker: sessionmaker[DbSession], settings: Settings) -> int:
    """Process every due delivery once; returns how many this worker handled."""
    with maker() as db:
        due = _due(db, clock.now())
    handled = 0
    for delivery_id in due:
        try:
            handled += deliver_one(maker, delivery_id, settings)
        except Exception as exc:  # noqa: BLE001 - one broken delivery must not stop the rest
            log.warning("alert delivery %s errored: %s", delivery_id, type(exc).__name__)
    return handled


class AlertWorker:
    """Background thread that calls ``run`` every ``interval_s`` until stopped."""

    def __init__(
        self,
        maker: sessionmaker[DbSession],
        settings: Settings,
        *,
        interval_s: float,
        run: Callable[[sessionmaker[DbSession], Settings], int] = run_once,
        name: str = "alerts",
    ) -> None:
        self._maker, self._settings, self._interval, self._run = maker, settings, interval_s, run
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name=f"audidash-{name}", daemon=True)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self._run(self._maker, self._settings)
            except Exception:  # noqa: BLE001 - the worker must survive a bad cycle
                log.exception("%s cycle failed", self._thread.name)
            self._stop.wait(self._interval)

    def start(self) -> None:
        self._thread.start()

    def stop(self, timeout: float = 10.0) -> None:
        self._stop.set()
        self._thread.join(timeout)

    @property
    def alive(self) -> bool:
        return self._thread.is_alive()
