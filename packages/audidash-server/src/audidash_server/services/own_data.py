"""A copy of what the server keeps about one person, for that person (LGPD art. 18, ASVS 8.3.2)."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from audidash_server.models import Asset, AuditEntry, Device, FindingEvent, Run, Session, User

MAX_ROWS = 10_000  # of each list, newest first
NOTE = (
    "Senhas, códigos e chaves não aparecem. Nas atividades, o alvo e os detalhes ficam de fora "
    "porque podem ser dados de outra pessoa. As tentativas de entrada que falharam e o que um "
    "administrador fez com a sua conta estão só no registro de auditoria: peça a ele. Cada lista "
    f"traz no máximo os {MAX_ROWS} registros mais recentes."
)


def _account(user: User) -> dict[str, Any]:
    return {
        "id": str(user.id),
        "username": user.username,
        "role": user.role.value,
        "sign_in": user.auth_source,
        "sso_issuer": user.sso_issuer,
        "sso_subject": user.sso_subject,
        "created_at": user.created_at.isoformat(),
        "last_login_at": user.last_login_at.isoformat() if user.last_login_at else None,
        "last_login_ip": user.last_login_ip,
    }


def _sessions(db: DbSession, user: User) -> list[dict[str, Any]]:
    query = select(Session).where(Session.user_id == user.id).order_by(Session.created_at.desc())
    return [
        {
            "browser": row.browser,
            "ip": row.ip,
            "created_at": row.created_at.isoformat(),
            "last_seen_at": row.last_seen_at.isoformat(),
        }
        for row in db.scalars(query.limit(MAX_ROWS))
    ]


def _devices(db: DbSession, user: User) -> list[dict[str, Any]]:
    query = select(Device).where(Device.owner_user_id == user.id).order_by(Device.created_at.desc())
    return [
        {
            "name": row.name,
            "created_at": row.created_at.isoformat(),
            "revoked_at": row.revoked_at.isoformat() if row.revoked_at else None,
        }
        for row in db.scalars(query.limit(MAX_ROWS))
    ]


def _runs(db: DbSession, user: User) -> list[dict[str, Any]]:
    query = (
        select(Run.id, Run.plugin_id, Run.received_at, Asset.name)
        .join(Asset, Asset.id == Run.asset_id)
        .where(Run.user_id == user.id)
        .order_by(Run.received_at.desc())
    )
    return [
        {"id": str(run_id), "plugin": plugin, "asset": asset, "received_at": at.isoformat()}
        for run_id, plugin, at, asset in db.execute(query.limit(MAX_ROWS))
    ]


def _decisions(db: DbSession, user: User) -> list[dict[str, Any]]:
    query = select(FindingEvent).where(FindingEvent.user_id == user.id)
    return [
        {
            "finding": str(row.finding_id),
            "to_status": row.to_status.value,
            "justification": row.justification,
            "at": row.at.isoformat(),
        }
        for row in db.scalars(query.order_by(FindingEvent.at.desc()).limit(MAX_ROWS))
    ]


def _activity(db: DbSession, user: User) -> list[dict[str, Any]]:
    query = select(AuditEntry).where(AuditEntry.actor_user_id == user.id)
    return [
        {"action": row.action, "at": row.at.isoformat(), "ip": row.details.get("ip")}
        for row in db.scalars(query.order_by(AuditEntry.seq.desc()).limit(MAX_ROWS))
    ]


def collect(db: DbSession, user: User) -> dict[str, Any]:
    return {
        "note": NOTE,
        "account": _account(user),
        "sessions": _sessions(db, user),
        "devices": _devices(db, user),
        "runs": _runs(db, user),
        "decisions": _decisions(db, user),
        "activity": _activity(db, user),
    }
