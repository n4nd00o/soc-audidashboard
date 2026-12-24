"""Audit trail of refused access, and of who opened a finding: never the text typed in the URL.

One entry per user and route (or finding) in each window: a loop of requests must neither grow the
append-only chain without bound nor hold its lock against everyone else.
"""

from __future__ import annotations

import uuid
from datetime import timedelta

from fastapi import HTTPException, Request
from sqlalchemy.orm import Session as DbSession

from audidash_server import audit
from audidash_server.auth.ratelimit import LoginRateLimiter
from audidash_server.models import User
from audidash_server.proxy import client_ip

DENIED_WINDOW = timedelta(minutes=15)
VIEW_WINDOW = timedelta(hours=12)  # a session never lasts longer


def denied_limiter() -> LoginRateLimiter:
    return LoginRateLimiter(max_attempts=1, window=DENIED_WINDOW)


def view_limiter() -> LoginRateLimiter:
    return LoginRateLimiter(max_attempts=1, window=VIEW_WINDOW)


def record_view(request: Request, db: DbSession, user: User, finding_id: uuid.UUID) -> None:
    """Record (and commit) that `user` opened the evidence of a finding."""
    limiter: LoginRateLimiter = request.app.state.view_limiter
    key = f"{user.id} {finding_id}"
    if not limiter.hit(key):
        return
    try:
        audit.record(
            db,
            action="finding.view",
            actor_user_id=user.id,
            actor_device_id=None,
            target=str(finding_id),
            details={"ip": client_ip(request) or "unknown"},
        )
        db.commit()
    except Exception:
        limiter.forget(key)  # not on record: the next try must not find the way open
        raise


def forbidden(
    request: Request, db: DbSession, user: User, device_id: uuid.UUID | None = None
) -> HTTPException:
    """Record (and commit) the refusal; the caller raises the returned 403."""
    refusal = HTTPException(status_code=403, detail="Forbidden")
    route = getattr(request.scope.get("route"), "path", "unknown")
    target = f"{request.method} {route}"[:200]
    limiter: LoginRateLimiter = request.app.state.denied_limiter
    if not limiter.hit(f"{user.id} {target}"):
        return refusal
    audit.record(
        db,
        action="access.denied",
        actor_user_id=user.id,
        actor_device_id=device_id,
        target=target,
        details={"role": user.role.value, "ip": client_ip(request) or "unknown"},
    )
    db.commit()
    return refusal
