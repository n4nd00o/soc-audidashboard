"""Audit trail of refused access: who tried what, without query strings or form data."""

from __future__ import annotations

import uuid

from fastapi import HTTPException, Request
from sqlalchemy.orm import Session as DbSession

from audidash_server import audit
from audidash_server.models import User


def forbidden(
    request: Request, db: DbSession, user: User, device_id: uuid.UUID | None = None
) -> HTTPException:
    """Record (and commit) the refusal; the caller raises the returned 403."""
    audit.record(
        db,
        action="access.denied",
        actor_user_id=user.id,
        actor_device_id=device_id,
        target=f"{request.method} {request.url.path}"[:200],
        details={"role": user.role.value},
    )
    db.commit()
    return HTTPException(status_code=403, detail="Forbidden")
