"""Role-based access control on top of `current_user`."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import Depends, Request
from sqlalchemy.orm import Session as DbSession

from audidash_server.auth.denied import forbidden
from audidash_server.auth.sessions import current_user
from audidash_server.db import get_session
from audidash_server.models import Role, User


def require_role(*roles: Role) -> Any:
    """Dependency marker: the current user must hold one of `roles`, else an audited 403.

    Usage: `user: User = require_role(Role.admin)` or `dependencies=[require_role(...)]`.
    """
    if not roles:
        raise ValueError("require_role needs at least one role")
    allowed = frozenset(roles)

    def _check(
        request: Request,
        db: Annotated[DbSession, Depends(get_session)],
        user: Annotated[User, Depends(current_user)],
    ) -> User:
        if user.role not in allowed:
            raise forbidden(request, db, user)
        return user

    return Depends(_check)
