"""The database account of the running server: enough for its work, not to hide what it did.

The owner account (a PostgreSQL superuser in the official image) only prepares the database, in a
container that ends before the server starts. The server signs in as APP_ROLE, which can add audit
entries but never change or delete them, and cannot touch the schema, roles, files or programs.
"""

from __future__ import annotations

import re

from sqlalchemy import text
from sqlalchemy.orm import Session as DbSession

from audidash_server.models import AuditEntry, Base

APP_ROLE = "audidash_app"
_SCRAM = re.compile(r"SCRAM-SHA-256\$[A-Za-z0-9+/=:$]+")
_LIMITS = "LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT"
_APPEND_ONLY = frozenset({AuditEntry.__tablename__})


def role_statement(scram: str) -> str:
    """ALTER ROLE with a SCRAM hash: DDL takes no parameters and may end up in the server log."""
    if not _SCRAM.fullmatch(scram):
        raise ValueError("expected a SCRAM-SHA-256 hash")
    return f"ALTER ROLE {APP_ROLE} WITH {_LIMITS} PASSWORD '{scram}'"


def _scram(db: DbSession, password: str) -> str:
    raw = db.connection().connection.driver_connection
    if raw is None:
        raise RuntimeError("no database connection")
    hashed = raw.pgconn.encrypt_password(password.encode(), APP_ROLE.encode(), b"scram-sha-256")
    return str(hashed.decode("ascii"))


def grant(db: DbSession, password: str) -> None:
    """Create the account if needed and set exactly its rights (caller commits)."""
    if db.get_bind().dialect.name != "postgresql":
        raise ValueError("a separate database account needs PostgreSQL")
    known = db.scalar(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": APP_ROLE})
    if known is None:
        db.execute(text(f"CREATE ROLE {APP_ROLE}"))
    db.connection().exec_driver_sql(role_statement(_scram(db, password)))
    statements = [
        "REVOKE CREATE ON SCHEMA public FROM PUBLIC",
        f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {APP_ROLE}",
        f"REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {APP_ROLE}",
        f"REVOKE ALL ON SCHEMA public FROM {APP_ROLE}",
        f"GRANT USAGE ON SCHEMA public TO {APP_ROLE}",
        f"GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO {APP_ROLE}",
        f"GRANT SELECT ON alembic_version TO {APP_ROLE}",
    ]
    for table in Base.metadata.sorted_tables:
        change = "" if table.name in _APPEND_ONLY else ", UPDATE, DELETE"
        statements.append(f'GRANT SELECT, INSERT{change} ON "{table.name}" TO {APP_ROLE}')
    for statement in statements:
        db.execute(text(statement))
