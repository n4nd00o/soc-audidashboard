"""The database account of the running server: enough for its work, not to hide what it did.

The owner account (a PostgreSQL superuser in the official image) only prepares the database, in a
container that ends before the server starts. The server signs in as APP_ROLE, which can add audit
entries but never change or delete them, and cannot touch the schema, roles, files or programs.
"""

from __future__ import annotations

import re

from psycopg import sql
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session as DbSession

from audidash_server.models import AuditEntry, Base

APP_ROLE = "audidash_app"
_SCRAM = re.compile(r"SCRAM-SHA-256\$[A-Za-z0-9+/=:$]+")
_LIMITS = "LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT"
_AUDIT = AuditEntry.__table__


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


def _table_rights() -> list[tuple[str, sql.Composable]]:
    """Rights per table. The audit log only grows, and the database numbers its entries."""
    rights: list[tuple[str, sql.Composable]] = [("alembic_version", sql.SQL("SELECT"))]
    for table in Base.metadata.sorted_tables:
        if table is _AUDIT:
            columns = [sql.Identifier(c.name) for c in table.columns if c.name != "seq"]
            append = sql.SQL("SELECT, INSERT ({})").format(sql.SQL(", ").join(columns))
            rights.append((table.name, append))
        else:
            rights.append((table.name, sql.SQL("SELECT, INSERT, UPDATE, DELETE")))
    return rights


def _statements(database: str) -> list[sql.Composable]:
    """From nothing to exactly the rights the server needs."""
    names = {"role": sql.Identifier(APP_ROLE), "db": sql.Identifier(database)}
    reset = (
        "ALTER ROLE {role} RESET ALL",
        "ALTER ROLE {role} IN DATABASE {db} RESET ALL",
        "REVOKE CREATE ON SCHEMA public FROM PUBLIC",
        # A temporary table named audit_log would hide the real one from its own connection.
        "REVOKE TEMPORARY ON DATABASE {db} FROM PUBLIC",
        "REVOKE ALL ON DATABASE {db} FROM {role}",
        "REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {role}",
        "REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {role}",
        "REVOKE ALL ON SCHEMA public FROM {role}",
        "GRANT USAGE ON SCHEMA public TO {role}",
        "GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO {role}",
    )
    grants = [
        sql.SQL("GRANT {rights} ON {table} TO {role}").format(
            rights=rights, table=sql.Identifier("public", table), role=names["role"]
        )
        for table, rights in _table_rights()
    ]
    return [*(sql.SQL(line).format(**names) for line in reset), *grants]


def grant(db: DbSession, password: str) -> None:
    """Create the account if needed and set exactly its rights (caller commits)."""
    if db.get_bind().dialect.name != "postgresql":
        raise ValueError("a separate database account needs PostgreSQL")
    connection = db.connection()
    known = db.scalar(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": APP_ROLE})
    if known is None:
        create = sql.SQL("CREATE ROLE {}").format(sql.Identifier(APP_ROLE))
        connection.exec_driver_sql(create.as_string(None))
    connection.exec_driver_sql(role_statement(_scram(db, password)))
    database = str(db.scalar(select(func.current_database())))
    for statement in _statements(database):
        connection.exec_driver_sql(statement.as_string(None))
