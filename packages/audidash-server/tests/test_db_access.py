"""The running server uses a database account that cannot rewrite the audit log or the schema."""

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from audidash_server import audit, cli, clock
from audidash_server.db import make_engine, open_engine
from audidash_server.models import AuditEntry, Base, Role, User
from audidash_server.secrets_files import add_secret_key, init_secrets, read_secret, share_server
from audidash_server.services import db_access
from audidash_server.settings import Settings
from conftest import TEST_DATABASE_URL
from pydantic import SecretStr
from sqlalchemy import make_url, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import Session as DbSession

needs_postgresql = pytest.mark.skipif(not TEST_DATABASE_URL, reason="needs PostgreSQL")
PASSWORD = "p'w%-" + "x" * 40
NO_PASSWORD = "-"  # noqa: S105 - not a hash


@pytest.fixture
def app_engine(settings: Settings) -> Iterator[Engine]:
    owner = open_engine(settings)
    with DbSession(owner) as db:
        db_access.grant(db, PASSWORD)
        db.commit()
        db_access.grant(db, PASSWORD)  # every start does it again
        db.commit()
    owner.dispose()
    url = make_url(settings.database_url).set(username=db_access.APP_ROLE, password=PASSWORD)
    engine = make_engine(url.render_as_string(hide_password=False))
    yield engine
    engine.dispose()


def _record(db: DbSession) -> None:
    audit.record(db, action="asset.create", actor_user_id=None, actor_device_id=None,
                 target="a", details={})  # fmt: skip


@needs_postgresql
def test_the_server_account_does_the_daily_work(app_engine: Engine) -> None:
    with DbSession(app_engine) as db:
        _record(db)
        user = User(username="ana", password_hash=NO_PASSWORD, role=Role.admin, failed_logins=0,
                    created_at=clock.now())  # fmt: skip
        db.add(user)
        db.commit()
        user.disabled = True
        db.commit()
        db.delete(user)
        db.commit()
        assert audit.verify_chain(db) is None
        for table in Base.metadata.sorted_tables:
            db.execute(select(table).limit(1))
        db.execute(text("SELECT version_num FROM alembic_version"))


@needs_postgresql
@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE audit_log SET target = 'forjado'",
        "DELETE FROM audit_log",
        "TRUNCATE audit_log",
        "ALTER TABLE audit_log DISABLE TRIGGER ALL",
        "DROP TABLE users",
        "CREATE TABLE extra (id int)",
        "UPDATE alembic_version SET version_num = 'x'",
        "CREATE ROLE intruso SUPERUSER",
        f"ALTER ROLE {db_access.APP_ROLE} SUPERUSER",
        "COPY users TO PROGRAM 'id'",
        "COPY users FROM '/etc/passwd'",
        "SELECT pg_read_file('/etc/passwd')",
        "SET ROLE audidash",
        "SELECT * FROM pg_authid",
    ],
)
def test_the_server_account_cannot(app_engine: Engine, statement: str) -> None:
    with DbSession(app_engine) as db:
        _record(db)
        db.commit()
        with pytest.raises(ProgrammingError):
            db.execute(text(statement))
        db.rollback()
        assert len(db.scalars(select(AuditEntry)).all()) == 1


@needs_postgresql
def test_rights_given_by_hand_are_taken_back(settings: Settings, app_engine: Engine) -> None:
    owner = open_engine(settings)
    with DbSession(owner) as db:
        db.execute(text(f"GRANT ALL ON ALL TABLES IN SCHEMA public TO {db_access.APP_ROLE}"))
        db_access.grant(db, PASSWORD)
        db.commit()
    owner.dispose()
    with DbSession(app_engine) as db, pytest.raises(ProgrammingError):
        db.execute(text("DELETE FROM audit_log"))


def test_other_databases_have_no_accounts(settings: Settings) -> None:
    if TEST_DATABASE_URL:
        pytest.skip("SQLite only")
    engine = open_engine(settings)
    with DbSession(engine) as db, pytest.raises(ValueError, match="PostgreSQL"):
        db_access.grant(db, PASSWORD)
    engine.dispose()


def test_the_server_gets_only_what_it_uses(tmp_path: Path) -> None:
    secrets, server = tmp_path / "secrets", tmp_path / "server"
    init_secrets(secrets)
    share_server(secrets, server)
    assert sorted(p.name for p in server.iterdir()) == [
        "ca_passphrase", "database_password", "proxy_secret", "secret_key",
    ]  # fmt: skip
    app, owner = (read_secret(secrets, n) for n in ("database_app_password", "database_password"))
    assert app != owner
    assert read_secret(server, "database_password") == app
    add_secret_key(secrets)
    share_server(secrets, server)
    assert read_secret(server, "secret_key") == read_secret(secrets, "secret_key.2")
    assert not (server / "secret_key.2").exists()


def test_preparing_the_database_runs_each_step_in_order(
    settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    steps: list[str] = []
    directory = tmp_path / "secrets"
    init_secrets(directory)
    monkeypatch.setenv("AUDIDASH_SECRETS_DIR", str(directory))
    monkeypatch.setenv("AUDIDASH_DATABASE_URL", settings.database_url)
    monkeypatch.setenv("AUDIDASH_DATA_DIR", str(settings.data_dir))
    monkeypatch.setattr(cli, "run_migrations", lambda _url: steps.append("migrate"))

    def rotate() -> int:
        steps.append("key")
        return 0

    monkeypatch.setattr(cli, "rotate_secret_key", rotate)

    def grant(_db: Any, password: str) -> None:
        assert password == read_secret(directory, "database_app_password")
        steps.append("grant")

    monkeypatch.setattr(db_access, "grant", grant)
    assert cli.main(["prepare-database"]) == 0
    assert steps == ["migrate", "key", "grant"]
    monkeypatch.setattr(cli, "rotate_secret_key", lambda: 2)
    steps.clear()
    assert cli.main(["prepare-database"]) == 2
    assert steps == ["migrate"]


def test_the_password_never_reaches_a_statement(monkeypatch: pytest.MonkeyPatch) -> None:
    """PostgreSQL may log a failed statement: it must carry a SCRAM hash, not the password."""
    assert SecretStr(PASSWORD).get_secret_value() not in db_access.role_statement("SCRAM-SHA-256$x")
    with pytest.raises(ValueError):
        db_access.role_statement("md5'; DROP ROLE x; --")
