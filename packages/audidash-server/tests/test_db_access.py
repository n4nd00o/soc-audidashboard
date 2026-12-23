"""The running server uses a database account that cannot rewrite the audit log or the schema."""

import io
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
from sqlalchemy import event, make_url, select, text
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
        "CREATE TEMP TABLE audit_log (LIKE public.audit_log INCLUDING ALL)",
        "SELECT setval('audit_log_seq_seq', 999)",
        "INSERT INTO audit_log (seq, at, action, details, prev_hash, row_hash)"
        " VALUES (9223372036854775807, now(), 'x', '{}', 'x', 'x')",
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


@needs_postgresql
def test_settings_the_account_gave_itself_are_reset(settings: Settings, app_engine: Engine) -> None:
    role = db_access.APP_ROLE
    with DbSession(app_engine) as db:
        name = db.scalar(text("SELECT current_database()"))
        db.execute(text(f"ALTER ROLE {role} SET default_transaction_read_only = on"))
        db.execute(text(f'ALTER ROLE {role} IN DATABASE "{name}" SET statement_timeout = 1'))
        db.commit()
    app_engine.dispose()
    owner = open_engine(settings)
    with DbSession(owner) as db:
        db_access.grant(db, PASSWORD)
        db.commit()
    owner.dispose()
    with DbSession(app_engine) as db:
        assert db.scalar(text("SHOW default_transaction_read_only")) == "off"
        assert db.scalar(text("SHOW statement_timeout")) == "0"
        _record(db)
        db.commit()


@needs_postgresql
def test_the_password_never_travels_in_a_statement(settings: Settings) -> None:
    """PostgreSQL may log a failed statement, so not even `grant` may send it."""
    sent: list[str] = []
    owner = open_engine(settings)

    @event.listens_for(owner, "before_cursor_execute")
    def _keep(_c: Any, _cur: Any, statement: str, params: Any, _ctx: Any, _many: bool) -> None:
        sent.append(f"{statement} {params}")

    with DbSession(owner) as db:
        db_access.grant(db, PASSWORD)
        db.commit()
    owner.dispose()
    assert any("SCRAM-SHA-256" in line for line in sent)
    assert not any(PASSWORD in line or "x" * 40 in line for line in sent)


@needs_postgresql
def test_operations_commands_work_with_the_server_account(
    settings: Settings, app_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    url = app_engine.url.render_as_string(hide_password=False)
    for name, value in (("DATABASE_URL", url), ("DATA_DIR", str(settings.data_dir)),
                        ("DEV_MODE", "1"), ("CA_PASSPHRASE", "x" * 32),
                        ("SECRET_KEY", "k" * 64)):  # fmt: skip
        monkeypatch.setenv(f"AUDIDASH_{name}", value)
    with DbSession(app_engine) as db:
        db.add(User(username="raiz", password_hash=NO_PASSWORD, role=Role.admin, failed_logins=0,
                    created_at=clock.now()))  # fmt: skip
        db.commit()
    monkeypatch.setattr("sys.stdin", io.StringIO("uma-frase-bem-longa-91\n"))
    assert cli.main(["reset-admin", "--username", "raiz", "--password-stdin"]) == 0
    assert cli.main(["purge"]) == 0
    assert cli.main(["audit", "accept-restore"]) == 0
    assert cli.main(["audit", "verify"]) == 0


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
    server = tmp_path / "server"
    command = ["prepare-database", "--server-dir", str(server)]
    assert cli.main(command) == 0
    assert steps == ["migrate", "key", "grant"]
    first = read_secret(server, "secret_key")
    assert first == read_secret(directory, "secret_key")
    add_secret_key(directory)
    monkeypatch.setattr(cli, "rotate_secret_key", lambda: 2)
    steps.clear()
    assert cli.main(command) == 2
    assert steps == ["migrate"]
    assert read_secret(server, "secret_key") == first  # not before the data moved


def test_only_a_scram_hash_enters_the_role_statement() -> None:
    assert "SCRAM-SHA-256$4096:c2FsdA==$x:y" in db_access.role_statement(
        "SCRAM-SHA-256$4096:c2FsdA==$x:y"
    )
    for other in (PASSWORD, "md5'; DROP ROLE x; --", ""):
        with pytest.raises(ValueError):
            db_access.role_statement(other)
