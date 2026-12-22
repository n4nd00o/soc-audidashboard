"""The audit log stands even against someone who can write to the whole database."""

import hashlib
import os
import time
from collections.abc import Iterator
from typing import Any

import pytest
from audidash_server import audit, audit_guard, cli, clock
from audidash_server.app import create_app
from audidash_server.db import init_db, make_sessionmaker, open_engine
from audidash_server.models import AuditEntry
from audidash_server.services import maintenance
from audidash_server.settings import Settings
from conftest import FrozenClock, LoginFn, MakeUser, csrf_from
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session as DbSession

HTML = {"Accept": "text/html"}


@pytest.fixture
def sealed(settings: Settings) -> Settings:
    return settings.model_copy(update={"secret_key": SecretStr("k" * 64)})


@pytest.fixture
def db(sealed: Settings, app_client: TestClient) -> Iterator[DbSession]:
    engine = open_engine(sealed)
    init_db(engine)
    with DbSession(engine) as session:
        yield session
    engine.dispose()


def _add(db: DbSession, count: int) -> None:
    for i in range(count):
        audit.record(db, action="asset.create", actor_user_id=None, actor_device_id=None,
                     target=f"a{i}", details={"n": i})  # fmt: skip
    db.commit()


def _forge(db: DbSession, seq: int, **values: Any) -> None:
    """What an attacker with the database, but not the key, can do: rebuild every hash."""
    db.execute(update(AuditEntry).where(AuditEntry.seq == seq).values(**values))
    db.commit()
    db.expire_all()
    previous = audit.GENESIS_HASH
    for entry in db.scalars(select(AuditEntry).order_by(AuditEntry.seq)).all():
        entry.prev_hash = previous
        entry.row_hash = previous = audit._entry_hash(entry)
    db.commit()
    db.expire_all()


def test_an_intact_log_passes(db: DbSession, sealed: Settings) -> None:
    audit_guard.advance(db, sealed)
    _add(db, 3)
    verdict = audit_guard.check(db, sealed)
    assert (verdict.ok, verdict.total, verdict.unprotected) == (True, 3, 0)


def test_rebuilding_every_hash_no_longer_hides_a_change(db: DbSession, sealed: Settings) -> None:
    audit_guard.advance(db, sealed)
    _add(db, 3)
    _forge(db, 2, target="forjado")
    assert audit.verify_chain(db) is None  # the plain chain cannot tell
    assert audit_guard.check(db, sealed).bad_seq == 2


def test_removing_the_seals_does_not_help(db: DbSession, sealed: Settings) -> None:
    audit_guard.advance(db, sealed)
    _add(db, 3)
    _forge(db, 2, target="forjado")
    db.execute(update(AuditEntry).values(seal=None))
    db.commit()
    db.expire_all()
    assert audit_guard.check(db, sealed).bad_seq == 1


def test_a_log_cut_at_the_end_is_noticed(db: DbSession, sealed: Settings) -> None:
    _add(db, 3)
    audit_guard.advance(db, sealed)
    db.execute(delete(AuditEntry).where(AuditEntry.seq > 1))
    db.commit()
    verdict = audit_guard.check(db, sealed)
    assert not verdict.ok and verdict.cut
    audit_guard.advance(db, sealed)  # the daily job must not accept the cut
    assert audit_guard.check(db, sealed).cut
    _add(db, 5)  # new entries reuse the numbers, not the hashes
    assert audit_guard.check(db, sealed).cut


def test_the_anchor_never_moves_over_a_broken_log(db: DbSession, sealed: Settings) -> None:
    audit_guard.advance(db, sealed)
    _add(db, 3)
    _forge(db, 2, target="forjado")
    before = (sealed.data_dir / audit_guard.ANCHOR_FILE).read_bytes()
    audit_guard.advance(db, sealed)
    assert (sealed.data_dir / audit_guard.ANCHOR_FILE).read_bytes() == before


def test_entries_from_before_the_seal_are_accepted_and_counted(
    db: DbSession, sealed: Settings
) -> None:
    _add(db, 2)
    db.execute(update(AuditEntry).values(seal=None))  # written by an older version
    db.commit()
    db.expire_all()
    audit_guard.advance(db, sealed)
    _add(db, 2)
    verdict = audit_guard.check(db, sealed)
    assert (verdict.ok, verdict.total, verdict.unprotected) == (True, 4, 2)


def test_another_key_does_not_validate_the_log(db: DbSession, sealed: Settings) -> None:
    audit_guard.advance(db, sealed)
    _add(db, 1)
    other = sealed.model_copy(update={"secret_key": SecretStr("z" * 64)})
    assert audit_guard.check(db, other).bad_seq == 1


@pytest.mark.parametrize(
    "content", [b"", b"{}", b"[1]", b"\xff", b'{"seq": "1", "row_hash": "", "legacy_hash": ""}']
)
def test_a_damaged_anchor_is_a_failure_not_a_fresh_start(
    db: DbSession, sealed: Settings, content: bytes
) -> None:
    _add(db, 1)
    audit_guard.advance(db, sealed)
    path = sealed.data_dir / audit_guard.ANCHOR_FILE
    path.write_bytes(content)
    audit_guard.advance(db, sealed)
    assert path.read_bytes() == content
    assert not audit_guard.check(db, sealed).ok


def test_the_server_creates_the_anchor_when_it_starts(sealed: Settings) -> None:
    app = create_app(sealed)
    init_db(app.state.engine)
    with TestClient(app):
        deadline = time.monotonic() + 10
        while not (sealed.data_dir / audit_guard.ANCHOR_FILE).is_file():
            assert time.monotonic() < deadline
            time.sleep(0.02)


def test_the_daily_job_moves_an_anchor_that_is_a_day_old(db: DbSession, sealed: Settings) -> None:
    maker = make_sessionmaker(db.get_bind())  # type: ignore[arg-type]
    maintenance.run_once(maker, sealed)
    path = sealed.data_dir / audit_guard.ANCHOR_FILE
    first = path.read_bytes()
    _add(db, 2)
    maintenance.run_once(maker, sealed)
    assert path.read_bytes() == first
    os.utime(path, (time.time() - 90_000,) * 2)
    maintenance.run_once(maker, sealed)
    assert path.read_bytes() != first


def test_the_seal_is_not_the_plain_hash(db: DbSession, sealed: Settings) -> None:
    _add(db, 1)
    entry = db.scalars(select(AuditEntry)).one()
    assert entry.seal and len(entry.seal) == 64
    assert entry.seal not in (entry.row_hash, hashlib.sha256(entry.row_hash.encode()).hexdigest())


@pytest.fixture
def cli_env(sealed: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AUDIDASH_DATABASE_URL", sealed.database_url)
    monkeypatch.setenv("AUDIDASH_DATA_DIR", str(sealed.data_dir))
    monkeypatch.setenv("AUDIDASH_SECRET_KEY", sealed.secret_key.get_secret_value())
    monkeypatch.setenv("AUDIDASH_DEV_MODE", "1")
    monkeypatch.setenv("AUDIDASH_CA_PASSPHRASE", "x" * 32)


@pytest.mark.usefixtures("cli_env")
def test_the_command_reports_forgery_and_cuts(
    db: DbSession, sealed: Settings, capsys: pytest.CaptureFixture[str]
) -> None:
    _add(db, 3)
    audit_guard.advance(db, sealed)
    assert cli.main(["audit", "verify"]) == 0
    db.execute(delete(AuditEntry).where(AuditEntry.seq == 3))
    db.commit()
    assert cli.main(["audit", "verify"]) == 1
    assert "removed from the end" in capsys.readouterr().out


@pytest.mark.usefixtures("cli_env")
def test_a_restored_backup_is_accepted_only_by_hand_and_on_the_record(
    db: DbSession, sealed: Settings
) -> None:
    _add(db, 3)
    audit_guard.advance(db, sealed)
    db.execute(delete(AuditEntry).where(AuditEntry.seq == 3))  # an older backup
    db.commit()
    assert cli.main(["audit", "accept-restore"]) == 0
    db.expire_all()
    assert audit_guard.check(db, sealed).ok
    last = db.scalars(select(AuditEntry).order_by(AuditEntry.seq.desc())).first()
    assert last is not None and last.action == "audit.restore_accepted"
    _forge(db, 2, target="forjado")
    assert cli.main(["audit", "accept-restore"]) == 1


def test_the_page_shows_a_cut(
    app_client: TestClient, make_user: MakeUser, login: LoginFn, frozen_clock: FrozenClock
) -> None:
    root = make_user("root-a")
    login(root.username, root.password, root.code(frozen_clock.current))
    settings: Settings = app_client.app.state.settings  # type: ignore[attr-defined]
    with app_client.app.state.sessionmaker() as session:  # type: ignore[attr-defined]
        _add(session, 2)
        audit_guard.advance(session, settings)
    token = csrf_from(app_client.get("/audit", headers=HTML).text)
    good = app_client.post("/audit/verify", data={"csrf_token": token}, headers=HTML)
    assert "está íntegra" in good.text
    with app_client.app.state.sessionmaker() as session:  # type: ignore[attr-defined]
        last = select(AuditEntry.seq).order_by(AuditEntry.seq.desc()).limit(1)
        session.execute(delete(AuditEntry).where(AuditEntry.seq == session.scalar(last)))
        session.commit()
    bad = app_client.post("/audit/verify", data={"csrf_token": token}, headers=HTML)
    assert "apagados do fim" in bad.text


# --- attacks found in review --------------------------------------------------------------


def _replace_everything(db: DbSession, seqs: range) -> None:
    """Delete the log and write a new one without seals, with every plain hash right."""
    db.execute(delete(AuditEntry))
    db.commit()
    db.expunge_all()
    previous = audit.GENESIS_HASH
    for seq in seqs:
        entry = AuditEntry(seq=seq, at=clock.now(), actor_user_id=None, actor_device_id=None,
                           action="asset.create", target=f"forjado{seq}", details={},
                           prev_hash=previous, row_hash="")  # fmt: skip
        db.add(entry)
        db.flush()
        db.refresh(entry)
        entry.row_hash = previous = audit._entry_hash(entry)
    db.commit()
    db.expire_all()


def test_a_forged_log_with_low_numbers_fails_on_a_new_server(
    db: DbSession, sealed: Settings
) -> None:
    audit_guard.advance(db, sealed)  # started with an empty log
    _add(db, 3)
    _replace_everything(db, range(-2, 1))
    assert audit.verify_chain(db) is None
    assert not audit_guard.check(db, sealed).ok
    assert not audit_guard.accept_restore(db, sealed)


@pytest.mark.parametrize("count", [1, 2, 3])
def test_an_upgraded_server_does_not_accept_a_log_without_seals(
    db: DbSession, sealed: Settings, count: int
) -> None:
    _add(db, 3)
    db.execute(update(AuditEntry).values(seal=None))
    db.commit()
    db.expire_all()
    audit_guard.advance(db, sealed)
    _add(db, 2)
    _replace_everything(db, range(1, count + 1))
    assert not audit_guard.check(db, sealed).ok
    assert not audit_guard.accept_restore(db, sealed)


def test_a_seal_that_is_not_text_we_write_is_a_broken_entry(
    db: DbSession, sealed: Settings
) -> None:
    audit_guard.advance(db, sealed)
    _add(db, 2)
    db.execute(update(AuditEntry).where(AuditEntry.seq == 2).values(seal="é"))
    db.commit()
    db.expire_all()
    assert audit_guard.check(db, sealed).bad_seq == 2


def test_a_failing_anchor_never_stops_the_cleaning(
    db: DbSession, sealed: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_args: Any) -> bool:
        raise OSError("read-only")

    monkeypatch.setattr(audit_guard, "advance", broken)
    monkeypatch.setattr(maintenance, "uptime", lambda: 7200.0)
    assert maintenance.run_once(make_sessionmaker(db.get_bind()), sealed) == 1  # type: ignore[arg-type]


@pytest.mark.usefixtures("cli_env")
def test_a_missing_anchor_is_never_reported_as_ok(
    db: DbSession, sealed: Settings, capsys: pytest.CaptureFixture[str]
) -> None:
    _add(db, 1)
    assert not audit_guard.check(db, sealed).anchored
    assert cli.main(["audit", "verify"]) == 1
    assert "no anchor" in capsys.readouterr().out


@pytest.mark.usefixtures("cli_env")
def test_verify_needs_the_server_key(
    db: DbSession, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("AUDIDASH_SECRET_KEY")
    monkeypatch.delenv("AUDIDASH_DEV_MODE")
    assert cli.main(["audit", "verify"]) == 2
    assert "BROKEN" not in capsys.readouterr().out
