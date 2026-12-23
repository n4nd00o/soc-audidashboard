"""Old data leaves by itself once a day, and the audit log can be taken out as JSON Lines."""

import json
import uuid
from datetime import timedelta
from typing import Any

import pytest
from audidash_server import audit, cli
from audidash_server.app import create_app
from audidash_server.models import AuditEntry, FindingRecord, LoginCode, Run, Session
from audidash_server.services import audit_export, maintenance
from audidash_server.settings import Settings
from conftest import FrozenClock, LoginFn, MakeUser
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import func, select
from test_ops import NOW
from test_ops import _seed as seed_old_and_new


def _count(client: TestClient, model: Any) -> int:
    with client.app.state.sessionmaker() as db:  # type: ignore[attr-defined]
        return db.scalar(select(func.count()).select_from(model)) or 0


def _purges(client: TestClient) -> list[dict[str, Any]]:
    with client.app.state.sessionmaker() as db:  # type: ignore[attr-defined]
        query = select(AuditEntry.details).where(AuditEntry.action == "retention.purge")
        return list(db.scalars(query))


def _run(client: TestClient, settings: Settings) -> int:
    return maintenance.run_once(client.app.state.sessionmaker, settings)  # type: ignore[attr-defined]


@pytest.fixture(autouse=True)
def _running_for_a_while(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(maintenance, "uptime", lambda: 7200.0)


def test_nothing_is_deleted_right_after_the_start_or_a_clock_jump(
    app_client: TestClient,
    settings: Settings,
    frozen_clock: FrozenClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    frozen_clock.current = NOW
    with app_client.app.state.sessionmaker() as db:  # type: ignore[attr-defined]
        seed_old_and_new(db)
    monkeypatch.setattr(maintenance, "uptime", lambda: 5.0)
    assert _run(app_client, settings) == 0  # first start ever: someone may still turn it off
    monkeypatch.setattr(maintenance, "uptime", lambda: 7200.0)
    assert _run(app_client, settings) == 1
    monkeypatch.setattr(maintenance, "uptime", lambda: 5.0)
    frozen_clock.current += timedelta(days=2)
    assert _run(app_client, settings) == 1  # an ordinary restart
    frozen_clock.current += timedelta(days=400)  # a machine that woke up with a wrong clock
    assert _run(app_client, settings) == 0
    assert _count(app_client, Run) == 1


def test_old_data_leaves_once_a_day(
    app_client: TestClient, settings: Settings, frozen_clock: FrozenClock
) -> None:
    frozen_clock.current = NOW
    with app_client.app.state.sessionmaker() as db:  # type: ignore[attr-defined]
        seed_old_and_new(db)
    assert _run(app_client, settings) == 1
    assert (_count(app_client, Run), _count(app_client, FindingRecord)) == (1, 1)
    (details,) = _purges(app_client)
    assert details["automatic"] is True and details["runs"] == 1
    frozen_clock.current += timedelta(hours=23)
    assert _run(app_client, settings) == 0
    frozen_clock.current += timedelta(hours=2)
    assert _run(app_client, settings) == 1
    assert len(_purges(app_client)) == 2


def test_automatic_cleaning_can_be_turned_off(
    app_client: TestClient, settings: Settings, frozen_clock: FrozenClock
) -> None:
    off = settings.model_copy(update={"retention_auto": False})
    assert _run(app_client, off) == 0
    assert _purges(app_client) == []


def test_expired_sign_ins_leave_with_their_addresses(
    app_client: TestClient,
    settings: Settings,
    make_user: MakeUser,
    login: LoginFn,
    frozen_clock: FrozenClock,
) -> None:
    ana, bia = make_user("ana"), make_user("bia")
    login(ana.username, ana.password, ana.code(frozen_clock.current))
    frozen_clock.current += timedelta(hours=13)
    app_client.cookies.clear()
    login(ana.username, ana.password, ana.code(frozen_clock.current))
    with app_client.app.state.sessionmaker() as db:  # type: ignore[attr-defined]
        for digit, user_id, minutes in (("a", ana.id, -1), ("b", bia.id, 4)):
            expires = frozen_clock.current + timedelta(minutes=minutes)
            code = LoginCode(user_id=user_id, code_sha256=digit * 64, expires_at=expires)
            db.add(code)
        db.commit()
    _run(app_client, settings)
    assert (_count(app_client, Session), _count(app_client, LoginCode)) == (1, 1)


def test_the_server_starts_and_stops_the_cleaner(settings: Settings) -> None:
    with TestClient(create_app(settings)) as client:
        worker = client.app.state.maintenance_worker  # type: ignore[attr-defined]
        assert worker.alive
    assert not worker.alive
    off = create_app(settings.model_copy(update={"retention_auto": False}))
    with TestClient(off):
        assert off.state.maintenance_worker.alive  # it still moves the audit anchor


@pytest.mark.parametrize("days", [0, -1])
def test_a_retention_that_would_delete_everything_is_refused(days: int) -> None:
    with pytest.raises(ValidationError):
        Settings(retention_days=days)


def _seed(client: TestClient, count: int) -> None:
    with client.app.state.sessionmaker() as db:  # type: ignore[attr-defined]
        for i in range(count):
            audit.record(
                db,
                action="asset.create",
                actor_user_id=uuid.uuid4(),
                actor_device_id=None,
                target=f"ativo-ç-{i}\u2028",
                details={"n": i},
            )
        db.commit()


@pytest.fixture
def cli_env(app_client: TestClient, settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AUDIDASH_DATABASE_URL", settings.database_url)
    monkeypatch.setenv("AUDIDASH_DEV_MODE", "1")
    monkeypatch.setenv("AUDIDASH_CA_PASSPHRASE", "x" * 32)


@pytest.mark.usefixtures("cli_env")
def test_the_audit_log_is_exported_as_json_lines(
    app_client: TestClient, capsys: pytest.CaptureFixture[str]
) -> None:
    _seed(app_client, 3)
    assert cli.main(["audit", "export"]) == 0
    rows = [json.loads(line) for line in capsys.readouterr().out.split("\n") if line]
    assert [r["details"]["n"] for r in rows] == [0, 1, 2]
    assert rows[1]["prev_hash"] == rows[0]["row_hash"]
    assert set(rows[0]) == {
        "seq", "at", "actor_user_id", "actor_device_id", "action", "target", "details",
        "prev_hash", "row_hash", "seal",
    }  # fmt: skip
    with app_client.app.state.sessionmaker() as db:  # type: ignore[attr-defined]
        last = db.scalars(select(AuditEntry).order_by(AuditEntry.seq.desc())).first()
        assert (last.action, last.details) == ("audit.export", {"entries": 3, "after_seq": 0})
        assert audit.verify_chain(db) is None


@pytest.mark.usefixtures("cli_env")
def test_an_export_continues_where_the_last_one_stopped(
    app_client: TestClient, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    _seed(app_client, 3)
    out = tmp_path / "auditoria.jsonl"
    assert cli.main(["audit", "export", "--after-seq", "2", "--output", str(out)]) == 0
    assert [json.loads(x)["seq"] for x in out.read_text(encoding="utf-8").splitlines() if x] == [3]
    before = out.read_bytes()
    assert cli.main(["audit", "export", "--output", str(out)]) == 2  # never overwrites
    assert out.read_bytes() == before
    assert "ativo" not in capsys.readouterr().out


@pytest.mark.usefixtures("cli_env")
def test_a_failed_export_leaves_no_half_file(
    app_client: TestClient, tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    def failing(_db: Any, _after: int) -> Any:
        yield "{}"
        raise OSError("disk full")

    monkeypatch.setattr(audit_export, "lines", failing)
    out = tmp_path / "auditoria.jsonl"
    assert cli.main(["audit", "export", "--output", str(out)]) == 2
    assert not out.exists()
