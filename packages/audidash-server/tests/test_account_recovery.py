"""Temporary passwords, access reset by an administrator and the last-resort server command."""

from __future__ import annotations

import io
import re
from datetime import timedelta
from typing import Any

import pytest
from audidash_server import cli
from audidash_server.auth import login_codes, recovery
from audidash_server.auth.passwords import validate_password, verify_password
from audidash_server.models import ApiToken, AuditEntry, Role, Session, User
from fastapi.testclient import TestClient
from sqlalchemy import event, func, select
from sqlalchemy.dialects import postgresql

HTML = {"Accept": "text/html"}
CHOSEN = "outra-frase-bem-longa-42"
TEMPORARY = re.compile(r"\b[A-Z2-9]{5}(?:-[A-Z2-9]{5}){3}\b")


def _db(client: TestClient) -> Any:
    return client.app.state.sessionmaker()  # type: ignore[attr-defined]


def _user(client: TestClient, name: str) -> User:
    with _db(client) as db:
        user = db.scalars(select(User).where(User.username == name)).one()
        assert isinstance(user, User)
        return user


def _csrf(client: TestClient, path: str = "/users") -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', client.get(path, headers=HTML).text)
    assert match
    return match.group(1)


def _audit(client: TestClient, action: str) -> list[AuditEntry]:
    with _db(client) as db:
        return list(db.scalars(select(AuditEntry).where(AuditEntry.action == action)))


@pytest.fixture
def root(app_client: TestClient, make_user: Any, login: Any, frozen_clock: Any) -> Any:
    user = make_user("root-admin", Role.admin)
    login(user.username, user.password, user.code(frozen_clock.current))
    return user


def _post(client: TestClient, path: str, **form: str) -> Any:
    data = {"csrf_token": _csrf(client), **form}
    return client.post(path, data=data, headers=HTML, follow_redirects=False)


def _temporary(response: Any) -> str:
    match = TEMPORARY.search(response.text)
    assert response.status_code == 200 and match, response.status_code
    return match.group(0)


def test_the_server_invents_the_first_password_and_shows_it_once(
    app_client: TestClient, root: Any, frozen_clock: Any
) -> None:
    assert 'type="password"' not in app_client.get("/users", headers=HTML).text
    password = _temporary(_post(app_client, "/users", username="dani", role="viewer"))
    assert password not in app_client.get("/users", headers=HTML).text
    dani = _user(app_client, "dani")
    assert dani.must_change_password and verify_password(dani.password_hash, password)
    assert dani.password_expires_at == frozen_clock.current + timedelta(hours=24)
    (entry,) = _audit(app_client, "user.create")
    assert password not in str(entry.details)


def test_temporary_passwords_fit_the_policy_and_never_repeat() -> None:
    made = {recovery.temporary_password() for _ in range(200)}
    assert len(made) == 200
    for password in made:
        validate_password(password, "someone")


def test_a_temporary_password_stops_working_after_a_day(
    app_client: TestClient, root: Any, login: Any, frozen_clock: Any
) -> None:
    password = _temporary(_post(app_client, "/users", username="dani", role="viewer"))
    app_client.cookies.clear()
    frozen_clock.advance(hours=23)
    assert login("dani", password).status_code == 303
    app_client.cookies.clear()
    frozen_clock.advance(hours=2)
    late = login("dani", password)
    assert late.status_code == 401 and "venceu" in late.text
    assert "venceu" not in login("dani", "senha-errada-qualquer").text  # says nothing to a guess


def test_choosing_a_password_removes_the_deadline(
    app_client: TestClient, make_user: Any, login: Any, frozen_clock: Any
) -> None:
    ana = make_user("ana", Role.viewer)
    with _db(app_client) as db:
        user = db.get(User, ana.id)
        user.must_change_password = True
        user.password_expires_at = frozen_clock.current + timedelta(hours=1)
        db.commit()
    login(ana.username, ana.password, ana.code(frozen_clock.current))
    form = {"csrf_token": _csrf(app_client, "/account"), "current": ana.password,
            "new": "outra-frase-bem-longa-42", "confirm": "outra-frase-bem-longa-42"}  # fmt: skip
    changed = app_client.post("/account/password", data=form, follow_redirects=False)
    assert changed.status_code == 303
    assert _user(app_client, "ana").password_expires_at is None


@pytest.mark.parametrize("second_factor", [False, True])
def test_an_administrator_resets_someone_elses_access(
    app_client: TestClient, root: Any, make_api_user: Any, frozen_clock: Any, second_factor: bool
) -> None:
    api = make_api_user("bia", Role.analyst)
    with _db(app_client) as db:
        user = db.get(User, api.user.id)
        user.locked_until = frozen_clock.current + timedelta(minutes=10)
        db.commit()
    extra = {"second_factor": "1"} if second_factor else {}
    password = _temporary(_post(app_client, f"/users/{api.user.id}/reset", **extra))
    bia = _user(app_client, "bia")
    assert verify_password(bia.password_hash, password) and bia.must_change_password
    assert bia.locked_until is None
    assert (bia.totp_secret_enc is None) is second_factor
    assert api.get("/api/v1/assets").status_code == 401
    with _db(app_client) as db:
        for model in (Session, ApiToken):
            count = select(func.count()).select_from(model).where(model.user_id == bia.id)
            assert db.scalar(count) == 0
    (entry,) = _audit(app_client, "user.access_reset")
    assert entry.target == "bia" and entry.details["second_factor_reset"] is second_factor
    assert password not in str(entry.details)


def test_who_cannot_be_reset_from_the_dashboard(
    app_client: TestClient, root: Any, make_user: Any
) -> None:
    before = _user(app_client, "root-admin").password_hash
    assert _post(app_client, f"/users/{root.id}/reset").status_code == 409
    sso = make_user("sso-user", Role.viewer)
    with _db(app_client) as db:
        db.get(User, sso.id).auth_source = "sso"
        db.commit()
    assert _post(app_client, f"/users/{sso.id}/reset").status_code == 409
    assert _user(app_client, "root-admin").password_hash == before
    assert _audit(app_client, "user.access_reset") == []


def test_only_administrators_reset_and_only_with_csrf(
    app_client: TestClient, make_user: Any, login: Any, frozen_clock: Any
) -> None:
    target = make_user("alvo", Role.viewer)
    analyst = make_user("bruno", Role.analyst)
    login(analyst.username, analyst.password, analyst.code(frozen_clock.current))
    form = {"csrf_token": _csrf(app_client, "/account")}
    url = f"/users/{target.id}/reset"
    assert app_client.post(url, data=form, headers=HTML).status_code == 403
    app_client.cookies.clear()
    admin = make_user("chefe", Role.admin)
    login(admin.username, admin.password, admin.code(frozen_clock.current))
    assert app_client.post(url, data={}, headers=HTML).status_code == 403
    assert verify_password(_user(app_client, "alvo").password_hash, target.password)


@pytest.fixture
def server_env(app_client: TestClient, settings: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "_load_settings", lambda: settings)


def test_the_server_command_lets_the_last_administrator_back_in(
    app_client: TestClient,
    root: Any,
    server_env: None,
    login: Any,
    capsys: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with _db(app_client) as db:
        db.get(User, root.id).disabled = True
        db.commit()
    monkeypatch.setattr("sys.stdin", io.StringIO(CHOSEN + "\n"))
    assert cli.main(["reset-admin", "--username", "root-admin", "--password-stdin"]) == 0
    shown = capsys.readouterr()
    assert CHOSEN not in shown.out + shown.err and not TEMPORARY.search(shown.out)
    user = _user(app_client, "root-admin")
    assert user.totp_secret_enc is None and not user.disabled
    assert not user.must_change_password and user.password_expires_at is None
    app_client.cookies.clear()
    signed_in = login("root-admin", CHOSEN)
    assert signed_in.status_code == 303 and signed_in.headers["location"] == "/totp/setup"
    (entry,) = _audit(app_client, "user.access_reset")
    assert entry.details["via"] == "cli"


def test_the_server_command_only_resets_local_administrators(
    app_client: TestClient,
    make_user: Any,
    server_env: None,
    capsys: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    make_user("ana", Role.viewer)
    before = _user(app_client, "ana").password_hash
    for name in ("ana", "ninguem"):
        monkeypatch.setattr("sys.stdin", io.StringIO(CHOSEN + "\n"))
        assert cli.main(["reset-admin", "--username", name, "--password-stdin"]) == 1
    assert "administrador local" in capsys.readouterr().err
    assert _user(app_client, "ana").password_hash == before


def test_the_server_command_applies_the_password_policy(
    app_client: TestClient, root: Any, server_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = _user(app_client, "root-admin").password_hash
    monkeypatch.setattr("sys.stdin", io.StringIO("curta\n"))
    assert cli.main(["reset-admin", "--username", "root-admin", "--password-stdin"]) == 1
    assert _user(app_client, "root-admin").password_hash == before


# --- races and deadlines found in review ------------------------------------------------


def test_a_reset_wins_over_a_change_it_had_not_seen(app_client: TestClient, make_user: Any) -> None:
    """The administrator's request read the account before the person finished changing it."""
    ana = make_user("ana", Role.viewer, with_totp=False)
    with _db(app_client) as setup:
        setup.get(User, ana.id).must_change_password = True
        setup.commit()
    with _db(app_client) as db:
        stale = db.get(User, ana.id)
        assert stale.must_change_password and stale.totp_secret_enc is None
        db.commit()  # keeps the loaded values, releases the read
        with _db(app_client) as other:
            user = other.get(User, ana.id)
            user.must_change_password, user.totp_secret_enc = False, "enrolled-meanwhile"
            other.commit()
        recovery.reset_access(db, stale, second_factor=True)
        db.commit()
    after = _user(app_client, "ana")
    assert after.must_change_password and after.totp_secret_enc is None


def test_an_open_session_ends_with_the_deadline(
    app_client: TestClient, make_user: Any, login: Any, frozen_clock: Any
) -> None:
    ana = make_user("ana", Role.viewer)
    with _db(app_client) as db:
        user = db.get(User, ana.id)
        user.must_change_password = True
        user.password_expires_at = frozen_clock.current + timedelta(minutes=10)
        db.commit()
    login(ana.username, ana.password, ana.code(frozen_clock.current))
    assert app_client.get("/account", headers=HTML).status_code == 200
    frozen_clock.advance(minutes=11)
    late = app_client.get("/account", headers=HTML, follow_redirects=False)
    assert late.status_code == 303 and late.headers["location"] == "/login"


def test_redeeming_a_login_code_locks_the_account_first(
    app_client: TestClient, make_user: Any
) -> None:
    """Same order as the reset (account, then code), so neither outlives nor blocks the other."""
    ana = make_user("ana", Role.viewer)
    engine = app_client.app.state.engine  # type: ignore[attr-defined]
    seen: list[str] = []

    def record(_c: Any, clause: Any, *_rest: Any) -> None:
        dialect = postgresql.dialect()  # type: ignore[no-untyped-call]
        seen.append(str(clause.compile(dialect=dialect)).upper())

    with _db(app_client) as db:
        code = login_codes.issue(db, ana.id)
        db.commit()
        event.listen(engine, "before_execute", record)
        try:
            assert login_codes.redeem(db, code) is not None
        finally:
            event.remove(engine, "before_execute", record)
    lock = next(i for i, sql in enumerate(seen) if "FROM USERS" in sql and "FOR UPDATE" in sql)
    consumed = next(i for i, sql in enumerate(seen) if sql.startswith("DELETE FROM LOGIN_CODES"))
    assert lock < consumed


def test_the_page_warns_that_reloading_makes_another_password(
    app_client: TestClient, root: Any, make_user: Any
) -> None:
    target = make_user("alvo", Role.viewer)
    assert "Não recarregue" in _post(app_client, f"/users/{target.id}/reset").text
