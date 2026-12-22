"""After a sign-in the overview says when the account was last used and what changed since."""

from datetime import timedelta
from typing import Any

import pytest
from audidash_server.models import AuditEntry, Role, User
from conftest import FrozenClock, LoginFn, MakeUser, csrf_from
from fastapi.testclient import TestClient
from sqlalchemy import select

HTML = {"Accept": "text/html"}
HOUR = timedelta(hours=1)


def _home(client: TestClient) -> str:
    return str(client.get("/", headers=HTML).text)


@pytest.fixture
def ana(make_user: MakeUser) -> Any:
    return make_user("ana", Role.analyst)


def test_the_first_sign_in_has_no_notice(
    app_client: TestClient, ana: Any, login: LoginFn, frozen_clock: FrozenClock
) -> None:
    login(ana.username, ana.password, ana.code(frozen_clock.current))
    assert "Último acesso" not in _home(app_client)


def test_the_next_sign_in_shows_the_last_access_and_the_failed_attempts(
    app_client: TestClient, ana: Any, login: LoginFn, frozen_clock: FrozenClock
) -> None:
    login(ana.username, ana.password, ana.code(frozen_clock.current))
    first = frozen_clock.current
    frozen_clock.current += HOUR
    login(ana.username, "senha-errada-qualquer", "000000")
    login(ana.username, "senha-errada-qualquer", "000000")
    login("outra-pessoa", "senha-errada-qualquer", "000000")
    login(ana.username, ana.password, ana.code(frozen_clock.current))
    home = _home(app_client)
    assert first.strftime("%Y-%m-%d %H:%M") in home
    assert "2 tentativas de entrar falharam" in home
    frozen_clock.current += HOUR
    login(ana.username, ana.password, ana.code(frozen_clock.current))
    assert "falharam" not in _home(app_client)


def test_a_reset_by_an_administrator_is_shown(
    app_client: TestClient, ana: Any, login: LoginFn, frozen_clock: FrozenClock
) -> None:
    login(ana.username, ana.password, ana.code(frozen_clock.current))
    frozen_clock.current += HOUR
    with app_client.app.state.sessionmaker() as db:  # type: ignore[attr-defined]
        from audidash_server import audit

        audit.record(
            db,
            action="user.access_reset",
            actor_user_id=None,
            actor_device_id=None,
            target=ana.username,
            details={"second_factor_reset": True},
        )
        db.commit()
    login(ana.username, ana.password, ana.code(frozen_clock.current))
    home = _home(app_client)
    assert "A senha foi trocada" in home
    assert "O autenticador foi trocado" in home


def test_the_notice_can_be_dismissed(
    app_client: TestClient, ana: Any, login: LoginFn, frozen_clock: FrozenClock
) -> None:
    login(ana.username, ana.password, ana.code(frozen_clock.current))
    frozen_clock.current += HOUR
    login(ana.username, ana.password, ana.code(frozen_clock.current))
    home = _home(app_client)
    assert "Último acesso" in home
    done = app_client.post(
        "/account/notice/dismiss", data={"csrf_token": csrf_from(home)}, follow_redirects=False
    )
    assert (done.status_code, done.headers["location"]) == (303, "/")
    assert "Último acesso" not in _home(app_client)


def test_enrolling_an_authenticator_is_audited(
    app_client: TestClient, make_user: MakeUser, login: LoginFn, frozen_clock: FrozenClock
) -> None:
    import re

    import pyotp

    user = make_user("bia", Role.viewer, with_totp=False)
    login(user.username, user.password)
    page = app_client.get("/totp/setup", headers=HTML).text
    token = re.search(r'name="setup_token" value="([^"]+)"', page)
    secret = re.search(r"\b[A-Z2-7]{32}\b", page)
    assert token and secret
    code = pyotp.TOTP(secret.group(0)).at(frozen_clock.current)
    data = {"csrf_token": csrf_from(page), "setup_token": token.group(1), "code": code}
    assert app_client.post("/totp/setup", data=data, follow_redirects=False).status_code == 303
    with app_client.app.state.sessionmaker() as db:  # type: ignore[attr-defined]
        rows = db.scalars(select(AuditEntry).where(AuditEntry.action == "user.second_factor_set"))
        assert [r.target for r in rows] == ["bia"]
        assert db.scalars(select(User).where(User.username == "bia")).one().last_login_at
