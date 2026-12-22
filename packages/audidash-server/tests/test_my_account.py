"""Minha conta: change the own password, see and end the own sessions, forced first change."""

from __future__ import annotations

import re
import uuid
from datetime import timedelta
from typing import Any

import pytest
from audidash_server.auth import passwords, service
from audidash_server.auth.browser import describe
from audidash_server.auth.passwords import hash_password, verify_password
from audidash_server.auth.sessions import SESSION_COOKIE
from audidash_server.models import ApiToken, AuditEntry, Role, Session, User
from fastapi.testclient import TestClient
from sqlalchemy import delete, func, select

HTML = {"Accept": "text/html"}
NEW = "outra-frase-bem-longa-42"
FIREFOX = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0"


def _db(client: TestClient) -> Any:
    return client.app.state.sessionmaker()  # type: ignore[attr-defined]


def _csrf(client: TestClient, path: str = "/account") -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', client.get(path, headers=HTML).text)
    assert match
    return match.group(1)


def _audit(client: TestClient, action: str) -> list[AuditEntry]:
    with _db(client) as db:
        return list(db.scalars(select(AuditEntry).where(AuditEntry.action == action)))


@pytest.fixture
def ana(app_client: TestClient, make_user: Any, login: Any, frozen_clock: Any) -> Any:
    user = make_user("ana", Role.viewer)
    assert login(user.username, user.password, user.code(frozen_clock.current)).status_code == 303
    frozen_clock.advance(seconds=60)  # a fresh TOTP code: each one is single-use
    return user


def _change(client: TestClient, ana: Any, clock: Any, **override: str) -> Any:
    form = {
        "csrf_token": _csrf(client),
        "current": ana.password,
        "totp": ana.code(clock.current),
        "new": NEW,
        "confirm": NEW,
        **override,
    }
    return client.post("/account/password", data=form, headers=HTML, follow_redirects=False)


def _hash(client: TestClient, user_id: uuid.UUID) -> str:
    with _db(client) as db:
        user = db.get(User, user_id)
        assert user is not None
        return str(user.password_hash)


def _other_session(client: TestClient, user_id: uuid.UUID, clock: Any, token: str) -> uuid.UUID:
    sid = uuid.uuid4()
    with _db(client) as db:
        now = clock.current
        db.add(Session(id=sid, user_id=user_id, token_sha256=token * 64, created_at=now,
                       last_seen_at=now, csrf_token=token, ip="10.9.8.7",
                       browser="Safari no macOS"))  # fmt: skip
        db.commit()
    return sid


def test_changing_the_password_ends_every_other_access(
    app_client: TestClient, ana: Any, frozen_clock: Any, enroll_device: Any
) -> None:
    device = enroll_device()
    _other_session(app_client, ana.id, frozen_clock, "a")
    with _db(app_client) as db:
        db.add(ApiToken(id=uuid.uuid4(), token_sha256="b" * 64, user_id=ana.id,
                        device_id=device.id,
                        expires_at=frozen_clock.current + timedelta(hours=1)))  # fmt: skip
        db.commit()
    before = app_client.cookies.get(SESSION_COOKIE)
    response = _change(app_client, ana, frozen_clock)
    assert response.status_code == 303 and response.headers["location"] == "/account?changed=1"
    assert app_client.cookies.get(SESSION_COOKIE) != before  # rotated
    assert app_client.get("/account", headers=HTML).status_code == 200
    with _db(app_client) as db:
        for model in (Session, ApiToken):
            count = select(func.count()).select_from(model).where(model.user_id == ana.id)
            assert db.scalar(count) == (1 if model is Session else 0)
    assert verify_password(_hash(app_client, ana.id), NEW)
    (entry,) = _audit(app_client, "user.password_change")
    assert entry.actor_user_id == ana.id and NEW not in str(entry.details)


@pytest.mark.parametrize(
    "override",
    [
        {"current": "senha-errada-mesmo"},
        {"totp": "000000"},
        {"totp": ""},
        {"new": "curta", "confirm": "curta"},
        {"confirm": "diferente-da-primeira"},
        {"new": "ana-tem-uma-senha-longa", "confirm": "ana-tem-uma-senha-longa"},
        {"new": "x1" * 65, "confirm": "x1" * 65},
    ],
)
def test_a_bad_change_is_refused_and_keeps_the_password(
    app_client: TestClient, ana: Any, frozen_clock: Any, override: dict[str, str]
) -> None:
    before = _hash(app_client, ana.id)
    response = _change(app_client, ana, frozen_clock, **override)
    assert response.status_code in (401, 422)
    assert override.get("new", NEW) not in response.text
    assert _hash(app_client, ana.id) == before


def test_the_new_password_must_differ(app_client: TestClient, ana: Any, frozen_clock: Any) -> None:
    same = _change(app_client, ana, frozen_clock, new=ana.password, confirm=ana.password)
    assert same.status_code == 422


def test_guessing_ends_the_session_and_never_locks_the_owner_out(
    app_client: TestClient, ana: Any, login: Any, frozen_clock: Any
) -> None:
    for expected in (401, 401, 303):
        response = _change(app_client, ana, frozen_clock, current="errada-errada")
        assert response.status_code == expected
    assert response.headers["location"] == "/login"
    gone = app_client.get("/account", headers=HTML, follow_redirects=False)
    assert gone.headers["location"] == "/login"
    assert len(_audit(app_client, "user.password_change_failure")) == 3
    code = ana.code(frozen_clock.current)
    assert login(ana.username, ana.password, code).status_code == 303  # the owner still gets in


def test_a_locked_account_can_still_change_its_password_from_an_open_session(
    app_client: TestClient, ana: Any, frozen_clock: Any
) -> None:
    with _db(app_client) as db:
        db.get(User, ana.id).locked_until = frozen_clock.current + timedelta(minutes=10)
        db.commit()
    assert _change(app_client, ana, frozen_clock).status_code == 303


def test_a_login_checked_against_the_old_password_does_not_survive_the_change(
    app_client: TestClient, ana: Any, login: Any, frozen_clock: Any, monkeypatch: Any
) -> None:
    """The password changes between the check of the old hash and the new session."""
    real = passwords.verify_password

    def slow(stored: str, typed: str) -> bool:
        ok: bool = real(stored, typed)
        with _db(app_client) as db:
            db.get(User, ana.id).password_hash = hash_password(NEW)
            db.commit()
        return ok

    monkeypatch.setattr(passwords, "verify_password", slow)
    assert login(ana.username, ana.password, ana.code(frozen_clock.current)).status_code == 401
    monkeypatch.undo()
    assert real(_hash(app_client, ana.id), NEW)


def test_a_submit_whose_session_is_already_gone_goes_to_the_login(
    app_client: TestClient, ana: Any, frozen_clock: Any, monkeypatch: Any
) -> None:
    def lost(db: Any, *_: Any, **__: Any) -> bool:
        db.rollback()
        with _db(app_client) as other:  # the first click of a double click won
            other.execute(delete(Session))
            other.commit()
        return False

    monkeypatch.setattr(service, "confirm_identity", lost)
    response = _change(app_client, ana, frozen_clock)
    assert response.status_code == 303 and response.headers["location"] == "/login"


def test_a_totp_code_is_not_accepted_twice(
    app_client: TestClient, ana: Any, frozen_clock: Any
) -> None:
    assert _change(app_client, ana, frozen_clock).status_code == 303
    again = _change(app_client, ana, frozen_clock, current=NEW, new=NEW + "x", confirm=NEW + "x")
    assert again.status_code == 401


def test_changing_needs_a_session_and_csrf(
    app_client: TestClient, ana: Any, frozen_clock: Any
) -> None:
    assert _change(app_client, ana, frozen_clock, **{"csrf_token": "nope"}).status_code == 403
    app_client.cookies.clear()
    response = app_client.get("/account", headers=HTML, follow_redirects=False)
    assert response.headers["location"] == "/login"


def test_an_sso_account_has_no_password_form(
    app_client: TestClient, ana: Any, frozen_clock: Any
) -> None:
    with _db(app_client) as db:
        db.get(User, ana.id).auth_source = "sso"
        db.commit()
    assert 'action="/account/password"' not in app_client.get("/account", headers=HTML).text
    assert _change(app_client, ana, frozen_clock).status_code == 409


def test_sessions_are_listed_and_can_be_ended(
    app_client: TestClient, ana: Any, make_user: Any, frozen_clock: Any
) -> None:
    mine = _other_session(app_client, ana.id, frozen_clock, "c")
    bob = make_user("bob", Role.admin)
    theirs = _other_session(app_client, bob.id, frozen_clock, "d")
    page = app_client.get("/account", headers=HTML).text
    assert "Safari no macOS" in page and "10.9.8.7" in page and "esta sessão" in page
    assert str(mine) in page and str(theirs) not in page
    csrf = {"csrf_token": _csrf(app_client), "current": ana.password}
    stolen = app_client.post(f"/account/sessions/{theirs}/end", data=csrf, headers=HTML)
    assert stolen.status_code == 404
    ended = app_client.post(
        f"/account/sessions/{mine}/end", data=csrf, headers=HTML, follow_redirects=False
    )
    assert ended.status_code == 303
    with _db(app_client) as db:
        assert db.get(Session, mine) is None and db.get(Session, theirs) is not None
    assert len(_audit(app_client, "session.end")) == 1


def test_ending_all_others_keeps_only_this_one(
    app_client: TestClient, ana: Any, frozen_clock: Any
) -> None:
    for token in "ef":
        _other_session(app_client, ana.id, frozen_clock, token)
    form = {"csrf_token": _csrf(app_client), "current": "errada-errada"}
    assert app_client.post("/account/sessions/end-others", data=form).status_code == 401
    with _db(app_client) as db:
        assert db.scalar(select(func.count()).select_from(Session)) == 3
    form["current"] = ana.password
    app_client.post("/account/sessions/end-others", data=form, headers=HTML)
    assert app_client.get("/account", headers=HTML).status_code == 200
    with _db(app_client) as db:
        assert db.scalar(select(func.count()).select_from(Session)) == 1


def test_expired_sessions_are_not_listed(
    app_client: TestClient, ana: Any, frozen_clock: Any
) -> None:
    old = _other_session(app_client, ana.id, frozen_clock, "0")
    frozen_clock.advance(minutes=20)
    app_client.get("/account", headers=HTML)
    frozen_clock.advance(minutes=20)
    assert str(old) not in app_client.get("/account", headers=HTML).text


# --- first password chosen by an administrator -------------------------------------------


@pytest.fixture
def carla(app_client: TestClient, ana: Any) -> Any:
    with _db(app_client) as db:
        db.get(User, ana.id).must_change_password = True
        db.commit()
    return ana


def test_an_account_created_by_an_admin_must_choose_its_password(
    app_client: TestClient, make_user: Any, login: Any, frozen_clock: Any
) -> None:
    admin = make_user("root-admin", Role.admin)
    login(admin.username, admin.password, admin.code(frozen_clock.current))
    form = {"csrf_token": _csrf(app_client, "/users"), "username": "dani", "role": "viewer",
            "password": admin.password}  # fmt: skip
    created = app_client.post("/users", data=form, headers=HTML, follow_redirects=False)
    assert created.status_code == 303
    with _db(app_client) as db:
        flags = {u.username: u.must_change_password for u in db.scalars(select(User))}
    assert flags == {"root-admin": False, "dani": True}


def test_nothing_else_opens_before_the_forced_change(
    app_client: TestClient, carla: Any, frozen_clock: Any
) -> None:
    for path in ("/", "/findings", "/cli-access", "/devices"):
        response = app_client.get(path, headers=HTML, follow_redirects=False)
        assert response.status_code == 303 and response.headers["location"] == "/account"
    assert app_client.get("/findings", headers={"HX-Request": "true"}).status_code == 403
    issue = app_client.post(
        "/cli-access/code", data={"csrf_token": _csrf(app_client)}, follow_redirects=False
    )
    assert issue.status_code in (303, 403)
    page = app_client.get("/account", headers=HTML).text
    assert 'name="totp"' not in page  # this session has just proved the second factor
    assert _change(app_client, carla, frozen_clock, totp="").status_code == 303
    assert app_client.get("/findings", headers=HTML).status_code == 200


def test_the_api_refuses_an_account_with_a_temporary_password(
    app_client: TestClient, carla: Any, frozen_clock: Any, enroll_device: Any
) -> None:
    body = {"username": carla.username, "password": carla.password,
            "totp": carla.code(frozen_clock.current)}  # fmt: skip
    response = app_client.post("/api/v1/auth/token", json=body, headers=enroll_device().headers)
    assert response.status_code == 403 and "password" in response.json()["detail"]


def test_a_bearer_token_stops_when_the_password_becomes_temporary(make_api_user: Any) -> None:
    api = make_api_user("reader", Role.viewer)
    assert api.get("/api/v1/assets").status_code == 200
    with _db(api.client) as db:
        db.get(User, api.user.id).must_change_password = True
        db.commit()
    assert api.get("/api/v1/assets").status_code == 401


# --- small helpers ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("agent", "expected"),
    [
        (FIREFOX, "Firefox no Windows"),
        ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 "
         "Safari/537.36 Edg/140.0", "Edge no Linux"),
        ("Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) Version/19.0 Safari/604.1",
         "Safari no iOS"),
        ("Mozilla/5.0 (Linux; Android 16) Chrome/140.0 Mobile Safari/537.36",
         "Chrome no Android"),
        ("<script>alert(1)</script>", "Navegador desconhecido"),
        (None, "Navegador desconhecido"),
    ],
)  # fmt: skip
def test_the_browser_is_kept_as_a_short_label(agent: str | None, expected: str) -> None:
    assert describe(agent) == expected


def test_password_fields_offer_show_and_strength_without_third_parties(
    app_client: TestClient, ana: Any
) -> None:
    script = app_client.get("/static/js/app.js").text
    assert 'input[type="password"]' in script and "data-strength" in script
    assert "fetch(" not in script and "XMLHttpRequest" not in script  # nothing typed is sent
    assert "data-strength" in app_client.get("/account", headers=HTML).text


def test_thousands_of_leaked_passwords_that_fit_the_policy_are_refused() -> None:
    leaked = passwords.leaked_passwords()
    assert len(leaked) >= 10_000
    assert all(passwords.MIN_LENGTH <= len(p) <= passwords.MAX_LENGTH for p in leaked)
    for sample in sorted(leaked)[::1000]:
        with pytest.raises(passwords.WeakPasswordError):
            passwords.validate_password(sample.upper(), "someone")


def test_the_leaked_list_carries_nothing_that_identifies_a_person() -> None:
    for entry in passwords.leaked_passwords():
        assert "@" not in entry and not re.search(r"\d{7}", entry)  # e-mails, phones, documents


HOSTILE = [
    "",
    "\x00",
    "canary' OR '1'='1' -- ",
    '"><script>canary()</script>',
    "{{ 7*7 }}canary",
    "canary\r\nSet-Cookie: a=b",
    "canary" + "é😀" * 5000,
]


@pytest.mark.parametrize("value", HOSTILE)
@pytest.mark.parametrize("field", ["current", "totp", "new", "confirm"])
def test_hostile_account_forms_are_refused_without_an_echo(
    app_client: TestClient, ana: Any, frozen_clock: Any, field: str, value: str
) -> None:
    """These two forms are left out of the ZAP scan, which would end its own session on them."""
    before = _hash(app_client, ana.id)
    changed = _change(app_client, ana, frozen_clock, **{field: value})
    form = {"csrf_token": _csrf(app_client), "current": value}
    ended = app_client.post("/account/sessions/end-others", data=form, headers=HTML)
    for response in (changed, ended):
        assert response.status_code in (401, 422)
        assert "canary" not in response.text and "a=b" not in str(response.headers)
    assert _hash(app_client, ana.id) == before
