"""Critical actions ask for the second factor again; it stays valid for five minutes."""

import uuid
from datetime import timedelta
from typing import Any

import pytest
from audidash_server.models import AuditEntry, EnrollmentToken, Role, Session, User
from conftest import AuthUser, FrozenClock, LoginFn, MakeUser, csrf_from
from fastapi.testclient import TestClient
from sqlalchemy import delete, func, select

HTML = {"Accept": "text/html"}
LATER = timedelta(minutes=6)


@pytest.fixture
def admin(
    app_client: TestClient, make_user: MakeUser, login: LoginFn, frozen_clock: FrozenClock
) -> AuthUser:
    user = make_user("root-admin")
    assert login(user.username, user.password, user.code(frozen_clock.current)).status_code == 303
    return user


def _post(client: TestClient, url: str, **data: Any) -> Any:
    token = csrf_from(client.get("/account", headers=HTML).text)
    return client.post(
        url, data={"csrf_token": token, **data}, headers=HTML, follow_redirects=False
    )


def _count(client: TestClient, model: Any) -> int:
    with client.app.state.sessionmaker() as db:  # type: ignore[attr-defined]
        return db.scalar(select(func.count()).select_from(model)) or 0


def _actions(client: TestClient) -> list[str]:
    with client.app.state.sessionmaker() as db:  # type: ignore[attr-defined]
        return list(db.scalars(select(AuditEntry.action)))


CRITICAL = [
    ("/users", {"username": "novo-admin", "role": "admin"}, "/users"),
    ("/users", {"username": "leitor", "role": "viewer"}, "/users"),
    (f"/users/{uuid.uuid4()}/role", {"role": "viewer"}, "/users"),
    (f"/users/{uuid.uuid4()}/disable", {}, "/users"),
    (f"/users/{uuid.uuid4()}/enable", {}, "/users"),
    (f"/users/{uuid.uuid4()}/reset", {}, "/users"),
    (f"/devices/{uuid.uuid4()}/revoke", {}, "/devices"),
    (
        "/plugins/verify",
        {"plugin_id": "x", "version": "1", "manifest_sha256": "0" * 64},
        "/plugins",
    ),
    ("/devices/tokens", {"name": "notebook-1"}, "/devices"),
    ("/cli-access/code", {}, "/cli-access"),
    ("/alerts/channels", {"name": "x", "kind": "email", "target": "a@example.com"}, "/alerts"),
    ("/alerts/settings", {"max_per_hour": "5"}, "/alerts"),
    (f"/alerts/channels/{uuid.uuid4()}/toggle", {}, "/alerts"),
    (f"/alerts/channels/{uuid.uuid4()}/delete", {}, "/alerts"),
]


@pytest.mark.parametrize(("url", "data", "page"), CRITICAL)
def test_a_critical_action_asks_for_the_code_when_the_last_one_is_old(
    app_client: TestClient,
    admin: AuthUser,
    frozen_clock: FrozenClock,
    url: str,
    data: dict[str, str],
    page: str,
) -> None:
    frozen_clock.current += LATER
    response = _post(app_client, url, **data)
    assert response.status_code == 303
    assert response.headers["location"] == f"/confirm?next={page}"
    assert _count(app_client, User) == 1
    assert _count(app_client, EnrollmentToken) == 0


def test_right_after_the_sign_in_no_second_code_is_asked(
    app_client: TestClient, admin: AuthUser
) -> None:
    assert _post(app_client, "/users", username="outro-admin", role="admin").status_code == 200


def test_confirming_the_code_opens_a_five_minute_window(
    app_client: TestClient, admin: AuthUser, frozen_clock: FrozenClock
) -> None:
    frozen_clock.current += LATER
    page = app_client.get("/confirm?next=/users", headers=HTML)
    assert page.status_code == 200
    done = _post(app_client, "/confirm", totp=admin.code(frozen_clock.current), next="/users")
    assert (done.status_code, done.headers["location"]) == (303, "/users")
    assert "identity.confirm" in _actions(app_client)
    frozen_clock.current += timedelta(minutes=4)
    assert _post(app_client, "/users", username="admin-dois", role="admin").status_code == 200
    frozen_clock.current += timedelta(minutes=2)
    assert _post(app_client, "/users", username="admin-tres", role="admin").status_code == 303


def test_a_confirmation_does_not_revive_a_session_ended_meanwhile(
    app_client: TestClient,
    admin: AuthUser,
    frozen_clock: FrozenClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from audidash_server.auth import service

    frozen_clock.current += LATER
    real = service.confirm_identity

    def raced(db: Any, *args: Any, **kwargs: Any) -> bool:
        done = real(db, *args, **kwargs)
        db.execute(delete(Session).execution_options(synchronize_session=False))
        return done

    monkeypatch.setattr(service, "confirm_identity", raced)
    done = _post(app_client, "/confirm", totp=admin.code(frozen_clock.current), next="/users")
    assert (done.status_code, done.headers["location"]) == (303, "/login")
    assert "identity.confirm" not in _actions(app_client)


def test_a_used_code_does_not_confirm_and_three_misses_end_the_session(
    app_client: TestClient, admin: AuthUser, frozen_clock: FrozenClock
) -> None:
    used = admin.code(frozen_clock.current)
    assert _post(app_client, "/confirm", totp=used, next="/users").status_code == 401
    frozen_clock.current += LATER
    assert _post(app_client, "/confirm", totp="000000", next="/users").status_code == 401
    assert _post(app_client, "/confirm", totp="abc", next="/users").headers["location"] == "/login"
    assert _count(app_client, Session) == 0
    assert _actions(app_client).count("identity.confirm_failure") == 3


@pytest.mark.parametrize(
    "target", ["https://evil.example", "//evil.example", "/users/../x", "/logout", "", "/\\evil"]
)
def test_the_return_page_is_never_an_open_redirect(
    app_client: TestClient, admin: AuthUser, frozen_clock: FrozenClock, target: str
) -> None:
    frozen_clock.current += LATER
    page = app_client.get("/confirm", params={"next": target}, headers=HTML)
    assert "evil" not in page.text
    done = _post(app_client, "/confirm", totp=admin.code(frozen_clock.current), next=target)
    assert done.headers["location"] == "/"


def test_confirming_needs_a_session_and_the_csrf_token(
    app_client: TestClient, admin: AuthUser, frozen_clock: FrozenClock
) -> None:
    frozen_clock.current += LATER
    code = admin.code(frozen_clock.current)
    assert app_client.post("/confirm", data={"totp": code}).status_code == 403
    app_client.cookies.clear()
    gone = app_client.get("/confirm", headers=HTML, follow_redirects=False)
    assert gone.headers["location"] == "/login"


def test_htmx_and_json_callers_get_an_answer_they_understand(
    app_client: TestClient, admin: AuthUser, frozen_clock: FrozenClock
) -> None:
    frozen_clock.current += LATER
    token = csrf_from(app_client.get("/account", headers=HTML).text)
    data = {"csrf_token": token}
    htmx = app_client.post("/cli-access/code", data=data, headers={"HX-Request": "true"})
    assert htmx.status_code == 403
    assert htmx.headers["HX-Redirect"] == "/confirm?next=/cli-access"
    assert app_client.post("/cli-access/code", data=data).status_code == 403


@pytest.mark.parametrize("field", ["totp", "next"])
@pytest.mark.parametrize(
    "value",
    [
        "",
        "\x00",
        "canary' OR '1'='1' -- ",
        '"><script>canary()</script>',
        "{{ 7*7 }}canary",
        "canary\r\nSet-Cookie: a=b",
        "canary" + "é😀" * 5000,
        "１２３４５６",
    ],
)
def test_hostile_confirmations_are_refused_without_an_echo(
    app_client: TestClient, admin: AuthUser, frozen_clock: FrozenClock, field: str, value: str
) -> None:
    """This form is left out of the ZAP scan, which would end its own session on it."""
    frozen_clock.current += LATER
    response = _post(app_client, "/confirm", **{"totp": "000000", "next": "/users", field: value})
    assert response.status_code == 401
    assert "canary" not in response.text and "a=b" not in str(response.headers)
    assert "identity.confirm" not in _actions(app_client)


@pytest.mark.parametrize("header", ["X-Original-URL", "X-Rewrite-URL"])
def test_url_override_headers_never_reach_another_page(
    app_client: TestClient, make_user: MakeUser, login: LoginFn, frozen_clock: FrozenClock,
    header: str,
) -> None:  # fmt: skip
    """ZAP 40038 (security/dast-allowlist.toml) reads this 200 of "/" as a bypassed 403."""
    viewer = make_user("leitora", Role.viewer)
    login(viewer.username, viewer.password, viewer.code(frozen_clock.current))
    assert app_client.get("/users", headers=HTML).status_code == 403
    plain = app_client.get("/", headers=HTML)
    for path in ("/users", "/alerts/settings", "/devices/tokens", "/cli-access/code"):
        page = app_client.get("/", headers={**HTML, header: path})
        assert (page.status_code, page.text) == (200, plain.text)
    token = csrf_from(app_client.get("/account", headers=HTML).text)
    override = {**HTML, header: "/cli-access/code"}
    assert app_client.post("/", data={"csrf_token": token}, headers=override).status_code == 405
    assert "login.code.issue" not in _actions(app_client)


TRICK_HEADERS = [
    {"X-Forwarded-For": "127.0.0.1"},
    {"X-Real-IP": "127.0.0.1"},
    {"X-Custom-IP-Authorization": "127.0.0.1"},
    {"X-Forwarded-Host": "localhost"},
    {"X-Original-URL": "/users"},
    {"X-Rewrite-URL": "/users"},
    {"X-HTTP-Method-Override": "GET"},
    {"Referer": "https://testserver/users"},
]
TRICK_PATHS = [
    "/%2e/users", "/users/.", "/./users", "//users", "/users%20", "/users%09", "/users..;/",
    "/users;/", "/users/", "/USERS", "/users.json", "/users?", "/users%2f", "/x/../users",
]  # fmt: skip


def test_no_header_or_path_trick_opens_the_users_page(
    app_client: TestClient, make_user: MakeUser, login: LoginFn, frozen_clock: FrozenClock
) -> None:
    """ZAP 40038 on /users (security/dast-allowlist.toml): roles and tokens hold regardless."""
    viewer = make_user("leitora", Role.viewer)
    login(viewer.username, viewer.password, viewer.code(frozen_clock.current))
    for headers in TRICK_HEADERS:
        assert app_client.get("/users", headers={**HTML, **headers}).status_code == 403, headers
        refused = app_client.post("/users", data={"username": "x"}, headers={**HTML, **headers})
        assert refused.status_code == 403, headers
    base = str(app_client.base_url).rstrip("/")  # a bare "//users" would name another host
    for path in TRICK_PATHS:
        assert app_client.get(base + path, headers=HTML).status_code in (403, 404), path


def test_a_form_without_its_token_is_refused_whatever_the_headers(
    app_client: TestClient, admin: AuthUser
) -> None:
    for headers in TRICK_HEADERS:
        data = {"username": "sem-token", "role": "viewer"}
        assert app_client.post("/users", data=data, headers=headers).status_code == 403, headers
    assert _count(app_client, User) == 1
