"""One-time login codes: issued in the dashboard, traded for an API token over device mTLS."""

import re
from typing import Any

import pytest
from audidash_server.models import AuditEntry, LoginCode, Role, Session, User
from fastapi.testclient import TestClient
from sqlalchemy import select, update

HTML = {"Accept": "text/html"}
CODE = re.compile(r'data-login-code="([A-Z0-9]{4}-[A-Z0-9]{4})"')


def _csrf(client: TestClient) -> str:
    page = client.get("/cli-access", headers=HTML)
    assert page.status_code == 200, page.text
    match = re.search(r'name="csrf_token" value="([^"]+)"', page.text)
    assert match
    return match.group(1)


def _issue(client: TestClient) -> str:
    page = client.post("/cli-access/code", data={"csrf_token": _csrf(client)})
    assert page.status_code == 200, page.text
    match = CODE.search(page.text)
    assert match, page.text
    return match.group(1)


@pytest.fixture
def signed_in(app_client: TestClient, make_user: Any, login: Any, frozen_clock: Any) -> Any:
    user = make_user("bia", Role.analyst)
    assert login(user.username, user.password, user.code(frozen_clock.current)).status_code == 303
    return user


def _trade(client: TestClient, device: Any, code: str) -> Any:
    return client.post("/api/v1/auth/token", json={"login_code": code}, headers=device.headers)


def test_the_page_needs_a_signed_in_user(app_client: TestClient) -> None:
    response = app_client.get("/cli-access", headers=HTML, follow_redirects=False)
    assert response.status_code in (303, 401)


def test_a_code_is_traded_once_for_an_api_token(
    app_client: TestClient, signed_in: Any, enroll_device: Any
) -> None:
    code = _issue(app_client)
    device = enroll_device("lab-1")
    response = _trade(app_client, device, code)
    assert response.status_code == 200, response.text
    token = response.json()["access_token"]
    assert app_client.get("/api/v1/assets", headers={**device.headers,
                          "Authorization": f"Bearer {token}"}).status_code == 200  # fmt: skip
    assert _trade(app_client, device, code).status_code == 401  # used once
    with app_client.app.state.sessionmaker() as db:  # type: ignore[attr-defined]
        assert db.scalars(select(AuditEntry).where(AuditEntry.action == "login.code.success")).all()
        assert code not in str([e.details for e in db.scalars(select(AuditEntry))])


def test_a_code_expires_after_five_minutes(
    app_client: TestClient, signed_in: Any, enroll_device: Any, frozen_clock: Any
) -> None:
    code = _issue(app_client)
    device = enroll_device("lab-1")
    frozen_clock.advance(minutes=5, seconds=1)
    assert _trade(app_client, device, code).status_code == 401


def test_a_new_code_replaces_the_previous_one(
    app_client: TestClient, signed_in: Any, enroll_device: Any
) -> None:
    first = _issue(app_client)
    second = _issue(app_client)
    device = enroll_device("lab-1")
    assert _trade(app_client, device, first).status_code == 401
    assert _trade(app_client, device, second).status_code == 200
    with app_client.app.state.sessionmaker() as db:  # type: ignore[attr-defined]
        rows = db.scalars(select(LoginCode)).all()
        assert all(first.replace("-", "") not in r.code_sha256 for r in rows)  # stored hashed


def test_a_disabled_user_cannot_trade_a_code(
    app_client: TestClient, signed_in: Any, enroll_device: Any
) -> None:
    code = _issue(app_client)
    with app_client.app.state.sessionmaker() as db:  # type: ignore[attr-defined]
        db.scalars(select(User).where(User.username == "bia")).one().disabled = True
        db.commit()
    assert _trade(app_client, enroll_device("lab-1"), code).status_code == 401


def test_the_token_endpoint_needs_device_mtls(app_client: TestClient, signed_in: Any) -> None:
    code = _issue(app_client)
    assert app_client.post("/api/v1/auth/token", json={"login_code": code}).status_code in (
        401,
        403,
    )


@pytest.mark.parametrize(
    "body",
    [
        {"login_code": "ABCD-EFGH", "username": "bia", "password": "x", "totp": "123456"},
        {},
        {"login_code": "x" * 200},
    ],
)
def test_a_body_must_be_one_kind_of_credential(
    app_client: TestClient, enroll_device: Any, body: dict[str, str]
) -> None:
    device = enroll_device("lab-1")
    response = app_client.post("/api/v1/auth/token", json=body, headers=device.headers)
    assert response.status_code == 422


def test_codes_are_case_and_dash_insensitive(
    app_client: TestClient, signed_in: Any, enroll_device: Any
) -> None:
    code = _issue(app_client)
    assert (
        _trade(app_client, enroll_device("lab-1"), code.lower().replace("-", "")).status_code == 200
    )


def test_issuing_records_the_ip_and_drops_expired_codes(
    app_client: TestClient, signed_in: Any, frozen_clock: Any, make_user: Any
) -> None:
    from audidash_server.auth import login_codes

    other = make_user("cid", Role.viewer)
    with app_client.app.state.sessionmaker() as db:  # type: ignore[attr-defined]
        login_codes.issue(db, other.id)
        db.commit()
    frozen_clock.advance(minutes=6)
    with app_client.app.state.sessionmaker() as db:  # type: ignore[attr-defined]
        db.execute(update(Session).values(confirmed_at=frozen_clock.current))
        db.commit()
    _issue(app_client)
    with app_client.app.state.sessionmaker() as db:  # type: ignore[attr-defined]
        assert len(db.scalars(select(LoginCode)).all()) == 1  # cid's expired code is gone
        entry = db.scalars(
            select(AuditEntry).where(AuditEntry.action == "login.code.issue")
        ).first()
        assert entry is not None and "ip" in entry.details
