"""Dashboard sign-in with OpenID Connect: state, provisioning by sub, roles from groups."""

import time
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from audidash_server.app import create_app
from audidash_server.models import AuditEntry, Role, User
from audidash_server.settings import Settings
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import select
from test_oidc import CLIENT, ISSUER, FakeProvider

HTML = {"Accept": "text/html"}


@pytest.fixture
def provider() -> FakeProvider:
    return FakeProvider()


@pytest.fixture
def sso_client(settings: Settings, provider: FakeProvider) -> Any:
    configured = settings.model_copy(
        update={
            "public_dashboard_url": "https://testserver",
            "oidc_issuer": ISSUER,
            "oidc_client_id": CLIENT,
            "oidc_client_secret": SecretStr("s3cret"),
            "oidc_admin_groups": "audidash-admins",
            "oidc_analyst_groups": "audidash-analysts, soc",
            "oidc_viewer_groups": "audidash-viewers",
        }
    )
    app = create_app(configured)
    app.state.oidc._http = httpx.Client(transport=httpx.MockTransport(provider.handler))
    client = TestClient(app, base_url="https://testserver")
    yield client
    app.state.engine.dispose()


def _claims(nonce: str, **over: Any) -> dict[str, Any]:
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": CLIENT,
        "sub": "sub-ana",
        "iat": now,
        "exp": now + 300,
        "nonce": nonce,
        "email": "ana@example.com",
        "name": "Ana",
        "groups": ["audidash-admins"],
    }
    claims.update(over)
    return claims


def _start(client: TestClient) -> tuple[str, str]:
    response = client.get("/login/sso", follow_redirects=False)
    assert response.status_code == 303, response.text
    query = parse_qs(urlsplit(response.headers["location"]).query)
    return query["state"][0], query["nonce"][0]


def _sign_in(client: TestClient, provider: FakeProvider, **claims: Any) -> Any:
    state, nonce = _start(client)
    provider.id_token = provider.sign(_claims(nonce, **claims))
    return client.get(f"/login/sso/callback?code=c-1&state={state}", follow_redirects=False)


def _users(client: TestClient) -> list[User]:
    with client.app.state.sessionmaker() as db:  # type: ignore[attr-defined]
        return list(db.scalars(select(User)))


def _audit(client: TestClient, action: str) -> list[AuditEntry]:
    with client.app.state.sessionmaker() as db:  # type: ignore[attr-defined]
        return list(db.scalars(select(AuditEntry).where(AuditEntry.action == action)))


def test_the_login_page_offers_sso_only_when_configured(
    sso_client: TestClient, app_client: TestClient
) -> None:
    assert 'href="/login/sso"' in sso_client.get("/login", headers=HTML).text
    assert 'href="/login/sso"' not in app_client.get("/login", headers=HTML).text
    assert app_client.get("/login/sso", follow_redirects=False).status_code == 404


def test_a_first_sign_in_creates_the_user_with_the_role_of_its_groups(
    sso_client: TestClient, provider: FakeProvider
) -> None:
    response = _sign_in(sso_client, provider)
    assert response.status_code == 303 and response.headers["location"] == "/"
    (user,) = _users(sso_client)
    assert (user.auth_source, user.sso_issuer, user.sso_subject) == ("sso", ISSUER, "sub-ana")
    assert user.role is Role.admin
    assert user.username == "ana@example.com"
    assert sso_client.get("/", headers=HTML).status_code == 200
    (entry,) = _audit(sso_client, "login.sso.success")
    assert "eyJ" not in str(entry.details)  # no token in the audit log


@pytest.mark.parametrize(
    ("groups", "role"),
    [
        (["soc"], Role.analyst),
        (["audidash-viewers"], Role.viewer),
        (["audidash-viewers", "audidash-admins"], Role.admin),  # the highest wins
        ("audidash-analysts", Role.analyst),  # a single string claim
    ],
)
def test_roles_follow_the_groups(
    sso_client: TestClient, provider: FakeProvider, groups: Any, role: Role
) -> None:
    _sign_in(sso_client, provider, groups=groups)
    assert _users(sso_client)[0].role is role


def test_without_a_mapped_group_access_is_denied(
    sso_client: TestClient, provider: FakeProvider
) -> None:
    response = _sign_in(sso_client, provider, groups=["marketing"])
    assert response.status_code == 403
    assert _users(sso_client) == []
    assert _audit(sso_client, "login.sso.failure")


def test_the_role_is_updated_at_each_sign_in(
    sso_client: TestClient, provider: FakeProvider
) -> None:
    _sign_in(sso_client, provider, groups=["soc"])  # analyst (the last-admin rule aside)
    _sign_in(sso_client, provider, groups=["audidash-viewers"])
    (user,) = _users(sso_client)
    assert user.role is Role.viewer
    assert _sign_in(sso_client, provider, groups=[]).status_code == 403


def test_accounts_are_linked_by_subject_not_email(
    sso_client: TestClient, provider: FakeProvider, make_user: Any
) -> None:
    make_user("ana@example.com", Role.viewer)  # a local account with the same name
    _sign_in(sso_client, provider, sub="sub-ana")
    _sign_in(sso_client, provider, sub="sub-other", email="ana@example.com")
    sso = [u for u in _users(sso_client) if u.auth_source == "sso"]
    assert sorted(u.sso_subject or "" for u in sso) == ["sub-ana", "sub-other"]
    assert len({u.username for u in _users(sso_client)}) == 3


def test_a_disabled_sso_user_stays_out(sso_client: TestClient, provider: FakeProvider) -> None:
    _sign_in(sso_client, provider)
    with sso_client.app.state.sessionmaker() as db:  # type: ignore[attr-defined]
        db.scalars(select(User)).one().disabled = True
        db.commit()
    assert _sign_in(sso_client, provider).status_code == 403


@pytest.mark.parametrize("problem", ["wrong-state", "no-cookie", "replay", "idp-error"])
def test_the_callback_refuses_forged_or_replayed_requests(
    sso_client: TestClient, provider: FakeProvider, problem: str
) -> None:
    state, nonce = _start(sso_client)
    provider.id_token = provider.sign(_claims(nonce))
    url = f"/login/sso/callback?code=c-1&state={state}"
    if problem == "wrong-state":
        url = "/login/sso/callback?code=c-1&state=forged"
    elif problem == "no-cookie":
        sso_client.cookies.clear()
    elif problem == "replay":
        assert sso_client.get(url, follow_redirects=False).status_code == 303
        sso_client.cookies.pop("__Host-audidash_session", None)
    elif problem == "idp-error":
        url = f"/login/sso/callback?error=access_denied&state={state}"
    response = sso_client.get(url, follow_redirects=False)
    assert response.status_code == 400
    assert "__Host-audidash_session" not in response.cookies


def test_an_invalid_id_token_signs_nobody_in(
    sso_client: TestClient, provider: FakeProvider
) -> None:
    state, _nonce = _start(sso_client)
    provider.id_token = provider.sign(_claims("not-the-nonce"))
    response = sso_client.get(f"/login/sso/callback?code=c-1&state={state}", follow_redirects=False)
    assert response.status_code == 400
    assert _users(sso_client) == []


def test_an_sso_user_cannot_sign_in_with_a_password(
    sso_client: TestClient, provider: FakeProvider
) -> None:
    _sign_in(sso_client, provider)
    sso_client.cookies.clear()
    page = sso_client.get("/login", headers=HTML).text
    token = page.split('name="csrf_token" value="', 1)[1].split('"', 1)[0]
    response = sso_client.post(
        "/login",
        data={
            "username": "ana@example.com",
            "password": "anything",
            "totp": "",
            "csrf_token": token,
        },
        follow_redirects=False,
    )
    assert response.status_code == 401


def test_sso_settings_keep_the_secret_and_require_https() -> None:
    settings = Settings(dev_mode=True, oidc_client_secret=SecretStr("top-secret"))
    assert "top-secret" not in repr(settings)
    with pytest.raises(ValueError):
        Settings(dev_mode=True, oidc_issuer="http://idp.example.com")


def test_a_non_ascii_state_is_refused_cleanly(sso_client: TestClient) -> None:
    _start(sso_client)
    response = sso_client.get("/login/sso/callback?code=c&state=%C3%A7", follow_redirects=False)
    assert response.status_code == 400


def test_the_last_admin_is_never_demoted_by_the_provider(
    sso_client: TestClient, provider: FakeProvider
) -> None:
    _sign_in(sso_client, provider)
    _sign_in(sso_client, provider, groups=["audidash-viewers"])
    (user,) = _users(sso_client)
    assert user.role is Role.admin
    entries = _audit(sso_client, "login.sso.success")
    assert entries[-1].details.get("last_admin_kept") is True


def test_losing_every_group_ends_existing_sessions(
    sso_client: TestClient, provider: FakeProvider
) -> None:
    from audidash_server.models import Session

    _sign_in(sso_client, provider, groups=["soc"])
    _sign_in(sso_client, provider, groups=[])
    with sso_client.app.state.sessionmaker() as db:  # type: ignore[attr-defined]
        assert db.scalars(select(Session)).all() == []


def test_a_username_taken_meanwhile_does_not_crash(
    sso_client: TestClient, provider: FakeProvider, monkeypatch: pytest.MonkeyPatch
) -> None:
    from audidash_server.auth import sso

    monkeypatch.setattr(sso, "_free", lambda db, name: True)  # pretend every name is free
    _sign_in(sso_client, provider, sub="one", email="same@example.com")
    response = _sign_in(sso_client, provider, sub="two", email="same@example.com")
    assert response.status_code == 303
    assert len(_users(sso_client)) == 2


def test_sso_sessions_have_a_shorter_absolute_lifetime(
    sso_client: TestClient, provider: FakeProvider, frozen_clock: Any
) -> None:
    _sign_in(sso_client, provider)
    frozen_clock.advance(hours=8, minutes=1)
    response = sso_client.get("/", headers=HTML, follow_redirects=False)
    assert response.status_code in (303, 401)


def test_sso_without_any_group_mapping_does_not_start(settings: Settings) -> None:
    bad = settings.model_copy(update={"public_dashboard_url": "https://testserver",
        "oidc_issuer": ISSUER, "oidc_client_id": CLIENT,
        "oidc_client_secret": SecretStr("s")})  # fmt: skip
    with pytest.raises(ValueError, match="group"):
        create_app(bad)
