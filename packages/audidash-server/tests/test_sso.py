"""Dashboard sign-in with OpenID Connect: state, provisioning by sub, roles from groups."""

import re
import time
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from audidash_server.app import create_app
from audidash_server.models import AuditEntry, Role, Session, User
from audidash_server.settings import Settings
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import delete, select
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
        "amr": ["pwd", "mfa"],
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


# --- second factor at the provider and confirmation of critical actions ------------------


@pytest.mark.parametrize("amr", [["mfa"], ["pwd", "otp"], ["pin", "hwk"], ["fpt", "swk"]])
def test_two_factors_at_the_provider_are_accepted(
    sso_client: TestClient, provider: FakeProvider, amr: list[str]
) -> None:
    assert _sign_in(sso_client, provider, amr=amr).status_code == 303
    assert _audit(sso_client, "login.sso.success")[0].details["second_factor"] == "confirmed"


@pytest.mark.parametrize("amr", [None, [], ["pwd"], ["otp", "sms"], ["pwd", "pin"], "mfa", [1]])
def test_one_factor_at_the_provider_is_refused(
    sso_client: TestClient, provider: FakeProvider, amr: Any
) -> None:
    response = _sign_in(sso_client, provider, amr=amr)
    assert response.status_code == 403
    assert "segundo fator" in response.text
    assert _users(sso_client) == []
    assert _audit(sso_client, "login.sso.failure")[0].details["reason"] == "no_second_factor"


def test_a_configured_acr_proves_the_second_factor(
    sso_client: TestClient, provider: FakeProvider
) -> None:
    sso_client.app.state.settings.oidc_mfa_acr_values = "gold, urn:mfa"  # type: ignore[attr-defined]
    assert _sign_in(sso_client, provider, amr=None, acr="silver").status_code == 403
    assert _sign_in(sso_client, provider, amr=None, acr="urn:mfa").status_code == 303


def test_the_second_factor_can_be_left_to_the_provider_on_the_record(
    sso_client: TestClient, provider: FakeProvider
) -> None:
    sso_client.app.state.settings.oidc_require_mfa = False  # type: ignore[attr-defined]
    assert _sign_in(sso_client, provider, amr=None).status_code == 303
    assert _audit(sso_client, "login.sso.success")[0].details["second_factor"] == "not_confirmed"


def _cli_code(client: TestClient) -> Any:
    page = client.get("/cli-access", headers=HTML)
    match = re.search(r'name="csrf_token" value="([^"]+)"', page.text)
    assert match
    data = {"csrf_token": match.group(1)}
    return client.post("/cli-access/code", data=data, headers=HTML, follow_redirects=False)


def _confirm(client: TestClient, provider: FakeProvider, **claims: Any) -> Any:
    start = client.get("/confirm/sso?next=/cli-access", follow_redirects=False)
    query = parse_qs(urlsplit(start.headers["location"]).query)
    assert query["prompt"] == ["login"]
    assert query["max_age"] == ["0"]
    provider.id_token = provider.sign(_claims(query["nonce"][0], **claims))
    url = f"/login/sso/callback?code=c-2&state={query['state'][0]}"
    # The provider's redirect is cross-site: a browser holds the strict session cookie back.
    client.cookies.delete("__Host-audidash_session")
    return client.get(url, follow_redirects=False)


def test_an_sso_user_confirms_by_signing_in_again_at_the_provider(
    sso_client: TestClient, provider: FakeProvider
) -> None:
    _sign_in(sso_client, provider)  # no auth_time: nothing proves the sign-in is recent
    assert _cli_code(sso_client).headers["location"] == "/confirm?next=/cli-access"
    assert (
        "/confirm/sso?next=/cli-access"
        in sso_client.get("/confirm?next=/cli-access", headers=HTML).text
    )
    done = _confirm(sso_client, provider, auth_time=int(time.time()))
    assert (done.status_code, done.headers["location"]) == (303, "/cli-access")
    assert _cli_code(sso_client).status_code == 200
    with sso_client.app.state.sessionmaker() as db:  # type: ignore[attr-defined]
        assert len(list(db.scalars(select(Session)))) == 1  # the old session was replaced
    assert [a.target for a in _audit(sso_client, "identity.confirm")] == ["ana@example.com"]


@pytest.mark.parametrize("auth_time", [None, "now", True, -3600, 3600])
def test_an_old_or_missing_auth_time_does_not_confirm(
    sso_client: TestClient, provider: FakeProvider, auth_time: Any
) -> None:
    _sign_in(sso_client, provider)
    if type(auth_time) is int:
        auth_time += int(time.time())
    done = _confirm(sso_client, provider, auth_time=auth_time)
    assert done.status_code == 403
    assert _audit(sso_client, "login.sso.failure")[-1].details["reason"] == "not_recent"
    assert _audit(sso_client, "identity.confirm") == []


def test_a_first_sign_in_with_a_fresh_auth_time_needs_no_confirmation(
    sso_client: TestClient, provider: FakeProvider
) -> None:
    _sign_in(sso_client, provider, auth_time=int(time.time()))
    assert _cli_code(sso_client).status_code == 200


def test_a_session_ended_meanwhile_is_not_confirmed(
    sso_client: TestClient, provider: FakeProvider, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sign_in(sso_client, provider)
    real = provider.sign

    def ended(claims: dict[str, Any], **kwargs: Any) -> str:
        with sso_client.app.state.sessionmaker() as db:  # type: ignore[attr-defined]
            db.execute(delete(Session))
            db.commit()
        return real(claims, **kwargs)

    monkeypatch.setattr(provider, "sign", ended)
    assert _confirm(sso_client, provider, auth_time=int(time.time())).status_code == 403


def test_another_corporate_account_cannot_confirm(
    sso_client: TestClient, provider: FakeProvider
) -> None:
    _sign_in(sso_client, provider)
    done = _confirm(sso_client, provider, sub="sub-bob", auth_time=int(time.time()))
    assert done.status_code == 403
    assert _audit(sso_client, "login.sso.failure")[-1].details["reason"] == "another_account"
    assert len(_users(sso_client)) == 1


def test_a_code_does_not_confirm_an_sso_session(
    sso_client: TestClient, provider: FakeProvider
) -> None:
    _sign_in(sso_client, provider)
    page = sso_client.get("/cli-access", headers=HTML).text
    match = re.search(r'name="csrf_token" value="([^"]+)"', page)
    assert match
    data = {"csrf_token": match.group(1), "totp": "123456"}
    assert sso_client.post("/confirm", data=data).status_code == 409
