"""Alertas page (admin only): limit, channels with masked encrypted targets, test, history."""

import re
import uuid
from typing import Any

import pytest
from audidash_core.findings import Severity
from audidash_server.alerts.secrets import decrypt_target, mask_target
from audidash_server.models import (
    AlertChannel,
    AlertChannelKind,
    AlertDelivery,
    AlertSettings,
    AuditEntry,
    Role,
)
from fastapi.testclient import TestClient
from sqlalchemy import select

HTML = {"Accept": "text/html"}
URL = "https://hooks.slack.com/services/T000/B000/SECRET-TOKEN"


def _login(client: TestClient, make_user: Any, login: Any, clock: Any, role: Role) -> str:
    user = make_user(f"u-{role.value}", role)
    assert login(user.username, user.password, user.code(clock.current)).status_code == 303
    match = re.search(r'name="csrf_token" value="([^"]+)"', client.get("/", headers=HTML).text)
    assert match
    return match.group(1)


@pytest.fixture
def admin(app_client: TestClient, make_user: Any, login: Any, frozen_clock: Any) -> str:
    return _login(app_client, make_user, login, frozen_clock, Role.admin)


def _db(client: TestClient) -> Any:
    return client.app.state.sessionmaker()  # type: ignore[attr-defined]


def _all(client: TestClient, model: Any) -> list[Any]:
    with _db(client) as s:
        return list(s.scalars(select(model)))


def _post(client: TestClient, path: str, token: str | None, **data: str) -> Any:
    if token is not None:
        data["csrf_token"] = token
    return client.post(path, data=data, follow_redirects=False)


def _add(client: TestClient, token: str, name: str = "ops", kind: str = "slack",
         target: str = URL) -> Any:  # fmt: skip
    return _post(client, "/alerts/channels", token, name=name, kind=kind, target=target)


def _key(client: TestClient) -> str:
    return client.app.state.settings.secret_key.get_secret_value()  # type: ignore[attr-defined,no-any-return]


def test_only_admins_see_and_open_the_page(
    app_client: TestClient, make_user: Any, login: Any, frozen_clock: Any
) -> None:
    _login(app_client, make_user, login, frozen_clock, Role.analyst)
    assert app_client.get("/alerts", headers=HTML).status_code == 403
    assert 'href="/alerts"' not in app_client.get("/", headers=HTML).text


def test_admins_get_the_page_and_the_menu_entry(app_client: TestClient, admin: str) -> None:
    page = app_client.get("/alerts", headers=HTML)
    assert page.status_code == 200
    assert "Alertas" in page.text
    assert "Somente crítico" in page.text or "critical" in page.text
    assert 'href="/alerts"' in app_client.get("/", headers=HTML).text


def test_a_channel_is_stored_encrypted_and_shown_masked(app_client: TestClient, admin: str) -> None:
    assert _add(app_client, admin).status_code == 303
    (channel,) = _all(app_client, AlertChannel)
    assert channel.kind is AlertChannelKind.slack and channel.enabled
    assert URL not in channel.target_enc
    assert decrypt_target(channel.target_enc, _key(app_client)) == URL
    page = app_client.get("/alerts", headers=HTML).text
    assert mask_target(URL) in page
    assert "SECRET-TOKEN" not in page
    (entry,) = [e for e in _all(app_client, AuditEntry) if e.action == "alert.channel.create"]
    assert "SECRET-TOKEN" not in str(entry.details) and entry.target == "ops"


@pytest.mark.parametrize(
    ("kind", "target"),
    [
        ("slack", "http://hooks.slack.com/x"),
        ("webhook", "https://user:pw@example.com/x"),
        ("teams", "not a url"),
        ("email", "not-an-address"),
        ("email", "a@example.com\r\nBcc: x@example.com"),
        ("sms", "https://example.com/x"),
    ],
)
def test_invalid_channels_are_refused(
    app_client: TestClient, admin: str, kind: str, target: str
) -> None:
    response = _add(app_client, admin, kind=kind, target=target)
    assert response.status_code == 422
    assert _all(app_client, AlertChannel) == []


def test_an_email_channel_keeps_its_recipients(app_client: TestClient, admin: str) -> None:
    assert (
        _add(app_client, admin, kind="email", target="ana@example.com, bia@example.com").status_code
        == 303
    )
    (channel,) = _all(app_client, AlertChannel)
    assert decrypt_target(channel.target_enc, _key(app_client)) == "ana@example.com,bia@example.com"
    assert "a***@example.com" in app_client.get("/alerts", headers=HTML).text


def test_duplicate_names_are_refused(app_client: TestClient, admin: str) -> None:
    _add(app_client, admin)
    assert _add(app_client, admin).status_code == 409


def test_forms_need_the_csrf_token(app_client: TestClient, admin: str) -> None:
    assert _add(app_client, None).status_code == 403  # type: ignore[arg-type]
    assert _post(app_client, "/alerts/settings", None, min_severity="high").status_code == 403


def test_the_limit_can_be_changed(app_client: TestClient, admin: str) -> None:
    assert _post(app_client, "/alerts/settings", admin, min_severity="high").status_code == 303
    (settings,) = _all(app_client, AlertSettings)
    assert settings.min_severity is Severity.high
    assert _post(app_client, "/alerts/settings", admin, min_severity="info").status_code == 422
    assert any(e.action == "alert.settings" for e in _all(app_client, AuditEntry))


def test_a_channel_can_be_disabled_enabled_and_removed(app_client: TestClient, admin: str) -> None:
    _add(app_client, admin)
    (channel,) = _all(app_client, AlertChannel)
    assert _post(app_client, f"/alerts/channels/{channel.id}/toggle", admin).status_code == 303
    assert _all(app_client, AlertChannel)[0].enabled is False
    _post(app_client, f"/alerts/channels/{channel.id}/toggle", admin)
    assert _all(app_client, AlertChannel)[0].enabled is True
    assert _post(app_client, f"/alerts/channels/{channel.id}/delete", admin).status_code == 303
    assert _all(app_client, AlertChannel) == []
    assert _post(app_client, f"/alerts/channels/{uuid.uuid4()}/delete", admin).status_code == 404


def test_a_test_alert_is_queued_for_the_channel(app_client: TestClient, admin: str) -> None:
    _add(app_client, admin)
    (channel,) = _all(app_client, AlertChannel)
    assert _post(app_client, f"/alerts/channels/{channel.id}/test", admin).status_code == 303
    (delivery,) = _all(app_client, AlertDelivery)
    assert delivery.channel_id == channel.id and delivery.status == "pending"
    assert "teste" in delivery.payload["findings"][0]["title"].lower()
    assert any(e.action == "alert.channel.test" for e in _all(app_client, AuditEntry))


def test_the_history_shows_deliveries_escaped(app_client: TestClient, admin: str) -> None:
    _add(app_client, admin)
    (channel,) = _all(app_client, AlertChannel)
    _post(app_client, f"/alerts/channels/{channel.id}/test", admin)
    with _db(app_client) as db:
        row = db.scalars(select(AlertDelivery)).one()
        row.status, row.last_error = "failed", "<b>hooks.slack.com answered 500</b>"
        db.commit()
    page = app_client.get("/alerts", headers=HTML).text
    assert "&lt;b&gt;hooks.slack.com answered 500" in page
    assert "Falhou" in page


def test_a_disabled_channel_cannot_be_tested(app_client: TestClient, admin: str) -> None:
    _add(app_client, admin)
    (channel,) = _all(app_client, AlertChannel)
    _post(app_client, f"/alerts/channels/{channel.id}/toggle", admin)
    assert _post(app_client, f"/alerts/channels/{channel.id}/test", admin).status_code == 409
    assert _all(app_client, AlertDelivery) == []


def test_the_app_lifespan_starts_and_stops_the_worker(settings: Any) -> None:
    from audidash_server.app import create_app

    app = create_app(settings.model_copy(update={"alerts_poll_seconds": 0.05}))
    with TestClient(app):
        worker = app.state.alert_worker
        assert worker is not None and worker.alive
    assert not worker.alive
    idle = create_app(settings.model_copy(update={"alerts_poll_seconds": 0}))
    with TestClient(idle):
        assert idle.state.alert_worker is None
