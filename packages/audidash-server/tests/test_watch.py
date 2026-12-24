"""Attacks on the dashboard itself reach the alert channels, and reading a finding is on record."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
from audidash_server import audit, audit_guard, clock
from audidash_server.alerts import compose
from audidash_server.models import (
    AlertChannel,
    AlertChannelKind,
    AlertDelivery,
    AuditEntry,
    FindingRecord,
    Role,
    User,
)
from audidash_server.services import maintenance, watch
from conftest import csrf_from
from fastapi.testclient import TestClient
from sqlalchemy import select
from test_alerts_outbox import _finding, _result, _upload, api  # noqa: F401 - a fixture

HTML = {"Accept": "text/html"}


def _db(client: TestClient) -> Any:
    return client.app.state.sessionmaker()  # type: ignore[attr-defined]


@pytest.fixture
def watched(app_client: TestClient, frozen_clock: Any) -> TestClient:
    with _db(app_client) as db:
        db.add(AlertChannel(name="on", kind=AlertChannelKind.slack, target_enc="x"))
        db.add(AlertChannel(name="off", kind=AlertChannelKind.slack, target_enc="x", enabled=False))
        db.commit()
    return app_client


def _entries(client: TestClient, action: str, count: int, **details: str) -> None:
    with _db(client) as db:
        for number in range(count):
            audit.record(db, action=action, actor_user_id=None, actor_device_id=None,
                         target=f"GET /r{number}", details=details)  # fmt: skip
        db.commit()


def _look(client: TestClient) -> int:
    app = client.app
    return watch.run_once(app.state.sessionmaker, app.state.settings)  # type: ignore[attr-defined]


def _titles(client: TestClient) -> list[str]:
    with _db(client) as db:
        rows = db.scalars(select(AlertDelivery).order_by(AlertDelivery.created_at)).all()
        return [f["title"] for row in rows for f in row.payload["findings"]]


def test_a_quiet_dashboard_alerts_nobody(watched: TestClient, make_user: Any) -> None:
    make_user("carlos", Role.viewer)
    _entries(watched, "login.failure", 3)
    _entries(watched, "access.denied", 2)
    assert _look(watched) == 0
    assert _titles(watched) == []


@pytest.mark.parametrize(
    ("action", "count", "said"),
    [
        ("login.failure", watch.FAILED_CHECKS, "tentativas de entrada"),
        ("login.code.failure", watch.FAILED_CHECKS, "tentativas de entrada"),
        ("login.sso.failure", watch.FAILED_CHECKS, "tentativas de entrada"),
        ("identity.confirm_failure", watch.FAILED_CHECKS, "tentativas de entrada"),
        ("access.denied", watch.REFUSALS, "acessos negados"),
    ],
)
def test_an_attack_is_told_once_without_names_or_addresses(
    watched: TestClient, action: str, count: int, said: str
) -> None:
    _entries(watched, action, count, username="maria.silva", ip="203.0.113.9")
    assert _look(watched) == 1
    assert _look(watched) == 0  # already told
    (title,) = _titles(watched)  # one message, only to the channel that is on
    assert said in title
    with _db(watched) as db:
        sent = str(db.scalars(select(AlertDelivery)).one().payload)
        entry = db.scalars(select(AuditEntry).where(AuditEntry.action == watch.ACTION)).one()
    assert "maria" not in sent and "203.0.113.9" not in sent
    assert entry.details["count"] == count and entry.details["channels"] == 1


def test_an_attack_that_goes_on_is_told_again_later(watched: TestClient, frozen_clock: Any) -> None:
    _entries(watched, "login.failure", watch.FAILED_CHECKS)
    assert _look(watched) == 1
    frozen_clock.advance(minutes=61)
    assert _look(watched) == 0  # the old attempts no longer count
    _entries(watched, "login.failure", watch.FAILED_CHECKS)
    assert _look(watched) == 1


def test_an_attack_during_the_quiet_hour_is_told_at_the_end_of_it(
    watched: TestClient, frozen_clock: Any
) -> None:
    _entries(watched, "login.failure", watch.FAILED_CHECKS)
    assert _look(watched) == 1
    frozen_clock.advance(minutes=20)
    _entries(watched, "login.failure", 40)
    assert _look(watched) == 0
    frozen_clock.advance(minutes=41)  # more than 15 minutes after the attempts
    assert _look(watched) == 1
    assert _titles(watched)[-1].startswith("40 tentativas")


def test_an_entry_from_the_future_does_not_silence_the_alerts(
    watched: TestClient, frozen_clock: Any
) -> None:
    now = frozen_clock.current
    frozen_clock.advance(days=3650)
    with _db(watched) as db:
        watch.report(db, "sign-in", "forged", 1)
        db.commit()
    frozen_clock.current = now
    _entries(watched, "login.failure", watch.FAILED_CHECKS)
    assert _look(watched) == 1


def test_every_failure_the_server_records_is_counted() -> None:
    source = Path(watch.__file__).parents[1]
    code = "\n".join(p.read_text(encoding="utf-8") for p in source.rglob("*.py"))
    written = set(re.findall(r'"([a-z.]+(?:\.failure|_failure))"', code))
    written |= {f"{action}_failure" for action in ("user.password_change", "session.end")}
    assert written == set(watch.FAILURE_ACTIONS)


def test_a_locked_account_is_told_without_saying_which(
    watched: TestClient, make_user: Any, login: Any
) -> None:
    carlos = make_user("carlos", Role.viewer)
    for _ in range(5):
        login("carlos", "wrong-password-here", "000000")
    with _db(watched) as db:
        assert db.get(User, carlos.id).locked_until is not None
    assert _look(watched) == 1
    (title,) = _titles(watched)
    assert "bloqueada" in title and "carlos" not in title


def test_a_broken_audit_log_is_told_once_a_day(
    watched: TestClient, settings: Any, monkeypatch: pytest.MonkeyPatch, frozen_clock: Any
) -> None:
    monkeypatch.setattr(audit_guard, "anchor_age", lambda _dir: None)
    monkeypatch.setattr(audit_guard, "advance", lambda _db, _settings: False)
    for hours, told in ((0, 1), (2, 1), (23, 2)):
        frozen_clock.advance(hours=hours)
        maintenance.run_once(watched.app.state.sessionmaker, settings)  # type: ignore[attr-defined]
        assert len([t for t in _titles(watched) if "auditoria" in t]) == told


def test_without_channels_the_audit_log_still_says_it(
    app_client: TestClient, frozen_clock: Any
) -> None:
    _entries(app_client, "login.failure", watch.FAILED_CHECKS)
    assert _look(app_client) == 1
    with _db(app_client) as db:
        entry = db.scalars(select(AuditEntry).where(AuditEntry.action == watch.ACTION)).one()
        assert entry.details["channels"] == 0


def test_the_message_points_to_the_audit_page() -> None:
    message = watch.build_payload("Muitas tentativas")
    for kind in (AlertChannelKind.slack, AlertChannelKind.discord, AlertChannelKind.teams):
        text = str(compose.render_webhook(kind, message, "https://painel.example"))
        assert "painel pode estar sob ataque" in text and "/audit" in text
        assert "plugin" not in text.lower() and "achado" not in text
    generic = compose.render_webhook(AlertChannelKind.webhook, message, "https://painel.example")
    assert generic["event"] == "security.alert"
    subject, body = compose.render_email(message, "")
    assert "sob ataque" in subject and "Muitas tentativas" in body


# --- reading a finding


def test_opening_a_finding_is_on_record_once_in_a_while(
    api: Any,  # noqa: F811
    login: Any,
    frozen_clock: Any,
) -> None:
    _upload(api, _result([_finding("F-1")]))
    frozen_clock.advance(minutes=1)
    user = api.user
    assert login(user.username, user.password, user.code(clock.now())).status_code == 303
    with _db(api.client) as db:
        finding = db.scalars(select(FindingRecord.id)).one()

    def views() -> list[AuditEntry]:
        with _db(api.client) as db:
            query = select(AuditEntry).where(AuditEntry.action == "finding.view")
            return list(db.scalars(query))

    for _ in range(3):
        assert api.client.get(f"/findings/{finding}", headers=HTML).status_code == 200
    (entry,) = views()
    assert (entry.actor_user_id, entry.target) == (user.id, str(finding))
    assert "F-1" not in str(entry.details)


@pytest.fixture
def opened(api: Any, login: Any, frozen_clock: Any) -> Any:  # noqa: F811
    """Someone signed in to the dashboard, and the id of a finding nobody has opened."""
    _upload(api, _result([_finding("F-1")]))
    frozen_clock.advance(minutes=1)
    login(api.user.username, api.user.password, api.user.code(clock.now()))
    with _db(api.client) as db:
        return api.client, db.scalars(select(FindingRecord.id)).one()


def _views(client: TestClient) -> int:
    with _db(client) as db:
        query = select(AuditEntry.seq).where(AuditEntry.action == "finding.view")
        return len(db.scalars(query).all())


def test_a_refused_change_that_shows_the_evidence_is_on_record_too(opened: Any) -> None:
    client, finding = opened
    token = csrf_from(client.get("/account", headers=HTML).text)
    form = {"csrf_token": token, "to": "no-such-status"}
    answer = client.post(f"/findings/{finding}/status", data=form, headers=HTML)
    assert answer.status_code == 409 and "SECRET-EVIDENCE" in answer.text
    assert _views(client) == 1


def test_the_evidence_is_not_shown_when_it_cannot_be_recorded(
    opened: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, finding = opened
    with monkeypatch.context() as broken:
        broken.setattr(audit, "record", lambda *_a, **_k: 1 / 0)
        for _ in range(2):  # the second try must not find the way open
            with pytest.raises(ZeroDivisionError):
                client.get(f"/findings/{finding}", headers=HTML)
    assert client.get(f"/findings/{finding}", headers=HTML).status_code == 200
    assert _views(client) == 1


def test_api_answers_are_never_shown_as_a_page(make_api_user: Any) -> None:
    ana = make_api_user("ana", Role.admin)
    header = ana.get("/api/v1/assets").headers["content-disposition"]
    assert header == 'attachment; filename="api.json"'
    assert "content-disposition" not in ana.client.get("/login").headers
