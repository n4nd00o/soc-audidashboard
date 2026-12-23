"""Weaknesses found by the final audit (milestone 11): each test failed before its fix."""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from audidash_core.findings import FindingStatus
from audidash_server import clock
from audidash_server.models import (
    AlertChannel,
    AlertChannelKind,
    AlertDelivery,
    AuditEntry,
    FindingRecord,
    Role,
    Session,
    User,
)
from audidash_server.services import maintenance, retention
from audidash_server.services.ingest import COMPLETE_RUN_NOTES
from conftest import make_csr
from fastapi.testclient import TestClient
from sqlalchemy import func, select

ASSET = {"name": "srv1", "address": "srv1.local", "asset_type": "linux", "criticality": "high"}
HTML = {"Accept": "text/html"}


def _finding(fid: str, severity: str = "high") -> dict[str, Any]:
    return {"id": fid, "title": f"{severity} {fid}", "severity": severity,
            "category": "misconfiguration", "target": "srv1.local"}  # fmt: skip


def _upload(
    api: Any,
    ids: list[Any],
    *,
    warnings: list[str] | None = None,
    hour: int = 12,
    at: datetime | None = None,
) -> dict[str, Any]:
    end = at or datetime(2026, 11, 25, hour, 0, tzinfo=UTC)
    result = {
        "plugin_id": "linux-baseline",
        "plugin_version": "1.2.0",
        "target": "srv1.local",
        "status": "ok",
        "reason": None,
        "findings": [f if isinstance(f, dict) else _finding(f) for f in ids],
        "warnings": warnings or [],
        "started_at": (end - timedelta(minutes=1)).isoformat(),
        "finished_at": end.isoformat(),
        "stderr_tail": "",
        "manifest_sha256": "a" * 64,
        "trust": "official",
    }
    body = {"run_id": str(uuid.uuid4()), "asset": "srv1", "result": result}
    answer = api.post("/api/v1/runs", body)
    assert answer.status_code == 201, answer.text
    return dict(answer.json())


def _db(client: TestClient) -> Any:
    return client.app.state.sessionmaker()  # type: ignore[attr-defined]


def _record(client: TestClient, fid: str) -> FindingRecord:
    with _db(client) as db:
        query = select(FindingRecord).where(FindingRecord.finding_id == fid)
        rec: FindingRecord = db.scalars(query).one()
        return rec


@pytest.fixture
def api(make_api_user: Any) -> Any:
    user = make_api_user()
    assert user.post("/api/v1/assets", ASSET).status_code == 201
    return user


# --- a check that failed is not good news ---


def test_a_run_with_a_warning_closes_nothing(api: Any) -> None:
    _upload(api, ["A-1"])
    assert _upload(api, [], warnings=["Could not fetch https://x: refused"])["auto_resolved"] == 0
    assert _record(api.client, "A-1").status is FindingStatus.open


def test_the_older_partial_suffix_counts_as_partial(api: Any) -> None:
    _upload(api, ["A-1"])
    assert _upload(api, ["LNX-SSH-PARTIAL"])["auto_resolved"] == 0
    assert _record(api.client, "A-1").status is FindingStatus.open


NOTES = [
    "item_key redacted for A-1",
    "O bloqueio de acesso público no nível da conta (S3 Control) não foi verificado: x",
    "The certificate of a:443 was issued by a CA that is not trusted here; x",
    "timeout reduzido para 90 s: os tokens temporários expiram antes",
    "No OpenSSH server configuration was found on the target.",
]


@pytest.mark.parametrize("note", NOTES)
def test_a_note_about_a_complete_run_does_not_keep_findings_open(api: Any, note: str) -> None:
    _upload(api, ["A-1", "B-2"])
    assert _upload(api, ["A-1"], warnings=[note])["auto_resolved"] == 1


def test_every_known_note_is_still_written_somewhere() -> None:
    root = Path(__file__).parents[3]
    files = [*root.glob("plugins/*/run.*"), *root.glob("packages/audidash-core/src/**/*.py")]
    text = "".join(f.read_text(encoding="utf-8") for f in files)
    for note in COMPLETE_RUN_NOTES:
        assert note in text, note


def test_a_device_with_a_fast_clock_does_not_freeze_the_others(api: Any, frozen_clock: Any) -> None:
    _upload(api, ["A-1"], at=frozen_clock.current)
    frozen_clock.advance(minutes=1)
    _upload(api, ["B-2"], at=frozen_clock.current + timedelta(hours=8))  # closes A-1
    frozen_clock.advance(minutes=1)
    assert _upload(api, ["A-1"], at=frozen_clock.current)["auto_resolved"] == 1
    assert _record(api.client, "A-1").status is FindingStatus.open


def test_an_older_run_sent_later_neither_closes_nor_rewrites(api: Any) -> None:
    _upload(api, [_finding("A-1", "critical"), _finding("B-2", "critical")], hour=15)
    assert _upload(api, [_finding("B-2", "low")], hour=9)["auto_resolved"] == 0
    assert _record(api.client, "A-1").status is FindingStatus.open
    assert _record(api.client, "B-2").severity.value == "critical"


def test_an_older_run_still_opens_what_nobody_had_seen(api: Any) -> None:
    _upload(api, ["A-1"], hour=15)
    assert _upload(api, ["C-3"], hour=9)["new"] == 1


def test_a_finding_marked_resolved_opens_again_when_it_is_still_there(api: Any) -> None:
    _upload(api, ["A-1"])
    with _db(api.client) as db:
        db.scalars(select(FindingRecord)).one().status = FindingStatus.resolved
        db.commit()
    _upload(api, ["A-1"], hour=13)
    assert _record(api.client, "A-1").status is FindingStatus.open


# --- access ends when it should ---


def _csrf(client: TestClient) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', client.get("/users", headers=HTML).text)
    assert match
    return match.group(1)


@pytest.fixture
def root(app_client: TestClient, make_user: Any, login: Any, frozen_clock: Any) -> Any:
    user = make_user("root-admin", Role.admin)
    login(user.username, user.password, user.code(frozen_clock.current))
    return user


def test_disabling_someone_ends_their_sessions_and_tokens(
    app_client: TestClient, root: Any, make_api_user: Any
) -> None:
    bia = make_api_user("bia", Role.analyst)
    with _db(app_client) as db:
        now = clock.now()
        db.add(Session(user_id=bia.user.id, token_sha256="f" * 64, csrf_token="c" * 43,
                       created_at=now, last_seen_at=now, mfa_pending=False))  # fmt: skip
        db.commit()
    for action in ("disable", "enable"):
        form = {"csrf_token": _csrf(app_client)}
        done = app_client.post(f"/users/{bia.user.id}/{action}", data=form, follow_redirects=False)
        assert done.status_code == 303
    with _db(app_client) as db:
        assert db.scalars(select(Session).where(Session.user_id == bia.user.id)).all() == []
    assert bia.get("/api/v1/assets").status_code == 401


@pytest.mark.parametrize("change", ["disabled", "role"])
def test_an_invite_dies_with_the_rights_of_who_made_it(
    app_client: TestClient, issue_enrollment_token: Any, change: str
) -> None:
    token = issue_enrollment_token()
    with _db(app_client) as db:
        admin = db.scalars(select(User).where(User.username == "enroll-admin")).one()
        if change == "disabled":
            admin.disabled = True
        else:
            admin.role = Role.analyst
        db.commit()
    body = {"token": token, "device_name": "laptop", "csr_pem": make_csr().decode()}
    assert app_client.post("/enroll", json=body).status_code == 410


def test_a_demotion_cancels_the_invites_for_good(
    app_client: TestClient, root: Any, issue_enrollment_token: Any
) -> None:
    token = issue_enrollment_token()
    with _db(app_client) as db:
        admin_id = db.scalars(select(User.id).where(User.username == "enroll-admin")).one()
    for role in ("analyst", "admin"):
        form = {"csrf_token": _csrf(app_client), "role": role}
        done = app_client.post(f"/users/{admin_id}/role", data=form, follow_redirects=False)
        assert done.status_code == 303
    body = {"token": token, "device_name": "laptop", "csr_pem": make_csr().decode()}
    assert app_client.post("/enroll", json=body).status_code == 410


def test_a_reset_cancels_the_unused_invites(app_client: TestClient, root: Any, make_user: Any,
                                            issue_enrollment_token: Any) -> None:  # fmt: skip
    token = issue_enrollment_token()
    with _db(app_client) as db:
        admin_id = db.scalars(select(User.id).where(User.username == "enroll-admin")).one()
    form = {"csrf_token": _csrf(app_client)}
    assert app_client.post(f"/users/{admin_id}/reset", data=form).status_code == 200
    body = {"token": token, "device_name": "laptop", "csr_pem": make_csr().decode()}
    assert app_client.post("/enroll", json=body).status_code == 410


# --- limits ---


@pytest.mark.parametrize("path", ["/enroll", "/login", "/api/v1/auth/token", "/setup"])
@pytest.mark.parametrize("chunked", [False, True])
def test_nobody_can_send_a_huge_body_before_signing_in(
    app_client: TestClient, path: str, chunked: bool
) -> None:
    form = path in ("/login", "/setup")
    kind = "application/x-www-form-urlencoded" if form else "application/json"
    block = b"a" * 65536
    body: Any = (block for _ in range(40)) if chunked else block * 40
    answer = app_client.post(path, content=body, headers={"Content-Type": kind})
    assert answer.status_code == 413


# --- personal data ---


def test_what_was_typed_as_an_unknown_user_is_not_kept(app_client: TestClient, login: Any) -> None:
    login("minha-senha-secreta-1", "x")
    login("minha-senha-secreta-1", "x")
    with _db(app_client) as db:
        query = select(AuditEntry.details).where(AuditEntry.action == "login.failure")
        names = [d["username"] for d in db.scalars(query)]
    assert "minha-senha-secreta-1" not in str(names)
    assert len(names) == 2 and len(set(names)) == 1  # the same guess can still be recognised


def test_a_justification_is_redacted(api: Any, app_client: TestClient, login: Any, make_user: Any,
                                     frozen_clock: Any) -> None:  # fmt: skip
    _upload(api, ["A-1"])
    ana = make_user("ana", Role.analyst)
    login(ana.username, ana.password, ana.code(frozen_clock.current))
    rec = _record(app_client, "A-1")
    page = app_client.get(f"/findings/{rec.id}", headers=HTML).text
    match = re.search(r'name="csrf_token" value="([^"]+)"', page)
    assert match
    form = {"csrf_token": match.group(1), "to": "accepted_risk",
            "justification": "autorizado por joao.silva@empresa.com.br"}  # fmt: skip
    app_client.post(f"/findings/{rec.id}/status", data=form)
    kept = _record(app_client, "A-1").justification
    assert kept and kept.startswith("autorizado") and "joao.silva@" not in kept


def test_an_old_alert_that_never_left_is_deleted_too(db_session: Any) -> None:
    channel = AlertChannel(name="ops", kind=AlertChannelKind.slack, target_enc="x", enabled=False)
    db_session.add(channel)
    db_session.flush()
    old = clock.now() - timedelta(days=400)
    db_session.add(AlertDelivery(channel_id=channel.id, payload={}, status="pending", attempts=0,
                                 next_attempt_at=old, created_at=old))  # fmt: skip
    db_session.commit()
    assert retention.purge(db_session, 365).alert_deliveries == 1


def test_expired_sessions_go_even_with_the_automatic_cleaning_off(
    app_client: TestClient, settings: Any, make_user: Any
) -> None:
    user = make_user("ana", Role.viewer)
    with _db(app_client) as db:
        old = clock.now() - timedelta(days=800)
        db.add(Session(user_id=user.id, token_sha256="f" * 64, csrf_token="c" * 43,
                       created_at=old, last_seen_at=old, mfa_pending=False))  # fmt: skip
        db.commit()
    off = settings.model_copy(update={"retention_auto": False})
    maintenance.run_once(app_client.app.state.sessionmaker, off)  # type: ignore[attr-defined]
    with _db(app_client) as db:
        assert db.scalar(select(func.count()).select_from(Session)) == 0
