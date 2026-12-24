"""Privacy: the notice, the copy of the own data and the removal of an account."""

from __future__ import annotations

import json
import re
from datetime import timedelta
from typing import Any
from urllib.parse import unquote

import pytest
from audidash_core.findings import Category, FindingStatus, Severity
from audidash_core.manifest import TargetType
from audidash_core.scoring import Criticality
from audidash_server import clock
from audidash_server.models import (
    Asset,
    AuditEntry,
    FindingEvent,
    FindingRecord,
    Role,
    Session,
    User,
)
from audidash_server.services import own_data
from audidash_server.web import routes_users
from conftest import csrf_from
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.dialects import postgresql

HTML = {"Accept": "text/html"}


def _db(client: TestClient) -> Any:
    return client.app.state.sessionmaker()  # type: ignore[attr-defined]


@pytest.fixture
def root(app_client: TestClient, make_user: Any, login: Any, frozen_clock: Any) -> Any:
    user = make_user("root-admin", Role.admin)
    login(user.username, user.password, user.code(frozen_clock.current))
    return user


def _post(client: TestClient, path: str, **form: str) -> Any:
    data = {"csrf_token": csrf_from(client.get("/account", headers=HTML).text), **form}
    return client.post(path, data=data, headers=HTML, follow_redirects=False)


def _bia(client: TestClient, make_api_user: Any) -> Any:
    """Someone with a device, a token, a session, a last address and a corporate link."""
    bia = make_api_user("bia.souza", Role.analyst)
    now = clock.now()
    with _db(client) as db:
        user = db.get(User, bia.user.id)
        user.last_login_at, user.last_login_ip = now, "203.0.113.9"
        user.sso_issuer, user.sso_subject = "https://idp.example", "sub-bia"
        db.add(Session(user_id=user.id, token_sha256="f" * 64, csrf_token="c" * 43, created_at=now,
                       last_seen_at=now, mfa_pending=False, ip="203.0.113.9"))  # fmt: skip
        db.commit()
    return bia


# --- removing an account


def test_removing_an_account_erases_who_it_was(
    app_client: TestClient, root: Any, make_api_user: Any
) -> None:
    bia = _bia(app_client, make_api_user)
    assert _post(app_client, f"/users/{bia.user.id}/disable").status_code == 303
    done = _post(app_client, f"/users/{bia.user.id}/remove", username="bia.souza")
    assert done.status_code == 303
    with _db(app_client) as db:
        gone = db.get(User, bia.user.id)
        kept = {c.key: getattr(gone, c.key) for c in User.__table__.columns}
        assert re.fullmatch(r"removido:[0-9a-f]{12}", gone.username)
        assert gone.disabled and gone.role is Role.viewer and gone.auth_source == "removed"
        assert not {"bia.souza", "203.0.113.9", "sub-bia"} & {str(v) for v in kept.values()}
        assert (gone.totp_secret_enc, gone.last_login_at, gone.sso_issuer) == (None, None, None)
        assert db.scalars(select(Session).where(Session.user_id == gone.id)).all() == []
        entry = db.scalars(select(AuditEntry).where(AuditEntry.action == "user.remove")).one()
        assert entry.target == gone.username and entry.actor_user_id == root.id
    assert bia.get("/api/v1/assets").status_code == 401
    assert "bia.souza" not in app_client.get("/users", headers=HTML).text


@pytest.mark.parametrize("case", ["active", "wrong name", "no name", "self"])
def test_an_account_is_not_removed_by_accident(
    app_client: TestClient, root: Any, make_user: Any, case: str
) -> None:
    target = root if case == "self" else make_user("carlos", Role.viewer)
    if case not in {"active", "self"}:
        assert _post(app_client, f"/users/{target.id}/disable").status_code == 303
    typed = {"wrong name": "carla", "no name": ""}.get(case, target.username)
    refused = _post(app_client, f"/users/{target.id}/remove", username=typed)
    assert refused.status_code in {409, 422}
    with _db(app_client) as db:
        assert db.get(User, target.id).username == target.username


@pytest.mark.parametrize("action", ["enable", "disable", "reset", "role", "remove"])
def test_a_removed_account_never_comes_back(
    app_client: TestClient, root: Any, make_user: Any, action: str
) -> None:
    carlos = make_user("carlos", Role.viewer)
    _post(app_client, f"/users/{carlos.id}/disable")
    assert _post(app_client, f"/users/{carlos.id}/remove", username="carlos").status_code == 303
    again = _post(app_client, f"/users/{carlos.id}/{action}", role="admin", username="carlos")
    assert again.status_code == 404
    assert make_user("carlos", Role.viewer).id != carlos.id  # the name is free for someone else


def test_removing_asks_for_the_code_again(
    app_client: TestClient, root: Any, make_user: Any, frozen_clock: Any
) -> None:
    carlos = make_user("carlos", Role.viewer)
    _post(app_client, f"/users/{carlos.id}/disable")
    frozen_clock.advance(minutes=6)
    refused = _post(app_client, f"/users/{carlos.id}/remove", username="carlos")
    assert refused.headers["location"].startswith("/confirm")
    with _db(app_client) as db:
        assert db.get(User, carlos.id).username == "carlos"


def test_a_corporate_name_with_spaces_around_can_be_removed(
    app_client: TestClient, root: Any, make_user: Any
) -> None:
    carlos = make_user("carlos", Role.viewer)
    with _db(app_client) as db:
        row = db.get(User, carlos.id)
        row.username, row.auth_source, row.disabled = " Carlos Lima ", "sso", True
        db.commit()
    done = _post(app_client, f"/users/{carlos.id}/remove", username="Carlos Lima")
    assert done.status_code == 303


def test_actions_on_an_account_lock_it_before_looking_at_it(
    app_client: TestClient, root: Any, make_user: Any
) -> None:
    # Two administrators at once: whoever comes second must see the account already removed. The
    # administrators are locked with it, in one order, so the two cannot wait for each other.
    carlos = make_user("carlos", Role.viewer)
    with _db(app_client) as db:
        asked: list[str] = []
        original = db.scalars

        def spy(statement: Any, *args: Any, **kwargs: Any) -> Any:
            asked.append(str(statement.compile(dialect=postgresql.dialect())))  # type: ignore[no-untyped-call]
            return original(statement, *args, **kwargs)

        db.scalars = spy
        assert routes_users._get_user(db, carlos.id).username == "carlos"
    assert re.search(r"ORDER BY users\.id\s+FOR UPDATE$", asked[0])


# --- the own data


def test_the_own_data_is_downloaded_without_secrets_or_other_people(
    app_client: TestClient, root: Any, make_user: Any
) -> None:
    make_user("other.person", Role.viewer)
    created = _post(app_client, "/users", username="named.by.root", role="viewer")
    assert created.status_code == 200
    answer = _post(app_client, "/account/data")
    assert answer.status_code == 200
    assert answer.headers["content-disposition"].startswith("attachment; filename=")
    assert "no-store" in answer.headers["cache-control"]
    data = json.loads(answer.text)
    assert data["account"]["username"] == "root-admin"
    assert len(data["sessions"]) == 1
    assert "user.create" in {entry["action"] for entry in data["activity"]}
    assert "tentativas de entrada que falharam" in data["note"]  # what is left out is said
    with _db(app_client) as db:
        me = db.get(User, root.id)
        secrets = [me.password_hash, me.totp_secret_enc]
        for row in db.scalars(select(Session)):
            secrets += [row.token_sha256, row.csrf_token]
        assert db.scalars(
            select(AuditEntry).where(AuditEntry.action == "account.data_export")
        ).one()
    assert not [s for s in [*secrets, "other.person", "named.by.root"] if s and s in answer.text]


def test_downloading_the_own_data_asks_for_the_code_again(
    app_client: TestClient, root: Any, frozen_clock: Any
) -> None:
    frozen_clock.advance(minutes=6)
    refused = _post(app_client, "/account/data")
    assert refused.status_code == 303
    assert unquote(refused.headers["location"]) == "/confirm?next=/account"


def test_the_own_data_has_the_justifications_the_person_wrote(
    app_client: TestClient, root: Any, make_user: Any
) -> None:
    other = make_user("other.person", Role.analyst)
    with _db(app_client) as db:
        me = db.get(User, root.id)
        for author, text in ((me.id, "mine"), (other.id, "theirs")):
            db.add(_event(db, author, text))
        db.commit()
        found = own_data.collect(db, me)
    assert [d["justification"] for d in found["decisions"]] == ["mine"]


def _event(db: Any, author: Any, text: str) -> FindingEvent:
    now = clock.now() - timedelta(days=1)
    asset = Asset(name=f"host-{text}", asset_type=TargetType.linux, criticality=Criticality.low,
                  created_at=now)  # fmt: skip
    db.add(asset)
    db.flush()
    row = FindingRecord(fingerprint=text.ljust(64, "0"), asset_id=asset.id, plugin_id="p",
                        finding_id="F", title="t", severity=Severity.low,
                        category=next(iter(Category)), status=FindingStatus.open,
                        first_seen=now, last_seen=now)  # fmt: skip
    db.add(row)
    db.flush()
    return FindingEvent(finding_id=row.id, user_id=author, to_status=FindingStatus.accepted_risk,
                        justification=text, at=now)  # fmt: skip


# --- the notice


def test_the_privacy_notice_is_open_and_linked_from_every_page(app_client: TestClient) -> None:
    login_page = app_client.get("/login", headers=HTML)
    assert 'href="/privacy"' in login_page.text
    page = app_client.get("/privacy", headers=HTML)
    assert page.status_code == 200
    said_so = ("365 dias", "auditoria", "administrador", "Baixar os meus dados", "backup",
               "nome do computador", "justificativa", "cada entrada")  # fmt: skip
    for said in said_so:
        assert said in page.text, said


def test_the_notice_says_when_the_cleaning_is_off(app_client: TestClient) -> None:
    app_client.app.state.settings.retention_auto = False  # type: ignore[attr-defined]
    assert "não são apagados sozinhos" in app_client.get("/privacy", headers=HTML).text
