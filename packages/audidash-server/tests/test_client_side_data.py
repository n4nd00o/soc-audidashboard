"""Nothing sensitive stays in the browser, and refused access leaves a trace (ASVS 7, 8, 13)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from audidash_server.models import AuditEntry, Role
from fastapi.testclient import TestClient
from sqlalchemy import select

HTML = {"Accept": "text/html"}
PACKAGE = Path(__file__).resolve().parents[1] / "src" / "audidash_server"


def _sign_in(client: TestClient, make_user: Any, login: Any, clock: Any, role: Role) -> str:
    user = make_user(f"u-{role.value}", role)
    assert login(user.username, user.password, user.code(clock.current)).status_code == 303
    match = re.search(r'name="csrf_token" value="([^"]+)"', client.get("/", headers=HTML).text)
    assert match
    return match.group(1)


def _audit(client: TestClient, action: str) -> list[AuditEntry]:
    with client.app.state.sessionmaker() as db:  # type: ignore[attr-defined]
        return list(db.scalars(select(AuditEntry).where(AuditEntry.action == action)))


def test_htmx_never_keeps_pages_in_local_storage(app_client: TestClient) -> None:
    """htmx saves the last pages, findings included, in localStorage unless its cache is off."""
    page = app_client.get("/login", headers=HTML).text
    match = re.search(r"name=\"htmx-config\" content='([^']+)'", page)
    assert match
    config = json.loads(match.group(1))
    assert config["historyCacheSize"] == 0
    assert config["refreshOnHistoryMiss"] is True  # Back asks the server again
    script = (PACKAGE / "static" / "js" / "app.js").read_text(encoding="utf-8")
    assert 'removeItem("htmx-history-cache")' in script  # copies left by older versions


def test_pages_are_never_cached_but_static_files_are(
    app_client: TestClient, make_user: Any, login: Any, frozen_clock: Any
) -> None:
    _sign_in(app_client, make_user, login, frozen_clock, Role.admin)
    for path in ("/", "/findings", "/users", "/audit", "/login", "/missing"):
        assert app_client.get(path, headers=HTML).headers["cache-control"] == "no-store", path
    assert app_client.get("/static/css/app.css").headers.get("cache-control") != "no-store"


def test_logout_asks_the_browser_to_drop_cached_pages(
    app_client: TestClient, make_user: Any, login: Any, frozen_clock: Any
) -> None:
    csrf = _sign_in(app_client, make_user, login, frozen_clock, Role.viewer)
    response = app_client.post("/logout", data={"csrf_token": csrf}, follow_redirects=False)
    assert response.headers["clear-site-data"] == '"cache"'


def test_a_refused_page_is_audited(
    app_client: TestClient, make_user: Any, login: Any, frozen_clock: Any
) -> None:
    _sign_in(app_client, make_user, login, frozen_clock, Role.viewer)
    assert app_client.get("/users?q=private", headers=HTML).status_code == 403
    (entry,) = _audit(app_client, "access.denied")
    assert entry.actor_user_id is not None and entry.target == "GET /users"
    assert entry.details == {"role": "viewer", "ip": "testclient"}  # never the query string


def test_a_refused_api_call_is_audited(make_api_user: Any) -> None:
    api = make_api_user("reader", Role.viewer)
    asset = {"name": "s", "address": "s.local", "asset_type": "linux", "criticality": "low"}
    assert api.post("/api/v1/assets", asset).status_code == 403
    (entry,) = _audit(api.client, "access.denied")
    assert entry.target == "POST /api/v1/assets" and entry.actor_device_id is not None


@pytest.mark.parametrize("kind", ["text/plain", "application/xml", None])
def test_uploads_must_be_json(make_api_user: Any, kind: str | None) -> None:
    api = make_api_user("writer", Role.analyst)
    headers = {**api.headers, **({"content-type": kind} if kind else {})}
    response = api.client.post("/api/v1/runs", content=b"{}", headers=headers)
    assert response.status_code == 415


def test_sign_in_attempts_record_where_they_came_from(
    app_client: TestClient, make_user: Any, login: Any, frozen_clock: Any
) -> None:
    user = make_user("ana", Role.viewer)
    login(user.username, "wrong-password-entirely", user.code(frozen_clock.current))
    login(user.username, user.password, user.code(frozen_clock.current))
    (failure,), (success,) = (
        _audit(app_client, "login.failure"),
        _audit(app_client, "login.success"),
    )
    assert failure.details["ip"] and success.details["ip"] == failure.details["ip"]


def test_repeated_refusals_cannot_flood_the_audit_chain(
    app_client: TestClient, make_user: Any, login: Any, frozen_clock: Any
) -> None:
    _sign_in(app_client, make_user, login, frozen_clock, Role.viewer)
    for _ in range(5):
        assert app_client.get("/users", headers=HTML).status_code == 403
    assert app_client.get("/audit", headers=HTML).status_code == 403
    entries = _audit(app_client, "access.denied")
    assert sorted(str(entry.target) for entry in entries) == ["GET /audit", "GET /users"]
    assert all(entry.details["ip"] for entry in entries)
    frozen_clock.advance(minutes=16)
    assert app_client.get("/users", headers=HTML).status_code == 403
    assert len(_audit(app_client, "access.denied")) == 3


def test_a_refusal_records_the_route_not_the_text_typed_in_the_url(
    app_client: TestClient, make_user: Any, login: Any, frozen_clock: Any
) -> None:
    csrf = _sign_in(app_client, make_user, login, frozen_clock, Role.viewer)
    path = "/users/canary%0Aforged%00line/role"
    response = app_client.post(path, data={"csrf_token": csrf}, headers=HTML)
    assert response.status_code == 403
    (entry,) = _audit(app_client, "access.denied")
    assert entry.target and "canary" not in entry.target and "{" in entry.target
