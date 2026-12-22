"""End to end: secrets and personal data planted everywhere never come back out.

Fake "canary" values shaped like the real thing are put in the server's secrets, the SMTP and
SSO settings, an alert webhook, the admin's password and TOTP secret and an uploaded run. Then
every dashboard page (body and headers), every database row and every log line is searched for
them. A secret shown once on purpose (enrolment token, login code) is allowed only in the one
response that shows it.
"""

from __future__ import annotations

import logging
import re
import uuid
from typing import Any

import pytest
from audidash_server.models import Base, FindingRecord, Role
from audidash_server.settings import Settings
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import select

HTML = {"Accept": "text/html"}
SECRET_KEY = "CANARY-secret-key-" + "k" * 40
SMTP_PASSWORD = "CANARY-smtp-password-" + "s" * 20
OIDC_SECRET = "CANARY-oidc-client-secret-" + "o" * 20
WEBHOOK_TOKEN = "CANARYWEBHOOKTOKEN" + "w" * 20
AWS_KEY = "AKIA" + "Z" * 16
CPF = "987.654.321-00"
PAGES = ["/", "/assets", "/findings", "/runs", "/plugins", "/devices", "/users", "/alerts",
         "/audit", "/cli-access"]  # fmt: skip


@pytest.fixture
def settings(settings: Settings) -> Settings:
    return settings.model_copy(
        update={
            "secret_key": SecretStr(SECRET_KEY),
            "smtp_host": "smtp.example.org",
            "smtp_from": "alertas@example.org",
            "smtp_username": "alertas",
            "smtp_password": SecretStr(SMTP_PASSWORD),
            "public_dashboard_url": "https://testserver",
            "oidc_issuer": "https://idp.example.org",
            "oidc_client_id": "audidash",
            "oidc_client_secret": SecretStr(OIDC_SECRET),
            "oidc_admin_groups": "soc-admins",
        }
    )


def _csrf(client: TestClient) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', client.get("/", headers=HTML).text)
    assert match
    return match.group(1)


def _database_text(client: TestClient) -> str:
    rows: list[str] = []
    with client.app.state.sessionmaker() as db:  # type: ignore[attr-defined]
        for table in Base.metadata.sorted_tables:
            rows.extend(repr(tuple(row)) for row in db.execute(select(table)))
    return "\n".join(rows)


def _upload_canary_run(make_api_user: Any) -> None:
    api = make_api_user("api-user", Role.admin)
    asset = {"name": "srv1", "address": "srv1.local", "asset_type": "linux", "criticality": "high"}
    assert api.post("/api/v1/assets", asset).status_code == 201
    leak = f"aws {AWS_KEY} cpf {CPF}"
    finding = {"id": "F1", "title": "t", "severity": "high", "category": "misconfiguration",
               "target": "srv1.local", "evidence": leak, "recommendation": leak}  # fmt: skip
    result = {"plugin_id": "linux-baseline", "plugin_version": "1.0.0", "target": "srv1.local",
              "status": "ok", "reason": None, "findings": [finding], "warnings": [leak],
              "started_at": "2026-11-25T11:59:00Z", "finished_at": "2026-11-25T12:00:00Z",
              "stderr_tail": leak, "manifest_sha256": "a" * 64, "trust": "official"}  # fmt: skip
    body = {"run_id": str(uuid.uuid4()), "asset": "srv1", "result": result}
    assert api.post("/api/v1/runs", body).status_code == 201


def test_planted_secrets_never_leave_the_server(
    app_client: TestClient,
    make_user: Any,
    login: Any,
    make_api_user: Any,
    frozen_clock: Any,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    _upload_canary_run(make_api_user)
    admin = make_user("admin-canary", Role.admin)
    assert (
        login(admin.username, admin.password, admin.code(frozen_clock.current)).status_code == 303
    )
    csrf = _csrf(app_client)
    webhook = f"https://hooks.slack.com/services/T000/B000/{WEBHOOK_TOKEN}"
    channel = {"csrf_token": csrf, "name": "ops", "kind": "slack", "target": webhook}
    added = app_client.post("/alerts/channels", data=channel, follow_redirects=False)
    assert added.status_code == 303
    shown_once = app_client.post("/devices/tokens", data={"csrf_token": csrf, "name": "pc-ana"})
    token = re.search(r"--token=(\S+)", shown_once.text)
    assert token
    canaries = {"secret key": SECRET_KEY, "SMTP password": SMTP_PASSWORD,
                "OIDC client secret": OIDC_SECRET, "webhook token": WEBHOOK_TOKEN,
                "admin password": admin.password, "admin TOTP secret": admin.totp_secret,
                "AWS key": AWS_KEY, "CPF": CPF, "enrolment token": token.group(1)}  # fmt: skip
    with app_client.app.state.sessionmaker() as db:  # type: ignore[attr-defined]
        finding_id = db.scalars(select(FindingRecord.id)).first()
    responses = [app_client.get(p, headers=HTML) for p in [*PAGES, f"/findings/{finding_id}"]]
    for response in responses:
        assert response.status_code == 200, response.url
    responses += [shown_once, added, app_client.get("/login", headers=HTML)]
    for response in responses:
        page = str(response.url)
        exposed = response.text + repr(dict(response.headers))
        if response is shown_once:
            exposed = exposed.replace(token.group(1), "")  # shown once on purpose
        for what, value in canaries.items():
            assert value not in exposed, f"{what} on {page}"
    stored = _database_text(app_client)
    for what, value in canaries.items():
        assert value not in stored, f"{what} in the database"
    for what, value in canaries.items():
        assert value not in caplog.text, f"{what} in the logs"
