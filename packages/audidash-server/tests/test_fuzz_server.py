"""Property-based fuzzing of the server's untrusted inputs (Hypothesis)."""

from __future__ import annotations

import contextlib
from pathlib import Path
from typing import Any

from audidash_server.auth import first_admin, login_codes
from audidash_server.secrets_files import with_password
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

FUZZ = settings(
    max_examples=300,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.function_scoped_fixture],
)
JSON = st.recursive(
    st.none()
    | st.booleans()
    | st.integers()
    | st.floats(allow_nan=False, allow_infinity=False)
    | st.text(max_size=60),
    lambda c: st.lists(c, max_size=5) | st.dictionaries(st.text(max_size=20), c, max_size=8),
    max_leaves=40,
)


@FUZZ
@given(st.text(max_size=200))
def test_installation_code_checks_never_fail(tmp_path: Path, given_code: str) -> None:
    first_admin.ensure_code(tmp_path)
    assert first_admin.code_matches(tmp_path, given_code) in (True, False)


@FUZZ
@given(st.text(max_size=100))
def test_login_code_normalisation_never_fails(code: str) -> None:
    assert isinstance(login_codes.normalise(code), str)


@FUZZ
@given(st.text(max_size=300), st.text(max_size=80))
def test_database_url_password_injection_never_fails(url: str, password: str) -> None:
    with contextlib.suppress(ValueError):  # urlsplit rejects some malformed netlocs
        assert isinstance(with_password(url, password), str)


def test_the_run_upload_never_answers_500(make_api_user: Any) -> None:
    api = make_api_user("fuzzer")  # one user and device for every generated body

    @FUZZ
    @given(JSON)
    def upload(body: object) -> None:
        response = api.client.post("/api/v1/runs", json=body, headers=api.headers)
        assert response.status_code < 500, response.text

    upload()


def test_a_well_formed_run_with_hostile_text_never_answers_500(make_api_user: Any) -> None:
    import uuid

    api = make_api_user("fuzzer2")
    asset = {"name": "srv1", "address": "srv1.local", "asset_type": "linux", "criticality": "high"}
    assert api.post("/api/v1/assets", asset).status_code == 201
    text = st.text(max_size=400)

    title = st.text(min_size=1, max_size=200).filter(str.strip)

    @FUZZ
    @given(title, text, text, st.lists(text, max_size=3), text, text)
    def upload(title: str, evidence: str, reason: str, warnings: list[str], item: str,
               recommendation: str) -> None:  # fmt: skip
        finding = {"id": "F1", "title": title, "severity": "high", "category": "misconfiguration",
                   "target": "srv1.local", "evidence": evidence, "item_key": item[:500] or None,
                   "recommendation": recommendation}  # fmt: skip
        result = {"plugin_id": "linux-baseline", "plugin_version": "1.0.0",
                  "target": "srv1.local", "status": "error", "reason": reason,
                  "findings": [finding], "warnings": warnings,
                  "started_at": "2026-11-25T11:59:00Z", "finished_at": "2026-11-25T12:00:00Z",
                  "stderr_tail": "", "manifest_sha256": "a" * 64,
                  "trust": "official"}  # fmt: skip
        body = {"run_id": str(uuid.uuid4()), "asset": "srv1", "result": result}
        response = api.client.post("/api/v1/runs", json=body, headers=api.headers)
        if any("\x00" in v for v in (title, evidence, reason, item, recommendation, *warnings)):
            assert response.status_code == 422, response.text
        else:
            assert response.status_code == 201, response.text  # the run really was stored

    upload()
