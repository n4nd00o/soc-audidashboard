"""The non-printing client service facade: the same security logic the CLI (and the desktop app)
use, exercised directly against the in-process server."""

import datetime as dt
import re
from pathlib import Path

import pytest
from audidash_core.client import api as client_api
from audidash_core.client import config as client_config
from audidash_core.client import service
from audidash_core.client.service import (
    AssetOutcome,
    AssetSpec,
    CaFingerprintMismatch,
    EnrollRequest,
    NotEnrolledError,
    ServiceError,
    SessionExpiredError,
)
from audidash_core.manifest import TargetType
from audidash_core.runner import RunResult, RunStatus
from audidash_core.scoring import Criticality
from test_client import API, NOW, PASSWORD, SERVER, Env, env  # noqa: F401

SERVICE_SOURCE = Path(service.__file__).read_text(encoding="utf-8")


def _request(fingerprint: str | None) -> EnrollRequest:
    return EnrollRequest(SERVER, API, "my laptop", fingerprint)


def _enroll(harness: Env, *, token: str | None = None) -> None:
    ca_pem, fingerprint = service.fetch_server_ca(SERVER, transport=harness.transport)
    service.enroll(
        _request(fingerprint),
        token or harness.new_token(),
        ca_pem=ca_pem,
        directory=harness.config_dir,
        transport=harness.transport,
    )


def _login(harness: Env) -> None:
    service.login(
        harness.user,
        PASSWORD,
        harness.totp(),
        directory=harness.config_dir,
        transport=harness.transport,
    )


@pytest.fixture
def ready(env: Env) -> Env:  # noqa: F811
    env.add_asset()
    _enroll(env)
    _login(env)
    return env


def _run_result() -> RunResult:
    return RunResult(
        plugin_id="demo-plugin",
        plugin_version="1.0.0",
        target="srv1.local",
        status=RunStatus.ok,
        reason=None,
        findings=[],
        warnings=[],
        started_at=NOW,
        finished_at=NOW,
        stderr_tail="",
    )


# ------------------------------------------------------------------ static


def test_service_module_never_prints_or_prompts() -> None:
    for forbidden in (r"(?<![\w.])print\(", r"getpass", r"(?<![\w.])input\(", r"sys\.exit"):
        assert re.search(forbidden, SERVICE_SOURCE) is None, forbidden


# ------------------------------------------------------------------ fetch_server_ca


def test_fetch_server_ca_returns_canonical_pem_and_fingerprint(env: Env) -> None:  # noqa: F811
    pem, fingerprint = service.fetch_server_ca(SERVER, transport=env.transport)
    assert fingerprint == env.ca_fingerprint()
    assert pem.startswith("-----BEGIN CERTIFICATE-----")
    assert env.transport.requests == [("GET", "/ca.pem")]


# ------------------------------------------------------------------ enroll


def test_enroll_saves_identity_and_returns_result(env: Env) -> None:  # noqa: F811
    ca_pem, fingerprint = service.fetch_server_ca(SERVER, transport=env.transport)
    result = service.enroll(
        _request(fingerprint),
        env.new_token(),
        ca_pem=ca_pem,
        directory=env.config_dir,
        transport=env.transport,
    )
    assert result.device_id
    assert sorted(p.name for p in env.config_dir.glob("*")) == [
        "ca.crt",
        "device.crt",
        "device.key",
        "server.json",
    ]
    assert env.transport.requests[:2] == [("GET", "/ca.pem"), ("POST", "/enroll")]


def test_enroll_fingerprint_mismatch_raises_before_any_post(env: Env) -> None:  # noqa: F811
    ca_pem, _fingerprint = service.fetch_server_ca(SERVER, transport=env.transport)
    with pytest.raises(CaFingerprintMismatch, match="the token was not sent"):
        service.enroll(
            _request("ab" * 32),
            env.new_token(),
            ca_pem=ca_pem,
            directory=env.config_dir,
            transport=env.transport,
        )
    assert ("POST", "/enroll") not in env.transport.requests
    assert not env.config_dir.exists() or list(env.config_dir.glob("*")) == []


def test_enroll_refuses_missing_ca_when_a_fingerprint_is_required(env: Env) -> None:  # noqa: F811
    with pytest.raises(CaFingerprintMismatch):
        service.enroll(
            _request(env.ca_fingerprint()),
            env.new_token(),
            ca_pem=None,
            directory=env.config_dir,
            transport=env.transport,
        )
    assert env.transport.requests == []


def test_enroll_rejects_malformed_expected_fingerprint(env: Env) -> None:  # noqa: F811
    ca_pem, _ = service.fetch_server_ca(SERVER, transport=env.transport)
    with pytest.raises(ServiceError):
        service.enroll(
            _request("not-a-fingerprint"),
            env.new_token(),
            ca_pem=ca_pem,
            directory=env.config_dir,
            transport=env.transport,
        )
    assert ("POST", "/enroll") not in env.transport.requests


def test_enroll_insecure_mode_requires_the_confirmed_ca_to_match(env: Env) -> None:  # noqa: F811
    ca_pem, fingerprint = service.fetch_server_ca(SERVER, transport=env.transport)
    service.enroll(
        _request(None),
        env.new_token(),
        ca_pem=None,
        confirmed_fingerprint=fingerprint,
        directory=env.config_dir,
        transport=env.transport,
    )
    assert client_config.is_enrolled(env.config_dir)
    assert ca_pem  # the downloaded CA was only used for the user's confirmation


def test_insecure_enroll_with_confirmed_ca_pem_posts_over_tls_verified_against_it(
    env: Env,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # TOFU: once the user confirmed the fetched CA, POST /enroll is verified against it.
    ca_pem, fingerprint = service.fetch_server_ca(SERVER, transport=env.transport)
    real = client_api.enroll_device
    seen: list[str | None] = []

    def spy(*args: object, **kwargs: object) -> object:
        seen.append(kwargs["ca_pem"])  # type: ignore[arg-type]
        return real(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr("audidash_core.client.service.enroll_device", spy)
    service.enroll(
        _request(None),
        env.new_token(),
        ca_pem=ca_pem,
        confirmed_fingerprint=fingerprint,
        directory=env.config_dir,
        transport=env.transport,
    )
    assert seen == [ca_pem]  # never an unverified (ca_pem=None) POST
    assert client_config.is_enrolled(env.config_dir)


def test_enroll_insecure_mode_refuses_a_different_returned_ca(env: Env) -> None:  # noqa: F811
    with pytest.raises(ServiceError, match="different CA"):
        service.enroll(
            _request(None),
            env.new_token(),
            ca_pem=None,
            confirmed_fingerprint="cd" * 32,
            directory=env.config_dir,
            transport=env.transport,
        )
    assert not client_config.is_enrolled(env.config_dir)


def test_enroll_refuses_empty_token_and_does_not_contact_server(env: Env) -> None:  # noqa: F811
    ca_pem, fingerprint = service.fetch_server_ca(SERVER, transport=env.transport)
    env.transport.requests.clear()
    with pytest.raises(ServiceError, match="token is required"):
        service.enroll(
            _request(fingerprint),
            "   ",
            ca_pem=ca_pem,
            directory=env.config_dir,
            transport=env.transport,
        )
    assert env.transport.requests == []


def test_enroll_refuses_replacing_identity_without_force(env: Env) -> None:  # noqa: F811
    _enroll(env)
    env.transport.requests.clear()
    ca_pem, fingerprint = service.fetch_server_ca(SERVER, transport=env.transport)
    with pytest.raises(ServiceError, match="already enrolled"):
        service.enroll(
            _request(fingerprint),
            env.new_token(),
            ca_pem=ca_pem,
            directory=env.config_dir,
            transport=env.transport,
        )
    service.enroll(
        _request(fingerprint),
        env.new_token(),
        ca_pem=ca_pem,
        directory=env.config_dir,
        transport=env.transport,
        force=True,
    )


@pytest.mark.parametrize(
    ("dashboard", "api", "name", "message"),
    [
        ("http://testserver", API, "laptop", "dashboard URL must be an https"),
        (SERVER, "https://u:p@testserver", "laptop", "API URL must be an https"),
        (SERVER, API, "bad\x00name", "device name must be 1-128"),
        (SERVER, API, "x" * 129, "device name must be 1-128"),
        (SERVER, API, "  ", "device name must be 1-128"),
    ],
)
def test_enroll_validates_request_fields(
    env: Env,  # noqa: F811
    dashboard: str,
    api: str,
    name: str,
    message: str,
) -> None:
    with pytest.raises(ServiceError, match=message):
        service.enroll(
            EnrollRequest(dashboard, api, name, "ab" * 32),
            env.new_token(),
            ca_pem=None,
            directory=env.config_dir,
            transport=env.transport,
        )
    assert env.transport.requests == []


def test_insecure_enroll_without_any_confirmed_ca_never_posts(env: Env) -> None:  # noqa: F811
    with pytest.raises(ServiceError, match="confirmed CA fingerprint"):
        service.enroll(
            _request(None),
            env.new_token(),
            ca_pem=None,
            directory=env.config_dir,
            transport=env.transport,
        )
    assert ("POST", "/enroll") not in env.transport.requests
    assert not env.config_dir.exists() or list(env.config_dir.glob("*")) == []


def test_insecure_enroll_with_malformed_confirmed_fingerprint_never_posts(
    env: Env,  # noqa: F811
) -> None:
    with pytest.raises(ServiceError, match="confirmed CA fingerprint"):
        service.enroll(
            _request(None),
            env.new_token(),
            ca_pem=None,
            confirmed_fingerprint="nope",
            directory=env.config_dir,
            transport=env.transport,
        )
    assert env.transport.requests == []


def test_insecure_enroll_with_malformed_ca_pem_never_posts(env: Env) -> None:  # noqa: F811
    with pytest.raises(ServiceError):
        service.enroll(
            _request(None),
            env.new_token(),
            ca_pem="not a certificate",
            confirmed_fingerprint="ab" * 32,
            directory=env.config_dir,
            transport=env.transport,
        )
    assert env.transport.requests == []


def test_insecure_enroll_with_ca_not_matching_confirmation_never_posts(
    env: Env,  # noqa: F811
) -> None:
    ca_pem, _fingerprint = service.fetch_server_ca(SERVER, transport=env.transport)
    env.transport.requests.clear()
    with pytest.raises(ServiceError, match="differs from the confirmed"):
        service.enroll(
            _request(None),
            env.new_token(),
            ca_pem=ca_pem,
            confirmed_fingerprint="cd" * 32,
            directory=env.config_dir,
            transport=env.transport,
        )
    assert env.transport.requests == []
    assert not client_config.is_enrolled(env.config_dir)


# ------------------------------------------------------------------ login / session


def test_login_stores_token_and_session_status_reports_it(env: Env) -> None:  # noqa: F811
    _enroll(env)
    before = service.session_status(env.config_dir)
    assert before.enrolled and before.token_valid_until is None
    grant = service.login(
        env.user, PASSWORD, env.totp(), directory=env.config_dir, transport=env.transport
    )
    status = service.session_status(env.config_dir)
    assert status.enrolled
    assert status.dashboard_url == SERVER
    assert status.device_id
    assert status.token_valid_until == grant.expires_at


def test_session_status_when_not_enrolled(env: Env) -> None:  # noqa: F811
    status = service.session_status(env.config_dir)
    assert (status.enrolled, status.device_id, status.dashboard_url) == (False, None, None)
    assert status.token_valid_until is None


def test_session_status_with_expired_token_does_not_raise(
    ready: Env,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(client_config, "utcnow", lambda: NOW + dt.timedelta(minutes=16))
    status = service.session_status(ready.config_dir)
    assert status.enrolled and status.token_valid_until is None


def test_login_without_enrollment_raises_not_enrolled(env: Env) -> None:  # noqa: F811
    with pytest.raises(NotEnrolledError):
        service.login("alice", PASSWORD, "000000", directory=env.config_dir, transport=None)


# ------------------------------------------------------------------ assets / allowlist / upload


def test_list_assets(ready: Env) -> None:
    assets = service.list_assets(directory=ready.config_dir, transport=ready.transport)
    assert [a.name for a in assets] == ["srv1"]


def test_list_assets_without_token_raises_session_expired(env: Env) -> None:  # noqa: F811
    _enroll(env)
    with pytest.raises(SessionExpiredError):
        service.list_assets(directory=env.config_dir, transport=env.transport)


def test_ensure_assets_created_present_conflict(ready: Env) -> None:
    specs = [
        AssetSpec("new1", "new1.local", TargetType.linux, Criticality.low),
        AssetSpec("srv1", "srv1.local", TargetType.linux, Criticality.high),
        AssetSpec("srv1b", "x", TargetType.linux, Criticality.low),
    ]
    outcomes = service.ensure_assets(specs, directory=ready.config_dir, transport=ready.transport)
    assert outcomes["new1"] == AssetOutcome("created")
    assert outcomes["srv1"] == AssetOutcome("present")
    again = service.ensure_assets(
        [AssetSpec("srv1", "other.local", TargetType.linux, Criticality.high)],
        directory=ready.config_dir,
        transport=ready.transport,
    )
    assert again["srv1"] == AssetOutcome("conflict", "srv1.local")


def test_sync_and_cached_verified(ready: Env) -> None:
    assert service.cached_verified(ready.config_dir) == (frozenset(), False)
    hashes = service.sync_verified(directory=ready.config_dir, transport=ready.transport)
    assert service.cached_verified(ready.config_dir) == (hashes, False)


def test_upload_returns_summary_with_fresh_run_ids(ready: Env) -> None:
    first = service.upload(
        _run_result(), "srv1", directory=ready.config_dir, transport=ready.transport
    )
    second = service.upload(
        _run_result(), "srv1", directory=ready.config_dir, transport=ready.transport
    )
    assert re.fullmatch(r"[0-9a-f-]{36}", first.run_id)
    assert first.run_id != second.run_id
    assert len(ready.runs()) == 2


def test_dashboard_url(ready: Env) -> None:
    assert service.dashboard_url(ready.config_dir) == SERVER
