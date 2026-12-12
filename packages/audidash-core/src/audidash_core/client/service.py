"""Non-printing client service: the one place enrolment, login, assets and upload logic lives.

Both front ends (the CLI and the desktop app) call these functions and only add their own
prompts, output and exit handling. Nothing here writes to a console, reads from one, or exits
the process: failures are raised as exceptions (``ClientError`` subclasses whose text is a
one-line, secret-free message).
"""

from __future__ import annotations

import hmac
import json
import re
import uuid
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from audidash_core.client import config as client_config
from audidash_core.client import identity
from audidash_core.client.api import (
    ApiClient,
    ApiError,
    AssetInfo,
    EnrollResult,
    TokenGrant,
    UploadSummary,
    enroll_device,
    fetch_ca_pem,
)
from audidash_core.client.config import ClientConfig, ClientError, SessionExpiredError
from audidash_core.manifest import TargetType
from audidash_core.runner import RunResult
from audidash_core.scoring import Criticality

__all__ = [
    "AssetOutcome",
    "AssetSpec",
    "CaFingerprintMismatch",
    "EnrollRequest",
    "NotEnrolledError",
    "ServiceError",
    "SessionExpiredError",
    "SessionStatus",
    "cached_verified",
    "check_can_enroll",
    "dashboard_url",
    "enroll",
    "ensure_assets",
    "fetch_server_ca",
    "list_assets",
    "login",
    "require_enrolled",
    "session_status",
    "sync_verified",
    "upload",
    "validate_device_name",
    "validate_https_url",
    "verify_ca",
]

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
MAX_DEVICE_NAME = 128


class ServiceError(ClientError):
    """A service-level refusal with a one-line, secret-free message."""


class NotEnrolledError(ServiceError):
    """This device has no enrolled identity yet."""


class CaFingerprintMismatch(ServiceError):
    """The CA certificate does not match the fingerprint the user supplied."""


@dataclass(frozen=True)
class EnrollRequest:
    dashboard_url: str
    api_url: str
    device_name: str
    ca_fingerprint: str | None  # None = explicit insecure first contact


@dataclass(frozen=True)
class SessionStatus:
    enrolled: bool
    device_id: str | None
    dashboard_url: str | None
    token_valid_until: datetime | None


@dataclass(frozen=True)
class AssetSpec:
    name: str
    address: str
    asset_type: TargetType
    criticality: Criticality
    tags: tuple[str, ...] = ()


@dataclass(frozen=True)
class AssetOutcome:
    state: str  # "created" | "present" | "conflict"
    existing_address: str | None = None


# ---------------------------------------------------------------- validation


def validate_https_url(raw: str, label: str) -> str:
    parts = urlsplit(raw)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        raise ServiceError(f"{label} must be an https:// URL without credentials")
    return raw.rstrip("/")


def validate_device_name(name: str, label: str = "device name") -> str:
    if _CONTROL.search(name) or not name.strip() or len(name) > MAX_DEVICE_NAME:
        raise ServiceError(f"{label} must be 1-{MAX_DEVICE_NAME} printable characters")
    return name


# ---------------------------------------------------------------- configuration


def require_enrolled(directory: Path) -> ClientConfig:
    """Load the client configuration, raising NotEnrolledError when there is no identity."""
    try:
        return client_config.load_config(directory)
    except ClientError as exc:
        if not client_config.is_enrolled(directory):
            raise NotEnrolledError(str(exc)) from None
        raise


def _authed_client(directory: Path, transport: httpx.BaseTransport | None) -> ApiClient:
    config = require_enrolled(directory)
    token = client_config.load_token(directory)
    return ApiClient(config, transport, access_token=token)


def dashboard_url(directory: Path) -> str:
    return require_enrolled(directory).dashboard_url


def session_status(directory: Path) -> SessionStatus:
    """Current enrolment and session state; never raises for a missing or expired session."""
    try:
        config = client_config.load_config(directory)
    except ClientError:
        return SessionStatus(False, None, None, None)
    return SessionStatus(
        True,
        config.device_id,
        config.dashboard_url,
        client_config.token_valid_until(directory),
    )


# ---------------------------------------------------------------- enrolment


def check_can_enroll(directory: Path, force: bool) -> None:
    if client_config.is_enrolled(directory) and not force:
        raise ServiceError(
            f"this device is already enrolled ({directory}); use --force to replace the identity"
        )


def fetch_server_ca(
    dashboard: str, *, transport: httpx.BaseTransport | None = None
) -> tuple[str, str]:
    """Download the public CA certificate: (canonical PEM, SHA-256 fingerprint).

    No secret is involved. The caller must have the fingerprint verified (or confirmed by the
    user) before any enrolment token is requested or sent.
    `transport` is a test seam that disables
    certificate pinning; production callers must not pass it.
    """
    try:
        ca_pem = fetch_ca_pem(dashboard, transport=transport)
        return ca_pem, identity.cert_fingerprint(ca_pem)
    except ValueError as exc:
        raise ServiceError(str(exc)) from None


def verify_ca(ca_pem: str | None, expected_fingerprint: str) -> str:
    """Check a downloaded CA against the expected fingerprint (constant time); return it."""
    expected = identity.normalize_fingerprint(expected_fingerprint)
    if expected is None:
        raise ServiceError("the CA fingerprint must be a SHA-256 hex digest")
    if ca_pem is None:
        raise CaFingerprintMismatch(
            "no CA certificate to verify against the fingerprint; the token was not sent"
        )
    try:
        actual = identity.cert_fingerprint(ca_pem)
    except ValueError as exc:
        raise ServiceError(str(exc)) from None
    if not hmac.compare_digest(actual, expected):
        raise CaFingerprintMismatch(
            "CA fingerprint mismatch — possible interception; the token was not sent"
        )
    return actual


def enroll(
    req: EnrollRequest,
    token: str,
    *,
    ca_pem: str | None,
    directory: Path,
    transport: httpx.BaseTransport | None = None,
    force: bool = False,
    confirmed_fingerprint: str | None = None,
) -> EnrollResult:
    """Enrol this device. Nothing is saved unless every check passes.

    With ``req.ca_fingerprint`` set, ``ca_pem`` (from `fetch_server_ca`) must match it or the
    call is refused before the token is sent; the token then travels only over TLS verified
    against that CA. With ``req.ca_fingerprint`` None (explicit insecure first contact; the
    CALLER must already have obtained the user's confirmation) ``confirmed_fingerprint`` is the
    fingerprint of the CA the user confirmed, which the CA returned by the server must equal.
    When ``ca_pem`` (the CA that was shown) is passed too it must match that confirmation, and
    the POST is then TLS-verified against it (trust on first use); only without ``ca_pem`` is
    the connection unverified.

    `transport` is a test seam that disables
    certificate pinning; production callers must not pass it.
    """
    dashboard = validate_https_url(req.dashboard_url, "dashboard URL")
    api = validate_https_url(req.api_url, "API URL")
    validate_device_name(req.device_name)
    check_can_enroll(directory, force)
    token = token.strip()
    if not token:
        raise ServiceError("an enrolment token is required")

    verified = req.ca_fingerprint is not None
    if req.ca_fingerprint is not None:
        actual = verify_ca(ca_pem, req.ca_fingerprint)
    confirmed = (
        identity.normalize_fingerprint(confirmed_fingerprint)
        if confirmed_fingerprint is not None
        else None
    )
    if not verified:
        # Explicit insecure mode: refuse BEFORE any key or network use unless the CA the user
        # confirmed is known, so the returned CA can always be compared against it.
        if confirmed is None:
            raise ServiceError(
                "insecure first contact needs the confirmed CA fingerprint; the token was not sent"
            )
        if ca_pem is not None:
            try:
                downloaded = identity.cert_fingerprint(ca_pem)
            except ValueError as exc:
                raise ServiceError(str(exc)) from None
            if not hmac.compare_digest(downloaded, confirmed):
                raise ServiceError(
                    "the CA certificate differs from the confirmed fingerprint; "
                    "the token was not sent"
                )
        actual = confirmed

    key = identity.generate_key()
    try:
        result = enroll_device(
            dashboard,
            token=token,
            device_name=req.device_name,
            csr_pem=identity.build_csr(key, req.device_name).decode("ascii"),
            # Insecure mode with the confirmed CA in hand (checked above): trust on first use,
            # so the token still travels only over TLS verified against that CA.
            ca_pem=ca_pem,
            transport=transport,
        )
        # Exactly one CA, re-serialized: an appended certificate must never be pinned.
        returned_pem = identity.canonical_pem(
            identity.parse_single_ca_pem(result.ca_pem.encode("ascii"))
        )
        returned = identity.cert_fingerprint(returned_pem)
    except (ClientError, ValueError) as exc:
        raise ServiceError(f"enrolment aborted, nothing saved: {exc}") from None
    if not actual or not hmac.compare_digest(returned, actual):
        raise ServiceError("the server returned a different CA than /ca.pem — nothing saved")
    try:
        identity.check_issued_certificate(result.cert_pem, returned_pem, key)
    except ValueError as exc:
        raise ServiceError(str(exc)) from None
    client_config.save_enrollment(
        directory,
        key_pem=identity.key_to_pem(key),
        cert_pem=result.cert_pem.encode("ascii"),
        ca_pem=returned_pem.encode("ascii"),
        dashboard_url=dashboard,
        api_url=api,
        device_id=result.device_id,
    )
    return result


# ---------------------------------------------------------------- login


def login(
    username: str,
    password: str,
    totp: str,
    *,
    directory: Path,
    transport: httpx.BaseTransport | None = None,
) -> TokenGrant:
    """Log in and store the API token.
    `transport` is a test seam that disables
    certificate pinning; production callers must not pass it."""
    config = require_enrolled(directory)
    with ApiClient(config, transport) as client:
        grant = client.login(username, password, totp)
    client_config.save_token(directory, grant.access_token, grant.expires_at)
    return grant


def login_with_code(
    code: str, *, directory: Path, transport: httpx.BaseTransport | None = None
) -> TokenGrant:
    """Log in with a one-time code from the dashboard (SSO users) and store the API token."""
    config = require_enrolled(directory)
    with ApiClient(config, transport) as client:
        grant = client.login_with_code(code)
    client_config.save_token(directory, grant.access_token, grant.expires_at)
    return grant


# ---------------------------------------------------------------- assets


def list_assets(
    *, directory: Path, transport: httpx.BaseTransport | None = None
) -> list[AssetInfo]:
    """List the server's assets.
    `transport` is a test seam that disables
    certificate pinning; production callers must not pass it."""
    with _authed_client(directory, transport) as client:
        return client.assets()


def ensure_assets(
    specs: list[AssetSpec],
    *,
    directory: Path,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, AssetOutcome]:
    """Create each missing asset. An existing one (409) is "present" when its address matches
    the spec and "conflict" otherwise (a different asset already owns the name).

    `transport` is a test seam that disables
    certificate pinning; production callers must not pass it."""
    outcomes: dict[str, AssetOutcome] = {}
    with _authed_client(directory, transport) as client:
        for spec in specs:
            try:
                client.create_asset(
                    name=spec.name,
                    address=spec.address,
                    asset_type=spec.asset_type,
                    criticality=spec.criticality,
                    tags=list(spec.tags),
                )
                outcomes[spec.name] = AssetOutcome("created")
            except ApiError as exc:
                if exc.status != 409:
                    raise
                existing = next((a for a in client.assets() if a.name == spec.name), None)
                if existing is not None and existing.address != spec.address:
                    outcomes[spec.name] = AssetOutcome("conflict", existing.address)
                else:
                    outcomes[spec.name] = AssetOutcome("present")
    return outcomes


# ---------------------------------------------------------------- verified allowlist


def sync_verified(
    *, directory: Path, transport: httpx.BaseTransport | None = None
) -> frozenset[str]:
    """Fetch the server's verified-manifest allowlist and cache it for later runs.
    `transport` is a test seam that disables
    certificate pinning; production callers must not pass it."""
    with _authed_client(directory, transport) as client:
        hashes = client.verified()
    client_config.save_verified(directory, hashes)
    return hashes


def cached_verified(directory: Path) -> tuple[frozenset[str], bool]:
    """Cached allowlist and whether it was ignored for being stale (older than 24 h)."""
    return client_config.load_verified(directory)


# ---------------------------------------------------------------- upload


def upload(
    result: RunResult,
    asset: str,
    *,
    directory: Path,
    transport: httpx.BaseTransport | None = None,
) -> UploadSummary:
    """Upload a finished local run under a fresh run id.
    `transport` is a test seam that disables
    certificate pinning; production callers must not pass it."""
    payload = json.loads(result.model_dump_json())
    with _authed_client(directory, transport) as client:
        return client.upload_run(str(uuid.uuid4()), asset, payload)
