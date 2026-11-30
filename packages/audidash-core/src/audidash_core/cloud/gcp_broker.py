"""GCP: a service-account key file in, a read-only OAuth access token out.

The key file path comes from the keyring (it is validated like ``ssh_key``: an existing regular
file of at most 64 KiB). The private key signs an RS256 JWT assertion that is sent only to
Google's token endpoint; the token is verified against the pinned project before it is returned.
"""

import base64
import json
import os
import stat
import time
from dataclasses import dataclass, field

from audidash_sdk.http import HttpClient
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from pydantic import SecretStr

from audidash_core.cloud._common import (
    Clock,
    bearer,
    make_http,
    post_token_form,
    read_secret,
    read_token,
    request_json,
)
from audidash_core.cloud.errors import (
    CloudAuthFailed,
    CloudCredentialsMissing,
    CloudIdentityMismatch,
    CloudPermissionDenied,
    CloudTokenFailed,
)

TOKEN_URI = "https://oauth2.googleapis.com/token"  # noqa: S105  # nosec B105 - public endpoint, not a secret
SCOPE = "https://www.googleapis.com/auth/cloud-platform.read-only"
PROJECT_URL = "https://cloudresourcemanager.googleapis.com/v3/projects/{id}"
JWT_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer"
MAX_KEY_FILE_BYTES = 64 * 1024
ASSERTION_LIFETIME_S = 600
CLOCK_SKEW_S = 30  # the assertion is issued in the past so a slow local clock is tolerated
GCP_BROKER_HOSTS: tuple[str, ...] = ("oauth2.googleapis.com", "cloudresourcemanager.googleapis.com")


@dataclass(frozen=True)
class ServiceAccountKey:
    """The parts of a key file the broker uses; ``repr`` hides the private key."""

    client_email: str
    private_key_id: str
    private_key: rsa.RSAPrivateKey = field(repr=False)


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _read_key_file(path: str) -> bytes:
    """At most 64 KiB of a regular file, opened without following a final symlink or blocking
    on a FIFO; the type and size are checked on the descriptor, not on the path."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    flags |= getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        raise CloudCredentialsMissing from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_KEY_FILE_BYTES:
            raise CloudCredentialsMissing
        with os.fdopen(fd, "rb", closefd=False) as handle:
            raw = handle.read(MAX_KEY_FILE_BYTES + 1)
    except OSError:
        raise CloudCredentialsMissing from None
    finally:
        os.close(fd)
    if len(raw) > MAX_KEY_FILE_BYTES:
        raise CloudCredentialsMissing
    return raw


def _load_json(path: str) -> dict[str, object]:
    try:
        parsed = json.loads(_read_key_file(path))
    except (ValueError, RecursionError):
        raise CloudCredentialsMissing from None
    if not isinstance(parsed, dict):
        raise CloudCredentialsMissing
    return parsed


def load_key(path: str) -> ServiceAccountKey:
    """Read and validate a service-account key file; ``CloudCredentialsMissing`` if unusable."""
    data = _load_json(path)
    fields = [data.get(k) for k in ("client_email", "private_key_id", "private_key")]
    email, key_id, pem = fields
    if not (isinstance(email, str) and isinstance(key_id, str) and isinstance(pem, str)):
        raise CloudCredentialsMissing
    if not (email and key_id and pem):
        raise CloudCredentialsMissing
    if (
        data.get("token_uri") != TOKEN_URI
        or data.get("type", "service_account") != "service_account"
    ):
        raise CloudCredentialsMissing
    try:
        key = serialization.load_pem_private_key(pem.encode("utf-8"), password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        raise CloudCredentialsMissing from None
    if not isinstance(key, rsa.RSAPrivateKey):
        raise CloudCredentialsMissing
    return ServiceAccountKey(email, key_id, key)


def sign_assertion(key: ServiceAccountKey, now: int) -> str:
    """The RS256 JWT bearer assertion for Google's token endpoint."""
    header = {"alg": "RS256", "typ": "JWT", "kid": key.private_key_id}
    issued = now - CLOCK_SKEW_S
    claims = {
        "iss": key.client_email,
        "scope": SCOPE,
        "aud": TOKEN_URI,
        "iat": issued,
        "exp": issued + ASSERTION_LIFETIME_S,
    }
    signing_input = ".".join(
        _b64(json.dumps(part, separators=(",", ":")).encode("utf-8")) for part in (header, claims)
    )
    try:
        signature = key.private_key.sign(
            signing_input.encode("ascii"), padding.PKCS1v15(), hashes.SHA256()
        )
    except (ValueError, TypeError, UnsupportedAlgorithm):
        raise CloudAuthFailed from None
    return f"{signing_input}.{_b64(signature)}"


def _verify_project(http: HttpClient, access_token: str, pinned_id: str) -> None:
    status, body = request_json(
        http, "GET", PROJECT_URL.format(id=pinned_id), headers=bearer(access_token)
    )
    if status == 200:
        if body.get("projectId") == pinned_id:
            return
        raise CloudIdentityMismatch
    if status == 404:
        raise CloudIdentityMismatch
    if status == 403:
        raise CloudPermissionDenied
    if status == 401:
        raise CloudAuthFailed
    raise CloudTokenFailed


def mint_token(asset_id: str, pinned_id: str, now: Clock = time.time) -> dict[str, SecretStr]:
    """``{"gcp_token": ...}`` for the pinned project; the private key never leaves here."""
    http = make_http(GCP_BROKER_HOSTS)
    key = load_key(read_secret(asset_id, "gcp_service_account_key"))
    assertion = sign_assertion(key, int(now()))
    answer = post_token_form(http, TOKEN_URI, {"grant_type": JWT_GRANT, "assertion": assertion})
    access_token, expires_at = read_token(answer, now)
    _verify_project(http, access_token, pinned_id)
    document = {
        "access_token": access_token,
        "expires_at": expires_at,
        "scope": SCOPE,
        "project_id": pinned_id,
    }
    return {"gcp_token": SecretStr(json.dumps(document))}
