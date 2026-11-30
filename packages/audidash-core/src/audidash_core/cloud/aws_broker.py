"""AWS: long-term keys (optionally a role) in, a 15-minute ``aws_session`` out.

The keys are read from the keyring only here, used to sign STS ``GetSessionToken`` or
``AssumeRole``, and never returned. ``GetCallerIdentity`` with the temporary credentials must
answer the pinned account id, or nothing is returned.
"""

import json
import secrets
import xml.etree.ElementTree as ET  # noqa: S405  # nosec B405
from collections.abc import Sequence
from datetime import UTC, datetime

from audidash_sdk._aws_errors import AwsAccessDenied, AwsError, AwsSignatureMismatch
from audidash_sdk.aws import AwsSession, aws_query
from audidash_sdk.errors import CloudHttpError, CredentialError
from pydantic import SecretStr

from audidash_core.cloud._common import read_optional, read_secret
from audidash_core.cloud.errors import CloudAuthFailed, CloudIdentityMismatch, CloudTokenFailed

STS_HOST = "sts.amazonaws.com"
STS_REGION = "us-east-1"
STS_VERSION = "2011-06-15"
SESSION_SECONDS = 900
_AUTH_CODES = frozenset({"InvalidClientTokenId", "SignatureDoesNotMatch", "AccessDenied"})
_FIELDS = ("AccessKeyId", "SecretAccessKey", "SessionToken", "Expiration")


def _sts(session: AwsSession, action: str, params: dict[str, str]) -> ET.Element:
    try:
        return aws_query(session, "sts", STS_REGION, action, params, STS_VERSION, host=STS_HOST)
    except (AwsAccessDenied, AwsSignatureMismatch) as exc:
        raise CloudAuthFailed(exc.code) from None
    except AwsError as exc:
        if exc.code in _AUTH_CODES:
            raise CloudAuthFailed(exc.code) from None
        raise CloudTokenFailed(exc.code) from None
    except (CloudHttpError, CredentialError, ValueError):
        raise CloudTokenFailed from None


def _temporary(root: ET.Element, regions: Sequence[str]) -> tuple[AwsSession, int]:
    node = root.find(".//Credentials")
    found = {name: (node.findtext(name) if node is not None else None) for name in _FIELDS}
    key, secret, token, expiry = (found[name] for name in _FIELDS)
    if not (key and secret and token and expiry):
        raise CloudTokenFailed
    try:
        expires_at = datetime.fromisoformat(expiry.strip())
    except ValueError:
        raise CloudTokenFailed from None
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)
    if expires_at <= datetime.now(UTC):
        raise CloudTokenFailed
    return AwsSession(key, secret, token, tuple(regions)), int(expires_at.timestamp())


def _assume_params(asset_id: str, role_arn: str) -> dict[str, str]:
    params = {
        "RoleArn": role_arn,
        "RoleSessionName": f"audidash-{secrets.token_hex(8)}",
        "DurationSeconds": str(SESSION_SECONDS),
    }
    external_id = read_optional(asset_id, "aws_external_id")
    return {**params, "ExternalId": external_id} if external_id else params


def mint_session(asset_id: str, pinned_id: str, regions: Sequence[str]) -> dict[str, SecretStr]:
    """``{"aws_session": ...}`` for the pinned account; the long-term keys never leave here."""
    longterm = AwsSession(
        read_secret(asset_id, "aws_access_key_id"), read_secret(asset_id, "aws_secret_access_key")
    )
    role_arn = read_optional(asset_id, "aws_role_arn")
    if role_arn:
        root = _sts(longterm, "AssumeRole", _assume_params(asset_id, role_arn))
    else:
        root = _sts(longterm, "GetSessionToken", {"DurationSeconds": str(SESSION_SECONDS)})
    session, expires_at = _temporary(root, regions)
    account = _sts(session, "GetCallerIdentity", {}).findtext(".//Account")
    if account != pinned_id:
        raise CloudIdentityMismatch
    payload = {
        "access_key_id": session.access_key_id,
        "secret_access_key": session.secret_access_key,
        "session_token": session.session_token,
        "regions": list(regions),
        "expires_at": expires_at,
    }
    return {"aws_session": SecretStr(json.dumps(payload))}
