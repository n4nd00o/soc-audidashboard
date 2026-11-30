"""AWS: long-term keys (optionally a role) in, a 15-minute ``aws_session`` out.

The keys are read from the keyring only here, used to sign STS ``GetSessionToken`` or
``AssumeRole``, and never returned. ``GetCallerIdentity`` with the temporary credentials must
answer the pinned account id, or nothing is returned.
"""

import json
import re
import secrets
import time
import xml.etree.ElementTree as ET  # noqa: S405  # nosec B405
from collections.abc import Sequence
from datetime import UTC, datetime

from audidash_sdk._aws_errors import AwsAccessDenied, AwsError, AwsSignatureMismatch
from audidash_sdk.aws import AwsSession, aws_query
from audidash_sdk.errors import CloudHttpError, CredentialError
from audidash_sdk.http import AWS_HOSTS, HttpClient
from pydantic import SecretStr

from audidash_core.cloud._common import (
    MIN_TOKEN_LEFT_S,
    Clock,
    make_http,
    read_optional,
    read_secret,
)
from audidash_core.cloud.errors import (
    CloudAuthFailed,
    CloudCredentialsMissing,
    CloudIdentityMismatch,
    CloudTokenFailed,
)

STS_HOST = "sts.amazonaws.com"
STS_REGION = "us-east-1"
STS_VERSION = "2011-06-15"
SESSION_SECONDS = 900
_AUTH_CODES = frozenset({"InvalidClientTokenId", "SignatureDoesNotMatch", "AccessDenied"})
_ROLE_ARN = re.compile(r"arn:aws:iam::[0-9]{12}:role/[\w+=,.@/-]{1,512}")
_EXTERNAL_ID_CHARS = range(2, 1225)  # AWS: 2 to 1224 characters
_FIELDS = ("AccessKeyId", "SecretAccessKey", "SessionToken", "Expiration")


def _sts(
    http: HttpClient, session: AwsSession, action: str, params: dict[str, str], now: Clock
) -> ET.Element:
    def moment() -> datetime:
        return datetime.fromtimestamp(now(), UTC)

    try:
        return aws_query(
            session,
            "sts",
            STS_REGION,
            action,
            params,
            STS_VERSION,
            host=STS_HOST,
            http=http,
            now=moment,
        )
    except (AwsAccessDenied, AwsSignatureMismatch) as exc:
        raise CloudAuthFailed(exc.code) from None
    except AwsError as exc:
        if exc.code in _AUTH_CODES:
            raise CloudAuthFailed(exc.code) from None
        raise CloudTokenFailed(exc.code) from None
    except (CloudHttpError, CredentialError, ValueError):
        raise CloudTokenFailed from None


def _temporary(root: ET.Element, regions: Sequence[str], now: Clock) -> tuple[AwsSession, int]:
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
    if expires_at.timestamp() < now() + MIN_TOKEN_LEFT_S:
        raise CloudTokenFailed
    return AwsSession(key, secret, token, tuple(regions)), int(expires_at.timestamp())


def _role_arn(asset_id: str) -> str | None:
    """The role to assume; an empty value is unset, a malformed one is refused."""
    role_arn = read_optional(asset_id, "aws_role_arn")
    if role_arn is not None and not _ROLE_ARN.fullmatch(role_arn):
        raise CloudCredentialsMissing
    return role_arn


def _assume_params(asset_id: str, role_arn: str) -> dict[str, str]:
    params = {
        "RoleArn": role_arn,
        "RoleSessionName": f"audidash-{secrets.token_hex(8)}",
        "DurationSeconds": str(SESSION_SECONDS),
    }
    external_id = read_optional(asset_id, "aws_external_id")
    if external_id is None:
        return params
    if len(external_id) not in _EXTERNAL_ID_CHARS:
        raise CloudCredentialsMissing
    return {**params, "ExternalId": external_id}


def mint_session(
    asset_id: str, pinned_id: str, regions: Sequence[str], now: Clock = time.time
) -> dict[str, SecretStr]:
    """``{"aws_session": ...}`` for the pinned account; the long-term keys never leave here."""
    http = make_http(AWS_HOSTS)
    longterm = AwsSession(
        read_secret(asset_id, "aws_access_key_id"), read_secret(asset_id, "aws_secret_access_key")
    )
    role_arn = _role_arn(asset_id)
    if role_arn:
        root = _sts(http, longterm, "AssumeRole", _assume_params(asset_id, role_arn), now)
    else:
        params = {"DurationSeconds": str(SESSION_SECONDS)}
        root = _sts(http, longterm, "GetSessionToken", params, now)
    session, expires_at = _temporary(root, regions, now)
    account = _sts(http, session, "GetCallerIdentity", {}, now).findtext(".//Account")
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
