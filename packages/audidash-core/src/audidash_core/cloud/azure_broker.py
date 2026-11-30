"""Azure: a service principal (client credentials) in, ARM and Graph bearer tokens out.

The client secret is read from the keyring only here and sent only to
``login.microsoftonline.com``. The ARM token is verified against the pinned subscription before
anything is returned; the Graph token is requested only when a manifest asks for it.
"""

import base64
import binascii
import json
import re
import time
from collections.abc import Collection

from audidash_sdk.http import AZURE_BROKER_HOSTS, HttpClient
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

LOGIN_URL = "https://login.microsoftonline.com"
ARM_SCOPE = "https://management.azure.com/.default"
GRAPH_SCOPE = "https://graph.microsoft.com/.default"
SUBSCRIPTION_URL = "https://management.azure.com/subscriptions/{id}?api-version=2022-12-01"
_TENANT = re.compile(
    r"(?:[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"
    r"|(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63})"
)
_GUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")


def _tenant(value: str) -> str:
    """A GUID or a domain name; anything else could alter the token URL."""
    if not _TENANT.fullmatch(value):
        raise CloudCredentialsMissing
    return value


def _token(
    http: HttpClient, url: str, client_id: str, client_secret: str, scope: str, now: Clock
) -> tuple[str, int]:
    form = {
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": client_secret,
        "scope": scope,
    }
    return read_token(post_token_form(http, url, form), now)


def _tid_claim(arm_token: str) -> str:
    """The tenant GUID of an ARM token (its ``tid`` claim).

    The token came from Azure AD over TLS, so the payload is read without verifying the
    signature; it is only used to learn which tenant the domain name resolved to.
    """
    parts = arm_token.split(".")
    if len(parts) != 3:
        raise CloudTokenFailed
    try:
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (ValueError, binascii.Error):
        raise CloudTokenFailed from None
    tid = payload.get("tid") if isinstance(payload, dict) else None
    if not isinstance(tid, str) or not _GUID.fullmatch(tid):
        raise CloudTokenFailed
    return tid


def _verify_subscription(http: HttpClient, arm_token: str, pinned_id: str, tenant: str) -> None:
    """The ARM token must see the pinned subscription AND it must live in the stored tenant."""
    status, body = request_json(
        http, "GET", SUBSCRIPTION_URL.format(id=pinned_id), headers=bearer(arm_token)
    )
    if status == 404:
        raise CloudIdentityMismatch
    if status == 403:
        raise CloudPermissionDenied
    if status == 401:
        raise CloudAuthFailed
    if status != 200:
        raise CloudTokenFailed
    found, owner = body.get("subscriptionId"), body.get("tenantId")
    expected = tenant if _GUID.fullmatch(tenant) else _tid_claim(arm_token)
    same_subscription = isinstance(found, str) and found.lower() == pinned_id.lower()
    same_tenant = isinstance(owner, str) and owner.lower() == expected.lower()
    if not (same_subscription and same_tenant):
        raise CloudIdentityMismatch


def _document(token: str, expires_at: int, scope: str, subscription: str | None) -> SecretStr:
    body: dict[str, object] = {"access_token": token, "expires_at": expires_at, "scope": scope}
    if subscription is not None:
        body["subscription_id"] = subscription
    return SecretStr(json.dumps(body))


def mint_tokens(
    asset_id: str, pinned_id: str, needs: Collection[str], now: Clock = time.time
) -> dict[str, SecretStr]:
    """The ``azure_arm_token`` / ``azure_graph_token`` in ``needs`` for the pinned subscription.

    The ARM token is always obtained (it proves the identity) but is returned only if wanted;
    the Graph token is requested only after the subscription and its tenant were verified.
    """
    http = make_http(AZURE_BROKER_HOSTS)
    tenant = _tenant(read_secret(asset_id, "azure_tenant_id"))
    client_id = read_secret(asset_id, "azure_client_id")
    client_secret = read_secret(asset_id, "azure_client_secret")
    url = f"{LOGIN_URL}/{tenant}/oauth2/v2.0/token"
    arm, arm_expires = _token(http, url, client_id, client_secret, ARM_SCOPE, now)
    _verify_subscription(http, arm, pinned_id, tenant)
    minted: dict[str, SecretStr] = {}
    if "azure_arm_token" in needs:
        minted["azure_arm_token"] = _document(arm, arm_expires, ARM_SCOPE, pinned_id)
    if "azure_graph_token" in needs:
        graph, graph_expires = _token(http, url, client_id, client_secret, GRAPH_SCOPE, now)
        minted["azure_graph_token"] = _document(graph, graph_expires, GRAPH_SCOPE, None)
    return minted
