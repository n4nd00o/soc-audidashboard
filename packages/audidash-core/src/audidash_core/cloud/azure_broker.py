"""Azure: a service principal (client credentials) in, ARM and Graph bearer tokens out.

The client secret is read from the keyring only here and sent only to
``login.microsoftonline.com``. The ARM token is verified against the pinned subscription before
anything is returned; the Graph token is requested only when a manifest asks for it.
"""

import json
import re
from collections.abc import Collection

from audidash_sdk.http import AZURE_BROKER_HOSTS, HttpClient
from pydantic import SecretStr

from audidash_core.cloud._common import (
    TOKEN_TIMEOUT_S,
    TOKEN_TOTAL_TIMEOUT_S,
    bearer,
    post_token_form,
    read_secret,
    read_token,
    request_json,
)
from audidash_core.cloud.errors import (
    CloudAuthFailed,
    CloudCredentialsMissing,
    CloudIdentityMismatch,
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
_SUBSCRIPTION_GONE = frozenset({403, 404})


def _tenant(value: str) -> str:
    """A GUID or a domain name; anything else could alter the token URL."""
    if not _TENANT.fullmatch(value):
        raise CloudCredentialsMissing
    return value


def _token(
    http: HttpClient, url: str, client_id: str, client_secret: str, scope: str
) -> tuple[str, int]:
    form = {
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": client_secret,
        "scope": scope,
    }
    return read_token(post_token_form(http, url, form))


def _verify_subscription(http: HttpClient, arm_token: str, pinned_id: str) -> None:
    status, body = request_json(
        http, "GET", SUBSCRIPTION_URL.format(id=pinned_id), headers=bearer(arm_token)
    )
    if status == 200:
        found = body.get("subscriptionId")
        if isinstance(found, str) and found.lower() == pinned_id.lower():
            return
        raise CloudIdentityMismatch
    if status in _SUBSCRIPTION_GONE:
        raise CloudIdentityMismatch
    if status == 401:
        raise CloudAuthFailed
    raise CloudTokenFailed


def _document(token: str, expires_at: int, scope: str, subscription: str | None) -> SecretStr:
    body: dict[str, object] = {"access_token": token, "expires_at": expires_at, "scope": scope}
    if subscription is not None:
        body["subscription_id"] = subscription
    return SecretStr(json.dumps(body))


def mint_tokens(asset_id: str, pinned_id: str, needs: Collection[str]) -> dict[str, SecretStr]:
    """The ``azure_arm_token`` / ``azure_graph_token`` in ``needs`` for the pinned subscription.

    The ARM token is always obtained (it proves the identity) but is returned only if wanted.
    """
    tenant = _tenant(read_secret(asset_id, "azure_tenant_id"))
    client_id = read_secret(asset_id, "azure_client_id")
    client_secret = read_secret(asset_id, "azure_client_secret")
    http = HttpClient(
        AZURE_BROKER_HOSTS, timeout=TOKEN_TIMEOUT_S, total_timeout=TOKEN_TOTAL_TIMEOUT_S
    )
    url = f"{LOGIN_URL}/{tenant}/oauth2/v2.0/token"
    arm, arm_expires = _token(http, url, client_id, client_secret, ARM_SCOPE)
    _verify_subscription(http, arm, pinned_id)
    minted: dict[str, SecretStr] = {}
    if "azure_arm_token" in needs:
        minted["azure_arm_token"] = _document(arm, arm_expires, ARM_SCOPE, pinned_id)
    if "azure_graph_token" in needs:
        graph, graph_expires = _token(http, url, client_id, client_secret, GRAPH_SCOPE)
        minted["azure_graph_token"] = _document(graph, graph_expires, GRAPH_SCOPE, None)
    return minted
