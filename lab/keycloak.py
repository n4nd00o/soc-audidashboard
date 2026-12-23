"""Keycloak of the lab: one realm, four people, and an ID token that proves the second factor."""

from __future__ import annotations

import json
from typing import Any

import httpx

from lab.state import Lab, Person
from lab.web import IDP, PANEL

REALM = "audidash"
CLIENT = "audidash"
ISSUER = f"{IDP}/realms/{REALM}"
# Execution of the browser flow -> what it proves, as RFC 8176 names it.
_REFERENCES = {"auth-username-password-form": "pwd", "auth-otp-form": "otp"}


def _user(person: Person) -> dict[str, Any]:
    credentials: list[dict[str, Any]] = [
        {"type": "password", "value": person.password, "temporary": False}
    ]
    if person.second_factor:
        kind = {"subType": "totp", "digits": 6, "counter": 0, "period": 30,
                "algorithm": "HmacSHA1", "secretEncoding": "BASE32"}  # fmt: skip
        credentials.append(
            {
                "type": "otp",
                "secretData": json.dumps({"value": person.totp_secret}),
                "credentialData": json.dumps(kind),
            }
        )
    return {
        "username": person.username,
        "enabled": True,
        "email": f"{person.username}@lab.test",
        "emailVerified": True,
        "firstName": person.username.capitalize(),
        "lastName": "do Laboratório",
        "groups": [f"/{person.group}"] if person.group else [],
        "credentials": credentials,
    }


def _mapper(name: str, kind: str, **config: str) -> dict[str, Any]:
    return {
        "name": name,
        "protocol": "openid-connect",
        "protocolMapper": kind,
        "config": {"id.token.claim": "true", **config},
    }


def realm(lab: Lab) -> dict[str, Any]:
    groups = _mapper("groups", "oidc-group-membership-mapper", **{"claim.name": "groups",
                     "full.path": "false"})  # fmt: skip
    client = {
        "clientId": CLIENT,
        "secret": lab.client_secret,
        "protocol": "openid-connect",
        "publicClient": False,
        "standardFlowEnabled": True,
        "redirectUris": [f"{PANEL}/login/sso/callback"],
        "protocolMappers": [groups, _mapper("amr", "oidc-amr-mapper")],
    }
    return {
        "realm": REALM,
        "displayName": "Empresa do laboratório",
        "enabled": True,
        "groups": [{"name": name} for name in ("audidash-admins", "audidash-analysts")],
        "users": [_user(person) for person in lab.people],
        "clients": [client],
    }


def configure(http: httpx.Client, lab: Lab) -> None:
    """Create the realm if it is not there, then say what each step of its login proves."""
    form = {"grant_type": "password", "client_id": "admin-cli", "username": "admin",
            "password": lab.keycloak_password}  # fmt: skip
    answer = http.post(f"{IDP}/realms/master/protocol/openid-connect/token", data=form)
    answer.raise_for_status()
    token = answer.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    created = http.post(f"{IDP}/admin/realms", json=realm(lab), headers=headers)
    if created.status_code != 409:  # 409: an earlier `up` got at least this far
        created.raise_for_status()
    base = f"{IDP}/admin/realms/{REALM}/authentication"
    steps = http.get(f"{base}/flows/browser/executions", headers=headers)
    steps.raise_for_status()
    for step in steps.json():
        proof = _REFERENCES.get(step.get("providerId", ""))
        if proof is None or step.get("authenticationConfig"):
            continue
        config = {"default.reference.value": proof, "default.reference.maxAge": "3600"}
        http.post(
            f"{base}/executions/{step['id']}/config",
            json={"alias": proof, "config": config},
            headers=headers,
        ).raise_for_status()
