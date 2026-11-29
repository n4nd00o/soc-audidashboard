"""Reading the cloud credentials the core's token broker puts in the run payload.

The payload carries credentials as strings; a structured credential is its JSON object, and
a dict is accepted too. Error messages name the credential and never echo its content.
"""

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from audidash_sdk.errors import CredentialError

__all__ = [
    "CloudToken",
    "credential_dict",
    "optional_string",
    "string_field",
    "token_from_input",
]


def credential_dict(data: Mapping[str, Any], name: str) -> dict[str, Any]:
    """The credential ``name`` of the payload as a dict (CredentialError when unusable)."""
    credentials = data.get("credentials")
    value = credentials.get(name) if isinstance(credentials, Mapping) else None
    if isinstance(value, str) and value:
        try:
            value = json.loads(value)
        except ValueError:
            raise CredentialError(f"credential {name} is not valid JSON") from None
    if not isinstance(value, dict) or not value:
        raise CredentialError(f"credential {name} is missing or is not an object")
    return value


def string_field(value: Mapping[str, Any], key: str, name: str) -> str:
    """A required non-empty string field."""
    item = value.get(key)
    if not isinstance(item, str) or not item:
        raise CredentialError(f"credential {name}: field {key} is missing or not a string")
    return item


def optional_string(value: Mapping[str, Any], key: str, name: str) -> str | None:
    """A string field that may be absent or null."""
    item = value.get(key)
    if item is None:
        return None
    if not isinstance(item, str):
        raise CredentialError(f"credential {name}: field {key} is not a string")
    return item


@dataclass(frozen=True)
class CloudToken:
    """A short-lived bearer token. ``repr`` masks it; ``scope_id`` is the subscription or
    project the token was minted for (``subscription_id`` / ``project_id``)."""

    access_token: str = field(repr=False)
    expires_at: str | int | float
    scope: str
    scope_id: str | None = None

    def __repr__(self) -> str:
        return (
            f"CloudToken(access_token='***', expires_at={self.expires_at!r}, "
            f"scope={self.scope!r}, scope_id={self.scope_id!r})"
        )

    __str__ = __repr__


def token_from_input(data: Mapping[str, Any], name: str, id_key: str | None = None) -> CloudToken:
    """Parse ``azure_arm_token``, ``azure_graph_token`` or ``gcp_token`` (``id_key`` is
    ``subscription_id`` / ``project_id`` where the provider has one)."""
    value = credential_dict(data, name)
    token = string_field(value, "access_token", name)
    scope = string_field(value, "scope", name)
    expires = value.get("expires_at")
    if isinstance(expires, bool) or not isinstance(expires, str | int | float):
        raise CredentialError(f"credential {name}: field expires_at is missing or invalid")
    scope_id = string_field(value, id_key, name) if id_key else None
    return CloudToken(token, expires, scope, scope_id)
