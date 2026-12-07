"""The read-only gate of the AWS helpers (stdlib only).

It stops a plugin's mistake, not a hostile plugin (which could open its own connection): the
real boundary is an audited identity that can only read.
"""

import re
from collections.abc import Mapping

__all__ = ["check_broker_call", "check_read"]

# ``GetUser`` or, for ``X-Amz-Target``, ``Service_20131101.GetTrailStatus``.
_READ = re.compile(
    r"(?:[A-Za-z0-9_]+\.)*(?:(?:Get|List|Describe)[A-Z][A-Za-z0-9]*|GenerateCredentialReport)"
)
# Set by the client: as a parameter they would replace the action that was checked.
_RESERVED_PARAMS = frozenset({"action", "version"})
_BROKER_ACTIONS = frozenset({"AssumeRole", "GetCallerIdentity", "GetSessionToken"})


def check_params(params: Mapping[str, str]) -> None:
    if any(name.lower() in _RESERVED_PARAMS for name in params):
        raise ValueError("read-only: Action and Version cannot be passed as parameters")


def check_read(action: str, params: Mapping[str, str] | None = None) -> None:
    """ValueError unless ``action`` is Get*, List*, Describe* or ``GenerateCredentialReport``
    (which only asks IAM to refresh the report that ``GetCredentialReport`` reads)."""
    if not _READ.fullmatch(action):
        raise ValueError("AWS action is not on the read-only allowlist")
    check_params(params or {})


def check_broker_call(service: str, action: str, params: Mapping[str, str]) -> None:
    """ValueError unless this is one of the token broker's own STS calls."""
    if service != "sts" or action not in _BROKER_ACTIONS:
        raise ValueError("aws_query is limited to the token broker's STS calls")
    check_params(params)
