"""Typed, secret-free failures of the token broker.

Every message is fixed text plus, at most, the provider's error code after a strict character
filter: a provider message, a token or a key can never reach an exception, a log line or a
``repr``. ``reason`` is the run reason (see ``audidash_core.messages``) the façade reports.
"""

import re

_CODE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def safe_code(raw: object) -> str | None:
    """``raw`` when it looks like a provider error code (e.g. ``InvalidClientTokenId``)."""
    return raw if isinstance(raw, str) and _CODE.fullmatch(raw) else None


class BrokerError(Exception):
    """Base class: ``reason`` is the stable run reason, ``code`` the provider's error code."""

    reason = "cloud_token_failed"

    def __init__(self, code: str | None = None) -> None:
        self.code = safe_code(code)
        super().__init__(self.reason + (f": {self.code}" if self.code else ""))


class CloudAuthFailed(BrokerError):
    """The provider rejected the stored credentials."""

    reason = "cloud_auth_failed"


class CloudTokenFailed(BrokerError):
    """No usable token could be obtained (network, provider failure, malformed answer)."""

    reason = "cloud_token_failed"


class CloudIdentityMismatch(BrokerError):
    """The credentials belong to another account than the one pinned for the asset."""

    reason = "cloud_identity_mismatch"


class CloudPermissionDenied(BrokerError):
    """The credentials are valid but may not verify the pinned account."""

    reason = "cloud_permission_denied"


class CloudCredentialsMissing(BrokerError):
    """A stored credential the provider needs is absent or unusable."""

    reason = "cloud_credentials_missing"


class UnsupportedCredential(ValueError):
    """``broker`` was asked for a credential its provider does not mint (a caller bug)."""
