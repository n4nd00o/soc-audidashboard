"""Enrolment invite: the devices page's one-text alternative to the ``audidash enroll`` command.

Format ``audidash-invite:v1:<base64url(JSON)>``, decoded by ``audidash_core.client.invite``
(a shared test vector keeps both sides in step). It carries the token, so it is shown once,
never logged or audited.
"""

from __future__ import annotations

import base64
import json

PREFIX = "audidash-invite:v1:"
MAX_LENGTH = 4096  # what the client accepts (audidash_core.client.invite.MAX_LENGTH)


def encode(*, dashboard: str, api: str, ca_sha256: str, token: str, name: str, expires: str) -> str:
    fields = {
        "api": api,
        "ca_sha256": ca_sha256,
        "dashboard": dashboard,
        "expires": expires,
        "name": name,
        "token": token,
    }
    raw = json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return PREFIX + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
