"""Property-based fuzzing of the parsers that read data from outside (Hypothesis)."""

from __future__ import annotations

import contextlib
from pathlib import Path

import pytest
from audidash_core import sanitizer
from audidash_core.client import invite
from audidash_core.manifest import ManifestError, parse_manifest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

FUZZ = settings(max_examples=400, deadline=None, suppress_health_check=[HealthCheck.too_slow])
SECRETS = st.sampled_from(
    [
        "AKIA" + "B" * 16,
        "123.456.789-09",
        "Bearer abcdefghijklmnop",
        "ana@corp.com.br",
        "https://user:pw@host/x",
        "eyJhbGciOi.eyJzdWIiOi.c2lnbmF0dXJl",
    ]  # fmt: skip
)


@FUZZ
@given(st.text(max_size=3000))
def test_redact_never_fails_and_is_stable(text: str) -> None:
    once = sanitizer.redact(text)
    assert isinstance(once, str)
    assert sanitizer.redact(once) == once


@FUZZ
@given(st.text(max_size=200), SECRETS, st.text(max_size=200))
def test_a_secret_never_survives_redaction(before: str, secret: str, after: str) -> None:
    redacted = sanitizer.redact(f"{before} {secret} {after}")
    assert secret not in redacted


@FUZZ
@given(st.text(max_size=5000))
def test_invite_decoding_fails_only_with_invite_error(text: str) -> None:
    with contextlib.suppress(invite.InviteError):
        invite.decode(text)


@FUZZ
@given(st.binary(max_size=4000))
def test_invite_decoding_of_arbitrary_payloads(payload: bytes) -> None:
    import base64

    text = invite.PREFIX + base64.urlsafe_b64encode(payload).decode().rstrip("=")
    with contextlib.suppress(invite.InviteError):
        invite.decode(text)


@FUZZ
@given(st.binary(max_size=4000))
def test_manifest_parsing_fails_only_with_manifest_error(data: bytes) -> None:
    with contextlib.suppress(ManifestError):
        parse_manifest(Path("fuzz-plugin"), data)


@FUZZ
@given(st.recursive(st.none() | st.booleans() | st.integers() | st.text(max_size=40),
                    lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=12), c,
                                                                        max_size=6),
                    max_leaves=30))  # fmt: skip
def test_manifest_parsing_of_arbitrary_yaml_shapes(value: object) -> None:
    import yaml

    try:
        parse_manifest(Path("fuzz-plugin"), yaml.safe_dump(value).encode())
    except ManifestError:
        pass
    except yaml.YAMLError:  # pragma: no cover - safe_dump output is always loadable
        pytest.fail("safe_dump produced unreadable YAML")
