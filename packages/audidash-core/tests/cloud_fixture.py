"""Re-exports the SDK's local HTTPS server fixtures for the broker tests."""

import sys
from pathlib import Path

_SDK_TESTS = str(Path(__file__).resolve().parents[2] / "audidash-sdk" / "tests")
if _SDK_TESTS not in sys.path:
    sys.path.append(_SDK_TESTS)

import pytest  # noqa: E402
from audidash_sdk.errors import TransportError  # noqa: E402
from audidash_sdk.http import HttpClient  # noqa: E402
from tls_fixture import FakeServer, Reply, Seen, fixture_mode, tls_server  # noqa: E402

__all__ = ["FakeServer", "Reply", "Seen", "fixture_mode", "tls_server", "unreachable"]


def unreachable(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every request of the restricted HTTP client fails at once, as a dead network would."""

    def refuse(*_args: object, **_kwargs: object) -> None:
        raise TransportError("network unreachable")

    monkeypatch.setattr(HttpClient, "request", refuse)
    monkeypatch.setattr("audidash_sdk.aws.MAX_ATTEMPTS", 1)
