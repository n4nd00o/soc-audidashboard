"""Test doubles shared by the core, CLI and desktop test suites (never used at runtime)."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from keyring.backend import KeyringBackend
from keyring.errors import PasswordDeleteError

from audidash_core.remote import RemoteOutput, RemoteRequest


class InMemoryKeyring(KeyringBackend):
    """A keyring backend that keeps secrets in a dict; set ``fail_with`` to simulate errors."""

    priority = -1  # never chosen by keyring's auto-discovery; tests install it explicitly

    def __init__(self) -> None:
        super().__init__()  # type: ignore[no-untyped-call]
        self.store: dict[tuple[str, str], str] = {}
        self.fail_with: Exception | None = None
        self.delay_s = 0.0

    def _maybe_fail(self) -> None:
        if self.delay_s:
            time.sleep(self.delay_s)
        if self.fail_with is not None:
            raise self.fail_with

    def set_password(self, service: str, username: str, password: str) -> None:
        self._maybe_fail()
        self.store[(service, username)] = password

    def get_password(self, service: str, username: str) -> str | None:
        self._maybe_fail()
        return self.store.get((service, username))

    def delete_password(self, service: str, username: str) -> None:
        self._maybe_fail()
        try:
            del self.store[(service, username)]
        except KeyError:
            raise PasswordDeleteError("not found") from None


@dataclass(frozen=True)
class FakeCall:
    """One ``run_script`` invocation as the fake saw it."""

    request: RemoteRequest
    timeout_s: float
    cancel_event: threading.Event | None
    max_stdout_bytes: int
    max_stderr_bytes: int


class FakeTransport:
    """A ``RemoteTransport`` for tests: replies with canned output, a handler or an error."""

    def __init__(
        self,
        output: RemoteOutput | None = None,
        *,
        error: Exception | None = None,
        handler: Callable[[RemoteRequest], RemoteOutput] | None = None,
    ) -> None:
        self._output = output
        self._error = error
        self._handler = handler
        self.calls: list[FakeCall] = []

    def run_script(
        self,
        request: RemoteRequest,
        *,
        timeout_s: float,
        cancel_event: threading.Event | None,
        max_stdout_bytes: int,
        max_stderr_bytes: int,
    ) -> RemoteOutput:
        self.calls.append(
            FakeCall(request, timeout_s, cancel_event, max_stdout_bytes, max_stderr_bytes)
        )
        if self._error is not None:
            raise self._error
        if self._handler is not None:
            return self._handler(request)
        if self._output is None:
            raise AssertionError("FakeTransport has no output configured")
        return self._output
