"""Test doubles shared by the core, CLI and desktop test suites (never used at runtime)."""

from __future__ import annotations

import os

# Reason: the passthrough test double starts plugins with Popen (argv list, shell=False).
import subprocess  # nosec B404
import sys
import threading
import time
import warnings
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from keyring.backend import KeyringBackend
from keyring.errors import PasswordDeleteError

from audidash_core import sandbox
from audidash_core.manifest import Runtime
from audidash_core.proc import ChildProcess, isolation_kwargs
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


class PassthroughSandbox:
    """A stand-in sandbox that isolates nothing, for tests of the code above the sandbox.

    Installed only where the system has no sandbox (Linux and macOS until they get one) or, on
    Windows, for tests whose targets are on loopback when the AppContainer is not exempted. The
    tests of the sandbox itself never use it.
    """

    name = "passthrough"
    protects_keyring = False

    def loopback_allowed(self) -> bool:
        return True

    def exempt_loopback(self) -> bool:
        return True

    def interpreter(self, runtime: Runtime, exe: Path) -> Path:
        return exe

    def spawn(
        self,
        argv: Sequence[str],
        *,
        allowed_read: Sequence[Path],
        allowed_write: Sequence[Path],
        cwd: Path,
        env: Mapping[str, str],
        job: int | None,
        loopback: bool = False,
    ) -> ChildProcess:
        # Reason: test double; argv list, shell=False, same as ProcessGroup.spawn.
        return subprocess.Popen(  # noqa: S603  # nosec B603
            list(argv),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=cwd,
            env=dict(env),
            **isolation_kwargs(),
        )


_REQUIRE_SANDBOX_ENV = "AUDIDASH_REQUIRE_SANDBOX"


def prepare_sandbox_for_tests(factory: Any, monkeypatch: Any) -> None:
    """Autouse setup: runtime copies in the session folder; a stand-in where there is no sandbox.

    ``factory`` is a ``pytest.TempPathFactory`` and ``monkeypatch`` a ``pytest.MonkeyPatch``
    (typed loosely: pytest is not a runtime dependency).
    """
    if sys.platform == "win32":
        from audidash_core.sandbox import windows  # noqa: PLC0415 - Windows only

        cache = Path(factory.getbasetemp()) / "sandbox-runtimes"
        monkeypatch.setattr(windows, "default_runtime_cache", lambda: cache)
    if sandbox.current() is None:
        if os.environ.get(_REQUIRE_SANDBOX_ENV) == "1":
            reasons = "; ".join(sandbox.detection_errors()) or "no backend for this system"
            raise AssertionError(
                f"{_REQUIRE_SANDBOX_ENV}=1 but this system has no sandbox: {reasons}"
            )
        monkeypatch.setattr(sandbox, "current", PassthroughSandbox)


def allow_loopback_targets(monkeypatch: Any) -> None:
    """For tests whose targets are 127.0.0.1: reach them even where the sandbox blocks loopback.

    Without the exemption (``audidash sandbox allow-loopback``, as an administrator) the run uses
    :class:`PassthroughSandbox`, with a warning; where ``AUDIDASH_REQUIRE_SANDBOX=1`` (CI) it
    fails instead, so CI always runs these plugins contained.
    """
    backend = sandbox.current()
    if backend is None or backend.loopback_allowed():
        return
    if os.environ.get(_REQUIRE_SANDBOX_ENV) == "1":
        raise AssertionError(
            f"{_REQUIRE_SANDBOX_ENV}=1 but the {backend.name} sandbox blocks loopback: "
            "run `audidash sandbox allow-loopback` as an administrator first"
        )
    warnings.warn(
        f"{backend.name} blocks loopback here; running loopback tests without isolation "
        "(run `audidash sandbox allow-loopback` as an administrator to contain them)",
        stacklevel=2,
    )
    monkeypatch.setattr(sandbox, "current", PassthroughSandbox)
