"""WinRM / PowerShell remoting transport (pypsrp): HTTPS only, verified certificate.

Refused with ``WinrmInsecureRefused`` (reason ``winrm_insecure_refused``): plain HTTP, any
authentication but ``negotiate`` / ``kerberos`` (so no Basic, no CredSSP), and disabled
certificate validation. The server certificate is verified against an explicit CA bundle file
(never one named by ``REQUESTS_CA_BUNDLE`` / ``CURL_CA_BUNDLE``), or against the PEM pinned in
``RemoteTarget.winrm_ca_pem`` (written to a private temp directory for the run). Proxy
environment variables are ignored.

``negotiate`` may fall back to NTLM, but always inside HTTPS with a verified certificate;
``kerberos`` is the strict option. On Linux/macOS it needs the optional ``gssapi`` package, which
the app does not bundle (``WinrmKerberosUnavailable`` otherwise).

PowerShell plugin contract. The script text is invoked as a script block and receives the run's
JSON through the single parameter ``-PayloadJson`` (a string). It is passed as a PSRP parameter,
never concatenated into the script, so no payload content can become code. A plugin begins::

    param([string]$PayloadJson)

and writes its result JSON to the output stream (``Write-Output``). Output objects are rendered
as text, one per line; the error stream is the stderr. A terminating error is exit status 1.
Privilege elevation is not supported (the manifest rejects it). Nothing is written to the target.
Connecting blocks up to its timeout (the cancel event is checked right after it): callers run a
transport in a worker thread. This transport is covered by mocked tests only: no Windows Server
is available in CI.
"""

import contextlib
import importlib.util
import math
import os
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Mapping
from concurrent.futures import Future, wait
from dataclasses import dataclass, field
from pathlib import Path
from ssl import get_default_verify_paths

import certifi
from pydantic import SecretStr
from pypsrp.complex_objects import PSInvocationState
from pypsrp.exceptions import AuthenticationError, WinRMError, WinRMTransportError
from pypsrp.powershell import PowerShell, RunspacePool
from pypsrp.wsman import WSMan
from spnego.exceptions import SpnegoError

from audidash_core.client.config import write_private
from audidash_core.manifest import Runtime
from audidash_core.remote import (
    RemoteAuthError,
    RemoteConnectError,
    RemoteCredentialsMissing,
    RemoteError,
    RemoteOutput,
    RemoteRequest,
    WinrmInsecureRefused,
    WinrmKerberosUnavailable,
)
from audidash_core.remote.target import RemoteTarget

PAYLOAD_PARAMETER = "PayloadJson"
ALLOWED_AUTH = ("negotiate", "kerberos")
_MAX_CONNECT_S = 30
_OPERATION_TIMEOUT_S = 2  # one poll lasts at most this long: the cancel latency
_READ_TIMEOUT_S = 10  # must exceed the operation timeout; bounds a stuck read
_ABANDON_GRACE_S = _READ_TIMEOUT_S + 5.0  # one request may still be waiting for its answer
_WAIT_S = 0.1
_STDERR_HARD_FACTOR = 4  # past this many times the stderr cap the pipeline is stopped
_UNAUTHORIZED = (401, 403)
_NL = bytes([10])


@dataclass
class _Collected:
    stdout: bytearray = field(default_factory=bytearray)
    stderr: bytearray = field(default_factory=bytearray)
    seen: int = 0
    errors_seen: int = 0
    stderr_total: int = 0
    stdout_truncated: bool = False


def _map_error(exc: BaseException) -> RemoteError:
    """A safe error for a pypsrp/spnego/socket failure: never the library's message."""
    unauthorized = isinstance(exc, AuthenticationError | SpnegoError) or (
        isinstance(exc, WinRMTransportError) and getattr(exc, "code", None) in _UNAUTHORIZED
    )
    if unauthorized:
        return RemoteAuthError("the target rejected the WinRM credentials")
    return RemoteConnectError(f"winrm connection failed: {type(exc).__name__}")


def _kerberos_available() -> bool:
    """Windows uses SSPI; elsewhere Kerberos needs the optional ``gssapi`` package."""
    return sys.platform == "win32" or importlib.util.find_spec("gssapi") is not None


def default_ca_bundle() -> str:
    """The trust anchors for a target without a pinned PEM: an explicit file, never the env.

    The OpenSSL default file when the platform has one, else certifi's bundle. A private or
    enterprise CA must be pinned with ``RemoteTarget.winrm_ca_pem``.
    """
    cafile = get_default_verify_paths().cafile
    return cafile if cafile and os.path.isfile(cafile) else certifi.where()


class WinrmTransport:
    """Runs a PowerShell script on a Windows target over PSRP (HTTPS)."""

    def __init__(
        self,
        target: RemoteTarget,
        secrets: Mapping[str, SecretStr],
        *,
        auth: str | None = None,
        ssl: bool = True,
        verify_certificate: bool = True,
    ) -> None:
        if target.connection != "winrm":
            raise ValueError("WinrmTransport needs a winrm target")
        chosen = target.winrm_auth if auth is None else auth
        if ssl is not True or verify_certificate is not True or chosen not in ALLOWED_AUTH:
            raise WinrmInsecureRefused("WinRM needs HTTPS, a verified certificate and Negotiate")
        if chosen == "kerberos" and not _kerberos_available():
            raise WinrmKerberosUnavailable("kerberos needs the gssapi package on this system")
        password = secrets.get("winrm_password")
        self._password = password.get_secret_value() if password is not None else ""
        self._target, self._auth = target, chosen

    def __repr__(self) -> str:
        return f"WinrmTransport({self._target.user}@{self._target.host}:{self._target.port})"

    def run_script(
        self,
        request: RemoteRequest,
        *,
        timeout_s: float,
        cancel_event: threading.Event | None,
        max_stdout_bytes: int,
        max_stderr_bytes: int,
    ) -> RemoteOutput:
        if request.runtime is not Runtime.powershell:
            raise ValueError("the winrm transport runs powershell scripts only")
        if request.privilege != "user":
            raise ValueError("privilege elevation is not supported over winrm")
        script = request.script.decode("utf-8")  # ValueError for bytes that are not UTF-8 text
        payload = request.payload.decode("utf-8")
        if not self._password and self._auth != "kerberos":
            raise RemoteCredentialsMissing("no WinRM password is stored for this asset")
        if cancel_event is not None and cancel_event.is_set():
            return RemoteOutput(b"", b"", None, cancelled=True)
        deadline = time.monotonic() + timeout_s
        caps = (max_stdout_bytes, max_stderr_bytes)

        def work() -> RemoteOutput:
            # pypsrp/requests take a CA bundle path, not an SSLContext or cadata, so a pinned
            # PEM needs a file: private per-run directory, removed on every path.
            with tempfile.TemporaryDirectory(prefix="audidash-ca-") as private_dir:
                verify = self._ca_bundle(Path(private_dir))
                return self._invoke(script, payload, verify, deadline, cancel_event, caps)

        try:
            return _bounded(work, deadline, cancel_event)
        except (WinRMError, SpnegoError, OSError) as exc:
            raise _map_error(exc) from None

    def _ca_bundle(self, private_dir: Path) -> str:
        pem = self._target.winrm_ca_pem
        if pem is None:
            return default_ca_bundle()
        path = private_dir / "ca.pem"
        write_private(path, pem.encode("utf-8"))  # owner-only, inside the 0700 temp directory
        return str(path)

    def _invoke(
        self,
        script: str,
        payload: str,
        verify: str,
        deadline: float,
        cancel_event: threading.Event | None,
        caps: tuple[int, int],
    ) -> RemoteOutput:
        target = self._target
        wsman = WSMan(
            server=target.host,
            port=target.port,
            username=target.user,
            password=self._password or None,
            ssl=True,
            auth=self._auth,
            # A CA bundle path (requests ``verify``), or True for the default trust store.
            # An explicit path also stops REQUESTS_CA_BUNDLE / CURL_CA_BUNDLE from replacing it.
            cert_validation=verify,
            no_proxy=True,  # HTTP(S)_PROXY from the environment must not see the traffic
            connection_timeout=max(1, min(math.ceil(deadline - time.monotonic()), _MAX_CONNECT_S)),
            operation_timeout=_OPERATION_TIMEOUT_S,
            read_timeout=_READ_TIMEOUT_S,
        )
        pool = RunspacePool(wsman)
        try:
            pool.open()
            if cancel_event is not None and cancel_event.is_set():
                return RemoteOutput(b"", b"", None, cancelled=True)
            shell = PowerShell(pool)
            shell.add_script(script).add_parameter(PAYLOAD_PARAMETER, payload)
            return _run_pipeline(shell, deadline, cancel_event, caps)
        finally:
            with contextlib.suppress(Exception):  # best effort: the session may be gone
                pool.close()
            with contextlib.suppress(Exception):
                wsman.close()


def _bounded(
    work: Callable[[], RemoteOutput], deadline: float, cancel_event: threading.Event | None
) -> RemoteOutput:
    """Run ``work`` in a thread and stop waiting for it soon after the deadline or a cancel.

    ``work`` ends by itself in both cases, except when a hostile target keeps the library busy
    (it waits for messages without a limit). Then the thread is left behind: it is a daemon.
    """
    done: Future[RemoteOutput] = Future()

    def run() -> None:
        try:
            done.set_result(work())
        except BaseException as exc:  # noqa: BLE001 - handed to the caller below
            done.set_exception(exc)

    threading.Thread(target=run, daemon=True, name="winrm").start()
    stop_at: float | None = None
    while True:
        if wait([done], timeout=_WAIT_S).done:
            return done.result()  # or its exception, a timeout of the connection included
        cancelled = cancel_event is not None and cancel_event.is_set()
        now = time.monotonic()
        if stop_at is None and (cancelled or now >= deadline):
            stop_at = now + _ABANDON_GRACE_S
        if stop_at is not None and now >= stop_at:
            return RemoteOutput(b"", b"", None, cancelled=cancelled, timed_out=not cancelled)


def _take_output(shell: PowerShell, got: _Collected, cap: int) -> None:
    """Append the not yet seen output objects, as text lines, up to ``cap`` bytes."""
    for item in shell.output[got.seen :]:
        got.seen += 1
        line = (_NL if got.seen > 1 else b"") + str(item).encode("utf-8", "replace")
        room = cap - len(got.stdout)
        got.stdout += line[:room]
        got.stdout_truncated = got.stdout_truncated or len(line) > room


def _take_errors(shell: PowerShell, got: _Collected, cap: int) -> None:
    """Keep the stderr tail (``cap`` bytes) and count every byte the error stream produced."""
    for record in shell.streams.error[got.errors_seen :]:
        got.errors_seen += 1
        line = (_NL if got.errors_seen > 1 else b"") + str(record).encode("utf-8", "replace")
        got.stderr_total += len(line)
        got.stderr += line
        if len(got.stderr) > cap:
            del got.stderr[: len(got.stderr) - cap]


def _run_pipeline(
    shell: PowerShell, deadline: float, cancel_event: threading.Event | None, caps: tuple[int, int]
) -> RemoteOutput:
    got = _Collected()
    shell.begin_invoke()
    cancelled = timed_out = False
    while shell.state == PSInvocationState.RUNNING:
        shell.poll_invoke()
        _take_output(shell, got, caps[0])
        _take_errors(shell, got, caps[1])
        cancelled = cancel_event is not None and cancel_event.is_set()
        timed_out = time.monotonic() >= deadline
        flooded = got.stdout_truncated or got.stderr_total > caps[1] * _STDERR_HARD_FACTOR
        if (cancelled or timed_out or flooded) and shell.state == PSInvocationState.RUNNING:
            with contextlib.suppress(Exception):
                shell.stop()
            break
    _take_output(shell, got, caps[0])
    _take_errors(shell, got, caps[1])
    # Only a pipeline that did not finish by itself was cut short by timeout or cancel.
    unfinished = shell.state in (PSInvocationState.RUNNING, PSInvocationState.STOPPED)
    cancelled = cancelled and unfinished
    timed_out = timed_out and unfinished and not cancelled
    finished = shell.state in (PSInvocationState.COMPLETED, PSInvocationState.FAILED)
    status = (1 if shell.state == PSInvocationState.FAILED else 0) if finished else None
    return RemoteOutput(
        bytes(got.stdout),
        bytes(got.stderr),
        status,
        stdout_truncated=got.stdout_truncated,
        stderr_truncated=got.stderr_total > caps[1],
        timed_out=timed_out,
        cancelled=cancelled,
    )
