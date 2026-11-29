"""WinRM / PowerShell remoting transport (pypsrp): HTTPS only, verified certificate.

Refused with ``WinrmInsecureRefused`` (reason ``winrm_insecure_refused``): plain HTTP, any
authentication but ``negotiate`` / ``kerberos`` (so no Basic, no CredSSP), and disabled
certificate validation. The server certificate is verified against the system CAs, or against
the PEM pinned in ``RemoteTarget.winrm_ca_pem`` (written to a private temp file for the run).

PowerShell plugin contract. The script text is invoked as a script block and receives the run's
JSON through the single parameter ``-PayloadJson`` (a string). It is passed as a PSRP parameter,
never concatenated into the script, so no payload content can become code. A plugin begins::

    param([string]$PayloadJson)

and writes its result JSON to the output stream (``Write-Output``). Output objects are rendered
as text, one per line; the error stream is the stderr. A terminating error is exit status 1.
Privilege elevation is not supported (the manifest rejects it). Nothing is written to the target.
This transport is covered by mocked tests only: no Windows Server is available in CI.
"""

import contextlib
import math
import os
import tempfile
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from pydantic import SecretStr
from pypsrp.complex_objects import PSInvocationState
from pypsrp.exceptions import AuthenticationError, WinRMError, WinRMTransportError
from pypsrp.powershell import PowerShell, RunspacePool
from pypsrp.wsman import WSMan
from spnego.exceptions import SpnegoError

from audidash_core.manifest import Runtime
from audidash_core.remote import (
    RemoteAuthError,
    RemoteConnectError,
    RemoteCredentialsMissing,
    RemoteError,
    RemoteOutput,
    RemoteRequest,
    WinrmInsecureRefused,
)
from audidash_core.remote.target import RemoteTarget

PAYLOAD_PARAMETER = "PayloadJson"
ALLOWED_AUTH = ("negotiate", "kerberos")
_MAX_CONNECT_S = 30
_OPERATION_TIMEOUT_S = 2  # one poll lasts at most this long: the cancel latency
_READ_TIMEOUT_S = 30
_UNAUTHORIZED = (401, 403)


@dataclass
class _Collected:
    stdout: bytearray = field(default_factory=bytearray)
    stderr: bytearray = field(default_factory=bytearray)
    seen: int = 0
    stdout_truncated: bool = False
    stderr_truncated: bool = False


def _map_error(exc: BaseException) -> RemoteError:
    """A safe error for a pypsrp/spnego/socket failure: never the library's message."""
    unauthorized = isinstance(exc, AuthenticationError | SpnegoError) or (
        isinstance(exc, WinRMTransportError) and getattr(exc, "code", None) in _UNAUTHORIZED
    )
    if unauthorized:
        return RemoteAuthError("the target rejected the WinRM credentials")
    return RemoteConnectError(f"winrm connection failed: {type(exc).__name__}")


class WinrmTransport:
    """Runs a PowerShell script on a Windows target over PSRP (HTTPS)."""

    def __init__(
        self,
        target: RemoteTarget,
        secrets: Mapping[str, SecretStr],
        *,
        auth: str = "negotiate",
        ssl: bool = True,
        verify_certificate: bool = True,
    ) -> None:
        if target.connection != "winrm":
            raise ValueError("WinrmTransport needs a winrm target")
        if ssl is not True or verify_certificate is not True or auth not in ALLOWED_AUTH:
            raise WinrmInsecureRefused("WinRM needs HTTPS, a verified certificate and Negotiate")
        password = secrets.get("winrm_password")
        self._password = password.get_secret_value() if password is not None else ""
        self._target, self._auth = target, auth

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
        ca_file = self._write_ca_file()
        try:
            return self._invoke(script, payload, ca_file, deadline, cancel_event, caps)
        except (WinRMError, SpnegoError, OSError) as exc:
            raise _map_error(exc) from None
        finally:
            if ca_file is not None:
                ca_file.unlink(missing_ok=True)

    def _write_ca_file(self) -> Path | None:
        pem = self._target.winrm_ca_pem
        if pem is None:
            return None
        handle, name = tempfile.mkstemp(suffix=".pem", prefix="audidash-ca-")  # mode 0600
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(pem)
        return Path(name)

    def _invoke(
        self,
        script: str,
        payload: str,
        ca_file: Path | None,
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
            # pypsrp's annotation says bool; it also takes a CA bundle path (requests ``verify``).
            cert_validation=True if ca_file is None else str(ca_file),  # type: ignore[arg-type]
            connection_timeout=max(1, min(math.ceil(deadline - time.monotonic()), _MAX_CONNECT_S)),
            operation_timeout=_OPERATION_TIMEOUT_S,
            read_timeout=_READ_TIMEOUT_S,
        )
        pool = RunspacePool(wsman)
        try:
            pool.open()
            shell = PowerShell(pool)
            shell.add_script(script).add_parameter(PAYLOAD_PARAMETER, payload)
            return _run_pipeline(shell, deadline, cancel_event, caps)
        finally:
            with contextlib.suppress(Exception):  # best effort: the session may be gone
                pool.close()
            with contextlib.suppress(Exception):
                wsman.close()


def _take_output(shell: PowerShell, got: _Collected, cap: int) -> None:
    """Append the not yet seen output objects, as text lines, up to ``cap`` bytes."""
    for item in shell.output[got.seen :]:
        got.seen += 1
        line = (b"\n" if got.seen > 1 else b"") + str(item).encode("utf-8", "replace")
        room = cap - len(got.stdout)
        got.stdout += line[:room]
        got.stdout_truncated = got.stdout_truncated or len(line) > room


def _error_text(shell: PowerShell, cap: int) -> tuple[bytes, bool]:
    text = "\n".join(str(record) for record in shell.streams.error).encode("utf-8", "replace")
    return text[-cap:] if cap else b"", len(text) > cap


def _run_pipeline(
    shell: PowerShell, deadline: float, cancel_event: threading.Event | None, caps: tuple[int, int]
) -> RemoteOutput:
    got = _Collected()
    shell.begin_invoke()
    cancelled = timed_out = False
    while shell.state == PSInvocationState.RUNNING:
        shell.poll_invoke()
        _take_output(shell, got, caps[0])
        cancelled = cancel_event is not None and cancel_event.is_set()
        timed_out = time.monotonic() >= deadline
        if (cancelled or timed_out or got.stdout_truncated) and (
            shell.state == PSInvocationState.RUNNING
        ):
            with contextlib.suppress(Exception):
                shell.stop()
            break
    _take_output(shell, got, caps[0])
    stderr, stderr_cut = _error_text(shell, caps[1])
    finished = shell.state in (PSInvocationState.COMPLETED, PSInvocationState.FAILED)
    status = None if not finished else (1 if shell.state == PSInvocationState.FAILED else 0)
    return RemoteOutput(
        bytes(got.stdout),
        stderr,
        status,
        stdout_truncated=got.stdout_truncated,
        stderr_truncated=stderr_cut,
        timed_out=timed_out and not cancelled,
        cancelled=cancelled,
    )
