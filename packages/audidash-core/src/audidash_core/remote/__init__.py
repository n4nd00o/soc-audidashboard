"""Remote execution support: the transport interface and the stdin protocol.

SSH protocol (runtime ``bash``). The plugin script and the run's JSON payload travel on the
stdin of a fixed remote command; nothing derived from the payload or the script is ever part of
the command line, and nothing is written to the target's disk::

    bash --noprofile --norc -c '<PRELUDE>'        (prefixed with ``sudo -n`` for privilege root)

    stdin = <base64(payload JSON)> LF  <plugin script bytes>

The fixed ``PRELUDE`` reads exactly one line into the shell variable ``AUDIDASH_PAYLOAD_B64``
(not exported, so it does not reach ``/proc/<pid>/environ`` or child processes), refuses it
unless it is pure base64, then evaluates the rest of stdin as the plugin script. The payload is
never evaluated: a script decodes it with ``printf %s "$AUDIDASH_PAYLOAD_B64" | base64 -d``.
Base64 has no quote, ``$``, backtick, backslash, whitespace or NUL, so the payload line cannot
become shell code however hostile its content.

Contract for transport implementations and their factory:

* The factory (``runner.RemoteTransportFactory``) receives the ``RunInput`` and resolves the
  connection from the asset: host, port, user and authentication. It also owns the
  ``HostKeyStore`` it hands to the transport. Building a transport never connects.
* The transport must verify the host key (raising ``HostKeyUnknown``/``HostKeyMismatch``)
  before it sends any credential or any stdin byte.
* ``timeout_s`` covers connecting plus running; ``cancel_event`` must close the channel.
* PowerShell (WinRM/PSRP) does not use ``stdin``/``command``: the transport takes
  ``request.script`` as the script text and hands ``request.payload`` (JSON text) to it as the
  ``-PayloadJson`` parameter, never concatenated into the script (see ``remote.winrm``).
  ``RemoteRequest.stdin`` and ``.command`` are the bash protocol only.
* Targets need ``bash`` on the PATH of the login. A non-POSIX login shell (fish, csh, ...)
  is unsupported. Privilege ``root`` relies on passwordless ``sudo -n`` only.
"""

import base64
import shlex
import threading
from dataclasses import dataclass, field
from typing import Literal, Protocol

from audidash_core.manifest import Runtime

PAYLOAD_VAR = "AUDIDASH_PAYLOAD_B64"
_BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
BAD_PAYLOAD_EXIT = 97  # exit status of the prelude when the payload line is not base64

# Fixed text, no single quote: it is passed as one single-quoted argument.
PRELUDE = (
    f"IFS= read -r {PAYLOAD_VAR} || exit {BAD_PAYLOAD_EXIT}; "
    f'case ${PAYLOAD_VAR} in ""|*[!{_BASE64_ALPHABET}]*) exit {BAD_PAYLOAD_EXIT};; esac; '
    'eval "$(cat)"'
)

Privilege = Literal["user", "root"]


class RemoteError(Exception):
    """A remote run could not happen. Messages never carry credentials."""


class RemoteConnectError(RemoteError):
    """The target could not be reached (network, DNS, refused, protocol)."""


class RemoteAuthError(RemoteError):
    """The target rejected the credentials."""


class RemoteCredentialsMissing(RemoteError):
    """The asset has no (usable) credential to log in with."""


class WinrmKerberosUnavailable(RemoteError):
    """Kerberos was requested but this machine has no Kerberos support (``gssapi`` missing)."""


class WinrmInsecureRefused(RemoteError):
    """A WinRM configuration without HTTPS, a verified certificate or Negotiate/Kerberos."""


def build_stdin(script: bytes, payload: bytes) -> bytes:
    """Stdin stream for the remote command: base64 payload line, then the script bytes."""
    if not payload:
        raise ValueError("the payload must not be empty")
    return base64.b64encode(payload) + b"\n" + script


def remote_command(privilege: str) -> str:
    """The fixed remote command line for ``privilege`` (``root`` means ``sudo -n``)."""
    if privilege not in ("user", "root"):
        raise ValueError(f"unknown privilege {privilege!r}")
    base = f"bash --noprofile --norc -c {shlex.quote(PRELUDE)}"
    return f"sudo -n {base}" if privilege == "root" else base


@dataclass(frozen=True)
class RemoteRequest:
    """One script run: the pinned script bytes and the JSON payload (which holds secrets)."""

    runtime: Runtime
    privilege: Privilege
    script: bytes = field(repr=False)
    payload: bytes = field(repr=False)

    @property
    def stdin(self) -> bytes:
        return build_stdin(self.script, self.payload)

    @property
    def command(self) -> str:
        return remote_command(self.privilege)


@dataclass(frozen=True)
class RemoteOutput:
    """What came back. ``stderr`` is the (capped) tail; truncation is always flagged."""

    stdout: bytes
    stderr: bytes
    exit_status: int | None
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    timed_out: bool = False
    cancelled: bool = False


class RemoteTransport(Protocol):
    """Runs one script on a target.

    Implementations connect lazily inside ``run_script``, verify the host key before sending any
    credential, honour the timeout and ``cancel_event`` (closing the channel), keep at most
    ``max_stdout_bytes`` / ``max_stderr_bytes`` in memory (flagging truncation) and raise
    ``HostKeyUnknown`` / ``HostKeyMismatch`` / ``RemoteAuthError`` / ``RemoteConnectError`` /
    ``RemoteCredentialsMissing`` for the failures the runner reports as reasons.
    """

    def run_script(
        self,
        request: RemoteRequest,
        *,
        timeout_s: float,
        cancel_event: threading.Event | None,
        max_stdout_bytes: int,
        max_stderr_bytes: int,
    ) -> RemoteOutput: ...
