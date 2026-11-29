import base64
import functools
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from audidash_core.manifest import Runtime
from audidash_core.remote import (
    BAD_PAYLOAD_EXIT,
    PAYLOAD_VAR,
    PRELUDE,
    RemoteOutput,
    RemoteRequest,
    RemoteTransport,
    build_stdin,
    remote_command,
)
from audidash_core.testing import FakeTransport

BASE64_LINE = re.compile(rb"^[A-Za-z0-9+/]*={0,2}$")

# Everything a hostile target name / parameter could contain.
HOSTILE_STRINGS = [
    "plain",
    "it's",
    'say "hi"',
    "$(touch PWNED)",
    "`touch PWNED`",
    "${IFS}; touch PWNED",
    "a\nb\nEOF\ntouch PWNED\n",
    "a\r\nb",
    "nul\x00byte",
    "bidi ‮⁦ override ‬",
    "emoji \U0001f600 ção",
    "'; touch PWNED; '",
    "\\",
    "x" * 100_000,
]


def _payload(value: str) -> bytes:
    return json.dumps({"target": value, "credentials": {"password": value}}).encode("utf-8")


def test_stdin_first_line_is_base64_of_payload_and_rest_is_the_script() -> None:
    script = b"#!/bin/bash\necho hi\n"
    payload = b'{"target": "h"}'
    first, _, rest = build_stdin(script, payload).partition(b"\n")
    assert base64.b64decode(first, validate=True) == payload
    assert rest == script


@pytest.mark.parametrize("value", HOSTILE_STRINGS)
def test_payload_line_can_never_carry_shell_syntax(value: str) -> None:
    stdin = build_stdin(b"echo ok\n", _payload(value))
    first, newline, rest = stdin.partition(b"\n")
    assert newline == b"\n"
    assert BASE64_LINE.fullmatch(first), "payload line must be pure base64"
    assert b"\n" not in first and b"\x00" not in first and b"\r" not in first
    assert rest == b"echo ok\n"
    assert json.loads(base64.b64decode(first, validate=True)) == json.loads(_payload(value))


def test_script_bytes_are_sent_unchanged() -> None:
    script = bytes(range(1, 256)) + b"\n# trailing"
    assert build_stdin(script, b"{}").partition(b"\n")[2] == script


def test_empty_script_is_allowed_but_an_empty_payload_fails_clearly() -> None:
    assert build_stdin(b"", b"{}").endswith(b"\n")
    with pytest.raises(ValueError, match="payload must not be empty"):
        build_stdin(b"echo\n", b"")


def test_stdin_is_deterministic() -> None:
    assert build_stdin(b"x", b"y") == build_stdin(b"x", b"y")


def test_command_is_fixed_and_independent_of_input() -> None:
    plain = remote_command("user")
    assert plain.startswith("bash --noprofile --norc -c ")
    assert "sudo" not in plain
    # Constant: nothing from the payload or the script can reach the command line.
    assert remote_command("user") == plain


def test_root_command_uses_non_interactive_sudo_only() -> None:
    command = remote_command("root")
    assert command.startswith("sudo -n bash --noprofile --norc -c ")
    assert "sudo -S" not in command and "-S" not in command.split("bash")[0]


def test_command_embeds_the_fixed_prelude_quoted() -> None:
    assert remote_command("user") == f"bash --noprofile --norc -c {shlex.quote(PRELUDE)}"


def test_prelude_never_evaluates_the_payload() -> None:
    # The payload variable is only ever expanded inside double quotes after a base64 check.
    assert f"case ${PAYLOAD_VAR} in" in PRELUDE
    assert f"eval ${PAYLOAD_VAR}" not in PRELUDE and f'eval "${PAYLOAD_VAR}"' not in PRELUDE


def test_command_rejects_unknown_privilege() -> None:
    with pytest.raises(ValueError, match="privilege"):
        remote_command("admin")


def test_request_exposes_stdin_and_command() -> None:
    request = RemoteRequest(
        runtime=Runtime.bash, privilege="user", script=b"echo 1\n", payload=b"{}"
    )
    assert request.stdin == build_stdin(b"echo 1\n", b"{}")
    assert request.command == remote_command("user")


def test_request_repr_does_not_leak_payload() -> None:
    request = RemoteRequest(
        runtime=Runtime.bash, privilege="user", script=b"echo\n", payload=b"hunter2-secret"
    )
    assert "hunter2" not in repr(request)


def test_fake_transport_satisfies_the_protocol_and_records_calls() -> None:
    fake = FakeTransport(RemoteOutput(stdout=b"{}", stderr=b"", exit_status=0))
    transport: RemoteTransport = fake
    cancel = threading.Event()
    request = RemoteRequest(runtime=Runtime.bash, privilege="user", script=b"s", payload=b"p")
    out = transport.run_script(
        request, timeout_s=7, cancel_event=cancel, max_stdout_bytes=10, max_stderr_bytes=5
    )
    assert out.stdout == b"{}"
    assert len(fake.calls) == 1
    call = fake.calls[0]
    assert call.request == request
    assert (call.timeout_s, call.max_stdout_bytes, call.max_stderr_bytes) == (7, 10, 5)
    assert call.cancel_event is cancel


def test_fake_transport_can_raise() -> None:
    fake = FakeTransport(error=OSError("boom"))
    request = RemoteRequest(runtime=Runtime.bash, privilege="user", script=b"s", payload=b"p")
    with pytest.raises(OSError, match="boom"):
        fake.run_script(
            request, timeout_s=1, cancel_event=None, max_stdout_bytes=1, max_stderr_bytes=1
        )


def _candidate_bashes() -> list[str]:
    found: list[str] = []
    if sys.platform == "win32":  # prefer Git Bash: the PATH one is often WSL's launcher
        for var in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
            base = os.environ.get(var)
            if base:
                found += [str(Path(base) / "Git" / sub / "bash.exe") for sub in ("usr/bin", "bin")]
    on_path = shutil.which("bash")
    return [c for c in [*found, on_path] if c and Path(c).is_file()]


@functools.cache
def _bash() -> str | None:
    """A real POSIX bash, or None (WSL's System32 launcher does not count)."""
    for path in _candidate_bashes():
        if sys.platform == "win32" and "system32" in path.lower().replace("/", "\\"):
            continue
        probe = subprocess.run(  # noqa: S603
            [path, "-c", "echo ok"], capture_output=True, check=False, timeout=20
        )
        if probe.stdout.strip() == b"ok":
            return path
    return None


@pytest.mark.skipif(_bash() is None, reason="a working bash is required")
@pytest.mark.parametrize("value", HOSTILE_STRINGS)
def test_real_bash_round_trips_payload_without_executing_it(tmp_path: Path, value: str) -> None:
    bash = _bash()
    assert bash is not None
    canary = tmp_path / "PWNED"
    hostile = value.replace("PWNED", str(canary).replace("\\", "/"))
    payload = _payload(hostile)
    script = f'printf %s "${PAYLOAD_VAR}" | base64 -d\n'.encode()
    done = subprocess.run(  # noqa: S603
        [bash, "--noprofile", "--norc", "-c", PRELUDE],
        input=build_stdin(script, payload),
        capture_output=True,
        check=False,
        timeout=60,
        cwd=tmp_path,
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout == payload
    assert not canary.exists()


@pytest.mark.skipif(_bash() is None, reason="a working bash is required")
@pytest.mark.parametrize("line", [b"$(touch X)", b"", b"abc def", b"YWJj\\", b"`touch X`"])
def test_real_bash_rejects_a_non_base64_payload_line(tmp_path: Path, line: bytes) -> None:
    bash = _bash()
    assert bash is not None
    done = subprocess.run(  # noqa: S603
        [bash, "--noprofile", "--norc", "-c", PRELUDE],
        input=line + b"\ntouch SCRIPT-RAN; echo SCRIPT-RAN\n",
        capture_output=True,
        check=False,
        timeout=60,
        cwd=tmp_path,
    )
    assert done.returncode == BAD_PAYLOAD_EXIT == 97
    assert done.stdout == b""
    assert not (tmp_path / "X").exists()
    assert not (tmp_path / "SCRIPT-RAN").exists()


@pytest.mark.skipif(_bash() is None, reason="a working bash is required")
def test_real_bash_exits_97_when_stdin_is_empty(tmp_path: Path) -> None:
    bash = _bash()
    assert bash is not None
    done = subprocess.run(  # noqa: S603
        [bash, "--noprofile", "--norc", "-c", PRELUDE],
        input=b"",
        capture_output=True,
        check=False,
        timeout=60,
        cwd=tmp_path,
    )
    assert done.returncode == BAD_PAYLOAD_EXIT
