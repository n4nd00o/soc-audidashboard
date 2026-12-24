import os
import shlex
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import paramiko
import pytest
from audidash_core.manifest import Runtime
from audidash_core.remote import (
    PAYLOAD_VAR,
    RemoteAuthError,
    RemoteConnectError,
    RemoteCredentialsMissing,
    RemoteOutput,
    RemoteRequest,
    remote_command,
)
from audidash_core.remote.hostkeys import HostKey, HostKeyMismatch, HostKeyStore, HostKeyUnknown
from audidash_core.remote.ssh import SshTransport, disabled_algorithms
from audidash_core.remote.target import RemoteTarget
from pydantic import SecretStr
from ssh_fake_server import (
    KEY_KINDS,
    PASSWORD,
    USER,
    ExecHandler,
    FakeSshServer,
    ServerState,
    write_ed25519_key,
    write_private_key,
)
from test_remote_protocol import _bash

PAYLOAD = b'{"target": "10.0.0.1"}'
ECHO_SCRIPT = f'printf %s "${PAYLOAD_VAR}" | base64 -d\n'.encode()


requires_bash = pytest.mark.skipif(_bash() is None, reason="a real bash is required")


def test_ci_on_unix_always_has_bash() -> None:
    """CI must never silently skip the tests that run the real prelude."""
    if os.environ.get("CI") and sys.platform in ("linux", "darwin"):
        assert _bash() is not None


def _emulate_remote(command: str, stdin: bytes) -> tuple[bytes, bytes, int | None]:
    """The remote side: real bash running the fixed prelude (``sudo -n`` is stripped)."""
    bash = _bash()
    assert bash is not None, "prelude-dependent tests must be skipped without bash"
    if command.startswith("sudo -n "):
        command = command.removeprefix("sudo -n ")
    argv = shlex.split(command)
    assert argv[0] == "bash"
    done = subprocess.run(  # noqa: S603
        [bash, *argv[1:]], input=stdin, capture_output=True, check=False, timeout=60
    )
    return done.stdout, done.stderr, done.returncode


def _request(privilege: str = "user", script: bytes = ECHO_SCRIPT) -> RemoteRequest:
    return RemoteRequest(
        runtime=Runtime.bash,
        privilege=privilege,  # type: ignore[arg-type]
        script=script,
        payload=PAYLOAD,
    )


def _run(
    transport: SshTransport,
    request: RemoteRequest | None = None,
    *,
    timeout_s: float = 20,
    cancel: threading.Event | None = None,
    max_stdout: int = 1_000_000,
    max_stderr: int = 4096,
) -> RemoteOutput:
    return transport.run_script(
        request or _request(),
        timeout_s=timeout_s,
        cancel_event=cancel,
        max_stdout_bytes=max_stdout,
        max_stderr_bytes=max_stderr,
    )


class Lab:
    def __init__(self, tmp_path: Path) -> None:
        self.tmp_path = tmp_path
        self.ed_key = write_ed25519_key(tmp_path / "host_ed")
        self.ecdsa_key = paramiko.ECDSAKey.generate()
        self.store = HostKeyStore(tmp_path / "known_hosts")
        self.state = ServerState(handler=_emulate_remote)
        self.server: FakeSshServer | None = None

    def start(self, host_keys: list[paramiko.PKey] | None = None) -> FakeSshServer:
        self.server = FakeSshServer(host_keys or [self.ed_key], self.state)
        return self.server

    def trust(self, key: paramiko.PKey) -> None:
        assert self.server is not None
        self.store.add("127.0.0.1", self.server.port, HostKey(key.get_name(), key.asbytes()))

    def transport(self, secrets: dict[str, str] | None = None, **target: object) -> SshTransport:
        assert self.server is not None
        creds = {"ssh_password": PASSWORD} if secrets is None else secrets
        remote = RemoteTarget(
            host="127.0.0.1",
            port=self.server.port,
            user=USER,
            connection="ssh",
            **target,
        )
        return SshTransport(remote, self.store, {k: SecretStr(v) for k, v in creds.items()})


@pytest.fixture
def lab(tmp_path: Path) -> Iterator[Lab]:
    instance = Lab(tmp_path)
    yield instance
    if instance.server is not None:
        instance.server.close()


def test_unknown_host_key_blocks_before_any_authentication(lab: Lab) -> None:
    lab.start()
    with pytest.raises(HostKeyUnknown) as caught:
        _run(lab.transport())

    assert caught.value.key_type == "ssh-ed25519"
    assert caught.value.fingerprint == HostKey("x", lab.ed_key.asbytes()).fingerprint
    assert lab.state.auth_attempts == [] and lab.state.commands == []


@requires_bash
def test_trusted_host_key_runs_the_prelude_and_returns_the_payload(lab: Lab) -> None:
    lab.start()
    lab.trust(lab.ed_key)

    output = _run(lab.transport())

    assert (output.exit_status, output.stdout, output.timed_out) == (0, PAYLOAD, False)
    assert lab.state.commands == [remote_command("user")]


def test_changed_host_key_is_a_mismatch_with_both_fingerprints(lab: Lab) -> None:
    lab.start()
    assert lab.server is not None
    other = write_ed25519_key(lab.tmp_path / "other")
    lab.trust(other)

    with pytest.raises(HostKeyMismatch) as caught:
        _run(lab.transport())

    assert caught.value.expected == HostKey("x", other.asbytes()).fingerprint
    assert caught.value.fingerprint == HostKey("x", lab.ed_key.asbytes()).fingerprint
    assert lab.state.auth_attempts == []


@requires_bash
def test_stored_key_type_is_pinned_when_the_server_offers_several(lab: Lab) -> None:
    lab.start([lab.ed_key, lab.ecdsa_key])
    lab.trust(lab.ecdsa_key)

    output = _run(lab.transport())

    assert output.exit_status == 0


@requires_bash
def test_root_privilege_sends_sudo_n_and_never_a_password(lab: Lab) -> None:
    lab.start()
    lab.trust(lab.ed_key)

    _run(lab.transport(), _request("root"))

    assert lab.state.commands == [remote_command("root")]
    assert lab.state.commands[0].startswith("sudo -n ")
    assert lab.state.commands[0].split(" ", 2)[2].startswith("bash --noprofile")


def test_wrong_password_is_an_auth_error_without_the_password(lab: Lab) -> None:
    lab.start()
    lab.trust(lab.ed_key)
    secret = "wrong-Passw0rd-xyz"  # noqa: S105

    with pytest.raises(RemoteAuthError) as caught:
        _run(lab.transport({"ssh_password": secret}))

    assert secret not in f"{caught.value!s}{caught.value!r}{caught.value.__cause__!r}"
    assert caught.value.__suppress_context__


@requires_bash
def test_key_auth_with_a_passphrase_protected_key_file(lab: Lab) -> None:
    lab.start()
    lab.trust(lab.ed_key)
    key_file = lab.tmp_path / "id_ed25519"
    lab.state.authorized.append(write_ed25519_key(key_file, b"pass-phrase-1"))
    lab.state.password = None

    output = _run(lab.transport({"ssh_key": str(key_file), "ssh_key_passphrase": "pass-phrase-1"}))

    assert output.exit_status == 0
    assert lab.state.auth_attempts == ["publickey"]


@pytest.mark.parametrize(
    ("passphrase", "expected"),
    [(None, RemoteCredentialsMissing), ("not-the-pass", RemoteAuthError)],
)
def test_key_passphrase_problems_are_reported_without_connecting(
    lab: Lab, passphrase: str | None, expected: type[Exception]
) -> None:
    lab.start()
    key_file = lab.tmp_path / "id"
    write_ed25519_key(key_file, b"right-passphrase")
    secrets = {
        "ssh_key": str(key_file),
        **({"ssh_key_passphrase": passphrase} if passphrase else {}),
    }

    with pytest.raises(expected) as caught:
        _run(lab.transport(secrets))

    assert "not-the-pass" not in str(caught.value)
    assert lab.state.auth_attempts == []


def test_missing_credentials_and_missing_key_file(lab: Lab) -> None:
    lab.start()

    with pytest.raises(RemoteCredentialsMissing):
        _run(lab.transport({}))
    with pytest.raises(RemoteCredentialsMissing):
        _run(lab.transport({"ssh_key": str(lab.tmp_path / "absent")}))


def test_refused_connection_is_a_connect_error(lab: Lab) -> None:
    server = lab.start()
    lab.trust(lab.ed_key)
    transport = lab.transport()
    server.close()

    with pytest.raises(RemoteConnectError):
        _run(transport, timeout_s=5)


def test_agent_and_implicit_key_search_are_set_explicitly(
    lab: Lab, monkeypatch: pytest.MonkeyPatch
) -> None:
    lab.start()
    seen: list[dict[str, object]] = []

    def spy(self: paramiko.SSHClient, hostname: str, **kwargs: object) -> None:
        seen.append(kwargs)
        raise paramiko.AuthenticationException("no")

    monkeypatch.setattr(paramiko.SSHClient, "connect", spy)
    for transport in (lab.transport(), lab.transport({}, ssh_agent=True)):
        with pytest.raises(RemoteAuthError):
            _run(transport)

    assert [(k["allow_agent"], k["look_for_keys"]) for k in seen] == [(False, False), (True, False)]
    assert all("ssh-rsa" in k["disabled_algorithms"]["pubkeys"] for k in seen)  # type: ignore[index]


def test_timeout_flags_the_output_and_closes_the_channel(lab: Lab) -> None:
    lab.state.handler = lambda command, stdin: (lab.state.release.wait(30), (b"", b"", 0))[1]
    lab.start()
    lab.trust(lab.ed_key)

    output = _run(lab.transport(), timeout_s=2.0)

    assert output.timed_out and not output.cancelled and output.exit_status is None


@pytest.mark.parametrize("cancelled", [False, True])
def test_a_target_that_never_answers_the_exec_request_cannot_hold_the_run(
    lab: Lab, cancelled: bool
) -> None:
    lab.state.never_answer_exec = True
    lab.start()
    lab.trust(lab.ed_key)
    cancel = threading.Event()
    timer = threading.Timer(1.0, cancel.set)
    if cancelled:
        timer.start()
    started = time.monotonic()

    output = _run(lab.transport(), cancel=cancel, timeout_s=15 if cancelled else 2.0)

    timer.cancel()
    assert time.monotonic() - started < 10
    assert (output.cancelled, output.timed_out) == (cancelled, not cancelled)


def test_cancel_event_closes_the_channel(lab: Lab) -> None:
    lab.state.handler = lambda command, stdin: (lab.state.release.wait(30), (b"", b"", 0))[1]
    lab.start()
    lab.trust(lab.ed_key)
    cancel = threading.Event()
    timer = threading.Timer(0.5, cancel.set)
    timer.start()

    try:
        output = _run(lab.transport(), cancel=cancel, timeout_s=20)
    finally:
        timer.cancel()

    assert output.cancelled and not output.timed_out


def _transport_only_reply(out: bytes, err: bytes, status: int | None) -> ExecHandler:
    return lambda command, stdin: (out, err, status)


def test_stdout_is_capped_and_flagged(lab: Lab) -> None:
    lab.state.handler = _transport_only_reply(b"x" * 500_000, b"", 0)
    lab.start()
    lab.trust(lab.ed_key)

    output = _run(lab.transport(), max_stdout=1000)

    assert output.stdout_truncated and output.stdout == b"x" * 1000


def test_stderr_keeps_the_tail_and_flags_the_cut(lab: Lab) -> None:
    lab.state.handler = _transport_only_reply(b"{}", b"A" * 5000 + b"TAIL", 0)
    lab.start()
    lab.trust(lab.ed_key)

    output = _run(lab.transport(), max_stderr=100)

    assert output.stderr_truncated and output.stderr.endswith(b"TAIL") and len(output.stderr) == 100
    assert output.stdout == b"{}" and not output.stdout_truncated


@pytest.mark.parametrize("status", [0, 1, 97, 255])
def test_exit_status_is_returned(lab: Lab, status: int) -> None:
    lab.state.handler = _transport_only_reply(b"", b"boom", status)
    lab.start()
    lab.trust(lab.ed_key)

    output = _run(lab.transport())

    assert output.exit_status == status and output.stderr == b"boom"


def test_large_stdin_is_delivered_whole(lab: Lab) -> None:
    received: list[int] = []

    def count(command: str, stdin: bytes) -> tuple[bytes, bytes, int | None]:
        received.append(len(stdin))
        return b"{}", b"", 0

    lab.state.handler = count
    lab.start()
    lab.trust(lab.ed_key)
    script = b"# " + b"y" * 3_000_000 + b"\n"

    _run(lab.transport(), _request(script=script))

    assert received == [len(_request(script=script).stdin)]


def test_only_bash_requests_are_accepted_and_repr_hides_secrets(lab: Lab) -> None:
    lab.start()
    transport = lab.transport()
    request = RemoteRequest(Runtime.powershell, "user", b"x", b"{}")

    with pytest.raises(ValueError, match="bash"):
        _run(transport, request)
    assert PASSWORD not in repr(transport) and PASSWORD not in str(vars(transport)["_target"])


def test_ssh_target_is_required(tmp_path: Path) -> None:
    target = RemoteTarget(host="h", user="u", connection="winrm")
    with pytest.raises(ValueError, match="ssh target"):
        SshTransport(target, HostKeyStore(tmp_path / "kh"), {})


@pytest.mark.parametrize(
    ("stored", "disabled_keys"),
    [
        (frozenset(), {"ssh-rsa", "ssh-dss"}),
        (frozenset({"ecdsa-sha2-nistp256"}), {"ssh-ed25519", "rsa-sha2-512", "ssh-rsa", "ssh-dss"}),
        (frozenset({"ssh-rsa"}), {"ssh-ed25519", "ecdsa-sha2-nistp256", "ssh-rsa", "ssh-dss"}),
    ],
)
def test_disabled_algorithms_pin_stored_types_and_drop_weak_ones(
    stored: frozenset[str], disabled_keys: set[str]
) -> None:
    result = disabled_algorithms(stored)

    assert disabled_keys <= set(result["keys"])
    assert not {"rsa-sha2-256", "rsa-sha2-512"} & set(result["keys"]) or "ssh-rsa" not in stored
    assert {"aes128-cbc", "aes256-cbc", "3des-cbc"} <= set(result["ciphers"])
    assert {"hmac-sha1", "hmac-md5"} <= set(result["macs"])
    assert {"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1"} <= set(result["kex"])
    assert {"ssh-rsa", "ssh-dss"} <= set(result["pubkeys"])


_Check = Callable[[Lab], None]


def test_a_session_that_drops_without_an_exit_status_is_a_connect_error(lab: Lab) -> None:
    lab.state.handler = _transport_only_reply(b"partial", b"", None)
    lab.start()
    lab.trust(lab.ed_key)

    with pytest.raises(RemoteConnectError, match="without an exit status"):
        _run(lab.transport())


def test_cancel_right_after_connecting_never_runs_the_command(
    lab: Lab, monkeypatch: pytest.MonkeyPatch
) -> None:
    lab.start()
    lab.trust(lab.ed_key)
    cancel = threading.Event()
    real_connect = paramiko.SSHClient.connect

    def connect_then_cancel(self: paramiko.SSHClient, *args: object, **kwargs: object) -> None:
        real_connect(self, *args, **kwargs)  # type: ignore[arg-type]
        cancel.set()

    monkeypatch.setattr(paramiko.SSHClient, "connect", connect_then_cancel)

    output = _run(lab.transport(), cancel=cancel)

    assert output.cancelled and lab.state.commands == []


@pytest.mark.parametrize("kind", KEY_KINDS)
@pytest.mark.parametrize("passphrase", [None, b"pass-phrase-1"])
def test_every_supported_key_format_authenticates(
    lab: Lab, kind: str, passphrase: bytes | None
) -> None:
    lab.state.handler = _transport_only_reply(b"{}", b"", 0)
    lab.start()
    lab.trust(lab.ed_key)
    key_file = lab.tmp_path / "id"
    lab.state.authorized.append(write_private_key(key_file, kind, passphrase))
    lab.state.password = None
    secrets = {"ssh_key": str(key_file)}
    if passphrase:
        secrets["ssh_key_passphrase"] = passphrase.decode()

    output = _run(lab.transport(secrets))

    assert output.exit_status == 0 and lab.state.auth_attempts == ["publickey"]


@pytest.mark.parametrize("content", [b"", b"not a key at all", b"-----BEGIN FOO-----"])
def test_garbage_key_file_is_credentials_missing_and_no_connection(
    lab: Lab, content: bytes
) -> None:
    lab.start()
    key_file = lab.tmp_path / "garbage"
    key_file.write_bytes(content)

    with pytest.raises(RemoteCredentialsMissing):
        _run(lab.transport({"ssh_key": str(key_file)}))
    assert lab.state.auth_attempts == []


def test_key_path_must_be_a_regular_file_of_sane_size(lab: Lab) -> None:
    lab.start()
    big = lab.tmp_path / "big"
    big.write_bytes(b"A" * (1024 * 1024 + 1))

    for path in (lab.tmp_path, big):  # a directory stands in for a FIFO or a device
        with pytest.raises(RemoteCredentialsMissing):
            _run(lab.transport({"ssh_key": str(path)}))
    assert lab.state.auth_attempts == []


def test_stdout_flood_still_honours_the_timeout(lab: Lab) -> None:
    lab.state.handler = _transport_only_reply(b"x" * 3_000_000, b"", 0)
    lab.start()
    lab.trust(lab.ed_key)

    output = _run(lab.transport(), max_stdout=10_000_000, timeout_s=20)

    assert len(output.stdout) == 3_000_000 and output.exit_status == 0
