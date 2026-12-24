"""Every Linux plugin through the real SshTransport against the lab containers.

Opt-in (marker ``ssh_lab``): needs ``AUDIDASH_SSH_LAB=1`` and the containers of
``lab/ssh-target`` running (see its README). ``AUDIDASH_SSH_LAB_KEY`` is the path of the
throwaway private key whose public half was passed to the build; it is never stored in the repo.
"""

import os
import socket
from collections.abc import Callable
from pathlib import Path

import paramiko
import pytest
from audidash_core.manifest import TargetType
from audidash_core.remote.factory import make_transport_factory
from audidash_core.remote.hostkeys import HostKey, HostKeyStore
from audidash_core.remote.run import run_remote
from audidash_core.remote.target import RemoteTarget
from audidash_core.runner_common import RunInput, RunResult, RunStatus
from pydantic import SecretStr

PLUGINS_DIR = Path(__file__).resolve().parent.parent
HOST = "127.0.0.1"
WEAK_PORT = int(os.environ.get("AUDIDASH_SSH_LAB_WEAK_PORT", "2222"))
HARDENED_PORT = int(os.environ.get("AUDIDASH_SSH_LAB_HARDENED_PORT", "2223"))
LINUX_PLUGINS = (
    "linux-ssh-hardening",
    "linux-accounts-sudoers",
    "linux-pending-updates",
    "linux-listening-services",
    "linux-sensitive-file-perms",
    "linux-firewall",
)

pytestmark = [
    pytest.mark.ssh_lab,
    pytest.mark.skipif(
        os.environ.get("AUDIDASH_SSH_LAB") != "1", reason="set AUDIDASH_SSH_LAB=1 (lab running)"
    ),
]

Runner = Callable[[str], RunResult]


def _server_host_key(port: int) -> HostKey:
    """The key the server presents (the CI trusts it explicitly, as a user would after TOFU)."""
    with socket.create_connection((HOST, port), timeout=15) as sock:
        transport = paramiko.Transport(sock)
        try:
            transport.start_client(timeout=15)
            key = transport.get_remote_server_key()
            return HostKey(key.get_name(), key.asbytes())
        finally:
            transport.close()


def _runner(tmp_path: Path, port: int) -> Runner:
    key_path = os.environ.get("AUDIDASH_SSH_LAB_KEY")
    if not key_path:
        pytest.fail("AUDIDASH_SSH_LAB_KEY must point at the throwaway private key")
    store = HostKeyStore(tmp_path / "known_hosts")
    store.add(HOST, port, _server_host_key(port))
    target = RemoteTarget(host=HOST, port=port, user="audit", connection="ssh")
    factory = make_transport_factory(
        target, "lab", store, lambda _asset: {"ssh_key": SecretStr(key_path)}
    )

    def run(plugin_id: str) -> RunResult:
        return run_remote(
            PLUGINS_DIR / plugin_id,
            RunInput(target=HOST, target_type=TargetType.linux),
            timeout_s=120,
            transport_factory=factory,
        )

    return run


@pytest.fixture(scope="module")
def weak(tmp_path_factory: pytest.TempPathFactory) -> Runner:
    return _runner(tmp_path_factory.mktemp("weak"), WEAK_PORT)


@pytest.fixture(scope="module")
def hardened(tmp_path_factory: pytest.TempPathFactory) -> Runner:
    return _runner(tmp_path_factory.mktemp("hardened"), HARDENED_PORT)


def _ok(result: RunResult) -> RunResult:
    assert result.status is RunStatus.ok, (result.reason, result.stderr_tail)
    assert result.warnings == []
    return result


def _ids(result: RunResult) -> set[str]:
    return {f.id for f in result.findings}


def test_weak_ssh_hardening(weak: Runner) -> None:
    result = _ok(weak("linux-ssh-hardening"))
    assert {
        "LNX-SSH-ROOT-LOGIN",
        "LNX-SSH-PASSWORD-AUTH",
        "LNX-SSH-X11-FORWARDING",
        "LNX-SSH-MAX-AUTH-TRIES",
        "LNX-SSH-WEAK-CIPHERS",
        "LNX-SSH-WEAK-MACS",
    } <= _ids(result)


def test_weak_accounts_sudoers_runs_through_sudo(weak: Runner) -> None:
    result = _ok(weak("linux-accounts-sudoers"))
    assert result.privilege == "root"
    assert {"LNX-ACC-UID0-EXTRA", "LNX-ACC-EMPTY-PASSWORD", "LNX-ACC-SUDO-NOPASSWD-ALL"} <= _ids(
        result
    )
    assert "LNX-ACC-PARTIAL-CHECK" not in _ids(result)


def test_an_empty_package_index_is_unknown_not_up_to_date(weak: Runner) -> None:
    result = weak("linux-pending-updates")  # the lab image is built without apt lists
    assert result.status is RunStatus.ok, result.reason
    assert _ids(result) == {"LNX-UPD-PARTIAL-CHECK"}
    assert "package index is empty" in " ".join(result.warnings)


def test_weak_listening_services_finds_telnet(weak: Runner) -> None:
    result = _ok(weak("linux-listening-services"))
    risky = {f.item_key: f.severity.value for f in result.findings if f.id == "LNX-SVC-RISKY"}
    assert risky.get("tcp/23") == "high"


def test_weak_sensitive_file_perms(weak: Runner) -> None:
    result = _ok(weak("linux-sensitive-file-perms"))
    found = {(f.id, f.item_key) for f in result.findings}
    assert ("LNX-PERM-MODE", "/etc/shadow") in found
    assert ("LNX-PERM-WORLD-WRITABLE", "/etc/audidash-lab.conf") in found


def test_weak_firewall_is_absent(weak: Runner) -> None:
    result = _ok(weak("linux-firewall"))
    assert "LNX-FW-NONE" in _ids(result)


@pytest.mark.parametrize("plugin_id", LINUX_PLUGINS)
def test_hardened_target_has_no_high_or_critical_finding(hardened: Runner, plugin_id: str) -> None:
    result = hardened(plugin_id)
    if plugin_id != "linux-pending-updates":  # no apt lists in the image: that one warns
        _ok(result)
    assert result.status is RunStatus.ok, result.reason
    serious = [
        (f.id, f.severity.value)
        for f in result.findings
        if f.severity.value in {"high", "critical"}
    ]
    assert serious == []


def test_hardened_target_has_no_false_positive_on_its_hardened_settings(hardened: Runner) -> None:
    ssh = _ids(_ok(hardened("linux-ssh-hardening")))
    assert ssh <= {"LNX-SSH-PARTIAL-CHECK"}
    accounts = _ids(_ok(hardened("linux-accounts-sudoers")))
    # sudo is limited to bash -c (root-equivalent, not least privilege); no UID 0 or empty password
    assert accounts == set()
    perms = _ids(_ok(hardened("linux-sensitive-file-perms")))
    assert perms == {"LNX-PERM-PARTIAL-CHECK"}
