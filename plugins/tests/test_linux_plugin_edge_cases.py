"""Edge cases of the Linux plugins found in review: parsing precision and degraded runs."""

import sys
from pathlib import Path

import pytest
from audidash_core.findings import PluginOutput
from bash_harness import Cmd, requires_bash, run_bash_plugin


def by_id(output: PluginOutput) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    for finding in output.findings:
        result.setdefault(finding.id, []).append(finding.severity.value)
    return result


# ---- linux-firewall: only the input path counts ----

FW = "linux-firewall"
DOCKER_IPTABLES = (
    "-P INPUT ACCEPT\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n-N DOCKER\n"
    "-N DOCKER-ISOLATION-STAGE-1\n-N DOCKER-ISOLATION-STAGE-2\n-A FORWARD -j DOCKER-USER\n"
    "-A DOCKER-ISOLATION-STAGE-1 -i docker0 ! -o docker0 -j DOCKER-ISOLATION-STAGE-2\n"
    "-A DOCKER-ISOLATION-STAGE-2 -o docker0 -j DROP\n"
)
NFT_FORWARD_ONLY = (
    "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; "
    "policy accept;\n\t}\n\tchain forward {\n\t\ttype filter hook forward priority filter; "
    "policy drop;\n\t\tct state invalid drop\n\t}\n}\n"
)
NFT_INPUT_RULE_DROP = (
    "table inet filter {\n\tchain forward {\n\t\ttype filter hook forward priority filter; "
    "policy accept;\n\t}\n\tchain input {\n\t\ttype filter hook input priority filter; "
    "policy accept;\n\t\ttcp dport 23 drop\n\t}\n}\n"
)
NFT_INPUT_POLICY_DROP = (
    "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; "
    "policy drop;\n\t}\n}\n"
)
NFT_NAT_ONLY_DROP_WORD = (
    "table ip nat {\n\tchain prerouting {\n\t\ttype nat hook prerouting priority dstnat; "
    "policy accept;\n\t\ttcp dport 8080 drop\n\t}\n}\n"
)
INACTIVE = {"LNX-FW-INACTIVE": ["medium"]}


@pytest.mark.parametrize(
    ("commands", "expected"),
    [
        ({"iptables": [Cmd(DOCKER_IPTABLES)]}, INACTIVE),
        ({"iptables": [Cmd("-P INPUT ACCEPT\n-A INPUT -p tcp --dport 23 -j REJECT\n")]}, {}),
        ({"iptables": [Cmd("-P INPUT ACCEPT\n-A INPUT -j ACCEPT\n-A OUTPUT -j DROP\n")]}, INACTIVE),
        ({"nft": [Cmd(NFT_FORWARD_ONLY)]}, INACTIVE),
        ({"nft": [Cmd(NFT_INPUT_RULE_DROP)]}, {}),
        ({"nft": [Cmd(NFT_INPUT_POLICY_DROP)]}, {}),
        ({"nft": [Cmd(NFT_NAT_ONLY_DROP_WORD)]}, INACTIVE),
    ],
    ids=[
        "docker-forward-drop",
        "iptables-input-reject",
        "iptables-output-drop",
        "nft-forward-only",
        "nft-input-rule",
        "nft-input-policy",
        "nft-other-hook",
    ],
)
@requires_bash
def test_firewall_only_the_input_path_counts(
    tmp_path: Path, commands: dict[str, list[Cmd]], expected: dict[str, list[str]]
) -> None:
    out = run_bash_plugin(tmp_path, FW, uid=0, commands=commands)
    assert by_id(out) == expected


# ---- linux-listening-services: the risk depends on the protocol ----

SVC = "linux-listening-services"


def _ss(*listeners: tuple[str, int]) -> str:
    state = {"tcp": "LISTEN", "udp": "UNCONN"}
    return "".join(
        f"{proto}   {state[proto]} 0      128            0.0.0.0:{port}         0.0.0.0:*\n"
        for proto, port in listeners
    )


def _risky(tmp_path: Path, *listeners: tuple[str, int]) -> dict[str, str]:
    out = run_bash_plugin(tmp_path, SVC, uid=0, commands={"ss": [Cmd(_ss(*listeners))]})
    return {f.item_key or "": f.severity.value for f in out.findings if f.id == "LNX-SVC-RISKY"}


@requires_bash
@pytest.mark.parametrize(
    ("listener", "expected"),
    [
        (("tcp", 514), {"tcp/514": "high"}),
        (("tcp", 513), {"tcp/513": "high"}),
        (("udp", 514), {"udp/514": "low"}),  # syslog, not rsh
        (("udp", 512), {}),
        (("udp", 23), {}),
        (("udp", 6379), {}),
        (("udp", 5900), {}),
        (("tcp", 69), {}),  # TFTP is UDP only
        (("udp", 69), {"udp/69": "medium"}),
        (("tcp", 161), {}),
        (("udp", 161), {"udp/161": "low"}),
        (("udp", 111), {"udp/111": "low"}),
        (("tcp", 445), {"tcp/445": "low"}),
        (("udp", 445), {}),
        (("udp", 11211), {"udp/11211": "medium"}),
    ],
)
def test_listening_risk_depends_on_the_protocol(
    tmp_path: Path, listener: tuple[str, int], expected: dict[str, str]
) -> None:
    assert _risky(tmp_path, listener) == expected


# ---- linux-pending-updates: failures are partial results, security means the origin ----

UPD = "linux-pending-updates"
APT_NAMES_WITH_SECURITY = (
    "Inst security-tools [1.0] (1.1 Debian:12.7/stable [all])\n"
    "Inst libsecurity0 [2.0] (2.1 Debian:12.7/stable [amd64])\n"
    "Inst openssl [3.0.1] (3.0.2 Debian-Security:12/stable-security [amd64])\n"
    "Inst base-files [12] (13 Ubuntu:22.04/jammy-updates, Ubuntu:22.04/jammy-security [amd64])\n"
    "Conf openssl (3.0.2 Debian-Security:12/stable-security [amd64])\n"
)


@requires_bash
def test_updates_apt_security_is_decided_by_the_origin_not_the_package_name(
    tmp_path: Path,
) -> None:
    out = run_bash_plugin(
        tmp_path, UPD, uid=0, commands={"apt-get": [Cmd(APT_NAMES_WITH_SECURITY)]}
    )
    security = next(f for f in out.findings if f.id == "LNX-UPD-SECURITY")
    assert security.evidence.startswith("2 security")
    assert "openssl" in security.evidence and "base-files" in security.evidence
    assert "security-tools" not in security.evidence and "libsecurity0" not in security.evidence
    pending = next(f for f in out.findings if f.id == "LNX-UPD-PENDING")
    assert pending.evidence.startswith("2 non-security")


@requires_bash
def test_updates_apt_failure_is_partial_with_a_warning_not_zero_updates(tmp_path: Path) -> None:
    out = run_bash_plugin(tmp_path, UPD, uid=0, commands={"apt-get": [Cmd("", "*", 100)]})
    assert by_id(out) == {"LNX-UPD-PARTIAL-CHECK": ["info"]}
    assert len(out.warnings) == 1 and "apt-get" in out.warnings[0]


@pytest.mark.parametrize("status", [1, 2, 127])
@requires_bash
def test_updates_dnf_unexpected_exit_status_is_partial_with_a_warning(
    tmp_path: Path, status: int
) -> None:
    out = run_bash_plugin(tmp_path, UPD, uid=0, commands={"dnf": [Cmd("", "*", status)]})
    assert by_id(out) == {"LNX-UPD-PARTIAL-CHECK": ["info"]}
    assert len(out.warnings) == 1 and "dnf" in out.warnings[0]


@requires_bash
def test_updates_dnf_clean_exit_zero_means_up_to_date(tmp_path: Path) -> None:
    out = run_bash_plugin(tmp_path, UPD, uid=0, commands={"dnf": [Cmd("", "*", 0)]})
    assert out.findings == [] and out.warnings == []


# ---- linux-accounts-sudoers: no glob expansion, file names with spaces or newlines ----

ACC = "linux-accounts-sudoers"
SSH = "linux-ssh-hardening"
NOPASSWD_ALL = "audit ALL=(ALL) NOPASSWD: ALL\n"
needs_newline_names = pytest.mark.skipif(
    sys.platform == "win32", reason="Windows file systems cannot hold a newline in a file name"
)


@requires_bash
def test_accounts_names_with_glob_characters_are_not_expanded(tmp_path: Path) -> None:
    out = run_bash_plugin(
        tmp_path,
        ACC,
        uid=0,
        files={
            "/etc/passwd": "*:x:0:0::/:/bin/sh\na*b:x:0:0::/:/bin/sh\n",
            "/etc/shadow": "*x::19000:0:99999:7:::\n?::19000:0:99999:7:::\n",
            "/etc/sudoers": "",
        },
    )
    keys = sorted(f.item_key or "" for f in out.findings)
    assert keys == ["*", "*x", "?", "a*b"]


@requires_bash
def test_accounts_sudoers_file_name_with_a_space_is_read(tmp_path: Path) -> None:
    out = run_bash_plugin(
        tmp_path,
        ACC,
        uid=0,
        files={
            "/etc/passwd": "root:x:0:0::/:/bin/sh\n",
            "/etc/shadow": "root:*:1:::::\n",
            "/etc/sudoers": "",
            "/etc/sudoers.d/x y": NOPASSWD_ALL,
        },
    )
    assert by_id(out) == {"LNX-ACC-SUDO-NOPASSWD-ALL": ["medium"]}


@needs_newline_names
@requires_bash
def test_accounts_sudoers_file_name_with_a_newline_is_skipped_with_a_warning(
    tmp_path: Path,
) -> None:
    out = run_bash_plugin(
        tmp_path,
        ACC,
        uid=0,
        files={
            "/etc/passwd": "root:x:0:0::/:/bin/sh\n",
            "/etc/shadow": "root:*:1:::::\n",
            "/etc/sudoers": "",
            "/etc/sudoers.d/a\nb": NOPASSWD_ALL,
            "/etc/sudoers.d/ok": "bob ALL=(ALL) NOPASSWD: ALL\n",
        },
    )
    assert [f.item_key for f in out.findings] == ["bob ALL=(ALL) NOPASSWD: ALL"]
    assert len(out.warnings) == 1 and "newline" in out.warnings[0]


# ---- linux-ssh-hardening: file names with spaces or newlines ----


@requires_bash
def test_ssh_config_fragment_with_a_space_in_its_name_is_read(tmp_path: Path) -> None:
    out = run_bash_plugin(
        tmp_path,
        SSH,
        uid=1000,
        files={"/etc/ssh/sshd_config.d/a b.conf": "PermitRootLogin yes\n"},
    )
    assert by_id(out)["LNX-SSH-ROOT-LOGIN"] == ["high"]


@needs_newline_names
@requires_bash
def test_ssh_config_fragment_with_a_newline_in_its_name_is_skipped_with_a_warning(
    tmp_path: Path,
) -> None:
    out = run_bash_plugin(
        tmp_path,
        SSH,
        uid=1000,
        files={
            "/etc/ssh/sshd_config.d/a\nb.conf": "PermitRootLogin yes\n",
            "/etc/ssh/sshd_config": "X11Forwarding yes\n",
        },
    )
    assert "LNX-SSH-ROOT-LOGIN" not in by_id(out)
    assert by_id(out)["LNX-SSH-X11-FORWARDING"] == ["low"]
    assert len(out.warnings) == 1 and "newline" in out.warnings[0]


# ---- linux-ssh-hardening: sshd_config fallback parsing ----


def _ssh_file(tmp_path: Path, config: str) -> PluginOutput:
    return run_bash_plugin(tmp_path, SSH, uid=1000, files={"/etc/ssh/sshd_config": config})


def _evidence(out: PluginOutput, finding_id: str) -> str:
    return next((f.evidence for f in out.findings if f.id == finding_id), "")


@requires_bash
def test_ssh_file_removal_syntax_does_not_flag_removed_algorithms(tmp_path: Path) -> None:
    out = _ssh_file(tmp_path, "Ciphers -3des-cbc,-aes128-cbc\nMACs -hmac-md5,-hmac-sha1-96\n")
    assert "LNX-SSH-WEAK-CIPHERS" not in by_id(out)
    assert "LNX-SSH-WEAK-MACS" not in by_id(out)


@requires_bash
def test_ssh_file_append_and_prepend_syntax_flags_the_added_weak_algorithms(
    tmp_path: Path,
) -> None:
    out = _ssh_file(tmp_path, "Ciphers +aes128-cbc,aes256-ctr\nMACs ^hmac-md5,hmac-sha2-256\n")
    ciphers = _evidence(out, "LNX-SSH-WEAK-CIPHERS")
    assert "aes128-cbc" in ciphers and "aes256-ctr" not in ciphers
    macs = _evidence(out, "LNX-SSH-WEAK-MACS")
    assert "hmac-md5" in macs and "hmac-sha2-256" not in macs


@requires_bash
@pytest.mark.parametrize(
    "line", ["PermitRootLogin=yes", "PermitRootLogin = yes", "PermitRootLogin= yes"]
)
def test_ssh_file_accepts_key_equals_value(tmp_path: Path, line: str) -> None:
    out = _ssh_file(tmp_path, f"{line}\n")
    assert by_id(out)["LNX-SSH-ROOT-LOGIN"] == ["high"]


@requires_bash
def test_ssh_file_ignores_match_blocks(tmp_path: Path) -> None:
    out = _ssh_file(tmp_path, "X11Forwarding no\nMatch User bob\n  PermitRootLogin yes\n")
    assert "LNX-SSH-ROOT-LOGIN" not in by_id(out)


# ---- final audit: a check must not stay silent when it could not look ----


@requires_bash
def test_updates_apt_counts_updates_that_need_new_packages(tmp_path: Path) -> None:
    """`upgrade` keeps back a new kernel; `dist-upgrade` (still simulated) lists it."""
    kernel = "Inst linux-image-6.1 (6.1.9 Debian-Security:12/stable-security [amd64])\n"
    shims = {"apt-get": [Cmd(kernel, pattern="*dist-upgrade*"), Cmd("")]}
    out = run_bash_plugin(tmp_path, UPD, uid=0, commands=shims)
    security = next(f for f in out.findings if f.id == "LNX-UPD-SECURITY")
    assert "linux-image-6.1" in security.evidence


@requires_bash
@pytest.mark.parametrize("tool", ["ss", "netstat"])
def test_listening_failure_warns_instead_of_looking_clean(tmp_path: Path, tool: str) -> None:
    out = run_bash_plugin(
        tmp_path, "linux-listening-services", uid=0, commands={tool: [Cmd("", status=1)]}
    )
    assert out.warnings and not out.findings


@requires_bash
def test_listening_without_root_checks_every_port_so_it_is_not_partial(tmp_path: Path) -> None:
    line = "tcp LISTEN 0 128 0.0.0.0:23 0.0.0.0:*\n"
    out = run_bash_plugin(
        tmp_path, "linux-listening-services", uid=1000, commands={"ss": [Cmd(line)]}
    )
    assert "LNX-SVC-NO-PROCESS-NAMES" in by_id(out)
    assert not any("PARTIAL" in finding for finding in by_id(out))


@requires_bash
@pytest.mark.parametrize(
    ("rule", "flagged"),
    [
        ("ana ALL=(ALL) NOPASSWD: ALL", True),
        ("ana ALL=(ALL) NOPASSWD: ALL, !/bin/su", True),
        ("ana ALL=(ALL) NOPASSWD:SETENV: ALL", True),
        ("ana ALL=(ALL) NOPASSWD: /bin/ls, ALL", True),
        ("ana ALL=(ALL) NOPASSWD: /bin/ls, PASSWD: ALL", False),
        ("ana ALL=(ALL) NOPASSWD: /opt/ALL-tools", False),
        ("ana ALL=(ALL) NOPASSWD: /usr/sbin/apachectl -k ALL", False),
        ("ana ALL=(ALL) NOPASSWD: /bin/a, PASSWD: /bin/b, NOPASSWD: ALL", True),
        ("ana ALL=(root,www-data) NOPASSWD: ALL", True),
    ],
)
def test_accounts_sudo_rules_that_give_root_without_a_password(
    tmp_path: Path, rule: str, flagged: bool
) -> None:
    files = {"/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n", "/etc/sudoers": f"{rule}\n"}
    out = run_bash_plugin(tmp_path, "linux-accounts-sudoers", uid=0, files=files)
    assert ("LNX-ACC-SUDO-NOPASSWD-ALL" in by_id(out)) is flagged


@requires_bash
def test_updates_with_an_empty_package_index_are_unknown_not_zero(tmp_path: Path) -> None:
    out = run_bash_plugin(tmp_path, UPD, uid=1000, commands={"apt-get": [Cmd("")]})
    assert "LNX-UPD-PARTIAL-CHECK" in by_id(out) and out.warnings
