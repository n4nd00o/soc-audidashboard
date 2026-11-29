"""Edge cases of the Linux plugins found in review: parsing precision and degraded runs."""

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
    assert by_id(out) == {"LNX-UPD-PARTIAL": ["info"]}
    assert len(out.warnings) == 1 and "apt-get" in out.warnings[0]


@pytest.mark.parametrize("status", [1, 2, 127])
@requires_bash
def test_updates_dnf_unexpected_exit_status_is_partial_with_a_warning(
    tmp_path: Path, status: int
) -> None:
    out = run_bash_plugin(tmp_path, UPD, uid=0, commands={"dnf": [Cmd("", "*", status)]})
    assert by_id(out) == {"LNX-UPD-PARTIAL": ["info"]}
    assert len(out.warnings) == 1 and "dnf" in out.warnings[0]


@requires_bash
def test_updates_dnf_clean_exit_zero_means_up_to_date(tmp_path: Path) -> None:
    out = run_bash_plugin(tmp_path, UPD, uid=0, commands={"dnf": [Cmd("", "*", 0)]})
    assert out.findings == [] and out.warnings == []
