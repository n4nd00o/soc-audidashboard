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
