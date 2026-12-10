"""An Internet exposure is silenced only when a stronger Deny rule blocks all of it."""

import json
from typing import Any

import pytest
from cloud_harness import CloudStub, FakeServer, Reply, azure_payload, gcp_payload, run_cloud_plugin


def ids(plugin: str, server: FakeServer, payload: dict, body: dict[str, Any]) -> list[str]:
    CloudStub(server).on(Reply(200, json.dumps(body).encode()))
    result = run_cloud_plugin(plugin, server, payload)
    assert result.returncode == 0, result.stderr
    return result.ids


def nsg_rule(access: str, level: int, /, **over: Any) -> dict[str, Any]:
    props = {
        "direction": "Inbound",
        "access": access,
        "priority": level,
        "protocol": "Tcp",
        "sourceAddressPrefix": "Internet",
        "sourcePortRange": "*",
        "destinationAddressPrefix": "*",
        "destinationPortRange": "22",
    }
    return {"name": f"{access}-{level}", "properties": {**props, **over}}


def nsg(server: FakeServer, *rules: dict[str, Any]) -> list[str]:
    group = {"id": "/nsg", "name": "nsg", "properties": {"securityRules": list(rules)}}
    return ids("azure-nsg-open", server, azure_payload(), {"value": [group]})


@pytest.mark.parametrize(
    "deny",
    [
        {},
        {"protocol": "*"},
        {"sourceAddressPrefix": "*"},
        {"destinationPortRange": "*"},
        {"destinationPortRange": "20-30"},
        {"destinationPortRange": "", "destinationPortRanges": ["80", "22"]},
    ],
)
def test_nsg_exposure_fully_denied_first_is_not_reported(
    fixture_mode: FakeServer, deny: dict[str, Any]
) -> None:
    assert nsg(fixture_mode, nsg_rule("Allow", 200), nsg_rule("Deny", 100, **deny)) == []


@pytest.mark.parametrize(
    "deny",
    [
        {"priority": 300},
        {"priority": None},
        {"direction": "Outbound"},
        {"protocol": "Udp"},
        {"sourceAddressPrefix": "10.0.0.0/8"},
        {"sourceAddressPrefix": "0.0.0.0/0"},  # IPv4 only: the Internet tag is wider
        {"sourcePortRange": "1024"},
        {"sourceApplicationSecurityGroups": [{"id": "x"}]},
        {"destinationAddressPrefix": "10.0.0.4"},
        {"destinationAddressPrefix": "", "destinationApplicationSecurityGroups": [{"id": "x"}]},
        {"destinationPortRange": "3389"},
    ],
)
def test_nsg_partial_or_weaker_deny_still_alerts(
    fixture_mode: FakeServer, deny: dict[str, Any]
) -> None:
    rules = [nsg_rule("Allow", 200), nsg_rule("Deny", 100, **deny)]
    assert nsg(fixture_mode, *rules) == ["NSG-OPEN-PORT-22"]


def test_nsg_all_ports_with_one_port_denied_still_alerts(fixture_mode: FakeServer) -> None:
    allow = nsg_rule("Allow", 200, destinationPortRange="*")
    assert nsg(fixture_mode, allow, nsg_rule("Deny", 100)) == ["NSG-OPEN-ALL-PORTS"]


def test_nsg_allow_stronger_than_the_deny_still_alerts(fixture_mode: FakeServer) -> None:
    rules = [nsg_rule("Allow", 50), nsg_rule("Deny", 100), nsg_rule("Allow", 200)]
    assert nsg(fixture_mode, *rules) == ["NSG-OPEN-PORT-22"]


def fw_rule(kind: str, level: int, /, **over: Any) -> dict[str, Any]:
    rule = {
        "name": f"{kind}-{level}",
        "network": "global/networks/default",
        "direction": "INGRESS",
        "priority": level,
        "sourceRanges": ["0.0.0.0/0"],
        kind: [{"IPProtocol": "tcp", "ports": ["22"]}],
    }
    return {**rule, **over}


def firewall(server: FakeServer, *rules: dict[str, Any]) -> list[str]:
    return ids("gcp-firewall-open", server, gcp_payload(), {"items": list(rules)})


@pytest.mark.parametrize(
    "deny",
    [
        {},
        {"priority": 1000},  # deny wins a tie
        {"denied": [{"IPProtocol": "all"}]},
        {"denied": [{"IPProtocol": "tcp"}]},
        {"denied": [{"IPProtocol": "tcp", "ports": ["20-30"]}]},
        {"sourceRanges": ["0.0.0.0/0", "::/0"]},
    ],
)
def test_firewall_exposure_fully_denied_is_not_reported(
    fixture_mode: FakeServer, deny: dict[str, Any]
) -> None:
    assert firewall(fixture_mode, fw_rule("allowed", 1000), fw_rule("denied", 900, **deny)) == []


def test_firewall_deny_on_the_same_tags_covers_the_allow(fixture_mode: FakeServer) -> None:
    allow = fw_rule("allowed", 1000, targetTags=["web"])
    deny = fw_rule("denied", 900, targetTags=["db", "web"])
    assert firewall(fixture_mode, allow, deny) == []


@pytest.mark.parametrize(
    "deny",
    [
        {"priority": 1001},
        {"disabled": True},
        {"direction": "EGRESS"},
        {"network": "global/networks/other"},
        {"sourceRanges": ["10.0.0.0/8"]},
        {"sourceRanges": ["::/0"]},
        {"targetTags": ["web"]},
        {"targetServiceAccounts": ["a@b"]},
        {"destinationRanges": ["10.0.0.4/32"]},
        {"denied": [{"IPProtocol": "udp"}]},
        {"denied": [{"IPProtocol": "tcp", "ports": ["3389"]}]},
    ],
)
def test_firewall_partial_or_weaker_deny_still_alerts(
    fixture_mode: FakeServer, deny: dict[str, Any]
) -> None:
    rules = [fw_rule("allowed", 1000), fw_rule("denied", 900, **deny)]
    assert firewall(fixture_mode, *rules) == ["GCP-FW-OPEN-PORT-22"]


def test_firewall_reports_only_the_source_left_open(fixture_mode: FakeServer) -> None:
    allow = fw_rule("allowed", 1000, sourceRanges=["0.0.0.0/0", "::/0"])
    CloudStub(fixture_mode).on(
        Reply(200, json.dumps({"items": [allow, fw_rule("denied", 900)]}).encode())
    )
    result = run_cloud_plugin("gcp-firewall-open", fixture_mode, gcp_payload())
    (finding,) = result.by_id("GCP-FW-OPEN-PORT-22")
    assert finding.evidence.endswith("source=::/0")
