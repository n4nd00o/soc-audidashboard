"""Finds VPC firewall rules that allow the Internet in on SSH, RDP or every port.

An exposure is left out only when a deny rule of the same network, with the same or higher
precedence, blocks all of it; when in doubt it is reported. Hierarchical and network firewall
policies are not read.
"""

from typing import Any

from audidash_sdk import Reporter, run
from audidash_sdk.checks import PartialChecks, dicts
from audidash_sdk.gcp import GcpClient

REFERENCES = ["CIS GCP Foundations 3.6", "CIS GCP Foundations 3.7", "ISO27002:2022 8.20"]
FIREWALLS_API = "https://compute.googleapis.com/compute/v1/projects/{project}/global/firewalls"
OPEN_SOURCES = ("0.0.0.0/0", "::/0")
DEFAULT_PRIORITY = 1000
ACTION = "compute.firewalls.list"
ADVICE = "Conceda o papel roles/viewer ao projeto."
WATCHED_PORTS = {22: "SSH", 3389: "RDP"}
MAX_PORT = 65535
ALL_PORTS = (0, MAX_PORT)
TCP = ("tcp", "6")


def port_bounds(text: str) -> tuple[int, int] | None:
    low, _, high = text.strip().partition("-")
    try:
        return int(low), int(high or low)
    except ValueError:
        return None


def entry_ports(entry: dict[str, Any]) -> list[tuple[int, int]]:
    """The port ranges of an ``allowed``/``denied`` entry; no ``ports`` means all of them."""
    ports = entry.get("ports")
    if not ports:
        return [ALL_PORTS]
    texts = ports if isinstance(ports, list) else []
    return [bounds for bounds in (port_bounds(str(text)) for text in texts) if bounds]


def protocol_of(entry: dict[str, Any]) -> str:
    return str(entry.get("IPProtocol") or "").lower()


def exposures(allowed: dict[str, Any]) -> list[tuple[str, str, tuple[int, int]]]:
    """``(finding id, label, ports)`` for the SSH, RDP or all-ports exposure of one entry."""
    if protocol_of(allowed) == "all":
        return [("GCP-FW-OPEN-ALL-PORTS", "todos os protocolos e portas", ALL_PORTS)]
    if protocol_of(allowed) not in TCP:
        return []
    found = []
    for bounds in entry_ports(allowed):
        if bounds == ALL_PORTS:
            found.append(("GCP-FW-OPEN-ALL-PORTS", "todas as portas TCP", bounds))
            continue
        for port, label in WATCHED_PORTS.items():
            if bounds[0] <= port <= bounds[1]:
                found.append((f"GCP-FW-OPEN-PORT-{port}", f"{label} ({port})", (port, port)))
    return found


def names(rule: dict[str, Any], key: str) -> set[str]:
    value = rule.get(key)
    return {str(item) for item in value} if isinstance(value, list) else set()


def priority(rule: dict[str, Any]) -> int:
    value = rule.get("priority")
    return value if isinstance(value, int) else DEFAULT_PRIORITY


def same_targets(deny: dict[str, Any], allow: dict[str, Any]) -> bool:
    """True when every instance ``allow`` applies to is also a target of ``deny``."""
    if names(deny, "destinationRanges"):
        return False
    keys = ("targetTags", "targetServiceAccounts")
    if not any(names(deny, key) for key in keys):
        return True
    return any(names(allow, key) and names(allow, key) <= names(deny, key) for key in keys)


def blocks(deny: dict[str, Any], protocol: str, ports: tuple[int, int]) -> bool:
    for entry in dicts(deny.get("denied")):
        if protocol_of(entry) == "all":
            return True
        if protocol not in TCP or protocol_of(entry) not in TCP:
            continue
        if any(low <= ports[0] and ports[1] <= high for low, high in entry_ports(entry)):
            return True
    return False


def check_rule(rule: dict[str, Any], denies: list[dict[str, Any]], report: Reporter) -> None:
    name = str(rule.get("name") or "?")
    stronger = [
        deny
        for deny in denies
        if deny.get("network") == rule.get("network")
        and priority(deny) <= priority(rule)
        and same_targets(deny, rule)
    ]
    reported: set[str] = set()
    for allowed in dicts(rule.get("allowed")):
        for finding_id, label, ports in exposures(allowed):
            active = [deny for deny in stronger if blocks(deny, protocol_of(allowed), ports)]
            sources = [
                source
                for source in OPEN_SOURCES
                if source in names(rule, "sourceRanges")
                and not any(source in names(deny, "sourceRanges") for deny in active)
            ]
            if finding_id in reported or not sources:
                continue
            reported.add(finding_id)
            report.add(
                id=finding_id,
                title=f"Regra de firewall aberta à Internet em {label}: {name}",
                severity="high",
                category="misconfiguration",
                evidence=f"rule={name}; network={rule.get('network', '?')}; "
                f"source={','.join(sources)}",
                recommendation="Restrinja sourceRanges a endereços conhecidos ou use IAP/VPN.",
                references=REFERENCES,
                item_key=name,
            )


def check_rules(client: GcpClient, project: str, report: Reporter) -> None:
    listing = client.gcp_get(FIREWALLS_API.format(project=project))
    active = [
        rule
        for rule in dicts(listing.get("items"))
        if rule.get("direction") == "INGRESS" and not rule.get("disabled")
    ]
    denies = [rule for rule in active if rule.get("denied")]
    for rule in active:
        check_rule(rule, denies, report)


def main(data: dict[str, Any], report: Reporter) -> None:
    client = GcpClient.from_input(data)
    project = client.project_id or str(data["target"])
    with PartialChecks(report, "GCP-FW-PARTIAL-CHECK", REFERENCES, ADVICE) as partial:
        partial.attempt(ACTION, "", check_rules, client, project, report)


if __name__ == "__main__":
    run(main, max_findings=500)
