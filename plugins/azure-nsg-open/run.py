"""Finds network security groups that allow the Internet in on administration ports.

An exposure is left out only when a Deny rule with higher precedence blocks all of it; when in
doubt (another destination, source port or protocol) it is reported.
"""

from typing import Any

from audidash_sdk import Reporter, run
from audidash_sdk.azure import AzureClient
from audidash_sdk.checks import PartialChecks, dicts, section

REFERENCES = ["CIS Azure Foundations 6.1", "CIS Azure Foundations 6.2", "ISO27002:2022 8.20"]
API_VERSION = "2023-09-01"
ANY_SOURCES = frozenset({"*", "internet", "any"})  # IPv4 and IPv6
INTERNET_SOURCES = ANY_SOURCES | {"0.0.0.0/0", "::/0"}
ACTION = "Microsoft.Network/networkSecurityGroups/read"
ADVICE = "Atribua a função Reader à assinatura."
ADMIN_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    445: "SMB",
    1433: "SQL Server",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    27017: "MongoDB",
}
CRITICAL_PORTS = frozenset({22, 3389})
MAX_PORT = 65535


def port_range(text: str) -> tuple[int, int] | None:
    text = text.strip()
    if text == "*":
        return 0, MAX_PORT
    low, _, high = text.partition("-")
    try:
        return int(low), int(high or low)
    except ValueError:
        return None


def values(props: dict[str, Any], single: str, plural: str) -> list[str]:
    """Azure keeps one value in ``single`` and several in ``plural``."""
    many = props.get(plural)
    found = [props.get(single), *(many if isinstance(many, list) else [])]
    return [str(item) for item in found if item]


def rule_ports(props: dict[str, Any]) -> list[tuple[int, int]]:
    texts = values(props, "destinationPortRange", "destinationPortRanges")
    return [bounds for bounds in map(port_range, texts) if bounds is not None]


def rule_sources(props: dict[str, Any]) -> set[str]:
    return {s.lower() for s in values(props, "sourceAddressPrefix", "sourceAddressPrefixes")}


def exposures(bounds: tuple[int, int]) -> list[tuple[str, str, str, tuple[int, int]]]:
    """``(finding id, label, severity, ports)`` for what an inbound Allow rule opens."""
    if bounds == (0, MAX_PORT):
        return [("NSG-OPEN-ALL-PORTS", "todas as portas", "high", bounds)]
    return [
        (
            f"NSG-OPEN-PORT-{port}",
            f"{label} ({port})",
            "high" if port in CRITICAL_PORTS else "medium",
            (port, port),
        )
        for port, label in ADMIN_PORTS.items()
        if bounds[0] <= port <= bounds[1]
    ]


def denies(deny: dict[str, Any], allow: dict[str, Any], ports: tuple[int, int]) -> bool:
    """True when ``deny`` is evaluated before ``allow`` and blocks all of its ``ports``."""
    first, second = deny.get("priority"), allow.get("priority")
    if not isinstance(first, int) or not isinstance(second, int) or first >= second:
        return False
    if str(deny.get("protocol")).lower() not in ("*", str(allow.get("protocol")).lower()):
        return False
    if deny.get("sourceApplicationSecurityGroups") or "*" not in values(
        deny, "sourcePortRange", "sourcePortRanges"
    ):
        return False
    if "*" not in values(deny, "destinationAddressPrefix", "destinationAddressPrefixes"):
        return False
    blocked = rule_sources(deny)
    if not (blocked & ANY_SOURCES or (rule_sources(allow) & INTERNET_SOURCES) <= blocked):
        return False
    return any(low <= ports[0] and ports[1] <= high for low, high in rule_ports(deny))


def check_group(group: dict[str, Any], report: Reporter) -> None:
    name = str(group.get("name") or "?")
    rules = [
        (str(rule.get("name") or "?"), section(rule, "properties"))
        for rule in dicts(section(group, "properties").get("securityRules"))
    ]
    inbound = [(rule, props) for rule, props in rules if props.get("direction") == "Inbound"]
    blocks = [props for _, props in inbound if props.get("access") == "Deny"]
    reported: set[str] = set()
    for rule, props in inbound:
        if props.get("access") != "Allow" or not rule_sources(props) & INTERNET_SOURCES:
            continue
        if str(props.get("protocol")).lower() not in ("*", "tcp", "udp"):
            continue
        for exposure in (item for bounds in rule_ports(props) for item in exposures(bounds)):
            finding_id, label, severity, ports = exposure
            if finding_id in reported or any(denies(deny, props, ports) for deny in blocks):
                continue
            reported.add(finding_id)
            report.add(
                id=finding_id,
                title=f"NSG aberto à Internet em {label}: {name}",
                severity=severity,
                category="misconfiguration",
                evidence=f"nsg={name}; rule={rule}; source=Internet",
                recommendation="Restrinja a origem a endereços conhecidos ou use Bastion/VPN.",
                references=REFERENCES,
                item_key=str(group.get("id") or name),
            )


def check_groups(client: AzureClient, path: str, report: Reporter) -> None:
    for group in dicts(client.arm_get(path, API_VERSION).get("value")):
        check_group(group, report)


def main(data: dict[str, Any], report: Reporter) -> None:
    client = AzureClient.from_input(data)
    subscription = client.subscription_id or str(data["target"])
    path = f"/subscriptions/{subscription}/providers/Microsoft.Network/networkSecurityGroups"
    with PartialChecks(report, "NSG-PARTIAL-CHECK", REFERENCES, ADVICE) as partial:
        partial.attempt(ACTION, "", check_groups, client, path, report)


if __name__ == "__main__":
    run(main, max_findings=500)
