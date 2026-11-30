"""Finds network security groups that allow the Internet in on administration ports."""

from typing import Any

from audidash_sdk import Reporter, run
from audidash_sdk.azure import AzureClient
from audidash_sdk.errors import CloudAccessDenied

REFERENCES = ["CIS Azure Foundations 6.1", "CIS Azure Foundations 6.2", "ISO27002:2022 8.20"]
API_VERSION = "2023-09-01"
INTERNET_SOURCES = frozenset({"*", "internet", "any", "0.0.0.0/0", "::/0"})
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


def rule_ports(props: dict[str, Any]) -> list[str]:
    ranges = [str(props.get("destinationPortRange") or "")]
    ranges += [str(item) for item in props.get("destinationPortRanges") or []]
    return [item for item in ranges if item]


def open_to_internet(props: dict[str, Any]) -> bool:
    sources = [str(props.get("sourceAddressPrefix") or "")]
    sources += [str(item) for item in props.get("sourceAddressPrefixes") or []]
    return any(item.lower() in INTERNET_SOURCES for item in sources)


def exposures(props: dict[str, Any]) -> list[tuple[str, str, str]]:
    """``(finding id, label, severity)`` for each risky port an inbound Allow rule opens."""
    found: list[tuple[str, str, str]] = []
    for text in rule_ports(props):
        bounds = port_range(text)
        if bounds is None:
            continue
        if bounds == (0, MAX_PORT):
            found.append(("NSG-OPEN-ALL-PORTS", "todas as portas", "high"))
            continue
        for port, label in ADMIN_PORTS.items():
            if bounds[0] <= port <= bounds[1]:
                severity = "high" if port in CRITICAL_PORTS else "medium"
                found.append((f"NSG-OPEN-PORT-{port}", f"{label} ({port})", severity))
    return found


def check_group(group: dict[str, Any], report: Reporter) -> None:
    name = str(group.get("name") or "?")
    reported: set[str] = set()
    for rule in (group.get("properties") or {}).get("securityRules") or []:
        props = rule.get("properties") or {}
        inbound_allow = props.get("direction") == "Inbound" and props.get("access") == "Allow"
        if not inbound_allow or str(props.get("protocol")).lower() not in ("*", "tcp", "udp"):
            continue
        if not open_to_internet(props):
            continue
        for finding_id, label, severity in exposures(props):
            if finding_id in reported:
                continue
            reported.add(finding_id)
            report.add(
                id=finding_id,
                title=f"NSG aberto à Internet em {label}: {name}",
                severity=severity,
                category="misconfiguration",
                evidence=f"nsg={name}; rule={rule.get('name') or '?'}; source=Internet",
                recommendation="Restrinja a origem a endereços conhecidos ou use Bastion/VPN.",
                references=REFERENCES,
                item_key=str(group.get("id") or name),
            )


def main(data: dict[str, Any], report: Reporter) -> None:
    client = AzureClient.from_input(data)
    subscription = client.subscription_id or str(data["target"])
    path = f"/subscriptions/{subscription}/providers/Microsoft.Network/networkSecurityGroups"
    try:
        listing = client.arm_get(path, API_VERSION)
    except CloudAccessDenied:
        report.add(
            id="NSG-PARTIAL-CHECK",
            title=(
                "Verificação parcial (permissão negada: "
                "Microsoft.Network/networkSecurityGroups/read)"
            ),
            severity="info",
            category="compliance",
            evidence="action=Microsoft.Network/networkSecurityGroups/read",
            recommendation="Atribua a função Reader à assinatura.",
            references=REFERENCES,
            item_key="networkSecurityGroups",
        )
        return
    for group in listing.get("value", []):
        check_group(group, report)


if __name__ == "__main__":
    run(main)
