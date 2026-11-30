"""Finds VPC firewall rules that allow the Internet in on SSH, RDP or every port."""

from typing import Any

from audidash_sdk import Reporter, run
from audidash_sdk.errors import CloudAccessDenied
from audidash_sdk.gcp import GcpClient

REFERENCES = ["CIS GCP Foundations 3.6", "CIS GCP Foundations 3.7", "ISO27002:2022 8.20"]
FIREWALLS_API = "https://compute.googleapis.com/compute/v1/projects/{project}/global/firewalls"
OPEN_SOURCES = frozenset({"0.0.0.0/0", "::/0"})
WATCHED_PORTS = {22: "SSH", 3389: "RDP"}
MAX_PORT = 65535


def port_bounds(text: str) -> tuple[int, int] | None:
    low, _, high = text.strip().partition("-")
    try:
        return int(low), int(high or low)
    except ValueError:
        return None


def exposures(allowed: dict[str, Any]) -> list[tuple[str, str]]:
    """``(finding id, label)`` for the SSH, RDP or all-ports exposure of one ``allowed`` entry."""
    protocol = str(allowed.get("IPProtocol") or "").lower()
    if protocol == "all":
        return [("GCP-FW-OPEN-ALL-PORTS", "todos os protocolos e portas")]
    if protocol not in ("tcp", "6"):
        return []
    ports = allowed.get("ports")
    if not ports:
        return [("GCP-FW-OPEN-ALL-PORTS", "todas as portas TCP")]
    found = []
    for text in ports:
        bounds = port_bounds(str(text))
        if bounds is None:
            continue
        if bounds == (0, MAX_PORT):
            found.append(("GCP-FW-OPEN-ALL-PORTS", "todas as portas TCP"))
            continue
        for port, label in WATCHED_PORTS.items():
            if bounds[0] <= port <= bounds[1]:
                found.append((f"GCP-FW-OPEN-PORT-{port}", f"{label} ({port})"))
    return found


def check_rule(rule: dict[str, Any], report: Reporter) -> None:
    if rule.get("direction") != "INGRESS" or rule.get("disabled"):
        return
    sources = [s for s in rule.get("sourceRanges") or [] if s in OPEN_SOURCES]
    if not sources:
        return
    name = str(rule.get("name") or "?")
    reported: set[str] = set()
    for allowed in rule.get("allowed") or []:
        for finding_id, label in exposures(allowed):
            if finding_id in reported:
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


def main(data: dict[str, Any], report: Reporter) -> None:
    client = GcpClient.from_input(data)
    project = client.project_id or str(data["target"])
    try:
        listing = client.gcp_get(FIREWALLS_API.format(project=project))
    except CloudAccessDenied:
        report.add(
            id="GCP-FW-PARTIAL-CHECK",
            title="Verificação parcial (permissão negada: compute.firewalls.list)",
            severity="info",
            category="compliance",
            evidence="action=compute.firewalls.list",
            recommendation="Conceda o papel roles/viewer ao projeto.",
            references=REFERENCES,
            item_key="compute.firewalls.list",
        )
        return
    for rule in listing.get("items") or []:
        check_rule(rule, report)


if __name__ == "__main__":
    run(main)
