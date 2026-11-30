"""Finds EC2 security groups that allow the whole Internet in on administration ports."""

import xml.etree.ElementTree as ET  # noqa: S405  # nosec B405
from typing import Any

from audidash_sdk import Reporter, run
from audidash_sdk.aws import AwsClient, aws_session_from_input
from audidash_sdk.errors import CloudAccessDenied

REFERENCES = ["CIS AWS Foundations 5.2", "CIS AWS Foundations 5.3", "ISO27002:2022 8.20"]
EC2_VERSION = "2016-11-15"
DEFAULT_REGION = "us-east-1"
OPEN_SOURCES = {"cidrIp": "0.0.0.0/0", "cidrIpv6": "::/0"}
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
    6379: "Redis",
    9200: "Elasticsearch",
    27017: "MongoDB",
}
CRITICAL_PORTS = frozenset({22, 3389})
ALL_PORTS = (0, 65535)


def open_sources(permission: ET.Element) -> list[str]:
    found = []
    for tag, cidr in OPEN_SOURCES.items():
        ranges = permission.findall("ipRanges/item" if tag == "cidrIp" else "ipv6Ranges/item")
        if any(item.findtext(tag) == cidr for item in ranges):
            found.append(cidr)
    return found


def exposed_ports(permission: ET.Element) -> list[tuple[str, str, str]]:
    """``(finding id, label, severity)`` for each risky port the rule opens."""
    protocol = permission.findtext("ipProtocol") or ""
    if protocol == "-1":
        return [("SG-OPEN-ALL-PORTS", "todas as portas", "high")]
    if protocol not in ("tcp", "udp", "6", "17"):
        return []
    try:
        low = int(permission.findtext("fromPort") or "")
        high = int(permission.findtext("toPort") or "")
    except ValueError:
        return []
    if (low, high) == ALL_PORTS:
        return [("SG-OPEN-ALL-PORTS", "todas as portas", "high")]
    found = []
    for port, label in ADMIN_PORTS.items():
        if low <= port <= high:
            severity = "high" if port in CRITICAL_PORTS else "medium"
            found.append((f"SG-OPEN-PORT-{port}", f"{label} ({port})", severity))
    return found


def check_group(group: ET.Element, region: str, report: Reporter) -> None:
    group_id = group.findtext("groupId") or "?"
    name = group.findtext("groupName") or ""
    reported: set[str] = set()
    for permission in group.findall("ipPermissions/item"):
        sources = open_sources(permission)
        if not sources:
            continue
        for finding_id, label, severity in exposed_ports(permission):
            if finding_id in reported:
                continue
            reported.add(finding_id)
            report.add(
                id=finding_id,
                title=f"Security group aberto à Internet em {label}: {group_id}",
                severity=severity,
                category="misconfiguration",
                evidence=(
                    f"region={region}; group={group_id}; name={name}; source={','.join(sources)}"
                ),
                recommendation="Restrinja a origem a endereços conhecidos ou use um bastion/VPN.",
                references=REFERENCES,
                item_key=f"{region}:{group_id}",
            )


def main(data: dict[str, Any], report: Reporter) -> None:
    session = aws_session_from_input(data)
    client = AwsClient(session)
    for region in session.regions or (DEFAULT_REGION,):
        try:
            for page in client.query_api_pages(
                "ec2", region, "DescribeSecurityGroups", {}, EC2_VERSION
            ):
                for group in page.findall("securityGroupInfo/item"):
                    check_group(group, region, report)
        except CloudAccessDenied:
            report.add(
                id="SG-PARTIAL-CHECK",
                title="Verificação parcial (permissão negada: ec2:DescribeSecurityGroups)",
                severity="info",
                category="compliance",
                evidence=f"region={region}; action=ec2:DescribeSecurityGroups",
                recommendation="Conceda a permissão de leitura (política SecurityAudit).",
                references=REFERENCES,
                item_key=region,
            )


if __name__ == "__main__":
    run(main)
