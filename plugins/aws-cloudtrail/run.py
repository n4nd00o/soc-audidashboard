"""Checks that CloudTrail logs every region, validates log files and encrypts them with KMS."""

from typing import Any

from audidash_sdk import Reporter, run
from audidash_sdk.aws import AwsClient, aws_session_from_input
from audidash_sdk.errors import CloudAccessDenied

REFERENCES = [
    "CIS AWS Foundations 3.1",
    "CIS AWS Foundations 3.2",
    "CIS AWS Foundations 3.7",
    "ISO27002:2022 8.15",
    "ISO27002:2022 8.24",
]
DEFAULT_REGION = "us-east-1"
TARGET_PREFIX = "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101."
KEY_ITEM = "cloudtrail"


def partial(report: Reporter, action: str) -> None:
    report.add(
        id="CLOUDTRAIL-PARTIAL-CHECK",
        title=f"Verificação parcial (permissão negada: {action})",
        severity="info",
        category="compliance",
        evidence=f"action={action}",
        recommendation="Conceda a permissão de leitura (política SecurityAudit) e repita.",
        references=REFERENCES,
        item_key=action,
    )


def trail_status(
    client: AwsClient, region: str, trail: dict[str, Any], report: Reporter
) -> bool | None:
    """``IsLogging`` of a trail, or None when the permission is denied."""
    home = str(trail.get("HomeRegion") or region)
    try:
        status = client.json_api(
            "cloudtrail", home, TARGET_PREFIX + "GetTrailStatus", {"Name": trail["TrailARN"]}
        )
    except CloudAccessDenied:
        partial(report, "cloudtrail:GetTrailStatus")
        return None
    return bool(status.get("IsLogging"))


def main(data: dict[str, Any], report: Reporter) -> None:
    session = aws_session_from_input(data)
    region = session.regions[0] if session.regions else DEFAULT_REGION
    client = AwsClient(session)
    try:
        listing = client.json_api(
            "cloudtrail", region, TARGET_PREFIX + "DescribeTrails", {"includeShadowTrails": True}
        )
    except CloudAccessDenied:
        partial(report, "cloudtrail:DescribeTrails")
        return
    trails = {t["TrailARN"]: t for t in listing.get("trailList", []) if t.get("TrailARN")}

    def add(finding_id: str, title: str, severity: str, evidence: str, fix: str, key: str) -> None:
        report.add(
            id=finding_id,
            title=title,
            severity=severity,
            category="misconfiguration",
            evidence=evidence,
            recommendation=fix,
            references=REFERENCES,
            item_key=key,
        )

    if not trails:
        add(
            "CLOUDTRAIL-NO-TRAIL",
            "Nenhuma trilha do CloudTrail foi encontrada",
            "high",
            "trails=0",
            "Crie uma trilha multirregião com validação de arquivos de log.",
            KEY_ITEM,
        )
        return
    multi_region_logging = False
    for arn, trail in trails.items():
        name = str(trail.get("Name") or arn)
        logging = trail_status(client, region, trail, report)
        if trail.get("IsMultiRegionTrail") and logging is not False:
            multi_region_logging = True
        if logging is False:
            add(
                "CLOUDTRAIL-NOT-LOGGING",
                f"A trilha do CloudTrail está com o registro desligado: {name}",
                "medium",
                f"trail={name}; IsLogging=false",
                "Inicie o registro da trilha.",
                arn,
            )
        if not trail.get("LogFileValidationEnabled"):
            add(
                "CLOUDTRAIL-NO-LOG-VALIDATION",
                f"A trilha do CloudTrail não valida a integridade dos logs: {name}",
                "medium",
                f"trail={name}; LogFileValidationEnabled=false",
                "Habilite a validação de arquivos de log na trilha.",
                arn,
            )
        if not trail.get("KmsKeyId"):
            add(
                "CLOUDTRAIL-NO-KMS",
                f"A trilha do CloudTrail não cifra os logs com uma chave KMS: {name}",
                "low",
                f"trail={name}; KmsKeyId=none",
                "Configure uma chave KMS gerenciada pelo cliente na trilha.",
                arn,
            )
    if not multi_region_logging:
        add(
            "CLOUDTRAIL-NO-MULTIREGION",
            "Nenhuma trilha multirregião está registrando eventos",
            "high",
            f"trails={len(trails)}; multi_region_logging=false",
            "Crie ou ative uma trilha multirregião para registrar todas as regiões.",
            KEY_ITEM,
        )


if __name__ == "__main__":
    run(main)
