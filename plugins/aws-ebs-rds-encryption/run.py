"""Checks EBS default encryption and RDS storage encryption in every audited region."""

from typing import Any

from audidash_sdk import Reporter, run
from audidash_sdk.aws import AwsClient, aws_session_from_input
from audidash_sdk.errors import CloudAccessDenied

REFERENCES = ["CIS AWS Foundations 2.2.1", "CIS AWS Foundations 2.3.1", "ISO27002:2022 8.24"]
EC2_VERSION = "2016-11-15"
RDS_VERSION = "2014-10-31"
DEFAULT_REGION = "us-east-1"


def partial(report: Reporter, region: str, action: str) -> None:
    report.add(
        id="ENCRYPTION-PARTIAL-CHECK",
        title=f"Verificação parcial (permissão negada: {action})",
        severity="info",
        category="compliance",
        evidence=f"region={region}; action={action}",
        recommendation="Conceda a permissão de leitura (política SecurityAudit) e repita.",
        references=REFERENCES,
        item_key=f"{region}:{action}",
    )


def check_ebs(client: AwsClient, region: str, report: Reporter) -> None:
    try:
        root = client.query_api("ec2", region, "GetEbsEncryptionByDefault", {}, EC2_VERSION)
    except CloudAccessDenied:
        partial(report, region, "ec2:GetEbsEncryptionByDefault")
        return
    if (root.findtext("ebsEncryptionByDefault") or "").lower() != "true":
        report.add(
            id="EBS-DEFAULT-ENCRYPTION-OFF",
            title=f"A criptografia padrão de volumes EBS está desligada em {region}",
            severity="medium",
            category="misconfiguration",
            evidence=f"region={region}; ebsEncryptionByDefault=false",
            recommendation="Habilite a criptografia do EBS por padrão na região.",
            references=REFERENCES,
            item_key=region,
        )


def check_rds(client: AwsClient, region: str, report: Reporter) -> None:
    try:
        for page in client.query_api_pages("rds", region, "DescribeDBInstances", {}, RDS_VERSION):
            for instance in page.iter("DBInstance"):
                name = instance.findtext("DBInstanceIdentifier") or "?"
                if (instance.findtext("StorageEncrypted") or "").lower() != "true":
                    report.add(
                        id="RDS-STORAGE-NOT-ENCRYPTED",
                        title=f"Instância RDS sem criptografia em repouso: {name}",
                        severity="medium",
                        category="misconfiguration",
                        evidence=f"region={region}; instance={name}; StorageEncrypted=false",
                        recommendation="Restaure um snapshot cifrado em uma nova instância.",
                        references=REFERENCES,
                        item_key=f"{region}:{name}",
                    )
    except CloudAccessDenied:
        partial(report, region, "rds:DescribeDBInstances")


def main(data: dict[str, Any], report: Reporter) -> None:
    session = aws_session_from_input(data)
    client = AwsClient(session)
    for region in session.regions or (DEFAULT_REGION,):
        check_ebs(client, region, report)
        check_rds(client, region, report)


if __name__ == "__main__":
    run(main)
