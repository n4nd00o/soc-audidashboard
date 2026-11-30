"""Finds S3 buckets that can be reached by the public (read-only: List/Get calls only)."""

from typing import Any

from audidash_sdk import Reporter, run
from audidash_sdk.aws import AwsClient, AwsError, aws_session_from_input
from audidash_sdk.errors import CloudAccessDenied
from audidash_sdk.http import safe_parse_xml

REFERENCES = ["CIS AWS Foundations 2.1.4", "ISO27002:2022 8.3"]
MAX_BUCKETS = 500
PUBLIC_GROUPS = {
    "http://acs.amazonaws.com/groups/global/AllUsers": "AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": "AuthenticatedUsers",
}
PAB_SETTINGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
ABSENT_CODES = frozenset({"NoSuchPublicAccessBlockConfiguration", "NoSuchBucketPolicy"})


def partial(report: Reporter, reported: set[str], action: str) -> None:
    if action in reported:
        return
    reported.add(action)
    report.add(
        id="S3-PARTIAL-CHECK",
        title=f"Verificação parcial (permissão negada: {action})",
        severity="info",
        category="compliance",
        evidence=f"action={action}",
        recommendation="Conceda a permissão de leitura (política SecurityAudit) e repita.",
        references=REFERENCES,
        item_key=action,
    )


def fetch(client: AwsClient, bucket: str, subresource: str) -> Any:
    """The parsed subresource, or None when the bucket has no such configuration."""
    try:
        return safe_parse_xml(client.s3_get(bucket, subresource).body)
    except AwsError as exc:
        if isinstance(exc, CloudAccessDenied) or exc.code not in ABSENT_CODES:
            raise
        return None


def check_bucket(client: AwsClient, report: Reporter, reported: set[str], bucket: str) -> None:
    def add(finding_id: str, title: str, severity: str, evidence: str, fix: str) -> None:
        report.add(
            id=finding_id,
            title=title,
            severity=severity,
            category="misconfiguration",
            evidence=f"bucket={bucket}; {evidence}",
            recommendation=fix,
            references=REFERENCES,
            item_key=bucket,
        )

    try:
        block = fetch(client, bucket, "publicAccessBlock")
        weak = [
            name
            for name in PAB_SETTINGS
            if block is None or (block.findtext(name) or "").lower() != "true"
        ]
        if weak:
            add(
                "S3-PUBLIC-ACCESS-BLOCK-INCOMPLETE",
                f"Bucket S3 sem o bloqueio de acesso público completo: {bucket}",
                "medium",
                "disabled=" + ",".join(weak),
                "Ative as quatro opções de Block Public Access no bucket.",
            )
    except CloudAccessDenied:
        partial(report, reported, "s3:GetBucketPublicAccessBlock")
    try:
        status = fetch(client, bucket, "policyStatus")
        if status is not None and (status.findtext("IsPublic") or "").lower() == "true":
            add(
                "S3-POLICY-PUBLIC",
                f"A política do bucket S3 o torna público: {bucket}",
                "high",
                "policyStatus.IsPublic=true",
                "Remova os princípios curinga (*) da política ou restrinja-os por condição.",
            )
    except CloudAccessDenied:
        partial(report, reported, "s3:GetBucketPolicyStatus")
    try:
        acl = fetch(client, bucket, "acl")
        grants = [] if acl is None else acl.findall(".//Grant")
        for grant in grants:
            group = PUBLIC_GROUPS.get(grant.findtext("Grantee/URI") or "")
            if group:
                permission = grant.findtext("Permission") or "?"
                add(
                    "S3-ACL-PUBLIC",
                    f"A ACL do bucket S3 concede acesso a {group}: {bucket}",
                    "high",
                    f"grantee={group}; permission={permission}",
                    "Remova a concessão da ACL e use Block Public Access.",
                )
    except CloudAccessDenied:
        partial(report, reported, "s3:GetBucketAcl")


def main(data: dict[str, Any], report: Reporter) -> None:
    client = AwsClient(aws_session_from_input(data))
    reported: set[str] = set()
    report.warn(
        "O bloqueio de acesso público no nível da conta (S3 Control) não foi verificado: "
        "o SDK não acessa o host s3-control; só os buckets foram avaliados."
    )
    try:
        root = client.s3_list_buckets()
    except CloudAccessDenied:
        partial(report, reported, "s3:ListAllMyBuckets")
        return
    names = [node.text for node in root.findall(".//Bucket/Name") if node.text]
    if len(names) > MAX_BUCKETS:
        report.warn(f"{len(names)} buckets: apenas os primeiros {MAX_BUCKETS} foram avaliados.")
    for name in names[:MAX_BUCKETS]:
        check_bucket(client, report, reported, name)


if __name__ == "__main__":
    run(main)
