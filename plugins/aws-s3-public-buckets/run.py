"""Finds S3 buckets that can be reached by the public (read-only: List/Get calls only)."""

from typing import Any

from audidash_sdk import Reporter, run
from audidash_sdk.aws import AwsClient, AwsError, aws_session_from_input, is_bucket_name
from audidash_sdk.checks import PartialChecks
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
LIST_ACTION = "s3:ListAllMyBuckets"
ADVICE = "Conceda a permissão de leitura (política SecurityAudit)."


def fetch(client: AwsClient, bucket: str, subresource: str) -> Any:
    """The parsed subresource, or None when the bucket has no such configuration."""
    try:
        return safe_parse_xml(client.s3_get(bucket, subresource).body)
    except AwsError as exc:
        if isinstance(exc, CloudAccessDenied) or exc.code not in ABSENT_CODES:
            raise
        return None


def add(
    report: Reporter, bucket: str, finding_id: str, title: str, severity: str, *, why: str, fix: str
) -> None:
    report.add(
        id=finding_id,
        title=f"{title}: {bucket}",
        severity=severity,
        category="misconfiguration",
        evidence=f"bucket={bucket}; {why}",
        recommendation=fix,
        references=REFERENCES,
        item_key=bucket,
    )


def check_block(client: AwsClient, bucket: str, report: Reporter) -> None:
    block = fetch(client, bucket, "publicAccessBlock")
    weak = [
        name
        for name in PAB_SETTINGS
        if block is None or (block.findtext(name) or "").lower() != "true"
    ]
    if weak:
        add(
            report,
            bucket,
            "S3-PUBLIC-ACCESS-BLOCK-INCOMPLETE",
            "Bucket S3 sem o bloqueio de acesso público completo",
            "medium",
            why="disabled=" + ",".join(weak),
            fix="Ative as quatro opções de Block Public Access no bucket.",
        )


def check_policy(client: AwsClient, bucket: str, report: Reporter) -> None:
    status = fetch(client, bucket, "policyStatus")
    if status is not None and (status.findtext("IsPublic") or "").lower() == "true":
        add(
            report,
            bucket,
            "S3-POLICY-PUBLIC",
            "A política do bucket S3 o torna público",
            "high",
            why="policyStatus.IsPublic=true",
            fix="Remova os princípios curinga (*) da política ou restrinja-os por condição.",
        )


def check_acl(client: AwsClient, bucket: str, report: Reporter) -> None:
    acl = fetch(client, bucket, "acl")
    grants = []
    for grant in [] if acl is None else acl.findall(".//Grant"):
        group = PUBLIC_GROUPS.get(grant.findtext("Grantee/URI") or "")
        if group:
            grants.append(f"{group}:{grant.findtext('Permission') or '?'}")
    if grants:
        add(
            report,
            bucket,
            "S3-ACL-PUBLIC",
            "A ACL do bucket S3 concede acesso público",
            "high",
            why="grants=" + ",".join(grants),
            fix="Remova a concessão da ACL e use Block Public Access.",
        )


CHECKS = (
    ("s3:GetBucketPublicAccessBlock", check_block),
    ("s3:GetBucketPolicyStatus", check_policy),
    ("s3:GetBucketAcl", check_acl),
)


def check_existing(check: Any, client: AwsClient, bucket: str, report: Reporter) -> None:
    try:
        check(client, bucket, report)
    except AwsError as exc:
        if exc.code != "NoSuchBucket":  # deleted since the listing: nothing left to audit
            raise


def check_buckets(client: AwsClient, report: Reporter, partial: PartialChecks) -> None:
    root = client.s3_list_buckets()
    names = [node.text for node in root.findall(".//Bucket/Name") if node.text]
    if len(names) > MAX_BUCKETS:
        partial.note(LIST_ACTION, "", f"só os primeiros {MAX_BUCKETS} de {len(names)} buckets")
    for name in names[:MAX_BUCKETS]:
        if not is_bucket_name(name):
            partial.note(LIST_ACTION, name, "nome de bucket inválido")
            continue
        for action, check in CHECKS:
            partial.attempt(action, name, check_existing, check, client, name, report)


def main(data: dict[str, Any], report: Reporter) -> None:
    client = AwsClient(aws_session_from_input(data))
    report.warn(
        "O bloqueio de acesso público no nível da conta (S3 Control) não foi verificado: "
        "o SDK não acessa o host s3-control; só os buckets foram avaliados."
    )
    with PartialChecks(report, "S3-PARTIAL-CHECK", REFERENCES, ADVICE) as partial:
        partial.attempt(LIST_ACTION, "", check_buckets, client, report, partial)


if __name__ == "__main__":
    run(main, max_findings=500)
