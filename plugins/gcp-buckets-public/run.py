"""Finds Cloud Storage buckets open to allUsers/allAuthenticatedUsers (read-only GETs)."""

import urllib.parse
from typing import Any

from audidash_sdk import Reporter, run
from audidash_sdk.errors import CloudAccessDenied
from audidash_sdk.gcp import GcpClient

REFERENCES = ["CIS GCP Foundations 5.1", "CIS GCP Foundations 5.2", "ISO27002:2022 8.3"]
STORAGE_API = "https://storage.googleapis.com/storage/v1/b"
PUBLIC_MEMBERS = frozenset({"allUsers", "allAuthenticatedUsers"})
MAX_BUCKETS = 500


def partial(report: Reporter, reported: set[str], action: str) -> None:
    if action in reported:
        return
    reported.add(action)
    report.add(
        id="GCS-PARTIAL-CHECK",
        title=f"Verificação parcial (permissão negada: {action})",
        severity="info",
        category="compliance",
        evidence=f"action={action}",
        recommendation="Conceda os papéis roles/viewer e roles/iam.securityReviewer.",
        references=REFERENCES,
        item_key=action,
    )


def public_bindings(policy: dict[str, Any]) -> list[tuple[str, str]]:
    found = []
    for binding in policy.get("bindings") or []:
        for member in binding.get("members") or []:
            if member in PUBLIC_MEMBERS:
                found.append((str(binding.get("role") or "?"), member))
    return found


def check_bucket(
    client: GcpClient, bucket: dict[str, Any], report: Reporter, reported: set[str]
) -> None:
    name = str(bucket.get("name") or "")
    if not name:
        return
    uniform = ((bucket.get("iamConfiguration") or {}).get("uniformBucketLevelAccess") or {}).get(
        "enabled"
    )
    if uniform is not True:
        report.add(
            id="GCS-NO-UNIFORM-ACCESS",
            title=f"Bucket sem acesso uniforme em nível de bucket: {name}",
            severity="low",
            category="misconfiguration",
            evidence=f"bucket={name}; uniformBucketLevelAccess=false",
            recommendation="Habilite o acesso uniforme em nível de bucket.",
            references=REFERENCES,
            item_key=f"{name}:uniform",
        )
    try:
        policy = client.gcp_get(f"{STORAGE_API}/{urllib.parse.quote(name, safe='')}/iam")
    except CloudAccessDenied:
        partial(report, reported, "storage.buckets.getIamPolicy")
        return
    for role, member in public_bindings(policy):
        report.add(
            id="GCS-BUCKET-PUBLIC",
            title=f"Bucket acessível publicamente ({member}): {name}",
            severity="high",
            category="misconfiguration",
            evidence=f"bucket={name}; role={role}; member={member}",
            recommendation="Remova allUsers/allAuthenticatedUsers da política do bucket.",
            references=REFERENCES,
            item_key=f"{name}:{role}:{member}",
        )


def main(data: dict[str, Any], report: Reporter) -> None:
    client = GcpClient.from_input(data)
    project = client.project_id or str(data["target"])
    reported: set[str] = set()
    try:
        listing = client.gcp_get(STORAGE_API, params={"project": project})
    except CloudAccessDenied:
        partial(report, reported, "storage.buckets.list")
        return
    buckets = listing.get("items") or []
    if len(buckets) > MAX_BUCKETS:
        report.warn(f"{len(buckets)} buckets: apenas os primeiros {MAX_BUCKETS} foram avaliados.")
    for bucket in buckets[:MAX_BUCKETS]:
        check_bucket(client, bucket, report, reported)


if __name__ == "__main__":
    run(main)
