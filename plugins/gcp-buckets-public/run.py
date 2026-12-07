"""Finds Cloud Storage buckets open to allUsers/allAuthenticatedUsers (read-only GETs)."""

import urllib.parse
from typing import Any

from audidash_sdk import Reporter, run
from audidash_sdk.checks import PartialChecks, dicts, section
from audidash_sdk.errors import HttpError
from audidash_sdk.gcp import GcpClient

REFERENCES = ["CIS GCP Foundations 5.1", "CIS GCP Foundations 5.2", "ISO27002:2022 8.3"]
STORAGE_API = "https://storage.googleapis.com/storage/v1/b"
PUBLIC_MEMBERS = frozenset({"allUsers", "allAuthenticatedUsers"})
MAX_BUCKETS = 500
LIST_ACTION = "storage.buckets.list"
ADVICE = "Conceda os papéis roles/viewer e roles/iam.securityReviewer."


def public_bindings(policy: dict[str, Any]) -> list[tuple[str, str]]:
    found = []
    for binding in dicts(policy.get("bindings")):
        for member in binding.get("members") or []:
            if member in PUBLIC_MEMBERS:
                found.append((str(binding.get("role") or "?"), member))
    return found


def check_uniform(bucket: dict[str, Any], name: str, report: Reporter) -> None:
    access = section(section(bucket, "iamConfiguration"), "uniformBucketLevelAccess")
    if access.get("enabled") is not True:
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


def check_policy(client: GcpClient, name: str, report: Reporter) -> None:
    try:
        policy = client.gcp_get(f"{STORAGE_API}/{urllib.parse.quote(name, safe='')}/iam")
    except HttpError as exc:
        if exc.status != 404:  # deleted since the listing: nothing left to audit
            raise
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


def check_buckets(
    client: GcpClient, project: str, report: Reporter, partial: PartialChecks
) -> None:
    listing = client.gcp_get(STORAGE_API, params={"project": project})
    buckets = [b for b in dicts(listing.get("items")) if b.get("name")]
    if len(buckets) > MAX_BUCKETS:
        partial.note(LIST_ACTION, "", f"só os primeiros {MAX_BUCKETS} de {len(buckets)} buckets")
    for bucket in buckets[:MAX_BUCKETS]:
        name = str(bucket["name"])
        check_uniform(bucket, name, report)
        partial.attempt("storage.buckets.getIamPolicy", name, check_policy, client, name, report)


def main(data: dict[str, Any], report: Reporter) -> None:
    client = GcpClient.from_input(data)
    project = client.project_id or str(data["target"])
    with PartialChecks(report, "GCS-PARTIAL-CHECK", REFERENCES, ADVICE) as partial:
        partial.attempt(LIST_ACTION, "", check_buckets, client, project, report, partial)


if __name__ == "__main__":
    run(main, max_findings=500)
