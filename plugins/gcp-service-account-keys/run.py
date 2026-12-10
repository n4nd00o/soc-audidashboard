"""Audits service accounts: user-managed key age and administrator roles (read-only)."""

import urllib.parse
from datetime import UTC, datetime
from typing import Any

from audidash_sdk import Reporter, run
from audidash_sdk.checks import PartialChecks, dicts
from audidash_sdk.errors import HttpError
from audidash_sdk.gcp import GcpClient

REFERENCES = [
    "CIS GCP Foundations 1.4",
    "CIS GCP Foundations 1.5",
    "CIS GCP Foundations 1.7",
    "ISO27002:2022 5.17",
    "ISO27002:2022 8.2",
]
IAM_API = "https://iam.googleapis.com/v1/projects/{project}/serviceAccounts"
POLICY_API = "https://cloudresourcemanager.googleapis.com/v1/projects/{project}:getIamPolicy"
MAX_KEY_AGE_DAYS = 90
MAX_ACCOUNTS = 300
BROAD_ROLES = frozenset({"roles/owner", "roles/editor"})
CUSTOMER_DOMAINS = ("developer.gserviceaccount.com",)
LIST_ACTION = "iam.serviceAccounts.list"
ADVICE = "Conceda os papéis roles/viewer e roles/iam.securityReviewer."


def parse_time(value: Any) -> datetime | None:
    try:
        moment = datetime.fromisoformat(str(value or ""))
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def usable(key: dict[str, Any], now: datetime) -> bool:
    expires = parse_time(key.get("validBeforeTime"))
    return key.get("disabled") is not True and (expires is None or expires > now)


def short_name(email: str) -> str:
    """The account name: the sanitizer would redact the full address as an e-mail, in the title
    and in the key (which would merge the findings of every account)."""
    return email.partition("@")[0]


def check_keys(client: GcpClient, project: str, account: str, report: Reporter) -> None:
    quoted = urllib.parse.quote(account, safe="@")
    url = f"{IAM_API.format(project=project)}/{quoted}/keys"
    try:
        listing = client.gcp_get(url, params={"keyTypes": "USER_MANAGED"})
    except HttpError as exc:
        if exc.status != 404:  # deleted since the listing: nothing left to audit
            raise
        return
    now = datetime.now(UTC)
    keys = [key for key in dicts(listing.get("keys")) if usable(key, now)]
    name = short_name(account)
    if not keys:
        return
    report.add(
        id="SA-USER-MANAGED-KEY",
        title=f"Conta de serviço com chave gerenciada pelo usuário: {name}",
        severity="low",
        category="misconfiguration",
        evidence=f"service_account={name}; user_managed_keys={len(keys)}",
        recommendation="Prefira identidade de carga de trabalho ou personificação a chaves.",
        references=REFERENCES,
        item_key=name,
    )
    for key in keys:
        created = parse_time(key.get("validAfterTime"))
        age = None if created is None else (now - created).days
        key_id = str(key.get("name") or "").rsplit("/", 1)[-1] or "?"
        if age is not None and age > MAX_KEY_AGE_DAYS:
            report.add(
                id="SA-KEY-OLD",
                title=f"Chave de conta de serviço com mais de {MAX_KEY_AGE_DAYS} dias: {name}",
                severity="medium",
                category="misconfiguration",
                evidence=f"service_account={name}; key={key_id}; age_days={age}",
                recommendation="Crie uma nova chave, atualize os clientes e exclua a antiga.",
                references=REFERENCES,
                item_key=f"{name}:{key_id}",
            )


def check_policy(client: GcpClient, project: str, report: Reporter) -> None:
    policy = client.gcp_post_json(POLICY_API.format(project=project), {})
    for binding in dicts(policy.get("bindings")):
        role = str(binding.get("role") or "")
        broad = role in BROAD_ROLES
        if not (broad or role.lower().endswith("admin")):
            continue
        for member in binding.get("members") or []:
            if not str(member).startswith("serviceAccount:"):
                continue
            email = str(member).removeprefix("serviceAccount:")
            domain = email.partition("@")[2]
            if domain != f"{project}.iam.gserviceaccount.com" and domain not in CUSTOMER_DOMAINS:
                continue
            report.add(
                id="SA-ADMIN-ROLE",
                title=f"Conta de serviço com função administrativa ({role}): {short_name(email)}",
                severity="high" if broad else "medium",
                category="misconfiguration",
                evidence=f"service_account={short_name(email)}; role={role}",
                recommendation="Substitua por funções de menor privilégio.",
                references=REFERENCES,
                item_key=f"{short_name(email)}:{role}",
            )


def check_accounts(
    client: GcpClient, project: str, report: Reporter, partial: PartialChecks
) -> None:
    listing = client.gcp_get(IAM_API.format(project=project))
    emails = [str(a["email"]) for a in dicts(listing.get("accounts")) if a.get("email")]
    if len(emails) > MAX_ACCOUNTS:
        partial.note(LIST_ACTION, "", f"só as primeiras {MAX_ACCOUNTS} de {len(emails)} contas")
    for email in emails[:MAX_ACCOUNTS]:
        action = "iam.serviceAccountKeys.list"
        partial.attempt(action, short_name(email), check_keys, client, project, email, report)


def main(data: dict[str, Any], report: Reporter) -> None:
    client = GcpClient.from_input(data)
    project = client.project_id or str(data["target"])
    with PartialChecks(report, "SA-PARTIAL-CHECK", REFERENCES, ADVICE) as partial:
        policy_action = "resourcemanager.projects.getIamPolicy"
        partial.attempt(policy_action, "", check_policy, client, project, report)
        partial.attempt(LIST_ACTION, "", check_accounts, client, project, report, partial)


if __name__ == "__main__":
    run(main, max_findings=500)
