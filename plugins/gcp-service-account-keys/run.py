"""Audits service accounts: user-managed key age and administrator roles (read-only)."""

import urllib.parse
from datetime import UTC, datetime
from typing import Any

from audidash_sdk import Reporter, run
from audidash_sdk.errors import CloudAccessDenied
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


def partial(report: Reporter, reported: set[str], action: str) -> None:
    if action in reported:
        return
    reported.add(action)
    report.add(
        id="SA-PARTIAL-CHECK",
        title=f"Verificação parcial (permissão negada: {action})",
        severity="info",
        category="compliance",
        evidence=f"action={action}",
        recommendation="Conceda os papéis roles/viewer e roles/iam.securityReviewer.",
        references=REFERENCES,
        item_key=action,
    )


def key_age_days(key: dict[str, Any], now: datetime) -> int | None:
    try:
        created = datetime.fromisoformat(str(key.get("validAfterTime") or ""))
    except ValueError:
        return None
    created = created if created.tzinfo else created.replace(tzinfo=UTC)
    return (now - created).days


def check_keys(client: GcpClient, project: str, account: str, report: Reporter) -> None:
    quoted = urllib.parse.quote(account, safe="@")
    url = f"{IAM_API.format(project=project)}/{quoted}/keys"
    keys = client.gcp_get(url, params={"keyTypes": "USER_MANAGED"}).get("keys") or []
    if not keys:
        return
    report.add(
        id="SA-USER-MANAGED-KEY",
        title=f"Conta de serviço com chave gerenciada pelo usuário: {account}",
        severity="low",
        category="misconfiguration",
        evidence=f"service_account={account}; user_managed_keys={len(keys)}",
        recommendation="Prefira identidade de carga de trabalho ou personificação a chaves.",
        references=REFERENCES,
        item_key=account,
    )
    now = datetime.now(UTC)
    for key in keys:
        age = key_age_days(key, now)
        key_id = str(key.get("name") or "").rsplit("/", 1)[-1] or "?"
        if age is not None and age > MAX_KEY_AGE_DAYS:
            report.add(
                id="SA-KEY-OLD",
                title=f"Chave de conta de serviço com mais de {MAX_KEY_AGE_DAYS} dias: {account}",
                severity="medium",
                category="misconfiguration",
                evidence=f"service_account={account}; key={key_id}; age_days={age}",
                recommendation="Crie uma nova chave, atualize os clientes e exclua a antiga.",
                references=REFERENCES,
                item_key=f"{account}:{key_id}",
            )


def check_policy(client: GcpClient, project: str, report: Reporter, reported: set[str]) -> None:
    try:
        policy = client.gcp_post_json(POLICY_API.format(project=project), {})
    except CloudAccessDenied:
        partial(report, reported, "resourcemanager.projects.getIamPolicy")
        return
    for binding in policy.get("bindings") or []:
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
                title=f"Conta de serviço com função administrativa ({role}): {email}",
                severity="high" if broad else "medium",
                category="misconfiguration",
                evidence=f"service_account={email}; role={role}",
                recommendation="Substitua por funções de menor privilégio.",
                references=REFERENCES,
                item_key=f"{email}:{role}",
            )


def main(data: dict[str, Any], report: Reporter) -> None:
    client = GcpClient.from_input(data)
    project = client.project_id or str(data["target"])
    reported: set[str] = set()
    try:
        accounts = client.gcp_get(IAM_API.format(project=project)).get("accounts") or []
        if len(accounts) > MAX_ACCOUNTS:
            report.warn(f"{len(accounts)} contas de serviço: só as primeiras {MAX_ACCOUNTS}.")
        for account in accounts[:MAX_ACCOUNTS]:
            email = str(account.get("email") or "")
            if email:
                check_keys(client, project, email, report)
    except CloudAccessDenied:
        partial(report, reported, "iam.serviceAccountKeys.list")
    check_policy(client, project, report, reported)


if __name__ == "__main__":
    run(main)
