"""Audits IAM users from the credential report: console MFA, key age and unused credentials.

Read-only: ``GenerateCredentialReport`` only asks IAM to refresh the report (no resource is
created or changed); ``GetCredentialReport`` reads it.
"""

from datetime import UTC, datetime
from typing import Any

from audidash_sdk import Reporter, run
from audidash_sdk.aws import AwsClient, aws_session_from_input
from audidash_sdk.aws_iam import credential_report
from audidash_sdk.checks import PartialChecks, masked, stable_key

REFERENCES = [
    "CIS AWS Foundations 1.10",
    "CIS AWS Foundations 1.12",
    "CIS AWS Foundations 1.13",
    "CIS AWS Foundations 1.14",
    "ISO27002:2022 5.17",
    "ISO27002:2022 8.5",
]
REPORT_ACTION = "iam:GetCredentialReport"
ADVICE = "Conceda iam:GenerateCredentialReport e iam:GetCredentialReport."
ROOT_USER = "<root_account>"
MAX_KEY_AGE_DAYS = 90
MAX_UNUSED_DAYS = 45


def parse_date(value: str | None) -> datetime | None:
    try:
        moment = datetime.fromisoformat(value or "")
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def days_since(value: str | None, now: datetime) -> int | None:
    moment = parse_date(value)
    return None if moment is None else (now - moment).days


def check_user(row: dict[str, str], report: Reporter, now: datetime) -> None:
    user = masked(row["user"])

    def add(finding_id: str, title: str, severity: str, evidence: str, fix: str) -> None:
        report.add(
            id=finding_id,
            title=title,
            severity=severity,
            category="misconfiguration",
            evidence=f"user={user}; {evidence}",
            recommendation=fix,
            references=REFERENCES,
            item_key=stable_key(row["user"]),
        )

    console = row.get("password_enabled") == "true"
    if console and row.get("mfa_active") != "true":
        add(
            "IAM-CONSOLE-USER-NO-MFA",
            f"Usuário IAM com acesso ao console e sem MFA: {user}",
            "high",
            "password_enabled=true; mfa_active=false",
            "Registre um dispositivo MFA para o usuário ou desative o acesso ao console.",
        )
    if console:
        idle = days_since(row.get("password_last_used"), now)
        idle = idle if idle is not None else days_since(row.get("user_creation_time"), now)
        if idle is not None and idle > MAX_UNUSED_DAYS:
            add(
                "IAM-PASSWORD-UNUSED",
                f"Senha do console sem uso há mais de {MAX_UNUSED_DAYS} dias: {user}",
                "low",
                f"idle_days={idle}",
                "Desative a senha de credenciais que não são usadas.",
            )
    active = [n for n in ("1", "2") if row.get(f"access_key_{n}_active") == "true"]
    if len(active) > 1:
        add(
            "IAM-MULTIPLE-ACTIVE-KEYS",
            f"Usuário IAM com mais de uma chave de acesso ativa: {user}",
            "low",
            "active_keys=2",
            "Mantenha uma única chave de acesso ativa por usuário.",
        )
    for number in active:
        check_key(row, number, add, now)


def check_key(row: dict[str, str], number: str, add: Any, now: datetime) -> None:
    prefix = f"access_key_{number}"
    age = days_since(row.get(f"{prefix}_last_rotated"), now)
    if age is not None and age > MAX_KEY_AGE_DAYS:
        add(
            f"IAM-ACCESS-KEY-OLD-{number}",
            f"Chave de acesso {number} com mais de {MAX_KEY_AGE_DAYS} dias sem rotação",
            "medium",
            f"key={number}; age_days={age}",
            "Rotacione a chave de acesso e desative a antiga.",
        )
    idle = days_since(row.get(f"{prefix}_last_used_date"), now)
    idle = idle if idle is not None else age
    if idle is not None and idle > MAX_UNUSED_DAYS:
        add(
            f"IAM-ACCESS-KEY-UNUSED-{number}",
            f"Chave de acesso {number} sem uso há mais de {MAX_UNUSED_DAYS} dias",
            "low",
            f"key={number}; idle_days={idle}",
            "Desative ou remova chaves de acesso que não são usadas.",
        )


def check_users(client: AwsClient, report: Reporter, partial: PartialChecks) -> None:
    users = credential_report(client)
    if users.skipped:
        partial.note(REPORT_ACTION, "", f"{users.skipped} linhas ilegíveis no relatório")
    now = datetime.now(UTC)
    for row in users.rows:
        if row["user"] != ROOT_USER:
            check_user(row, report, now)


def main(data: dict[str, Any], report: Reporter) -> None:
    client = AwsClient(aws_session_from_input(data))
    with PartialChecks(report, "IAM-PARTIAL-CHECK", REFERENCES, ADVICE) as partial:
        partial.attempt(REPORT_ACTION, "", check_users, client, report, partial)


if __name__ == "__main__":
    run(main, max_findings=500)
