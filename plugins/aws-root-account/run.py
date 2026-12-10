"""Audits the AWS root user: MFA, access keys and recent use (read-only IAM reads).

``GenerateCredentialReport`` only asks IAM to refresh the report; nothing is created.
"""

from datetime import UTC, datetime
from typing import Any

from audidash_sdk import Reporter, run
from audidash_sdk.aws import AwsClient, aws_session_from_input
from audidash_sdk.aws_iam import credential_report
from audidash_sdk.checks import PartialChecks

REFERENCES = [
    "CIS AWS Foundations 1.4",
    "CIS AWS Foundations 1.5",
    "CIS AWS Foundations 1.7",
    "ISO27002:2022 8.2",
    "ISO27002:2022 8.5",
]
IAM_VERSION = "2010-05-08"
REGION = "us-east-1"
ROOT_USER = "<root_account>"
RECENT_USE_DAYS = 30
ADVICE = "Conceda a permissão de leitura (política SecurityAudit)."


def root_row(client: AwsClient) -> dict[str, str] | None:
    return next((r for r in credential_report(client).rows if r["user"] == ROOT_USER), None)


def summary_mfa(client: AwsClient) -> str | None:
    root = client.query_api("iam", REGION, "GetAccountSummary", {}, IAM_VERSION)
    for entry in root.iter("entry"):
        if entry.findtext("key") == "AccountMFAEnabled":
            return entry.findtext("value")
    return None


def last_use_days(row: dict[str, str], now: datetime) -> int | None:
    fields = ("password_last_used", "access_key_1_last_used_date", "access_key_2_last_used_date")
    ages = []
    for name in fields:
        try:
            moment = datetime.fromisoformat(row.get(name, ""))
        except ValueError:
            continue
        moment = moment if moment.tzinfo else moment.replace(tzinfo=UTC)
        ages.append((now - moment).days)
    return min(ages) if ages else None


def check_root(row: dict[str, str] | None, mfa_enabled: str | None, report: Reporter) -> None:
    def add(finding_id: str, title: str, severity: str, evidence: str, fix: str) -> None:
        report.add(
            id=finding_id,
            title=title,
            severity=severity,
            category="misconfiguration",
            evidence=evidence,
            recommendation=fix,
            references=REFERENCES,
            item_key="root",
        )

    mfa_off = mfa_enabled == "0" or (row is not None and row.get("mfa_active") != "true")
    if mfa_off:
        add(
            "ROOT-NO-MFA",
            "A conta root da AWS não tem MFA habilitado",
            "high",
            f"AccountMFAEnabled={mfa_enabled}",
            "Habilite MFA (de preferência de hardware) para o usuário root.",
        )
    if row is None:
        return
    keys = [n for n in ("1", "2") if row.get(f"access_key_{n}_active") == "true"]
    if keys:
        add(
            "ROOT-ACCESS-KEY-PRESENT",
            "A conta root da AWS tem chaves de acesso ativas",
            "high",
            f"active_root_keys={len(keys)}",
            "Exclua as chaves de acesso do root e use usuários ou funções IAM.",
        )
    idle = last_use_days(row, datetime.now(UTC))
    if idle is not None and idle <= RECENT_USE_DAYS:
        add(
            "ROOT-RECENTLY-USED",
            f"O usuário root foi usado nos últimos {RECENT_USE_DAYS} dias",
            "medium",
            f"last_use_days_ago={idle}",
            "Evite o uso do root no dia a dia; use-o só para tarefas que exigem.",
        )


def main(data: dict[str, Any], report: Reporter) -> None:
    client = AwsClient(aws_session_from_input(data))
    rows: list[dict[str, str] | None] = []
    summary: list[str | None] = []
    with PartialChecks(report, "ROOT-PARTIAL-CHECK", REFERENCES, ADVICE) as partial:
        partial.attempt("iam:GetCredentialReport", "", lambda: rows.append(root_row(client)))
        partial.attempt("iam:GetAccountSummary", "", lambda: summary.append(summary_mfa(client)))
        if rows == [None]:
            partial.note("iam:GetCredentialReport", "", "linha do root ausente ou ilegível")
    check_root(rows[0] if rows else None, summary[0] if summary else None, report)


if __name__ == "__main__":
    run(main, max_findings=500)
