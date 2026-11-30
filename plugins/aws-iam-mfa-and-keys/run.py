"""Audits IAM users from the credential report: console MFA, key age and unused credentials.

Read-only: ``GenerateCredentialReport`` only asks IAM to refresh the report (no resource is
created or changed); ``GetCredentialReport`` reads it.
"""

import base64
import csv
import io
import time
from datetime import UTC, datetime
from typing import Any

from audidash_sdk import Reporter, run
from audidash_sdk.aws import AwsClient, AwsError, aws_session_from_input
from audidash_sdk.errors import CloudAccessDenied

REFERENCES = [
    "CIS AWS Foundations 1.10",
    "CIS AWS Foundations 1.12",
    "CIS AWS Foundations 1.13",
    "CIS AWS Foundations 1.14",
    "ISO27002:2022 5.17",
    "ISO27002:2022 8.5",
]
IAM_VERSION = "2010-05-08"
REGION = "us-east-1"
ROOT_USER = "<root_account>"
MAX_KEY_AGE_DAYS = 90
MAX_UNUSED_DAYS = 45
REPORT_RETRIES = 6
RETRY_WAIT_S = 1.5
RETRY_CODES = frozenset({"ReportInProgress", "ReportNotPresent", "ReportExpired"})


def fetch_report(client: AwsClient) -> list[dict[str, str]]:
    client.query_api("iam", REGION, "GenerateCredentialReport", {}, IAM_VERSION)
    for attempt in range(REPORT_RETRIES):
        try:
            root = client.query_api("iam", REGION, "GetCredentialReport", {}, IAM_VERSION)
            break
        except AwsError as exc:
            if exc.code not in RETRY_CODES or attempt == REPORT_RETRIES - 1:
                raise
            time.sleep(RETRY_WAIT_S)
    text = base64.b64decode(root.findtext(".//Content") or "").decode("utf-8")
    return list(csv.DictReader(io.StringIO(text)))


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
    user = row.get("user", "")

    def add(finding_id: str, title: str, severity: str, evidence: str, fix: str) -> None:
        report.add(
            id=finding_id,
            title=title,
            severity=severity,
            category="misconfiguration",
            evidence=f"user={user}; {evidence}",
            recommendation=fix,
            references=REFERENCES,
            item_key=user,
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


def main(data: dict[str, Any], report: Reporter) -> None:
    client = AwsClient(aws_session_from_input(data))
    try:
        rows = fetch_report(client)
    except CloudAccessDenied:
        report.add(
            id="IAM-PARTIAL-CHECK",
            title="Verificação parcial (permissão negada: iam:GetCredentialReport)",
            severity="info",
            category="compliance",
            evidence="action=iam:GetCredentialReport",
            recommendation="Conceda iam:GenerateCredentialReport e iam:GetCredentialReport.",
            references=REFERENCES,
            item_key="iam:GetCredentialReport",
        )
        return
    now = datetime.now(UTC)
    for row in rows:
        if row.get("user") != ROOT_USER:
            check_user(row, report, now)


if __name__ == "__main__":
    run(main)
