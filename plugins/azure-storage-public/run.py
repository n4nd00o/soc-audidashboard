"""Checks Azure storage accounts for public blob access, plain HTTP and old TLS versions."""

from typing import Any

from audidash_sdk import Reporter, run
from audidash_sdk.azure import AzureClient
from audidash_sdk.checks import PartialChecks, dicts, section

REFERENCES = ["CIS Azure Foundations 3", "ISO27002:2022 8.3", "ISO27002:2022 8.24"]
API_VERSION = "2023-01-01"
WEAK_TLS = frozenset({"TLS1_0", "TLS1_1"})
ACTION = "Microsoft.Storage/storageAccounts/read"
ADVICE = "Atribua a função Reader à assinatura."


def check_account(account: dict[str, Any], report: Reporter) -> None:
    name = str(account.get("name") or "?")
    props = section(account, "properties")

    def add(finding_id: str, title: str, severity: str, evidence: str, fix: str) -> None:
        report.add(
            id=finding_id,
            title=f"{title}: {name}",
            severity=severity,
            category="misconfiguration",
            evidence=f"account={name}; {evidence}",
            recommendation=fix,
            references=REFERENCES,
            item_key=str(account.get("id") or name),
        )

    # Unset options keep Azure's old defaults: public access allowed and TLS 1.0.
    public = props.get("allowBlobPublicAccess")
    if public is not False:
        add(
            "STORAGE-PUBLIC-BLOB-ACCESS",
            "A conta de armazenamento permite acesso público a blobs",
            "medium",
            f"allowBlobPublicAccess={'true' if public else 'unset'}",
            "Desative o acesso público a blobs na conta.",
        )
    if props.get("supportsHttpsTrafficOnly") is False:
        add(
            "STORAGE-HTTP-ALLOWED",
            "A conta de armazenamento aceita tráfego sem HTTPS",
            "medium",
            "supportsHttpsTrafficOnly=false",
            "Habilite a transferência segura obrigatória.",
        )
    tls = str(props.get("minimumTlsVersion") or "TLS1_0")
    if tls in WEAK_TLS:
        add(
            "STORAGE-WEAK-TLS",
            "A conta de armazenamento aceita versões antigas do TLS",
            "medium",
            f"minimumTlsVersion={tls}",
            "Defina a versão mínima do TLS como 1.2.",
        )


def check_accounts(client: AzureClient, path: str, report: Reporter) -> None:
    for account in dicts(client.arm_get(path, API_VERSION).get("value")):
        check_account(account, report)


def main(data: dict[str, Any], report: Reporter) -> None:
    client = AzureClient.from_input(data)
    subscription = client.subscription_id or str(data["target"])
    path = f"/subscriptions/{subscription}/providers/Microsoft.Storage/storageAccounts"
    with PartialChecks(report, "STORAGE-PARTIAL-CHECK", REFERENCES, ADVICE) as partial:
        partial.attempt(ACTION, "", check_accounts, client, path, report)


if __name__ == "__main__":
    run(main, max_findings=500)
