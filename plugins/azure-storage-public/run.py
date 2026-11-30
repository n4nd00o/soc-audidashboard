"""Checks Azure storage accounts for public blob access, plain HTTP and old TLS versions."""

from typing import Any

from audidash_sdk import Reporter, run
from audidash_sdk.azure import AzureClient
from audidash_sdk.errors import CloudAccessDenied

REFERENCES = ["CIS Azure Foundations 3", "ISO27002:2022 8.3", "ISO27002:2022 8.24"]
API_VERSION = "2023-01-01"
WEAK_TLS = frozenset({"TLS1_0", "TLS1_1"})


def check_account(account: dict[str, Any], report: Reporter) -> None:
    name = str(account.get("name") or "?")
    props = account.get("properties") or {}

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

    if props.get("allowBlobPublicAccess") is True:
        add(
            "STORAGE-PUBLIC-BLOB-ACCESS",
            "A conta de armazenamento permite acesso público a blobs",
            "high",
            "allowBlobPublicAccess=true",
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
    tls = str(props.get("minimumTlsVersion") or "")
    if tls in WEAK_TLS:
        add(
            "STORAGE-WEAK-TLS",
            "A conta de armazenamento aceita versões antigas do TLS",
            "medium",
            f"minimumTlsVersion={tls}",
            "Defina a versão mínima do TLS como 1.2.",
        )


def main(data: dict[str, Any], report: Reporter) -> None:
    client = AzureClient.from_input(data)
    subscription = client.subscription_id or str(data["target"])
    path = f"/subscriptions/{subscription}/providers/Microsoft.Storage/storageAccounts"
    try:
        listing = client.arm_get(path, API_VERSION)
    except CloudAccessDenied:
        report.add(
            id="STORAGE-PARTIAL-CHECK",
            title="Verificação parcial (permissão negada: Microsoft.Storage/storageAccounts/read)",
            severity="info",
            category="compliance",
            evidence="action=Microsoft.Storage/storageAccounts/read",
            recommendation="Atribua a função Reader à assinatura.",
            references=REFERENCES,
            item_key="storageAccounts",
        )
        return
    for account in listing.get("value", []):
        check_account(account, report)


if __name__ == "__main__":
    run(main)
