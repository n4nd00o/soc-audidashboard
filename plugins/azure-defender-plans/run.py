"""Lists Microsoft Defender for Cloud plans left on the Free tier."""

from typing import Any

from audidash_sdk import Reporter, run
from audidash_sdk.azure import AzureClient
from audidash_sdk.errors import CloudAccessDenied

REFERENCES = ["CIS Azure Foundations 2.1", "ISO27002:2022 8.16", "ISO27002:2022 5.7"]
API_VERSION = "2024-01-01"
CORE_PLANS = frozenset(
    {
        "VirtualMachines",
        "SqlServers",
        "SqlServerVirtualMachines",
        "AppServices",
        "StorageAccounts",
        "KeyVaults",
        "Containers",
        "CloudPosture",
    }
)


def main(data: dict[str, Any], report: Reporter) -> None:
    client = AzureClient.from_input(data)
    subscription = client.subscription_id or str(data["target"])
    path = f"/subscriptions/{subscription}/providers/Microsoft.Security/pricings"
    try:
        listing = client.arm_get(path, API_VERSION)
    except CloudAccessDenied:
        report.add(
            id="DEFENDER-PARTIAL-CHECK",
            title="Verificação parcial (permissão negada: Microsoft.Security/pricings/read)",
            severity="info",
            category="compliance",
            evidence="action=Microsoft.Security/pricings/read",
            recommendation="Atribua a função Security Reader à assinatura.",
            references=REFERENCES,
            item_key="pricings",
        )
        return
    for plan in listing.get("value", []):
        name = str(plan.get("name") or "?")
        tier = str((plan.get("properties") or {}).get("pricingTier") or "")
        if tier != "Free":
            continue
        report.add(
            id="DEFENDER-PLAN-FREE",
            title=f"Plano do Defender for Cloud no nível gratuito: {name}",
            severity="medium" if name in CORE_PLANS else "low",
            category="misconfiguration",
            evidence=f"plan={name}; pricingTier=Free",
            recommendation="Habilite o plano Standard do Defender para este tipo de recurso.",
            references=REFERENCES,
            item_key=name,
        )


if __name__ == "__main__":
    run(main)
