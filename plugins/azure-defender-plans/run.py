"""Lists Microsoft Defender for Cloud plans left on the Free tier."""

from typing import Any

from audidash_sdk import Reporter, run
from audidash_sdk.azure import AzureClient
from audidash_sdk.checks import PartialChecks, dicts, section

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
    }
)
IGNORED_PLANS = frozenset({"CloudPosture"})  # a paid extra: its free tier is the normal state
ACTION = "Microsoft.Security/pricings/read"
ADVICE = "Atribua a função Security Reader à assinatura."


def check_plans(client: AzureClient, path: str, report: Reporter) -> None:
    for plan in dicts(client.arm_get(path, API_VERSION).get("value")):
        name = str(plan.get("name") or "?")
        if section(plan, "properties").get("pricingTier") != "Free" or name in IGNORED_PLANS:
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


def main(data: dict[str, Any], report: Reporter) -> None:
    client = AzureClient.from_input(data)
    subscription = client.subscription_id or str(data["target"])
    path = f"/subscriptions/{subscription}/providers/Microsoft.Security/pricings"
    with PartialChecks(report, "DEFENDER-PARTIAL-CHECK", REFERENCES, ADVICE) as partial:
        partial.attempt(ACTION, "", check_plans, client, path, report)


if __name__ == "__main__":
    run(main, max_findings=500)
