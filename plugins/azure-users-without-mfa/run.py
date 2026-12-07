"""Lists Entra ID member users that have not registered multi-factor authentication.

Read-only Microsoft Graph GET of the authentication-methods registration report. Needs the
``AuditLog.Read.All`` and ``UserAuthenticationMethod.Read.All`` application permissions (and an
Entra ID P1/P2 license for this report).
"""

from typing import Any

from audidash_sdk import Reporter, run
from audidash_sdk.azure import AzureClient
from audidash_sdk.checks import PartialChecks, dicts

REFERENCES = ["CIS Azure Foundations 1.1", "ISO27002:2022 5.17", "ISO27002:2022 8.5"]
REPORT_PATH = "/v1.0/reports/authenticationMethods/userRegistrationDetails"
ACTION = "AuditLog.Read.All"
ADVICE = (
    "Conceda AuditLog.Read.All e UserAuthenticationMethod.Read.All (aplicação) ao registro do app, "
    "com consentimento de administrador. O relatório exige licença Entra ID P1 ou P2."
)


def masked(user: dict[str, Any]) -> str:
    """``j***@domain``: enough to find the user, without storing a personal e-mail."""
    name = str(user.get("userPrincipalName") or "")
    if not name:
        return str(user.get("id") or "?")
    local, at, domain = name.rpartition("@")
    return f"{(local or name)[:1]}***{at}{domain if at else ''}"


def check_users(client: AzureClient, report: Reporter) -> None:
    page = client.graph_get(REPORT_PATH, params={"$filter": "userType eq 'member'"})
    for user in dicts(page.get("value")):
        if user.get("userType") == "guest" or user.get("isMfaRegistered") is True:
            continue
        shown = masked(user)
        admin = user.get("isAdmin") is True
        kind = "Administrador" if admin else "Usuário"
        report.add(
            id="ENTRA-ADMIN-NO-MFA" if admin else "ENTRA-USER-NO-MFA",
            title=f"{kind} sem MFA registrado: {shown}",
            severity="high" if admin else "medium",
            category="misconfiguration",
            evidence=(
                f"user={shown}; object_id={user.get('id') or '?'}; isMfaRegistered=false; "
                f"isAdmin={str(admin).lower()}"
            ),
            recommendation="Exija o registro de MFA (acesso condicional ou padrões de segurança).",
            references=REFERENCES,
            item_key=str(user.get("id") or shown),
        )


def main(data: dict[str, Any], report: Reporter) -> None:
    client = AzureClient.from_input(data)
    with PartialChecks(report, "MFA-PARTIAL-CHECK", REFERENCES, ADVICE) as partial:
        partial.attempt(ACTION, "", check_users, client, report)


if __name__ == "__main__":
    run(main, max_findings=500)
