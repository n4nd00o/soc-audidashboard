"""Lists Entra ID member users that have not registered multi-factor authentication.

Read-only Microsoft Graph GET of the authentication-methods registration report. Needs the
``AuditLog.Read.All`` and ``UserAuthenticationMethod.Read.All`` application permissions (and an
Entra ID P1/P2 license for this report).
"""

from typing import Any

from audidash_sdk import Reporter, run
from audidash_sdk.azure import AzureClient
from audidash_sdk.errors import CloudAccessDenied

REFERENCES = ["CIS Azure Foundations 1.1", "ISO27002:2022 5.17", "ISO27002:2022 8.5"]
REPORT_PATH = "/v1.0/reports/authenticationMethods/userRegistrationDetails"
MAX_USERS = 500


def main(data: dict[str, Any], report: Reporter) -> None:
    client = AzureClient.from_input(data)
    try:
        page = client.graph_get(REPORT_PATH, params={"$filter": "userType eq 'member'"})
    except CloudAccessDenied:
        report.add(
            id="MFA-PARTIAL-CHECK",
            title="Verificação parcial (permissão negada: AuditLog.Read.All)",
            severity="info",
            category="compliance",
            evidence="action=AuditLog.Read.All,UserAuthenticationMethod.Read.All",
            recommendation=(
                "Conceda AuditLog.Read.All e UserAuthenticationMethod.Read.All (aplicação) "
                "ao registro do app e dê consentimento de administrador."
            ),
            references=REFERENCES,
            item_key="graph",
        )
        return
    users = [u for u in page.get("value", []) if u.get("userType", "member") != "guest"]
    missing = [u for u in users if u.get("isMfaRegistered") is not True]
    if len(missing) > MAX_USERS:
        report.warn(f"{len(missing)} usuários sem MFA: só os primeiros {MAX_USERS} são listados.")
    for user in missing[:MAX_USERS]:
        upn = str(user.get("userPrincipalName") or user.get("id") or "?")
        admin = user.get("isAdmin") is True
        report.add(
            id="ENTRA-ADMIN-NO-MFA" if admin else "ENTRA-USER-NO-MFA",
            title=(
                f"Administrador sem MFA registrado: {upn}"
                if admin
                else f"Usuário sem MFA registrado: {upn}"
            ),
            severity="high" if admin else "medium",
            category="misconfiguration",
            evidence=f"user={upn}; isMfaRegistered=false; isAdmin={str(admin).lower()}",
            recommendation="Exija o registro de MFA (acesso condicional ou padrões de segurança).",
            references=REFERENCES,
            item_key=str(user.get("id") or upn),
        )


if __name__ == "__main__":
    run(main)
