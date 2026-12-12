"""PT-BR labels for run reasons, shared by the CLI and the desktop app."""

from audidash_core.cli_format import clean_line
from audidash_core.runner_common import CANCELLED_REASON
from audidash_core.sandbox import SandboxStatus

# Shown before a community plugin may receive a cloud token. A token reaches whatever the stored
# identity reaches: the pinned account only decides which account is verified and audited.
CLOUD_CONSENT_NOTE = (
    "Os tokens são temporários, mas dão acesso a tudo que a identidade configurada alcança, "
    "não só à conta fixada. O isolamento protege os seus arquivos, não a nuvem: o plugin "
    "recebe os tokens mesmo isolado. "
    "Use uma identidade só de leitura."
)

REASON_LABELS: dict[str, str] = {
    CANCELLED_REASON: "cancelado pelo usuário",
    "timeout": "tempo limite atingido",
    "remote_not_supported": "execução remota indisponível neste contexto",
    "remote_address_changed": (
        "o endereço do ativo mudou no servidor; confira e salve a conexão de novo"
    ),
    "root_not_confirmed": "plugin root sem confirmação do usuário — nada foi executado",
    "remote_not_configured": "conexão remota do ativo não configurada — configure o alvo remoto",
    "host_key_unknown": "chave do host desconhecida — confirme a impressão digital",
    "host_key_changed": "a chave do host mudou — possível interceptação, nada foi enviado",
    "auth_failed": "autenticação recusada pelo alvo",
    "connect_failed": "não foi possível conectar ao alvo",
    "remote_timeout": "tempo limite da execução remota atingido",
    "invalid_payload": "o alvo recusou os dados enviados (payload inválido)",
    "host_key_store_error": "arquivo de chaves de host danificado — redefina-o nas configurações",
    "script_invalid_bytes": "script do plugin contém bytes inválidos (CR ou NUL)",
    "winrm_kerberos_unavailable": "Kerberos indisponível: instale o pacote gssapi neste sistema",
    "script_invalid_encoding": "script do plugin não está em UTF-8",
    "winrm_insecure_refused": "WinRM recusado: só HTTPS, certificado válido, Negotiate/Kerberos",
    "credentials_missing": "credencial do ativo não cadastrada no chaveiro do sistema",
    "cloud_not_configured": "alvo de nuvem do ativo não configurado — configure o alvo de nuvem",
    "cloud_address_changed": (
        "o identificador da conta mudou no servidor; confira e salve o alvo de nuvem de novo"
    ),
    "cloud_identity_mismatch": (
        "as credenciais pertencem a outra conta, assinatura ou projeto — nada foi executado"
    ),
    "cloud_auth_failed": "o provedor de nuvem recusou as credenciais cadastradas",
    "cloud_token_failed": (  # nosec B105 - a reason label, not a secret
        "não foi possível obter um token temporário do provedor de nuvem"
    ),
    "cloud_permission_denied": "as credenciais não têm permissão para verificar a conta de nuvem",
    "cloud_provider_mismatch": "o plugin ou o alvo não corresponde ao provedor de nuvem do ativo",
    "cloud_credentials_not_approved": (
        "credenciais de nuvem não aprovadas para este plugin — nada foi executado"
    ),
    "cloud_credentials_missing": (
        "credenciais de nuvem ausentes ou inválidas no chaveiro — cadastre-as de novo"
    ),
    "sandbox_unavailable": (
        "isolamento indisponível neste sistema — plugins community só rodam isolados"
    ),
    "sandbox_loopback_blocked": (
        "o isolamento bloqueia alvos nesta máquina (127.0.0.1); libere uma vez, como "
        "administrador, com: audidash sandbox allow-loopback"
    ),
}

# Shown before an official or verified plugin runs where it cannot be isolated.
UNSANDBOXED_WARNING = (
    "Isolamento indisponível: o plugin vai rodar com o seu usuário e poderá ler os seus "
    "arquivos e o chaveiro."
)

# Shown after an official or verified plugin ran without isolation.
UNSANDBOXED_RAN = (
    "Este plugin rodou sem isolamento, com o seu usuário: ele pôde ler os seus arquivos e o "
    "chaveiro."
)

# Shown where the sandbox protects the files but not the keyring (Linux with Landlock only).
KEYRING_UNPROTECTED = (
    "Isolamento parcial: o plugin não lê os seus arquivos, mas ainda pode chegar ao chaveiro. "
    "Instale ou habilite o bubblewrap (namespaces de usuário) para proteger também o chaveiro."
)

# Shown for a community plugin where plugins cannot be isolated (the run would be blocked).
UNSANDBOXED_COMMUNITY = "Isolamento indisponível neste sistema: plugins community não rodam aqui."


def sandbox_summary(mechanism: str | None, *, protects_keyring: bool) -> str:
    """One line for Configurações: whether plugins run isolated (``mechanism``), and what then."""
    if mechanism is None:
        return (
            "Indisponível: plugins community são bloqueados; official e verified rodam com o "
            "seu usuário, sem isolamento."
        )
    if not protects_keyring:
        return (
            f"Parcial ({mechanism}): os plugins não leem os seus arquivos, mas o chaveiro não "
            "está protegido. Instale ou habilite o bubblewrap."
        )
    return f"Ativo ({mechanism}): os plugins não leem os seus arquivos nem o chaveiro."


def sandbox_status_lines(status: SandboxStatus) -> list[str]:
    """``audidash sandbox status``: the isolation state, one fact per line."""
    if not status.active:
        return [
            "isolamento: indisponível neste sistema",
            "plugins community: bloqueados",
            "plugins official e verified: rodam com o seu usuário, com aviso",
        ]
    keyring = "protegido" if status.protects_keyring else "não protegido"
    loopback = "liberado" if status.loopback_allowed else "bloqueado"
    return [
        f"isolamento: ativo ({status.mechanism})",
        f"chaveiro: {keyring}",
        f"loopback (127.0.0.1): {loopback}",
        "rede: liberada (o isolamento é de arquivos e chaveiro)",
    ]


def reason_label(reason: str) -> str:
    """The PT-BR label of ``reason``; an unknown one is returned with control chars escaped."""
    return REASON_LABELS.get(reason) or clean_line(reason)
