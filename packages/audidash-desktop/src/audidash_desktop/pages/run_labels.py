"""Texts, labels and pure formatting helpers of the Executar page (PT-BR, plain text)."""

from audidash_core import sandbox
from audidash_core.catalog import CatalogEntry, Trust
from audidash_core.cli_format import clean_line
from audidash_core.client.api import UploadSummary
from audidash_core.findings import FindingStatus
from audidash_core.manifest import Execution
from audidash_core.messages import KEYRING_UNPROTECTED, UNSANDBOXED_COMMUNITY, UNSANDBOXED_WARNING
from audidash_core.messages import REASON_LABELS as CORE_REASON_LABELS
from audidash_core.runner import RunResult, RunStatus
from audidash_core.scoring import Band, Criticality, ScoredFinding, asset_score, band

MAX_TARGET_CHARS = 255
FREE_TARGET_TEXT = "Alvo livre (somente local)"
STATUS_LABELS: dict[RunStatus, str] = {
    RunStatus.ok: "concluído",
    RunStatus.error: "erro",
    RunStatus.timeout: "tempo esgotado",
    RunStatus.blocked: "bloqueado",
}
PYTHON_NOT_FOUND = "Python 3.12+ não encontrado — configure em Conta › Configurações"
REASON_LABELS = {**CORE_REASON_LABELS, "python_not_found": PYTHON_NOT_FOUND}
BAND_LABELS: dict[Band, str] = {
    Band.low: "Baixo",
    Band.moderate: "Moderado",
    Band.high: "Alto",
    Band.critical: "Crítico",
}
INTEGRITY_REFUSED = "Arquivos diferentes do manifesto — o plugin não será executado."
UNREADABLE_REFUSED = "Não foi possível ler o código do plugin — o plugin não será executado."
OVERSIZE_REFUSED = (
    "Arquivo do plugin acima de 512 KiB: plugins da comunidade precisam ser revisados por "
    "completo — o plugin não será executado."
)
NOT_UPLOADED = "Não enviado: a execução não terminou com sucesso."
REMOTE_NEEDS_ASSET = (
    "Plugins remotos precisam de um alvo do servidor (aba Alvos): escolha um ativo na lista."
)
CLOUD_NEEDS_ASSET = (
    "Plugins de nuvem precisam de um ativo do servidor (aba Alvos) com a conexão de nuvem "
    "configurada: escolha um ativo na lista."
)
CLOUD_WRONG_ASSET = "Este plugin de nuvem só audita ativos do tipo: {types}. Escolha outro ativo."
CHANGED_SINCE_REVIEW = (
    "O plugin mudou desde a revisão (confiança, manifesto ou arquivos) — o plugin não será "
    "executado. Revise-o novamente."
)


class TargetError(ValueError):
    """Invalid run target (PT-BR, one line)."""


def validate_target(text: str) -> str:
    """Non-empty, at most 255 chars, no control or invisible characters."""
    if not text:
        raise TargetError("Informe o alvo.")
    if len(text) > MAX_TARGET_CHARS:
        raise TargetError(f"O alvo deve ter no máximo {MAX_TARGET_CHARS} caracteres.")
    if clean_line(text) != text:
        raise TargetError("O alvo contém caracteres de controle ou invisíveis.")
    return text


def run_summary(result: RunResult, criticality: Criticality) -> str:
    """CLI-like PT-BR summary (plain text; plugin-derived parts are cleaned)."""
    status = f"Status: {STATUS_LABELS[result.status]}"
    if result.reason:
        status += f" ({clean_line(REASON_LABELS.get(result.reason, result.reason))})"
    lines = [
        clean_line(f"Plugin: {result.plugin_id} {result.plugin_version}  Alvo: {result.target}"),
        status,
    ]
    if result.status is RunStatus.ok:
        scored = [
            ScoredFinding(f.severity, f.category, FindingStatus.open) for f in result.findings
        ]
        score = asset_score(scored, criticality)
        lines.append(
            f"{len(result.findings)} achado(s), {len(result.warnings)} aviso(s) — "
            f"pontuação do ativo {score:.1f} ({BAND_LABELS[band(score)]})"
        )
    return "\n".join(lines)


def upload_summary(summary: UploadSummary) -> str:
    return (
        f"Enviado: {summary.new} novo(s), {summary.updated} atualizado(s), "
        f"{summary.auto_resolved} resolvido(s) automaticamente — pontuação do ativo "
        f"{summary.asset_score:.1f} ({BAND_LABELS[band(summary.asset_score)]})"
    )


def sandbox_note(entry: CatalogEntry | None) -> str:
    """What the Executar page says about isolation for ``entry`` ("" when it runs isolated)."""
    if entry is None or entry.manifest.execution is Execution.remote:
        return ""  # a remote plugin runs on its target, not on this machine
    backend = sandbox.current()
    if backend is not None:
        return "" if backend.protects_keyring else KEYRING_UNPROTECTED
    return UNSANDBOXED_COMMUNITY if entry.trust is Trust.community else UNSANDBOXED_WARNING
