"""PT-BR texts for the errors the client service can raise (one place, used by every page).

Only well-known failures are translated; anything else keeps its original one-line text with
control characters escaped, so a server-controlled message can never inject terminal/markup tricks.
"""

from audidash_core.cli_format import clean_line
from audidash_core.client.api import ApiError
from audidash_core.client.config import ClientError, SessionExpiredError
from audidash_core.client.service import CaFingerprintMismatch, NotEnrolledError

CA_MISMATCH = (
    "A impressão digital da CA do servidor é diferente da informada — possível interceptação. "
    "Nada foi enviado."
)
NOT_ENROLLED = "Dispositivo não cadastrado. Cadastre-o na aba Conta."
SESSION_EXPIRED = "Sessão expirada. Faça login na aba Conta."
TLS_HOSTNAME = "Falha TLS: o certificado do servidor não vale para o nome do servidor informado."
TLS_UNTRUSTED = "Falha TLS: o certificado do servidor não foi emitido pela CA cadastrada."
TLS_OTHER = "Falha TLS ao conectar ao servidor."
UNREACHABLE = "Não foi possível conectar ao servidor. Verifique a rede e a URL."

API_STATUS_TEXTS: dict[int, str] = {
    401: "Credenciais inválidas ou sessão expirada.",
    403: "Acesso negado pelo servidor.",
    409: "Conflito: o recurso já existe ou mudou. Atualize e tente novamente.",
    410: "O token de cadastro expirou ou já foi utilizado.",
    422: "O servidor rejeitou os dados enviados. Confira os campos.",
    429: "Muitas tentativas. Aguarde um pouco e tente novamente.",
}


def _api_error_text(exc: ApiError) -> str | None:
    if exc.status in API_STATUS_TEXTS:
        return API_STATUS_TEXTS[exc.status]
    message = str(exc)
    if message.startswith("TLS verification failed"):
        return TLS_HOSTNAME if "not valid for this host" in message else TLS_UNTRUSTED
    if message.startswith("TLS error"):
        return TLS_OTHER
    if message.startswith("cannot reach"):
        return UNREACHABLE
    return None


def client_error_text(exc: ClientError) -> str:
    """PT-BR text for ``exc``; unknown errors keep their (cleaned) original message."""
    translated: str | None = None
    if isinstance(exc, CaFingerprintMismatch):
        translated = CA_MISMATCH
    elif isinstance(exc, NotEnrolledError):
        translated = NOT_ENROLLED
    elif isinstance(exc, SessionExpiredError):
        translated = SESSION_EXPIRED
    elif isinstance(exc, ApiError):
        translated = _api_error_text(exc)
    return translated if translated is not None else clean_line(str(exc))
