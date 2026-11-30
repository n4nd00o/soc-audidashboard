"""Keyring and key-file plumbing shared by the remote and cloud façades (no policy, no I/O of
secrets beyond the OS keyring calls the caller passes in)."""

import stat
from collections.abc import Callable
from pathlib import Path

from pydantic import SecretStr

from audidash_core import credentials
from audidash_core.client.config import ClientError


class ServiceError(ClientError):
    """A façade refusal with a one-line, secret-free PT-BR message.

    ``invalid_input`` marks a refusal caused by what the user supplied (CLI usage error).
    """

    def __init__(self, message: str, *, invalid_input: bool = False) -> None:
        super().__init__(message)
        self.invalid_input = invalid_input


def keyring_call[T](action: Callable[[], T], error: type[ServiceError] = ServiceError) -> T:
    """Run a credentials operation, mapping every keyring problem to ``error`` (no details)."""
    try:
        return action()
    except credentials.CredentialsBackendUnavailable:
        raise error("chaveiro do sistema indisponível ou bloqueado") from None
    except credentials.SecretTooShort:
        raise error(
            f"valor curto demais (mínimo {credentials.MIN_SECRET_CHARS} caracteres)",
            invalid_input=True,
        ) from None
    except ValueError:
        raise error("ativo ou nome de credencial inválido", invalid_input=True) from None


def resolve_key_file(
    value: SecretStr,
    name: str,
    what: str,
    *,
    max_bytes: int | None = None,
    error: type[ServiceError] = ServiceError,
) -> SecretStr:
    """The absolute path of an existing regular file (optionally at most ``max_bytes``).

    ``what`` completes the message "``name`` deve ser o caminho de <what>".
    """
    path = Path(value.get_secret_value()).expanduser()
    try:
        info = path.stat()
        resolved = path.resolve()
    except OSError:
        info = None
        resolved = path
    if info is None or not stat.S_ISREG(info.st_mode) or (max_bytes and info.st_size > max_bytes):
        raise error(f"{name} deve ser o caminho de {what}", invalid_input=True)
    return SecretStr(str(resolved))
