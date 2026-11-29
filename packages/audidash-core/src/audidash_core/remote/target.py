"""Where and as whom a remote run connects: a plain value, never a secret.

The login secrets (passwords, key passphrase) live in the OS keyring and are resolved by the
transport factory; the key file of ``ssh_key`` is referenced by path. This model only carries
the non-secret connection facts, with the host canonicalised exactly as the host key store does.
"""

from typing import Literal

from cryptography import x509
from pydantic import BaseModel, ConfigDict, StrictInt, field_validator, model_validator

from audidash_core.remote.hostkeys import normalize_endpoint

DEFAULT_PORTS = {"ssh": 22, "winrm": 5986}
_MAX_USER_CHARS = 256
_MAX_PEM_CHARS = 256 * 1024


def _is_certificate_bundle(pem: str) -> bool:
    try:
        return bool(x509.load_pem_x509_certificates(pem.encode("utf-8")))
    except ValueError:
        return False


def _normalised(data: dict[str, object]) -> dict[str, object]:
    """Fill the default port and canonicalise host and port; ValueError when invalid."""
    out = dict(data)
    connection = str(out.get("connection"))
    port = out.get("port")
    if port is None:
        port = DEFAULT_PORTS.get(connection, 0)
    if not isinstance(port, int):
        raise ValueError("invalid port")
    host, port = normalize_endpoint(str(out.get("host", "")), port)
    out["host"], out["port"] = host, port
    if connection != "winrm" and (
        out.get("winrm_ca_pem") is not None or out.get("winrm_auth", "negotiate") != "negotiate"
    ):
        raise ValueError("winrm_ca_pem and winrm_auth are for winrm targets only")
    if connection != "ssh" and out.get("ssh_agent"):
        raise ValueError("ssh_agent is for ssh targets only")
    return out


class RemoteTarget(BaseModel):
    """Connection facts of one remote asset (``port`` defaults per connection kind).

    ``winrm_auth`` is ``negotiate`` (Kerberos when available, else NTLM, always inside HTTPS
    whose certificate is verified) or ``kerberos`` (strict: no NTLM fallback; on Linux/macOS it
    needs the optional ``gssapi`` package, which the app does not bundle).
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    host: str
    port: StrictInt = 0  # 0 = not given: replaced by the connection's default port
    user: str
    connection: Literal["ssh", "winrm"]
    winrm_ca_pem: str | None = None
    winrm_auth: Literal["negotiate", "kerberos"] = "negotiate"
    ssh_agent: bool = False

    @model_validator(mode="before")
    @classmethod
    def _canonicalise(cls, data: object) -> object:
        return _normalised(data) if isinstance(data, dict) else data

    @field_validator("user")
    @classmethod
    def _check_user(cls, value: str) -> str:
        printable = value.isprintable() and value == value.strip()
        if not value or len(value) > _MAX_USER_CHARS or not printable:
            raise ValueError("invalid user")
        return value

    @field_validator("winrm_ca_pem")
    @classmethod
    def _check_pem(cls, value: str | None) -> str | None:
        if value is not None and (len(value) > _MAX_PEM_CHARS or not _is_certificate_bundle(value)):
            raise ValueError("winrm_ca_pem must be one or more PEM certificates")
        return value
