"""Where and as whom a remote run connects: a plain value, never a secret.

The login secrets (passwords, key passphrase) live in the OS keyring and are resolved by the
transport factory; the key file of ``ssh_key`` is referenced by path. This model only carries
the non-secret connection facts, with the host canonicalised exactly as the host key store does.
"""

from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, StrictInt, field_validator, model_validator

from audidash_core.remote.hostkeys import normalize_endpoint

DEFAULT_PORTS = {"ssh": 22, "winrm": 5986}
_MAX_USER_CHARS = 256
_PEM_MARKER = "-----BEGIN CERTIFICATE-----"
_MAX_PEM_CHARS = 256 * 1024


class RemoteTarget(BaseModel):
    """Connection facts of one remote asset (``port`` defaults per connection kind)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    host: str
    port: StrictInt = 0  # 0 = not given: replaced by the connection's default port
    user: str
    connection: Literal["ssh", "winrm"]
    winrm_ca_pem: str | None = None
    ssh_agent: bool = False

    @model_validator(mode="before")
    @classmethod
    def _default_port(cls, data: object) -> object:
        if isinstance(data, dict) and data.get("port") is None:
            return {**data, "port": DEFAULT_PORTS.get(str(data.get("connection")), 0)}
        return data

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
        if value is not None and (_PEM_MARKER not in value or len(value) > _MAX_PEM_CHARS):
            raise ValueError("winrm_ca_pem must be a PEM certificate")
        return value

    @model_validator(mode="after")
    def _canonicalise(self) -> Self:
        host, port = normalize_endpoint(self.host, self.port)  # ValueError -> ValidationError
        if self.connection != "winrm" and self.winrm_ca_pem is not None:
            raise ValueError("winrm_ca_pem is for winrm targets only")
        if self.connection != "ssh" and self.ssh_agent:
            raise ValueError("ssh_agent is for ssh targets only")
        # Frozen model: canonical values are set once, here, at construction.
        object.__setattr__(self, "host", host)
        object.__setattr__(self, "port", port)
        return self
