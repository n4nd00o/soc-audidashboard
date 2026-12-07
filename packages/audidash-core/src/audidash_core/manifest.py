"""Plugin manifest schema (plugin.yaml) and integrity verification."""

import hashlib
import re
from enum import StrEnum
from pathlib import Path, PurePosixPath
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

_SEMVER = (
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)
_MAX_MANIFEST_BYTES = 256 * 1024
_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
_CREDENTIAL_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
# Login secrets of the transports: used to connect, never handed to a plugin script.
TRANSPORT_SECRET_NAMES = frozenset(
    {"ssh_password", "ssh_key", "ssh_key_passphrase", "winrm_password"}
)
# Long-lived cloud secrets of the token broker: it reads them to mint short-lived tokens, and
# they are never handed to a plugin script.
BROKER_SECRET_NAMES = frozenset(
    {
        "aws_access_key_id",
        "aws_secret_access_key",
        "aws_role_arn",
        "aws_external_id",
        "azure_tenant_id",
        "azure_client_id",
        "azure_client_secret",
        "gcp_service_account_key",
    }
)
# What the broker mints: the only cloud credentials a manifest may list.
EPHEMERAL_CREDENTIAL_NAMES = frozenset(
    {"aws_session", "azure_arm_token", "azure_graph_token", "gcp_token"}
)
RESERVED_SECRET_NAMES = TRANSPORT_SECRET_NAMES | BROKER_SECRET_NAMES


class Runtime(StrEnum):
    python = "python"
    powershell = "powershell"
    bash = "bash"


class Execution(StrEnum):
    local = "local"
    remote = "remote"


class TargetType(StrEnum):
    linux = "linux"
    windows = "windows"
    aws = "aws"
    azure = "azure"
    gcp = "gcp"
    m365 = "m365"
    network = "network"
    web = "web"
    local = "local"


class Connection(StrEnum):
    ssh = "ssh"
    winrm = "winrm"
    cloud_api = "cloud_api"
    network = "network"
    local = "local"


_REMOTE_PAIRS = frozenset({(Connection.ssh, Runtime.bash), (Connection.winrm, Runtime.powershell)})


class ManifestError(Exception):
    """plugin.yaml is missing, malformed or violates the schema."""


class IntegrityError(Exception):
    """A plugin file does not match the hash recorded in its manifest."""


def _check_relative_path(value: str) -> str:
    """Syntactic check: POSIX-style relative path without escapes."""
    if not value:
        raise ValueError("path must not be empty")
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError(f"path {value!r} must not contain control characters")
    if "\\" in value:
        raise ValueError(f"path {value!r} must use forward slashes")
    if value.startswith("/") or ":" in value:
        raise ValueError(f"path {value!r} must be relative (no absolute path or drive)")
    if ".." in PurePosixPath(value).parts:
        raise ValueError(f"path {value!r} must not contain '..'")
    return value


class ParameterSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["string", "integer", "boolean", "list"]
    default: object | None = None
    description: str = ""


class PluginManifest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{2,63}$")
    name: str = Field(min_length=1)
    version: str = Field(pattern=_SEMVER)
    author: str = Field(min_length=1)
    license: str = Field(min_length=1)
    description: str = Field(min_length=1)
    runtime: Runtime
    execution: Execution
    entrypoint: str
    files: dict[str, str]
    targets: list[TargetType] = Field(min_length=1)
    connection: Connection
    permissions: list[str] = Field(min_length=1)
    # "root" = the script runs through ``sudo -n`` on the target (remote ssh/bash only).
    privilege: Literal["user", "root"] = "user"
    # Names of the stored credentials the script may receive in its payload (never the login ones).
    credentials: list[str] = []
    references: list[str] = []
    parameters: dict[str, ParameterSpec] = {}

    @field_validator("entrypoint")
    @classmethod
    def _entrypoint_relative(cls, value: str) -> str:
        return _check_relative_path(value)

    @field_validator("files")
    @classmethod
    def _files_valid(cls, value: dict[str, str]) -> dict[str, str]:
        for path, digest in value.items():
            _check_relative_path(path)
            if not _SHA256_HEX.match(digest):
                raise ValueError(f"hash for {path!r} must be 64 lowercase hex characters")
        return value

    @model_validator(mode="after")
    def _entrypoint_hashed(self) -> "PluginManifest":
        if self.entrypoint not in self.files:
            raise ValueError(f"entrypoint {self.entrypoint!r} must be listed in files")
        return self

    @field_validator("credentials")
    @classmethod
    def _credentials_allowlist(cls, value: list[str]) -> list[str]:
        for name in value:
            if not _CREDENTIAL_NAME.fullmatch(name):
                raise ValueError(f"credentials: invalid name {name!r}")
            if name in TRANSPORT_SECRET_NAMES:
                raise ValueError(f"credentials: {name!r} is reserved for the transport login")
            if name in BROKER_SECRET_NAMES:
                raise ValueError(f"credentials: {name!r} is reserved for the cloud token broker")
        if len(set(value)) != len(value):
            raise ValueError("credentials: duplicate names")
        return value

    @model_validator(mode="after")
    def _root_only_over_ssh(self) -> "PluginManifest":
        remote_ssh = self.execution is Execution.remote and self.connection is Connection.ssh
        if self.privilege == "root" and not remote_ssh:
            raise ValueError("privilege root is only allowed for remote ssh plugins")
        return self

    @model_validator(mode="after")
    def _remote_shape(self) -> "PluginManifest":
        if self.execution is not Execution.remote:
            return self
        pair = (self.connection, self.runtime)
        if pair not in _REMOTE_PAIRS:
            raise ValueError(
                "remote execution requires connection ssh with runtime bash, "
                f"or connection winrm with runtime powershell (got {pair[0].value}/{pair[1].value})"
            )
        return self


def _resolve_inside(plugin_dir: Path, relative: str) -> Path:
    try:
        root = plugin_dir.resolve()
        resolved = (plugin_dir / relative).resolve()
    except (OSError, ValueError) as exc:
        raise ManifestError(f"{plugin_dir.name}: cannot resolve path {relative!r}: {exc}") from exc
    if not resolved.is_relative_to(root):
        raise ManifestError(f"{plugin_dir.name}: path {relative!r} resolves outside the plugin dir")
    return resolved


def read_manifest_bytes(plugin_dir: Path) -> bytes:
    """Raw bytes of ``plugin_dir/plugin.yaml`` (size-capped)."""
    name = plugin_dir.name
    try:
        data = (plugin_dir / "plugin.yaml").read_bytes()
    except OSError as exc:
        raise ManifestError(f"{name}: cannot read plugin.yaml: {exc}") from exc
    if len(data) > _MAX_MANIFEST_BYTES:
        raise ManifestError(f"{name}: plugin.yaml exceeds {_MAX_MANIFEST_BYTES} bytes")
    return data


def manifest_sha256(data: bytes) -> str:
    """sha256 (hex) of plugin.yaml bytes: the identity pinned by catalogs and runs."""
    return hashlib.sha256(data).hexdigest()


def load_manifest(plugin_dir: Path) -> PluginManifest:
    """Parse and validate ``plugin_dir/plugin.yaml``."""
    return parse_manifest(plugin_dir, read_manifest_bytes(plugin_dir))


def read_manifest(plugin_dir: Path) -> tuple[PluginManifest, str]:
    """Manifest plus the sha256 of the exact plugin.yaml bytes it was parsed from."""
    data = read_manifest_bytes(plugin_dir)
    return parse_manifest(plugin_dir, data), manifest_sha256(data)


def parse_manifest(plugin_dir: Path, data: bytes) -> PluginManifest:
    """Validate plugin.yaml ``data`` belonging to ``plugin_dir``."""
    name = plugin_dir.name
    try:
        raw = yaml.safe_load(data.decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError, RecursionError) as exc:
        raise ManifestError(f"{name}: cannot read plugin.yaml: {exc}") from exc
    if not isinstance(raw, dict):
        raise ManifestError(f"{name}: plugin.yaml must be a mapping")
    try:
        manifest = PluginManifest.model_validate(raw)
    except ValidationError as exc:
        raise ManifestError(f"{name}: invalid plugin.yaml: {exc}") from exc
    for relative in manifest.files:
        _resolve_inside(plugin_dir, relative)
    return manifest


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compute_hashes(plugin_dir: Path, files: list[str]) -> dict[str, str]:
    """sha256 (hex) of each relative file, read in binary."""
    return {relative: _sha256(_resolve_inside(plugin_dir, relative)) for relative in files}


def matches_hashes(manifest: PluginManifest, files: dict[str, bytes]) -> bool:
    """True when ``files`` holds exactly the hashed files, each with its recorded sha256."""
    return files.keys() == manifest.files.keys() and all(
        hashlib.sha256(files[relative]).hexdigest() == expected
        for relative, expected in manifest.files.items()
    )


def verify_integrity(plugin_dir: Path, manifest: PluginManifest) -> None:
    """Raise IntegrityError if any hashed file is missing or modified."""
    for relative, expected in manifest.files.items():
        try:
            path = _resolve_inside(plugin_dir, relative)
        except ManifestError as exc:
            raise IntegrityError(str(exc)) from exc
        try:
            data = path.read_bytes()
        except OSError as exc:
            raise IntegrityError(f"{plugin_dir.name}: cannot read {relative!r}: {exc}") from exc
        if hashlib.sha256(data).hexdigest() != expected:
            raise IntegrityError(
                f"{plugin_dir.name}: file {relative!r} was modified (hash mismatch)"
            )
