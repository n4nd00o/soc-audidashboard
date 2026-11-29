"""The app's own SSH known_hosts (trust on first use), separate from the user's ``~/.ssh``.

One line per host, OpenSSH style: ``<hostspec> <key-type> <base64-key> SHA256:<fingerprint>``
where the hostspec is ``host`` for port 22 and ``[host]:port`` otherwise. The trailing
fingerprint (base64 SHA-256, no padding, as ``ssh-keygen -l`` prints it) is a comment to
OpenSSH and a tamper check for us. Keys are handled as ``(key_type, key_bytes)``: no SSH
library is needed here. The file is rewritten atomically and owner-only.
"""

import base64
import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

from audidash_core.client.config import default_config_dir, ensure_private_dir, write_private

DEFAULT_SSH_PORT = 22
_HOST = re.compile(r"^[A-Za-z0-9._:-]{1,253}$")
_KEY_TYPE = re.compile(r"^[A-Za-z0-9@._-]{1,64}$")
_FINGERPRINT_PREFIX = "SHA256:"


class HostKeyUnknown(Exception):
    """First contact with this host: the user must confirm ``fingerprint``."""

    def __init__(self, host: str, port: int, fingerprint: str) -> None:
        super().__init__(f"unknown host key for {host}:{port} ({fingerprint})")
        self.host, self.port, self.fingerprint = host, port, fingerprint


class HostKeyMismatch(Exception):
    """The host presents a key other than the trusted one (possible interception)."""

    def __init__(self, host: str, port: int, fingerprint: str, expected: str) -> None:
        super().__init__(f"host key for {host}:{port} changed ({expected} -> {fingerprint})")
        self.host, self.port = host, port
        self.fingerprint, self.expected = fingerprint, expected


class HostKeyStoreError(Exception):
    """The known_hosts file is unreadable or damaged; nothing is trusted from it."""


def fingerprint(key_bytes: bytes) -> str:
    """OpenSSH-style fingerprint: ``SHA256:`` + unpadded base64 of the SHA-256 digest."""
    digest = base64.b64encode(hashlib.sha256(key_bytes).digest()).decode("ascii")
    return _FINGERPRINT_PREFIX + digest.rstrip("=")


@dataclass(frozen=True)
class HostKey:
    key_type: str
    key_bytes: bytes

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.key_bytes)


@dataclass(frozen=True)
class HostKeyEntry:
    host: str
    port: int
    key: HostKey


_Entries = list[HostKeyEntry]  # alias: ``list`` is shadowed inside HostKeyStore


def default_known_hosts_path() -> Path:
    return default_config_dir() / "known_hosts"


def _normalize(host: str, port: int) -> tuple[str, int]:
    if not _HOST.fullmatch(host):
        raise ValueError("invalid host")
    if isinstance(port, bool) or not 1 <= port <= 65535:
        raise ValueError("invalid port")
    return host.lower(), port


def _check_key(key: HostKey) -> None:
    if not _KEY_TYPE.fullmatch(key.key_type):
        raise ValueError("invalid host key type")
    if not key.key_bytes:
        raise ValueError("empty host key")


def _hostspec(host: str, port: int) -> str:
    return host if port == DEFAULT_SSH_PORT else f"[{host}]:{port}"


def _parse_hostspec(spec: str) -> tuple[str, int]:
    if spec.startswith("["):
        host, sep, port = spec[1:].partition("]:")
        if not sep or not port.isascii() or not port.isdigit():
            raise ValueError("bad hostspec")
        return _normalize(host, int(port))
    return _normalize(spec, DEFAULT_SSH_PORT)


def _format_line(entry: HostKeyEntry) -> str:
    key = entry.key
    blob = base64.b64encode(key.key_bytes).decode("ascii")
    return f"{_hostspec(entry.host, entry.port)} {key.key_type} {blob} {key.fingerprint}"


def _parse_line(line: str) -> HostKeyEntry:
    try:
        spec, key_type, blob, comment = line.split(" ")
        host, port = _parse_hostspec(spec)
        key = HostKey(key_type, base64.b64decode(blob.encode("ascii"), validate=True))
        _check_key(key)
    except (ValueError, UnicodeEncodeError) as exc:
        raise HostKeyStoreError("known_hosts has a malformed line") from exc
    if comment != key.fingerprint:
        raise HostKeyStoreError("known_hosts entry does not match its fingerprint")
    return HostKeyEntry(host, port, key)


class HostKeyStore:
    """Trusted host keys kept in one private file."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path if path is not None else default_known_hosts_path()

    def list(self) -> _Entries:
        """Every trusted entry, sorted by host then port."""
        try:
            text = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return []
        except (OSError, UnicodeDecodeError) as exc:
            raise HostKeyStoreError("known_hosts cannot be read") from exc
        entries = [
            _parse_line(line)
            for line in text.splitlines()
            if line.strip() and not line.startswith("#")
        ]
        return sorted(entries, key=lambda e: (e.host, e.port))

    def verify(self, host: str, port: int, key: HostKey) -> None:
        """Return when ``key`` is the trusted key of the host, else raise.

        Raises HostKeyUnknown (never seen) or HostKeyMismatch (known host, different key).
        """
        host, port = _normalize(host, port)
        known = [e for e in self.list() if (e.host, e.port) == (host, port)]
        if not known:
            raise HostKeyUnknown(host, port, key.fingerprint)
        if any(e.key == key for e in known):
            return
        raise HostKeyMismatch(host, port, key.fingerprint, known[0].key.fingerprint)

    def add(self, host: str, port: int, key: HostKey) -> None:
        """Trust ``key`` for the host, replacing any previous key (an explicit user decision)."""
        host, port = _normalize(host, port)
        _check_key(key)
        kept = [e for e in self.list() if (e.host, e.port) != (host, port)]
        self._save([*kept, HostKeyEntry(host, port, key)])

    def forget(self, host: str, port: int) -> bool:
        """Drop the host; False when it was not trusted."""
        host, port = _normalize(host, port)
        entries = self.list()
        kept = [e for e in entries if (e.host, e.port) != (host, port)]
        if len(kept) == len(entries):
            return False
        self._save(kept)
        return True

    def _save(self, entries: _Entries) -> None:
        ordered = sorted(entries, key=lambda e: (e.host, e.port))
        body = "".join(_format_line(e) + "\n" for e in ordered)
        ensure_private_dir(self.path.parent)
        write_private(self.path, body.encode("utf-8"))
