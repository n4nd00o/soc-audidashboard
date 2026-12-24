"""The address each asset had the last time a local plugin ran against it (never sent anywhere).

Local plugins run from this computer against whatever address the server gives for an asset. The
address is remembered on the first run; when the server later gives another one, the person must
agree before anything is scanned: a compromised server must not point the scan at someone else.
"""

import json
from pathlib import Path

from audidash_core import credentials
from audidash_core.client._fsutil import ensure_private_dir, locked, write_private
from audidash_core.client.config import ClientError, ConfigError

FILE = "local_targets.json"


def _load(directory: Path) -> dict[str, str]:
    """ConfigError when the file is damaged: starting over would accept any address."""
    try:
        body = json.loads((directory / FILE).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        raise ConfigError(f"{FILE} is unreadable; fix or remove it") from None
    targets = body.get("targets") if isinstance(body, dict) else None
    if not isinstance(targets, dict) or not all(isinstance(v, str) for v in targets.values()):
        raise ConfigError(f"{FILE} is damaged; fix or remove it")
    return targets


def _keys(asset_id: str, name: str) -> tuple[str, str]:
    """The server chooses the id and the name, so the address is held under both."""
    return f"id:{asset_id}", f"name:{name}"


def changed_from(directory: Path, asset_id: str, name: str, address: str) -> str | None:
    """The remembered address when ``address`` is another one; None when it is new or the same."""
    known = _load(directory)
    for key in _keys(asset_id, name):
        before = known.get(key)
        if before is not None and before != address:
            return before
    return None


def remember(directory: Path, asset_id: str, name: str, address: str) -> None:
    """Call it only after the person agreed to run against ``address``."""
    if not credentials.is_valid_asset_id(asset_id):
        raise ClientError("invalid asset id")
    with locked(directory):
        targets = {**_load(directory), **dict.fromkeys(_keys(asset_id, name), address)}
        ensure_private_dir(directory)
        body = json.dumps({"targets": dict(sorted(targets.items()))}, indent=2)
        write_private(directory / FILE, body.encode("utf-8"))
