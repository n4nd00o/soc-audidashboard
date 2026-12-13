"""Put the pinned portable Python next to the frozen desktop app (release builds only).

    python packaging/bundle_python.py --os windows --dest dist/audidash-desktop/runtime

Downloads the python-build-standalone ``install_only`` archive named in python-runtime.json,
refuses it unless its SHA-256 matches the pin, and extracts it with tarfile's ``data`` filter
(no absolute paths, no ``..``, no links leaving the folder) into ``<dest>/python``. The app then
runs Python plugins with ``runtime/python`` instead of asking the user to install Python.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

PINS = Path(__file__).with_name("python-runtime.json")
CHUNK = 1 << 20
TIMEOUT_S = 120


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(CHUNK), b""):
            digest.update(block)
    return digest.hexdigest()


def extract(archive: Path, expected_sha256: str, dest: Path) -> None:
    """Verify ``archive`` against ``expected_sha256``, then extract it safely into ``dest``."""
    actual = _sha256(archive)
    if actual != expected_sha256:
        raise ValueError(f"SHA-256 mismatch for {archive.name}: {actual}")
    if dest.exists():
        raise FileExistsError(f"{dest} already exists: remove it before bundling again")
    dest.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".runtime-", dir=dest.parent))
    try:
        with tarfile.open(archive, "r:gz") as tar:
            tar.extractall(staging, filter="data")
        staging.chmod(0o755)  # mkdtemp's 0700 would hide the runtime from other users
        os.replace(staging, dest)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise


def download(os_name: str, workdir: Path) -> tuple[Path, str]:
    """Fetch the pinned archive for ``os_name``; return its path and the expected SHA-256."""
    pins = json.loads(PINS.read_text(encoding="utf-8"))
    asset = pins["assets"][os_name]
    url = (
        f"https://github.com/{pins['repository']}/releases/download/"
        f"{pins['release']}/{asset['name'].replace('+', '%2B')}"
    )
    target = workdir / "runtime.tar.gz"
    with (
        urllib.request.urlopen(url, timeout=TIMEOUT_S) as response,  # noqa: S310  # nosec B310 - fixed https://github.com URL
        target.open("wb") as out,
    ):
        shutil.copyfileobj(response, out, CHUNK)
    return target, str(asset["sha256"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bundle the pinned portable Python.")
    parser.add_argument("--os", required=True, choices=["windows", "linux", "macos"])
    parser.add_argument("--dest", required=True, type=Path, help="the app's runtime folder")
    args = parser.parse_args(argv)
    with tempfile.TemporaryDirectory() as work:
        archive, digest = download(args.os, Path(work))
        extract(archive, digest, args.dest)
    print(f"bundled Python in {args.dest / 'python'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
