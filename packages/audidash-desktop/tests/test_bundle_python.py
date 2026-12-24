"""The portable Python bundled with the installers: pinned, verified and safely extracted."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import re
import tarfile
from pathlib import Path
from types import ModuleType

import pytest

ROOT = next(p for p in Path(__file__).resolve().parents if (p / "packaging").is_dir())
PINS = ROOT / "packaging" / "python-runtime.json"


def _tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "bundle_python", ROOT / "packaging/bundle_python.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _archive(tmp_path: Path, members: dict[str, bytes]) -> tuple[Path, str]:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    path = tmp_path / "runtime.tar.gz"
    path.write_bytes(buf.getvalue())
    return path, hashlib.sha256(buf.getvalue()).hexdigest()


def test_the_pins_cover_the_three_builds() -> None:
    pins = json.loads(PINS.read_text(encoding="utf-8"))
    assert set(pins["assets"]) == {"windows", "linux", "macos"}
    for asset in pins["assets"].values():
        assert re.fullmatch(
            r"cpython-3\.12\.\d+\+\d{8}-[\w-]+-install_only\.tar\.gz", asset["name"]
        )
        assert re.fullmatch(r"[0-9a-f]{64}", asset["sha256"])
    assert re.fullmatch(r"\d{8}", pins["release"])


def test_a_verified_archive_is_extracted_under_runtime(tmp_path: Path) -> None:
    archive, digest = _archive(tmp_path, {"python/bin/python3": b"#!fake"})
    dest = tmp_path / "dist" / "runtime"
    _tool().extract(archive, digest, dest)
    assert (dest / "python" / "bin" / "python3").read_bytes() == b"#!fake"


def test_a_wrong_hash_extracts_nothing(tmp_path: Path) -> None:
    archive, _ = _archive(tmp_path, {"python/bin/python3": b"#!fake"})
    dest = tmp_path / "runtime"
    with pytest.raises(ValueError, match="SHA-256"):
        _tool().extract(archive, "0" * 64, dest)
    assert not dest.exists()


def test_an_archive_escaping_the_folder_is_refused(tmp_path: Path) -> None:
    archive, digest = _archive(tmp_path, {"../evil": b"x"})
    with pytest.raises(Exception):  # noqa: B017 - tarfile's data filter error type varies
        _tool().extract(archive, digest, tmp_path / "runtime")
    assert not (tmp_path / "evil").exists()


def _release() -> dict[str, object]:
    import yaml

    data = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def test_the_release_bundles_python_and_builds_installers() -> None:
    jobs = _release()["jobs"]
    assert isinstance(jobs, dict)
    steps = jobs["build"]["steps"]
    names = [step.get("name", "") for step in steps]
    bundle = names.index("Bundle the portable Python")
    smoke = next(i for i, n in enumerate(names) if n.startswith("Smoke test"))
    assert bundle < smoke
    text = "\n".join(step.get("run", "") for step in steps)
    assert "packaging/bundle_python.py" in text
    assert "runtime/python" in text  # the smoke test runs the bundled interpreter
    assert "ISCC" in text and "packaging/audidash-desktop.iss" in text
    assert "hdiutil create" in text
    assert (ROOT / "packaging" / "audidash-desktop.iss").is_file()


def test_an_existing_runtime_is_never_merged_into(tmp_path: Path) -> None:
    archive, digest = _archive(tmp_path, {"python/bin/python3": b"#!fake"})
    dest = tmp_path / "runtime"
    (dest / "python").mkdir(parents=True)
    with pytest.raises(FileExistsError):
        _tool().extract(archive, digest, dest)
    assert list((dest / "python").iterdir()) == []


@pytest.mark.skipif(__import__("os").name == "nt", reason="POSIX permissions")
def test_the_runtime_folder_is_readable_by_everyone(tmp_path: Path) -> None:
    archive, digest = _archive(tmp_path, {"python/bin/python3": b"#!fake"})
    dest = tmp_path / "runtime"
    _tool().extract(archive, digest, dest)
    assert dest.stat().st_mode & 0o777 == 0o755


def test_inno_setup_comes_from_its_release_with_a_pinned_hash() -> None:
    text = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    assert "choco install" not in text
    assert "github.com/jrsoftware/issrc/releases/download/is-6_7_4/innosetup-6.7.4.exe" in text
    assert "a549929319f9120716677c685535ca4671e4b937b5fdc87e2585f32d8eb30e8c" in text


def test_the_uninstaller_never_deletes_the_app_folder_itself() -> None:
    """It may hold someone's files; the folders it may clear are checked in deploy/tests."""
    iss = (ROOT / "packaging/audidash-desktop.iss").read_text(encoding="utf-8")
    assert 'filesandordirs; Name: "{app}"' not in iss
