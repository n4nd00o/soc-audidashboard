"""Packaging inputs that cannot be exercised without a build: they must at least stay valid."""

import ast
from pathlib import Path

import yaml

ROOT = next(p for p in Path(__file__).resolve().parents if (p / "packaging").is_dir())
SPEC = ROOT / "packaging" / "audidash-desktop.spec"
ENTRY = ROOT / "packaging" / "desktop_entry.py"
RELEASE = ROOT / ".github" / "workflows" / "release.yml"


def test_spec_is_valid_python_and_lists_the_bundled_data() -> None:
    source = SPEC.read_text(encoding="utf-8")
    ast.parse(source)  # the spec is executed by PyInstaller; a syntax error would only show there
    compile(source, str(SPEC), "exec")
    for needle in (
        '"plugins"',
        '"audidash_sdk"',
        "catalog.pub",
        '"audidash_core/keys"',
        "*.qss",
        '"audidash_desktop/resources"',
        'name="audidash-desktop"',
        "console=False",
        "COLLECT(",
    ):
        assert needle in source, needle


def test_spec_bundles_existing_sources() -> None:
    assert (ROOT / "plugins").is_dir()
    assert (ROOT / "packages" / "audidash-core" / "src" / "audidash_core" / "keys").is_dir()
    assert list((ROOT / "packages" / "audidash-sdk" / "src" / "audidash_sdk").glob("*.py"))
    assert list((ROOT / "packages" / "audidash-desktop").rglob("*.qss"))


def test_entry_script_calls_the_app_main() -> None:
    tree = ast.parse(ENTRY.read_text(encoding="utf-8"))
    imported = [
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module == "audidash_desktop.app"
        for alias in node.names
    ]
    assert imported == ["main"]


def _workflow() -> dict[str, object]:
    data = yaml.safe_load(RELEASE.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    data["on"] = data.pop(True, data.get("on"))  # YAML 1.1 reads the bare key ``on`` as True
    return data


def test_release_workflow_triggers_only_on_version_tags() -> None:
    trigger = _workflow()["on"]
    assert trigger == {"push": {"tags": ["v*"]}}


def test_release_workflow_has_build_matrix_and_publish_job() -> None:
    jobs = _workflow()["jobs"]
    assert isinstance(jobs, dict)
    assert set(jobs) == {"build", "publish"}
    matrix = jobs["build"]["strategy"]["matrix"]
    assert set(matrix["os"]) == {"windows-latest", "ubuntu-latest", "macos-latest"}
    assert jobs["publish"]["needs"] == "build"


def test_release_workflow_write_permission_only_where_needed() -> None:
    workflow = _workflow()
    assert workflow["permissions"] == {"contents": "read"}
    jobs = workflow["jobs"]
    assert isinstance(jobs, dict)
    assert "permissions" not in jobs["build"]
    assert jobs["publish"]["permissions"] == {"contents": "write"}


def test_release_workflow_builds_with_the_locked_build_group_and_smokes_version() -> None:
    text = RELEASE.read_text(encoding="utf-8")
    assert "uv sync --locked --group build" in text
    assert "packaging/audidash-desktop.spec" in text
    assert "--version" in text
    assert "SHA256SUMS.txt" in text
    assert "gh release upload" in text
    assert "--prerelease" in text
    assert "workflow_dispatch" not in text  # releases are tag-driven only


def test_build_group_is_separate_from_dev() -> None:
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    groups = pyproject.split("[dependency-groups]", 1)[1].split("\n[", 1)[0]
    dev, build = groups.split("build", 1)
    assert "pyinstaller" not in dev
    assert "pyinstaller" in build


def test_macos_archive_keeps_symlinks_and_smoke_has_no_dead_echo() -> None:
    text = RELEASE.read_text(encoding="utf-8")
    assert "ditto -c -k --keepParent" in text
    assert 'echo "exit code' not in text
    assert "BUNDLE(" not in SPEC.read_text(encoding="utf-8")
