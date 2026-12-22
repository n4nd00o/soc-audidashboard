"""Packaging inputs that cannot be exercised without a build: they must at least stay valid."""

import ast
import sys
import types
from pathlib import Path

import pytest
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
    workflow = _workflow()
    assert workflow["on"] == {"push": {"tags": ["v*"]}, "workflow_dispatch": None}
    jobs = workflow["jobs"]
    assert isinstance(jobs, dict)
    # A manual dry run only builds: publishing the image or a release needs a version tag.
    assert "if" not in jobs["build"]
    assert (
        jobs["gate"]["if"]
        == jobs["image"]["if"]
        == jobs["publish"]["if"]
        == "github.ref_type == 'tag'"
    )


def test_release_workflow_has_build_matrix_and_publish_job() -> None:
    jobs = _workflow()["jobs"]
    assert isinstance(jobs, dict)
    assert set(jobs) == {"build", "gate", "image", "publish"}
    matrix = jobs["build"]["strategy"]["matrix"]
    # Linux builds on the oldest supported glibc (2.35) so the binary runs on Ubuntu 22.04+.
    assert set(matrix["os"]) == {"windows-latest", "ubuntu-22.04", "macos-latest"}
    assert jobs["image"]["needs"] == "gate"  # no image before the security checks are green
    assert jobs["publish"]["needs"] == ["build", "gate", "image"]


def test_release_workflow_write_permission_only_where_needed() -> None:
    workflow = _workflow()
    assert workflow["permissions"] == {"contents": "read"}
    jobs = workflow["jobs"]
    assert isinstance(jobs, dict)
    assert "permissions" not in jobs["build"]
    # Publishing writes the release and signs the provenance of every file it attaches.
    assert jobs["publish"]["permissions"] == {
        "contents": "write",
        "id-token": "write",
        "attestations": "write",
        "actions": "read",
    }
    assert jobs["gate"]["permissions"] == {"contents": "read", "actions": "read"}
    # The server image job alone may push packages and sign its provenance.
    assert jobs["image"]["permissions"] == {
        "contents": "read",
        "packages": "write",
        "id-token": "write",
        "attestations": "write",
    }


def test_release_workflow_builds_with_the_locked_build_group_and_smokes_version() -> None:
    text = RELEASE.read_text(encoding="utf-8")
    assert "uv sync --locked --group build" in text
    assert "packaging/audidash-desktop.spec" in text
    assert "--version" in text
    assert "SHA256SUMS.txt" in text
    assert "gh release upload" in text
    assert "--prerelease" in text
    # Releases stay tag-driven: a manual dispatch builds artifacts but never publishes.
    assert "github.ref_type == 'tag' && github.ref_name || 'dev'" in text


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


def _stub_pyinstaller_hooks(monkeypatch: pytest.MonkeyPatch) -> None:
    """The spec imports PyInstaller.utils.hooks; CI test jobs do not install PyInstaller."""
    hooks = types.ModuleType("PyInstaller.utils.hooks")
    hooks.collect_submodules = lambda name: [name]  # type: ignore[attr-defined]
    for name in ("PyInstaller", "PyInstaller.utils"):
        monkeypatch.setitem(sys.modules, name, types.ModuleType(name))
    monkeypatch.setitem(sys.modules, "PyInstaller.utils.hooks", hooks)


def _spec_datas() -> list[tuple[str, str]]:
    """Execute the spec with PyInstaller's injected names stubbed, returning its datas."""
    captured: dict[str, object] = {}

    def analysis(*_a: object, **kwargs: object) -> object:
        captured.update(kwargs)
        return type("A", (), {"pure": [], "scripts": [], "binaries": [], "datas": []})()

    namespace: dict[str, object] = {
        "SPECPATH": str(SPEC.parent),
        "Analysis": analysis,
        "PYZ": lambda *_a, **_k: None,
        "EXE": lambda *_a, **_k: None,
        "COLLECT": lambda *_a, **_k: None,
    }
    exec(compile(SPEC.read_text(encoding="utf-8"), str(SPEC), "exec"), namespace)  # noqa: S102
    datas = captured["datas"]
    assert isinstance(datas, list)
    return datas


def test_spec_does_not_bundle_the_plugin_test_suite(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_pyinstaller_hooks(monkeypatch)
    datas = _spec_datas()
    plugin_dests = [dest for _src, dest in datas if dest.split("/")[0] == "plugins"]
    assert "plugins" in plugin_dests  # index.json / index.sig
    assert any(d.startswith("plugins/tls-certificate-check") for d in plugin_dests)
    assert not [d for d in plugin_dests if d == "plugins/tests" or d.startswith("plugins/tests/")]
    assert not [src for src, _d in datas if "conftest.py" in src or "test_" in Path(src).name]


def _build_steps() -> list[dict[str, object]]:
    jobs = _workflow()["jobs"]
    assert isinstance(jobs, dict)
    steps = jobs["build"]["steps"]
    assert isinstance(steps, list)
    return steps


def test_release_smoke_runs_the_self_test_on_every_os() -> None:
    smoke = next(s for s in _build_steps() if "--self-test" in str(s.get("run", "")))
    run = str(smoke["run"])
    assert "if" not in smoke  # every OS, Windows included
    assert "audidash-desktop.exe --self-test" in run
    assert "audidash-desktop --self-test" in run
    assert "self-test ok" in run  # checked where a console exists (Linux/macOS)
    env = smoke.get("env")
    assert isinstance(env, dict) and env.get("QT_QPA_PLATFORM") == "offscreen"


def test_linux_build_installs_the_xcb_libraries_qt_needs() -> None:
    apt = next(s for s in _build_steps() if "apt-get install" in str(s.get("run", "")))
    run = str(apt["run"])
    for lib in ("libxcb-cursor0", "libxcb-icccm4", "libxcb-keysyms1", "libxcb-xinerama0"):
        assert lib in run, lib


def test_release_image_job_validates_the_tag_and_never_expands_it_in_scripts() -> None:
    jobs = _workflow()["jobs"]
    assert isinstance(jobs, dict)
    image = jobs["image"]
    scripts = "\n".join(step.get("run", "") for step in image["steps"])
    assert "${{" not in scripts  # values reach shell scripts only through env
    assert "GITHUB_REF_NAME =~" in scripts
    names = [step.get("name", "") for step in image["steps"]]
    push = next(i for i, n in enumerate(names) if n.startswith("Build and push"))
    smoke = next(i for i, n in enumerate(names) if "published image" in n)
    assert smoke > push  # the image that is tested is the one that was pushed


def test_every_workflow_action_is_pinned_by_commit_sha() -> None:
    import re

    for workflow in (ROOT / ".github" / "workflows").glob("*.yml"):
        for line in workflow.read_text(encoding="utf-8").splitlines():
            match = re.search(r"uses:\s*(\S+)", line)
            if match and not match.group(1).startswith("./"):
                assert re.search(r"@[0-9a-f]{40}\b", match.group(1)), (workflow.name, line)
