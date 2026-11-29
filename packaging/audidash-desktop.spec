# PyInstaller spec for the desktop app (onedir, windowed).
#
#   uv sync --locked --group build
#   uv run pyinstaller packaging/audidash-desktop.spec --noconfirm
#
# Output: dist/audidash-desktop/ (a plain onedir folder on every OS, no .app BUNDLE). The frozen executable is never a
# Python for plugins: they run with a system Python >= 3.12 (see audidash_core.interpreter).
# ruff: noqa
import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_submodules

ROOT = Path(SPECPATH).parent  # noqa: F821 - injected by PyInstaller
PACKAGES = ROOT / "packages"


def tree(
    source: Path, dest: str, pattern: str = "*", skip: tuple[str, ...] = ()
) -> list[tuple[str, str]]:
    """(file, destination directory) pairs for every file under ``source`` matching ``pattern``,
    leaving out the top-level directories named in ``skip``."""
    pairs = []
    for path in sorted(source.rglob(pattern)):
        relative = path.relative_to(source).parts
        if path.is_file() and "__pycache__" not in path.parts and relative[0] not in skip:
            parent = path.parent.relative_to(source).as_posix()
            pairs.append((str(path), dest if parent == "." else f"{dest}/{parent}"))
    return pairs


datas = [
    # The signed plugin catalog shipped with the app (resolved by audidash_desktop.paths).
    # Its test suite (plugins/tests) is development-only and is not shipped.
    *tree(ROOT / "plugins", "plugins", skip=("tests",)),
    # Plugins run in a separate system Python: the runner stages these .py sources for them.
    *tree(PACKAGES / "audidash-sdk" / "src" / "audidash_sdk", "audidash_sdk", "*.py"),
    # Trust root for the catalog signature (importlib.resources in audidash_core.catalog).
    (str(PACKAGES / "audidash-core" / "src" / "audidash_core" / "keys" / "catalog.pub"),
     "audidash_core/keys"),
    *tree(PACKAGES / "audidash-desktop" / "src" / "audidash_desktop" / "resources",
          "audidash_desktop/resources", "*.qss"),
]

a = Analysis(  # noqa: F821
    [str(ROOT / "packaging" / "desktop_entry.py")],
    pathex=[],
    binaries=[],
    datas=datas,
    # The SSH/WinRM transports (audidash_core.remote.ssh/winrm) are imported by the app, but the
    # libraries load backends lazily: spnego picks its auth provider (sspi/gss/ntlm) at runtime.
    hiddenimports=[
        *collect_submodules("paramiko"),
        *collect_submodules("pypsrp"),
        *collect_submodules("spnego"),
        "bcrypt",
        "nacl",
        "cryptography.hazmat.primitives.asymmetric.ed25519",
        *(["sspilib"] if sys.platform == "win32" else []),  # SSPI is Windows-only
    ],
    excludes=["tkinter"],
    noarchive=False,
)
pyz = PYZ(a.pure)  # noqa: F821
exe = EXE(  # noqa: F821
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="audidash-desktop",
    console=False,
    upx=False,
)
coll = COLLECT(  # noqa: F821
    exe,
    a.binaries,
    a.datas,
    upx=False,
    name="audidash-desktop",
)
