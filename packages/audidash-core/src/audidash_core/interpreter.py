"""Which Python runs Python plugins.

From source, the running interpreter. In a frozen (PyInstaller) app ``sys.executable`` is the app
itself, never a Python, so a system Python >= 3.12 is configured or detected instead; when none is
found the caller gets ``None`` and must not run Python plugins.

Validation runs ``<python> --version`` with a timeout and requires >= 3.12. The functions that
probe interpreters are blocking: call them from a worker thread.
"""

import re
import shutil
import subprocess  # nosec B404
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

MIN_VERSION = (3, 12)
VERSION_TIMEOUT_S = 10
IS_WINDOWS = sys.platform == "win32"
_VERSION_RE = re.compile(r"Python\s+(\d+)\.(\d+)\.(\d+)")
# ``py -3`` is the newest installed 3.x (a pinned ``-3.12`` misses machines with only 3.13+);
# ``py --list-paths`` then offers every other registered install. All go through the >= 3.12 gate.
_LAUNCHER_NEWEST = ["-3", "-c", "import sys; print(sys.executable)"]
_LAUNCHER_LIST = ["--list-paths"]
_LIST_PATH_RE = re.compile(r"^\s*-\S+(?:\s+\*)?\s+(\S.*?)\s*$")


@dataclass(frozen=True)
class InterpreterCheck:
    ok: bool
    version: str | None
    message: str


def parse_version(output: str) -> tuple[int, int, int] | None:
    match = _VERSION_RE.search(output)
    if match is None:
        return None
    major, minor, patch = (int(g) for g in match.groups())
    return major, minor, patch


def _fail(message: str) -> InterpreterCheck:
    return InterpreterCheck(False, None, message)


def check_interpreter(path: str) -> InterpreterCheck:
    """Run ``<path> --version`` (10 s timeout) and require Python >= 3.12."""
    path = path.strip()
    if not path or "\x00" in path:
        return _fail("Informe o caminho do Python.")
    if not Path(path).is_absolute():
        # A bare or relative name would be resolved against the CWD / PATH at run time.
        return _fail("Informe o caminho completo (absoluto) do Python.")
    if not Path(path).is_file():
        return _fail("Arquivo não encontrado.")
    try:
        proc = subprocess.run(  # noqa: S603 - user-chosen absolute path, fixed argument  # nosec B603
            [path, "--version"],
            capture_output=True,
            text=True,
            timeout=VERSION_TIMEOUT_S,
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return _fail(f"O programa não respondeu em {VERSION_TIMEOUT_S} s.")
    except (OSError, ValueError):
        return _fail("Não foi possível executar o arquivo informado.")
    version = parse_version(f"{proc.stdout}\n{proc.stderr}") if proc.returncode == 0 else None
    if version is None:
        return _fail("O arquivo informado não parece ser um Python.")
    text = ".".join(str(n) for n in version)
    if version[:2] < MIN_VERSION:
        return InterpreterCheck(
            False, text, f"Python {text} é antigo demais: é preciso 3.12 ou mais."
        )
    return InterpreterCheck(True, text, f"Python {text} válido.")


def _run_launcher(launcher: str, args: list[str]) -> str:
    """Stdout of ``<launcher> <args>`` ("" on any failure)."""
    try:
        proc = subprocess.run(  # noqa: S603 - absolute launcher path, fixed arguments  # nosec B603
            [launcher, *args],
            capture_output=True,
            text=True,
            timeout=VERSION_TIMEOUT_S,
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return proc.stdout if proc.returncode == 0 else ""


def _launcher_candidates() -> list[str]:
    """Interpreter paths from the Windows ``py`` launcher: ``py -3`` (newest 3.x) first, then
    the rest of ``py --list-paths`` in the launcher's order, without duplicates."""
    # A bare "py" would make Windows CreateProcess look in the CWD first: resolve and vet it.
    launcher = shutil.which("py")
    if not launcher or _in_cwd(launcher):
        return []
    candidates: list[str] = []
    newest = _run_launcher(launcher, _LAUNCHER_NEWEST).strip().splitlines()[-1:]
    if newest and newest[0].strip():
        candidates.append(newest[0].strip())
    for line in _run_launcher(launcher, _LAUNCHER_LIST).splitlines():
        match = _LIST_PATH_RE.match(line)
        if match and match.group(1) not in candidates:
            candidates.append(match.group(1))
    return candidates


def _which(name: str) -> list[str]:
    found = shutil.which(name)
    return [found] if found else []


def _same_file(a: str, b: str) -> bool:
    try:
        return Path(a).resolve() == Path(b).resolve()
    except (OSError, ValueError):
        return False


def _in_cwd(candidate: str) -> bool:
    """Windows ``which`` also searches the CWD: never run an executable planted there."""
    try:
        return Path(candidate).resolve().parent == Path.cwd().resolve()
    except (OSError, ValueError):
        return True


def detect_interpreter() -> str | None:
    """First valid Python >= 3.12 among ``python3``, ``python`` and (Windows) the ``py``
    launcher's installs (``py -3``, then ``py --list-paths``).

    Never returns the running executable (in a frozen app that is the app itself) and, on
    Windows, skips results located in the current directory.
    """
    lookups: list[Callable[[], list[str]]] = [
        lambda: _which("python3"),
        lambda: _which("python"),
    ]
    if IS_WINDOWS:
        lookups.append(_launcher_candidates)
    for lookup in lookups:  # lazy: the slower launcher only runs when the PATH ones fail
        for candidate in lookup():
            if IS_WINDOWS and _in_cwd(candidate):
                continue
            if _is_frozen() and _same_file(candidate, sys.executable):
                continue
            if check_interpreter(candidate).ok:
                return candidate
    return None


def _is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def bundled_interpreter() -> Path | None:
    """The portable Python shipped next to the installed app (``runtime/python``), if any."""
    if not _is_frozen():
        return None
    runtime = Path(sys.executable).resolve().parent / "runtime" / "python"
    candidate = runtime / "python.exe" if IS_WINDOWS else runtime / "bin" / "python3"
    return candidate if candidate.is_file() else None


def python_for_plugins(configured: Path | None = None) -> Path | None:
    """The interpreter that runs Python plugins, or ``None`` when no usable one exists.

    Not frozen: ``sys.executable``. Frozen: the ``configured`` path if it validates, else the
    Python bundled with the installer, else the detected system Python; ``sys.executable``
    (the frozen app) is never returned.
    """
    if not _is_frozen():
        return Path(sys.executable)
    if (
        configured is not None
        and not _same_file(str(configured), sys.executable)
        and check_interpreter(str(configured)).ok
    ):
        return configured
    bundled = bundled_interpreter()
    if bundled is not None and check_interpreter(str(bundled)).ok:
        return bundled
    detected = detect_interpreter()
    return Path(detected) if detected else None
