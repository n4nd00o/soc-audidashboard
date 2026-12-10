"""The desktop screenshots use only fictitious data (needs Qt: lives with the desktop tests)."""

import importlib.util
import re
import sys
from pathlib import Path
from types import ModuleType

TOOLS = Path(__file__).resolve().parents[3] / "tools" / "screenshots"
FICTITIOUS = re.compile(
    r"(\.example\.test|^123456789012$|^00000000-0000-0000-0000-0000000000\d\d$|^demo-[a-z0-9-]+$)"
)


def load(name: str) -> ModuleType:
    if str(TOOLS) not in sys.path:
        sys.path.insert(0, str(TOOLS))
    spec = importlib.util.spec_from_file_location(name, TOOLS / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def test_desktop_shots_use_only_the_fictitious_assets(tmp_path: Path) -> None:
    desktop = load("capture_desktop")
    assert all(FICTITIOUS.search(a.address or "") for a in desktop._assets())
    desktop._history(tmp_path)
    saved = list((tmp_path / "history").glob("*.json"))
    assert len(saved) == 50  # more runs than the history keeps: it is full
