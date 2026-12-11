"""The data behind the README screenshots: fictitious, local only, with a visible history."""

import importlib.util
import ipaddress
import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType

import pytest
from audidash_server.models import Asset, FindingRecord, Run, User
from audidash_server.settings import Settings
from audidash_server.web.queries import build_overview
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

SCRIPT = Path(__file__).resolve().parents[3] / "tools" / "screenshots" / "seed_server.py"
NOW = datetime(2026, 12, 10, 15, 0, tzinfo=UTC)
FICTITIOUS = re.compile(
    r"(\.example\.test|^123456789012$|^00000000-0000-0000-0000-0000000000\d\d$|^demo-[a-z0-9-]+$)"
)


def load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("seed_server", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["seed_server"] = module  # the capture tools import it by this name
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def seeded(tmp_path: Path) -> tuple[ModuleType, Settings, object]:
    seed = load()
    settings = seed.dev_settings(tmp_path)
    login = seed.seed(settings, now=NOW)
    return seed, settings, login


def session(settings: Settings) -> DbSession:
    from audidash_server.db import make_engine

    return DbSession(make_engine(settings.database_url))


def test_every_asset_is_fictitious(seeded: tuple[ModuleType, Settings, object]) -> None:
    _, settings, _ = seeded
    with session(settings) as db:
        assets = db.scalars(select(Asset)).all()
    assert len(assets) >= 6
    assert {a.asset_type.value for a in assets} >= {
        "web",
        "linux",
        "windows",
        "aws",
        "azure",
        "gcp",
    }
    assert all(a.address and FICTITIOUS.search(a.address) for a in assets)


def test_there_is_a_month_of_history_with_open_and_fixed_findings(
    seeded: tuple[ModuleType, Settings, object],
) -> None:
    _, settings, _ = seeded
    with session(settings) as db:
        statuses = {r.status.value for r in db.scalars(select(FindingRecord))}
        severities = {r.severity.value for r in db.scalars(select(FindingRecord))}
        runs = db.scalars(select(Run)).all()
        overview = build_overview(db, NOW)
    assert {"open", "auto_resolved"} <= statuses
    assert {"critical", "high", "medium", "low"} <= severities
    assert (NOW - min(r.started_at.replace(tzinfo=UTC) for r in runs)).days >= 28
    assert len({round(p.score, 1) for p in overview.trend}) > 3  # the trend line moves


def test_the_login_is_generated_and_never_fixed(tmp_path: Path) -> None:
    seed = load()
    first = seed.seed(seed.dev_settings(tmp_path / "a"), now=NOW)
    second = seed.seed(seed.dev_settings(tmp_path / "b"), now=NOW)
    assert first.password != second.password and first.totp_secret != second.totp_secret
    assert len(first.password) >= 24
    with session(seed.dev_settings(tmp_path / "a")) as db:
        assert db.scalars(select(User)).one().username == first.username


@pytest.mark.parametrize("host", ["0.0.0.0", "192.168.0.10", "::", "example.com"])  # noqa: S104
def test_the_server_refuses_to_listen_beyond_this_machine(host: str) -> None:
    with pytest.raises(SystemExit):
        load().main(["--host", host, "--dry-run"])


def test_the_server_listens_on_loopback_by_default() -> None:
    parsed = load().parse_args([])
    assert ipaddress.ip_address(parsed.host).is_loopback


def load_capture() -> ModuleType:
    load()  # the capture tool imports the seed module by name
    if str(SCRIPT.parent) not in sys.path:
        sys.path.insert(0, str(SCRIPT.parent))
    path = SCRIPT.parent / "capture_dashboard.py"
    spec = importlib.util.spec_from_file_location("capture_dashboard", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_capture_needs_a_browser(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    capture = load_capture()
    monkeypatch.setattr(capture, "find_browser", lambda: None)
    with pytest.raises(SystemExit, match="Edge or Chrome"):
        capture.main(["--out", str(tmp_path)])


@pytest.mark.parametrize("host", ["127.0.0.1", "::1"])
def test_loopback_hosts_are_accepted(host: str) -> None:
    assert load().main(["--host", host, "--dry-run"]) == 0


def test_the_clock_is_given_back_after_seeding(tmp_path: Path) -> None:
    from audidash_server import clock

    original = clock.now
    seed = load()
    seed.seed(seed.dev_settings(tmp_path), now=NOW)
    assert clock.now is original


def test_capture_uses_a_free_port_of_this_machine() -> None:
    capture = load_capture()
    assert 0 < capture.free_port() < 65536
    names = [name for name, _ in capture.PAGES]
    assert len(names) == len(set(names)) and all(n.endswith(".png") for n in names)


def test_the_interactive_server_never_prints_a_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import getpass

    import uvicorn

    password = "typed-by-the-maintainer-0001"  # noqa: S105 - test value
    monkeypatch.setattr(getpass, "getpass", lambda _prompt="": password)
    served: list[object] = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **_k: served.append(app))
    assert load().main(["--port", "8799"]) == 0
    printed = capsys.readouterr()
    assert served and password not in printed.out + printed.err
    assert "totp" not in (printed.out + printed.err).lower().replace("autenticador", "")


def test_the_interactive_user_sets_up_totp_on_first_login(tmp_path: Path) -> None:
    seed = load()
    settings = seed.dev_settings(tmp_path)
    login = seed.seed(settings, now=NOW, password="x" * 24, with_totp=False)
    assert login.totp_secret is None
    with session(settings) as db:
        assert db.scalars(select(User)).one().totp_secret_enc is None
