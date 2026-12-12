"""The macOS Seatbelt profile, generated as text (testable on every system)."""

import pytest
from audidash_core.sandbox import SandboxError
from audidash_core.sandbox._seatbelt import build_profile


def _profile() -> str:
    return build_profile(
        interpreter_root="/Users/u/.local/share/uv/python/cpython-3.12",
        read=["/private/var/folders/x/run/plugin", "/private/var/folders/x/run/sdk"],
        write=["/private/var/folders/x/run/home"],
    )


def test_everything_is_denied_unless_allowed() -> None:
    profile = _profile()
    assert profile.startswith("(version 1)\n(deny default)\n")


def test_the_run_folders_and_the_interpreter_are_granted() -> None:
    profile = _profile()
    assert '(subpath "/private/var/folders/x/run/plugin")' in profile
    assert '(subpath "/Users/u/.local/share/uv/python/cpython-3.12")' in profile
    write_rule = next(
        line for line in profile.splitlines() if line.startswith("(allow file-write*")
    )
    assert write_rule == '(allow file-write* (subpath "/private/var/folders/x/run/home"))'


def test_the_keychain_and_the_users_home_are_not_granted() -> None:
    profile = _profile()
    assert "SecurityServer" not in profile
    assert "securityd" not in profile
    assert '"/Users"' not in profile
    assert '(subpath "/Users/u")' not in profile


def test_ip_networking_is_open_but_unix_sockets_are_not() -> None:
    profile = _profile()
    assert "(allow network*)" not in profile
    assert "(allow network-outbound (remote ip))" in profile
    assert '(allow network-outbound (literal "/private/var/run/mDNSResponder"))' in profile
    assert "docker.sock" not in profile


@pytest.mark.parametrize("bad", ['/var/a"b', "/var/a\nb", "/var/a\\b", "relative/path"])
def test_paths_that_could_break_the_profile_are_refused(bad: str) -> None:
    with pytest.raises(SandboxError):
        build_profile(interpreter_root="/usr", read=[bad], write=[])


def test_the_home_folder_is_readable_too() -> None:
    read_rule = next(
        line for line in _profile().splitlines() if line.startswith("(allow file-read* (subpath")
    )
    assert '(subpath "/private/var/folders/x/run/home")' in read_rule


def test_the_root_listing_is_readable_but_not_what_is_below_it() -> None:
    profile = _profile()
    assert '(literal "/")' in profile  # dyld aborts without it (Abort trap: 6)
    assert '(subpath "/")' not in profile
