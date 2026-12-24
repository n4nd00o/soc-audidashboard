"""The six Linux plugins, run through the real remote prelude against recorded fixtures."""

import re
from pathlib import Path

import pytest
from audidash_core.findings import PluginOutput
from audidash_core.manifest import Connection, Execution, Runtime, load_manifest
from bash_harness import PLUGINS_DIR, Cmd, fx, requires_bash, run_bash_plugin

LINUX_PLUGINS = (
    "linux-ssh-hardening",
    "linux-accounts-sudoers",
    "linux-pending-updates",
    "linux-listening-services",
    "linux-sensitive-file-perms",
    "linux-firewall",
)
ROOT_PLUGINS = {"linux-accounts-sudoers", "linux-firewall"}
SDK_BEGIN = "# ---- audidash shell SDK"
SDK_END = "# ---- end of the shell SDK ----"


def ids(output: PluginOutput) -> list[str]:
    return [f.id for f in output.findings]


def by_id(output: PluginOutput) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    for finding in output.findings:
        result.setdefault(finding.id, []).append(finding.severity.value)
    return result


# ---- manifests and script hygiene (run everywhere) ----


@pytest.mark.parametrize("plugin_id", LINUX_PLUGINS)
def test_manifest_declares_remote_ssh_bash(plugin_id: str) -> None:
    manifest = load_manifest(PLUGINS_DIR / plugin_id)
    assert manifest.execution is Execution.remote
    assert manifest.connection is Connection.ssh
    assert manifest.runtime is Runtime.bash
    assert manifest.credentials == []
    assert manifest.privilege == ("root" if plugin_id in ROOT_PLUGINS else "user")
    assert any(ref.startswith("CIS") for ref in manifest.references)
    assert any(ref.startswith("ISO27002:2022") for ref in manifest.references)


@pytest.mark.parametrize("plugin_id", LINUX_PLUGINS)
def test_script_has_no_cr_or_nul_and_never_modifies_the_target(plugin_id: str) -> None:
    script = (PLUGINS_DIR / plugin_id / "run.sh").read_bytes()
    assert b"\r" not in script
    assert b"\x00" not in script
    code = re.sub(r'"[^"]*"', '""', script.decode("utf-8"))  # recommendations may name commands
    code = re.sub(r"(?m)^\s*#.*$", "", code)
    mutating = r"(?<![\w/.-])(rm|mv|cp|chmod|chown|useradd|usermod|passwd|tee|dd|kill|reboot)\s"
    mutating += r"|\b(apt-get|dnf|yum)\s+(install|upgrade|update|remove)\b"
    mutating += r"|\b(iptables|nft|ufw)\s+(-[AIDFPXZ]\b|add|delete|flush|enable|allow|deny)"
    assert re.search(mutating, code) is None, plugin_id


def test_shell_sdk_is_identical_in_every_plugin() -> None:
    blocks = set()
    for plugin_id in LINUX_PLUGINS:
        text = (PLUGINS_DIR / plugin_id / "run.sh").read_text(encoding="utf-8")
        start = text.index(SDK_BEGIN)
        end = text.index(SDK_END) + len(SDK_END)
        blocks.add(text[start:end])
    assert len(blocks) == 1


@requires_bash
def test_fixture_root_hook_is_inert_without_fixture_mode(tmp_path: Path) -> None:
    out = run_bash_plugin(
        tmp_path,
        "linux-accounts-sudoers",
        uid=0,
        files={"/etc/passwd": "fixturesentinel:x:0:0::/:/bin/sh\n"},
        fixture_mode=False,
    )
    assert "fixturesentinel" not in " ".join(f.evidence for f in out.findings)


# ---- linux-ssh-hardening ----

SSH = "linux-ssh-hardening"


@requires_bash
def test_ssh_weak_effective_config_from_sshd_t(tmp_path: Path) -> None:
    out = run_bash_plugin(
        tmp_path, SSH, uid=0, commands={"sshd": [Cmd(fx("linux/sshd_T_weak.txt"), "-T")]}
    )
    found = by_id(out)
    assert found["LNX-SSH-ROOT-LOGIN"] == ["high"]
    assert found["LNX-SSH-EMPTY-PASSWORDS"] == ["high"]
    assert found["LNX-SSH-PASSWORD-AUTH"] == ["medium"]
    assert found["LNX-SSH-X11-FORWARDING"] == ["low"]
    assert found["LNX-SSH-MAX-AUTH-TRIES"] == ["low"]
    assert found["LNX-SSH-WEAK-CIPHERS"] == ["medium"]
    assert found["LNX-SSH-WEAK-MACS"] == ["low"]
    assert "LNX-SSH-PARTIAL-CHECK" not in found
    ciphers = next(f for f in out.findings if f.id == "LNX-SSH-WEAK-CIPHERS")
    assert "aes128-cbc" in ciphers.evidence and "aes256-ctr" not in ciphers.evidence


@requires_bash
def test_ssh_weak_file_config_first_value_wins_and_match_is_ignored(tmp_path: Path) -> None:
    out = run_bash_plugin(
        tmp_path,
        SSH,
        uid=1000,
        files={
            "/etc/ssh/sshd_config": fx("linux/sshd_config_weak"),
            "/etc/ssh/sshd_config.d/10-local.conf": "PasswordAuthentication no\n",
        },
    )
    found = by_id(out)
    assert found["LNX-SSH-ROOT-LOGIN"] == ["high"]  # the Match block does not override it
    assert "LNX-SSH-PASSWORD-AUTH" not in found  # sshd_config.d is read first and wins
    assert found["LNX-SSH-WEAK-MACS"] == ["low"]
    assert found["LNX-SSH-PARTIAL-CHECK"] == ["info"]


@requires_bash
def test_ssh_hardened_has_no_findings_above_info(tmp_path: Path) -> None:
    effective = run_bash_plugin(
        tmp_path / "a", SSH, uid=0, commands={"sshd": [Cmd(fx("linux/sshd_T_hardened.txt"), "-T")]}
    )
    from_file = run_bash_plugin(
        tmp_path / "b",
        SSH,
        uid=1000,
        files={"/etc/ssh/sshd_config": fx("linux/sshd_config_hardened")},
    )
    assert effective.findings == []
    assert ids(from_file) == ["LNX-SSH-PARTIAL-CHECK"]


@requires_bash
def test_ssh_file_fallback_when_sshd_t_needs_root(tmp_path: Path) -> None:
    out = run_bash_plugin(
        tmp_path,
        SSH,
        uid=1000,
        files={"/etc/ssh/sshd_config": "PermitRootLogin yes\n"},
        commands={"sshd": [Cmd("", "-T", status=255)]},
    )
    assert "LNX-SSH-ROOT-LOGIN" in ids(out)


@requires_bash
def test_ssh_unreadable_config_without_root_is_partial_not_a_warning(tmp_path: Path) -> None:
    # CIS-hardened hosts keep sshd_config at 0600 and sshd -T needs root: report a partial check.
    out = run_bash_plugin(
        tmp_path,
        SSH,
        uid=1000,
        commands={"sshd": [Cmd("", "-T", status=255)]},
    )
    assert ids(out) == ["LNX-SSH-PARTIAL-CHECK"]
    assert out.warnings == []


@requires_bash
def test_ssh_without_server_warns_and_reports_nothing(tmp_path: Path) -> None:
    out = run_bash_plugin(tmp_path, SSH, uid=1000)
    assert out.findings == []
    assert len(out.warnings) == 1


# ---- linux-accounts-sudoers ----

ACC = "linux-accounts-sudoers"
ACCOUNT_LIST = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "toor:x:0:0::/root:/bin/bash\n"
    "bob:x:1000:1000::/home/bob:/bin/bash\n"
)
SHADOW = "root:*:19000:0:99999:7:::\nbob::19000:0:99999:7:::\nlocked:!:19000::::::\n"
SUDOERS = (
    "# comment NOPASSWD: ALL\nDefaults env_reset\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n"
)


@requires_bash
def test_accounts_weak_as_root(tmp_path: Path) -> None:
    out = run_bash_plugin(
        tmp_path,
        ACC,
        uid=0,
        files={
            "/etc/passwd": ACCOUNT_LIST,
            "/etc/shadow": SHADOW,
            "/etc/sudoers": SUDOERS,
            "/etc/sudoers.d/audit": (
                "audit\tALL=(ALL)   NOPASSWD: ALL\nbob ALL=(ALL) NOPASSWD: /usr/bin/apt\n"
            ),
        },
    )
    found = by_id(out)
    assert found["LNX-ACC-UID0-EXTRA"] == ["high"]
    assert found["LNX-ACC-EMPTY-PASSWORD"] == ["high"]
    assert found["LNX-ACC-SUDO-NOPASSWD-ALL"] == ["medium"]
    keys = {f.item_key for f in out.findings}
    assert {"toor", "bob", "audit ALL=(ALL) NOPASSWD: ALL"} <= keys
    assert "LNX-ACC-PARTIAL-CHECK" not in found
    assert "locked" not in " ".join(f.evidence for f in out.findings)


@requires_bash
def test_accounts_clean_target_has_no_findings(tmp_path: Path) -> None:
    out = run_bash_plugin(
        tmp_path,
        ACC,
        uid=0,
        files={
            "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n",
            "/etc/shadow": "root:*:19000:0:99999:7:::\n",
            "/etc/sudoers": SUDOERS,
        },
    )
    assert out.findings == []


@requires_bash
def test_accounts_without_root_degrades_to_partial(tmp_path: Path) -> None:
    out = run_bash_plugin(tmp_path, ACC, uid=1000, files={"/etc/passwd": ACCOUNT_LIST})
    assert ids(out) == ["LNX-ACC-UID0-EXTRA", "LNX-ACC-PARTIAL-CHECK"]
    assert out.findings[-1].severity.value == "info"
    assert out.findings[-1].title.startswith("Verificação parcial (sem privilégio)")


@requires_bash
def test_accounts_hostile_text_stays_valid_json(tmp_path: Path) -> None:
    hostile = 'evil"\\ ALL=(ALL) NOPASSWD: ALL\n'
    out = run_bash_plugin(
        tmp_path,
        ACC,
        uid=0,
        files={
            "/etc/passwd": "root:x:0:0::/:/bin/sh\n",
            "/etc/sudoers": hostile + "ñ‮ ALL=(ALL) NOPASSWD: ALL\n",
        },
    )
    evidence = [f.evidence for f in out.findings]
    assert any('evil"\\' in e for e in evidence)
    assert all(e.isascii() for e in evidence)


# ---- linux-pending-updates ----

UPD = "linux-pending-updates"


@requires_bash
def test_updates_apt_counts_security_separately(tmp_path: Path) -> None:
    out = run_bash_plugin(
        tmp_path, UPD, uid=0, commands={"apt-get": [Cmd(fx("linux/apt_simulate_security.txt"))]}
    )
    assert by_id(out) == {"LNX-UPD-SECURITY": ["medium"], "LNX-UPD-PENDING": ["low"]}
    security = next(f for f in out.findings if f.id == "LNX-UPD-SECURITY")
    assert "2 security" in security.evidence and "libssl3" in security.evidence


@requires_bash
def test_updates_dnf_uses_cache_and_security_listing(tmp_path: Path) -> None:
    out = run_bash_plugin(
        tmp_path,
        UPD,
        uid=0,
        commands={
            "dnf": [
                Cmd(fx("linux/dnf_check_update_security.txt"), "*--security*", 100),
                Cmd(fx("linux/dnf_check_update.txt"), "*", 100),
            ]
        },
    )
    assert by_id(out) == {"LNX-UPD-SECURITY": ["medium"], "LNX-UPD-PENDING": ["low"]}
    pending = next(f for f in out.findings if f.id == "LNX-UPD-PENDING")
    assert pending.evidence.startswith("2 non-security")  # Obsoleting Packages is ignored


@requires_bash
def test_updates_up_to_date_and_unprivileged(tmp_path: Path) -> None:
    out = run_bash_plugin(
        tmp_path,
        UPD,
        uid=1000,
        commands={"apt-get": [Cmd("")]},
        files={"/var/lib/apt/lists/deb.debian.org_dists_stable_main_binary-amd64_Packages": "x\n"},
    )
    assert ids(out) == ["LNX-UPD-LOCAL-CACHE"]


@requires_bash
def test_updates_without_package_manager_warns(tmp_path: Path) -> None:
    out = run_bash_plugin(tmp_path, UPD, uid=0)
    assert out.findings == [] and len(out.warnings) == 1


# ---- linux-listening-services ----

SVC = "linux-listening-services"


@requires_bash
def test_listening_weak_reports_risky_and_inventory(tmp_path: Path) -> None:
    out = run_bash_plugin(tmp_path, SVC, uid=0, commands={"ss": [Cmd(fx("linux/ss_weak.txt"))]})
    risky = {f.item_key: f.severity.value for f in out.findings if f.id == "LNX-SVC-RISKY"}
    assert risky == {"tcp/23": "high", "tcp/6379": "medium"}
    inventory = next(f for f in out.findings if f.id == "LNX-SVC-INVENTORY")
    assert "tcp/22(sshd)" in inventory.evidence
    assert "631" not in inventory.evidence  # loopback listeners are not exposed
    assert "LNX-SVC-NO-PROCESS-NAMES" not in ids(out)


@requires_bash
def test_listening_hardened_has_only_inventory(tmp_path: Path) -> None:
    out = run_bash_plugin(
        tmp_path, SVC, uid=1000, commands={"ss": [Cmd(fx("linux/ss_hardened.txt"))]}
    )
    assert ids(out) == ["LNX-SVC-INVENTORY", "LNX-SVC-NO-PROCESS-NAMES"]
    assert {f.severity.value for f in out.findings} == {"info"}


@requires_bash
def test_listening_netstat_fallback(tmp_path: Path) -> None:
    out = run_bash_plugin(
        tmp_path, SVC, uid=0, commands={"netstat": [Cmd(fx("linux/netstat_weak.txt"))]}
    )
    risky = {f.item_key: f.severity.value for f in out.findings if f.id == "LNX-SVC-RISKY"}
    assert risky == {"tcp/21": "medium", "udp/69": "medium"}


@requires_bash
def test_listening_without_tools_warns(tmp_path: Path) -> None:
    out = run_bash_plugin(tmp_path, SVC, uid=0)
    assert out.findings == [] and len(out.warnings) == 1


# ---- linux-sensitive-file-perms ----

PERM = "linux-sensitive-file-perms"


def stat_rules(modes: dict[str, str]) -> list[Cmd]:
    return [Cmd(f"{value}\n", f"*{path}") for path, value in modes.items()]


GOOD_MODES = {
    "etc/passwd": "644 0 0",
    "etc/group": "644 0 0",
    "etc/shadow": "640 0 42",
    "etc/gshadow": "640 0 42",
    "etc/ssh/sshd_config": "600 0 0",
}


@requires_bash
def test_perms_weak(tmp_path: Path) -> None:
    modes = {
        **GOOD_MODES,
        "etc/shadow": "644 0 0",
        "etc/passwd": "666 0 0",
        "etc/group": "644 1000 0",
    }
    out = run_bash_plugin(
        tmp_path,
        PERM,
        uid=0,
        commands={
            "stat": stat_rules(modes),
            "find": [Cmd("/etc/cron.d/backup\n")],
        },
    )
    found = {(f.id, f.item_key): f.severity.value for f in out.findings}
    assert found[("LNX-PERM-MODE", "/etc/shadow")] == "high"
    assert found[("LNX-PERM-MODE", "/etc/passwd")] == "high"
    assert found[("LNX-PERM-OWNER", "/etc/group")] == "medium"
    assert found[("LNX-PERM-WORLD-WRITABLE", "/etc/cron.d/backup")] == "high"
    assert len(found) == 4


@requires_bash
def test_perms_hardened_has_no_findings(tmp_path: Path) -> None:
    modes = {**GOOD_MODES, "etc/shadow": "600 0 0", "etc/passwd": "644 0 0"}
    out = run_bash_plugin(
        tmp_path, PERM, uid=0, commands={"stat": stat_rules(modes), "find": [Cmd("")]}
    )
    assert out.findings == []


@requires_bash
def test_perms_missing_files_are_skipped_and_unprivileged_is_partial(tmp_path: Path) -> None:
    out = run_bash_plugin(
        tmp_path,
        PERM,
        uid=1000,
        commands={"stat": stat_rules({"etc/passwd": "644 0 0"}), "find": [Cmd("")]},
    )
    assert ids(out) == ["LNX-PERM-PARTIAL-CHECK"]


# ---- linux-firewall ----

FW = "linux-firewall"


@requires_bash
def test_firewall_not_installed(tmp_path: Path) -> None:
    out = run_bash_plugin(tmp_path, FW, uid=0)
    assert by_id(out) == {"LNX-FW-NONE": ["medium"]}


@requires_bash
def test_firewall_unprivileged_with_tools_is_partial(tmp_path: Path) -> None:
    out = run_bash_plugin(tmp_path, FW, uid=1000, commands={"iptables": [Cmd("")]})
    assert ids(out) == ["LNX-FW-PARTIAL-CHECK"]


@requires_bash
def test_firewall_installed_but_open(tmp_path: Path) -> None:
    out = run_bash_plugin(
        tmp_path,
        FW,
        uid=0,
        commands={"iptables": [Cmd("-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n")]},
    )
    assert by_id(out) == {"LNX-FW-INACTIVE": ["medium"]}


@pytest.mark.parametrize(
    ("commands", "expected"),
    [
        ({"iptables": [Cmd("-P INPUT DROP\n-A INPUT -i lo -j ACCEPT\n")]}, {}),
        (
            {
                "nft": [
                    Cmd(
                        "table inet filter {\n chain input {\n"
                        " type filter hook input priority 0; policy drop;\n }\n}\n"
                    )
                ]
            },
            {},
        ),
        ({"ufw": [Cmd("Status: active\nDefault: deny (incoming), allow (outgoing)\n")]}, {}),
        (
            {"ufw": [Cmd("Status: active\nDefault: allow (incoming), allow (outgoing)\n")]},
            {"LNX-FW-DEFAULT-ALLOW": ["medium"]},
        ),
        ({"firewall-cmd": [Cmd("running\n")]}, {}),
    ],
)
@requires_bash
def test_firewall_active_variants(
    tmp_path: Path, commands: dict[str, list[Cmd]], expected: dict[str, list[str]]
) -> None:
    out = run_bash_plugin(tmp_path, FW, uid=0, commands=commands)
    assert by_id(out) == expected
