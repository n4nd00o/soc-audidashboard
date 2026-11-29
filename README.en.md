# SOC AudiDashboard

![CI](https://github.com/n4nd00o/soc-audidashboard/actions/workflows/ci.yml/badge.svg)

> **Student project** · *Projeto estudantil* · [Versão em português](README.md)
>
> This is an open-source **student** project built for a portfolio. It is not a certified
> product and comes with no warranty of any kind.

> **ETHICAL AND AUTHORIZED USE NOTICE.** Use this tool **only** on systems you own or have
> **explicit written authorization** to audit. Running audits against targets without
> permission may be illegal. The authors are not responsible for misuse.

## What it is

IT/security teams keep dozens of audit scripts (Bash, PowerShell, Python) scattered around and
run by hand. SOC AudiDashboard gathers them as **plugins** in a single app: the analyst runs
audits from their own machine, locally or on remote targets over SSH/WinRM; findings are
standardized, ranked by severity and sent securely
to a central server, and a **web dashboard** shows threat level, suspected compromise, trends
and recommendations.

## Architecture

```
┌──── Analyst machine ─────────┐            ┌──────────── Server (docker compose) ──────────────────────┐
│ `audidash` CLI + desktop app │            │ Caddy                                                      │
│  ├ signed catalog / plugins  │  mTLS      │  ├ :9443  device API (mutual TLS required)                 │
│  ├ runner (subprocess,       │ ─────────► │  └ :8443  dashboard + /enroll (TLS, no /api)   ◄── browser │
│  │  timeout, no shell)       │  :9443     │        │ internal network + proxy secret                   │
│  ├ SSH/WinRM (remote)        │            │ FastAPI + HTMX app (API /api/v1, dashboard, session + TOTP)│
│  ├ sanitizer (secrets/PII)   │            │ FastAPI + HTMX app (API /api/v1, dashboard, session + TOTP)│
│  └ device certificate (CA)   │            │        │                                                   │
└──────────────────────────────┘            │ PostgreSQL (assets, findings, runs, users, audit log)      │
        │ network                           │ Internal CA (EC P-256, issues device certificates)         │
        ▼                                   └────────────────────────────────────────────────────────────┘
   Audited targets: local (web, TLS, ports, ...) and remote (SSH/WinRM: the script runs on the target)
```

What exists today (`0.4.0-alpha.1`):

- **Server** (`packages/audidash-server`): ingestion API (`/api/v1`, with deduplication and
  auto-resolution of findings) and a FastAPI + HTMX **dashboard**: overview (SVG gauge and
  trend), assets, findings with a lifecycle, runs, plugin allow-list, devices/enrolment tokens,
  users and an audit-log viewer.
- **Authentication**: Argon2id, mandatory TOTP, account lockout, rate limiting, sessions with
  CSRF and roles (RBAC); hash-chained audit log (`audit verify`).
- **Devices**: internal CA, enrolment with a single-use token + CA fingerprint check, mTLS
  terminated at Caddy (`deploy/`).
- **Client** (`packages/audidash-core`): `audidash enroll | login | assets | run --upload | demo
  | plugins list --sync-verified | remote | creds | hostkeys`.
- **Desktop app** (`packages/audidash-desktop`, PySide6): catalog with source-code review,
  targets, runs with cancellation, results with local history and scoring, and account
  (device enrolment, TOTP login, verified-plugin sync). It reuses the CLI's client
  (`audidash_core.client.service`). See [docs/desktop.en.md](docs/desktop.en.md).
- **Remote execution** (`execution: remote`, Plan 4): the plugin runs **on the target**, over SSH
  (Bash plugins) or WinRM/PSRP (PowerShell plugins, HTTPS only with a verified certificate).
  Credentials stay in the OS keyring, the host key is confirmed on first contact (TOFU), and
  nothing is written to the target. Wave 1: 6 Linux and 5 Windows plugins, not yet in the signed
  catalog (they show as `community`). See [Remote execution](#remote-execution) and
  [SECURITY.md](SECURITY.md).

## Trust root

A plugin's trust tier (`official`, `verified`, `community`) comes from the signed catalog (Ed25519),
never from the plugin's own manifest. The bundled plugins are signed with the project key
(`packages/audidash-core/src/audidash_core/keys/catalog.pub`) and show as `official`; anything
else is `community` and asks for confirmation. See [docs/plugins.en.md](docs/plugins.en.md#trust-tiers).

## ISO 27001/27002 and LGPD alignment

The project *aligns with* ISO/IEC 27001/27002 controls and LGPD principles (minimization,
sanitization at the source, security by design). This is **not** a certification or legal
advice; it is a design reference only.

## Download the app

The desktop binaries (Windows, macOS and Linux) are on the repository's
[Releases](../../releases) page as `audidash-desktop-<version>-<os>.zip` (`.tar.gz` on Linux),
together with `SHA256SUMS.txt`.

- **Unsigned binaries.** This is a student project: the binaries are **not** code-signed, so the
  operating system will warn you.
  - Windows (SmartScreen): "More info" › **Run anyway**.
  - macOS: right-click the app › **Open** (or, in Terminal,
    `xattr -dr com.apple.quarantine <folder>` on the extracted folder). The macOS build is
    Apple Silicon (arm64) only.
- **Verify the hash before opening.** Also download `SHA256SUMS.txt` and compare:
  `sha256sum -c SHA256SUMS.txt --ignore-missing` (Linux), `shasum -a 256 -c SHA256SUMS.txt`
  (macOS) or `Get-FileHash <file>` in PowerShell (Windows) against the line for your file.
- **Python 3.12+ only for Python plugins.** The app never uses its own executable to run
  plugins: Python plugins run with a system Python 3.12 or newer (detected automatically, or
  chosen in Account › Settings). Without it the Run page says so and only lets you run
  non-Python plugins.

## Desktop app

The desktop app (PySide6) does what the CLI does with a graphical interface, in five pages:

- **Catalog**: plugins with trust tier, parameters, permissions and **source-code review**
  (with warnings for hidden Unicode control characters, "Trojan Source", and integrity problems).
- **Targets**: the server's assets (after login) and local targets; for each asset, the remote
  connection ("Conexão remota…") and its credentials in the keyring ("Credenciais…").
- **Run**: permissions confirmation, mandatory review of community plugins, cancellation and
  optional upload to the server.
- **Results**: local history (last 50 runs), scoring, JSON export and re-upload.
- **Account**: enrolment wizard (CA fingerprint verified before the token is sent), TOTP login,
  session status, verified-plugin sync and **Settings** (plugins directory, Python 3.12+, theme).

To run from source: `uv sync` then `uv run audidash-desktop` (`uv run audidash-desktop
--version` prints the version on Linux and macOS; on Windows the app has no console). Full
guide in [docs/desktop.en.md](docs/desktop.en.md).
Planned screenshots (not added yet): [`docs/img/README.md`](docs/img/README.md).

## 5-minute demo

Requires **Docker** (Compose v2), Python 3.12+ and [uv](https://docs.astral.sh/uv/). Everything
runs on `localhost`; the lab targets are **intentionally vulnerable** and bound to `127.0.0.1`.
Details and ports in [`deploy/README.md`](deploy/README.md).

```bash
git clone https://github.com/n4nd00o/soc-audidashboard.git
cd soc-audidashboard
uv sync

# 1. secrets (URL-safe, >= 32 characters): replace every CHANGE_ME with a value from
#    python -c "import secrets;print(secrets.token_urlsafe(48))"
cp deploy/.env.example deploy/.env

# 2. start the stack (PostgreSQL + server + Caddy + 3 lab targets)
docker compose -f deploy/docker-compose.yml up -d --build

# 3. admin account (asks for a password and shows the TOTP secret)
docker compose -f deploy/docker-compose.yml exec server audidash-server create-admin --username admin

# 4. internal CA fingerprint and enrolment token (shown only once)
docker compose -f deploy/docker-compose.yml exec server audidash-server show-ca-fingerprint
docker compose -f deploy/docker-compose.yml exec server audidash-server create-enrollment-token --created-by admin

# 5. on the host: enrol this machine, log in and run the demo against the lab targets
uv run audidash enroll --server https://localhost:8443 --api https://localhost:9443 \
    --name my-laptop --token=<TOKEN> --ca-fingerprint <SHA-256>
uv run audidash login
uv run audidash demo
```

Open <https://localhost:8443> (browsers warn about the AudiDashboard internal CA), sign in with the admin
account and TOTP code, and browse assets, findings and runs. To wipe everything:
`docker compose -f deploy/docker-compose.yml down -v`.

> Planned screenshots (not added yet): see [`docs/img/README.md`](docs/img/README.md).

## Remote execution

An `execution: remote` plugin runs **on the target**: the script goes over the stdin of an SSH
session (Linux targets, Bash plugins) or over PSRP/WinRM (Windows targets, PowerShell plugins),
and the JSON comes back on the same session. Nothing is written to the target's disk. Credentials
stay in the operating system keyring, never in argv, the environment or the server. The asset must
exist on the server first (`enroll` and `login`), because its address comes from there.

```bash
uv run audidash login                                      # session on the server (assets come from it)
uv run audidash remote set srv-linux --user auditor        # SSH; host and port are pinned to the asset
uv run audidash creds set srv-linux ssh_password           # password asked for with a hidden prompt
uv run audidash run linux-ssh-hardening --asset srv-linux  # 1st time: check the fingerprint
uv run audidash hostkeys list                              # trusted SSH host keys
```

- The first connection shows the host key's SHA-256 fingerprint, with **Cancelar** (Cancel) as the
  default. A changed key is refused and nothing is sent: remove the old one with
  `audidash hostkeys forget <host>` before trying again. `--yes` never trusts a host key, and the
  questions need a terminal.
- Plugins with `privilege: root` run through `sudo -n` on the target. That needs a NOPASSWD rule
  and is root-equivalent: use a dedicated audit account. The run asks for confirmation.
- WinRM accepts HTTPS only, with a verified certificate, and Negotiate or Kerberos authentication.
  **It has not been tested against a real Windows Server** (only with simulations and recorded
  outputs). Details in [SECURITY.md](SECURITY.md).
- Full flag list: `audidash remote --help`, `audidash creds --help` and `audidash hostkeys --help`.
  The remote plugin guide is in [docs/plugins.en.md](docs/plugins.en.md).

## Local development

```bash
uv sync
uv run pytest -q
uv run audidash plugins list
uv run audidash plugins show http-security-headers
uv run audidash run http-security-headers --target example.com --target-type web \
    --param url=https://example.com --yes
```

Credentials are **not** accepted on the command line (they would leak into shell history and
argv). The server test suite uses SQLite by default; CI also runs it against PostgreSQL
(`AUDIDASH_TEST_DATABASE_URL`). Beware: the fixtures **drop that database's `public` schema**, so
they only accept a disposable database whose name ends with `_test` (or contains `test` on
`localhost`); any other name aborts the run.

## How to write a plugin

Plugins are scripts in any language with a manifest and JSON output. See the guide at
[`docs/plugins.en.md`](docs/plugins.en.md).

## Roadmap

- **Plan 1** (`0.1.0-alpha.1`): foundation and core (schemas, runner, sanitizer, scoring, SDK, CLI).
- **Plan 2** (`0.2.0-alpha.1`): server and dashboard (API, PostgreSQL, internal CA and mTLS, MFA,
  audit log, Docker Compose demo).
- **Plan 3** (`0.3.0-alpha.1`): desktop app (PySide6) reusing the CLI client, with unsigned
  binaries published per tag.
- **Plan 4** (`0.4.0-alpha.1`): remote execution over SSH (Linux) and WinRM (Windows, HTTPS only),
  credentials in the OS keyring, and wave 1 of plugins (6 Linux, 5 Windows). The catalog still
  needs to be re-signed before these plugins stop showing as `community`.
- **Next: wave 2** (spec §9): cloud plugins for AWS, Azure and GCP.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) and
[SECURITY.md](SECURITY.md). Vulnerabilities: use GitHub private reporting, never public issues.

## License

Apache-2.0. Copyright 2026 SOC AudiDashboard contributors. See [LICENSE](LICENSE).
