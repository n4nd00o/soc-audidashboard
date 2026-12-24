# SOC AudiDashboard

![CI](https://github.com/n4nd00o/soc-audidashboard/actions/workflows/ci.yml/badge.svg)

**Audit servers, websites and cloud accounts from your own computer and see the threat level on a
single dashboard.** Open-source student project · [Versão em português](README.md)

> **ETHICAL AND AUTHORIZED USE NOTICE.** Use this tool **only** on systems you own or have
> **explicit written authorization** to audit. Auditing without authorization may be illegal; the
> authors are not responsible for misuse. Student project, built for a portfolio: not a certified
> product and no warranty.

![Dashboard overview: threat score, findings by severity and 30-day trend](docs/img/dashboard-overview.png)

## What it is

IT and security teams pile up audit scripts (Bash, PowerShell, Python) that live in different
places and are run by hand. SOC AudiDashboard turns those scripts into **plugins** of a single
app: the analyst audits from their own machine, and the findings, already stripped of secrets and
personal data, go to a **dashboard** that shows the threat level and what to fix first.

## What it does

- **27 audit plugins**: websites and TLS, ports, Linux (SSH) and Windows (WinRM) servers, and
  **AWS, Azure and GCP** accounts, read-only.
- **Central dashboard**: score per asset, trend, finding lifecycle (open, acknowledged,
  resolved, false positive, accepted risk) and an audit trail.
- **Safe execution**: each plugin's code can be reviewed before it runs, the catalog is signed,
  and passwords stay in the operating system keyring, never on the server.
- **CLI and desktop app** (Windows, macOS and Linux), with the same client underneath.
- **Aligned with CIS, ISO 27001/27002 and LGPD**, without claiming certification.

<p>
  <img src="docs/img/dashboard-findings.png" width="49%"
       alt="List of open findings, sorted by severity, with asset and plugin">
  <img src="docs/img/desktop-cloud-consent.png" width="49%"
       alt="Desktop app asking for consent before handing a cloud token to a plugin, shown as a community plugin for illustration">
</p>

## Get started in 4 steps

1. **Install the server** with one file and one command, no clone and no password to generate:
   [Install in 10 minutes](docs/install.en.md).
2. **Download the app** for Windows, macOS or Linux from the [Releases](../../releases) page
   (details in [Download the app](#download-the-app)).
3. **See it all working** with the [5-minute demo](#5-minute-demo): server, dashboard and lab
   targets in containers on your machine.
4. **Audit your cloud** with a read-only account: [Cloud audits](#cloud-audits).

More screens in [docs/img](docs/img/README.md).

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

What exists today (`0.8.0-rc.1`):

- **Server** (`packages/audidash-server`): ingestion API (`/api/v1`, with deduplication and
  auto-resolution of findings) and a FastAPI + HTMX **dashboard**: overview (SVG gauge and
  trend), assets, findings with a lifecycle, runs, plugin allow-list, devices/enrolment tokens,
  users and an audit-log viewer.
- **Authentication**: Argon2id, mandatory TOTP, account lockout, rate limiting, sessions with
  CSRF and roles (RBAC); hash-chained audit log (`audit verify`).
- **Devices**: internal CA, enrolment with a single-use token + CA fingerprint check, mTLS
  terminated at Caddy (`deploy/`).
- **Client** (`packages/audidash-core`): `audidash enroll | login | assets | run --upload | demo
  | plugins list --sync-verified | remote | cloud | creds | hostkeys`.
- **Desktop app** (`packages/audidash-desktop`, PySide6): catalog with source-code review,
  targets, runs with cancellation, results with local history and scoring, and account
  (device enrolment, TOTP login, verified-plugin sync). It reuses the CLI's client
  (`audidash_core.client.service`). See [docs/desktop.en.md](docs/desktop.en.md).
- **Remote execution** (`execution: remote`, Plan 4): the plugin runs **on the target**, over SSH
  (Bash plugins) or WinRM/PSRP (PowerShell plugins, HTTPS only with a verified certificate).
  Credentials stay in the OS keyring, the host key is confirmed on first contact (TOFU), and
  nothing is written to the target. Wave 1: 6 Linux and 5 Windows plugins, signed in the catalog
  as `official`. See [Remote execution](#remote-execution) and
  [SECURITY.md](SECURITY.md).
- **Cloud audits** (`connection: cloud_api`): 13 read-only plugins for AWS, Azure and GCP,
  with a pinned account per asset, short-lived tokens and consent per token. See
  [Cloud audits](#cloud-audits).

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

The desktop app is on the repository's [Releases](../../releases) page, with
`SHA256SUMS.txt`:

- **Windows:** `audidash-desktop-<version>-windows-setup.exe`, an installer that needs no
  administrator (Start menu shortcut and uninstaller). The `.zip` stays as a portable build.
- **macOS:** `audidash-desktop-<version>-macos.dmg` (or the `.zip`).
- **Linux:** `audidash-desktop-<version>-linux.tar.gz`: extract it and run `audidash-desktop`.

- **Unsigned binaries.** This is a student project: the binaries are **not** code-signed, so the
  operating system will warn you.
  - Windows (SmartScreen): "More info" › **Run anyway**.
  - macOS (Apple Silicon only): check the hash, open the `.dmg` and run in Terminal, line by line:

    ```bash
    cp -R "/Volumes/SOC AudiDashboard" ~/AudiDashboard
    xattr -dr com.apple.quarantine ~/AudiDashboard
    ~/AudiDashboard/audidash-desktop
    ```

    The second line lifts the macOS block on unsigned apps. To open it again, use only the third. To
    upgrade, delete the `~/AudiDashboard` folder first.
- **Verify the hash before opening.** Also download `SHA256SUMS.txt` and compare:
  `sha256sum -c SHA256SUMS.txt --ignore-missing` (Linux), `shasum -a 256 --ignore-missing -c SHA256SUMS.txt`
  (macOS) or `Get-FileHash <file>` in PowerShell (Windows) against the line for your file.
- **No Python to install.** The app ships a portable Python 3.12 (pinned and checked by
  SHA-256 at build time) and uses it for Python plugins. A Python chosen in Account › Settings
  still takes precedence.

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
Screens in [`docs/img`](docs/img/README.md).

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
    --name my-laptop --ca-fingerprint <SHA-256>   # asks for the token of step 4
uv run audidash login
uv run audidash demo
```

Open <https://localhost:8443> (browsers warn about the AudiDashboard internal CA), sign in with the admin
account and TOTP code, and browse assets, findings and runs. To wipe everything:
`docker compose -f deploy/docker-compose.yml down -v`.

> The README screenshots come from fictitious data and can be generated again with the scripts
> in [`tools/screenshots`](tools/screenshots/README.md).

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

## Cloud audits

The 13 `cloud_api` plugins audit **AWS** accounts, **Azure** subscriptions and **GCP** projects,
read-only. They run on your machine and receive only **short-lived tokens**: long-lived keys stay
in the operating system keyring and never reach the plugin or the server. List and limits in
[docs/plugins.en.md](docs/plugins.en.md).

1. **Create a read-only identity** used only for auditing. It is the real protection: a token
   reaches whatever that identity reaches.
   - AWS: an IAM user or role with the managed `SecurityAudit` policy.
   - Azure: an app registration with the `Reader` and `Security Reader` roles on the subscription.
     For `azure-users-without-mfa`, the Microsoft Graph application permissions
     `AuditLog.Read.All` and `UserAuthenticationMethod.Read.All` (the report needs Entra ID P1 or
     P2).
   - GCP: a service account with `roles/viewer` and `roles/iam.securityReviewer` on the project.
2. **Register the asset on the server** with type `aws`, `azure` or `gcp` and, as its address, the
   account id (12 digits), the subscription GUID or the project id.
3. **Pin the account and store the credentials**:

```bash
uv run audidash login
uv run audidash cloud set prod-aws --regions us-east-1,sa-east-1   # pins the asset's account
uv run audidash creds set prod-aws aws_access_key_id               # values are asked for, hidden
uv run audidash creds set prod-aws aws_secret_access_key
uv run audidash run aws-s3-public-buckets --asset prod-aws --upload
```

- On Azure the credentials are `azure_tenant_id`, `azure_client_id` and `azure_client_secret`. On
  GCP, `gcp_service_account_key` is the **path** to the JSON key file, which should sit in a folder
  only you can read. On AWS, `aws_role_arn` and `aws_external_id` are optional.
- **Pinned account.** A token is issued only after checking that the credentials belong to the
  pinned account. If the server changes the asset's address, the run is blocked. Changing the
  pinned account needs a confirmation showing the old and the new one; `--yes` is not enough.
- **Consent.** `official` and `verified` plugins receive the tokens they declare. A `community`
  plugin receives only the tokens you allow, one by one, in a terminal; `--yes` never allows them.
- **Partial checks.** If a region, bucket or account fails, the plugin reports the rest and adds an
  informational `*-PARTIAL-CHECK` finding saying what is missing and why. While it is there, the
  server does not mark the plugin's other findings as resolved: fix the permission or resolve them
  by hand in the dashboard.
- In the desktop app: **Alvos › Conexão de nuvem…** and **Credenciais…**. See
  [docs/desktop.en.md](docs/desktop.en.md).
- **Not tested against real accounts yet.** AWS was tested with the `moto` simulator; Azure and
  GCP only with recorded answers.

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
  credentials in the OS keyring, and wave 1 of plugins (6 Linux, 5 Windows), signed in the
  official catalog.
- **Plan 5** (`0.5.0-alpha.1`): cloud audits with 13 read-only plugins (6 AWS, 4 Azure, 3 GCP),
  a pinned account, short-lived tokens and partial checks that keep the other findings open.
- **Milestone 5**: plugin isolation. Every local plugin runs isolated and cannot read your
  files or the keyring: an AppContainer on Windows, bubblewrap on Linux (Landlock without it,
  protecting files only) and `sandbox-exec` on macOS. Without isolation, `community` plugins
  do not run (`audidash sandbox status`).
- **Milestone 6**: alerts. When a run opens critical findings, the server tells the team by
  webhook (Slack, Teams, Discord or JSON) or e-mail, without evidence and without exposing tokens.
- **Milestone 7**: SSO. The team signs in with the corporate account (OpenID Connect: Entra ID,
  Okta, Keycloak), the role coming from groups; the CLI and the desktop app use a one-time login
  code. Local accounts keep working.
- **Milestone 8**: easy installation. The server starts from one file and one command, the
  first administrator is created in the browser, a computer joins by pasting an invite and the
  app has installers with a bundled Python ([Install in 10 minutes](docs/install.en.md)).
- **Milestone 9**: proven security. Dependencies checked against public databases, automatic
  attacks on every change (ZAP, fuzzing, data leaks), releases with an SBOM and signatures, and
  account security: change the password, recover access, confirm critical actions and an audit
  log sealed with a key.
- **Milestone 10**: free lab ([docs/lab.en.md](docs/lab.en.md)). SSO, alerts, simulated clouds and
  a disposable Windows, with a script to test everything on your own.
- **Milestone 11** (`0.8.0-rc.1`): final audit, privacy (see, download and remove your own data)
  and a warning when the dashboard itself looks attacked. It is not an external audit.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) and
[SECURITY.md](SECURITY.md). Vulnerabilities: use GitHub private reporting, never public issues. [OWASP ASVS level 2 self-assessment](docs/security/asvs.md), gaps
included, and [threat model](docs/security/threat-model.md) (both in Portuguese).

## License

Apache-2.0. Copyright 2026 SOC AudiDashboard contributors. See [LICENSE](LICENSE).
