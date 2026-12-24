# Changelog

All notable changes to this project are documented here.
Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.8.0-rc.1] - 2026-12-24

Release candidate: from here to the final version, only fixes.

### Before upgrading
Read this before replacing a `0.7.0-alpha.1` install; the steps are in `docs/install.en.md`.
- Make a backup first (`docs/backup.en.md`). Going back to the old version needs it.
- Runs and findings older than 365 days are deleted by themselves, about an hour after the start.
  `AUDIDASH_RETENTION_AUTO=0` before upgrading keeps them.
- SSO sign-ins are refused until the provider proves a second factor.
- The server can now open connections to the internet, for alerts and SSO. `AUDIDASH_OFFLINE=true` stops it.
- Update the desktop app as well: the catalog has a new signing key, and older apps show the plugins as
  `community`.

### Added
- Alerts about the dashboard itself: many wrong passwords or codes, many refused accesses, a locked account
  or an audit log that fails its check are told to the channels already configured, once per hour (the audit
  log once per day) and without names or addresses. The generic webhook gets the new event `security.alert`.
- The audit log records who opened the evidence of each finding, once per person and finding every 12 hours.
- **Privacy** page: what is kept, why, who sees it and for how long, open before signing in and linked from
  every page.
- **Minha conta**: download everything the server keeps about you, as a JSON file.
- **Usuários**: remove a disabled account for good. Its name, password, authenticator, corporate link,
  addresses and sessions are erased; the audit log keeps the old name. Until now accounts could only be
  disabled, although the ASVS page said otherwise.
- Free test lab (`uv run python -m lab up`): a real install with Keycloak, a mailbox and a webhook
  receiver on this machine only; `check` proves sign-in, SSO and alerts end to end, also in CI. It also runs the 13 cloud
  plugins against simulated AWS, Azure and Google, and the 5 Windows plugins over WinRM against a
  disposable Windows Sandbox (`lab windows`).
- Test script (`docs/lab.md`): the whole product, step by step, for one person and for free.
- **Data is now deleted by itself:** once a day the server removes runs and findings older than
  `AUDIDASH_RETENTION_DAYS` (365) and expired sign-in data. Before, only `audidash-server purge`
  did it. The first cleaning waits about an hour after the start. Set
  `AUDIDASH_RETENTION_AUTO=0` before upgrading to keep older data.
- The server key can be replaced without losing authenticators, alert channels or audit seals
  (`docs/backup.md`).
- Backup and restore guide (`docs/backup.md`), run by CI on every change.
- `audidash-server audit export` writes the audit log as JSON Lines, hashes included.

### Changed
- The demo stack (`deploy/docker-compose.yml`) is now the Docker project `audidash-demo`. It shared the name
  and the volumes of a real install, so deleting the demo could delete real data. **If you use that stack
  with data you want to keep,** put `COMPOSE_PROJECT_NAME=audidash` in `deploy/.env`.
- Windows: uninstalling only deletes the app's own folders. macOS: the guide has steps that work.

### Fixed
- Alerts (webhook and e-mail) and SSO in every Docker install: the server had no way out of its
  network, so they never worked there. It now has one, for these uses only; the database does not.
  `AUDIDASH_OFFLINE=true` closes it. The single-file install also takes the e-mail and SSO settings,
  and `init-secrets --set` keeps their two secrets in the private volume.
- Upgrading a 0.7.0-alpha.1 single-file install: the database could not read its own files, which
  belonged to another user. CI now upgrades the published release on every change.

### Security
- The six direct dependencies without a public OpenSSF Scorecard were measured with the official tool, in
  GitHub Actions (6.6 to 7.9, the minimum is 4.0), instead of being exempt.
- Final audit, threat model: a test calls every route of the server without signing in, with a lower role and
  without the form token; each threat points to the test that attacks it (`security/threats.toml`).
- Dependency audit: when the Scorecard API has lost a project, the copy kept by deps.dev counts, up to a year
  old and with the same minimum; two exceptions are gone.
- **New catalog signing key.** The private key issued for `0.5.0-alpha.1` could not be found, so a new one was
  created and the catalog re-signed; `keys/catalog.pub` changed. Releases `0.5.0-alpha.1` to
  `0.7.0-alpha.1` show plugins signed with it as `community`: update the app. This release no longer trusts
  the old keys. There is no sign that they were misused.
- Final audit, plugins (10 plugins at 0.1.1): pending updates on Debian and Ubuntu now include the ones that
  need new packages, such as a kernel; a failing `ss`, Remote Desktop keys that cannot be read and a TLS
  check that could not be done are reported instead of looking clean; more sudo rules that give root
  without a password are found. Partial checks all end in `-PARTIAL-CHECK`.
- Final audit, CLI and desktop app: if the server gives an asset another address, local plugins no longer
  follow it silently (the CLI stops and says so, the app shows both addresses before the run); an SSH target
  that never answers can no longer hold a run past its time limit or a cancel.
- Final audit, server: a run that warned about a failed check, came with a partial result or was older than
  the data already received no longer closes findings (a host that was down looked fixed); a finding marked
  as resolved opens again if it is still there; request bodies are limited before sign-in; disabling
  someone ends their sessions, and their unused invites stop working; a slow webhook cannot stall alerts.
- Personal data: more Brazilian formats are redacted; the audit log no longer keeps what was typed as an
  unknown user name; justifications are redacted; old alerts that never left are deleted; expired sessions
  are deleted even with the automatic cleaning off.
- Single-file install: the server signs in to PostgreSQL with an account that cannot change the audit
  log or the schema, and never receives the owner's password. A new `migrate` step prepares the
  database; existing installs change over on the next `docker compose up -d`. The owner's password itself does
  not change: a copy taken from an older version still works inside the Docker network.
- Audit entries are sealed with a key kept outside the database, and a daily anchor file shows
  entries cut from the end. Entries from older versions are accepted and counted as unsealed.
- Critical actions (any account change, device invites and revocations, plugin approvals, CLI
  codes, alert channels) ask for the second factor again when the last one is older than 5 minutes.
- After a sign-in the dashboard shows the last access, failed attempts and credential changes.
- **Breaking for SSO:** the provider must prove a second factor (`amr` or
  `AUDIDASH_OIDC_MFA_ACR_VALUES`) or the sign-in is refused. See `deploy/README.md` before
  upgrading; `AUDIDASH_OIDC_REQUIRE_MFA=0` keeps the previous behaviour, on the record.
- Supply-chain checks on every change and weekly: every locked package audited on deps.dev and
  the OpenSSF Scorecard (`tools/dep_audit.py`, report in `docs/security/dependencies.md`),
  OSV-Scanner, Trivy on the images, dependency review on pull requests, and this repository's
  own Scorecard. Every action is pinned by commit SHA and every image by digest. Releases carry
  a CycloneDX SBOM and Sigstore provenance for every file.
- Security evidence: OWASP ASVS 4.0.3 level 2 self-assessment (`docs/security/asvs.md`, all 259
  requirements, evidence checked by CI) and a STRIDE threat model (`docs/security/threat-model.md`).
- Every release carries a signed `security-report.md`; no image or file is published unless CI, Code
  scanning, CodeQL, Gitleaks and Supply chain are green on its commit.
- **Minha conta:** everyone can change their own password (current password plus a TOTP code) and
  see and end their own sessions. A change ends every other session, API token and login code.
- An account created by an administrator must choose its own password before anything else opens,
  the CLI included. New passwords have at most 128 characters; older, longer ones still work.
- **Access recovery:** an administrator gives someone a temporary password, and optionally a new TOTP
  enrolment, from the users page. The server invents it, shows it once and accepts it for 24 hours;
  the reset ends every open access. The administrator no longer types the password of a new account.
- `audidash-server reset-admin --username NAME` lets a locked-out local administrator back in.
- New passwords are also checked against 10,000 leaked ones (from SecLists, MIT), inside the server.
- Password fields can be shown and rate their strength in the page; nothing typed is sent for that.
- **Fixed:** the findings list stayed in the browser's `localStorage` after sign-out (htmx history
  cache). It is off now and older copies are removed on the next visit; every page and API answer
  is `no-store` and sign-out asks the browser to drop its cache.
- Refused access (403) is audited as `access.denied`, sign-in entries record the client address,
  and run uploads that are not `application/json` get a 415.
- The server redacts secrets and personal data in uploaded runs again, whatever the client did.
- Attack tests on every change: an end-to-end leak test with planted canary secrets, Hypothesis
  fuzzing of every untrusted input, Semgrep and hadolint, and an authenticated OWASP ZAP scan
  plus testssl.sh against the running install.
- The single-file install now runs patched images for the database (`audidash-postgres`) and the
  proxy (`audidash-proxy`): current Alpine fixes, Caddy rebuilt with current Go, both as a
  non-root user with no capabilities and only their own secret.

## [0.7.0-alpha.1] - 2026-12-13

Seventh alpha: easy installation (milestone 8). The server installs from one
`docker-compose.yml` with the image published to GHCR, the first administrator is created in the
browser, a computer joins by pasting an invite, and the desktop app ships installers with its own
Python. The binaries remain unsigned.

### Added
- One-file server install: download `docker-compose.yml` from the release and run
  `docker compose up -d`. The server image is published to GHCR (amd64 and arm64, with a build
  provenance attestation) and the secrets are generated at the first start in a private volume
  (`audidash-server init-secrets`, `AUDIDASH_SECRETS_DIR`). Guide: `docs/install.md`.
- Desktop installers: a Windows setup (per user, no administrator) and a macOS disk image, and
  every build ships a portable Python 3.12 (python-build-standalone, pinned and checked by
  SHA-256) that runs Python plugins: no Python to install.
- Enrolment invite: the devices page shows one text with the server addresses, the CA
  fingerprint and the token; paste it in the desktop wizard (**Convite**) or run
  `audidash enroll --invite`.
- First administrator in the browser: `/setup` asks for an installation code that only
  `audidash-server setup-code` shows on the server, then enrols TOTP with a QR code.

## [0.6.0-alpha.1] - 2026-12-12

Sixth alpha: plugin isolation on Windows, Linux and macOS, alerts for critical findings, and SSO
with OpenID Connect (milestones 5 to 7). A student project: SSO was tested against a simulated
identity provider only, and the isolation backends only on the CI runners.

### Added
- SSO with OpenID Connect: "Entrar com a conta corporativa" (authorization code with PKCE, strict
  ID token validation). Accounts are created at the first sign-in, linked by issuer and subject,
  with the role from the provider's groups (no mapped group, no access); local accounts keep
  working. SSO users sign the CLI (`audidash login --code`) and the desktop app in with a
  one-time code from the new **Acesso pela CLI** page. Tested against a simulated provider only.
- Alerts: when a run opens findings at or above a limit (critical by default, or high), the
  server sends one message per run by webhook (generic JSON, Slack, Teams Workflows, Discord)
  or e-mail (SMTP with TLS). Messages carry titles, severities, the asset, the plugin and a
  dashboard link, never evidence. Admins manage channels on the new **Alertas** page (targets
  encrypted and masked, test alert, delivery history). Webhooks refuse private destinations and
  redirects; deliveries are queued with the ingestion, retried and never sent twice.
- Plugin isolation on Windows: every local plugin runs in an AppContainer
  (`AudiDashboard.PluginSandbox`, internet and local-network capabilities). It reads only its
  verified copy, the SDK and a cached copy of the Python runtime, writes only to its run
  folder, and cannot read the user's files or the OS keyring. A hostile test plugin (Python,
  Bash, PowerShell) checks it.
- Plugin isolation on Linux with bubblewrap (files and keyring), or Landlock without it (files
  only, with a "keyring not protected" warning in the CLI, the desktop app and Configurações),
  and on macOS with `sandbox-exec` (files and keychain).
- No-isolation policy: where plugins cannot be isolated (no backend works, or Git Bash on
  Windows), `community` plugins are blocked (`sandbox_unavailable`) and `official` and
  `verified` plugins run with a warning in the CLI and the desktop app. `RunResult.sandboxed`
  records how a local run ran.
- `audidash sandbox status` and `audidash sandbox allow-loopback` (Windows, as an
  administrator, once: lets contained plugins reach 127.0.0.1). Configurações shows the state.

### Changed
- A run whose target is on loopback is blocked (`sandbox_loopback_blocked`) on Windows until
  the loopback exemption is granted.

## [0.5.0-alpha.1] - 2026-12-10

Fifth alpha: cloud audits for AWS, Azure and GCP (Plan 5). A student project: the cloud plugins
have not been run against real accounts (see *Known limitations*).

### Added
- Cloud connection for `aws`, `azure` and `gcp` assets: `audidash cloud set|show|rm` and
  "Conexão de nuvem…" in the desktop app pin the account a run may audit. Changing a pinned
  account needs an interactive confirmation that shows the old and the new one.
- Long-lived provider credentials stay in the operating system keyring (`audidash creds`). A
  token broker exchanges them for short-lived tokens, after checking that they belong to the
  pinned account. Only those tokens are sent to a plugin.
- A community plugin receives a cloud token only after consent for each one, in the CLI and in
  the desktop app. `--yes` never grants it.
- Plugin SDK helpers (standard library only) for AWS (SigV4), Azure and GCP.
- 13 read-only cloud plugins, signed in the official catalog: 6 for AWS, 4 for Azure and 3 for
  GCP. A failing region, bucket or account keeps the other findings and adds an informational
  `*-PARTIAL-CHECK` finding. The Azure and GCP firewall plugins skip an open rule only when a Deny
  rule with the same or higher precedence blocks all of it. Users named by e-mail are masked.
- Documentation: cloud audits step by step per provider in the README, the cloud threat model in
  `SECURITY.md` and ISO/IEC 27002 control 5.23 (with cloud notes on 5.17, 8.5 and 8.9) in the compliance
  mapping.

### Changed
- A run that reports a `*-PARTIAL-CHECK` finding no longer auto-resolves the other findings: a
  check that did not run proves nothing.
- The sanitizer also redacts e-mails with non-ASCII letters and removes control and invisible
  characters.

### Fixed
- Desktop history: two runs saved in the same clock tick (common on Windows) could be ordered
  at random, so the newest one could be the one dropped past 50 runs.

### Security
- The SDK refuses every AWS action that is not a read.
- New catalog signing key. The previous private key could not be found, so a new Ed25519 key pair
  was issued and the catalog was re-signed with it; `keys/catalog.pub` changed. This release no
  longer trusts the old key: a plugin directory signed with it shows its plugins as `community`.
  Releases up to `0.4.0-alpha.1` still trust the old key, so update to this one.

### Known limitations
- The cloud plugins have not run against real accounts: AWS was tested with `moto`, Azure and GCP
  only with recorded answers.
- Plugins run as the analyst's user without a sandbox, and a token reaches whatever the cloud
  identity reaches. Use a read-only identity.
- Not checked: the account-level S3 public access block, GovCloud and China, and GCP hierarchical
  and network firewall policies.
- While a cloud permission stays missing, fixed findings of that plugin must be resolved by hand.
- The Linux and Windows plugins report partial checks as `*-PARTIAL`, which the server does not
  treat as partial yet: a partial run of those plugins can still auto-resolve findings.
- The WinRM transport is still untested against a real Windows Server.

## [0.4.0-alpha.1] - 2026-11-29

Fourth alpha: remote execution over SSH and WinRM (Plan 4), and the first wave of plugins for
Linux and Windows. A student project: the WinRM path has not been tested against a real Windows
Server (see *Known limitations*).

### Added
- Remote execution (`execution: remote`): a plugin runs **on the target**. Bash plugins go over
  SSH (`paramiko`); PowerShell plugins go over WinRM/PSRP (`pypsrp`). The script and the JSON
  payload travel on stdin (SSH) or as the `-PayloadJson` parameter (PSRP). Nothing is written to
  the target's disk, and the JSON result comes back on the same session.
- Per-asset login credentials in the operating system keyring only: `ssh_password`, `ssh_key`
  (a key file path), `ssh_key_passphrase` and `winrm_password`. Managed with
  `audidash creds set|rm|list`. They never go into argv, environment variables, logs or the
  server.
- App-owned SSH `known_hosts` with trust on first use: the SHA-256 fingerprint is shown and must
  be confirmed. Managed with `audidash hostkeys list|forget|reset`.
- Local per-asset remote connection (`audidash remote set|show|rm`) in `remote_targets.json`,
  with no secrets. The host and port are pinned when it is saved.
- `audidash run <plugin> --asset <asset>` runs a remote plugin on a server asset (the asset
  list comes from the server, so `enroll` and `login` come first).
- Manifest fields: `execution` (`local` or `remote`), `connection` (`ssh` or `winrm`),
  `privilege` (`user`, the default, or `root`, SSH only, through `sudo -n`) and `credentials`
  (an allowlist of stored credential names a plugin may receive).
- Desktop app: "Conexão remota…" and "Credenciais…" on the Alvos page, a host-key dialog (default
  button Cancelar), a changed-key warning, a root confirmation on the Executar page, and
  "Chaves de host conhecidas" in Configurações.
- Wave 1 of plugins, 11 in total, with CIS and ISO 27002:2022 references in each `plugin.yaml`:
  - Linux (SSH, Bash): `linux-ssh-hardening`, `linux-accounts-sudoers`,
    `linux-pending-updates`, `linux-listening-services`, `linux-sensitive-file-perms` and
    `linux-firewall`.
  - Windows (WinRM, PowerShell 5.1 and 7): `windows-password-lockout-policy`,
    `windows-local-admins`, `windows-defender-firewall`, `windows-pending-updates` and
    `windows-smbv1-rdp-nla`.
- SSH lab in `lab/ssh-target/` (an intentionally weak target and a hardened one) under the
  `lab` compose profile, bound to `127.0.0.1` on its own bridge.
- CI jobs: `ssh-lab` (Linux plugins against the lab), `powershell-fixtures` (`pwsh` on Ubuntu,
  recorded fixtures) and `powershell-windows` (Windows PowerShell 5.1 and 7 on `windows-latest`).
- Run reasons from the core are shown with PT-BR labels, shared by the CLI and the desktop app.

### Changed
- All packages and the workspace are versioned `0.4.0a1`.
- `audidash run` prints PT-BR reason labels (for example `host_key_unknown`).
- For remote plugins `--target` is not needed (the address comes from the asset), and `--asset`
  works without `--upload`. For local plugins the behaviour is unchanged.
- Asset lookup takes a name or an id. Duplicate or ambiguous assets are refused.
- Interactive questions need a terminal. With piped stdin nothing is trusted or confirmed.
- `remote_targets.json` entries saved by earlier development builds must be saved again
  (`audidash remote set`). Those builds were never released.
- The signed catalog (`plugins/index.json`, `plugins/index.sig`) now lists all 14 plugins,
  re-signed offline by the maintainer, so the 11 new plugins are `official`.

### Security
- SSH host keys are never taken from `~/.ssh`. A new key needs an explicit confirmation of its
  fingerprint, and the key is fetched again and must match the confirmed fingerprint before it
  is stored.
- A changed host key is refused (`host_key_changed`), and nothing is sent to the target. The
  stored key has to be removed with `audidash hostkeys forget` first. `--yes` never trusts a
  host key, and prompts need a terminal.
- The host and port of each asset are pinned locally. If the server reports another address,
  the run is blocked (`remote_address_changed`) and no stored credential is sent.
- Plugins receive only the credentials listed in their manifest `credentials` allowlist. The
  transport login secrets never reach a plugin.
- `privilege: root` runs the plugin through `sudo -n`, which needs a NOPASSWD rule. It is
  root-equivalent, so the user must confirm it. The sudo password is never sent or stored.
- The SSH payload is base64 on a single line, and the prelude never evaluates it, so the payload
  cannot become shell code.
- WinRM is HTTPS only, with a verified certificate (a pinned PEM or the system/certifi bundle),
  and Negotiate or Kerberos authentication. Basic, plain HTTP and disabled validation are refused.
- Credential values are scrubbed from stderr, output and logs. See `SECURITY.md`.

### Known limitations
- The WinRM transport was tested only with mocks and recorded fixtures. It has not been run
  against a real Windows Server over WinRM.
- Kerberos on Linux and macOS needs the optional `gssapi` package, which is not bundled.
- An SSH connection cannot be cancelled in the middle of the handshake. It is bounded by the
  run's timeout (connecting is capped at 30 s).
- The Linux plugins do not evaluate `Match` blocks in `sshd_config`.
- The Windows password policy checks are local policy only, not domain Group Policy.

## [0.3.0-alpha.1] - 2026-11-27

Third alpha: the desktop app (Plan 3), plus the fixes made on top of `0.2.0-alpha.1`.

### Added
- `audidash-desktop` (PySide6): Catálogo (source review with Trojan-Source and integrity
  banners), Alvos, Executar (permissions confirmation, mandatory community review, cancel,
  optional upload), Resultados (history of the last 50 runs, scoring, JSON export, re-upload) and
  Conta (enrolment wizard, TOTP login, session status, verified-plugin sync, Configurações with
  plugins directory, Python 3.12+ detection or file picker, and theme). Run it with
  `uv run audidash-desktop`.
- `audidash_core.client.service`: non-printing client façade shared by the CLI and the app.
- `audidash_core.interpreter`: interpreter policy for Python plugins; runner cancellation.
- PyInstaller spec (`packaging/audidash-desktop.spec`) and a tag-triggered release workflow
  that builds Windows 10+, Linux (glibc >= 2.35, built on Ubuntu 22.04 with the xcb libraries
  bundled) and macOS 14+ (arm64) binaries and publishes `SHA256SUMS.txt`; each build is smoke
  tested with a hidden `--self-test` (starts Qt offscreen, builds the main window, checks the
  packaged catalog key and the bundled official plugins).
- Redacting rotating log in the config dir and a local run history (private files).
- User guide `docs/desktop.md` / `docs/desktop.en.md`; desktop sections in the READMEs,
  `SECURITY.md` and the ISO 27001 mapping.

### Changed
- All packages and the workspace are versioned `0.3.0a1`.
- Retention ages runs by the server's `received_at` instead of the client's `finished_at`.
- Ingestion rejects `started_at`/`finished_at` before 2000-01-01 or > 24 h in the future (422).
- Enrolment commands derived from the request always use `https://`.
- DB-touching dashboard routes run in the threadpool (plain `def`); the app disposes its engine
  on shutdown; data tables scroll horizontally on narrow screens.

### Security
- The desktop app uses the same enrolment trust model as the CLI: CA fingerprint verified before
  the token is sent; without it, an explicit confirmation of the fingerprint is required.
  Replacing an enrolled identity is CLI-only (`--force`).
- Insecure first contact (CLI and app) is now trust on first use: after the user confirms the
  downloaded CA fingerprint, `POST /enroll` is TLS-verified against that confirmed CA instead of
  going over unverified TLS.
- A frozen app never runs plugins with its own executable (system Python >= 3.12 only), accepts
  only absolute interpreter paths and (Windows) rejects interpreters resolved from the current
  working directory. Windows detection uses `py -3` and `py --list-paths`, not only 3.12.
- The desktop app reads plugin sources with a 512 KiB cap per file on the GUI thread; an oversize
  `community` plugin cannot be reviewed and is refused (other tiers are only truncated in the
  view and verified in full by the runner). "Reenviar" requires the run target to be the asset's
  address or name.
- Desktop logs are redacted before being written; the history stores only sanitized results;
  plugin data is rendered as plain text. Release binaries are unsigned (`SHA256SUMS.txt`).
- Enrolment no longer sends the one-time token over unverified TLS when `--ca-fingerprint` is
  given: `:8443` now serves a certificate from the internal CA (`AUDIDASH_DASHBOARD_HOSTS`,
  issued/re-validated by the entrypoint; Caddy `default_sni localhost`), the server publishes
  `GET /ca.pem`, and the CLI checks its SHA-256 before sending the token over TLS verified
  against that CA. `--insecure-first-contact` shows the fingerprint and asks `y/N` first.
- NUL characters can no longer reach PostgreSQL: the client strips them from findings, warnings
  and stderr; the server rejects them in ingestion (422 naming the field), treats NUL usernames
  as a normal failed login, ignores NUL filter values and never echoes them in forms.

### Fixed
- The PostgreSQL test fixture refuses to drop the schema of a database not named `*_test`.
- Closing the desktop app while a background thread is still running exits cleanly (logs
  flushed) instead of a Qt abort.
- The CA creation lock treats a Windows `PermissionError` (lock file being deleted) as a held
  lock and retries.
- The release bundle no longer ships the plugin test suite (`plugins/tests`).
- Trend reconstruction orders finding events by `(at, id)`.

## [0.2.0-alpha.1] - 2026-11-26

Second alpha: the server and web dashboard (Plan 2), plus the CLI client features that talk to it.

### Added
- `audidash-server` (FastAPI + SQLAlchemy + Alembic; PostgreSQL in production, SQLite for
  development): ingestion API (`/api/v1`) with finding deduplication, status lifecycle and
  auto-resolution.
- HTMX dashboard: overview (SVG gauge and trend), assets, findings, runs, plugin allow-list,
  devices and enrolment tokens, users and audit-log viewer. htmx is vendored; no third-party
  JavaScript.
- Authentication: Argon2id, mandatory TOTP, account lockout, per-IP rate limit, server-side
  sessions with CSRF, role-based access control.
- Hash-chained audit log with `audidash-server audit verify`.
- Internal CA (EC P-256), single-use enrolment tokens and device enrolment; mTLS via Caddy.
- Ops CLI: `create-admin`, `create-enrollment-token`, `show-ca-fingerprint`, `init-ca`,
  `issue-server-cert`, `check-server-cert`, `audit verify`, `purge` (retention, 365 days default).
- `deploy/`: Dockerfile, Caddyfile, Docker Compose stack (PostgreSQL, server, Caddy) and three
  intentionally vulnerable lab targets.
- `audidash` client commands: `enroll`, `login`, `assets`, `run --upload`, `demo` and
  `plugins list --sync-verified`.
- CI: `server-postgres` job (server tests against PostgreSQL 16) and a `compose-smoke` job
  (Caddy mTLS, lab targets, end-to-end demo).
- Server threat model in `SECURITY.md`; ISO 27001 and LGPD mappings updated (alignment, not
  certification); Portuguese and English "5-minute demo" in the READMEs.

### Changed
- READMEs describe the architecture that actually exists; roadmap: Plan 3 desktop app, Plan 4
  remote execution and Linux/Windows plugins.
- Server test fixtures honour `AUDIDASH_TEST_DATABASE_URL` (schema migrated once per session,
  tables truncated between tests); the default remains SQLite.

### Security
- Proxy headers (client IP, certificate fingerprint) are trusted only with the proxy secret;
  Caddy strips client-supplied copies; the app sits on an internal network.
- CA key encrypted at rest with `AUDIDASH_CA_PASSPHRASE` and never overwritten; the proxy API
  certificate is re-validated on every start.
- Known limitations documented in `SECURITY.md` (per-process rate limiter, SQLite is
  development-only, Caddy loads the API certificate at start, `verified.json` cache trust,
  TOFU enrolment).

## [0.1.0-alpha.1] - 2026-11-25

First alpha: the foundation and core of the platform (Plan 1). CLI only.

### Added
- uv workspace monorepo (`audidash-core`, `audidash-sdk`), Apache-2.0 license and community files.
- Finding model and scoring (`findings`, `scoring`).
- Client-side sanitizer that redacts secrets and personal data (LGPD) from findings.
- Plugin manifest (`plugin.yaml`) with strict validation and SHA-256 integrity verification.
- Plugin runner with isolated subprocess execution, minimal environment, timeout and output caps,
  and whole-process-tree termination (Windows Job Objects, POSIX `killpg`).
- Ed25519-signed plugin catalog with trust tiers (`official`, `verified`, `community`)
  and `tools/sign_catalog.py`.
- `audidash` CLI: list, inspect, hash, validate and run plugins.
- Plugin SDK for Python plugins and plugin-authoring docs (PT-BR and EN).
- Three official plugins: `http-security-headers`, `tls-certificate-check`, `network-port-scan`.
- CI matrix (Ubuntu and Windows, Python 3.12 and 3.13; macOS, Python 3.12) with ruff, mypy, pytest coverage
  (>= 85 %), bandit and pip-audit; CodeQL, gitleaks and Dependabot.
- Issue and pull request templates, CODEOWNERS.
- ISO/IEC 27001/27002 and LGPD alignment documents (alignment, not certification).
- "Known limitations" section in `SECURITY.md`.

### Security
- `run_local` pins the reviewed manifest (`expected_manifest`, `expected_manifest_sha256`);
  the CLI passes the catalog pin and shows source only from bytes matching the pinned hashes,
  so code swapped after review is blocked (`integrity`).
- `verified` tier requires the `plugin.yaml` sha256 in the allow-list plus full file integrity.
- CLI escapes bidirectional/invisible Unicode (Trojan Source, CVE-2021-42574) and warns before
  the prompt; the manifest summary (permissions, connection, parameters) is shown before every run.
- Sanitizer also redacts URI userinfo passwords, `token`/`secret`/`api_key`-style values,
  quoted and `;`-terminated passwords, and GitHub/Slack/Stripe token formats.
- Findings: `target` forced to the run's target; `references` (max 50 x 200 chars) and
  `item_key` (max 255) are bounded and redacted; `RunResult` gains `manifest_sha256` and `trust`.
- Non-Python interpreters are resolved on the plugin's PATH (`interpreter_not_found:<name>`).

### Notes
- The catalog public key ships in `keys/catalog.pub`; the three bundled plugins are signed and
  load as `official`.
