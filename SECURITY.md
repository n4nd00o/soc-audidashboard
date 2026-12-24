# Security Policy

SOC AudiDashboard is a student project, maintained on a best-effort basis.

## Reporting a vulnerability

Please report vulnerabilities through **GitHub private vulnerability reporting**
(repository "Security" tab, then "Report a vulnerability").

**Do not open public issues, pull requests or discussions for vulnerabilities.**

Include the affected version or commit, reproduction steps and impact. We will
acknowledge the report as soon as we can and coordinate a fix and disclosure with you.

## Scope

In scope: the code in this repository (core, desktop app, server, SDK, official plugins).
Out of scope: vulnerabilities in third-party plugins, and the intentionally insecure
lab targets under `lab/`.

## Ethical use

This tool must only be used against systems you own or are explicitly authorized to audit.

## Server threat model / Modelo de ameaças do servidor

> Scope: `packages/audidash-server` and `deploy/` at `0.8.0-rc.1`. Student project, not
> audited by third parties. / Escopo: servidor e `deploy/` em `0.8.0-rc.1`; projeto estudantil,
> sem auditoria externa.

The whole project's threat model is in [docs/security/threat-model.md](docs/security/threat-model.md)
and the OWASP ASVS level 2 self-assessment, gaps included, in
[docs/security/asvs.md](docs/security/asvs.md). Each release carries a `security-report.md`. /
Modelo de ameaças completo, autoavaliação ASVS (com o que falta) e relatório por release.

### Trust boundaries / Fronteiras de confiança

| Boundary | Protection | Trust placed in it |
|---|---|---|
| Browser <-> Caddy `:8443` | TLS, server certificate issued by the AudiDashboard internal CA (`AUDIDASH_DASHBOARD_HOSTS`); `/api*` answers 404 here | Dashboard users, authenticated by password + TOTP session |
| CLI <-> Caddy `:9443` | TLS 1.3 + **mutual TLS**: client certificate issued by the AudiDashboard internal CA; server certificate from the same CA, pinned by the CLI | Enrolled devices only |
| Caddy <-> app | Internal Docker network (`internal: true`); only the app is also on `outbound`, its way out for webhooks, e-mail and SSO (`AUDIDASH_OFFLINE=true` closes it) + secret header `X-Audidash-Proxy-Secret`; Caddy strips client-supplied copies of the proxy headers and sets the peer IP and (on `:9443`) the verified client-certificate fingerprint | The app trusts these headers **only** when the secret matches (constant-time compare) |
| App <-> PostgreSQL | Same internal network; credentials from the environment | The database holds findings, users (Argon2id hashes, encrypted TOTP secrets) and the audit log |

Fronteiras equivalentes em PT: navegador -> Caddy `:8443` (TLS + sessão); CLI -> Caddy `:9443`
(mTLS com certificado de dispositivo emitido pela CA interna); Caddy -> app (rede interna +
cabeçalho com segredo do proxy); app -> PostgreSQL (rede interna).

### Proxy secret / Segredo do proxy

The app takes the device identity (client-certificate fingerprint) and client IP from headers set
by Caddy. The proxy secret is what lets the app tell Caddy's headers from a forgery: a request
without the correct secret is rejected, so a direct request to the app cannot claim to be a device.

**Limits:** anyone who can reach the app on the backend network **and** knows the secret can
impersonate any device (the fingerprint header is then trusted). Keep the backend network
`internal`, never publish the app port, keep the secret out of logs and images, and rotate it
(`AUDIDASH_PROXY_SECRET`, then recreate `server` and `proxy`) if it may have leaked. It must be
>= 32 URL-safe characters; the server refuses to start in production otherwise.

### Single-file install and first administrator / Instalação em um arquivo e 1º admin

- **Secrets.** `deploy/install/docker-compose.yml` has no secret in it. A one-shot `init`
  service (no network) runs `audidash-server init-secrets`, which creates `secret_key`,
  `proxy_secret`, `ca_passphrase` and `database_password` once (64 random URL-safe characters,
  mode 0400) in the private `secrets` volume; later starts keep them. The server reads them via
  `AUDIDASH_SECRETS_DIR` (the environment still wins), PostgreSQL via `POSTGRES_PASSWORD_FILE`
  and Caddy into its own process environment only. Names are printed, values never. To rotate,
  delete the file in the volume and recreate the stack (the CA passphrase protects the existing
  CA key: do not rotate it alone). / Segredos gerados uma vez num volume privado.
- **First administrator.** While no account exists, `/setup` creates the first admin. It needs
  a one-time installation code (20 characters, about 99 bits) kept 0400 in the data volume and
  shown only by `audidash-server setup-code` on the server (never in a page or a log), so
  reaching the dashboard first is not enough to claim it. Login CSRF, the login rate limit,
  constant-time comparison; TOTP enrolment follows as for any new account; the code file is
  deleted and `/setup` answers 404 once an account exists; two concurrent setups create at
  most one account. Audited as `setup.admin_created`. / Código de instalação só no servidor.
- **Image.** Releases publish `ghcr.io/n4nd00o/audidash-server` with a build provenance
  attestation (`gh attestation verify oci://<image> --repo n4nd00o/soc-audidashboard`); the
  release's `docker-compose.yml` pins it by digest. The release job accepts only version tags,
  passes values to scripts through the environment and runs the pushed image (by digest) before
  attesting it. GHCR creates a new package as private: the maintainer makes
  `audidash-server`, `audidash-postgres` and `audidash-proxy` public once. / Imagem com procedência atestada.
- **Proxy isolation.** Caddy, the only process facing the network, mounts only its own copy of
  `proxy_secret` (volume `proxy_secret`), never the server's secrets volume. / O proxy só vê o
  próprio segredo.

### Internal CA / CA interna

- EC P-256 CA (10-year validity); device certificates are valid for 90 days; the proxy's API
  certificate is re-validated on every `server` start (`check-server-cert`).
- The CA private key is stored **encrypted at rest** with `AUDIDASH_CA_PASSPHRASE` and is never
  overwritten: `init-ca` is a no-op when a CA exists, and `init-ca --force` moves the old CA aside
  instead of deleting it. Anyone with the key file **and** the passphrase can mint device
  certificates; back both up separately and treat the data volume as secret.
- There is no CRL/OCSP: revoking a device marks it revoked in the dashboard and the app rejects
  it on every request (`revoked_at` is checked together with the certificate fingerprint), but
  the certificate itself stays cryptographically valid until it expires. `init-ca --force` makes
  all enrolled devices re-enrol. / Não há CRL/OCSP: a revogação é checada pelo app.

### Dashboard session model / Modelo de sessão

Argon2id password hashing; **mandatory TOTP** (first login forces enrolment; a used code cannot be
replayed); account lockout after 5 failures (15 minutes) plus a per-IP login rate limit; opaque
server-side session ids in a `__Host-` cookie (`Secure`, `HttpOnly`, `SameSite=Strict`), idle timeout
30 min and absolute timeout 12 h; CSRF token on every state-changing request; role-based access
control (RBAC) on every route; strict CSP/security headers (no inline scripts, no third-party
JavaScript: charts are server-rendered SVG, htmx is vendored); every security-relevant action goes
to a hash-chained audit log (`audidash-server audit verify`). Each entry also has an HMAC seal with a
key derived from `AUDIDASH_SECRET_KEY`, and a daily anchor file outside the database shows entries cut
from the end. Entries newer than the last anchor can still be cut unnoticed.

**Account page.** Changing the password asks for the current one and an unused TOTP code, and
is rate limited and audited like a login; three wrong answers end that session, so a stolen one can
neither guess on nor lock the owner out. A change ends every other session, API token and login
code of the account. A password chosen by an administrator only opens the page that replaces it.
Sessions show the address and a short browser label; the User-Agent itself is never stored. /
Trocar a senha pede a atual e um código novo e encerra os outros acessos; a senha escolhida por um
administrador só abre a tela que a substitui.

**Recovery.** Temporary passwords are random (about 99 bits), shown once, valid for 24 hours and only
good for choosing another one. A lost TOTP is never reset alone, because whoever knew the password
could then enrol their own device. Nobody resets their own access this way. The last resort,
`audidash-server reset-admin`, needs access to the server itself and is audited. / Senhas
temporárias são aleatórias, aparecem uma vez e valem 24 horas; o TOTP nunca é reposto sozinho.

### Device enrolment and first contact / Inscrição e primeiro contato

An enrolment token is single-use and expires in 24 h. Next to the command, the devices page shows
an **invite** (`audidash-invite:v1:` + base64url JSON with both URLs, the CA SHA-256, the token,
the device name and the expiry): it is as sensitive as the token, shown once (`no-store`), never
audited. `audidash enroll --invite` reads it without echo and the desktop wizard masks it; the
fingerprint inside it is then checked exactly like `--ca-fingerprint`, so the invite is only as
trustworthy as the channel that delivered it (same as handing over the token and fingerprint).
The dashboard listener (`:8443`) presents a
certificate issued by the AudiDashboard internal CA, and the server publishes that CA at
`GET /ca.pem` (public, `Cache-Control: no-store`).

- **With `--ca-fingerprint`** (copied out-of-band from `audidash-server show-ca-fingerprint`):
  the CLI downloads `/ca.pem` without TLS verification (it is public and nothing secret is
  sent), compares its SHA-256 with the fingerprint and aborts on mismatch **before** asking for
  or sending the token. The token is then sent only over TLS verified against that CA, host
  name included, so it never leaves over an unverified channel. An active man-in-the-middle can
  at most block enrolment. After enrolment the CLI pins the CA certificate.
- **With `--insecure-first-contact`** the CLI shows the downloaded CA fingerprint and requires an
  explicit `y` (EOF/Ctrl-C abort). The token is then sent only over TLS verified against **the CA
  the user just confirmed** (trust on first use), so it cannot leak to a different server after
  the confirmation. The weak point is the confirmation itself: if nobody really compares that
  fingerprint and the CA shown is a man-in-the-middle's, they can capture the token and enrol
  **their own** device in your place. Use it only on a network path you control.

PT: com `--ca-fingerprint`, a CLI baixa `/ca.pem`, confere o SHA-256 antes de enviar o token e o
envia apenas por TLS verificado com essa CA. Com `--insecure-first-contact`, a CLI mostra a
impressão digital e pede confirmação; o token vai só por TLS verificado com a CA confirmada
(confiança no primeiro uso). Sem conferência de verdade, um atacante no primeiro contato pode
apresentar a própria CA, capturar o token e inscrever o próprio dispositivo.

### Alerts / Alertas

When a run opens findings at or above the limit (critical by default), the server sends one
message per run and channel by webhook (generic JSON, Slack, Teams, Discord) or e-mail. /
Quando uma execução abre achados no limite ou acima, o servidor avisa por webhook ou e-mail.

- **What leaves the server.** Titles, severities, the asset, the plugin, counts and a link to
  the dashboard. Evidence and recommendations never do. / Só títulos, severidade, ativo,
  plugin e link; nunca evidência nem recomendação.
- **Titles are untrusted.** They come from uploaded runs, so a compromised device controls
  them and could try to phish the team. Control, invisible and bidi characters are removed,
  links are defanged (`hxxps[:]//evil[.]tld`), markdown and mention characters are replaced,
  Slack markup is escaped, Discord mentions are disabled, and every message says the titles are
  unverified. / Títulos não são confiáveis: links e markdown são neutralizados.
- **Flood control.** At most 20 alerts per channel per hour; a 429 answer's `Retry-After` is
  honoured. / No máximo 20 alertas por canal por hora.
- **Attacks on the dashboard.** Once a minute the server reads its audit log and tells the channels about 15 or
  more wrong passwords or codes, or 5 or more refused routes, in 15 minutes, and about locked accounts; an audit
  log that fails its daily check is told too. Messages carry counts only. Each kind is told at most once an hour
  (the audit log once a day), with what happened meanwhile, and is written to the audit log even without channels. Limits: fixed thresholds;
  a slow attack below them is not told; it needs a running server and `AUDIDASH_ALERTS_POLL_SECONDS` above 0.
  / Ataques ao próprio painel geram aviso, só com quantidades. Um ataque lento, abaixo dos limites, não avisa.
- **Channel secrets.** A webhook URL usually embeds a token: it is encrypted at rest with a
  key derived from `AUDIDASH_SECRET_KEY` (HKDF, its own purpose), shown masked, and kept out
  of logs and the audit log. The SMTP password comes only from `AUDIDASH_SMTP_PASSWORD`.
  Only admins manage channels. / A URL do webhook fica cifrada e mascarada; a senha do SMTP
  vem só do ambiente.
- **SSRF.** Only `https://` URLs without credentials. The host is resolved once and every
  address must be public (not private, loopback, link-local or reserved) unless
  `AUDIDASH_ALERTS_ALLOW_PRIVATE_WEBHOOKS=1`; the connection goes to that address (no DNS
  rebinding) with TLS verified for the real host, redirects are not followed and the answer
  is discarded. / Só HTTPS, sem destinos internos, sem redirecionamentos.
- **E-mail.** Always TLS with certificate checks (STARTTLS or implicit); recipients are
  validated, and no header can be injected through the subject. / E-mail sempre com TLS.
- **Delivery.** Alerts are queued in the ingest transaction (nothing is queued for a run that
  is not stored), sent by a background worker with retries (1 min to 12 h) and claimed
  atomically, so several server processes never send one at the same time. Delivery is
  *at least once*: a crash after a send and before it is recorded sends it again after the
  5-minute lease. A send has a total deadline of 20 s. Stored errors name a host at most, and
  stay generic when private destinations are allowed. A disabled channel keeps its alerts
  waiting. / Fila na mesma transação da ingestão, novas tentativas; entrega "pelo menos uma vez".
- **Limits.** A finding that is already open and whose severity rises does not alert again.
- **Key change.** `audidash-server rotate-secret-key` (run at every start) moves TOTP secrets, channel
  targets and audit seals from the previous server keys to the current one in a single transaction.
  Entries whose seal was wrong stay wrong. A file outside the database names the key in use, so a key
  that was already replaced is not accepted at later starts. The server must be stopped. This does not
  undo a leak: `docs/backup.md` says what else to replace. / A chave do servidor pode ser
  trocada sem perder autenticadores, canais nem a auditoria.

### Database accounts / Contas do banco
In the single-file install the database owner's password goes only to `migrate`, a container that
updates the tables, sets the server's rights and ends. The server signs in as `audidash_app`: it adds
audit entries but cannot change or delete them, and cannot touch the schema, roles, files or programs
of the database. Its secrets volume holds only what it uses. The source install (`deploy/.env`) keeps
one account and is meant for development. / O servidor usa uma conta do banco que não altera a
auditoria nem a estrutura, e não recebe a senha da conta dona.

### Critical actions / Ações críticas
- **Fresh second factor.** Creating, changing, disabling or resetting an account, issuing a device
  invite or a CLI code, revoking a device, approving a plugin and changing the alerts need a
  second factor proven in the last 5 minutes (`auth/stepup.py`). A local account types a new TOTP
  code; an SSO account signs in again at the provider, which must state when (`auth_time`). Three
  wrong codes end the session.
- **Sign-in notice.** The first page after a sign-in shows the last access, failed attempts and
  password or authenticator changes since then.
- **PT-BR:** ações críticas pedem o código de novo (vale 5 minutos); no SSO, um novo login no
  provedor. A cada entrada, o painel mostra o último acesso e o que mudou na conta.

### SSO (OpenID Connect) / Login corporativo
- **Second factor.** A sign-in is refused unless the ID token proves two factors: `amr` with `mfa`
  or two kinds of factor, or an `acr` listed in `AUDIDASH_OIDC_MFA_ACR_VALUES`.
  `AUDIDASH_OIDC_REQUIRE_MFA=0` leaves it to the provider; the server warns at start and every
  sign-in is audited as `not_confirmed`. / O login é recusado se o provedor não confirmar o segundo
  fator, a menos que essa opção seja desligada.

- **Flow.** Authorization code with PKCE. `state`, `nonce` and the verifier travel in a
  10-minute cookie encrypted with a key of their own (HKDF of `AUDIDASH_SECRET_KEY`) and are
  used once; the callback checks the state in constant time. / Código de autorização com PKCE;
  `state` e `nonce` de uso único.
- **ID token.** Signature checked against the provider's keys (RS256 or ES256 only, never `none`
  or an HMAC); `iss`, `aud`/`azp`, `sub`, `nonce`, `exp`, `iat` and `nbf` checked with a
  2-minute tolerance; one key refresh per unknown `kid`. The provider's discovery must name the
  configured issuer and use https. / Assinatura e claims conferidas.
- **Accounts.** Linked by issuer and subject, never by e-mail (an address can be reassigned).
  The role comes from the configured groups at every sign-in (the highest wins); with no mapped
  group the sign-in is refused. SSO accounts have no password and cannot use the password form;
  MFA is the provider's job. Local accounts (password + TOTP) keep working as a fallback. /
  Ligação por emissor e `sub`; perfil pelos grupos; MFA no provedor.
- **CLI and desktop.** An SSO user asks the dashboard for a one-time code (8 characters, 5
  minutes, stored hashed, replacing the previous one) and trades it once for the usual
  15-minute API token over the device's mTLS. The CLI reads it without echo, never from argv.
  As with passwords, any enrolled device may be used. / Código de uso único, trocado por mTLS.
- **Lifetime and changes.** The provider is consulted only at sign-in, so an SSO session lasts
  at most `AUDIDASH_SSO_SESSION_HOURS` (8 by default). A user who signs in with no mapped group
  loses every session and API token it still holds. The provider never demotes the last active
  admin; role changes are audited. Discovery and keys are re-read every hour. / O provedor só é
  consultado no login: a sessão SSO dura no máximo 8 h.
- **Trust.** Whoever controls the identity provider or its group membership controls access.
  The client secret comes only from `AUDIDASH_OIDC_CLIENT_SECRET`. / Quem controla o provedor
  controla o acesso.

### Supply chain / Cadeia de dependências

- **Every dependency checked against public sources.** `tools/dep_audit.py` checks each of the
  packages in `uv.lock` on deps.dev (licences and known advisories from OSV and the GitHub
  Advisory Database) and the OpenSSF Scorecard of its source repository; the policy in
  `security/dependency-policy.toml` fails on any advisory, a licence outside the allowed list or
  a direct dependency without a Scorecard or below 4.0. A project outside the public Scorecard
  dataset is measured by us with the official tool, and the report says so. An exception waives only a licence or a
  Scorecard check (never an advisory) and carries a reason and an expiry date; a licence checked
  by hand fills in only what deps.dev cannot classify. The
  current report is `docs/security/dependencies.md`. / Cada dependência conferida em fontes
  públicas.
- **Scanners on every change and weekly** (`.github/workflows/supply-chain.yml`): the audit
  above, pip-audit, OSV-Scanner on `uv.lock`, Trivy on the server image, the pinned PostgreSQL
  and Caddy images and the Dockerfile configuration, and GitHub dependency review on pull
  requests (with Dependabot alerts on the repository).
  CodeQL, Bandit and Gitleaks keep running in their own workflows. / Varreduras a cada mudança.
- **Patched database and proxy images.** The single-file install runs three images we build
  and scan: the server, `audidash-postgres` (`deploy/Dockerfile.postgres`: the official
  PostgreSQL image with the latest Alpine fixes, running as uid 10001 from the start, without
  gosu) and `audidash-proxy` (`deploy/Dockerfile.proxy`: Caddy v2.11.9 rebuilt from source with
  current Go and fixed modules on an up-to-date Alpine, uid 10001). Neither container keeps any
  Linux capability, and each sees only its own secret (`db_secret`, `proxy_secret`). Trivy finds
  no fixable HIGH or CRITICAL issue in any of them; all three are published with SBOM and
  provenance. / Imagens do banco e do proxy corrigidas, sem root.
- **Nothing moves under us.** Every GitHub Action is pinned by commit SHA and every container
  image by digest; `uv.lock` pins every package by hash; the bundled Python and Inno Setup are
  pinned by SHA-256. / Tudo fixado por hash.
- **Verifiable releases.** Release files carry a Sigstore provenance attestation
  (`gh attestation verify <file> --repo n4nd00o/soc-audidashboard`); the release has a CycloneDX
  SBOM of the Python dependencies and the server image an SBOM and provenance in the registry.
  The repository's own OpenSSF Scorecard is published to Code scanning. / Releases verificáveis.
- **Limits.** No scanner proves a library is free of flaws: these checks guarantee no *known*
  vulnerability in the public databases, a checked licence and a measured project health, and
  they block regressions. / Nenhum scanner prova ausência total de falhas.

### Automated attack tests / Testes de ataque automatizados

- **Server-side redaction.** Uploaded runs go through the same redaction as the client before
  anything is stored (findings, reason, warnings, stderr), so an old or faulty client does not
  decide what is stored. The rules recognise common formats of credentials, CPFs, CNPJs, RGs, e-mail
  addresses and phone numbers; a name, an address or an unusual format can still pass. / O servidor
  redige de novo o que recebe, pelos formatos mais comuns; nomes e formatos incomuns podem passar.
- **Bad news is never taken for good news.** A run closes old findings only if it checked everything:
  one with a warning or a partial check, or one older than the data already there, closes nothing. /
  Uma execução incompleta, com aviso ou atrasada não fecha achados.
- **Request size.** Bodies over 256 KB (5 MB for signed-in result uploads) are refused while they
  arrive, before any sign-in check. / Corpos grandes são recusados antes do login.
- **Nothing stays in the browser.** Pages and API answers are `no-store`, htmx keeps no page
  history in `localStorage`, sign-out sends `Clear-Site-Data`; only the theme choice is stored. /
  Nada de sensível fica no navegador.
- **Refused access is audited** (`access.denied`: user, device, address, method and route, never
  the text of the URL; one entry per user and route every 15 minutes) and sign-in entries carry the client address. / Acessos negados ficam na auditoria.
- **Leak test.** An end-to-end test plants fake secrets and personal data (server key, SMTP and
  SSO secrets, webhook token, admin password and TOTP secret, enrolment token, AWS key, CPF) and
  checks that none appears in any dashboard page or header, database row or log line. /
  Teste de vazamento com valores canário.
- **Fuzzing.** Hypothesis fuzzes redaction, invite decoding, plugin manifests, installation and
  login codes and the run upload endpoint (never a 500). / Fuzzing das entradas externas.
- **Static analysis and DAST** (`.github/workflows/code-scanning.yml`): Semgrep (python, fastapi,
  secrets, OWASP Top 10) and hadolint on every change; an authenticated OWASP ZAP full scan and
  testssl.sh against the running single-file install fail on any medium-risk finding not
  justified in `security/dast-allowlist.toml`. / Análise estática e DAST a cada mudança.

### Known server limitations / Limitações conhecidas do servidor

- **Per-process, in-memory rate limiter.** The per-IP login limiter lives in process memory: it
  resets on restart and is not shared between workers/replicas (the per-account lockout is stored
  in the database and is not affected). / O limitador por IP é em memória, por processo.
- **SQLite is development-only.** Concurrency (and the SQL-side lockout/audit-chain guarantees
  under load) is only exercised on PostgreSQL; production configuration requires a database URL
  and the compose stack uses PostgreSQL. / SQLite é só para desenvolvimento.
- **Caddy loads the listener certificates only at start.** A reissued server certificate (or a
  changed `AUDIDASH_API_HOSTS` / `AUDIDASH_DASHBOARD_HOSTS`) takes effect after
  `docker compose up -d --force-recreate server proxy`.
- **Run times are client-reported.** Ingestion rejects `started_at`/`finished_at` before
  2000-01-01 or more than 24 h ahead of the server clock; retention ages runs by the server's
  `received_at`, never by the client clock.
- **`verified.json` cache trust is client-side.** The CLI caches the server's list of verified
  plugin hashes (`plugins list --sync-verified`) locally; whoever can write that file on the
  analyst's machine can alter what the client treats as `verified`. The catalog signature remains
  the root of trust for `official`. / O cache `verified.json` é confiado no cliente.
- **No revocation lists, no HSM/KMS.** Keys live in files/volumes protected by file permissions
  and a passphrase.

## Desktop app / App desktop

> Scope: `packages/audidash-desktop` at `0.8.0-rc.1`. Student project, not audited by third
> parties. / Escopo: app desktop em `0.8.0-rc.1`; projeto estudantil, sem auditoria externa.

- **Same enrolment trust model as the CLI.** The wizard reuses `audidash_core.client.service`:
  with a CA fingerprint the CA is verified **before** the token is sent and the token only goes
  over TLS verified against that CA; without one, the user must explicitly confirm the fingerprint
  shown ("insecure first contact") and the token then goes only over TLS verified against the
  confirmed CA, with the man-in-the-middle risk described above. Replacing an existing identity
  is CLI-only (`audidash enroll --force`). / Mesmo modelo de confiança da CLI: a impressão
  digital é conferida antes do token; sem ela, o usuário confirma explicitamente e o token vai
  por TLS verificado com a CA confirmada.
- **Local history.** The last 50 runs are kept as one JSON file each in `<config dir>/history`
  (directory 0700, files 0600 on POSIX; at most 2 MiB per file). They contain the **sanitized**
  `RunResult` (findings, warnings, stderr already redacted by the runner), the asset name and an
  "uploaded" flag. Credentials a plugin was given are never stored. The files are plain text:
  anyone who can read your profile can read them. "Limpar histórico" deletes them. / O histórico
  guarda só resultados sanitizados, sem credenciais.
- **Log redaction.** `<config dir>/logs/desktop.log` (rotating, 1 MiB x 3, 0600 on POSIX) passes
  every line, including tracebacks, through the project's sanitizer before it is written. The app
  never logs secrets on purpose; the redaction is a pattern-based safety net, with the same
  limits as the sanitizer (see below). / O log passa pelo sanitizador; a redação é por padrões.
- **Interpreter selection.** Python plugins run with a system Python >= 3.12 (configured in
  Settings or detected), validated with `<python> --version` and a 10 s timeout. A frozen app
  never runs plugins with its own executable (`sys.executable` is the app) and never resolves the
  interpreter through the current directory (on Windows the `py` launcher and `PATH` hits inside
  the CWD are rejected), which prevents a planted `python.exe` from being picked up. Without a
  valid Python, Python plugins do not run. (`packages/audidash-core/src/audidash_core/interpreter.py`.)
  / O app nunca executa plugins com o próprio binário.
- **Untrusted plugin data is rendered as plain text.** Plugin output (titles, evidence, source
  code, descriptions) is shown through plain-text Qt widgets or escaped, never as rich text/HTML,
  so a plugin cannot inject markup or links into the UI. The source review flags Unicode
  bidirectional/invisible characters (Trojan Source) and integrity mismatches, and `community`
  plugins require review plus confirmation before running. / Dados de plugins são exibidos como
  texto simples.
- **Unsigned binaries.** The binaries published by the release workflow are **not code-signed or
  notarized**. Verify them against `SHA256SUMS.txt` (published alongside, from the same
  workflow run); a compromised release page could replace both, so for stronger assurance build
  from source. / Os binários não são assinados; confira o `SHA256SUMS.txt`.
- **Known limitations.** The macOS build is Apple Silicon (arm64) only. The tag-triggered release
  workflow (`.github/workflows/release.yml`) has not run on GitHub yet, so its output is
  unverified. GUI tests run headless (`QT_QPA_PLATFORM=offscreen`) only; no test drives a real
  window system or the frozen binaries. On Windows the config dir relies on the profile's default
  ACLs (there is no `chmod`). The preferences store (Qt settings) is not encrypted.
  / Limitações: build macOS só arm64, workflow de release ainda não executado, testes de GUI só
  em modo offscreen.

## Remote execution / Execução remota

> Scope: remote transports, credentials and host keys (`packages/audidash-core`) at `0.8.0-rc.1`.
> Student project, not audited by third parties. / Escopo: transportes remotos, credenciais e
> chaves de host em `0.8.0-rc.1`; projeto estudantil, sem auditoria externa.

The analyst's machine is trusted. The **target** is not: it may be compromised or impersonate
its service. The **server** is trusted only for an asset's name and address, and the local
connection settings pin those. / A máquina do analista é confiável; o alvo não é; o servidor só
informa nome e endereço do ativo.

- **SSH host keys (TOFU).** Keys are checked against the app's own `known_hosts`
  (`<config dir>/known_hosts`, owner-only), never against `~/.ssh`. On first contact the SHA-256
  fingerprint is shown and must be confirmed (the default button is Cancelar). The key is read
  again and must match the confirmed fingerprint before it is stored. The check happens before any
  credential or stdin byte is sent. A **changed** key is refused (`host_key_changed`) with no
  "accept anyway" option; it must be removed with `audidash hostkeys forget` first. `--yes` never
  trusts a host key. TOFU cannot detect a man-in-the-middle on the very first contact, so compare
  the fingerprint with the administrator out of band. / Chaves SSH: TOFU com impressão digital
  confirmada; chave alterada é recusada; `--yes` nunca confia numa chave.
- **Pinned address per asset (malicious server).** `remote set` saves the host and port of each
  asset in the local `remote_targets.json`, which holds no secrets. If the server later reports a
  different address, the run is blocked (`remote_address_changed`) before any connection. A
  compromised server therefore cannot redirect the stored credentials to another host. / Endereço
  fixado por ativo: um servidor comprometido não redireciona as credenciais.
- **Credential storage and minimisation.** Passwords, key passphrases and the key *path* are kept in
  the OS keyring under the service `audidash:<asset-id>`, as `SecretStr` values. With no usable
  keyring the command fails: there is no plaintext fallback. Login secrets (`ssh_password`,
  `ssh_key`, `ssh_key_passphrase`, `winrm_password`) are used only to connect. A plugin receives
  only the names its manifest `credentials` allowlist lists, and never a login secret. Values never
  appear in argv, the environment, the server or logs; output and stderr are scrubbed of the real
  values (raw, base64, JSON and shell-quoted forms). The key is stored by path, not by content.
  / Credenciais só no chaveiro do sistema; o plugin recebe só o que a lista `credentials` permite;
  segredos de login nunca vão ao plugin; nada vai a argv, ambiente, servidor ou log.
- **Stdin protocol: why the payload cannot become code.** The SSH command is the fixed
  `bash --noprofile --norc -c '<prelude>'` (prefixed with `sudo -n` for `privilege: root`). The
  prelude reads exactly one line into `AUDIDASH_PAYLOAD_B64`, which is not exported. It refuses the
  line unless it is pure base64 (the alphabet has no quote, `$`, backtick, backslash, space or
  newline), and only then evaluates the rest of stdin as the plugin script. The payload is never
  evaluated: plugins decode it with `base64 -d`. Nothing from the payload or the script reaches the
  command line, and no file is written on the target. The script bytes are checked against the
  manifest hashes and read once, so what is verified is what is sent. Scripts containing CR or NUL
  are refused. PowerShell has no stdin: the payload is passed as the `-PayloadJson` parameter of the
  script block, never concatenated into the script. The script itself is shell code on the target,
  so its safety rests on the manifest hashes, the catalog signature and your review of `community`
  plugins. / O payload é uma linha base64 validada e nunca executada; o script é verificado pelos
  hashes antes de ser enviado.
- **`sudo -n` is root-equivalent.** `privilege: root` runs the plugin through `sudo -n`, which needs
  a NOPASSWD rule. That rule lets the target's `bash` run anything as root, so it is equivalent to
  root access. The sudo password is never sent or stored. Confirm each root run, and use a
  **dedicated audit account** that is used for nothing else, with its SSH key protected. For a
  stricter setup, point the sudoers rule at a small wrapper that checks the script's SHA-256 before
  running it, instead of allowing `bash` directly. / `sudo -n` com NOPASSWD equivale a root; use uma
  conta de auditoria dedicada.
- **WinRM transport rules.** Only HTTPS is used, and the server certificate must verify: against
  the PEM pinned in the asset's settings, or against the system/certifi bundle. Certificate
  validation cannot be turned off, and the proxy and `REQUESTS_CA_BUNDLE`/`CURL_CA_BUNDLE`
  variables are ignored. Authentication is `negotiate` or `kerberos`; Basic, CredSSP and plain HTTP
  are refused (`winrm_insecure_refused`). `negotiate` may fall back to NTLM, but only inside the
  verified TLS channel. NTLM is weaker than Kerberos, so prefer `kerberos` when the environment
  supports it; on Linux and macOS it needs the optional `gssapi` package, which is not bundled.
  / WinRM só com HTTPS e certificado verificado; Basic e CredSSP recusados; NTLM só dentro do TLS.
- **Out of scope.** A compromised analyst machine or target. A plugin whose hashes match but that
  behaves maliciously: review `community` plugins, since official ones are signed by the
  maintainer's key. A sudoers rule broader than `bash`. Weaknesses in the Kerberos or NTLM
  protocols. Side channels, process memory and the security of the keyring backend. Forged keys
  accepted on first contact without out-of-band confirmation. SSH agent forwarding (never enabled;
  only an explicit ssh-agent login is used). WinRM is tested only with mocks and recorded fixtures,
  **not against a real Windows Server**. / Fora do escopo: máquina comprometida, plugin malicioso
  com hash correto, WinRM ainda sem teste contra Windows Server real.

## Plugin isolation / Isolamento de plugins

A local plugin runs inside an operating-system sandbox that limits what it can **read and
write**. It is not a network or resource sandbox. / Um plugin local roda num isolamento do
sistema que limita o que ele pode **ler e escrever**; rede, CPU e memória ficam de fora.

- **What a plugin can reach.** Its verified copy, the SDK copy and the interpreter (read); its
  own temporary folder (write); the network. It cannot read your files (`~/.ssh`, the audidash
  configuration folder with `device.key` and `token.json`, documents), list your home folder,
  write elsewhere or read the OS keyring. A hostile test plugin (Python, Bash and PowerShell)
  checks this in CI. / O plugin lê a própria cópia, o SDK e o interpretador, escreve só na sua
  pasta temporária e usa a rede; não lê os seus arquivos nem o chaveiro.
- **Windows: AppContainer.** Every run uses the profile `AudiDashboard.PluginSandbox` with the
  `internetClient` and `privateNetworkClientServer` capabilities (internet and local network).
  The run's folders are granted to the profile before the start and are deleted, with the
  grants, when the run ends. Python is started from a copy of its runtime (standard library
  only), made once per interpreter in the user's cache folder (`%LOCALAPPDATA%\audidash\Cache`)
  and readable by the profile, because a Python outside Program Files is usually not readable
  by an AppContainer. The process starts inside the run's kill-on-close Job Object and inherits
  only its three pipes. / No Windows, um AppContainer com rede de internet e local; o Python
  roda de uma cópia do runtime, feita uma vez por interpretador.
- **Windows: loopback.** Windows blocks connections from an AppContainer to this machine
  (127.0.0.1, `::1`). A run whose target is on loopback (such as the lab) uses a second profile,
  `AudiDashboard.PluginSandbox.Loopback`, and is blocked with a clear reason until an
  administrator runs `audidash sandbox allow-loopback` once. Only that profile is exempted:
  plugins aimed at other targets still cannot reach local services (Docker, databases, a local
  audidash server). A plugin aimed at loopback can reach every local service. / Alvos em
  127.0.0.1 usam um perfil próprio, o único liberado (uma vez, como administrador).
- **Linux: bubblewrap, or Landlock.** With a working `bwrap` (install the `bubblewrap`
  package), the plugin runs in new namespaces with a minimal view of the system: `/usr`, a
  short list of `/etc` files (DNS, TLS certificates), the interpreter's installation, the
  run's copies (read-only) and its home (read-write), a private `/proc`, `/dev` and `/tmp`,
  and a cleared environment. Your home, `/run/user` and the D-Bus socket are not there, so
  neither your files nor the keyring are. The interpreter's folder is never one that holds
  your home. Without bubblewrap (or where user namespaces are blocked), Landlock (kernel
  5.13+) restricts the same files, but it cannot block a path socket: the D-Bus session bus,
  and with it the **keyring, stays reachable**. The CLI, the desktop app and Configurações
  then say "isolamento parcial". Ubuntu 24.04 blocks bubblewrap's user namespaces until an
  AppArmor profile allows them (`/etc/apparmor.d/bwrap` with `profile bwrap /usr/bin/bwrap
  flags=(unconfined) { userns, }`, then `sudo apparmor_parser -r /etc/apparmor.d/bwrap`);
  `audidash sandbox status` shows which mechanism is in use. / No Linux, bubblewrap protege arquivos e chaveiro; só com
  Landlock, o chaveiro não fica protegido e o app avisa.
- **macOS: `sandbox-exec`.** A deny-by-default Seatbelt profile: the plugin reads the system,
  the interpreter's installation and the run's copies, writes only its home, may use the
  network and a few lookup services, and never reaches the keychain services. File metadata
  (`stat`) stays readable everywhere, but not contents or folder listings. Apple marks
  `sandbox-exec` as deprecated; without it, the no-isolation policy applies. / No macOS, um
  perfil do `sandbox-exec` que nega tudo por padrão e o chaveiro.
- **No isolation available.** Where no backend works (no bubblewrap and no Landlock on Linux,
  no `sandbox-exec` on macOS) and for a runtime the sandbox cannot start (Git Bash on
  Windows), `community` plugins are **blocked**
  (`sandbox_unavailable`). `official` and `verified` plugins run as your user, with a clear
  warning in the CLI and in the desktop app; `RunResult.sandboxed` records it. `audidash
  sandbox status` and Configurações show the state. / Sem isolamento, plugins `community` são
  bloqueados; `official` e `verified` rodam com aviso.
- **Limits.** The network stays open, so a hostile plugin can still send what it can read in
  its own run (its payload, including cloud tokens) anywhere. CPU and memory are not limited
  beyond the timeout. On Windows the profile's own folder under `%LOCALAPPDATA%\Packages` is
  writable by every run, so one run can leave data for a later one. On Windows a contained
  plugin may be denied the `NUL` device. A flaw in the operating system's
  sandbox is out of scope. / Limites: rede aberta, sem limite de CPU e memória, a pasta do
  perfil é compartilhada entre execuções, e falhas do próprio sistema ficam fora do escopo.

## Cloud audits / Auditoria de nuvem

> Scope: cloud connections, the token broker and the 13 `cloud_api` plugins at `0.8.0-rc.1`.
> Student project, not audited by third parties, **not tested against real cloud accounts**
> (AWS with `moto`, Azure and GCP with recorded answers). / Escopo: conexões de nuvem, broker de
> tokens e plugins de nuvem em `0.8.0-rc.1`; sem teste em contas reais.

The analyst's machine is trusted. The **server** is trusted only for an asset's name, type and
address. A **plugin** is trusted according to its tier, which comes from the signed catalog.
/ A máquina do analista é confiável; o servidor só informa nome, tipo e endereço do ativo.

- **Pinned account.** `cloud set` (or "Conexão de nuvem…") pins the account, subscription or
  project id of the asset in the local `cloud_targets.json`. A run is blocked if the server later
  reports another address. Changing the pin needs an interactive confirmation that shows the old
  and the new id; `--yes` is not enough. / A conta é fixada; trocar exige confirmação interativa.
- **Token broker.** Long-lived secrets stay in the OS keyring. Before each run the broker exchanges
  them for short-lived tokens (AWS STS, Entra ID, Google OAuth) and checks that they belong to the
  pinned account; otherwise nothing runs. The run's timeout is cut so it ends before the tokens
  expire. / Segredos longos ficam no chaveiro; o plugin recebe só tokens temporários conferidos.
- **What "never receives the key" means.** The long-lived key is never put in the plugin's payload,
  and the [plugin sandbox](#plugin-isolation--isolamento-de-plugins) keeps it from reading the
  keyring or your files. Where there is no sandbox, an `official` or `verified` plugin runs as
  your user and could reach them by other means. The other controls are the catalog tier, your
  review of `community` plugins and the per-token consent. / O plugin não recebe a chave pelo
  payload, e o isolamento o impede de ler o chaveiro; sem isolamento, só plugins `official` e
  `verified` rodam, como o seu usuário.
- **A token reaches whatever the identity reaches**, not only the pinned account. The pin decides
  which account is verified and audited. Use an identity that can **only read**: it is the real
  boundary. / O token vale para tudo o que a identidade alcança; use uma identidade só de leitura.
- **Read-only gate.** The SDK refuses any AWS action other than `Get*`, `List*`, `Describe*` and
  `GenerateCredentialReport`, and Azure and GCP calls are GETs or a short list of read-only
  queries. The only other AWS calls are the three STS calls of the token broker (`AssumeRole`,
  `GetSessionToken`, `GetCallerIdentity`) through `aws_query`; a plugin that imports it is caught
  only by the static scan of the bundled plugins. This stops mistakes, not a hostile plugin, and
  it does not stop reads of secrets such as `GetSecretValue`. / A trava do SDK evita erros, não
  contém um plugin malicioso.
- **Consent.** `official` and `verified` plugins receive the tokens they declare. A `community`
  plugin receives a token only after you allow it, one by one, in a terminal or the desktop dialog;
  `--yes` never allows it. / Plugins da comunidade precisam do seu consentimento por token.
- **Personal data.** Users named by e-mail are masked (`j***@domain`) and keyed by an object id or a
  digest; the sanitizer also redacts non-ASCII e-mails and removes control and invisible
  characters. / E-mails de usuários são mascarados.
- **Partial checks.** A failed region, bucket or account becomes an informational
  `*-PARTIAL-CHECK` finding. While a run reports one, the server does not auto-resolve the plugin's
  other findings on that asset, so a temporary failure cannot close a real problem. / Uma execução
  parcial não fecha achados sozinha.
- **Out of scope.** A compromised analyst machine; a malicious plugin (see above); permissions
  wider than read-only; the account-level S3 public access block; GovCloud and China; GCP
  hierarchical and network firewall policies. / Fora do escopo: máquina comprometida, plugin
  malicioso, permissões além de leitura, bloqueio público do S3 no nível da conta, GovCloud e
  China, políticas de firewall hierárquicas e de rede do GCP.

## Known limitations / Limitações conhecidas

- **Windows spawn race (unisolated runs only).** A contained plugin starts inside its Job
  Object. An unisolated one (`official` or `verified` where the sandbox cannot run it) is
  assigned to it just after the start; a plugin that spawns children immediately could escape
  the kill-on-close guarantee in that window. / Só sem isolamento há uma janela curta entre
  criar o processo do plugin e associá-lo ao Job Object no Windows.
- **POSIX `setsid()` escape.** On POSIX the whole process group is killed with `killpg`, but a
  child that calls `setsid()` leaves the group and survives. / Em POSIX, um filho que chama
  `setsid()` escapa do `killpg`.
- **Port-scan budget vs. runner timeout.** A `budget_s` above roughly 295 s for the
  `network-port-scan` plugin can exceed the runner's 300 s timeout, so the run is killed
  instead of finishing with a budget warning. / Um `budget_s` acima de ~295 s pode estourar o
  tempo limite de 300 s do executor.
- **Pattern-based redaction.** Redaction covers `title`, `evidence`, `recommendation`,
  `references`, `item_key`, `warnings` and `stderr` (a finding's `target` is always replaced by
  the run's target). It is regex-based: secret shapes it does not know (e.g. an arbitrary
  password in free text without a `password=`-style key) can still pass. / A sanitização é
  baseada em padrões e pode não detectar todo segredo.
- **Official trust requires the maintainer's key.** The Ed25519 public key must be placed at
  `packages/audidash-core/src/audidash_core/keys/catalog.pub` by the maintainer (done for the bundled plugins). The matching private key is kept offline by
  the maintainer; if it is lost, a new key must be issued and the catalog re-signed (done in
  `0.5.0-alpha.1` and again after `0.7.0-alpha.1`, because the key could not be found; older releases
  still trust the key they were built with). See
  [docs/plugins.md](docs/plugins.md#níveis-de-confiança). / A chave privada fica offline com o
  mantenedor.
