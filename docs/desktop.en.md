# Desktop app guide

> Student project, version `0.3.0-alpha.1`. Only use it on systems you own or are explicitly
> authorized to audit. Português: [desktop.md](desktop.md).

The desktop app (PySide6) does what the `audidash` CLI does with a graphical interface and shares
its client (`audidash_core.client.service`), configuration and device certificate: whatever you
enrol in the CLI works in the app and vice versa. The interface itself is in Portuguese; button
names below are quoted as they appear.

## Install and run

- **Prebuilt binary**: download the file for your OS from the Releases page, check its hash with
  `SHA256SUMS.txt` and extract it. Binaries are **unsigned** (see
  [Troubleshooting](#troubleshooting)).
- **From source**: `uv sync` then `uv run audidash-desktop`. `--version` prints the version and
  exits.

## First steps

1. Open **Conta › Configurações** (Account › Settings).
2. **Plugins directory**: the app already uses the bundled plugins (binary) or the repository's
   (development). To use another folder, "Escolher diretório de plugins…".
3. **Python**: Python plugins need a **system Python 3.12 or newer**; the app never runs plugins
   with its own executable. Use "Detectar" or "Escolher…", then "Validar e salvar" (the app runs
   `<python> --version` and requires 3.12+). Without a valid Python the Run page says so and only
   lets you run non-Python plugins.
4. **Theme**: light or dark.

Without a server you can still browse the **Catalog** and run plugins locally; uploading needs
enrolment and login.

## Catalog and plugin review

The **Catalog** lists plugins with their trust tier (`official`, `verified`, `community`), which
comes from the signed catalog and never from the plugin's manifest. The review shows the plugin's
source code. Two warnings are highlighted:

- **Hidden Unicode characters** (Trojan Source): bidirectional-control or invisible characters
  that make code look different from what it executes.
- **Integrity**: a file's hash does not match the manifest.

`community` plugins only run after you review the source and confirm. Review before running: the
plugin runs with your permissions.

## Enrolling the device (wizard)

In **Conta › Cadastrar dispositivo…** enter the dashboard URL (`:8443`), the API URL
(`:9443`), a device name, the enrolment token (single-use, created by an administrator) and,
preferably, the **CA SHA-256 fingerprint** an administrator gets with
`audidash-server show-ca-fingerprint`.

- **With a fingerprint** (recommended): the app downloads the server CA, compares the SHA-256 and,
  on mismatch, **stops before sending the token** ("possible interception"). On a match, the
  token only travels over TLS verified against that CA.
- **Without a fingerprint** (insecure first contact): the app shows the fingerprint it received
  and requires you to tick a confirmation that you checked it with the administrator. If nobody
  compares it, a network attacker during the first contact can capture the token and enrol their
  own device in your place. Use it only on a network you control.

Afterwards the device key, certificate and CA are stored in the config folder.

## Login

**Conta › Entrar…**: username, password and the 6-digit TOTP code. Session status shows in
Account ("Sessão expirada ou não iniciada — faça login" when you need to sign in again). After
login, "Sincronizar plugins verificados" refreshes the server's list of `verified` hashes.

## Running and cancelling

1. On **Executar** (Run), pick the plugin, the target (server asset or typed) and parameters.
2. The app shows the plugin's **permissions** and asks for confirmation; for `community` plugins
   the source review comes first.
3. "Executar" starts; "Cancelar" stops the plugin and all its child processes.
4. Tick "Enviar ao servidor" to upload the result (needs login).

Credentials a plugin asks for are used for that run only and never reach the history.

## Results, history and export

**Resultados** (Results) lists the **last 50 runs** with score and findings (already sanitized).
"Exportar JSON" writes the result to a file you choose; "Reenviar" retries the upload (and marks
the run as uploaded); "Limpar histórico" deletes the local files.

## Where files live

Config folder (`audidash` under `%LOCALAPPDATA%` on Windows, `~/.config` on Linux,
`~/Library/Application Support` on macOS), restricted to your user (on POSIX; on Windows the
profile folder's permissions apply):

| File | Contents |
|---|---|
| `device.key`, `device.crt`, `ca.crt` | Device private key, certificate and pinned CA |
| `token.json` | Session token (expires) |
| `verified.json` | Cache of verified-plugin hashes |
| `history/` | One run per JSON file (no credentials) |
| `logs/desktop.log` | Rotating log (1 MiB x 3), redacted |

Preferences (plugins directory, Python, theme) live in the system's Qt settings store.

## Troubleshooting

- **Python not found / only non-Python plugins**: install Python 3.12+ and use Conta ›
  Configurações › Detectar/Escolher. Older Pythons are rejected.
- **Session expired**: sign in again (tokens and sessions are short-lived).
- **Fingerprint mismatch**: the token was not sent. Confirm the value with the administrator; if
  it still differs, do not proceed (possible interception or a different server).
- **SmartScreen (Windows)**: "More info" › "Run anyway", after checking the hash.
- **Gatekeeper (macOS, Apple Silicon only)**: right-click › Open, or
  `xattr -dr com.apple.quarantine <folder>`.
- Logs: `logs/desktop.log` in the config folder (secrets are redacted, but review before sharing).
