# Desktop app guide

> Student project, version `0.3.0-alpha.1`. Only use it on systems you own or are explicitly
> authorized to audit. Português: [desktop.md](desktop.md).

The desktop app (PySide6) does what the `audidash` CLI does with a graphical interface and shares
its client (`audidash_core.client.service`), configuration and device certificate: whatever you
enrol in the CLI works in the app and vice versa. The interface itself is in Portuguese; button
names below are quoted as they appear.

## Install and run

Minimum requirements for the binaries: **Windows 10+** (x64), **macOS 14+ on Apple Silicon** and
**Linux with glibc >= 2.35** (Ubuntu 22.04 or newer, x64).

- **Prebuilt binary**: download the file for your OS from the Releases page, check its hash with
  `SHA256SUMS.txt` and extract it. Binaries are **unsigned** (see
  [Troubleshooting](#troubleshooting)).
- **From source**: `uv sync` then `uv run audidash-desktop`. `--version` prints the version and
  exits (on Linux and macOS). On Windows the app is a windowed program without a console (both the
  release `.exe` and the command `uv` installs): there `--version` prints nothing and just exits
  with code 0.

## First steps

1. Open **Conta › Configurações** (Account › Settings).
2. **Plugins directory**: the app already uses the bundled plugins (binary) or the repository's
   (development). To use another folder, "Escolher diretório de plugins…".
3. **Python**: Python plugins need a **system Python 3.12 or newer**; the app never runs plugins
   with its own executable. "Detectar" searches the PATH (`python3`, `python`) and, on Windows,
   the `py` launcher (the newest Python 3, then the other installs); "Escolher…" opens a file
   picker; you can also type the full (absolute) path and click "Validar e salvar". In every case
   the path is validated (the app runs `<python> --version` and requires 3.12+) before it is
   saved. Without a valid Python the Run page says so and only lets you run non-Python plugins.
   - **macOS**: an app opened from Finder gets a minimal PATH, and Apple's `/usr/bin/python3` is
     only a stub for the command line tools. Set the path manually with "Escolher…" (for example
     `/opt/homebrew/bin/python3`, or the python.org Python at
     `/Library/Frameworks/Python.framework/Versions/3.12/bin/python3`).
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

The view shows at most 512 KiB per file; a larger file is shown **truncated** ("truncado na
visualização"). For `official`/`verified` plugins that is only a notice (full integrity is checked
before running); a `community` plugin with a file over that limit cannot be fully reviewed and is
therefore not run.

`community` plugins only run after you review the source and confirm. Review before running: the
plugin runs with your permissions.

## Enrolling the device (wizard)

**Conta › Cadastrar dispositivo…** opens a two-step wizard:

1. **Verify the server**: enter the dashboard URL (`:8443`), the API URL (`:9443`), a device name
   and, preferably, the **CA SHA-256 fingerprint** an administrator gets with
   `audidash-server show-ca-fingerprint`. The app downloads the server CA (a public certificate;
   no secret is sent) and checks it.
2. **Token**: only after that check does the app ask for the enrolment token (single-use, created
   by an administrator) and enrol the device.

- **With a fingerprint** (recommended): on a CA SHA-256 mismatch the app **stops before sending
  the token** ("possible interception"). On a match, the token only travels over TLS verified
  against that CA.
- **Without a fingerprint** (insecure first contact): the app shows the fingerprint it received
  and requires you to tick a confirmation that you checked it with the administrator. The token
  then travels over TLS verified against **the CA you confirmed** (trust on first use). If nobody
  really compares it and the CA shown belongs to a network attacker, they can capture the token
  and enrol their own device in your place. Use it only on a network you control.

Afterwards the device key, certificate and CA are stored in the config folder. Once the device is
enrolled the button is disabled: to replace the identity use the CLI (`audidash enroll --force`).

## Login

**Conta › Entrar…**: username, password and the 6-digit TOTP code. Session status shows in
Account ("Sessão expirada ou não iniciada — faça login" when you need to sign in again). After
login, "Sincronizar plugins verificados" refreshes the server's list of `verified` hashes.

## Running and cancelling

1. On **Executar** (Run), pick the plugin, the target (server asset or typed) and parameters.
2. The app shows the plugin's **permissions** and asks for confirmation; for `community` plugins
   the source review comes first.
3. "Executar…" opens that confirmation, whose "Executar" button starts the plugin; "Cancelar"
   stops the plugin and all its child processes.
4. Tick "Enviar ao servidor" to upload the result (needs login).

## Results, history and export

**Resultados** (Results) lists the **last 50 runs** with score and findings (already sanitized).
"Exportar JSON" writes the result to a file you choose; "Reenviar" retries the upload (only when
the run's target is the asset's address or name; it marks the run as uploaded); "Limpar
histórico" deletes the local files.

## Where files live

Config folder (`%LOCALAPPDATA%\audidash\audidash` on Windows, `~/.config/audidash` on Linux,
`~/Library/Application Support/audidash` on macOS), restricted to your user (on POSIX; on Windows
the profile folder's permissions apply):

| File | Contents |
|---|---|
| `device.key`, `device.crt`, `ca.crt` | Device private key, certificate and pinned CA |
| `server.json` | Dashboard and API URLs and the device ID |
| `token.json` | Session token (expires) |
| `verified.json` | Cache of verified-plugin hashes |
| `history/` | One run per JSON file |
| `logs/desktop.log` | Rotating log (1 MiB x 3), redacted |

Preferences (plugins directory, Python, theme) live in the system's Qt settings store.

## Troubleshooting

- **Python not found / only non-Python plugins**: install Python 3.12+ and use Conta ›
  Configurações › "Detectar" or "Escolher…". Older Pythons are rejected. On macOS, set the path
  manually (see [First steps](#first-steps)).
- **Linux: the app does not start and mentions the `xcb` plugin**: install the missing library
  with `sudo apt install libxcb-cursor0`.
- **Session expired**: sign in again (tokens and sessions are short-lived).
- **Fingerprint mismatch**: the token was not sent. Confirm the value with the administrator; if
  it still differs, do not proceed (possible interception or a different server).
- **SmartScreen (Windows)**: "More info" › "Run anyway", after checking the hash.
- **Gatekeeper (macOS, Apple Silicon only)**: right-click › Open, or
  `xattr -dr com.apple.quarantine <folder>`.
- Logs: `logs/desktop.log` in the config folder (secrets are redacted, but review before sharing).
