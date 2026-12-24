# Desktop app guide

> Student project, version `0.7.0-alpha.1`. Only use it on systems you own or are explicitly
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

**Conta › Cadastrar dispositivo…** opens a two-step wizard.

**Easiest: an invite.** In the dashboard an administrator opens **Dispositivos**, types the
computer's name and clicks **Gerar token**; the page shows an **invite** (text starting with
`audidash-invite:v1:`). Paste it in the wizard's **Convite** field and click **Usar convite**:
addresses, name, CA fingerprint and token are filled in. Then **Verificar servidor** ›
**Avançar** › **Cadastrar**. The invite is valid for 24 hours, once; treat it like a password.

Without an invite, fill the fields by hand:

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

## Remote targets (SSH and WinRM) and credentials

Plugins with `execution: remote` run **on the target**: the script goes over SSH (Linux assets, Bash
plugins) or WinRM/PSRP (Windows assets, PowerShell plugins), and nothing is written to the target's
disk. The target is the **server's asset** chosen in Run (you must be logged in). Each asset needs
its connection configured once, under **Targets**:

1. **Conexão remota…** (Remote connection): choose SSH or WinRM, the user and the port (default 22
   for SSH, 5986 for WinRM). There is an option "Usar o agente SSH" (use the SSH agent) and, for
   WinRM, the authentication ("Negotiate (Kerberos ou NTLM)" or "Somente Kerberos") and, if needed,
   a CA certificate in PEM ("Escolher arquivo de CA…"). The host is **pinned** when you save: if
   the server changes the asset's address, the run is blocked until you save the connection again.
   No password is kept in this window.
2. **Credenciais…** (Credentials): store the login secret in the OS keyring, as "Senha SSH",
   "Arquivo de chave SSH (caminho)", "Senha da chave SSH" or "Senha WinRM" (the labels are in
   Portuguese). The value field is masked and values are never shown again; "Excluir" removes a
   name. Without a usable keyring the save fails: there is no plaintext fallback.
3. **Chave de host desconhecida** (Unknown host key, first SSH contact): the window shows the host,
   port, type and SHA-256 fingerprint in selectable text. Compare it with the target's administrator.
   The default button is **Cancelar** (Cancel). Only **Confiar e continuar** (Trust and continue)
   stores the key, after reading it again from the target and matching the same fingerprint, and
   then repeats the run once.
4. **The host key changed**: the window shows the expected and the received key, with no trust
   button. Nothing was sent to the target. If the change is legitimate, remove the old key under
   **Configurações › Chaves de host conhecidas** (Settings › Known host keys) and run again.
5. **Root plugins** (`privilege: root`) run with `sudo -n` on the target, which is root-equivalent.
   Before the usual review, **Executar como root** (Run as root) appears; it is the only answer that
   confirms the run. Use a dedicated audit account on the target (see [SECURITY.md](../SECURITY.md)).

Under **Configurações › Chaves de host conhecidas** (Settings › Known host keys) you see the keys you
trusted (host, port, fingerprint). You can remove them one at a time or "Limpar todas" (Clear all),
which asks for confirmation.

The remote plugins are wave 1 (6 Linux, 5 Windows). They are in the signed
catalog and show as `official`.

## Cloud accounts (AWS, Azure and GCP)

Cloud plugins (`connection: cloud_api`) run on your machine against a **server asset** of type
`aws`, `azure` or `gcp`, whose address is the account id, the subscription GUID or the project id.
On **Alvos**, for each asset:

1. **Conexão de nuvem…** shows the provider and the **pinned id**, as selectable text. On AWS you
   pick the regions. On save the app fetches the asset again from the server; if the address or the
   type changed, the dialog shows the new value and asks for a second click on Salvar. Changing an
   already pinned account opens a confirmation with the old and the new id, with **Cancelar** as
   the default.
2. **Credenciais…**: the names follow the asset's provider. Only values that are not secret (role
   ARN, directory and application ids) and file paths (the GCP service account key, picked with
   "Escolher arquivo…") are visible. The form is locked while the value is being stored.
3. **Executar**: `official` and `verified` plugins receive the tokens they declare. A `community`
   plugin opens the **Credenciais de nuvem** dialog, with one box per token, all unticked, and
   **Cancelar** as the default; "Permitir e executar" is enabled only once a box is ticked. The
   dialog explains that a token reaches whatever the identity reaches and that the sandbox protects
   your files, not the cloud: the plugin gets the token even when isolated.

Use a read-only identity for auditing. Step by step per provider in the
[README](../README.en.md#cloud-audits).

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
| `known_hosts` | SSH keys you trusted (the app's own, not `~/.ssh`); 0600 on POSIX |
| `remote_targets.json` | Remote connection of each asset (pinned host, user, port); no secrets |
| `cloud_targets.json` | Pinned cloud account of each asset (provider, id, regions); no secrets |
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
- **"Chaveiro do sistema indisponível ou bloqueado" (OS keyring unavailable or locked)**: on Linux,
  install and unlock a secret service (for example GNOME Keyring or KWallet). There is no plaintext
  fallback.
- **"Endereço do ativo mudou" (the asset's address changed)**: the server reports another address
  for the asset. Check it and save the remote connection again.
- **"Autenticação recusada" (auth refused) / "Não foi possível conectar" (cannot connect)**: check the
  user, port and credential under Targets. Secrets are never shown; store them again under
  Credenciais… if needed.
- **SmartScreen (Windows)**: "More info" › "Run anyway", after checking the hash.
- **Gatekeeper (macOS, Apple Silicon only)**: the app does not open from inside the `.dmg`. Copy and
  release it, in Terminal: `cp -R "/Volumes/SOC AudiDashboard" ~/AudiDashboard`, then
  `xattr -dr com.apple.quarantine ~/AudiDashboard`, and open `~/AudiDashboard/audidash-desktop`.
- Logs: `logs/desktop.log` in the config folder (secrets are redacted, but review before sharing).
