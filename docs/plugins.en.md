# Writing plugins (English)

[Versão em português](plugins.md)

SOC AudiDashboard is a student portfolio project. Use plugins **only on infrastructure you are authorized to audit**. The project is aligned with (not certified for) ISO 27001/27002 and LGPD.

A plugin is a small program that receives a target on stdin, checks it, and prints findings as JSON on stdout. Plugins can be written in Python, PowerShell or Bash.

## Directory layout

```
plugins/
  my-plugin/
    plugin.yaml      # manifest (required)
    run.py           # entrypoint (any file listed in `files`)
    helpers/...      # optional extra modules (importable by the entrypoint), must be listed in `files`
```

Every file the plugin needs must be listed in `files` with its sha256 hash. The runner copies the files to a temporary directory, verifies the hashes of the copy and only then runs it.

## `plugin.yaml` reference

| Field | Type | Rules |
|---|---|---|
| `id` | string | `^[a-z0-9][a-z0-9-]{2,63}$` |
| `name` | string | non-empty |
| `version` | string | SemVer (`0.1.0`) |
| `author` | string | non-empty |
| `license` | string | non-empty (e.g. `Apache-2.0`) |
| `description` | string | non-empty |
| `runtime` | enum | `python`, `powershell` or `bash` |
| `execution` | enum | `local` or `remote`. See the "Remote plugins" section. |
| `entrypoint` | string | relative POSIX path (no `..`, no drive, no `\`), must be listed in `files` |
| `files` | map | relative path -> sha256 hex (64 lowercase chars) |
| `targets` | list | at least one of `linux`, `windows`, `aws`, `azure`, `gcp`, `m365`, `network`, `web`, `local` |
| `connection` | enum | `ssh`, `winrm`, `cloud_api`, `network`, `local` |
| `permissions` | list | at least one entry describing what the plugin needs (e.g. `read-only`) |
| `references` | list | optional links (standards, docs) |
| `parameters` | map | optional; each key maps to `{type, default, description}` with `type` one of `string`, `integer`, `boolean`, `list` |

Unknown fields are rejected. There is **no** `trust` field (see trust tiers below).

```yaml
id: demo-plugin
name: Demo plugin
version: 0.1.0
author: Your Name
license: Apache-2.0
description: Example plugin
runtime: python
execution: local
entrypoint: run.py
files:
  run.py: "<sha256 of run.py>"
targets: [local]
connection: local
permissions: [read-only]
parameters:
  max_items:
    type: integer
    default: 10
    description: Maximum items to check
```

## Input (stdin)

The plugin receives a single JSON object on stdin:

```json
{
  "target": "host-01",
  "target_type": "linux",
  "parameters": {"max_items": 10},
  "credentials": {"password": "..."}
}
```

`credentials` is empty when the plugin needs none. Credentials are delivered **only** through stdin: never argv, never environment variables.

## Output (stdout)

Print exactly one JSON object and nothing else on stdout:

```json
{
  "findings": [
    {
      "id": "DEMO-1",
      "title": "Short title",
      "severity": "medium",
      "category": "misconfiguration",
      "target": "host-01",
      "evidence": "what was observed",
      "recommendation": "how to fix it",
      "references": ["https://example.org/doc"],
      "item_key": "optional-stable-key"
    }
  ],
  "warnings": ["checks that could not run"]
}
```

| Field | Rules |
|---|---|
| `id` | `^[A-Z0-9][A-Z0-9_-]{1,63}$` |
| `title` | 1 to 200 characters |
| `severity` | `info`, `low`, `medium`, `high`, `critical` |
| `category` | `misconfiguration`, `vulnerability`, `suspicious`, `compliance` |
| `target` | the audited target (copy it from the input) |
| `evidence`, `recommendation` | text |
| `references` | list of strings (max 50, each max 200 chars) |
| `item_key` | optional, max 255 chars; distinguishes several findings with the same `id` on one target (e.g. a file path) |

Invalid output makes the run fail. Evidence is sanitized (secret-like strings redacted) and size-capped by the runner; `references` and `item_key` are redacted too (a redacted `item_key` adds a run warning), and each finding's `target` is set to the run's target. Use stderr for diagnostics; exit with a non-zero code on fatal errors.

The runner runs plugins with a clean environment, a temporary working directory, a timeout and a stdout size limit.

## Example: Python (with the SDK)

`audidash_sdk` is standard-library only and is made importable by the runner. Python plugins run with `-I -S`: **only the standard library and `audidash_sdk` are importable** (not `audidash_core`, `pydantic`, etc.).

```python
from typing import Any

from audidash_sdk import Reporter, run


def main(data: dict[str, Any], report: Reporter) -> None:
    limit = int(data["parameters"].get("max_items", 10))
    if limit > 5:
        report.add(
            id="DEMO-1",
            title="Limit above recommended value",
            severity="low",
            category="compliance",
            evidence=f"max_items={limit}",
            recommendation="Use 5 or fewer.",
        )
    report.warn("example warning")


run(main)
```

SDK API: `read_input() -> dict`, `Reporter.add(id, title, severity, category, evidence="", recommendation="", references=None, item_key=None)` (raises `ValueError` for an unknown severity or category), `Reporter.warn(msg)`, `Reporter.emit()`, `run(main)`. `run` fills `target` from the input, prints the JSON, and on an uncaught exception prints `Type: message` to stderr and exits with code 1.

## Example: PowerShell

PowerShell and Bash plugins print the JSON themselves. Use `execution: local` for now.

```powershell
$payload = [Console]::In.ReadToEnd() | ConvertFrom-Json
$findings = @()
if ($payload.target -eq 'host-01') {
    $findings += @{
        id = 'DEMO-PS-1'; title = 'Example finding'; severity = 'info'
        category = 'compliance'; target = $payload.target
        evidence = 'demo'; recommendation = 'none'
        references = @(); item_key = $null
    }
}
$out = [ordered]@{ findings = @($findings); warnings = @() }
ConvertTo-Json -InputObject $out -Depth 5 -Compress
```

`ConvertTo-Json -InputObject` keeps `findings` an array even with a single element.

## Example: Bash

```bash
#!/usr/bin/env bash
set -euo pipefail
payload="$(cat)"
target="$(printf '%s' "$payload" | python3 -c 'import json,sys; print(json.load(sys.stdin)["target"])')"
printf '{"findings":[{"id":"DEMO-SH-1","title":"Example finding","severity":"info","category":"compliance","target":"%s","evidence":"demo","recommendation":"none","references":[],"item_key":null}],"warnings":[]}\n' "$target"
```

Be careful when interpolating input into JSON by hand; prefer a tool that escapes (`jq`, `python3`).

## Remote plugins (`execution: remote`)

The script **runs on the target**, sent over the session's stdin, and is never written to disk. Accepted combinations: `connection: ssh` with `runtime: bash`, or `connection: winrm` with `runtime: powershell`. Reference:

- **Bash (SSH):** the runner executes `[sudo -n ]bash --noprofile --norc -c '<fixed prelude>'`. Stdin is one line with the base64 payload, followed by the script. Inside the script the payload is in `$AUDIDASH_PAYLOAD_B64` (decode it with `printf %s "$AUDIDASH_PAYLOAD_B64" | base64 -d`). Write **one** JSON document to stdout and exit with status 0. The script must not contain CR or NUL bytes.
- **PowerShell (WinRM):** the script starts with `param([string]$PayloadJson)` (the JSON arrives as an argument, never concatenated into the script text) and writes its JSON with `Write-Output`.
- **`privilege: user|root`** (default `user`): `root` is valid for SSH only and uses `sudo -n`, so it needs `NOPASSWD`. The sudo password is never sent or stored. Without privilege, degrade to an `info` finding "verificação parcial (sem privilégio)" instead of failing.
  - **Security note:** `privilege: root` needs a NOPASSWD sudo rule for `bash`, and a rule for `bash -c` is **root-equivalent** (it can run any command as root). Recommend it only for dedicated audit accounts, used for nothing else, whose key is protected. For stricter setups, point the sudoers rule at a small wrapper that checks the sha256 of the pinned script (the `files:` hash of the manifest) before running it, instead of allowing `bash` directly.
- **`credentials`:** names of stored credentials the plugin may receive in its payload (default empty). The login secrets (`ssh_password`, `ssh_key`, `ssh_key_passphrase`, `winrm_password`) never reach a plugin.
- Only read the target's state, never change it. The `linux-*` and `windows-*` plugins in `plugins/` are complete examples, tested on recorded outputs in `plugins/tests/fixtures/`.

### Manifest fields for remote execution

| Field | Values | Rule |
|---|---|---|
| `execution` | `local` (default) or `remote` | `remote` requires one of the accepted pairs below |
| `connection` | `ssh` or `winrm` | `ssh` with `runtime: bash`; `winrm` with `runtime: powershell` |
| `privilege` | `user` (default) or `root` | `root` only with `ssh`, through `sudo -n`; the user confirms first |
| `credentials` | list of names (default empty) | Only the listed names go in the payload; the login names are reserved |

```yaml
execution: remote
connection: ssh
runtime: bash
privilege: user
credentials: []
```

The wave 1 plugins request no stored credentials (`credentials: []`). A plugin that needs a secret
lists its name; the value arrives in the payload's `credentials` object, keyed by name.

### Bash (SSH): the SDK and `ad_finding`

Every Bash plugin starts with the shell SDK block, between `# ---- audidash shell SDK` and
`# ---- end of the shell SDK ----`. The test `test_shell_sdk_is_identical_in_every_plugin` requires
the block to be identical in all of them. Emit each finding with the `ad_finding` function:

```bash
ad_finding LNX-SSH-WEAK-MACS low misconfiguration "SSH habilita MACs fracos" \
  "Weak MACs enabled: $WEAK_MACS" \
  "Restrinja MACs aos algoritmos hmac-sha2." "$REFS"
```

Arguments, in order: `id`, `severity` (`info`, `low`, `medium`, `high` or `critical`), `category`,
`title`, `evidence`, `recommendation`, `refs` (separated by `|`) and, optionally, the `item_key`.
Titles and recommendations are script constants; evidence and `item_key` come from the target and
are reduced to printable ASCII. `ad_partial` emits the `info` finding "Verificação parcial (sem
privilégio)", and `ad_done` writes the final JSON. There is no function named `emit_finding`.

### PowerShell (WinRM): `param([string]$PayloadJson)`

The script starts with `param([string]$PayloadJson)` and writes one JSON document with
`Write-Output`. As in Bash, the SDK block (between `# ---- audidash PowerShell SDK` and
`# ---- end of the PowerShell SDK ----`) is checked by a test. The JSON arrives as a parameter of the
PSRP call and is never concatenated into the script text. Use `$null = $PayloadJson` if the plugin
does not need the payload, to avoid an unused-variable warning.

### Test fixtures (tests only)

Plugins read recorded command output instead of the system when a test harness asks for it:

- **Bash:** `AUDIDASH_FIXTURE_MODE=1` and `AUDIDASH_FIXTURE_ROOT=<directory>`. With the mode on, the
  files read are looked up under `AUDIDASH_FIXTURE_ROOT` instead of `/`. `plugins/tests/bash_harness.py`
  sets both; in a normal run the mode is unset and the hook is inert.
- **PowerShell:** `AUDIDASH_FIXTURE_MODE=1` and `AUDIDASH_FIXTURE_DATA=<directory>` (used by
  `plugins/tests/windows/run-fixtures.ps1`). The directory holds the recorded collector data under
  `plugins/tests/fixtures/windows/`.

These hooks only take effect with `AUDIDASH_FIXTURE_MODE=1`, which only the test harnesses set.
Never set them for real use.

### Wave 1 plugins

| Plugin | Platform | Connection, privilege | References (CIS and ISO 27002:2022) |
|---|---|---|---|
| `linux-ssh-hardening` | Linux | ssh, user | CIS 5.2; 8.5, 8.9 |
| `linux-accounts-sudoers` | Linux | ssh, root | CIS 5.4, 6.2; 5.18, 8.2 |
| `linux-pending-updates` | Linux | ssh, user | CIS 1.9; 8.8 |
| `linux-listening-services` | Linux | ssh, user | CIS 2.2; 8.9, 8.20 |
| `linux-sensitive-file-perms` | Linux | ssh, user | CIS 6.1; 5.15, 8.3 |
| `linux-firewall` | Linux | ssh, root | CIS 3.5; 8.20, 8.22 |
| `windows-password-lockout-policy` | Windows | winrm, user | CIS 1.1, 1.2; 5.17, 8.5 |
| `windows-local-admins` | Windows | winrm, user | CIS 2.2; 5.18, 8.2 |
| `windows-defender-firewall` | Windows | winrm, user | CIS 9; 8.20, 8.22 |
| `windows-pending-updates` | Windows | winrm, user | CIS 18.10.92; 8.8 |
| `windows-smbv1-rdp-nla` | Windows | winrm, user | CIS 18.3, 18.10.57; 8.9, 8.20 |

The 11 plugins are in the signed catalog (`plugins/index.json`) and show as `official`.

## Cloud plugins (`connection: cloud_api`)

Local `python` plugins audit AWS accounts, Azure subscriptions and GCP projects over REST,
read-only. They use only the stdlib and `audidash-sdk` (`audidash_sdk.aws`, `.azure`, `.gcp`).

- **Manifest:** `execution: local`, `connection: cloud_api`, `targets: [aws]`, `[azure]` or
  `[gcp]`, and `credentials` listing the ephemeral names the plugin needs: `aws_session`,
  `azure_arm_token`, `azure_graph_token` (Entra ID only) or `gcp_token`. Only those names reach
  the payload (`credentials`, each one a JSON string).
- **Broker:** long-lived keys stay in the keyring and never reach the plugin. The core's broker
  exchanges them for short-lived credentials (STS, OAuth2, service-account JWT) before the run
  and checks the pinned target (account, subscription or project). A mismatch blocks the run.
- **Permission denied:** the plugin does not fail. It emits an `info` finding "Verificação
  parcial (permissão negada: ...)" and carries on with what it could read.
- **Evidence:** ids and names only, never policies, secrets or tokens.
- **Static test:** `plugins/tests/cloud/test_cloud_plugins_read_only.py` rejects any write call
  in the cloud plugins. The one justified exception is `GenerateCredentialReport`, which only
  refreshes IAM's credential report.

Minimum permissions (dedicated, read-only accounts):

| Provider | Permissions |
|---|---|
| AWS | a role with the managed policy `SecurityAudit`, given as `aws_role_arn`. With user keys alone (`sts:GetSessionToken`) AWS refuses IAM calls: `aws-iam-mfa-and-keys` and `aws-root-account` stay incomplete |
| Azure | `Reader` on the subscription, `Security Reader` for Defender; Graph (application): `AuditLog.Read.All` and `UserAuthenticationMethod.Read.All` |
| GCP | `roles/viewer` and `roles/iam.securityReviewer` |

| Plugin | Provider | Checks |
|---|---|---|
| `aws-s3-public-buckets` | AWS | public access block, public policy and ACL |
| `aws-iam-mfa-and-keys` | AWS | users without MFA, keys older than 90 days or unused |
| `aws-root-account` | AWS | root MFA, keys and recent use |
| `aws-security-groups-open` | AWS | 0.0.0.0/0 and ::/0 on 22, 3389 and other ports |
| `aws-cloudtrail` | AWS | multi-region trail, log validation, KMS |
| `aws-ebs-rds-encryption` | AWS | EBS default and RDS encryption |
| `azure-users-without-mfa` | Azure | users and admins without MFA (Graph) |
| `azure-storage-public` | Azure | public blobs, plain HTTP and old TLS |
| `azure-nsg-open` | Azure | inbound rules open to the Internet |
| `azure-defender-plans` | Azure | Defender plans on the Free tier |
| `gcp-buckets-public` | GCP | buckets open to allUsers/allAuthenticatedUsers |
| `gcp-service-account-keys` | GCP | keys older than 90 days and administrator roles |
| `gcp-firewall-open` | GCP | ingress rules open on 22, 3389 or all ports |

Limits and behaviour:

- The SDK refuses any AWS action other than `Get*`, `List*`, `Describe*` and
  `GenerateCredentialReport`. This prevents mistakes but does not contain a malicious plugin: use
  an identity that can only read.
- If a region, bucket or account fails, the plugin reports the rest and adds an informational
  `*-PARTIAL-CHECK` finding with what is missing. While a run carries one, the server does not
  auto-resolve that plugin's other findings on the asset.
- Each run sends at most 500 findings, worst first. Only the first 500 buckets and the first 300
  service accounts are checked.
- `azure-nsg-open` and `gcp-firewall-open` skip an open rule only when a Deny rule with higher
  precedence blocks all of it. GCP hierarchical and network firewall policies are not read.
- `azure-users-without-mfa` needs an Entra ID P1 or P2 license and masks the e-mail (`j***@domain`).
- Not checked: the account-level S3 public access block, GovCloud and China.

The tests run the plugin script in a subprocess with `AUDIDASH_FIXTURE_MODE=1` against the
HTTPS fixture server (`plugins/tests/cloud/`). The CI `aws-moto` job runs the AWS plugins
against `moto_server` (marker `aws_moto`, only with `AUDIDASH_AWS_MOTO=1`). The cloud plugins
join the signed catalog after the maintainer re-signs `index.json`.

## Trust tiers

Plugins are shown with a tier: `official`, `verified` or `community`. The tier is **assigned by the catalog**, never by the manifest: a `trust` key in `plugin.yaml` is rejected. Authors cannot promote their own plugin.

The trust root (the catalog's Ed25519 public key) is **never** read from the plugins directory,
because that directory is untrusted: a cloned folder could ship its own key and signature. The
key is a package resource, `packages/audidash-core/src/audidash_core/keys/catalog.pub`, which the
maintainer adds at release time. Without it every plugin is `community` and asks for
confirmation before running. `audidash plugins list --public-key PATH` (the option exists on
`plugins list`, `plugins show` and `run`) overrides it explicitly (the CLI prints a notice that a
custom trust root is in use).

- `official`: the plugin's id, version, `files` and the sha256 of its `plugin.yaml` bytes are in
  the signed index, and every hashed file still matches.
- `verified`: the sha256 of the `plugin.yaml` bytes is in the caller's allow-list **and** every
  file listed in `files` still matches its hash (the manifest hash pins all code, not just the
  entrypoint).
- `community`: anything else; the CLI shows the full source and asks for confirmation.

Before every run the CLI shows the manifest summary (permissions, connection, parameters). The
reviewed `plugin.yaml` is pinned: if it, or any hashed file, changes between review and
execution, the run is blocked (`status: blocked`, reason `integrity: ...`).

## Computing hashes

After any edit, recompute `files`. With the CLI (`audidash plugins hash` is available):

```
audidash plugins hash <dir>
```

Alternatively, use Python:

```python
from pathlib import Path
from audidash_core.manifest import compute_hashes

print(compute_hashes(Path("plugins/my-plugin"), ["run.py"]))
```

Paste the result into `files` in `plugin.yaml`. Any change to a listed file without updating its hash makes the run fail with an integrity error.

## Security rules

- Do not make network connections beyond the target you were given.
- Credentials arrive only via stdin. Never put them in argv or environment variables, and never print, log or write them to findings, warnings or stderr.
- Do not modify the audited system; request only the permissions you need and list them in `permissions`.
- Do not write outside your temporary working directory.
- A local plugin runs isolated (an AppContainer on Windows, bubblewrap or Landlock on Linux, `sandbox-exec` on macOS): it reads only its own copy, the SDK and the interpreter, writes only to its temporary folder (`TEMP`/`HOME`) and uses the network. Do not read the user's files: the read is denied. On Windows the `NUL` device may be denied (use pipes instead of `subprocess.DEVNULL`). Targets on 127.0.0.1 need `audidash sandbox allow-loopback` (once, as an administrator). Where there is no isolation, `community` plugins do not run. Details in [SECURITY.md](../SECURITY.md#plugin-isolation--isolamento-de-plugins).
- Do not download or execute code at run time.
- Keep evidence minimal: do not include secrets or personal data.

## Ethical use

Only audit systems you own or have explicit written authorization to assess. Unauthorized scanning may be illegal. This is a student project provided without warranty; it is aligned with, not certified for, ISO 27001/27002 and LGPD.
