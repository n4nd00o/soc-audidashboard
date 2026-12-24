# windows-password-lockout-policy

Checks the local password policy and the account lockout policy of a Windows target (CIS 1.1, 1.2). Remote plugin: `execution: remote`, `connection: winrm`, `runtime: powershell`, `privilege: user`.

It runs `net accounts` and reads the values **by position**: the labels are localized, the order is not. Non-numeric values mean "never", "none" or "unlimited". This is the **local** policy: on a domain member it may differ from the effective domain GPO (the domain policy wins for domain accounts), so every finding says so in its evidence. Domain policy needs a domain-side check.

The output shape is checked before anything is read: exactly 9 `label: value` lines and a numeric minimum length. Otherwise (access denied, truncated or changed output) the plugin adds a warning and an info finding `WIN-PWD-PARTIAL-CHECK` instead of guessing.

## Findings

| ID | Severity | Raised when |
|---|---|---|
| `WIN-PWD-MIN-LENGTH` | medium (under 8) / low (under 14) | minimum password length |
| `WIN-PWD-MAX-AGE` | low | passwords never expire or live more than 365 days |
| `WIN-PWD-HISTORY` | low | fewer than 24 remembered passwords |
| `WIN-LOCKOUT-DISABLED` | medium | lockout threshold is 0 |
| `WIN-LOCKOUT-THRESHOLD` | low | lockout threshold above 10 |
| `WIN-LOCKOUT-DURATION`, `WIN-LOCKOUT-WINDOW` | low | duration or reset window under 15 minutes |
| `WIN-PWD-PARTIAL-CHECK` | info | `net accounts` printed an unexpected output; nothing was evaluated |

## Tests

Recorded `net accounts` outputs (English and Brazilian Portuguese) live in `plugins/tests/fixtures/windows/`. Run `pwsh -File plugins/tests/windows/run-fixtures.ps1` (CI also runs it on `windows-latest` with Windows PowerShell 5.1, plus `smoke-real.ps1` on the real collectors).

## References

- CIS Microsoft Windows Benchmark 1.1, 1.2
- ISO27002:2022 5.17, 8.5
