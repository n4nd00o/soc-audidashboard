# windows-password-lockout-policy

Checks the local password policy and the account lockout policy of a Windows target (CIS 1.1, 1.2). Remote plugin: `execution: remote`, `connection: winrm`, `runtime: powershell`, `privilege: user`.

It runs `net accounts` and reads the values **by position**: the labels are localized, the order is not. Non-numeric values mean "never", "none" or "unlimited". On a domain member this is the *local* policy; domain policy needs a domain-side check.

## Findings

| ID | Severity | Raised when |
|---|---|---|
| `WIN-PWD-MIN-LENGTH` | medium (under 8) / low (under 14) | minimum password length |
| `WIN-PWD-MAX-AGE` | low | passwords never expire or live more than 365 days |
| `WIN-PWD-HISTORY` | low | fewer than 24 remembered passwords |
| `WIN-LOCKOUT-DISABLED` | medium | lockout threshold is 0 |
| `WIN-LOCKOUT-THRESHOLD` | low | lockout threshold above 10 |
| `WIN-LOCKOUT-DURATION`, `WIN-LOCKOUT-WINDOW` | low | duration or reset window under 15 minutes |

## Tests

Recorded `net accounts` outputs (English and Brazilian Portuguese) live in `plugins/tests/fixtures/windows/`. Run `pwsh -File plugins/tests/windows/run-fixtures.ps1`.

## References

- CIS Microsoft Windows Benchmark 1.1, 1.2
- ISO27002:2022 5.17, 8.5
