# windows-defender-firewall

Checks the Domain, Private and Public profiles of Windows Defender Firewall (`Get-NetFirewallProfile`). Remote plugin over WinRM, `privilege: user`. Read-only.

## Findings

| ID | Severity | Raised when |
|---|---|---|
| `WIN-FW-PROFILE-DISABLED` | high (Public) / medium (others) | a profile is not enabled (one finding per profile) |
| `WIN-FW-INBOUND-ALLOW` | medium | a profile allows inbound connections by default (`NotConfigured` is not flagged) |

## References

- CIS Microsoft Windows Benchmark 9
- ISO27002:2022 8.20, 8.22
