# windows-smbv1-rdp-nla

Checks the SMBv1 server, SMB signing and Remote Desktop settings of a Windows target (CIS 18.3, 18.10). Remote plugin over WinRM, `privilege: user`. Read-only: `Get-SmbServerConfiguration` and the Terminal Server registry keys.

Without administrator rights `Get-SmbServerConfiguration` is refused: the SMB checks are skipped and an info finding "verificação parcial (sem privilégio)" says so; the RDP checks still run.

## Findings

| ID | Severity | Raised when |
|---|---|---|
| `WIN-SMB1-ENABLED` | high | the SMBv1 server is enabled |
| `WIN-SMB-SIGNING-NOT-REQUIRED` | low | SMB signing is not required |
| `WIN-RDP-NO-NLA` | high | RDP is enabled without Network Level Authentication |
| `WIN-RDP-WEAK-SECURITY-LAYER` | medium | RDP uses the native security layer (not TLS) |
| `WIN-RDP-ENABLED` | info | RDP is enabled with NLA |
| `WIN-SMB-PARTIAL-CHECK` | info | the SMB configuration could not be read |
| `WIN-RDP-PARTIAL-CHECK` | info | the Remote Desktop registry keys could not be read |

## References

- CIS Microsoft Windows Benchmark 18.3, 18.10.57
- ISO27002:2022 8.9, 8.20
