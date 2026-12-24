# windows-pending-updates

Counts updates waiting to be installed using a Windows Update Agent search (nothing is downloaded or installed). Remote plugin over WinRM, `privilege: user`.

The Windows Update Agent search **contacts the update service** (Windows Update, WSUS or Microsoft Update) and may be slow, from seconds to a few minutes on a host that has not searched recently. The manifest has no per-plugin timeout; the run uses the default of 300 seconds, so raise the run timeout for slow hosts.

The Windows Update Agent API is usually refused inside a remote (PSRP) session. In that case the plugin falls back to the hotfix history (`Get-HotFix`), reports it with an info finding `WIN-UPD-PARTIAL-CHECK` and only judges how old the latest hotfix is. That fallback is **partial**: `Get-HotFix` lists QFE entries only and omits cumulative updates, so `WIN-UPD-STALE` stays at low severity and its evidence says so.

## Findings

| ID | Severity | Raised when |
|---|---|---|
| `WIN-UPD-SECURITY` | medium | critical or important updates are pending |
| `WIN-UPD-PENDING` | low | other updates are pending |
| `WIN-UPD-STALE` | low | (fallback) no hotfix installed for more than 90 days |
| `WIN-UPD-PARTIAL-CHECK` | info | (fallback) the Windows Update Agent was not available |

## References

- CIS Microsoft Windows Benchmark 18.10.92
- ISO27002:2022 8.8
