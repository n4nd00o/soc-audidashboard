# linux-sensitive-file-perms

Checks mode and owner of `/etc/passwd`, `/etc/group`, `/etc/shadow`, `/etc/gshadow` and `/etc/ssh/sshd_config`, and searches `/etc` (one filesystem) for world-writable regular files (CIS 6.1). File contents are never read.

Without root unreadable directories may be skipped by the search; an info finding "verificação parcial (sem privilégio)" says so.

## Findings

| ID | Severity | Raised when |
|---|---|---|
| `LNX-PERM-MODE` | high | group/other can write, or shadow/gshadow are readable by others |
| `LNX-PERM-MODE` | low | the mode is merely looser than recommended (644 for passwd/group, 640 for shadow/gshadow, 600 for sshd_config) |
| `LNX-PERM-OWNER` | medium | the owner is not uid 0 |
| `LNX-PERM-WORLD-WRITABLE` | high | a regular file under `/etc` is world-writable |
| `LNX-PERM-PARTIAL-CHECK` | info | the run was unprivileged |

## References

- CIS Distribution Independent Linux Benchmark 6.1, 5.2.1
- ISO27002:2022 8.3, 5.15
