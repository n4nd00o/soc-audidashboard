# linux-listening-services

Lists TCP/UDP sockets listening on non-loopback addresses (`ss -tulnp`, with a `netstat -tuln` fallback) and flags services that should rarely be exposed (CIS 2.x).

Without root the process names of other users are missing, which is reported as an info finding "verificação parcial (sem privilégio)".

## Findings

| ID | Severity | Raised when |
|---|---|---|
| `LNX-SVC-RISKY` | high | telnet (23), r-services (TCP 512-514) or the Docker API without TLS (2375) |
| `LNX-SVC-RISKY` | medium | FTP, TFTP, VNC, memcached, common databases/caches |
| `LNX-SVC-RISKY` | low | rpcbind, NFS, SMB, SNMP, rsync |
| `LNX-SVC-INVENTORY` | info | one list of everything listening beyond loopback |
| `LNX-SVC-NO-PROCESS-NAMES` | info | the run was unprivileged: every port was checked, some process names are missing |

## References

- CIS Distribution Independent Linux Benchmark 2.2
- ISO27002:2022 8.20, 8.9
