# linux-pending-updates

Counts pending package updates on a Linux target (CIS 1.9). Supports apt (`apt-get -s dist-upgrade`, a simulation), dnf and yum (`check-update` on the local cache, with `--security` for the security subset).

It never installs anything and never refreshes the package index, so the result reflects the local cache. Without root an info finding "verificação parcial (sem privilégio)" says so.

## Findings

| ID | Severity | Raised when |
|---|---|---|
| `LNX-UPD-SECURITY` | medium | at least one pending update comes from a security repository |
| `LNX-UPD-PENDING` | low | other (non-security) updates are pending |
| `LNX-UPD-PARTIAL-CHECK` | info | the query failed (`apt-get -s` error, or `check-update` exit status other than 0/100; a warning is added and no count is reported) |
| `LNX-UPD-LOCAL-CACHE` | info | the run was unprivileged: the count uses the package index already on the target |

## References

- CIS Distribution Independent Linux Benchmark 1.9
- ISO27002:2022 8.8
