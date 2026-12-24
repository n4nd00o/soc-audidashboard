# linux-accounts-sudoers

Finds extra UID 0 accounts, empty password fields and passwordless sudo rules on a Linux target (CIS 5.4, 6.2). Remote plugin with `privilege: root`: the transport runs it through `sudo -n`, so the login needs passwordless sudo (the sudo password is never sent or stored).

`/etc/shadow` hashes are never printed: only account names. If the script runs without root, the files it cannot read are skipped and one "verificação parcial (sem privilégio)" info finding is added.

## Findings

| ID | Severity | Raised when |
|---|---|---|
| `LNX-ACC-UID0-EXTRA` | high | an account other than `root` has UID 0 (one finding per account) |
| `LNX-ACC-EMPTY-PASSWORD` | high | an account has an empty password field in `/etc/shadow` |
| `LNX-ACC-SUDO-NOPASSWD-ALL` | medium | a sudoers rule grants `ALL` without a password, alone or in a list (comments are ignored) |
| `LNX-ACC-PARTIAL-CHECK` | info | shadow or sudoers could not be read |

## References

- CIS Distribution Independent Linux Benchmark 5.4, 6.2
- ISO27002:2022 5.18, 8.2
