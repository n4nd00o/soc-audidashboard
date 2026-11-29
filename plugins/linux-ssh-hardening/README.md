# linux-ssh-hardening

Checks the effective OpenSSH server settings of a Linux target over SSH (CIS 5.2). Remote plugin: `execution: remote`, `connection: ssh`, `runtime: bash`, `privilege: user`.

The script reads `sshd -T` when the login may run it (usually root only). Otherwise it parses `/etc/ssh/sshd_config` and `sshd_config.d/*.conf` (first value wins, `Match` blocks are ignored) and adds a "verificação parcial (sem privilégio)" info finding. Nothing is changed on the target.

## Findings

| ID | Severity | Raised when |
|---|---|---|
| `LNX-SSH-ROOT-LOGIN` | high | `PermitRootLogin yes` |
| `LNX-SSH-EMPTY-PASSWORDS` | high | `PermitEmptyPasswords yes` |
| `LNX-SSH-PASSWORD-AUTH` | medium | `PasswordAuthentication yes` |
| `LNX-SSH-USER-ENVIRONMENT` | medium | `PermitUserEnvironment yes` |
| `LNX-SSH-HOSTBASED-AUTH` | medium | `HostbasedAuthentication yes` |
| `LNX-SSH-WEAK-CIPHERS` | medium | CBC, 3DES, arcfour, blowfish or cast128 ciphers enabled |
| `LNX-SSH-WEAK-MACS` | low | MD5, RIPEMD-160 or `-96` MACs enabled |
| `LNX-SSH-X11-FORWARDING` | low | `X11Forwarding yes` |
| `LNX-SSH-MAX-AUTH-TRIES` | low | `MaxAuthTries` above 4 |
| `LNX-SSH-PARTIAL` | info | effective values (`sshd -T`) could not be read |

## References

- CIS Distribution Independent Linux Benchmark 5.2
- ISO27002:2022 8.5, 8.9
