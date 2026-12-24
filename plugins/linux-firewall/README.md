# linux-firewall

Checks that a host firewall filters incoming traffic (CIS 3.5): ufw, firewalld, nftables or iptables. Remote plugin with `privilege: root` (`sudo -n`), because rule sets are readable by root only. It only lists rules.

If it runs unprivileged and a firewall tool is installed, the rules cannot be read and the result is an info finding "verificação parcial (sem privilégio)".

## Findings

| ID | Severity | Raised when |
|---|---|---|
| `LNX-FW-NONE` | medium | none of ufw, nft, iptables or firewall-cmd is installed |
| `LNX-FW-INACTIVE` | medium | tools exist, but no rule set blocks incoming traffic (INPUT policy DROP/REJECT or a DROP/REJECT rule on the input path; FORWARD, NAT and Docker chains do not count) |
| `LNX-FW-DEFAULT-ALLOW` | medium | ufw is active with an `allow (incoming)` default |
| `LNX-FW-PARTIAL-CHECK` | info | the run was unprivileged |

## References

- CIS Distribution Independent Linux Benchmark 3.5
- ISO27002:2022 8.20, 8.22
