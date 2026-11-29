# ssh-target (lab)

**Intentionally insecure** Debian image with OpenSSH, used to test the remote (SSH) plugins. It is bound to `127.0.0.1` only and must never be exposed.

Two variants of the same image (`VARIANT` build argument):

| Service | Port | Variant | Purpose |
|---|---|---|---|
| `ssh-target` | `127.0.0.1:2222` | `weak` | root login, password auth, CBC cipher and MD5 MAC, an extra UID 0 account, an empty-password account, `NOPASSWD: ALL`, `/etc/shadow` 0644, a world-writable file in `/etc`, a fake telnet on port 23, no firewall |
| `ssh-target-hardened` | `127.0.0.1:2223` | `hardened` | the contrary: no remote plugin may report anything high or critical |

The `audit` user logs in by public key only. **No key is stored in the repository**: generate a throwaway pair and pass the public key when building.

```bash
KEYDIR=$(mktemp -d)
ssh-keygen -q -t ed25519 -N '' -f "$KEYDIR/audit_key"
export AUDIDASH_LAB_SSH_PUBKEY="$(cat "$KEYDIR/audit_key.pub")"
docker compose -f deploy/docker-compose.yml --profile lab up -d --build ssh-target ssh-target-hardened
AUDIDASH_SSH_LAB=1 AUDIDASH_SSH_LAB_KEY="$KEYDIR/audit_key" uv run pytest -m ssh_lab -p no:pytest-qt
```

**Sudo caveat.** The hardened variant lets `audit` run `/usr/bin/bash --noprofile --norc -c *` as root without a password. That rule is **root-equivalent** (`bash -c` runs any command), not least privilege: it only restricts the command line to the one the remote protocol uses, which is what `privilege: root` plugins need. The `hardened` variant is therefore hardened against *findings of the plugins*, not against a malicious `audit` user.

**Network trade-off.** The two targets sit on their own `lab-ssh` bridge (apart from the other lab services), which is **not** `internal: true`. Docker does not publish the ports of a container attached only to an internal network, so an internal network would make `127.0.0.1:2222` and `2223` unreachable from the host and from the CI `ssh-lab` job. The cost is that the containers can open outbound connections; they run nothing that needs it and are bound to loopback. To block egress without losing the published ports, a future change can try the `com.docker.network.bridge.enable_ip_masquerade: "false"` driver option on `lab-ssh`, after checking it in CI.

The two services use the `lab` compose profile, so a plain `docker compose up` does not start them.
