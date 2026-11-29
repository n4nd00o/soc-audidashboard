#!/bin/sh
# Build-time configuration of the SSH lab target (see the Dockerfile). VARIANT: weak | hardened.
set -eu

case "${VARIANT:-}" in weak | hardened) ;; *)
  echo "VARIANT must be weak or hardened" >&2
  exit 1
  ;;
esac
case "${AUDIT_PUBKEY:-}" in
  "ssh-ed25519 "* | "ssh-rsa "* | "ecdsa-sha2-"*) ;;
  *)
    echo "AUDIT_PUBKEY must be an OpenSSH PUBLIC key (generate a key pair and pass the .pub text)" >&2
    exit 1
    ;;
esac
case "${AUDIT_PUBKEY}" in *"PRIVATE KEY"*)
  echo "refusing a private key" >&2
  exit 1
  ;;
esac

mkdir -p /run/sshd
ssh-keygen -A

# The audit login: key only (no usable password), passwordless sudo.
useradd --create-home --shell /bin/bash audit
usermod -p '*' audit
install -d -m 0700 -o audit -g audit /home/audit/.ssh
printf '%s\n' "${AUDIT_PUBKEY}" >/home/audit/.ssh/authorized_keys
chown audit:audit /home/audit/.ssh/authorized_keys
chmod 0600 /home/audit/.ssh/authorized_keys

if [ "${VARIANT}" = "weak" ]; then
  cat >/etc/ssh/sshd_config <<'EOF'
# INTENTIONALLY WEAK (lab)
Port 22
UsePAM no
PermitRootLogin yes
PasswordAuthentication yes
PermitEmptyPasswords no
X11Forwarding yes
MaxAuthTries 6
Ciphers aes256-ctr,aes128-cbc,3des-cbc
MACs hmac-sha2-256,hmac-md5,hmac-sha1-96
Subsystem sftp /usr/lib/openssh/sftp-server
EOF
  # Extra UID 0 account, an account with an empty password, broad passwordless sudo.
  useradd --non-unique --uid 0 --gid 0 --no-create-home --home-dir /root --shell /bin/bash toor
  useradd --no-create-home --shell /usr/sbin/nologin guest
  usermod -p '' guest
  printf 'audit ALL=(ALL) NOPASSWD: ALL\n' >/etc/sudoers.d/audit
  chmod 0644 /etc/shadow
  : >/etc/audidash-lab.conf
  chmod 0666 /etc/audidash-lab.conf
else
  cat >/etc/ssh/sshd_config <<'EOF'
# Hardened lab target
Port 22
UsePAM no
PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
X11Forwarding no
MaxAuthTries 3
AllowUsers audit
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes256-ctr
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-256
Subsystem sftp /usr/lib/openssh/sftp-server
EOF
  chmod 0600 /etc/ssh/sshd_config
  # NOT least privilege: a rule on "bash -c *" lets the user run ANY command as root, so it is
  # root-equivalent. It only narrows the rule to the command line of the remote protocol (which is
  # what "privilege: root" plugins need), not what the command may do. Fine for a lab; see docs/plugins.md.
  printf 'audit ALL=(root) NOPASSWD: /usr/bin/bash --noprofile --norc -c *\n' >/etc/sudoers.d/audit
fi
chmod 0440 /etc/sudoers.d/audit
printf '%s\n' "${VARIANT}" >/etc/audidash-lab-variant
