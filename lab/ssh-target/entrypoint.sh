#!/bin/sh
# Starts the extra listening service of the weak variant, then sshd in the foreground.
set -eu

if [ "$(cat /etc/audidash-lab-variant)" = "weak" ]; then
  # A fake cleartext "telnet" service: the listening-services plugin must flag port 23.
  socat TCP-LISTEN:23,fork,reuseaddr SYSTEM:'echo audidash lab telnet' &
fi
exec /usr/sbin/sshd -D -e
