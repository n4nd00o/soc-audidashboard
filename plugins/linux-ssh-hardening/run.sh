#!/usr/bin/env bash
# ---- audidash shell SDK: identical in every bash plugin (a test enforces it) ----
# Output contract: ONE JSON document on stdout, exit status 0. Titles, recommendations and
# reference strings are script constants (UTF-8 allowed); everything that comes from the target
# goes into the evidence or the item key, which are reduced to printable ASCII.
LC_ALL=C
export LC_ALL
AD_ROOT="" # test hook: prefix of the files read; honoured only when the test harness sets MODE=1
if [ "${AUDIDASH_FIXTURE_MODE-}" = "1" ]; then AD_ROOT="${AUDIDASH_FIXTURE_ROOT-}"; fi
if [ -z "$AD_ROOT" ]; then
  PATH="${PATH:-/usr/bin:/bin}:/usr/local/sbin:/usr/sbin:/sbin"
  export PATH
fi
AD_FINDINGS=""
AD_WARNINGS=""
AD_IS_ROOT=0
if [ "$(id -u 2>/dev/null)" = "0" ]; then AD_IS_ROOT=1; fi

ad_json() { # stdin -> JSON string body (backslash, quote, newlines)
  sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | awk 'BEGIN { ORS = "" } NR > 1 { print "\\n" } { print }'
}
ad_lit() { # constant text (may hold UTF-8)
  printf '%s' "$1" | ad_json
}
ad_esc() { # text-from-the-target [max-bytes]: printable ASCII and newlines only
  { printf '%s' "$1" 2>/dev/null; } | head -c "${2:-1500}" | tr '\011' ' ' |
    tr -c '\040-\176\012' '?' | ad_json
}
ad_finding() { # id severity category title evidence recommendation refs(|-separated) [item-key]
  local refs="" sep="" ref old_ifs key="" had_noglob=0
  case $- in *f*) had_noglob=1 ;; esac
  old_ifs=$IFS
  IFS='|'
  set -f
  # shellcheck disable=SC2086
  for ref in $7; do
    refs="$refs$sep\"$(ad_lit "$ref")\""
    sep=","
  done
  if [ "$had_noglob" = 0 ]; then set +f; fi
  IFS=$old_ifs
  if [ -n "${8-}" ]; then key=",\"item_key\":\"$(ad_esc "$8" 100)\""; fi
  AD_FINDINGS="$AD_FINDINGS${AD_FINDINGS:+,}{\"id\":\"$1\",\"title\":\"$(ad_lit "$4")\",\"severity\":\"$2\",\"category\":\"$3\",\"target\":\"remote\",\"evidence\":\"$(ad_esc "$5")\",\"recommendation\":\"$(ad_lit "$6")\",\"references\":[$refs]$key}"
}
ad_partial() { # id what-was-skipped refs
  ad_finding "$1" info compliance "Verificação parcial (sem privilégio): $2" \
    "The plugin ran without root, so part of the checks was skipped or is based on partial data." \
    "Use um usuário com sudo sem senha (sudo -n) para a verificação completa." "$3"
}
ad_warn() { AD_WARNINGS="$AD_WARNINGS${AD_WARNINGS:+,}\"$(ad_esc "$1" 190)\""; }
ad_done() {
  printf '{"findings":[%s],"warnings":[%s]}\n' "$AD_FINDINGS" "$AD_WARNINGS"
  exit 0
}
ad_has() { command -v "$1" >/dev/null 2>&1; }
ad_stat() { # path -> "mode uid gid" (GNU stat, then BSD stat); fails when the file is missing
  stat -c '%a %u %g' "$1" 2>/dev/null || stat -f '%Lp %u %g' "$1" 2>/dev/null
}
# ---- end of the shell SDK ----

# linux-ssh-hardening: effective sshd settings (CIS 5.2). Read-only; never changes the target.
REFS="CIS Distribution Independent Linux Benchmark 5.2 (SSH Server Configuration)|ISO27002:2022 8.9|ISO27002:2022 8.5"

# Prints "key value" lines (lowercase) from the sshd config files: the first value of a key wins
# and everything after a Match line is ignored, as sshd does (Match blocks are NOT evaluated).
# "Key value", "Key=value" and "Key = value" are all accepted.
AD_SSH_FILES=""
AD_NL='
'
# Readable config files, one name per line (names may hold spaces; a name with a newline is skipped).
# Runs in the main shell so the warning is kept.
ad_collect_ssh_files() {
  local f
  for f in "$AD_ROOT"/etc/ssh/sshd_config.d/*.conf "$AD_ROOT/etc/ssh/sshd_config"; do
    case $f in
      *"$AD_NL"*)
        ad_warn "An sshd configuration file whose name contains a newline was skipped."
        continue
        ;;
    esac
    if [ -r "$f" ]; then AD_SSH_FILES="$AD_SSH_FILES$f$AD_NL"; fi
  done
}

ad_sshd_file_config() {
  local old_ifs
  [ -n "$AD_SSH_FILES" ] || return 1
  # One file name per line: split on newlines only (names may hold spaces), never expand globs.
  old_ifs=$IFS
  IFS=$AD_NL
  set -f
  # shellcheck disable=SC2086
  awk '
    FNR == 1 { in_match = 0 }
    /^[ \t]*(#|$)/ { next }
    {
      line = $0
      sub(/^[ \t]+/, "", line)
      key = line
      sub(/[ \t=].*$/, "", key)
      key = tolower(key)
      value = line
      sub(/^[^ \t=]+[ \t]*=?[ \t]*/, "", value)
    }
    key == "match" { in_match = 1 }
    in_match || key == "include" || (key in seen) { next }
    {
      seen[key] = 1
      gsub(/"/, "", value)
      sub(/[ \t]+$/, "", value)
      print key, tolower(value)
    }
  ' $AD_SSH_FILES
  local status=$?
  set +f
  IFS=$old_ifs
  return $status
}

AD_SSH_SOURCE=""
AD_SSH_CFG=""
ad_collect_ssh_files
if ad_has sshd && AD_SSH_CFG=$(sshd -T 2>/dev/null) && [ -n "$AD_SSH_CFG" ]; then
  AD_SSH_SOURCE="sshd -T"
elif AD_SSH_CFG=$(ad_sshd_file_config) && [ -n "$AD_SSH_CFG" ]; then
  AD_SSH_SOURCE="sshd_config"
elif [ "$AD_IS_ROOT" != 1 ] && { ad_has sshd || [ -e "$AD_ROOT/etc/ssh/sshd_config" ]; }; then
  # A CIS-hardened host keeps sshd_config at 0600 and sshd -T needs root: partial, not absent.
  ad_partial LNX-SSH-PARTIAL-CHECK "configuração do sshd ilegível sem privilégio (sshd -T e sshd_config)" "$REFS"
  ad_done
else
  ad_warn "No OpenSSH server configuration was found on the target."
  ad_done
fi

ad_cfg() { # key default -> effective value
  printf '%s\n' "$AD_SSH_CFG" | awk -v key="$1" -v dflt="$2" '
    $1 == key { $1 = ""; sub(/^ /, ""); print; found = 1; exit }
    END { if (!found) print dflt }'
}

ad_ssh_flag() { # id severity title key bad-value recommendation [default]
  local value
  value=$(ad_cfg "$4" "${7-}")
  if [ "$value" = "$5" ]; then
    ad_finding "$1" "$2" misconfiguration "$3" "$4 is $value (source: $AD_SSH_SOURCE)" "$6" "$REFS"
  fi
}

ad_ssh_flag LNX-SSH-ROOT-LOGIN high "SSH permite login direto do root" \
  permitrootlogin yes "Defina PermitRootLogin no (ou prohibit-password) e use sudo." prohibit-password
ad_ssh_flag LNX-SSH-EMPTY-PASSWORDS high "SSH aceita contas com senha vazia" \
  permitemptypasswords yes "Defina PermitEmptyPasswords no." no
ad_ssh_flag LNX-SSH-PASSWORD-AUTH medium "SSH aceita autenticação por senha" \
  passwordauthentication yes "Prefira chaves: defina PasswordAuthentication no." yes
ad_ssh_flag LNX-SSH-X11-FORWARDING low "SSH permite encaminhamento X11" \
  x11forwarding yes "Defina X11Forwarding no." no
ad_ssh_flag LNX-SSH-USER-ENVIRONMENT medium "SSH aceita variáveis de ambiente do usuário" \
  permituserenvironment yes "Defina PermitUserEnvironment no." no
ad_ssh_flag LNX-SSH-HOSTBASED-AUTH medium "SSH aceita autenticação baseada em host" \
  hostbasedauthentication yes "Defina HostbasedAuthentication no." no

MAX_TRIES=$(ad_cfg maxauthtries 6)
case $MAX_TRIES in
  '' | *[!0-9]*) ;;
  *)
    if [ "$MAX_TRIES" -gt 4 ]; then
      ad_finding LNX-SSH-MAX-AUTH-TRIES low misconfiguration "SSH permite mais de 4 tentativas de autenticação" \
        "maxauthtries is $MAX_TRIES (source: $AD_SSH_SOURCE)" "Defina MaxAuthTries 4 ou menos." "$REFS"
    fi
    ;;
esac

# Algorithm lists: "-a,b" removes from the defaults (nothing enabled), "+a,b" appends and "^a,b"
# prepends (those are enabled); only the enabled names are checked.
ad_algorithms() { # key
  ad_cfg "$1" "" | awk '/^-/ { next } { sub(/^[+^]/, ""); print }'
}

WEAK_CIPHERS=$(ad_algorithms ciphers | tr ',' '\n' | grep -E '(-cbc$|^3des|^arcfour|^blowfish|^cast128)')
if [ -n "$WEAK_CIPHERS" ]; then
  ad_finding LNX-SSH-WEAK-CIPHERS medium misconfiguration "SSH habilita cifras fracas" \
    "Weak ciphers enabled: $(printf '%s' "$WEAK_CIPHERS" | tr '\n' ' ')" \
    "Restrinja Ciphers às cifras AES-CTR/GCM e ChaCha20." "$REFS"
fi

WEAK_MACS=$(ad_algorithms macs | tr ',' '\n' | grep -E '(md5|ripemd160|-96)')
if [ -n "$WEAK_MACS" ]; then
  ad_finding LNX-SSH-WEAK-MACS low misconfiguration "SSH habilita MACs fracos" \
    "Weak MACs enabled: $(printf '%s' "$WEAK_MACS" | tr '\n' ' ')" \
    "Restrinja MACs aos algoritmos hmac-sha2 (preferencialmente etm)." "$REFS"
fi

if [ "$AD_SSH_SOURCE" != "sshd -T" ] && [ "$AD_IS_ROOT" != 1 ]; then
  ad_partial LNX-SSH-PARTIAL-CHECK "valores efetivos do sshd (sshd -T) não verificados; lidos de sshd_config" "$REFS"
fi
ad_done
