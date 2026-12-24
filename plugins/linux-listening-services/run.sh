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

# linux-listening-services: sockets listening on non-loopback addresses (CIS 2.x).
REFS="CIS Distribution Independent Linux Benchmark 2.2 (Services)|ISO27002:2022 8.20|ISO27002:2022 8.9"

# Normalised to "proto address port process" lines.
TOOL_FAILED=""
if ad_has ss; then
  RAW=$(ss -H -tulnp 2>/dev/null) || TOOL_FAILED=ss
  LISTEN=$(printf '%s\n' "$RAW" | awk '
    NF {
      proto = $1; local = $5; proc = "-"
      if (match($0, /users:\(\("[^"]*"/)) { proc = substr($0, RSTART + 9, RLENGTH - 10) }
      n = split(local, parts, ":"); port = parts[n]
      addr = substr(local, 1, length(local) - length(port) - 1)
      print proto, addr, port, proc
    }')
elif ad_has netstat; then
  RAW=$(netstat -tuln 2>/dev/null) || TOOL_FAILED=netstat
  LISTEN=$(printf '%s\n' "$RAW" | awk '
    $1 ~ /^(tcp|udp)/ && ($6 == "LISTEN" || $1 ~ /^udp/) {
      local = $4; n = split(local, parts, ":"); port = parts[n]
      addr = substr(local, 1, length(local) - length(port) - 1)
      proto = $1; sub(/6$/, "", proto)
      print proto, addr, port, "-"
    }')
else
  ad_warn "Neither ss nor netstat is available on the target."
  ad_done
fi

if [ -n "$TOOL_FAILED" ]; then
  ad_warn "$TOOL_FAILED failed on the target; the listening services are unknown."
  ad_done
fi

# Not loopback: anything except 127.x and ::1.
EXPOSED=$(printf '%s\n' "$LISTEN" | awk 'NF == 4 && $2 !~ /^127\./ && $2 != "[::1]" && $2 != "::1"' | sort -u)

risk() { # proto port -> "severity|label" for services that should not be exposed
  case "$1/$2" in
    tcp/23) echo "high|telnet (cleartext remote login)" ;;
    tcp/512 | tcp/513 | tcp/514) echo "high|r-services (rexec/rlogin/rsh)" ;;
    tcp/2375) echo "high|Docker API without TLS" ;;
    tcp/21) echo "medium|FTP (cleartext)" ;;
    udp/69) echo "medium|TFTP" ;;
    tcp/5900) echo "medium|VNC" ;;
    tcp/11211 | udp/11211) echo "medium|memcached" ;;
    tcp/3306 | tcp/5432 | tcp/6379 | tcp/27017 | tcp/9200) echo "medium|database/cache service exposed" ;;
    udp/514) echo "low|syslog receiver (UDP, cleartext)" ;;
    tcp/111 | udp/111 | tcp/2049 | udp/2049 | tcp/139 | tcp/445 | udp/161 | tcp/873)
      echo "low|network service exposed (rpcbind/NFS/SMB/SNMP/rsync)" ;;
  esac
}

SEEN=""
set -f # the address column can be a literal "*"
OLD_IFS=$IFS
IFS='
'
for line in $EXPOSED; do
  IFS=$OLD_IFS
  # shellcheck disable=SC2086
  set -- $line
  proto=$1 addr=$2 port=$3 proc=$4
  IFS='
'
  verdict=$(risk "$proto" "$port")
  [ -n "$verdict" ] || continue
  case " $SEEN " in *" $proto/$port "*) continue ;; esac
  SEEN="$SEEN $proto/$port"
  ad_finding LNX-SVC-RISKY "${verdict%%|*}" misconfiguration "Serviço de risco escutando em interface não local" \
    "${verdict#*|}: $proto $addr:$port (process: $proc)" \
    "Desative o serviço ou restrinja-o a 127.0.0.1 e a um firewall." "$REFS" "$proto/$port"
done
IFS=$OLD_IFS
set +f

if [ -n "$EXPOSED" ]; then
  SUMMARY=$(printf '%s\n' "$EXPOSED" | awk '{ printf "%s/%s(%s) ", $1, $3, $4 }')
  ad_finding LNX-SVC-INVENTORY info compliance "Inventário de serviços escutando em interfaces não locais" \
    "Listening: $SUMMARY" "Revise se cada serviço é necessário (CIS 2.x)." "$REFS"
fi
if [ "$AD_IS_ROOT" != 1 ]; then
  ad_finding LNX-SVC-NO-PROCESS-NAMES info compliance "Nomes de processos podem estar incompletos" \
    "Every listening port was checked; without root the target hides the names of other users' processes." \
    "Use um usuário com sudo sem senha (sudo -n) para ver os nomes dos processos." "$REFS"
fi
ad_done
