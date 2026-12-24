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

# linux-firewall: is a host firewall active? (CIS 3.5). Only reads the rule sets.
REFS="CIS Distribution Independent Linux Benchmark 3.5 (Firewall Configuration)|ISO27002:2022 8.20|ISO27002:2022 8.22"
TOOLS=""
ACTIVE=""
DETAIL=""

# nft: only the base chain "type filter hook input" counts (its policy, or a drop/reject rule in it);
# a forward-only or NAT drop does not protect the host itself.
ad_nft_input_filtered() {
  awk '
    /^[ \t]*chain[ \t]/ { in_chain = 1; is_input = 0; next }
    /^[ \t]*}[ \t]*$/ { in_chain = 0; is_input = 0; next }
    !in_chain { next }
    { line = $0; gsub(/"[^"]*"/, "", line) }
    line ~ /type filter hook input([ \t;]|$)/ { is_input = 1 }
    is_input && line ~ /(^|[ \t;])(drop|reject)([ \t;]|$)/ { found = 1 }
    END { exit !found }
  '
}
# iptables -S: only "-P INPUT" and "-A INPUT" lines count; DROP rules of FORWARD/DOCKER-* chains do not.
ad_iptables_input_filtered() {
  awk '
    $1 == "-P" && $2 == "INPUT" && ($3 == "DROP" || $3 == "REJECT") { found = 1 }
    $1 == "-A" && $2 == "INPUT" {
      for (i = 3; i < NF; i++) {
        if ($i == "-j" && ($(i + 1) == "DROP" || $(i + 1) == "REJECT")) found = 1
      }
    }
    END { exit !found }
  '
}

for tool in ufw nft iptables firewall-cmd; do
  if ad_has "$tool"; then TOOLS="$TOOLS $tool"; fi
done

if [ -z "$TOOLS" ]; then
  ad_finding LNX-FW-NONE medium misconfiguration "Nenhum firewall de host instalado" \
    "None of ufw, nftables, iptables or firewalld is installed." \
    "Instale e configure um firewall com política padrão de bloqueio na entrada." "$REFS"
  ad_done
fi

if [ "$AD_IS_ROOT" != 1 ]; then
  ad_partial LNX-FW-PARTIAL-CHECK "regras do firewall exigem root; ferramentas encontradas:$TOOLS" "$REFS"
  ad_done
fi

if ad_has ufw; then
  UFW=$(ufw status verbose 2>/dev/null)
  case $UFW in
    *"Status: active"*)
      ACTIVE="$ACTIVE ufw"
      case $UFW in
        *"allow (incoming)"*)
          ad_finding LNX-FW-DEFAULT-ALLOW medium misconfiguration "ufw está ativo com política padrão de entrada permissiva" \
            "ufw default incoming policy is allow" "Defina ufw default deny incoming." "$REFS"
          ;;
      esac
      ;;
  esac
fi
if ad_has firewall-cmd && [ "$(firewall-cmd --state 2>/dev/null)" = "running" ]; then
  ACTIVE="$ACTIVE firewalld"
fi
if ad_has nft && nft list ruleset 2>/dev/null | ad_nft_input_filtered; then
  ACTIVE="$ACTIVE nftables"
fi
if ad_has iptables && iptables -S 2>/dev/null | ad_iptables_input_filtered; then
  ACTIVE="$ACTIVE iptables"
fi

if [ -z "$ACTIVE" ]; then
  DETAIL="installed:$TOOLS; no rule set filters incoming traffic"
  ad_finding LNX-FW-INACTIVE medium misconfiguration "Firewall de host instalado, mas sem regras de bloqueio ativas" \
    "$DETAIL" "Ative o firewall e defina a política padrão de entrada como bloqueio." "$REFS"
fi
ad_done
