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

# linux-pending-updates: pending package updates (CIS 1.9). Simulation only: nothing is installed
# and no package index is refreshed, so the result reflects the local package cache.
REFS="CIS Distribution Independent Linux Benchmark 1.9 (Updates, Patches and Additional Security Software)|ISO27002:2022 8.8"
MAX_NAMES=15
MANAGER=""
TOTAL_LIST=""
SECURITY_LIST=""

FAILURE=""
# dnf/yum check-update: exit 0 = nothing pending, 100 = updates available, anything else = error.
ad_check_update_names() { # stdin: check-update output -> package names
  awk '/^Obsoleting Packages/ { exit } NF == 3 && $1 ~ /\./ { print $1 }'
}

if ad_has apt-get; then
  MANAGER="apt"
  # Simulated (-s). dist-upgrade also lists updates that need new packages, such as a new kernel.
  SIM=$(apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null)
  APT_RC=$?
  if [ "$APT_RC" != 0 ]; then FAILURE="apt-get -s dist-upgrade exited with status $APT_RC"; fi
  SIM=$(printf '%s\n' "$SIM" | grep '^Inst ')
  if [ -z "$SIM" ] && [ -z "$FAILURE" ]; then
    # Nothing to do is only good news if the target has a package index to compare with.
    set -- "$AD_ROOT"/var/lib/apt/lists/*Packages*
    if [ ! -e "$1" ]; then FAILURE="the local package index is empty (apt-get update never ran)"; fi
  fi
  TOTAL_LIST=$(printf '%s\n' "$SIM" | awk 'NF { print $2 }')
  # Security = the origin segment (the last parenthesis of the Inst line), never the package name.
  SECURITY_LIST=$(printf '%s\n' "$SIM" | awk '
    NF {
      n = split($0, parts, "(")
      if (tolower(parts[n]) ~ /-security|debian-security/) print $2
    }')
elif ad_has dnf || ad_has yum; then
  if ad_has dnf; then MANAGER="dnf"; else MANAGER="yum"; fi
  # -C keeps it on the local metadata cache.
  TOTAL_RAW=$("$MANAGER" -q -C check-update 2>/dev/null)
  TOTAL_RC=$?
  SECURITY_RAW=$("$MANAGER" -q -C check-update --security 2>/dev/null)
  SECURITY_RC=$?
  TOTAL_LIST=$(printf '%s\n' "$TOTAL_RAW" | ad_check_update_names)
  SECURITY_LIST=$(printf '%s\n' "$SECURITY_RAW" | ad_check_update_names)
  for rc in "$TOTAL_RC" "$SECURITY_RC"; do
    case $rc in 0 | 100) ;; *) FAILURE="$MANAGER check-update exited with status $rc" ;; esac
  done
else
  ad_warn "No supported package manager (apt, dnf or yum) was found."
  ad_done
fi

if [ -n "$FAILURE" ]; then
  # Never report "0 updates" when the query itself failed.
  ad_warn "$FAILURE; the pending-update count is unknown."
  ad_finding LNX-UPD-PARTIAL-CHECK info compliance "Verificação parcial: a consulta de atualizações pendentes falhou ($MANAGER)" \
    "$FAILURE; no update count could be determined." \
    "Verifique o gerenciador de pacotes (cache de metadados, rede, repositórios) e execute o plugin novamente." "$REFS"
  ad_done
fi

count() { if [ -z "$1" ]; then echo 0; else printf '%s\n' "$1" | wc -l | tr -d ' '; fi; }
names() { printf '%s\n' "$1" | head -n "$MAX_NAMES" | tr '\n' ' '; }
TOTAL=$(count "$TOTAL_LIST")
SECURITY=$(count "$SECURITY_LIST")

if [ "$SECURITY" -gt 0 ]; then
  ad_finding LNX-UPD-SECURITY medium vulnerability "Há atualizações de segurança pendentes" \
    "$SECURITY security update(s) pending ($MANAGER): $(names "$SECURITY_LIST")" \
    "Aplique as atualizações de segurança (por exemplo apt-get dist-upgrade ou dnf upgrade --security)." "$REFS"
fi
OTHER=$((TOTAL - SECURITY))
if [ "$OTHER" -gt 0 ]; then
  ad_finding LNX-UPD-PENDING low vulnerability "Há atualizações de pacotes pendentes" \
    "$OTHER non-security update(s) pending ($MANAGER)" \
    "Mantenha os pacotes atualizados dentro da janela de manutenção." "$REFS"
fi
if [ "$AD_IS_ROOT" != 1 ]; then
  ad_finding LNX-UPD-LOCAL-CACHE info compliance "Contagem feita com o índice local de pacotes" \
    "The package index was not refreshed; the count uses what the target already had." \
    "Atualize o índice (por exemplo apt-get update) antes de rodar o plugin." "$REFS"
fi
ad_done
