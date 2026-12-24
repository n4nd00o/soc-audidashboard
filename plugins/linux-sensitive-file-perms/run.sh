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

# linux-sensitive-file-perms: permissions of the account files and sshd_config (CIS 6.1, 5.2.1).
REFS="CIS Distribution Independent Linux Benchmark 6.1 (System File Permissions)|CIS Distribution Independent Linux Benchmark 5.2.1|ISO27002:2022 8.3|ISO27002:2022 5.15"
MAX_ITEMS=20

# path maximum-mode (octal): the mode may be this or stricter; owner must be uid 0.
ad_check_mode() {
  local path=$1 max=$2 info mode owner extra severity
  info=$(ad_stat "$AD_ROOT$path") || return 0
  # shellcheck disable=SC2086
  set -- $info
  mode=$1 owner=$2
  extra=$(printf '%o' $((8#$mode & ~8#$max & 8#7777)))
  if [ "$extra" != "0" ]; then
    severity=low
    if [ $((8#$mode & 8#022)) -ne 0 ]; then
      severity=high
    else
      case "$path" in /etc/shadow | /etc/gshadow) [ $((8#$mode & 8#007)) -ne 0 ] && severity=high ;; esac
    fi
    ad_finding LNX-PERM-MODE "$severity" misconfiguration "Permissões de arquivo sensível mais abertas que o recomendado" \
      "$path has mode $mode (recommended $max or stricter)" \
      "Ajuste com chmod $max $path (ou mais restritivo)." "$REFS" "$path"
  fi
  if [ "$owner" != "0" ]; then
    ad_finding LNX-PERM-OWNER medium misconfiguration "Arquivo sensível não pertence ao root" \
      "$path is owned by uid $owner" "Ajuste com chown root $path." "$REFS" "$path"
  fi
}

ad_check_mode /etc/passwd 644
ad_check_mode /etc/group 644
ad_check_mode /etc/shadow 640
ad_check_mode /etc/gshadow 640
ad_check_mode /etc/ssh/sshd_config 600

if ad_has find; then
  WRITABLE=$(find "$AD_ROOT/etc" -xdev -type f -perm -0002 2>/dev/null | head -n "$MAX_ITEMS")
  OLD_IFS=$IFS
  IFS='
'
  set -f # file names may hold wildcard characters
  for file in $WRITABLE; do
    shown=${file#"$AD_ROOT"}
    ad_finding LNX-PERM-WORLD-WRITABLE high misconfiguration "Arquivo gravável por qualquer usuário em /etc" \
      "$shown is world-writable" "Remova a permissão de escrita de outros: chmod o-w $shown." "$REFS" "$shown"
  done
  set +f
  IFS=$OLD_IFS
else
  ad_warn "find is not available: world-writable files in /etc were not searched."
fi

if [ "$AD_IS_ROOT" != 1 ]; then
  ad_partial LNX-PERM-PARTIAL-CHECK "diretórios ilegíveis de /etc podem ter sido ignorados na busca" "$REFS"
fi
ad_done
