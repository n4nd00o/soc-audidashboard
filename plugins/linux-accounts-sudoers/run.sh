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

# linux-accounts-sudoers: UID 0 accounts, empty passwords, NOPASSWD ALL (CIS 5.4 / 6.2).
REFS="CIS Distribution Independent Linux Benchmark 5.4 (User Accounts and Environment)|CIS Distribution Independent Linux Benchmark 6.2 (User and Group Settings)|ISO27002:2022 5.18|ISO27002:2022 8.2"
MAX_ITEMS=20
SKIPPED=""

# Extra UID 0 accounts (passwd is world readable).
UID0_LIST=$(awk -F: '$3 == 0 && $1 != "root" { print $1 }' "$AD_ROOT/etc/passwd" 2>/dev/null | head -n "$MAX_ITEMS")
NL='
'
OLD_IFS=$IFS
IFS=$NL
set -f # account names and sudo rules may hold glob characters
for account in $UID0_LIST; do
  ad_finding LNX-ACC-UID0-EXTRA high misconfiguration "Existe outra conta com UID 0 além do root" \
    "Account $account has UID 0" "Remova a conta ou atribua um UID único; só o root deve ter UID 0." "$REFS" "$account"
done
set +f
IFS=$OLD_IFS

# Accounts with an empty password field (shadow needs root).
if [ -r "$AD_ROOT/etc/shadow" ]; then
  EMPTY_LIST=$(awk -F: '$2 == "" { print $1 }' "$AD_ROOT/etc/shadow" | head -n "$MAX_ITEMS")
  IFS=$NL
  set -f
  for account in $EMPTY_LIST; do
    ad_finding LNX-ACC-EMPTY-PASSWORD high misconfiguration "Conta com senha vazia" \
      "Account $account has an empty password field" "Defina uma senha forte ou bloqueie a conta (passwd -l)." "$REFS" "$account"
  done
  set +f
  IFS=$OLD_IFS
else
  SKIPPED="$SKIPPED /etc/shadow"
fi

# Sudo rules that give passwordless root (sudoers is readable by root only).
SUDO_FILES=""
for f in "$AD_ROOT/etc/sudoers" "$AD_ROOT"/etc/sudoers.d/*; do
  case $f in
    *"$NL"*)
      ad_warn "A sudoers file whose name contains a newline was skipped."
      continue
      ;;
  esac
  [ -f "$f" ] && [ -r "$f" ] && SUDO_FILES="$SUDO_FILES$f$NL"
done
if [ -n "$SUDO_FILES" ]; then
  # One file name per line: split on newlines only, never on spaces, and never expand globs.
  IFS=$NL
  set -f
  # shellcheck disable=SC2086
  RULES=$(awk '
    /^[ \t]*#/ || /^[ \t]*$/ { next }
    /NOPASSWD:/ {
      # Tags apply to every command after them, until the opposite tag.
      line = $0; sub(/^[^=]*=/, "", line); gsub(/\([^)]*\)/, "", line)
      count = split(line, items, ","); free = 0; root = 0
      for (i = 1; i <= count; i++) {
        item = items[i]; gsub(/^[ \t]+|[ \t]+$/, "", item)
        while (match(item, /^[A-Z_]+:[ \t]*/)) {
          tag = substr(item, 1, RLENGTH); item = substr(item, RLENGTH + 1)
          if (tag ~ /^NOPASSWD:/) free = 1
          if (tag ~ /^PASSWD:/) free = 0
        }
        if (free && item == "ALL") root = 1
      }
      if (root) { gsub(/[ \t]+/, " "); print }
    }
  ' $SUDO_FILES | head -n "$MAX_ITEMS")
  for rule in $RULES; do
    ad_finding LNX-ACC-SUDO-NOPASSWD-ALL medium misconfiguration "Regra sudo concede root sem senha (NOPASSWD: ALL)" \
      "Sudo rule: $rule" "Restrinja a regra a comandos específicos ou exija senha." "$REFS" "$rule"
  done
  set +f
  IFS=$OLD_IFS
else
  SKIPPED="$SKIPPED /etc/sudoers"
fi

if [ -n "$SKIPPED" ] && [ "$AD_IS_ROOT" != 1 ]; then
  ad_partial LNX-ACC-PARTIAL-CHECK "arquivos de contas e sudoers ilegíveis ($SKIPPED )" "$REFS"
fi
ad_done
