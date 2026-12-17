#!/usr/bin/env bash
# Synthetic GPG records only. The signed follow suites exercise GPG itself.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: no local keyrings, stores or operator terminal.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/core"
work=$SAFE_TEST_ROOT/tmp
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }

exercise() (
  local variant=$1 layout key sub other keys pins good valid modern token status result rc line
  layout=$(safe_test_layout "$ROOT" "$work/$variant" --roots-under "$work/$variant-roots" --strict-env)
  set -- --no-init --version
  source "$layout/safe-run" >/dev/null
  if [[ $variant == standalone ]]; then CORE_EXE=$layout/missing; fi
  printf -v key '%040X' 10
  printf -v sub '%064X' 11
  printf -v other '%040X' 12
  pins="[\"$key\"]"
  good='[GNUPG:] GOODSIG fixture'
  valid="[GNUPG:] VALIDSIG $key"
  modern="[GNUPG:] VALIDSIG $sub 2026-03-01 1 0 4 0 22 8 00 $key"
  printf -v keys 'pub:u:\nfpr:::::::::%s:\nuid:::::::::fixture:\nsub:e:\nfpr:::::::::%s:\n' "$key" "$sub"
  check() {
    local rc=0 result=stale
    safe_gpg_primary result "$1" "$2" printf '%s' "$3" || rc=$?
    [[ $result == "$4" ]] || fail "$variant $1 wrong primary"
    if [[ -z $4 ]]; then [[ $rc == 1 ]]; else [[ $rc == 0 ]]; fi
  }
  check export '' "$keys" "$key"
  check subkey "$sub" "$keys" "$key"
  check subkey "$key" "$keys" ''
  check subkey "$sub" "${keys/pub:u:/pub:r:}" "$key"
  check export '' "${keys/pub:u:/pub:r:}" ''
  check export '' "${keys/pub:u:/pub:e:}" ''
  check export '' "$keys$keys" ''
  check export '' $'pub:u:\nsub:u:\n'"fpr:::::::::$sub:" ''
  check subkey "$sub" "${keys/sub:e:/pub:u:}" ''
  # Decimal-looking strings must not compare equal through awk rounding.
  printf -v other '%040d' 1
  other=9${other:1}
  check subkey "${other%1}2" "${keys/$sub/$other}" ''
  for token in REVKEYSIG EXPKEYSIG EXPSIG KEYREVOKED KEYEXPIRED BADSIG ERRSIG; do
    printf -v status '%s\n[GNUPG:] %s fixture\n%s\n' "$good" "$token" "$modern"
    check release '' "$status" ''
    case $token in
      REVKEYSIG|EXPKEYSIG|EXPSIG) check follow '' "$status" '' ;;
      *) check follow '' "$status" "$key" ;;
    esac
  done
  for token in follow release; do
    check "$token" '' "$good"$'\n'"$valid" "$key"
    check "$token" '' "$modern"$'\n'"$good" "$key"
    check "$token" '' "$good" ''
    check "$token" '' "$valid" ''
    check "$token" '' "$good"$'\n'"$valid"$'\n'"$valid" ''
    check "$token" '' "$good"$'\n'"$valid"$'\n[GNUPG:] VALIDSIG\n' ''
    check "$token" '' "$good"$'\n'"$valid"$'\n[GNUPG:] EXPSIG 1\n' ''
  done
  late() { printf '%s\n%s\n' "$good" "$modern"; return 1; }
  result=stale
  if safe_gpg_primary result follow '' late; then fail 'accepted failed producer'; fi
  [[ -z $result ]]
  if safe_gpg_primary result follow '' printf '%s\n%s\0' "$good" "$modern"; then fail 'accepted raw NUL'; fi
  printf '%s %0160000d\377\n%s\n' "$good" 0 "$modern" >"$work/status"
  {
    follow_verified_primary "$work" "$pins" result
    [[ $result == "$key" ]]
    read -r line
    [[ $line == untouched ]]
  } <<<untouched
  if follow_verified_primary "$work" "[\"$sub\"]" result; then fail 'subkey counted as a pinned primary'; fi
  [[ -z $result ]]
  echo "ok - $variant key listings, subkey hints, signatures, status differences, pin checks and stdin"
  [[ $variant == built ]] || return 0

  export REAL_CORE=$CORE_EXE FAULT
  CORE_EXE=$work/skew
  cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/env bash
set -eu
if [[ $1 != gpg-status ]]; then exec "$REAL_CORE" "$@"; fi
case $FAULT in
  silent) cat >/dev/null; exit 0 ;;
  late) "$REAL_CORE" "$@"; exit 3 ;;
  short) cat >/dev/null; printf 'gpg-status\0end\0'; exit 0 ;;
esac
mapfile -d '' -t frame < <("$REAL_CORE" "$@")
case $FAULT in
  header) frame[0]=other ;;
  mode) frame[1]=other ;;
  drop) frame[2]='' ;;
  redirect) printf -v 'frame[2]' '%040X' 13 ;;
  inject) printf -v 'frame[2]' '%040X' 10 ;;
  extra) frame+=(extra) ;;
esac
printf '%s\0' "${frame[@]}"
STUB
  chmod +x "$CORE_EXE"
  for FAULT in silent short late header mode drop redirect extra inject; do
    for token in export subkey follow release; do
      local requested=''
      case $token in
        export) status=$keys ;;
        subkey) requested=$sub; status=$keys ;;
        *) status="$good"$'\n'"$modern" ;;
      esac
      if [[ $FAULT == inject ]]; then status=''; fi
      rc=0
      (safe_gpg_primary result "$token" "$requested" printf '%s' "$status") >"$work/out" 2>"$work/err" || rc=$?
      [[ $rc == 100 && ! -s $work/out ]] && grep -q 'dispatcher unusable' "$work/err" || fail "$FAULT $token $rc"
    done
  done

  # A parser error inside either follow loop must not become a signature
  # skip or reach the file's apply step.
  local src=$work/incoming cmd
  mkdir "$src"
  touch "$src/host-allow.first.json" "$src/private-registries.first.json"
  hostname() { printf local; }
  follow_pinned_signers() { printf -v "$1" '%s' "$pins"; }
  follow_keyring_init() { :; }
  follow_verify_copy() { printf '%s\n%s\n' "$good" "$valid" >"$2/status"; }
  prepare_follow_statement() { touch "$work/unexpected"; return 1; }
  private_core_path() { touch "$work/unexpected"; return 1; }
  FAULT=redirect
  for cmd in cmd_host_allow_follow cmd_private_registry_follow; do
    rc=0
    "$cmd" --dry-run --from "$src" >"$work/out" 2>"$work/err" || rc=$?
    [[ $rc == 100 && ! -e $work/unexpected && ! -s $work/out ]] || fail "$cmd parser failure rc=$rc"
    grep -q 'dispatcher unusable' "$work/err"
  done
  echo 'ok - broken frames cannot redirect, inject, drop or silently skip a signer'
)
exercise built
exercise standalone
