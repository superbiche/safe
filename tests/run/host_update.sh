#!/usr/bin/env bash
# Operator checks and unconfirmed host updates. No live registry or terminal.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: no real runner stores or packages.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/core"
work=$SAFE_TEST_ROOT/tmp
layout=$(safe_test_layout "$ROOT" "$work/layout" --strict-env --roots-under "$work/roots")
file=$work/roots/config/run/host-allow.json
shell=$layout/safe-run
core=$layout/safe-core
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }
check() {
  local want=$1 rc=0
  shift
  { "$@" >"$work/out" 2>"$work/err" || rc=$?; read -r v; } <<<caller
  [[ $v == caller && $rc == "$want" && ! -s $work/out && -s $work/err ]] || fail "$* returned $rc"
}
native() { PATH=/missing "$core" run --no-init "$@"; }
for entry in native "$shell"; do
  opts=()
  if [[ $entry == "$shell" ]]; then opts=(--no-init); fi
  check 102 "$entry" "${opts[@]}" host-allow update example@1.2.3 --bad
  grep -q 'interactive operator terminal' "$work/err"
  [[ ! -e $file && ! -e $file.lock ]]
done
mkdir -p "${file%/*}"
printf '%s\n' '{"packages":{"example":{"version":"1.0.0","ecosystem":"npm"}}}' >"$file"
cp "$file" "$work/saved"
printf '#!/bin/sh\ntouch "$0.called"\nexit 20\n' >"$layout/safe-audit"
for context in non-tty interactive; do
  { "$core" run-change host-allow update "checked-$context" 90 example@1.2.3 >"$work/frame" 2>"$work/err"; read -r v; } <<<caller
  [[ $v == caller ]]
  printf '%s\0' run-change/2 host-allow update 102 end | cmp - "$work/frame"
  grep -q 'interactive operator terminal' "$work/err"
done
[[ ! -e $layout/safe-audit.called && ! -e $file.lock ]]
echo 'ok - claimed interactive output never authorizes host updates or consumes stdin'

# Exercise the receipt reader with synthetic replies only. A real update
# requires an operator terminal in both the runner and the core.
(
  set -- --no-init --version
  source "$shell" >/dev/null
  mv "$core" "$core.real"
  rc=0; (run_grant_change host-allow update example@1.2.3) 2>"$work/err" || rc=$?
  [[ $rc == 100 ]] && grep -q "install.sh" "$work/err" || fail "missing writer permitted"
  cat >"$core" <<'STUB'
#!/usr/bin/env bash
[[ $1 != run-change-check ]] || exec "$0.real" "$@"
[[ $1 == run-change && $2 == host-allow && $3 == update ]] || exit 3
echo call >>"$0.calls"
case $(cat "$0.fault") in
  silent) exit 0 ;;
  short) printf '%s\0' run-change/2 host-allow; exit 0 ;;
  family) set -- "$1" scripts-allow "$3" ;;
  op) set -- "$1" "$2" remove ;;
  extra) printf '%s\0' extra ;;
  code) printf '%s\0' run-change/2 "$2" "$3" 4 end; exit 0 ;;
esac
printf '%s\0' run-change/2 "$2" "$3" 0 end
if [[ $(cat "$0.fault") == late ]]; then exit 3; fi
STUB
  chmod +x "$core"
  for fault in silent short family op extra code late; do
    echo "$fault" >"$core.fault"
    : >"$core.calls"
    rc=0
    (run_grant_change host-allow update example@1.2.3) >"$work/out" 2>"$work/err" || rc=$?
    [[ $rc == 100 && ! -s $work/out && $(wc -l <"$core.calls") == 1 ]] || fail "$fault: $rc"
    grep -q 'host-allow change unconfirmed' "$work/err"
    cmp "$file" "$work/saved"
  done
)
echo 'ok - host update rejects malformed or lost receipts without retrying'
