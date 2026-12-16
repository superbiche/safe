#!/usr/bin/env bash
# Manual imports use one snapshot. No live registry or operator confirmation.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: synthetic exports and isolated stores only.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/core"
work=$SAFE_TEST_ROOT/tmp
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }

exercise() (
  local layout variant=$1 doc="$work/$1 in file" word
  layout=$(safe_test_layout "$ROOT" "$work/$variant" --roots-under "$work/$variant-roots")
  set -- --no-init --version
  source "$layout/safe-run" >/dev/null
  if [[ $variant == standalone ]]; then CORE_EXE="$layout/no-core"; fi
  registry_verified_integrity() {
    printf '%s %s %s\n' "$@" >>"$work/calls"
    printf '{}\n' >"$doc"
    printf sha-STUB
  }
  refuse() {
    local expected=$1 rc=0
    shift
    (cmd_host_allow_import "$doc" "$@" </dev/null) >"$work/out" 2>"$work/err" || rc=$?
    [[ $rc == "$expected" && ! -s $work/out && -s $work/err && ! -s $work/calls ]] || fail "$variant refusal ($rc)"
    [[ ! -e $HOST_ALLOW_FILE && ! -e $CONFIG_FILE ]] || fail "unexpected initialization"
  }
  : >"$work/calls"
  mkfifo "$doc"
  refuse 1 --dry-run
  rm "$doc"
  printf '{"schema":"safe-host-allow-export/1","packages":{}}\0' >"$doc"
  refuse 1 --dry-run
  printf '{"schema":"safe-host-allow-export/1","packages":{}} {}' >"$doc"
  refuse 1
  if [[ $variant == built ]]; then
    printf '%s' '{"schema":"safe-host-allow-export/1","packages":{"p":{"version":"1","\u0076ersion":"2"}}}' >"$doc"
    refuse 1 --dry-run
  fi
  cat >"$doc" <<'JSON'
{"schema":"safe-host-allow-export/2","host":"other","install_allowances":[{}],"packages":{
 "Z":{"version":"1","added":"2026-02-29","sha":"sha-STUB"},
 " @Pack/Tool ":{"version":"1.0","ecosystem":"bun","reason":"old","added":"2024-02-29",
   "block_override":{"advisories":["STUB:1"],"accepted":"2024-02-29"}},
 "Py_Name":{"version":"1!2.3","ecosystem":"py"},
 "e":{"version":"1","ecosystem":"other"},
 "invalid@1":{"version":"1"},
 "name\nextra":{"version":"1"},
 "bad-date":{"version":"1","block_override":{"advisories":["A"],"accepted":"2026-02-29"}},
 "bad-id":{"version":"1","block_override":{"advisories":["A\n"],"accepted":"2024-02-29"}},
 "bad-version":{"version":"1\n"},
 "null":null,"range":{"version":"^2"},"x":{"version":"1","sha":"a\u0000b"}
}}
JSON
  SAFE_RUN_NO_INIT=0
  refuse 102
  local -a plan=()
  prepare_host_import plan "$doc"
  [[ ${#plan[@]} == 84 && ${plan[1]} == @pack/tool && ${plan[5]} == 2024-02-29 &&
     ${plan[6]} == '{"advisories":["STUB:1"],"accepted":"2024-02-29"}' && -z ${plan[19]} ]]
  { cmd_host_allow_import "$doc" --dry-run 2>"$work/$variant.err"; read -r word; } <<<stdin
  [[ $word == stdin && ! -e $HOST_ALLOW_FILE && ! -e $CONFIG_FILE ]]
  diff -u <(printf '%s\n' '@pack/tool 1.0 bun' 'Py_Name 1!2.3 py' 'z 1 npm') "$work/calls"
  grep -q '3 to add, 9 skipped' "$work/$variant.err"
  echo "ok - $variant manual import preserves stdin, validates once and does not initialize on refusal or preview"

  [[ $variant == built ]] || exit 0
  : >"$work/calls"
  printf '%s' '{"schema":"safe-host-allow-export/1","packages":{"a":{"version":"1"},"b":{"version":"2"}}}' >"$doc"
  export REAL_CORE=$CORE_EXE
  CORE_EXE="$work/skew"
  cat >"$CORE_EXE" <<'SH'
#!/usr/bin/env bash
set -eu
[[ $1 == run-host-import ]] || exec "$REAL_CORE" "$@"
mapfile -d '' -t frame < <("$REAL_CORE" "$@")
case $FAULT in
  silent) exit 0 ;;
  short) printf '%s\0' host-import; exit 0 ;;
  header) frame[0]=other ;;
  extra) frame+=(extra) ;;
  order) frame[1]=$(jq -c reverse <<<"${frame[1]}") ;;
  missing) frame[1]='[]' ;;
  version) frame[1]=$(jq -c '.[1].version="3"' <<<"${frame[1]}") ;;
  override) frame[1]=$(jq -c '.[0].override={advisories:["A"],accepted:"2024-02-29"}' <<<"${frame[1]}") ;;
esac
printf '%s\0' "${frame[@]}"
if [[ $FAULT == late ]]; then exit 3; fi
SH
  chmod +x "$CORE_EXE"
  export FAULT
  for FAULT in silent short header extra order missing version override late; do
    refuse 100 --dry-run
    grep -q 'dispatcher unusable' "$work/err"
  done
  echo 'ok - broken import replies stop before any registry lookup'
)
exercise built
exercise standalone
cmp "$work/built.err" "$work/standalone.err"
