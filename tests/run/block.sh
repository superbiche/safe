#!/usr/bin/env bash
# Exercise only synthetic blocklists in private layouts.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: no real runner stores or packages.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/core"
work=$SAFE_TEST_ROOT/tmp
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }

exercise() (
  local mode=$1 layout input="$work/input file" val pid i rc
  local -a pids=()
  layout=$(safe_test_layout "$ROOT" "$work/$mode" --roots-under "$work/$mode-roots")
  set -- --no-init --version
  source "$layout/safe-run" >/dev/null
  if [[ $mode == standalone ]]; then CORE_EXE="$layout/no-core"; fi
  date() { if [[ $1 == -I ]]; then echo 2026-03-01; else command date "$@"; fi; }
  curl() { printf 'partial\n'; return 7; }
  ensure_dirs
  invoke() {
    local want=$1
    shift
    rc=0
    (run_entry safe-run --no-init block "$@") >"$work/out" 2>"$work/err" || rc=$?
    if (( rc != want )); then cat "$work/err" >&2; fail "$mode $1 expected $want got $rc"; fi
    if (( want )); then
      cmp "$BLOCKED_FILE" "$work/saved" || fail "changed store on failure"
      [[ ! -s $work/out ]] || fail "stdout on failure"
    fi
    if compgen -G "$CONFIG_DIR/.block.*" >/dev/null; then fail 'staging leak'; fi
  }
  printf '%s\n' '{"extra":7,"packages":{"Z":{},"z":{"note":3},"other":{"added":"old"}}}' >"$BLOCKED_FILE"
  { invoke 0 add ' Foo '; read -r val; } <<<stdin
  [[ $val == stdin && $(stat -c %a "$BLOCKED_FILE") == 600 ]]
  invoke 0 add '@Org/*'
  invoke 0 remove Z
  invoke 0 rm ' OTHER '
  invoke 0 remove missing
  printf ' ABC | legacy\r\n\nFOO\r\n@Org/Item\nbad name\nbad name\n' >"$input"
  invoke 0 import "$input"
  [[ $(grep -c 'skipping invalid package entry: bad name' "$work/err") == 1 ]]
  grep -q 'blocklist now has 5 entries' "$work/err"
  printf '%s\n' '{"packages":{"aBc":{"added":"first"},"www":{"added":null},"ABC":{"added":"last","reason":"ignored"}}}' >"$input"
  invoke 0 import "$input"
  jq -e '.extra == 7 and (.packages|keys_unsorted) == ["z","foo","@org/*","abc","@org/item","www"]
    and .packages.z == {note:3} and .packages.abc == {added:"last"} and .packages.www == {added:"2026-03-01"}' "$BLOCKED_FILE" >/dev/null
  jq -cS . "$BLOCKED_FILE" >"$work/$mode.store"
  printf '\357\273\277{"packages":{"bom":{}}}\n' >"$input"
  invoke 0 import "$input"
  for val in true false 5 null '"quoted"'; do
    printf '%s\n' "$val" >"$input"
    invoke 0 import "$input"
  done
  jq -e '(.packages|keys_unsorted)[6:] == ["bom","false","null"]' "$BLOCKED_FILE" >/dev/null
  cp "$BLOCKED_FILE" "$work/saved"
  invoke 1 add 'x@1'
  invoke 1 remove 'bad name'
  invoke 1 import 'https://example.invalid/list'
  for val in '{' '[]' '{}' '{"packages":{}} {}' '{"packages":{"x":1}}' '{"packages":{"a":{},"b":{"added":42}}}'; do
    printf '%s\n' "$val" >"$input"
    invoke 1 import "$input"
  done
  mkfifo "$work/$mode.pipe"
  invoke 1 import "$work/$mode.pipe"
  for val in '{' '{}' '{"packages":[]}' '{"packages":{"x":false}}' '{"packages":{}} {}'; do
    printf '%s\n' "$val" >"$BLOCKED_FILE"
    cp "$BLOCKED_FILE" "$work/saved"
    invoke 1 add x
  done
  echo '{"packages":{}}' >"$BLOCKED_FILE"
  for i in {1..8}; do
    (if (( i % 2 )); then CORE_EXE="$layout/no-core"; fi; cmd_block_add "item$i") 2>/dev/null &
    pids+=("$!")
  done
  for pid in "${pids[@]}"; do wait "$pid" || fail 'concurrent writer failed'; done
  [[ $(jq '.packages|length' "$BLOCKED_FILE") == 8 ]] || fail 'lost concurrent edit'
  echo "ok - $mode block edits, import order, malformed inputs and concurrent writers"
  if [[ $mode == standalone ]]; then exit 0; fi
  export REAL_CORE=$CORE_EXE FAULT
  CORE_EXE="$work/skew"
  cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/env bash
if [[ $1 != run-block ]]; then exec "$REAL_CORE" "$@"; fi
cat >/dev/null
jq '.packages.x = {added:"2026-03-01"}' "$3/store" >"$3/candidate"
case $FAULT in
  silent) exit 0 ;;
  short) printf '%s\0' add x end ;;
  redirect) printf '%s\0' remove x 9 end ;;
  count) printf '%s\0' add x 8 end ;;
  extra) printf '%s\0' add x 9 junk end ;;
  late) printf '%s\0' add x 9 end; exit 3 ;;
  unrelated) echo '{"packages":{}}' >"$3/candidate"; printf '%s\0' add x 0 end ;;
  changed) echo '{"packages":{"external":{}}}' | tee "$SAVED" >"$BLOCKED_PATH"; printf '%s\0' add x 9 end ;;
esac
STUB
  chmod +x "$CORE_EXE"
  cp "$BLOCKED_FILE" "$work/saved"
  export SAVED="$work/saved" BLOCKED_PATH="$BLOCKED_FILE"
  for FAULT in silent short redirect extra late; do invoke 100 add x; done
  for FAULT in count unrelated changed; do invoke 1 add x; done
  echo 'ok - broken replies and changed snapshot refused before rename'
)
exercise built
exercise standalone
cmp "$work/built.store" "$work/standalone.store"

# Alternate shell and static writers on independent identical snapshots,
# then interleave them on the same live lock in this scratch layout.
(
  layout=$(safe_test_layout "$ROOT" "$work/native" --strict-env --roots-under "$work/native-roots")
  core=$layout/safe-core
  path=$work/native-roots/config/run/blocked.json
  PATH=/missing "$core" run block add seed >"$work/out" 2>"$work/err"
  [[ ! -s $work/out && -f $path && $(stat -c %a "$path") == 600 ]]
  printf '%s\n' '{"extra":9007199254740993,"packages":{"Z":{},"z":{"note":3}}}' >"$path"
  compare_edit() {
    local want=$1 rc=0
    shift
    cp "$path" "$work/before"
    "$layout/safe-run" --no-init block "$@" >"$work/out" 2>"$work/err" || rc=$?
    [[ $rc == "$want" && ! -s $work/out ]] || fail "shell $1: $rc"
    mv "$path" "$work/expected"
    cp "$work/before" "$path"
    rc=0
    PATH=/missing "$core" run --no-init block "$@" >"$work/native.out" 2>"$work/native.err" || rc=$?
    [[ $rc == "$want" && ! -s $work/native.out ]] || fail "native $1: $rc"
    cmp "$path" "$work/expected"
    cmp "$work/err" "$work/native.err"
    if (( rc )); then cmp "$path" "$work/before"; fi
  }
  compare_edit 0 add ' Foo '
  compare_edit 0 add '@Org/*'
  compare_edit 0 remove Z
  compare_edit 0 rm ' FOO '
  printf ' ABC | legacy\r\n\nFOO\r\n@Org/Item\nbad name\nbad name\n' >"$work/import"
  compare_edit 0 import "$work/import"
  printf '%s\n' '{"packages":{"aBc":{"added":"first"},"www":{},"ABC":{"added":"last"}}}' >"$work/import"
  compare_edit 0 import "$work/import"
  printf '{' >"$work/import"
  compare_edit 1 import "$work/import"
  compare_edit 1 add 'pkg@1'
  printf '{"packages":{}}\n' >"$path"
  pids=()
  for i in {1..12}; do
    if (( i % 2 )); then
      "$layout/safe-run" --no-init block add "item$i" 2>/dev/null &
    else
      PATH=/missing "$core" run --no-init block add "item$i" 2>/dev/null &
    fi
    pids+=("$!")
  done
  for pid in "${pids[@]}"; do wait "$pid" || fail 'mixed writer failed'; done
  [[ $(jq '.packages|length' "$path") == 12 ]] || fail 'lost concurrent edit'
  echo 'ok - native and shell block edits agree and share the writer lock'
)
