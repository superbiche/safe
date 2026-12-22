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
  curl() { echo called >>"$work/shell-curl"; return 9; }
  printf 'remote\n' >"$work/list"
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
  jq -e --arg today "$(date -I)" '.extra == 7 and (.packages|keys_unsorted) == ["z","foo","@org/*","abc","@org/item","www"]
    and .packages.z == {note:3} and .packages.abc == {added:"last"} and .packages.www == {added:$today}' "$BLOCKED_FILE" >/dev/null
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
  invoke 1 import "file://$work/missing"
  grep -q "blocklist download failed" "$work/err"
  invoke 1 import "$work/missing"
  invoke 1 import "$work/dir://missing"
  grep -q "cannot read blocklist input" "$work/err"
  { invoke 0 import "file://$work/list"; read -r val; } <<<caller
  [[ $val == caller ]]
  jq -e '.packages.remote' "$BLOCKED_FILE" >/dev/null
  cp "$BLOCKED_FILE" "$work/saved"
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
    (cmd_block_add "item$i") 2>/dev/null &
    pids+=("$!")
  done
  for pid in "${pids[@]}"; do wait "$pid" || fail 'concurrent writer failed'; done
  [[ $(jq '.packages|length' "$BLOCKED_FILE") == 8 ]] || fail 'lost concurrent edit'
  echo "ok - $mode block edits, import order, malformed inputs and concurrent writers"
  cp "$BLOCKED_FILE" "$work/saved"
  export REAL_CORE=$CORE_EXE FAULT CALLS=$work/calls
  CORE_EXE="$work/skew"
  invoke 100 add x
  invoke 100 remove item1
  invoke 100 import "file://$work/list"
  [[ ! -e $work/shell-curl ]]
  cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/env bash
if [[ $1 != run-change ]]; then exec "$REAL_CORE" "$@"; fi
echo called >>"$CALLS"
case $FAULT in
  silent) exit 0 ;;
  short) printf '%s\0' run-change/2 block add 0 ;;
  redirect) printf '%s\0' run-change/2 block remove 0 end ;;
  family) printf '%s\0' run-change/2 host-allow add 0 end ;;
  terminal) printf '%s\0' run-change/2 block add 102 end ;;
  extra) printf '%s\0' run-change/2 block add 0 end junk ;;
  late) "$REAL_CORE" "$@"; exit 3 ;;
esac
STUB
  chmod +x "$CORE_EXE"
  for FAULT in silent short redirect family terminal extra late; do
    : >"$CALLS"
    rc=0
    (run_entry safe-run --no-init block add x) >"$work/out" 2>"$work/err" || rc=$?
    [[ $rc == 100 && ! -s $work/out && $(wc -l <"$CALLS") == 1 ]]
    grep -Fq 'block change unconfirmed' "$work/err"
    if [[ $FAULT == late ]]; then
      jq -e '.packages.x and (.packages|length)==9' "$BLOCKED_FILE" >/dev/null
    else
      cmp "$BLOCKED_FILE" "$work/saved"
    fi
  done
  echo 'ok - missing or broken writer refused, published change never retried'
)
exercise built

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
  compare_edit 0 import "file://$work/import"
  compare_edit 1 import "file://$work/missing"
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

# Emit a valid prefix even on a failed transfer. Probe the actual store lock
# from curl, then make sure a lost receipt cannot cause a second download.
exercise_download() (
  layout=$(safe_test_layout "$ROOT" "$work/url" --strict-env --roots-under "$work/url-roots")
  cfg=$work/url-roots/config/run
  mkdir -p "$cfg"
  printf '{"install":{"network":{"proxy":"https://proxy.invalid","no_proxy":"local"}}}\n' >"$cfg/config.json"
  printf '{"packages":{"peer":{}}}\n' >"$cfg/blocked.json"
  cp "$cfg/blocked.json" "$work/before"
  printf '#!/usr/bin/bash\nset -eu\nwork=%q\n' "$work" >"$work/curl"
  cat >>"$work/curl" <<'STUB'
echo called >>"$work/downloads"
[[ $# == 5 && $1 == -q && $2 == -fsSL && $3 == --globoff && $4 == -- && $5 == https://example.invalid/list ]]
[[ $https_proxy == https://proxy.invalid && $no_proxy == local && ! -v CURL_HOME && ! -v SSL_CERT_FILE ]]
[[ /proc/$$/fd/0 -ef /dev/null ]]
flock -n "$work/url-roots/config/run/blocked.json.lock" true
echo ready >>"$work/ready"
echo remote
echo private-marker >&2
[[ -e $work/complete ]]
STUB
  chmod +x "$work/curl"
  /usr/bin/unshare -r -m /usr/bin/bash -euc '
    cd "$1"
    /usr/bin/mount --bind "$1/curl" /usr/bin/curl
    [[ /usr/bin/curl -ef $1/curl ]]
    for source in missing example.invalid/list "$1/dir://missing"; do
      rc=0
      "$2/safe-run" --no-init block import "$source" >out 2>err || rc=$?
      [[ $rc == 1 && ! -s out && ! -e downloads ]]
      grep -q "cannot read blocklist input" err
    done
    for lane in safe-run safe-core; do
      cmd=("$2/$lane")
      if [[ $lane == safe-core ]]; then cmd+=(run); fi
      rc=0
      { CURL_HOME=/missing SSL_CERT_FILE=/missing "${cmd[@]}" --no-init block import https://example.invalid/list >out 2>err || rc=$?; read -r word; } <<<caller
      [[ $rc == 1 && $word == caller && ! -s out ]]
      grep -q "blocklist download failed" err
      if grep -q private-marker err; then exit 1; fi
      cmp before "$3/blocked.json"
    done
    touch complete
    mv "$2/safe-core" "$2/core"
    cat >"$2/safe-core" <<\STUB
#!/usr/bin/bash
if [[ $1 != run-change ]]; then exec "${0%/*}/core" "$@"; fi
"${0%/*}/core" "$@"
exit 3
STUB
    chmod +x "$2/safe-core"
    rc=0
    "$2/safe-run" --no-init block import https://example.invalid/list >out 2>err || rc=$?
    [[ $rc == 100 && ! -s out && $(wc -l <downloads) == 3 && $(wc -l <ready) == 3 ]]
    grep -q "block change unconfirmed" err
  ' _ "$work" "$layout" "$cfg"
  jq -e '(.packages|keys_unsorted)==["peer","remote"]' "$cfg/blocked.json" >/dev/null
  echo 'ok - failed transfers discard partial input, fetch before locking and never replay a committed import'
)
if [[ -x /usr/bin/mount ]] && /usr/bin/unshare -r -m /usr/bin/true 2>/dev/null; then
  exercise_download
elif [[ ${SAFE_TEST_STRICT:-0} == 1 ]]; then
  fail 'blocklist transfer fixture needs a mount namespace to mask curl'
else
  echo 'skip - cannot mask system curl for the partial transfer fixture'
fi
