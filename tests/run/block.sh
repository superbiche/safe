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
  local layout input="$work/input file" val pid i rc
  local -a pids=()
  layout=$(safe_test_layout "$ROOT" "$work/edits" --strict-env --roots-under "$work/edit-roots")
  CONFIG_DIR=$work/edit-roots/config/run BLOCKED_FILE=$work/edit-roots/config/run/blocked.json
  printf 'remote\n' >"$work/list"
  mkdir -p "$CONFIG_DIR"
  invoke() {
    local want=$1
    shift
    rc=0
    "$layout/safe-run" --no-init block "$@" >"$work/out" 2>"$work/err" || rc=$?
    if (( rc != want )); then cat "$work/err" >&2; fail "$1 expected $want got $rc"; fi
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
  mkfifo "$work/pipe"
  invoke 1 import "$work/pipe"
  for val in '{' '{}' '{"packages":[]}' '{"packages":{"x":false}}' '{"packages":{}} {}'; do
    printf '%s\n' "$val" >"$BLOCKED_FILE"
    cp "$BLOCKED_FILE" "$work/saved"
    invoke 1 add x
  done
  echo '{"packages":{}}' >"$BLOCKED_FILE"
  for i in {1..8}; do
    "$layout/safe-run" --no-init block add "item$i" 2>/dev/null &
    pids+=("$!")
  done
  for pid in "${pids[@]}"; do wait "$pid" || fail 'concurrent writer failed'; done
  [[ $(jq '.packages|length' "$BLOCKED_FILE") == 8 ]] || fail 'lost concurrent edit'
  echo "ok - block edits, import order, malformed inputs and concurrent writers"
)
exercise

# Emit a valid prefix even on a failed transfer. Probe the actual store lock
# from curl.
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
    rc=0
    { CURL_HOME=/missing SSL_CERT_FILE=/missing "$2/safe-run" --no-init block import https://example.invalid/list >out 2>err || rc=$?; read -r word; } <<<caller
    [[ $rc == 1 && $word == caller && ! -s out ]]
    grep -q "blocklist download failed" err
    if grep -q private-marker err; then exit 1; fi
    cmp before "$3/blocked.json"
    touch complete
    "$2/safe-run" --no-init block import https://example.invalid/list >out 2>err
    [[ ! -s out && $(wc -l <downloads) == 2 && $(wc -l <ready) == 2 ]]
  ' _ "$work" "$layout" "$cfg"
  jq -e '(.packages|keys_unsorted)==["peer","remote"]' "$cfg/blocked.json" >/dev/null
  echo 'ok - failed transfers discard partial input, fetch before locking'
)
if [[ -x /usr/bin/mount ]] && /usr/bin/unshare -r -m /usr/bin/true 2>/dev/null; then
  exercise_download
elif [[ ${SAFE_TEST_STRICT:-0} == 1 ]]; then
  fail 'blocklist transfer fixture needs a mount namespace to mask curl'
else
  echo 'skip - cannot mask system curl for the partial transfer fixture'
fi
