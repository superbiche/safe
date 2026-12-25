#!/usr/bin/env bash
# Script revocation and project terminal checks.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: no real runner stores or packages.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/core"
work=$SAFE_TEST_ROOT/tmp
layout=$(safe_test_layout "$ROOT" "$work/layout" --strict-env --roots-under "$work/roots")
file=$work/roots/config/run/scripts-allow.json
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }
check() {
  local want=$1 rc=0
  shift
  { "$@" >"$work/out" 2>"$work/err" || rc=$?; read -r v; } <<<caller
  [[ $v == caller && $rc == "$want" && ! -s $work/out && -s $work/err ]] || fail "$* returned $rc"
}
run() { "$layout/safe-run" --no-init "$@"; }
for verb in add remove rm; do
  check 102 run one-shot-project "$verb" 'a directory'
  grep -q 'interactive operator terminal' "$work/err"
done
check 102 run scripts-allow add foo@1.2.3 --bad
check 0 run scripts-allow rm missing
[[ ! -e $file && ! -e $file.lock && ! -e $work/roots/data/run/audit.log ]] || fail 'seeded a cold store'
echo 'ok - terminal checks precede options and probes, absent removal and project refusals leave cold roots alone'

mkdir -p "${file%/*}"
printf '%s\n' '{"extra":9007199254740993,"packages":{"Z":{},"z":{"note":3},"other":{"added":"old"}}}' >"$file"
check 0 run scripts-allow remove Z
check 0 run scripts-allow rm ' OTHER '
[[ $(stat -c %a "$file") == 600 ]]
grep -q '9007199254740993' "$file"
jq -e '(.packages|keys_unsorted)==["z"] and .packages.z.note==3' "$file" >/dev/null
jq -n '{packages:([range(8)|{key:("item"+tostring),value:{}}]|from_entries)}' >"$file"
pids=()
for i in {0..7}; do
  run scripts-allow remove "item$i" 2>/dev/null &
  pids+=("$!")
done
for pid in "${pids[@]}"; do wait "$pid" || fail 'concurrent update'; done
jq -e '.packages=={}' "$file" >/dev/null
for bad in '{' '{}' '{"packages":[]} ' '{"packages":{}} {}' '{"packages":{"pkg":"legacy"}}' '{"packages":{},"packages":{}}'; do
  printf '%s\n' "$bad" >"$file"
  cp "$file" "$work/saved"
  check 1 run scripts-allow remove pkg
  check 1 run scripts-allow rm "legacy!"
  grep -q "cannot update scripts-allow" "$work/err"
  cmp "$file" "$work/saved"
done
rm "$file"
mkfifo "$file"
check 1 run scripts-allow remove pkg
rm "$file"
echo '{"packages":{"pkg":{}}}' >"$work/real"
ln -s "$work/real" "$file"
check 0 run scripts-allow remove pkg
[[ ! -L $file ]]
jq -e '.packages.pkg=={}' "$work/real" >/dev/null
cp "$work/real" "$file"
rm "$file.lock"
ln -s "$work/real" "$file.lock"
check 1 run scripts-allow remove pkg
cmp "$work/real" "$file"
rm "$file.lock"
echo 'ok - legacy keys, concurrent writers, invalid stores, FIFOs and links'
