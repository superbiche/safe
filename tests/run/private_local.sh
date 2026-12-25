#!/usr/bin/env bash
# Private registry command boundaries, without a terminal or a live store.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: no real runner stores or packages.
. "$(cd "$(dirname "$0")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/core"
work=$SAFE_TEST_ROOT/tmp
layout=$(safe_test_layout "$ROOT" "$work/layout" --strict-env --roots-under "$work/roots")
cfg=$work/roots/config/run
shell=$layout/safe-run

for verb in add rm remove forget-origin; do
  rc=0
  { "$shell" private-registry "$verb" fixture >"$work/out" 2>"$work/err" || rc=$?; read -r line; } <<<caller
    [[ $rc == 102 && $line == caller && ! -s $work/out && ! -e $cfg ]]
    grep -q 'interactive operator terminal' "$work/err"
  done
  "$shell" private-registry >"$work/out" 2>"$work/err"
  [[ ! -s $work/out && ! -e $cfg ]]
  grep -q 'no private registries' "$work/err"
  "$shell" private-registry ls --json | jq -e '. == {registries:[], conflicts:[]}' >/dev/null
echo 'ok - private lists and operator refusals keep cold roots and caller input intact'

mkdir -p "$cfg"
policy=$cfg/private-registries.json
printf '%s\n' '{"schema":"safe-private-registries/2","registries":{"n":{"origin":"https://reg.test","ecosystem":"npm","namespace":["@team/*"]}}}' >"$policy"
cp "$policy" "$work/saved"
"$shell" private-registry list >"$work/public"
printf 'local\tn\tnpm\thttps://reg.test\t@team/*\n' | cmp - "$work/public"
printf '{"follow":{"signers":["bad"]}}\n' >"$cfg/config.json"
rc=0
"$shell" private-registry list --json >"$work/out" 2>"$work/err" || rc=$?
[[ $rc == 1 && ! -s $work/out ]]
grep -q follow.signers "$work/err"
cmp "$policy" "$work/saved"
echo 'ok - invalid signer settings cannot produce a partial registry listing'
