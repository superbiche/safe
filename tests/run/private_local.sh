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
core=$layout/safe-core
shell=$layout/safe-run

for entry in native public; do
  if [[ $entry == native ]]; then cli=(/usr/bin/env PATH=/missing "$core" run)
  else cli=("$shell"); fi
  for verb in add rm remove forget-origin; do
    rc=0
    { "${cli[@]}" private-registry "$verb" fixture >"$work/out" 2>"$work/err" || rc=$?; read -r line; } <<<caller
    [[ $rc == 102 && $line == caller && ! -s $work/out && ! -e $cfg ]]
    grep -q 'interactive operator terminal' "$work/err"
  done
  "${cli[@]}" private-registry >"$work/out" 2>"$work/err"
  [[ ! -s $work/out && ! -e $cfg ]]
  grep -q 'no private registries' "$work/err"
  "${cli[@]}" private-registry ls --json | jq -e '. == {registries:[], conflicts:[]}' >/dev/null
done
echo 'ok - private lists and operator refusals keep cold roots and caller input intact'

mkdir -p "$cfg"
policy=$cfg/private-registries.json
printf '%s\n' '{"schema":"safe-private-registries/2","registries":{"n":{"origin":"https://reg.test","ecosystem":"npm","namespace":["@team/*"]}}}' >"$policy"
cp "$policy" "$work/saved"
"$shell" private-registry list >"$work/public"
PATH=/missing "$core" run private-registry ls >"$work/native"
cmp "$work/public" "$work/native"
printf 'local\tn\tnpm\thttps://reg.test\t@team/*\n' | cmp - "$work/native"
printf '{"follow":{"signers":["bad"]}}\n' >"$cfg/config.json"
rc=0
"$shell" private-registry list --json >"$work/out" 2>"$work/err" || rc=$?
[[ $rc == 1 && ! -s $work/out ]]
grep -q follow.signers "$work/err"
cmp "$policy" "$work/saved"
echo 'ok - invalid signer settings cannot produce a partial registry listing'

# Exercise receipt consumers with inert helpers. No real edit, no signing.
set -- --no-init --version
source "$shell" >/dev/null
mv "$core" "$core.real"
cat >"$core" <<'STUB'
#!/usr/bin/bash
[[ $1 != run-present && $1 != run-change-check ]] || exec "$0.real" "$@"
echo called >>"$0.calls"
fault=$(cat "$0.fault")
[[ $fault != silent ]] || exit 0
if [[ $1 == run-report ]]; then
  printf '%s\0' run-report/1 "$2" 0 '' '' end
else
  [[ $1 == run-change && $2 == private-registry ]] || exit 2
  verb=$3
  [[ $fault != redirected ]] || verb=other
  printf '%s\0' run-change/2 "$2" "$verb" 0 end
  [[ $fault != late ]] || exit 1
fi
STUB
chmod +x "$core"
for verb in add remove forget-origin list json; do
  for fault in silent redirected late; do
    : >"$core.calls"
    echo "$fault" >"$core.fault"
    rc=0
    (
      case $verb in
        list) cmd_private_registry_list 0 ;;
        json) cmd_private_registry_list 1 ;;
        *) run_grant_change private-registry "$verb" skip fixture ;;
      esac
    ) >"$work/out" 2>"$work/err" || rc=$?
    [[ $rc == 100 && ! -s $work/out && $(<"$core.calls") == called ]]
    cmp "$policy" "$work/saved"
  done
done
echo 'ok - empty reports and lost or mismatched private change receipts stop after one call'
