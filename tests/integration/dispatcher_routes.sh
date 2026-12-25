#!/usr/bin/env bash
# SAFE_TEST_ISOLATION_MARKER: only scratch dispatchers and stub children.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
source "$ROOT/tests/lib/test-isolation.sh"
safe_test_setup_isolation
source "$ROOT/tests/lib/safe-core.sh"
work=$SAFE_TEST_ROOT/tmp
safe_core_test_prepare "$ROOT" "$work/core"
layout=$(safe_test_layout "$ROOT" "$work/layout" --strict-env --roots-under "$work/roots")
cd "$work"
for child in safe-run safe-audit; do
  rm "$layout/$child"
  cat >"$layout/$child" <<'STUB'
#!/usr/bin/env bash
set -eu
printf '%s\0' "${0##*/}" "$@"
cat
exit 37
STUB
  chmod +x "$layout/$child"
done
printf 'caller input' >input
probe() {
  local child="$1" rc=0
  shift
  "$layout/safe" "$@" <input >out 2>err || rc=$?
  [[ $rc == 37 && ! -s err ]] || { cat err >&2; echo "unexpected status $rc" >&2; exit 1; }
  { printf '%s\0' "$child" "${expected[@]}"; cat input; } | cmp - out
}
expected=(install '' 'two words' $'line\nbreak' '--help')
probe safe-run run "${expected[@]}"
expected=('pkg@1.2.3' '' --flag)
probe safe-run "${expected[@]}"
expected=(-V)
probe safe-run -V
expected=(--help)
probe safe-audit audit help ignored
expected=(--no-init scan '' --flag)
probe safe-audit audit "${expected[@]}"
expected=(setup '--a b')
probe safe-audit "${expected[@]}"
rc=0
"$layout/safe" release unknown >out 2>err || rc=$?
[[ $rc == 1 && ! -s out ]]
grep -q 'usage: safe release follow' err
echo 'ok - routes preserve argument boundaries, input and child status'
rm "$layout/safe-run"
rc=0
"$layout/safe" run anything >out 2>err || rc=$?
[[ $rc == 100 && ! -s out && $(wc -l <err) == 1 ]]
grep -q 'safe-run is missing beside the dispatcher.*install.sh' err
echo 'ok - a missing runner is one refusal'
