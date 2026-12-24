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
ln -s safe "$layout/safe-probe"
printf 'caller input' >input
probe() {
  local child="$1" rc=0
  shift
  "$layout/$entry" "$@" <input >out 2>err || rc=$?
  [[ $rc == 37 && ! -s err ]] || { cat err >&2; echo "unexpected $entry status $rc" >&2; exit 1; }
  { printf '%s\0' "$child" "${expected[@]}"; cat input; } | cmp - out
}
# The compiled dispatcher routes by itself: it has no reply of a core to check, and no route for a name safe does not install.
ported=0; [[ " ${SAFE_TEST_PORT:-} " != *" safe "* ]] || ported=1
modes=(built standalone); (( ! ported )) || modes=(built)
for mode in "${modes[@]}"; do
  if [[ $mode == standalone ]]; then mv "$layout/safe-core" "$layout/real-core"; fi
  entry=safe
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
  if (( ! ported )); then
    entry=safe-probe
    expected=(audit help)
    probe safe-run "${expected[@]}"
  fi
  rc=0
  "$layout/safe" release unknown >out 2>err || rc=$?
  [[ $rc == 1 && ! -s out ]]
  grep -q 'usage: safe release follow' err
  "$layout/safe" --help >"$mode.help"
  echo "ok - $mode routes preserve argument boundaries, input and child status"
done
if (( ported )); then
  rm "$layout/safe-run"
  rc=0
  "$layout/safe" run anything >out 2>err || rc=$?
  [[ $rc == 100 && ! -s out && $(wc -l <err) == 1 ]]
  grep -q 'safe-run is missing beside the dispatcher.*install.sh' err
  echo 'ok - a missing runner is one refusal'
  exit 0
fi
cmp built.help standalone.help
cat >"$layout/safe-core" <<'STUB'
#!/usr/bin/env bash
set -eu
[[ $# == 1 && $1 == dispatch ]]
mapfile -d '' -t frame < <("${0%/*}/real-core" dispatch)
case $(cat fault) in
  silent) exit 0 ;;
  failed) exit 1 ;;
  late) printf '%s\0' "${frame[@]}"; exit 3 ;;
  header) frame[0]=other ;;
  redirect) if [[ ${frame[1]} == setup ]]; then frame[1]=run; else frame[1]=setup; fi ;;
  skip) if [[ ${frame[2]} == 0 ]]; then frame[2]=1; else frame[2]=0; fi ;;
  short) unset 'frame[-1]' ;;
  footer) frame[3]=other ;;
  extra) frame+=(other) ;;
esac
printf '%s\0' "${frame[@]}"
STUB
chmod +x "$layout/safe-core"
for fault in silent failed late header redirect skip short footer extra; do
  echo "$fault" >fault
  for verb in run audit gate install setup vendor report-fp audit-help release-follow alias implicit; do
    entry=safe
    case $verb in
      alias) entry=safe-probe; set -- help ;;
      audit-help) set -- audit help ;;
      release-follow) set -- release follow ;;
      *) set -- "$verb" ;;
    esac
    rc=0
    "$layout/$entry" "$@" private-marker <input >out 2>err || rc=$?
    [[ $rc == 100 && ! -s out && $(wc -l <err) == 1 ]]
    grep -q 'dispatcher unusable.*install.sh' err
    if grep -q private-marker err; then exit 1; fi
  done
  "$layout/safe" --help | cmp - built.help
done
echo 'ok - broken dispatcher replies cannot redirect a command or prevent help'
