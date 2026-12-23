#!/usr/bin/env bash
# SAFE_TEST_ISOLATION_MARKER: no real auditor, packages, engine or grants.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
source "$ROOT/tests/lib/test-isolation.sh"
safe_test_setup_isolation status
source "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/core"
work=$SAFE_TEST_ROOT/tmp
layout=$(safe_test_layout "$ROOT" "$work/layout" --strict-env --roots-under "$work/roots")
cd "$work"
cfg=$work/roots/config/run
file=$cfg/sandbox-known.json
fail() { echo "not ok - $*" >&2; exit 1; }
engine=${SAFE_TEST_MANAGER_MASKED:?}/podman
for candidate in /usr/bin/podman /bin/podman; do
  [[ ! -f $candidate || $candidate -ef $engine ]] || fail 'unmasked Podman'
done
if [[ -f $engine ]]; then
  printf '#!/usr/bin/bash\necho "$1" >>calls\nexit 1\n' >"$engine"
  chmod +x "$engine"
fi
printf '#!/usr/bin/bash\necho audit >>unexpected\nexit 20\n' >"$layout/safe-audit"
chmod +x "$layout/safe-audit"
# Use a real receipt pipe so an invalid descriptor cannot mask a live entry.
{
  mapfile -d '' -t retired < <(
    rc=0
    PATH=/missing "$layout/safe-core" run-sandbox npm '' '' 0 0 0 0 fixture 1.0.0 private-marker 3>&1 1>out 2>err || rc=$?
    read -r line
    printf '%s\0' "$rc" "$line"
  )
} <<<caller
[[ ${#retired[@]} == 2 && ${retired[0]} == 2 && ${retired[1]} == caller && ! -s out ]] || fail 'retired sandbox'
if grep -q private-marker err; then fail 'retired sandbox operand leak'; fi
echo 'ok - retired sandbox entry returns usage without a receipt or caller input'

# A claimed interactive decision can neither refresh absent names nor
# supply operator presence. The receipt is separate from application I/O.
check_entry() {
  local want=$1 tier=$2
  local -a frame
  { mapfile -d '' -t frame < <(
    PATH=/missing "$layout/safe-core" run-package "$tier" 1 1 90 npm '' '' 0 0 0 0 fixture 1.0.0 3>&1 1>out 2>err
    read -r line
    printf '%s\0' "$line"
  ); } <<<caller
  [[ ${#frame[@]} == 4 && ${frame[0]} == run-package/1 && ${frame[1]} == "$want" &&
     ${frame[2]} == end && ${frame[3]} == caller && ! -s out ]] || fail "entry $tier"
}
check_entry 102 unknown
check_entry 100 known
check_entry 2 forged
[[ ! -e $cfg && ! -e unexpected && ! -e calls ]] || fail 'cold entry side effects'
mkdir -p "$cfg"
echo '{"packages":{"fixture":{"times_used":0},"peer":{"note":"keep"}}}' >"$file"
# A shell and core of different ages share the very same lock.
refresh() {
  local rc=0
  PATH=/missing "$layout/safe-run" --no-init fixture@1.2.3 >"out-$1" 2>"err-$1" || rc=$?
  [[ $rc == "$2" && ! -s out-$1 ]] || { cat "err-$1" >&2; fail "refresh $1 returned $rc"; }
}
pids=()
for i in {1..6}; do
  refresh "$i" 1 & pids+=("$!")
  (
    set -- --no-init --version
    source "$layout/safe-run" >/dev/null
    CORE_EXE="$layout/no-core"
    mark_sandbox_known fixture 1.2.3 refresh
  ) & pids+=("$!")
done
for pid in "${pids[@]}"; do wait "$pid"; done
jq -e '.packages.fixture.times_used==12 and .packages.fixture.last_version=="1.2.3" and .packages.peer.note=="keep"' "$file" >/dev/null
[[ $(stat -c %a "$file") == 600 && ! -e unexpected ]] || fail 'mode or preflight'
if [[ -e calls ]]; then [[ $(grep -cx image calls) == 6 && $(wc -l <calls) == 6 ]]; fi
echo 'ok - cold refusals, preserved stdin and twelve mixed updates before image lookup'
rm -f calls
mv "$layout/safe-core" "$layout/real"
cat >"$layout/safe-core" <<'STUB'
#!/usr/bin/bash
set -eu
if [[ $1 == run-package ]];then
  echo "$2" >>entries
  case $(<action) in
    removed) echo '{"packages":{}}' >roots/config/run/sandbox-known.json ;;
    blocked) echo '{"packages":{"fixture":{}}}' >roots/config/run/blocked.json ;;
    stale) printf 'run-sandbox/1\0%s\0end\0' 0 >&3; exit 0 ;;
  esac
fi
exec "${0%/*}/real" "$@"
STUB
chmod +x "$layout/safe-core"
for change in removed blocked stale;do
  echo "$change" >action
  echo '{"packages":{"fixture":{}}}' >"$file"
  rm -f "$cfg/blocked.json" entries
  refresh "$change" 100
  [[ $(<entries) == known && ! -e calls && ! -e unexpected ]]
  if [[ $change == removed ]];then jq -e '.packages=={}' "$file" >/dev/null
  else jq -e '.packages.fixture=={}' "$file" >/dev/null;fi
done
echo 'ok - no refresh after removal, new block or old completion frame'
