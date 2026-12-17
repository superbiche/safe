#!/usr/bin/env bash
# SAFE_TEST_ISOLATION_MARKER: a local fake runtime, no package manager.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
source "$ROOT/tests/lib/test-isolation.sh"
safe_test_setup_isolation
source "$ROOT/tests/lib/safe-core.sh"
work=$SAFE_TEST_ROOT/tmp
safe_core_test_prepare "$ROOT" "$work/core"
SAFE_DIR=$(safe_test_layout "$ROOT" "$work/layout" --strict-env --roots-under "$work/roots")
source "$ROOT/tests/lib/lib-roots.sh"
source "$SAFE_DIR/safe-gate-lib.sh"

cd "$work"
mkdir 'project dir'
exec {SAFE_GATE_LANE_LOCKFD}<'project dir'
flock -xn "$SAFE_GATE_LANE_LOCKFD"
export AMBIENT=unwanted
cat >node <<'RUNTIME'
#!/bin/bash
set -eu
[[ ! -v AMBIENT && ! -e /proc/self/fd/3 ]]
for f in /proc/self/fd/*; do
  [[ ! "$f" -ef "$PROJECT" ]] || exit 77
done
printf '%s\0' "$PWD" "$VALUE" "$@"
cat
RUNTIME
chmod +x node
project="$work/project dir"
value=$'private-marker\n=next'
SAFE_GATE_LANE_ENV=(PATH=/usr/bin:/bin "PROJECT=$project" "VALUE=$value")
SAFE_GATE_LANE_NODE="$work/node"
SAFE_GATE_LANE_NPM=("$work/node" 'npm entry')
SAFE_GATE_LANE_SCRATCH="$work"
SAFE_GATE_LANE_NPM_DIR="$work/npm dir"
printf input >input
check() {
  local where="$1"
  shift
  { printf '%s\0' "$where" "$value" "$@"; cat input; } | cmp - out
  [[ -e /proc/self/fd/$SAFE_GATE_LANE_LOCKFD ]]
  if flock -xn "$project" true; then echo 'not ok - parent lost lock'; exit 1; fi
}
safe_gate_lane_node_in "$project" probe '' 'two words' <input >out
check "$project" probe '' 'two words'
safe_gate_lane_npm_in "$project" ci --ignore-scripts <input >out
check "$project" "$work/lane-probe.cjs" "$work/npm dir" npm-run "$work/config.in" "$work/node" 'npm entry' ci --ignore-scripts
safe_gate_npm_probe_run config list <input >out
check "$work" 'npm entry' config list
echo 'ok - working directories, environment, arguments, stdin and lock ownership'

# The producer exits at a valid NUL boundary. A syntactically valid
# environment prefix is still incomplete.
safe_gate_lane_emit_env() { printf '%s\0' "${SAFE_GATE_LANE_ENV[0]}" "${SAFE_GATE_LANE_ENV[2]}"; }
rc=0
safe_gate_lane_node_in "$project" probe <input >out 2>err || rc=$?
[[ $rc == 125 && ! -s out ]]
grep -q 'unexpected environment size' err
if grep -q 'private-marker' err; then exit 1; fi
echo 'ok - short environment is refused before running the probe'
