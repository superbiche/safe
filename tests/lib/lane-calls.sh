#!/usr/bin/env bash
# One step of the npm project lane, for a suite that runs it by itself: the lane under test, whichever it is.
# The Bash lane is lib/gate-lib.sh, whose functions are sourced. The compiled lane has none: its test build runs one step at a time
# (safe-lane-call, internal/lane/call_safetest.go), by the name the Bash function has. Needs tests/lib/safe-core.sh.
LANE_CALLS_CHECKOUT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
lane_compiled() { [[ " ${SAFE_TEST_PORT:-} " == *" safe "* ]]; }
# lane_call_layout <dir>: puts that program in <dir>, with roots of its own under <dir>/roots, and names it in LANE_CALL
lane_call_layout() {
  LANE_CALL="$1/safe-lane-call"
  mkdir -p "$1" || return 1
  [[ -n "${SAFE_TEST_CORE:-}" ]] || safe_core_test_prepare "${LANE_CALLS_CHECKOUT}" "$1/safe-core" || return 1
  install -m 0755 "${SAFE_TEST_CORE}" "${LANE_CALL}" && install -m 0644 "${LANE_CALLS_CHECKOUT}/share/env.list" "$1/safe-env.list" || return 1
  : > "${LANE_CALL}.bash"   # what says the program is a port
  safe_test_write_roots "$1" "$1/roots"
}
# lane_step <function> <args…>: one step, by the name of the function without its prefix (safe_gate_lane_ or safe_gate_project_lane_)
lane_step() {
  local name="$1"
  shift
  if lane_compiled; then
    # often in a subshell, where a variable set now would be lost: the first call leaves the program where the next ones look
    LANE_CALL="${LANE_CALL:-${SAFE_TEST_ROOT:?}/lane-call/safe-lane-call}"
    [[ -e "${LANE_CALL%/*}/safe-roots" ]] || lane_call_layout "${LANE_CALL%/*}" || return 1
    "${LANE_CALL}" "${name}" "$@"
    return
  fi
  (
    . "${LANE_CALLS_CHECKOUT}/tests/lib/gate-lib-under-test.sh" >/dev/null 2>&1 || exit 97
    if declare -F "safe_gate_lane_${name}" >/dev/null; then "safe_gate_lane_${name}" "$@"; else "safe_gate_project_lane_${name}" "$@"; fi
  )
}
