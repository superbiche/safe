#!/usr/bin/env bash
# One step of the project lane, for a suite that runs it by itself. The lane's test build runs one step at a time (safe-lane-call,
# internal/lane/step_safetest.go), by name. Needs tests/lib/safe-core.sh.
LANE_CALLS_CHECKOUT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# lane_call_layout <dir>: puts that program in <dir>, with roots of its own under <dir>/roots, and names it in LANE_CALL
lane_call_layout() {
  LANE_CALL="$1/safe-lane-call"
  mkdir -p "$1" || return 1
  [[ -n "${SAFE_TEST_CORE:-}" ]] || safe_core_test_prepare "${LANE_CALLS_CHECKOUT}" "$1/safe-core" || return 1
  install -m 0755 "${SAFE_TEST_CORE}" "${LANE_CALL}" && install -m 0644 "${LANE_CALLS_CHECKOUT}/share/env.list" "$1/safe-env.list" || return 1
  : > "${LANE_CALL}.bash"   # what says the program is a port
  safe_test_write_roots "$1" "$1/roots"
}
# lane_step <step> <args…>
lane_step() {
  # often in a subshell, where a variable set now would be lost: the first call leaves the program where the next ones look
  LANE_CALL="${LANE_CALL:-${SAFE_TEST_ROOT:?}/lane-call/safe-lane-call}"
  [[ -e "${LANE_CALL%/*}/safe-roots" ]] || lane_call_layout "${LANE_CALL%/*}" || return 1
  "${LANE_CALL}" "$@"
}
