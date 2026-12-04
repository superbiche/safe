#!/usr/bin/env bash
# The arguments of the lane's npm calls, for the live suites that run what the lane runs (ticket 2330). The suites keep no copy of
# the remote-source argument the gate gives a call: they ask the gate's own function (safe_gate_lane_remote_args, lib/gate-lib.sh),
# for the npm under test, so that a suite cannot pass where the gate fails. Needs ROOT (the checkout) and HOME (the suite's scratch home).
# lane_npm_defines_allow_remote <node dir>: the npm's own definitions say whether it has the option, as the gate's capability probe reads.
lane_npm_defines_allow_remote() {
  local defs="$1/lib/node_modules/npm/node_modules/@npmcli/config/lib/definitions/definitions.js"
  [[ -r "${defs}" ]] && grep -q "^  'allow-remote': new Definition" "${defs}"
}
declare -gA LANE_REMOTE_ARGS_CACHE=()
# lane_remote_args <call> <node dir>: one argument per line, the gate's answer for the call (projection, frozen_check, frozen_install, probe)
lane_remote_args() {
  local call="$1" node="$2" has=0 key
  lane_npm_defines_allow_remote "${node}" && has=1
  key="${call}|${has}"
  if [[ -z "${LANE_REMOTE_ARGS_CACHE[${key}]+x}" ]]; then
    LANE_REMOTE_ARGS_CACHE[${key}]="$( . "${ROOT}/tests/lib/gate-lib-under-test.sh" >/dev/null 2>&1 || exit 97; safe_gate_lane_remote_args "${call}" "${has}"; printf x )" || return 1
  fi
  local out="${LANE_REMOTE_ARGS_CACHE[${key}]}"
  printf '%s' "${out%x}"
}
# lane_args_for <node dir> <npm args…>: the arguments the lane adds to the call that follows (the projection's remote-source argument when
# the call is a projection, nothing else); one per line.
lane_args_for() {
  local node="$1" a
  shift
  for a in "$@"; do
    [[ "${a}" != --package-lock-only ]] || { lane_remote_args projection "${node}"; return; }
  done
  lane_remote_args frozen_install "${node}"
}
