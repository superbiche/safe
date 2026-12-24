#!/usr/bin/env bash
# The request log of a live suite's loopback registry (tests/live/fixture_registry.py --log), for a row that expects no request: when one arrives, the failure names it (method, path,
# client, time) instead of a count, because the count does not say who asked (ticket 2949). Sourced by a suite that has set ROOT and REQ_LOG; not a suite.
ROW_START_EPOCH=""

# Empty the log and note the time: a request logged before it is another row's, and the formatted text says so.
reset_req_log() {
  : > "${REQ_LOG}"
  ROW_START_EPOCH="${EPOCHREALTIME/,/.}"
}

format_req_log() {
  if [[ ! -s "${REQ_LOG}" ]]; then
    printf 'empty'
    return 0
  fi
  local -a args=(--format-log "${REQ_LOG}")
  [[ -z "${ROW_START_EPOCH}" ]] || args+=(--since "${ROW_START_EPOCH}")
  python3 -I "${ROOT}/tests/live/fixture_registry.py" "${args[@]}" 2>/dev/null \
    || printf '[format error; %s bytes]' "$(wc -c < "${REQ_LOG}" 2>/dev/null || echo '?')"
}

# The end of a failure line: nothing when no request arrived.
unexpected_reqs_detail() {
  [[ -s "${REQ_LOG}" ]] || return 0
  printf '\n  unexpected requests:\n  %s' "$(format_req_log)"
}
