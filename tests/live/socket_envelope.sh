#!/usr/bin/env bash
# Explicit opt-in live contract probe for Socket's package-score envelope.
# Run `bash tests/live/socket_envelope.sh` manually; it is excluded from
# tests/run-all.sh because it makes a real network call. This deliberately
# never prints Socket output: an error response can include account context.

set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
# Only this opt-in probe asks the operator's manager. Resolve outside the
# checkout, with a fixed PATH and no caller-selected credentials or config.
SAFE_TEST_REAL_MANAGER=1
safe_test_setup_isolation || exit 1
operator_home=$(/usr/bin/getent passwd "$UID" | cut -d: -f6)
[[ $operator_home == /* && -d $operator_home ]] || exit 1
live_tool() {
  local name=$1 path
  if [[ -x /usr/bin/mise ]] && path=$(cd "$operator_home" && /usr/bin/env -i HOME="$operator_home" PATH=/usr/bin:/bin /usr/bin/mise which "$name" 2>/dev/null) &&
     [[ $path == "$operator_home"/.local/share/mise/installs/*/"$name" && -f $path && -x $path ]]; then
    printf '%s' "$path"
  elif [[ -x /usr/bin/$name ]]; then
    printf '%s' "/usr/bin/$name"
  else
    return 1
  fi
}
if ! sock=$(live_tool socket) || ! node=$(live_tool node); then
  printf 'SKIP socket_envelope: socket CLI or node is unavailable\n'
  exit 0
fi
if ! command -v timeout >/dev/null 2>&1; then
  printf 'SKIP socket_envelope: timeout is unavailable\n'
  exit 0
fi

scratch="$(mktemp -d)"
safe_test_compose_exit_trap "rm -rf \"\$scratch\""
result="$scratch/socket.json"
error="$scratch/socket.stderr"

# Give just Socket its stored login or the configured vault helper, as
# safe-audit does. Never pass a credential to a PATH-selected CLI.
mapping="$operator_home/.config/setup-new-machines/bw-env.d/socket.env"
helper="$operator_home/.local/bin/bw-env-run"
inv=("$sock")
if [[ -f $mapping && -x $helper ]]; then inv=("$helper" --file "$mapping" -- "$sock"); fi
score() (
  cd "$scratch" || exit 1
  /usr/bin/timeout --kill-after=2s 30s /usr/bin/env -i HOME="$operator_home" \
    PATH="${node%/*}:$operator_home/.local/bin:$operator_home/.local/share/mise/shims:/usr/bin:/bin" XDG_RUNTIME_DIR="/run/user/$UID" \
    "${inv[@]}" package score npm "$1" --json </dev/null
)

probe_score() {
  local rc=0
  score "$1" >"$2" 2>"$error" || rc=$?
  (( rc != 0 )) || return 0
  # The quota response can mention the account's token too. A skipped
  # login test would hide a real service failure on a configured host.
  if grep -qiE '(^|[^0-9])429([^0-9]|$)|too many requests|rate[- ]limit' "$2" "$error"; then
    printf 'not ok - live Socket score rate-limited (retry later, response withheld)\n' >&2
    exit 1
  fi
  if [[ $2 == "$result" ]] && grep -qiE 'socket login|token|api key|unauthor|auth' "$2" "$error"; then
    printf 'SKIP socket_envelope: socket CLI is not authenticated (run: socket login)\n'
    exit 0
  fi
  printf 'not ok - live Socket score command failed (exit %s, response withheld)\n' "$rc" >&2
  exit 1
}
probe_score brace-expansion@2.1.4 "$result"

if jq -e '
  (.ok == true)
  and (.data | type == "object")
  and (.data.self | type == "object")
  and (.data.self.score | type == "object")
  and (.data.self.score.overall | type == "number")
  and (.data.self.alerts | type == "array")
  and (.data.transitively | type == "object")
  and ([.data.self.alerts[]?
        | select((type != "object")
                 or ((.name | type) != "string") or (.name | length) == 0
                 or ((.severity | type) != "string")
                 or (.severity as $severity
                     | ["critical", "high", "middle", "low"] | index($severity) | not)
                 or ((.category | type) != "string") or (.category | length) == 0)]
       | length == 0)
' "$result" >/dev/null 2>&1; then
  printf 'ok - live Socket package-score envelope matches the gated schema\n'
else
  printf 'not ok - live Socket package-score envelope changed (response withheld)\n' >&2
  exit 1
fi

# The assertions above are VACUOUS on a package with no alerts, and
# brace-expansion has none — so they witnessed nothing about alert shape while
# reading as coverage (review F4). node-ipc@10.1.1 is an immutable published
# version that carries the alert this gate's only BLOCK depends on: severity
# `critical` in category `supplyChainRisk`. If Socket ever renames either, the
# malice BLOCK stops firing, and this is the assertion that says so.
alerts="$scratch/alerts.json"
probe_score node-ipc@10.1.1 "$alerts"

if jq -e '
  ((.data.self.alerts | length) > 0)
  and ([.data.self.alerts[]
        | select(.severity == "critical" and .category == "supplyChainRisk")]
       | length > 0)
  and ([.data.self.alerts[]
        | select((.name | type) == "string" and (.name | length) > 0
                 and (.example | type) == "string")]
       | length) == (.data.self.alerts | length)
' "$alerts" >/dev/null 2>&1; then
  printf 'ok - live Socket alert objects carry the malice class the BLOCK reads\n'
else
  printf 'not ok - live Socket alert contract changed: no critical/supplyChainRisk alert on a known-flagged version, or alert members moved (response withheld)\n' >&2
  exit 1
fi

# The batch of a project command, in the members safe reads: package URL, version, size, a score between 0 and 1, and alerts by
# type. A package Socket does not know has a row of another shape, never a score. It costs one call, whatever its size.
batch="$scratch/batch.json"
if ! (
  cd "$scratch" || exit 1
  /usr/bin/timeout --kill-after=2s 60s /usr/bin/env -i HOME="$operator_home" \
    PATH="${node%/*}:$operator_home/.local/bin:$operator_home/.local/share/mise/shims:/usr/bin:/bin" XDG_RUNTIME_DIR="/run/user/$UID" \
    "${inv[@]}" package shallow pkg:npm/brace-expansion@2.1.4 pkg:npm/node-ipc@10.1.1 pkg:npm/brace-expansion@0.0.999 --json </dev/null
) >"$batch" 2>"$error"; then
  printf 'not ok - live Socket batch failed (response withheld)\n' >&2
  exit 1
fi
if jq -e '
  (.ok == true) and (.data | type == "array")
  and ([.data[] | select(.inputPurl == "pkg:npm/brace-expansion@2.1.4" and .version == "2.1.4" and (.size | type) == "number" and .size > 0
        and (.score.overall | type) == "number" and .score.overall > 0 and .score.overall <= 1 and (.alerts | type) == "array")] | length == 1)
  and ([.data[] | select(.inputPurl == "pkg:npm/node-ipc@10.1.1") | .alerts[] | select(.severity == "critical" and .category == "supplyChainRisk" and (.type | type) == "string")] | length > 0)
  and ([.data[] | select(.inputPurl == "pkg:npm/brace-expansion@0.0.999")] | length == 0)
' "$batch" >/dev/null 2>&1; then
  printf 'ok - live Socket batch rows match what safe reads of them\n'
else
  printf 'not ok - live Socket batch rows changed (response withheld)\n' >&2
  exit 1
fi
