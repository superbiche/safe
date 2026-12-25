#!/usr/bin/env bash
# The joint contract of the project lane and the REAL auditor (ticket 1884).
#
# Every case of the lane suites drives the lane with a stand-in for the auditor, and the auditor's own suites test an entry alone: nothing gave
# the real auditor's answer to the gate's own reader, and the lane could not finish one command with the real auditor (the gate required a member
# of the Socket cache reader's answer that the reader never writes). Here, for every entry of the auditor the lane calls (docs/architecture.md,
# "Project lane: the entries of the auditor it calls"), the REAL entry of this tree runs in an isolated home with stubs only BELOW it (a `curl`
# for OSV, the Socket mock, stub scanners), on fixtures that FILL every array, and:
#
#   - its answer goes to the gate's REAL consumer (the function of lib/gate-lib.sh, the command of the core) and the case asserts an outcome that
#     depends on the answer's CONTENT (the decision's exit for a blocked fixture and for a clean one, an acceptance that clears a finding that
#     stands without it, the gate's own line);
#   - the shape of the real answers (every member path and its type) is computed when the suite runs and held, byte for byte, to
#     tests/lib/lane_auditor_shapes.json, which this suite GENERATES (SAFE_TEST_LANE_SHAPES_UPDATE=1 rewrites it, an edit by hand fails here). Every stand-in
#     of the other suites is held to that file (tests/lib/lane_shape.sh), and the stand-in of the live suite is held to it here.
#
# The machine's own `socket` tool is never run: the Socket tool below the auditor is the repository's mock (tests/lib/socket-mockbin/socket), named
# by the home's tool configuration; no PATH holds another.
#
# Entries (the gate's call, the consumer):
#   scanner-batch --evidence                          safe-core project-decide --evidence
#   package-audit --evidence-only (cache, no roots)   safe_gate_project_lane_socket_cache_doc
#   package-audit --evidence-only (named roots)       safe_gate_project_lane_socket_roots_doc
#   lane-acceptances                                  safe_gate_project_lane_judge (and safe-core project-decide --acceptances)
#   lane-revoke                                       safe_gate_project_lane_revoke
#   package-audit <spec> --gate install --op install  safe_gate_project_lane_audit_roots (the receipt it leaves: safe_gate_project_lane_receipt)
#   package-audit <spec> --ecosystem npm --json       safe-run host-allow review and the Go reader for add --accept-block
#   repo-audit . --deps-only --result-out             safe_gate_project_lane_scan_report (safe-core project-scan-summary)
#   record-installed, safe-run host-allow add         operator terminal only: refuse in an agent session, called as the gate calls them

set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1
export SAFE_TEST_FRONT_HOME=1   # the cases set HOME per case (or per command) and stage the operator's scanners, exports and Sync directory under it: the front takes it as the home of the record (a test parameter: no program reads HOME for a root)

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PASS_COUNT=0
FAIL_COUNT=0
pass() { printf 'ok - %s\n' "$*"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { printf 'not ok - %s\n' "$*" >&2; FAIL_COUNT=$((FAIL_COUNT + 1)); }

TEST_ROOT="$(mktemp -d)"
safe_test_compose_exit_trap "rm -rf \"\$TEST_ROOT\""
# shellcheck source=tests/lib/safe-core.sh
. "$ROOT/tests/lib/safe-core.sh"
# the compiled lane asks the compiled auditor: the Bash one scores no batch
if safe_test_ported safe && ! safe_test_ported safe-audit; then export SAFE_TEST_PORT="$SAFE_TEST_PORT safe-audit"; fi
# shellcheck source=tests/lib/hex.sh
. "$ROOT/tests/lib/hex.sh"
safe_core_test_prepare "$ROOT" "$TEST_ROOT/safe-core" || exit 1
# The components are COPIES laid out with the built core beside them (ticket 1682: each finds its siblings from its own resolved location and from
# nothing else): the real auditor and runner of every case, the library the gate functions are sourced from, and SAFE_DIR for the functions that
# read their siblings from it (the dispatcher assigns it from its own location; a case that sources the library plays the dispatcher).
SOCKET_MOCKBIN="$ROOT/tests/lib/socket-mockbin"
OSVBIN="$TEST_ROOT/osvbin"
SCANBIN="$TEST_ROOT/scanbin"
mkdir -p "$OSVBIN" "$SCANBIN"
# the components look for their tools (the stub curl, the stub scanners) in these directories: the programs read no PATH of the caller's
LAYOUT="$(safe_test_layout "$ROOT" "$TEST_ROOT/layout" --tools-dir "$SCANBIN:$OSVBIN:$SOCKET_MOCKBIN" --probe-dir "$SCANBIN" --floor 1)"
SAFE_AUDIT="$(safe_test_front "$LAYOUT")/safe-audit"   # the cases name their stores per command (test parameters): the front binds them into the layout's record
SAFE_RUN="$(safe_test_front "$LAYOUT")/safe-run"
# shellcheck source=tests/lib/lane_shape.sh
. "$ROOT/tests/lib/lane_shape.sh"
export LANE_SHAPE_CORE="$SAFE_TEST_CORE"

SOCKET_MOCKBIN="$ROOT/tests/lib/socket-mockbin"
OSVBIN="$TEST_ROOT/osvbin"
REAL_DIR="$TEST_ROOT/real"
mkdir -p "$OSVBIN" "$REAL_DIR"
# The network below the auditor: OSV's batch and record endpoints answer from the case's database (OSV_DB), anything else (Socket's registry
# reads) is the shared mock's.
cat > "$OSVBIN/curl" <<'MOCK'
#!/usr/bin/env bash
url="" body=""
args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do
  case "${args[$i]}" in
    -d) body="${args[$((i + 1))]}"; [[ "$body" != @* ]] || body="$(cat -- "${body#@}")"; i=$((i + 1)) ;;
    http*://*) url="${args[$i]}" ;;
  esac
done
case "$url" in
  *api.osv.dev/v1/querybatch*)
    [[ -z "${OSV_BATCH_FAIL:-}" ]] || exit 7
    jq -c --slurpfile db "${OSV_DB:?}" '{results: [.queries[] | ($db[0].adv[.package.name + "@" + .version] // null) | if . then {vulns: .} else {} end]}' <<<"$body" ;;
  *api.osv.dev/v1/vulns/*)
    jq -c --arg id "${url##*/}" '.records[$id]' "${OSV_DB:?}" ;;
  *) exec "${SOCKET_MOCKBIN:?}/curl" "$@" ;;
esac
MOCK
chmod +x "$OSVBIN/curl"
# the scanners below the project scan: stubs that answer in each tool's own shape
SCANBIN="$TEST_ROOT/scanbin"
mkdir -p "$SCANBIN"
for tool in osv-scanner grype syft npm pip-audit; do
  cat > "$SCANBIN/$tool" <<'STUB'
#!/usr/bin/env bash
case "$(basename -- "$0")" in
  osv-scanner) [[ -z "${STUB_OSV_FAIL:-}" ]] || { printf 'osv-scanner stub failure\n' >&2; exit 2; }; printf '{"results":[]}\n' ;;
  grype)       if [[ -n "${STUB_GRYPE_PY_CRITICAL:-}" ]]; then jq -nc --argjson n "$STUB_GRYPE_PY_CRITICAL" '{matches: [range($n) | {artifact: {type: "python", name: "requests", version: "2.0.0"}, vulnerability: {id: "GHSA-py-0001", severity: "Critical"}}]}'; else printf '{"matches":[]}\n'; fi ;;
  syft)        if [[ -n "${STUB_SYFT_NOTE:-}" ]]; then printf '{"components":[],"metadata":{"tools":[{"name":"safe-audit","note":"%s"}]}}\n' "$STUB_SYFT_NOTE"; else printf '{"components":[],"metadata":{"tools":[{"name":"syft"}]}}\n'; fi ;;
  pip-audit)   printf '{"dependencies":[]}\n' ;;
  npm)         printf '{"metadata":{"vulnerabilities":{"info":0,"low":0,"moderate":0,"high":0,"critical":0,"total":0}}}\n' ;;
esac
exit 0
STUB
  chmod +x "$SCANBIN/$tool"
done

# a Socket program on the PATH of a case, or one the tool cache names, is a failure of the case (never a pass for another reason)
# shellcheck source=tests/lib/lane_no_socket.sh
. "$ROOT/tests/lib/lane_no_socket.sh"

prepare_case() { # <name>
  CASE="$TEST_ROOT/$1"
  CASE_HOME="$CASE/home"; CASE_RUN_CONFIG="$CASE_HOME/.config/safe/run"; CASE_AUDIT_CONFIG="$CASE/audit-config"; CASE_DATA="$CASE/data"
  CASE_CACHE="$CASE/socket-cache"; CASE_LOG="$CASE/socket.log"; CASE_SCRATCH="$CASE/lane-scratch"; CASE_TMP="$CASE/tmp"
  mkdir -p "$CASE_RUN_CONFIG" "$CASE_AUDIT_CONFIG" "$CASE_DATA" "$CASE_SCRATCH" "$CASE_TMP"
  write_config '{"install":{"cooldown_days":0,"socket":{"mode":"always","cache_ttl_days":7}}}'
  printf '{"packages":{}}\n' > "$CASE_RUN_CONFIG/blocked.json"
  printf '{"local":{"socket":"%s/socket"}}\n' "$SOCKET_MOCKBIN" > "$CASE_AUDIT_CONFIG/tools.json"
  : > "$CASE_LOG"
  OSV_DB="$CASE/osv-db.json"
  jq -n '{adv: {"fixture@1.0.0": [{id: "GHSA-aaaa-0001", modified: "2026-01-01T00:00:00.000001Z"}],
                "evil@1.0.0": [{id: "MAL-2026-1", modified: "2026-01-01T00:00:00.000001Z"}],
                "lost@1.0.0": [{id: "GHSA-lost-0001", modified: "2026-01-01T00:00:00.000001Z"}],
                "a@1.0.0": [{id: "GHSA-live-0001", modified: "2026-01-01T00:00:00.000001Z"}],
                "b@1.0.0": [{id: "MAL-live-0001", modified: "2026-01-01T00:00:00.000001Z"}],
                "crit@1.0.0": [{id: "GHSA-crit-0001", modified: "2026-01-01T00:00:00.000001Z"}],
                "high@1.0.0": [{id: "GHSA-high-0001", modified: "2026-01-01T00:00:00.000001Z"}],
                "med@1.0.0": [{id: "GHSA-med-00001", modified: "2026-01-01T00:00:00.000001Z"}]},
          records: {"GHSA-aaaa-0001": {id: "GHSA-aaaa-0001", database_specific: {severity: "HIGH"}, affected: [{package: {ecosystem: "npm", name: "fixture"}}]},
                    "GHSA-live-0001": {id: "GHSA-live-0001", database_specific: {severity: "CRITICAL"}, affected: [{package: {ecosystem: "npm", name: "a"}}]},
                    "GHSA-crit-0001": {id: "GHSA-crit-0001", database_specific: {severity: "CRITICAL"}, affected: [{package: {ecosystem: "npm", name: "crit"}}]},
                    "GHSA-high-0001": {id: "GHSA-high-0001", database_specific: {severity: "HIGH"}, affected: [{package: {ecosystem: "npm", name: "high"}}]},
                    "GHSA-med-00001": {id: "GHSA-med-00001", database_specific: {severity: "MODERATE"}, affected: [{package: {ecosystem: "npm", name: "med"}}]}}}' > "$OSV_DB"
}
write_config() { printf '%s\n' "$1" > "$CASE_RUN_CONFIG/config.json"; }

# the environment the lane gives an auditor entry, in the case's isolated home; a command of the tree runs under it
lane_env() {
  env -u SOCKET_SECURITY_API_TOKEN -u CLAUDECODE -u CODEX_THREAD_ID -u CODEX_CI -u OPENCODE \
    HOME="$CASE_HOME" PATH="$OSVBIN:$SOCKET_MOCKBIN:/usr/bin:/bin" SOCKET_MOCKBIN="$SOCKET_MOCKBIN" OSV_DB="$OSV_DB" OSV_BATCH_FAIL="${OSV_BATCH_FAIL:-}" \
    SAFE_AUDIT_CONFIG_DIR="$CASE_AUDIT_CONFIG" SAFE_AUDIT_DATA_DIR="$CASE_DATA/audit" SAFE_RUN_CONFIG_DIR="$CASE_RUN_CONFIG" SAFE_RUN_TRUST_OVERRIDE=1 \
    SAFE_AUDIT_SOCKET_CACHE_DIR="$CASE_CACHE" MOCK_SOCKET_LOG="$CASE_LOG" MOCK_SOCKET_MODE="${MOCK_SOCKET_MODE:-clean}" \
    SAFE_AUDIT_SOCKET_TIMEOUT=5 TMPDIR="$CASE_TMP" "$@"
}
# shellcheck source=tests/lib/lane-calls.sh
. "$ROOT/tests/lib/lane-calls.sh"
compiled=0; ! lane_compiled || compiled=1
# The compiled lane runs one exchange with the auditor at a time (tests/lib/lane-calls.sh), with the case's stores in its record. The auditor it starts is the one the call names, the front,
# which takes the case's names from the environment.
if (( compiled )); then
  lane_call_layout "$TEST_ROOT/lane-call" || exit 1
  LANE_CALL="$TEST_ROOT/lane-call"
  printf 'env_passthrough=all\ndeadline_floor=1\nsystem_path=%s:%s:/usr/bin:/bin\n' "$OSVBIN" "$SOCKET_MOCKBIN" > "$LANE_CALL/safe-test-seams"
fi
lane_call() { # <name> <args...>
  safe_test_write_roots "$LANE_CALL" "$CASE_HOME" "home=$CASE_HOME" "config=${CASE_RUN_CONFIG%/run}" "data=$CASE_DATA" "cache=$CASE/cache" || return 97
  local -a with=(env "PATH=${LANE_CALL_PATH:-$OSVBIN:$SOCKET_MOCKBIN:/usr/bin:/bin}")
  [[ -z "${GATE_FN_AGENT:-}" ]] || with+=(CLAUDECODE=1)
  lane_env "${with[@]}" "$LANE_CALL/safe-lane-call" "$@"
}
# a function of the gate library, run in a subshell that sourced it, in the case's environment (extra variables in front of the call reach it)
gate_fn() { # <function> <args...>
  local fn="$1"; shift
  if (( compiled )); then
    case "$fn" in
      safe_gate_warn_grant_host_allow) lane_call host_allow "$SAFE_AUDIT" grant "${1%@*}" "${1##*@}" ;;
      safe_gate_block_record_override) lane_call host_allow "$SAFE_AUDIT" block "${1%@*}" "${1##*@}" ;;
      *) lane_call "${fn#safe_gate_project_lane_}" "$@" ;;
    esac
    return
  fi
  ( # the case's names first, the library after them: the roots it takes are the ones the front binds the real audit to
    export HOME="$CASE_HOME" PATH="$OSVBIN:$SOCKET_MOCKBIN:/usr/bin:/bin" SOCKET_MOCKBIN="$SOCKET_MOCKBIN" OSV_DB="$OSV_DB" \
      SAFE_AUDIT_CONFIG_DIR="$CASE_AUDIT_CONFIG" SAFE_AUDIT_DATA_DIR="$CASE_DATA/audit" SAFE_RUN_CONFIG_DIR="$CASE_RUN_CONFIG" SAFE_RUN_TRUST_OVERRIDE=1 \
      SAFE_AUDIT_SOCKET_CACHE_DIR="$CASE_CACHE" MOCK_SOCKET_LOG="$CASE_LOG" MOCK_SOCKET_MODE="${MOCK_SOCKET_MODE:-clean}" SAFE_AUDIT_SOCKET_TIMEOUT=5 TMPDIR="$CASE_TMP" SAFE_DIR="$LAYOUT"
    . "$ROOT/tests/lib/gate-lib-under-test.sh"
    unset SOCKET_SECURITY_API_TOKEN CLAUDECODE CODEX_THREAD_ID CODEX_CI OPENCODE
    # an agent session (a recognized marker and no terminal), when the case asks for one
    [[ -z "${GATE_FN_AGENT:-}" ]] || export CLAUDECODE=1
    # the variables the lane binds for the functions it calls (they read them as the lane's own locals)
    # (GATE_FN_NO_LANE_VARS=1: a function that takes everything it needs as arguments is run with none of them in the caller's scope)
    [[ -n "${GATE_FN_NO_LANE_VARS:-}" ]] || { safe_core="$SAFE_TEST_CORE"; lane_audit="$SAFE_AUDIT"; scratch="$CASE_SCRATCH"; }
    "$fn" "$@" )
}

# a real answer kept for the shape: $1 entry, $2 variant, $3 file
collect() { mkdir -p "$REAL_DIR/$1"; cp -- "$3" "$REAL_DIR/$1/$2.json"; }

# a lockfile of public identities for the decision to read
lockfile_of() { # <file> <name@version>...
  local file="$1" integrity spec; shift
  integrity="$(sha512_integrity x)" || return 1
  { printf '{"name":"p","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"p","version":"1.0.0","dependencies":{'
    local first=1
    for spec in "$@"; do (( first )) || printf ','; first=0; printf '"%s":"%s"' "${spec%@*}" "${spec##*@}"; done
    printf '}}'
    for spec in "$@"; do
      printf ',"node_modules/%s":{"version":"%s","resolved":"https://registry.npmjs.org/%s/-/%s-%s.tgz","integrity":"%s"}' "${spec%@*}" "${spec##*@}" "${spec%@*}" "${spec%@*}" "${spec##*@}" "${integrity}"
    done
    printf '}}\n'; } > "$file"
}
# the decision of the core for an evidence document (and optional Socket and acceptances documents): prints its exit
decide() { # <lockfile> <evidence> [<socket>] [<acceptances>]
  local lock="$1" ev="$2" rc=0
  local -a args=()
  args=(--no-baseline --evidence "$ev")
  [[ -z "${3:-}" ]] || args+=(--socket "$3")
  [[ -z "${4:-}" ]] || args+=(--acceptances "$4")
  "$SAFE_TEST_CORE" project-decide "${args[@]}" "$lock" >"$CASE/decision.json" 2>"$CASE/decision.err" || rc=$?
  printf '%s' "$rc"
}

# A case stands alone: one that needs the answers another case collects runs that case first (once), so that `SAFE_TEST_LANE_CASES=<one case>` never
# meets another case's fixture missing.
declare -A RAN=()
once() { # <case function>
  [[ -z "${RAN[$1]:-}" ]] || return 0
  RAN[$1]=1
  "$1"
}

DEBUG="${SAFE_TEST_LANE_DEBUG:-}"
show() { [[ -z "$DEBUG" ]] || { printf -- '--- %s\n' "$1" >&2; cat "$2" >&2; }; }
expect() { # <label> <got> <want>
  if [[ "$2" == "$3" ]]; then pass "$1"; else fail "$1 (got '$2', want '$3')"; fi
}

# ---- 1. scanner-batch --evidence -------------------------------------------------------------------------------------------------------
evidence_of() { # <variant> <request json>: runs the real reader, keeps the answer in $CASE/evidence-<variant>.json
  local rc=0
  printf '%s' "$2" | lane_env "$SAFE_AUDIT" scanner-batch --evidence >"$CASE/evidence-$1.json" 2>"$CASE/evidence-$1.err" || rc=$?
  show "evidence $1" "$CASE/evidence-$1.json"
  [[ "$rc" == 0 ]] || { cat "$CASE/evidence-$1.err" >&2; fail "evidence ($1): the real reader exited $rc"; return 1; }
  # only the document that fills every array is a sample of the shape (the others serve the decision)
  [[ "$1" != full ]] || collect evidence "$1" "$CASE/evidence-$1.json"
}
case_evidence() {
  prepare_case evidence
  printf '{"packages":{"blockedpkg":{"reason":"operator blocklist"}}}\n' > "$CASE_RUN_CONFIG/blocked.json"
  evidence_of full '{"packages":[{"name":"fixture","version":"1.0.0"},{"name":"evil","version":"1.0.0"},{"name":"lost","version":"1.0.0"},{"name":"clean","version":"1.0.0"},{"name":"med","version":"1.0.0"},{"name":"crit","version":"1.0.0"}],"blocklist_names":["blockedpkg"]}' || return
  # one cause per fixture, one exact exit each: a fixture that holds two causes would pass for the wrong one
  evidence_of malware '{"packages":[{"name":"evil","version":"1.0.0"}]}' || return
  evidence_of blocklist '{"packages":[{"name":"blockedpkg","version":"1.0.0"}],"blocklist_names":["blockedpkg"]}' || return
  evidence_of high '{"packages":[{"name":"high","version":"1.0.0"}]}' || return
  evidence_of critical '{"packages":[{"name":"crit","version":"1.0.0"}]}' || return
  evidence_of gap '{"packages":[{"name":"lost","version":"1.0.0"}]}' || return
  evidence_of clean '{"packages":[{"name":"clean","version":"1.0.0"},{"name":"other","version":"2.0.0"}]}' || return
  # what the real reader found, in the members the decision reads
  jq -e '([.identities[] | select(.name == "evil") | .advisories[] | select(.malware == true and .id == "MAL-2026-1")] | length == 1)
         and ([.identities[] | select(.name == "fixture") | .advisories[] | select(.severity == "high" and .malware == false)] | length == 1)
         and ([.identities[] | select(.name == "lost") | select(.coverage == "missing" and (.gap | length > 0))] | length == 1)
         and (.blocklist | map(select(.name == "blockedpkg" and .reason == "operator blocklist")) | length == 1)' "$CASE/evidence-full.json" >/dev/null 2>&1 \
    && pass "evidence: the real reader found the malware record, the high advisory, the identity it could not read and the blocklist hit" \
    || fail "evidence: the real reader's document lacks what the fixture holds: $(cat "$CASE/evidence-full.json")"
  # each cause fixture holds ITS cause and no other
  jq -e '[.identities[].advisories[]] as $a | ($a | length == 1) and $a[0].malware == true and (.blocklist | length == 0)' "$CASE/evidence-malware.json" >/dev/null 2>&1 \
    && pass "evidence: the malware fixture holds a malware record and no blocklist hit" || fail "evidence: the malware fixture holds more than its cause: $(cat "$CASE/evidence-malware.json")"
  jq -e '([.identities[].advisories[]] | length == 0) and (.blocklist | length == 1)' "$CASE/evidence-blocklist.json" >/dev/null 2>&1 \
    && pass "evidence: the blocklist fixture holds a blocklist hit and no advisory" || fail "evidence: the blocklist fixture holds more than its cause: $(cat "$CASE/evidence-blocklist.json")"
  # the gate's consumer is the decision: its exit depends on what the document says
  local spec
  lockfile_of "$CASE/lock-full.json" fixture@1.0.0 evil@1.0.0 lost@1.0.0 clean@1.0.0 blockedpkg@1.0.0
  expect "evidence: the full document (malware, advisory, gap, blocklist) is a block (104)" "$(decide "$CASE/lock-full.json" "$CASE/evidence-full.json")" 104
  lockfile_of "$CASE/lock-malware.json" evil@1.0.0
  expect "evidence: a known-malware record alone is a block (104)" "$(decide "$CASE/lock-malware.json" "$CASE/evidence-malware.json")" 104
  lockfile_of "$CASE/lock-blocklist.json" blockedpkg@1.0.0
  expect "evidence: a blocklist hit alone is a block (104)" "$(decide "$CASE/lock-blocklist.json" "$CASE/evidence-blocklist.json")" 104
  lockfile_of "$CASE/lock-high.json" high@1.0.0
  expect "evidence: a high advisory the command introduces is an adverse stop (100)" "$(decide "$CASE/lock-high.json" "$CASE/evidence-high.json")" 100
  lockfile_of "$CASE/lock-critical.json" crit@1.0.0
  expect "evidence: a critical advisory the command introduces is a block (104)" "$(decide "$CASE/lock-critical.json" "$CASE/evidence-critical.json")" 104
  lockfile_of "$CASE/lock-gap.json" lost@1.0.0
  expect "evidence: an identity the reader could not read stops the decision at the operator (102)" "$(decide "$CASE/lock-gap.json" "$CASE/evidence-gap.json")" 102
  lockfile_of "$CASE/lock-clean.json" clean@1.0.0 other@2.0.0
  expect "evidence: a clean identity set is a clean decision (0)" "$(decide "$CASE/lock-clean.json" "$CASE/evidence-clean.json")" 0
  # the same real answers with their findings taken out would not stop the decision: the cases above depend on the content
  for spec in high critical; do
    jq '.identities |= map(.advisories = [])' "$CASE/evidence-$spec.json" > "$CASE/evidence-$spec-emptied.json"
    expect "evidence: the decision for the $spec lockfile without the advisories is clean (so the stop above is the advisory's)" "$(decide "$CASE/lock-$spec.json" "$CASE/evidence-$spec-emptied.json")" 0
  done
}

# ---- 2/3. package-audit --evidence-only: the cache and the named roots ------------------------------------------------------------------
# one case home per Socket outcome: the reader is asked for a root and for the cache of an artifact whose blocking result is in the cache
socket_variant() { # <label> <want outcome> <mode> <config json> [VAR=val ...]
  local label="$1" want="$2" mode="$3" config="$4" rc=0
  shift 4
  prepare_case "socket-$label"
  # the cache holds a block: today's audit of the same artifact, in the mode that blocks, writes it
  MOCK_SOCKET_MODE=malware lane_env "$SAFE_AUDIT" package-audit fixture@1.0.0 --ecosystem npm --gate install --op install </dev/null >/dev/null 2>&1 || true
  write_config "$config"
  printf '{"roots":[{"name":"other","version":"2.0.0"}],"cached":[{"name":"fixture","version":"1.0.0"},{"name":"other","version":"9.9.9"}]}' > "$CASE/request.json"
  printf '[]\n' > "$CASE/untied.json"; : > "$CASE/progress"
  ( for kv in "$@"; do export "$kv"; done
    MOCK_SOCKET_MODE="$mode" gate_fn safe_gate_project_lane_socket_call "$SAFE_AUDIT" "$SAFE_TEST_CORE" "$CASE/request.json" "$CASE/answer.json" 40 "$CASE_SCRATCH" "$CASE/progress" ) || rc=$?
  show "socket $label" "$CASE/answer.json"
  [[ "$rc" == 0 && -s "$CASE/answer.json" ]] || { fail "socket ($label): the real reader exited $rc"; return; }
  collect socket_answer "$label" "$CASE/answer.json"
  # the gate's own consumers: the cache's document keeps the block the reader found, the roots' document keeps the reader's row
  gate_fn safe_gate_project_lane_socket_cache_doc "$CASE/request.json" "$CASE/answer.json" "$CASE/cache-doc.json" "" "$SAFE_TEST_CORE" || true
  jq -e '.cache_gap == "" and (.cached_blocks | length == 1) and .cached_blocks[0].name == "fixture" and .cached_blocks[0].version == "1.0.0"' "$CASE/cache-doc.json" >/dev/null 2>&1 \
    && pass "socket ($label): the gate's cache document takes the real answer whole and keeps the cached block" \
    || fail "socket ($label): the gate's cache document: $(cat "$CASE/cache-doc.json" 2>/dev/null)"
  gate_fn safe_gate_project_lane_socket_roots_doc "$CASE/request.json" "$CASE/answer.json" "$CASE/roots-doc.json" "" "$CASE/progress" "$CASE/untied.json" "$SAFE_TEST_CORE" || true
  expect "socket ($label): the gate's roots document keeps the real reader's row, outcome $want" "$(jq -r '.roots[0].outcome' "$CASE/roots-doc.json" 2>/dev/null)" "$want"
  # no help from rows written on the way: with an empty progress file the answer alone is whole
  : > "$CASE/progress-empty"
  gate_fn safe_gate_project_lane_socket_roots_doc "$CASE/request.json" "$CASE/answer.json" "$CASE/roots-alone.json" "" "$CASE/progress-empty" "$CASE/untied.json" "$SAFE_TEST_CORE" || true
  expect "socket ($label): the answer alone is taken as whole, outcome $want" "$(jq -r '.roots[0].outcome' "$CASE/roots-alone.json" 2>/dev/null)" "$want"
  SOCKET_CASE="$CASE"
}
case_socket() {
  socket_variant clear clear clean '{"install":{"cooldown_days":0,"socket":{"mode":"always","cache_ttl_days":7}}}'
  socket_variant adverse adverse low '{"install":{"cooldown_days":0,"socket":{"mode":"always","cache_ttl_days":7}}}'
  socket_variant blocked blocked malware '{"install":{"cooldown_days":0,"socket":{"mode":"always","cache_ttl_days":7}}}'
  socket_variant rate rate_limited rate '{"install":{"cooldown_days":0,"socket":{"mode":"always","cache_ttl_days":7}}}'
  socket_variant unavailable unavailable other '{"install":{"cooldown_days":0,"socket":{"mode":"always","cache_ttl_days":7}}}'
  # the compiled lane asks no consent and waits for no score
  if (( ! compiled )); then
  socket_variant consent consent_required clean '{"install":{"cooldown_days":0,"socket":{"mode":"auto","cache_ttl_days":7}}}' MOCK_RELEASE_FRESH=1
  socket_variant pending pending pending '{"install":{"cooldown_days":3,"socket":{"mode":"always","cache_ttl_days":7}}}' MOCK_RELEASE_FRESH=1 MOCK_COOLDOWN_FIX=1 SAFE_AUDIT_SOCKET_FRESH_SCAN_TIMEOUT=1
  fi
  # the decision reads the Socket document the gate assembles from the real answers: a blocked root stops it, a clear one does not
  prepare_case socket-decision
  lockfile_of "$CASE/lock.json" other@2.0.0
  printf '{"schema_version":1,"policy":{"block_severities":["critical"]},"identities":[{"name":"other","version":"2.0.0","coverage":"complete","gap":"","advisories":[]}],"blocklist":[]}\n' > "$CASE/ev.json"
  local variant doc
  for variant in clear blocked; do
    doc="$TEST_ROOT/socket-$variant"
    jq -c --slurpfile r "$doc/roots-doc.json" '.roots = $r[0].roots | .untied = $r[0].untied' "$doc/cache-doc.json" > "$CASE/socket-$variant.json"
  done
  expect "socket: the decision for a root the real reader found clear is clean (0)" "$(decide "$CASE/lock.json" "$CASE/ev.json" "$CASE/socket-clear.json")" 0
  expect "socket: the decision for a root the real reader found blocked is a block (104)" "$(decide "$CASE/lock.json" "$CASE/ev.json" "$CASE/socket-blocked.json")" 104
  # a root the lane named: the decision reads Socket's results for the roots it is told were named; the cached block counts for any artifact of the lockfile
  lockfile_of "$CASE/lock-fixture.json" fixture@1.0.0
  printf '{"schema_version":1,"policy":{"block_severities":["critical"]},"identities":[{"name":"fixture","version":"1.0.0","coverage":"complete","gap":"","advisories":[]}],"blocklist":[]}\n' > "$CASE/ev-fixture.json"
  expect "socket: a block the real reader found in the cache stops the decision for the artifact (104)" "$(decide "$CASE/lock-fixture.json" "$CASE/ev-fixture.json" "$CASE/socket-clear.json")" 104
}

# ---- 4. lane-acceptances, through safe_gate_project_lane_judge --------------------------------------------------------------------------
case_acceptances() {
  prepare_case acceptances
  lockfile_of "$CASE/lock.json" other@2.0.0
  printf '{"schema_version":1,"policy":{"block_severities":["critical"]},"identities":[{"name":"other","version":"2.0.0","coverage":"complete","gap":"","advisories":[]}],"blocklist":[]}\n' > "$CASE/ev.json"
  # a Socket finding that stands: the real reader found a low score on the named root
  printf '{"roots":[{"name":"other","version":"2.0.0"}],"cached":[]}' > "$CASE/request.json"
  printf '[]\n' > "$CASE/untied.json"; : > "$CASE/progress"
  MOCK_SOCKET_MODE=low gate_fn safe_gate_project_lane_socket_call "$SAFE_AUDIT" "$SAFE_TEST_CORE" "$CASE/request.json" "$CASE/answer.json" 40 "$CASE_SCRATCH" "$CASE/progress" || true
  gate_fn safe_gate_project_lane_socket_roots_doc "$CASE/request.json" "$CASE/answer.json" "$CASE/roots-doc.json" "" "$CASE/progress" "$CASE/untied.json" "$SAFE_TEST_CORE" || true
  jq -c '{schema_version: 1, roots: .roots, untied: .untied, cached_blocks: [], cache_gap: ""}' "$CASE/roots-doc.json" > "$CASE/socket.json"
  local without with
  without="$(decide "$CASE/lock.json" "$CASE/ev.json" "$CASE/socket.json")"
  [[ "$without" != 0 && "$without" != 2 && "$without" != 3 ]] && pass "acceptances: the Socket finding stands with no acceptance (exit $without)" || fail "acceptances: the finding does not stand without an acceptance (exit $without)"
  # the gate's judging function: the first decision names what it wants, the real door answers, the decision is made again
  printf '{}' > "$CASE/graph.json"
  gate_fn safe_gate_project_lane_judge "$SAFE_TEST_CORE" "$SAFE_AUDIT" "$CASE_SCRATCH" "$CASE/graph.json" "$CASE/report-none.json" --no-baseline --evidence "$CASE/ev.json" --socket "$CASE/socket.json" "$CASE/lock.json" || true
  local rc_none=0
  "$SAFE_TEST_CORE" project-decide --no-baseline --evidence "$CASE/ev.json" --socket "$CASE/socket.json" "$CASE/lock.json" >/dev/null 2>&1 || rc_none=$?
  # with the operator's standing tolerance of the cause, the real door answers an acceptance and the gate's judging clears the finding
  write_config '{"install":{"cooldown_days":0,"auto_allow":true,"auto_allow_tolerate":["socket_low_score"],"socket":{"mode":"always","cache_ttl_days":7}}}'
  local rc_with=0
  gate_fn safe_gate_project_lane_judge "$SAFE_TEST_CORE" "$SAFE_AUDIT" "$CASE_SCRATCH" "$CASE/graph.json" "$CASE/report-with.json" --no-baseline --evidence "$CASE/ev.json" --socket "$CASE/socket.json" "$CASE/lock.json" || rc_with=$?
  expect "acceptances: the gate's judging, with the real door's acceptance of the standing tolerance, clears the finding (0)" "$rc_with" 0
  jq -e '(.wanted | length) == 0 or true' "$CASE/report-with.json" >/dev/null 2>&1 || true
  # the same judging without the tolerance does not clear it
  write_config '{"install":{"cooldown_days":0,"socket":{"mode":"always","cache_ttl_days":7}}}'
  local rc_off=0
  gate_fn safe_gate_project_lane_judge "$SAFE_TEST_CORE" "$SAFE_AUDIT" "$CASE_SCRATCH" "$CASE/graph.json" "$CASE/report-off.json" --no-baseline --evidence "$CASE/ev.json" --socket "$CASE/socket.json" "$CASE/lock.json" || rc_off=$?
  [[ "$rc_off" != 0 && "$rc_off" == "$rc_none" ]] && pass "acceptances: the same judging without the tolerance leaves the finding standing (exit $rc_off)" || fail "acceptances: without the tolerance the judging gave $rc_off (the decision alone gave $rc_none)"
  # the real door's own answer (kept for the shape)
  printf '{"candidates":[{"name":"other","version":"2.0.0","host":"registry.npmjs.org","blocking_advisories":[]}]}' > "$CASE/door-request.json"
  write_config '{"install":{"cooldown_days":0,"auto_allow":true,"auto_allow_tolerate":["socket_low_score"],"socket":{"mode":"always","cache_ttl_days":7}}}'
  gate_fn safe_gate_project_lane_store_call "$SAFE_AUDIT" lane-acceptances "$CASE/door-request.json" "$CASE/door.json" 30 || true
  show acceptances "$CASE/door.json"
  collect lane_acceptances tolerance "$CASE/door.json"
  jq -e '.acceptances | length == 1 and .[0].kind == "local_tolerance" and (.[0].causes | index("socket_low_score") != null)' "$CASE/door.json" >/dev/null 2>&1 \
    && pass "acceptances: the real door answers the standing tolerance with its cause" || fail "acceptances: the real door's answer: $(cat "$CASE/door.json" 2>/dev/null)"
}

# ---- 5. package-audit <spec> --gate install --op install, the receipt, and lane-revoke -------------------------------------------------------
case_root_audit_and_revoke() {
  prepare_case root-audit
  local bind="$CASE/bind.json" report="$CASE/report.json" err
  printf '{"records":[{"name":"other","version":"2.0.0","host":"registry.npmjs.org"}]}\n' > "$report"
  printf '{"verification":{"present_direct":[{"name":"other","version":"2.0.0"}]}}\n' > "$bind"
  # the gate's own handling of a clean named root: the audit records, and the gate says what the receipt became
  err="$(gate_fn safe_gate_project_lane_audit_roots "$SAFE_AUDIT" "$SAFE_TEST_CORE" "$report" "$CASE_SCRATCH" "$bind" 2>&1 >/dev/null || true)"
  grep -q "today's audit wrote the receipt of other@2.0.0: GO" <<<"$err" && pass "root audit: the gate reports the receipt the real audit wrote (GO)" || { printf '%s\n' "$err" >&2; fail "root audit: the gate's line for a clean root"; }
  gate_fn safe_gate_project_lane_receipt other 2.0.0 > "$CASE/receipt.json" || true
  show receipt "$CASE/receipt.json"
  jq -e '. != null and .version == "2.0.0" and .verdict == "GO" and .source == "implicit-default"' "$CASE/receipt.json" >/dev/null 2>&1 \
    && pass "root audit: the receipt the gate compares is the one the real audit wrote" || fail "root audit: no receipt: $(cat "$CASE/receipt.json")"
  collect install_receipt go "$CASE/receipt.json"
  # a root the audit blocks: the gate says so as a finding of its own
  prepare_case root-audit-block
  printf '{"records":[{"name":"fixture","version":"1.0.0","host":"registry.npmjs.org"}]}\n' > "$report"
  printf '{"verification":{"present_direct":[{"name":"fixture","version":"1.0.0"}]}}\n' > "$bind"
  err="$(MOCK_SOCKET_MODE=malware gate_fn safe_gate_project_lane_audit_roots "$SAFE_AUDIT" "$SAFE_TEST_CORE" "$report" "$CASE_SCRATCH" "$bind" 2>&1 >/dev/null || true)"
  grep -q "FINDING: fixture@1.0.0 is installed, and today's audit now reports a BLOCK (exit 20)" <<<"$err" && pass "root audit: a root the real audit blocks is a finding of the gate's (BLOCK, exit 20)" || { printf '%s\n' "$err" >&2; fail "root audit: the gate's line for a blocked root"; }
  # lane-revoke, through the gate's revocation: the receipt goes, and the gate says so
  prepare_case revoke
  gate_fn safe_gate_project_lane_audit_identity "$SAFE_AUDIT" "$SAFE_TEST_CORE" "$CASE_SCRATCH" other@2.0.0 "$CASE/audit.err" || true
  jq -e '. != null' <(gate_fn safe_gate_project_lane_receipt other 2.0.0) >/dev/null 2>&1 || { fail "revoke: no receipt to revoke"; return; }
  printf '{"adverse":[{"name":"other","version":"2.0.0","host":"registry.npmjs.org"}]}\n' > "$CASE/revoke-report.json"
  err="$(gate_fn safe_gate_project_lane_revoke "$SAFE_AUDIT" "$CASE/revoke-report.json" "$CASE_SCRATCH" 2>&1 >/dev/null || true)"
  grep -q "the receipt of other@2.0.0 was revoked: this command's evidence supersedes it" <<<"$err" && ! grep -q "could not be revoked" <<<"$err" \
    && pass "revoke: the gate says the receipt was revoked (it read the real door's answer)" || { printf '%s\n' "$err" >&2; fail "revoke: the gate's line"; }
  expect "revoke: the gate reads no receipt afterwards" "$(gate_fn safe_gate_project_lane_receipt other 2.0.0)" null
  printf '{"identities":[{"name":"nothing","version":"1.0.0","host":"registry.npmjs.org"}]}' > "$CASE/revoke-request.json"
  gate_fn safe_gate_project_lane_audit_identity "$SAFE_AUDIT" "$SAFE_TEST_CORE" "$CASE_SCRATCH" other@2.0.0 "$CASE/audit.err" || true
  printf '{"identities":[{"name":"other","version":"2.0.0","host":"registry.npmjs.org"}]}' > "$CASE/revoke-request.json"
  gate_fn safe_gate_project_lane_store_call "$SAFE_AUDIT" lane-revoke "$CASE/revoke-request.json" "$CASE/revoke.json" 30 || true
  show revoke "$CASE/revoke.json"
  collect lane_revoke revoked "$CASE/revoke.json"
  # ticket 2116: own_cleared true keeps operator-decision verdicts only; false/absent removes every verdict; GO and unknown are always removed
  local verdict mode req want_revoked got_revoked ok_v=1
  for verdict in WARN_TTY_OVERRIDE GO_SOCKET_DECLINED GO_PENDING_CONFIRMED WARN_TOLERATED GO GO_PENDING_SOCKET ALLOWED_VIA_FOLLOWED_GRANT ALLOWED_VIA_FOLLOWED_INSTALL UNKNOWN_VERDICT; do
    for mode in true false absent; do
      prepare_case "revoke-verdict-${verdict}-${mode}"
      mkdir -p "$CASE_RUN_CONFIG"
      jq -cn --arg v "$verdict" '{"packages":{"npm:other":{"version":"2.0.0","verdict":$v,"reasons":[],"evidence":"","source":"implicit-default","first_allowed":"2026-11-01T00:00:00Z","last_used":"2026-11-01","times_used":1}}}' > "$CASE_RUN_CONFIG/install-known.json"
      case "$mode" in
        true)   req='{"identities":[{"name":"other","version":"2.0.0","host":"registry.npmjs.org","own_cleared":true}]}' ;;
        false)  req='{"identities":[{"name":"other","version":"2.0.0","host":"registry.npmjs.org","own_cleared":false}]}' ;;
        absent) req='{"identities":[{"name":"other","version":"2.0.0","host":"registry.npmjs.org"}]}' ;;
      esac
      want_revoked=1
      if [[ "$mode" == true ]]; then
        case "$verdict" in WARN_TTY_OVERRIDE|GO_SOCKET_DECLINED|GO_PENDING_CONFIRMED|WARN_TOLERATED) want_revoked=0 ;; esac
      fi
      printf '%s\n' "$req" > "$CASE/revoke-request.json"
      gate_fn safe_gate_project_lane_store_call "$SAFE_AUDIT" lane-revoke "$CASE/revoke-request.json" "$CASE/revoke.json" 30 || { ok_v=0; fail "revoke (${verdict}/${mode}): door failed"; continue; }
      got_revoked="$(jq -r '.revoked | length' "$CASE/revoke.json" 2>/dev/null || echo bad)"
      local present
      present="$(jq -r 'if .packages["npm:other"] == null then 0 else 1 end' "$CASE_RUN_CONFIG/install-known.json" 2>/dev/null || echo bad)"
      if [[ "$got_revoked" != "$want_revoked" || "$present" != "$((1 - want_revoked))" ]]; then
        ok_v=0
        fail "revoke (${verdict}/${mode}): revoked=${got_revoked} (want ${want_revoked}), present=${present}"
      fi
    done
  done
  (( ok_v )) && pass "revoke (own_cleared matrix): true keeps only WARN_TTY_OVERRIDE/GO_SOCKET_DECLINED/GO_PENDING_CONFIRMED/WARN_TOLERATED; GO, unknown and false/absent remove"
  # a verdict that is not a string is an unknown verdict, whatever it holds: removed with the flag true (security review, round 1:
  # a list that holds a kept verdict, or nothing, was found IN the list of kept verdicts as a sub-list and survived)
  local shape ok_s=1
  for shape in '["WARN_TTY_OVERRIDE"]' '["WARN_TTY_OVERRIDE","GO_SOCKET_DECLINED"]' '[]' '7' '{"verdict":"WARN_TOLERATED"}' 'true' 'null'; do
    prepare_case "revoke-verdict-shape"
    mkdir -p "$CASE_RUN_CONFIG"
    jq -cn --argjson v "$shape" '{"packages":{"npm:other":{"version":"2.0.0","verdict":$v,"reasons":[],"evidence":"","source":"implicit-default","first_allowed":"2026-11-01T00:00:00Z","last_used":"2026-11-01","times_used":1}}}' > "$CASE_RUN_CONFIG/install-known.json"
    printf '{"identities":[{"name":"other","version":"2.0.0","host":"registry.npmjs.org","own_cleared":true}]}\n' > "$CASE/revoke-request.json"
    gate_fn safe_gate_project_lane_store_call "$SAFE_AUDIT" lane-revoke "$CASE/revoke-request.json" "$CASE/revoke.json" 30 || { ok_s=0; fail "revoke (verdict ${shape}): door failed"; continue; }
    got_revoked="$(jq -r '.revoked | length' "$CASE/revoke.json" 2>/dev/null || echo bad)"
    present="$(jq -r 'if .packages["npm:other"] == null then 0 else 1 end' "$CASE_RUN_CONFIG/install-known.json" 2>/dev/null || echo bad)"
    if [[ "$got_revoked" != 1 || "$present" != 0 ]]; then
      ok_s=0
      fail "revoke (verdict ${shape}, own_cleared true): revoked=${got_revoked} (want 1), present=${present}"
    fi
  done
  (( ok_s )) && pass "revoke (own_cleared true): a verdict that is not a string is removed (a list holding a kept verdict, an empty list, a number, an object, a boolean, null)"
  # malformed own_cleared (non-boolean) is refused
  printf '{"identities":[{"name":"other","version":"2.0.0","host":"registry.npmjs.org","own_cleared":"yes"}]}\n' > "$CASE/revoke-bad.json"
  if gate_fn safe_gate_project_lane_store_call "$SAFE_AUDIT" lane-revoke "$CASE/revoke-bad.json" "$CASE/revoke-bad.out" 30; then
    fail "revoke: non-boolean own_cleared was accepted"
  else
    pass "revoke: non-boolean own_cleared is refused"
  fi
  # ticket 2126 (Case 12): project-lane Form B parity — confirmed receipt + approval survives clean root audit (does not overwrite with GO) and subsequent lane-revoke own_cleared=true
  prepare_case t2126-form-b-lane
  mkdir -p "$CASE_RUN_CONFIG"
  jq -cn '{packages:{"npm:other":{version:"2.0.0",verdict:"WARN_TTY_OVERRIDE",reasons:["warn_tty_override"],evidence:"",source:"implicit-default",first_allowed:"2026-11-01T00:00:00Z",last_used:"2026-11-01",times_used:1}},approvals:{"npm:other":[{version:"2.0.0",source:"implicit-default"}]}}' \
    > "$CASE_RUN_CONFIG/install-known.json"
  local b_slot a_slot b_appr a_appr exp_cnt
  b_slot="$(jq -cS '.packages["npm:other"]' "$CASE_RUN_CONFIG/install-known.json")"
  b_appr="$(jq -cS '(.approvals // {}) | map_values(sort_by([.version,.source]))' "$CASE_RUN_CONFIG/install-known.json")"
  gate_fn safe_gate_project_lane_audit_identity "$SAFE_AUDIT" "$SAFE_TEST_CORE" "$CASE_SCRATCH" other@2.0.0 "$CASE/audit.err" || true
  a_slot="$(jq -cS '.packages["npm:other"] // null' "$CASE_RUN_CONFIG/install-known.json")"
  a_appr="$(jq -cS '(.approvals // {}) | map_values(sort_by([.version,.source]))' "$CASE_RUN_CONFIG/install-known.json")"
  [[ "$a_slot" == "$b_slot" && "$a_appr" == "$b_appr" ]] \
    && pass "2126-12 (lane Form B): clean root audit leaves protected WARN_TTY_OVERRIDE and approvals unchanged" \
    || fail "2126-12 (lane Form B): clean root audit changed slot ($a_slot != $b_slot)"
  printf '{"identities":[{"name":"other","version":"2.0.0","host":"registry.npmjs.org","own_cleared":true}]}\n' > "$CASE/revoke-own.json"
  gate_fn safe_gate_project_lane_store_call "$SAFE_AUDIT" lane-revoke "$CASE/revoke-own.json" "$CASE/revoke-own.out" 30 || true
  a_slot="$(jq -cS '.packages["npm:other"] // null' "$CASE_RUN_CONFIG/install-known.json")"
  [[ "$a_slot" == "$b_slot" && "$(jq -r '.revoked | length' "$CASE/revoke-own.out" 2>/dev/null)" == "0" ]] \
    && pass "2126-12 (lane Form B): subsequent lane-revoke own_cleared=true keeps WARN_TTY_OVERRIDE" \
    || fail "2126-12 (lane Form B): lane-revoke changed slot ($a_slot)"
  exp_cnt="$(HOME="$CASE_HOME" SAFE_RUN_CONFIG_DIR="$CASE_RUN_CONFIG" "$SAFE_RUN" host-allow export --json | jq -r '.install_allowances | map(select(.ecosystem=="npm" and .name=="other" and .version=="2.0.0" and .verdict=="WARN_TTY_OVERRIDE")) | length')"
  [[ "$exp_cnt" == "1" ]] \
    && pass "2126-12 (lane Form B): export still carries npm:other@2.0.0" \
    || fail "2126-12 (lane Form B): export dropped allowance (count=$exp_cnt)"
}

# ---- 6. package-audit <spec> --ecosystem npm --json: the audit a host-allow grant runs, read by `safe-run host-allow review` ----------------------
case_preflight() {
  local mode want out layout
  for mode in clean low malware; do
    prepare_case "preflight-$mode"
    case "$mode" in clean) want=removable ;; low) want=keep ;; malware) want=review-urgent ;; esac
    printf '{"packages":{"other":{"version":"2.0.0","sha":"a","ecosystem":"npm","added":"2026-07-01"}}}\n' > "$CASE_RUN_CONFIG/host-allow.json"
    mkdir -p "$CASE_DATA/audit/checks"
    # the audit itself, as the grant's preflight runs it (closed stdin, no initialisation), for the shape
    SAFE_AUDIT_NO_INIT=1 MOCK_SOCKET_MODE="$mode" lane_env "$SAFE_AUDIT" package-audit other@2.0.0 --ecosystem npm --json </dev/null >"$CASE/preflight.json" 2>/dev/null || true
    show "preflight $mode" "$CASE/preflight.json"
    collect package_audit_json "$mode" "$CASE/preflight.json"
    # The native review starts the sibling with a clean environment.
    # Bind the fixture data to its tools instead of exporting it to the runner.
    mkdir -p "$CASE/tools"
    printf '#!/bin/bash\nexport OSV_DB=%q SOCKET_MOCKBIN=%q\nexec %q "$@"\n' \
      "$OSV_DB" "$SOCKET_MOCKBIN" "$OSVBIN/curl" >"$CASE/tools/curl"
    printf '#!/bin/bash\nexport MOCK_SOCKET_MODE=%q MOCK_SOCKET_LOG=%q\nexec %q "$@"\n' \
      "$mode" "$CASE_LOG" "$SOCKET_MOCKBIN/socket" >"$CASE/tools/socket"
    chmod 700 "$CASE/tools/"{curl,socket}
    jq -n --arg tool "$CASE/tools/socket" '{local:{socket:$tool}}' >"$CASE_AUDIT_CONFIG/tools.json"
    layout=$(safe_test_layout "$ROOT" "$CASE/layout" --strict-env --roots-under "$CASE/roots" \
      --tools-dir "$CASE/tools" --probe-dir "$CASE/tools") || return 1
    out="$(lane_env env SAFE_RUN_DATA_DIR="$CASE/run-data" \
      "$(safe_test_front "$layout")/safe-run" host-allow review --json </dev/null 2>"$CASE/review.err")" || true
    expect "preflight ($mode): the consumer classifies the pin from the real answer" "$(jq -r '.entries[0].status' <<<"$out" 2>/dev/null)" "$want"
  done
}

# ---- 7. repo-audit . --deps-only --allow-missing-tools --result-out, through the gate's own scan handling --------------------------------------------
scan_variant() { # <label> <setup command words…>: a project, the real scan on it, the answer kept
  local label="$1"; shift
  prepare_case "scan-$label"
  mkdir -p "$CASE/project"
  "$@"
  local rc=0
  ( cd "$CASE/project" && lane_env env PATH="$SCANBIN:$OSVBIN:$SOCKET_MOCKBIN:/usr/bin:/bin" "$SAFE_AUDIT" repo-audit . --deps-only --allow-missing-tools --result-out "$CASE/scan.json" </dev/null >/dev/null 2>"$CASE/scan.err" ) || rc=$?
  show "scan $label" "$CASE/scan.json"
  [[ -s "$CASE/scan.json" ]] || { cat "$CASE/scan.err" >&2; fail "scan ($label): the real scan (exit $rc) wrote no result"; return 1; }
  # The Go names the directory it read, which no reader of this answer wants. The Bash is what a release has: the shape gets the member with the slice that deletes it.
  jq 'del(.project)' "$CASE/scan.json" > "$CASE/scan.held.json"
  collect scan_result "$label" "$CASE/scan.held.json"
  SCAN_CASE="$CASE"
}
project_ok() { printf '{"name":"demo","version":"1.0.0"}\n' > "$CASE/project/package.json"; lockfile_of "$CASE/project/package-lock.json" fixture@1.0.0; }
project_nolock() { printf '{"name":"demo","version":"1.0.0"}\n' > "$CASE/project/package.json"; }
project_python() { project_ok; printf 'requests==2.0.0\n' > "$CASE/project/requirements.txt"; }
project_osv_error() { project_ok; STUB_OSV_FAIL=1; export STUB_OSV_FAIL; }
project_workspace() { # a root lockfile that lists two members, whose manifests it holds; <ahead>: the first member's manifest declares a dependency the lockfile does not hold
  mkdir -p "$CASE/project/packages/ui" "$CASE/project/packages/web"
  printf '{"name":"ws","version":"1.0.0","workspaces":["packages/*"]}\n' > "$CASE/project/package.json"
  printf '{"name":"@ws/ui","version":"1.0.0","dependencies":{"kept":"1.0.0"%s}}\n' "${WS_AHEAD:+,\"ahead\":\"2.0.0\"}" > "$CASE/project/packages/ui/package.json"
  printf '{"name":"@ws/web","version":"1.0.0","dependencies":{"kept":"1.0.0"}}\n' > "$CASE/project/packages/web/package.json"
  printf '{"lockfileVersion":3,"packages":{"":{"name":"ws","version":"1.0.0","workspaces":["packages/*"]},"packages/ui":{"name":"@ws/ui","version":"1.0.0","dependencies":{"kept":"1.0.0"}},"node_modules/@ws/ui":{"resolved":"packages/ui","link":true},"packages/web":{"name":"@ws/web","version":"1.0.0","dependencies":{"kept":"1.0.0"}},"node_modules/@ws/web":{"resolved":"packages/web","link":true},"node_modules/kept":{"version":"1.0.0"}}}\n' > "$CASE/project/package-lock.json"
}
project_workspace_ahead() { WS_AHEAD=1 project_workspace; }
project_workspace_unresolved() { project_workspace; jq -c 'del(.packages["node_modules/kept"])' "$CASE/project/package-lock.json" > "$CASE/project/lock.tmp" && mv "$CASE/project/lock.tmp" "$CASE/project/package-lock.json"; }
project_partial() { project_ok; printf 'x' > "$CASE/project/bun.lockb"; }
project_syft_skipped() { project_ok; STUB_SYFT_NOTE="syft unavailable"; export STUB_SYFT_NOTE; }

# the gate's own handling of the scan: it runs the scan, reads its exit status, and prints what the summary holds
gate_scan() { # <project dir> <scratch dir> <safe dir>: prints the gate's lines (stderr)
  if (( compiled )); then STUB_OSV_FAIL="${STUB_OSV_FAIL:-}" LANE_CALL_PATH="$SCANBIN:$OSVBIN:$SOCKET_MOCKBIN:/usr/bin:/bin" lane_call scan_report "$3/safe-audit" "$1" 2>&1 >/dev/null; return; fi
  ( . "$ROOT/tests/lib/gate-lib-under-test.sh"
    export HOME="$CASE_HOME" PATH="$SCANBIN:$OSVBIN:$SOCKET_MOCKBIN:/usr/bin:/bin" SOCKET_MOCKBIN="$SOCKET_MOCKBIN" OSV_DB="$OSV_DB" SAFE_AUDIT_CONFIG_DIR="$CASE_AUDIT_CONFIG" \
      SAFE_AUDIT_DATA_DIR="$CASE_DATA/audit" SAFE_RUN_CONFIG_DIR="$CASE_RUN_CONFIG" SAFE_RUN_TRUST_OVERRIDE=1 TMPDIR="$CASE_TMP" STUB_OSV_FAIL="${STUB_OSV_FAIL:-}"
    unset SOCKET_SECURITY_API_TOKEN CLAUDECODE CODEX_THREAD_ID CODEX_CI OPENCODE
    SAFE_DIR="$3" SAFE_GATE_LANE_SCRATCH="$2" SAFE_GATE_LANE_CORE="$LAYOUT/safe-core" SAFE_GATE_LANE_FACT_PROJECT="$1"
    printf '{"target":"sha256:%s","baseline":""}\n' "$(sha256sum "$1/package-lock.json" 2>/dev/null | cut -d' ' -f1)" > "$2/judged.json"
    safe_gate_project_lane_scan_report ) 2>&1 >/dev/null
}
scan_lines() { # the lines the lane prints for the scan document on stdin
  if (( compiled )); then lane_call scan_lines; return; fi
  ( . "$ROOT/tests/lib/gate-lib-under-test.sh"; SAFE_GATE_LANE_CORE="$SAFE_TEST_CORE" safe_gate_project_lane_scan_lines )
}
gate_scan_result() { # <project dir>: the real scan's result document of the project
  ( cd "$1" && lane_env env PATH="$SCANBIN:$OSVBIN:$SOCKET_MOCKBIN:/usr/bin:/bin" "$SAFE_AUDIT" repo-audit . --deps-only --allow-missing-tools --no-cache --result-out "$CASE/gate-scan-result.json" </dev/null >/dev/null 2>&1 ) || true
  cat "$CASE/gate-scan-result.json" 2>/dev/null || printf 'null\n'
}
case_scan() {
  local err
  scan_variant ok project_ok || return
  scan_variant unsupported project_nolock || return
  scan_variant error project_osv_error || return
  unset STUB_OSV_FAIL
  scan_variant workspace_covered project_workspace || return
  scan_variant workspace_ahead project_workspace_ahead || return
  scan_variant skipped project_python || return
  unset STUB_OSV_FAIL
  scan_variant partial project_partial || return
  scan_variant syft_skipped project_syft_skipped || return
  unset STUB_SYFT_NOTE
  # the statuses of the scan's own results, taken from the fixtures (no second list), against the summary the core makes of them and the
  # lines the gate prints from the summary: every scanner that is not ok is named, with its status, and none is "other"
  local variant ok=1 gaps summary lines
  for variant in ok unsupported workspace_covered workspace_ahead error skipped partial syft_skipped; do
    gaps="$(jq -c '[((.tool_status // {}) | to_entries[] | select(.value.status != "ok") | {scanner: .key, status: .value.status}),
                    (.ecosystem_audits[]? | select(.status != "ok" and .status != "covered") | {scanner, status})] | unique' "$REAL_DIR/scan_result/$variant.json")"
    summary="$("$SAFE_TEST_CORE" project-scan-summary --result "$REAL_DIR/scan_result/$variant.json" 2>/dev/null)" || { printf 'scan %s: the summary failed\n' "$variant" >&2; ok=0; continue; }
    [[ "$(jq -c '.coverage_gaps | sort_by(.scanner, .status)' <<<"$summary")" == "$(jq -c 'sort_by(.scanner, .status)' <<<"$gaps")" && "$(jq '.coverage_other' <<<"$summary")" == 0 ]] \
      || { printf 'scan %s: the scan says %s, the summary names %s (other: %s)\n' "$variant" "$gaps" "$(jq -c .coverage_gaps <<<"$summary")" "$(jq .coverage_other <<<"$summary")" >&2; ok=0; }
    lines="$(jq -c '{status: "completed", reason: "", summary: ., lockfile_published: true}' <<<"$summary" | scan_lines 2>&1)" || { printf 'scan %s: the gate cannot read the summary\n' "$variant" >&2; ok=0; continue; }
    while IFS= read -r gap; do
      [[ -z "$gap" ]] && continue
      grep -q "$(jq -r '"\(.scanner) \(.status)"' <<<"$gap")" <<<"$lines" || { printf 'scan %s: the gate does not name %s: %s\n' "$variant" "$gap" "$lines" >&2; ok=0; }
    done < <(jq -c '.[]' <<<"$gaps")
  done
  (( ok )) && pass "scan: every status the real scan wrote (from its own results on fixtures) is named by the core's summary and by the gate's line" || fail "scan: a status the real scan wrote is not named by the summary or the gate"
  jq -e '[.[]?] | length' <<<"[]" >/dev/null 2>&1 || true
  # the gate's own handling of the scan's exit status: a scan that completes is reported; one that exits non-zero after writing its result is a failed scan
  local safe_dir="$TEST_ROOT/safedir"
  mkdir -p "$safe_dir"
  ln -sf "$SAFE_AUDIT" "$safe_dir/safe-audit-real"
  cat > "$safe_dir/safe-audit" <<WRAP
#!/usr/bin/env bash
"$SAFE_AUDIT" "\$@"
rc=\$?
[[ -z "\${SCAN_EXIT_AFTER:-}" ]] || exit "\${SCAN_EXIT_AFTER}"
exit \$rc
WRAP
  chmod +x "$safe_dir/safe-audit"
  prepare_case scan-gate
  mkdir -p "$CASE/project" "$CASE/gate-scratch"
  project_ok
  err="$(gate_scan "$CASE/project" "$CASE/gate-scratch" "$safe_dir")"
  [[ -z "$err" ]] && pass "scan: through the gate's handling, a scan with every scanner ok says nothing" || { printf '%s\n' "$err" >&2; fail "scan: the gate's handling of a clean scan"; }
  # a home of its own for each run: the scan caches a result by the evidence it read, and the stubs' behaviour is not part of that key
  prepare_case scan-gate-error
  mkdir -p "$CASE/project" "$CASE/gate-scratch"; project_ok
  err="$(STUB_OSV_FAIL=1 gate_scan "$CASE/project" "$CASE/gate-scratch" "$safe_dir")"
  grep -q "project scan: scanner coverage: osv-scanner error; that coverage is missing" <<<"$err" && ! grep -q "did not complete" <<<"$err" \
    && pass "scan: through the gate's handling, the real scan's failed scanner is named with its status" || { printf '%s\n' "$err" >&2; fail "scan: the gate's line for a failed scanner"; }
  # a workspace whose members the root lockfile covers: the real scan's rows, through the real summary, print no coverage line; a member whose
  # manifest is ahead of the lockfile is a gap and is named (the line the base printed on every workspace)
  prepare_case scan-gate-workspace
  mkdir -p "$CASE/project" "$CASE/gate-scratch"; project_workspace
  jq -e '[.ecosystem_audits[] | select(.root != ".") | .status] == ["covered","covered"]' <<<"$(gate_scan_result "$CASE/project")" >/dev/null \
    || { fail "scan: the workspace fixture's members are not covered by the real scan"; }
  err="$(gate_scan "$CASE/project" "$CASE/gate-scratch" "$safe_dir")"
  [[ -z "$err" ]] && pass "scan: through the gate's handling, a workspace whose members are covered prints no coverage line" || { printf '%s\n' "$err" >&2; fail "scan: the gate's line for a covered workspace"; }
  prepare_case scan-gate-workspace-ahead
  mkdir -p "$CASE/project" "$CASE/gate-scratch"; project_workspace_ahead
  err="$(gate_scan "$CASE/project" "$CASE/gate-scratch" "$safe_dir")"
  grep -q "project scan: scanner coverage: npm-audit unsupported; that coverage is missing" <<<"$err" \
    && pass "scan: through the gate's handling, a workspace member ahead of its lockfile is still named as missing coverage" || { printf '%s\n' "$err" >&2; fail "scan: the gate's line for a workspace member ahead of the lockfile"; }
  prepare_case scan-gate-workspace-unresolved
  mkdir -p "$CASE/project" "$CASE/gate-scratch"; project_workspace_unresolved
  err="$(gate_scan "$CASE/project" "$CASE/gate-scratch" "$safe_dir")"
  grep -q "project scan: scanner coverage: npm-audit unsupported; that coverage is missing" <<<"$err" \
    && pass "scan: through the gate's handling, a workspace member whose declared dependency has no record is named as missing coverage" || { printf '%s\n' "$err" >&2; fail "scan: the gate's line for a workspace member with an unresolved dependency"; }
  prepare_case scan-gate-exit7
  mkdir -p "$CASE/project" "$CASE/gate-scratch"; project_ok
  err="$(SCAN_EXIT_AFTER=7 gate_scan "$CASE/project" "$CASE/gate-scratch" "$safe_dir")"
  grep -q "project scan: did not complete (it failed" <<<"$err" \
    && pass "scan: through the gate's handling, a scan that exits 7 after writing its result is a failed scan" || { printf '%s\n' "$err" >&2; fail "scan: the gate's handling of a scan that exits 7"; }
}

# ---- 8. record-installed and safe-run host-allow add: the operator's terminal only, called as the gate calls them -------------------------
# No terminal is made. In an agent session (a recognized marker and no terminal) they refuse with status 102 and their line, and the stores a
# grant would touch are as they were: the approvals (install-known.json) and the host-allow pins (host-allow.json) with their entries. (The runner
# initialises seven files of its own on a cold home; those are not claimed untouched.)
store_digest() { # the stores a grant or an approval would write
  local f
  for f in "$CASE_RUN_CONFIG/install-known.json" "$CASE_RUN_CONFIG/host-allow.json"; do
    # a file the runner has not made yet holds nothing: the same as one that exists and is empty
    if [[ -e "$f" ]]; then jq -S -c '.packages // {}, .approvals // {}' "$f" 2>/dev/null || printf 'unreadable\n'; else printf '{}\n{}\n'; fi
  done
}
case_operator_only() {
  prepare_case operator-only
  local before after rc=0 err
  # the result document the gate hands record-installed (safe_gate_project_lane_result_doc), and the arguments the gate sends
  printf '{"ecosystem":"npm","package":"fixture","resolved_versions":["1.0.0"],"gate_exit":13,"source_identity":"implicit-default","warn_causes":[]}\n' > "$CASE/result.json"
  before="$(store_digest)"
  lane_env env CLAUDECODE=1 "$SAFE_AUDIT" record-installed --result "$CASE/result.json" --verdict GO_SOCKET_CONFIRMED --source-id implicit-default </dev/null >/dev/null 2>"$CASE/rec.err" || rc=$?
  after="$(store_digest)"
  [[ "$rc" == 102 ]] && grep -q 'BLOCKED record-installed — reusable consent requires the operator terminal' "$CASE/rec.err" \
    && pass "record-installed: called with --result, --verdict and --source-id in an agent session it refuses (102) with its line" || { cat "$CASE/rec.err" >&2; fail "record-installed: status $rc, not 102 with its line"; }
  [[ "$before" == "$after" ]] && pass "record-installed: the approval store is as it was" || fail "record-installed: the approval store changed"
  # (the gate's own approval and grant functions, with the variables the lane binds, are driven by case_writers_are_reached)
  # safe-run host-allow add, in the two forms the gate uses
  local form
  for form in "fixture@1.0.0" "fixture@1.0.0 --accept-block"; do
    rc=0; before="$(store_digest)"
    # shellcheck disable=SC2086
    lane_env env CLAUDECODE=1 SAFE_RUN_DATA_DIR="$CASE/run-data" "$SAFE_RUN" host-allow add $form </dev/null >/dev/null 2>"$CASE/add.err" || rc=$?
    after="$(store_digest)"
    [[ "$rc" == 102 ]] && pass "safe-run host-allow add $form: in an agent session it refuses (102)" || { cat "$CASE/add.err" >&2; fail "safe-run host-allow add $form: status $rc, not 102"; }
    grep -qiE 'operator terminal|requires an interactive operator terminal|BLOCKED' "$CASE/add.err" && pass "safe-run host-allow add $form: its line names the operator terminal" || { cat "$CASE/add.err" >&2; fail "safe-run host-allow add $form: its line"; }
    [[ "$before" == "$after" ]] && pass "safe-run host-allow add $form: no pin, approval or override was written" || fail "safe-run host-allow add $form: the stores changed"
    gate_fn safe_gate_project_lane_pinned fixture 1.0.0 && fail "host-allow: the gate reads a pin that was never granted" || pass "host-allow ($form): the gate reads no pin"
  done
  # the gate's own functions, as the lane calls them, in an agent session: the grant is reported as not recorded
  err="$(GATE_FN_AGENT=1 gate_fn safe_gate_warn_grant_host_allow fixture@1.0.0 npm 2>&1 >/dev/null || true)"
  grep -Eq "the host-allow grant (was not|of fixture@1.0.0 was NOT) recorded" <<<"$err" && pass "host-allow: the gate's grant function reports the grant was not recorded" || { printf '%s\n' "$err" >&2; fail "host-allow: the gate's grant function line"; }
  err="$(GATE_FN_AGENT=1 gate_fn safe_gate_block_record_override fixture@1.0.0 npm 2>&1 >/dev/null || true)"
  grep -Eq "the (BLOCK override was not|advisory override on the host-allow entry of fixture@1.0.0 was NOT) recorded" <<<"$err" && pass "host-allow: the gate's override function reports the override was not recorded" || { printf '%s\n' "$err" >&2; fail "host-allow: the gate's override function line"; }
}

# ---- the final answer against the rows the reader wrote on the way --------------------------------------------------------------------------------
# With the final answer accepted it alone decides for a completed call, except that a root for which it and a row the reader appended DISAGREE (or
# that the answer lacks and a row holds) is an unavailable result: never the weaker of the two. The rows are the real reader's own (the clear, adverse
# and blocked rows of the answers kept above). A final answer with a root and NO row on the way is not a disagreement: the append is best-effort, so a
# missing row says nothing, and the answer decides. The compiled lane has one answer for all, and no row on the way.
case_final_answer_against_rows() {
  (( ! compiled )) || return 0
  once case_socket
  prepare_case rows
  local clear="$REAL_DIR/socket_answer/clear.json"
  printf '{"roots":[{"name":"other","version":"2.0.0"}],"cached":[]}' > "$CASE/request.json"
  printf '[]\n' > "$CASE/untied.json"
  answer_of() { # <real answer> | absent: the final answer holding that answer's row for the root, or none
    if [[ "$1" == absent ]]; then jq -c '.roots = []' "$clear"; else jq -c '.' "$1"; fi
  }
  row_of() { # <real answer> | absent: the row on the way
    if [[ "$1" == absent ]]; then : ; else jq -c '.roots[0]' "$1"; fi
  }
  local pair final progress want
  for pair in "clear adverse unavailable" "clear blocked unavailable" "blocked clear unavailable" "clear absent clear" "absent clear unavailable" "absent blocked unavailable" \
              "blocked blocked blocked" "adverse adverse adverse" "clear clear clear"; do
    read -r final progress want <<<"$pair"
    answer_of "$([[ $final == absent ]] && echo absent || echo "$REAL_DIR/socket_answer/$final.json")" > "$CASE/answer.json"
    row_of "$([[ $progress == absent ]] && echo absent || echo "$REAL_DIR/socket_answer/$progress.json")" > "$CASE/progress"
    gate_fn safe_gate_project_lane_socket_roots_doc "$CASE/request.json" "$CASE/answer.json" "$CASE/doc.json" "" "$CASE/progress" "$CASE/untied.json" "$SAFE_TEST_CORE" || true
    expect "rows: final $final, row on the way $progress: the root is $want" "$(jq -r '.roots[0].outcome' "$CASE/doc.json" 2>/dev/null)" "$want"
    if [[ "$want" == unavailable ]]; then
      jq -e '.roots[0].line | test("disagree|does not hold this package")' "$CASE/doc.json" >/dev/null 2>&1 && pass "rows: final $final, row $progress: the line says why" || fail "rows: final $final, row $progress: the line: $(jq -r '.roots[0].line' "$CASE/doc.json")"
    fi
  done
}

# ---- the shapes: computed from the real answers above, held byte for byte to the generated file ---------------------------------------------------
case_shapes_are_the_real_ones() {
  local entry generated="$TEST_ROOT/shapes.json" held files
  { printf '{"generated_by":"tests/contract/lane_auditor.sh from the answers of the real entries (SAFE_TEST_LANE_SHAPES_UPDATE=1 rewrites this file; an edit by hand fails the suite)"'
    for entry in $(ls "$REAL_DIR" | LC_ALL=C sort); do
      files=("$REAL_DIR/$entry"/*.json)
      printf ',"%s":%s' "$entry" "$(lane_shape_derive "${files[@]}")"
    done
    printf '}\n'; } | jq -S . > "$generated"
  # The report of the Go counts the packages of each lockfile (ticket 2840), which no consumer here reads. The Bash is what a release has: the file gets these members with the slice that
  # deletes it.
  held="$generated"
  if [[ -f "$ROOT/bin/safe-audit" ]] && safe_test_ported safe-audit; then
    held="$TEST_ROOT/shapes.held.json"
    jq -S 'walk(if type == "object" then with_entries(select(.key | startswith(".lockfiles") | not)) else . end)' "$generated" > "$held"
  fi
  # The batch the compiled lane asks for has no consent and no pending score: the file keeps what the Bash lane is answered.
  if (( compiled )); then
    jq -S --slurpfile file "$LANE_SHAPES_FILE" '.socket_answer = $file[0].socket_answer' "$held" > "$TEST_ROOT/shapes.compiled.json"
    held="$TEST_ROOT/shapes.compiled.json"
  fi
  if [[ -n "${SAFE_TEST_LANE_SHAPES_UPDATE:-}" ]]; then
    # Regeneration never blesses: it shows what changed, writes only when every case before it passed, and the run is RED whatever happens, so that
    # the file a change leaves behind is confirmed by a run without the variable and read as a diff, never taken for granted.
    if [[ -n "${SAFE_TEST_LANE_CASES:-}" ]]; then fail "shapes: the file is rewritten by a run of every case, never of some"; return; fi
    if (( FAIL_COUNT > 0 )); then
      fail "shapes: SAFE_TEST_LANE_SHAPES_UPDATE=1 wrote nothing: $FAIL_COUNT case(s) failed before it (a real answer that broke a consumer is not a new shape to record)"
      return
    fi
    diff <(jq -S . "$LANE_SHAPES_FILE") "$held" >&2 || true
    if cmp -s "$held" "$LANE_SHAPES_FILE"; then
      fail "shapes: SAFE_TEST_LANE_SHAPES_UPDATE=1 was given and nothing changed: run without it"
    else
      cp -- "$held" "$LANE_SHAPES_FILE"
      fail "shapes: SAFE_TEST_LANE_SHAPES_UPDATE=1 rewrote $LANE_SHAPES_FILE (the changes are shown above); this run is red by design: read them, then run without the variable"
    fi
    return
  fi
  if [[ -z "${SAFE_TEST_LANE_CASES:-}" ]]; then
    if cmp -s "$held" "$LANE_SHAPES_FILE"; then
      pass "shapes: the generated file is exactly what the real answers give"
    else
      diff <(jq -S . "$LANE_SHAPES_FILE") "$held" >&2 || true
      fail "shapes: tests/lib/lane_auditor_shapes.json is not what the real entries answer (regenerate it with SAFE_TEST_LANE_SHAPES_UPDATE=1, never by hand)"
    fi
  else
    # a partial run: each entry it ran is compared with the file's
    for entry in $(ls "$REAL_DIR" | LC_ALL=C sort); do
      if [[ "$(jq -S --arg e "$entry" '.[$e]' "$held")" == "$(jq -S --arg e "$entry" '.[$e]' "$LANE_SHAPES_FILE")" ]]; then
        pass "shapes: the entry $entry is exactly what its real answers give"
      else
        diff <(jq -S --arg e "$entry" '.[$e]' "$LANE_SHAPES_FILE") <(jq -S --arg e "$entry" '.[$e]' "$held") >&2 || true
        fail "shapes: the entry $entry of tests/lib/lane_auditor_shapes.json is not what the real entry answers (regenerate it with SAFE_TEST_LANE_SHAPES_UPDATE=1, never by hand)"
      fi
    done
  fi
  # each real answer is exactly one non-empty document with no member repeated, and conforms to the shape derived from all of them
  local f ok=1 problems
  for f in "$REAL_DIR"/*/*.json; do
    entry="$(basename -- "$(dirname -- "$f")")"
    LANE_SHAPES_FILE="$generated" problems="$(lane_shape_check "$entry" "$f" "" lenient)" || { printf '%s: %s\n' "$f" "$problems" >&2; ok=0; }
  done
  (( ok )) && pass "shapes: every real answer is one document, no member repeated, and has the members of its entry's shape" || fail "shapes: a real answer does not conform to the shape derived from the real answers"
  # the checker itself: it refuses what the reviewer showed it let through
  local probe="$TEST_ROOT/probe.json" refused=1
  : > "$probe"; lane_shape_check scan_result "$probe" >/dev/null 2>&1 && refused=0
  printf '{"verdict":"GO"}{"verdict":"GO"}' > "$probe"; lane_shape_check scan_result "$probe" >/dev/null 2>&1 && refused=0
  printf '{"verdict":"GO","verdict":"GO"}' > "$probe"; lane_shape_check scan_result "$probe" >/dev/null 2>&1 && refused=0
  printf '{}' > "$probe"; lane_shape_check scan_result "$probe" >/dev/null 2>&1 && refused=0
  jq '.extra_member = 1' "$REAL_DIR/scan_result/ok.json" > "$probe"; lane_shape_check scan_result "$probe" >/dev/null 2>&1 && refused=0
  jq '.tool_status.grype.status = 7' "$REAL_DIR/scan_result/ok.json" > "$probe"; lane_shape_check scan_result "$probe" >/dev/null 2>&1 && refused=0
  jq 'del(.machine)' "$REAL_DIR/scan_result/ok.json" > "$probe"; lane_shape_check scan_result "$probe" >/dev/null 2>&1 && refused=0
  jq '.tool_status.grype.status = "invented"' "$REAL_DIR/scan_result/ok.json" > "$probe"; lane_shape_check scan_result "$probe" >/dev/null 2>&1 && refused=0
  (( refused )) && pass "shapes: the checker refuses an empty answer, two documents, a repeated member, a missing, an extra and a mistyped member, and a value no real answer has" || fail "shapes: the checker accepted an answer it must refuse"
}

# ---- 9. the stand-in of the live suite is held to the same shapes ---------------------------------------------------------------------------------
case_live_stand_in() {
  prepare_case live-stand-in
  local stand_in="$ROOT/tests/lib/lane_stand_in_auditor.sh" ok=1 problems out="$CASE/answer.json"
  chk() { if problems="$(lane_shape_check "$2" "$out")"; then :; else printf '%s: %s\n' "$1" "$problems" >&2; ok=0; fi; }
  printf '{"packages":[{"name":"a","version":"1.0.0"},{"name":"b","version":"1.0.0"},{"name":"c","version":"1.0.0"}]}' \
    | LIVE_ADVISORY_NAME=a LIVE_MALWARE_NAME=b LIVE_BLOCKLISTED=c bash "$stand_in" scanner-batch --evidence > "$out"
  chk "advisory evidence" evidence
  printf '{"roots":[{"name":"a","version":"1.0.0"}],"cached":[{"name":"c","version":"1.0.0"}]}' | LIVE_SOCKET_BLOCKED=c bash "$stand_in" package-audit --ecosystem npm --evidence-only > "$out"
  chk "Socket evidence" socket_answer
  printf '{"candidates":[{"name":"a","version":"1.0.0","host":"registry.npmjs.org","blocking_advisories":[]}]}' | LIVE_ACCEPTED=a bash "$stand_in" lane-acceptances > "$out"
  chk "acceptances" lane_acceptances
  printf '{"identities":[{"name":"a","version":"1.0.0","host":"registry.npmjs.org"}]}' | LIVE_REVOKED=a bash "$stand_in" lane-revoke > "$out"
  chk "revoke" lane_revoke
  printf '{"identities":[{"name":"a","version":"1.0.0","host":"registry.npmjs.org","own_cleared":true}]}' | LIVE_REVOKED=a LIVE_REVOKED_VERDICT=GO bash "$stand_in" lane-revoke > "$out"
  chk "revoke (own_cleared true, GO)" lane_revoke
  printf '{"identities":[{"name":"a","version":"1.0.0","host":"registry.npmjs.org","own_cleared":true}]}' | LIVE_REVOKED=a LIVE_REVOKED_VERDICT=WARN_TTY_OVERRIDE bash "$stand_in" lane-revoke > "$out"
  chk "revoke (own_cleared true, kept)" lane_revoke
  [[ "$(jq -r '.revoked | length' "$out")" == 0 ]] || ok=0
  if printf '{"identities":[{"name":"a","version":"1.0.0","host":"registry.npmjs.org","own_cleared":"yes"}]}' | LIVE_REVOKED=a bash "$stand_in" lane-revoke >/dev/null 2>&1; then ok=0; fi
  ( cd "$CASE" && bash "$stand_in" repo-audit . --deps-only --allow-missing-tools --result-out "$out" ) >/dev/null
  chk "scan" scan_result
  ( cd "$CASE" && LIVE_SCAN_PYTHON_CRITICAL=2 LIVE_SCAN_PARTIAL=1 bash "$stand_in" repo-audit . --deps-only --allow-missing-tools --result-out "$out" ) >/dev/null
  chk "scan with findings and partial coverage" scan_result
  # a stand-in that stops answering, or answers twice, is refused
  : > "$out"; lane_shape_check evidence "$out" >/dev/null 2>&1 && ok=0
  (( ok )) && pass "the live suite's stand-in answers every entry it stands for with the real answers' members and types" || fail "the live suite's stand-in differs from the real answers"
}

# ---- the requests the lane really sends: the cache alone, the roots, the consent re-read -----------------------------------------------------------
# Every request below is BUILT BY THE GATE'S OWN CODE (the lane's functions, which the lane calls too), sent to the REAL reader, and the answer is read by
# the gate's own consumer to the decision. The cache alone is what `npm ci` asks (no root, only what the lockfile holds); the roots are what a named
# install asks; the re-read is what a consent asks.
requests_project() { # <label> <name@version>...: a project of public identities, the target graph the gate's reader builds from it, a clean evidence
  local label="$1" spec; shift
  prepare_case "requests-$label"
  mkdir -p "$CASE/project"
  printf '{"name":"demo","version":"1.0.0"}\n' > "$CASE/project/package.json"
  lockfile_of "$CASE/project/package-lock.json" "$@"
  "$SAFE_TEST_CORE" project-graph --project-root "$CASE/project" "$CASE/project/package-lock.json" > "$CASE_SCRATCH/target-graph.json" 2>"$CASE/graph.err" \
    || { cat "$CASE/graph.err" >&2; fail "requests ($label): the target graph cannot be built"; return 1; }
  { printf '{"schema_version":1,"policy":{"block_severities":["critical"]},"identities":['
    local first=1
    for spec in "$@"; do (( first )) || printf ','; first=0; printf '{"name":"%s","version":"%s","coverage":"complete","gap":"","advisories":[]}' "${spec%@*}" "${spec##*@}"; done
    printf '],"blocklist":[]}\n'; } > "$CASE/ev.json"
  REQ_LOCK="$CASE/project/package-lock.json"
}
seed_cache_block() { # today's audit of fixture@1.0.0 in the mode that blocks writes the cached block the reader then finds
  MOCK_SOCKET_MODE=malware lane_env "$SAFE_AUDIT" package-audit fixture@1.0.0 --ecosystem npm --gate install --op install </dev/null >/dev/null 2>&1 || true
}
requests_decide() { # <socket document>: the decision for the project's lockfile with that Socket document
  decide "$REQ_LOCK" "$CASE/ev.json" "$1"
}
case_requests_the_lane_sends() {
  local rc sent
  # The compiled lane keeps no request on disk: the auditor of this case notes the one it got.
  local SAFE_AUDIT="$SAFE_AUDIT"
  if (( compiled )); then
    printf '#!/usr/bin/env bash\ntee %q | %q "$@"\nexit "${PIPESTATUS[1]}"\n' "$TEST_ROOT/request.sent" "$SAFE_AUDIT" > "$TEST_ROOT/noting-audit"
    chmod +x "$TEST_ROOT/noting-audit"
    SAFE_AUDIT="$TEST_ROOT/noting-audit"
  fi
  # -- the cache alone (what `npm ci` asks): a cached block is found by the reader and stops the decision
  requests_project cache-block fixture@1.0.0 other@2.0.0 || return
  seed_cache_block
  rc=0; gate_fn safe_gate_project_lane_socket_cache_read "$SAFE_AUDIT" "$SAFE_TEST_CORE" "$CASE_SCRATCH" "$CASE/socket.json" || rc=$?
  expect "requests: the cache alone (no root) goes through the real reader to the gate's cache document (status 0)" "$rc" 0
  jq -e '(.roots | length == 0) and .cache_gap == "" and (.cached_blocks | length == 1) and .cached_blocks[0].name == "fixture"' "$CASE/socket.json" >/dev/null 2>&1 \
    && pass "requests: the cache document the lane reads for the cache alone carries the cached block and no gap" || fail "requests: the cache-alone document: $(cat "$CASE/socket.json" 2>/dev/null)"
  sent="$CASE_SCRATCH/socket-cache-request.json"; (( ! compiled )) || sent="$TEST_ROOT/request.sent"
  jq -e '.roots == [] and (.cached | length == 2)' "$sent" >/dev/null 2>&1 \
    && pass "requests: the request the gate builds for the cache alone names no root and every public identity of the graph" || fail "requests: the cache request: $(cat "$sent" 2>/dev/null)"
  expect "requests: the decision for the cache alone with a cached block is a block (104)" "$(requests_decide "$CASE/socket.json")" 104
  # -- the cache alone, nothing cached: clean
  requests_project cache-clean fixture@1.0.0 other@2.0.0 || return
  rc=0; gate_fn safe_gate_project_lane_socket_cache_read "$SAFE_AUDIT" "$SAFE_TEST_CORE" "$CASE_SCRATCH" "$CASE/socket.json" || rc=$?
  expect "requests: the cache alone with nothing cached reads (status 0)" "$rc" 0
  jq -e '.cache_gap == "" and (.cached_blocks | length == 0)' "$CASE/socket.json" >/dev/null 2>&1 && pass "requests: an empty cache has no gap and no block" || fail "requests: the empty cache's document: $(cat "$CASE/socket.json" 2>/dev/null)"
  expect "requests: the decision for the cache alone, nothing cached, is clean (0)" "$(requests_decide "$CASE/socket.json")" 0
  # -- the cache alone, the directory cannot be read: a gap, never a clean cache
  requests_project cache-gap fixture@1.0.0 other@2.0.0 || return
  seed_cache_block
  chmod 000 "$CASE_CACHE"
  rc=0; gate_fn safe_gate_project_lane_socket_cache_read "$SAFE_AUDIT" "$SAFE_TEST_CORE" "$CASE_SCRATCH" "$CASE/socket.json" || rc=$?
  chmod 700 "$CASE_CACHE"
  jq -e '.cache_gap | type == "string" and length > 0' "$CASE/socket.json" >/dev/null 2>&1 \
    && pass "requests: a cache directory that cannot be read is a gap the cache-alone document carries" || fail "requests: the unreadable cache's document (status $rc): $(cat "$CASE/socket.json" 2>/dev/null)"
  [[ "$(requests_decide "$CASE/socket.json")" != 0 ]] && pass "requests: the decision does not pass a cache that could not be read" || fail "requests: the decision passed an unreadable cache"
  # -- the named roots: the ties, the request, the real reader, the roots' document, the decision
  requests_project roots-block fixture@1.0.0 || return
  seed_cache_block
  gate_fn safe_gate_project_lane_socket_cache_read "$SAFE_AUDIT" "$SAFE_TEST_CORE" "$CASE_SCRATCH" "$CASE/cache.json" || true
  rc=0; MOCK_SOCKET_MODE=malware gate_fn safe_gate_project_lane_socket_roots_read "$SAFE_AUDIT" "$SAFE_TEST_CORE" "$CASE_SCRATCH" '[{"name":"fixture","version":"1.0.0"}]' "$CASE/cache.json" "$CASE/socket.json" || rc=$?
  expect "requests: the named root goes through the real reader to the gate's Socket document (status 0)" "$rc" 0
  jq -e '(.roots | length == 1) and .roots[0].outcome == "blocked" and (.untied | length == 0)' "$CASE/socket.json" >/dev/null 2>&1 \
    && pass "requests: the root's row is the real reader's (blocked), nothing untied" || fail "requests: the roots' Socket document: $(cat "$CASE/socket.json" 2>/dev/null)"
  sent="$CASE_SCRATCH/socket-roots-request.json"; (( ! compiled )) || sent="$TEST_ROOT/request.sent"
  jq -e 'keys == ["cached", "roots"] and (.roots | length == 1)' "$sent" >/dev/null 2>&1 \
    && pass "requests: the request to the reader carries the roots and the cache and nothing else" || fail "requests: the roots' request: $(cat "$sent" 2>/dev/null)"
  expect "requests: the decision for a named root the real reader found blocked is a block (104)" "$(requests_decide "$CASE/socket.json")" 104
  requests_project roots-clear fixture@1.0.0 || return
  gate_fn safe_gate_project_lane_socket_cache_read "$SAFE_AUDIT" "$SAFE_TEST_CORE" "$CASE_SCRATCH" "$CASE/cache.json" || true
  rc=0; gate_fn safe_gate_project_lane_socket_roots_read "$SAFE_AUDIT" "$SAFE_TEST_CORE" "$CASE_SCRATCH" '[{"name":"fixture","version":"1.0.0"}]' "$CASE/cache.json" "$CASE/socket.json" || rc=$?
  expect "requests: a clear named root reads (status 0)" "$rc" 0
  expect "requests: the decision for a named root the real reader found clear is clean (0)" "$(requests_decide "$CASE/socket.json")" 0
  # -- an operand the graph does not hold cannot be tied: nothing is asked, and it is missing evidence of the command
  requests_project roots-untied fixture@1.0.0 || return
  gate_fn safe_gate_project_lane_socket_cache_read "$SAFE_AUDIT" "$SAFE_TEST_CORE" "$CASE_SCRATCH" "$CASE/cache.json" || true
  : > "$CASE_LOG"
  rc=0; gate_fn safe_gate_project_lane_socket_roots_read "$SAFE_AUDIT" "$SAFE_TEST_CORE" "$CASE_SCRATCH" '[{"name":"ghost","version":"1.0.0"}]' "$CASE/cache.json" "$CASE/socket.json" || rc=$?
  expect "requests: an operand that cannot be tied is read (status 0)" "$rc" 0
  jq -e '(.roots | length == 0) and (.untied | length == 1) and .untied[0].name == "ghost"' "$CASE/socket.json" >/dev/null 2>&1 \
    && pass "requests: the operand that could not be tied travels in the gate's own statement" || fail "requests: the untied document: $(cat "$CASE/socket.json" 2>/dev/null)"
  [[ "$(requests_decide "$CASE/socket.json")" != 0 ]] && pass "requests: an operand that could not be tied is missing evidence, never a clean command" || fail "requests: the decision passed an untied operand"
  (( ! compiled )) || return 0   # it asks no consent
  # -- the consent re-read: the request the gate builds, the real reader with the consent, the row put in the Socket document
  prepare_case requests-reread
  write_config '{"install":{"cooldown_days":0,"socket":{"mode":"auto","cache_ttl_days":7}}}'
  lockfile_of "$CASE/lock.json" other@2.0.0
  printf '{"schema_version":1,"policy":{"block_severities":["critical"]},"identities":[{"name":"other","version":"2.0.0","coverage":"complete","gap":"","advisories":[]}],"blocklist":[]}\n' > "$CASE/ev.json"
  gate_fn safe_gate_project_lane_socket_reread_request other 2.0.0 "$CASE/reread-request.json"
  jq -e 'keys == ["cached", "roots"] and .cached == [] and (.roots | length == 1)' "$CASE/reread-request.json" >/dev/null 2>&1 \
    && pass "requests: the consent re-read asks for the one root and no cache" || fail "requests: the re-read request: $(cat "$CASE/reread-request.json")"
  printf '{"roots":[{"name":"other","version":"2.0.0"}],"cached":[]}' > "$CASE/request.json"
  printf '[]\n' > "$CASE/untied.json"; : > "$CASE/progress"
  MOCK_RELEASE_FRESH=1 gate_fn safe_gate_project_lane_socket_call "$SAFE_AUDIT" "$SAFE_TEST_CORE" "$CASE/request.json" "$CASE/answer.json" 40 "$CASE_SCRATCH" "$CASE/progress" || true
  gate_fn safe_gate_project_lane_socket_roots_doc "$CASE/request.json" "$CASE/answer.json" "$CASE/roots-doc.json" "" "$CASE/progress" "$CASE/untied.json" "$SAFE_TEST_CORE" || true
  jq -c '{schema_version: 1, roots: .roots, untied: .untied, cached_blocks: [], cache_gap: ""}' "$CASE/roots-doc.json" > "$CASE_SCRATCH/socket.json"
  expect "requests: before the consent the root is read as needing it (the decision stops at the operator, 102)" "$(decide "$CASE/lock.json" "$CASE/ev.json" "$CASE_SCRATCH/socket.json")" 102
  rc=0; MOCK_RELEASE_FRESH=1 gate_fn safe_gate_project_lane_socket_reread "$SAFE_AUDIT" "$SAFE_TEST_CORE" "$CASE_SCRATCH" other 2.0.0 || rc=$?
  expect "requests: the consent re-read goes through the real reader and the gate puts the row in its document (status 0)" "$rc" 0
  expect "requests: with the consent re-read the decision passes (0)" "$(decide "$CASE/lock.json" "$CASE/ev.json" "$CASE_SCRATCH/socket.json")" 0
  # the re-read takes its scratch directory as an argument and must need nothing of its caller's scope: with no `scratch` of the caller's it still reads
  # (it once expanded `${scratch}` in the same `local` that sets it, and worked only because the lane that calls it has a `scratch` of its own)
  jq -c '.roots |= map(if .name == "other" then (.outcome = "consent_required" | .gate_exit = 13) else . end)' "$CASE_SCRATCH/socket.json" > "$CASE_SCRATCH/socket.json.new" && mv -f -- "$CASE_SCRATCH/socket.json.new" "$CASE_SCRATCH/socket.json"
  rc=0; MOCK_RELEASE_FRESH=1 GATE_FN_NO_LANE_VARS=1 gate_fn safe_gate_project_lane_socket_reread "$SAFE_AUDIT" "$SAFE_TEST_CORE" "$CASE_SCRATCH" other 2.0.0 2>"$CASE/reread.err" || rc=$?
  expect "requests: the consent re-read needs no variable of its caller (status 0; $(head -c 200 "$CASE/reread.err" 2>/dev/null))" "$rc" 0
}

# ---- a stand-in is held by what it does to the consumer ---------------------------------------------------------------------------------------------
# A stand-in that has the real answers' members can still differ in what the answer MEANS to the gate. For each situation a suite scripts on a stand-in
# (a clean answer, a block, a gap, each Socket outcome, each scanner status, an acceptance, a revocation), the gate's consumer is given the stand-in's
# answer and the REAL entry's answer to the same request, and the two must give the same result: the same Socket or evidence document, the same decision
# (its document, its exit and the class of what it stops on), the same line. The stand-ins are the live suite's (tests/lib/lane_stand_in_auditor.sh) and
# the install suite's (its `write_safe_audit_stub` heredoc, read out of tests/install/run.sh, never copied).
STAND_IN_LIVE="$ROOT/tests/lib/lane_stand_in_auditor.sh"
install_stand_in() { # prints the file holding the install suite's stub auditor, extracted from the suite that defines it
  local file="$TEST_ROOT/install-stand-in.sh"
  [[ -s "$file" ]] || awk '/^write_safe_audit_stub\(\) \{/ {in_fn = 1} in_fn && /<<.STUB.$/ && !body {body = 1; next} body && /^STUB$/ {exit} body {print}' "$ROOT/tests/install/run.sh" > "$file"
  [[ -s "$file" ]] || { printf 'the install suite stub auditor cannot be read out of tests/install/run.sh\n' >&2; return 1; }
  printf '%s' "$file"
}
si_run() { # <live|install> [VAR=val ...] -- <entry args...>: the stand-in, with the variables in its environment
  local who="$1"; shift
  local -a envs=()
  while [[ "${1:-}" != -- ]]; do envs+=("$1"); shift; done
  shift
  case "$who" in
    live) env "${envs[@]}" bash "$STAND_IN_LIVE" "$@" ;;
    install) env "${envs[@]}" ROOT_DIR="$ROOT" SAFE_INSTALL_COMMAND_LOG="$CASE/stand-in.log" bash "$(install_stand_in)" "$@" ;;
  esac
}
same() { # <label> <real result file> <stand-in result file>
  if cmp -s "$2" "$3"; then pass "$1"; else diff "$2" "$3" >&2 || true; fail "$1 (the gate's consumer gives a different result for the stand-in's answer)"; fi
}
# the consumer of an advisory evidence document: the decision's exit and its document
consume_evidence() { # <lockfile> <evidence> <out>
  local rc
  rc="$(decide "$1" "$2")"
  jq -S --argjson rc "$rc" '{exit: $rc, decision: .}' "$CASE/decision.json" > "$3" 2>/dev/null || printf '{"exit":%s}\n' "$rc" > "$3"
}
equiv_evidence() { # <label> <live|install> <request> <name@version> [VAR=val ...]: the stand-in's answer and the real one, to the same request
  local label="$1" who="$2" request="$3" spec="$4"
  shift 4
  evidence_of "eq-$label" "$request" || return
  printf '%s' "$request" | si_run "$who" "$@" -- scanner-batch --evidence > "$CASE/evidence-eq-$label-$who.json" 2>"$CASE/si.err" \
    || { cat "$CASE/si.err" >&2; fail "equivalence ($label, $who): the stand-in did not answer"; return; }
  lane_shape_check evidence "$CASE/evidence-eq-$label-$who.json" >"$CASE/shape.err" 2>&1 || { cat "$CASE/shape.err" >&2; fail "equivalence ($label, $who): the stand-in's answer is not shaped like the real one"; return; }
  lockfile_of "$CASE/lock-eq-$label.json" "$spec"
  consume_evidence "$CASE/lock-eq-$label.json" "$CASE/evidence-eq-$label.json" "$CASE/res-real"
  consume_evidence "$CASE/lock-eq-$label.json" "$CASE/evidence-eq-$label-$who.json" "$CASE/res-stand"
  same "equivalence ($who stand-in, evidence $label): the decision for the stand-in's answer is the decision for the real answer (exit $(jq -r .exit "$CASE/res-real"))" "$CASE/res-real" "$CASE/res-stand"
}
case_stand_in_evidence() {
  prepare_case equiv-evidence
  printf '{"packages":{"blockedpkg":{"reason":"operator blocklist"},"c":{"reason":"blocklisted for the scenario"}}}\n' > "$CASE_RUN_CONFIG/blocked.json"
  local hit_crit hit_high hit_med
  hit_crit="$(grep -m1 '^LANE_HIT_CRITICAL=' "$ROOT/tests/install/run.sh" | sed "s/^LANE_HIT_CRITICAL='//; s/'\$//")"
  hit_high="$(grep -m1 '^LANE_HIT_HIGH=' "$ROOT/tests/install/run.sh" | sed "s/^LANE_HIT_HIGH='//; s/'\$//")"
  hit_med="$(grep -m1 '^LANE_HIT_MEDIUM=' "$ROOT/tests/install/run.sh" | sed "s/^LANE_HIT_MEDIUM='//; s/'\$//")"
  [[ -n "$hit_crit" && -n "$hit_high" && -n "$hit_med" ]] || { fail "equivalence: the install suite's scripted advisories cannot be read"; return; }
  # the live suite's stand-in
  equiv_evidence clean live '{"packages":[{"name":"clean","version":"1.0.0"}]}' clean@1.0.0
  equiv_evidence advisory live '{"packages":[{"name":"a","version":"1.0.0"}]}' a@1.0.0 LIVE_ADVISORY_NAME=a
  equiv_evidence malware live '{"packages":[{"name":"b","version":"1.0.0"}]}' b@1.0.0 LIVE_MALWARE_NAME=b
  equiv_evidence blocklist live '{"packages":[{"name":"c","version":"1.0.0"}],"blocklist_names":["c"]}' c@1.0.0 LIVE_BLOCKLISTED=c
  # the install suite's stand-in
  equiv_evidence clean install '{"packages":[{"name":"clean","version":"1.0.0"}]}' clean@1.0.0
  equiv_evidence critical install '{"packages":[{"name":"crit","version":"1.0.0"}]}' crit@1.0.0 "SAFE_AUDIT_EVIDENCE_HITS={\"crit@1.0.0\":$hit_crit}"
  equiv_evidence high install '{"packages":[{"name":"high","version":"1.0.0"}]}' high@1.0.0 "SAFE_AUDIT_EVIDENCE_HITS={\"high@1.0.0\":$hit_high}"
  equiv_evidence medium install '{"packages":[{"name":"med","version":"1.0.0"}]}' med@1.0.0 "SAFE_AUDIT_EVIDENCE_HITS={\"med@1.0.0\":$hit_med}"
  OSV_BATCH_FAIL=1 equiv_evidence gap install '{"packages":[{"name":"lost","version":"1.0.0"}]}' lost@1.0.0 'SAFE_AUDIT_EVIDENCE_MISSING=["lost@1.0.0"]'
  equiv_evidence blocklist install '{"packages":[{"name":"blockedpkg","version":"1.0.0"}],"blocklist_names":["blockedpkg"]}' blockedpkg@1.0.0 'SAFE_AUDIT_EVIDENCE_BLOCKLIST=[{"name":"blockedpkg","reason":"operator blocklist"}]'
}


# the consumer of a Socket answer: the gate's two documents, the Socket document the lane assembles, and the decision for a root and for a cached block
consume_socket() { # <request> <answer> <out>
  local req="$1" ans="$2" out="$3" d_root d_cache
  : > "$CASE/progress"; printf '[]\n' > "$CASE/untied.json"
  gate_fn safe_gate_project_lane_socket_cache_doc "$req" "$ans" "$CASE/cdoc.json" "" "$SAFE_TEST_CORE" || true
  gate_fn safe_gate_project_lane_socket_roots_doc "$req" "$ans" "$CASE/rdoc.json" "" "$CASE/progress" "$CASE/untied.json" "$SAFE_TEST_CORE" || true
  jq -c --slurpfile r "$CASE/rdoc.json" '.roots = $r[0].roots | .untied = $r[0].untied' "$CASE/cdoc.json" > "$CASE/sdoc.json" 2>/dev/null || printf 'null\n' > "$CASE/sdoc.json"
  lockfile_of "$CASE/lock-root.json" other@2.0.0
  printf '{"schema_version":1,"policy":{"block_severities":["critical"]},"identities":[{"name":"other","version":"2.0.0","coverage":"complete","gap":"","advisories":[]}],"blocklist":[]}\n' > "$CASE/ev-root.json"
  d_root="$(decide "$CASE/lock-root.json" "$CASE/ev-root.json" "$CASE/sdoc.json")"
  jq -S '.' "$CASE/decision.json" > "$CASE/decision-root.json" 2>/dev/null || : > "$CASE/decision-root.json"
  lockfile_of "$CASE/lock-cached.json" fixture@1.0.0
  printf '{"schema_version":1,"policy":{"block_severities":["critical"]},"identities":[{"name":"fixture","version":"1.0.0","coverage":"complete","gap":"","advisories":[]}],"blocklist":[]}\n' > "$CASE/ev-cached.json"
  d_cache="$(decide "$CASE/lock-cached.json" "$CASE/ev-cached.json" "$CASE/sdoc.json")"
  jq -S '.' "$CASE/decision.json" > "$CASE/decision-cached.json" 2>/dev/null || : > "$CASE/decision-cached.json"
  jq -S -n --argjson r "$d_root" --argjson c "$d_cache" --slurpfile s "$CASE/sdoc.json" --slurpfile dr "$CASE/decision-root.json" --slurpfile dc "$CASE/decision-cached.json" \
    '{socket: $s[0], root_exit: $r, root_decision: $dr[0], cached_exit: $c, cached_decision: $dc[0]}' > "$out"
}
case_stand_in_socket() {
  once case_socket
  local label outcome who real_case ask=(package-audit --ecosystem npm --evidence-only) pairs=("clear clear" "adverse adverse" "blocked blocked" "rate rate_limited" "unavailable unavailable")
  if (( compiled )); then ask+=(--batch); else pairs+=("consent consent_required" "pending pending"); fi
  prepare_case equiv-socket
  # the real answers' requests are the ones case_socket sent (the same request to every entry)
  for pair in "${pairs[@]}"; do
    read -r label outcome <<<"$pair"
    real_case="$TEST_ROOT/socket-$label"
    cp -- "$real_case/request.json" "$CASE/request-$label.json"
    consume_socket "$CASE/request-$label.json" "$real_case/answer.json" "$CASE/res-real-$label"
    # the install suite's stand-in answers every outcome
    si_run install "SAFE_AUDIT_SOCKET_OUTCOMES={\"other@2.0.0\":\"$outcome\"}" 'SAFE_AUDIT_SOCKET_CACHED_BLOCKS=["fixture@1.0.0"]' -- "${ask[@]}" < "$CASE/request-$label.json" > "$CASE/answer-install-$label.json" 2>/dev/null \
      || { fail "equivalence (install stand-in, Socket $label): the stand-in did not answer"; continue; }
    lane_shape_check socket_answer "$CASE/answer-install-$label.json" >"$CASE/shape.err" 2>&1 || { cat "$CASE/shape.err" >&2; fail "equivalence (install stand-in, Socket $label): not shaped like the real answers"; continue; }
    consume_socket "$CASE/request-$label.json" "$CASE/answer-install-$label.json" "$CASE/res-install-$label"
    same "equivalence (install stand-in, Socket $label): the gate's documents and the decisions for the stand-in's answer are those for the real answer (root exit $(jq -r .root_exit "$CASE/res-real-$label"), cached exit $(jq -r .cached_exit "$CASE/res-real-$label"))" "$CASE/res-real-$label" "$CASE/res-install-$label"
  done
  # the live suite's stand-in: every root clear, a cached block when the scenario names one
  si_run live LIVE_SOCKET_BLOCKED=fixture -- "${ask[@]}" < "$CASE/request-clear.json" > "$CASE/answer-live-clear.json" 2>/dev/null || { fail "equivalence (live stand-in, Socket clear): the stand-in did not answer"; return; }
  lane_shape_check socket_answer "$CASE/answer-live-clear.json" >"$CASE/shape.err" 2>&1 || { cat "$CASE/shape.err" >&2; fail "equivalence (live stand-in, Socket clear): not shaped like the real answers"; return; }
  consume_socket "$CASE/request-clear.json" "$CASE/answer-live-clear.json" "$CASE/res-live-clear"
  same "equivalence (live stand-in, Socket clear with a cached block): the gate's documents and the decisions for the stand-in's answer are those for the real answer" "$CASE/res-real-clear" "$CASE/res-live-clear"
}


# the consumer of a scan's result: the core's summary of it and the lines the gate prints from the summary
consume_scan() { # <result file> <out>
  local summary lines
  summary="$("$SAFE_TEST_CORE" project-scan-summary --result "$1" 2>/dev/null)" || summary=null
  lines="$(jq -c '{status: "completed", reason: "", summary: ., lockfile_published: true}' <<<"$summary" | scan_lines 2>&1)" || lines="the gate cannot read the summary"
  jq -S -n --argjson s "$summary" --arg l "$lines" '{summary: $s, lines: $l}' > "$2"
}
equiv_scan() { # <label> <live|install|none> <real setup function> <real script exports...> -- [VAR=val ...]: the stand-in's scan and the real scan of the same situation
  local label="$1" who="$2" setup="$3" real_env=() stand_env=()
  shift 3
  while [[ "${1:-}" != -- ]]; do real_env+=("$1"); shift; done
  shift
  stand_env=("$@")
  local k
  for k in "${real_env[@]}"; do export "$k"; done
  scan_variant "eq-$label" "$setup" || { for k in "${real_env[@]}"; do unset "${k%%=*}"; done; return; }
  for k in "${real_env[@]}"; do unset "${k%%=*}"; done
  consume_scan "$CASE/scan.json" "$CASE/res-real"
  ( cd "$CASE" && si_run "$who" "${stand_env[@]}" -- repo-audit . --deps-only --allow-missing-tools --result-out "$CASE/scan-$who.json" ) >/dev/null 2>"$CASE/si.err" || { cat "$CASE/si.err" >&2; fail "equivalence ($who stand-in, scan $label): the stand-in did not answer"; return; }
  lane_shape_check scan_result "$CASE/scan-$who.json" >"$CASE/shape.err" 2>&1 || { cat "$CASE/shape.err" >&2; fail "equivalence ($who stand-in, scan $label): not shaped like the real answers"; return; }
  consume_scan "$CASE/scan-$who.json" "$CASE/res-stand"
  same "equivalence ($who stand-in, scan $label): the summary and the gate's lines for the stand-in's scan are those for the real scan" "$CASE/res-real" "$CASE/res-stand"
}
project_partial_skipped() { project_partial; STUB_SYFT_NOTE="syft unavailable"; export STUB_SYFT_NOTE; }
project_py_critical() { project_python; STUB_GRYPE_PY_CRITICAL=2; export STUB_GRYPE_PY_CRITICAL; }
case_stand_in_scan() {
  local py_eco='{"python":{"critical":2,"high":0,"medium":0,"low":0,"unknown":0}}'
  equiv_scan ok live project_ok -- 
  equiv_scan ok install project_ok -- 
  equiv_scan coverage live project_partial_skipped -- LIVE_SCAN_PARTIAL=1
  unset STUB_SYFT_NOTE
  equiv_scan coverage install project_partial_skipped -- 'SAFE_AUDIT_SCAN_TOOL_STATUS={"osv-scanner":{"status":"partial","note":"could not read a lockfile"},"syft":{"status":"skipped","note":"syft unavailable"},"grype":{"status":"ok","note":null}}'
  unset STUB_SYFT_NOTE
  equiv_scan error install project_osv_error -- 'SAFE_AUDIT_SCAN_TOOL_STATUS={"osv-scanner":{"status":"error","note":"osv-scanner stub failure"},"syft":{"status":"ok","note":null},"grype":{"status":"ok","note":null}}'
  unset STUB_OSV_FAIL
  equiv_scan python_critical live project_py_critical -- LIVE_SCAN_PYTHON_CRITICAL=2
  unset STUB_GRYPE_PY_CRITICAL
  equiv_scan python_critical install project_py_critical -- SAFE_AUDIT_SCAN_CRITICAL=2 "SAFE_AUDIT_SCAN_BY_ECOSYSTEM=$py_eco"
  unset STUB_GRYPE_PY_CRITICAL
}


# ---- every kind of acceptance the real door writes, and what the gate's judging does with each ----------------------------------------------------------
# The door's own kinds (bin/safe-audit lane_acceptances_command): a local exact approval, a followed operator-signed grant, a followed advisory override
# and a followed install allowance, besides the standing tolerance. Each is produced by seeding the store it reads (the stores of the case's home),
# asking the REAL door, and giving its answer to the gate's judging with a finding that stands without it.
ACC_SIGNER=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
seed_acceptance() { # <kind> <name> <version> [advisory id]: the stores the door reads, in the case's home
  local kind="$1" name="$2" version="$3" adv="${4:-}" cfg
  cfg="$(jq -c --arg s "$ACC_SIGNER" '. + {follow: {signers: [$s]}}' "$CASE_RUN_CONFIG/config.json")"
  case "$kind" in
    local_exact_approval)
      jq -n --arg n "npm:$name" --arg v "$version" '{packages: {}, approvals: {($n): [{version: $v, source: "implicit-default"}]}}' > "$CASE_RUN_CONFIG/install-known.json" ;;
    followed_grant|followed_advisory_override)
      printf '%s\n' "$cfg" > "$CASE_RUN_CONFIG/config.json"
      jq -n --arg n "$name" --arg v "$version" '{packages: {($n): {version: $v, sha: "a", ecosystem: "npm", added: "2026-07-01", followed_from: "origin1"}}}' > "$CASE_RUN_CONFIG/host-allow.json"
      jq -n --arg n "$name" --arg v "$version" --arg s "$ACC_SIGNER" --arg a "$adv" \
        '{origins: {origin1: {applied: ["\($n)@\($v)"], granted: ["npm:\($n)@\($v)"], installed: [], accepted: "gen1", signer: $s,
          block_overrides: (if $a == "" then {} else {"npm:\($n)@\($v)": [$a]} end)}}}' > "$CASE_RUN_CONFIG/follow-state.json" ;;
    followed_install_allowance)
      printf '%s\n' "$cfg" > "$CASE_RUN_CONFIG/config.json"
      jq -n --arg n "$name" --arg v "$version" --arg s "$ACC_SIGNER" '{origins: {origin1: {applied: [], granted: [], installed: ["npm:\($n)@\($v)"], accepted: "gen1", signer: $s, block_overrides: {}}}}' > "$CASE_RUN_CONFIG/follow-state.json" ;;
  esac
}
door_answer() { # <candidates json> <out>: the real door's answer in the case's home
  printf '%s' "$1" > "$CASE/door-request.json"
  gate_fn safe_gate_project_lane_store_call "$SAFE_AUDIT" lane-acceptances "$CASE/door-request.json" "$2" 30 || true
}
case_acceptance_kinds() {
  once case_socket
  local kind rc_off rc_on
  # a finding that stands without an acceptance: a low Socket score on other@2.0.0 (a root the real reader found adverse)
  for kind in local_exact_approval followed_grant followed_install_allowance; do
    prepare_case "acc-$kind"
    lockfile_of "$CASE/lock.json" other@2.0.0
    printf '{"schema_version":1,"policy":{"block_severities":["critical"]},"identities":[{"name":"other","version":"2.0.0","coverage":"complete","gap":"","advisories":[]}],"blocklist":[]}\n' > "$CASE/ev.json"
    jq -c --slurpfile r "$TEST_ROOT/socket-adverse/roots-doc.json" '{schema_version: 1, roots: $r[0].roots, untied: $r[0].untied, cached_blocks: [], cache_gap: ""}' "$TEST_ROOT/socket-adverse/cache-doc.json" > "$CASE/socket.json"
    printf '{}' > "$CASE/graph.json"
    rc_off=0; gate_fn safe_gate_project_lane_judge "$SAFE_TEST_CORE" "$SAFE_AUDIT" "$CASE_SCRATCH" "$CASE/graph.json" "$CASE/report-off.json" --no-baseline --evidence "$CASE/ev.json" --socket "$CASE/socket.json" "$CASE/lock.json" || rc_off=$?
    seed_acceptance "$kind" other 2.0.0
    door_answer '{"candidates":[{"name":"other","version":"2.0.0","host":"registry.npmjs.org","blocking_advisories":[]}]}' "$CASE/door.json"
    collect lane_acceptances "$kind" "$CASE/door.json"
    jq -e --arg k "$kind" '.acceptances | any(.[]; .kind == $k and .name == "other" and .version == "2.0.0")' "$CASE/door.json" >/dev/null 2>&1 \
      && pass "acceptances ($kind): the real door answers this kind for the seeded store" || fail "acceptances ($kind): the real door's answer: $(cat "$CASE/door.json" 2>/dev/null)"
    rc_on=0; gate_fn safe_gate_project_lane_judge "$SAFE_TEST_CORE" "$SAFE_AUDIT" "$CASE_SCRATCH" "$CASE/graph.json" "$CASE/report-on.json" --no-baseline --evidence "$CASE/ev.json" --socket "$CASE/socket.json" "$CASE/lock.json" || rc_on=$?
    [[ "$rc_off" != 0 && "$rc_on" == 0 ]] && pass "acceptances ($kind): the gate's judging clears the finding that stands without it (exit $rc_off, then $rc_on)" \
      || fail "acceptances ($kind): the judging without it gave $rc_off and with it $rc_on"
  done
  # an advisory BLOCK, covered by the advisory override a followed grant carries
  prepare_case acc-followed_advisory_override
  lockfile_of "$CASE/lock.json" crit@1.0.0
  printf '{"packages":[{"name":"crit","version":"1.0.0"}]}' | lane_env "$SAFE_AUDIT" scanner-batch --evidence > "$CASE/ev.json" 2>/dev/null || true
  printf '{}' > "$CASE/graph.json"
  rc_off=0; gate_fn safe_gate_project_lane_judge "$SAFE_TEST_CORE" "$SAFE_AUDIT" "$CASE_SCRATCH" "$CASE/graph.json" "$CASE/report-off.json" --no-baseline --evidence "$CASE/ev.json" "$CASE/lock.json" || rc_off=$?
  seed_acceptance followed_advisory_override crit 1.0.0 GHSA-crit-0001
  door_answer '{"candidates":[{"name":"crit","version":"1.0.0","host":"registry.npmjs.org","blocking_advisories":["GHSA-crit-0001"]}]}' "$CASE/door.json"
  collect lane_acceptances followed_advisory_override "$CASE/door.json"
  jq -e '.acceptances | any(.[]; .kind == "followed_advisory_override" and .advisories == ["GHSA-crit-0001"])' "$CASE/door.json" >/dev/null 2>&1 \
    && pass "acceptances (followed_advisory_override): the real door answers it with the advisories it covers" || fail "acceptances (followed_advisory_override): the door's answer: $(cat "$CASE/door.json" 2>/dev/null)"
  rc_on=0; gate_fn safe_gate_project_lane_judge "$SAFE_TEST_CORE" "$SAFE_AUDIT" "$CASE_SCRATCH" "$CASE/graph.json" "$CASE/report-on.json" --no-baseline --evidence "$CASE/ev.json" "$CASE/lock.json" || rc_on=$?
  [[ "$rc_off" == 104 && "$rc_on" == 0 ]] && pass "acceptances (followed_advisory_override): the gate's judging clears the advisory block that stands without it (exit $rc_off, then $rc_on)" \
    || fail "acceptances (followed_advisory_override): the judging without it gave $rc_off and with it $rc_on"
  # a followed install allowance never clears a BLOCK: the same advisory block, with only an allowance
  prepare_case acc-allowance-block
  lockfile_of "$CASE/lock.json" crit@1.0.0
  printf '{"packages":[{"name":"crit","version":"1.0.0"}]}' | lane_env "$SAFE_AUDIT" scanner-batch --evidence > "$CASE/ev.json" 2>/dev/null || true
  seed_acceptance followed_install_allowance crit 1.0.0
  printf '{}' > "$CASE/graph.json"
  rc_on=0; gate_fn safe_gate_project_lane_judge "$SAFE_TEST_CORE" "$SAFE_AUDIT" "$CASE_SCRATCH" "$CASE/graph.json" "$CASE/report-on.json" --no-baseline --evidence "$CASE/ev.json" "$CASE/lock.json" || rc_on=$?
  expect "acceptances (followed_install_allowance): an allowance does not clear a block (104)" "$rc_on" 104
}

# ---- ticket 1711: the closure confirmation records, through the three doors ------------------------------------------------------------------------
# record-installed writes .closure_confirmed (operator terminal only, nothing else), lane-acceptances answers it back on a follower (from the ledger of
# a followed statement, signer still pinned) as `followed_closure_allowance`, and lane-revoke removes it by the rule of the operator-decision receipts.
# Each is the REAL entry; the answer goes to the gate's judging or the store is read back.
seed_closure_ledger() { # <origin> <signer> <gid> <advisories json> <wait json> [<entry jq filter>]: the ledger a follow of a statement with this record leaves
  local origin="$1" signer="$2" gid="$3" adv="$4" wait="$5" filter="${6:-.}" cfg
  cfg="$(jq -c --arg s "$ACC_SIGNER" '. + {follow: {signers: [$s]}}' "$CASE_RUN_CONFIG/config.json")"
  printf '%s\n' "$cfg" > "$CASE_RUN_CONFIG/config.json"
  jq -cn --arg o "$origin" --arg s "$signer" --arg g "$gid" --argjson a "$adv" --argjson w "$wait" \
    '{origins: {($o): {applied: [], granted: [], installed: [], accepted: "gen1", signer: $s, block_overrides: {},
      closure_allowances: {($g): {advisories: $a, wait: $w}}}}}' \
    | jq -c --arg o "$origin" ".origins[\$o].closure_allowances |= with_entries(.value |= ($filter))" > "$CASE_RUN_CONFIG/follow-state.json"
}
closure_door() { # <name> <version> <host>: the real door's answer for one candidate, in $CASE/door.json
  door_answer "$(jq -cn --arg n "$1" --arg v "$2" --arg h "$3" '{candidates: [{name: $n, version: $v, host: $h, blocking_advisories: []}]}')" "$CASE/door.json"
}
closure_judge() { # <lockfile> <evidence> [<socket>]: the exit of the gate's judging with the real door's acceptances in the case's stores
  local rc=0 args=(--no-baseline --evidence "$2")
  [[ -z "${3:-}" ]] || args+=(--socket "$3")
  printf '{}' > "$CASE/graph.json"
  gate_fn safe_gate_project_lane_judge "$SAFE_TEST_CORE" "$SAFE_AUDIT" "$CASE_SCRATCH" "$CASE/graph.json" "$CASE/report.json" "${args[@]}" "$1" || rc=$?
  printf '%s' "$rc"
}
case_closure_records() {
  once case_socket
  local rc_off rc_on gid="npm:high@1.0.0"
  # ---- lane-acceptances: the follower's door ----
  prepare_case clo-door
  lockfile_of "$CASE/lock.json" high@1.0.0
  printf '{"packages":[{"name":"high","version":"1.0.0"}]}' | lane_env "$SAFE_AUDIT" scanner-batch --evidence > "$CASE/ev.json" 2>/dev/null || true
  printf '{"schema_version":1,"roots":[],"untied":[],"cached_blocks":[],"cache_gap":""}\n' > "$CASE/socket-none.json"
  jq -c '{schema_version: 1, roots: (.roots | map(.name = "high" | .version = "1.0.0")), untied: .untied, cached_blocks: [], cache_gap: ""}' "$TEST_ROOT/socket-clear/roots-doc.json" > "$CASE/socket-named.json"
  rc_off="$(closure_judge "$CASE/lock.json" "$CASE/ev.json")"
  expect "closure door: the introduced high advisory stands with no acceptance (100)" "$rc_off" 100
  seed_closure_ledger origin1 "$ACC_SIGNER" "$gid" '["GHSA-high-0001"]' false
  closure_door high 1.0.0 registry.npmjs.org
  collect lane_acceptances closure_advisory "$CASE/door.json"
  jq -e '.acceptances == [{kind: "followed_closure_allowance", name: "high", version: "1.0.0", host: "registry.npmjs.org", advisories: ["GHSA-high-0001"], causes: []}]' "$CASE/door.json" >/dev/null 2>&1 \
    && pass "closure door: the real door answers the followed record as followed_closure_allowance, with the advisories answered and no cause" || fail "closure door: the answer: $(cat "$CASE/door.json")"
  expect "closure door: the gate's judging clears the advisory the record lists (0)" "$(closure_judge "$CASE/lock.json" "$CASE/ev.json" "$CASE/socket-none.json")" 0
  # G2 (round 1): the Socket document is what names the command's roots; without it the core lets the record clear nothing
  expect "closure door: without the Socket document, which names the command's roots, the record clears nothing (100)" "$(closure_judge "$CASE/lock.json" "$CASE/ev.json")" 100
  expect "closure door: a named root of the command is never cleared by the record (100)" "$(closure_judge "$CASE/lock.json" "$CASE/ev.json" "$CASE/socket-named.json")" 100
  seed_closure_ledger origin1 "$ACC_SIGNER" "$gid" '["GHSA-other-0001"]' false
  expect "closure door: an advisory the record does not list stays (100)" "$(closure_judge "$CASE/lock.json" "$CASE/ev.json" "$CASE/socket-none.json")" 100
  seed_closure_ledger origin1 "$ACC_SIGNER" "$gid" '[]' true
  closure_door high 1.0.0 registry.npmjs.org
  collect lane_acceptances closure_wait "$CASE/door.json"
  jq -e '.acceptances == [{kind: "followed_closure_allowance", name: "high", version: "1.0.0", host: "registry.npmjs.org", advisories: [], causes: ["release_too_new"]}]' "$CASE/door.json" >/dev/null 2>&1 \
    && pass "closure door: a record of the wait alone is answered with the cause release_too_new and no advisory" || fail "closure door: the wait's answer: $(cat "$CASE/door.json")"
  expect "closure door: a record of the wait does not clear an advisory (100)" "$(closure_judge "$CASE/lock.json" "$CASE/ev.json" "$CASE/socket-none.json")" 100
  # a blocking advisory is never cleared by a record, even one that lists it
  prepare_case clo-door-block
  lockfile_of "$CASE/lock.json" crit@1.0.0
  printf '{"packages":[{"name":"crit","version":"1.0.0"}]}' | lane_env "$SAFE_AUDIT" scanner-batch --evidence > "$CASE/ev.json" 2>/dev/null || true
  seed_closure_ledger origin1 "$ACC_SIGNER" "npm:crit@1.0.0" '["GHSA-crit-0001"]' true
  expect "closure door: a critical advisory is a block whatever a record lists (104)" "$(closure_judge "$CASE/lock.json" "$CASE/ev.json")" 104
  # what the door never answers: a signer no longer pinned, another registry, another version, and every entry that is not what record-installed writes
  local label filter host="registry.npmjs.org" ver=1.0.0 signer="$ACC_SIGNER" adv='["GHSA-high-0001"]' wait=false ok=1 n
  for label in "unpinned signer" "other registry" "other version" "extra member" "wait as a string" "duplicate advisory" "malware identifier" "malformed identifier" "identifier with a final newline" "65 identifiers" "empty record" "advisories not a list"; do
    prepare_case clo-door-refused
    filter="."; host="registry.npmjs.org"; ver=1.0.0; signer="$ACC_SIGNER"; adv='["GHSA-high-0001"]'; wait=false
    case "$label" in
      "unpinned signer") signer=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB ;;
      "other registry") host=registry.example.test ;;
      "other version") ver=1.0.1 ;;
      "extra member") filter='. + {reason: "x"}' ;;
      "wait as a string") wait='"true"' ;;
      "duplicate advisory") adv='["GHSA-high-0001","GHSA-high-0001"]' ;;
      "malware identifier") adv='["MAL-2026-1"]' ;;
      "malformed identifier") adv='["GHSA high"]' ;;
      "identifier with a final newline") adv='["GHSA-high-0001\n"]' ;;
      "65 identifiers") adv="$(jq -cn '[range(65) | "GHSA-\(.)"]')" ;;
      "empty record") adv='[]' ;;
      "advisories not a list") adv='"GHSA-high-0001"' ;;
    esac
    seed_closure_ledger origin1 "$signer" "$gid" "$adv" "$wait" "$filter"
    closure_door high "$ver" "$host"
    n="$(jq -r '.acceptances | length' "$CASE/door.json" 2>/dev/null || echo bad)"
    [[ "$n" == 0 ]] || { ok=0; fail "closure door ($label): the door answered $(cat "$CASE/door.json")"; }
  done
  (( ok )) && pass "closure door: the door answers nothing for an unpinned signer, another registry, another version, an extra member, a mistyped wait, a duplicate, malware or malformed or 65 identifiers, an empty record, a non-list"
  # a signer that was never in follow.signers (no list at all)
  prepare_case clo-door-nosigners
  seed_closure_ledger origin1 "$ACC_SIGNER" "$gid" '["GHSA-high-0001"]' false
  jq -c 'del(.follow)' "$CASE_RUN_CONFIG/config.json" > "$CASE/config.tmp" && mv "$CASE/config.tmp" "$CASE_RUN_CONFIG/config.json"
  closure_door high 1.0.0 registry.npmjs.org
  expect "closure door: with no signer pinned at all the door answers nothing" "$(jq -r '.acceptances | length' "$CASE/door.json" 2>/dev/null)" 0

  # ---- record-installed CLOSURE_TTY_OVERRIDE: the operator terminal, and nothing but .closure_confirmed ----
  prepare_case clo-record
  local store="$CASE_RUN_CONFIG/install-known.json" rc out
  rec() { # <result> [<verdict>] [<source id>]: the fixture terminal, as the other suites play the operator's
    HOME="$CASE_HOME" SAFE_RUN_CONFIG_DIR="$CASE_RUN_CONFIG" SAFE_AUDIT_DATA_DIR="$CASE_DATA/audit" SAFE_AUDIT_CONFIG_DIR="$CASE_AUDIT_CONFIG" SAFE_RUN_DATA_DIR="$CASE/run-data" SAFE_RUN_TRUST_OVERRIDE=1 \
      safe_test_operator_receipt_fixture "$SAFE_AUDIT" record-installed --result "$1" --verdict "${2:-CLOSURE_TTY_OVERRIDE}" --source-id "${3:-implicit-default}"
  }
  doc() { # <package> <version> <closure json> [<gate_exit>]
    jq -cn --arg p "$1" --arg v "$2" --argjson c "$3" --argjson g "${4:-10}" '{ecosystem: "npm", package: $p, resolved_versions: [$v], gate_exit: $g, source_identity: "implicit-default", warn_causes: [], closure: $c}' > "$CASE/result.json"
  }
  jq -n '{packages: {"npm:other": {version: "9.9.9", verdict: "GO", reasons: [], evidence: "", source: "implicit-default", first_allowed: "2026-11-01T00:00:00Z", last_used: "2026-11-01", times_used: 1}},
          approvals: {"npm:dep": [{version: "1.2.3", source: "implicit-default"}]}}' > "$store"
  local base; base="$(jq -S -c '[.packages, .approvals]' "$store")"
  doc dep 1.2.3 '{"advisories":["GHSA-aaaa-0001"],"wait":false}'
  rc=0; SAFE_TEST_OPERATOR_AGENT_MARKER=1 rec "$CASE/result.json" >"$CASE/rec.out" 2>&1 || rc=$?
  [[ "$rc" == 102 ]] && jq -e '.closure_confirmed == null' "$store" >/dev/null && pass "closure record: in an agent session record-installed refuses (102) and writes nothing" || fail "closure record: agent session: status $rc, store $(cat "$store")"
  rc=0; rec "$CASE/result.json" >"$CASE/rec.out" 2>&1 || rc=$?
  [[ "$rc" == 0 ]] && grep -q 'recorded closure confirmation: npm:dep@1.2.3 (GHSA-aaaa-0001)' "$CASE/rec.out" \
    && pass "closure record: at the operator terminal the record is written and its line says what was recorded" || { cat "$CASE/rec.out" >&2; fail "closure record: status $rc"; }
  jq -e '.closure_confirmed["npm:dep@1.2.3"] | .ecosystem == "npm" and .name == "dep" and .version == "1.2.3" and .source == "implicit-default" and .advisories == ["GHSA-aaaa-0001"] and .wait == false' "$store" >/dev/null \
    && pass "closure record: the entry holds the exact artifact, the default registry, the advisories answered and the wait flag" || fail "closure record: the entry: $(jq -c .closure_confirmed "$store")"
  [[ "$(jq -S -c '[.packages, .approvals]' "$store")" == "$base" ]] && pass "closure record: .packages and .approvals are untouched (no receipt, no approval, no install allowance)" || fail "closure record: a receipt or an approval changed"
  # a second answer for the same artifact widens the record by what was answered, never beyond
  doc dep 1.2.3 '{"advisories":["GHSA-aaaa-0002"],"wait":true}'
  rec "$CASE/result.json" >/dev/null 2>&1 || fail "closure record: the second answer was refused"
  jq -e '.closure_confirmed["npm:dep@1.2.3"] | .advisories == ["GHSA-aaaa-0001","GHSA-aaaa-0002"] and .wait == true' "$store" >/dev/null \
    && pass "closure record: a second answer for the same artifact is merged (the advisories joined, the wait kept)" || fail "closure record: merge: $(jq -c .closure_confirmed "$store")"
  # ---- F1 (round 1): an earlier entry is prior authority only when it is exactly what record-installed writes ----
  local f1 f1_store="$store" f1_good='{ecosystem: "npm", name: "dep", version: "1.0.0", source: "implicit-default", advisories: ["GHSA-unshown"], wait: true, first_allowed: "2026-11-01T00:00:00+01:00", last_used: "2026-11-02"}'
  # (round 2, F5: "what record-installed writes" is also the advisories as `unique` leaves them and two dates that exist; and a JSON
  # false or null under the key is an earlier entry like any other)
  for f1 in loose extra-member non-string-id key-mismatch no-such-month no-such-day no-such-last-day hour-24 offset-25 unsorted repeated json-false json-null \
            writer-shaped writer-shaped-quarter-offset writer-shaped-leap-day; do
    local prior f1_first="2026-11-01T00:00:00+01:00"
    case "$f1" in
      no-such-month) f1_first="9999-99-99T99:99:99+99:99"; prior="$f1_good + {first_allowed: \"$f1_first\", last_used: \"9999-99-99\"}" ;;
      no-such-day) f1_first="2027-02-29T10:00:00+01:00"; prior="$f1_good + {first_allowed: \"$f1_first\"}" ;;
      no-such-last-day) prior="$f1_good + {last_used: \"2026-11-31\"}" ;;
      hour-24) f1_first="2026-11-01T24:00:00+01:00"; prior="$f1_good + {first_allowed: \"$f1_first\"}" ;;
      offset-25) f1_first="2026-11-01T00:00:00+25:00"; prior="$f1_good + {first_allowed: \"$f1_first\"}" ;;
      unsorted) prior="$f1_good + {advisories: [\"GHSA-unshown\", \"GHSA-also-unshown\"]}" ;;
      repeated) prior="$f1_good + {advisories: [\"GHSA-unshown\", \"GHSA-unshown\"]}" ;;
      json-false) prior='false' ;;
      json-null) prior='null' ;;
      writer-shaped-quarter-offset) f1_first="2026-11-01T00:00:00+05:45"; prior="$f1_good + {first_allowed: \"$f1_first\"}" ;;
      writer-shaped-leap-day) f1_first="2028-02-29T23:59:59-03:30"; prior="$f1_good + {first_allowed: \"$f1_first\", last_used: \"2028-02-29\"}" ;;
      loose) prior='{source: "implicit-default", advisories: ["GHSA-unshown"], wait: true}' ;;
      extra-member) prior="$f1_good + {reason: \"x\"}" ;;
      non-string-id) prior="$f1_good + {advisories: [\"GHSA-unshown\", 7]}" ;;
      key-mismatch) prior="$f1_good + {version: \"1.0.1\"}" ;;
      writer-shaped) prior="$f1_good" ;;
    esac
    jq -n "{packages: {}, closure_confirmed: {\"npm:dep@1.0.0\": ($prior)}}" > "$store"
    doc dep 1.0.0 '{"advisories":["GHSA-shown"],"wait":false}'
    rc=0; rec "$CASE/result.json" >"$CASE/rec.out" 2>&1 || rc=$?
    if [[ "$f1" == writer-shaped* ]]; then
      [[ "$rc" == 0 ]] && jq -e --arg first "$f1_first" '.closure_confirmed["npm:dep@1.0.0"] | .advisories == ["GHSA-shown","GHSA-unshown"] and .wait == true and .first_allowed == $first' "$store" >/dev/null \
        && ! grep -q 'was not what record-installed writes' "$CASE/rec.out" \
        && pass "closure record F1 ($f1): an earlier entry of the writer's own shape is merged as before (advisories joined, wait kept, first_allowed kept), with no replacement line" || fail "closure record F1 ($f1): $rc $(jq -c .closure_confirmed "$store") $(cat "$CASE/rec.out")"
    else
      [[ "$rc" == 0 ]] && jq -e --arg first "$f1_first" '.closure_confirmed["npm:dep@1.0.0"] | .advisories == ["GHSA-shown"] and .wait == false and .first_allowed != $first and (keys | length) == 8' "$store" >/dev/null \
        && grep -qF 'an earlier closure confirmation entry for npm:dep@1.0.0 was not what record-installed writes and was replaced by this answer alone' "$CASE/rec.out" \
        && ! grep -q 'GHSA-unshown' "$CASE/rec.out" \
        && pass "closure record F1 ($f1): an earlier entry that is not what record-installed writes is replaced by this answer alone (the unshown advisory and the wait are not carried), one fixed line says so and prints nothing of it" || fail "closure record F1 ($f1): $rc $(jq -c .closure_confirmed "$store") $(cat "$CASE/rec.out")"
    fi
  done
  jq -n '{packages: {"npm:other": {version: "9.9.9", verdict: "GO", reasons: [], evidence: "", source: "implicit-default", first_allowed: "2026-11-01T00:00:00Z", last_used: "2026-11-01", times_used: 1}},
          approvals: {"npm:dep": [{version: "1.2.3", source: "implicit-default"}]},
          closure_confirmed: {"npm:dep@1.2.3": {ecosystem: "npm", name: "dep", version: "1.2.3", source: "implicit-default", advisories: ["GHSA-aaaa-0001","GHSA-aaaa-0002"], wait: true, first_allowed: "2026-12-01T00:00:00+00:00", last_used: "2026-12-01"}}}' > "$store"
  doc dep 1.2.4 '{"advisories":[],"wait":true}'; rec "$CASE/result.json" >/dev/null 2>&1 || fail "closure record: a record of the wait alone was refused"
  jq -e '(.closure_confirmed | keys) == ["npm:dep@1.2.3","npm:dep@1.2.4"]' "$store" >/dev/null && pass "closure record: another version of the package is another record (one record per exact artifact)" || fail "closure record: keys $(jq -c '.closure_confirmed|keys' "$store")"
  local snap bad ok_b=1
  snap="$(jq -S -c . "$store")"
  for bad in 'closure-absent' 'extra-member' 'wait-string' 'malware' 'bad-id' 'dup' 'sixty-five' 'empty' 'newline-id' 'newline-version' 'bad-version' 'range-version' 'bad-name' 'source' 'gate-exit' 'verdict'; do
    doc dep 1.2.3 '{"advisories":["GHSA-aaaa-0001"],"wait":false}'
    case "$bad" in
      closure-absent) jq 'del(.closure)' "$CASE/result.json" > "$CASE/r.tmp" && mv "$CASE/r.tmp" "$CASE/result.json" ;;
      extra-member) doc dep 1.2.3 '{"advisories":["GHSA-aaaa-0001"],"wait":false,"reason":"x"}' ;;
      wait-string) doc dep 1.2.3 '{"advisories":["GHSA-aaaa-0001"],"wait":"false"}' ;;
      malware) doc dep 1.2.3 '{"advisories":["MAL-2026-1"],"wait":false}' ;;
      bad-id) doc dep 1.2.3 '{"advisories":["GHSA aaaa"],"wait":false}' ;;
      dup) doc dep 1.2.3 '{"advisories":["GHSA-aaaa-0001","GHSA-aaaa-0001"],"wait":false}' ;;
      sixty-five) doc dep 1.2.3 "$(jq -cn '{advisories: [range(65) | "GHSA-\(.)"], wait: false}')" ;;
      empty) doc dep 1.2.3 '{"advisories":[],"wait":false}' ;;
      newline-id) doc dep 1.2.3 '{"advisories":["GHSA-aaaa-0001\n"],"wait":false}' ;;
      newline-version) doc dep $'1.2.3\n' '{"advisories":["GHSA-aaaa-0001"],"wait":false}' ;;
      bad-version) doc dep '1.x' '{"advisories":["GHSA-aaaa-0001"],"wait":false}' ;;
      range-version) doc dep '^1.2.3' '{"advisories":["GHSA-aaaa-0001"],"wait":false}' ;;
      bad-name) doc 'de p' 1.2.3 '{"advisories":["GHSA-aaaa-0001"],"wait":false}' ;;
      gate-exit) doc dep 1.2.3 '{"advisories":["GHSA-aaaa-0001"],"wait":false}' 13 ;;
    esac
    rc=0
    case "$bad" in
      source) rec "$CASE/result.json" CLOSURE_TTY_OVERRIDE "https://mirror.example/" >/dev/null 2>&1 || rc=$? ;;
      verdict) rec "$CASE/result.json" WARN_TTY_OVERRIDE >/dev/null 2>&1 || rc=$? ;;
      *) rec "$CASE/result.json" >/dev/null 2>&1 || rc=$? ;;
    esac
    if [[ "$bad" == verdict ]]; then
      # a WARN_TTY_OVERRIDE document carrying a closure member is a receipt like any other: it never writes .closure_confirmed
      [[ "$(jq -S -c .closure_confirmed "$store")" == "$(jq -S -c .closure_confirmed <<<"$snap")" ]] || { ok_b=0; fail "closure record ($bad): changed .closure_confirmed"; }
      continue
    fi
    if [[ "$rc" == 0 || "$(jq -S -c . "$store")" != "$snap" ]]; then ok_b=0; fail "closure record ($bad): status $rc, store changed: $(jq -c .closure_confirmed "$store")"; fi
  done
  (( ok_b )) && pass "closure record: refused, and the store left as it was, for a document with no closure member, an extra member, a mistyped wait, malware or malformed or duplicate or 65 identifiers, an empty record, an inexact version or a bad name, another source, another gate exit"

  # ---- lane-revoke: the rule of the operator-decision receipts ----
  local mode req want_present
  for mode in true false absent; do
    prepare_case "clo-revoke-$mode"
    jq -n '{packages: {"npm:other": {version: "9.9.9", verdict: "GO", reasons: [], evidence: "", source: "implicit-default", first_allowed: "2026-11-01T00:00:00Z", last_used: "2026-11-01", times_used: 1}},
            approvals: {"npm:dep": [{version: "1.0.0", source: "implicit-default"}]},
            closure_confirmed: {
              "npm:dep@1.0.0": {ecosystem: "npm", name: "dep", version: "1.0.0", source: "implicit-default", advisories: ["GHSA-aaaa-0001"], wait: false, first_allowed: "2026-12-01T00:00:00+00:00", last_used: "2026-12-01"},
              "npm:dep@2.0.0": {ecosystem: "npm", name: "dep", version: "2.0.0", source: "implicit-default", advisories: [], wait: true, first_allowed: "2026-12-01T00:00:00+00:00", last_used: "2026-12-01"}}}' > "$CASE_RUN_CONFIG/install-known.json"
    case "$mode" in
      true)   req='{"identities":[{"name":"dep","version":"1.0.0","host":"registry.npmjs.org","own_cleared":true}]}'; want_present=1 ;;
      false)  req='{"identities":[{"name":"dep","version":"1.0.0","host":"registry.npmjs.org","own_cleared":false}]}'; want_present=0 ;;
      absent) req='{"identities":[{"name":"dep","version":"1.0.0","host":"registry.npmjs.org"}]}'; want_present=0 ;;
    esac
    printf '%s\n' "$req" > "$CASE/revoke-request.json"
    gate_fn safe_gate_project_lane_store_call "$SAFE_AUDIT" lane-revoke "$CASE/revoke-request.json" "$CASE/revoke.json" 30 || { fail "closure revoke ($mode): the door failed"; continue; }
    [[ "$mode" != false ]] || collect lane_revoke closure "$CASE/revoke.json"
    jq -e --argjson want "$want_present" '(.closure_confirmed | has("npm:dep@1.0.0")) == ($want == 1) and (.closure_confirmed | has("npm:dep@2.0.0")) and (.packages | has("npm:other")) and (.approvals | has("npm:dep"))' "$CASE_RUN_CONFIG/install-known.json" >/dev/null \
      && [[ "$(jq -r '.revoked | length' "$CASE/revoke.json")" == "$((1 - want_present))" ]] \
      && pass "closure revoke (own_cleared $mode): the record of the exact artifact is $([[ $want_present == 1 ]] && echo kept || echo "removed and reported"); its sibling version, the receipt of another package and the approvals stay" \
      || fail "closure revoke ($mode): $(jq -c . "$CASE_RUN_CONFIG/install-known.json") / $(cat "$CASE/revoke.json")"
  done
  prepare_case clo-revoke-other-host
  jq -n '{packages: {}, closure_confirmed: {"npm:dep@1.0.0": {ecosystem: "npm", name: "dep", version: "1.0.0", source: "implicit-default", advisories: ["GHSA-aaaa-0001"], wait: false}}}' > "$CASE_RUN_CONFIG/install-known.json"
  printf '{"identities":[{"name":"dep","version":"1.0.0","host":"registry.example.test","own_cleared":false}]}\n' > "$CASE/revoke-request.json"
  gate_fn safe_gate_project_lane_store_call "$SAFE_AUDIT" lane-revoke "$CASE/revoke-request.json" "$CASE/revoke.json" 30 || true
  jq -e '.closure_confirmed | has("npm:dep@1.0.0")' "$CASE_RUN_CONFIG/install-known.json" >/dev/null && [[ "$(jq -r '.revoked | length' "$CASE/revoke.json")" == 0 ]] \
    && pass "closure revoke: a record is of the default registry: a request for another registry's artifact leaves it" || fail "closure revoke: another registry removed the record"
  # a store whose member is not an object is left alone by the removal (the export refuses it), and the receipts still go
  prepare_case clo-revoke-malformed
  jq -n '{packages: {"npm:dep": {version: "1.0.0", verdict: "GO", reasons: [], evidence: "", source: "implicit-default", first_allowed: "2026-11-01T00:00:00Z", last_used: "2026-11-01", times_used: 1}}, closure_confirmed: []}' > "$CASE_RUN_CONFIG/install-known.json"
  printf '{"identities":[{"name":"dep","version":"1.0.0","host":"registry.npmjs.org","own_cleared":false}]}\n' > "$CASE/revoke-request.json"
  gate_fn safe_gate_project_lane_store_call "$SAFE_AUDIT" lane-revoke "$CASE/revoke-request.json" "$CASE/revoke.json" 30 || fail "closure revoke: a malformed member broke the door"
  jq -e '(.packages | has("npm:dep") | not) and (.closure_confirmed == [])' "$CASE_RUN_CONFIG/install-known.json" >/dev/null && pass "closure revoke: a malformed member is left as it is and the receipt is still removed" || fail "closure revoke: malformed member: $(jq -c . "$CASE_RUN_CONFIG/install-known.json")"
  # G4 (round 1): a receipt AND a closure record of the same identity, own_cleared true and false; only a record of the writer's shape is kept, and only on true
  local g4_mode g4_shape
  for g4_shape in writer other-source loose; do
    for g4_mode in true false; do
      prepare_case "clo-revoke-same-$g4_shape-$g4_mode"
      case "$g4_shape" in
        writer) g4_rec='{ecosystem: "npm", name: "dep", version: "1.0.0", source: "implicit-default", advisories: ["GHSA-aaaa-0001"], wait: false, first_allowed: "2026-12-01T00:00:00+00:00", last_used: "2026-12-01"}' ;;
        other-source) g4_rec='{ecosystem: "npm", name: "dep", version: "1.0.0", source: "https://mirror.example/", advisories: ["GHSA-aaaa-0001"], wait: false, first_allowed: "2026-12-01T00:00:00+00:00", last_used: "2026-12-01"}' ;;
        loose) g4_rec='{ecosystem: "npm", name: "dep", version: "1.0.0", source: "implicit-default", advisories: ["GHSA-aaaa-0001"], wait: false}' ;;
      esac
      jq -n "{packages: {\"npm:dep\": {version: \"1.0.0\", verdict: \"WARN_TTY_OVERRIDE\", reasons: [], evidence: \"\", source: \"implicit-default\", first_allowed: \"2026-12-01T00:00:00+00:00\", last_used: \"2026-12-01\", times_used: 1}},
          approvals: {\"npm:dep\": [{version: \"1.0.0\", source: \"implicit-default\"}]}, closure_confirmed: {\"npm:dep@1.0.0\": $g4_rec}}" > "$CASE_RUN_CONFIG/install-known.json"
      printf '{"identities":[{"name":"dep","version":"1.0.0","host":"registry.npmjs.org","own_cleared":%s}]}\n' "$g4_mode" > "$CASE/revoke-request.json"
      gate_fn safe_gate_project_lane_store_call "$SAFE_AUDIT" lane-revoke "$CASE/revoke-request.json" "$CASE/revoke.json" 30 || { fail "closure revoke G4 ($g4_shape/$g4_mode): the door failed"; continue; }
      want_present=0; [[ "$g4_shape" == writer && "$g4_mode" == true ]] && want_present=1
      jq -e --argjson want "$want_present" --argjson own "$([[ $g4_mode == true ]] && echo 1 || echo 0)" '
        ((.closure_confirmed | has("npm:dep@1.0.0")) == ($want == 1)) and ((.packages | has("npm:dep")) == ($own == 1)) and (.approvals | has("npm:dep"))
        and (if $want == 1 then .closure_confirmed["npm:dep@1.0.0"].advisories == ["GHSA-aaaa-0001"] else true end)' "$CASE_RUN_CONFIG/install-known.json" >/dev/null \
        && pass "closure revoke G4 ($g4_shape record, receipt of the same identity, own_cleared $g4_mode): the record is $([[ $want_present == 1 ]] && echo kept || echo removed), the receipt $([[ $g4_mode == true ]] && echo kept || echo removed), the approval stays, nothing is created" \
        || fail "closure revoke G4 ($g4_shape/$g4_mode): $(jq -c . "$CASE_RUN_CONFIG/install-known.json")"
    done
  done
  # ticket 1711 E: the writers of today's gate keep the member (a receipt, an approval, a revocation of a receipt)
  prepare_case clo-writers
  jq -n '{packages: {}, closure_confirmed: {"npm:dep@1.0.0": {ecosystem: "npm", name: "dep", version: "1.0.0", source: "implicit-default", advisories: ["GHSA-aaaa-0001"], wait: false}}}' > "$CASE_RUN_CONFIG/install-known.json"
  doc other 2.0.0 '{"advisories":[],"wait":false}' 13
  jq 'del(.closure)' "$CASE/result.json" > "$CASE/r.tmp" && mv "$CASE/r.tmp" "$CASE/result.json"
  rec "$CASE/result.json" GO_SOCKET_DECLINED >/dev/null 2>&1 || fail "closure writers: record-installed of a receipt failed"
  gate_fn safe_gate_project_lane_audit_identity "$SAFE_AUDIT" "$SAFE_TEST_CORE" "$CASE_SCRATCH" other@2.0.0 "$CASE/audit.err" || true
  printf '{"identities":[{"name":"other","version":"2.0.0","host":"registry.npmjs.org","own_cleared":false}]}\n' > "$CASE/revoke-request.json"
  gate_fn safe_gate_project_lane_store_call "$SAFE_AUDIT" lane-revoke "$CASE/revoke-request.json" "$CASE/revoke.json" 30 || true
  jq -e '.closure_confirmed["npm:dep@1.0.0"].advisories == ["GHSA-aaaa-0001"]' "$CASE_RUN_CONFIG/install-known.json" >/dev/null \
    && pass "closure writers: a receipt written, refreshed and revoked by today's gate leaves the closure records as they were" || fail "closure writers: $(jq -c . "$CASE_RUN_CONFIG/install-known.json")"
}

# ---- the live stand-in's acceptance and its revocation, given to the gate beside the real door's ----------------------------------------------------
si_audit_wrapper() { # <file> <VAR=val ...>: an auditor that is the live stand-in with the variables set
  local file="$1"; shift
  { printf '#!/usr/bin/env bash\nexec env'; printf ' %q' "$@"; printf ' bash %q "$@"\n' "$STAND_IN_LIVE"; } > "$file"
  chmod +x "$file"
}
case_stand_in_doors() {
  once case_socket
  local rc_real rc_stand
  # the acceptance: a standing tolerance of the cause the finding carries
  prepare_case equiv-acceptance
  lockfile_of "$CASE/lock.json" other@2.0.0
  printf '{"schema_version":1,"policy":{"block_severities":["critical"]},"identities":[{"name":"other","version":"2.0.0","coverage":"complete","gap":"","advisories":[]}],"blocklist":[]}\n' > "$CASE/ev.json"
  jq -c --slurpfile r "$TEST_ROOT/socket-adverse/roots-doc.json" '{schema_version: 1, roots: $r[0].roots, untied: $r[0].untied, cached_blocks: [], cache_gap: ""}' "$TEST_ROOT/socket-adverse/cache-doc.json" > "$CASE/socket.json"
  printf '{}' > "$CASE/graph.json"
  write_config '{"install":{"cooldown_days":0,"auto_allow":true,"auto_allow_tolerate":["socket_low_score"],"socket":{"mode":"always","cache_ttl_days":7}}}'
  rc_real=0; gate_fn safe_gate_project_lane_judge "$SAFE_TEST_CORE" "$SAFE_AUDIT" "$CASE_SCRATCH" "$CASE/graph.json" "$CASE/report-real.json" --no-baseline --evidence "$CASE/ev.json" --socket "$CASE/socket.json" "$CASE/lock.json" || rc_real=$?
  si_audit_wrapper "$CASE/standin-accept" LIVE_ACCEPTED=other
  rc_stand=0; gate_fn safe_gate_project_lane_judge "$SAFE_TEST_CORE" "$CASE/standin-accept" "$CASE_SCRATCH" "$CASE/graph.json" "$CASE/report-stand.json" --no-baseline --evidence "$CASE/ev.json" --socket "$CASE/socket.json" "$CASE/lock.json" || rc_stand=$?
  jq -S . "$CASE/report-real.json" > "$CASE/r1" 2>/dev/null || : > "$CASE/r1"; jq -S . "$CASE/report-stand.json" > "$CASE/r2" 2>/dev/null || : > "$CASE/r2"
  [[ "$rc_real" == 0 ]] && pass "equivalence (live stand-in, acceptance): the real door's tolerance clears the finding (0)" || fail "equivalence (live stand-in, acceptance): the real door's tolerance gave $rc_real"
  expect "equivalence (live stand-in, acceptance): the stand-in's tolerance gives the judging the same exit" "$rc_stand" "$rc_real"
  same "equivalence (live stand-in, acceptance): the judging's document for the stand-in's acceptance is the one for the real door's" "$CASE/r1" "$CASE/r2"
  si_audit_wrapper "$CASE/standin-none" LIVE_ACCEPTED=
  rc_stand=0; gate_fn safe_gate_project_lane_judge "$SAFE_TEST_CORE" "$CASE/standin-none" "$CASE_SCRATCH" "$CASE/graph.json" "$CASE/report-stand.json" --no-baseline --evidence "$CASE/ev.json" --socket "$CASE/socket.json" "$CASE/lock.json" || rc_stand=$?
  write_config '{"install":{"cooldown_days":0,"socket":{"mode":"always","cache_ttl_days":7}}}'
  rc_real=0; gate_fn safe_gate_project_lane_judge "$SAFE_TEST_CORE" "$SAFE_AUDIT" "$CASE_SCRATCH" "$CASE/graph.json" "$CASE/report-real.json" --no-baseline --evidence "$CASE/ev.json" --socket "$CASE/socket.json" "$CASE/lock.json" || rc_real=$?
  expect "equivalence (live stand-in, no acceptance): the stand-in with nothing accepted gives the judging the exit of the real door with nothing" "$rc_stand" "$rc_real"
  # the revocation: the line the gate says for a receipt the door removed, and for one it left
  local line_real line_stand
  prepare_case equiv-revoke
  gate_fn safe_gate_project_lane_audit_identity "$SAFE_AUDIT" "$SAFE_TEST_CORE" "$CASE_SCRATCH" other@2.0.0 "$CASE/audit.err" || true
  printf '{"adverse":[{"name":"other","version":"2.0.0","host":"registry.npmjs.org"}]}\n' > "$CASE/revoke-report.json"
  line_real="$(gate_fn safe_gate_project_lane_revoke "$SAFE_AUDIT" "$CASE/revoke-report.json" "$CASE_SCRATCH" 2>&1 >/dev/null || true)"
  si_audit_wrapper "$CASE/standin-revoke" LIVE_REVOKED=other
  line_stand="$(gate_fn safe_gate_project_lane_revoke "$CASE/standin-revoke" "$CASE/revoke-report.json" "$CASE_SCRATCH" 2>&1 >/dev/null || true)"
  [[ -n "$line_real" && "$line_real" == "$line_stand" ]] && pass "equivalence (live stand-in, revocation): the gate says the same of the stand-in's revocation as of the real door's" \
    || fail "equivalence (live stand-in, revocation): the real door gave '$line_real', the stand-in '$line_stand'"
  prepare_case equiv-revoke-none
  line_real="$(gate_fn safe_gate_project_lane_revoke "$SAFE_AUDIT" "$CASE/revoke-report.json" "$CASE_SCRATCH" 2>&1 >/dev/null || true)"
  si_audit_wrapper "$CASE/standin-revoke-none" LIVE_REVOKED=
  line_stand="$(gate_fn safe_gate_project_lane_revoke "$CASE/standin-revoke-none" "$CASE/revoke-report.json" "$CASE_SCRATCH" 2>&1 >/dev/null || true)"
  [[ "$line_real" == "$line_stand" ]] && pass "equivalence (live stand-in, nothing to revoke): the gate says the same of both" || fail "equivalence (live stand-in, nothing to revoke): the real door gave '$line_real', the stand-in '$line_stand'"
  # own_cleared: true forwarded by the gate — WARN_TTY_OVERRIDE kept by both, GO revoked by both
  prepare_case equiv-revoke-own-kept
  mkdir -p "$CASE_RUN_CONFIG"
  printf '{"packages":{"npm:other":{"version":"2.0.0","verdict":"WARN_TTY_OVERRIDE","reasons":[],"evidence":"","source":"implicit-default","first_allowed":"2026-11-01T00:00:00Z","last_used":"2026-11-01","times_used":1}}}\n' > "$CASE_RUN_CONFIG/install-known.json"
  printf '{"adverse":[{"name":"other","version":"2.0.0","host":"registry.npmjs.org","own_cleared":true}]}\n' > "$CASE/revoke-own.json"
  line_real="$(gate_fn safe_gate_project_lane_revoke "$SAFE_AUDIT" "$CASE/revoke-own.json" "$CASE_SCRATCH" 2>&1 >/dev/null || true)"
  si_audit_wrapper "$CASE/standin-revoke-own-kept" LIVE_REVOKED=other LIVE_REVOKED_VERDICT=WARN_TTY_OVERRIDE
  line_stand="$(gate_fn safe_gate_project_lane_revoke "$CASE/standin-revoke-own-kept" "$CASE/revoke-own.json" "$CASE_SCRATCH" 2>&1 >/dev/null || true)"
  [[ -z "$line_real" && "$line_real" == "$line_stand" ]] && pass "equivalence (live stand-in, own_cleared keeps WARN_TTY_OVERRIDE): the gate says the same of both" \
    || fail "equivalence (live stand-in, own_cleared keeps WARN_TTY_OVERRIDE): real='$line_real', stand-in='$line_stand'"
  prepare_case equiv-revoke-own-go
  gate_fn safe_gate_project_lane_audit_identity "$SAFE_AUDIT" "$SAFE_TEST_CORE" "$CASE_SCRATCH" other@2.0.0 "$CASE/audit.err" || true
  printf '{"adverse":[{"name":"other","version":"2.0.0","host":"registry.npmjs.org","own_cleared":true}]}\n' > "$CASE/revoke-own.json"
  line_real="$(gate_fn safe_gate_project_lane_revoke "$SAFE_AUDIT" "$CASE/revoke-own.json" "$CASE_SCRATCH" 2>&1 >/dev/null || true)"
  si_audit_wrapper "$CASE/standin-revoke-own-go" LIVE_REVOKED=other LIVE_REVOKED_VERDICT=GO
  line_stand="$(gate_fn safe_gate_project_lane_revoke "$CASE/standin-revoke-own-go" "$CASE/revoke-own.json" "$CASE_SCRATCH" 2>&1 >/dev/null || true)"
  [[ -n "$line_real" && "$line_real" == "$line_stand" ]] && pass "equivalence (live stand-in, own_cleared revokes GO): the gate says the same of both" \
    || fail "equivalence (live stand-in, own_cleared revokes GO): real='$line_real', stand-in='$line_stand'"
}


# ---- the writers are reached, in an agent session, with the variables the lane binds ---------------------------------------------------------------------
# The gate's approval and grant functions read variables of the lane that calls them (`safe_core`, the lane's auditor, the scratch directory): gate_fn
# binds them as the lane does, and a session with an agent marker (GATE_FN_AGENT=1) reaches the operator-terminal refusal of each writer. The writers' own
# stderr is kept (a wrapper beside each, nothing discarded), and the case asserts the writer's OWN refusal line, whole, once per call; the stores stay as they were.
writer_wrappers() { # <dir>: wrappers of the auditor and of safe-run that keep their stderr in <dir>/writer.err
  mkdir -p "$1"
  printf '#!/usr/bin/env bash\nexec %q "$@" 2>>%q\n' "$SAFE_AUDIT" "$1/writer.err" > "$1/safe-audit"
  printf '#!/usr/bin/env bash\nexec %q "$@" 2>>%q\n' "$SAFE_RUN" "$1/writer.err" > "$1/safe-run"
  chmod +x "$1/safe-audit" "$1/safe-run"
  : > "$1/writer.err"
}
case_writers_are_reached() {
  prepare_case writers
  local wrap="$CASE/wrap" before after rc line_count plain
  writer_wrappers "$wrap"
  before="$(store_digest)"
  # a session with no agent marker would reach the prompt, which cannot be answered here: the refusal is what an agent session meets
  rc=0; GATE_FN_AGENT=1 gate_fn safe_gate_project_lane_approve "$wrap/safe-audit" "$CASE_SCRATCH" GO_SOCKET_CONFIRMED 13 fixture 1.0.0 >"$CASE/approve.out" 2>"$CASE/approve.err" || rc=$?
  [[ "$rc" != 0 ]] && pass "writers: the gate's approval in an agent session records nothing (status $rc)" || fail "writers: the approval returned 0 with no operator terminal"
  grep -q 'unbound variable' "$CASE/approve.err" "$wrap/writer.err" && fail "writers: a variable of the lane is unbound: $(cat "$CASE/approve.err")" || pass "writers: no variable of the lane is unbound when the approval runs"
  sed 's/\x1b\[[0-9;]*m//g' "$wrap/writer.err" > "$CASE/writer.plain"
  line_count="$(grep -cFx 'safe audit: BLOCKED record-installed — reusable consent requires the operator terminal; agents must ask the operator to accept the exact artifact; details: safe explain' "$CASE/writer.plain" || true)"
  expect "writers: record-installed, reached by the approval, refused with its own line (once)" "$line_count" 1
  grep -Fq 'safe: could not record the confirmed install of fixture@1.0.0 for fleet follow; the install proceeds' "$CASE/approve.err" && pass "writers: the gate says the install consent was not recorded" || fail "writers: the gate's line for the approval: $(cat "$CASE/approve.err")"
  : > "$wrap/writer.err"
  local kind
  for kind in grant block; do
    rc=0; GATE_FN_AGENT=1 gate_fn safe_gate_project_lane_host_allow "$wrap/safe-audit" "$kind" fixture 1.0.0 >"$CASE/ha-$kind.out" 2>"$CASE/ha-$kind.err" </dev/null || rc=$?
    [[ "$rc" != 0 ]] && pass "writers: the gate's host-allow $kind in an agent session records nothing (status $rc)" || fail "writers: the host-allow $kind returned 0 with no operator terminal"
    sed 's/\x1b\[[0-9;]*m//g' "$wrap/writer.err" > "$CASE/writer.plain"
    line_count="$(grep -cFx 'safe run: BLOCKED: host-allow add requires an interactive operator terminal' "$CASE/writer.plain" || true)"
    expect "writers: safe-run host-allow add ($kind), reached by the gate, refused with its own line (once)" "$line_count" 1
    : > "$wrap/writer.err"
  done
  after="$(store_digest)"
  [[ "$before" == "$after" ]] && pass "writers: no approval, pin or override was written by any of the three" || fail "writers: a store changed"
  gate_fn safe_gate_project_lane_approved fixture 1.0.0 && fail "writers: the gate reads an approval that was never given" || pass "writers: the gate reads no approval"
  gate_fn safe_gate_project_lane_pinned fixture 1.0.0 && fail "writers: the gate reads a pin that was never granted" || pass "writers: the gate reads no pin"
}

# Run the production decision reader on both real auditor responses.
# The test driver has no terminal, grant writer or signing path.
case_accept_block_reads_the_members_it_names() {
  prepare_case accept-block
  mkdir -p "$CASE_DATA/audit/checks"
  local advisory="$CASE/advisory.json" rc=0 go
  MOCK_OSV_CRITICAL=GHSA-crit-0001 SAFE_AUDIT_NO_INIT=1 lane_env "$SAFE_AUDIT" package-audit fixture@1.0.0 --ecosystem npm --json </dev/null >"$advisory" 2>/dev/null || rc=$?
  collect package_audit_json advisory "$advisory"
  expect "accept-block: advisory audit exits 20" "$rc" 20

  # Use a separate home because the auditor caches the first result.
  prepare_case accept-block-malware
  mkdir -p "$CASE_DATA/audit/checks"
  rc=0
  MOCK_SOCKET_MODE=malware SAFE_AUDIT_NO_INIT=1 lane_env "$SAFE_AUDIT" package-audit fixture@1.0.0 --ecosystem npm --json </dev/null >"$CASE/malware.json" 2>/dev/null || rc=$?
  collect package_audit_json malware_block "$CASE/malware.json"
  expect "accept-block: malware audit exits 20" "$rc" 20
  expect "accept-block: Socket classifies the second result as malware" "$(jq -r '.block.class' "$CASE/malware.json")" malware
  if go=$(real_tool go) && (cd "$ROOT" && "$go" run ./tests/go/hostadvisory "$advisory" "$CASE/malware.json"); then
    pass "accept-block: the Go reader returns only GHSA-crit-0001 for fixture@1.0.0 and rejects the malware BLOCK"
  else
    fail "accept-block: the Go reader and the real audit results disagree"
  fi
}


# ---- the documents the gate assembles are refused when what they rest on is missing, and bounded by what was asked --------------------------------------
case_roots_document_rests_on_what_it_needs() {
  once case_socket
  prepare_case roots-doc
  local rc calls
  printf '{"roots":[{"name":"other","version":"2.0.0"}],"cached":[]}' > "$CASE/request.json"
  printf '{"schema_version":1,"roots":[],"cached_blocks":[],"cache_gap":""}\n' > "$CASE/answer.json"
  : > "$CASE/progress"
  # the gate's own statement of what it could not tie: an empty file is not "nothing untied", and a file that is not there is not either
  : > "$CASE/untied.json"
  rc=0; gate_fn safe_gate_project_lane_socket_roots_doc "$CASE/request.json" "$CASE/answer.json" "$CASE/doc.json" "" "$CASE/progress" "$CASE/untied.json" "$SAFE_TEST_CORE" >/dev/null 2>&1 || rc=$?
  [[ "$rc" != 0 ]] && pass "roots document: an empty file for the untied operands is refused (status $rc), never read as none" || fail "roots document: an empty untied file was taken as no untied operand"
  rc=0; gate_fn safe_gate_project_lane_socket_roots_doc "$CASE/request.json" "$CASE/answer.json" "$CASE/doc.json" "" "$CASE/progress" "$CASE/absent.json" "$SAFE_TEST_CORE" >/dev/null 2>&1 || rc=$?
  [[ "$rc" != 0 ]] && pass "roots document: an absent file for the untied operands is refused (status $rc)" || fail "roots document: an absent untied file was taken as no untied operand"
  printf '{"x":1}\n' > "$CASE/untied.json"
  rc=0; gate_fn safe_gate_project_lane_socket_roots_doc "$CASE/request.json" "$CASE/answer.json" "$CASE/doc.json" "" "$CASE/progress" "$CASE/untied.json" "$SAFE_TEST_CORE" >/dev/null 2>&1 || rc=$?
  [[ "$rc" != 0 ]] && pass "roots document: an untied file that is not an array is refused (status $rc)" || fail "roots document: an untied file that is not an array was accepted"
  # the ties themselves: a failed write of the gate's own statement is a refusal of the function that makes it
  rc=0; gate_fn safe_gate_project_lane_socket_ties "$CASE/none.json" '[]' "$CASE/ties.json" >/dev/null 2>&1 || rc=$?
  [[ "$rc" != 0 ]] && pass "roots document: ties that cannot be read from the graph are refused (status $rc)" || fail "roots document: ties were written from no graph"
  rc=0; gate_fn safe_gate_project_lane_socket_roots_read "$SAFE_AUDIT" "$SAFE_TEST_CORE" "$CASE_SCRATCH" '[{"name":"other","version":"2.0.0"}]' "$CASE/answer.json" "$CASE/out.json" >/dev/null 2>&1 || rc=$?
  expect "roots document: a reading with no target graph cannot form its request (status 1)" "$rc" 1
  # the rows written on the way are read up to what was asked and no further: one root asked, a thousand lines written
  local core="$CASE/counting-core"
  printf '#!/usr/bin/env bash\necho x >> %q\nexec %q "$@"\n' "$CASE/core-calls" "$SAFE_TEST_CORE" > "$core"; chmod +x "$core"
  printf '[]\n' > "$CASE/untied.json"
  : > "$CASE/core-calls"
  local i row
  row="$(jq -c '.roots[0]' "$REAL_DIR/socket_answer/clear.json")"
  for i in $(seq 1 400); do printf '%s\n' "$row"; done > "$CASE/progress"
  printf '{"schema_version":1,"roots":[%s],"cached_blocks":[],"cache_gap":""}\n' "$row" > "$CASE/answer.json"
  gate_fn safe_gate_project_lane_socket_roots_doc "$CASE/request.json" "$CASE/answer.json" "$CASE/doc.json" "" "$CASE/progress" "$CASE/untied.json" "$core" >/dev/null 2>&1 || true
  calls="$(wc -l < "$CASE/core-calls")"
  (( calls <= 12 )) && pass "roots document: one root asked, 400 rows written on the way: the core was called $calls times (bounded by what was asked)" || fail "roots document: the core was called $calls times for 400 rows and one root asked"
}

# ---- the premise "no Socket program" holds only when everything the reader consults is clear -------------------------------------------------------
case_no_socket_helper() {
  local dir="$TEST_ROOT/nosocket" ok=1 home bin
  rm -rf "$dir"; mkdir -p "$dir"
  fresh() { home="$dir/home-$1"; bin="$dir/bin-$1"; rm -rf "$home" "$bin"; mkdir -p "$bin" "$home/.config/safe/audit"; }
  chk() { LANE_NO_SOCKET_AUDITOR="$LAYOUT/safe-audit" lane_no_socket_check "$bin:/usr/bin" "$home" >"$dir/out" 2>&1; }
  refuses() { # <label>: the check must fail for the state just made
    if chk; then fail "no-socket helper: it passed with $1"; else pass "no-socket helper: it fails with $1"; fi
  }
  fresh clean
  chk && pass "no-socket helper: a clean PATH, clean fallback directories and an empty tool cache are accepted" || { cat "$dir/out" >&2; fail "no-socket helper: a clean state was refused"; }
  fresh path; printf '#!/bin/sh\nexit 0\n' > "$bin/socket"; chmod +x "$bin/socket"; refuses "a socket program on the PATH"
  fresh cache; printf '{"local":{"socket":"/somewhere/socket"}}\n' > "$home/.config/safe/audit/tools.json"; refuses "a Socket tool named by the tool cache"
  # the directories under the home the reader falls back to, read from the auditor's own list
  local d
  while IFS= read -r d; do
    fresh "fb-${d//[\/.]/_}"
    mkdir -p "$home/${d#\$HOME/}"; printf '#!/bin/sh\nexit 0\n' > "$home/${d#\$HOME/}/socket"; chmod +x "$home/${d#\$HOME/}/socket"
    refuses "a socket program in the fallback directory $d"
  done < <(sed -n '/^TOOL_PROBE_DIRS=(/,/^)/p' "$ROOT/bin/safe-audit" | grep -o '"\$HOME/[^"]*"' | tr -d '"')
  fresh login; printf 'export PATH="%s:$PATH"\n' "$dir/login-bin" > "$home/.profile"; mkdir -p "$dir/login-bin"; printf '#!/bin/sh\nexit 0\n' > "$dir/login-bin/socket"; chmod +x "$dir/login-bin/socket"
  refuses "a socket program on the PATH a login shell gives"
  fresh unreadable; printf '{"local":{}}\n' > "$home/.config/safe/audit/tools.json"; chmod 000 "$home/.config/safe/audit/tools.json"
  if [[ -r "$home/.config/safe/audit/tools.json" ]]; then pass "no-socket helper: (the platform reads a mode-000 file; the unreadable cache is held by the next case)"; else refuses "a tool cache that cannot be read"; fi
  chmod 600 "$home/.config/safe/audit/tools.json"
  fresh notcache; printf 'not json at all\n' > "$home/.config/safe/audit/tools.json"; refuses "a tool cache that is not a cache"
  fresh noauditor; if LANE_NO_SOCKET_AUDITOR="$dir/absent" lane_no_socket_check "$bin:/usr/bin" "$home" >/dev/null 2>&1; then fail "no-socket helper: it passed with no auditor to read the fallback directories from"; else pass "no-socket helper: it fails when the fallback directories cannot be read from the auditor"; fi
}

# SAFE_TEST_LANE_CASES names the cases to run (a mutation run of one entry does not need the others); the default is all of them, and only then is the
# generated file compared as a whole (an entry nobody generated is then a failure too)
ALL_CASES="case_evidence case_socket case_acceptances case_root_audit_and_revoke case_preflight case_scan case_requests_the_lane_sends case_acceptance_kinds case_closure_records case_writers_are_reached case_roots_document_rests_on_what_it_needs case_accept_block_reads_the_members_it_names case_operator_only case_final_answer_against_rows case_no_socket_helper case_shapes_are_the_real_ones case_live_stand_in case_stand_in_evidence case_stand_in_socket case_stand_in_scan case_stand_in_doors"
for case_name in ${SAFE_TEST_LANE_CASES:-$ALL_CASES}; do
  declare -F "$case_name" >/dev/null || { printf 'the suite has no case %s\n' "$case_name" >&2; exit 2; }
  once "$case_name"
done

printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
