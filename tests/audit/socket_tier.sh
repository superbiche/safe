#!/usr/bin/env bash
# Socket primary behavioral-tier and bounded-cache regression suite. Fully
# offline: the Socket CLI and OSV are mocked on PATH. No live account state or
# token value is read.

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

# safe-audit decides via safe-core, which it finds beside itself and nowhere else: a copy of the components is laid out with the core built from
# the working tree beside them.
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$TEST_ROOT/safe-core" || exit 1
mkdir -p "$TEST_ROOT/mockbin"
MOCKBIN="$TEST_ROOT/mockbin"   # the layout looks for its tools here first (the programs read no PATH of the caller's)
LAYOUT="$(safe_test_layout "$ROOT" "$TEST_ROOT/layout" --tools-dir "$MOCKBIN" --probe-dir "$MOCKBIN" --floor 1)"
SAFE_AUDIT="$(safe_test_front "$LAYOUT")/safe-audit"
SAFE_RUN="$(safe_test_front "$LAYOUT")/safe-run"
mkdir -p "$MOCKBIN"

cat > "$MOCKBIN/curl" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
outfile="" url="" data=""
args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do
  case "${args[$i]}" in
    -o) outfile="${args[$((i + 1))]}"; i=$((i + 1)) ;;
    -d) data="${args[$((i + 1))]}"; i=$((i + 1)) ;;
    http*://*) url="${args[$i]}" ;;
  esac
done
emit() { if [[ -n "$outfile" ]]; then cat > "$outfile"; else cat; fi; }
case "$url" in
  *api.osv.dev*)
    if [[ -n "${MOCK_OSV_ECO_LOG:-}" ]]; then
      grep -oE '"ecosystem": *"[^"]*"' <<<"$data" >> "$MOCK_OSV_ECO_LOG" 2>/dev/null || true
    fi
    if [[ -n "${MOCK_OSV_CRITICAL:-}" ]]; then
      # Comma-separated ids, each a CRITICAL advisory affecting every version.
      printf '%s' "$MOCK_OSV_CRITICAL" | tr ',' '\n' | jq -R '{id: ., database_specific: {severity: "CRITICAL"},
        affected: [{package: {ecosystem: "npm", name: "fixture"}, ranges: [{type: "SEMVER", events: [{introduced: "0"}]}]}]}' \
        | jq -s '{vulns: .}' | emit
    elif [[ "${MOCK_COOLDOWN_FIX:-0}" == "1" && "$data" != *'"version"'* ]]; then
      printf '%s\n' '{"vulns":[{"id":"GHSA-FIXED","database_specific":{"severity":"HIGH"},"affected":[{"package":{"ecosystem":"npm","name":"fixture"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.0"}]}]}]}]}' | emit
    else
      printf '{"vulns":[]}\n' | emit
    fi
    ;;
  *)
    if [[ "${MOCK_RELEASE_FRESH:-0}" == "1" ]]; then
      fresh_time="1 hour ago"
      # MOCK_RELEASE_AGE moves the fresh release inside/outside specific
      # windows (e.g. 4d: outside the 3d cooldown, inside the 7d Socket
      # window) without a second fresh-packument knob.
      [[ -n "${MOCK_RELEASE_AGE:-}" ]] && fresh_time="$MOCK_RELEASE_AGE"
      printf '{"versions":{"1.0.0":{}},"time":{"1.0.0":"%s"}}\n' "$(date -u -d "$fresh_time" +%Y-%m-%dT%H:%M:%SZ)" | emit
    elif [[ "${MOCK_MULTI_VERSION:-0}" == "1" ]]; then
      # Two majors so two distinct project constraints resolve to two
      # distinct installable versions (RESOLVED_VERSIONS length 2).
      printf '{"versions":{"1.0.0":{},"2.0.0":{}},"dist-tags":{"latest":"2.0.0"},"time":{"1.0.0":"2020-01-01T00:00:00Z","2.0.0":"2020-06-01T00:00:00Z"}}\n' | emit
    else
      printf '{"versions":{"1.0.0":{}},"time":{"1.0.0":"2020-01-01T00:00:00Z"}}\n' | emit
    fi
    ;;
esac
MOCK
chmod +x "$MOCKBIN/curl"

cat > "$MOCKBIN/socket" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
[[ -n "${MOCK_SOCKET_LOG:-}" ]] && printf 'call\n' >> "$MOCK_SOCKET_LOG"
# Mirrors the real package-score envelope: `transitively` is an OBJECT
# describing the dependency tree (dependencyCount/alerts/score/...), not an
# array. Pinned live in tests/live/socket_envelope.sh — a fixture that invents
# a shape tests a fiction, which is exactly how an every-response-invalid bug
# passed 50 green cases once already.
envelope() {
  local score="$1" alerts="$2"
  printf '{"ok":true,"data":{"self":{"score":{"overall":%s},"alerts":%s},"transitively":{"dependencyCount":0,"alerts":[],"score":{"overall":100}}}}\n' "$score" "$alerts"
}
# The scored purl is the last non-flag argument: `... score npm name@version --json`.
scored_version=""
for arg in "$@"; do
  case "$arg" in *@*) scored_version="${arg##*@}" ;; esac
done
case "${MOCK_SOCKET_MODE:-clean}" in
  clean) envelope 95 '[]' ;;
  # Primary (1.0.0) is clean, the sibling major (2.0.0) is malicious: the exact
  # shape of the coverage gap review F1 found after GuardDog's multi-version
  # scan was removed.
  sibling-malware)
    if [[ "$scored_version" == "2.0.0" ]]; then
      envelope 95 '[{"name":"malware","severity":"critical","category":"supplyChainRisk","example":"npm/fixture@2.0.0"}]'
    else
      envelope 95 '[]'
    fi
    ;;
  sibling-error)
    if [[ "$scored_version" == "2.0.0" ]]; then
      printf '{"message":"mock failure"}\n'; exit 1
    else
      envelope 95 '[]'
    fi
    ;;
  # A critical alert in a category safe does not map: must never reach PASS.
  unknown-category) envelope 95 '[{"name":"future-risk","severity":"critical","category":"newCategory","example":"npm/fixture@1.0.0"}]' ;;
  malware) envelope 95 '[{"name":"malware","severity":"critical","category":"supplyChainRisk","example":"npm/fixture@1.0.0"}]' ;;
  critical-cve) envelope 95 '[{"name":"cve","severity":"critical","category":"vulnerability","example":"npm/fixture@1.0.0"}]' ;;
  high) envelope 95 '[{"name":"risky","severity":"high","category":"supplyChainRisk","example":"npm/fixture@1.0.0"}]' ;;
  low) envelope 40 '[]' ;;
  bad-severity) envelope 95 '[{"name":"odd","severity":"unknown","category":"supplyChainRisk","example":"npm/fixture@1.0.0"}]' ;;
  missing-name) envelope 95 '[{"severity":"critical","category":"supplyChainRisk"}]' ;;
  missing-category) envelope 95 '[{"name":"incomplete","severity":"critical"}]' ;;
  bad-score) printf '{"ok":true,"data":{"self":{"score":{"overall":"95"},"alerts":[]}}}\n' ;;
  missing-self) printf '{"ok":true,"data":{"transitively":{"dependencyCount":0}}}\n' ;;
  non-object-alert) envelope 95 '[true]' ;;
  rate) printf '{"message":"Too Many Requests","cause":"429"}\n'; exit 1 ;;
  # Socket answered and simply has no record of this package version (404) —
  # an absence of behavioral data, distinct from an outage.
  not-found) printf '{"message":"Not Found","cause":"404"}\n'; exit 1 ;;
  sibling-not-found)
    if [[ "$scored_version" == "2.0.0" ]]; then
      printf '{"message":"Not Found","cause":"404"}\n'; exit 1
    else
      envelope 95 '[]'
    fi
    ;;
  # Carries account context the way a real provider error body can. The
  # sentinel must reach no receipt, cache, stdout, or stderr (review F5).
  no-login) printf '%s\n' '{"ok":false,"message":"Input error","data":"No token. Run socket login. SENTINELACCT9137"}'; exit 1 ;;
  bad-input) printf '%s\n' '{"ok":false,"message":"Input error","data":"invalid package"}'; exit 1 ;;
  auth-leaky) printf '{"message":"Unauthorized for operator@example.com","cause":"account SENTINELACCT9137"}\n'; exit 1 ;;
  pending) sleep 5 ;;
  *) printf '{"message":"mock failure"}\n'; exit 1 ;;
esac
MOCK
chmod +x "$MOCKBIN/socket"

prepare_case() {
  CASE="$TEST_ROOT/$1"
  CASE_RUN_CONFIG="$CASE/run"
  CASE_AUDIT_CONFIG="$CASE/audit"
  CASE_DATA="$CASE/data"
  CASE_CACHE="$CASE/cache"
  CASE_HOME="$CASE/home"
  CASE_OUT="$CASE/out.json"
  CASE_ERR="$CASE/err.txt"
  CASE_LOG="$CASE/socket.log"
  mkdir -p "$CASE_RUN_CONFIG" "$CASE_AUDIT_CONFIG" "$CASE_DATA" "$CASE_HOME"
  # The tier-mechanics default is mode "always": the 2026-09-22 scope ruling
  # puts ordinary installs (mode auto) behind the fresh-window consent flow,
  # which has its own dedicated cases below. `always` preserves today's
  # unconditional-call semantics, so every cache/classification/outage case
  # below exercises the tier itself, not the scope gate.
  printf '{"install":{"cooldown_days":0,"socket":{"mode":"always","cache_ttl_days":7}}}\n' > "$CASE_RUN_CONFIG/config.json"
  printf '{"packages":{}}\n' > "$CASE_RUN_CONFIG/blocked.json"
  : > "$CASE_LOG"
}

run_check() {
  local mode="$1"
  shift
  local -a extra_env=() lead=()
  while (( $# > 0 )) && [[ "$1" == *=* ]]; do
    # the channels of the gate to the auditor are leading ARGUMENTS (ticket 1682, B3), not variables
    case "$1" in
      SAFE_AUDIT_SOCKET_CONSENT=granted) lead+=(--socket-consent) ;;
      SAFE_AUDIT_RESULT_OUT=*) lead+=(--result-out "${1#*=}") ;;
      *) extra_env+=("$1") ;;
    esac
    shift
  done
  set +e
  env -u SOCKET_SECURITY_API_TOKEN \
    HOME="$CASE_HOME" \
    PATH="$MOCKBIN:/usr/bin:/bin" \
    SAFE_AUDIT_CONFIG_DIR="$CASE_AUDIT_CONFIG" \
    SAFE_AUDIT_DATA_DIR="$CASE_DATA/audit" \
    SAFE_RUN_CONFIG_DIR="$CASE_RUN_CONFIG" \
    SAFE_AUDIT_SOCKET_CACHE_DIR="$CASE_CACHE" \
    MOCK_SOCKET_LOG="$CASE_LOG" \
    MOCK_SOCKET_MODE="$mode" \
    ${extra_env[@]+"${extra_env[@]}"} \
    "${CHECK_AUDIT:-$SAFE_AUDIT}" ${lead[@]+"${lead[@]}"} package-audit fixture@1.0.0 --ecosystem npm --json "$@" > "$CASE_OUT" 2> "$CASE_ERR"
  CHECK_RC=$?
  set -e
}

# Same harness as run_check, but audits a Maven coordinate. Maven has no Socket
# tier, so this exercises the honest-skip path (ticket #145) rather than npm's.
run_check_maven() {
  local mode="$1"
  shift
  local -a extra_env=()
  while (( $# > 0 )) && [[ "$1" == *=* ]]; do
    extra_env+=("$1")
    shift
  done
  set +e
  env -u SOCKET_SECURITY_API_TOKEN \
    HOME="$CASE_HOME" \
    PATH="$MOCKBIN:/usr/bin:/bin" \
    SAFE_AUDIT_CONFIG_DIR="$CASE_AUDIT_CONFIG" \
    SAFE_AUDIT_DATA_DIR="$CASE_DATA/audit" \
    SAFE_RUN_CONFIG_DIR="$CASE_RUN_CONFIG" \
    SAFE_AUDIT_SOCKET_CACHE_DIR="$CASE_CACHE" \
    MOCK_SOCKET_LOG="$CASE_LOG" \
    MOCK_SOCKET_MODE="$mode" \
    "${extra_env[@]}" \
    "$SAFE_AUDIT" package-audit 'org.example:fixture@1.0.0' --ecosystem Maven --json "$@" > "$CASE_OUT" 2> "$CASE_ERR"
  CHECK_RC=$?
  set -e
}

expect_rc() {
  local expected="$1" label="$2"
  if [[ "$CHECK_RC" == "$expected" ]]; then pass "$label"; else fail "$label (got $CHECK_RC, expected $expected)"; fi
}

expect_json() {
  local filter="$1" label="$2"
  if jq -e "$filter" "$CASE_OUT" >/dev/null 2>&1; then pass "$label"; else fail "$label"; fi
}

socket_calls() { wc -l < "$CASE_LOG" | tr -d '[:space:]'; }
cache_entries() { find "$CASE_CACHE" -type f -name '*.json' 2>/dev/null | wc -l | tr -d '[:space:]'; }

# A primary clean scan is called on auto, and its second exact request replays
# a validated cache result instead of consuming another service request.
prepare_case cache-hit
run_check clean
expect_rc 0 'clean Socket score permits GO'
expect_json '.socket.status == "ok" and .socket.cached == false' 'fresh result is marked uncached'
run_check clean
expect_rc 0 'cached clean Socket score permits GO'
expect_json '.socket.status == "ok" and .socket.cached == true' 'second exact result is marked cached'
[[ "$(socket_calls)" == "1" ]] && pass 'cache avoids the second Socket request' || fail 'cache avoids the second Socket request'
[[ "$(cache_entries)" == "1" ]] && pass 'successful result creates one cache entry' || fail 'successful result creates one cache entry'
[[ "$(stat -c %a "$CASE_CACHE")" == "700" ]] && pass 'cache directory is private' || fail 'cache directory is private'
cache_file="$(find "$CASE_CACHE" -type f -name '*.json' -print -quit)"
[[ "$(stat -c %a "$cache_file")" == "600" ]] && pass 'cache entry is private' || fail 'cache entry is private'

# Cache identity includes the exact resolved version.
set +e
env -u SOCKET_SECURITY_API_TOKEN HOME="$CASE_HOME" PATH="$MOCKBIN:/usr/bin:/bin" \
  SAFE_AUDIT_CONFIG_DIR="$CASE_AUDIT_CONFIG" SAFE_AUDIT_DATA_DIR="$CASE_DATA/audit" \
  SAFE_RUN_CONFIG_DIR="$CASE_RUN_CONFIG" SAFE_AUDIT_SOCKET_CACHE_DIR="$CASE_CACHE" \
  MOCK_SOCKET_LOG="$CASE_LOG" MOCK_SOCKET_MODE=clean \
  "$SAFE_AUDIT" package-audit fixture@1.0.1 --ecosystem npm --json > "$CASE_OUT" 2> "$CASE_ERR"
CHECK_RC=$?
set -e
expect_rc 0 'different exact version is independently scored'
[[ "$(socket_calls)" == "2" ]] && pass 'cache never crosses exact versions' || fail 'cache never crosses exact versions'

# install.socket.cache_dir relocates the cache. A leading ~/ expands to the record's home. No environment variable names the cache any more: what a case calls
# SAFE_AUDIT_SOCKET_CACHE_DIR is a test parameter of the front, which makes it the DEFAULT location (<cache root>/socket); the configuration key still decides when it is set.
prepare_case cache-dir-config
CONFIG_CACHE="$CASE/config-cache"
printf '{"install":{"cooldown_days":0,"socket":{"mode":"always","cache_ttl_days":7,"cache_dir":"~/cfg-socket-cache"}}}\n' > "$CASE_RUN_CONFIG/config.json"
run_config_check() {
  set +e
  env -u SOCKET_SECURITY_API_TOKEN -u SAFE_AUDIT_SOCKET_CACHE_DIR \
    HOME="$CASE_HOME" PATH="$MOCKBIN:/usr/bin:/bin" \
    SAFE_AUDIT_CONFIG_DIR="$CASE_AUDIT_CONFIG" SAFE_AUDIT_DATA_DIR="$CASE_DATA/audit" \
    SAFE_RUN_CONFIG_DIR="$CASE_RUN_CONFIG" \
    MOCK_SOCKET_LOG="$CASE_LOG" MOCK_SOCKET_MODE=clean \
    "$SAFE_AUDIT" package-audit fixture@1.0.0 --ecosystem npm --json > "$CASE_OUT" 2> "$CASE_ERR"
  CHECK_RC=$?
  set -e
}
run_config_check
expect_rc 0 'config cache_dir scan permits GO'
[[ "$(find "$CASE_HOME/cfg-socket-cache" -type f -name '*.json' 2>/dev/null | wc -l | tr -d '[:space:]')" == "1" ]] \
  && pass 'install.socket.cache_dir honored with ~/ expansion' || fail 'install.socket.cache_dir honored with ~/ expansion'
run_config_check
[[ "$(socket_calls)" == "1" ]] && pass 'config cache_dir replays on the second exact request' || fail 'config cache_dir replays on the second exact request'
# The default location a case names does not win over the configuration key (the variable the operator's profile used to export is not read: the key is its replacement).
mkdir -p "$CONFIG_CACHE"
set +e
env -u SOCKET_SECURITY_API_TOKEN HOME="$CASE_HOME" PATH="$MOCKBIN:/usr/bin:/bin" \
  SAFE_AUDIT_CONFIG_DIR="$CASE_AUDIT_CONFIG" SAFE_AUDIT_DATA_DIR="$CASE_DATA/audit" \
  SAFE_RUN_CONFIG_DIR="$CASE_RUN_CONFIG" SAFE_AUDIT_SOCKET_CACHE_DIR="$CONFIG_CACHE" \
  MOCK_SOCKET_LOG="$CASE_LOG" MOCK_SOCKET_MODE=clean \
  "$SAFE_AUDIT" package-audit fixture@2.0.0 --ecosystem npm --json > "$CASE_OUT" 2> "$CASE_ERR"
CHECK_RC=$?
set -e
expect_rc 0 'a case naming another default cache directory still scans: the key decides'
[[ "$(find "$CONFIG_CACHE" -type f -name '*.json' 2>/dev/null | wc -l | tr -d '[:space:]')" == "0" && "$(find "$CASE_HOME/cfg-socket-cache" -type f -name '*.json' 2>/dev/null | wc -l | tr -d '[:space:]')" == "2" ]] \
  && pass 'install.socket.cache_dir decides: a default location named elsewhere does not win over the key' || fail 'install.socket.cache_dir did not decide'

# A RELATIVE install.socket.cache_dir is refused (ticket 1682, B2): it would be the caller's current directory, where an entry written by hand in a project (a shape-valid score of 90) would answer GO,
# cached, with the Socket tool never called. The default under the cache root applies, the tool is called, and the forged entry is not read.
prepare_case cache-dir-relative
printf '{"install":{"cooldown_days":0,"socket":{"mode":"always","cache_ttl_days":7,"cache_dir":"sock-cwd"}}}\n' > "$CASE_RUN_CONFIG/config.json"
FORGE="$CASE/project"; mkdir -p "$FORGE/sock-cwd"
cache_key_of() { # <name> <version>: the file name the auditor's own key gives an entry (the same function text, from the program itself)
  ( cd "$FORGE" && env -i HOME="$CASE_HOME" PATH=/usr/bin:/bin bash -c 'source <(sed -n "/^socket_cache_identity_json() {/,/^}$/p;/^socket_cache_key() {/,/^}$/p" "$1"); socket_cache_key "$(socket_cache_identity_json npm "$2" "$3")"' _ "$ROOT/bin/safe-audit" "$1" "$2" ) 2>/dev/null
}
FKEY="$(cache_key_of fixture 1.0.0)"
if [[ -n "$FKEY" ]]; then
  jq -n --argjson t "$(date +%s)" '{schema:1,source:{name:"socket",envelope:1},identity:{ecosystem:"npm",name:"fixture",version:"1.0.0"},fetched_at:$t,result:{ok:true,data:{self:{score:{overall:90},alerts:[]}}}}' > "$FORGE/sock-cwd/$FKEY.json"
  set +e
  ( cd "$FORGE" && env -u SOCKET_SECURITY_API_TOKEN HOME="$CASE_HOME" PATH="$MOCKBIN:/usr/bin:/bin" SAFE_AUDIT_CONFIG_DIR="$CASE_AUDIT_CONFIG" SAFE_AUDIT_DATA_DIR="$CASE_DATA/audit" SAFE_RUN_CONFIG_DIR="$CASE_RUN_CONFIG" \
      MOCK_SOCKET_LOG="$CASE_LOG" MOCK_SOCKET_MODE=clean "$SAFE_AUDIT" package-audit fixture@1.0.0 --ecosystem npm --json > "$CASE_OUT" 2> "$CASE_ERR" )
  CHECK_RC=$?
  set -e
  if [[ "$(socket_calls)" == "1" ]] && ! jq -e '.cached == true' "$CASE_OUT" >/dev/null 2>&1 && [[ "$(find "$FORGE/sock-cwd" -type f | wc -l | tr -d '[:space:]')" == "1" ]]; then
    pass 'a relative cache_dir is refused: the entry forged in the current directory is not read (the Socket tool is called) and nothing is written there'
  else fail "a relative cache_dir was used: calls=$(socket_calls) cached=$(jq -c '.cached' "$CASE_OUT" 2>&1) files=$(find "$FORGE/sock-cwd" -type f | wc -l)"; fi
else fail 'the cache key of the forged entry could not be derived'; fi

# Cache success never changes the narrow verdict mapping.
prepare_case verdict-malware
run_check malware
expect_rc 20 'critical supply-chain-risk alert blocks'
expect_json '.warn_causes | index("socket_malware") != null' 'supply-chain-risk block has a specific cause'
prepare_case verdict-critical-cve
run_check critical-cve
expect_rc 10 'critical vulnerability alert warns rather than blocks'
expect_json '.warn_causes | index("socket_critical_cve") != null' 'critical vulnerability has a specific cause'
prepare_case verdict-high
run_check high
expect_rc 10 'high Socket alert warns'
expect_json '.warn_causes | index("socket_high_alert") != null' 'high alert has a specific cause'
prepare_case verdict-low
run_check low
expect_rc 10 'low Socket score warns'
expect_json '.warn_causes | index("socket_low_score") != null' 'low score has a specific cause'

# The envelope is a contract boundary: malformed success data must become a
# live infrastructure WARN, never a clean score or a cache entry.
for malformed in bad-severity missing-name missing-category bad-score missing-self non-object-alert; do
  prepare_case "malformed-$malformed"
  run_check "$malformed"
  expect_rc 10 "$malformed Socket envelope warns"
  expect_json '.socket.status == "error" and (.warn_causes | index("socket_error") != null)' "$malformed envelope is not trusted"
  [[ "$(cache_entries)" == "0" ]] && pass "$malformed envelope is never cached" || fail "$malformed envelope is never cached"
done

# Errors are never cached. An expired valid result is context only: refresh
# failure remains a live WARN while its last complete score is disclosed.
prepare_case expired
run_check clean
expect_rc 0 'seed cache for expiry path'
cache_file="$(find "$CASE_CACHE" -type f -name '*.json' -print -quit)"
tmp_file="$CASE/expired.json"
jq '.fetched_at = 1' "$cache_file" > "$tmp_file"
mv "$tmp_file" "$cache_file"
chmod 600 "$cache_file"
run_check rate
expect_rc 10 'expired cache refresh failure warns'
expect_json '.socket.status == "error" and (.checks.socket | contains("last complete score was 95"))' 'expired score is disclosure only'
[[ "$(socket_calls)" == "2" ]] && pass 'expired entry forces a fresh Socket request' || fail 'expired entry forces a fresh Socket request'

prepare_case no-error-cache
run_check rate
expect_rc 10 'rate limit warns as infrastructure breakage'
[[ "$(cache_entries)" == "0" ]] && pass 'rate-limit result is never cached' || fail 'rate-limit result is never cached'

# TTL zero disables both read and write caching.
prepare_case ttl-zero
printf '{"install":{"cooldown_days":0,"socket":{"mode":"always","cache_ttl_days":0}}}\n' > "$CASE_RUN_CONFIG/config.json"
run_check clean
run_check clean
[[ "$(socket_calls)" == "2" ]] && pass 'zero TTL calls Socket every time' || fail 'zero TTL calls Socket every time'
[[ "$(cache_entries)" == "0" ]] && pass 'zero TTL writes no cache entry' || fail 'zero TTL writes no cache entry'

# `never` is the sole policy skip; auto is always consulted. Since Socket
# became the only behavioral tier, a skip carries no evidence and so cannot
# certify on its own — but it stays free (no API call, no timeout).
prepare_case disabled
printf '{"install":{"cooldown_days":0,"socket":{"mode":"never","cache_ttl_days":7}}}\n' > "$CASE_RUN_CONFIG/config.json"
run_check clean --gate install
expect_rc 10 'never mode discloses that no behavioral evidence was gathered'
expect_json '.warn_causes | index("socket_disabled") != null' 'the policy skip has its own cause, distinct from an outage'
expect_json '.socket.status == "skipped" and .socket.note == "disabled by install.socket.mode=never"' 'disabled mode is an honest policy skip'
[[ "$(socket_calls)" == "0" ]] && pass 'never mode does not invoke Socket' || fail 'never mode does not invoke Socket'
grep -q 'auto_allow_tolerate' "$CASE_ERR" && pass 'the skip names the way to run this posture routinely' || fail 'the skip names the way to run this posture routinely'

# An operator who declares the posture gets a clean gate again — recorded as
# WARN_TOLERATED, never GO, so a tolerated skip cannot later read as a real
# clean check.
prepare_case disabled-tolerated
printf '{"install":{"cooldown_days":0,"auto_allow_tolerate":["socket_disabled"],"socket":{"mode":"never","cache_ttl_days":7}}}\n' > "$CASE_RUN_CONFIG/config.json"
run_check clean --gate install
expect_rc 22 'a declared skip posture is a tolerated WARN pass (local authority reused)'
[[ "$(socket_calls)" == "0" ]] && pass 'tolerated skip still makes no Socket request' || fail 'tolerated skip still makes no Socket request'

# Maven has no Socket tier (ticket #145), and since the 2026-09-22 scope
# ruling it is outside the default ecosystems besides: a Maven audit skips
# silently (disclosed, no warn) — OSV is queried under the correct "Maven"
# ecosystem, never a false-clean "java" miss.
prepare_case maven-no-socket-tier
run_check_maven clean MOCK_OSV_ECO_LOG="$CASE/osv-eco.log" --gate install
expect_rc 0 'a clean Maven audit is GO on advisories and age alone'
expect_json '.socket.status == "out_of_scope" and .socket.note == "Socket has no Maven tier"' 'the Maven skip names the missing tier as a scope state'
expect_json '.warn_causes == []' 'a Maven audit carries no socket cause (scope ruling)'
[[ "$(socket_calls)" == "0" ]] && pass 'a Maven audit never invokes Socket' || fail 'a Maven audit never invokes Socket'
grep -q 'Socket has no Maven tier' "$CASE_OUT" && pass 'the Maven hint names the missing tier' || fail 'the Maven hint names the missing tier'
grep -qE '"ecosystem": *"Maven"' "$CASE/osv-eco.log" 2>/dev/null && pass 'OSV is queried under the Maven ecosystem, not literal java' || fail 'OSV ecosystem for a Maven audit was not "Maven" (false-clean hazard)'

# An operator who explicitly adds java to the ecosystems re-arms the tier —
# and the capability fact (no Maven tier) is a WARN again, because they asked
# for a check Socket cannot deliver.
prepare_case maven-explicit-eco
printf '{"install":{"cooldown_days":0,"socket":{"mode":"always","cache_ttl_days":7,"ecosystems":["npm","java"]}}}\n' > "$CASE_RUN_CONFIG/config.json"
run_check_maven clean --gate install
expect_rc 10 'an explicitly-requested Maven tier still warns: Socket has no such tier'
expect_json '.socket.status == "skipped" and .socket.note == "Socket has no Maven tier"' 'the explicit-config Maven skip keeps the policy-skip shape'
expect_json '.warn_causes | index("socket_disabled") != null' 'the explicit-config Maven skip carries the skip cause'

# A fresh release whose bounded retries have no completed score remains a
# disclosed PENDING GO only while OSV and the blocklist are clean.
prepare_case pending
printf '{"install":{"cooldown_days":3,"socket":{"mode":"always","cache_ttl_days":7}}}\n' > "$CASE_RUN_CONFIG/config.json"
run_check pending MOCK_RELEASE_FRESH=1 MOCK_COOLDOWN_FIX=1 SAFE_AUDIT_SOCKET_TIMEOUT=1 SAFE_AUDIT_SOCKET_FRESH_SCAN_TIMEOUT=1
expect_rc 0 'clean fresh release with incomplete Socket score stays GO'
expect_json '.socket.status == "pending" and .verdict == "GO"' 'pending Socket score is disclosed in the receipt'
[[ "$(cache_entries)" == "0" ]] && pass 'pending Socket score is never cached' || fail 'pending Socket score is never cached'
# 2026-09-22 direction: a pending Socket score is NOT all-green — the gate
# gets its own code so unattended installs never proceed on it.
prepare_case pending-gate
printf '{"install":{"cooldown_days":3,"socket":{"mode":"always","cache_ttl_days":7}}}\n' > "$CASE_RUN_CONFIG/config.json"
run_check pending MOCK_RELEASE_FRESH=1 MOCK_COOLDOWN_FIX=1 SAFE_AUDIT_SOCKET_TIMEOUT=1 SAFE_AUDIT_SOCKET_FRESH_SCAN_TIMEOUT=1 --gate install
expect_rc 14 'a pending Socket score hands gate exit 14 (not all-green)'
jq -e '.packages["npm:fixture"].verdict == "GO_PENDING_SOCKET"' "$CASE_RUN_CONFIG/install-known.json" >/dev/null 2>&1 \
  && pass 'the pending receipt keeps its distinct verdict' || fail 'the pending receipt keeps its distinct verdict'


# ---------------------------------------------------------------------------
# 2026-09-22 scope ruling: Socket is called only for fresh npm/python
# releases, and even then only with the operator's consent at the gate.
# Old releases and out-of-ecosystem audits skip silently — OSV, the
# blocklist and the release-age rule decide.
# ---------------------------------------------------------------------------

# mode auto + an OLD release: no call, no prompt, no warn. GO stays GO and
# the skip is disclosed in the check line and the verdict log.
prepare_case scope-old-release
printf '{"install":{"cooldown_days":7,"socket":{"mode":"auto","cache_ttl_days":7}}}\n' > "$CASE_RUN_CONFIG/config.json"
run_check clean --gate install
expect_rc 0 'an old release under mode auto installs without Socket'
expect_json '.socket.status == "out_of_scope"' 'the old-release skip is a scope state'
expect_json '.warn_causes == []' 'an out-of-scope skip carries no cause'
expect_json '.checks.socket | contains("SKIP")' 'the scope skip is disclosed in the check line'
[[ "$(socket_calls)" == "0" ]] && pass 'an old release under mode auto never calls Socket' || fail 'an old release under mode auto never calls Socket'
tail -n 1 "$CASE_DATA/audit/audit-log.jsonl" 2>/dev/null | jq -e '.event == "package_audit" and .socket.status == "out_of_scope" and .verdict == "GO"' >/dev/null 2>&1 \
  && pass 'the verdict log records the scope skip' || fail 'the verdict log records the scope skip'

# mode auto + a FRESH release: no call, no receipt — gate exit 13 hands the
# consent ask to the install gate; the audit itself stays a decidable GO.
# The mock age is 4d: outside the 3d cooldown (a younger release would WARN
# release_too_new and take the override lane instead), inside the 7d window.
prepare_case scope-fresh-consent
printf '{"install":{"cooldown_days":3,"socket":{"mode":"auto","cache_ttl_days":7}}}\n' > "$CASE_RUN_CONFIG/config.json"
run_check clean MOCK_RELEASE_FRESH=1 MOCK_RELEASE_AGE="4 days ago" --gate install
expect_rc 13 'a fresh release under mode auto hands the consent ask to the gate'
expect_json '.socket.status == "consent_required" and .socket.window_days == 7' 'the consent envelope names the window'
expect_json '.verdict == "GO"' 'the consent pass verdict is GO (decidable without the tier)'
[[ "$(socket_calls)" == "0" ]] && pass 'no Socket call is spent before consent' || fail 'no Socket call is spent before consent'
known_count="$(jq '.packages | length' "$CASE_RUN_CONFIG/install-known.json" 2>/dev/null || echo 0)"
[[ "$known_count" == "0" ]] && pass 'no clean receipt is minted before the operator answers' || fail 'no clean receipt is minted before the operator answers'

# A standalone (non-gate) audit never prompts: same consent state, disclosed.
prepare_case scope-fresh-standalone
printf '{"install":{"cooldown_days":3,"socket":{"mode":"auto","cache_ttl_days":7}}}\n' > "$CASE_RUN_CONFIG/config.json"
run_check clean MOCK_RELEASE_FRESH=1 MOCK_RELEASE_AGE="4 days ago"
expect_rc 0 'a standalone audit of a fresh release stays decidable'
expect_json '.socket.status == "consent_required"' 'the standalone audit discloses the consent state'
grep -q 'fresh release' "$CASE_OUT" && pass 'the standalone output names the fresh-release disclosure' || fail 'the standalone output names the fresh-release disclosure'

# Consent (the gate's Y) re-run: the live call happens, a clean score GOes,
# and the clean receipt is only now minted.
prepare_case scope-fresh-granted
printf '{"install":{"cooldown_days":3,"socket":{"mode":"auto","cache_ttl_days":7}}}\n' > "$CASE_RUN_CONFIG/config.json"
run_check clean MOCK_RELEASE_FRESH=1 MOCK_RELEASE_AGE="4 days ago" SAFE_AUDIT_SOCKET_CONSENT=granted --gate install
expect_rc 0 'granted consent spends the Socket call and GOes'
expect_json '.socket.status == "ok"' 'the consented run carries the live score'
[[ "$(socket_calls)" == "1" ]] && pass 'exactly one Socket call is spent on consent' || fail 'exactly one Socket call is spent on consent'
jq -e '.packages["npm:fixture"].verdict == "GO"' "$CASE_RUN_CONFIG/install-known.json" >/dev/null 2>&1 \
  && pass 'the consented clean run records its clean receipt' || fail 'the consented clean run records its clean receipt'

# The failure rule is unchanged: a consented call that fails still warns as
# infrastructure, never silently passes (2026-09-22 ruling, clause 3).
prepare_case scope-fresh-granted-failure
printf '{"install":{"cooldown_days":3,"socket":{"mode":"auto","cache_ttl_days":7}}}\n' > "$CASE_RUN_CONFIG/config.json"
run_check rate MOCK_RELEASE_FRESH=1 MOCK_RELEASE_AGE="4 days ago" SAFE_AUDIT_SOCKET_CONSENT=granted
expect_rc 10 'a consented Socket failure still warns'
expect_json '.warn_causes | index("socket_rate_limited") != null' 'the failure keeps its rate-limit cause'

# The verdict log measures the consent state on the declined path too.
prepare_case scope-fresh-consent-log
printf '{"install":{"cooldown_days":7,"socket":{"mode":"auto","cache_ttl_days":7}}}\n' > "$CASE_RUN_CONFIG/config.json"
run_check clean MOCK_RELEASE_FRESH=1
tail -n 1 "$CASE_DATA/audit/audit-log.jsonl" 2>/dev/null | jq -e '.socket_consent.required == true and .socket_consent.window_days == 7' >/dev/null 2>&1 \
  && pass 'the verdict log records the consent ask with its window' || fail 'the verdict log records the consent ask with its window'

# A critical alert whose category safe cannot map must degrade to an
# infrastructure WARN, never fall through to PASS (review F3). Socket can add
# a category at any time; an unknown class is unresolved, not clean.
prepare_case unknown-category
run_check unknown-category
expect_rc 10 'unclassifiable critical alert warns instead of passing'
expect_json '.warn_causes | index("socket_unmapped") != null' 'unclassifiable critical alert is an unresolved result'
expect_json '.warn_causes | index("socket_error") == null' 'an unclassifiable critical alert is never conflated with an infra outage'
expect_json '.verdict == "WARN"' 'unclassifiable critical alert never reaches GO'

# F1 (review 2026-09-07): an unclassifiable CRITICAL Socket alert is ADVERSE
# evidence, not an infra outage — at the install gate it must stay exit 10 (its
# host-allow/review path), NEVER the infra-only TTY override (exit 11), and must
# NOT print "infrastructure failure". socket_unmapped keeps it out of the infra
# cause set that routes to 11.
prepare_case unknown-category-gate
run_check unknown-category --gate install --op install
expect_rc 10 'an unclassifiable critical alert is NOT the infra-only override (10, not 11)'
expect_json '.warn_causes | index("socket_unmapped") != null' 'the gated unmapped alert carries socket_unmapped'
if grep -q 'infrastructure failure' "$CASE_ERR"; then
  fail 'an unmapped critical alert must not read as infrastructure failure'
else
  pass 'an unmapped critical alert must not read as infrastructure failure'
fi

# F1 residual (review r2): an unmapped critical alert is ADVERSE, so it must
# REVOKE a stale clean install-known record — otherwise a later whole-audit
# timeout replays the stale GO. socket_unmapped is now in the gate's
# adverse-revocation set; adverse=1 revokes every RESOLVED version, so this
# primary case exercises the same revoke path a ranged unmapped sibling takes.
prepare_case unknown-category-revoke
printf '{"packages":{"npm:fixture":{"version":"1.0.0","verdict":"GO","reasons":[],"evidence":"x","source":"implicit-default","first_allowed":"2026-09-07T10:00:00+02:00","last_used":"2026-09-07","times_used":1}}}\n' \
  > "$CASE_RUN_CONFIG/install-known.json"
run_check unknown-category --gate install --op install
expect_rc 10 'an unmapped critical alert still refuses at the gate'
if jq -e '.packages["npm:fixture"] == null' "$CASE_RUN_CONFIG/install-known.json" >/dev/null 2>&1; then
  pass 'an unmapped critical alert revokes the stale clean install-known record'
else
  cat "$CASE_RUN_CONFIG/install-known.json" >&2
  fail 'an unmapped critical alert revokes the stale clean install-known record'
fi

# --- every resolved version is scored, not just the primary (review F1) -----
# Two project constraints resolve to two installable versions. The primary is
# clean and the sibling major carries the malice alert; the operation installs
# both, so a primary-only scan would let the malicious one through at GO.
multi_project() {
  MULTI_DIR="$CASE/project"
  mkdir -p "$MULTI_DIR"
  printf '{"dependencies":{"fixture":"^1.0.0"},"devDependencies":{"fixture":"^2.0.0"}}\n' \
    > "$MULTI_DIR/package.json"
}

run_multi() {
  local mode="$1"
  shift
  set +e
  env -u SOCKET_SECURITY_API_TOKEN HOME="$CASE_HOME" PATH="$MOCKBIN:/usr/bin:/bin" \
    SAFE_AUDIT_CONFIG_DIR="$CASE_AUDIT_CONFIG" SAFE_AUDIT_DATA_DIR="$CASE_DATA/audit" \
    SAFE_RUN_CONFIG_DIR="$CASE_RUN_CONFIG" SAFE_AUDIT_SOCKET_CACHE_DIR="$CASE_CACHE" \
    MOCK_SOCKET_LOG="$CASE_LOG" MOCK_SOCKET_MODE="$mode" MOCK_MULTI_VERSION=1 \
    "$SAFE_AUDIT" package-audit fixture --ecosystem npm --op update --project-dir "$MULTI_DIR" \
    --json "$@" > "$CASE_OUT" 2> "$CASE_ERR"
  CHECK_RC=$?
  set -e
}

prepare_case multi-version-sanity
multi_project
run_multi clean
expect_rc 0 'multi-constraint resolve with all versions clean permits GO'
expect_json '.resolution.method == "project-range" and (.resolved_versions | sort) == ["1.0.0","2.0.0"]' 'both project constraints resolve to distinct installable versions'
[[ "$(socket_calls)" == "2" ]] && pass 'every resolved version is scored' || fail 'every resolved version is scored'

prepare_case multi-version-sibling-malware
multi_project
run_multi sibling-malware
expect_rc 20 'malicious non-primary resolved version blocks'
expect_json '.warn_causes | index("socket_malware") != null' 'sibling malice raises the malware cause'
expect_json '.verdict == "BLOCK"' 'a clean primary cannot carry a malicious sibling to GO'

prepare_case multi-version-sibling-error
multi_project
run_multi sibling-error
expect_rc 10 'unscored non-primary version warns rather than passing'
expect_json '.warn_causes | index("socket_error") != null' 'an unproven sibling is never assumed clean'

# Provider error bodies can name the operator or the org, and could in
# principle reflect credential material. safe classifies the failure into a
# fixed reason code and discards the text (review F5).
# Exercise only the live probe's failure reporting. A rate limit may also
# mention a token. It must not be reported as a successful skip.
(
  source <(sed -n '/^probe_score() {/,/^}/p' "$ROOT/tests/live/socket_envelope.sh")
  result="$SAFE_TEST_ROOT/probe-result" error="$SAFE_TEST_ROOT/probe-error"
  score() { printf '%s\n' "$answer"; return 1; }
  answer='{"message":"Too Many Requests","data":"token SENTINELACCT9137"}'
  rc=0; msg=$(probe_score fixture "$result" 2>&1) || rc=$?
  [[ $rc == 1 && $msg == *rate-limited* && $msg != *SENTINELACCT9137* ]] || exit 1
  answer='{"ok":false,"message":"Input error","data":"token SENTINELACCT9137, run socket login"}'
  msg=$(probe_score fixture "$result" 2>&1) || exit 1
  [[ $msg == SKIP* && $msg != *SENTINELACCT9137* ]] || exit 1
  rc=0; msg=$(probe_score fixture "$result.second" 2>&1) || rc=$?
  [[ $rc == 1 && $msg == 'not ok'* && $msg != *SENTINELACCT9137* ]]
) || fail 'live Socket probe must distinguish quota from missing login without exposing the response'

prepare_case no-login
run_check no-login
expect_rc 10 'missing Socket login warns'
expect_json '.socket.reason == "auth" and .socket.note == "socket authentication required" and (.warn_causes | index("socket_auth_failed") != null)' 'Socket input error with login hint is an auth failure'
if grep -rq SENTINELACCT9137 "$CASE"; then fail 'Socket login hint leaked'; fi
prepare_case bad-input
run_check bad-input
expect_rc 10 'other input errors warn'
expect_json '.socket.reason == "error" and .socket.note == "socket command failed"' 'other input errors remain generic'

prepare_case error-body-sentinel
run_check auth-leaky
expect_rc 10 'auth failure warns as infrastructure breakage'
expect_json '.warn_causes | index("socket_auth_failed") != null' 'auth failure is classified from a fixed reason code'
if grep -rq 'SENTINELACCT9137' "$CASE" 2>/dev/null; then
  fail 'provider error-body text never reaches receipt, cache, stdout, or stderr'
else
  pass 'provider error-body text never reaches receipt, cache, stdout, or stderr'
fi
if grep -rq 'operator@example.com' "$CASE" 2>/dev/null; then
  fail 'provider error-body identity never reaches receipt, cache, stdout, or stderr'
else
  pass 'provider error-body identity never reaches receipt, cache, stdout, or stderr'
fi

# --- not_found: absence of data, distinct from an outage --------------------
# Socket answered 404 — it simply has no record of this package. That is not a
# service failure, so it carries its own cause (socket_not_found), separately
# tolerable from a real outage and the only override lane for ecosystems Socket
# cannot host-allow (go, cargo).
prepare_case not-found-distinct-cause
run_check not-found
expect_rc 10 'a not_found socket result warns'
expect_json '.warn_causes | index("socket_not_found") != null' 'not_found carries its own socket_not_found cause'
expect_json '.warn_causes | index("socket_error") == null' 'not_found is never conflated with a socket outage'
expect_json '.checks.socket | test("no record")' 'the socket line discloses the missing record'

# Gate mode: not_found refuses by default (opt-in) and names the tolerate lane.
prepare_case not-found-gate-refuses
run_check not-found --gate install --op install
expect_rc 10 'not_found refuses at the install gate by default'
if grep -q 'add socket_not_found to install.auto_allow_tolerate' "$CASE_ERR"; then
  pass 'the refusal names the socket_not_found tolerate override'
else
  fail 'the refusal names the socket_not_found tolerate override'
fi

# Gate mode: with socket_not_found tolerated, the install proceeds.
prepare_case not-found-gate-tolerated
printf '{"install":{"cooldown_days":0,"socket":{"mode":"always","cache_ttl_days":7},"auto_allow_tolerate":["socket_not_found"]}}\n' > "$CASE_RUN_CONFIG/config.json"
run_check not-found --gate install --op install
expect_rc 22 'a tolerated socket_not_found pass reuses local authority'

# A tolerated socket outage must NOT drag not_found through, and vice versa:
# tolerating socket_error alone still refuses a not_found.
prepare_case not-found-not-tolerated-by-socket-error
printf '{"install":{"cooldown_days":0,"socket":{"mode":"always","cache_ttl_days":7},"auto_allow_tolerate":["socket_error"]}}\n' > "$CASE_RUN_CONFIG/config.json"
run_check not-found --gate install --op install
expect_rc 10 'tolerating socket_error does not tolerate a not_found'

# Sibling not_found on a ranged update is the same absence of data: it raises
# socket_not_found, never socket_error.
prepare_case multi-version-sibling-not-found
multi_project
run_multi sibling-not-found
expect_rc 10 'an unindexed sibling warns rather than passing'
expect_json '.warn_causes | index("socket_not_found") != null' 'a not_found sibling raises socket_not_found'
expect_json '.warn_causes | index("socket_error") == null' 'a not_found sibling is not conflated with an outage'

# --- ranged host-allow: a primary-only pin must not cover a warned sibling ---
# (Fibery #106) A ranged/multi-version op flattens its Socket causes into one
# aggregate list with no per-version attribution. A host-allow pinning only the
# PRIMARY version must therefore NOT be read as covering a SIBLING that actually
# produced the Socket WARN. The single-entry host-allow schema cannot express a
# two-version range, so the ranged op is deliberately non-host-allowable —
# install.auto_allow_tolerate is its aggregate override.
prepare_case ranged-host-allow-primary-pin-no-cover-sibling
multi_project
printf '{"packages":{"fixture":{"version":"1.0.0","sha":"x","ecosystem":"npm","added":"2026-08-01","reason":"primary pinned, sibling unproven"}}}\n' \
  > "$CASE_RUN_CONFIG/host-allow.json"
run_multi sibling-not-found --gate install
expect_rc 10 'a primary-only host-allow pin does not carry a warned sibling to GO'
if grep -q 'matches every warned resolved version' "$CASE_ERR"; then
  fail 'the primary-only pin must not claim to cover the ranged set'
else
  pass 'the primary-only pin does not claim to cover the ranged set'
fi
# The ranged recovery lane is auto_allow_tolerate, not the pin: the refusal
# names it and must NOT dangle a single-pin host-allow add that can never match.
if grep -q 'add socket_not_found to install.auto_allow_tolerate' "$CASE_ERR"; then
  pass 'the ranged refusal names the tolerate lane'
else
  fail 'the ranged refusal names the tolerate lane'
fi
if grep -q 'host-allow add' "$CASE_ERR"; then
  fail 'the ranged refusal must not suggest a single-pin host-allow add (dead end)'
else
  pass 'the ranged refusal does not suggest a dead-end single-pin host-allow add'
fi

# The ranged escape the fix preserves: with the sibling cause tolerated, the
# aggregate operation proceeds.
prepare_case ranged-host-allow-tolerate-proceeds
multi_project
printf '{"install":{"cooldown_days":0,"socket":{"mode":"always","cache_ttl_days":7},"auto_allow_tolerate":["socket_not_found"]}}\n' \
  > "$CASE_RUN_CONFIG/config.json"
run_multi sibling-not-found --gate install
expect_rc 22 'a ranged tolerated pass reuses local authority'

# Regression: a SINGLE-version install whose primary itself warned is still
# host-allowable by an exact pin — the fix must not close the legitimate lane
# (single-version resolved set == [primary], so the pin still covers it).
prepare_case single-host-allow-primary-pin-covers
printf '{"packages":{"fixture":{"version":"1.0.0","sha":"x","ecosystem":"npm","added":"2026-08-01","reason":"exact pin"}}}\n' \
  > "$CASE_RUN_CONFIG/host-allow.json"
run_check not-found --gate install --op install
expect_rc 22 'a host-allow covered primary warn reuses local authority'
if grep -q 'matches every warned resolved version' "$CASE_ERR"; then
  pass 'the single-version pin is honored'
else
  fail 'the single-version pin is honored'
fi

# --- followed operator-signed grant (operator direction 2026-09-29) ----------
# A pin this machine took from a verified signed export is the operator's own
# decision: the exact version installs unattended (gate exit 16) whatever the
# WARN cause, consent ask or pending score. The pin alone is never enough — the
# follow ledger must list the identity and its recorded signer must still be
# pinned. Fixture state mirrors what `safe run host-allow follow` writes
# (tests/run/host_allow_follow.sh binds the real writer to this reader).
FOLLOW_SIGNER="0123456789ABCDEF0123456789ABCDEF01234567"
FOLLOW_GENERATION="2026-09-29T11:15:43+02:00"
# seed_followed_grant <pinned-version> <ledger-json> <signers-json> <install-json>
seed_followed_grant() {
  local version="$1" ledger="$2" signers="$3" install="$4"
  if [[ -n "$version" ]]; then
    jq -n --arg v "$version" --arg g "$FOLLOW_GENERATION" \
      '{packages: {fixture: {version: $v, sha: "x", ecosystem: "npm", added: "2026-09-28",
        reason: "origin grant", followed_from: "rainbow", followed_generation: $g}}}' \
      > "$CASE_RUN_CONFIG/host-allow.json"
  else
    printf '{"packages":{}}\n' > "$CASE_RUN_CONFIG/host-allow.json"
  fi
  [[ -z "$ledger" ]] || printf '%s\n' "$ledger" > "$CASE_RUN_CONFIG/follow-state.json"
  jq -n --argjson signers "$signers" --argjson install "$install" \
    '{install: $install, follow: {signers: $signers}}' > "$CASE_RUN_CONFIG/config.json"
}
follow_ledger() {
  local applied="$1" signer="${2:-}"
  jq -cn --arg g "$FOLLOW_GENERATION" --argjson applied "$applied" --arg signer "$signer" \
    '{origins: {rainbow: ({accepted: $g, applied: $applied, replaced: [], refused: []}
      + (if $signer == "" then {} else {signer: $signer, granted: ($applied | map("npm:" + .))} end))}}'
}
FRESH_AUTO='{"cooldown_days":3,"socket":{"mode":"auto","cache_ttl_days":7}}'

# The Tuxedo case: a 0-day release (cooldown WARN, Socket consent pending in
# the fresh window) with a followed grant installs non-interactively.
prepare_case followed-grant-zero-day
seed_followed_grant 1.0.0 "$(follow_ledger '["fixture@1.0.0"]' "$FOLLOW_SIGNER")" "[\"$FOLLOW_SIGNER\"]" "$FRESH_AUTO"
run_check clean MOCK_RELEASE_FRESH=1 --gate install --op install
expect_rc 16 'a followed grant installs a 0-day release without a terminal'
expect_json '.verdict == "WARN" and (.warn_causes | index("release_too_new") != null)' \
  'the followed pass leaves the WARN verdict and its cause disclosed'
[[ "$(socket_calls)" == "0" ]] && pass 'a followed grant spends no Socket call' || fail 'a followed grant spends no Socket call'
jq -e --arg s "$FOLLOW_SIGNER" '.packages["npm:fixture"]
  | .version == "1.0.0" and .verdict == "ALLOWED_VIA_FOLLOWED_GRANT"
    and (.reasons | index("followed_grant:rainbow") != null)
    and (.reasons | index("followed_signer:" + $s) != null)
    and (.reasons | index("release_too_new") != null)' "$CASE_RUN_CONFIG/install-known.json" >/dev/null 2>&1 \
  && pass 'the receipt records origin, signer and the covered cause' || fail 'the receipt records origin, signer and the covered cause'
tail -n 1 "$CASE_DATA/audit/audit-log.jsonl" 2>/dev/null | jq -e --arg s "$FOLLOW_SIGNER" --arg g "$FOLLOW_GENERATION" '
  .event == "followed_grant" and .decision == "ALLOWED_VIA_FOLLOWED_GRANT" and .package == "fixture"
  and .version == "1.0.0" and .origin == "rainbow" and .signer == $s and .generation == $g
  and .covered == "warn"' >/dev/null 2>&1 \
  && pass 'the verdict log records the followed grant' || fail 'the verdict log records the followed grant'
grep -q "ALLOWED_VIA_FOLLOWED_GRANT (rainbow, $FOLLOW_SIGNER)" "$CASE_ERR" \
  && pass 'the audit names origin and signer on stderr' || fail 'the audit names origin and signer on stderr'

# Negative: the same package at another version is still gated.
prepare_case followed-grant-other-version
seed_followed_grant 2.0.0 "$(follow_ledger '["fixture@2.0.0"]' "$FOLLOW_SIGNER")" "[\"$FOLLOW_SIGNER\"]" "$FRESH_AUTO"
run_check clean MOCK_RELEASE_FRESH=1 --gate install --op install
expect_rc 10 'a followed grant for another version does not cover this one'
[[ ! -e "$CASE_RUN_CONFIG/install-known.json" ]] \
  || ! jq -e '.packages["npm:fixture"].verdict == "ALLOWED_VIA_FOLLOWED_GRANT"' "$CASE_RUN_CONFIG/install-known.json" >/dev/null 2>&1 \
  && pass 'no followed receipt is minted for the uncovered version' || fail 'no followed receipt is minted for the uncovered version'

# A pin typed at this machine's terminal is not a followed grant.
prepare_case followed-grant-local-pin
seed_followed_grant 1.0.0 "" "[\"$FOLLOW_SIGNER\"]" "$FRESH_AUTO"
jq 'del(.packages.fixture.followed_from, .packages.fixture.followed_generation)' \
  "$CASE_RUN_CONFIG/host-allow.json" > "$CASE/ha.json" && mv "$CASE/ha.json" "$CASE_RUN_CONFIG/host-allow.json"
run_check clean MOCK_RELEASE_FRESH=1 --gate install --op install
expect_rc 22 'a local host-allow pin reuses local authority'

# followed_from in the store is a label, not authority: without the ledger
# identity the pass stays a terminal decision.
prepare_case followed-grant-store-label-only
seed_followed_grant 1.0.0 "" "[\"$FOLLOW_SIGNER\"]" "$FRESH_AUTO"
run_check clean MOCK_RELEASE_FRESH=1 --gate install --op install
expect_rc 15 'a followed_from label without a ledger identity is not a followed grant'
prepare_case followed-grant-dropped-from-generation
seed_followed_grant 1.0.0 "$(follow_ledger '[]' "$FOLLOW_SIGNER")" "[\"$FOLLOW_SIGNER\"]" "$FRESH_AUTO"
run_check clean MOCK_RELEASE_FRESH=1 --gate install --op install
expect_rc 15 'an identity absent from the accepted generation is not a followed grant'

# Signer withdrawal reaches grants already taken: an unpinned or unrecorded
# signer falls back to the terminal.
prepare_case followed-grant-signer-unpinned
seed_followed_grant 1.0.0 "$(follow_ledger '["fixture@1.0.0"]' "$FOLLOW_SIGNER")" '[]' "$FRESH_AUTO"
run_check clean MOCK_RELEASE_FRESH=1 --gate install --op install
expect_rc 15 'a grant whose signer is no longer pinned keeps the terminal requirement'
prepare_case followed-grant-signer-other
seed_followed_grant 1.0.0 "$(follow_ledger '["fixture@1.0.0"]' "$FOLLOW_SIGNER")" '["89ABCDEF0123456789ABCDEF0123456789ABCDEF"]' "$FRESH_AUTO"
run_check clean MOCK_RELEASE_FRESH=1 --gate install --op install
expect_rc 15 'a grant signed by a key other than the pinned one keeps the terminal requirement'
prepare_case followed-grant-signer-unrecorded
seed_followed_grant 1.0.0 "$(follow_ledger '["fixture@1.0.0"]')" "[\"$FOLLOW_SIGNER\"]" "$FRESH_AUTO"
run_check clean MOCK_RELEASE_FRESH=1 --gate install --op install
expect_rc 15 'a ledger with no recorded signer keeps the terminal requirement'
prepare_case followed-grant-signers-malformed
seed_followed_grant 1.0.0 "$(follow_ledger '["fixture@1.0.0"]' "$FOLLOW_SIGNER")" "[\"$FOLLOW_SIGNER\",\"DEADBEEF\"]" "$FRESH_AUTO"
run_check clean MOCK_RELEASE_FRESH=1 --gate install --op install
expect_rc 15 'a malformed follow.signers list authorizes nothing'
prepare_case followed-grant-signer-case
seed_followed_grant 1.0.0 "$(follow_ledger '["fixture@1.0.0"]' "$FOLLOW_SIGNER")" "[\"${FOLLOW_SIGNER,,}\"]" "$FRESH_AUTO"
run_check clean MOCK_RELEASE_FRESH=1 --gate install --op install
expect_rc 16 'fingerprint spelling case does not withdraw a followed grant'

# The ledger binds the grant to the ecosystem the signed statement named.
prepare_case followed-grant-other-ecosystem
seed_followed_grant 1.0.0 "$(follow_ledger '["fixture@1.0.0"]' "$FOLLOW_SIGNER" | jq -c '.origins.rainbow.granted = ["python:fixture@1.0.0"]')" "[\"$FOLLOW_SIGNER\"]" "$FRESH_AUTO"
run_check clean MOCK_RELEASE_FRESH=1 --gate install --op install
expect_rc 15 'a grant for another ecosystem is not a followed grant for this one'
prepare_case followed-grant-applied-not-granted
seed_followed_grant 1.0.0 "$(follow_ledger '["fixture@1.0.0"]' "$FOLLOW_SIGNER" | jq -c '.origins.rainbow.granted = []')" "[\"$FOLLOW_SIGNER\"]" "$FRESH_AUTO"
run_check clean MOCK_RELEASE_FRESH=1 --gate install --op install
expect_rc 15 'an applied identity the signed statement does not carry is not a followed grant'

# Removing the local pin withdraws the grant even though the ledger keeps the
# applied identity (the ledger is replay memory, the store is the grant).
prepare_case followed-grant-local-pin-removed
seed_followed_grant "" "$(follow_ledger '["fixture@1.0.0"]' "$FOLLOW_SIGNER")" "[\"$FOLLOW_SIGNER\"]" "$FRESH_AUTO"
run_check clean MOCK_RELEASE_FRESH=1 --gate install --op install
expect_rc 10 'a removed local pin withdraws the followed grant (WARN)'
run_check clean MOCK_RELEASE_FRESH=1 MOCK_RELEASE_AGE="4 days ago" --gate install
expect_rc 13 'a removed local pin withdraws the followed grant (consent ask)'

# The grant covers the GO termini too: the consent ask (past the cooldown,
# inside the Socket window) and a still-pending score.
prepare_case followed-grant-consent
seed_followed_grant 1.0.0 "$(follow_ledger '["fixture@1.0.0"]' "$FOLLOW_SIGNER")" "[\"$FOLLOW_SIGNER\"]" "$FRESH_AUTO"
run_check clean MOCK_RELEASE_FRESH=1 MOCK_RELEASE_AGE="4 days ago" --gate install
expect_rc 16 'a followed grant answers the fresh-release consent ask'
[[ "$(socket_calls)" == "0" ]] && pass 'the followed consent pass spends no Socket call' || fail 'the followed consent pass spends no Socket call'
jq -e '.packages["npm:fixture"] | .verdict == "ALLOWED_VIA_FOLLOWED_GRANT" and (.reasons | index("covered:socket_consent") != null)' \
  "$CASE_RUN_CONFIG/install-known.json" >/dev/null 2>&1 \
  && pass 'the consent pass receipt is never a clean GO' || fail 'the consent pass receipt is never a clean GO'
prepare_case followed-grant-pending
seed_followed_grant 1.0.0 "$(follow_ledger '["fixture@1.0.0"]' "$FOLLOW_SIGNER")" "[\"$FOLLOW_SIGNER\"]" \
  '{"cooldown_days":3,"socket":{"mode":"always","cache_ttl_days":7}}'
run_check pending MOCK_RELEASE_FRESH=1 MOCK_COOLDOWN_FIX=1 SAFE_AUDIT_SOCKET_TIMEOUT=1 SAFE_AUDIT_SOCKET_FRESH_SCAN_TIMEOUT=1 --gate install
expect_rc 16 'a followed grant covers a pending Socket score'
jq -e '.packages["npm:fixture"] | .verdict == "ALLOWED_VIA_FOLLOWED_GRANT" and (.reasons | index("covered:socket_pending") != null)' \
  "$CASE_RUN_CONFIG/install-known.json" >/dev/null 2>&1 \
  && pass 'the pending pass receipt is never a clean GO' || fail 'the pending pass receipt is never a clean GO'

# A clean GO needs no grant and stays green; a BLOCK is never cleared by one.
prepare_case followed-grant-clean-go-stays-green
seed_followed_grant 1.0.0 "$(follow_ledger '["fixture@1.0.0"]' "$FOLLOW_SIGNER")" "[\"$FOLLOW_SIGNER\"]" "$FRESH_AUTO"
run_check clean --gate install
expect_rc 0 'a clean GO with a followed grant stays a green exit 0'
jq -e '.packages["npm:fixture"].verdict == "GO"' "$CASE_RUN_CONFIG/install-known.json" >/dev/null 2>&1 \
  && pass 'the clean GO keeps its clean receipt' || fail 'the clean GO keeps its clean receipt'
prepare_case followed-grant-block
seed_followed_grant 1.0.0 "$(follow_ledger '["fixture@1.0.0"]' "$FOLLOW_SIGNER")" "[\"$FOLLOW_SIGNER\"]" \
  '{"cooldown_days":0,"socket":{"mode":"always","cache_ttl_days":7}}'
run_check malware --gate install --op install
expect_rc 20 'a followed grant never clears a BLOCK'

# --- BLOCK override lanes (operator rulings 2026-09-30) ---------------------
# An advisory-only BLOCK names its blocking advisories; a recorded override on
# the host-allow entry covers the install only while every one of them was
# accepted. Recorded locally -> terminal confirm (17); taken from a followed
# signed export -> unattended (16). Anything else stays 20 (the gate then
# offers the typed per-install override at an operator terminal).
seed_block_override() {
  local accepted="$1"
  jq --argjson ids "$accepted" '.packages.fixture.block_override = {advisories: $ids, accepted: "2026-09-30"}' \
    "$CASE_RUN_CONFIG/host-allow.json" > "$CASE/ha.json" && mv "$CASE/ha.json" "$CASE_RUN_CONFIG/host-allow.json"
}
ledger_block_override() {
  jq --argjson ids "$1" '.origins.rainbow.block_overrides = {"npm:fixture@1.0.0": $ids}' \
    "$CASE_RUN_CONFIG/follow-state.json" > "$CASE/fs.json" && mv "$CASE/fs.json" "$CASE_RUN_CONFIG/follow-state.json"
}
drop_follow_label() {
  jq 'del(.packages.fixture.followed_from, .packages.fixture.followed_generation)' \
    "$CASE_RUN_CONFIG/host-allow.json" > "$CASE/ha.json" && mv "$CASE/ha.json" "$CASE_RUN_CONFIG/host-allow.json"
}
BLOCK_INSTALL='{"cooldown_days":0,"socket":{"mode":"always","cache_ttl_days":7}}'

prepare_case block-advisory-plain
seed_followed_grant "" "" '[]' "$BLOCK_INSTALL"
run_check clean MOCK_OSV_CRITICAL=GHSA-bbbb,GHSA-aaaa SAFE_AUDIT_RESULT_OUT="$CASE/result.json" --gate install --op install
expect_rc 20 'an advisory BLOCK with no override stays 20'
expect_json '.verdict == "BLOCK" and .package == "fixture" and .block.class == "advisory"
  and .block.advisories == ["GHSA-aaaa","GHSA-bbbb"]' 'the result names the class and the sorted blocking advisories'
jq -e '.gate_exit == 20 and .package == "fixture" and .resolved_versions == ["1.0.0"]
  and .block.class == "advisory"' "$CASE/result.json" >/dev/null 2>&1 \
  && pass 'SAFE_AUDIT_RESULT_OUT receives the decided result for the gate' || fail 'SAFE_AUDIT_RESULT_OUT receives the decided result for the gate'

prepare_case block-override-local
seed_followed_grant 1.0.0 "" '[]' "$BLOCK_INSTALL"
drop_follow_label
seed_block_override '["GHSA-aaaa","GHSA-bbbb"]'
run_check clean MOCK_OSV_CRITICAL=GHSA-aaaa --gate install --op install
expect_rc 22 'a local recorded override covers the BLOCK without duplicate confirmation'
grep -q 'recorded on this host' "$CASE_ERR" \
  && pass 'the audit names the recorded override' || fail 'the audit names the recorded override'

prepare_case block-override-label-only
seed_followed_grant 1.0.0 "" "[\"$FOLLOW_SIGNER\"]" "$BLOCK_INSTALL"
seed_block_override '["GHSA-aaaa"]'
run_check clean MOCK_OSV_CRITICAL=GHSA-aaaa --gate install --op install
expect_rc 17 'a followed_from label without a ledger identity keeps the terminal confirm'

prepare_case block-override-followed
seed_followed_grant 1.0.0 "$(follow_ledger '["fixture@1.0.0"]' "$FOLLOW_SIGNER")" "[\"$FOLLOW_SIGNER\"]" "$BLOCK_INSTALL"
seed_block_override '["GHSA-aaaa"]'
ledger_block_override '["GHSA-aaaa"]'
run_check clean MOCK_OSV_CRITICAL=GHSA-aaaa --gate install --op install
expect_rc 16 'a followed override installs the accepted BLOCK unattended'
jq -e '.packages["npm:fixture"] | .verdict == "ALLOWED_VIA_FOLLOWED_GRANT"
    and (.reasons | index("covered:block_override") != null)
    and (.reasons | index("block_advisory:GHSA-aaaa") != null)' "$CASE_RUN_CONFIG/install-known.json" >/dev/null 2>&1 \
  && pass 'the followed BLOCK receipt names the accepted advisories' || fail 'the followed BLOCK receipt names the accepted advisories'
tail -n 1 "$CASE_DATA/audit/audit-log.jsonl" 2>/dev/null | jq -e '.event == "followed_grant" and .covered == "block_override"
  and .origin == "rainbow"' >/dev/null 2>&1 \
  && pass 'the verdict log records the followed BLOCK override' || fail 'the verdict log records the followed BLOCK override'

# Review r1 F1: a WARN-era followed ledger plus an override in the store that
# no verified statement bound is never unattended.
prepare_case block-override-store-only
seed_followed_grant 1.0.0 "$(follow_ledger '["fixture@1.0.0"]' "$FOLLOW_SIGNER")" "[\"$FOLLOW_SIGNER\"]" "$BLOCK_INSTALL"
seed_block_override '["GHSA-aaaa"]'
run_check clean MOCK_OSV_CRITICAL=GHSA-aaaa --gate install --op install
expect_rc 17 'an override only in the store never rides a followed ledger unattended'
prepare_case block-override-ledger-narrower
seed_followed_grant 1.0.0 "$(follow_ledger '["fixture@1.0.0"]' "$FOLLOW_SIGNER")" "[\"$FOLLOW_SIGNER\"]" "$BLOCK_INSTALL"
seed_block_override '["GHSA-aaaa","GHSA-cccc"]'
ledger_block_override '["GHSA-aaaa"]'
run_check clean MOCK_OSV_CRITICAL=GHSA-aaaa,GHSA-cccc --gate install --op install
expect_rc 17 'the followed lane covers only what the verified statement accepted'

prepare_case block-override-followed-signer-unpinned
seed_followed_grant 1.0.0 "$(follow_ledger '["fixture@1.0.0"]' "$FOLLOW_SIGNER")" '[]' "$BLOCK_INSTALL"
seed_block_override '["GHSA-aaaa"]'
run_check clean MOCK_OSV_CRITICAL=GHSA-aaaa --gate install --op install
expect_rc 17 'an unpinned signer turns a followed override into a terminal confirm'

prepare_case block-override-followed-local-entry
# Ledger lists the identity, but the entry itself is a local operator pin: the
# unattended lane needs the override to come from that origin.
seed_followed_grant 1.0.0 "$(follow_ledger '["fixture@1.0.0"]' "$FOLLOW_SIGNER")" "[\"$FOLLOW_SIGNER\"]" "$BLOCK_INSTALL"
drop_follow_label
seed_block_override '["GHSA-aaaa"]'
ledger_block_override '["GHSA-aaaa"]'
run_check clean MOCK_OSV_CRITICAL=GHSA-aaaa --gate install --op install
expect_rc 22 'a local override uses local authority, never a WARN-era followed identity'

prepare_case block-override-new-advisory
seed_followed_grant 1.0.0 "$(follow_ledger '["fixture@1.0.0"]' "$FOLLOW_SIGNER")" "[\"$FOLLOW_SIGNER\"]" "$BLOCK_INSTALL"
seed_block_override '["GHSA-aaaa"]'
run_check clean MOCK_OSV_CRITICAL=GHSA-aaaa,GHSA-cccc --gate install --op install
expect_rc 20 'a blocking advisory outside the accepted set asks again'

prepare_case block-override-other-version
seed_followed_grant 2.0.0 "$(follow_ledger '["fixture@2.0.0"]' "$FOLLOW_SIGNER")" "[\"$FOLLOW_SIGNER\"]" "$BLOCK_INSTALL"
seed_block_override '["GHSA-aaaa"]'
run_check clean MOCK_OSV_CRITICAL=GHSA-aaaa --gate install --op install
expect_rc 20 'an override recorded for another version does not cover this one'

prepare_case block-override-malware
seed_followed_grant 1.0.0 "$(follow_ledger '["fixture@1.0.0"]' "$FOLLOW_SIGNER")" "[\"$FOLLOW_SIGNER\"]" "$BLOCK_INSTALL"
seed_block_override '["GHSA-aaaa"]'
run_check malware MOCK_OSV_CRITICAL=GHSA-aaaa --gate install --op install
expect_rc 20 'a recorded override never covers a malware BLOCK'
expect_json '.block.class == "malware" and .block.advisories == []' 'a malware BLOCK names no overridable advisories'

prepare_case block-grant-without-override
seed_followed_grant 1.0.0 "$(follow_ledger '["fixture@1.0.0"]' "$FOLLOW_SIGNER")" "[\"$FOLLOW_SIGNER\"]" "$BLOCK_INSTALL"
run_check clean MOCK_OSV_CRITICAL=GHSA-aaaa --gate install --op install
expect_rc 20 'a followed grant without an override never clears an advisory BLOCK'

# --- required-version derivation is deny-by-default (Fibery #106, review F1) --
# The host-allow required set must treat EVERY non per-version cause as
# aggregate — requiring the whole resolved set — so a primary-only pin can never
# clear a ranged op. Only osv_affecting is per-version. An aggregate cause that
# coexists with a version-specific osv_affecting must NOT let $osv_versions
# narrow the set back to the affected version alone. Driven directly against the
# derivation helper (the review's reproduction), sourcing is guarded so no main
# runs.
derive_required() {
  local causes="$1"
  (
    set -- --version
    source "$SAFE_AUDIT" >/dev/null 2>&1
    host_allow_required_versions_json \
      '[{"version":"1.0.0","classification":{"affecting":[{"id":"CVE-x"}]}},{"version":"2.0.0","classification":{"affecting":[]}}]' \
      "$causes" "1.0.0" '["1.0.0","2.0.0"]' | jq -c 'sort'
  )
}
derive_check() {
  local label="$1" causes="$2" expect="$3" got
  got=$(derive_required "$causes")
  if [[ "$got" == "$expect" ]]; then pass "$label"; else fail "$label (got $got, want $expect)"; fi
}
derive_check 'aggregate socket_disabled + osv_affecting requires the whole ranged set' \
  '["socket_disabled","osv_affecting"]' '["1.0.0","2.0.0"]'
derive_check 'aggregate blocklist_unreadable + osv_affecting requires the whole ranged set' \
  '["blocklist_unreadable","osv_affecting"]' '["1.0.0","2.0.0"]'
derive_check 'an unknown/future cause is treated as aggregate (fail-closed)' \
  '["socket_some_future_cause","osv_affecting"]' '["1.0.0","2.0.0"]'
derive_check 'a plain socket WARN alone requires the whole ranged set' \
  '["socket_not_found"]' '["1.0.0","2.0.0"]'
derive_check 'pure per-version osv_affecting keeps its exact-version precision' \
  '["osv_affecting"]' '["1.0.0"]'

# ---------------------------------------------------------------------------
# The verdict engine is infrastructure, and its failures are NOT verdicts.
# Before the exit codes were split, a missing or broken engine returned 20 —
# the same code as a genuine malware BLOCK — so a broken install was
# indistinguishable from a real refusal, and during development a failed
# evidence decode did imitate one. 30 means "no verdict could be computed".
# ---------------------------------------------------------------------------
if ! safe_test_ported safe-audit; then   # the engine is another program only for the Bash
prepare_case engine-missing
NOCORE="$(safe_test_layout "$ROOT" "$CASE/nocore")"; rm -f "$NOCORE/safe-core"
CHECK_AUDIT="$NOCORE/safe-audit" run_check clean
expect_rc 30 'a missing verdict engine is infrastructure breakage, not a BLOCK'
if grep -q 'audit-infrastructure breakage, not a package finding' "$CASE_ERR"; then
  pass 'the missing-engine refusal names itself as breakage'
else
  fail 'the missing-engine refusal names itself as breakage'
fi

prepare_case engine-skewed
mkdir -p "$CASE/stub"
cat > "$CASE/stub/safe-core" <<'STUB'
#!/usr/bin/env bash
if [[ "${1:-}" == "--version" ]]; then printf '0.0.0\n'; fi
STUB
chmod +x "$CASE/stub/safe-core"
CHECK_AUDIT="$(SAFE_TEST_CORE="$CASE/stub/safe-core" safe_test_layout "$ROOT" "$CASE/skewed" --seam SAFE_VERSION)/safe-audit" run_check clean SAFE_VERSION=9.9.9
expect_rc 30 'a version-skewed verdict engine is infrastructure breakage, not a BLOCK'
if grep -q 'rerun install.sh' "$CASE_ERR"; then
  pass 'the skewed-engine refusal carries a recovery path'
else
  fail 'the skewed-engine refusal carries a recovery path'
fi
fi

# The distinction only means something if a real BLOCK still reports 20.
prepare_case engine-vs-real-block
run_check malware
expect_rc 20 'a real malware BLOCK still exits 20, distinct from infrastructure failure'

# Infra-only WARN at the INSTALL GATE is exit 11 — a missing signal the operator
# may deliberately override at the TTY, distinct from a plain WARN (10) that
# routes to host-allow. safe/AGENTS.md "Operator override is mandatory at every
# terminus" (2026-09-07). The override itself is the gate's (internal/gate); here
# we only prove the audit CLASSIFIES and SIGNALS it.
prepare_case infra-only-gate-fail
run_check fail --gate install --op install
expect_rc 11 'an infra-only WARN (Socket outage) is gate exit 11, not 10'
expect_json '.verdict == "WARN" and (.warn_causes | index("socket_error") != null)' \
  'the exit-11 case is still a WARN carrying socket_error'

prepare_case infra-only-gate-rate
run_check rate --gate install --op install
expect_rc 12 'a rate-limited Socket outage is gate exit 12'

# The split is gate-only: plain preflight of the same outage stays exit 10, so
# `safe audit package-audit` keeps its documented verdict-code contract.
prepare_case infra-only-preflight
run_check fail
expect_rc 10 'the same infra outage in plain preflight stays exit 10'

# Ticket 2126 (finding 1 / Case 5): GO_PENDING_CONFIRMED survives a subsequent
# still-pending Socket run instead of being overwritten by non-exportable GO_PENDING_SOCKET.
prepare_case t2126-pending-confirmed-survives
printf '{"install":{"cooldown_days":3,"socket":{"mode":"always","cache_ttl_days":7}}}\n' > "$CASE_RUN_CONFIG/config.json"
run_check pending MOCK_RELEASE_FRESH=1 MOCK_COOLDOWN_FIX=1 SAFE_AUDIT_SOCKET_TIMEOUT=1 SAFE_AUDIT_SOCKET_FRESH_SCAN_TIMEOUT=1 SAFE_AUDIT_RESULT_OUT="$CASE/result.json" --gate install
expect_rc 14 '2126-5: first pending-Socket run exits 14'
HOME="$CASE_HOME" SAFE_RUN_CONFIG_DIR="$CASE_RUN_CONFIG" \
  safe_test_operator_receipt_fixture "$SAFE_AUDIT" record-installed --result "$CASE/result.json" --verdict GO_PENDING_CONFIRMED --source-id implicit-default >/dev/null
before_slot="$(jq -cS '.packages["npm:fixture"] // null' "$CASE_RUN_CONFIG/install-known.json")"
before_appr="$(jq -cS '(.approvals // {}) | map_values(sort_by([.version,.source]))' "$CASE_RUN_CONFIG/install-known.json")"
run_check pending MOCK_RELEASE_FRESH=1 MOCK_COOLDOWN_FIX=1 SAFE_AUDIT_SOCKET_TIMEOUT=1 SAFE_AUDIT_SOCKET_FRESH_SCAN_TIMEOUT=1 --gate install
expect_rc 22 '2126-5: second pending-Socket run passes via local approval (exit 22)'
after_slot="$(jq -cS '.packages["npm:fixture"] // null' "$CASE_RUN_CONFIG/install-known.json")"
after_appr="$(jq -cS '(.approvals // {}) | map_values(sort_by([.version,.source]))' "$CASE_RUN_CONFIG/install-known.json")"
[[ "$after_slot" == "$before_slot" && "$after_appr" == "$before_appr" ]] \
  && pass '2126-5: GO_PENDING_CONFIRMED receipt and approvals unchanged (not overwritten by GO_PENDING_SOCKET)' \
  || fail "2126-5: slot changed from $before_slot to $after_slot"
exported_2126="$(HOME="$CASE_HOME" SAFE_RUN_CONFIG_DIR="$CASE_RUN_CONFIG" "$SAFE_RUN" host-allow export --json | jq -r '.install_allowances | map(select(.ecosystem=="npm" and .name=="fixture" and .version=="1.0.0" and .verdict=="GO_PENDING_CONFIRMED")) | length')"
[[ "$exported_2126" == "1" ]] \
  && pass '2126-5: export still carries GO_PENDING_CONFIRMED after subsequent pending run' \
  || fail "2126-5: export dropped GO_PENDING_CONFIRMED (count=$exported_2126)"

printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
