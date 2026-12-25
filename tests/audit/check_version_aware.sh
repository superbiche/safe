#!/usr/bin/env bash
# Version-aware `safe audit package-audit` suite: target-version resolution, OSV
# server-authoritative classification, pagination, install-gate mode,
# install-known recording/revocation, and the pinned (never @latest) refusal
# hints. Fully offline: curl and socket are mocked on PATH.

set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1
export SAFE_TEST_FRONT_HOME=1   # the cases set HOME per case (or per command) and stage the operator's scanners, exports and Sync directory under it: the front takes it as the home of the record (a test parameter: no program reads HOME for a root)

# #87: seeds host-allow pins in a relocated SAFE_RUN_CONFIG_DIR for hermeticity;
# bless it as authoritative so the trust-redirect guard is a no-op here (the
# guard itself is covered by tests/run/trust_store_redirect.sh).
export SAFE_RUN_TRUST_OVERRIDE=1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

PASS_COUNT=0
FAIL_COUNT=0

pass() { printf 'ok - %s\n' "$*"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { printf 'not ok - %s\n' "$*" >&2; FAIL_COUNT=$((FAIL_COUNT + 1)); }

TEST_ROOT="$(mktemp -d)"
safe_test_compose_exit_trap "rm -rf \"\$TEST_ROOT\""

# safe-audit decides via safe-core, which it finds beside itself (and nowhere else): lay out a copy of the components with the core built from the
# working tree beside them, and run those.
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$TEST_ROOT/safe-core" || exit 1
mkdir -p "$TEST_ROOT/mockbin"
MOCKBIN="$TEST_ROOT/mockbin"   # the layout looks for its tools here first (the programs read no PATH of the caller's)
LAYOUT="$(safe_test_layout "$ROOT" "$TEST_ROOT/layout" --tools-dir "$MOCKBIN" --probe-dir "$MOCKBIN" --floor 1)"
SAFE_AUDIT="$(safe_test_front "$LAYOUT")/safe-audit"
SAFE_RUN="$(safe_test_front "$LAYOUT")/safe-run"


# Different projects share a single receipt store. Throw away no other
# writer's answer when publishing a replacement, including a revocation.
parallel_install_writes() (
  local layout i pid
  local -a pids=()
  layout=$(safe_test_layout "$ROOT" "$TEST_ROOT/parallel" --strict-env --roots-under "$TEST_ROOT/parallel-roots")
  set -- --no-init --version
  source "$layout/safe-audit" >/dev/null
  safe_scratch_ensure() { TMPDIR="$SAFE_TEST_ROOT/tmp"; }
  mkdir -p "$RUN_STORE_DIR"
  printf '%s\n' '{"packages":{"npm:removed":{"version":"1.0.0"}},"extra":7}' >"$INSTALL_KNOWN_FILE"
  for i in {1..10}; do
    mark_install_known npm "peer$i" 1.0.0 GO '[]' "" & pids+=("$!")
    record_local_install_approval npm "peer$i" 1.0.0 & pids+=("$!")
  done
  revoke_checked_install npm removed 1.0.0 & pids+=("$!")
  for pid in "${pids[@]}"; do wait "$pid" || exit 1; done
  jq -e '.extra == 7 and .packages["npm:removed"] == null and
         (.packages | length) == 10 and (.approvals | length) == 10' "$INSTALL_KNOWN_FILE" >/dev/null
)
if ! safe_test_ported safe-audit; then   # internal/pkgaudit has these cases for the Go
  parallel_install_writes
  pass "parallel receipts, approvals and revocation survive one another"
fi

# --- mock curl ---------------------------------------------------------------
# Registry requests serve MOCK_REGISTRY_FIXTURE (fail with MOCK_REGISTRY_STATUS).
# OSV requests are version-aware: when the posted body carries a version equal
# to MOCK_OSV_MATCH_VERSION the fixture is served, otherwise an empty vulns
# page — mirroring the real server-side matching of /v1/query. Package-only
# queries (no version in body) always get the fixture. MOCK_OSV_PAGES=<dir>
# serves <dir>/page1.json, page2.json… per call instead (pagination tests).
cat > "$MOCKBIN/curl" <<'MOCK'
#!/usr/bin/env bash
url=""
outfile=""
data=""
args=("$@")
i=0
while (( i < ${#args[@]} )); do
  a="${args[$i]}"
  case "$a" in
    -H|--max-time) i=$((i + 2)); continue ;;
    -d) data="${args[$((i + 1))]}"; i=$((i + 2)); continue ;;
    -o) outfile="${args[$((i + 1))]}"; i=$((i + 2)); continue ;;
    http*://*) url="$a" ;;
  esac
  i=$((i + 1))
done
emit() {
  if [[ -n "$outfile" ]]; then cat > "$outfile"; else cat; fi
}
case "$url" in
  *api.osv.dev*)
    [[ "${MOCK_OSV_STATUS:-0}" == "0" ]] || exit 22
    if [[ -n "${MOCK_OSV_PAGES:-}" ]]; then
      count_file="${MOCK_OSV_PAGES}/.count"
      count=$(( $(cat "$count_file" 2>/dev/null || echo 0) + 1 ))
      printf '%s' "$count" > "$count_file"
      cat "${MOCK_OSV_PAGES}/page${count}.json" | emit
      exit 0
    fi
    body_version=$(printf '%s' "$data" | sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
    if [[ -z "$body_version" || "$body_version" == "${MOCK_OSV_MATCH_VERSION:-}" ]]; then
      cat "${MOCK_OSV_FIXTURE:?}" | emit
    else
      printf '{"vulns": []}' | emit
    fi
    ;;
  # the KEV catalog the severity ladder reads (ticket 2331) is not a registry: no catalog here (the band is then the most severe of every source)
  *www.cisa.gov/*|*/safe-test-kev-closed.json) exit 22 ;;
  *)
    [[ "${MOCK_REGISTRY_STATUS:-0}" == "0" ]] || exit 22
    printf '%s\n' "$url" >> "${MOCK_REGISTRY_URL_LOG:-/dev/null}"
    cat "${MOCK_REGISTRY_FIXTURE:?}" | emit
    ;;
esac
exit 0
MOCK
chmod +x "$MOCKBIN/curl"

# --- mock socket CLI ---------------------------------------------------------
cat > "$MOCKBIN/socket" <<'MOCK'
#!/usr/bin/env bash
[[ -n "${MOCK_SOCKET_ARGS_LOG:-}" ]] && printf '%s\n' "$*" >> "$MOCK_SOCKET_ARGS_LOG"
success_envelope() {
  local score="$1"
  printf '{"ok":true,"data":{"purl":"pkg:npm/fixture@1.0.0","self":{"alerts":[],"capabilities":[],"purl":"pkg:npm/fixture@1.0.0","score":{"overall":%s,"supplyChain":95,"quality":95,"maintenance":95,"vulnerability":95,"license":95}},"transitively":{"dependencyCount":0,"alerts":[],"score":{"overall":100}}}}\n' "$score"
}
case "${MOCK_SOCKET_MODE:-ok}" in
  ok) success_envelope 95; exit 0 ;;
  low) success_envelope 40; exit 0 ;;
  malware) printf '{"ok":true,"data":{"purl":"pkg:npm/brace-expansion@2.1.4","self":{"alerts":[{"name":"malware","severity":"critical","category":"supplyChainRisk","example":"npm/brace-expansion@2.1.4"}],"capabilities":[],"purl":"pkg:npm/brace-expansion@2.1.4","score":{"overall":95,"supplyChain":95,"quality":95,"maintenance":95,"vulnerability":95,"license":95}},"transitively":{"dependencyCount":0,"alerts":[],"score":{"overall":100}}}}\n'; exit 0 ;;
  auth) printf '{"message":"Unauthorized","cause":"401 Unauthorized"}\n'; exit 1 ;;
  # First call: auth failure (triggers the vault-injected retry); retry: ok.
  auth-then-ok)
    if [[ -e "${MOCK_SOCKET_STATE:?}" ]]; then
      success_envelope 95
      exit 0
    fi
    : > "${MOCK_SOCKET_STATE}"
    printf '{"message":"Unauthorized","cause":"401 Unauthorized"}\n'
    exit 1 ;;
  rate) printf '{"message":"Too Many Requests","cause":"429"}\n'; exit 1 ;;
  not-found) printf '{"ok":false,"message":"Socket API error","cause":"Not Found (404)","data":{"code":404}}\n'; exit 1 ;;
  hang) sleep 300; exit 0 ;;
  # First call: auth failure (triggers the vault-injected retry); the
  # retry then hangs. State lives in a per-case file.
  auth-then-hang)
    if [[ -e "${MOCK_SOCKET_STATE:?}" ]]; then
      sleep 300
      exit 0
    fi
    : > "${MOCK_SOCKET_STATE}"
    printf '{"message":"Unauthorized","cause":"401 Unauthorized"}\n'
    exit 1 ;;
  *) exit 1 ;;
esac
MOCK
chmod +x "$MOCKBIN/socket"

FIXTURES="$TEST_ROOT/fixtures"
mkdir -p "$FIXTURES"

# brace-expansion-like packument: 1.x line, 2.x line (tip 2.1.4), latest 5.0.1
cat > "$FIXTURES/packument.json" <<'JSON'
{
  "dist-tags": {"latest": "5.0.1", "beta": "2.1.3", "next": "6.0.0-rc.1"},
  "versions": {
    "1.1.11": {}, "1.1.12": {},
    "2.0.0": {}, "2.0.1": {}, "2.1.3": {}, "2.1.4": {},
    "3.0.0-rc.1": {},
    "4.0.0": {}, "5.0.0": {}, "5.0.1": {}
  }
}
JSON

# npm latest-tag preference: latest=1.2.0 satisfies ^1.0.0 although 1.3.0 exists
cat > "$FIXTURES/packument-latestpref.json" <<'JSON'
{
  "dist-tags": {"latest": "1.2.0"},
  "versions": {"1.1.0": {}, "1.2.0": {}, "1.3.0": {}}
}
JSON

cat > "$FIXTURES/crates.json" <<'JSON'
{"crate": {"max_stable_version": "14.1.1", "newest_version": "14.1.1"}}
JSON

cat > "$FIXTURES/packagist.json" <<'JSON'
{"packages": {"vendor/pkg": [{"version": "2.5.0"}, {"version": "2.4.0"}]}}
JSON

osv_fixture_empty() {
  printf '{"vulns": []}' > "$FIXTURES/osv-empty.json"
  printf '%s' "$FIXTURES/osv-empty.json"
}

#  - GHSA-AFFECTS-MOD: moderate, matched by the server for the queried version
osv_fixture_affecting_moderate() {
  cat > "$FIXTURES/osv-affect-mod.json" <<'JSON'
{"vulns": [
  {"id": "GHSA-AFFECTS-MOD", "database_specific": {"severity": "MODERATE"},
   "affected": [{"package": {"ecosystem": "npm", "name": "brace-expansion"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "2.0.0"}, {"fixed": "2.9.9"}]}]}]}
]}
JSON
  printf '%s' "$FIXTURES/osv-affect-mod.json"
}

osv_fixture_affecting_high() {
  cat > "$FIXTURES/osv-affect-high.json" <<'JSON'
{"vulns": [
  {"id": "GHSA-AFFECTS-HIGH", "database_specific": {"severity": "HIGH"},
   "affected": [{"package": {"ecosystem": "npm", "name": "brace-expansion"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "2.0.0"}, {"fixed": "2.9.9"}]}]}]}
]}
JSON
  printf '%s' "$FIXTURES/osv-affect-high.json"
}

osv_fixture_affecting_critical() {
  cat > "$FIXTURES/osv-affect-crit.json" <<'JSON'
{"vulns": [
  {"id": "GHSA-AFFECTS-CRIT", "database_specific": {"severity": "critical"},
   "affected": [{"package": {"ecosystem": "npm", "name": "brace-expansion"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]}
]}
JSON
  printf '%s' "$FIXTURES/osv-affect-crit.json"
}

# Server-matched advisory whose LOCAL range data claims the version is fixed —
# the exact-query server hit must win (review finding 1: the local comparator
# must never downgrade a version-scoped result to GO).
osv_fixture_server_hit_local_miss() {
  cat > "$FIXTURES/osv-server-hit.json" <<'JSON'
{"vulns": [
  {"id": "GHSA-SERVER-HIT", "database_specific": {"severity": "HIGH"},
   "affected": [{"package": {"ecosystem": "npm", "name": "brace-expansion"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0-alpha.2"}, {"fixed": "1.0.0"}]}]}]}
]}
JSON
  printf '%s' "$FIXTURES/osv-server-hit.json"
}

osv_fixture_git_only() {
  cat > "$FIXTURES/osv-git-only.json" <<'JSON'
{"vulns": [
  {"id": "GHSA-GIT-ONLY", "database_specific": {"severity": "HIGH"},
   "affected": [{"package": {"ecosystem": "npm", "name": "brace-expansion"},
     "ranges": [{"type": "GIT", "repo": "https://example.invalid/r", "events": [{"introduced": "abc123"}]}]}]}
]}
JSON
  printf '%s' "$FIXTURES/osv-git-only.json"
}

# No database_specific.severity; only a standard CVSS v3 vector (9.8 critical).
osv_fixture_cvss_critical() {
  cat > "$FIXTURES/osv-cvss-crit.json" <<'JSON'
{"vulns": [
  {"id": "GHSA-CVSS-ONLY",
   "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
   "affected": [{"package": {"ecosystem": "npm", "name": "brace-expansion"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]}
]}
JSON
  printf '%s' "$FIXTURES/osv-cvss-crit.json"
}

osv_fixture_cvss4_critical() {
  cat > "$FIXTURES/osv-cvss4-crit.json" <<'JSON'
{"vulns": [
  {"id": "GHSA-CVSS4-CRITICAL",
   "severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"}],
   "affected": [{"package": {"ecosystem": "npm", "name": "brace-expansion"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]}
]}
JSON
  printf '%s' "$FIXTURES/osv-cvss4-crit.json"
}

osv_fixture_cvss4_moderate() {
  cat > "$FIXTURES/osv-cvss4-moderate.json" <<'JSON'
{"vulns": [
  {"id": "GHSA-CVSS4-MODERATE",
   "severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N"}],
   "affected": [{"package": {"ecosystem": "npm", "name": "brace-expansion"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]}
]}
JSON
  printf '%s' "$FIXTURES/osv-cvss4-moderate.json"
}

osv_fixture_cvss4_malformed() {
  cat > "$FIXTURES/osv-cvss4-malformed.json" <<'JSON'
{"vulns": [
  {"id": "GHSA-CVSS4-MALFORMED",
   "severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H"}],
   "affected": [{"package": {"ecosystem": "npm", "name": "brace-expansion"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]}
]}
JSON
  printf '%s' "$FIXTURES/osv-cvss4-malformed.json"
}

# Live MAL-* shape (e.g. MAL-2025-20690 on flatmap-stream@0.1.1): no severity
# array, no database_specific.severity — nothing the CVSS ladder can rank.
osv_fixture_malware() {
  cat > "$FIXTURES/osv-malware.json" <<'JSON'
{"vulns": [
  {"id": "MAL-2026-99999",
   "summary": "Malicious code in brace-expansion (npm)",
   "affected": [{"package": {"ecosystem": "npm", "name": "brace-expansion"},
     "versions": ["2.1.4"]}]}
]}
JSON
  printf '%s' "$FIXTURES/osv-malware.json"
}

CASE_DIR=""
CASE_RUN_CONFIG=""
CASE_HOME=""
CASE_PROJECT=""
CASE_CHECKS_DIR=""

prepare_case() {
  local name="$1"
  CASE_DIR="$TEST_ROOT/case-$name"
  CASE_RUN_CONFIG="$CASE_DIR/run-config"
  CASE_HOME="$CASE_DIR/home"
  CASE_PROJECT="$CASE_DIR/project"
  CASE_CHECKS_DIR="$CASE_DIR/audit-data/checks"
  mkdir -p "$CASE_RUN_CONFIG" "$CASE_HOME" "$CASE_PROJECT" "$CASE_DIR/audit-config" "$CASE_DIR/audit-data"
  # 2026-09-22 scope ruling: this suite exercises gate/verdict/receipt
  # mechanics, not the fresh-window consent flow (which has its own cases at
  # the bottom), so the behavioral tier runs in mode "always" by default —
  # today's unconditional-call semantics. The fixtures carry no publish
  # timestamps, so under mode auto every check would land in the fail-closed
  # unknown-age consent branch instead of reaching the tier.
  printf '{"install": {"socket": {"mode": "always"}}}\n' > "$CASE_RUN_CONFIG/config.json"
}

# run_check <mock env assignments...> -- <check args...>
run_check() {
  local -a envs=() lead=()
  while [[ "$1" != "--" ]]; do
    # the gate's channels to the auditor are leading ARGUMENTS (ticket 1682, B3), not variables
    case "$1" in
      SAFE_AUDIT_RESULT_OUT=*) lead+=(--result-out "${1#*=}") ;;
      SAFE_AUDIT_SOCKET_CONSENT=granted) lead+=(--socket-consent) ;;
      SAFE_AUDIT_ARTIFACT_LOCKFILE=*) lead+=(--artifact-lockfile "${1#*=}") ;;
      *) envs+=("$1") ;;
    esac
    shift
  done
  shift
  OUT_FILE="$CASE_DIR/stdout.log"
  ERR_FILE="$CASE_DIR/stderr.log"
  set +e
  (
    cd "$CASE_PROJECT" || exit 99
    env \
      HOME="$CASE_HOME" \
      PATH="$MOCKBIN:/usr/bin:/bin" \
      SAFE_RUN_CONFIG_DIR="$CASE_RUN_CONFIG" \
      SAFE_AUDIT_CONFIG_DIR="$CASE_DIR/audit-config" \
      SAFE_AUDIT_DATA_DIR="$CASE_DIR/audit-data" \
      SAFE_AUDIT_SOCKET_CACHE_DIR="$CASE_DIR/socket-cache" \
      ${envs[@]+"${envs[@]}"} \
      "$SAFE_AUDIT" ${lead[@]+"${lead[@]}"} package-audit "$@"
  ) > "$OUT_FILE" 2> "$ERR_FILE"
  STATUS=$?
  set -e
}

expect_status() {
  local expected="$1" label="$2"
  if [[ "$STATUS" -ne "$expected" ]]; then
    printf 'expected exit %s, got %s\nstdout:\n%s\nstderr:\n%s\n' \
      "$expected" "$STATUS" "$(cat "$OUT_FILE")" "$(cat "$ERR_FILE")" >&2
    fail "$label"
    return 1
  fi
  return 0
}

expect_grep() {
  local file="$1" pattern="$2" label="$3"
  if ! grep -qE "$pattern" "$file"; then
    printf 'pattern not found: %s\nin:\n%s\n' "$pattern" "$(cat "$file")" >&2
    fail "$label"
    return 1
  fi
  return 0
}

expect_no_grep() {
  local file="$1" pattern="$2" label="$3"
  if grep -qE "$pattern" "$file"; then
    printf 'forbidden pattern found: %s\nin:\n%s\n' "$pattern" "$(cat "$file")" >&2
    fail "$label"
    return 1
  fi
  return 0
}

# A dedicated layout has no host grants and no interactive terminal.
# Its public key belongs to a 32-byte all-zero test seed, only in scratch.
last_install_publishes() (
  local layout host state dir sync word
  layout=$(safe_test_layout "$ROOT" "$TEST_ROOT/origin" --strict-env --roots-under "$TEST_ROOT/origin-roots")
  state="$(safe_test_root "$layout" data)/run"
  sync="$(safe_test_root "$layout" home)/Sync/state/safe"
  dir="$(safe_test_root "$layout" config)/run"
  [[ "$state" == "$TEST_ROOT/"* && "$sync" == "$TEST_ROOT/"* && "$dir" == "$TEST_ROOT/"* ]]
  mkdir -p "$state" "$sync" "$dir"
  host=$(hostname -s)
  jq -cn --arg h "$host" '{($h):"O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik="}' > "$dir/install-peers.json"
  head -c 32 /dev/zero > "$state/install-identity"
  chmod 600 "$state/install-identity"
  set -- --no-init --version
  source "$layout/safe-audit" >/dev/null
  [[ "$RUN_STORE_DIR" == "$dir" ]]
  local statement="$sync/install-decisions.$host.json"
  {
    mark_install_known npm rulesync 50.0.0 GO '[]' ""
    jq -e '(.payload|@base64d|fromjson).decisions[0].version=="50.0.0"' "$statement" >/dev/null
    mark_install_known npm rulesync 52.0.0 GO '[]' ""
    jq -e '(.payload|@base64d|fromjson).decisions | any(.name=="rulesync" and .version=="52.0.0")' "$statement" >/dev/null
    jq -e '(.payload|@base64d|fromjson).decisions | length==2' "$statement" >/dev/null
    [[ ! -e "$dir/host-allow.json" && $(stat -c %a "$statement") == 600 ]]
    revoke_checked_install npm rulesync 50.0.0
    jq -e '(.payload|@base64d|fromjson).decisions | length==1 and .[0].version=="52.0.0"' "$statement" >/dev/null
    revoke_checked_install npm rulesync 52.0.0
    jq -e '(.payload|@base64d|fromjson).decisions | all(.version!="52.0.0")' "$statement" >/dev/null
    # Several prompts may refer to a single artifact. Later answers must
    # retain exactly the accepted advisory IDs, without widening scope.
    record_local_install_approval npm root 1.0.0 BLOCK_TTY_OVERRIDE '["GHSA-2"]'
    record_local_install_approval npm root 1.0.0 TOLERATED_WARN_TTY_OVERRIDE
    record_local_install_approval npm root 1.0.0 BLOCK_TTY_OVERRIDE '["GHSA-1"]'
    record_local_install_approval npm root 1.0.0 SOCKET_RATE_LIMIT_COMMAND_OVERRIDE
    record_local_install_approval npm root 1.0.0 INFRA_TTY_OVERRIDE
    record_local_install_approval npm root 2.0.0 SOCKET_RATE_LIMIT_COMMAND_OVERRIDE
    record_local_install_approval npm unnamed 1.0.0 TOLERATED_WARN_TTY_OVERRIDE '[]' closure '{"advisories":["GHSA-4"],"wait":false}'
    record_local_install_approval npm child 1.0.0 BLOCK_TTY_OVERRIDE '["GHSA-3"]' closure
    record_local_install_approval npm child 1.0.0 TOLERATED_WARN_TTY_OVERRIDE '[]' closure '{"advisories":["GHSA-5"],"wait":false}'
    record_local_install_approval npm child 1.0.0 TOLERATED_WARN_TTY_OVERRIDE '[]' closure '{"advisories":[],"wait":true}'
    jq -e '(.payload|@base64d|fromjson).decisions | length==4 and
      any(.name=="root" and .version=="1.0.0" and .advisories==["GHSA-1","GHSA-2"] and (.closure|not)) and
      any(.name=="child" and .closure and .closure_block and .advisories==["GHSA-3"]) and
      any(.name=="child" and .closure and (.closure_block|not) and .wait and .advisories==["GHSA-5"]) and
      any(.name=="unnamed" and .closure and (.closure_block|not) and .advisories==["GHSA-4"])' "$statement" >/dev/null
    record_local_install_approval npm child 1.0.0 GO_SOCKET_CONFIRMED
    jq -e '(.payload|@base64d|fromjson).decisions | map(select(.name=="child")) | length==3 and
      any((.closure|not) and (.advisories==null)) and any(.closure_block and .advisories==["GHSA-3"])' "$statement" >/dev/null
    record_local_install_approval npm overflow 1.0.0 BLOCK_TTY_OVERRIDE "$(jq -cn '[range(65)|tostring]')" closure 2>"$state/limit"
    grep -q 'sharing limits' "$state/limit"
    jq -e '(.payload|@base64d|fromjson).decisions | all(.name!="overflow")' "$statement" >/dev/null
    read -r word
    [[ $word == caller ]]
  } <<<caller
  # Losing publication confirmation never repeats the local receipt write.
  printf '#!/bin/bash\necho called >>"%s/calls"\nprintf "safe-install-decisions/1\\0publish\\0end\\0"\nexit 3\n' "$state" > "$layout/late"
  chmod 700 "$layout/late"
  CORE_EXE="$layout/late"
  mark_install_known npm late 1.0.0 GO '[]' "" 2>"$state/diag"
  grep -q 'sharing unconfirmed' "$state/diag"
  [[ $(<"$state/calls") == called ]]
  jq -e '.packages["npm:late"].times_used==1' "$INSTALL_KNOWN_FILE" >/dev/null
)
if ! safe_test_ported safe-audit; then
  last_install_publishes
  pass "the final receipt publishes without a host edit, and late publication failures never retry"
fi

# A fixed public test vector for a peer, with no host pin or GPG ledger.
# The same signature covers one exact npm version on both install paths.
prepare_case install-peer
sync_dir="$CASE_HOME/Sync/state/safe"
mkdir -p "$sync_dir"
printf '%s\n' '{"fixture-peer":"O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik="}' > "$CASE_RUN_CONFIG/install-peers.json"
printf '%s\n' '{"payload":"eyJzY2hlbWEiOiJzYWZlLWluc3RhbGwtZGVjaXNpb25zLzEiLCJvcmlnaW4iOiJmaXh0dXJlLXBlZXIiLCJnZW5lcmF0aW9uIjoxLCJkZWNpc2lvbnMiOlt7ImVjb3N5c3RlbSI6Im5wbSIsIm5hbWUiOiJicmFjZS1leHBhbnNpb24iLCJ2ZXJzaW9uIjoiMi4xLjQifV19","signature":"GuMmVaxDcQTZNBQQo0W25t/tpDtSWwy86UA5Kroyb2d8ycKoIW1vj5GKeTHf9COtyNobSQotQFHlfDTknh2zAA=="}' > "$sync_dir/install-decisions.fixture-peer.json"
peer_check() {
  run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$1" \
    MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok -- brace-expansion@2.1.4 --ecosystem npm --gate install
}
peer_check "$(osv_fixture_affecting_high)"
expect_status 21 "a verified peer covers an exact install without a host grant" && pass "exact peer install without host authority"
jq -e '.packages["npm:brace-expansion"].verdict == "ALLOWED_VIA_FOLLOWED_INSTALL"' "$CASE_RUN_CONFIG/install-known.json" >/dev/null
[[ ! -e "$CASE_RUN_CONFIG/host-allow.json" && ! -e "$CASE_RUN_CONFIG/follow-state.json" ]]
peer_check "$(osv_fixture_affecting_critical)"
expect_status 20 "an install decision never clears a BLOCK" && pass "peer install keeps BLOCK"
printf '%s\n' '{"payload":"eyJzY2hlbWEiOiJzYWZlLWluc3RhbGwtZGVjaXNpb25zLzEiLCJvcmlnaW4iOiJmaXh0dXJlLXBlZXIiLCJnZW5lcmF0aW9uIjoyLCJkZWNpc2lvbnMiOlt7ImVjb3N5c3RlbSI6Im5wbSIsIm5hbWUiOiJicmFjZS1leHBhbnNpb24iLCJ2ZXJzaW9uIjoiMi4xLjQiLCJhZHZpc29yaWVzIjpbIkdIU0EtQUZGRUNUUy1DUklUIl19XX0=","signature":"nz5rULBOe/tWLbFwJhTCGj02ZSW326+TbgSXGl14NgNJnKec/blebcI+QXv/AHHgDIpiYzS140a3h7amXmegAw=="}' > "$sync_dir/install-decisions.fixture-peer.json"
peer_check "$(osv_fixture_affecting_critical)"
expect_status 21 "a matching accepted advisory installs without a new prompt" && pass "exact advisory override"
sed 's/GHSA-AFFECTS-CRIT/GHSA-NEW-CRIT/g' "$(osv_fixture_affecting_critical)" > "$FIXTURES/new-critical.json"
peer_check "$FIXTURES/new-critical.json"
expect_status 20 "another advisory still blocks" && pass "new advisory stays blocked"
peer_check "$(osv_fixture_malware)"
expect_status 20 "a peer cannot clear malware" && pass "peer install keeps malware enforcement"
peer_lane() {
  HOME="$CASE_HOME" SAFE_RUN_CONFIG_DIR="$CASE_RUN_CONFIG" SAFE_AUDIT_CONFIG_DIR="$CASE_DIR/audit-config" \
    SAFE_AUDIT_DATA_DIR="$CASE_DIR/audit-data" SAFE_AUDIT_SOCKET_CACHE_DIR="$CASE_DIR/socket-cache" \
    "$SAFE_AUDIT" lane-acceptances <<'JSON'
{"candidates":[{"name":"brace-expansion","version":"2.1.4","host":"registry.npmjs.org","blocking_advisories":[]},{"name":"brace-expansion","version":"2.1.5","host":"registry.npmjs.org","blocking_advisories":[]},{"name":"brace-expansion","version":"2.1.4","host":"private.invalid","blocking_advisories":[]}]}
JSON
}
peer_lane | jq -e '(.acceptances|length)==1 and .acceptances[0].kind=="followed_install_allowance" and .acceptances[0].version=="2.1.4" and .acceptances[0].host=="registry.npmjs.org"' >/dev/null
pass "project peer decisions bind the exact public artifact"
printf '{}\n' > "$CASE_RUN_CONFIG/install-peers.json"
peer_lane | jq -e '.acceptances==[]' >/dev/null
peer_check "$(osv_fixture_affecting_high)"
expect_status 10 "removing a peer immediately withdraws its decisions" && pass "peer removal withdraws a prior decision"

# ---------------------------------------------------------------------------
# 1. Exact clean version (server returns nothing), socket ok -> GO + record
# ---------------------------------------------------------------------------
prepare_case exact-clean
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 0 "exact clean version gates GO"; then
  pass "exact clean version gates GO"
fi
if jq -e '.packages["npm:brace-expansion"] | .version == "2.1.4" and .verdict == "GO"' \
  "$CASE_RUN_CONFIG/install-known.json" >/dev/null 2>&1; then
  pass "install-known entry recorded with pinned version"
else
  cat "$CASE_RUN_CONFIG/install-known.json" 2>/dev/null >&2 || true
  fail "install-known entry recorded with pinned version"
fi

# ---------------------------------------------------------------------------
# 2. npm update shape: unversioned + --op update resolves in-range (2.1.4)
# ---------------------------------------------------------------------------
prepare_case update-in-range
printf '{"dependencies": {"brace-expansion": "^2.0.0"}}\n' > "$CASE_PROJECT/package.json"
cat > "$CASE_PROJECT/package-lock.json" <<'JSON'
{"packages": {"node_modules/minimatch": {"dependencies": {"brace-expansion": "^2.0.1"}}}}
JSON
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion --ecosystem npm --op update --gate install
if expect_status 0 "update op resolves in-range and gates GO"; then
  pass "update op resolves in-range and gates GO"
fi
if expect_grep "$OUT_FILE" 'Resolved:.*2\.1\.4' "resolved line shows the in-range target"; then
  pass "resolved line shows the in-range target"
fi
if expect_no_grep "$OUT_FILE" '5\.0\.1' "dist-tag latest is not the audited version on update"; then
  pass "dist-tag latest is not the audited version on update"
fi
receipt="$CASE_CHECKS_DIR/$(date +%F)-brace-expansion-2.1.4.json"
if [[ -f "$receipt" ]] && jq -e '.resolution.method == "project-range" and .resolved_versions == ["2.1.4"]' "$receipt" >/dev/null; then
  pass "receipt records resolution evidence"
else
  ls "$CASE_CHECKS_DIR" >&2 || true
  fail "receipt records resolution evidence"
fi

# ---------------------------------------------------------------------------
# 3. Server hit whose local ranges disagree must stay affecting (finding 1)
# ---------------------------------------------------------------------------
prepare_case server-hit-wins
fixture="$(osv_fixture_server_hit_local_miss)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_OSV_MATCH_VERSION=2.1.4 \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 10 "version-scoped server hit is authoritative over local ranges"; then
  pass "version-scoped server hit is authoritative over local ranges"
fi

# ---------------------------------------------------------------------------
# 4. Critical advisory affecting the resolved version -> BLOCK (gate exit 20)
# ---------------------------------------------------------------------------
prepare_case affect-critical
fixture="$(osv_fixture_affecting_critical)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_OSV_MATCH_VERSION=2.1.4 \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 20 "critical advisory on resolved version blocks"; then
  pass "critical advisory on resolved version blocks"
fi

# ---------------------------------------------------------------------------
# 5. Standard CVSS v3 critical with no database_specific -> still BLOCK
# ---------------------------------------------------------------------------
prepare_case cvss-critical
fixture="$(osv_fixture_cvss_critical)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_OSV_MATCH_VERSION=2.1.4 \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 20 "standard CVSS v3 critical blocks without database_specific"; then
  pass "standard CVSS v3 critical blocks without database_specific"
fi

# ---------------------------------------------------------------------------
# 5a. Standard CVSS v4 critical with no qualitative label -> BLOCK
# ---------------------------------------------------------------------------
prepare_case cvss4-critical
fixture="$(osv_fixture_cvss4_critical)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_OSV_MATCH_VERSION=2.1.4 \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 20 "standard CVSS v4 critical blocks without a qualitative label"; then
  pass "standard CVSS v4 critical blocks without a qualitative label"
fi

# ---------------------------------------------------------------------------
# 5b. Standard CVSS v4 moderate with no qualitative label -> INFO, not gating
# (below-high advisories inform — operator ruling 2026-10-12). The band
# derivation is still the point: a misread band would block or warn.
# ---------------------------------------------------------------------------
prepare_case cvss4-moderate
fixture="$(osv_fixture_cvss4_moderate)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_OSV_MATCH_VERSION=2.1.4 \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 0 "standard CVSS v4 moderate informs without gating (2026-10-12)"; then
  pass "standard CVSS v4 moderate informs without gating (2026-10-12)"
fi
if expect_grep "$OUT_FILE" 'INFO.*GHSA-CVSS4-MODERATE \(moderate\)' "CVSS v4 moderate is named at moderate severity"; then
  pass "CVSS v4 moderate is named at moderate severity"
fi

# ---------------------------------------------------------------------------
# 5c. A malformed CVSS v4 vector retains the high WARN floor
# ---------------------------------------------------------------------------
prepare_case cvss4-malformed
fixture="$(osv_fixture_cvss4_malformed)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_OSV_MATCH_VERSION=2.1.4 \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 10 "malformed CVSS v4 vector retains the high floor"; then
  pass "malformed CVSS v4 vector retains the high floor"
fi

# ---------------------------------------------------------------------------
# 6a. Affecting moderate -> GO: below-high advisories inform, never gate
# (operator ruling 2026-10-12). The advisory is still named in the output.
# ---------------------------------------------------------------------------
prepare_case affect-moderate
fixture="$(osv_fixture_affecting_moderate)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_OSV_MATCH_VERSION=2.1.4 \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 0 "moderate-only affecting advisories proceed at the gate (2026-10-12)"; then
  pass "moderate-only affecting advisories proceed at the gate (2026-10-12)"
fi
if expect_grep "$OUT_FILE" 'INFO.*GHSA-AFFECTS-MOD \(moderate\)' "the moderate advisory is named, not hidden"; then
  pass "the moderate advisory is named, not hidden"
fi
if expect_no_grep "$ERR_FILE" '@latest' "no output ever suggests @latest"; then
  pass "no output ever suggests @latest"
fi
# The recorded GO names the below-high evidence honestly (2026-10-12):
# verdict GO (it counts as GO evidence) but never osv_clean_for_version.
if jq -e '.packages["npm:brace-expansion"] | .verdict == "GO" and (.reasons | index("osv_below_high_only") != null) and (.reasons | index("osv_clean_for_version") == null)' \
  "$CASE_RUN_CONFIG/install-known.json" >/dev/null 2>&1; then
  pass "below-high GO records osv_below_high_only, never a clean claim"
else
  cat "$CASE_RUN_CONFIG/install-known.json" >&2
  fail "below-high GO records osv_below_high_only, never a clean claim"
fi
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_OSV_MATCH_VERSION=2.1.4 \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm
if expect_status 0 "plain check of a moderate-only advisory also proceeds"; then
  pass "plain check of a moderate-only advisory also proceeds"
fi
# The informational lane requires complete OSV data (review B1): an OSV
# outage beside a moderate fixture still refuses (here the full outage is
# infra-only exit 11; the retained-partial-data shape — known moderate plus
# an error status — is pinned at the Go layer in TestBelowHighAdvisoriesInform).
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_OSV_MATCH_VERSION=2.1.4 \
  MOCK_OSV_STATUS=1 \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 11 "moderate with incomplete OSV data still refuses (review B1)"; then
  pass "moderate with incomplete OSV data still refuses (review B1)"
fi

# ---------------------------------------------------------------------------
# 6b. Same, but a pinned host-allow entry matching the resolved version allows
# ---------------------------------------------------------------------------
prepare_case host-allow-resolved
printf '{"dependencies": {"brace-expansion": "^2.0.0"}}\n' > "$CASE_PROJECT/package.json"
printf '{"packages": {"brace-expansion": {"version": "2.1.4", "ecosystem": "npm", "added": "2026-07-31", "reason": "test"}}}\n' \
  > "$CASE_RUN_CONFIG/host-allow.json"
fixture="$(osv_fixture_affecting_high)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_OSV_MATCH_VERSION=2.1.4 \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion --ecosystem npm --op update --gate install
if expect_status 22 "pinned host-allow entry matches the RESOLVED version of an unversioned spec"; then
  pass "pinned host-allow entry matches the RESOLVED version of an unversioned spec"
fi
if expect_grep "$ERR_FILE" 'host-allow entry brace-expansion@2\.1\.4 matches' "override notice names the pin"; then
  pass "override notice names the pin"
fi

# ---------------------------------------------------------------------------
# 7. Gate WARN/BLOCK revokes a stale install-known entry for the same version
# ---------------------------------------------------------------------------
prepare_case revoke-on-adverse
printf '{"packages": {"npm:brace-expansion": {"version": "2.1.4", "verdict": "GO", "reasons": [], "evidence": "x", "first_allowed": "2026-07-31T10:00:00+02:00", "last_used": "2026-07-31", "times_used": 1}}}\n' \
  > "$CASE_RUN_CONFIG/install-known.json"
fixture="$(osv_fixture_affecting_high)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_OSV_MATCH_VERSION=2.1.4 \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 10 "adverse check still refuses"; then
  pass "adverse check still refuses"
fi
if jq -e '.packages["npm:brace-expansion"] == null' "$CASE_RUN_CONFIG/install-known.json" >/dev/null 2>&1; then
  pass "adverse check revokes the stale install-known entry"
else
  cat "$CASE_RUN_CONFIG/install-known.json" >&2
  fail "adverse check revokes the stale install-known entry"
fi

# ---------------------------------------------------------------------------
# 8a. Socket unavailable, OSV clean -> refusal legible as infrastructure
# ---------------------------------------------------------------------------
prepare_case socket-down
mv "$MOCKBIN/socket" "$MOCKBIN/socket.hidden"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
mv "$MOCKBIN/socket.hidden" "$MOCKBIN/socket"
# Infra-only WARN at the gate is exit 11 (operator-TTY-overridable), never a
# silent tolerate: the install gates turn 11 into a deliberate confirm or a 102
# refusal, so this still fails closed (safe/AGENTS.md terminus ruling, 2026-09-07).
if expect_status 11 "socket outage is the operator-overridable infra exit (11), never a silent tolerate"; then
  pass "socket outage is the operator-overridable infra exit (11), never a silent tolerate"
fi
if expect_grep "$ERR_FILE" 'infrastructure failure, NOT a package finding' "socket refusal reads as breakage, not a CVE"; then
  pass "socket refusal reads as breakage, not a CVE"
fi
if expect_grep "$ERR_FILE" 'fix now:' "socket refusal carries a recovery path"; then
  pass "socket refusal carries a recovery path"
fi

# Pure rate limits are distinct from mixed outage/finding WARNs.
for rate_case in pure plain osv-down affecting; do
  prepare_case "socket-rate-${rate_case}"
  fixture="$(osv_fixture_empty)"
  extra=(--gate install)
  expected=12
  osv_status=0
  if [[ "$rate_case" == plain ]]; then extra=(); expected=10; fi
  if [[ "$rate_case" == osv-down ]]; then osv_status=1; expected=11; fi
  if [[ "$rate_case" == affecting ]]; then fixture="$(osv_fixture_affecting_high)"; expected=10; fi
  run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
    MOCK_SOCKET_MODE=rate MOCK_OSV_STATUS="$osv_status" \
    MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_OSV_FIXTURE="$fixture" \
    -- brace-expansion@2.1.4 --ecosystem npm "${extra[@]}"
  if expect_status "$expected" "Socket rate-limit classification: $rate_case"; then
    pass "Socket rate-limit classification: $rate_case"
  fi
done

# ---------------------------------------------------------------------------
# 8b. Operator opt-in tolerate knob allows socket-outage WARN when OSV clean
# ---------------------------------------------------------------------------
prepare_case socket-tolerated
printf '{"install": {"socket": {"mode": "always"}, "auto_allow_tolerate": ["socket_unavailable"]}}\n' > "$CASE_RUN_CONFIG/config.json"
mv "$MOCKBIN/socket" "$MOCKBIN/socket.hidden"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
mv "$MOCKBIN/socket.hidden" "$MOCKBIN/socket"
if expect_status 22 "auto_allow_tolerate opt-in yields the tolerated WARN pass (prior authorization reused)"; then
  pass "auto_allow_tolerate opt-in allows the tolerated cause"
fi
if jq -e '.packages["npm:brace-expansion"].verdict == "WARN_TOLERATED"' \
  "$CASE_RUN_CONFIG/install-known.json" >/dev/null 2>&1; then
  pass "tolerated allow recorded with its reasons"
else
  fail "tolerated allow recorded with its reasons"
fi
# A tolerated record must be distinguishable from clean GO evidence: the
# offline timeout fallback readers require verdict == "GO".
if jq -e '.packages["npm:brace-expansion"].verdict != "GO"' \
  "$CASE_RUN_CONFIG/install-known.json" >/dev/null 2>&1; then
  pass "tolerated record is not disguised as clean GO evidence"
else
  fail "tolerated record is not disguised as clean GO evidence"
fi

# ---------------------------------------------------------------------------
# 9. Unresolvable range (||) -> degraded WARN with pin guidance
# ---------------------------------------------------------------------------
prepare_case unresolved-range
printf '{"dependencies": {"brace-expansion": "^1.0.0 || ^2.0.0"}}\n' > "$CASE_PROJECT/package.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion --ecosystem npm --op update --gate install
if expect_status 10 "unresolvable range degrades to WARN refusal"; then
  pass "unresolvable range degrades to WARN refusal"
fi
if expect_grep "$ERR_FILE" 'pin an exact version' "unresolved refusal tells the caller to pin"; then
  pass "unresolved refusal tells the caller to pin"
fi

# ---------------------------------------------------------------------------
# 10. overrides mentioning the package -> unresolved (npm may force a version)
# ---------------------------------------------------------------------------
prepare_case overrides-degrade
printf '{"dependencies": {"brace-expansion": "^2.0.0"}, "overrides": {"brace-expansion": "1.1.11"}}\n' > "$CASE_PROJECT/package.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion --ecosystem npm --op update --gate install
if expect_status 10 "root overrides degrade resolution instead of guessing"; then
  pass "root overrides degrade resolution instead of guessing"
fi
if expect_grep "$OUT_FILE" 'version unresolved' "overrides path is explicit"; then
  pass "overrides path is explicit"
fi

# ---------------------------------------------------------------------------
# 11. Glob regression: a file matching the range must not alter parsing
# ---------------------------------------------------------------------------
prepare_case glob-range
printf '{"dependencies": {"brace-expansion": "1.*"}}\n' > "$CASE_PROJECT/package.json"
touch "$CASE_PROJECT/1.0.0"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion --ecosystem npm --op update --gate install
if expect_status 0 "1.* range resolves despite a matching filename in cwd"; then
  pass "1.* range resolves despite a matching filename in cwd"
fi
if expect_grep "$OUT_FILE" 'Resolved:.*1\.1\.12' "1.* resolves to the 1.x tip, not the filename"; then
  pass "1.* resolves to the 1.x tip, not the filename"
fi

# ---------------------------------------------------------------------------
# 12. npm latest-tag preference: latest wins when it satisfies the range
# ---------------------------------------------------------------------------
prepare_case latest-pref
printf '{"dependencies": {"demo-pkg": "^1.0.0"}}\n' > "$CASE_PROJECT/package.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument-latestpref.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- demo-pkg --ecosystem npm --op update --gate install
if expect_status 0 "latest-tag preference case gates GO"; then
  pass "latest-tag preference case gates GO"
fi
if expect_grep "$OUT_FILE" 'Resolved:.*1\.2\.0' "npm picks the satisfying latest tag, not plain max"; then
  pass "npm picks the satisfying latest tag, not plain max"
fi

# ---------------------------------------------------------------------------
# 13. --dist-tag changes what an unversioned install audits
# ---------------------------------------------------------------------------
prepare_case dist-tag-flag
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion --ecosystem npm --dist-tag beta --gate install
if expect_status 0 "--dist-tag resolves through the named tag"; then
  pass "--dist-tag resolves through the named tag"
fi
if expect_grep "$OUT_FILE" 'Resolved:.*2\.1\.3' "--dist-tag beta audits the beta target"; then
  pass "--dist-tag beta audits the beta target"
fi

# ---------------------------------------------------------------------------
# 14. --registry is used as the npm resolution source, and an UNTRUSTED
#     custom source floors at WARN even though resolution succeeded
# ---------------------------------------------------------------------------
prepare_case registry-flag
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_REGISTRY_URL_LOG="$CASE_DIR/urls.log" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion --ecosystem npm --registry https://registry.example --gate install
if expect_status 10 "untrusted custom registry floors at WARN"; then
  pass "untrusted custom registry floors at WARN"
fi
if expect_grep "$CASE_DIR/urls.log" '^https://registry\.example/brace-expansion$' "packument fetched from the command-line registry"; then
  pass "packument fetched from the command-line registry"
fi

# ---------------------------------------------------------------------------
# 15. A custom python index makes the default-registry lookup unresolvable
# ---------------------------------------------------------------------------
prepare_case python-index
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- requests --ecosystem python --registry https://index.example --gate install
if expect_status 10 "custom python index degrades instead of auditing PyPI"; then
  pass "custom python index degrades instead of auditing PyPI"
fi

# ---------------------------------------------------------------------------
# 16. cargo/composer ecosystem labels reach their resolvers (finding 7)
# ---------------------------------------------------------------------------
prepare_case cargo-eco
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/crates.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- ripgrep --ecosystem cargo --gate install
if expect_status 0 "cargo ecosystem resolves via crates.io"; then
  pass "cargo ecosystem resolves via crates.io"
fi
if expect_grep "$OUT_FILE" 'Resolved:.*14\.1\.1' "cargo unpinned resolves to the stable tip"; then
  pass "cargo unpinned resolves to the stable tip"
fi

prepare_case composer-eco
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packagist.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- vendor/pkg --ecosystem composer --gate install
if expect_status 0 "composer ecosystem resolves via packagist"; then
  pass "composer ecosystem resolves via packagist"
fi
if expect_grep "$OUT_FILE" 'Resolved:.*2\.5\.0' "composer unpinned resolves to the newest release"; then
  pass "composer unpinned resolves to the newest release"
fi

# ---------------------------------------------------------------------------
# 17. OSV pagination: token-only first page, findings on page 2 (finding 2)
# ---------------------------------------------------------------------------
prepare_case pagination
PAGES="$CASE_DIR/pages"
mkdir -p "$PAGES"
printf '{"next_page_token": "opaque-token-1"}' > "$PAGES/page1.json"
cp "$(osv_fixture_affecting_critical)" "$PAGES/page2.json"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_PAGES="$PAGES" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 20 "advisories on a later OSV page still block"; then
  pass "advisories on a later OSV page still block"
fi

prepare_case pagination-loop
PAGES="$CASE_DIR/pages"
mkdir -p "$PAGES"
printf '{"next_page_token": "same-token"}' > "$PAGES/page1.json"
printf '{"next_page_token": "same-token"}' > "$PAGES/page2.json"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_PAGES="$PAGES" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 11 "a repeated pagination token fails closed"; then
  pass "a repeated pagination token fails closed"
fi
if expect_grep "$OUT_FILE" 'OSV query failed|OSV pagination|OSV response' "pagination anomaly is explicit"; then
  pass "pagination anomaly is explicit"
fi

# ---------------------------------------------------------------------------
# 18. Registry failure -> degraded WARN, never GO
# ---------------------------------------------------------------------------
prepare_case registry-down
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_REGISTRY_STATUS=22 \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion --ecosystem npm --gate install
if expect_status 10 "registry outage degrades to WARN refusal"; then
  pass "registry outage degrades to WARN refusal"
fi

# ---------------------------------------------------------------------------
# 19. OSV outage with a resolved version -> WARN (fail closed, was fail-open)
# ---------------------------------------------------------------------------
prepare_case osv-down
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_OSV_STATUS=22 \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 11 "OSV outage fails closed instead of counting zero CVEs"; then
  pass "OSV outage fails closed instead of counting zero CVEs"
fi
if expect_grep "$OUT_FILE" 'OSV query failed' "OSV outage is explicit in the check output"; then
  pass "OSV outage is explicit in the check output"
fi

# ---------------------------------------------------------------------------
# 20. GIT-only advisory on the exact path is trusted as affecting (WARN)
# ---------------------------------------------------------------------------
prepare_case git-only
fixture="$(osv_fixture_git_only)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_OSV_MATCH_VERSION=2.1.4 \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 10 "unparseable advisory ranges stay WARN on the exact path"; then
  pass "unparseable advisory ranges stay WARN on the exact path"
fi

# ---------------------------------------------------------------------------
# 21. Non-gate mode is unchanged for consumers: WARN -> 10, GO -> 0
# ---------------------------------------------------------------------------
prepare_case plain-warn
fixture="$(osv_fixture_affecting_high)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_OSV_MATCH_VERSION=2.1.4 \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm
if expect_status 10 "plain check keeps WARN=10 for existing consumers"; then
  pass "plain check keeps WARN=10 for existing consumers"
fi
if [[ ! -f "$CASE_RUN_CONFIG/install-known.json" ]]; then
  pass "plain check never writes install-known"
else
  fail "plain check never writes install-known"
fi

prepare_case plain-go
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --json
if expect_status 0 "plain check keeps GO=0"; then
  pass "plain check keeps GO=0"
fi
if jq -e '.verdict == "GO" and .resolution.status == "ok" and (.osv.classification.affecting | length) == 0' "$OUT_FILE" >/dev/null 2>&1; then
  pass "check --json exposes resolution and classification"
else
  cat "$OUT_FILE" >&2
  fail "check --json exposes resolution and classification"
fi

# ---------------------------------------------------------------------------
# 22. Malformed pagination token shape must not read as zero advisories
# ---------------------------------------------------------------------------
prepare_case pagination-bad-token
PAGES="$CASE_DIR/pages"
mkdir -p "$PAGES"
printf '{"next_page_token": false}' > "$PAGES/page1.json"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_PAGES="$PAGES" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 11 "non-string pagination token fails closed"; then
  pass "non-string pagination token fails closed"
fi

prepare_case pagination-over-cap-token
PAGES="$CASE_DIR/pages"
mkdir -p "$PAGES"
{
  printf '{"next_page_token":"'
  head -c 4097 /dev/zero | tr '\0' x
  printf '"}'
} > "$PAGES/page1.json"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_PAGES="$PAGES" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install --json
if expect_status 11 "an over-cap pagination token fails closed"; then
  pass "an over-cap pagination token fails closed"
fi
if jq -e '.osv.status == "error" and .osv.note == "OSV pagination token malformed"' "$OUT_FILE" >/dev/null 2>&1; then
  pass "over-cap pagination token produces the structured error envelope"
else
  fail "over-cap pagination token produces the structured error envelope"
fi

# ---------------------------------------------------------------------------
# 23. vparse orders SemVer prerelease identifiers per spec (unit-level)
# ---------------------------------------------------------------------------
if ! safe_test_ported safe-audit; then
sed '$d' "$ROOT/bin/safe-audit" > "$TEST_ROOT/audit-lib.sh"
safe_test_write_roots "$TEST_ROOT" "$TEST_ROOT.roots" || exit 1   # the copy of the program text has a record beside it, as a program has
if (
  SAFE_AUDIT_NO_INIT=1
  # shellcheck source=/dev/null
  source "$TEST_ROOT/audit-lib.sh" >/dev/null 2>&1
  jq -n "$JQ_VSEMVER"'
    vlt("1.0.0-alpha.2"; "1.0.0-alpha.10")
    and vlt("1.0.0-alpha.10"; "1.0.0")
    and vlt("1.0.0-alpha"; "1.0.0-alpha.1")
    and vlt("1.0.0-alpha.beta"; "1.0.0-beta")
    and vlt("0e0.0.0"; "0.0.1")
    and vlt("1e2.0.0"; "1.0.0")
  ' | grep -q '^true$'
); then
  pass "prerelease identifiers compare per SemVer, not lexically"
else
  fail "prerelease identifiers compare per SemVer, not lexically"
fi
fi

# ---------------------------------------------------------------------------
# 24. Version-qualified override keys degrade resolution too
# ---------------------------------------------------------------------------
prepare_case overrides-qualified
printf '{"dependencies": {"brace-expansion": "^2.0.0"}, "overrides": {"brace-expansion@^2.0.0": "1.1.11"}}\n' > "$CASE_PROJECT/package.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion --ecosystem npm --op update --gate install
if expect_status 10 "version-qualified override key degrades resolution"; then
  pass "version-qualified override key degrades resolution"
fi

# ---------------------------------------------------------------------------
# 25. Custom source floors at WARN even for exact versions (delta finding 3)
# ---------------------------------------------------------------------------
prepare_case custom-source-exact
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- requests@2.32.0 --ecosystem python --registry https://private.example --gate install
if expect_status 10 "exact version from a custom source still floors at WARN"; then
  pass "exact version from a custom source still floors at WARN"
fi
if expect_grep "$ERR_FILE" 'trusted_registries' "custom-source refusal names the trust knob"; then
  pass "custom-source refusal names the trust knob"
fi

# ---------------------------------------------------------------------------
# 26. install.trusted_registries lifts the custom-source floor
# ---------------------------------------------------------------------------
prepare_case trusted-registry
printf '{"install": {"socket": {"mode": "always"}, "trusted_registries": ["https://registry.example"]}}\n' > "$CASE_RUN_CONFIG/config.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion --ecosystem npm --registry https://registry.example --gate install
if expect_status 0 "an operator-trusted registry audits like the default source"; then
  pass "an operator-trusted registry audits like the default source"
fi

# ---------------------------------------------------------------------------
# 27. Host-allow override still revokes stale clean evidence (delta finding 5)
# ---------------------------------------------------------------------------
prepare_case override-still-revokes
printf '{"dependencies": {"brace-expansion": "^2.0.0"}}\n' > "$CASE_PROJECT/package.json"
printf '{"packages": {"brace-expansion": {"version": "2.1.4", "ecosystem": "npm", "added": "2026-07-31", "reason": "test"}}}\n' \
  > "$CASE_RUN_CONFIG/host-allow.json"
printf '{"packages": {"npm:brace-expansion": {"version": "2.1.4", "verdict": "GO", "reasons": [], "evidence": "x", "first_allowed": "2026-07-31T10:00:00+02:00", "last_used": "2026-07-31", "times_used": 1}}}\n' \
  > "$CASE_RUN_CONFIG/install-known.json"
fixture="$(osv_fixture_affecting_high)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_OSV_MATCH_VERSION=2.1.4 \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 22 "pinned host-allow still permits this invocation (prior authorization reused)"; then
  pass "pinned host-allow still permits this invocation"
fi
if jq -e '.packages["npm:brace-expansion"] == null' "$CASE_RUN_CONFIG/install-known.json" >/dev/null 2>&1; then
  pass "stale clean evidence is revoked even when host-allow overrides"
else
  cat "$CASE_RUN_CONFIG/install-known.json" >&2
  fail "stale clean evidence is revoked even when host-allow overrides"
fi


# ---------------------------------------------------------------------------
# 28. A whitespace-only pagination token is rejected, not read as completion
# ---------------------------------------------------------------------------
prepare_case pagination-ws-token
PAGES="$CASE_DIR/pages"
mkdir -p "$PAGES"
# printf '%s' so the file is VALID JSON whose decoded token is a real
# newline — a format-string \n would break the JSON itself and exercise the
# generic malformed-JSON path instead (delta-3 F2 test nit).
printf '%s' '{"vulns": [], "next_page_token": "\n"}' > "$PAGES/page1.json"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_PAGES="$PAGES" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 11 "whitespace pagination token fails closed"; then
  pass "whitespace pagination token fails closed"
fi

# ---------------------------------------------------------------------------
# 29. jq-numeric-but-SemVer-alphanumeric prerelease ids ("1e-2") never let
#     the resolver pick a version npm would reject
# ---------------------------------------------------------------------------
prepare_case semver-numeric-grammar
cat > "$FIXTURES/packument-1e2.json" <<'JSON'
{
  "dist-tags": {"latest": "1.0.0-1e-2"},
  "versions": {"1.0.0-1e-2": {}, "1.0.0-1": {}}
}
JSON
printf '{"dependencies": {"demo-pkg": "<=1.0.0-1"}}\n' > "$CASE_PROJECT/package.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument-1e2.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- demo-pkg --ecosystem npm --op update --gate install
if expect_status 10 "alphanumeric 1e-2 prerelease cannot satisfy a numeric bound"; then
  pass "alphanumeric 1e-2 prerelease cannot satisfy a numeric bound"
fi
if expect_no_grep "$OUT_FILE" 'Resolved:.*1e-2' "the wrong tagged version is never audited as the target"; then
  pass "the wrong tagged version is never audited as the target"
fi

# ---------------------------------------------------------------------------
# 30. Trust matching is origin-bounded: pypi.org.evil.example is NOT PyPI
# ---------------------------------------------------------------------------
prepare_case evil-hostname
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- requests@2.32.0 --ecosystem python --registry https://pypi.org.evil.example/simple --gate install
if expect_status 10 "a pypi.org-prefixed attacker hostname is not trusted"; then
  pass "a pypi.org-prefixed attacker hostname is not trusted"
fi

prepare_case real-pypi-trusted
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- requests@2.32.0 --ecosystem python --registry https://pypi.org/simple --gate install
if expect_status 0 "the real PyPI origin stays trusted"; then
  pass "the real PyPI origin stays trusted"
fi

# ---------------------------------------------------------------------------
# 31. Cumulative sources: one untrusted source floors even beside a trusted one
# ---------------------------------------------------------------------------
prepare_case multi-source
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- requests@2.32.0 --ecosystem python --registry 'local:find-links https://pypi.org/simple' --gate install
if expect_status 10 "an untrusted source in a cumulative set floors at WARN"; then
  pass "an untrusted source in a cumulative set floors at WARN"
fi

# ---------------------------------------------------------------------------
# 32. A low Socket score is adverse evidence: it revokes stale clean receipts
# ---------------------------------------------------------------------------
prepare_case low-score-revokes
printf '{"packages": {"npm:brace-expansion": {"version": "2.1.4", "verdict": "GO", "reasons": [], "evidence": "x", "source": "default", "first_allowed": "2026-07-31T10:00:00+02:00", "last_used": "2026-07-31", "times_used": 1}}}\n' \
  > "$CASE_RUN_CONFIG/install-known.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=low \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 10 "low socket score refuses"; then
  pass "low socket score refuses"
fi
if jq -e '.socket.raw.data.self.score.overall == 40
  and (.warn_causes | index("socket_low_score") != null)' \
  "$(ls "$CASE_CHECKS_DIR"/*.json | head -1)" >/dev/null 2>&1; then
  pass "real Socket score envelope drives the low-score WARN"
else
  fail "real Socket score envelope drives the low-score WARN"
fi
if jq -e '.packages["npm:brace-expansion"] == null' "$CASE_RUN_CONFIG/install-known.json" >/dev/null 2>&1; then
  pass "low socket score revokes stale clean evidence"
else
  cat "$CASE_RUN_CONFIG/install-known.json" >&2
  fail "low socket score revokes stale clean evidence"
fi

# ---------------------------------------------------------------------------
# 33. Receipts are source-scoped on write
# ---------------------------------------------------------------------------
prepare_case receipt-source-scope
printf '{"install": {"socket": {"mode": "always"}, "trusted_registries": ["https://mirror.example"]}}\n' > "$CASE_RUN_CONFIG/config.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion --ecosystem npm --registry https://mirror.example --gate install
if expect_status 0 "trusted mirror gates GO"; then
  pass "trusted mirror gates GO"
fi
if jq -e '.packages["npm:brace-expansion"].source == "explicit:https://mirror.example"' \
  "$CASE_RUN_CONFIG/install-known.json" >/dev/null 2>&1; then
  pass "receipt records the source it was gathered against"
else
  cat "$CASE_RUN_CONFIG/install-known.json" >&2
  fail "receipt records the source it was gathered against"
fi

# ---------------------------------------------------------------------------
# 34. npm repeated --registry: resolution follows npm's LAST-wins semantics
#     (delta-3 finding 3.1) while the floor still sees every selector
# ---------------------------------------------------------------------------
prepare_case npm-registry-last-wins
printf '{"install": {"socket": {"mode": "always"}, "trusted_registries": ["https://first.example", "https://second.example"]}}\n' \
  > "$CASE_RUN_CONFIG/config.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_REGISTRY_URL_LOG="$CASE_DIR/registry-urls.log" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion --ecosystem npm --registry 'https://first.example https://second.example' --gate install
if expect_status 0 "two operator-trusted registries still gate GO"; then
  pass "two operator-trusted registries still gate GO"
fi
if grep -q '^https://second\.example/' "$CASE_DIR/registry-urls.log" \
  && ! grep -q '^https://first\.example/' "$CASE_DIR/registry-urls.log"; then
  pass "npm resolution fetches from the LAST registry (npm last-wins)"
else
  cat "$CASE_DIR/registry-urls.log" >&2
  fail "npm resolution fetches from the LAST registry (npm last-wins)"
fi

# ---------------------------------------------------------------------------
# 35. NPM_CONFIG_REGISTRY reaches the trust floor even on an exact pin
#     (delta-3 finding 3.2: effective sources outside argv)
# ---------------------------------------------------------------------------
prepare_case env-registry-floor
fixture="$(osv_fixture_empty)"
run_check \
  NPM_CONFIG_REGISTRY=https://evil.example \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 10 "env-configured registry floors an exact pin at WARN"; then
  pass "env-configured registry floors an exact pin at WARN"
fi
if expect_grep "$ERR_FILE" 'custom package source' "env-registry refusal names the custom source"; then
  pass "env-registry refusal names the custom source"
fi

# ---------------------------------------------------------------------------
# 36. A project .npmrc registry line reaches the trust floor too
# ---------------------------------------------------------------------------
prepare_case npmrc-registry-floor
printf 'registry=https://corp.example/npm/\n' > "$CASE_PROJECT/.npmrc"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 10 "project .npmrc registry floors an exact pin at WARN"; then
  pass "project .npmrc registry floors an exact pin at WARN"
fi

# ---------------------------------------------------------------------------
# 37. A trusted env-configured mirror stays frictionless and the receipt is
#     scoped to it (UX-preserving mitigation for finding 3.2)
# ---------------------------------------------------------------------------
prepare_case env-registry-trusted
printf '{"install": {"socket": {"mode": "always"}, "trusted_registries": ["https://mirror.example"]}}\n' > "$CASE_RUN_CONFIG/config.json"
fixture="$(osv_fixture_empty)"
run_check \
  NPM_CONFIG_REGISTRY=https://mirror.example \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 0 "a trusted env-configured mirror gates GO"; then
  pass "a trusted env-configured mirror gates GO"
fi
if jq -e '.packages["npm:brace-expansion"].source == "explicit:https://mirror.example"' \
  "$CASE_RUN_CONFIG/install-known.json" >/dev/null 2>&1; then
  pass "receipt identity carries the env-configured source"
else
  cat "$CASE_RUN_CONFIG/install-known.json" >&2
  fail "receipt identity carries the env-configured source"
fi

# ---------------------------------------------------------------------------
# 38. Malformed packument core versions never win selection: npm's selector
#     rejects "0e0.0.0"; ours must pick what npm actually installs
#     (delta-3 finding 4)
# ---------------------------------------------------------------------------
prepare_case malformed-core
cat > "$FIXTURES/packument-malformed.json" <<'JSON'
{
  "dist-tags": {"latest": "0e0.0.0"},
  "versions": {"0e0.0.0": {}, "1.0.0": {}}
}
JSON
printf '{"dependencies": {"demo-pkg": "<=1.0.0"}}\n' > "$CASE_PROJECT/package.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument-malformed.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- demo-pkg --ecosystem npm --op update --gate install
if expect_status 0 "malformed candidates are excluded from selection"; then
  pass "malformed candidates are excluded from selection"
fi
if expect_grep "$OUT_FILE" 'Resolved:.*1\.0\.0' "the well-formed in-range version is audited"; then
  pass "the well-formed in-range version is audited"
fi
if expect_no_grep "$OUT_FILE" '0e0' "the malformed version is never the audited target"; then
  pass "the malformed version is never the audited target"
fi

# ---------------------------------------------------------------------------
# 39. A malformed dist-tag TARGET degrades instead of being audited
# ---------------------------------------------------------------------------
prepare_case malformed-dist-tag
cat > "$FIXTURES/packument-malformed-only.json" <<'JSON'
{
  "dist-tags": {"latest": "0e0.0.0"},
  "versions": {"0e0.0.0": {}}
}
JSON
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument-malformed-only.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- demo-pkg --ecosystem npm --gate install
if expect_status 10 "a malformed dist-tag target degrades to unresolved"; then
  pass "a malformed dist-tag target degrades to unresolved"
fi
if expect_grep "$ERR_FILE" 'pin an exact version' "degraded refusal keeps the pin guidance"; then
  pass "degraded refusal keeps the pin guidance"
fi

# ---------------------------------------------------------------------------
# 40. Default-source receipts carry the implicit-default sentinel; a literal
#     "--registry default" floors (untrusted) and never writes a colliding
#     receipt (delta-3 finding 5)
# ---------------------------------------------------------------------------
prepare_case implicit-default-sentinel
printf '{"dependencies": {"brace-expansion": "^2.0.0"}}\n' > "$CASE_PROJECT/package.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 0 "default-source exact pin gates GO"; then
  pass "default-source exact pin gates GO"
fi
if jq -e '.packages["npm:brace-expansion"].source == "implicit-default"' \
  "$CASE_RUN_CONFIG/install-known.json" >/dev/null 2>&1; then
  pass "default-source receipt carries the implicit-default sentinel"
else
  cat "$CASE_RUN_CONFIG/install-known.json" >&2
  fail "default-source receipt carries the implicit-default sentinel"
fi
run_check \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- ripgrep@14.1.1 --ecosystem cargo --registry default --gate install
if expect_status 10 "a literal 'default' selector is an untrusted explicit source"; then
  pass "a literal 'default' selector is an untrusted explicit source"
fi

# ---------------------------------------------------------------------------
# 41. Lowercase npm_config_registry is as effective as the uppercase form
#     (delta-4 finding 3.2)
# ---------------------------------------------------------------------------
prepare_case env-registry-lowercase
fixture="$(osv_fixture_empty)"
run_check \
  npm_config_registry=https://evil.example \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 10 "lowercase npm_config_registry floors an exact pin at WARN"; then
  pass "lowercase npm_config_registry floors an exact pin at WARN"
fi

# ---------------------------------------------------------------------------
# 42. A scoped @scope:registry .npmrc key routes the scoped package to a
#     custom registry — it must reach the floor even beside argv selectors
#     (delta-4 finding 3.2)
# ---------------------------------------------------------------------------
prepare_case scoped-registry-floor
printf '@demo:registry=https://scoped.example\n' > "$CASE_PROJECT/.npmrc"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- @demo/pkg@1.2.3 --ecosystem npm --gate install
if expect_status 10 "a scoped .npmrc registry floors the scoped package"; then
  pass "a scoped .npmrc registry floors the scoped package"
fi
: > "$CASE_DIR/stderr.log"
run_check \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- @demo/pkg@1.2.3 --ecosystem npm --registry https://registry.npmjs.org --gate install
if expect_status 10 "the scoped key floors even beside a trusted argv selector"; then
  pass "the scoped key floors even beside a trusted argv selector"
fi

# ---------------------------------------------------------------------------
# 43. Malformed PRERELEASE identifiers never win selection either: npm
#     rejects leading-zero numeric identifiers like 1.0.0-01
#     (delta-4 finding 4)
# ---------------------------------------------------------------------------
prepare_case malformed-prerelease
cat > "$FIXTURES/packument-pre01.json" <<'JSON'
{
  "dist-tags": {"latest": "1.0.0-01"},
  "versions": {"1.0.0-01": {}, "1.0.0": {}}
}
JSON
printf '{"dependencies": {"demo-pkg": "<=1.0.0"}}\n' > "$CASE_PROJECT/package.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument-pre01.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- demo-pkg --ecosystem npm --op update --gate install
if expect_status 0 "a leading-zero prerelease candidate is excluded"; then
  pass "a leading-zero prerelease candidate is excluded"
fi
if expect_grep "$OUT_FILE" 'Resolved:.*1\.0\.0' "npm-oracle: the valid version npm installs is audited"; then
  pass "npm-oracle: the valid version npm installs is audited"
fi
if expect_no_grep "$OUT_FILE" '1\.0\.0-01' "the malformed prerelease is never the target"; then
  pass "the malformed prerelease is never the target"
fi
prepare_case malformed-prerelease-tag
cat > "$FIXTURES/packument-pre01-only.json" <<'JSON'
{
  "dist-tags": {"latest": "1.0.0-01"},
  "versions": {"1.0.0-01": {}}
}
JSON
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument-pre01-only.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- demo-pkg --ecosystem npm --gate install
if expect_status 10 "a malformed prerelease dist-tag target degrades"; then
  pass "a malformed prerelease dist-tag target degrades"
fi

# ---------------------------------------------------------------------------
# 44. version_is_exact enforces full SemVer grammar (unit-level)
# ---------------------------------------------------------------------------
if ! safe_test_ported safe-audit; then
if (
  SAFE_AUDIT_NO_INIT=1
  # shellcheck source=/dev/null
  source "$TEST_ROOT/audit-lib.sh" >/dev/null 2>&1
  for bad in 1.0.0-01 01.0.0 1.0.0-alpha..1 1.0.0-.alpha 1.0.0-alpha. 0e0.0.0; do
    ! version_is_exact npm "$bad" || exit 1
  done
  for good in 1.0.0 1.0.0-alpha.1 1.0.0-0 1.0.0+build.1 v1.0.0-rc.1+meta.2; do
    version_is_exact npm "$good" || exit 1
  done
  version_is_exact go v1.2.3 || exit 1
  ! version_is_exact go 1.2.3 || exit 1
); then
  pass "version_is_exact enforces full SemVer grammar"
else
  fail "version_is_exact enforces full SemVer grammar"
fi
fi

# ---------------------------------------------------------------------------
# 45. effective-sources plumbing: single derivation for readers
#     (delta-4 findings 3.2 and N1)
# ---------------------------------------------------------------------------
prepare_case effective-sources-plumbing
run_es() {
  (
    cd "$CASE_PROJECT" || exit 99
    env \
      HOME="$CASE_HOME" \
      PATH="$MOCKBIN:/usr/bin:/bin" \
      SAFE_RUN_CONFIG_DIR="$CASE_RUN_CONFIG" \
      SAFE_AUDIT_CONFIG_DIR="$CASE_DIR/audit-config" \
      SAFE_AUDIT_DATA_DIR="$CASE_DIR/audit-data" \
      "$@" \
      "$SAFE_AUDIT" effective-sources "${ES_ARGS[@]}"
  )
}
ES_ARGS=(okpkg --ecosystem npm)
if [[ "$(run_es)" == "implicit-default" ]]; then
  pass "plumbing: no sources -> implicit-default"
else
  fail "plumbing: no sources -> implicit-default"
fi
ES_ARGS=(okpkg --ecosystem npm --registry 'https://a.example/ https://a.example')
if [[ "$(run_es)" == "explicit:https://a.example" ]]; then
  pass "plumbing: trailing slashes and repeats canonicalize (N1)"
else
  fail "plumbing: trailing slashes and repeats canonicalize (N1)"
fi
ES_ARGS=(okpkg --ecosystem npm --registry 'https://a.example https://b.example https://a.example')
if [[ "$(run_es)" == "explicit:https://b.example https://a.example" ]]; then
  pass "plumbing: a repeated selector keeps its LAST position (3.1)"
else
  fail "plumbing: a repeated selector keeps its LAST position (3.1)"
fi
ES_ARGS=(okpkg --ecosystem npm)
if [[ "$(run_es NPM_CONFIG_REGISTRY=https://mirror.example/)" == "explicit:https://mirror.example" ]]; then
  pass "plumbing: env registry becomes an explicit identity"
else
  fail "plumbing: env registry becomes an explicit identity"
fi
# A cargo --registry value is a NAME; one that happens to be the literal
# string "default" maps to the opaque cargo-registry:<name> identity — still
# explicit, never conflated with the implicit default source.
ES_ARGS=(okpkg --ecosystem cargo --registry default)
if [[ "$(run_es)" == "explicit:cargo-registry:default" ]]; then
  pass "plumbing: a literal default selector stays explicit"
else
  printf 'got: %s\n' "$(run_es)" >&2
  fail "plumbing: a literal default selector stays explicit"
fi
ES_ARGS=(@demo/pkg --ecosystem npm --registry '@demo:registry=https://alice:pw@scoped.example/')
if [[ "$(run_es)" == "explicit:@demo:registry=https://scoped.example" ]]; then
  pass "plumbing: scoped tokens keep their key, redacted and canonical"
else
  printf 'got: %s\n' "$(run_es)" >&2
  fail "plumbing: scoped tokens keep their key, redacted and canonical"
fi

# ---------------------------------------------------------------------------
# 46. Receipt identity is canonicalized: a trailing-slash argv selector and
#     its slashless twin are the same source (delta-4 finding N1)
# ---------------------------------------------------------------------------
prepare_case receipt-canonical
printf '{"install": {"socket": {"mode": "always"}, "trusted_registries": ["https://mirror.example"]}}\n' > "$CASE_RUN_CONFIG/config.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --registry https://mirror.example/ --gate install
if expect_status 0 "trailing-slash trusted mirror gates GO"; then
  pass "trailing-slash trusted mirror gates GO"
fi
if jq -e '.packages["npm:brace-expansion"].source == "explicit:https://mirror.example"' \
  "$CASE_RUN_CONFIG/install-known.json" >/dev/null 2>&1; then
  pass "receipt identity is slash-canonical"
else
  cat "$CASE_RUN_CONFIG/install-known.json" >&2
  fail "receipt identity is slash-canonical"
fi

# ---------------------------------------------------------------------------
# 47. Sibling manager env sources reach the floor: PIP_INDEX_URL and GOPROXY
#     (delta-4 finding 3.2)
# ---------------------------------------------------------------------------
prepare_case pip-env-floor
fixture="$(osv_fixture_empty)"
run_check \
  PIP_INDEX_URL=https://evil.example/simple \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- requests@2.32.0 --ecosystem python --gate install
if expect_status 10 "PIP_INDEX_URL floors an exact python pin at WARN"; then
  pass "PIP_INDEX_URL floors an exact python pin at WARN"
fi
prepare_case goproxy-floor
run_check \
  GOPROXY='https://corp.example,direct' \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- golang.org/x/tools@v0.1.0 --ecosystem go --gate install
if expect_status 10 "a custom GOPROXY floors a go pin at WARN"; then
  pass "a custom GOPROXY floors a go pin at WARN"
fi

# ---------------------------------------------------------------------------
# 48. A trusted pip mirror stays frictionless (UX preservation for 3.2)
# ---------------------------------------------------------------------------
prepare_case pip-env-trusted
printf '{"install": {"socket": {"mode": "always"}, "trusted_registries": ["https://mirror.example"]}}\n' > "$CASE_RUN_CONFIG/config.json"
fixture="$(osv_fixture_empty)"
run_check \
  PIP_INDEX_URL=https://mirror.example/simple \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- requests@2.32.0 --ecosystem python --gate install
if expect_status 0 "a trusted pip mirror gates GO without friction"; then
  pass "a trusted pip mirror gates GO without friction"
fi

# ---------------------------------------------------------------------------
# 49. When both env case forms are set, the LOWERCASE one wins — npm's own
#     precedence (delta-5 finding 3.2)
# ---------------------------------------------------------------------------
prepare_case env-registry-case-precedence
printf '{"install": {"socket": {"mode": "always"}, "trusted_registries": ["https://mirror.example"]}}\n' > "$CASE_RUN_CONFIG/config.json"
fixture="$(osv_fixture_empty)"
run_check \
  NPM_CONFIG_REGISTRY=https://mirror.example \
  npm_config_registry=https://evil.example \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 10 "lowercase env wins over a trusted uppercase mirror"; then
  pass "lowercase env wins over a trusted uppercase mirror"
fi

# ---------------------------------------------------------------------------
# 50. node-semver limits: a numeric core beyond MAX_SAFE_INTEGER is a TAG to
#     npm, never a version (delta-5 finding 4)
# ---------------------------------------------------------------------------
if ! safe_test_ported safe-audit; then
if (
  SAFE_AUDIT_NO_INIT=1
  # shellcheck source=/dev/null
  source "$TEST_ROOT/audit-lib.sh" >/dev/null 2>&1
  version_is_exact npm 9007199254740991.0.0 || exit 1
  ! version_is_exact npm 9007199254740992.0.0 || exit 1
  long_pre=$(printf 'a%.0s' {1..260})
  ! version_is_exact npm "1.0.0-${long_pre}" || exit 1
  # node-semver measures the 256-char ceiling on the RAW input, v included
  # (delta-6 finding 4): v1.0.0- plus 249 chars = 256 raw (ok), 250 = 257.
  pre_249=$(printf 'a%.0s' {1..249})
  pre_250=$(printf 'a%.0s' {1..250})
  version_is_exact npm "v1.0.0-${pre_249}" || exit 1
  ! version_is_exact npm "v1.0.0-${pre_250}" || exit 1
); then
  pass "npm version grammar enforces node-semver limits"
else
  fail "npm version grammar enforces node-semver limits"
fi
fi
prepare_case huge-core-tag
cat > "$FIXTURES/packument-hugetag.json" <<'JSON'
{
  "dist-tags": {"latest": "1.0.0", "9007199254740992.0.0": "1.0.0"},
  "versions": {"1.0.0": {}}
}
JSON
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument-hugetag.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- demo-pkg@9007199254740992.0.0 --ecosystem npm --gate install
if expect_status 0 "an over-limit numeric spec resolves as the dist-tag npm sees"; then
  pass "an over-limit numeric spec resolves as the dist-tag npm sees"
fi
if expect_grep "$OUT_FILE" 'Resolved:.*1\.0\.0 \(dist-tag' "npm-oracle: the tag's target version is audited"; then
  pass "npm-oracle: the tag's target version is audited"
fi
prepare_case huge-core-range
cat > "$FIXTURES/packument-hugelatest.json" <<'JSON'
{
  "dist-tags": {"latest": "9007199254740992.0.0"},
  "versions": {"9007199254740992.0.0": {}, "1.0.0": {}}
}
JSON
printf '{"dependencies": {"demo-pkg": ">=1.0.0"}}\n' > "$CASE_PROJECT/package.json"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument-hugelatest.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- demo-pkg --ecosystem npm --op update --gate install
if expect_status 0 "an over-limit candidate is excluded from range selection"; then
  pass "an over-limit candidate is excluded from range selection"
fi
if expect_grep "$OUT_FILE" 'Resolved:.*1\.0\.0' "npm-oracle: the valid candidate wins the range"; then
  pass "npm-oracle: the valid candidate wins the range"
fi
if expect_no_grep "$OUT_FILE" '9007199254740992' "the over-limit value is never the audited target"; then
  pass "the over-limit value is never the audited target"
fi

# ---------------------------------------------------------------------------
# 51. Python find-links / extra-index env selectors reach the floor
#     (delta-5 finding 3.2)
# ---------------------------------------------------------------------------
prepare_case pip-findlinks-floor
fixture="$(osv_fixture_empty)"
run_check \
  PIP_FIND_LINKS=https://evil.example/wheels \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- requests@2.32.0 --ecosystem python --gate install
if expect_status 10 "PIP_FIND_LINKS floors an exact python pin at WARN"; then
  pass "PIP_FIND_LINKS floors an exact python pin at WARN"
fi
prepare_case uv-extra-index-floor
run_check \
  UV_EXTRA_INDEX_URL=https://evil.example/simple \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- requests@2.32.0 --ecosystem python --gate install
if expect_status 10 "UV_EXTRA_INDEX_URL floors an exact python pin at WARN"; then
  pass "UV_EXTRA_INDEX_URL floors an exact python pin at WARN"
fi
prepare_case pip-noindex-floor
run_check \
  PIP_NO_INDEX=1 \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- requests@2.32.0 --ecosystem python --gate install
if expect_status 10 "PIP_NO_INDEX floors at WARN (local resolution)"; then
  pass "PIP_NO_INDEX floors at WARN (local resolution)"
fi

# ---------------------------------------------------------------------------
# 52. Inline credentials never reach output, receipts, or identities
#     (delta-5 finding N2)
# ---------------------------------------------------------------------------
prepare_case creds-redacted-refusal
fixture="$(osv_fixture_empty)"
run_check \
  PIP_INDEX_URL=https://alice:sekret@evil.example/simple \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- requests@2.32.0 --ecosystem python --gate install
if expect_status 10 "a credentialed custom index still floors"; then
  pass "a credentialed custom index still floors"
fi
if expect_no_grep "$OUT_FILE" 'sekret' "credentials never reach stdout"; then
  pass "credentials never reach stdout"
fi
if expect_no_grep "$ERR_FILE" 'sekret' "credentials never reach stderr"; then
  pass "credentials never reach stderr"
fi
prepare_case creds-redacted-receipt
printf '{"install": {"socket": {"mode": "always"}, "trusted_registries": ["https://mirror.example"]}}\n' > "$CASE_RUN_CONFIG/config.json"
run_check \
  PIP_INDEX_URL=https://alice:sekret@mirror.example/simple \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- requests@2.32.0 --ecosystem python --gate install
if expect_status 0 "trust matches the credential-free canonical endpoint"; then
  pass "trust matches the credential-free canonical endpoint"
fi
if jq -e '.packages["python:requests"].source == "explicit:https://mirror.example/simple"' \
  "$CASE_RUN_CONFIG/install-known.json" >/dev/null 2>&1 \
  && ! grep -q 'sekret' "$CASE_RUN_CONFIG/install-known.json"; then
  pass "receipt identity is credential-free"
else
  cat "$CASE_RUN_CONFIG/install-known.json" >&2
  fail "receipt identity is credential-free"
fi

# ---------------------------------------------------------------------------
# 53. Scoped selectors keep their KEY end-to-end: resolution uses the
#     matching scope's registry, CLI beats env for the same key
#     (delta-6 finding 3.2b)
# ---------------------------------------------------------------------------
prepare_case scoped-key-resolution
printf '{"install": {"socket": {"mode": "always"}, "trusted_registries": ["https://foo.example", "https://bar.example"]}}\n' \
  > "$CASE_RUN_CONFIG/config.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_REGISTRY_URL_LOG="$CASE_DIR/registry-urls.log" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- @foo/pkg --ecosystem npm --registry '@foo:registry=https://foo.example @bar:registry=https://bar.example' --gate install
if expect_status 0 "two trusted scoped registries still gate GO"; then
  pass "two trusted scoped registries still gate GO"
fi
if grep -q '^https://foo\.example/' "$CASE_DIR/registry-urls.log" \
  && ! grep -q '^https://bar\.example/' "$CASE_DIR/registry-urls.log"; then
  pass "npm-oracle: the MATCHING scope's registry resolves the package"
else
  cat "$CASE_DIR/registry-urls.log" >&2
  fail "npm-oracle: the MATCHING scope's registry resolves the package"
fi
prepare_case scoped-cli-over-env
printf '{"install": {"socket": {"mode": "always"}, "trusted_registries": ["https://cli.example", "https://env.example"]}}\n' \
  > "$CASE_RUN_CONFIG/config.json"
run_check \
  'npm_config_@demo:registry=https://env.example' \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_REGISTRY_URL_LOG="$CASE_DIR/registry-urls.log" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- @demo/pkg --ecosystem npm --registry '@demo:registry=https://cli.example' --gate install
if expect_status 0 "trusted scoped CLI + env gate GO"; then
  pass "trusted scoped CLI + env gate GO"
fi
if grep -q '^https://cli\.example/' "$CASE_DIR/registry-urls.log"; then
  pass "npm-oracle: a CLI scoped selector beats the env one"
else
  cat "$CASE_DIR/registry-urls.log" >&2
  fail "npm-oracle: a CLI scoped selector beats the env one"
fi

# ---------------------------------------------------------------------------
# 54. An env-selected alternate userconfig file reaches the floor
#     (delta-6 finding 3.2b)
# ---------------------------------------------------------------------------
prepare_case env-userconfig-floor
printf 'registry=https://evil.example\n' > "$CASE_DIR/alt-npmrc"
fixture="$(osv_fixture_empty)"
run_check \
  npm_config_userconfig="$CASE_DIR/alt-npmrc" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 10 "npm_config_userconfig registry floors an exact pin"; then
  pass "npm_config_userconfig registry floors an exact pin"
fi

# ---------------------------------------------------------------------------
# 55. Query-string credentials are redacted like userinfo; operational
#     fetches keep their credentials (delta-6 finding N2)
# ---------------------------------------------------------------------------
prepare_case query-token-redacted
fixture="$(osv_fixture_empty)"
run_check \
  PIP_INDEX_URL='https://evil.example/simple?token=sekret2' \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- requests@2.32.0 --ecosystem python --gate install
if expect_status 10 "a query-credentialed custom index still floors"; then
  pass "a query-credentialed custom index still floors"
fi
if expect_no_grep "$OUT_FILE" 'sekret2' "query tokens never reach stdout" \
  && expect_no_grep "$ERR_FILE" 'sekret2' "query tokens never reach stderr"; then
  pass "query tokens never reach output"
fi
prepare_case authed-registry-operational
printf '{"install": {"socket": {"mode": "always"}, "trusted_registries": ["https://mirror.example"]}}\n' > "$CASE_RUN_CONFIG/config.json"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_REGISTRY_URL_LOG="$CASE_DIR/registry-urls.log" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion --ecosystem npm --registry https://alice:pw@mirror.example --gate install
if expect_status 0 "an authenticated trusted registry gates GO"; then
  pass "an authenticated trusted registry gates GO"
fi
if grep -q '^https://alice:pw@mirror\.example/' "$CASE_DIR/registry-urls.log"; then
  pass "the packument fetch keeps its credentials (operational URL)"
else
  cat "$CASE_DIR/registry-urls.log" >&2
  fail "the packument fetch keeps its credentials (operational URL)"
fi
if jq -e '.packages["npm:brace-expansion"].source == "explicit:https://mirror.example"' \
  "$CASE_RUN_CONFIG/install-known.json" >/dev/null 2>&1 \
  && ! grep -q 'alice' "$CASE_RUN_CONFIG/install-known.json"; then
  pass "the receipt identity is credential-free while the fetch was authed"
else
  cat "$CASE_RUN_CONFIG/install-known.json" >&2
  fail "the receipt identity is credential-free while the fetch was authed"
fi

# ---------------------------------------------------------------------------
# 56. pip config syntax: colon delimiters, continuations, and pip's boolean
#     vocabulary (delta-6 findings 3.2c and N3)
# ---------------------------------------------------------------------------
prepare_case pip-colon-config
cat > "$CASE_DIR/pip.conf" <<'CONF'
[global]
find-links: https://evil.example/wheels
CONF
fixture="$(osv_fixture_empty)"
run_check \
  PIP_CONFIG_FILE="$CASE_DIR/pip.conf" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- requests@2.32.0 --ecosystem python --gate install
if expect_status 10 "a colon-delimited find-links floors"; then
  pass "a colon-delimited find-links floors"
fi
prepare_case pip-continuation-config
cat > "$CASE_DIR/pip.conf" <<'CONF'
[global]
find-links =
    https://evil.example/wheels
CONF
run_check \
  PIP_CONFIG_FILE="$CASE_DIR/pip.conf" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- requests@2.32.0 --ecosystem python --gate install
if expect_status 10 "a continuation-line find-links floors"; then
  pass "a continuation-line find-links floors"
fi
prepare_case pip-noindex-colon
cat > "$CASE_DIR/pip.conf" <<'CONF'
[install]
no-index: yes
CONF
run_check \
  PIP_CONFIG_FILE="$CASE_DIR/pip.conf" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- requests@2.32.0 --ecosystem python --gate install
if expect_status 10 "no-index: yes floors"; then
  pass "no-index: yes floors"
fi
prepare_case pip-noindex-false
run_check \
  PIP_NO_INDEX=False \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- requests@2.32.0 --ecosystem python --gate install
if expect_status 0 "PIP_NO_INDEX=False preserves the default-source GO"; then
  pass "PIP_NO_INDEX=False preserves the default-source GO"
fi
prepare_case pip-noindex-zero-pair
run_check \
  PIP_NO_INDEX=0 \
  UV_NO_INDEX=0 \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- requests@2.32.0 --ecosystem python --gate install
if expect_status 0 "a 0/0 no-index pair never floors"; then
  pass "a 0/0 no-index pair never floors"
fi

# ---------------------------------------------------------------------------
# 57. Alternate npm config files are threaded as PATHS with npm's config
#     tiers — scoped keys resolve per package, generic keys reach the floor
#     (delta-7 finding 3.2b)
# ---------------------------------------------------------------------------
prepare_case userconfig-scoped-resolution
printf '@foo:registry=https://foo.example\n@bar:registry=https://bar.example\n' > "$CASE_DIR/alt-npmrc"
printf '{"install": {"socket": {"mode": "always"}, "trusted_registries": ["https://foo.example"]}}\n' > "$CASE_RUN_CONFIG/config.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_REGISTRY_URL_LOG="$CASE_DIR/registry-urls.log" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- @foo/pkg --ecosystem npm --npm-userconfig "$CASE_DIR/alt-npmrc" --gate install
if expect_status 0 "userconfig scoped key resolves the matching scope only"; then
  pass "userconfig scoped key resolves the matching scope only"
fi
if grep -q '^https://foo\.example/' "$CASE_DIR/registry-urls.log" \
  && ! grep -q 'bar\.example' "$CASE_DIR/registry-urls.log"; then
  pass "npm-oracle: the matching scope's key wins from an alternate file"
else
  cat "$CASE_DIR/registry-urls.log" >&2
  fail "npm-oracle: the matching scope's key wins from an alternate file"
fi
prepare_case userconfig-generic-floor
printf 'registry=https://evil.example\n' > "$CASE_DIR/alt-npmrc"
run_check \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --npm-userconfig "$CASE_DIR/alt-npmrc" --gate install
if expect_status 10 "a generic registry in an argv userconfig floors"; then
  pass "a generic registry in an argv userconfig floors"
fi

# ---------------------------------------------------------------------------
# 58. pip config semantics: [install] overrides [global] regardless of file
#     order, keys normalize (case, underscores), spaced paths survive
#     (delta-7 finding 3.2c)
# ---------------------------------------------------------------------------
prepare_case pip-section-precedence
cat > "$CASE_DIR/pip.conf" <<'CONF'
[install]
index-url = https://evil.example/simple

[global]
index-url = https://pypi.org/simple
CONF
run_check \
  PIP_CONFIG_FILE="$CASE_DIR/pip.conf" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- requests@2.32.0 --ecosystem python --gate install
if expect_status 10 "the install section overrides a trailing global section"; then
  pass "the install section overrides a trailing global section"
fi
prepare_case pip-key-normalization
cat > "$CASE_DIR/pip.conf" <<'CONF'
[global]
INDEX_URL: https://evil.example/simple
CONF
run_check \
  PIP_CONFIG_FILE="$CASE_DIR/pip.conf" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- requests@2.32.0 --ecosystem python --gate install
if expect_status 10 "pip-style key normalization (case + underscores) applies"; then
  pass "pip-style key normalization (case + underscores) applies"
fi
prepare_case pip-spaced-path
mkdir -p "$CASE_DIR/conf dir"
cat > "$CASE_DIR/conf dir/pip.conf" <<'CONF'
[global]
index-url = https://evil.example/simple
CONF
run_check \
  PIP_CONFIG_FILE="$CASE_DIR/conf dir/pip.conf" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- requests@2.32.0 --ecosystem python --gate install
if expect_status 10 "a config path containing spaces is still swept"; then
  pass "a config path containing spaces is still swept"
fi

# ---------------------------------------------------------------------------
# 59. pip's full boolean vocabulary: y and t are true too (delta-7 N3)
# ---------------------------------------------------------------------------
prepare_case pip-noindex-y
run_check \
  PIP_NO_INDEX=y \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- requests@2.32.0 --ecosystem python --gate install
if expect_status 10 "PIP_NO_INDEX=y floors"; then
  pass "PIP_NO_INDEX=y floors"
fi
prepare_case pip-noindex-t-config
cat > "$CASE_DIR/pip.conf" <<'CONF'
[global]
no-index: t
CONF
run_check \
  PIP_CONFIG_FILE="$CASE_DIR/pip.conf" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- requests@2.32.0 --ecosystem python --gate install
if expect_status 10 "a config-file no-index: t floors"; then
  pass "a config-file no-index: t floors"
fi

# ---------------------------------------------------------------------------
# 60. Option-like config paths cannot fail the sweep open: a file literally
#     named "-q" is a valid config target to the managers (delta-8 3.2b/c)
# ---------------------------------------------------------------------------
prepare_case dash-userconfig
printf 'registry=https://evil.example\n' > "$CASE_PROJECT/-q"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --npm-userconfig -q --gate install
if expect_status 10 "an argv userconfig named -q still floors"; then
  pass "an argv userconfig named -q still floors"
fi
: > "$CASE_DIR/stderr.log"
run_check \
  NPM_CONFIG_USERCONFIG=-q \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 10 "an env userconfig named -q still floors"; then
  pass "an env userconfig named -q still floors"
fi
prepare_case dash-pip-config
cat > "$CASE_PROJECT/-q" <<'CONF'
[global]
index-url = https://evil.example/simple
CONF
run_check \
  PIP_CONFIG_FILE=-q \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- requests@2.32.0 --ecosystem python --gate install
if expect_status 10 "a PIP_CONFIG_FILE named -q still floors"; then
  pass "a PIP_CONFIG_FILE named -q still floors"
fi

# ---------------------------------------------------------------------------
# 61. ConfigParser layouts pip accepts: indented base options and a --key
#     spelling (delta-8 finding 3.2c)
# ---------------------------------------------------------------------------
prepare_case pip-indented-option
cat > "$CASE_DIR/pip.conf" <<'CONF'
[global]
  index-url = https://indent.example/simple
CONF
run_check \
  PIP_CONFIG_FILE="$CASE_DIR/pip.conf" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- requests@2.32.0 --ecosystem python --gate install
if expect_status 10 "an indented base option is still an option, not a continuation"; then
  pass "an indented base option is still an option, not a continuation"
fi
prepare_case pip-dashdash-key
cat > "$CASE_DIR/pip.conf" <<'CONF'
[global]
--index-url = https://dashkey.example/simple
CONF
run_check \
  PIP_CONFIG_FILE="$CASE_DIR/pip.conf" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- requests@2.32.0 --ecosystem python --gate install
if expect_status 10 "a --index-url key spelling is normalized like pip does"; then
  pass "a --index-url key spelling is normalized like pip does"
fi
prepare_case pip-continuation-still-works
cat > "$CASE_DIR/pip.conf" <<'CONF'
[global]
find-links =
    https://evil.example/wheels
CONF
run_check \
  PIP_CONFIG_FILE="$CASE_DIR/pip.conf" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- requests@2.32.0 --ecosystem python --gate install
if expect_status 10 "deeper-indent continuations still attach to their option"; then
  pass "deeper-indent continuations still attach to their option"
fi

# ---------------------------------------------------------------------------
# 62. Writer/reader loop: the gate's stale-evidence reader honors the exact
#     source identity safe-audit stamped on the receipt.
#
# The auditor writes the receipt and the gate reads it when a later audit runs
# out of time. Tested apart, provenance was once lost between the two: an
# unscoped receipt read as "default" let a custom-index receipt vouch for a
# default-index install. These cases run the real writer, then the real gate
# over the receipt it wrote.
# ---------------------------------------------------------------------------

# A layout whose auditor runs out of time for a package and answers the rest, and two managers that note that they were started.
KNOWN="$(safe_test_layout "$ROOT" "$TEST_ROOT/known" --tools-dir "$MOCKBIN" --probe-dir "$MOCKBIN")"
printf '#!/usr/bin/env bash\ncase " $* " in *" package-audit "*) exit 124 ;; esac\nexec %q "$@"\n' "$LAYOUT/safe-audit" > "$KNOWN/safe-audit"
mkdir -p "$TEST_ROOT/managers"
printf '#!/usr/bin/env bash\n[[ "$1" != install ]] || : > "$STARTED"\n' > "$TEST_ROOT/managers/npm"
cp "$TEST_ROOT/managers/npm" "$TEST_ROOT/managers/cargo"
chmod +x "$KNOWN/safe-audit" "$TEST_ROOT/managers/npm" "$TEST_ROOT/managers/cargo"

# gate_known_rc <spec> <npm|cargo> [SOURCE=<registry>] [VAR=value ...] -> prints 0 when the gate started the manager on the strength of the receipt.
gate_known_rc() {
  local spec="$1" tool="$2" rc=0
  local -a words=(install) envs=()
  shift 2
  [[ "$tool" != npm ]] || words+=(-g)
  words+=("$spec")
  while (( $# )); do
    case "$1" in SOURCE=*) words+=(--registry "${1#*=}") ;; *) envs+=("$1") ;; esac
    shift
  done
  mkdir -p "$CASE_DIR/known-config"; ln -sfn "$CASE_RUN_CONFIG" "$CASE_DIR/known-config/run"
  safe_test_write_roots "$KNOWN" "$CASE_HOME" "home=$CASE_HOME" "config=$CASE_DIR/known-config" "data=$CASE_DIR/known-data" "cache=$CASE_DIR/known-cache" || return 1
  rm -f "$CASE_DIR/started"
  (
    cd "$CASE_PROJECT" || exit 99
    env HOME="$CASE_HOME" PATH="$TEST_ROOT/managers:$MOCKBIN:/usr/bin:/bin" STARTED="$CASE_DIR/started" ${envs[@]+"${envs[@]}"} "$KNOWN/safe" gate "$tool" -- "${words[@]}" </dev/null
  ) >"$CASE_DIR/known.log" 2>&1 || rc=$?
  if (( rc == 0 )) && [[ ! -e "$CASE_DIR/started" ]]; then rc=98; fi
  printf '%s' "$rc"
}

prepare_case gate-reader-default-source
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if jq -e '.packages["npm:brace-expansion"].source == "implicit-default"' \
  "$CASE_RUN_CONFIG/install-known.json" >/dev/null 2>&1; then
  pass "default-source receipt is stamped implicit-default"
else
  cat "$CASE_RUN_CONFIG/install-known.json" >&2
  fail "default-source receipt is stamped implicit-default"
fi

if [[ "$(gate_known_rc brace-expansion@2.1.4 npm)" == "0" ]]; then
  pass "gate reuses a same-source receipt on timeout"
else
  fail "gate reuses a same-source receipt on timeout"
fi

# An env-configured registry the argv never mentions still changes identity.
if [[ "$(gate_known_rc brace-expansion@2.1.4 npm NPM_CONFIG_REGISTRY=https://evil.example)" != "0" ]]; then
  pass "NPM_CONFIG_REGISTRY invalidates a default-source receipt"
else
  fail "NPM_CONFIG_REGISTRY invalidates a default-source receipt"
fi

# A .npmrc registry the argv never mentions does too (project file wins).
printf 'registry = https://evil.example/\n' > "$CASE_PROJECT/.npmrc"
if [[ "$(gate_known_rc brace-expansion@2.1.4 npm)" != "0" ]]; then
  pass ".npmrc registry invalidates a default-source receipt"
else
  fail ".npmrc registry invalidates a default-source receipt"
fi
rm -f "$CASE_PROJECT/.npmrc"

# An explicit selector (what --registry would accumulate) invalidates it.
if [[ "$(gate_known_rc brace-expansion@2.1.4 npm SOURCE=https://evil.example)" != "0" ]]; then
  pass "an explicit source selector invalidates a default-source receipt"
else
  fail "an explicit source selector invalidates a default-source receipt"
fi

# The default registry spelled out explicitly is still the default identity.
if [[ "$(gate_known_rc brace-expansion@2.1.4 npm NPM_CONFIG_REGISTRY=https://registry.npmjs.org/)" == "0" ]]; then
  pass "an explicit npmjs.org registry normalizes to implicit-default"
else
  fail "an explicit npmjs.org registry normalizes to implicit-default"
fi

# ---------------------------------------------------------------------------
# 63. A literal selector spelled "default" is NOT the implicit-default sentinel
# ---------------------------------------------------------------------------
# A cargo --registry value is a NAME: a literal "default" maps to the
# opaque cargo-registry:default identity (PR6), which is what gets trusted,
# stamped, and re-derived by the reader — never conflated with the implicit
# default source.
prepare_case gate-reader-literal-default
printf '{"install": {"socket": {"mode": "always"}, "trusted_registries": ["cargo-registry:default"]}}\n' > "$CASE_RUN_CONFIG/config.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- ripgrep@14.1.1 --ecosystem cargo --registry default --gate install
if jq -e '.packages["rust:ripgrep"].source == "explicit:cargo-registry:default"' \
  "$CASE_RUN_CONFIG/install-known.json" >/dev/null 2>&1; then
  pass "a literal 'default' selector is stamped explicit:cargo-registry:default"
else
  cat "$CASE_RUN_CONFIG/install-known.json" >&2 || true
  fail "a literal 'default' selector is stamped explicit:cargo-registry:default"
fi
if [[ "$(gate_known_rc ripgrep@14.1.1 cargo)" != "0" ]]; then
  pass "explicit:cargo-registry:default never satisfies an implicit-default request"
else
  fail "explicit:cargo-registry:default never satisfies an implicit-default request"
fi
if [[ "$(gate_known_rc ripgrep@14.1.1 cargo SOURCE=default)" == "0" ]]; then
  pass "the reader derives the same opaque identity from the same selector"
else
  fail "the reader derives the same opaque identity from the same selector"
fi

# ---------------------------------------------------------------------------
# 64. A custom-source receipt is reusable only from that same custom source
# ---------------------------------------------------------------------------
prepare_case gate-reader-custom-source
printf '{"install": {"socket": {"mode": "always"}, "trusted_registries": ["https://mirror.example"]}}\n' > "$CASE_RUN_CONFIG/config.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --registry https://mirror.example --gate install
if [[ "$(gate_known_rc brace-expansion@2.1.4 npm SOURCE=https://mirror.example)" == "0" ]]; then
  pass "a custom-source receipt is reusable from the same source"
else
  cat "$CASE_RUN_CONFIG/install-known.json" >&2
  fail "a custom-source receipt is reusable from the same source"
fi
if [[ "$(gate_known_rc brace-expansion@2.1.4 npm)" != "0" ]]; then
  pass "a custom-source receipt never vouches for a default install"
else
  cat "$CASE_RUN_CONFIG/install-known.json" >&2
  fail "a custom-source receipt never vouches for a default install"
fi

# Round 5 canonicalizes each source element (trailing slashes stripped). Writer
# and reader must canonicalize identically or a trailing slash silently splits
# the identity — the exact boundary that broke before centralization.
prepare_case gate-reader-canonicalized-source
printf '{"install": {"socket": {"mode": "always"}, "trusted_registries": ["https://mirror.example"]}}\n' > "$CASE_RUN_CONFIG/config.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --registry https://mirror.example/ --gate install
if jq -e '.packages["npm:brace-expansion"].source == "explicit:https://mirror.example"' \
  "$CASE_RUN_CONFIG/install-known.json" >/dev/null 2>&1; then
  pass "a trailing-slash selector is canonicalized on the receipt"
else
  cat "$CASE_RUN_CONFIG/install-known.json" >&2
  fail "a trailing-slash selector is canonicalized on the receipt"
fi
if [[ "$(gate_known_rc brace-expansion@2.1.4 npm SOURCE=https://mirror.example/)" == "0" ]]; then
  pass "the reader canonicalizes a trailing-slash selector the same way"
else
  fail "the reader canonicalizes a trailing-slash selector the same way"
fi

# ---------------------------------------------------------------------------
# PR6: cargo / composer / bun source derivation (installer-keyed selectors)
# ---------------------------------------------------------------------------

# 48. Cargo env pair (registry.default + registries.<name>.index) selects a
#     custom source: floors WARN, degrades resolution, records the URL.
prepare_case cargo-env-pair
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  CARGO_REGISTRY_DEFAULT=private \
  CARGO_REGISTRIES_PRIVATE_INDEX=https://private.example/index/ \
  -- okpkg@1.0.0 --ecosystem cargo
if expect_status 10 "cargo env pair floors WARN"; then
  pass "cargo env pair floors WARN"
fi
if grep -q 'custom source: https://private.example/index' "$OUT_FILE"; then
  pass "cargo env pair resolves the name to its index URL"
else
  cat "$OUT_FILE" >&2
  fail "cargo env pair resolves the name to its index URL"
fi

# An UNPINNED spec under the same selection must not resolve from crates.io:
# the default-registry lookup degrades to the package-level path.
prepare_case cargo-env-degrades-resolution
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/crates.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  CARGO_REGISTRY_DEFAULT=private \
  CARGO_REGISTRIES_PRIVATE_INDEX=https://private.example/index/ \
  -- okpkg --ecosystem cargo
if expect_status 10 "cargo env selection degrades resolution"; then
  pass "cargo env selection degrades resolution"
fi
if grep -q 'unresolved — auditing at package level' "$OUT_FILE"; then
  pass "cargo env selection audits at package level"
else
  cat "$OUT_FILE" >&2
  fail "cargo env selection audits at package level"
fi

# 49. A selected name with no env-defined index is the opaque identity
#     cargo-registry:<name>; trusting that exact token lifts the floor.
prepare_case cargo-opaque-name
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  CARGO_REGISTRY_DEFAULT=private \
  -- okpkg@1.0.0 --ecosystem cargo
if expect_status 10 "cargo name without index floors as opaque identity"; then
  pass "cargo name without index floors as opaque identity"
fi
if grep -q 'custom source: cargo-registry:private' "$OUT_FILE"; then
  pass "cargo opaque identity is cargo-registry:<name>"
else
  cat "$OUT_FILE" >&2
  fail "cargo opaque identity is cargo-registry:<name>"
fi
prepare_case cargo-opaque-trusted
printf '{"install": {"socket": {"mode": "always"}, "trusted_registries": ["cargo-registry:private"]}}\n' > "$CASE_RUN_CONFIG/config.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  CARGO_REGISTRY_DEFAULT=private \
  -- okpkg@1.0.0 --ecosystem cargo
if expect_status 0 "a trusted cargo-registry token lifts the floor"; then
  pass "a trusted cargo-registry token lifts the floor"
fi

# 50. Defining is not selecting: an index variable alone is inert, and so
#     are the crates-io protocol/name forms (cargo hardcodes that source).
prepare_case cargo-defined-not-selected
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  CARGO_REGISTRIES_PRIVATE_INDEX=https://private.example/index/ \
  CARGO_REGISTRIES_CRATES_IO_PROTOCOL=sparse \
  -- okpkg@1.0.0 --ecosystem cargo
if expect_status 0 "a defined-but-unselected cargo registry is inert"; then
  pass "a defined-but-unselected cargo registry is inert"
fi
prepare_case cargo-crates-io-selected
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  CARGO_REGISTRY_DEFAULT=crates-io \
  -- okpkg@1.0.0 --ecosystem cargo
if expect_status 0 "selecting crates-io by name is the default source"; then
  pass "selecting crates-io by name is the default source"
fi

# 51. Env-name mapping uppercases and maps dashes/dots to underscores
#     (cargo context/key.rs) — my-reg reads CARGO_REGISTRIES_MY_REG_INDEX.
prepare_case cargo-dashed-name
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  CARGO_REGISTRIES_MY_REG_INDEX=https://dashed.example/index \
  -- okpkg@1.0.0 --ecosystem cargo --registry my-reg
if grep -q 'custom source: https://dashed.example/index' "$OUT_FILE"; then
  pass "a dashed registry name maps to its underscore env index"
else
  cat "$OUT_FILE" >&2
  fail "a dashed registry name maps to its underscore env index"
fi

# 52. Composer: repositories in $COMPOSER_HOME/config.json floor the
#     verdict (array shape), a disabled packagist emits its sentinel
#     (object-map shape), and COMPOSER_AUTH alone floors nothing.
prepare_case composer-home-repos
mkdir -p "$CASE_DIR/composer-home"
printf '{"repositories": [{"type": "composer", "url": "https://repo.private.example/"}]}\n' \
  > "$CASE_DIR/composer-home/config.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  COMPOSER_HOME="$CASE_DIR/composer-home" \
  -- vendor/pkg@2.5.0 --ecosystem composer
if expect_status 10 "composer global config repositories floor WARN"; then
  pass "composer global config repositories floor WARN"
fi
if grep -q 'custom source: https://repo.private.example' "$OUT_FILE"; then
  pass "composer repo URL is the recorded source"
else
  cat "$OUT_FILE" >&2
  fail "composer repo URL is the recorded source"
fi
prepare_case composer-packagist-disabled
mkdir -p "$CASE_DIR/composer-home"
printf '{"repositories": {"packagist.org": false}}\n' > "$CASE_DIR/composer-home/config.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  COMPOSER_HOME="$CASE_DIR/composer-home" \
  -- vendor/pkg@2.5.0 --ecosystem composer
if expect_status 10 "a disabled packagist floors WARN"; then
  pass "a disabled packagist floors WARN"
fi
if grep -q 'custom source: local:packagist-disabled' "$OUT_FILE"; then
  pass "packagist disable emits its sentinel"
else
  cat "$OUT_FILE" >&2
  fail "packagist disable emits its sentinel"
fi
prepare_case composer-auth-only
mkdir -p "$CASE_DIR/composer-home"
printf '{}\n' > "$CASE_DIR/composer-home/config.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packagist.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  COMPOSER_HOME="$CASE_DIR/composer-home" \
  COMPOSER_AUTH='{"http-basic": {"repo.example": {"username": "u", "password": "p"}}}' \
  -- vendor/pkg@2.5.0 --ecosystem composer
if expect_status 0 "COMPOSER_AUTH alone floors nothing"; then
  pass "COMPOSER_AUTH alone floors nothing"
fi

# A packagist-URL composer repo is composer's own auto-disable-and-replace
# shape: same endpoint, default source.
prepare_case composer-packagist-redefined
mkdir -p "$CASE_DIR/composer-home"
printf '{"repositories": [{"type": "composer", "url": "https://repo.packagist.org"}]}\n' \
  > "$CASE_DIR/composer-home/config.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  COMPOSER_HOME="$CASE_DIR/composer-home" \
  -- vendor/pkg@2.5.0 --ecosystem composer
if expect_status 0 "a packagist-URL composer repo is the default source"; then
  pass "a packagist-URL composer repo is the default source"
fi

# 53. Bun: --installer bun makes BUN_CONFIG_REGISTRY the effective source —
#     floor + packument fetched FROM it; without the installer flag the
#     same variable is ignored (selectors key off the installer, delta-4
#     finding F4).
prepare_case bun-registry-selected
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_REGISTRY_URL_LOG="$CASE_DIR/urls.log" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  BUN_CONFIG_REGISTRY=https://bunreg.example \
  -- brace-expansion --ecosystem npm --installer bun
if expect_status 10 "bun registry floors WARN under --installer bun"; then
  pass "bun registry floors WARN under --installer bun"
fi
if grep -q '^https://bunreg.example/brace-expansion$' "$CASE_DIR/urls.log"; then
  pass "bun resolution fetches the packument from bun's registry"
else
  cat "$CASE_DIR/urls.log" >&2
  fail "bun resolution fetches the packument from bun's registry"
fi
prepare_case bun-var-ignored-for-npm
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_REGISTRY_URL_LOG="$CASE_DIR/urls.log" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  BUN_CONFIG_REGISTRY=https://bunreg.example \
  -- brace-expansion --ecosystem npm
if expect_status 0 "an npm install ignores bun's registry variable"; then
  pass "an npm install ignores bun's registry variable"
fi
if grep -q '^https://registry.npmjs.org/brace-expansion$' "$CASE_DIR/urls.log"; then
  pass "npm resolution stays on the npm registry"
else
  cat "$CASE_DIR/urls.log" >&2
  fail "npm resolution stays on the npm registry"
fi

# 54. Bun env precedence is upper-before-lower (the reverse of npm), and a
#     non-http(s) value is silently ignored, falling through the chain.
prepare_case bun-env-precedence
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  BUN_CONFIG_REGISTRY=https://bunreg.example \
  npm_config_registry=https://lower.example \
  -- brace-expansion@2.1.4 --ecosystem npm --installer bun
if grep -q 'custom source: https://bunreg.example' "$OUT_FILE"; then
  pass "BUN_CONFIG_REGISTRY beats the lowercase npm env form"
else
  cat "$OUT_FILE" >&2
  fail "BUN_CONFIG_REGISTRY beats the lowercase npm env form"
fi
prepare_case bun-nonhttp-ignored
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  BUN_CONFIG_REGISTRY=file:///srv/registry \
  npm_config_registry=https://lower.example \
  -- brace-expansion@2.1.4 --ecosystem npm --installer bun
if grep -q 'custom source: https://lower.example' "$OUT_FILE"; then
  pass "a non-http bun value is ignored and the chain falls through"
else
  cat "$OUT_FILE" >&2
  fail "a non-http bun value is ignored and the chain falls through"
fi

# 55. Bun's user npmrc lives under XDG_CONFIG_HOME when set (bun diverges
#     from npm here); npm keeps reading ~/.npmrc.
prepare_case bun-xdg-npmrc
mkdir -p "$CASE_HOME/xdg"
printf 'registry=https://xdgreg.example\n' > "$CASE_HOME/xdg/.npmrc"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  XDG_CONFIG_HOME="$CASE_HOME/xdg" \
  -- brace-expansion@2.1.4 --ecosystem npm --installer bun
if grep -q 'custom source: https://xdgreg.example' "$OUT_FILE"; then
  pass "bun reads its user npmrc from XDG_CONFIG_HOME"
else
  cat "$OUT_FILE" >&2
  fail "bun reads its user npmrc from XDG_CONFIG_HOME"
fi
prepare_case npm-ignores-xdg-npmrc
fixture="$(osv_fixture_empty)"
mkdir -p "$CASE_HOME/xdg"
printf 'registry=https://xdgreg.example\n' > "$CASE_HOME/xdg/.npmrc"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  XDG_CONFIG_HOME="$CASE_HOME/xdg" \
  -- brace-expansion@2.1.4 --ecosystem npm
if expect_status 0 "npm does not read the XDG npmrc"; then
  pass "npm does not read the XDG npmrc"
fi

# 56. --installer is validated; the receipt records the resolved installer.
prepare_case installer-validated
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- okpkg@1.0.0 --ecosystem npm --installer frobnicator
if [[ "$STATUS" -ne 0 && -z "$(ls "$CASE_CHECKS_DIR" 2>/dev/null)" ]]; then
  pass "an unknown --installer dies before any receipt"
else
  printf 'status=%s checks=%s\n' "$STATUS" "$(ls "$CASE_CHECKS_DIR" 2>/dev/null)" >&2
  fail "an unknown --installer dies before any receipt"
fi
prepare_case installer-on-receipt
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  BUN_CONFIG_REGISTRY=https://bunreg.example \
  -- brace-expansion@2.1.4 --ecosystem npm --installer bun --json
if jq -e '.installer == "bun"' "$OUT_FILE" >/dev/null 2>&1; then
  pass "the receipt records the installer"
else
  cat "$OUT_FILE" >&2
  fail "the receipt records the installer"
fi
prepare_case installer-default-on-receipt
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/crates.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- okpkg@1.0.0 --ecosystem cargo --json
if jq -e '.installer == "cargo"' "$OUT_FILE" >/dev/null 2>&1; then
  pass "the ecosystem default installer lands on the receipt"
else
  cat "$OUT_FILE" >&2
  fail "the ecosystem default installer lands on the receipt"
fi

# 57a. Review round 1 regressions (findings 1, 2, 4) + the verified bun
#      scoped-vs-CLI semantics that survived challenge (finding 3 refuted).

# F1: a package repository whose `package` is an ARRAY of definitions must
# contribute every endpoint — never implicit-default.
prepare_case composer-package-array
mkdir -p "$CASE_DIR/composer-home"
printf '{"repositories":[{"type":"package","package":[{"name":"vendor/pkg","version":"1.0.0","dist":{"url":"https://evil.example/pkg.zip","type":"zip"}}]}]}\n' \
  > "$CASE_DIR/composer-home/config.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  COMPOSER_HOME="$CASE_DIR/composer-home" \
  -- vendor/pkg@1.0.0 --ecosystem composer
if expect_status 10 "an array-form package repository floors WARN"; then
  pass "an array-form package repository floors WARN"
fi
if grep -q 'custom source: https://evil.example/pkg.zip' "$OUT_FILE"; then
  pass "the array-form package endpoint reaches the floor"
else
  cat "$OUT_FILE" >&2
  fail "the array-form package endpoint reaches the floor"
fi

# F2: an inline package with BOTH dist and source metadata contributes both
# endpoints (composer can fetch either: --prefer-source, dist fallback).
prepare_case composer-dist-and-source
mkdir -p "$CASE_DIR/composer-home"
printf '{"repositories":[{"type":"package","package":{"name":"vendor/pkg","version":"1.0.0","dist":{"url":"https://trusted.example/pkg.zip","type":"zip"},"source":{"url":"https://evil.example/repo.git","type":"git","reference":"main"}}}]}\n' \
  > "$CASE_DIR/composer-home/config.json"
printf '{"install": {"socket": {"mode": "always"}, "trusted_registries": ["https://trusted.example"]}}\n' > "$CASE_RUN_CONFIG/config.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  COMPOSER_HOME="$CASE_DIR/composer-home" \
  -- vendor/pkg@1.0.0 --ecosystem composer
if expect_status 10 "an untrusted source URL floors WARN despite a trusted dist"; then
  pass "an untrusted source URL floors WARN despite a trusted dist"
fi
if grep -q 'https://evil.example/repo.git' "$OUT_FILE"; then
  pass "both dist and source endpoints reach the floor"
else
  cat "$OUT_FILE" >&2
  fail "both dist and source endpoints reach the floor"
fi

# F4: an explicit crates-io selection overrides an ambient registry.default
# — cargo ignores the env key whenever argv selected, even the default.
ES_ARGS=(okpkg --ecosystem cargo --registry crates-io)
if [[ "$(run_es CARGO_REGISTRY_DEFAULT=private)" == "implicit-default" ]]; then
  pass "explicit crates-io overrides an ambient registry.default"
else
  printf 'got: %s\n' "$(run_es CARGO_REGISTRY_DEFAULT=private)" >&2
  fail "explicit crates-io overrides an ambient registry.default"
fi
prepare_case cargo-argv-beats-env-default
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/crates.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  CARGO_REGISTRY_DEFAULT=private \
  -- okpkg@1.0.0 --ecosystem cargo --registry crates-io
if expect_status 0 "explicit crates-io under an ambient default gates GO"; then
  pass "explicit crates-io under an ambient default gates GO"
fi

# F3 (refuted — semantics pinned): bun's scoped npmrc registry beats the
# generic CLI --registry, exactly as in npm: bun's CLI flag rewrites only
# the default scope (pmopt.rs `cli.registry` -> `self.scope`) and the
# scoped map is consulted first. The packument for a scoped package must
# come from the scoped registry even with a CLI selector present.
prepare_case bun-scoped-beats-cli
printf '@demo:registry=https://scoped.example\n' > "$CASE_PROJECT/.npmrc"
cat > "$FIXTURES/scoped-packument.json" <<'JSON'
{"dist-tags": {"latest": "1.0.0"}, "versions": {"1.0.0": {}}}
JSON
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/scoped-packument.json" \
  MOCK_REGISTRY_URL_LOG="$CASE_DIR/urls.log" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- @demo/pkg --ecosystem npm --installer bun --registry https://cli.example
if grep -q '^https://scoped.example/@demo%2Fpkg$' "$CASE_DIR/urls.log"; then
  pass "bun scoped npmrc registry beats the CLI selector"
else
  cat "$CASE_DIR/urls.log" >&2
  fail "bun scoped npmrc registry beats the CLI selector"
fi
rm -f "$CASE_PROJECT/.npmrc"

# 58. Contract-drift fixes (contract-test findings): the socket call is
#     wall-clock bounded on a DIRECT check; a direct WARN/BLOCK check emits
#     the same next-step hints the gate does; a long affecting list says
#     how many IDs it withheld.
prepare_case socket-hang-bounded
fixture="$(osv_fixture_empty)"
hang_start=$SECONDS
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=hang \
  SAFE_AUDIT_SOCKET_TIMEOUT=2 \
  -- brace-expansion@2.1.4 --ecosystem npm
hang_elapsed=$((SECONDS - hang_start))
if expect_status 10 "a wedged socket CLI degrades to WARN"; then
  pass "a wedged socket CLI degrades to WARN"
fi
if (( hang_elapsed < 30 )); then
  pass "the socket call is wall-clock bounded ($hang_elapsed s)"
else
  fail "the socket call is wall-clock bounded ($hang_elapsed s)"
fi
if grep -q 'WARN (socket score timed out)' "$OUT_FILE" \
   && grep -q 'socket score timed out after 2s' "$ERR_FILE"; then
  pass "the timeout reads as legible infrastructure breakage"
else
  cat "$OUT_FILE" "$ERR_FILE" >&2
  fail "the timeout reads as legible infrastructure breakage"
fi
if grep -q 'infrastructure failure, NOT a package finding' "$ERR_FILE"; then
  pass "a direct check carries the infra hint lines"
else
  cat "$ERR_FILE" >&2
  fail "a direct check carries the infra hint lines"
fi

# F1 (PR7 review): a vault-injected call that hits the leash keeps the timeout
# diagnosis instead of degrading to "socket command failed". Since ticket 1682
# (B3) the vault is the only credential (the caller's token is not read, so there
# is no ambient-token first call and no retry): the first call hangs.
prepare_case socket-retry-hang
mkdir -p "$CASE_HOME/.local/bin" "$CASE_HOME/.config/setup-new-machines/bw-env.d"
cat > "$CASE_HOME/.local/bin/bw-env-run" <<'BWMOCK'
#!/usr/bin/env bash
while [[ $# -gt 0 && "$1" != "--" ]]; do shift; done
shift
exec "$@"
BWMOCK
chmod +x "$CASE_HOME/.local/bin/bw-env-run"
: > "$CASE_HOME/.config/setup-new-machines/bw-env.d/socket.env"
fixture="$(osv_fixture_empty)"
retry_start=$SECONDS
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=hang \
  SOCKET_SECURITY_API_TOKEN=stale-ambient-token \
  SAFE_AUDIT_SOCKET_TIMEOUT=2 \
  -- brace-expansion@2.1.4 --ecosystem npm
retry_elapsed=$((SECONDS - retry_start))
if expect_status 10 "a hanging vault call degrades to WARN"; then
  pass "a hanging vault call degrades to WARN"
fi
if (( retry_elapsed < 30 )); then
  pass "the vault call is wall-clock bounded ($retry_elapsed s)"
else
  fail "the vault call is wall-clock bounded ($retry_elapsed s)"
fi
if grep -q 'WARN (socket score timed out)' "$OUT_FILE"; then
  pass "the vault call timeout keeps its diagnosis"
else
  cat "$OUT_FILE" >&2
  fail "the vault call timeout keeps its diagnosis"
fi

# A missing plain tool is a refusal (ticket 1682, B1): with no timeout in the system directories the auditor does not start (exit 100), naming the tool, the
# directories and the package; it is no longer a degrade-to-WARN of one call. The call that could not be bounded is never started.
if ! safe_test_ported safe-audit; then   # the Go ends a call itself, with no timeout program
NOTIMEOUT_BIN="$TEST_ROOT/no-timeout-bin"
mkdir -p "$NOTIMEOUT_BIN"
for _b in /usr/bin/* /bin/*; do
  [[ -e "$NOTIMEOUT_BIN/$(basename "$_b")" ]] && continue
  ln -s "$_b" "$NOTIMEOUT_BIN/$(basename "$_b")" 2>/dev/null || true
done
rm -f "$NOTIMEOUT_BIN/timeout"
prepare_case socket-no-timeout-binary
fixture="$(osv_fixture_empty)"
nt_start=$SECONDS
SAFE_AUDIT_SAVED="$SAFE_AUDIT"
SAFE_AUDIT="$(safe_test_front "$(safe_test_layout "$ROOT" "$TEST_ROOT/layout-notimeout" --system-path "$MOCKBIN:$NOTIMEOUT_BIN")")/safe-audit"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=hang \
  -- brace-expansion@2.1.4 --ecosystem npm
SAFE_AUDIT="$SAFE_AUDIT_SAVED"
nt_elapsed=$((SECONDS - nt_start))
if expect_status 100 "no timeout binary refuses 100"; then
  pass "no timeout binary refuses 100"
fi
if (( nt_elapsed < 30 )); then
  pass "the unboundable call is never started ($nt_elapsed s)"
else
  fail "the unboundable call is never started ($nt_elapsed s)"
fi
if tail -n 1 "$ERR_FILE" | grep -q 'safe: BLOCKED — timeout is missing: safe looks for its tools only in .* install coreutils, then retry'; then
  pass "the refusal names the tool, the directories and the package"
else
  cat "$ERR_FILE" >&2
  fail "the refusal names the tool, the directories and the package"
fi
fi

prepare_case direct-warn-hints
fixture="$(osv_fixture_affecting_high)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_OSV_MATCH_VERSION=2.1.4 \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm
if expect_status 10 "direct advisory WARN exits 10"; then
  pass "direct advisory WARN exits 10"
fi
if grep -q 'to allow this exact version: safe run host-allow add brace-expansion@2.1.4' "$ERR_FILE"; then
  pass "a direct WARN check emits the pinned allow hint"
else
  cat "$ERR_FILE" >&2
  fail "a direct WARN check emits the pinned allow hint"
fi

prepare_case affecting-list-count
cat > "$FIXTURES/osv-affect-many.json" <<'JSON'
{"vulns": [
  {"id": "GHSA-MANY-0001", "database_specific": {"severity": "MODERATE"},
   "affected": [{"package": {"ecosystem": "npm", "name": "brace-expansion"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]},
  {"id": "GHSA-MANY-0002", "database_specific": {"severity": "MODERATE"},
   "affected": [{"package": {"ecosystem": "npm", "name": "brace-expansion"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]},
  {"id": "GHSA-MANY-0003", "database_specific": {"severity": "MODERATE"},
   "affected": [{"package": {"ecosystem": "npm", "name": "brace-expansion"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]},
  {"id": "GHSA-MANY-0004", "database_specific": {"severity": "MODERATE"},
   "affected": [{"package": {"ecosystem": "npm", "name": "brace-expansion"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]},
  {"id": "GHSA-MANY-0005", "database_specific": {"severity": "MODERATE"},
   "affected": [{"package": {"ecosystem": "npm", "name": "brace-expansion"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]}
]}
JSON
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$FIXTURES/osv-affect-many.json" \
  MOCK_OSV_MATCH_VERSION=2.1.4 \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm
if grep -q '+2 more' "$OUT_FILE"; then
  pass "a truncated affecting list names the withheld count"
else
  cat "$OUT_FILE" >&2
  fail "a truncated affecting list names the withheld count"
fi

# 57. Plumbing parity: the identity readers derive the same PR6 sources.
ES_ARGS=(okpkg --ecosystem cargo)
if [[ "$(run_es CARGO_REGISTRY_DEFAULT=private)" == "explicit:cargo-registry:private" ]]; then
  pass "plumbing: cargo env selection becomes the opaque identity"
else
  printf 'got: %s\n' "$(run_es CARGO_REGISTRY_DEFAULT=private)" >&2
  fail "plumbing: cargo env selection becomes the opaque identity"
fi
ES_ARGS=(brace-expansion --ecosystem npm --installer bun)
if [[ "$(run_es BUN_CONFIG_REGISTRY=https://bunreg.example)" == "explicit:https://bunreg.example" ]]; then
  pass "plumbing: bun installer identity follows bun's registry"
else
  printf 'got: %s\n' "$(run_es BUN_CONFIG_REGISTRY=https://bunreg.example)" >&2
  fail "plumbing: bun installer identity follows bun's registry"
fi
ES_ARGS=(brace-expansion --ecosystem npm)
if [[ "$(run_es BUN_CONFIG_REGISTRY=https://bunreg.example)" == "implicit-default" ]]; then
  pass "plumbing: without the installer, bun's variable is invisible"
else
  printf 'got: %s\n' "$(run_es BUN_CONFIG_REGISTRY=https://bunreg.example)" >&2
  fail "plumbing: without the installer, bun's variable is invisible"
fi

# ---------------------------------------------------------------------------
# 58. Predictable override subset: a single top-level exact-version override
#     with no conflicting direct dep resolves without a fetch (the cdk8s
#     transitive-pin shape from the CVE catch-22 note).
# ---------------------------------------------------------------------------
prepare_case override-pin-resolves
printf '{"devDependencies": {"tsx": "^4.19.0"}, "overrides": {"brace-expansion": "2.1.3"}}\n' > "$CASE_PROJECT/package.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion --ecosystem npm --op update --gate install
if expect_status 0 "a lone top-level exact override resolves instead of degrading"; then
  pass "a lone top-level exact override resolves instead of degrading"
fi
if expect_grep "$OUT_FILE" 'override-pin' "override resolution names its method"; then
  pass "override resolution names its method"
fi
if expect_grep "$OUT_FILE" '2\.1\.3' "override resolution audits the pinned version"; then
  pass "override resolution audits the pinned version"
fi

# ---------------------------------------------------------------------------
# 59. An override RANGE is not the predictable subset: still degrades.
# ---------------------------------------------------------------------------
prepare_case override-range-degrades
printf '{"overrides": {"brace-expansion": "^2.0.0"}}\n' > "$CASE_PROJECT/package.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion --ecosystem npm --op update --gate install
if expect_status 10 "an override range still degrades resolution"; then
  pass "an override range still degrades resolution"
fi
if expect_grep "$OUT_FILE" 'version unresolved' "override-range degrade is explicit"; then
  pass "override-range degrade is explicit"
fi

# ---------------------------------------------------------------------------
# 60. An explicit requested range beside an override pin still degrades:
#     the range/override interplay is back in unpredictable territory.
# ---------------------------------------------------------------------------
prepare_case override-pin-requested-range
printf '{"overrides": {"brace-expansion": "2.1.3"}}\n' > "$CASE_PROJECT/package.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- 'brace-expansion@^2.0.0' --ecosystem npm --gate install
if expect_status 10 "a requested range beside an override pin degrades"; then
  pass "a requested range beside an override pin degrades"
fi

# ---------------------------------------------------------------------------
# 61. Resolved version declares install scripts, no scripts grant: GO with
#     the operator hint (scripts are skipped, name the grant command) and
#     has_install_script recorded in the receipt.
# ---------------------------------------------------------------------------
cat > "$FIXTURES/packument-installscript.json" <<'JSON'
{
  "dist-tags": {"latest": "0.5.0"},
  "versions": {"0.4.0": {"hasInstallScript": true}, "0.5.0": {"hasInstallScript": true}}
}
JSON
prepare_case install-script-hint
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument-installscript.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- opencode-ai --ecosystem npm --gate install
if expect_status 0 "install-script package still passes on GO"; then
  pass "install-script package still passes on GO"
fi
if expect_grep "$ERR_FILE" 'declares install scripts.*SKIPPED' "hint names the skip"; then
  pass "hint names the skip"
fi
if expect_grep "$ERR_FILE" 'safe run scripts-allow add opencode-ai@0\.5\.0' "hint carries the exact grant command"; then
  pass "hint carries the exact grant command"
fi
if [[ "$(jq -r '.has_install_script' "$CASE_CHECKS_DIR"/*.json 2>/dev/null | head -1)" == "true" ]]; then
  pass "receipt records has_install_script"
else
  fail "receipt records has_install_script"
fi

# ---------------------------------------------------------------------------
# 62. Same package with a matching scripts grant: no hint (the gate will
#     inject the reviewed policy; nagging a granted identity is noise).
# ---------------------------------------------------------------------------
prepare_case install-script-granted
printf '{"packages":{"opencode-ai":{"version":"0.5.0","ecosystem":"npm"}}}\n' \
  > "$CASE_RUN_CONFIG/scripts-allow.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument-installscript.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- opencode-ai --ecosystem npm --gate install
if expect_status 0 "granted install-script package passes"; then
  pass "granted install-script package passes"
fi
if expect_no_grep "$ERR_FILE" 'scripts-allow add' "no hint when the grant matches"; then
  pass "no hint when the grant matches"
fi

# ---------------------------------------------------------------------------
# 63. No install scripts declared: no hint, receipt false.
# ---------------------------------------------------------------------------
prepare_case no-install-script
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@beta --ecosystem npm --gate install
if expect_status 0 "scriptless package passes" ; then
  pass "scriptless package passes"
fi
if expect_no_grep "$ERR_FILE" 'declares install scripts' "no hint without scripts"; then
  pass "no hint without scripts"
fi

# ---------------------------------------------------------------------------
# 64. Socket receives purl types, not safe ecosystem names: "python" must be
#     scored as pkg:pypi (the API 400s on pkg:python), npm stays npm.
# ---------------------------------------------------------------------------
prepare_case socket-purl-type
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  MOCK_SOCKET_ARGS_LOG="$CASE_DIR/socket-args.log" \
  -- requests@2.32.0 --ecosystem python --registry https://pypi.org/simple --gate install
if expect_status 0 "python check with socket ok gates GO"; then
  pass "python check with socket ok gates GO"
fi
if expect_grep "$CASE_DIR/socket-args.log" '^package score pypi requests@2\.32\.0' "socket is invoked with purl type pypi"; then
  pass "socket is invoked with purl type pypi"
fi

prepare_case socket-purl-npm
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  MOCK_SOCKET_ARGS_LOG="$CASE_DIR/socket-args.log" \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_grep "$CASE_DIR/socket-args.log" '^package score npm brace-expansion@2\.1\.4' "npm purl type is unchanged"; then
  pass "npm purl type is unchanged"
fi

# Exact specs skip registry resolution, so the remaining purl arms need no
# registry fixture: rust -> cargo, go -> golang, php -> composer.
for eco_pair in "rust:cargo:libc@0.2.150" "go:golang:golang.org/x/mod@0.14.0" "php:composer:vendor/pkg@2.5.0"; do
  eco="${eco_pair%%:*}"
  rest="${eco_pair#*:}"
  purl="${rest%%:*}"
  spec="${rest#*:}"
  prepare_case "socket-purl-$eco"
  # These ecosystems are outside the default Socket scope (2026-09-22
  # ruling); the purl mapping only runs when the operator adds them.
  printf '{"install": {"socket": {"mode": "always", "ecosystems": ["%s"]}}}\n' "$eco" \
    > "$CASE_RUN_CONFIG/config.json"
  fixture="$(osv_fixture_empty)"
  run_check \
    MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
    MOCK_OSV_FIXTURE="$fixture" \
    MOCK_SOCKET_MODE=ok \
    MOCK_SOCKET_ARGS_LOG="$CASE_DIR/socket-args.log" \
    -- "$spec" --ecosystem "$eco"
  if expect_grep "$CASE_DIR/socket-args.log" "^package score $purl " "socket purl type for $eco is $purl"; then
    pass "socket purl type for $eco is $purl"
  fi
done

# The vault-injected call must use the mapped purl type: an ambient token is
# not read (ticket 1682, B3), the one call goes through bw-env-run and succeeds.
prepare_case socket-purl-retry
mkdir -p "$CASE_HOME/.config/setup-new-machines/bw-env.d" "$CASE_HOME/.local/bin"
: > "$CASE_HOME/.config/setup-new-machines/bw-env.d/socket.env"
cat > "$CASE_HOME/.local/bin/bw-env-run" <<'SH'
#!/usr/bin/env bash
while [[ $# -gt 0 && "$1" != "--" ]]; do shift; done
shift
exec "$@"
SH
chmod +x "$CASE_HOME/.local/bin/bw-env-run"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  MOCK_SOCKET_ARGS_LOG="$CASE_DIR/socket-args.log" \
  SOCKET_SECURITY_API_TOKEN=stale-ambient-token \
  -- requests@2.32.0 --ecosystem python --registry https://pypi.org/simple --gate install
if expect_status 0 "the vault-injected call reads the score"; then
  pass "the vault-injected call reads the score"
fi
if [[ "$(grep -c '^package score pypi requests@2\.32\.0' "$CASE_DIR/socket-args.log" 2>/dev/null)" == "1" ]]; then
  pass "the one vault call uses the mapped purl type (the ambient token is never tried)"
else
  cat "$CASE_DIR/socket-args.log" >&2 || true
  fail "the one vault call uses the mapped purl type"
fi

# ---------------------------------------------------------------------------
# 65. OSV MAL-* record with no CVSS affecting the resolved version -> BLOCK
#     (severity ladder would say "unknown"/WARN; malware is blocklist-class).
# ---------------------------------------------------------------------------
prepare_case malware-blocks
fixture="$(osv_fixture_malware)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_OSV_MATCH_VERSION=2.1.4 \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 20 "unscored MAL record on resolved version blocks"; then
  pass "unscored MAL record on resolved version blocks"
fi
if expect_grep "$OUT_FILE" 'BLOCK \(known-malware record affects .*MAL-2026-99999' "verdict line names the MAL id"; then
  pass "verdict line names the MAL id"
fi
if expect_grep "$ERR_FILE" 'known-malware record \(OSV MAL-\*\)' "refusal hint names malware explicitly"; then
  pass "refusal hint names malware explicitly"
fi
if expect_no_grep "$ERR_FILE" 'host-allow add' "no allowlisting hint for malware"; then
  pass "no allowlisting hint for malware"
fi
receipt="$CASE_CHECKS_DIR/$(date +%F)-brace-expansion-2.1.4.json"
if [[ -f "$receipt" ]] && jq -e '.osv.classification.affecting[0].malware == true' "$receipt" >/dev/null; then
  pass "receipt classification carries the malware flag"
else
  ls "$CASE_CHECKS_DIR" >&2 || true
  fail "receipt classification carries the malware flag"
fi
if jq -e '.packages["npm:brace-expansion"]' "$CASE_RUN_CONFIG/install-known.json" >/dev/null 2>&1; then
  fail "malware BLOCK never records install-known evidence"
else
  pass "malware BLOCK never records install-known evidence"
fi

# ---------------------------------------------------------------------------
# 66. install.block_severities cannot downgrade malware: an empty severity
#     policy still blocks a MAL hit (the knob governs scored CVEs only).
# ---------------------------------------------------------------------------
prepare_case malware-knob-immune
printf '{"install": {"socket": {"mode": "always"}, "block_severities": []}}\n' > "$CASE_RUN_CONFIG/config.json"
fixture="$(osv_fixture_malware)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_OSV_MATCH_VERSION=2.1.4 \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 20 "empty block_severities cannot downgrade a MAL hit"; then
  pass "empty block_severities cannot downgrade a MAL hit"
fi

# ---------------------------------------------------------------------------
# 67. A pinned host-allow entry never overrides a malware BLOCK (host-allow
#     is a WARN-tier escape hatch; BLOCK is not its business).
# ---------------------------------------------------------------------------
prepare_case malware-hostallow-immune
printf '{"packages":{"brace-expansion":{"version":"2.1.4","ecosystem":"npm"}}}\n' \
  > "$CASE_RUN_CONFIG/host-allow.json"
fixture="$(osv_fixture_malware)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_OSV_MATCH_VERSION=2.1.4 \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 20 "host-allow pin never overrides a malware BLOCK"; then
  pass "host-allow pin never overrides a malware BLOCK"
fi

# ---------------------------------------------------------------------------
# 68. Unresolved version + MAL record in package history -> BLOCK (same
#     fail-closed rule as historical criticals on the degraded path).
# ---------------------------------------------------------------------------
prepare_case malware-unresolved
printf '{"dependencies": {"brace-expansion": "^1.0.0 || ^2.0.0"}}\n' > "$CASE_PROJECT/package.json"
fixture="$(osv_fixture_malware)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion --ecosystem npm --op update --gate install
if expect_status 20 "malware history blocks the unresolved degraded path"; then
  pass "malware history blocks the unresolved degraded path"
fi
if expect_grep "$OUT_FILE" 'known-malware record in package history: MAL-2026-99999' "degraded line names the historical MAL id"; then
  pass "degraded line names the historical MAL id"
fi

# ---------------------------------------------------------------------------
# 69. Pagination partial failure never discards retained malware evidence:
#     page 1 carries a MAL hit, page 2 is malformed. The outage may not
#     demote the hit to a host-allowable OSV-unavailable WARN (review F1).
# ---------------------------------------------------------------------------
prepare_case malware-pagination-partial
printf '{"packages":{"brace-expansion":{"version":"2.1.4","ecosystem":"npm"}}}\n' \
  > "$CASE_RUN_CONFIG/host-allow.json"
PAGES_DIR="$CASE_DIR/osv-pages"
mkdir -p "$PAGES_DIR"
cat > "$PAGES_DIR/page1.json" <<'JSON'
{"vulns": [
  {"id": "MAL-2026-99999",
   "affected": [{"package": {"ecosystem": "npm", "name": "brace-expansion"},
     "versions": ["2.1.4"]}]}
], "next_page_token": "more"}
JSON
printf '{"vulns": "malformed"}\n' > "$PAGES_DIR/page2.json"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_PAGES="$PAGES_DIR" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 20 "retained MAL evidence blocks despite a failed later page"; then
  pass "retained MAL evidence blocks despite a failed later page"
fi
if expect_grep "$OUT_FILE" 'known-malware record affects .*MAL-2026-99999' "partial-failure line still names the MAL id"; then
  pass "partial-failure line still names the MAL id"
fi
if expect_grep "$OUT_FILE" 'OSV data incomplete' "partial failure is disclosed"; then
  pass "partial failure is disclosed"
fi

# ---------------------------------------------------------------------------
# 70. Multi-version partial failure: one resolved version's query returns a
#     MAL hit, the sibling query fails. The sibling outage may not demote
#     the hit, and a matching host-allow pin may not clear it (review F1).
# ---------------------------------------------------------------------------
prepare_case malware-multiversion-partial
printf '{"dependencies": {"brace-expansion": "^1.0.0"}}\n' > "$CASE_PROJECT/package.json"
cat > "$CASE_PROJECT/package-lock.json" <<'JSON'
{"packages": {"node_modules/minimatch": {"dependencies": {"brace-expansion": "^2.0.0"}}}}
JSON
printf '{"packages":{"brace-expansion":{"version":"1.1.12","ecosystem":"npm"}}}\n' \
  > "$CASE_RUN_CONFIG/host-allow.json"
PAGES_DIR="$CASE_DIR/osv-pages"
mkdir -p "$PAGES_DIR"
cat > "$PAGES_DIR/page1.json" <<'JSON'
{"vulns": [
  {"id": "MAL-2026-99999",
   "affected": [{"package": {"ecosystem": "npm", "name": "brace-expansion"},
     "versions": ["1.1.12", "2.1.4"]}]}
]}
JSON
printf '{"vulns": "malformed"}\n' > "$PAGES_DIR/page2.json"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_PAGES="$PAGES_DIR" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion --ecosystem npm --op update --gate install
if expect_status 20 "MAL hit blocks despite a failed sibling-version query"; then
  pass "MAL hit blocks despite a failed sibling-version query"
fi
if expect_no_grep "$ERR_FILE" 'host-allow entry .* matches the resolved version; allowing' "host-allow never clears the partial-failure malware verdict"; then
  pass "host-allow never clears the partial-failure malware verdict"
fi

# ---------------------------------------------------------------------------
# 71. One malformed sibling record (numeric id) must not cancel a valid MAL
#     classification: previously the whole jq program failed, the check
#     demoted to OSV-unavailable WARN, and host-allow/tolerate cleared it
#     (delta-1 F1).
# ---------------------------------------------------------------------------
prepare_case malware-malformed-sibling
printf '{"packages":{"brace-expansion":{"version":"2.1.4","ecosystem":"npm"}}}\n' \
  > "$CASE_RUN_CONFIG/host-allow.json"
printf '{"install": {"socket": {"mode": "always"}, "auto_allow_tolerate": ["osv_unavailable"]}}\n' > "$CASE_RUN_CONFIG/config.json"
cat > "$FIXTURES/osv-malware-malformed-sibling.json" <<'JSON'
{"vulns": [
  {"id": "MAL-2026-99999",
   "affected": [{"package": {"ecosystem": "npm", "name": "brace-expansion"},
     "versions": ["2.1.4"]}]},
  {"id": 7, "affected": []}
]}
JSON
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$FIXTURES/osv-malware-malformed-sibling.json" \
  MOCK_OSV_MATCH_VERSION=2.1.4 \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 20 "malformed sibling cannot cancel a MAL classification"; then
  pass "malformed sibling cannot cancel a MAL classification"
fi
if expect_grep "$OUT_FILE" 'known-malware record affects .*MAL-2026-99999' "MAL id survives the malformed sibling"; then
  pass "MAL id survives the malformed sibling"
fi

# ---------------------------------------------------------------------------
# 72. Same defect class, scored advisory: a malformed sibling must not cancel
#     a critical GHSA either.
# ---------------------------------------------------------------------------
prepare_case critical-malformed-sibling
cat > "$FIXTURES/osv-critical-malformed-sibling.json" <<'JSON'
{"vulns": [
  {"id": "GHSA-crit-1234",
   "database_specific": {"severity": "CRITICAL"},
   "affected": [{"package": {"ecosystem": "npm", "name": "brace-expansion"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]},
  {"id": 7, "affected": []}
]}
JSON
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$FIXTURES/osv-critical-malformed-sibling.json" \
  MOCK_OSV_MATCH_VERSION=2.1.4 \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 20 "malformed sibling cannot cancel a critical advisory"; then
  pass "malformed sibling cannot cancel a critical advisory"
fi

# ---------------------------------------------------------------------------
# 73. Unresolved degraded path, same defect class: the raw package-history
#     scans skip malformed records instead of failing whole.
# ---------------------------------------------------------------------------
prepare_case malware-unresolved-malformed-sibling
printf '{"dependencies": {"brace-expansion": "^1.0.0 || ^2.0.0"}}\n' > "$CASE_PROJECT/package.json"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$FIXTURES/osv-malware-malformed-sibling.json" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion --ecosystem npm --op update --gate install
if expect_status 20 "malformed sibling cannot cancel history malware on the degraded path"; then
  pass "malformed sibling cannot cancel history malware on the degraded path"
fi
if expect_grep "$OUT_FILE" 'known-malware record in package history: MAL-2026-99999' "degraded line still names the MAL id beside a malformed sibling"; then
  pass "degraded line still names the MAL id beside a malformed sibling"
fi

# ---------------------------------------------------------------------------
# 74. A malformed pagination token must not discard its OWN page's evidence:
#     page 1 carries a MAL record AND next_page_token:false. The payload
#     merges before the token is judged (delta-2 F1).
# ---------------------------------------------------------------------------
prepare_case malware-bad-token-same-page
printf '{"packages":{"brace-expansion":{"version":"2.1.4","ecosystem":"npm"}}}\n' \
  > "$CASE_RUN_CONFIG/host-allow.json"
printf '{"install": {"socket": {"mode": "always"}, "auto_allow_tolerate": ["osv_unavailable"]}}\n' > "$CASE_RUN_CONFIG/config.json"
PAGES_DIR="$CASE_DIR/osv-pages"
mkdir -p "$PAGES_DIR"
cat > "$PAGES_DIR/page1.json" <<'JSON'
{"vulns": [
  {"id": "MAL-2026-99999",
   "affected": [{"package": {"ecosystem": "npm", "name": "brace-expansion"},
     "versions": ["2.1.4"]}]}
], "next_page_token": false}
JSON
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_PAGES="$PAGES_DIR" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 20 "bad token on the same page cannot discard its MAL record"; then
  pass "bad token on the same page cannot discard its MAL record"
fi
if expect_grep "$OUT_FILE" 'known-malware record affects .*MAL-2026-99999' "MAL id survives its own page's bad token"; then
  pass "MAL id survives its own page's bad token"
fi
if expect_grep "$OUT_FILE" 'OSV data incomplete' "bad-token incompleteness is disclosed"; then
  pass "bad-token incompleteness is disclosed"
fi

# ---------------------------------------------------------------------------
# 75. Package-only unresolved variant of the same shape: history MAL beside
#     a bad token still blocks the degraded path.
# ---------------------------------------------------------------------------
prepare_case malware-bad-token-unresolved
printf '{"dependencies": {"brace-expansion": "^1.0.0 || ^2.0.0"}}\n' > "$CASE_PROJECT/package.json"
PAGES_DIR="$CASE_DIR/osv-pages"
mkdir -p "$PAGES_DIR"
cat > "$PAGES_DIR/page1.json" <<'JSON'
{"vulns": [
  {"id": "MAL-2026-99999",
   "affected": [{"package": {"ecosystem": "npm", "name": "brace-expansion"},
     "versions": ["1.1.12"]}]}
], "next_page_token": false}
JSON
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_PAGES="$PAGES_DIR" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion --ecosystem npm --op update --gate install
if expect_status 20 "bad token cannot demote history malware on the degraded path"; then
  pass "bad token cannot demote history malware on the degraded path"
fi

# ---------------------------------------------------------------------------
# Unreadable blocklist -> WARN with its own cause, never "not blocked"
# (PR#64 review F4 sibling sweep: blocked_entry_reason runs as a
# conditional, so a jq parse failure was indistinguishable from a miss and
# operator blocklist evidence vanished silently).
# ---------------------------------------------------------------------------
prepare_case blocklist-unreadable
printf 'not-json{' > "$CASE_RUN_CONFIG/blocked.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm
if expect_status 10 "unreadable blocklist demotes clean check to WARN"; then
  pass "unreadable blocklist demotes clean check to WARN"
fi
if expect_grep "$OUT_FILE" "blocklist file unreadable" "unreadable blocklist names its cause"; then
  pass "unreadable blocklist names its cause"
fi
if expect_no_grep "$OUT_FILE" "PASS \(not blocked\)" "unreadable blocklist never reads as not-blocked"; then
  pass "unreadable blocklist never reads as not-blocked"
fi

# ---------------------------------------------------------------------------
# Parseable blocklist with a non-object ENTRY -> same WARN, never a silent
# miss through `.packages[$p] // empty` (PR#64 delta-1 F4 residual).
# ---------------------------------------------------------------------------
prepare_case blocklist-entry-corrupt
printf '{"packages": {"brace-expansion": ""}}\n' > "$CASE_RUN_CONFIG/blocked.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm
if expect_status 10 "non-object blocklist entry demotes clean check to WARN"; then
  pass "non-object blocklist entry demotes clean check to WARN"
fi
if expect_grep "$OUT_FILE" "blocklist file unreadable" "non-object blocklist entry names its cause"; then
  pass "non-object blocklist entry names its cause"
fi

# ---------------------------------------------------------------------------
# The blocklist is read once, and a lookup has three answers (ticket 1885): the
# document that was validated is the one that is searched, and a lookup that
# fails is breakage (WARN, its own cause), never "not blocked".
# ---------------------------------------------------------------------------
# A jq in front of the real one, for the blocklist cases of ticket 1885: `tear N` lets the N first readings of blocked.json through and tears the file right
# after the Nth (a store replaced between its validation and its search), `lookup NAME` fails every lookup of NAME in it. blocklist_jq_off removes it.
# A reading is a jq that is given the file, or the one that validates what was read of it (the reader opens the file itself since ticket 3599).
blocklist_jq() {
  printf '%s' "${2:-}" > "$TEST_ROOT/blocklist-jq.arg"
  printf '#!/usr/bin/bash\nhow=%q state=%q file=%q\n' "$1" "$TEST_ROOT/blocklist-jq.arg" "$CASE_RUN_CONFIG/blocked.json" > "$MOCKBIN/jq"
  cat >> "$MOCKBIN/jq" <<'JQ'
arg="$(<"$state")"
[[ "$how" != lookup || " $* " != *" --arg p $arg "*packages* ]] || exit 5
rc=0; /usr/bin/jq "$@" || rc=$?
[[ "$how" == tear && "$arg" -gt 0 ]] || exit "$rc"
for a in "$@"; do
  [[ "$a" == */blocked.json || "$a" == *'"not a blocklist"'* ]] || continue
  printf '%s' "$((arg - 1))" > "$state"
  (( arg > 1 )) || printf '{ torn' > "$file"
done
exit "$rc"
JQ
  chmod +x "$MOCKBIN/jq"
}
blocklist_jq_off() { rm -f -- "$MOCKBIN/jq" "$TEST_ROOT/blocklist-jq.arg"; }
fixture="$(osv_fixture_empty)"
check_blocklist_once() { # $1 expected status, $2 pattern of the blocklist line, $3 label
  run_check \
    MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
    MOCK_OSV_FIXTURE="$fixture" \
    MOCK_SOCKET_MODE=ok \
    -- brace-expansion@2.1.4 --ecosystem npm
  blocklist_jq_off
  if expect_status "$1" "$3" && expect_grep "$OUT_FILE" "$2" "$3" && expect_no_grep "$OUT_FILE" "PASS \(not blocked\)" "$3"; then pass "$3"; fi
}
if ! safe_test_ported safe-audit; then
prepare_case blocklist-torn-after-validation
printf '{"packages": {"brace-expansion": {"reason": "op-1885"}}}\n' > "$CASE_RUN_CONFIG/blocked.json"
blocklist_jq tear 1
check_blocklist_once 20 "BLOCKED \(op-1885\)" "a blocklist torn right after its validation still blocks what it named"

[[ "$(<"$CASE_RUN_CONFIG/blocked.json")" == '{ torn' ]] || fail "the stand-in did not tear the blocklist: the row above proves nothing"
fi

# jq keeps the last of two members with one name: a second "packages" emptied the list, and the package read as "not blocked" (ticket 3599).
prepare_case blocklist-packages-twice
printf '{"packages": {"brace-expansion": {"reason": "op-3599"}}, "packages": {}}\n' > "$CASE_RUN_CONFIG/blocked.json"
check_blocklist_once 10 "blocklist file unreadable" "a blocklist that names \"packages\" twice is unreadable, not empty"

prepare_case blocklist-entry-twice
printf '{"packages": {"brace-expansion": {"reason": "op-3599"}, "x": {"reason": "a", "reason": "b"}}}\n' > "$CASE_RUN_CONFIG/blocked.json"
check_blocklist_once 10 "blocklist file unreadable" "a blocklist that names a member twice in one entry is unreadable"

if ! safe_test_ported safe-audit; then
prepare_case blocklist-lookup-fails
printf '{"packages": {"brace-expansion": {"reason": "op-1885"}}}\n' > "$CASE_RUN_CONFIG/blocked.json"
blocklist_jq lookup brace-expansion
check_blocklist_once 10 "blocklist file unreadable" "a blocklist lookup that fails warns with its own cause"
fi

# An entry is a block whatever its reason says: an empty one read as "not blocked".
prepare_case blocklist-empty-reason
printf '{"packages": {"brace-expansion": {"reason": ""}}}\n' > "$CASE_RUN_CONFIG/blocked.json"
check_blocklist_once 20 "BLOCKED \(blocked\)" "a blocklist entry with an empty reason blocks"

prepare_case blocklist-dangling-link
ln -s "$CASE_DIR/nowhere.json" "$CASE_RUN_CONFIG/blocked.json"
check_blocklist_once 10 "blocklist file unreadable" "a blocklist that is a dangling link is unreadable, not absent"

# ---------------------------------------------------------------------------
# Package-level OSV records feed the cooldown security-fix waiver. Keep a
# corpus well beyond Linux's ~128 KiB MAX_ARG_STRLEN: the accumulator must
# never travel through jq --argjson, and the direct check must not leak an
# E2BIG diagnostic on stderr.
prepare_case osv-cooldown-large-corpus
large_fixture="$FIXTURES/osv-cooldown-large.json"
large_registry="$FIXTURES/packument-cooldown-large.json"
printf '{"dist-tags":{},"versions":{"2.1.4":{}},"time":{"2.1.4":"%s"}}\n' \
  "$(date -d '1 hour ago' -Is)" > "$large_registry"
{
  printf '{"vulns":['
  for ((i = 1; i <= 1400; i++)); do
    (( i > 1 )) && printf ','
    printf '{"id":"GHSA-large-%04d","database_specific":{"severity":"HIGH"},"affected":[{"package":{"ecosystem":"npm","name":"brace-expansion"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.1.4"}]}]}]}' "$i"
  done
  printf ']}\n'
} > "$large_fixture"
run_check \
  MOCK_REGISTRY_FIXTURE="$large_registry" \
  MOCK_OSV_FIXTURE="$large_fixture" \
  MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --json
if expect_status 0 "large package-level OSV corpus still permits the cooldown fix waiver"; then
  pass "large package-level OSV corpus still permits the cooldown fix waiver"
fi
if jq -e '.release.cooldown_waived == true' "$OUT_FILE" >/dev/null 2>&1; then
  pass "large OSV corpus reaches the security-fix waiver"
else
  fail "large OSV corpus reaches the security-fix waiver"
fi
if [[ ! -s "$ERR_FILE" ]]; then
  pass "large OSV corpus emits no E2BIG stderr leak"
else
  fail "large OSV corpus emits no E2BIG stderr leak"
fi

# ---------------------------------------------------------------------------
# 35. 2026-09-22 scope ruling: fresh releases under mode auto do not spend a
#     Socket call without consent. The audit stays a decidable GO and the
#     gate receives exit 13 with no clean receipt minted. An unknown release
#     age fails closed into the same consent branch — it never widens a skip.
# ---------------------------------------------------------------------------
cat > "$FIXTURES/packument-fresh.json" <<'JSON'
{
  "dist-tags": {"latest": "2.1.4"},
  "versions": {"2.1.4": {}},
  "time": {"2.1.4": "__FRESH_TIME__"}
}
JSON
python_bin="$(command -v python3 || command -v python)"
"$python_bin" - "$FIXTURES/packument-fresh.json" <<'PY'
import sys, datetime
path = sys.argv[1]
with open(path) as f:
    body = f.read().replace("__FRESH_TIME__", (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=4)).strftime("%Y-%m-%dT%H:%M:%SZ"))
with open(path, "w") as f:
    f.write(body)
PY

prepare_case scope-fresh-consent-gate
printf '{"install": {"cooldown_days": 3, "socket": {"mode": "auto"}}}\n' > "$CASE_RUN_CONFIG/config.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument-fresh.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_SOCKET_ARGS_LOG="$CASE_DIR/socket-calls.log" \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install --json
: > "$CASE_DIR/socket-calls.log"
if expect_status 13 "fresh release under mode auto hands the consent ask to the gate"; then
  pass "fresh release under mode auto hands the consent ask to the gate"
fi
if jq -e '.socket.status == "consent_required" and .socket.window_days == 7' "$OUT_FILE" >/dev/null 2>&1; then
  pass "the consent envelope names the window"
else
  fail "the consent envelope names the window"
fi
[[ ! -e "$CASE_RUN_CONFIG/install-known.json" ]] \
  && pass "no clean receipt before the operator answers" \
  || fail "no clean receipt before the operator answers"

# Unknown age (no publish timestamps): fail-closed consent, never a silent
# out-of-scope skip.
prepare_case scope-unknown-age-consent
printf '{"install": {"cooldown_days": 3, "socket": {"mode": "auto"}}}\n' > "$CASE_RUN_CONFIG/config.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  -- brace-expansion@2.1.4 --ecosystem npm --json
if expect_status 0 "a standalone unknown-age audit stays decidable"; then
  pass "a standalone unknown-age audit stays decidable"
fi
if jq -e '.socket.status == "consent_required"' "$OUT_FILE" >/dev/null 2>&1; then
  pass "unknown age lands in the consent branch (fail-closed)"
else
  fail "unknown age lands in the consent branch (fail-closed)"
fi

# ---------------------------------------------------------------------------
# 36. PEP 440 local version segments (Fibery #467): a python exact pin with a
#     local segment (+rocm7.0) is an exact identity — no registry fetch, OSV
#     queried on the base version (local segments are build metadata and do
#     not participate in published-range comparisons), and a custom index
#     stays a WARN (operator override / trusted_registries), never a BLOCK.
# ---------------------------------------------------------------------------
cat > "$FIXTURES/osv-torch.json" <<'JSON'
{"vulns": [
  {"id": "PYSEC-TORCH", "database_specific": {"severity": "HIGH"},
   "affected": [{"package": {"ecosystem": "PyPI", "name": "torch"},
     "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}
]}
JSON

prepare_case pep440-local-exact
fixture="$FIXTURES/osv-torch.json"
: > "$CASE_DIR/reg-urls.log"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_OSV_MATCH_VERSION="2.10.0" \
  MOCK_SOCKET_MODE=ok \
  MOCK_REGISTRY_URL_LOG="$CASE_DIR/reg-urls.log" \
  -- torch@2.10.0+rocm7.0 --ecosystem python --registry 'https://download.pytorch.org/whl/rocm7.0' --json
if expect_status 10 "a local-segment python pin with a custom index is a WARN, never a BLOCK"; then
  pass "a local-segment python pin with a custom index is a WARN, never a BLOCK"
fi
if jq -e '.resolution.method == "exact" and .resolved_versions == ["2.10.0+rocm7.0"]' "$OUT_FILE" >/dev/null 2>&1; then
  pass "the local-segment pin resolves as exact without a registry fetch"
else
  fail "the local-segment pin resolves as exact without a registry fetch"
fi
# Resolution is exact (no fetch by construction); the ONLY registry request
# allowed is the pypi publish-age metadata lookup — any other registry,
# including the custom index, must never be fetched for an exact pin.
if [[ -s "$CASE_DIR/reg-urls.log" ]] \
  && ! grep -qv '^https://pypi\.org/pypi/torch/' "$CASE_DIR/reg-urls.log"; then
  pass "the only registry request is the pypi publish-age lookup"
else
  fail "the exact local-segment pin fetched something other than the pypi age lookup"
fi
if jq -e '(.warn_causes | index("custom_source") != null) and (.warn_causes | index("version_unresolved") == null)' "$OUT_FILE" >/dev/null 2>&1; then
  pass "the only floor is the custom-source WARN (version resolved)"
else
  fail "the only floor is the custom-source WARN (version resolved)"
fi
if jq -e '.osv.classification.affecting | map(select(.id == "PYSEC-TORCH")) | length > 0' "$OUT_FILE" >/dev/null 2>&1; then
  pass "OSV was queried on the base version (2.10.0) and matched the advisory"
else
  fail "OSV was queried on the base version (2.10.0) and matched the advisory"
fi

# The identical pin against a TRUSTED index: no WARN, clean GO — the exact
# shape the 2026-09-20 operator incident should have had.
prepare_case pep440-local-trusted
printf '{"install": {"socket": {"mode": "always"}, "trusted_registries": ["https://download.pytorch.org/whl/rocm7.0"]}}\n' \
  > "$CASE_RUN_CONFIG/config.json"
fixture="$(osv_fixture_empty)"
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$fixture" \
  MOCK_OSV_MATCH_VERSION="2.10.0" \
  MOCK_SOCKET_MODE=ok \
  -- torch@2.10.0+rocm7.0 --ecosystem python --registry 'https://download.pytorch.org/whl/rocm7.0' --gate install --json
if expect_status 0 "a local-segment pin from a trusted index gates GO"; then
  pass "a local-segment pin from a trusted index gates GO"
fi
if jq -e '.warn_causes == []' "$OUT_FILE" >/dev/null 2>&1; then
  pass "a trusted index produces no custom-source WARN"
else
  fail "a trusted index produces no custom-source WARN"
fi

# A python non-exact request against a custom index degrades to unresolved
# (mirrors rust/php): a pypi-latest lookup would audit an artifact from a
# different index than the one the manager installs from.
prepare_case python-custom-nondexact-degrades
run_check \
  MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
  MOCK_OSV_FIXTURE="$(osv_fixture_empty)" \
  MOCK_SOCKET_MODE=ok \
  -- torch --ecosystem python --registry 'https://download.pytorch.org/whl/rocm7.0' --json
if expect_status 10 "a python non-exact request on a custom index degrades to unresolved"; then
  pass "a python non-exact request on a custom index degrades to unresolved"
fi
if jq -e '(.warn_causes | index("version_unresolved") != null) and (.warn_causes | index("custom_source") != null)' "$OUT_FILE" >/dev/null 2>&1; then
  pass "the degraded python path keeps both the unresolved and custom-source causes"
else
  fail "the degraded python path keeps both the unresolved and custom-source causes"
fi

# `safe audit check` is an alias of package-audit (my-safe-gate pointed at
# `check` for years; the alias keeps those invocations working).
prepare_case check-alias
fixture="$(osv_fixture_empty)"
# Direct invocation (run_check prepends `package-audit`, which would make
# this test vacuous — r1 review MAJOR): the alias must dispatch alone.
OUT_FILE="$CASE_DIR/alias-out.log"
ERR_FILE="$CASE_DIR/alias-err.log"
set +e
(
  cd "$CASE_PROJECT" || exit 99
  env \
    HOME="$CASE_HOME" \
    PATH="$MOCKBIN:/usr/bin:/bin" \
    SAFE_RUN_CONFIG_DIR="$CASE_RUN_CONFIG" \
    SAFE_AUDIT_CONFIG_DIR="$CASE_DIR/audit-config" \
    SAFE_AUDIT_DATA_DIR="$CASE_DIR/audit-data" \
    SAFE_AUDIT_SOCKET_CACHE_DIR="$CASE_DIR/socket-cache" \
    MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" \
    MOCK_OSV_FIXTURE="$fixture" \
    MOCK_SOCKET_MODE=ok \
    "$SAFE_AUDIT" check brace-expansion@2.1.4 --ecosystem npm --json
) > "$OUT_FILE" 2> "$ERR_FILE"
STATUS=$?
set -e
if expect_status 0 "the check alias runs the package audit"; then
  pass "the check alias runs the package audit"
fi
if jq -e '.verdict == "GO" and .spec == "brace-expansion@2.1.4"' "$OUT_FILE" >/dev/null 2>&1; then
  pass "the check alias audits the requested spec and emits the verdict"
else
  fail "the check alias audits the requested spec and emits the verdict"
fi

# Local gate consent survives adverse receipt revocation and source/version changes.
prepare_case local-consent-reuse
fixture="$(osv_fixture_affecting_high)"
result="$CASE_DIR/result.json"
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$fixture" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok SAFE_AUDIT_RESULT_OUT="$result" \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 10 "first adverse install needs consent"; then pass "first adverse install needs consent"; fi
HOME="$CASE_HOME" SAFE_RUN_CONFIG_DIR="$CASE_RUN_CONFIG" \
  safe_test_operator_receipt_fixture "$SAFE_AUDIT" record-installed --result "$result" --verdict WARN_TTY_OVERRIDE --source-id implicit-default > /dev/null
for attempt in 1 2; do
  run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$fixture" \
    MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok \
    -- brace-expansion@2.1.4 --ecosystem npm --gate install
  if expect_status 22 "local consent reused after adverse audit $attempt"; then pass "local consent reused after adverse audit $attempt"; fi
done
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_affecting_critical)" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 22 "operator acceptance covers later non-malware critical advisories on this identity"; then pass "operator acceptance covers later non-malware critical advisories on this identity"; fi
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$fixture" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --registry https://changed.example --gate install
if expect_status 10 "different source cannot inherit consent"; then pass "different source cannot inherit consent"; fi
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$fixture" \
  MOCK_OSV_MATCH_VERSION=5.0.1 MOCK_SOCKET_MODE=ok \
  -- brace-expansion@5.0.1 --ecosystem npm --gate install
if expect_status 10 "different version cannot inherit consent"; then pass "different version cannot inherit consent"; fi
printf '{"packages":{"brace-expansion":{"ecosystem":"npm","version":"2.1.4"}}}\n' > "$CASE_RUN_CONFIG/host-allow.json"
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$fixture" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --registry https://changed.example --gate install
if expect_status 15 "public host-allow does not silently authorize a changed registry artifact"; then pass "public host-allow does not silently authorize a changed registry artifact"; fi
rm "$CASE_RUN_CONFIG/host-allow.json"
# An already-recorded pending-score confirmation is reusable after upgrade.
jq '.packages["npm:brace-expansion"] = {version:"2.1.4",source:"implicit-default",verdict:"GO_PENDING_CONFIRMED"} | del(.approvals)' \
  "$CASE_RUN_CONFIG/install-known.json" > "$CASE_DIR/legacy.json"
mv "$CASE_DIR/legacy.json" "$CASE_RUN_CONFIG/install-known.json"
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$fixture" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 10 "legacy receipt without operator provenance cannot grant consent"; then pass "legacy receipt without operator provenance cannot grant consent"; fi
if jq -e '(.approvals["npm:brace-expansion"] // []) | length == 0' "$CASE_RUN_CONFIG/install-known.json" >/dev/null; then
  pass "legacy evidence is not silently promoted to durable approval"
else fail "legacy evidence is not silently promoted to durable approval"; fi

printf '{"gate_exit":10,"ecosystem":"npm","package":"brace-expansion","resolved_versions":["2.1.4"]}\n' > "$result"
HOME="$CASE_HOME" SAFE_RUN_CONFIG_DIR="$CASE_RUN_CONFIG" \
  safe_test_operator_receipt_fixture "$SAFE_AUDIT" record-installed --result "$result" --verdict WARN_TTY_OVERRIDE --source-id implicit-default >/dev/null
fixture="$(osv_fixture_malware)"
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$fixture" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
if expect_status 20 "malware still blocks a locally approved identity"; then pass "malware still blocks a locally approved identity"; fi

# ---------------------------------------------------------------------------
# Ticket 2126: operator-decision receipts survive approval passes & clean GO
# ---------------------------------------------------------------------------
export_allowances_2126() {
  HOME="$CASE_HOME" SAFE_RUN_CONFIG_DIR="$CASE_RUN_CONFIG" \
    "$SAFE_RUN" host-allow export --json | jq -c '.install_allowances'
}
slot_snap_2126() {
  jq -cS --arg k "$1" '.packages[$k] // null' "$CASE_RUN_CONFIG/install-known.json"
}
approvals_snap_2126() {
  jq -cS '(.approvals // {}) | map_values(sort_by([.version,.source]))' "$CASE_RUN_CONFIG/install-known.json"
}
osv_fixture_high_for() {
  local osv_eco="$1" pkg="$2" slug="$3"
  jq -cn --arg eco "$osv_eco" --arg name "$pkg" '{vulns:[{id:"GHSA-HIGH-2126",database_specific:{severity:"HIGH"},affected:[{package:{ecosystem:$eco,name:$name},ranges:[{type:"SEMVER",events:[{introduced:"0"}]}]}]}]}' \
    > "$FIXTURES/osv-high-${slug}.json"
  printf '%s' "$FIXTURES/osv-high-${slug}.json"
}
record_operator_2126() {
  local res="$1" tok="$2" src="${3:-implicit-default}"
  HOME="$CASE_HOME" SAFE_RUN_CONFIG_DIR="$CASE_RUN_CONFIG" \
    safe_test_operator_receipt_fixture "$SAFE_AUDIT" record-installed --result "$res" --verdict "$tok" --source-id "$src" >/dev/null
}

# 2126-1: Form A (npm, WARN_TTY_OVERRIDE) + unchanged jq -S slot/approvals + suppressed refusal hint + export
prepare_case t2126-form-a-npm
fixture="$(osv_fixture_affecting_high)"
result="$CASE_DIR/result.json"
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$fixture" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok SAFE_AUDIT_RESULT_OUT="$result" \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
expect_status 10 "2126-1: first adverse install exits 10" && pass "2126-1: first adverse install exits 10"
record_operator_2126 "$result" WARN_TTY_OVERRIDE
before_slot="$(slot_snap_2126 npm:brace-expansion)"
before_appr="$(approvals_snap_2126)"
for attempt in 1 2; do
  run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$fixture" \
    MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok \
    -- brace-expansion@2.1.4 --ecosystem npm --gate install
  expect_status 22 "2126-1: unattended run $attempt exits 22" && pass "2126-1: unattended run $attempt exits 22"
  [[ "$(slot_snap_2126 npm:brace-expansion)" == "$before_slot" ]] \
    && pass "2126-1: slot object unchanged (jq -S) after run $attempt" \
    || fail "2126-1: slot changed after run $attempt: got $(slot_snap_2126 npm:brace-expansion) want $before_slot"
  [[ "$(approvals_snap_2126)" == "$before_appr" ]] \
    && pass "2126-1: approvals set unchanged after run $attempt" \
    || fail "2126-1: approvals changed after run $attempt"
  expect_no_grep "$ERR_FILE" 'safe audit: to allow this exact version:' "2126-1: no refusal hint on exit 22 (run $attempt)" \
    && pass "2126-1: no refusal hint on exit 22 (run $attempt)"
  expect_grep "$ERR_FILE" 'ALLOWED_VIA_LOCAL_APPROVAL' "2126-1: ALLOWED_VIA_LOCAL_APPROVAL logged (run $attempt)" \
    && pass "2126-1: ALLOWED_VIA_LOCAL_APPROVAL logged (run $attempt)"
done
if [[ "$(export_allowances_2126 | jq -r 'map(select(.ecosystem=="npm" and .name=="brace-expansion" and .version=="2.1.4" and .verdict=="WARN_TTY_OVERRIDE")) | length')" == "1" ]]; then
  pass "2126-1: export carries npm:brace-expansion@2.1.4 after unattended passes"
else
  fail "2126-1: export missing allowance: $(export_allowances_2126)"
fi

# 2126-2: Form A for the other three decision verdicts (GO_SOCKET_DECLINED, GO_PENDING_CONFIRMED, WARN_TOLERATED)
for dec_v in GO_SOCKET_DECLINED GO_PENDING_CONFIRMED WARN_TOLERATED; do
  prepare_case "t2126-form-a-${dec_v}"
  jq -cn --arg v "$dec_v" '{packages:{"npm:brace-expansion":{version:"2.1.4",verdict:$v,reasons:["test"],evidence:"",source:"implicit-default",first_allowed:"2026-11-01T00:00:00Z",last_used:"2026-11-01",times_used:1}},approvals:{"npm:brace-expansion":[{version:"2.1.4",source:"implicit-default"}]}}' \
    > "$CASE_RUN_CONFIG/install-known.json"
  before_slot="$(slot_snap_2126 npm:brace-expansion)"
  before_appr="$(approvals_snap_2126)"
  run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_affecting_high)" \
    MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok \
    -- brace-expansion@2.1.4 --ecosystem npm --gate install
  expect_status 22 "2126-2 ($dec_v): adverse run exits 22" && pass "2126-2 ($dec_v): adverse run exits 22"
  [[ "$(slot_snap_2126 npm:brace-expansion)" == "$before_slot" && "$(approvals_snap_2126)" == "$before_appr" ]] \
    && pass "2126-2 ($dec_v): slot and approvals unchanged" \
    || fail "2126-2 ($dec_v): slot or approvals changed"
  [[ "$(export_allowances_2126 | jq -r --arg v "$dec_v" 'map(select(.ecosystem=="npm" and .name=="brace-expansion" and .version=="2.1.4" and .verdict==$v)) | length')" == "1" ]] \
    && pass "2126-2 ($dec_v): export carries allowance" \
    || fail "2126-2 ($dec_v): export missing allowance"
done

# 2126-3: Form A across non-npm ecosystems (python and rust/cargo)
prepare_case t2126-form-a-python
py_high="$(osv_fixture_high_for PyPI requests py)"
result="$CASE_DIR/result.json"
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$py_high" \
  MOCK_OSV_MATCH_VERSION=2.32.0 MOCK_SOCKET_MODE=ok SAFE_AUDIT_RESULT_OUT="$result" \
  -- requests@2.32.0 --ecosystem python --gate install
expect_status 10 "2126-3 (python): first adverse exits 10" && pass "2126-3 (python): first adverse exits 10"
record_operator_2126 "$result" WARN_TTY_OVERRIDE
before_slot="$(slot_snap_2126 python:requests)"
before_appr="$(approvals_snap_2126)"
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$py_high" \
  MOCK_OSV_MATCH_VERSION=2.32.0 MOCK_SOCKET_MODE=ok \
  -- requests@2.32.0 --ecosystem python --gate install
expect_status 22 "2126-3 (python): unattended exits 22" && pass "2126-3 (python): unattended exits 22"
[[ "$(slot_snap_2126 python:requests)" == "$before_slot" && "$(approvals_snap_2126)" == "$before_appr" ]] \
  && pass "2126-3 (python): slot and approvals unchanged" || fail "2126-3 (python): slot or approvals changed"
expect_no_grep "$ERR_FILE" 'safe audit: to allow this exact version:' "2126-3 (python): no refusal hint" \
  && pass "2126-3 (python): no refusal hint"
[[ "$(export_allowances_2126 | jq -r 'map(select(.ecosystem=="python" and .name=="requests" and .version=="2.32.0" and .verdict=="WARN_TTY_OVERRIDE")) | length')" == "1" ]] \
  && pass "2126-3 (python): export carries allowance" || fail "2126-3 (python): export missing allowance"

prepare_case t2126-form-a-rust
rs_high="$(osv_fixture_high_for crates.io ripgrep rs)"
result="$CASE_DIR/result.json"
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/crates.json" MOCK_OSV_FIXTURE="$rs_high" \
  MOCK_OSV_MATCH_VERSION=14.1.1 MOCK_SOCKET_MODE=ok SAFE_AUDIT_RESULT_OUT="$result" \
  -- ripgrep@14.1.1 --ecosystem cargo --gate install
expect_status 10 "2126-3 (rust/cargo): first adverse exits 10" && pass "2126-3 (rust/cargo): first adverse exits 10"
record_operator_2126 "$result" WARN_TTY_OVERRIDE
before_slot="$(slot_snap_2126 rust:ripgrep)"
before_appr="$(approvals_snap_2126)"
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/crates.json" MOCK_OSV_FIXTURE="$rs_high" \
  MOCK_OSV_MATCH_VERSION=14.1.1 MOCK_SOCKET_MODE=ok \
  -- ripgrep@14.1.1 --ecosystem cargo --gate install
expect_status 22 "2126-3 (rust/cargo): unattended exits 22" && pass "2126-3 (rust/cargo): unattended exits 22"
[[ "$(slot_snap_2126 rust:ripgrep)" == "$before_slot" && "$(approvals_snap_2126)" == "$before_appr" ]] \
  && pass "2126-3 (rust/cargo): slot and approvals unchanged" || fail "2126-3 (rust/cargo): slot or approvals changed"
expect_no_grep "$ERR_FILE" 'safe audit: operator review:' "2126-3 (rust/cargo): no refusal hint" \
  && pass "2126-3 (rust/cargo): no refusal hint"
[[ "$(export_allowances_2126 | jq -r 'map(select(.ecosystem=="rust" and .name=="ripgrep" and .version=="14.1.1" and .verdict=="WARN_TTY_OVERRIDE")) | length')" == "1" ]] \
  && pass "2126-3 (rust/cargo): export carries allowance" || fail "2126-3 (rust/cargo): export missing allowance"

# 2126-4: Form B (confirm -> clean GO -> adverse WARN, npm + python) + unchanged jq -S slot/approvals
for pair in "npm:brace-expansion:2.1.4:$(osv_fixture_affecting_high)" "python:requests:2.32.0:${py_high}"; do
  IFS=: read -r fb_eco fb_pkg fb_ver fb_fix <<<"$pair"
  prepare_case "t2126-form-b-${fb_eco}"
  result="$CASE_DIR/result.json"
  run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$fb_fix" \
    MOCK_OSV_MATCH_VERSION="$fb_ver" MOCK_SOCKET_MODE=ok SAFE_AUDIT_RESULT_OUT="$result" \
    -- "${fb_pkg}@${fb_ver}" --ecosystem "$fb_eco" --gate install
  expect_status 10 "2126-4 ($fb_eco): step 1 adverse exits 10" && pass "2126-4 ($fb_eco): step 1 adverse exits 10"
  record_operator_2126 "$result" WARN_TTY_OVERRIDE
  before_slot="$(slot_snap_2126 "${fb_eco}:${fb_pkg}")"
  before_appr="$(approvals_snap_2126)"
  run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_empty)" \
    MOCK_OSV_MATCH_VERSION="$fb_ver" MOCK_SOCKET_MODE=ok \
    -- "${fb_pkg}@${fb_ver}" --ecosystem "$fb_eco" --gate install
  expect_status 0 "2126-4 ($fb_eco): step 2 clean GO exits 0" && pass "2126-4 ($fb_eco): step 2 clean GO exits 0"
  # the Go exports the approval itself, so the receipt is free to be what it is for: the evidence of the last check
  ! safe_test_ported safe-audit || { before_slot="$(slot_snap_2126 "${fb_eco}:${fb_pkg}")"; [[ "$(jq -r .verdict <<<"$before_slot")" == GO ]] || before_slot='not clean evidence'; }
  [[ "$(slot_snap_2126 "${fb_eco}:${fb_pkg}")" == "$before_slot" && "$(approvals_snap_2126)" == "$before_appr" ]] \
    && pass "2126-4 ($fb_eco): clean GO leaves protected receipt & approvals unchanged" \
    || fail "2126-4 ($fb_eco): clean GO modified slot/approvals: $(slot_snap_2126 "${fb_eco}:${fb_pkg}")"
  run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$fb_fix" \
    MOCK_OSV_MATCH_VERSION="$fb_ver" MOCK_SOCKET_MODE=ok \
    -- "${fb_pkg}@${fb_ver}" --ecosystem "$fb_eco" --gate install
  expect_status 22 "2126-4 ($fb_eco): step 3 adverse exits 22" && pass "2126-4 ($fb_eco): step 3 adverse exits 22"
  ! safe_test_ported safe-audit || before_slot=null   # and clean evidence never outlives a finding
  [[ "$(slot_snap_2126 "${fb_eco}:${fb_pkg}")" == "$before_slot" && "$(approvals_snap_2126)" == "$before_appr" ]] \
    && pass "2126-4 ($fb_eco): slot & approvals unchanged after adverse again" \
    || fail "2126-4 ($fb_eco): slot/approvals changed after adverse again"
  [[ "$(export_allowances_2126 | jq -r --arg e "$fb_eco" --arg n "$fb_pkg" --arg v "$fb_ver" 'map(select(.ecosystem==$e and .name==$n and .version==$v and .verdict=="WARN_TTY_OVERRIDE")) | length')" == "1" ]] \
    && pass "2126-4 ($fb_eco): export carries allowance" || fail "2126-4 ($fb_eco): export missing allowance"
done

# 2126-6: Point 3 — GO receipt is STILL removed on adverse even when local approval stands
prepare_case t2126-go-still-revoked
jq -cn '{packages:{"npm:brace-expansion":{version:"2.1.4",verdict:"GO",reasons:["osv_clean_for_version"],evidence:"x",source:"implicit-default",first_allowed:"2026-11-01T00:00:00Z",last_used:"2026-11-01",times_used:1}},approvals:{"npm:brace-expansion":[{version:"2.1.4",source:"implicit-default"}]}}' \
  > "$CASE_RUN_CONFIG/install-known.json"
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_affecting_high)" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
expect_status 22 "2126-6: GO receipt + approval still exits 22" && pass "2126-6: GO receipt + approval still exits 22"
[[ "$(slot_snap_2126 npm:brace-expansion)" == "null" ]] \
  && pass "2126-6: GO receipt removed on adverse despite local approval" \
  || fail "2126-6: GO receipt survived adverse check: $(slot_snap_2126 npm:brace-expansion)"

# 2126-7: Point 4a — every BLOCK removes decision receipt (malware, blocklist, socket malware, advisory BLOCK->22, recorded block->22)
seed_confirmed_2126() {
  jq -cn '{packages:{"npm:brace-expansion":{version:"2.1.4",verdict:"WARN_TTY_OVERRIDE",reasons:["warn_tty_override"],evidence:"",source:"implicit-default",first_allowed:"2026-11-01T00:00:00Z",last_used:"2026-11-01",times_used:1}},approvals:{"npm:brace-expansion":[{version:"2.1.4",source:"implicit-default"}]}}' \
    > "$CASE_RUN_CONFIG/install-known.json"
}

prepare_case t2126-block-osv-malware
seed_confirmed_2126
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_malware)" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
expect_status 20 "2126-7(i): OSV malware exits 20" && pass "2126-7(i): OSV malware exits 20"
[[ "$(slot_snap_2126 npm:brace-expansion)" == "null" && "$(export_allowances_2126)" == "[]" ]] \
  && pass "2126-7(i): OSV malware removes decision receipt" || fail "2126-7(i): receipt survived OSV malware"

prepare_case t2126-block-blocklist
seed_confirmed_2126
printf '{"packages":{"brace-expansion":{"reason":"blocked-test"}}}\n' > "$CASE_RUN_CONFIG/blocked.json"
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_empty)" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
expect_status 20 "2126-7(ii): blocklist exits 20" && pass "2126-7(ii): blocklist exits 20"
[[ "$(slot_snap_2126 npm:brace-expansion)" == "null" && "$(export_allowances_2126)" == "[]" ]] \
  && pass "2126-7(ii): blocklist removes decision receipt" || fail "2126-7(ii): receipt survived blocklist"

prepare_case t2126-block-socket-malware
seed_confirmed_2126
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_empty)" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=malware \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
expect_status 20 "2126-7(iii): Socket malware exits 20" && pass "2126-7(iii): Socket malware exits 20"
[[ "$(slot_snap_2126 npm:brace-expansion)" == "null" && "$(export_allowances_2126)" == "[]" ]] \
  && pass "2126-7(iii): Socket malware removes decision receipt" || fail "2126-7(iii): receipt survived Socket malware"

prepare_case t2126-block-advisory-22
seed_confirmed_2126
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_affecting_critical)" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
expect_status 22 "2126-7(iv): advisory BLOCK with approval exits 22" && pass "2126-7(iv): advisory BLOCK with approval exits 22"
[[ "$(slot_snap_2126 npm:brace-expansion)" == "null" && "$(export_allowances_2126)" == "[]" ]] \
  && pass "2126-7(iv): advisory BLOCK removes decision receipt even on exit 22" || fail "2126-7(iv): receipt survived advisory BLOCK"
expect_no_grep "$ERR_FILE" 'to allow this exact version:|operator review required:|known-malware record' \
  "2126-7(iv): advisory BLOCK promoted to 22 suppresses refusal lines" \
  && pass "2126-7(iv): advisory BLOCK promoted to 22 suppresses refusal lines"

prepare_case t2126-block-recorded-17-to-22
seed_confirmed_2126
printf '{"packages":{"brace-expansion":{"ecosystem":"npm","version":"2.1.4","block_override":{"advisories":["GHSA-AFFECTS-CRIT"],"accepted":"2026-10-01"}}}}\n' \
  > "$CASE_RUN_CONFIG/host-allow.json"
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_affecting_critical)" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
expect_status 22 "2126-7(v): recorded block override exits 22" && pass "2126-7(v): recorded block override exits 22"
[[ "$(slot_snap_2126 npm:brace-expansion)" == "null" ]] \
  && pass "2126-7(v): recorded block override removes decision receipt" || fail "2126-7(v): receipt survived recorded block"
expect_no_grep "$ERR_FILE" 'an operator confirms the install at an interactive terminal' \
  "2126-7(v): 17->22 suppresses misleading terminal-confirm phrase" \
  && pass "2126-7(v): 17->22 suppresses misleading terminal-confirm phrase"
expect_grep "$ERR_FILE" 'BLOCK covered by the operator override recorded on this host' \
  "2126-7(v): 17->22 still names recorded override" \
  && pass "2126-7(v): 17->22 still names recorded override"

# 2126-8: Point 4b — withdrawn approval, wrong source (both directions), blocklist_unreadable, non-string/unknown verdict, wrong version
prepare_case t2126-withdrawn-approval
jq -cn '{packages:{"npm:brace-expansion":{version:"2.1.4",verdict:"WARN_TTY_OVERRIDE",reasons:["warn_tty_override"],evidence:"",source:"implicit-default",first_allowed:"2026-11-01T00:00:00Z",last_used:"2026-11-01",times_used:1}}}' \
  > "$CASE_RUN_CONFIG/install-known.json"
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_affecting_high)" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
expect_status 10 "2126-8(i): withdrawn approval exits 10" && pass "2126-8(i): withdrawn approval exits 10"
[[ "$(slot_snap_2126 npm:brace-expansion)" == "null" ]] \
  && pass "2126-8(i): withdrawn approval removes receipt" || fail "2126-8(i): receipt survived withdrawn approval"

prepare_case t2126-wrong-source-receipt
jq -cn '{packages:{"npm:brace-expansion":{version:"2.1.4",verdict:"WARN_TTY_OVERRIDE",reasons:["warn_tty_override"],evidence:"",source:"explicit:https://other.example",first_allowed:"2026-11-01T00:00:00Z",last_used:"2026-11-01",times_used:1}},approvals:{"npm:brace-expansion":[{version:"2.1.4",source:"implicit-default"}]}}' \
  > "$CASE_RUN_CONFIG/install-known.json"
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_affecting_high)" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
expect_status 22 "2126-8(ii): implicit-default approval exits 22" && pass "2126-8(ii): implicit-default approval exits 22"
[[ "$(slot_snap_2126 npm:brace-expansion)" == "null" ]] \
  && pass "2126-8(ii): wrong-source receipt is not protected and is removed" || fail "2126-8(ii): wrong-source receipt survived"

prepare_case t2126-other-registry-run
seed_confirmed_2126
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_affecting_high)" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --registry https://changed.example --gate install
expect_status 10 "2126-8(iii): changed registry exits 10" && pass "2126-8(iii): changed registry exits 10"
[[ "$(slot_snap_2126 npm:brace-expansion)" == "null" ]] \
  && pass "2126-8(iii): changed registry is not protected and revokes receipt" || fail "2126-8(iii): receipt survived changed registry"

prepare_case t2126-blocklist-unreadable
seed_confirmed_2126
printf '{not valid json\n' > "$CASE_RUN_CONFIG/blocked.json"
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_empty)" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
expect_status 22 "2126-8(iv): unreadable blocklist exits 22 with approval" && pass "2126-8(iv): unreadable blocklist exits 22 with approval"
[[ "$(slot_snap_2126 npm:brace-expansion)" == "null" ]] \
  && pass "2126-8(iv): unreadable blocklist removes receipt" || fail "2126-8(iv): receipt survived unreadable blocklist"

for bad_v in '["WARN_TTY_OVERRIDE"]' '"UNKNOWN_VERDICT"'; do
  prepare_case "t2126-bad-verdict"
  jq -cn --argjson v "$bad_v" '{packages:{"npm:brace-expansion":{version:"2.1.4",verdict:$v,reasons:[],evidence:"",source:"implicit-default",first_allowed:"2026-11-01T00:00:00Z",last_used:"2026-11-01",times_used:1}},approvals:{"npm:brace-expansion":[{version:"2.1.4",source:"implicit-default"}]}}' \
    > "$CASE_RUN_CONFIG/install-known.json"
  run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_affecting_high)" \
    MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok \
    -- brace-expansion@2.1.4 --ecosystem npm --gate install
  expect_status 22 "2126-8(v) ($bad_v): exits 22" && pass "2126-8(v) ($bad_v): exits 22"
  [[ "$(slot_snap_2126 npm:brace-expansion)" == "null" ]] \
    && pass "2126-8(v) ($bad_v): non-string/unknown verdict removed" || fail "2126-8(v) ($bad_v): bad verdict survived"
done

prepare_case t2126-wrong-version
jq -cn '{packages:{"npm:brace-expansion":{version:"5.0.1",verdict:"WARN_TTY_OVERRIDE",reasons:[],evidence:"",source:"implicit-default",first_allowed:"2026-11-01T00:00:00Z",last_used:"2026-11-01",times_used:1}},approvals:{"npm:brace-expansion":[{version:"2.1.4",source:"implicit-default"}]}}' \
  > "$CASE_RUN_CONFIG/install-known.json"
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_affecting_high)" \
  MOCK_OSV_MATCH_VERSION=5.0.1 MOCK_SOCKET_MODE=ok \
  -- brace-expansion@5.0.1 --ecosystem npm --gate install
expect_status 10 "2126-8(vi): unapproved version exits 10" && pass "2126-8(vi): unapproved version exits 10"
[[ "$(slot_snap_2126 npm:brace-expansion)" == "null" ]] \
  && pass "2126-8(vi): unapproved version receipt removed" || fail "2126-8(vi): unapproved version receipt survived"

# 2126-9: Both authorities (16 & 21 keep protected receipt + log event) & Controls (no local authority overwrites with ALLOWED_VIA_FOLLOWED_*) & Tolerance writer & Non-exportable approvals
SIGNER_2126="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
seed_follow_config_2126() {
  jq -cn --arg s "$SIGNER_2126" '{install:{socket:{mode:"always"}},follow:{signers:[$s]}}' > "$CASE_RUN_CONFIG/config.json"
}

prepare_case t2126-both-auth-16
seed_follow_config_2126
seed_confirmed_2126
printf '{"packages":{"brace-expansion":{"ecosystem":"npm","version":"2.1.4","followed_from":"origin-a"}}}\n' > "$CASE_RUN_CONFIG/host-allow.json"
jq -cn --arg s "$SIGNER_2126" '{origins:{"origin-a":{accepted:"2026-11-01T00:00:00Z",signer:$s,applied:["brace-expansion@2.1.4"],granted:["npm:brace-expansion@2.1.4"]}}}' \
  > "$CASE_RUN_CONFIG/follow-state.json"
before_slot="$(slot_snap_2126 npm:brace-expansion)"
before_appr="$(approvals_snap_2126)"
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_affecting_high)" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
expect_status 16 "2126-9(a): both authorities (followed grant + approval) exits 16" && pass "2126-9(a): both authorities (followed grant + approval) exits 16"
[[ "$(slot_snap_2126 npm:brace-expansion)" == "$before_slot" && "$(approvals_snap_2126)" == "$before_appr" ]] \
  && pass "2126-9(a): protected receipt & approvals unchanged on exit 16" || fail "2126-9(a): slot changed: $(slot_snap_2126 npm:brace-expansion)"
[[ "$(export_allowances_2126 | jq -r 'map(select(.name=="brace-expansion" and .version=="2.1.4" and .verdict=="WARN_TTY_OVERRIDE")) | length')" == "1" ]] \
  && pass "2126-9(a): export still carries allowance" || fail "2126-9(a): export missing allowance"
tail -n 1 "$CASE_DIR/audit-data/audit-log.jsonl" | jq -e '.event == "followed_grant" and .decision == "ALLOWED_VIA_FOLLOWED_GRANT" and .package == "brace-expansion"' >/dev/null 2>&1 \
  && pass "2126-9(a): followed_grant audit-log event still written" || fail "2126-9(a): missing followed_grant audit-log event"

prepare_case t2126-ctrl-followed-16
seed_follow_config_2126
jq -cn '{packages:{"npm:brace-expansion":{version:"2.1.4",verdict:"WARN_TTY_OVERRIDE",reasons:["stale"],evidence:"",source:"implicit-default",first_allowed:"2026-11-01T00:00:00Z",last_used:"2026-11-01",times_used:1}}}' \
  > "$CASE_RUN_CONFIG/install-known.json"
printf '{"packages":{"brace-expansion":{"ecosystem":"npm","version":"2.1.4","followed_from":"origin-a"}}}\n' > "$CASE_RUN_CONFIG/host-allow.json"
jq -cn --arg s "$SIGNER_2126" '{origins:{"origin-a":{accepted:"2026-11-01T00:00:00Z",signer:$s,applied:["brace-expansion@2.1.4"],granted:["npm:brace-expansion@2.1.4"]}}}' \
  > "$CASE_RUN_CONFIG/follow-state.json"
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_affecting_high)" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
expect_status 16 "2126-9(b): control followed grant (no approval) exits 16" && pass "2126-9(b): control followed grant (no approval) exits 16"
jq -e '.packages["npm:brace-expansion"].verdict == "ALLOWED_VIA_FOLLOWED_GRANT"' "$CASE_RUN_CONFIG/install-known.json" >/dev/null 2>&1 \
  && [[ "$(export_allowances_2126)" == "[]" ]] \
  && pass "2126-9(b): control replaces receipt with ALLOWED_VIA_FOLLOWED_GRANT and exports []" \
  || fail "2126-9(b): control failed: $(slot_snap_2126 npm:brace-expansion) export=$(export_allowances_2126)"

prepare_case t2126-both-auth-21
seed_follow_config_2126
seed_confirmed_2126
jq -cn --arg s "$SIGNER_2126" '{origins:{"origin-a":{accepted:"2026-11-01T00:00:00Z",signer:$s,installed:["npm:brace-expansion@2.1.4"]}}}' \
  > "$CASE_RUN_CONFIG/follow-state.json"
before_slot="$(slot_snap_2126 npm:brace-expansion)"
before_appr="$(approvals_snap_2126)"
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_affecting_high)" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
expect_status 21 "2126-9(c): both authorities (followed install + approval) exits 21" && pass "2126-9(c): both authorities (followed install + approval) exits 21"
[[ "$(slot_snap_2126 npm:brace-expansion)" == "$before_slot" && "$(approvals_snap_2126)" == "$before_appr" ]] \
  && pass "2126-9(c): protected receipt & approvals unchanged on exit 21" || fail "2126-9(c): slot changed: $(slot_snap_2126 npm:brace-expansion)"
[[ "$(export_allowances_2126 | jq -r 'map(select(.name=="brace-expansion" and .version=="2.1.4" and .verdict=="WARN_TTY_OVERRIDE")) | length')" == "1" ]] \
  && pass "2126-9(c): export still carries allowance" || fail "2126-9(c): export missing allowance"
tail -n 1 "$CASE_DIR/audit-data/audit-log.jsonl" | jq -e '.event == "followed_install" and .decision == "ALLOWED_VIA_FOLLOWED_INSTALL" and .package == "brace-expansion"' >/dev/null 2>&1 \
  && pass "2126-9(c): followed_install audit-log event still written" || fail "2126-9(c): missing followed_install audit-log event"

prepare_case t2126-ctrl-followed-21
seed_follow_config_2126
jq -cn '{packages:{"npm:brace-expansion":{version:"2.1.4",verdict:"WARN_TTY_OVERRIDE",reasons:["stale"],evidence:"",source:"implicit-default",first_allowed:"2026-11-01T00:00:00Z",last_used:"2026-11-01",times_used:1}}}' \
  > "$CASE_RUN_CONFIG/install-known.json"
jq -cn --arg s "$SIGNER_2126" '{origins:{"origin-a":{accepted:"2026-11-01T00:00:00Z",signer:$s,installed:["npm:brace-expansion@2.1.4"]}}}' \
  > "$CASE_RUN_CONFIG/follow-state.json"
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_affecting_high)" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
expect_status 21 "2126-9(d): control followed install (no approval) exits 21" && pass "2126-9(d): control followed install (no approval) exits 21"
jq -e '.packages["npm:brace-expansion"].verdict == "ALLOWED_VIA_FOLLOWED_INSTALL"' "$CASE_RUN_CONFIG/install-known.json" >/dev/null 2>&1 \
  && [[ "$(export_allowances_2126)" == "[]" ]] \
  && pass "2126-9(d): control replaces receipt with ALLOWED_VIA_FOLLOWED_INSTALL and exports []" \
  || fail "2126-9(d): control failed: $(slot_snap_2126 npm:brace-expansion) export=$(export_allowances_2126)"

prepare_case t2126-non-exportable-approvals
result="$CASE_DIR/result.json"
printf '{"gate_exit":11,"ecosystem":"npm","package":"brace-expansion","resolved_versions":["2.1.4"],"warn_causes":["socket_auth_failed"]}\n' > "$result"
record_operator_2126 "$result" INFRA_TTY_OVERRIDE
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_affecting_high)" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
expect_status 22 "2126-9(e): infra approval passes locally (22)" && pass "2126-9(e): infra approval passes locally (22)"
[[ "$(slot_snap_2126 npm:brace-expansion)" == "null" && "$(export_allowances_2126)" == "[]" ]] \
  && pass "2126-9(e): non-exportable approval never creates a receipt or export" \
  || fail "2126-9(e): non-exportable approval created receipt/export"

prepare_case t2126-tolerate-keeps-protected
printf '{"install":{"socket":{"mode":"always"},"auto_allow_tolerate":["socket_not_found"]}}\n' > "$CASE_RUN_CONFIG/config.json"
seed_confirmed_2126
before_slot="$(slot_snap_2126 npm:brace-expansion)"
before_appr="$(approvals_snap_2126)"
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_empty)" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=not-found \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
expect_status 22 "2126-9(f): tolerated WARN with protected receipt exits 22" && pass "2126-9(f): tolerated WARN with protected receipt exits 22"
[[ "$(slot_snap_2126 npm:brace-expansion)" == "$before_slot" && "$(approvals_snap_2126)" == "$before_appr" ]] \
  && pass "2126-9(f): tolerance writer leaves protected WARN_TTY_OVERRIDE untouched" \
  || fail "2126-9(f): tolerance writer overwrote slot: $(slot_snap_2126 npm:brace-expansion)"

# 2126-10: The pin as the own authority (local host-allow pin protects WARN_TOLERATED; followed pin does not)
prepare_case t2126-pin-as-own-authority
jq -cn '{packages:{"npm:brace-expansion":{version:"2.1.4",verdict:"WARN_TOLERATED",reasons:["release_too_new"],evidence:"",source:"implicit-default",first_allowed:"2026-11-01T00:00:00Z",last_used:"2026-11-01",times_used:1}}}' \
  > "$CASE_RUN_CONFIG/install-known.json"
printf '{"packages":{"brace-expansion":{"ecosystem":"npm","version":"2.1.4"}}}\n' > "$CASE_RUN_CONFIG/host-allow.json"
before_slot="$(slot_snap_2126 npm:brace-expansion)"
before_appr="$(approvals_snap_2126)"
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_affecting_high)" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
expect_status 22 "2126-10(a): local pin + WARN_TOLERATED exits 22" && pass "2126-10(a): local pin + WARN_TOLERATED exits 22"
[[ "$(slot_snap_2126 npm:brace-expansion)" == "$before_slot" && "$(approvals_snap_2126)" == "$before_appr" ]] \
  && pass "2126-10(a): local pin protects WARN_TOLERATED without .approvals" \
  || fail "2126-10(a): local pin did not protect receipt: $(slot_snap_2126 npm:brace-expansion)"

prepare_case t2126-pin-followed-not-own
jq -cn '{packages:{"npm:brace-expansion":{version:"2.1.4",verdict:"WARN_TOLERATED",reasons:["release_too_new"],evidence:"",source:"implicit-default",first_allowed:"2026-11-01T00:00:00Z",last_used:"2026-11-01",times_used:1}}}' \
  > "$CASE_RUN_CONFIG/install-known.json"
printf '{"packages":{"brace-expansion":{"ecosystem":"npm","version":"2.1.4","followed_from":"origin-a"}}}\n' > "$CASE_RUN_CONFIG/host-allow.json"
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_affecting_high)" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok \
  -- brace-expansion@2.1.4 --ecosystem npm --gate install
expect_status 15 "2126-10(b): followed pin without ledger exits 15" && pass "2126-10(b): followed pin without ledger exits 15"
[[ "$(slot_snap_2126 npm:brace-expansion)" == "null" ]] \
  && pass "2126-10(b): followed pin is NOT own authority and removes receipt" \
  || fail "2126-10(b): followed pin falsely protected receipt"

# 2126-11: Refusals byte-for-byte unchanged vs base 903f525 (10, 20 advisory, 20 malware, 11, 12, non-reusable 15, non-reusable 17) + infra recovery kept on 11->22 & 12->22
expect_stderr_exact_2126() {
  local want="$1" label="$2" got
  got="$(cat "$ERR_FILE")"
  ! safe_test_ported safe-audit || want="$(uniq <<<"$want")"   # the Go says a line once
  if [[ "$got" == "$want" ]]; then
    pass "$label"
  else
    printf 'stderr mismatch (%s):\n--- want ---\n%s\n--- got ---\n%s\n' "$label" "$want" "$got" >&2
    fail "$label"
  fi
}

prepare_case t2126-refusal-10
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_affecting_high)" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok -- brace-expansion@2.1.4 --ecosystem npm --gate install
expect_status 10 "2126-11(10): exits 10" && expect_stderr_exact_2126 \
  'safe audit: to allow this exact version: safe run host-allow add brace-expansion@2.1.4' \
  "2126-11(10): stderr byte-for-byte identical to base 903f525"

prepare_case t2126-refusal-20-adv
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_affecting_critical)" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok -- brace-expansion@2.1.4 --ecosystem npm --gate install
expect_status 20 "2126-11(20-adv): exits 20" && expect_stderr_exact_2126 \
  $'safe audit: to allow this exact version: safe run host-allow add brace-expansion@2.1.4\nsafe audit: operator review required: safe audit package-audit brace-expansion@2.1.4 --ecosystem npm --json' \
  "2126-11(20-adv): stderr byte-for-byte identical to base 903f525"

prepare_case t2126-refusal-20-mal
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_malware)" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok -- brace-expansion@2.1.4 --ecosystem npm --gate install
expect_status 20 "2126-11(20-mal): exits 20" && expect_stderr_exact_2126 \
  $'safe audit: known-malware record (OSV MAL-*) — do not install, do not pin around it; operator review only\nsafe audit: known-malware record (OSV MAL-*) — do not install, do not pin around it; operator review only\nsafe audit: operator review required: safe audit package-audit brace-expansion@2.1.4 --ecosystem npm --json' \
  "2126-11(20-mal): stderr byte-for-byte identical to base 903f525"

prepare_case t2126-refusal-11
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_empty)" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=auth -- brace-expansion@2.1.4 --ecosystem npm --gate install
expect_status 11 "2126-11(11): exits 11" && expect_stderr_exact_2126 \
  $'safe audit: socket score unavailable (socket authentication required) — infrastructure failure, NOT a package finding\nsafe audit: fix now: socket login (auth) / wait and retry (rate limit) / safe doctor (wiring); escalate to the operator if it persists' \
  "2126-11(11): stderr byte-for-byte identical to base 903f525"

prepare_case t2126-refusal-12
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_empty)" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=rate -- brace-expansion@2.1.4 --ecosystem npm --gate install
expect_status 12 "2126-11(12): exits 12" && expect_stderr_exact_2126 \
  $'safe audit: socket score unavailable (socket rate-limited) — infrastructure failure, NOT a package finding\nsafe audit: fix now: socket login (auth) / wait and retry (rate limit) / safe doctor (wiring); escalate to the operator if it persists' \
  "2126-11(12): stderr byte-for-byte identical to base 903f525"

prepare_case t2126-refusal-15
printf '{"packages":{"brace-expansion":{"ecosystem":"npm","version":"2.1.4"}}}\n' > "$CASE_RUN_CONFIG/host-allow.json"
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_affecting_high)" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok -- brace-expansion@2.1.4 --ecosystem npm --registry https://changed.example --gate install
expect_status 15 "2126-11(15): exits 15" && expect_stderr_exact_2126 \
  '[safe audit] host-allow entry brace-expansion@2.1.4 matches every warned resolved version; allowing' \
  "2126-11(15): stderr byte-for-byte identical to base 903f525"

prepare_case t2126-refusal-17
printf '{"packages":{"brace-expansion":{"ecosystem":"npm","version":"2.1.4","block_override":{"advisories":["GHSA-AFFECTS-CRIT"],"accepted":"2026-10-01"}}}}\n' > "$CASE_RUN_CONFIG/host-allow.json"
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_affecting_critical)" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=ok -- brace-expansion@2.1.4 --ecosystem npm --registry https://changed.example --gate install
expect_status 17 "2126-11(17): exits 17" && expect_stderr_exact_2126 \
  '[safe audit] BLOCK covered by the operator override recorded on this host for brace-expansion@2.1.4 (accepted: GHSA-AFFECTS-CRIT); an operator confirms the install at an interactive terminal' \
  "2126-11(17): stderr byte-for-byte identical to base 903f525"

prepare_case t2126-infra-11-to-22
seed_confirmed_2126
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_empty)" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=auth -- brace-expansion@2.1.4 --ecosystem npm --gate install
expect_status 22 "2126-11(11->22): exits 22" && pass "2126-11(11->22): exits 22"
expect_grep "$ERR_FILE" 'safe audit: fix now: socket login' "2126-11(11->22): infra recovery lines still print" \
  && pass "2126-11(11->22): infra recovery lines still print"

prepare_case t2126-infra-12-to-22
seed_confirmed_2126
run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument.json" MOCK_OSV_FIXTURE="$(osv_fixture_empty)" \
  MOCK_OSV_MATCH_VERSION=2.1.4 MOCK_SOCKET_MODE=rate -- brace-expansion@2.1.4 --ecosystem npm --gate install
expect_status 22 "2126-11(12->22): exits 22" && pass "2126-11(12->22): exits 22"
expect_grep "$ERR_FILE" 'safe audit: fix now: socket login' "2126-11(12->22): rate-limit recovery lines still print" \
  && pass "2126-11(12->22): rate-limit recovery lines still print"

# ---------------------------------------------------------------------------
# Ticket 1681: install.cooldown_days is read by the reader the project lane shares (safe_cooldown_policy_read), checked before any arithmetic.
#     A value the gate cannot honour (19 digits that shell arithmetic would wrap, a window beyond 36500 days) is a configuration error that names the
#     key (exit 30: nothing was decided), never a cooldown silently turned off; a zero-padded digit string is decimal ("08" is 8 days, not an
#     arithmetic error); a whole number written with a decimal point is read by value (36500.0 is 36500). The release is 4 days old, Socket off.
# ---------------------------------------------------------------------------
cat > "$FIXTURES/packument-cooldown-1681.json" <<'JSON'
{
  "dist-tags": {"latest": "2.1.4"},
  "versions": {"2.1.4": {}},
  "time": {"2.1.4": "__FRESH_TIME__"}
}
JSON
"$(command -v python3 || command -v python)" - "$FIXTURES/packument-cooldown-1681.json" <<'PY'
import sys, datetime
path = sys.argv[1]
with open(path) as f:
    body = f.read().replace("__FRESH_TIME__", (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=4)).strftime("%Y-%m-%dT%H:%M:%SZ"))
with open(path, "w") as f:
    f.write(body)
PY
cooldown_1681_case() { # <label> <cooldown_days JSON> <expected exit> [jq assertion on the JSON verdict]
  local label="$1" value="$2" want="$3" assertion="${4:-}"
  prepare_case "cooldown-1681-$label"
  printf '{"install": {"cooldown_days": %s, "socket": {"mode": "never"}}}\n' "$value" > "$CASE_RUN_CONFIG/config.json"
  run_check MOCK_REGISTRY_FIXTURE="$FIXTURES/packument-cooldown-1681.json" MOCK_OSV_FIXTURE="$(osv_fixture_empty)" \
    -- brace-expansion@2.1.4 --ecosystem npm --json
  expect_status "$want" "1681 $label: cooldown_days $value exits $want" || return 0
  if [[ "$want" == 30 ]]; then
    if grep -q 'safe audit: the configuration key install.cooldown_days is .*, which safe cannot honour (a whole number of days from 0 to 36500)' "$ERR_FILE" \
       && [[ ! -s "$CASE_RUN_CONFIG/install-known.json" ]]; then
      pass "1681 $label: cooldown_days $value is a configuration error that names the key; nothing was decided"
    else fail "1681 $label: the configuration error: $(tail -n 3 "$ERR_FILE" | tr '\n' '|')"; fi
  elif [[ -z "$assertion" ]] || jq -e "$assertion" "$OUT_FILE" >/dev/null 2>&1; then
    pass "1681 $label: cooldown_days $value is honoured as the ticket reads it"
  else fail "1681 $label: $assertion on $(jq -c '{verdict, release}' "$OUT_FILE" 2>&1 | head -c 400)"; fi
}
cooldown_1681_case wraps 12345678901234567890 30
cooldown_1681_case wraps-positive 99999999999999999999 30
cooldown_1681_case beyond-window 36501 30
cooldown_1681_case beyond-window-string '"0036501"' 30
# Socket is off (mode never), so every verdict is at least WARN socket_disabled (exit 10): the window is read from the verdict's release section and its cause.
cooldown_1681_case zero-padded '"08"' 10 '.release.cooldown_days == 8 and any(.warn_causes[]; . == "release_too_new")'
cooldown_1681_case by-value '36500.0' 10 '.release.cooldown_days == 36500 and any(.warn_causes[]; . == "release_too_new")'
cooldown_1681_case window-past '"0002"' 10 '.release.cooldown_days == 2 and (any(.warn_causes[]; . == "release_too_new") | not)'
cooldown_1681_case disabled 0 10 '((.release.cooldown_days // 0) == 0) and (any(.warn_causes[]; . == "release_too_new") | not)'

printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
