#!/usr/bin/env bash
# Severity source of an OSV advisory (operator ruling 2026-12-11, ticket 2331): the advisory database's label decides, the ecosystem's
# label next, the CVSS vectors only without a label; a CVE in CISA's KEV catalog is at least high; and when the KEV catalog cannot be
# read, the band is the most severe of every source (a KEV outage never lowers a band).
#
# Every reader of the ladder is driven on the same records and must give the same band: package-audit (osv_classify, result
# `.osv.classification`), scanner-batch (the Bun scanner's advisory array) and scanner-batch --evidence (the project lane's evidence).
# The records are shaped like the real ones (GHSA-w5hq-g745-h8pq, uuid; GHSA-wf6x-7x77-mvgw, immutable; trimmed copies of OSV's), plus
# synthetic ones for the shapes the real two do not cover. Fully offline: curl is a stub, the KEV catalog a fixture of this suite, and the
# KEV address of the layout's copy is one the stub answers (safe_test_layout --kev-url): the real catalog is never fetched.

set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RECORDS="$ROOT/tests/audit/fixtures/severity-source"

PASS_COUNT=0
FAIL_COUNT=0

pass() { printf 'ok - %s\n' "$*"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { printf 'not ok - %s\n' "$*" >&2; FAIL_COUNT=$((FAIL_COUNT + 1)); }

TEST_ROOT="$(mktemp -d)"
safe_test_compose_exit_trap "rm -rf \"\$TEST_ROOT\""

. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$TEST_ROOT/safe-core" || exit 1
MOCKBIN="$TEST_ROOT/mockbin"
mkdir -p "$MOCKBIN"
KEV_URL="https://kev.test/known_exploited_vulnerabilities.json"
LAYOUT="$(safe_test_layout "$ROOT" "$TEST_ROOT/layout" --tools-dir "$MOCKBIN" --probe-dir "$MOCKBIN" --kev-url "$KEV_URL")"
SAFE_AUDIT="$(safe_test_front "$LAYOUT")/safe-audit"

# --- stub curl ----------------------------------------------------------------------------------------------------------------------------
# Every URL asked goes to MOCK_URL_LOG. OSV: /v1/query answers the one record MOCK_RECORD names, querybatch answers its id and stamp for
# each package asked, /v1/vulns/<id> answers the record file of that id. The KEV address answers MOCK_KEV_FILE (a transport failure
# without one). Anything else is the registry: a packument of MOCK_PACKAGE whose versions are all old.
cat > "$MOCKBIN/curl" <<'MOCK'
#!/usr/bin/bash
url="" outfile="" data=""
args=("$@")
i=0
while (( i < ${#args[@]} )); do
  a="${args[$i]}"
  case "$a" in
    -H|--max-time|--connect-timeout) i=$((i + 2)); continue ;;
    -d) data="${args[$((i + 1))]}"; i=$((i + 2)); continue ;;
    -o) outfile="${args[$((i + 1))]}"; i=$((i + 2)); continue ;;
    http*://*) url="$a" ;;
  esac
  i=$((i + 1))
done
printf '%s\n' "$url" >> "${MOCK_URL_LOG:-/dev/null}"
emit() { if [[ -n "$outfile" ]]; then /usr/bin/cat > "$outfile"; else /usr/bin/cat; fi; }
case "$url" in
  https://kev.test/*)
    [[ -n "${MOCK_KEV_FILE:-}" ]] || exit 22
    emit < "$MOCK_KEV_FILE"
    ;;
  *api.osv.dev/v1/querybatch*)
    [[ "$data" != @* ]] || data=$(/usr/bin/cat "${data#@}")
    n=$(printf '%s' "$data" | /usr/bin/grep -o '"package"' | /usr/bin/wc -l)
    /usr/bin/jq -c --argjson n "$n" '{results: [range(0; $n) as $i | {vulns: [{id, modified}]}]}' "$MOCK_RECORDS/$MOCK_RECORD.json" | emit
    ;;
  *api.osv.dev/v1/vulns/*)
    id="${url##*/}"
    [[ -f "$MOCK_RECORDS/$id.json" ]] || exit 22
    emit < "$MOCK_RECORDS/$id.json"
    ;;
  *api.osv.dev/v1/query*)
    /usr/bin/jq -c '{vulns: [.]}' "$MOCK_RECORDS/$MOCK_RECORD.json" | emit
    ;;
  *)
    printf '{"name":"%s","versions":{"1.0.0":{}},"dist-tags":{"latest":"1.0.0"},"time":{"1.0.0":"2020-01-01T00:00:00Z"}}\n' "${MOCK_PACKAGE:-fixture-pkg}" | emit
    ;;
esac
exit 0
MOCK
chmod +x "$MOCKBIN/curl"

# --- KEV catalogs -------------------------------------------------------------------------------------------------------------------------
kev_catalog() { # <file> <cve>...: a catalog shaped like CISA's, listing the CVEs given and one unrelated entry
  local out="$1"; shift
  jq -n --args '{title: "CISA Known Exploited Vulnerabilities Catalog", catalogVersion: "fixture", dateReleased: "2026-12-10T00:00:00Z",
                 vulnerabilities: ([$ARGS.positional[], "CVE-2014-0160"] | map({cveID: ., vendorProject: "Example", product: "Example",
                   vulnerabilityName: "fixture", dateAdded: "2026-12-01", shortDescription: "fixture", requiredAction: "Patch",
                   dueDate: "2026-12-22", knownRansomwareCampaignUse: "Unknown", notes: "", cwes: []}))}
                | .count = (.vulnerabilities | length)' "$@" > "$out"
}
kev_catalog "$TEST_ROOT/kev-unlisted.json"
NOW="$(date +%s)"

# seed_kev <data dir> <catalog file|-> <fetched epoch|-> : the catalog and stamps as the auditor stores them; the attempt stamp is now, so
# no refresh is tried (the refresh cases seed nothing)
seed_kev() {
  local cat_dir="$1/ioc/catalogs"
  mkdir -p "$cat_dir"
  [[ "$2" == - ]] || cp "$2" "$cat_dir/cisa-kev.json"
  [[ "$3" == - ]] || printf '%s\n' "$3" > "$cat_dir/cisa-kev-fetched"
  printf '%s\n' "$NOW" > "$cat_dir/cisa-kev-attempt"
}

CASE_N=0
new_case() {
  CASE_N=$((CASE_N + 1))
  CASE_DIR="$TEST_ROOT/case-$CASE_N"
  mkdir -p "$CASE_DIR/home" "$CASE_DIR/run" "$CASE_DIR/audit-config" "$CASE_DIR/audit-data" "$CASE_DIR/lane-state"
  chmod 700 "$CASE_DIR/lane-state"
  printf '{"packages": {}}\n' > "$CASE_DIR/run/blocked.json"
  printf '{}\n' > "$CASE_DIR/run/config.json"
}

audit_env() {
  env HOME="$CASE_DIR/home" \
    SAFE_RUN_CONFIG_DIR="$CASE_DIR/run" \
    SAFE_AUDIT_CONFIG_DIR="$CASE_DIR/audit-config" \
    SAFE_AUDIT_DATA_DIR="$CASE_DIR/audit-data" \
    SAFE_AUDIT_SOCKET_CACHE_DIR="$CASE_DIR/socket-cache" \
    MOCK_URL_LOG="$CASE_DIR/urls.log" MOCK_RECORDS="$RECORDS" MOCK_RECORD="$RECORD" MOCK_PACKAGE="$PACKAGE" \
    MOCK_KEV_FILE="${MOCK_KEV_FILE:-}" \
    "$@"
}

# The band each reader gives the record RECORD for PACKAGE@1.0.0 in the current case; "error:<what>" when a reader gave none.
band_package_audit() {
  local out="$CASE_DIR/check-$1.json"
  (cd "$CASE_DIR" && audit_env "$SAFE_AUDIT" package-audit "$PACKAGE@1.0.0" --ecosystem npm --json) >"$out" 2>"$CASE_DIR/check-$1.err" || true
  jq -r --arg id "$RECORD" '[.osv.classification.affecting[]? | select(.id == $id) | .severity] | first // "error:package-audit"' "$out" 2>/dev/null \
    || printf 'error:package-audit'
}
band_scanner_batch() {
  local out
  out=$(printf '{"packages":[{"name":"%s","version":"1.0.0"}]}' "$PACKAGE" | audit_env "$SAFE_AUDIT" scanner-batch 2>"$CASE_DIR/batch-$1.err") || true
  jq -r --arg id "$RECORD" '[.[]? | .description | select(startswith($id + " (")) | capture("^[^ ]+ \\((?<b>[a-z]+)\\)").b] | first // "error:scanner-batch"' <<<"$out" 2>/dev/null \
    || printf 'error:scanner-batch'
}
band_evidence() {
  local out
  out=$(printf '{"packages":[{"name":"%s","version":"1.0.0"}]}' "$PACKAGE" \
    | audit_env "$SAFE_AUDIT" scanner-batch --evidence --state-dir "$CASE_DIR/lane-state" 2>"$CASE_DIR/evidence-$1.err") || true
  jq -r --arg id "$RECORD" '[.identities[]?.advisories[]? | select(.id == $id) | .severity] | first // "error:evidence"' <<<"$out" 2>/dev/null \
    || printf 'error:evidence'
}

# expect_bands <label> <band>: the three readers each give <band>
expect_bands() {
  local label="$1" want="$2" a b c
  a=$(band_package_audit "$CASE_N"); b=$(band_scanner_batch "$CASE_N"); c=$(band_evidence "$CASE_N")
  if [[ "$a" == "$want" && "$b" == "$want" && "$c" == "$want" ]]; then
    pass "$label: $want from package-audit, scanner-batch and the evidence reading"
  else
    printf '  want %s; package-audit=%s scanner-batch=%s evidence=%s\n' "$want" "$a" "$b" "$c" >&2
    [[ "$c" != error:* ]] || head -c 600 "$CASE_DIR/evidence-$CASE_N.err" >&2
    fail "$label: $want from package-audit, scanner-batch and the evidence reading"
  fi
}

# --- the ladder, on every record, in the three KEV states -----------------------------------------------------------------------------------
# record | package | KEV read, not listed | KEV read, listed | KEV not read (stale catalog)
LADDER_TABLE=(
  "GHSA-w5hq-g745-h8pq|uuid|moderate|high|high"
  "GHSA-wf6x-7x77-mvgw|immutable|high|high|critical"
  "GHSA-fx01-0000-0001|fixture-pkg|moderate|high|moderate"
  "GHSA-fx02-0000-0002|fixture-pkg|moderate|high|critical"
  "GHSA-fx03-0000-0003|fixture-pkg|high|high|high"
  "GHSA-fx04-0000-0004|fixture-pkg|high|high|high"
)
describe() {
  case "$1" in
    GHSA-w5hq-g745-h8pq) printf 'uuid shape (label moderate, CVSS 3.1 high, 4.0 medium)' ;;
    GHSA-wf6x-7x77-mvgw) printf 'immutable shape (label high, CVSS 3.1 critical, 4.0 high)' ;;
    GHSA-fx01-0000-0001) printf 'label moderate, vector moderate' ;;
    GHSA-fx02-0000-0002) printf 'no database label, ecosystem label moderate, vector critical (another package labelled critical)' ;;
    GHSA-fx03-0000-0003) printf 'no label: the most severe vector' ;;
    GHSA-fx04-0000-0004) printf 'no label, an invalid CVSS v4 vector' ;;
  esac
}

for row in "${LADDER_TABLE[@]}"; do
  IFS='|' read -r RECORD PACKAGE want_unlisted want_listed want_unread <<<"$row"
  cves=$(jq -r '[.id] + (.aliases // []) | map(select(startswith("CVE-"))) | .[]' "$RECORDS/$RECORD.json")
  # shellcheck disable=SC2086
  kev_catalog "$TEST_ROOT/kev-$RECORD.json" $cves

  new_case
  seed_kev "$CASE_DIR/audit-data" "$TEST_ROOT/kev-unlisted.json" "$NOW"
  expect_bands "$(describe "$RECORD"), KEV read and not listed" "$want_unlisted"

  new_case
  seed_kev "$CASE_DIR/audit-data" "$TEST_ROOT/kev-$RECORD.json" "$NOW"
  expect_bands "$(describe "$RECORD"), its CVE in KEV" "$want_listed"

  new_case
  seed_kev "$CASE_DIR/audit-data" "$TEST_ROOT/kev-$RECORD.json" "$((NOW - 8 * 86400))"
  expect_bands "$(describe "$RECORD"), KEV catalog stale (not read)" "$want_unread"
done

# --- KEV not read: every cause keeps the most severe band, and the reading says so -------------------------------------------------------
RECORD=GHSA-w5hq-g745-h8pq PACKAGE=uuid
printf '{"vulnerabilities": [{"cveID": "CVE-2026-41907"}, {"vendorProject": "no id"}]}\n' > "$TEST_ROOT/kev-partial.json"
printf 'not json\n' > "$TEST_ROOT/kev-garbage.json"
# short: every entry valid, but the catalog says it holds one more than it lists (review r1, F1)
jq '.count = (.vulnerabilities | length) + 1' "$TEST_ROOT/kev-unlisted.json" > "$TEST_ROOT/kev-short.json"
jq 'del(.count)' "$TEST_ROOT/kev-unlisted.json" > "$TEST_ROOT/kev-uncounted.json"
# duplicated: the count matches, but one CVE id fills two entries (check of F1)
jq '.vulnerabilities = [.vulnerabilities[0], .vulnerabilities[0]] | .count = 2' "$TEST_ROOT/kev-unlisted.json" > "$TEST_ROOT/kev-duplicated.json"
for cause in never-fetched stale future partial garbage short uncounted duplicated; do
  new_case
  case "$cause" in
    never-fetched) seed_kev "$CASE_DIR/audit-data" - - ;;
    stale) seed_kev "$CASE_DIR/audit-data" "$TEST_ROOT/kev-unlisted.json" "$((NOW - 8 * 86400))" ;;
    future) seed_kev "$CASE_DIR/audit-data" "$TEST_ROOT/kev-unlisted.json" "$((NOW + 86400))" ;;
    partial) seed_kev "$CASE_DIR/audit-data" "$TEST_ROOT/kev-partial.json" "$NOW" ;;
    garbage) seed_kev "$CASE_DIR/audit-data" "$TEST_ROOT/kev-garbage.json" "$NOW" ;;
    short) seed_kev "$CASE_DIR/audit-data" "$TEST_ROOT/kev-short.json" "$NOW" ;;
    uncounted) seed_kev "$CASE_DIR/audit-data" "$TEST_ROOT/kev-uncounted.json" "$NOW" ;;
    duplicated) seed_kev "$CASE_DIR/audit-data" "$TEST_ROOT/kev-duplicated.json" "$NOW" ;;
  esac
  expect_bands "uuid shape, KEV $cause: today's band" high
  if jq -e '.osv.kev.read == false and (.osv.kev.note | test("KEV catalog was not read"))' "$CASE_DIR/check-$CASE_N.json" >/dev/null 2>&1 \
    && grep -q 'KEV catalog was not read' "$CASE_DIR/batch-$CASE_N.err" \
    && grep -q 'KEV catalog was not read' "$CASE_DIR/evidence-$CASE_N.err"; then
    pass "uuid shape, KEV $cause: the package-audit result and both scanner-batch readings say the KEV catalog was not read"
  else
    printf '  kev=%s\n' "$(jq -c '.osv.kev' "$CASE_DIR/check-$CASE_N.json" 2>/dev/null)" >&2
    fail "uuid shape, KEV $cause: the package-audit result and both scanner-batch readings say the KEV catalog was not read"
  fi
done
new_case
seed_kev "$CASE_DIR/audit-data" "$TEST_ROOT/kev-unlisted.json" "$NOW"
band_package_audit "$CASE_N" >/dev/null
if jq -e '.osv.kev == {read: true, note: ""}' "$CASE_DIR/check-$CASE_N.json" >/dev/null 2>&1 && [[ ! -s "$CASE_DIR/batch-$CASE_N.err" ]]; then
  pass "KEV read: the package-audit result says so, and scanner-batch says nothing about KEV"
else
  printf '  kev=%s\n' "$(jq -c '.osv.kev' "$CASE_DIR/check-$CASE_N.json" 2>/dev/null)" >&2
  fail "KEV read: the package-audit result says so, and scanner-batch says nothing about KEV"
fi

# --- refresh: the readers fetch the catalog themselves when it is due, once ---------------------------------------------------------------
kev_fetches() { grep -c '^https://kev.test/' "$CASE_DIR/urls.log" 2>/dev/null || true; }
new_case
MOCK_KEV_FILE="$TEST_ROOT/kev-GHSA-w5hq-g745-h8pq.json"
a=$(band_package_audit "$CASE_N")
first=$(kev_fetches)
b=$(band_package_audit "$CASE_N")
c=$(band_evidence "$CASE_N")
if [[ "$a" == high && "$b" == high && "$c" == high && "$first" == 1 && "$(kev_fetches)" == 1 ]] \
  && jq -e '.osv.kev.read == true' "$CASE_DIR/check-$CASE_N.json" >/dev/null \
  && [[ -s "$CASE_DIR/audit-data/ioc/catalogs/cisa-kev.json" && -s "$CASE_DIR/audit-data/ioc/catalogs/cisa-kev-fetched" ]]; then
  pass "no catalog: the first reading fetches it (once), stores it with its fetch time, and reads it; the next readings do not fetch"
else
  printf '  bands %s %s %s, fetches %s then %s\n' "$a" "$b" "$c" "$first" "$(kev_fetches)" >&2
  fail "no catalog: the first reading fetches it (once), stores it with its fetch time, and reads it; the next readings do not fetch"
fi
MOCK_KEV_FILE=""

new_case
a=$(band_package_audit "$CASE_N")
b=$(band_scanner_batch "$CASE_N")
if [[ "$a" == high && "$b" == high && "$(kev_fetches)" == 1 && -s "$CASE_DIR/audit-data/ioc/catalogs/cisa-kev-attempt" \
  && ! -e "$CASE_DIR/audit-data/ioc/catalogs/cisa-kev.json" ]]; then
  pass "a failed fetch is tried once an hour at most, changes no band (most severe of every source) and stores no catalog"
else
  printf '  bands %s %s, fetches %s\n' "$a" "$b" "$(kev_fetches)" >&2
  fail "a failed fetch is tried once an hour at most, changes no band (most severe of every source) and stores no catalog"
fi

new_case
seed_kev "$CASE_DIR/audit-data" "$TEST_ROOT/kev-unlisted.json" "$((NOW - 2 * 86400))"
printf '%s\n' "$((NOW - 2 * 3600))" > "$CASE_DIR/audit-data/ioc/catalogs/cisa-kev-attempt"
MOCK_KEV_FILE="$TEST_ROOT/kev-GHSA-w5hq-g745-h8pq.json"
a=$(band_package_audit "$CASE_N")
MOCK_KEV_FILE=""
if [[ "$a" == high && "$(kev_fetches)" == 1 ]]; then
  pass "a catalog a day old is fetched again, and the new one decides (the CVE it now lists ranks uuid high)"
else
  printf '  band %s, fetches %s\n' "$a" "$(kev_fetches)" >&2
  fail "a catalog a day old is fetched again, and the new one decides (the CVE it now lists ranks uuid high)"
fi

# --no-init never fetches, even where the data directory exists (review r1, N1)
new_case
mkdir -p "$CASE_DIR/audit-data/ioc/catalogs"
MOCK_KEV_FILE="$TEST_ROOT/kev-GHSA-w5hq-g745-h8pq.json"
(cd "$CASE_DIR" && audit_env "$SAFE_AUDIT" --no-init package-audit "$PACKAGE@1.0.0" --ecosystem npm --json) >"$CASE_DIR/noinit.json" 2>"$CASE_DIR/noinit.err" || true
MOCK_KEV_FILE=""
if [[ "$(kev_fetches)" == 0 && ! -e "$CASE_DIR/audit-data/ioc/catalogs/cisa-kev.json" && ! -e "$CASE_DIR/audit-data/ioc/catalogs/cisa-kev-attempt" ]]; then
  pass "--no-init: no KEV fetch and no stamp, though the catalog directory exists"
else
  printf '  fetches %s\n' "$(kev_fetches)" >&2
  fail "--no-init: no KEV fetch and no stamp, though the catalog directory exists"
fi

# --- the advisory-record cache never replays a band made with another KEV catalog -----------------------------------------------------------
new_case
seed_kev "$CASE_DIR/audit-data" "$TEST_ROOT/kev-unlisted.json" "$NOW"
a=$(band_evidence "$CASE_N")
seed_kev "$CASE_DIR/audit-data" "$TEST_ROOT/kev-GHSA-w5hq-g745-h8pq.json" "$NOW"
b=$(band_evidence "$CASE_N")
seed_kev "$CASE_DIR/audit-data" "$TEST_ROOT/kev-unlisted.json" "$NOW"
c=$(band_evidence "$CASE_N")
stored=$(find "$CASE_DIR/lane-state/advisory-records" -maxdepth 1 -type f 2>/dev/null | wc -l)
# two readings stored, one per catalog: the third reading is the first one's, from the store
if [[ "$a" == moderate && "$b" == high && "$c" == moderate && "$stored" == 2 ]]; then
  pass "the evidence reading's record cache is keyed by the KEV catalog: a listing changes the band at once, and back"
else
  printf '  bands %s %s %s, %s readings stored\n' "$a" "$b" "$c" "$stored" >&2
  fail "the evidence reading's record cache is keyed by the KEV catalog: a listing changes the band at once, and back"
fi

printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
(( FAIL_COUNT == 0 ))
