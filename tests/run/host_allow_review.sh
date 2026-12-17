#!/usr/bin/env bash
# safe run host-allow review: staleness classification, usage join, digest.

set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation status || exit 1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SAFE_RUN="$ROOT/bin/safe-run"
# shellcheck source=tests/lib/safe-core.sh
. "$ROOT/tests/lib/safe-core.sh"

pass() { printf 'ok - %s\n' "$*"; }
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }

require() {
  command -v "$1" >/dev/null 2>&1 || fail "missing required command: $1"
}

require bash
require jq

bash -n "$SAFE_RUN"
pass "bash syntax"

tmp="$(mktemp -d)"
safe_core_test_prepare "$ROOT" "$tmp/safe-core" || fail "cannot build safe-core"
safe_test_compose_exit_trap "rm -rf \"\$tmp\""

# The repo tree is kept deliberately: the digest used to land in its inbox, and
# every digest case below asserts that nothing is written here any more.
mkdir -p "$tmp/config/run" "$tmp/data/run" "$tmp/data/audit" "$tmp/bin" \
  "$tmp/repo/.git" "$tmp/repo/bin" "$tmp/repo/inbox"

digest_json="$tmp/config/audit/host-allow-digest.json"
digest_md="$tmp/config/audit/host-allow-digest.md"

cat > "$tmp/config/run/host-allow.json" <<'JSON'
{"packages":{
  "clean-pkg":{"version":"2.1.4","sha":"a","ecosystem":"npm","added":"2026-07-01","reason":"was catch-22"},
  "warn-pkg":{"version":"1.3.0","sha":"b","ecosystem":"npm","added":"2026-05-01","reason":"real warn"},
  "block-pkg":{"version":"0.0.1","sha":"c","ecosystem":"npm","added":"2026-06-01","reason":"went bad"},
  "infra-pkg":{"version":"1.0.0","sha":"d","ecosystem":"npm","added":"2026-06-15","reason":"socket down"},
  "slow-pkg":{"version":"3.0.0","sha":"e","ecosystem":"npm","added":"2026-06-20","reason":"audit hangs"}
}}
JSON

# Two executions of clean-pkg; the audit log's HOST_ALLOW tier line for the
# same exec must NOT double the count. One install-gate override for warn-pkg.
cat > "$tmp/data/audit/host-allow-log.jsonl" <<'JSON'
{"timestamp":"2026-07-30T10:00:00+02:00","package":"clean-pkg","version":"2.1.4","runner":"npx"}
{"timestamp":"2026-08-01T11:00:00+02:00","package":"clean-pkg","version":"2.1.4","runner":"npx"}
JSON
cat > "$tmp/data/run/audit.log" <<'LOG'
2026-08-01T11:00:00+02:00 | npx | clean-pkg@2.1.4 | HOST_ALLOW | non-tty | OK
2026-08-02T09:00:00+02:00 | install:npm | warn-pkg@1.3.0 | GATE | non-tty | HOST_ALLOW_OVERRIDE
LOG

cat > "$tmp/bin/safe-audit-stub" <<'SH'
#!/usr/bin/env bash
noinit=""; [[ "${1:-}" == --no-init ]] && { noinit=1; shift; }   # the probe's first-run switch is the leading ARGUMENT --no-init (ticket 1682, B3)
printf 'noinit=%s %s\n' "$noinit" "$*" >> "${0%/*}/stub-calls.log"
spec="$2"
case "$spec" in
  clean-pkg@*)   printf '{"verdict":"GO","warn_causes":[]}\n'; exit 0 ;;
  warn-pkg@*)    printf '{"verdict":"WARN","warn_causes":["osv_affecting"]}\n'; exit 10 ;;
  block-pkg@*)   printf '{"verdict":"BLOCK","warn_causes":[]}\n'; exit 20 ;;
  infra-pkg@*)   printf '{"verdict":"WARN","warn_causes":["socket_rate_limited"]}\n'; exit 10 ;;
  slow-pkg@*)    sleep 5; printf '{"verdict":"GO","warn_causes":[]}\n'; exit 0 ;;
  empty-pkg@*)   exit 0 ;;
  garbage-pkg@*) printf 'not json at all\n'; exit 20 ;;
  contradict-pkg@*) printf '{"verdict":"GO","warn_causes":["socket_rate_limited"]}\n'; exit 0 ;;
esac
SH
chmod +x "$tmp/bin/safe-audit-stub"
# safe-run finds its auditor beside itself and nowhere else (ticket 1682): a copy of safe-run laid out with the stub beside it
LAYOUT="$(safe_test_layout "$ROOT" "$tmp/layout" --floor 1 --seam SAFE_RUN_NO_INIT --roots-under "$tmp/roots" --root "config=$tmp/config" --root "data=$tmp/data")"
install -m 0755 "$tmp/bin/safe-audit-stub" "$LAYOUT/safe-audit"
SAFE_RUN="$LAYOUT/safe-run"

# The digest path is derived from the configuration root of the layout's record (<config>/audit): that derivation is what these cases exercise.
run_safe_run() {
  SAFE_HOST_ALLOW_REVIEW_TIMEOUT=1 \
  SAFE_RUN_NO_INIT=1 \
    "$SAFE_RUN" "$@"
}

run_review() {
  run_safe_run host-allow review "$@"
}

# An unbuilt checkout can still show help and remove a grant. Reports
# must stop before initialization and before starting any audit probes.
(
  missing=$(SAFE_TEST_CORE='' safe_test_layout "$ROOT" "$tmp/missing" --strict-env --roots-under "$tmp/empty")
  SAFE_RUN="$missing/safe-run"
  config=$(safe_test_root "$missing" config)
  [[ ! -e $missing/safe-core ]] || fail "unexpected reporter"
  install -m 0755 "$tmp/bin/safe-audit-stub" "$missing/safe-audit"
  "$SAFE_RUN" --no-init --help >/dev/null
  for command in status audit host-allow scripts-allow block; do
    rc=0
    "$SAFE_RUN" "$command" >"$tmp/body" 2>"$tmp/error" || rc=$?
    [[ $rc == 100 && ! -s $tmp/body && ! -e $config/run/host-allow.json ]] || fail "initialized without reporter: $command"
    grep -Fq 'go build -o bin/safe-core' "$tmp/error" || fail "missing build hint"
  done
  mkdir -p "$config/run" "$config/audit"
  cp "$tmp/config/run/host-allow.json" "$config/run/"
  printf '%s\n' '{"entries":[{"name":"clean-pkg"}]}' >"$config/audit/host-allow-digest.json"
  cp "$config/audit/host-allow-digest.json" "$tmp/saved"
  rc=0
  run_review --digest >"$tmp/body" 2>"$tmp/error" || rc=$?
  [[ $rc == 100 && ! -s $tmp/body && ! -s $missing/stub-calls.log ]] || fail "review started without reporter"
  run_safe_run --no-init host-allow remove clean-pkg >/dev/null 2>"$tmp/error"
  grep -q 'the digest is stale until' "$tmp/error" || fail "missing stale digest warning"
  jq -e '.packages | has("clean-pkg") | not' "$config/run/host-allow.json" >/dev/null
  cmp "$tmp/saved" "$config/audit/host-allow-digest.json"
)
pass "missing reporter stops before initialization or probes and preserves successful removals"

# --- classification -------------------------------------------------------
report=$(run_review --json)

status_of() { jq -r --arg n "$1" '.entries[] | select(.name == $n) | .status' <<<"$report"; }

[[ "$(status_of clean-pkg)" == "removable" ]] || fail "GO entry should be removable"
pass "GO verdict classifies as removable"

[[ "$(status_of warn-pkg)" == "keep" ]] || fail "finding WARN should be keep"
pass "WARN with a real finding classifies as keep"

[[ "$(status_of infra-pkg)" == "unknown" ]] || fail "infra-only WARN should be unknown"
pass "infra-only WARN classifies as unknown (never stale)"

[[ "$(status_of block-pkg)" == "review-urgent" ]] || fail "BLOCK should be review-urgent"
pass "BLOCK verdict classifies as review-urgent"

[[ "$(status_of slow-pkg)" == "unknown" ]] || fail "probe timeout should be unknown"
pass "probe timeout classifies as unknown"

# --- usage join -----------------------------------------------------------
uses=$(jq -r '.entries[] | select(.name == "clean-pkg") | .times_used' <<<"$report")
[[ "$uses" == "2" ]] || fail "clean-pkg should count 2 executions (got $uses; HOST_ALLOW audit-log line must not double-count)"
pass "execution log counted once (no audit-log double count)"

uses=$(jq -r '.entries[] | select(.name == "warn-pkg") | .times_used' <<<"$report")
[[ "$uses" == "1" ]] || fail "warn-pkg should count 1 gate override (got $uses)"
pass "install-gate HOST_ALLOW_OVERRIDE counted"

last=$(jq -r '.entries[] | select(.name == "clean-pkg") | .last_used' <<<"$report")
[[ "$last" == "2026-08-01T11:00:00+02:00" ]] || fail "clean-pkg last_used wrong: $last"
pass "last_used is the max timestamp"

never=$(jq -r '.entries[] | select(.name == "block-pkg") | .never_used' <<<"$report")
[[ "$never" == "true" ]] || fail "block-pkg should be never_used"
pass "never_used flagged"

# --- summary --------------------------------------------------------------
summary=$(jq -c '.summary' <<<"$report")
expected='{"total":5,"removable":1,"keep":1,"review-urgent":1,"unknown":2,"unaudited":0,"never_used":3}'
[[ "$summary" == "$expected" ]] || fail "summary mismatch: $summary"
pass "summary counts"

# --- human output ---------------------------------------------------------
human=$(run_review)
grep -q "URGENT: block-pkg@0.0.1" <<<"$human" || fail "human output missing URGENT line"
grep -q "safe run host-allow remove clean-pkg" <<<"$human" || fail "human output missing remove hint"
grep -q "never evidence of staleness" <<<"$human" || fail "human output missing unknown note"
pass "human output carries urgent, removable, and unknown hints"

# --- --no-audit -----------------------------------------------------------
: >| "$LAYOUT/stub-calls.log"
noaudit=$(run_review --json --no-audit)
[[ "$(jq -r '.summary.unaudited' <<<"$noaudit")" == "5" ]] || fail "--no-audit should mark all unaudited"
[[ ! -s "$LAYOUT/stub-calls.log" ]] || fail "--no-audit must not invoke safe-audit"
pass "--no-audit skips probes"

# --- digest ---------------------------------------------------------------
# The digest is machine-local state under the safe config root, never a note in
# the repo's inbox: that lane is for asks, and a report that regenerates every
# week is not one.
run_review --digest >/dev/null 2>&1
[[ -f "$digest_json" ]] || fail "digest JSON not written to $digest_json"
[[ -f "$digest_md" ]] || fail "digest markdown not written to $digest_md"
jq -e '.summary.removable == 1 and .summary."review-urgent" == 1' "$digest_json" >/dev/null \
  || fail "digest JSON summary wrong: $(jq -c '.summary' "$digest_json")"
jq -e '.generated | type == "string" and (. != "")' "$digest_json" >/dev/null \
  || fail "digest JSON missing its generated timestamp"
grep -q "safe run host-allow remove clean-pkg" "$digest_md" || fail "digest missing remove suggestion"
grep -q "URGENT" "$digest_md" || fail "digest missing urgent flag"
pass "digest writes report JSON and rendered markdown to the config path"

[[ -z "$(find "$tmp/repo" -type f -print -quit)" ]] || fail "digest wrote into the repo tree: $(find "$tmp/repo" -type f)"
pass "digest writes nothing into the safe repo"

# Overwritten per run, not preserved: the old inbox note was dated and kept,
# this file is the latest review or it is lying.
printf 'sentinel\n' >> "$digest_md"
run_review --digest >/dev/null 2>&1
if grep -q "sentinel" "$digest_md"; then fail "digest markdown was not overwritten"; fi
pass "each run replaces the digest"

# Nothing actionable still writes: a review that found nothing has to clear
# yesterday's findings, or status keeps reporting decisions that are gone.
cat > "$tmp/config/run/host-allow.json" <<'JSON'
{"packages":{
  "warn-pkg":{"version":"1.3.0","sha":"b","ecosystem":"npm","added":"2026-05-01","reason":"real warn"},
  "infra-pkg":{"version":"1.0.0","sha":"d","ecosystem":"npm","added":"2026-06-15","reason":"socket down"}
}}
JSON
run_review --digest >/dev/null 2>&1
[[ -f "$digest_json" ]] || fail "digest not written when nothing is actionable"
jq -e '.summary.removable == 0 and .summary."review-urgent" == 0 and .summary.total == 2' \
  "$digest_json" >/dev/null || fail "nothing-actionable digest has wrong counts: $(jq -c '.summary' "$digest_json")"
pass "a review with nothing actionable still writes the digest, with zero counts"

# The shape the weekly timer hits on a brand-new machine: no host-allow store
# at all. It must produce a valid zero digest — that machine is exactly where
# the old repo-inbox destination produced nothing.
mv "$tmp/config/run/host-allow.json" "$tmp/host-allow.json.keep"
run_review --digest >/dev/null 2>&1 || fail "--digest failed with no host-allow store"
jq -e '.summary.total == 0 and (.entries | length) == 0' "$digest_json" >/dev/null \
  || fail "empty-store digest is not a zero report: $(jq -c '.summary' "$digest_json")"
grep -q '^0 entries' "$digest_md" || fail "empty-store digest markdown missing its zero summary"
mv "$tmp/host-allow.json.keep" "$tmp/config/run/host-allow.json"
pass "a machine with no host-allow store still gets a valid zero digest"

# Each half is staged beside its target and renamed — a reader never sees a
# partial digest, and a completed run leaves no staging file behind.
residue=$(find "$tmp/config/audit" -name 'host-allow-digest.*.??????' -print -quit)
[[ -z "$residue" ]] || fail "digest left a staging file behind: $residue"
pass "digest writes leave no staging residue"

# --- status renders the digest --------------------------------------------
printf '{"runners":{}}\n' > "$tmp/config/run/config.json"
out=$(run_safe_run status 2>/dev/null)
grep -q "review digest:  nothing actionable (reviewed " <<<"$out" \
  || fail "status missing the quiet digest line: $out"
pass "status reports a digest with nothing actionable"

# Back to the actionable set, so status has counts to report.
cat > "$tmp/config/run/host-allow.json" <<'JSON'
{"packages":{
  "clean-pkg":{"version":"2.1.4","sha":"a","ecosystem":"npm","added":"2026-07-01","reason":"was catch-22"},
  "block-pkg":{"version":"0.0.1","sha":"c","ecosystem":"npm","added":"2026-06-01","reason":"went bad"}
}}
JSON
run_review --digest >/dev/null 2>&1
out=$(run_safe_run status 2>/dev/null)
grep -q "review digest:  1 removable, 1 review-urgent (reviewed " <<<"$out" \
  || fail "status missing the actionable digest counts: $out"
grep -q "safe run host-allow remove <name>" <<<"$out" || fail "status missing the remove hint: $out"
pass "status reports removable and review-urgent counts with the review date"

# --- remove drops the handled entry ---------------------------------------
run_safe_run host-allow remove clean-pkg >/dev/null 2>&1
jq -e '[.entries[] | select(.name == "clean-pkg")] | length == 0' "$digest_json" >/dev/null \
  || fail "removed entry still in the digest"
jq -e '.summary.total == 1 and .summary.removable == 0 and .summary."review-urgent" == 1' \
  "$digest_json" >/dev/null || fail "digest counts not recomputed after removal: $(jq -c '.summary' "$digest_json")"
if grep -q "clean-pkg" "$digest_md"; then fail "removed entry still rendered in the digest markdown"; fi
pass "host-allow remove drops the entry from the digest and recomputes the counts"

out=$(run_safe_run status 2>/dev/null)
grep -q "review digest:  0 removable, 1 review-urgent (reviewed " <<<"$out" \
  || fail "status did not follow the recomputed digest: $out"
pass "status stops reporting a removed entry"

# Removing something the digest never carried is a no-op, never a failure:
# the digest is a convenience surface and must not be able to fail a removal.
run_safe_run host-allow remove block-pkg >/dev/null 2>&1 || fail "removal failed"
mv "$tmp/config/run/host-allow.json" "$tmp/config/run/host-allow.json.bak"
printf '{"packages":{"never-reviewed":{"version":"1.0.0","sha":"z","ecosystem":"npm","added":"2026-07-01","reason":"x"}}}\n' \
  > "$tmp/config/run/host-allow.json"
run_safe_run host-allow remove never-reviewed >/dev/null 2>&1 || fail "removal of an unreviewed entry failed"
pass "removing an entry the digest never carried is a no-op"

# An unreadable digest shows a marker rather than reading as "no findings".
printf 'not json at all\n' > "$digest_json"
out=$(run_safe_run status 2>/dev/null)
grep -q "review digest:  UNREADABLE at " <<<"$out" || fail "status hid a malformed digest: $out"
pass "status marks an unreadable digest instead of reporting zero findings"

# Absent digest: no review has run yet.
rm -f "$digest_json" "$digest_md"
out=$(run_safe_run status 2>/dev/null)
grep -q "review digest:  no review has run yet" <<<"$out" || fail "status missing the never-reviewed line: $out"
pass "status says so when no review has run"

# A review WITHOUT --digest writes nothing.
mv "$tmp/config/run/host-allow.json.bak" "$tmp/config/run/host-allow.json"
run_review --json >/dev/null 2>&1
[[ ! -e "$digest_json" ]] || fail "review without --digest wrote a digest"
pass "review without --digest writes no digest"

# --- digest path resolution and failure cleanup ---------------------------
cat > "$tmp/config/run/host-allow.json" <<'JSON'
{"packages":{
  "clean-pkg":{"version":"2.1.4","sha":"a","ecosystem":"npm","added":"2026-07-01","reason":"was catch-22"},
  "block-pkg":{"version":"0.0.1","sha":"c","ecosystem":"npm","added":"2026-06-01","reason":"went bad"}
}}
JSON
rm -f "$digest_json" "$digest_md"

# Exercise both preparation failures through the public command. An invalid
# destination must leave its peer byte-identical with no staging residue.
run_review --digest >/dev/null 2>&1
for path in "$digest_json" "$digest_md"; do
  cp "$digest_json" "$tmp/before.json"
  cp "$digest_md" "$tmp/before.md"
  mv "$path" "$path.saved"
  mkdir "$path"
  rc=0
  run_review --no-audit --digest >"$tmp/body" 2>"$tmp/error" || rc=$?
  [[ $rc == 1 && -d $path && -z $(ls -A "$path") ]] && grep -q 'cannot publish' "$tmp/error" ||
    fail "bad target accepted: $path"
  rmdir "$path"
  mv "$path.saved" "$path"
  cmp "$tmp/before.json" "$digest_json"
  cmp "$tmp/before.md" "$digest_md"
  [[ -z $(find "$tmp/config/audit" -name '.safe-publish.*' -print -quit) ]] || fail "staging residue"
done
pass "a failed publish preserves both files and leaves no staging residue"

# The digest can never fail a removal: with an unwritable digest directory the
# entry still leaves host-allow, the command still exits 0, and the operator is
# told the digest is behind instead of being left to guess.
run_review --digest >/dev/null 2>&1
chmod 0555 "$tmp/config/audit"
remove_err="$tmp/remove-unwritable-err"
run_safe_run host-allow remove clean-pkg >/dev/null 2>"$remove_err" \
  || { chmod 0755 "$tmp/config/audit"; fail "removal failed because the digest was unwritable"; }
chmod 0755 "$tmp/config/audit"
jq -e '.packages | has("clean-pkg") | not' "$tmp/config/run/host-allow.json" >/dev/null \
  || fail "entry survived a removal whose digest update failed"
grep -q "the digest is stale until" "$remove_err" || fail "removal did not disclose the stale digest: $(cat "$remove_err")"
if grep -q 'No such file or directory' "$remove_err"; then
  fail "removal leaked a raw redirection error from an empty staging path: $(cat "$remove_err")"
fi
residue=$(find "$tmp/config/audit" -name 'host-allow-digest.*.??????' -print -quit)
[[ -z "$residue" ]] || fail "unwritable-dir removal left a staging file behind: $residue"
pass "an unwritable digest cannot fail a removal, and says the digest is stale"

# Status follows a readable link. A removal must warn that those counts
# are stale, without replacing the link or changing its target.
mv "$digest_json" "$digest_json.saved"
ln -s host-allow-digest.json.saved "$digest_json"
cp "$digest_json.saved" "$tmp/expected"
run_safe_run host-allow remove block-pkg >/dev/null 2>"$remove_err" || fail "symlinked digest failed removal"
grep -q 'the digest is stale until' "$remove_err" || fail "silent symlinked digest"
[[ -L "$digest_json" ]] && cmp "$tmp/expected" "$digest_json.saved" || fail "modified symlink or target"
jq -e '.packages == {}' "$tmp/config/run/host-allow.json" >/dev/null || fail "entry survived removal"
mv -T "$digest_json.saved" "$digest_json"
pass "symlinked digest emits a stale warning without failing removal"

# --- probe payload corroboration (F2) -------------------------------------
cat > "$tmp/config/run/host-allow.json" <<'JSON'
{"packages":{
  "empty-pkg":{"version":"1.0.0","sha":"f","ecosystem":"npm","added":"2026-07-01","reason":"probe lies"},
  "garbage-pkg":{"version":"2.0.0","sha":"g","ecosystem":"npm","added":"2026-07-01","reason":"probe garbage"}
}}
JSON
report=$(run_review --json)
[[ "$(status_of empty-pkg)" == "unknown" ]] || fail "exit-0 probe with empty stdout must be unknown, not removable"
pass "exit 0 without corroborating GO payload is unknown"
[[ "$(status_of garbage-pkg)" == "unknown" ]] || fail "exit-20 probe with garbage stdout must be unknown"
pass "exit 20 without corroborating BLOCK payload is unknown"

cat > "$tmp/config/run/host-allow.json" <<'JSON'
{"packages":{
  "contradict-pkg":{"version":"1.0.0","sha":"h","ecosystem":"npm","added":"2026-07-01","reason":"go with causes"}
}}
JSON
report=$(run_review --json)
[[ "$(status_of contradict-pkg)" == "unknown" ]] || fail "GO with warn causes must be unknown, not removable"
pass "GO payload carrying warn causes is unknown"

# --- probes must not seed audit state (F1b) -------------------------------
grep -q '^noinit=1 ' "$LAYOUT/stub-calls.log" || fail "probes must run with --no-init"
pass "probes pass --no-init"

# --- review must not seed run state (F1a) ---------------------------------
fresh="$tmp/fresh"
FRESH_LAYOUT="$(safe_test_layout "$ROOT" "$fresh/layout" --seam SAFE_RUN_NO_INIT --roots-under "$fresh/roots")"
"$FRESH_LAYOUT/safe-run" host-allow review --no-audit >/dev/null 2>&1 || true
[[ ! -e "$fresh/roots/config/run/host-allow.json" ]] || fail "review seeded host-allow.json on a fresh machine"
[[ ! -e "$fresh/roots/data/run/audit.log" ]] || fail "review seeded audit.log on a fresh machine"
[[ ! -e "$fresh/roots/config/audit" ]] || fail "review seeded the digest directory on a fresh machine"
pass "review does not seed trust, audit, or digest state (no SAFE_RUN_NO_INIT)"

# --- chronological last_used across offsets (F3) --------------------------
# Append order is chronological; the second line is the later instant
# (01:15Z) but the lexically smaller string. A lexical max would pick line 1.
cat > "$tmp/config/run/host-allow.json" <<'JSON'
{"packages":{
  "clean-pkg":{"version":"2.1.4","sha":"a","ecosystem":"npm","added":"2026-07-01","reason":"dst pair"}
}}
JSON
cat > "$tmp/data/audit/host-allow-log.jsonl" <<'JSON'
{"timestamp":"2026-10-25T02:30:00+02:00","package":"clean-pkg","version":"2.1.4","runner":"npx"}
{"timestamp":"2026-10-25T02:15:00+01:00","package":"clean-pkg","version":"2.1.4","runner":"npx"}
JSON
: >| "$tmp/data/run/audit.log"
report=$(run_review --json)
last=$(jq -r '.entries[0].last_used' <<<"$report")
[[ "$last" == "2026-10-25T02:15:00+01:00" ]] || fail "last_used picked lexical, not chronological: $last"
pass "last_used is chronological across UTC offsets"

# Concurrent writers can append out of timestamp order: the later instant
# sits on the FIRST line here, and must still win.
cat > "$tmp/data/audit/host-allow-log.jsonl" <<'JSON'
{"timestamp":"2026-10-25T02:15:00+01:00","package":"clean-pkg","version":"2.1.4","runner":"npx"}
{"timestamp":"2026-10-25T02:30:00+02:00","package":"clean-pkg","version":"2.1.4","runner":"npx"}
JSON
report=$(run_review --json)
last=$(jq -r '.entries[0].last_used' <<<"$report")
[[ "$last" == "2026-10-25T02:15:00+01:00" ]] || fail "last_used must pick the greatest instant, not the last line: $last"
pass "last_used survives out-of-order appends"

# --- malformed entries degrade, not abort (F4) ----------------------------
cat > "$tmp/config/run/host-allow.json" <<'JSON'
{"packages":{
  "broken-entry":"not an object",
  "block-pkg":{"version":"0.0.1","sha":"c","ecosystem":"npm","added":"2026-06-01","reason":"went bad"}
}}
JSON
report=$(run_review --json)
[[ "$(status_of broken-entry)" == "unknown" ]] || fail "malformed entry should report unknown"
[[ "$(status_of block-pkg)" == "review-urgent" ]] || fail "entries after a malformed one must still be classified"
pass "malformed entry degrades to unknown; the rest of the list survives"

cat > "$tmp/config/run/host-allow.json" <<'JSON'
{"packages":"nope"}
JSON
if run_review --json >/dev/null 2>"$tmp/malformed-err"; then
  fail "unreadable host-allow file must be a legible error, not an empty report"
fi
grep -q "unreadable or malformed" "$tmp/malformed-err" || fail "missing legible malformed-file error"
pass "unreadable host-allow file errors legibly"

# Exercise the installed and test layouts on the same records, including a tie between
# sources, an unparseable timestamp and an unrelated package prefix.
strict=$(safe_test_layout "$ROOT" "$tmp/strict" --strict-env \
  --roots-under "$tmp/roots" --root "config=$tmp/config" --root "data=$tmp/data")
[[ -x $LAYOUT/safe-core && -x $strict/safe-core ]] || fail "wrong core layout"
cat > "$tmp/config/run/host-allow.json" <<'JSON'
{"packages":{"@scope/item":{"version":"1.0.0"},"end":{"version":"0.0.1"},"unknown":{}}}
JSON
cat > "$tmp/data/audit/host-allow-log.jsonl" <<'JSON'
{"timestamp":"2026-03-01T02:00:00+02:00","package":"@scope/item","version":"0.0.0"}
{"timestamp":"bad","package":"end"}
JSON
cat > "$tmp/data/run/audit.log" <<'LOG'
2026-02-28T19:00:00-05:00 | install | @scope/item@1.0.0 | GATE | tty | HOST_ALLOW_OVERRIDE
2026-03-01T12:00:00Z | install | @scope/item2@1 | GATE | tty | HOST_ALLOW_OVERRIDE
2026-02-28T12:00:00Z | install | @scope/item | GATE | tty | ALLOWED_VIA_FOLLOWED_GRANT
2026-02-28T12:00:00Z | install | @scope/item@1 | GATE | tty | RECORDED_BLOCK_OVERRIDE_TTY | more
LOG
for mode in strict built; do
  if [[ $mode == strict ]]; then SAFE_RUN="$strict/safe-run"; else SAFE_RUN="$LAYOUT/safe-run"; fi
  run_review --no-audit >"$tmp/$mode.human"
  run_review --json --no-audit --digest >"$tmp/$mode.json" 2>"$tmp/$mode.err"
  cmp "$tmp/$mode.json" "$digest_json" || fail "saved report differs from stdout"
  jq -e '.entries[0].times_used == 4 and .entries[0].last_used == "2026-03-01T02:00:00+02:00"
    and .entries[1].times_used == 1 and .entries[1].last_used == null
    and .entries[2].status == "unknown"' "$digest_json" >/dev/null || fail "usage or timestamp tie"
  tail -n +2 "$digest_md" >"$tmp/$mode.md"
done
cmp "$tmp/strict.human" "$tmp/built.human"
cmp "$tmp/strict.md" "$tmp/built.md"
cmp <(jq 'del(.generated)' "$tmp/strict.json") <(jq 'del(.generated)' "$tmp/built.json")
pass "Strict and test layout usage, human, JSON and Markdown agree"

# The native entry reads the same pins and joins the same usage streams.
# Omit only the wall clock on comparisons between successive invocations.
native_review() { PATH=/missing "$strict/safe-core" run host-allow review "$@"; }
native_review --no-audit >"$tmp/native.human"
native_review --no-audit --digest --json >"$tmp/native.json" 2>"$tmp/native.err"
cmp "$tmp/native.human" "$tmp/strict.human"
cmp "$tmp/native.err" <(tail -n 1 "$tmp/strict.err")
cmp "$tmp/native.json" "$digest_json"
cmp <(jq 'del(.generated)' "$tmp/native.json") <(jq 'del(.generated)' "$tmp/strict.json")
cmp <(tail -n +2 "$digest_md") "$tmp/strict.md"
pass "Native review matches the shell and both digest formats"

# A failed second preparation cannot replace the first file. A bad input
# snapshot must not turn a previous report into a successful empty review.
cp "$digest_json" "$tmp/previous"
rm -f "$digest_md"
mkdir "$digest_md"
rc=0
run_review --json --no-audit --digest >"$tmp/body" 2>"$tmp/error" || rc=$?
[[ $rc == 1 ]] && grep -q 'cannot publish' "$tmp/error" || fail "missing publication failure"
jq -e '.summary.total == 3' "$tmp/body" >/dev/null || fail "lost foreground report"
cmp "$tmp/previous" "$digest_json"
rmdir "$digest_md"
[[ -z $(find "$tmp/config/audit" -name '.safe-publish.*' -print -quit) ]] || fail "stage residue"
printf '%s\n' '{"packages":{}}' '{"packages":{}}' >"$tmp/config/run/host-allow.json"
if run_review --no-audit --digest >/dev/null 2>&1; then fail "accepted two store documents"; fi
cmp "$tmp/previous" "$digest_json"
pass "failed preparation and invalid store preserve the last digest"

# A failed report command cannot prevent the native writer updating the digest.
printf '{"packages":{"end":{"version":"1.0.0"}}}\n' >"$tmp/config/run/host-allow.json"
mv "$LAYOUT/safe-core" "$LAYOUT/real-core"
cat > "$LAYOUT/safe-core" <<'STUB'
#!/usr/bin/env bash
if [[ $1 != run-history && $1 != run-report ]]; then exec "${0%/*}/real-core" "$@"; fi
cat >/dev/null
case "$(cat "${0%/*}/fault")" in
  silent) exit 0 ;;
  short) printf 'review\0' ;;
  late) "${0%/*}/real-core" "$@";exit 3 ;;
  wrong) printf 'written:0\0ENTRY test\n\0end\0' ;;
esac
STUB
chmod +x "$LAYOUT/safe-core"
for fault in silent short late wrong; do
  echo "$fault" >"$LAYOUT/fault"
  rc=0
  run_review --no-audit >"$tmp/body" 2>"$tmp/error" || rc=$?
  [[ $rc == 100 && ! -s $tmp/body ]] || fail "accepted $fault reply"
done
run_safe_run host-allow remove end >/dev/null 2>"$tmp/error" || fail "failed reporter undid removal"
grep -q 'digest: dropped end' "$tmp/error" || fail "removal still needs a second reporter process"
jq -e '.summary.total == 2 and all(.entries[]; .name != "end")' "$digest_json" >/dev/null
jq -e '.packages == {}' "$tmp/config/run/host-allow.json" >/dev/null
pass "reporter failures stop reviews but never undo a removal"

# Keep the real auditor out of reach, including with a caller PATH that
# contains a different command under its name.
cat >"$strict/safe-audit" <<'SH'
#!/bin/sh
[ "$#" = 6 ] && [ "$1 $2 $4 $6" = '--no-init package-audit --ecosystem --json' ] || exit 99
if read -r line; then exit 99; fi
echo "$3 $5" >>"${0%/*}/calls"
case "$3" in
  a@1) echo '{"verdict":"GO","warn_causes":[]}' ;;
  b@2) echo '{"verdict":"WARN","warn_causes":["socket_auth_failed"]}'; exit 10 ;;
  c@3) echo '{"verdict":"WARN","warn_causes":["osv_affecting"]}'; exit 10 ;;
  d@4) echo '{"verdict":"BLOCK"}'; exit 20 ;;
  e@5) echo '{"verdict":"BLOCK","verdict":"GO"}' ;;
esac
SH
chmod 700 "$strict/safe-audit"
printf '%s\n' '{"packages":{"a":{"version":"1"},"b":{"version":"2","ecosystem":"python"},"c":{"version":"3"},"broken":null,"d":{"version":"4"},"e":{"version":"5"}}}' >"$tmp/config/run/host-allow.json"
cp "$tmp/config/run/host-allow.json" "$tmp/untouched"
native_review --json --digest >"$tmp/native.json" 2>"$tmp/native.err" <<<caller
grep -q 'digest: 2 actionable' "$tmp/native.err"
cmp "$tmp/native.json" "$digest_json"
jq -e '[.entries[].status] == ["removable","unknown","keep","unknown","review-urgent","unknown"]' "$digest_json" >/dev/null
printf '%s\n' 'a@1 npm' 'b@2 python' 'c@3 npm' 'd@4 npm' 'e@5 npm' | cmp - "$strict/calls"
cmp "$tmp/untouched" "$tmp/config/run/host-allow.json"
rm "$strict/safe-audit"
native_review --json | jq -e '.summary.unknown == 6' >/dev/null
printf '%s\n' '{"packages":{"a":{"version":"1"},"a":{"version":"2"}}}' >"$tmp/config/run/host-allow.json"
if native_review --digest >"$tmp/body" 2>"$tmp/error"; then fail "accepted duplicate package"; fi
[[ ! -s "$tmp/body" ]]
cmp "$tmp/native.json" "$digest_json"
pass "Native review uses only the sibling, distrusts ambiguous results and keeps the previous digest on invalid input"

printf 'host-allow review: all cases passed\n'
