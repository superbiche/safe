#!/usr/bin/env bash
# What safe hands osv-scanner, and what happens when the scanner cannot read it.
#
# osv-scanner selects an extractor by filename and treats a file it has no
# extractor for as fatal for the WHOLE batch: exit 127, empty stdout, every
# sibling it already extracted discarded. Discovery was handing it `go.sum`,
# which the Go extractor has never read (it reads go.mod), so every Go repo
# lost its entire OSV tier — and in a mixed repo the Go file took the npm
# results down with it. 54 advisories were invisible in the repo that
# surfaced this. The audit still printed "finished", which is what made the
# loss silent.
#
# Hermetic: no network, no real scanners, every tool a stub.

set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1
export SAFE_TEST_FRONT_HOME=1   # the cases set HOME per case (or per command) and stage the operator's scanners, exports and Sync directory under it: the front takes it as the home of the record (a test parameter: no program reads HOME for a root)

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SAFE_AUDIT="$ROOT/bin/safe-audit"

PASS_COUNT=0
FAIL_COUNT=0
pass() { printf 'ok - %s\n' "$*"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { printf 'not ok - %s\n' "$*" >&2; FAIL_COUNT=$((FAIL_COUNT + 1)); }

TEST_ROOT="$(mktemp -d)"
safe_test_compose_exit_trap "rm -rf \"\$TEST_ROOT\""

MOCKBIN="$TEST_ROOT/bin"
mkdir -p "$MOCKBIN"
# a copy of the components that looks for its tools (stub curl, stub scanners) in MOCKBIN: the programs read no PATH of the caller's
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/report-core" || exit 1
SAFE_AUDIT="$(safe_test_front "$(safe_test_layout "$ROOT" "$TEST_ROOT/layout" --tools-dir "$MOCKBIN" --probe-dir "$MOCKBIN")")/safe-audit"

# The stub records every --lockfile it was handed, one call per line, so a
# test can assert on the ARGUMENTS rather than on the scan's conclusions.
# Knobs:
#   SAFE_TEST_OSV_UNREADABLE   basenames it refuses the way the real scanner
#                              refuses a format it cannot extract
#   SAFE_TEST_OSV_PROBE_GARBAGE  probe calls fail in an unrecognized way
#   SAFE_TEST_OSV_EMPTY_BATCH  exit 0 writing nothing (the shape that used to
#                              slip past validation because the status was 0)
cat > "$MOCKBIN/osv-scanner" <<'STUB'
#!/usr/bin/env bash
if [[ "${1:-}" == "--version" ]]; then
  printf 'osv-scanner version: 0.0.0-test\n'
  exit 0
fi
declare -a lockfiles=()
probe=0
for arg in "$@"; do
  case "$arg" in
    --lockfile=*) lockfiles+=("${arg#--lockfile=}") ;;
    --offline) probe=1 ;;
  esac
done
is_unreadable() {
  local base
  base="$(basename "$1")"
  for bad in ${SAFE_TEST_OSV_UNREADABLE:-}; do
    [[ "$base" == "$bad" ]] && return 0
  done
  return 1
}
# Probe path: reproduce what the real scanner says against EMPTY content —
# a missing extractor names itself, a present one complains about the content.
if [[ "$probe" == "1" ]]; then
  if [[ -n "${SAFE_TEST_OSV_PROBE_GARBAGE:-}" ]]; then
    printf 'boom: unexpected failure\n' >&2
    exit 23
  fi
  for lf in ${lockfiles[@]+"${lockfiles[@]}"}; do
    if is_unreadable "$lf"; then
      printf 'could not determine extractor suitable to this file: "%s"\n' "$lf" >&2
      exit 127
    fi
  done
  printf 'extraction failed on specified lockfile\n' >&2
  exit 127
fi
if [[ -n "${SAFE_TEST_OSV_CALLS:-}" ]]; then
  printf '%s\n' "${lockfiles[*]}" >> "$SAFE_TEST_OSV_CALLS"
fi
# A dependency-free scan: the real scanner exits nonzero with empty stdout and
# says so on stderr. safe must read this as clean, not as a failed tier.
if [[ -n "${SAFE_TEST_OSV_ZERO_PACKAGES:-}" ]]; then
  printf 'Scanned lockfiles and found 0 packages\nNo package sources found, --help for usage information.\n' >&2
  exit 128
fi
# A genuine crash that happens to share the 0-package exit code but NOT the
# benign phrase: the fail-safe must still read this as a failure.
if [[ -n "${SAFE_TEST_OSV_CRASH:-}" ]]; then
  printf 'panic: unexpected internal error\n' >&2
  exit 128
fi
if [[ -n "${SAFE_TEST_OSV_EMPTY_BATCH:-}" && "${#lockfiles[@]}" -gt 1 ]]; then
  exit 0
fi
if [[ -n "${SAFE_TEST_OSV_EMPTY_BATCH:-}" && "${#lockfiles[@]}" -eq 1 && -n "${SAFE_TEST_OSV_EMPTY_SINGLE:-}" ]]; then
  exit 0
fi
for lf in ${lockfiles[@]+"${lockfiles[@]}"}; do
  if is_unreadable "$lf"; then
    printf 'could not determine extractor suitable to this file: "%s"\n' "$lf" >&2
    exit 127
  fi
done
# One synthetic HIGH advisory per readable lockfile, so the count of surviving
# results is readable from the scan totals: a lost tier scores 0, and a
# fallback that kept one of two lockfiles scores 1.
{
  printf '{"results":['
  sep=""
  for lf in ${lockfiles[@]+"${lockfiles[@]}"}; do
    printf '%s{"source":{"path":"%s","type":"lockfile"},"packages":[{"package":{"name":"p","version":"1.0.0","ecosystem":"npm"},"vulnerabilities":[{"id":"TEST-1","database_specific":{"severity":"HIGH"}}]}]}' "$sep" "$lf"
    sep=","
  done
  printf ']}\n'
}
exit 0
STUB
chmod +x "$MOCKBIN/osv-scanner"

cat > "$MOCKBIN/syft" <<'STUB'
#!/usr/bin/env bash
printf '{"components":[],"metadata":{"tools":[{"name":"syft"}]}}\n'
STUB
chmod +x "$MOCKBIN/syft"

cat > "$MOCKBIN/grype" <<'STUB'
#!/usr/bin/env bash
printf '{"matches":[]}\n'
STUB
chmod +x "$MOCKBIN/grype"

# A project tree carrying exactly the lockfiles named, with every ecosystem
# audit switched off: this suite is about the OSV tier, and a real `npm audit`
# would need the network.
make_project() {
  local name="$1"
  shift
  local dir="$TEST_ROOT/$name"
  mkdir -p "$dir"
  cat > "$dir/.safe-audit" <<'CFG'
ecosystems:
  npm: false
  python: false
  php: false
  rust: false
  go: false
CFG
  local file
  for file in "$@"; do
    mkdir -p "$(dirname "$dir/$file")"
    case "$(basename "$file")" in
      go.mod) printf 'module example.com/x\n\ngo 1.24\n' > "$dir/$file" ;;
      go.sum) printf 'example.com/y v1.0.0 h1:abc=\n' > "$dir/$file" ;;
      bun.lockb) printf 'binary\n' > "$dir/$file" ;;
      *) printf '{}\n' > "$dir/$file" ;;
    esac
  done
  printf '%s' "$dir"
}

# Returns the result document so a test can read tool_status directly.
audit_project() {
  local dir="$1"
  shift
  local result="$dir/result.json"
  rm -f "$result"
  ( cd "$dir" && \
    TMPDIR="$TEST_ROOT/tmp" \
    PATH="$MOCKBIN:$PATH" \
    HOME="$TEST_ROOT/home" \
    SAFE_AUDIT_CONFIG_DIR="$TEST_ROOT/config-$(basename "$dir")" \
    SAFE_AUDIT_DATA_DIR="$TEST_ROOT/data-$(basename "$dir")" \
    env "$@" \
    "$SAFE_AUDIT" repo-audit . --deps-only --no-cache --allow-missing-tools \
      --result-out "$result" ) > "$dir/audit.log" 2>&1 || true
  printf '%s' "$result"
}

mkdir -p "$TEST_ROOT/tmp" "$TEST_ROOT/home"

# --- what reaches the scanner ----------------------------------------------

case_go_sum_is_translated_to_go_mod() {
  local dir calls result
  dir="$(make_project go-mixed go.sum go.mod deploy/package-lock.json)"
  calls="$dir/calls"
  result="$(audit_project "$dir" SAFE_TEST_OSV_CALLS="$calls")"
  local args
  args="$(cat "$calls" 2>/dev/null || true)"
  if [[ "$args" == *"go.mod"* && "$args" != *"go.sum"* && "$args" == *"package-lock.json"* ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (scanner was handed: ${args:-<nothing>})"
  fi
}

case_bun_lock_is_handed_to_the_scanner() {
  local dir calls args
  dir="$(make_project bun-text bun.lock)"
  calls="$dir/calls"
  audit_project "$dir" SAFE_TEST_OSV_CALLS="$calls" >/dev/null
  args="$(cat "$calls" 2>/dev/null || true)"
  if [[ "$args" == *"bun.lock"* ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (scanner was handed: ${args:-<nothing>})"
  fi
}

case_bun_lockb_never_reaches_the_scanner() {
  local dir calls args
  dir="$(make_project bun-binary bun.lockb bun.lock)"
  calls="$dir/calls"
  audit_project "$dir" SAFE_TEST_OSV_CALLS="$calls" >/dev/null
  args="$(cat "$calls" 2>/dev/null || true)"
  # Both files are discovered; the binary one has no extractor, and its text
  # sibling must be passed once rather than twice.
  if [[ "$args" != *"bun.lockb"* && "$args" == *"bun.lock"* ]]; then
    local count
    count="$(tr ' ' '\n' <<<"$args" | grep -c 'bun\.lock$' || true)"
    if [[ "$count" == "1" ]]; then
      pass "$FUNCNAME"
    else
      fail "$FUNCNAME (bun.lock passed $count times)"
    fi
  else
    fail "$FUNCNAME (scanner was handed: ${args:-<nothing>})"
  fi
}

# --- coverage that is lost is reported --------------------------------------

case_unreadable_only_project_reports_missing_coverage() {
  local dir result status
  dir="$(make_project go-sum-only go.sum)"
  result="$(audit_project "$dir")"
  status="$(jq -r '.tool_status["osv-scanner"].status // "absent"' "$result" 2>/dev/null || printf 'absent')"
  local reason
  reason="$(jq -r '.tool_status["osv-scanner"].note // ""' "$result" 2>/dev/null || printf '')"
  if [[ "$status" == "skipped" && "$reason" == *"no osv-parseable lockfile"* ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (status=$status note=$reason)"
  fi
}

case_degraded_coverage_is_stated_on_the_closing_line() {
  local dir
  dir="$(make_project go-sum-line go.sum)"
  audit_project "$dir" >/dev/null
  if grep -q 'repo-audit: finished .* with degraded coverage' "$dir/audit.log"; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (closing line: $(grep 'repo-audit: finished' "$dir/audit.log" || printf '<none>'))"
  fi
}

case_a_clean_project_does_not_claim_degradation() {
  local dir
  dir="$(make_project clean deploy/package-lock.json)"
  audit_project "$dir" >/dev/null
  if grep -q 'repo-audit: finished' "$dir/audit.log" && ! grep -q 'degraded coverage' "$dir/audit.log"; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (closing line: $(grep 'repo-audit: finished' "$dir/audit.log" || printf '<none>'))"
  fi
}

# --- one bad file does not cost the whole tier ------------------------------

case_batch_failure_falls_back_to_scanning_each_lockfile() {
  local dir result
  dir="$(make_project batch-fallback deploy/package-lock.json web/yarn.lock)"
  # The scanner refuses yarn.lock, which kills the batch the way a dropped
  # extractor does. The package-lock results must survive.
  result="$(audit_project "$dir" SAFE_TEST_OSV_UNREADABLE="yarn.lock")"
  local sources status
  sources="$(jq -r '[.tool_status["osv-scanner"].status] | join(",")' "$result" 2>/dev/null || printf '')"
  status="$(jq -r '.tool_status["osv-scanner"].status // "absent"' "$result" 2>/dev/null || printf 'absent')"
  local note
  note="$(jq -r '.tool_status["osv-scanner"].note // ""' "$result" 2>/dev/null || printf '')"
  if [[ "$status" == "partial" && "$note" == *"yarn.lock"* ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (status=$status note=$note)"
  fi
}

case_batch_failure_keeps_the_readable_results() {
  local dir result high
  dir="$(make_project batch-keeps deploy/package-lock.json web/yarn.lock)"
  result="$(audit_project "$dir" SAFE_TEST_OSV_UNREADABLE="yarn.lock")"
  # The stub reports one HIGH advisory per readable lockfile. Losing the tier
  # to the unreadable sibling scores 0; keeping package-lock.json scores 1.
  high="$(jq -r '.cve_scan.high // 0' "$result" 2>/dev/null || printf '0')"
  if [[ "$high" == "1" ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (high advisories surviving: $high, expected 1)"
  fi
}

case_every_lockfile_unreadable_is_an_error_not_a_clean_scan() {
  local dir result status
  dir="$(make_project all-bad deploy/package-lock.json)"
  result="$(audit_project "$dir" SAFE_TEST_OSV_UNREADABLE="package-lock.json")"
  status="$(jq -r '.tool_status["osv-scanner"].status // "absent"' "$result" 2>/dev/null || printf 'absent')"
  if [[ "$status" == "error" ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (status=$status)"
  fi
}

# --- a dependency-free scan is clean, not a failed tier ---------------------

case_zero_package_project_reads_clean_not_degraded() {
  # A project whose lockfiles hold no packages: osv-scanner exits nonzero with
  # empty stdout and "No package sources found". safe used to fail the whole
  # tier on it (status "error" -> a WARN indistinguishable from a real finding);
  # it must read as a clean, covered scan. Exercises the repo-audit osv path.
  local dir result status note
  dir="$(make_project zero-pkg deploy/package-lock.json)"
  result="$(audit_project "$dir" SAFE_TEST_OSV_ZERO_PACKAGES=1)"
  status="$(jq -r '.tool_status["osv-scanner"].status // "absent"' "$result" 2>/dev/null || printf 'absent')"
  note="$(jq -r '.tool_status["osv-scanner"].note // ""' "$result" 2>/dev/null || printf '')"
  if [[ "$status" == "ok" ]] && ! grep -q 'degraded coverage' "$dir/audit.log"; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (status=$status note=$note)"
  fi
}

case_zero_package_exit_without_the_benign_phrase_still_fails() {
  # The fail-safe: the clean classification keys on the stderr phrase, never on
  # the exit code. A crash that shares the 0-package exit code but not the
  # phrase must still read as a failure, so a future osv reword degrades to
  # conservative-failed rather than silently passing a broken scan as clean.
  local dir result status
  dir="$(make_project osv-crash deploy/package-lock.json)"
  result="$(audit_project "$dir" SAFE_TEST_OSV_CRASH=1)"
  status="$(jq -r '.tool_status["osv-scanner"].status // "absent"' "$result" 2>/dev/null || printf 'absent')"
  if [[ "$status" == "error" ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (status=$status)"
  fi
}

case_remote_direct_helper_reads_zero_packages_clean() {
  # The generated SSH helper (remote_scan_helper_script) is a self-contained
  # single-quoted heredoc that runs standalone on a remote host, so it CANNOT
  # call osv_stderr_zero_packages (defined only in the parent dispatcher). The
  # benign-zero-packages check must be inlined there, or a dependency-free
  # remote machine-audit reads "osv-scanner failed". This runs the actual
  # generated helper end-to-end and also guards against the two copies diverging.
  local dir helper out
  dir="$(make_project remote-zero package-lock.json)"
  helper="$TEST_ROOT/remote-helper.sh"
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
    bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; remote_scan_helper_script' > "$helper"
  # A CALL to the parent-only predicate, not a comment mentioning it: strip
  # full-line comments before checking so the heredoc's own explanatory comment
  # does not trip the guard.
  if grep -vE '^[[:space:]]*#' "$helper" | grep -q 'osv_stderr_zero_packages'; then
    fail "$FUNCNAME (helper calls parent-only osv_stderr_zero_packages — the two copies diverged)"
    return
  fi
  out="$TEST_ROOT/remote-out"; rm -rf "$out"; mkdir -p "$out"
  SAFE_TEST_OSV_ZERO_PACKAGES=1 \
    bash "$helper" "$dir" "$MOCKBIN" 2>/dev/null | tar -C "$out" -xz 2>/dev/null || true
  if jq -e '.results == [] and (has("error") | not)' "$out/osv.json" >/dev/null 2>&1; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (osv.json=$(cat "$out/osv.json" 2>/dev/null || printf '<none>'))"
  fi
}

case_remote_commands_call_nothing_of_the_local_program() {
  # The two generated helpers and the commands handed to ssh as one string run on the REMOTE host, in a
  # bash that has none of this program's functions (ticket 1682, B3: the local scratch function, put
  # before `mktemp` in four of them, printed "command not found" on every remote audit). Every safe_*
  # name a helper calls is defined in the helper's own text, and no command handed to ssh names one.
  local script helper name missing=""
  for script in remote_scan_helper_script remote_stage_helper_script; do
    helper="$TEST_ROOT/$script.sh"
    SAFE_TEST_AUDIT="$SAFE_AUDIT" SAFE_TEST_SCRIPT="$script" \
      bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; "$SAFE_TEST_SCRIPT"' > "$helper"
    if [[ ! -s "$helper" ]]; then fail "$FUNCNAME ($script printed nothing)"; return; fi
    while IFS= read -r name; do
      grep -qE "^[[:space:]]*${name}\(\)" "$helper" || missing+=" $script:$name"
    done < <(grep -vE '^[[:space:]]*#' "$helper" | grep -oE '\bsafe_[a-z_]+' | sort -u)
  done
  while IFS= read -r name; do
    missing+=" ssh-command:$name"
  done < <(grep -E "(ssh|scp)_batch [^|]*'[^']*\bsafe_[a-z_]+" "$ROOT/bin/safe-audit" | grep -oE "'[^']*'" | grep -oE '\bsafe_[a-z_]+' | sort -u)
  if [[ -z "$missing" ]]; then pass "$FUNCNAME"; else fail "$FUNCNAME (a remote command calls a function only the local program defines:$missing)"; fi
}

case_orchestrator_single_zero_package_lockfile_is_clean() {
  # The machine-audit path (osv_scan_lockfiles): a single 0-package lockfile
  # never reaches the per-file rescan (which runs only for >1 file), so the
  # batch benign check is all that stands between it and "osv-scanner failed".
  local work="$TEST_ROOT/osv-direct"
  mkdir -p "$work"
  printf '{}\n' > "$work/package-lock.json"
  local out="$work/osv.json"
  PATH="$MOCKBIN:$PATH" \
  HOME="$TEST_ROOT/home" \
  SAFE_AUDIT_CONFIG_DIR="$TEST_ROOT/config-osv-direct" \
  SAFE_AUDIT_DATA_DIR="$TEST_ROOT/data-osv-direct" \
  SAFE_TEST_OSV_ZERO_PACKAGES=1 \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
  OSV_OUT="$out" LF="$work/package-lock.json" \
    bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; osv_scan_lockfiles local "$OSV_OUT" "$LF"' >/dev/null 2>&1 || true
  if jq -e 'type == "object" and .results == [] and (has("error") | not) and (has("partial") | not)' "$out" >/dev/null 2>&1; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (osv.json=$(cat "$out" 2>/dev/null || printf '<none>'))"
  fi
}

# --- a coverage gap is not a broken scanner ---------------------------------

# bin/safe's install gate decides "scanner broken" — exit 100, unacceptable
# even under --yes — from this predicate over the free-form note. It is copied
# verbatim from bin/safe so the two cannot drift apart silently.
GATE_BROKEN_PREDICATE='
  def broken: (.status // "ok") as $s
    | ($s == "error") or (($s != "ok") and (((.note // "") | test("fail|error"; "i"))));
  [ (.tool_status // {} | to_entries[]? | select(.value | broken) | .key) ] | length > 0
'

case_a_coverage_gap_under_a_failure_named_path_is_not_scanner_breakage() {
  local dir result
  # The project's own directory name is the whole point: interpolating the
  # lockfile PATH into the note made `failure-demo` match the gate's
  # /fail|error/i predicate and turned missing coverage into a hard refusal.
  dir="$(make_project failure-demo bun.lockb)"
  result="$(audit_project "$dir")"
  local note
  note="$(jq -r '.tool_status["osv-scanner"].note // ""' "$result" 2>/dev/null || printf '')"
  if jq -e "$GATE_BROKEN_PREDICATE" "$result" >/dev/null 2>&1; then
    fail "$FUNCNAME (gate would refuse: note=$note)"
    return
  fi
  if [[ "$note" == */* ]]; then
    fail "$FUNCNAME (note carries a path: $note)"
    return
  fi
  if [[ "$note" == *"bun.lockb"* ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (note does not name the format: $note)"
  fi
}

case_both_kinds_of_lost_coverage_are_reported_together() {
  local dir result note
  # legacy/go.sum has no sibling go.mod, so translation drops it; web/yarn.lock
  # is handed over and the scanner refuses it. Both are uncovered, and the
  # annotation used to name only whichever was written last.
  dir="$(make_project mixed-loss legacy/go.sum deploy/package-lock.json web/yarn.lock)"
  result="$(audit_project "$dir" SAFE_TEST_OSV_UNREADABLE="yarn.lock")"
  note="$(jq -r '.tool_status["osv-scanner"].note // ""' "$result" 2>/dev/null || printf '')"
  if [[ "$note" == *"go.sum"* && "$note" == *"yarn.lock"* ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (note names only part of the loss: $note)"
  fi
}

# --- validity is judged on output, not exit status --------------------------

case_zero_exit_with_no_output_is_not_a_clean_scan() {
  local dir result status
  # A wrapper or a future release exiting 0 having written nothing read as an
  # empty, successful scan because validity was only checked when the exit
  # status was nonzero. One lockfile, so there is no fallback to rescue it.
  dir="$(make_project zero-exit deploy/package-lock.json)"
  result="$(audit_project "$dir" SAFE_TEST_OSV_EMPTY_BATCH=1 SAFE_TEST_OSV_EMPTY_SINGLE=1)"
  status="$(jq -r '.tool_status["osv-scanner"].status // "absent"' "$result" 2>/dev/null || printf 'absent')"
  if [[ "$status" == "error" ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (status=$status)"
  fi
}

case_zero_exit_empty_batch_still_recovers_per_lockfile() {
  local dir result high
  dir="$(make_project zero-exit-batch deploy/package-lock.json web/yarn.lock)"
  result="$(audit_project "$dir" SAFE_TEST_OSV_EMPTY_BATCH=1)"
  high="$(jq -r '.cve_scan.high // 0' "$result" 2>/dev/null || printf '0')"
  if [[ "$high" == "2" ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (advisories recovered: $high, expected 2)"
  fi
}

# --- the guard against the next scanner upgrade -----------------------------

case_lockfile_support_reports_a_dropped_extractor() {
  local out rc=0
  out="$(PATH="$MOCKBIN:$PATH" HOME="$TEST_ROOT/home" \
    SAFE_AUDIT_CONFIG_DIR="$TEST_ROOT/config-support" \
    SAFE_AUDIT_DATA_DIR="$TEST_ROOT/data-support" \
    SAFE_TEST_OSV_UNREADABLE="go.mod bun.lock" \
    "$SAFE_AUDIT" lockfile-support --json 2>/dev/null)" || rc=$?
  local unsupported ok
  unsupported="$(jq -r '.unsupported | sort | join(",")' <<<"$out" 2>/dev/null || printf '')"
  ok="$(jq -r '.ok' <<<"$out" 2>/dev/null || printf 'true')"
  if [[ "$unsupported" == "bun.lock,go.mod" && "$ok" == "false" ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (unsupported=$unsupported ok=$ok)"
  fi
}

case_lockfile_support_refuses_to_call_an_unrecognized_failure_support() {
  local out
  # A probe that classified "no error phrase I recognize" as support would
  # report every format healthy against a scanner that crashes on all of them.
  out="$(PATH="$MOCKBIN:$PATH" HOME="$TEST_ROOT/home" \
    SAFE_AUDIT_CONFIG_DIR="$TEST_ROOT/config-support-garbage" \
    SAFE_AUDIT_DATA_DIR="$TEST_ROOT/data-support-garbage" \
    SAFE_TEST_OSV_PROBE_GARBAGE=1 \
    "$SAFE_AUDIT" lockfile-support --json 2>/dev/null)" || true
  local ok unknown
  ok="$(jq -r '.ok' <<<"$out" 2>/dev/null || printf 'true')"
  unknown="$(jq -r '.unknown | length' <<<"$out" 2>/dev/null || printf '0')"
  if [[ "$ok" == "false" && "$unknown" -ge 11 ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (ok=$ok unknown=$unknown)"
  fi
}

# The probe must take its scratch from the shared registry, not a bare mktemp:
# only registered directories are removed by the interrupt/exit traps. This
# asserts the registration (a command-substitution call would lose it — the
# first version did exactly that); the traps themselves are covered by
# tests/audit/tool_resolution.sh, which is where the registry is under test.
case_lockfile_support_leaves_no_scratch_behind() {
  local probe_tmp before after
  probe_tmp="$TEST_ROOT/probe-tmp"
  mkdir -p "$probe_tmp"
  before="$(find "$probe_tmp" -mindepth 1 -maxdepth 1 -type d | wc -l)"
  PATH="$MOCKBIN:$PATH" HOME="$TEST_ROOT/home" TMPDIR="$probe_tmp" \
    SAFE_AUDIT_CONFIG_DIR="$TEST_ROOT/config-support-tmp" \
    SAFE_AUDIT_DATA_DIR="$TEST_ROOT/data-support-tmp" \
    "$SAFE_AUDIT" lockfile-support --json >/dev/null 2>&1 || true
  after="$(find "$probe_tmp" -mindepth 1 -maxdepth 1 -type d | wc -l)"
  if [[ "$before" == "$after" ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (scratch dirs before=$before after=$after)"
  fi
}

case_lockfile_support_passes_on_a_complete_scanner() {
  local out
  out="$(PATH="$MOCKBIN:$PATH" HOME="$TEST_ROOT/home" \
    SAFE_AUDIT_CONFIG_DIR="$TEST_ROOT/config-support-ok" \
    SAFE_AUDIT_DATA_DIR="$TEST_ROOT/data-support-ok" \
    "$SAFE_AUDIT" lockfile-support --json 2>/dev/null)"
  local ok count
  ok="$(jq -r '.ok' <<<"$out" 2>/dev/null || printf 'false')"
  count="$(jq -r '.formats | length' <<<"$out" 2>/dev/null || printf '0')"
  if [[ "$ok" == "true" && "$count" -ge 11 ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (ok=$ok formats=$count)"
  fi
}

# JVM/Maven coverage (ticket #145): a Maven manifest is OSV-readable by name, so
# a pom.xml-only project must reach the scanner rather than skip silently.
case_pom_xml_is_handed_to_the_scanner() {
  local dir calls args
  dir="$(make_project maven-pom pom.xml)"
  calls="$dir/calls"
  audit_project "$dir" SAFE_TEST_OSV_CALLS="$calls" >/dev/null
  args="$(cat "$calls" 2>/dev/null || true)"
  if [[ "$args" == *"pom.xml"* ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (scanner was handed: ${args:-<nothing>})"
  fi
}

case_gradle_lockfile_is_handed_to_the_scanner() {
  local dir calls args
  dir="$(make_project gradle-project gradle.lockfile)"
  calls="$dir/calls"
  audit_project "$dir" SAFE_TEST_OSV_CALLS="$calls" >/dev/null
  args="$(cat "$calls" 2>/dev/null || true)"
  if [[ "$args" == *"gradle.lockfile"* ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (scanner was handed: ${args:-<nothing>})"
  fi
}

# JVM/Maven is OSV-covered but deliberately NOT command-gated (ticket #145,
# rule B): declarative builds have no wrappable install verb, so safe must never
# demand a mvn/gradle CLI the way it demands npm/pip/cargo — and the OSV sweep
# must still cover the manifest.
case_jvm_project_demands_no_build_tool_cli() {
  local dir calls log
  dir="$(make_project jvmproj pom.xml)"
  calls="$dir/calls"
  audit_project "$dir" SAFE_TEST_OSV_CALLS="$calls" >/dev/null
  log="$dir/audit.log"
  if grep -qiE 'mvn|gradle|maven' "$log"; then
    fail "$FUNCNAME (named a JVM build tool: $(grep -iE 'mvn|gradle|maven' "$log" | head -1))"
  elif [[ "$(cat "$calls" 2>/dev/null)" == *"pom.xml"* ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (pom.xml did not reach the OSV sweep)"
  fi
}

case_input_selection_requires_a_complete_reply() {
  local fault work="$TEST_ROOT/input-faults"
  mkdir -p "$work"
  for fault in silent partial missing trailing foreign failed list; do
    if SAFE_TEST_AUDIT="$SAFE_AUDIT" FAULT="$fault" WORK="$work" \
      bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null
        fake_inputs() {
          cat >/dev/null
          case "$FAULT" in
            silent) return 0 ;;
            partial) printf "lock\0/one\0" ;;
            missing|list) printf "end\0" ;;
            trailing) printf "lock\0/one\0end\0more" ;;
            foreign) printf "project\0/one\0end\0" ;;
            failed) printf "lock\0/one\0end\0"; return 3 ;;
          esac
        }
        CORE_EXE=fake_inputs
        set +e
        mode=locks
        [[ "$FAULT" != list ]] || mode=stage
        select_scan_inputs "$mode" "$WORK/inputs" "$WORK" "$WORK/go.sum"' 2>"$work/err"; then
      fail "$FUNCNAME accepted $fault"
      return
    fi
    grep -q 'file selection failed' "$work/err" || { fail "$FUNCNAME wrong failure for $fault"; return; }
  done
  pass "$FUNCNAME"
}

case_input_selection_keeps_paths_and_roles() {
  local work="$TEST_ROOT/select"
  mkdir -p "$work"
  if SAFE_TEST_AUDIT="$SAFE_AUDIT" WORK="$work" \
    bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null
      child="$WORK/$(printf "a\nb|c")"
      mkdir -p "$child"
      touch "$child"/{go.mod,bun.lock,requirements.txt,custom,pyproject.toml}
      ln -s requirements.txt "$child/linked"
      SCAN_FILTER_PRIVATE_NPM=1
      SCAN_PRIVATE_NPM_UNFILTERABLE=("$child/bun.lockb")
      SCAN_PRIVATE_NPM_LOCK_MAP["$child/package-lock.json"]="$WORK/public/package-lock.json"
      select_scan_inputs locks "$WORK/locks" "" "$child/bun.lockb" "$child/go.sum" "$child/package-lock.json" "$child/go.sum"
      [[ "${selected[0]}" == omit && "${selected[2]}" == lock && "${selected[3]}" == "$child/go.mod" &&
         "${selected[5]}" == "$WORK/public/package-lock.json" && "${selected[6]}" == duplicate ]] || exit 1
      select_scan_inputs pip "$WORK/pip" "$child" "$child/linked" "$child/custom" "$child/custom"
      [[ "${#selected[@]}" == 6 && "${selected[1]}" == "$child/requirements.txt" && "${selected[3]}" == "$(realpath -e -- "$child/custom")" &&
         "${selected[4]}" == project && "${selected[5]}" == "$child" ]]'; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME"
  fi
}

case_machine_relative_pip_requirements_use_the_callers_directory() {
  local work="$TEST_ROOT/machine-pip"
  mkdir -p "$work/project/deps" "$work/deps"
  touch "$work/deps/prod.txt" "$work/project/deps/prod.txt"
  ln -s prod.txt "$work/deps/alias"
  if SAFE_TEST_AUDIT="$SAFE_AUDIT" WORK="$work" \
    bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null
      cd "$WORK" || exit 1
      parse_machine_targets() { MACHINE_TARGETS=(local); }
      safe_tool_present() { return 0; }
      pip-audit() { printf "%s\n" "$*" >>"$WORK/calls"; printf "[]"; }
      scan_machine() { run_pip_audit_dir "$2" "$WORK/pip.json"; }
      machine_audit_command --project "$WORK/project" --pip-requirement deps/prod.txt \
        --pip-requirement=deps/alias --pip-requirement missing.txt || exit 1
      [[ "$(cat "$WORK/calls")" == "-r $(realpath -e -- "$WORK/deps/prod.txt") -f json" ]]' >"$work/log" 2>&1; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME ($(tail -1 "$work/log"))"
  fi
}


case_machine_relative_pip_requirements_use_the_callers_directory
case_input_selection_requires_a_complete_reply
case_input_selection_keeps_paths_and_roles


case_go_sum_is_translated_to_go_mod
case_pom_xml_is_handed_to_the_scanner
case_gradle_lockfile_is_handed_to_the_scanner
case_jvm_project_demands_no_build_tool_cli
case_bun_lock_is_handed_to_the_scanner
case_bun_lockb_never_reaches_the_scanner
case_unreadable_only_project_reports_missing_coverage
case_degraded_coverage_is_stated_on_the_closing_line
case_a_clean_project_does_not_claim_degradation
case_batch_failure_falls_back_to_scanning_each_lockfile
case_batch_failure_keeps_the_readable_results
case_every_lockfile_unreadable_is_an_error_not_a_clean_scan
case_zero_package_project_reads_clean_not_degraded
case_zero_package_exit_without_the_benign_phrase_still_fails
case_orchestrator_single_zero_package_lockfile_is_clean
case_remote_direct_helper_reads_zero_packages_clean
case_remote_commands_call_nothing_of_the_local_program
case_a_coverage_gap_under_a_failure_named_path_is_not_scanner_breakage
case_both_kinds_of_lost_coverage_are_reported_together
case_zero_exit_with_no_output_is_not_a_clean_scan
case_zero_exit_empty_batch_still_recovers_per_lockfile
case_lockfile_support_reports_a_dropped_extractor
case_lockfile_support_refuses_to_call_an_unrecognized_failure_support
case_lockfile_support_leaves_no_scratch_behind
case_lockfile_support_passes_on_a_complete_scanner

printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
