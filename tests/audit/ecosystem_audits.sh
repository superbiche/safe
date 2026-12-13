#!/usr/bin/env bash
# Ecosystem-audit normalization suite.
#
# Each of npm audit, pip-audit, composer audit, cargo-audit and govulncheck
# reports in its own shape, and those shapes decide a verdict: their counts
# feed `audit_totals`, which `safe install --project` refuses on. Two failure
# modes matter more than any others and both are asserted here:
#
#   - counting the wrong thing (pip-audit lists DEPENDENCIES, each carrying its
#     own `vulns`; counting the outer list makes every clean project a pile of
#     findings)
#   - reporting a broken scanner as a successful zero-finding scan, which is
#     indistinguishable from a clean project
#
# Hermetic: every scanner is a stub whose output this suite chooses.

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

MOCKBIN="$TEST_ROOT/mockbin"
mkdir -p "$MOCKBIN"
# a copy of the components that looks for its tools (stub curl, stub scanners) in MOCKBIN: the programs read no PATH of the caller's
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$TEST_ROOT/safe-core" || exit 1
SAFE_AUDIT="$(safe_test_front "$(safe_test_layout "$ROOT" "$TEST_ROOT/layout" --tools-dir "$MOCKBIN" --probe-dir "$MOCKBIN" --seam SAFE_AUDIT_SCAN_NO_CACHE)")/safe-audit"

# Core scanners: always clean, so every finding in this suite comes from an
# ecosystem audit and nowhere else.
for tool in osv-scanner grype syft; do
  cat > "$MOCKBIN/$tool" <<'STUB'
#!/usr/bin/env bash
case "$(basename -- "$0")" in
  osv-scanner) printf '{"results":[]}\n' ;;
  grype)       printf '{"matches":[]}\n' ;;
  syft)        printf '{"components":[],"metadata":{"tools":[{"name":"syft"}]}}\n' ;;
esac
exit 0
STUB
  chmod +x "$MOCKBIN/$tool"
done

# Ecosystem scanners: stdout comes from ${TOOL}_OUT, exit code from ${TOOL}_RC.
# Both `npm audit` and `pip-audit` exit nonzero when they FIND something, so a
# nonzero exit alone can never be read as failure.
for tool in npm pip-audit composer cargo-audit govulncheck; do
  cat > "$MOCKBIN/$tool" <<'STUB'
#!/usr/bin/env bash
name="$(basename -- "$0")"
var="$(printf '%s' "$name" | tr 'a-z-' 'A-Z_')"
out_var="${var}_OUT"
rc_var="${var}_RC"
printf '%s' "${!out_var:-}"
exit "${!rc_var:-0}"
STUB
  chmod +x "$MOCKBIN/$tool"
done
# `composer` needs more than the shared stub: the audit lane decides its flags
# from what is on disk (`--locked` only when a composer.lock exists), and the
# "no packages" answer arrives on stderr with an empty stdout, so both argv and
# stderr have to be under the test's control.
cat > "$MOCKBIN/composer" <<'STUB'
#!/usr/bin/env bash
[[ -n "${COMPOSER_ARGV_LOG:-}" ]] && printf '%s\n' "$*" >> "$COMPOSER_ARGV_LOG"
# The lock-file rerun is a DIFFERENT package set, so it answers separately:
# COMPOSER_LOCKED_* when --locked is passed, COMPOSER_* otherwise.
if [[ " $* " == *" --locked "* && -n "${COMPOSER_LOCKED_OUT+x}" ]]; then
  [[ -n "${COMPOSER_LOCKED_ERR:-}" ]] && printf '%s' "$COMPOSER_LOCKED_ERR" >&2
  printf '%s' "${COMPOSER_LOCKED_OUT:-}"
  exit "${COMPOSER_LOCKED_RC:-0}"
fi
[[ -n "${COMPOSER_ERR:-}" ]] && printf '%s' "$COMPOSER_ERR" >&2
printf '%s' "${COMPOSER_OUT:-}"
exit "${COMPOSER_RC:-0}"
STUB
chmod +x "$MOCKBIN/composer"

# `cargo audit` is invoked as `cargo audit`, with cargo-audit only probed for
# availability.
cat > "$MOCKBIN/cargo" <<'STUB'
#!/usr/bin/env bash
[[ "${1:-}" == "audit" ]] || exit 0
printf '%s' "${CARGO_AUDIT_OUT:-}"
exit "${CARGO_AUDIT_RC:-0}"
STUB
chmod +x "$MOCKBIN/cargo"

CASE_DIR=""; CASE_PROJECT=""; RESULT=""
prepare_case() {
  local name="$1"
  CASE_DIR="$TEST_ROOT/case-$name"
  CASE_PROJECT="$CASE_DIR/project"
  RESULT="$CASE_DIR/result.json"
  mkdir -p "$CASE_PROJECT" "$CASE_DIR/home" "$CASE_DIR/audit-config" "$CASE_DIR/audit-data"
}

# run_scan <env assignments...>
run_scan() {
  set +e
  (
    cd "$CASE_PROJECT" || exit 99
    env \
      HOME="$CASE_DIR/home" \
      PATH="$MOCKBIN:/usr/bin:/bin" \
      SAFE_AUDIT_CONFIG_DIR="$CASE_DIR/audit-config" \
      SAFE_AUDIT_DATA_DIR="$CASE_DIR/audit-data" \
      SAFE_AUDIT_SCAN_NO_CACHE=1 \
      "$@" \
      "$SAFE_AUDIT" repo-audit . --deps-only --result-out "$RESULT"
  ) > "$CASE_DIR/scan.out" 2>&1
  STATUS=$?
  set -e
}

# assert_jq <label> <jq program>
assert_jq() {
  local label="$1" program="$2"
  if [[ ! -s "$RESULT" ]]; then
    printf 'no result document; scan output:\n%s\n' "$(cat "$CASE_DIR/scan.out")" >&2
    fail "$label"
    return 1
  fi
  if ! jq -e "$program" "$RESULT" >/dev/null 2>&1; then
    printf 'assertion failed: %s\nresult:\n%s\n' "$program" \
      "$(jq -c '{verdict, audit_totals, ecosystem_audits}' "$RESULT")" >&2
    fail "$label"
    return 1
  fi
  return 0
}

case_pip_audit_clean_project_stays_clean() {
  prepare_case "pip-clean"
  printf 'requests==2.32.0\n' > "$CASE_PROJECT/requirements.txt"
  # Real pip-audit shape: one entry per DEPENDENCY, advisories under .vulns.
  run_scan PIP_AUDIT_OUT='[{"name":"requests","version":"2.32.0","vulns":[]},{"name":"idna","version":"3.7","vulns":[]}]'
  assert_jq "$FUNCNAME" '
    (.ecosystem_audits[] | select(.scanner == "pip-audit")
      | .status == "ok" and .total == 0 and .medium == 0)
    and (.audit_totals.critical == 0 and .audit_totals.medium == 0)
    and .verdict == "GO"
  ' || return
  pass "$FUNCNAME"
}

case_pip_audit_counts_advisories_not_dependencies() {
  prepare_case "pip-vulns"
  printf 'affected==1.0.0\n' > "$CASE_PROJECT/requirements.txt"
  run_scan PIP_AUDIT_RC=1 PIP_AUDIT_OUT='{"dependencies":[{"name":"affected","version":"1.0.0","vulns":[{"id":"PYSEC-1","fix_versions":["1.0.1"]},{"id":"PYSEC-2","severity":"high"}]},{"name":"clean","version":"2.0","vulns":[]}]}'
  assert_jq "$FUNCNAME" '
    (.ecosystem_audits[] | select(.scanner == "pip-audit")
      | .status == "ok" and .total == 2 and .high == 1 and .unknown == 1)
    and .verdict == "WARN"
  ' || return
  pass "$FUNCNAME"
}

case_npm_audit_maps_severity_bands() {
  prepare_case "npm-sev"
  printf '{"name":"demo","version":"1.0.0"}\n' > "$CASE_PROJECT/package.json"
  printf '{"lockfileVersion":3,"packages":{}}\n' > "$CASE_PROJECT/package-lock.json"
  run_scan NPM_RC=1 NPM_OUT='{"metadata":{"vulnerabilities":{"info":0,"low":2,"moderate":1,"high":0,"critical":3,"total":6}}}'
  assert_jq "$FUNCNAME" '
    (.ecosystem_audits[] | select(.scanner == "npm-audit")
      | .status == "ok" and .critical == 3 and .medium == 1 and .low == 2)
    and .audit_totals.critical == 3
    and (.audit_totals.ecosystem[] | select(.scanner == "npm-audit") | .critical == 3)
  ' || return
  pass "$FUNCNAME"
}

case_broken_scanner_is_an_error_not_a_clean_result() {
  prepare_case "npm-broken"
  printf '{"name":"demo","version":"1.0.0"}\n' > "$CASE_PROJECT/package.json"
  printf '{"lockfileVersion":3,"packages":{}}\n' > "$CASE_PROJECT/package-lock.json"
  # Cannot reach its advisory database: nonzero exit, nothing on stdout.
  run_scan NPM_RC=1 NPM_OUT=''
  assert_jq "$FUNCNAME" '
    (.ecosystem_audits[] | select(.scanner == "npm-audit")
      | .status == "error" and .total == 0 and ((.note // "") | test("failed")))
    and .verdict == "WARN"
  ' || return
  # And the aggregate must not count a broken scanner as evidence of anything.
  assert_jq "$FUNCNAME" '.audit_totals.critical == 0' || return
  pass "$FUNCNAME"
}

case_garbage_output_is_an_error() {
  prepare_case "npm-garbage"
  printf '{"name":"demo","version":"1.0.0"}\n' > "$CASE_PROJECT/package.json"
  printf '{"lockfileVersion":3,"packages":{}}\n' > "$CASE_PROJECT/package-lock.json"
  # Exit 0 with output that is not an audit document at all.
  run_scan NPM_RC=0 NPM_OUT='<!DOCTYPE html><html>proxy login page</html>'
  assert_jq "$FUNCNAME" '
    .ecosystem_audits[] | select(.scanner == "npm-audit") | .status == "error"
  ' || return
  pass "$FUNCNAME"
}

case_composer_advisories_are_keyed_by_package() {
  prepare_case "composer"
  printf '{"name":"demo/app"}\n' > "$CASE_PROJECT/composer.json"
  run_scan COMPOSER_RC=2 COMPOSER_OUT='{"advisories":{"vendor/pkg":[{"advisoryId":"PKSA-1","severity":"critical"},{"advisoryId":"PKSA-2","severity":"medium"}],"other/pkg":[{"advisoryId":"PKSA-3"}]}}'
  assert_jq "$FUNCNAME" '
    .ecosystem_audits[] | select(.scanner == "composer-audit")
      | .status == "ok" and .total == 3 and .critical == 1 and .medium == 1 and .unknown == 1
  ' || return
  assert_jq "$FUNCNAME" '.audit_totals.critical == 1 and .verdict == "WARN"' || return
  pass "$FUNCNAME"
}

case_cargo_audit_derives_severity_from_cvss() {
  prepare_case "cargo"
  printf '[package]\nname = "demo"\n' > "$CASE_PROJECT/Cargo.toml"
  printf 'version = 3\n' > "$CASE_PROJECT/Cargo.lock"
  # RustSec advisories usually carry a CVSS vector and no severity word.
  run_scan CARGO_AUDIT_RC=1 CARGO_AUDIT_OUT='{"vulnerabilities":{"list":[{"advisory":{"id":"RUSTSEC-2026-0001","cvss":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},{"advisory":{"id":"RUSTSEC-2026-0002"}}]}}'
  assert_jq "$FUNCNAME" '
    .ecosystem_audits[] | select(.scanner == "cargo-audit")
      | .status == "ok" and .total == 2 and .critical == 1 and .unknown == 1
  ' || return
  assert_jq "$FUNCNAME" '.audit_totals.critical == 1' || return
  pass "$FUNCNAME"
}

case_cargo_audit_never_generates_lockfiles() {
  prepare_case "cargo-no-generation"
  printf '[package]\nname = "lockless"\n' > "$CASE_PROJECT/Cargo.toml"
  mkdir -p "$CASE_PROJECT/locked" "$CASE_DIR/cargobin"
  printf '[package]\nname = "locked"\n' > "$CASE_PROJECT/locked/Cargo.toml"
  printf 'version = 3\n' > "$CASE_PROJECT/locked/Cargo.lock"
  local before
  before=$(sha256sum "$CASE_PROJECT/locked/Cargo.lock")
  # Model cargo-audit's default-file behavior. A request to generate evidence
  # enters the REAL gate; its scanner stub bounds recursion at the first hop.
  cat > "$CASE_DIR/cargobin/cargo" <<'STUB'
#!/usr/bin/env bash
printf '%s\t%s\n' "$PWD" "$*" >> "$CARGO_CALLS"
if [[ "$1" == update ]]; then
  source "$GATE_LIB"
  safe_gate_cargo "$@"
  exit $?
fi
[[ "$1" == audit ]] || exit 90
if [[ "$*" != 'audit --json --file Cargo.lock' ]]; then
  cargo update --workspace
  exit $?
fi
[[ -f Cargo.lock ]] || { printf 'missing lockfile\n' >&2; exit 1; }
printf '{"vulnerabilities":{"list":[{"advisory":{"severity":"critical"}}]}}\n'
exit 1
STUB
  cat > "$CASE_DIR/cargobin/safe-audit" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$REENTRY_LOG"
exit 2
STUB
  chmod +x "$CASE_DIR/cargobin/"*
  run_scan PATH="$CASE_DIR/cargobin:$MOCKBIN:/usr/bin:/bin" \
    GATE_LIB="$ROOT/tests/lib/gate-lib-under-test.sh" CARGO_CALLS="$CASE_DIR/cargo.calls" \
    SAFE_DIR="$CASE_DIR/cargobin" REENTRY_LOG="$CASE_DIR/reentry"
  [[ ! -e "$CASE_DIR/reentry" && ! -e "$CASE_PROJECT/Cargo.lock" ]] || {
    printf 'cargo-audit re-entered the gate or created a lockfile\n' >&2
    fail "$FUNCNAME"; return
  }
  [[ "$(cat "$CASE_DIR/cargo.calls")" == "$CASE_PROJECT/locked"$'\t''audit --json --file Cargo.lock' \
    && "$(sha256sum "$CASE_PROJECT/locked/Cargo.lock")" == "$before" ]] || {
    printf 'unexpected cargo calls or lockfile mutation: %s\n' "$(cat "$CASE_DIR/cargo.calls")" >&2
    fail "$FUNCNAME"; return
  }
  assert_jq "$FUNCNAME" '
    (.ecosystem_audits[] | select(.scanner == "cargo-audit" and .root == ".")
      | .status == "skipped" and (.note | contains("Cargo.lock missing")))
    and (.ecosystem_audits[] | select(.scanner == "cargo-audit" and .root == "locked")
      | .status == "ok" and .critical == 1)
    and .audit_totals.critical == 1 and .verdict == "WARN"
  ' || return
  # With no audited siblings, missing evidence alone must still prevent GO.
  rm -rf "$CASE_PROJECT/locked"
  run_scan CARGO_AUDIT_OUT='{"vulnerabilities":{"list":[]}}'
  assert_jq "$FUNCNAME" '.verdict == "WARN" and .audit_totals.critical == 0' || return
  pass "$FUNCNAME"
}

case_govulncheck_counts_unique_findings() {
  prepare_case "go"
  printf 'module demo\n\ngo 1.22\n' > "$CASE_PROJECT/go.mod"
  printf 'package main\nfunc main() {}\n' > "$CASE_PROJECT/main.go"
  run_scan GOVULNCHECK_RC=0 GOVULNCHECK_OUT='{"config":{"protocol_version":"v1.0.0"}}
{"finding":{"osv":"GO-2026-0001","trace":[{"module":"x"}]}}
{"finding":{"osv":"GO-2026-0001","trace":[{"module":"x","function":"f"}]}}
{"finding":{"osv":"GO-2026-0002"}}'
  assert_jq "$FUNCNAME" '
    .ecosystem_audits[] | select(.scanner == "govulncheck")
      | .status == "ok" and .total == 2 and .unknown == 2
  ' || return
  pass "$FUNCNAME"
}

case_govulncheck_empty_stream_is_an_error() {
  prepare_case "go-broken"
  printf 'module demo\n\ngo 1.22\n' > "$CASE_PROJECT/go.mod"
  # A working govulncheck always emits at least its config record. Exit 0 here:
  # the empty stream must be caught by the parser, not by the exit-code path.
  run_scan GOVULNCHECK_RC=0 GOVULNCHECK_OUT=''
  assert_jq "$FUNCNAME" '
    .ecosystem_audits[] | select(.scanner == "govulncheck") | .status == "error"
  ' || return
  # A scanner that exited 0 did not "fail (exit 0)" — its OUTPUT failed to
  # validate, and the note has to say which one broke.
  assert_jq "$FUNCNAME" '
    .ecosystem_audits[] | select(.scanner == "govulncheck")
      | ((.note // "") | test("validation"))
        and (((.note // "") | test("failed \\(exit 0\\)")) | not)
  ' || return
  pass "$FUNCNAME"
}

case_govulncheck_pretty_stream_is_read() {
  prepare_case "go-pretty"
  printf 'module demo\n\ngo 1.22\n' > "$CASE_PROJECT/go.mod"
  printf 'package main\nfunc main() {}\n' > "$CASE_PROJECT/main.go"
  # THE shape govulncheck actually emits: concatenated PRETTY-PRINTED documents,
  # one object spread over many lines, not NDJSON. Read line by line, a clean
  # 172-document scan of a real repo was rejected as unparsable and every Go
  # project reported "govulncheck failed" with its coverage missing.
  run_scan GOVULNCHECK_RC=0 GOVULNCHECK_OUT='{
  "config": {
    "protocol_version": "v1.0.0",
    "scanner_name": "govulncheck",
    "scanner_version": "v1.7.0",
    "db": "https://vuln.go.dev",
    "scan_level": "symbol",
    "scan_mode": "source"
  }
}
{
  "SBOM": {
    "go_version": "go1.26.5",
    "modules": [
      {
        "path": "demo"
      },
      {
        "path": "stdlib"
      }
    ]
  }
}
{
  "progress": {
    "message": "Fetching vulnerabilities from the database..."
  }
}
{
  "osv": {
    "id": "GO-2021-0067",
    "modules": [
      {
        "path": "stdlib"
      }
    ]
  }
}
{
  "progress": {
    "message": "Checking the code against the vulnerabilities..."
  }
}'
  assert_jq "$FUNCNAME" '
    .ecosystem_audits[] | select(.scanner == "govulncheck")
      | .status == "ok" and .total == 0 and .unknown == 0
  ' || return
  # An `osv` record is a database entry the scan considered, never a finding.
  assert_jq "$FUNCNAME" '.audit_totals.critical == 0 and .verdict == "GO"' || return
  pass "$FUNCNAME"
}

case_govulncheck_pretty_stream_counts_findings() {
  prepare_case "go-pretty-finding"
  printf 'module demo\n\ngo 1.22\n' > "$CASE_PROJECT/go.mod"
  printf 'package main\nfunc main() {}\n' > "$CASE_PROJECT/main.go"
  run_scan GOVULNCHECK_RC=0 GOVULNCHECK_OUT='{
  "config": {
    "protocol_version": "v1.0.0",
    "scanner_name": "govulncheck"
  }
}
{
  "osv": {
    "id": "GO-2026-0001"
  }
}
{
  "finding": {
    "osv": "GO-2026-0001",
    "fixed_version": "v1.2.3",
    "trace": [
      {
        "module": "example.com/x",
        "function": "Vulnerable"
      }
    ]
  }
}'
  assert_jq "$FUNCNAME" '
    .ecosystem_audits[] | select(.scanner == "govulncheck")
      | .status == "ok" and .total == 1 and .unknown == 1
  ' || return
  pass "$FUNCNAME"
}

case_govulncheck_foreign_json_is_an_error() {
  prepare_case "go-foreign"
  printf 'module demo\n\ngo 1.22\n' > "$CASE_PROJECT/go.mod"
  printf 'package main\nfunc main() {}\n' > "$CASE_PROJECT/main.go"
  # Valid JSON, exit 0, and none of the records govulncheck emits: a different
  # tool answered (or a wrapper swallowed the real one). Reporting zero findings
  # here would claim coverage nothing produced.
  run_scan GOVULNCHECK_RC=0 GOVULNCHECK_OUT='{
  "results": [],
  "experimentalAnalysisConfig": {}
}'
  assert_jq "$FUNCNAME" '
    .ecosystem_audits[] | select(.scanner == "govulncheck") | .status == "error"
  ' || return
  pass "$FUNCNAME"
}

case_project_mode_refuses_a_broken_scanner_under_yes() {
  prepare_case "install-broken"
  printf '{"name":"demo","version":"1.0.0"}\n' > "$CASE_PROJECT/package.json"
  printf '{"lockfileVersion":3,"packages":{}}\n' > "$CASE_PROJECT/package-lock.json"
  local rc=0
  set +e
  (
    cd "$CASE_PROJECT" || exit 99
    env \
      HOME="$CASE_DIR/home" \
      PATH="$MOCKBIN:/usr/bin:/bin" \
      SAFE_AUDIT_CONFIG_DIR="$CASE_DIR/audit-config" \
      SAFE_AUDIT_DATA_DIR="$CASE_DIR/audit-data" \
      SAFE_DATA_DIR="$CASE_DIR/safe-data" \
      SAFE_AUDIT_SCAN_NO_CACHE=1 \
      NPM_RC=1 NPM_OUT='' \
      "${SAFE_AUDIT%/*}/safe" install --project --yes
  ) > "$CASE_DIR/install.out" 2> "$CASE_DIR/install.err"
  rc=$?
  set -e
  # A scanner that ran and failed is infrastructure breakage: --yes accepts
  # warnings, never an unchecked project.
  [[ "$rc" -eq 100 ]] || { printf 'expected rc=100, got %s\n%s\n' "$rc" "$(cat "$CASE_DIR/install.err")" >&2; fail "$FUNCNAME"; return; }
  grep -Fq 'scanner failure (npm-audit)' "$CASE_DIR/install.err" || { cat "$CASE_DIR/install.err" >&2; fail "$FUNCNAME"; return; }
  [[ "$(wc -l < "$CASE_DIR/install.err")" -eq 1 ]] || { cat "$CASE_DIR/install.err" >&2; fail "$FUNCNAME"; return; }
  pass "$FUNCNAME"
}

case_project_mode_accepts_a_clean_python_project() {
  prepare_case "install-clean"
  printf 'requests==2.32.0\n' > "$CASE_PROJECT/requirements.txt"
  local rc=0
  set +e
  (
    cd "$CASE_PROJECT" || exit 99
    env \
      HOME="$CASE_DIR/home" \
      PATH="$MOCKBIN:/usr/bin:/bin" \
      SAFE_AUDIT_CONFIG_DIR="$CASE_DIR/audit-config" \
      SAFE_AUDIT_DATA_DIR="$CASE_DIR/audit-data" \
      SAFE_DATA_DIR="$CASE_DIR/safe-data" \
      SAFE_AUDIT_SCAN_NO_CACHE=1 \
      PIP_AUDIT_OUT='[{"name":"requests","version":"2.32.0","vulns":[]}]' \
      "${SAFE_AUDIT%/*}/safe" install --project
  ) > "$CASE_DIR/install.out" 2> "$CASE_DIR/install.err"
  rc=$?
  set -e
  # The regression this guards: counting dependencies made every clean Python
  # project a WARN that a non-interactive shell then refused with 102.
  [[ "$rc" -eq 0 ]] || { printf 'expected rc=0, got %s\n%s\n%s\n' "$rc" "$(cat "$CASE_DIR/install.out")" "$(cat "$CASE_DIR/install.err")" >&2; fail "$FUNCNAME"; return; }
  grep -Fq 'verdict:   GO' "$CASE_DIR/install.out" || { cat "$CASE_DIR/install.out" >&2; fail "$FUNCNAME"; return; }
  pass "$FUNCNAME"
}

case_pnpm_project_is_unsupported_coverage_not_breakage() {
  prepare_case "pnpm"
  printf '{"name":"demo","version":"1.0.0"}\n' > "$CASE_PROJECT/package.json"
  printf "lockfileVersion: '9.0'\n" > "$CASE_PROJECT/pnpm-lock.yaml"
  # npm audit cannot read a pnpm lockfile. Reporting that as scanner breakage
  # would put every pnpm project behind an operator prompt.
  run_scan NPM_RC=1 NPM_OUT=''
  assert_jq "$FUNCNAME" '
    (.ecosystem_audits[] | select(.scanner == "npm-audit")
      | .status == "unsupported" and ((.note // "") | test("pnpm/yarn")))
    and .verdict == "GO"
  ' || return
  pass "$FUNCNAME"
}

case_bun_lock_project_is_covered_not_a_false_warn() {
  prepare_case "bun-text"
  printf '{"name":"demo","version":"1.0.0"}\n' > "$CASE_PROJECT/package.json"
  printf '{"lockfileVersion":1,"workspaces":{"":{"name":"demo"}},"packages":{}}\n' > "$CASE_PROJECT/bun.lock"
  # osv-scanner reads bun.lock, so the dependencies ARE covered and `npm audit`
  # being unable to read it is the same non-event as for a pnpm project.
  # Before bun lockfiles were discovered at all, this WARNed as "no lockfile".
  run_scan NPM_RC=1 NPM_OUT=''
  assert_jq "$FUNCNAME" '
    (.ecosystem_audits[] | select(.scanner == "npm-audit") | .status == "unsupported")
    and .verdict == "GO"
  ' || return
  pass "$FUNCNAME"
}

case_bun_lockb_only_project_still_warns() {
  prepare_case "bun-binary"
  printf '{"name":"demo","version":"1.0.0"}\n' > "$CASE_PROJECT/package.json"
  printf 'binary\n' > "$CASE_PROJECT/bun.lockb"
  # Nothing reads the binary format: npm audit cannot, and osv-scanner has no
  # extractor for it. Discovering the file must not be mistaken for covering
  # its dependencies.
  run_scan NPM_RC=1 NPM_OUT=''
  assert_jq "$FUNCNAME" '
    .verdict == "WARN"
    and (.tool_status["osv-scanner"].status == "skipped")
  ' || return
  pass "$FUNCNAME"
}

case_pip_audit_covers_every_declared_target() {
  prepare_case "pip-multi"
  printf 'app==1.0.0\n' > "$CASE_PROJECT/requirements.txt"
  printf 'devtool==2.0.0\n' > "$CASE_PROJECT/requirements-dev.txt"
  # The runner used to stop at the first target it found, so an advisory that
  # only affects a dev dependency was never submitted at all.
  local argv_log="$CASE_DIR/pip-argv.log"
  cat > "$MOCKBIN/pip-audit" <<STUB
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "$argv_log"
case "\$*" in
  *requirements-dev.txt*) printf '%s' '{"dependencies":[{"name":"devtool","version":"2.0.0","vulns":[{"id":"PYSEC-DEV","severity":"critical"}]}]}' ;;
  *) printf '%s' '{"dependencies":[{"name":"app","version":"1.0.0","vulns":[]}]}' ;;
esac
exit 1
STUB
  chmod +x "$MOCKBIN/pip-audit"
  run_scan
  # Restore the shared stub for later cases.
  cat > "$MOCKBIN/pip-audit" <<'STUB'
#!/usr/bin/env bash
printf '%s' "${PIP_AUDIT_OUT:-}"
exit "${PIP_AUDIT_RC:-0}"
STUB
  chmod +x "$MOCKBIN/pip-audit"

  grep -Fq 'requirements-dev.txt' "$argv_log" || { printf 'pip-audit was never asked about the dev requirements:\n%s\n' "$(cat "$argv_log")" >&2; fail "$FUNCNAME"; return; }
  assert_jq "$FUNCNAME" '
    (.ecosystem_audits[] | select(.scanner == "pip-audit")
      | .status == "ok" and .total == 1 and .critical == 1)
  ' || return
  pass "$FUNCNAME"
}

case_pyproject_is_audited_by_path_not_by_environment() {
  prepare_case "pip-pyproject"
  printf '[project]\nname = "demo"\n' > "$CASE_PROJECT/pyproject.toml"
  local argv_log="$CASE_DIR/pip-argv.log"
  cat > "$MOCKBIN/pip-audit" <<STUB
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "$argv_log"
printf '%s' '{"dependencies":[]}'
exit 0
STUB
  chmod +x "$MOCKBIN/pip-audit"
  run_scan
  cat > "$MOCKBIN/pip-audit" <<'STUB'
#!/usr/bin/env bash
printf '%s' "${PIP_AUDIT_OUT:-}"
exit "${PIP_AUDIT_RC:-0}"
STUB
  chmod +x "$MOCKBIN/pip-audit"

  # A bare `pip-audit -f json` audits the ACTIVE ENVIRONMENT, not the project.
  local argv
  argv="$(cat "$argv_log")"
  [[ "$argv" == *"$CASE_PROJECT"* ]] || { printf 'pyproject audit did not name the project path: %s\n' "$argv" >&2; fail "$FUNCNAME"; return; }
  pass "$FUNCNAME"
}

case_govulncheck_partial_stream_is_an_error() {
  prepare_case "go-partial"
  printf 'module demo\n\ngo 1.22\n' > "$CASE_PROJECT/go.mod"
  printf 'package main\nfunc main() {}\n' > "$CASE_PROJECT/main.go"
  # Complete config document, then the process dies mid-document. Exit 0, so
  # only the parser can catch it: tolerating the truncated tail would report a
  # confident zero findings from a scan that never finished.
  run_scan GOVULNCHECK_RC=0 GOVULNCHECK_OUT='{
  "config": {
    "protocol_version": "v1.0.0"
  }
}
{
  "finding": {
    "osv": "GO-2026-000'
  assert_jq "$FUNCNAME" '
    .ecosystem_audits[] | select(.scanner == "govulncheck") | .status == "error"
  ' || return
  pass "$FUNCNAME"
}

case_govulncheck_nonzero_exit_is_an_error() {
  prepare_case "go-rc"
  printf 'module demo\n\ngo 1.22\n' > "$CASE_PROJECT/go.mod"
  printf 'package main\nfunc main() {}\n' > "$CASE_PROJECT/main.go"
  # A complete-looking prefix and then a failed run: in -json mode findings
  # are reported IN the stream, so a nonzero exit is the run breaking.
  run_scan GOVULNCHECK_RC=1 GOVULNCHECK_OUT='{"config":{"protocol_version":"v1.0.0"}}'
  assert_jq "$FUNCNAME" '
    .ecosystem_audits[] | select(.scanner == "govulncheck") | .status == "error"
  ' || return
  pass "$FUNCNAME"
}

case_pip_audit_partial_failure_keeps_what_was_found() {
  prepare_case "pip-partial"
  printf 'app==1.0.0\n' > "$CASE_PROJECT/requirements.txt"
  printf 'devtool==2.0.0\n' > "$CASE_PROJECT/requirements-dev.txt"
  # requirements.txt finds a critical; requirements-dev.txt then breaks. The
  # critical must survive: erasing it behind an unrelated failure is how a
  # real finding disappears.
  cat > "$MOCKBIN/pip-audit" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  *requirements-dev.txt*) printf 'resolution error
' >&2; exit 2 ;;
  *) printf '%s' '{"dependencies":[{"name":"app","version":"1.0.0","vulns":[{"id":"PYSEC-1","severity":"critical"}]}]}'; exit 1 ;;
esac
STUB
  chmod +x "$MOCKBIN/pip-audit"
  run_scan
  cat > "$MOCKBIN/pip-audit" <<'STUB'
#!/usr/bin/env bash
printf '%s' "${PIP_AUDIT_OUT:-}"
exit "${PIP_AUDIT_RC:-0}"
STUB
  chmod +x "$MOCKBIN/pip-audit"

  assert_jq "$FUNCNAME" '
    (.ecosystem_audits[] | select(.scanner == "pip-audit")
      | .status == "partial" and .critical == 1 and ((.note // "") | test("requirements-dev")))
    and .audit_totals.critical == 1
    and .verdict == "WARN"
  ' || return
  pass "$FUNCNAME"
}

case_pip_audit_partial_does_not_gate_as_broken() {
  prepare_case "install-pip-partial"
  printf 'app==1.0.0\n' > "$CASE_PROJECT/requirements.txt"
  printf 'devtool==2.0.0\n' > "$CASE_PROJECT/requirements-dev.txt"
  # requirements.txt audits clean; requirements-dev.txt breaks -> status
  # "partial", note "pip-audit failed for: ...". A partial run DID cover part
  # of the project, so the gate must disclose it and WARN, never hard-refuse
  # it as a broken scanner. The old /fail|error/ note-regex turned "one target
  # failed" into "nothing was checked" (exit 100), an unrescuable dead end.
  cat > "$MOCKBIN/pip-audit" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  *requirements-dev.txt*) printf 'resolution error
' >&2; exit 2 ;;
  *) printf '%s' '{"dependencies":[{"name":"app","version":"1.0.0","vulns":[]}]}'; exit 0 ;;
esac
STUB
  chmod +x "$MOCKBIN/pip-audit"
  local rc=0
  set +e
  (
    cd "$CASE_PROJECT" || exit 99
    env \
      HOME="$CASE_DIR/home" \
      PATH="$MOCKBIN:/usr/bin:/bin" \
      SAFE_AUDIT_CONFIG_DIR="$CASE_DIR/audit-config" \
      SAFE_AUDIT_DATA_DIR="$CASE_DIR/audit-data" \
      SAFE_DATA_DIR="$CASE_DIR/safe-data" \
      SAFE_AUDIT_SCAN_NO_CACHE=1 \
      "${SAFE_AUDIT%/*}/safe" install --project --yes
  ) > "$CASE_DIR/install.out" 2> "$CASE_DIR/install.err"
  rc=$?
  set -e
  # Restore the shared stub for later cases.
  cat > "$MOCKBIN/pip-audit" <<'STUB'
#!/usr/bin/env bash
printf '%s' "${PIP_AUDIT_OUT:-}"
exit "${PIP_AUDIT_RC:-0}"
STUB
  chmod +x "$MOCKBIN/pip-audit"

  # A partial scanner is not broken infrastructure: --yes accepts the WARN.
  [[ "$rc" -eq 0 ]] || { printf 'expected rc=0, got %s\n%s\n%s\n' "$rc" "$(cat "$CASE_DIR/install.out")" "$(cat "$CASE_DIR/install.err")" >&2; fail "$FUNCNAME"; return; }
  if grep -Fq 'scanner failure' "$CASE_DIR/install.err"; then
    printf 'partial pip-audit wrongly refused as broken:\n%s\n' "$(cat "$CASE_DIR/install.err")" >&2; fail "$FUNCNAME"; return
  fi
  grep -Eq 'not run:.*pip-audit' "$CASE_DIR/install.out" || { printf 'partial pip-audit not disclosed:\n%s\n' "$(cat "$CASE_DIR/install.out")" >&2; fail "$FUNCNAME"; return; }
  grep -Fq 'verdict:   WARN' "$CASE_DIR/install.out" || { cat "$CASE_DIR/install.out" >&2; fail "$FUNCNAME"; return; }
  pass "$FUNCNAME"
}

case_syft_execution_failure_is_error_not_skipped() {
  prepare_case "syft-failed"
  printf '{"name":"demo","dependencies":{"left-pad":"^1.0.0"}}\n' > "$CASE_PROJECT/package.json"
  printf '{"lockfileVersion":3,"packages":{"":{"name":"demo"}}}\n' > "$CASE_PROJECT/package-lock.json"
  # syft present but exits nonzero -> safe-audit writes the "syft failed" marker
  # SBOM, and grype then scans an EMPTY SBOM. That is a real execution failure,
  # so tool_status.syft must be "error" and the install gate must refuse. The
  # old mapping collapsed "failed" into "skipped", which --yes silently
  # accepted (an unaudited project passing as a WARN). A syft that is merely
  # "unavailable" stays skipped — this asserts only the failure path.
  cat > "$MOCKBIN/syft" <<'STUB'
#!/usr/bin/env bash
printf 'syft: boom\n' >&2
exit 1
STUB
  chmod +x "$MOCKBIN/syft"
  run_scan
  cp "$RESULT" "$CASE_DIR/result-copy.json" 2>/dev/null || true
  local rc=0
  set +e
  (
    cd "$CASE_PROJECT" || exit 99
    env \
      HOME="$CASE_DIR/home" \
      PATH="$MOCKBIN:/usr/bin:/bin" \
      SAFE_AUDIT_CONFIG_DIR="$CASE_DIR/audit-config" \
      SAFE_AUDIT_DATA_DIR="$CASE_DIR/audit-data" \
      SAFE_DATA_DIR="$CASE_DIR/safe-data" \
      SAFE_AUDIT_SCAN_NO_CACHE=1 \
      "${SAFE_AUDIT%/*}/safe" install --project --yes
  ) > "$CASE_DIR/install.out" 2> "$CASE_DIR/install.err"
  rc=$?
  set -e
  # Restore the shared clean stub before any assertion can return.
  cat > "$MOCKBIN/syft" <<'STUB'
#!/usr/bin/env bash
printf '{"components":[],"metadata":{"tools":[{"name":"syft"}]}}\n'
exit 0
STUB
  chmod +x "$MOCKBIN/syft"
  # Normalizer: a failed syft is an error, never a skip.
  jq -e '.tool_status.syft.status == "error"' "$CASE_DIR/result-copy.json" >/dev/null 2>&1 \
    || { jq -c '.tool_status.syft' "$CASE_DIR/result-copy.json" >&2; fail "$FUNCNAME"; return; }
  # Gate: --yes must not accept an unaudited project (exit 100).
  [[ "$rc" -eq 100 ]] || { printf 'expected rc=100, got %s\n%s\n%s\n' "$rc" "$(cat "$CASE_DIR/install.out")" "$(cat "$CASE_DIR/install.err")" >&2; fail "$FUNCNAME"; return; }
  grep -Fq 'scanner failure' "$CASE_DIR/install.err" || { cat "$CASE_DIR/install.err" >&2; fail "$FUNCNAME"; return; }
  pass "$FUNCNAME"
}

case_lockless_npm_project_is_not_clean() {
  prepare_case "no-lock"
  # package.json only: osv-scanner has no lockfile to read and npm audit has
  # none either, so NOTHING covers these dependencies. GO would mean "we
  # looked at nothing".
  printf '{"name":"demo","dependencies":{"left-pad":"^1.0.0"}}\n' > "$CASE_PROJECT/package.json"
  run_scan
  assert_jq "$FUNCNAME" '
    (.ecosystem_audits[] | select(.scanner == "npm-audit")
      | .status == "unsupported" and ((.note // "") | test("not audited")))
    and .verdict == "WARN"
  ' || return
  pass "$FUNCNAME"
}

case_pnpm_project_still_caches() {
  prepare_case "pnpm-cache"
  printf '{"name":"demo","version":"1.0.0"}\n' > "$CASE_PROJECT/package.json"
  printf "lockfileVersion: '9.0'\n" > "$CASE_PROJECT/pnpm-lock.yaml"
  # A deterministic "unsupported" record is decided by files that are in the
  # cache key, so it must not defeat caching for every pnpm user.
  set +e
  (
    cd "$CASE_PROJECT" || exit 99
    env HOME="$CASE_DIR/home" PATH="$MOCKBIN:/usr/bin:/bin" \
      SAFE_AUDIT_CONFIG_DIR="$CASE_DIR/audit-config" \
      SAFE_AUDIT_DATA_DIR="$CASE_DIR/audit-data" \
      "$SAFE_AUDIT" repo-audit . --deps-only --result-out "$RESULT"
  ) > "$CASE_DIR/scan-cached.out" 2>&1
  local rc=$?
  set -e
  [[ "$rc" -eq 0 ]] || { printf 'scan exited %s\n%s\n' "$rc" "$(cat "$CASE_DIR/scan-cached.out")" >&2; fail "$FUNCNAME"; return; }
  local entries
  entries="$(find "$CASE_DIR/audit-data/scan-cache" -maxdepth 1 -name '*.json' 2>/dev/null | wc -l | tr -d ' ')"
  [[ "$entries" -eq 1 ]] || { printf 'expected 1 cache entry for a pnpm project, got %s\n' "$entries" >&2; fail "$FUNCNAME"; return; }
  pass "$FUNCNAME"
}

case_missing_tool_is_reported_not_fatal_when_allowed() {
  prepare_case "missing-tool"
  printf '[package]\nname = "demo"\n' > "$CASE_PROJECT/Cargo.toml"
  # cargo-audit absent: without --allow-missing-tools a non-interactive scan
  # refuses to run at all, which made a Rust project unauditable from any
  # non-TTY caller. With it, the gap is a record the caller can act on.
  rm -f "$MOCKBIN/cargo-audit" "$MOCKBIN/cargo"
  run_scan
  local rc_without="$STATUS"
  set +e
  (
    cd "$CASE_PROJECT" || exit 99
    env HOME="$CASE_DIR/home" PATH="$MOCKBIN:/usr/bin:/bin" \
      SAFE_AUDIT_CONFIG_DIR="$CASE_DIR/audit-config" \
      SAFE_AUDIT_DATA_DIR="$CASE_DIR/audit-data" \
      SAFE_AUDIT_SCAN_NO_CACHE=1 \
      "$SAFE_AUDIT" repo-audit . --deps-only --allow-missing-tools --result-out "$RESULT"
  ) > "$CASE_DIR/scan-allowed.out" 2>&1
  local rc_with=$?
  set -e
  # Restore the stubs for later cases.
  cat > "$MOCKBIN/cargo" <<'STUB'
#!/usr/bin/env bash
[[ "${1:-}" == "audit" ]] || exit 0
printf '%s' "${CARGO_AUDIT_OUT:-}"
exit "${CARGO_AUDIT_RC:-0}"
STUB
  cat > "$MOCKBIN/cargo-audit" <<'STUB'
#!/usr/bin/env bash
exit 0
STUB
  chmod +x "$MOCKBIN/cargo" "$MOCKBIN/cargo-audit"

  [[ "$rc_without" -ne 0 ]] || { printf 'a missing scanner silently produced a result:\n%s\n' "$(tail -n 12 "$CASE_DIR/scan.out")" >&2; fail "$FUNCNAME"; return; }
  [[ "$rc_with" -eq 0 ]] || { printf '--allow-missing-tools still refused (exit %s):\n%s\n' "$rc_with" "$(cat "$CASE_DIR/scan-allowed.out")" >&2; fail "$FUNCNAME"; return; }
  assert_jq "$FUNCNAME" '
    (.ecosystem_audits[] | select(.scanner == "cargo-audit")
      | .status == "skipped" and ((.note // "") | test("unavailable")))
    and .verdict == "WARN"
  ' || return
  pass "$FUNCNAME"
}

case_composer_audits_the_installed_tree_when_there_is_one() {
  # composer audit's DEFAULT reads the installed tree, and --locked reads a
  # different package set. Against a deployed checkout whose lock had drifted,
  # the unlocked run reported 6 advisories including one critical while
  # --locked reported none: preferring the lock silently drops installed
  # coverage. With an installed tree present there is exactly one call, and it
  # is the unlocked one.
  prepare_case "composer-installed-primary"
  printf '{"name":"demo/app","require":{"vendor/pkg":"^1.0"}}\n' > "$CASE_PROJECT/composer.json"
  printf '{"packages":[]}\n' > "$CASE_PROJECT/composer.lock"
  local argv_log="$CASE_DIR/composer.argv"
  run_scan COMPOSER_ARGV_LOG="$argv_log" COMPOSER_RC=1 \
    COMPOSER_OUT='{"advisories":{"vendor/pkg":[{"advisoryId":"PKSA-1","severity":"critical"}]}}' \
    COMPOSER_LOCKED_OUT='{"advisories":{}}'
  assert_jq "$FUNCNAME" '
    (.ecosystem_audits[] | select(.scanner == "composer-audit")
      | .status == "ok" and .total == 1 and .critical == 1 and (.note == null)
        and .evidence == "installed")
    and .audit_totals.critical == 1
  ' || return
  [[ "$(wc -l < "$argv_log")" -eq 1 ]] || {
    printf 'expected one composer call, got:\n%s\n' "$(cat "$argv_log")" >&2
    fail "$FUNCNAME"; return
  }
  if grep -q -- '--locked' "$argv_log"; then
    printf 'composer read the lock while an installed tree was present:\n%s\n' "$(cat "$argv_log")" >&2
    fail "$FUNCNAME"; return
  fi
  pass "$FUNCNAME"
}

case_composer_installed_advisories_win_over_the_lock() {
  # The shape the review blocked on, literally: the installed tree carries a
  # critical the lock does not mention. The lock's answer must not be the one
  # reported.
  prepare_case "composer-installed-wins"
  printf '{"name":"demo/app"}\n' > "$CASE_PROJECT/composer.json"
  printf '{"packages":[]}\n' > "$CASE_PROJECT/composer.lock"
  run_scan COMPOSER_RC=1 \
    COMPOSER_OUT='{"advisories":{"symfony/http-foundation":[{"advisoryId":"PKSA-INSTALLED","severity":"critical"}]}}' \
    COMPOSER_LOCKED_OUT='{"advisories":{}}'
  assert_jq "$FUNCNAME" '
    (.ecosystem_audits[] | select(.scanner == "composer-audit")
      | .status == "ok" and .critical == 1 and .evidence == "installed")
    and .audit_totals.critical == 1
    and .verdict == "WARN"
  ' || return
  pass "$FUNCNAME"
}

case_composer_falls_back_to_the_lock_with_no_installed_tree() {
  # No vendor/ to read: composer refuses ("No installed packages found ...
  # pass --locked"), which is every path package in a monorepo and every
  # checkout audited before its build. The lock is then the best evidence
  # available, and the note says that is what was audited.
  prepare_case "composer-lock-fallback"
  printf '{"name":"demo/app","require":{"vendor/pkg":"^1.0"}}\n' > "$CASE_PROJECT/composer.json"
  printf '{"packages":[]}\n' > "$CASE_PROJECT/composer.lock"
  local argv_log="$CASE_DIR/composer.argv"
  run_scan COMPOSER_ARGV_LOG="$argv_log" COMPOSER_RC=1 COMPOSER_OUT='' \
    COMPOSER_ERR='No installed packages found. Please run "composer install" before running "audit" or pass "--locked" to audit the lock file.
' \
    COMPOSER_LOCKED_OUT='{"advisories":{"vendor/pkg":[{"advisoryId":"PKSA-LOCK","severity":"high"}]}}' \
    COMPOSER_LOCKED_RC=1
  assert_jq "$FUNCNAME" '
    (.ecosystem_audits[] | select(.scanner == "composer-audit")
      | .status == "ok" and .total == 1 and .high == 1
        and ((.note // "") | test("composer.lock"))
        and .evidence == "lock")
    and .audit_totals.high == 1
  ' || return
  [[ "$(wc -l < "$argv_log")" -eq 2 ]] || {
    printf 'expected two composer calls, got:\n%s\n' "$(cat "$argv_log")" >&2
    fail "$FUNCNAME"; return
  }
  head -n 1 "$argv_log" | grep -q -- '--locked' && {
    printf 'first composer call carried --locked:\n%s\n' "$(cat "$argv_log")" >&2
    fail "$FUNCNAME"; return
  }
  tail -n 1 "$argv_log" | grep -q -- '--locked' || {
    printf 'fallback call did not carry --locked:\n%s\n' "$(cat "$argv_log")" >&2
    fail "$FUNCNAME"; return
  }
  pass "$FUNCNAME"
}

case_composer_fallback_with_an_installed_tree_reads_as_installed_evidence() {
  # The same "No installed packages found" refusal, but vendor/ IS there:
  # composer read installed.json and emptied its repository because the
  # recorded install directories are absent. The lock answered, yet what
  # DECIDED that is filesystem state no hash covers — one empty directory
  # appearing turns a clean result into a critical — so the record says
  # `installed` and the scan cache refuses it. The note still names the lock,
  # because the lock is what was read.
  prepare_case "composer-fallback-installed-evidence"
  printf '{"name":"demo/app","require":{"vendor/pkg":"^1.0"}}\n' > "$CASE_PROJECT/composer.json"
  printf '{"packages":[]}\n' > "$CASE_PROJECT/composer.lock"
  mkdir -p "$CASE_PROJECT/vendor/composer"
  printf '{"packages":[{"name":"vendor/pkg","version":"1.0.0"}]}\n' \
    > "$CASE_PROJECT/vendor/composer/installed.json"
  run_scan COMPOSER_RC=1 COMPOSER_OUT='' \
    COMPOSER_ERR='No installed packages found. Please run "composer install" before running "audit" or pass "--locked" to audit the lock file.
' \
    COMPOSER_LOCKED_OUT='{"advisories":{}}'
  assert_jq "$FUNCNAME" '
    .ecosystem_audits[] | select(.scanner == "composer-audit")
      | .status == "ok" and .total == 0
        and ((.note // "") | test("composer.lock"))
        and .evidence == "installed"
  ' || return
  pass "$FUNCNAME"
}

case_composer_vendor_dir_config_decides_the_installed_probe() {
  # config.vendor-dir moves the tree composer reads, so it moves the file the
  # evidence probe looks for: a stray default-location vendor/ must not make a
  # genuine pre-build fallback look installed-decided.
  prepare_case "composer-fallback-vendor-dir"
  printf '{"name":"demo/app","config":{"vendor-dir":"lib/deps"},"require":{"vendor/pkg":"^1.0"}}\n' \
    > "$CASE_PROJECT/composer.json"
  printf '{"packages":[]}\n' > "$CASE_PROJECT/composer.lock"
  mkdir -p "$CASE_PROJECT/vendor/composer"
  printf '{"packages":[{"name":"stray/unread","version":"9.9.9"}]}\n' \
    > "$CASE_PROJECT/vendor/composer/installed.json"
  run_scan COMPOSER_RC=1 COMPOSER_OUT='' \
    COMPOSER_ERR='No installed packages found. Please run "composer install" before running "audit" or pass "--locked" to audit the lock file.
' \
    COMPOSER_LOCKED_OUT='{"advisories":{}}'
  assert_jq "$FUNCNAME" '
    .ecosystem_audits[] | select(.scanner == "composer-audit")
      | .status == "ok" and .evidence == "lock"
  ' || return
  pass "$FUNCNAME"
}

case_composer_refusal_without_a_lock_stays_an_error() {
  # No installed tree AND no lock: there is nothing to audit from, and that is
  # missing coverage, not a clean project.
  prepare_case "composer-no-lock-refusal"
  printf '{"name":"demo/app","require":{"vendor/pkg":"^1.0"}}\n' > "$CASE_PROJECT/composer.json"
  local argv_log="$CASE_DIR/composer.argv"
  run_scan COMPOSER_ARGV_LOG="$argv_log" COMPOSER_RC=1 COMPOSER_OUT='' \
    COMPOSER_ERR='No installed packages found. Please run "composer install" before running "audit" or pass "--locked" to audit the lock file.
'
  assert_jq "$FUNCNAME" '
    .ecosystem_audits[] | select(.scanner == "composer-audit")
      | .status == "error" and ((.note // "") | test("failed"))
  ' || return
  [[ "$(wc -l < "$argv_log")" -eq 1 ]] || {
    printf 'expected one composer call with no lock, got:\n%s\n' "$(cat "$argv_log")" >&2
    fail "$FUNCNAME"; return
  }
  pass "$FUNCNAME"
}

case_composer_no_packages_is_a_clean_result_not_an_error() {
  # A composer.json declaring no dependencies: exit 0, empty stdout, the reason
  # on stderr. That is a complete answer — zero advisories because there is
  # nothing to audit — and reading it as "output validation failed" turned
  # dependency-free projects into lost coverage. Mirrors the osv-scanner
  # "No package sources found" benign zero.
  prepare_case "composer-no-packages"
  printf '{"name":"demo/app"}\n' > "$CASE_PROJECT/composer.json"
  run_scan COMPOSER_OUT='' COMPOSER_ERR='No packages - skipping audit.
'
  assert_jq "$FUNCNAME" '
    (.ecosystem_audits[] | select(.scanner == "composer-audit")
      | .status == "ok" and .total == 0 and .critical == 0
        and ((.note // "") | test("no packages"))
        and .evidence == "none")
    and .audit_totals.critical == 0
    and .verdict == "GO"
  ' || return
  pass "$FUNCNAME"
}

case_ecosystem_audits_carry_the_root_they_ran_in() {
  # A monorepo runs the same scanner once per package. Without the root the
  # report reads as one scanner reported N times: on the project that motivated
  # this, "composer-audit 23 (...)" printed ten times over, joined by
  # semicolons, with no way to tell which package any of them described.
  prepare_case "eco-roots"
  mkdir -p "$CASE_PROJECT/packages/one" "$CASE_PROJECT/packages/two"
  printf '{"name":"demo/root"}\n' > "$CASE_PROJECT/composer.json"
  printf '{"packages":[]}\n' > "$CASE_PROJECT/composer.lock"
  printf '{"name":"demo/one"}\n' > "$CASE_PROJECT/packages/one/composer.json"
  printf '{"packages":[]}\n' > "$CASE_PROJECT/packages/one/composer.lock"
  printf '{"name":"demo/two"}\n' > "$CASE_PROJECT/packages/two/composer.json"
  printf '{"packages":[]}\n' > "$CASE_PROJECT/packages/two/composer.lock"
  run_scan COMPOSER_RC=2 COMPOSER_OUT='{"advisories":{"vendor/pkg":[{"advisoryId":"PKSA-1","severity":"high"}]}}'
  assert_jq "$FUNCNAME" '
    ([.ecosystem_audits[] | select(.scanner == "composer-audit") | .root] | sort)
      == [".", "packages/one", "packages/two"]
  ' || return
  assert_jq "$FUNCNAME" '
    ([.audit_totals.ecosystem[] | select(.scanner == "composer-audit") | .root] | sort)
      == [".", "packages/one", "packages/two"]
  ' || return

  # The CVE-block one-liner names the scanner ONCE with the counts summed, and
  # says how many roots it ran in.
  local summary="$CASE_DIR/summary.txt"
  SAFE_AUDIT_CONFIG_DIR="$CASE_DIR/audit-config" \
  SAFE_AUDIT_DATA_DIR="$CASE_DIR/audit-data" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
  RESULT_PATH="$RESULT" \
    bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; render_scan_summary "$RESULT_PATH"' > "$summary" 2>/dev/null || true
  local one_liner
  one_liner="$(grep 'ECOSYSTEM AUDITS: ' "$summary" || true)"
  [[ "$(grep -c 'composer-audit' <<<"$one_liner")" -eq 1 ]] || {
    printf 'one-liner repeated the scanner: %s\n' "$one_liner" >&2
    fail "$FUNCNAME"; return
  }
  grep -qF 'composer-audit 3 (critical 0, high 3,' <<<"$one_liner" || {
    printf 'one-liner did not sum counts across roots: %s\n' "$one_liner" >&2
    fail "$FUNCNAME"; return
  }
  grep -qF 'across 3 roots' <<<"$one_liner" || {
    printf 'one-liner did not name the root count: %s\n' "$one_liner" >&2
    fail "$FUNCNAME"; return
  }
  # The detail block prefixes the root, and the target itself stays unlabeled.
  grep -qF '  composer-audit [packages/one]: 1 advisories' "$summary" || {
    printf 'detail block missed the root prefix:\n%s\n' "$(cat "$summary")" >&2
    fail "$FUNCNAME"; return
  }
  grep -qE '^  composer-audit: 1 advisories' "$summary" || {
    printf 'detail block labeled the target itself:\n%s\n' "$(cat "$summary")" >&2
    fail "$FUNCNAME"; return
  }
  pass "$FUNCNAME"
}

case_ecosystem_collection_preserves_distinct_roots_and_rejects_missing_rows() {
  prepare_case "distinct-roots"
  # Both labels used to produce the same temporary filename.
  local label
  for label in packages/one packages_one; do
    mkdir -p "$CASE_PROJECT/$label"
    echo '{}' > "$CASE_PROJECT/$label/package.json"
    echo '{}' > "$CASE_PROJECT/$label/package-lock.json"
  done
  run_scan NPM_RC=1 NPM_OUT='{"metadata":{"vulnerabilities":{"high":-1}}}'
  assert_jq "$FUNCNAME" '
    [.ecosystem_audits[] | select(.scanner=="npm-audit" and .status=="error") | .root] | sort == ["packages/one","packages_one"]
  ' || return

  # Exercise the actual standalone SSH script with the same colliding paths.
  SAFE_TEST_AUDIT="$SAFE_AUDIT" bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; remote_scan_helper_script' > "$CASE_DIR/helper.sh"
  mkdir -p "$CASE_DIR/remote"
  PATH="$MOCKBIN:/usr/bin:/bin" NPM_OUT='{"metadata":{"vulnerabilities":{}}}' \
    bash "$CASE_DIR/helper.sh" "$CASE_PROJECT" "$MOCKBIN" | tar -C "$CASE_DIR/remote" -xz || { fail "$FUNCNAME (helper)"; return; }
  jq -e '[.[] | select(.scanner=="npm-audit" and .status=="ok") | .root] | sort == ["packages/one","packages_one"]' \
    "$CASE_DIR/remote/ecosystem-audits.json" >/dev/null || { fail "$FUNCNAME (remote labels)"; return; }

  local rc=0
  (
    export SAFE_AUDIT_CONFIG_DIR="$CASE_DIR/audit-config" SAFE_AUDIT_DATA_DIR="$CASE_DIR/audit-data"
    set -- --version
    # shellcheck source=/dev/null
    source "$SAFE_AUDIT" >/dev/null
    CURRENT_PROJECT_ROOTS=("$CASE_PROJECT/packages/one" "$CASE_PROJECT/packages_one")
    run_project_ecosystem_audits() {
      if [[ "$3" == packages_one ]]; then return 0; fi
      printf '[]\n'
    }
    collect_project_ecosystem_audits "$CASE_PROJECT" "$CASE_DIR" "$CASE_DIR/rows" test
  ) 2>"$CASE_DIR/collection.err" || rc=$?
  [[ "$rc" != 0 && ! -s "$CASE_DIR/rows" ]] && grep -q 'cannot assemble ecosystem audits' "$CASE_DIR/collection.err" || {
    fail "$FUNCNAME (missing root)"
    return
  }
  pass "$FUNCNAME"
}


case_local_and_remote_normalizers_stay_identical() {
  # Run both implementations on identical native outputs. The SSH payload
  # must still work on a machine without a local installation of safe-core.
  prepare_case "remote-parity"
  local rc
  set +e
  (
    set -euo pipefail
    export SAFE_AUDIT_CONFIG_DIR="$CASE_DIR/audit-config" SAFE_AUDIT_DATA_DIR="$CASE_DIR/audit-data"
    set -- --version
    # shellcheck source=/dev/null
    source "$SAFE_AUDIT" >/dev/null
    touch "$CASE_PROJECT"/{package-lock.json,Cargo.lock,requirements.txt,requirements-dev.txt}
    safe_tool_present() { return 0; }
    npm() {
      if [[ "$sample" == broken ]]; then printf 'failure\n' >&2; return 2; fi
      printf '%s\n' '{"metadata":{"vulnerabilities":{"critical":2,"moderate":1,"info":1}}}'
      return 1
    }
    composer() {
      if [[ "$sample" == broken ]]; then printf 'No packages - skipping audit.\n' >&2; return 0; fi
      printf '%s\n' '{"advisories":{"demo/test":[{"severity":"HIGH"},{}]}}'
      return 1
    }
    cargo() {
      printf '%s\n' '{"vulnerabilities":{"list":[{"advisory":{"cvss":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},{"advisory":{"severity":"Low"}}]}}'
      return 1
    }
    pip-audit() {
      if [[ "$sample" == broken && "$2" == *-dev.txt ]]; then return 2; fi
      printf '%s\n' '[{"name":"demo","version":"1","vulns":[{"id":"A","severity":"moderate"}]}]'
      return 1
    }
    govulncheck() {
      printf '%s\n' '{"config":{}}' '{"finding":{"osv":"A"}}' '{"finding":{"osv":"A"}}'
      if [[ "$sample" == broken ]]; then printf '{'; fi
    }
    parity_records() {
      local prefix="$1" sample runner
      mkdir -p "$prefix"
      for sample in normal broken; do
        for runner in npm_audit composer_audit cargo_audit pip_audit govulncheck; do
          "run_${runner}_dir" "$CASE_PROJECT" "$prefix/$sample-$runner.json"
        done
      done
      jq -sS . "$prefix"/*.json > "$prefix.out"
    }
    # A pip project passed with a trailing slash must keep its basename.
    touch "$CASE_PROJECT/pyproject.toml"
    CASE_PROJECT="$CASE_PROJECT/"
    parity_records "$CASE_DIR/local"
    remote_scan_helper_script | sed -n '/^# --- ecosystem audit normalizers/,/^# --- end ecosystem audit normalizers/p' > "$CASE_DIR/remote.sh"
    [[ -s "$CASE_DIR/remote.sh" ]]
    # shellcheck source=/dev/null
    source "$CASE_DIR/remote.sh"
    CORE_EXE="$CASE_DIR/no-remote-core"
    parity_records "$CASE_DIR/remote"
    diff -u "$CASE_DIR/local.out" "$CASE_DIR/remote.out"
  )
  rc=$?
  set -e
  [[ "$rc" == 0 ]] || { fail "$FUNCNAME"; return; }
  pass "$FUNCNAME"
}

case_npm_workspace_members_covered_by_root_lockfile() {
  prepare_case "ws-covered"
  mkdir -p "$CASE_PROJECT/packages/ui" "$CASE_PROJECT/packages/web"
  printf '{"name":"ws","version":"1.0.0","workspaces":["packages/*"]}\n' > "$CASE_PROJECT/package.json"
  printf '{"name":"@ws/ui","version":"1.0.0","dependencies":{"kept":"^1.0.0"}}\n' > "$CASE_PROJECT/packages/ui/package.json"
  printf '{"name":"@ws/web","version":"1.0.0","devDependencies":{"tool":"^2.0.0"}}\n' > "$CASE_PROJECT/packages/web/package.json"
  cat > "$CASE_PROJECT/package-lock.json" <<'JSON'
{
  "name": "ws",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "ws", "version": "1.0.0", "workspaces": ["packages/*"]},
    "packages/ui": {"name": "@ws/ui", "version": "1.0.0", "dependencies": {"kept": "^1.0.0"}},
    "node_modules/@ws/ui": {"resolved": "packages/ui", "link": true},
    "packages/web": {"name": "@ws/web", "version": "1.0.0", "devDependencies": {"tool": "^2.0.0"}},
    "node_modules/@ws/web": {"resolved": "packages/web", "link": true},
    "node_modules/kept": {"version": "1.2.0"},
    "node_modules/tool": {"version": "2.1.0"}
  }
}
JSON
  local clean_npm='{"metadata":{"vulnerabilities":{"info":0,"low":0,"moderate":0,"high":0,"critical":0,"total":0}}}'
  run_scan NPM_RC=0 NPM_OUT="$clean_npm"
  assert_jq "$FUNCNAME" '
    .verdict == "GO"
    and (.ecosystem_audits | length) == 3
    and (.ecosystem_audits[] | select(.root == ".") | .status == "ok")
    and (.ecosystem_audits[] | select(.root == "packages/ui")
         | .status == "covered"
           and .covered_by == "."
           and .note == "covered by the workspace root'\''s lockfile")
    and (.ecosystem_audits[] | select(.root == "packages/web")
         | .status == "covered"
           and .covered_by == "."
           and .note == "covered by the workspace root'\''s lockfile")
    and ([.audit_totals.ecosystem[] | .root] == ["."])
  ' || return
  grep -Fq "npm-audit: covered (covered by the workspace root's lockfile) across 2 roots" "$CASE_DIR/scan.out" \
    || { cat "$CASE_DIR/scan.out" >&2; fail "$FUNCNAME: missing grouped covered summary"; return; }
  ! grep -Fq 'unsupported' "$CASE_DIR/scan.out" \
    || { cat "$CASE_DIR/scan.out" >&2; fail "$FUNCNAME: unexpected unsupported in summary"; return; }

  # Nested workspace root inside a multi-repo scan: covered_by names the nested root,
  # while the note stays fixed with no repository path in its prose.
  prepare_case "ws-nested-root"
  mkdir -p "$CASE_PROJECT/apps/mono/packages/ui"
  printf '{"name":"mono","version":"1.0.0","workspaces":["packages/*"]}\n' > "$CASE_PROJECT/apps/mono/package.json"
  printf '{"name":"@mono/ui","version":"1.0.0"}\n' > "$CASE_PROJECT/apps/mono/packages/ui/package.json"
  cat > "$CASE_PROJECT/apps/mono/package-lock.json" <<'JSON'
{"lockfileVersion":2,"packages":{"":{"name":"mono"},"packages/ui":{"name":"@mono/ui"},"node_modules/@mono/ui":{"resolved":"packages/ui","link":true}}}
JSON
  run_scan NPM_RC=0 NPM_OUT="$clean_npm"
  assert_jq "$FUNCNAME (nested root)" '
    (.ecosystem_audits[] | select(.root == "apps/mono/packages/ui")
      | .status == "covered"
        and .covered_by == "apps/mono"
        and .note == "covered by the workspace root'\''s lockfile")
  ' || return

  # Out-of-scope package managers (pnpm, yarn, bun workspaces) keep unsupported rows.
  local pm lf
  for pm in "pnpm:pnpm-lock.yaml:lockfileVersion: '9.0'" "yarn:yarn.lock:# yarn lockfile v1" "bun:bun.lock:{\"lockfileVersion\":1,\"packages\":{}}"; do
    local p_name="${pm%%:*}" rest="${pm#*:}"
    lf="${rest%%:*}"
    local lf_body="${rest#*:}"
    prepare_case "ws-other-$p_name"
    mkdir -p "$CASE_PROJECT/packages/ui"
    printf '{"name":"ws","version":"1.0.0","workspaces":["packages/*"]}\n' > "$CASE_PROJECT/package.json"
    printf '%s\n' "$lf_body" > "$CASE_PROJECT/$lf"
    printf '{"name":"ui","version":"1.0.0"}\n' > "$CASE_PROJECT/packages/ui/package.json"
    run_scan NPM_RC=0 NPM_OUT="$clean_npm"
    assert_jq "$FUNCNAME ($p_name)" '
      (.ecosystem_audits[] | select(.root == "packages/ui")
        | .status == "unsupported" and ((.note // "") | test("no lockfile")))
    ' || return
  done
  pass "$FUNCNAME"
}

case_npm_workspace_non_members_and_boundaries_stay_unsupported() {
  local clean_npm='{"metadata":{"vulnerabilities":{"info":0,"low":0,"moderate":0,"high":0,"critical":0,"total":0}}}'
  prepare_case "ws-boundaries"
  mkdir -p \
    "$CASE_PROJECT/packages/ui" \
    "$CASE_PROJECT/packages/ui-extra" \
    "$CASE_PROJECT/packages/UI" \
    "$CASE_PROJECT/packages/newpkg" \
    "$CASE_PROJECT/packages/nolink" \
    "$CASE_PROJECT/packages/noentry" \
    "$CASE_PROJECT/packages/fakelink" \
    "$CASE_PROJECT/examples/solo"
  printf '{"name":"ws","version":"1.0.0","workspaces":["packages/*"]}\n' > "$CASE_PROJECT/package.json"
  printf '{"name":"ui","version":"1.0.0"}\n' > "$CASE_PROJECT/packages/ui/package.json"
  printf '{"name":"ui-extra","version":"1.0.0"}\n' > "$CASE_PROJECT/packages/ui-extra/package.json"
  printf '{"name":"UI","version":"1.0.0"}\n' > "$CASE_PROJECT/packages/UI/package.json"
  printf '{"name":"newpkg","version":"1.0.0"}\n' > "$CASE_PROJECT/packages/newpkg/package.json"
  printf '{"name":"nolink","version":"1.0.0"}\n' > "$CASE_PROJECT/packages/nolink/package.json"
  printf '{"name":"noentry","version":"1.0.0"}\n' > "$CASE_PROJECT/packages/noentry/package.json"
  printf '{"name":"fakelink","version":"1.0.0"}\n' > "$CASE_PROJECT/packages/fakelink/package.json"
  printf '{"name":"solo","version":"1.0.0"}\n' > "$CASE_PROJECT/examples/solo/package.json"
  cat > "$CASE_PROJECT/package-lock.json" <<'JSON'
{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "ws"},
    "packages/ui": {"name": "ui", "version": "1.0.0"},
    "node_modules/ui": {"resolved": "packages/ui", "link": true},
    "packages/nolink": {"name": "nolink", "version": "1.0.0"},
    "node_modules/noentry": {"resolved": "packages/noentry", "link": true},
    "packages/fakelink": {"name": "fakelink", "version": "1.0.0"},
    "node_modules/fakelink": {"resolved": "packages/fakelink", "version": "1.0.0"}
  }
}
JSON
  run_scan NPM_RC=0 NPM_OUT="$clean_npm"
  assert_jq "$FUNCNAME" '
    (.ecosystem_audits[] | select(.root == "packages/ui") | .status == "covered")
    and (.ecosystem_audits[] | select(.root == "examples/solo") | .status == "unsupported" and .note == "no lockfile: these npm dependencies are not audited")
    and (.ecosystem_audits[] | select(.root == "packages/ui-extra") | .status == "unsupported" and .note == "no lockfile: these npm dependencies are not audited")
    and (.ecosystem_audits[] | select(.root == "packages/UI") | .status == "unsupported" and .note == "no lockfile: these npm dependencies are not audited")
    and (.ecosystem_audits[] | select(.root == "packages/newpkg") | .status == "unsupported" and .note == "no lockfile: these npm dependencies are not audited")
    and (.ecosystem_audits[] | select(.root == "packages/nolink") | .status == "unsupported" and .note == "no lockfile: these npm dependencies are not audited")
    and (.ecosystem_audits[] | select(.root == "packages/noentry") | .status == "unsupported" and .note == "no lockfile: these npm dependencies are not audited")
    and (.ecosystem_audits[] | select(.root == "packages/fakelink") | .status == "unsupported" and .note == "no lockfile: these npm dependencies are not audited")
  ' || return

  # A scan of a directory BELOW the workspace root (the members' parent) never reads the root's lockfile above it.
  set +e
  (
    cd "$CASE_PROJECT/packages" || exit 99
    env HOME="$CASE_DIR/home" PATH="$MOCKBIN:/usr/bin:/bin" \
      SAFE_AUDIT_CONFIG_DIR="$CASE_DIR/audit-config" \
      SAFE_AUDIT_DATA_DIR="$CASE_DIR/audit-data" \
      SAFE_AUDIT_SCAN_NO_CACHE=1 NPM_RC=0 NPM_OUT="$clean_npm" \
      "$SAFE_AUDIT" repo-audit . --deps-only --result-out "$RESULT"
  ) > "$CASE_DIR/scan-below.out" 2>&1
  set -e
  assert_jq "$FUNCNAME (scan below the root)" '
    (.ecosystem_audits | length) > 0
    and ([.ecosystem_audits[] | select(.status == "covered")] | length) == 0
    and (.ecosystem_audits[] | select(.root == "ui") | .status == "unsupported" and .note == "no lockfile: these npm dependencies are not audited")
  ' || return

  # Scanning a member alone never reads above the scan target.
  set +e
  (
    cd "$CASE_PROJECT/packages/ui" || exit 99
    env HOME="$CASE_DIR/home" PATH="$MOCKBIN:/usr/bin:/bin" \
      SAFE_AUDIT_CONFIG_DIR="$CASE_DIR/audit-config" \
      SAFE_AUDIT_DATA_DIR="$CASE_DIR/audit-data" \
      SAFE_AUDIT_SCAN_NO_CACHE=1 NPM_RC=0 NPM_OUT="$clean_npm" \
      "$SAFE_AUDIT" repo-audit . --deps-only --result-out "$RESULT"
  ) > "$CASE_DIR/scan-alone.out" 2>&1
  set -e
  assert_jq "$FUNCNAME (member alone)" '
    .verdict == "WARN"
    and (.ecosystem_audits[] | select(.root == ".") | .status == "unsupported" and .note == "no lockfile: these npm dependencies are not audited")
  ' || return

  # Lockfile v1 does not cover workspace members.
  prepare_case "ws-v1"
  mkdir -p "$CASE_PROJECT/packages/ui"
  printf '{"name":"ws"}\n' > "$CASE_PROJECT/package.json"
  printf '{"name":"ui"}\n' > "$CASE_PROJECT/packages/ui/package.json"
  printf '{"lockfileVersion":1,"packages":{"":{},"packages/ui":{"name":"ui"},"node_modules/ui":{"resolved":"packages/ui","link":true}}}\n' > "$CASE_PROJECT/package-lock.json"
  run_scan NPM_RC=0 NPM_OUT="$clean_npm"
  assert_jq "$FUNCNAME (v1 lockfile)" '
    (.ecosystem_audits[] | select(.root == "packages/ui") | .status == "unsupported")
  ' || return

  # Symlinked root lockfile does not cover workspace members.
  prepare_case "ws-symlink-lock"
  mkdir -p "$CASE_PROJECT/packages/ui"
  printf '{"name":"ws"}\n' > "$CASE_PROJECT/package.json"
  printf '{"name":"ui"}\n' > "$CASE_PROJECT/packages/ui/package.json"
  printf '{"lockfileVersion":3,"packages":{"":{},"packages/ui":{"name":"ui"},"node_modules/ui":{"resolved":"packages/ui","link":true}}}\n' > "$CASE_DIR/real-lock.json"
  ln -s "$CASE_DIR/real-lock.json" "$CASE_PROJECT/package-lock.json"
  run_scan NPM_RC=0 NPM_OUT="$clean_npm"
  assert_jq "$FUNCNAME (symlink lockfile)" '
    (.ecosystem_audits[] | select(.root == "packages/ui") | .status == "unsupported")
  ' || return

  pass "$FUNCNAME"
}

case_npm_workspace_manifest_ahead_of_lockfile_stays_gap() {
  local clean_npm='{"metadata":{"vulnerabilities":{"info":0,"low":0,"moderate":0,"high":0,"critical":0,"total":0}}}'
  prepare_case "ws-ahead"
  mkdir -p "$CASE_PROJECT/packages/added" "$CASE_PROJECT/packages/bumped" "$CASE_PROJECT/packages/devadded" "$CASE_PROJECT/packages/optdedup"
  printf '{"name":"ws","workspaces":["packages/*"]}\n' > "$CASE_PROJECT/package.json"
  printf '{"name":"added","dependencies":{"a":"^1.0.0","newdep":"^3.0.0"}}\n' > "$CASE_PROJECT/packages/added/package.json"
  printf '{"name":"bumped","dependencies":{"a":"^2.0.0"}}\n' > "$CASE_PROJECT/packages/bumped/package.json"
  printf '{"name":"devadded","devDependencies":{"lint":"^1.0.0"}}\n' > "$CASE_PROJECT/packages/devadded/package.json"
  printf '{"name":"optdedup","dependencies":{"opt":"^1.0.0"},"optionalDependencies":{"opt":"^1.0.0"}}\n' > "$CASE_PROJECT/packages/optdedup/package.json"
  cat > "$CASE_PROJECT/package-lock.json" <<'JSON'
{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "ws"},
    "packages/added": {"name": "added", "dependencies": {"a": "^1.0.0"}},
    "node_modules/added": {"resolved": "packages/added", "link": true},
    "packages/bumped": {"name": "bumped", "dependencies": {"a": "^1.0.0"}},
    "node_modules/bumped": {"resolved": "packages/bumped", "link": true},
    "packages/devadded": {"name": "devadded"},
    "node_modules/devadded": {"resolved": "packages/devadded", "link": true},
    "packages/optdedup": {"name": "optdedup", "optionalDependencies": {"opt": "^1.0.0"}},
    "node_modules/optdedup": {"resolved": "packages/optdedup", "link": true},
    "node_modules/opt": {"version": "1.0.0"}
  }
}
JSON
  run_scan NPM_RC=0 NPM_OUT="$clean_npm"
  assert_jq "$FUNCNAME" '
    (.ecosystem_audits[] | select(.root == "packages/added")
      | .status == "unsupported"
        and .note == "workspace member manifest out of step with the workspace root'\''s lockfile: these npm dependencies are not audited")
    and (.ecosystem_audits[] | select(.root == "packages/bumped")
      | .status == "unsupported"
        and .note == "workspace member manifest out of step with the workspace root'\''s lockfile: these npm dependencies are not audited")
    and (.ecosystem_audits[] | select(.root == "packages/devadded")
      | .status == "unsupported"
        and .note == "workspace member manifest out of step with the workspace root'\''s lockfile: these npm dependencies are not audited")
    and (.ecosystem_audits[] | select(.root == "packages/optdedup")
      | .status == "covered" and .covered_by == ".")
  ' || return
  pass "$FUNCNAME"
}

case_npm_workspace_unresolved_dependency_stays_gap() {
  # The review's reproduction: the member's spec and its lockfile entry agree, and no record says which version it is.
  prepare_case "ws-unresolved"
  local clean_npm='{"metadata":{"vulnerabilities":{"info":0,"low":0,"moderate":0,"high":0,"critical":0,"total":0}}}'
  mkdir -p "$CASE_PROJECT/packages/ui" "$CASE_PROJECT/packages/web"
  printf '{"name":"ws","workspaces":["packages/*"]}\n' > "$CASE_PROJECT/package.json"
  printf '{"name":"ui","dependencies":{"missing":"^1.0.0"}}\n' > "$CASE_PROJECT/packages/ui/package.json"
  printf '{"name":"web","dependencies":{"present":"^1.0.0"}}\n' > "$CASE_PROJECT/packages/web/package.json"
  cat > "$CASE_PROJECT/package-lock.json" <<'JSON'
{"lockfileVersion":3,"packages":{"":{"name":"ws"},
 "packages/ui":{"name":"ui","dependencies":{"missing":"^1.0.0"}},"node_modules/ui":{"resolved":"packages/ui","link":true},
 "packages/web":{"name":"web","dependencies":{"present":"^1.0.0"}},"node_modules/web":{"resolved":"packages/web","link":true},
 "node_modules/present":{"version":"1.3.0"}}}
JSON
  run_scan NPM_RC=0 NPM_OUT="$clean_npm"
  assert_jq "$FUNCNAME" '
    (.ecosystem_audits[] | select(.root == "packages/ui")
      | .status == "unsupported"
        and .note == "workspace member declares a dependency the workspace root'\''s lockfile does not resolve: these npm dependencies are not audited")
    and (.ecosystem_audits[] | select(.root == "packages/web") | .status == "covered")
  ' || return
  pass "$FUNCNAME"
}

case_npm_workspace_root_configuration_selecting_workspaces_stays_gap() {
  # Review round 2: a project .npmrc that names workspaces makes the root's audit read the selected ones only. The root's row is `ok` and no
  # member is `covered`; the same tree with a configuration that names none is covered, so the configuration is the only difference.
  prepare_case "ws-root-selects"
  local clean_npm='{"metadata":{"vulnerabilities":{"info":0,"low":0,"moderate":0,"high":0,"critical":0,"total":0}}}'
  mkdir -p "$CASE_PROJECT/packages/ui" "$CASE_PROJECT/packages/web"
  printf '{"name":"ws","workspaces":["packages/*"]}\n' > "$CASE_PROJECT/package.json"
  printf '{"name":"ui","dependencies":{"x":"^1.0.0"}}\n' > "$CASE_PROJECT/packages/ui/package.json"
  printf '{"name":"web","dependencies":{"only-web":"^1.0.0"}}\n' > "$CASE_PROJECT/packages/web/package.json"
  cat > "$CASE_PROJECT/package-lock.json" <<'JSON'
{"lockfileVersion":3,"packages":{"":{"name":"ws"},
 "packages/ui":{"name":"ui","dependencies":{"x":"^1.0.0"}},"node_modules/ui":{"resolved":"packages/ui","link":true},
 "packages/web":{"name":"web","dependencies":{"only-web":"^1.0.0"}},"node_modules/web":{"resolved":"packages/web","link":true},
 "node_modules/x":{"version":"1.2.0"},"node_modules/only-web":{"version":"1.3.0"}}}
JSON
  printf 'save-exact=true\nworkspace=ui\n' > "$CASE_PROJECT/.npmrc"
  run_scan NPM_RC=0 NPM_OUT="$clean_npm"
  assert_jq "$FUNCNAME (a configuration that names a workspace)" '
    ([.ecosystem_audits[] | select(.root == "." and .scanner == "npm-audit" and .status == "ok")] | length) == 1
    and ([.ecosystem_audits[] | select(.root == "packages/ui" or .root == "packages/web")
          | select(.status == "unsupported"
                   and .note == "workspace root npm configuration may select workspaces, so its audit may not read this member: these npm dependencies are not audited"
                   and (has("covered_by") | not))] | length) == 2
  ' || return
  printf 'save-exact=true\n' > "$CASE_PROJECT/.npmrc"
  run_scan NPM_RC=0 NPM_OUT="$clean_npm"
  assert_jq "$FUNCNAME (a configuration that names none)" '
    ([.ecosystem_audits[] | select(.root == "packages/ui" or .root == "packages/web") | select(.status == "covered")] | length) == 2
  ' || return
  pass "$FUNCNAME"
}

case_npm_workspace_root_not_ok_leaves_members_uncovered() {
  prepare_case "ws-root-error"
  mkdir -p "$CASE_PROJECT/packages/ui"
  printf '{"name":"ws","workspaces":["packages/*"]}\n' > "$CASE_PROJECT/package.json"
  printf '{"name":"ui","version":"1.0.0"}\n' > "$CASE_PROJECT/packages/ui/package.json"
  printf '{"lockfileVersion":3,"packages":{"":{"name":"ws"},"packages/ui":{"name":"ui","version":"1.0.0"},"node_modules/ui":{"resolved":"packages/ui","link":true}}}\n' > "$CASE_PROJECT/package-lock.json"

  # 1. Root npm audit returns error -> member stays unsupported with root-not-ok note.
  run_scan NPM_RC=1 NPM_OUT=''
  assert_jq "$FUNCNAME (root error)" '
    (.ecosystem_audits[] | select(.root == ".") | .status == "error")
    and (.ecosystem_audits[] | select(.root == "packages/ui")
      | .status == "unsupported"
        and .note == "workspace root npm-audit did not produce an ok result: these npm dependencies are not audited")
  ' || return

  # 2. npm unavailable -> both root and member stay skipped (never covered).
  set +e
  (
    cd "$CASE_PROJECT" || exit 99
    local no_npm="$CASE_DIR/no-npm-bin"
    mkdir -p "$no_npm"
    cp "$MOCKBIN/osv-scanner" "$MOCKBIN/grype" "$MOCKBIN/syft" "$no_npm/"
    local no_npm_audit
    no_npm_audit="$(safe_test_front "$(safe_test_layout "$ROOT" "$CASE_DIR/no-npm-layout" --tools-dir "$no_npm" --probe-dir "$no_npm" --seam SAFE_AUDIT_SCAN_NO_CACHE)")/safe-audit"
    env HOME="$CASE_DIR/home" PATH="$no_npm:/usr/bin:/bin" \
      SAFE_AUDIT_CONFIG_DIR="$CASE_DIR/audit-config" \
      SAFE_AUDIT_DATA_DIR="$CASE_DIR/audit-data" \
      SAFE_AUDIT_SCAN_NO_CACHE=1 \
      "$no_npm_audit" repo-audit . --deps-only --allow-missing-tools --result-out "$RESULT"
  ) > "$CASE_DIR/scan-nonpm.out" 2>&1
  set -e
  assert_jq "$FUNCNAME (npm unavailable)" '
    (.ecosystem_audits[] | select(.root == ".") | .status == "skipped")
    and (.ecosystem_audits[] | select(.root == "packages/ui") | .status == "skipped")
  ' || return

  # 3. Root .safe-audit disables npm while member enables it -> root has no npm-audit row, member stays unsupported.
  prepare_case "ws-root-disabled"
  mkdir -p "$CASE_PROJECT/packages/ui"
  printf '{"name":"ws","workspaces":["packages/*"]}\n' > "$CASE_PROJECT/package.json"
  printf 'ecosystems:\n  npm: false\n' > "$CASE_PROJECT/.safe-audit"
  printf '{"name":"ui","version":"1.0.0"}\n' > "$CASE_PROJECT/packages/ui/package.json"
  printf 'ecosystems:\n  npm: true\n' > "$CASE_PROJECT/packages/ui/.safe-audit"
  printf '{"lockfileVersion":3,"packages":{"":{"name":"ws"},"packages/ui":{"name":"ui","version":"1.0.0"},"node_modules/ui":{"resolved":"packages/ui","link":true}}}\n' > "$CASE_PROJECT/package-lock.json"
  local clean_npm='{"metadata":{"vulnerabilities":{"info":0,"low":0,"moderate":0,"high":0,"critical":0,"total":0}}}'
  run_scan NPM_RC=0 NPM_OUT="$clean_npm"
  assert_jq "$FUNCNAME (root npm disabled)" '
    ([.ecosystem_audits[] | select(.root == "." and .scanner == "npm-audit")] | length) == 0
    and (.ecosystem_audits[] | select(.root == "packages/ui")
      | .status == "unsupported"
        and .note == "workspace root npm-audit did not produce an ok result: these npm dependencies are not audited")
  ' || return
  pass "$FUNCNAME"
}

case_npm_workspace_membership_and_comparison_table() {
  prepare_case "ws-table"
  # Run the comparison table through the same file reader as a real scan.
  local tbl_rc=0
  (
    set -euo pipefail
    export SAFE_AUDIT_CONFIG_DIR="$CASE_DIR/audit-config" SAFE_AUDIT_DATA_DIR="$CASE_DIR/audit-data"
    set -- --version
    # shellcheck source=/dev/null
    source "$SAFE_AUDIT" >/dev/null
    local d="$CASE_DIR/tbl"
    mkdir -p "$d"
    workspace_decision() {
      local base="$1" rel="$2" status=error
      [[ "$3" != true ]] || status=ok
      jq -cn --arg status "$status" --arg rel "$rel" '
        [{scanner:"npm-audit",root:".",status:$status},{scanner:"npm-audit",root:$rel,status:"unsupported"}]' \
        | "$CORE_EXE" audit-workspaces "$base" 1 \
        | jq -er '.[1] | if .status=="covered" then "covered"
            elif .note == null then "not_member"
            elif (.note|startswith("workspace member manifest")) then "out_of_step"
            elif (.note|startswith("workspace member declares")) then "unresolved"
            elif (.note|startswith("workspace root npm configuration")) then "root_selects"
            elif (.note|startswith("workspace root npm-audit")) then "root_not_ok"
            else error("unexpected workspace decision") end'
    }
    check_row() {
      local label="$1" lock_json="$2" rel="$3" man_json="$4" root_ok="$5" want="$6" scope_ok="${7:-true}"
      mkdir -p "$d/$rel"
      printf '%s\n' "$lock_json" > "$d/package-lock.json"
      printf '%s\n' "$man_json" > "$d/$rel/package.json"
      if [[ "$scope_ok" == false ]]; then echo workspace=a > "$d/.npmrc"; else rm -f "$d/.npmrc"; fi
      local got
      got="$(workspace_decision "$d" "$rel" "$root_ok")" || exit 1
      if [[ "$got" != "$want" ]]; then
        printf 'table case %s: got %s, want %s\n' "$label" "$got" "$want" >&2
        exit 1
      fi
    }
    local base_lock='{"lockfileVersion":3,"packages":{"":{},"packages/ui":{"name":"@ws/ui","dependencies":{"a":"^1.0.0"},"devDependencies":{"d":"1.0.0"},"optionalDependencies":{"o":"2.0.0"},"peerDependencies":{"p":"^3.0.0"},"bundleDependencies":["a"]},"node_modules/@ws/ui":{"resolved":"packages/ui","link":true},"node_modules/a":{"version":"1.0.0"},"node_modules/d":{"version":"1.0.0"},"node_modules/o":{"version":"2.0.0"},"node_modules/p":{"version":"3.0.0"}}}'
    local v2_lock='{"lockfileVersion":2,"packages":{"":{},"packages/ui":{"name":"@ws/ui","dependencies":{"a":"^1.0.0"}},"node_modules/@ws/ui":{"resolved":"packages/ui","link":true},"node_modules/a":{"version":"1.0.0"}}}'
    local v1_lock='{"lockfileVersion":1,"packages":{"":{},"packages/ui":{"name":"@ws/ui"},"node_modules/@ws/ui":{"resolved":"packages/ui","link":true}}}'
    local link_to_link='{"lockfileVersion":3,"packages":{"":{},"packages/ui":{"link":true,"resolved":"other"},"node_modules/@ws/ui":{"resolved":"packages/ui","link":true}}}'
    local no_link='{"lockfileVersion":3,"packages":{"":{},"packages/ui":{"name":"@ws/ui"}}}'
    local no_entry='{"lockfileVersion":3,"packages":{"":{},"node_modules/@ws/ui":{"resolved":"packages/ui","link":true}}}'

    check_row "v3-exact" "$base_lock" "packages/ui" '{"name":"@ws/ui","dependencies":{"a":"^1.0.0"},"devDependencies":{"d":"1.0.0"},"optionalDependencies":{"o":"2.0.0"},"peerDependencies":{"p":"^3.0.0"},"bundleDependencies":["a"]}' true covered
    check_row "v2-exact" "$v2_lock" "packages/ui" '{"name":"@ws/ui","dependencies":{"a":"^1.0.0"}}' true covered
    check_row "v3-empty-deps" "$base_lock" "packages/ui" '{"name":"@ws/ui","dependencies":{}}' true covered
    check_row "v3-opt-dedup" "$base_lock" "packages/ui" '{"name":"@ws/ui","dependencies":{"o":"2.0.0"},"optionalDependencies":{"o":"2.0.0"}}' true covered
    check_row "v3-bundled-ok" "$base_lock" "packages/ui" '{"name":"@ws/ui","bundledDependencies":["a"]}' true covered
    check_row "v1-rejected" "$v1_lock" "packages/ui" '{"name":"@ws/ui"}' true not_member
    check_row "bad-lock-json" '{bad' "packages/ui" '{"name":"@ws/ui"}' true not_member
    check_row "link-to-link" "$link_to_link" "packages/ui" '{"name":"@ws/ui"}' true not_member
    check_row "missing-link" "$no_link" "packages/ui" '{"name":"@ws/ui"}' true not_member
    check_row "link-without-link-flag" '{"lockfileVersion":3,"packages":{"":{},"packages/ui":{"name":"@ws/ui"},"node_modules/@ws/ui":{"resolved":"packages/ui","version":"1.0.0"}}}' "packages/ui" '{"name":"@ws/ui"}' true not_member
    check_row "missing-entry" "$no_entry" "packages/ui" '{"name":"@ws/ui"}' true not_member
    check_row "prefix-mismatch" "$base_lock" "packages/ui-2" '{"name":"@ws/ui"}' true not_member
    check_row "case-mismatch" "$base_lock" "packages/UI" '{"name":"@ws/ui"}' true not_member
    check_row "dep-added" "$base_lock" "packages/ui" '{"name":"@ws/ui","dependencies":{"a":"^1.0.0","extra":"1.0.0"}}' true out_of_step
    check_row "dep-spec-changed" "$base_lock" "packages/ui" '{"name":"@ws/ui","dependencies":{"a":"^2.0.0"}}' true out_of_step
    check_row "devdep-missing" "$base_lock" "packages/ui" '{"name":"@ws/ui","devDependencies":{"d":"2.0.0"}}' true out_of_step
    check_row "optdep-missing" "$base_lock" "packages/ui" '{"name":"@ws/ui","optionalDependencies":{"o":"3.0.0"}}' true out_of_step
    check_row "peerdep-missing" "$base_lock" "packages/ui" '{"name":"@ws/ui","peerDependencies":{"p":"^4.0.0"}}' true out_of_step
    check_row "bundled-missing" "$base_lock" "packages/ui" '{"name":"@ws/ui","bundleDependencies":["missing"]}' true out_of_step
    check_row "name-mismatch" "$base_lock" "packages/ui" '{"name":"other"}' true out_of_step
    check_row "bad-manifest" "$base_lock" "packages/ui" '{bad' true out_of_step
    check_row "root-not-ok" "$base_lock" "packages/ui" '{"name":"@ws/ui","dependencies":{"a":"^1.0.0"}}' false root_not_ok

    # Change G: a resolved record for every declared dependency, found as Node resolves, the first candidate deciding
    lock_of() { printf '{"lockfileVersion":3,"packages":{"":{},"packages/ui":%s,"node_modules/@ws/ui":{"resolved":"packages/ui","link":true},"packages/web":{"name":"@ws/web","version":"1.0.0"},"node_modules/@ws/web":{"resolved":"packages/web","link":true}%s}}' "$1" "$2"; }
    local E_X='{"name":"@ws/ui","dependencies":{"x":"^1.0.0"}}' M_X='{"name":"@ws/ui","dependencies":{"x":"^1.0.0"}}'
    check_row "g-no-record" "$(lock_of "$E_X" '')" "packages/ui" "$M_X" true unresolved
    check_row "g-nested-record" "$(lock_of "$E_X" ',"packages/ui/node_modules/x":{"version":"1.0.0"}')" "packages/ui" "$M_X" true covered
    check_row "g-ancestor-record" "$(lock_of "$E_X" ',"packages/node_modules/x":{"version":"1.0.0"}')" "packages/ui" "$M_X" true covered
    check_row "g-hoisted-record" "$(lock_of "$E_X" ',"node_modules/x":{"version":"1.0.0"}')" "packages/ui" "$M_X" true covered
    check_row "g-both-nested-decides" "$(lock_of "$E_X" ',"packages/ui/node_modules/x":{"version":"1.0.0"},"node_modules/x":{}')" "packages/ui" "$M_X" true covered
    check_row "g-nearest-no-version" "$(lock_of "$E_X" ',"packages/ui/node_modules/x":{"resolved":"https://r/x.tgz"},"node_modules/x":{"version":"1.0.0"}')" "packages/ui" "$M_X" true unresolved
    check_row "g-nearest-empty-version" "$(lock_of "$E_X" ',"packages/ui/node_modules/x":{"version":""},"node_modules/x":{"version":"1.0.0"}')" "packages/ui" "$M_X" true unresolved
    check_row "g-nearest-not-object" "$(lock_of "$E_X" ',"packages/ui/node_modules/x":"1.0.0","node_modules/x":{"version":"1.0.0"}')" "packages/ui" "$M_X" true unresolved
    check_row "g-nearest-link-missing-target" "$(lock_of "$E_X" ',"packages/ui/node_modules/x":{"resolved":"packages/gone","link":true},"node_modules/x":{"version":"1.0.0"}')" "packages/ui" "$M_X" true unresolved
    check_row "g-nearest-link-to-link" "$(lock_of "$E_X" ',"packages/ui/node_modules/x":{"resolved":"node_modules/@ws/web","link":true},"node_modules/x":{"version":"1.0.0"}')" "packages/ui" "$M_X" true unresolved
    check_row "g-sibling-member" "$(lock_of '{"name":"@ws/ui","dependencies":{"@ws/web":"*"}}' '')" "packages/ui" '{"name":"@ws/ui","dependencies":{"@ws/web":"*"}}' true covered
    check_row "g-optional-peer" "$(lock_of '{"name":"@ws/ui","peerDependencies":{"x":"*"},"peerDependenciesMeta":{"x":{"optional":true}}}' '')" "packages/ui" '{"name":"@ws/ui","peerDependencies":{"x":"*"},"peerDependenciesMeta":{"x":{"optional":true}}}' true covered
    check_row "g-required-peer" "$(lock_of '{"name":"@ws/ui","peerDependencies":{"x":"*"},"peerDependenciesMeta":{"x":{"optional":false}}}' '')" "packages/ui" '{"name":"@ws/ui","peerDependencies":{"x":"*"},"peerDependenciesMeta":{"x":{"optional":false}}}' true unresolved
    check_row "g-peer-no-meta" "$(lock_of '{"name":"@ws/ui","peerDependencies":{"x":"*"}}' '')" "packages/ui" '{"name":"@ws/ui","peerDependencies":{"x":"*"}}' true unresolved
    check_row "g-alias" "$(lock_of '{"name":"@ws/ui","dependencies":{"x":"npm:other@1"}}' ',"node_modules/x":{"name":"other","version":"1.0.0"}')" "packages/ui" '{"name":"@ws/ui","dependencies":{"x":"npm:other@1"}}' true covered
    check_row "g-name-dotdot" "$(lock_of '{"name":"@ws/ui","dependencies":{"../x":"1"}}' ',"node_modules/../x":{"version":"1.0.0"}')" "packages/ui" '{"name":"@ws/ui","dependencies":{"../x":"1"}}' true unresolved
    check_row "g-name-slash" "$(lock_of '{"name":"@ws/ui","dependencies":{"a/b":"1"}}' ',"node_modules/a/b":{"version":"1.0.0"}')" "packages/ui" '{"name":"@ws/ui","dependencies":{"a/b":"1"}}' true unresolved
    check_row "g-name-backslash" "$(lock_of '{"name":"@ws/ui","dependencies":{"a\\b":"1"}}' ',"node_modules/a\\b":{"version":"1.0.0"}')" "packages/ui" '{"name":"@ws/ui","dependencies":{"a\\b":"1"}}' true unresolved
    check_row "g-name-empty" "$(lock_of '{"name":"@ws/ui","dependencies":{"":"1"}}' ',"node_modules/":{"version":"1.0.0"}')" "packages/ui" '{"name":"@ws/ui","dependencies":{"":"1"}}' true unresolved
    # jq's `$` also matches before a final newline: the name test ends on `\z` (the class of ticket 2224)
    check_row "g-name-final-newline" "$(lock_of '{"name":"@ws/ui","dependencies":{"x\n":"1"}}' ',"node_modules/x\n":{"version":"1.0.0"}')" "packages/ui" '{"name":"@ws/ui","dependencies":{"x\n":"1"}}' true unresolved
    check_row "g-dev-only-no-record" "$(lock_of '{"name":"@ws/ui","devDependencies":{"x":"1"}}' '')" "packages/ui" '{"name":"@ws/ui","devDependencies":{"x":"1"}}' true unresolved
    check_row "g-optional-only-no-record" "$(lock_of '{"name":"@ws/ui","optionalDependencies":{"x":"1"}}' '')" "packages/ui" '{"name":"@ws/ui","optionalDependencies":{"x":"1"}}' true unresolved
    check_row "g-dev-only-with-record" "$(lock_of '{"name":"@ws/ui","devDependencies":{"x":"1"}}' ',"node_modules/x":{"version":"1.0.0","dev":true}')" "packages/ui" '{"name":"@ws/ui","devDependencies":{"x":"1"}}' true covered
    check_row "g-scoped-record" "$(lock_of '{"name":"@ws/ui","dependencies":{"@s/x":"1"}}' ',"node_modules/@s/x":{"version":"1.0.0"}')" "packages/ui" '{"name":"@ws/ui","dependencies":{"@s/x":"1"}}' true covered
    check_row "g-unresolved-before-root-status" "$(lock_of "$E_X" '')" "packages/ui" "$M_X" false unresolved

    # Review round 2: npm reads every truthy `link` as a link, and audits no link as a registry package. A versioned record is a resolved
    # record only with no `link` member or `false`; a link only when it is `true` and names a local record that is not itself a link.
    check_row "g-link-truthy-string" "$(lock_of "$E_X" ',"node_modules/x":{"link":"yes","version":"1.0.0","resolved":"node_modules/other"},"node_modules/other":{"version":"1.0.0"}')" "packages/ui" "$M_X" true unresolved
    check_row "g-link-null-on-versioned" "$(lock_of "$E_X" ',"node_modules/x":{"link":null,"version":"1.0.0"}')" "packages/ui" "$M_X" true unresolved
    check_row "g-link-false-on-versioned" "$(lock_of "$E_X" ',"node_modules/x":{"link":false,"version":"1.0.0"}')" "packages/ui" "$M_X" true covered
    check_row "g-link-to-node-modules-record" "$(lock_of "$E_X" ',"node_modules/x":{"link":true,"resolved":"node_modules/other"},"node_modules/other":{"version":"1.0.0"}')" "packages/ui" "$M_X" true unresolved
    check_row "g-link-to-root" "$(lock_of "$E_X" ',"node_modules/x":{"link":true,"resolved":""}')" "packages/ui" "$M_X" true covered
    check_row "g-link-no-target" "$(lock_of "$E_X" ',"node_modules/x":{"link":true}')" "packages/ui" "$M_X" true unresolved
    check_row "g-link-to-local-directory" "$(lock_of "$E_X" ',"node_modules/x":{"link":true,"resolved":"libs/x"},"libs/x":{"name":"x","version":"1.0.0"}')" "packages/ui" "$M_X" true covered
    check_row "g-link-to-local-truthy-link" "$(lock_of "$E_X" ',"node_modules/x":{"link":true,"resolved":"libs/x"},"libs/x":{"link":"yes","version":"1.0.0"}')" "packages/ui" "$M_X" true unresolved
    check_row "g-member-entry-truthy-link" '{"lockfileVersion":3,"packages":{"":{},"packages/ui":{"name":"@ws/ui","link":"yes"},"node_modules/@ws/ui":{"resolved":"packages/ui","link":true}}}' "packages/ui" '{"name":"@ws/ui"}' true not_member

    # Review round 2: the root's own npm configuration can make its audit read some workspaces only. The outcome, and its place in the order.
    local R_X=',"node_modules/x":{"version":"1.0.0"}'
    check_row "s-root-selects" "$(lock_of "$E_X" "$R_X")" "packages/ui" "$M_X" true root_selects false
    check_row "s-root-selects-before-root-status" "$(lock_of "$E_X" "$R_X")" "packages/ui" "$M_X" false root_selects false
    check_row "s-unresolved-before-root-selects" "$(lock_of "$E_X" '')" "packages/ui" "$M_X" true unresolved false
    check_row "s-root-does-not-select" "$(lock_of "$E_X" "$R_X")" "packages/ui" "$M_X" true covered true

    # ... and the reading of that configuration: `selects` when no claim can be made, `silent` when nothing in the file names workspaces.
    config_limits_coverage() {
      local dir="$1" decision
      mkdir -p "$dir/packages/ui"
      printf '%s\n' "$base_lock" > "$dir/package-lock.json"
      echo '{}' > "$dir/packages/ui/package.json"
      decision="$(workspace_decision "$dir" packages/ui true)" || exit 1
      [[ "$decision" == covered || "$decision" == root_selects ]] || exit 1
      [[ "$decision" == root_selects ]]
    }
    local cfg_n=0
    rc_says() {
      local label="$1" want="$2" content="$3" got=silent cfg
      cfg="$d/cfg-$(( ++cfg_n ))"
      mkdir -p "$cfg"
      [[ "$content" == "-" ]] || printf '%b' "$content" > "$cfg/.npmrc"
      if config_limits_coverage "$cfg"; then got=selects; fi
      if [[ "$got" != "$want" ]]; then
        printf 'npm configuration %s: got %s, want %s\n' "$label" "$got" "$want" >&2
        exit 1
      fi
    }
    rc_says "no-file" silent "-"
    rc_says "empty-file" silent ""
    rc_says "ordinary-settings" silent 'save-exact=true\n@s:registry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken=${NOT_A_CREDENTIAL}\n'
    rc_says "the-word-in-a-value-only" silent 'registry=https://workspace.example.invalid/\ncache=/workspaces/repo/.npm\nx=https://r.example.invalid/?workspace=1\n'
    rc_says "workspace" selects 'workspace=@ws/ui\n'
    rc_says "workspaces-false" selects 'workspaces=false\n'
    rc_says "include-workspace-root" selects 'include-workspace-root=true\n'
    rc_says "spaces-and-case" selects '  WorkSpace = a\n'
    rc_says "array-form" selects 'workspace[]=a\n'
    rc_says "no-equals-sign" selects 'save-exact=true\nworkspaces\n'
    rc_says "after-a-carriage-return" selects 'registry=https://registry.npmjs.org/\rworkspace=a\n'
    rc_says "quoted-key-with-an-escape" selects '"work\\u0073pace"=a\n'
    rc_says "interpolated-key" selects '${X}=a\n'
    rc_says "comment-line" selects '; workspace=a\n'
    mkdir -p "$d/cfg-link" "$d/cfg-dir/.npmrc"
    : > "$d/cfg-link/target"
    ln -s target "$d/cfg-link/.npmrc"
    config_limits_coverage "$d/cfg-link" || { printf 'npm configuration that is a link: a claim was made\n' >&2; exit 1; }
    config_limits_coverage "$d/cfg-dir" || { printf 'npm configuration that is a directory: a claim was made\n' >&2; exit 1; }
    if (( EUID != 0 )); then
      mkdir -p "$d/cfg-unreadable"
      printf 'save-exact=true\n' > "$d/cfg-unreadable/.npmrc"
      chmod 000 "$d/cfg-unreadable/.npmrc"
      config_limits_coverage "$d/cfg-unreadable" || { printf 'npm configuration that cannot be read: a claim was made\n' >&2; exit 1; }
      chmod 600 "$d/cfg-unreadable/.npmrc"
    fi

    # Symlink path guard
    path_covered() {
      local decision
      jq -cn --arg rel "$2" '{lockfileVersion:3,packages:{($rel):{},"node_modules/link":{link:true,resolved:$rel}}}' > "$1/package-lock.json"
      decision="$(workspace_decision "$1" "$2" true)" || exit 1
      [[ "$decision" == covered ]]
    }
    mkdir -p "$d/tree/real" "$d/tree/packages"
    echo '{}' > "$d/tree/real/package.json"
    ln -s ../real "$d/tree/packages/sym"
    path_covered "$d/tree" "packages/sym" && { printf 'symlink segment not rejected\n' >&2; exit 1; }
    path_covered "$d/tree" "packages/../real" && { printf 'dotdot segment not rejected\n' >&2; exit 1; }
    path_covered "$d/tree" "real" || { printf 'clean path rejected\n' >&2; exit 1; }
  ) || tbl_rc=$?
  [[ "$tbl_rc" -eq 0 ]] || { fail "$FUNCNAME"; return; }
  pass "$FUNCNAME"
}

case_npm_workspace_gate_readers_and_non_workspace_control() {
  # Change A: verify all three live gate-side readers on a covered 2-member workspace
  # and a non-workspace control project (plus an out-of-step workspace member refusal).
  prepare_case "ws-gate-readers"
  local clean_npm='{"metadata":{"vulnerabilities":{"info":0,"low":0,"moderate":0,"high":0,"critical":0,"total":0}}}'
  local ws="$CASE_DIR/ws" single="$CASE_DIR/single" ws_ahead="$CASE_DIR/ws-ahead" ws_unres="$CASE_DIR/ws-unres" ws_sel="$CASE_DIR/ws-sel"
  mkdir -p "$ws/packages/ui" "$ws/packages/web" "$single" "$ws_ahead/packages/ui" "$ws_unres" "$ws_sel"

  printf '{"name":"ws","version":"1.0.0","workspaces":["packages/*"]}\n' > "$ws/package.json"
  printf '{"name":"@ws/ui","version":"1.0.0","dependencies":{"kept":"1.0.0"}}\n' > "$ws/packages/ui/package.json"
  printf '{"name":"@ws/web","version":"1.0.0","dependencies":{"kept":"1.0.0"}}\n' > "$ws/packages/web/package.json"
  cat > "$ws/package-lock.json" <<'JSON'
{"lockfileVersion":3,"packages":{"":{"name":"ws","workspaces":["packages/*"]},"packages/ui":{"name":"@ws/ui","version":"1.0.0","dependencies":{"kept":"1.0.0"}},"node_modules/@ws/ui":{"resolved":"packages/ui","link":true},"packages/web":{"name":"@ws/web","version":"1.0.0","dependencies":{"kept":"1.0.0"}},"node_modules/@ws/web":{"resolved":"packages/web","link":true},"node_modules/kept":{"version":"1.0.0"}}}
JSON

  printf '{"name":"single","version":"1.0.0","dependencies":{"kept":"1.0.0"}}\n' > "$single/package.json"
  printf '{"lockfileVersion":3,"packages":{"":{"name":"single","dependencies":{"kept":"1.0.0"}}}}\n' > "$single/package-lock.json"

  cp -a "$ws/package.json" "$ws/package-lock.json" "$ws_ahead/"
  printf '{"name":"@ws/ui","version":"1.0.0","dependencies":{"kept":"1.0.0","ahead":"2.0.0"}}\n' > "$ws_ahead/packages/ui/package.json"

  # the review's reproduction: spec and entry agree, no record says which version `kept` is
  cp -a "$ws/package.json" "$ws/packages" "$ws_unres/"
  jq -c 'del(.packages["node_modules/kept"])' "$ws/package-lock.json" > "$ws_unres/package-lock.json"

  # review round 2: the same covered workspace, with a project .npmrc that makes the root's audit read one workspace only
  cp -a "$ws/package.json" "$ws/package-lock.json" "$ws/packages" "$ws_sel/"
  printf 'workspace=@ws/ui\n' > "$ws_sel/.npmrc"

  local layout_dir="${SAFE_AUDIT%/*}"
  local rc=0

  # 1. safe_gate_lockdiff_scan_project (today's npm dedupe/prune path, lane off):
  #    covered workspace passes (was false rc=100 on base), non-workspace passes, out-of-step refuses 100.
  local ld_ws="$CASE_DIR/ld-ws" ld_single="$CASE_DIR/ld-single" ld_ahead="$CASE_DIR/ld-ahead"
  mkdir -p "$ld_ws" "$ld_single" "$ld_ahead"
  run_ld_reader() {
    local proj="$1" scratch="$2" out="$3" err="$4"
    (
      export HOME="$CASE_DIR/home" PATH="$MOCKBIN:/usr/bin:/bin" \
        SAFE_AUDIT_CONFIG_DIR="$CASE_DIR/audit-config" SAFE_AUDIT_DATA_DIR="$CASE_DIR/audit-data" \
        SAFE_AUDIT_SCAN_NO_CACHE=1 NPM_RC=0 NPM_OUT="$clean_npm"
      # shellcheck source=/dev/null
      source "$ROOT/tests/lib/gate-lib-under-test.sh"
      SAFE_DIR="$TEST_ROOT/layout"
      FRONT_LAYOUT="$SAFE_DIR"
      FRONT_TEST_ROOT="$SAFE_TEST_ROOT"
      source "$layout_dir/front-lib.sh"
      front_bind || exit 1
      SAFE_GATE_TOOL=npm
      cp -- "$proj/package.json" "$scratch/package.json"
      cp -- "$proj/package-lock.json" "$scratch/package-lock.json"
      # as the gate does before it mirrors the manifests: the projection is scanned under the project's own npm configuration
      [[ ! -f "$proj/.npmrc" ]] || cp -- "$proj/.npmrc" "$scratch/.npmrc"
      safe_gate_npm_lockdiff_mirror_manifests "$proj" "$scratch" dedupe
      safe_gate_lockdiff_scan_project "$scratch" dedupe
    ) >"$out" 2>"$err"
  }
  rc=0; run_ld_reader "$ws" "$ld_ws" "$CASE_DIR/ld-ws.out" "$CASE_DIR/ld-ws.err" || rc=$?
  [[ "$rc" -eq 0 && ! -s "$CASE_DIR/ld-ws.err" ]] || { printf 'lockdiff ws rc=%s err=%s\n' "$rc" "$(cat "$CASE_DIR/ld-ws.err")" >&2; fail "$FUNCNAME (lockdiff ws)"; return; }
  rc=0; run_ld_reader "$single" "$ld_single" "$CASE_DIR/ld-s.out" "$CASE_DIR/ld-s.err" || rc=$?
  [[ "$rc" -eq 0 && ! -s "$CASE_DIR/ld-s.err" ]] || { printf 'lockdiff single rc=%s err=%s\n' "$rc" "$(cat "$CASE_DIR/ld-s.err")" >&2; fail "$FUNCNAME (lockdiff single)"; return; }
  rc=0; run_ld_reader "$ws_ahead" "$ld_ahead" "$CASE_DIR/ld-a.out" "$CASE_DIR/ld-a.err" || rc=$?
  [[ "$rc" -eq 100 ]] && grep -Fq 'projected dependency scanner failure (npm-audit' "$CASE_DIR/ld-a.err" \
    || { printf 'lockdiff ahead rc=%s err=%s\n' "$rc" "$(cat "$CASE_DIR/ld-a.err")" >&2; fail "$FUNCNAME (lockdiff ahead)"; return; }

  local ld_unres="$CASE_DIR/ld-unres"; mkdir -p "$ld_unres"
  rc=0; run_ld_reader "$ws_unres" "$ld_unres" "$CASE_DIR/ld-u.out" "$CASE_DIR/ld-u.err" || rc=$?
  [[ "$rc" -eq 100 ]] && grep -Fq 'projected dependency scanner failure (npm-audit' "$CASE_DIR/ld-u.err" \
    || { printf 'lockdiff unresolved rc=%s err=%s\n' "$rc" "$(cat "$CASE_DIR/ld-u.err")" >&2; fail "$FUNCNAME (lockdiff unresolved)"; return; }

  local ld_sel="$CASE_DIR/ld-sel"; mkdir -p "$ld_sel"
  rc=0; run_ld_reader "$ws_sel" "$ld_sel" "$CASE_DIR/ld-sel.out" "$CASE_DIR/ld-sel.err" || rc=$?
  [[ "$rc" -eq 100 ]] && grep -Fq 'projected dependency scanner failure (npm-audit' "$CASE_DIR/ld-sel.err" \
    || { printf 'lockdiff root-selects rc=%s err=%s\n' "$rc" "$(cat "$CASE_DIR/ld-sel.err")" >&2; fail "$FUNCNAME (lockdiff root selects)"; return; }

  # 2. safe_gate_scan_project (today's project preflight broken check): both pass with empty stderr.
  run_gs_reader() {
    local proj="$1" out="$2" err="$3"
    (
      cd "$proj"
      export HOME="$CASE_DIR/home" PATH="$MOCKBIN:/usr/bin:/bin" \
        SAFE_AUDIT_CONFIG_DIR="$CASE_DIR/audit-config" SAFE_AUDIT_DATA_DIR="$CASE_DIR/audit-data" \
        SAFE_AUDIT_SCAN_NO_CACHE=1 NPM_RC=0 NPM_OUT="$clean_npm"
      # shellcheck source=/dev/null
      source "$ROOT/tests/lib/gate-lib-under-test.sh"
      # The gate starts the layout's auditor directly. Bind the test stores
      # here so this reader works independently of the preceding cases.
      SAFE_DIR="$TEST_ROOT/layout"
      FRONT_LAYOUT="$SAFE_DIR"
      FRONT_TEST_ROOT="$SAFE_TEST_ROOT"
      source "$layout_dir/front-lib.sh"
      front_bind || exit 1
      SAFE_GATE_TOOL=npm
      safe_gate_scan_project npm
    ) >"$out" 2>"$err"
  }
  rc=0; run_gs_reader "$ws" "$CASE_DIR/gs-ws.out" "$CASE_DIR/gs-ws.err" || rc=$?
  [[ "$rc" -eq 0 && ! -s "$CASE_DIR/gs-ws.err" ]] || { printf 'gate_scan ws rc=%s err=%s\n' "$rc" "$(cat "$CASE_DIR/gs-ws.err")" >&2; fail "$FUNCNAME (gate_scan ws)"; return; }
  rc=0; run_gs_reader "$single" "$CASE_DIR/gs-s.out" "$CASE_DIR/gs-s.err" || rc=$?
  [[ "$rc" -eq 0 && ! -s "$CASE_DIR/gs-s.err" ]] || { printf 'gate_scan single rc=%s err=%s\n' "$rc" "$(cat "$CASE_DIR/gs-s.err")" >&2; fail "$FUNCNAME (gate_scan single)"; return; }

  # 3. safe install --project --yes (bin/safe broken_tools/unrun_tools): covered workspace has no `not run:` line.
  run_si_reader() {
    local proj="$1" out="$2" err="$3"
    (
      cd "$proj"
      env HOME="$CASE_DIR/home" PATH="$MOCKBIN:/usr/bin:/bin" \
        SAFE_AUDIT_CONFIG_DIR="$CASE_DIR/audit-config" SAFE_AUDIT_DATA_DIR="$CASE_DIR/audit-data" \
        SAFE_DATA_DIR="$CASE_DIR/safe-data" SAFE_AUDIT_SCAN_NO_CACHE=1 NPM_RC=0 NPM_OUT="$clean_npm" \
        "$layout_dir/safe" install --project --yes
    ) >"$out" 2>"$err"
  }
  rc=0; run_si_reader "$ws" "$CASE_DIR/si-ws.out" "$CASE_DIR/si-ws.err" || rc=$?
  [[ "$rc" -eq 0 ]] && ! grep -Fq 'not run:' "$CASE_DIR/si-ws.out" \
    || { printf 'safe install ws rc=%s out=%s err=%s\n' "$rc" "$(cat "$CASE_DIR/si-ws.out")" "$(cat "$CASE_DIR/si-ws.err")" >&2; fail "$FUNCNAME (safe install ws)"; return; }
  rc=0; run_si_reader "$single" "$CASE_DIR/si-s.out" "$CASE_DIR/si-s.err" || rc=$?
  [[ "$rc" -eq 0 ]] && ! grep -Fq 'not run:' "$CASE_DIR/si-s.out" \
    || { printf 'safe install single rc=%s out=%s\n' "$rc" "$(cat "$CASE_DIR/si-s.out")" >&2; fail "$FUNCNAME (safe install single)"; return; }
  rc=0; run_si_reader "$ws_unres" "$CASE_DIR/si-u.out" "$CASE_DIR/si-u.err" || rc=$?
  [[ "$rc" -eq 0 ]] && grep -Fq 'not run:' "$CASE_DIR/si-u.out" \
    || { printf 'safe install unresolved rc=%s out=%s\n' "$rc" "$(cat "$CASE_DIR/si-u.out")" >&2; fail "$FUNCNAME (safe install unresolved)"; return; }
  rc=0; run_si_reader "$ws_sel" "$CASE_DIR/si-sel.out" "$CASE_DIR/si-sel.err" || rc=$?
  [[ "$rc" -eq 0 ]] && grep -Fq 'not run:' "$CASE_DIR/si-sel.out" \
    || { printf 'safe install root-selects rc=%s out=%s\n' "$rc" "$(cat "$CASE_DIR/si-sel.out")" >&2; fail "$FUNCNAME (safe install root selects)"; return; }
  pass "$FUNCNAME"
}

main() {
  local case
  for case in \
    case_pip_audit_clean_project_stays_clean \
    case_pip_audit_counts_advisories_not_dependencies \
    case_npm_audit_maps_severity_bands \
    case_broken_scanner_is_an_error_not_a_clean_result \
    case_garbage_output_is_an_error \
    case_composer_advisories_are_keyed_by_package \
    case_cargo_audit_derives_severity_from_cvss \
    case_cargo_audit_never_generates_lockfiles \
    case_govulncheck_counts_unique_findings \
    case_govulncheck_pretty_stream_is_read \
    case_govulncheck_pretty_stream_counts_findings \
    case_govulncheck_foreign_json_is_an_error \
    case_govulncheck_empty_stream_is_an_error \
    case_project_mode_refuses_a_broken_scanner_under_yes \
    case_project_mode_accepts_a_clean_python_project \
    case_pnpm_project_is_unsupported_coverage_not_breakage \
    case_bun_lock_project_is_covered_not_a_false_warn \
    case_bun_lockb_only_project_still_warns \
    case_pip_audit_covers_every_declared_target \
    case_pyproject_is_audited_by_path_not_by_environment \
    case_govulncheck_partial_stream_is_an_error \
    case_govulncheck_nonzero_exit_is_an_error \
    case_pip_audit_partial_failure_keeps_what_was_found \
    case_pip_audit_partial_does_not_gate_as_broken \
    case_syft_execution_failure_is_error_not_skipped \
    case_lockless_npm_project_is_not_clean \
    case_pnpm_project_still_caches \
    case_missing_tool_is_reported_not_fatal_when_allowed \
    case_composer_audits_the_installed_tree_when_there_is_one \
    case_composer_installed_advisories_win_over_the_lock \
    case_composer_falls_back_to_the_lock_with_no_installed_tree \
    case_composer_fallback_with_an_installed_tree_reads_as_installed_evidence \
    case_composer_vendor_dir_config_decides_the_installed_probe \
    case_composer_refusal_without_a_lock_stays_an_error \
    case_composer_no_packages_is_a_clean_result_not_an_error \
    case_ecosystem_audits_carry_the_root_they_ran_in \
    case_ecosystem_collection_preserves_distinct_roots_and_rejects_missing_rows \
    case_local_and_remote_normalizers_stay_identical \
    case_npm_workspace_members_covered_by_root_lockfile \
    case_npm_workspace_non_members_and_boundaries_stay_unsupported \
    case_npm_workspace_manifest_ahead_of_lockfile_stays_gap \
    case_npm_workspace_unresolved_dependency_stays_gap \
    case_npm_workspace_root_configuration_selecting_workspaces_stays_gap \
    case_npm_workspace_root_not_ok_leaves_members_uncovered \
    case_npm_workspace_membership_and_comparison_table \
    case_npm_workspace_gate_readers_and_non_workspace_control
  do
    "$case"
  done

  printf '\n%s passed, %s failed\n' "$PASS_COUNT" "$FAIL_COUNT"
  [[ "$FAIL_COUNT" -eq 0 ]]
}

main "$@"
