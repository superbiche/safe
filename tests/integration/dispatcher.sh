#!/usr/bin/env bash
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation status || exit 1
export SAFE_TEST_FRONT_HOME=1   # the cases set HOME per case (or per command) and stage the operator's scanners, exports and Sync directory under it: the front takes it as the home of the record (a test parameter: no program reads HOME for a root)
unset SAFE_CONFIG_DIR SAFE_DATA_DIR SAFE_RUN_CONFIG_DIR SAFE_RUN_DATA_DIR \
  SAFE_AUDIT_CONFIG_DIR SAFE_AUDIT_DATA_DIR SAFE_AUDIT_BIN_DIR \
  SAFE_AUDIT_SCANNER_DIR SAFE_AUDIT_SOCKET_CACHE_DIR SAFE_BIN_DIR \
  SAFE_ZSH_COMPLETION_DIR SAFE_RUN_SEED_DIR

# #87: this suite exercises trust reads/writes (incl. `safe install --trust-host`)
# through a relocated SAFE_CONFIG_DIR for hermeticity; bless it as authoritative
# so the trust-redirect guard is a no-op here. The guard itself is covered by
# tests/run/trust_store_redirect.sh.
export SAFE_RUN_TRUST_OVERRIDE=1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/dispatcher-core" || exit 1
SAFE="$(safe_test_front "$(safe_test_default_layout "$ROOT")")/safe"

pass() { printf 'ok - %s\n' "$*"; }
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }

require() {
  command -v "$1" >/dev/null 2>&1 || fail "missing required command: $1"
}

require bash
require jq

completed() { # <words...>: what the completion offers for the last word
  /usr/bin/bash -c 'source "$1"; shift; COMP_WORDS=(safe "$@"); COMP_CWORD=$#; _safe; printf "%s\n" "${COMPREPLY[@]}"' _ "$ROOT/share/completions/safe.bash" "$@"
}
grep -Fq 'safe doctor [--json]' < <("$SAFE" --help) || fail "safe help missing doctor"
grep -Fq 'safe run host-allow' < <("$SAFE" run --no-init help) || fail "safe run help missing dispatcher form"
grep -Fq 'safe audit machine-audit' < <("$SAFE" audit --no-init help) || fail "safe audit help missing dispatcher form"
[[ "$(completed doc)" == doctor ]] || fail "top-level completion missing doctor"
[[ "$(completed doctor --)" == --json ]] || fail "doctor completion missing --json"
pass "help and completion"

tmp="$(mktemp -d)"
safe_test_compose_exit_trap "rm -rf \"\$tmp\""

shim="$tmp/bin"
mkdir -p "$shim"
safe_test_program "$ROOT" "$shim" safe || fail "lay out the dispatcher"
safe_test_env_passthrough "$shim/safe" || fail "the copy of the dispatcher takes no fixture variables"   # the stub auditor reads its parameters from the environment (SAFE_TEST_*)
mkdir -p "$tmp/lib"
cp "$ROOT/lib/gate-lib.sh" "$tmp/lib/gate-lib.sh"
cp "$ROOT/lib/gate-lib.sh" "$shim/safe-gate-lib.sh"   # installed-shaped: the library beside the dispatcher
safe_test_write_roots "$shim" "$tmp/shim-roots" || fail "record for the shim directory"
SHIMF="$(safe_test_front "$shim")"   # the cases name their stores per command (test parameters): the front binds them into the record

cat > "$shim/safe-run" <<'SH'
#!/usr/bin/env bash
case "${1:-}" in
  version|--version|-v) echo "safe-run mock" ;;
  status) echo "config: ${SAFE_CONFIG_DIR:-$HOME/.config/safe}/run" ;;
  *) printf 'safe-run'; for arg in "$@"; do printf '\t%s' "$arg"; done; printf '\n' ;;
esac
SH
chmod +x "$shim/safe-run"

cat > "$shim/safe-audit" <<'SH'
#!/usr/bin/env bash
# the gate's leading ARGUMENTS to the auditor (ticket 1682, B3) are not the stub's command
while :; do case "${1:-}" in --no-init|--socket-consent) shift ;; --result-out|--artifact-lockfile|--scratch|--socket-budget|--fresh-budget) shift 2 ;; *) break ;; esac; done
case "${1:-}" in
  --version|-v) echo "safe-audit mock" ;;
  status) echo "config: ${SAFE_CONFIG_DIR:-$HOME/.config/safe}/audit" ;;
  package-audit) printf 'safe-audit'; for arg in "$@"; do printf '\t%s' "$arg"; done; printf '\n'; exit "${SAFE_TEST_AUDIT_STUB_STATUS:-0}" ;;
  repo-audit)
    { printf 'safe-audit'; for arg in "$@"; do printf '\t%s' "$arg"; done; printf '\n'; } >> "${SAFE_TEST_AUDIT_STUB_SCAN_LOG:-/dev/null}"
    { printf 'safe-audit'; for arg in "$@"; do printf '\t%s' "$arg"; done; printf '\n'; }
    # The caller receives its own copy through --result-out; the published
    # per-day path is only ever a display string.
    result_out=""
    prev=""
    for arg in "$@"; do
      [[ "$prev" == "--result-out" ]] && result_out="$arg"
      prev="$arg"
    done
    result="${SAFE_TEST_AUDIT_STUB_SCAN_RESULT:-}"
    if [[ -n "$result" && "${SAFE_TEST_AUDIT_STUB_SCAN_NO_RESULT:-0}" != "1" ]]; then
      cve_critical="${SAFE_TEST_AUDIT_STUB_SCAN_CRITICAL:-0}"
      cve_high="${SAFE_TEST_AUDIT_STUB_SCAN_HIGH:-0}"
      eco_critical="${SAFE_TEST_AUDIT_STUB_SCAN_ECO_CRITICAL:-0}"
      tool_status="${SAFE_TEST_AUDIT_STUB_TOOL_STATUS:-}"
      [[ -n "$tool_status" ]] || tool_status='{"osv-scanner":{"status":"ok","note":null},"syft":{"status":"ok","note":null},"grype":{"status":"ok","note":null}}'
      eco_audits="${SAFE_TEST_AUDIT_STUB_ECOSYSTEM_AUDITS:-}"
      [[ -n "$eco_audits" ]] || eco_audits='[]'
      eco_totals="${SAFE_TEST_AUDIT_STUB_ECO_TOTALS:-}"
      [[ -n "$eco_totals" ]] || eco_totals='[]'
      cat > "$result" <<JSON
{
  "machine": "local",
  "verdict": "${SAFE_TEST_AUDIT_STUB_SCAN_VERDICT:-GO}",
  "summary": {"packages_total": ${SAFE_TEST_AUDIT_STUB_SCAN_PACKAGES:-12}},
  "cve_scan": {
    "critical": ${cve_critical},
    "high": ${cve_high},
    "medium": 0,
    "low": 0,
    "findings": [
      {"source": "osv", "id": "GHSA-test-crit", "severity": "CRITICAL", "package": "evilpkg", "version": "1.2.3"},
      {"source": "grype", "id": "CVE-2026-0001", "severity": "High", "package": "warnpkg", "version": "2.0.0"}
    ]
  },
  "audit_totals": {
    "critical": $((cve_critical + eco_critical)),
    "high": ${cve_high},
    "medium": 0,
    "low": 0,
    "unknown": 0,
    "cve_scan": {"critical": ${cve_critical}, "high": ${cve_high}, "medium": 0, "low": 0},
    "ecosystem": ${eco_totals},
    "deduplicated": false
  },
  "tool_status": ${tool_status},
  "ecosystem_audits": ${eco_audits}
}
JSON
      [[ -n "$result_out" ]] && cp "$result" "$result_out"
      [[ "${SAFE_TEST_AUDIT_STUB_SCAN_NO_DETAILS:-0}" == "1" ]] || printf 'Details: %s\n' "$result"
    fi
    exit "${SAFE_TEST_AUDIT_STUB_SCAN_EXIT:-0}"
    ;;
  *) printf 'safe-audit'; for arg in "$@"; do printf '\t%s' "$arg"; done; printf '\n' ;;
esac
SH
chmod +x "$shim/safe-audit"

cat > "$shim/npm" <<'SH'
#!/usr/bin/env bash
printf '%s' "$(basename "$0")"
for arg in "$@"; do
  printf '\t%s' "$arg"
done
printf '\n'
SH
chmod +x "$shim/npm"
ln -s npm "$shim/pnpm"
ln -s npm "$shim/yarn"
ln -s npm "$shim/bun"
ln -s npm "$shim/composer"

[[ "$("$SHIMF/safe" run --version)" == "safe-run mock" ]] || fail "safe run did not route"
[[ "$("$SHIMF/safe" audit --version)" == "safe-audit mock" ]] || fail "safe audit did not route"
[[ "$("$SHIMF/safe" install --allow-scripts cowsay@1.6.0)" == $'safe-run\tinstall\t--allow-scripts\tcowsay@1.6.0' ]] || fail "safe install did not route to safe run install"
# Help and sandbox dispatch do not depend on the host gate library.
nolib="$tmp/no-gate-lib"
mkdir -p "$nolib/bin"
safe_test_program "$ROOT" "$nolib/bin" safe || fail "lay out the dispatcher with no gate library"
cp "$shim/safe-run" "$nolib/bin/safe-run"
safe_test_write_roots "$nolib/bin" "$nolib/roots" || fail "record for the layout with no gate library"   # the record is not the gate library: help and sandbox dispatch still need it
SAFE_CONFIG_DIR="$nolib/config" "$nolib/bin/safe" install --help >/dev/null || fail "install help requires gate-lib"
[[ "$(SAFE_CONFIG_DIR="$nolib/config" "$nolib/bin/safe" install --sandbox cowsay@1.6.0)" == $'safe-run\tinstall\tcowsay@1.6.0' ]] || fail "sandbox dispatch requires gate-lib"
pass "help and sandbox dispatch work without host gate library"

host_install_output="$(PATH="$shim:$PATH" "$SHIMF/safe" install --yes -g cowsay@1.6.0)"
# the gate's result file is the leading ARGUMENT --result-out of the auditor (ticket 1682, B3): it sits between the program and its command
grep -Eq $'safe-audit(\t--result-out\t[^\t]+)?\tpackage-audit\tcowsay@1.6.0\t--ecosystem\tnpm' <<<"$host_install_output" || fail "safe install did not audit global npm package"
grep -Fq $'npm\tinstall\t-g\tcowsay@1.6.0' <<<"$host_install_output" || fail "safe install did not forward global npm flags"
trust_config="$tmp/trust-config"
trust_install_output="$(PATH="$shim:$PATH" SAFE_CONFIG_DIR="$trust_config" \
  SAFE_RUN_CONFIG_DIR="$trust_config/run" SAFE_RUN_DATA_DIR="$tmp/trust-data" \
  "$SHIMF/safe" install --yes --trust-host -g cowsay@1.6.0)"
grep -Fq $'npm\tinstall\t-g\tcowsay@1.6.0' <<<"$trust_install_output" || fail "safe install --trust-host did not install package"
if [[ " ${SAFE_TEST_PORT:-} " == *" safe "* ]]; then   # the port asks the runner, whose audit and questions a grant owes
  grep -Fxq $'safe-run\thost-allow\tadd\tcowsay@1.6.0' <<<"$trust_install_output" || fail "safe install --trust-host did not ask for the exact host-allow entry"
else
  jq -e '.packages.cowsay.version == "1.6.0" and .packages.cowsay.ecosystem == "npm"' "$trust_config/run/host-allow.json" >/dev/null || fail "safe install --trust-host did not add exact host-allow entry"
fi

# (the #87 F4 / F1 cases, an unblessed redirected store refusing --trust-host with exit 100, held the redirect machinery; with one root there is no such store: the variables are ignored,
# held by tests/run/trust_store_one_root.sh)

refusal_case() {
  local label="$1" expected_rc="$2" stub_status="$3" fragment="$4"
  shift 4
  local rc=0 errfile="$tmp/refusal-$label.err"
  PATH="$shim:$PATH" SAFE_CONFIG_DIR="$tmp/refusal-$label-config" SAFE_TEST_AUDIT_STUB_STATUS="$stub_status" \
    "$SHIMF/safe" install "$@" >/dev/null 2>"$errfile" </dev/null || rc=$?
  [[ "$rc" -eq "$expected_rc" ]] || { cat "$errfile" >&2; fail "safe install $label expected rc=$expected_rc, got rc=$rc"; }
  grep -Fq "$fragment" "$errfile" || { cat "$errfile" >&2; fail "safe install $label missing refusal fragment: $fragment"; }
  grep -Fq "safe explain" "$errfile" || fail "safe install $label refusal missing safe explain pointer"
}
refusal_case audit-warn 100 10 'safe: BLOCKED npm install of warnme@1.0.0' --yes -g warnme@1.0.0
refusal_case audit-block 104 20 'safe: BLOCKED npm install of blockme@1.0.0' --yes -g blockme@1.0.0
refusal_case audit-fail 100 42 'safe audit failed with exit 42 (fail closed)' --yes -g failme@1.0.0
# A non-green pass keeps the terminal: a host-allow/tolerated WARN pass (gate
# exit 15) refuses 102 without a TTY.
refusal_case non-tty-tolerated 102 15 'safe: BLOCKED npm install of tolpkg@1.0.0' -g tolpkg@1.0.0
pass "safe install policy refusals use BLOCKED contract and exit codes"

# Since 1.66.1 a clean GO installs without a terminal; since the 2026-09-29
# direction a followed operator-signed grant (gate exit 16) does too.
unattended_case() {
  local label="$1" stub_status="$2" token="$3" spec="$4"
  local rc=0 data="$tmp/unattended-$label-data"
  PATH="$shim:$PATH" SAFE_CONFIG_DIR="$tmp/unattended-$label-config" SAFE_RUN_DATA_DIR="$data" \
    SAFE_TEST_AUDIT_STUB_STATUS="$stub_status" \
    "$SHIMF/safe" install -g "$spec" >/dev/null 2>"$tmp/unattended-$label.err" </dev/null || rc=$?
  [[ "$rc" -eq 0 ]] || { cat "$tmp/unattended-$label.err" >&2; fail "safe install $label expected rc=0, got rc=$rc"; }
  grep -Fq "| $token" "$data/audit.log" || { cat "$data/audit.log" >&2; fail "safe install $label did not log $token"; }
}
unattended_case green 0 INSTALL_UNATTENDED_GREEN okpkg@1.0.0
unattended_case followed-grant 16 INSTALL_UNATTENDED_FOLLOWED_GRANT followed@1.0.0
grep -Fq "INSTALL_UNATTENDED_GREEN" "$tmp/unattended-followed-grant-data/audit.log" &&
  fail "a followed grant must never log the green token"
pass "safe install proceeds without a terminal on a clean GO and on a followed operator-signed grant"

large_install_output="$(PATH="$shim:$PATH" SAFE_CONFIG_DIR="$tmp/large-config" \
  "$SHIMF/safe" install -g a@1.0.0 b@1.0.0 c@1.0.0 d@1.0.0 </dev/null)"
for spec in a@1.0.0 b@1.0.0 c@1.0.0 d@1.0.0; do
  grep -Eq $'safe-audit(\t--result-out\t[^\t]+)?\tpackage-audit\t'"$spec" <<<"$large_install_output" || fail "large safe install did not audit $spec"
done
grep -Fq $'npm\tinstall\t-g\ta@1.0.0\tb@1.0.0\tc@1.0.0\td@1.0.0' <<<"$large_install_output" || fail "large safe install did not reach installer"
refusal_case large-infra 102 11 'audit infrastructure is unavailable' --yes -g a@1.0.0 b@1.0.0 c@1.0.0 d@1.0.0
refusal_case large-socket-consent 102 13 'fresh release inside the Socket window' --yes -g a@1.0.0 b@1.0.0 c@1.0.0 d@1.0.0
refusal_case large-pending 102 14 'Socket score for the fresh release is still pending' --yes -g a@1.0.0 b@1.0.0 c@1.0.0 d@1.0.0
refusal_case large-block 104 20 'safe: BLOCKED npm install of a@1.0.0' --yes -g a@1.0.0 b@1.0.0 c@1.0.0 d@1.0.0
pass "large safe install audits and delegates clean pins while preserving audit refusals"

cp "$SAFE_TEST_CORE" "$shim/safe-core" || fail "copy project scan reader"

# --- safe install project mode ---------------------------------------------
# No package spec + a manifest in cwd = bulk audit of the project's dependency
# evidence. Audits only: it must never run a package manager.
project_case() {
  local label="$1" expected_rc="$2" dir="$3"
  shift 3
  local rc=0
  PROJECT_OUT="$tmp/project-$label.out"
  PROJECT_ERR="$tmp/project-$label.err"
  PROJECT_SCAN_LOG="$tmp/project-$label.scan.log"
  : > "$PROJECT_SCAN_LOG"
  (
    cd "$dir" || exit 99
    PATH="$shim:$PATH" \
    SAFE_CONFIG_DIR="$tmp/project-$label-config" \
    SAFE_DATA_DIR="$tmp/project-$label-data" \
    SAFE_TEST_AUDIT_STUB_SCAN_RESULT="$tmp/project-$label-result.json" \
    SAFE_TEST_AUDIT_STUB_SCAN_LOG="$PROJECT_SCAN_LOG" \
    "$@" \
    "${PROJECT_SAFE:-$SHIMF/safe}" install "${PROJECT_ARGS[@]}"
  ) >"$PROJECT_OUT" 2>"$PROJECT_ERR" </dev/null || rc=$?
  [[ "$rc" -eq "$expected_rc" ]] || {
    printf 'stdout:\n%s\nstderr:\n%s\n' "$(cat "$PROJECT_OUT")" "$(cat "$PROJECT_ERR")" >&2
    fail "safe install project $label expected rc=$expected_rc, got rc=$rc"
  }
}

project_dir="$tmp/project-src"
mkdir -p "$project_dir"
printf '{"name":"demo"}\n' > "$project_dir/package.json"

# Clean project, non-interactive: exit 0 quietly, scan run in deps-only mode.
PROJECT_ARGS=()
project_case clean 0 "$project_dir" env SAFE_TEST_AUDIT_STUB_SCAN_VERDICT=GO
grep -Fq $'safe-audit\trepo-audit\t.\t--deps-only\t--allow-missing-tools' "$PROJECT_SCAN_LOG" || fail "project mode did not run a deps-only scan"
# An ecosystem auditor that is not installed must not abort the scan: this
# mode reports it as not run and lets its own policy decide.
grep -Fq -- '--allow-missing-tools' "$PROJECT_SCAN_LOG" || fail "project scan can be aborted by a missing scanner"
grep -Fq 'safe install: project audit' "$PROJECT_OUT" || fail "project mode printed no summary"
grep -Fq 'manifests: package.json' "$PROJECT_OUT" || fail "project mode summary omits the audited manifests"
grep -Fq 'verdict:   GO' "$PROJECT_OUT" || fail "project mode summary omits the verdict"

# The explicit flag forces the same mode.
PROJECT_ARGS=(--project)
project_case flag 0 "$project_dir" env SAFE_TEST_AUDIT_STUB_SCAN_VERDICT=GO
grep -Fq $'safe-audit\trepo-audit\t.\t--deps-only\t--allow-missing-tools' "$PROJECT_SCAN_LOG" || fail "safe install --project did not scan"

# WARN needs an operator: non-TTY refuses 102, --yes accepts.
PROJECT_ARGS=()
project_case warn-nontty 102 "$project_dir" env SAFE_TEST_AUDIT_STUB_SCAN_VERDICT=WARN SAFE_TEST_AUDIT_STUB_SCAN_HIGH=2
grep -Fq 'safe: BLOCKED project audit' "$PROJECT_ERR" || fail "project WARN refusal missing BLOCKED contract"
grep -Fq 'safe explain' "$PROJECT_ERR" || fail "project WARN refusal missing safe explain pointer"
grep -Fq 'top findings:' "$PROJECT_OUT" || fail "project summary omits top findings for high severity"
grep -Fq 'CVE-2026-0001' "$PROJECT_OUT" || fail "project summary omits the advisory id"

PROJECT_ARGS=(--yes)
project_case warn-yes 0 "$project_dir" env SAFE_TEST_AUDIT_STUB_SCAN_VERDICT=WARN SAFE_TEST_AUDIT_STUB_SCAN_HIGH=2

# Critical findings are the project-scale BLOCK: 104 even under --yes.
PROJECT_ARGS=()
project_case critical 104 "$project_dir" env SAFE_TEST_AUDIT_STUB_SCAN_VERDICT=WARN SAFE_TEST_AUDIT_STUB_SCAN_CRITICAL=1
grep -Fq 'critical advisories' "$PROJECT_ERR" || fail "project critical refusal does not name the finding count"
grep -Fq 'osv/grype 1' "$PROJECT_ERR" || fail "project critical refusal does not attribute the finding to a source"
grep -Fq 'GHSA-test-crit' "$PROJECT_OUT" || fail "project summary omits the critical advisory id"

PROJECT_ARGS=(--yes)
project_case critical-yes 104 "$project_dir" env SAFE_TEST_AUDIT_STUB_SCAN_VERDICT=WARN SAFE_TEST_AUDIT_STUB_SCAN_CRITICAL=3

# A critical seen only by an ecosystem audit (npm audit, composer audit) is
# still a critical: cve_scan alone would have reported a clean project.
PROJECT_ARGS=(--yes)
project_case ecosystem-critical 104 "$project_dir" env \
  SAFE_TEST_AUDIT_STUB_SCAN_VERDICT=WARN \
  SAFE_TEST_AUDIT_STUB_SCAN_ECO_CRITICAL=2 \
  SAFE_TEST_AUDIT_STUB_ECOSYSTEM_AUDITS='[{"scanner":"npm-audit","status":"ok","total":2,"critical":2,"high":0,"medium":0,"low":0,"unknown":0,"note":null}]' \
  SAFE_TEST_AUDIT_STUB_ECO_TOTALS='[{"scanner":"npm-audit","total":2,"critical":2,"high":0,"medium":0,"low":0,"unknown":0}]'
grep -Fq 'critical advisories' "$PROJECT_ERR" || fail "ecosystem-only critical was not refused as critical"
# The refusal names WHICH scanner saw it: a summed number would double-count
# an advisory that osv, grype and npm audit all report.
grep -Fq 'npm-audit 2' "$PROJECT_ERR" || fail "critical refusal does not attribute the finding to a scanner"
grep -Fq 'ecosystem: npm-audit' "$PROJECT_OUT" || fail "project summary omits the per-scanner breakdown"

# A BLOCK verdict is a refusal even when the CVE counts are zero.
PROJECT_ARGS=(--yes)
project_case block-verdict 104 "$project_dir" env SAFE_TEST_AUDIT_STUB_SCAN_VERDICT=BLOCK

# Fail closed when the scan cannot be trusted: no result document, a scanner
# that failed outright, an unknown verdict, or a broken scanner.
PROJECT_ARGS=()
project_case no-result 100 "$project_dir" env SAFE_TEST_AUDIT_STUB_SCAN_NO_RESULT=1
grep -Fq 'produced no result' "$PROJECT_ERR" || fail "unreadable scan result did not fail closed legibly"
PROJECT_ARGS=()
project_case scan-failed 100 "$project_dir" env SAFE_TEST_AUDIT_STUB_SCAN_EXIT=3
grep -Fq 'BLOCKED project audit' "$PROJECT_ERR" || fail "failed scan did not fail closed"

# An unknown verdict string is not a clean project.
PROJECT_ARGS=(--yes)
project_case unknown-verdict 100 "$project_dir" env SAFE_TEST_AUDIT_STUB_SCAN_VERDICT=PROBABLY_FINE
grep -Fq 'not readable as a verdict' "$PROJECT_ERR" || fail "unknown verdict was not refused as unreadable"

if [[ " ${SAFE_TEST_PORT:-} " != *" safe "* ]]; then   # the compiled program reads the document itself
# Reader failure after a plausible response must not authorize --yes.
mv "$shim/safe-core" "$shim/real-scan-core"
cat > "$shim/safe-core" <<'STUB'
#!/usr/bin/env bash
if [[ $1 == dispatch ]]; then exec "${0%/*}/real-scan-core" "$@"; fi
printf 'audit|GO|0||\n  verdict:   GO\t\n'
exit 3
STUB
chmod +x "$shim/safe-core"
project_case reader-failed 100 "$project_dir" env SAFE_TEST_AUDIT_STUB_SCAN_VERDICT=GO
grep -Fq 'not readable as a verdict' "$PROJECT_ERR" || fail "failed reader supplied a verdict"
mv -f "$shim/real-scan-core" "$shim/safe-core"
fi

project_case unreadable-status 100 "$project_dir" env SAFE_TEST_AUDIT_STUB_TOOL_STATUS='{"syft":{"status":null}}'
grep -Fq 'not readable as a verdict' "$PROJECT_ERR" || fail "invalid status accepted under --yes"

# A scanner that ran and FAILED is broken infrastructure: --yes cannot accept
# it, and it must not read as a vulnerability. "broken" is the structural
# status "error" (what a real failed grype writes — safe-audit maps its
# {"error":...} output to status:"error"), never a "skipped"/"partial" status
# second-guessed by a note that happens to contain "fail": a skipped scanner is
# unavailable coverage (WARN), not breakage.
PROJECT_ARGS=(--yes)
project_case scanner-broken 100 "$project_dir" env \
  SAFE_TEST_AUDIT_STUB_SCAN_VERDICT=WARN \
  SAFE_TEST_AUDIT_STUB_TOOL_STATUS='{"osv-scanner":{"status":"ok","note":null},"syft":{"status":"ok","note":null},"grype":{"status":"error","note":"grype failed"}}'
grep -Fq 'scanner failure (grype)' "$PROJECT_ERR" || fail "broken scanner was not named as infrastructure breakage"
grep -Fq 'safe doctor' "$PROJECT_ERR" || fail "scanner failure refusal offers no recovery path"
! grep -Fqi 'critical' "$PROJECT_ERR" || fail "infrastructure failure reads as a vulnerability finding"
[[ "$(wc -l < "$PROJECT_ERR")" -eq 1 ]] || {
  cat "$PROJECT_ERR" >&2
  fail "scanner failure refusal is not a single stderr line"
}

# A scanner that is merely absent is reported, not refused: the verdict is
# already WARN and the operator is told what was not looked at.
PROJECT_ARGS=(--yes)
project_case scanner-absent 0 "$project_dir" env \
  SAFE_TEST_AUDIT_STUB_SCAN_VERDICT=WARN \
  SAFE_TEST_AUDIT_STUB_ECOSYSTEM_AUDITS='[{"scanner":"cargo-audit","status":"skipped","total":0,"critical":0,"high":0,"medium":0,"low":0,"note":"cargo-audit unavailable"}]'
grep -Fq 'not run:' "$PROJECT_OUT" || fail "project summary hides a scanner that never ran"
grep -Fq 'cargo-audit' "$PROJECT_OUT" || fail "project summary does not name the missing scanner"

# safe audit missing entirely: policy refusal with the contract shape, not a
# bare usage error.
PROJECT_ARGS=()
# (a dispatcher with no auditor beside it: the one on PATH, the stub above, is never looked at)
mkdir -p "$tmp/noaudit/bin" "$tmp/noaudit/lib"
safe_test_program "$ROOT" "$tmp/noaudit/bin" safe || fail "lay out the dispatcher with no auditor"
cp "$ROOT/lib/gate-lib.sh" "$tmp/noaudit/bin/safe-gate-lib.sh"
safe_test_write_roots "$tmp/noaudit/bin" "$tmp/noaudit/roots" || fail "record for the layout with no auditor"
PROJECT_SAFE="$(safe_test_front "$tmp/noaudit/bin")/safe" project_case audit-missing 100 "$project_dir" env
grep -Fq 'safe: BLOCKED project audit' "$PROJECT_ERR" || fail "missing safe audit did not use the BLOCKED contract"
grep -Fq 'to allow:' "$PROJECT_ERR" || fail "missing safe audit refusal has no allow clause"
[[ "$(wc -l < "$PROJECT_ERR")" -eq 1 ]] || fail "missing safe audit refusal is not a single stderr line"

# A directory with no manifest is not a project: the old usage error stands.
empty_dir="$tmp/project-empty"
mkdir -p "$empty_dir"
PROJECT_ARGS=(--project)
project_case no-manifest 1 "$empty_dir" env
grep -Fq 'found no manifest' "$PROJECT_ERR" || fail "--project without a manifest did not explain itself"

# A named package still takes the spec path, manifest or not.
PROJECT_ARGS=(--yes -g cowsay@1.6.0)
project_case spec-still-audits 0 "$project_dir" env
grep -Eq $'safe-audit(\t--result-out\t[^\t]+)?\tpackage-audit\tcowsay@1\\.6\\.0\t--ecosystem\tnpm' "$PROJECT_OUT" || fail "spec install stopped auditing in a project dir"
grep -Fq $'npm\tinstall\t-g\tcowsay@1.6.0' "$PROJECT_OUT" || fail "spec install stopped delegating in a project dir"
[[ ! -s "$PROJECT_SCAN_LOG" ]] || fail "spec install ran a project scan"

# Project mode installs NOTHING, so it must never absorb an install request.
# "exit 0, audit printed, package never installed" is the failure to avoid.
PROJECT_ARGS=(--project --yes cowsay@1.6.0)
project_case mixed-spec 1 "$project_dir" env
grep -Fq 'takes no package arguments' "$PROJECT_ERR" || fail "--project silently swallowed a package spec"
[[ ! -s "$PROJECT_SCAN_LOG" ]] || fail "--project with a spec still ran a scan"
! grep -Fq $'npm\tinstall' "$PROJECT_OUT" || fail "--project with a spec ran a package manager"

PROJECT_ARGS=(--project --yes -g cowsay@1.6.0)
project_case mixed-global 1 "$project_dir" env
grep -Fq 'cannot be combined' "$PROJECT_ERR" || fail "--project accepted a global install request"
[[ ! -s "$PROJECT_SCAN_LOG" ]] || fail "--project with -g still ran a scan"

PROJECT_ARGS=(--project --host)
project_case mixed-host 1 "$project_dir" env
grep -Fq 'cannot be combined' "$PROJECT_ERR" || fail "--project accepted an install-mode flag"

# An install-mode flag with no package is still an install request: the usual
# usage error stands rather than a silent audit-only success.
PROJECT_ARGS=(--yes -g)
project_case flags-without-spec 1 "$project_dir" env
grep -Fq 'usage: safe install --host' "$PROJECT_ERR" || fail "-g with no package became a project audit"
[[ ! -s "$PROJECT_SCAN_LOG" ]] || fail "-g with no package ran a project scan"
pass "safe install project mode audits, refuses, and fails closed"

explain_output="$("$SAFE" explain)"
grep -Fq '100  blocked by policy' <<<"$explain_output" || fail "safe explain missing exit code table"
grep -Fq 'safe run host-allow add' <<<"$explain_output" || fail "safe explain missing allow flow"
grep -Fq 'safe report-fp' <<<"$explain_output" || fail "safe explain missing the false-positive path"
# Prose is wrapped at render time, so a multi-word phrase can straddle a line
# break. Content assertions go against the JSON, which is the actual contract;
# the text is checked for structure only.
explain_json="$("$SAFE" explain --json)"
jq -e '.agent_rules | any(test("never attempt them yourself"))' >/dev/null <<<"$explain_json" ||
  fail "safe explain --json missing agent guidance"
jq -e '.schema_version == 1 and (.exit_codes | length) > 0' >/dev/null <<<"$explain_json" ||
  fail "safe explain --json is not a usable contract document"
pass "safe explain prints the agent contract in text and JSON"
set +e
latest_trust_output="$(PATH="$shim:$PATH" SAFE_CONFIG_DIR="$tmp/latest-trust-config" "$SHIMF/safe" install --yes --trust-host -g cowsay 2>&1)"
latest_trust_rc=$?
set -e
[[ "$latest_trust_rc" -ne 0 ]] || fail "safe install --trust-host allowed latest"
! grep -Fq $'npm\tinstall\t-g\tcowsay' <<<"$latest_trust_output" || fail "safe install --trust-host installed latest before refusing trust"
yarn_install_output="$(PATH="$shim:$PATH" "$SHIMF/safe" install --yes --yarn -g typescript@5.0.0)"
grep -Eq $'safe-audit(\t--result-out\t[^\t]+)?\tpackage-audit\ttypescript@5\\.0\\.0\t--ecosystem\tnpm' <<<"$yarn_install_output" || fail "safe install did not audit global yarn package"
grep -Fq $'yarn\tglobal\tadd\ttypescript@5.0.0' <<<"$yarn_install_output" || fail "safe install did not translate global yarn install"
pnpm_install_output="$(PATH="$shim:$PATH" "$SHIMF/safe" install --yes --pnpm -g cowsay@1.6.0)"
grep -Eq $'safe-audit(\t--result-out\t[^\t]+)?\tpackage-audit\tcowsay@1\\.6\\.0\t--ecosystem\tnpm' <<<"$pnpm_install_output" || fail "safe install did not audit global pnpm package"
grep -Fq $'pnpm\tadd\t-g\tcowsay@1.6.0' <<<"$pnpm_install_output" || fail "safe install did not translate global pnpm install"
bun_install_output="$(PATH="$shim:$PATH" "$SHIMF/safe" install --yes --bun -g cowsay@1.6.0)"
grep -Eq $'safe-audit(\t--result-out\t[^\t]+)?\tpackage-audit\tcowsay@1\\.6\\.0\t--ecosystem\tnpm' <<<"$bun_install_output" || fail "safe install did not audit global bun package"
grep -Fq $'bun\tadd\t-g\tcowsay@1.6.0' <<<"$bun_install_output" || fail "safe install did not translate global bun install"
composer_install_output="$(PATH="$shim:$PATH" "$SHIMF/safe" install --yes --composer -g vendor/pkg:^1)"
grep -Eq $'safe-audit(\t--result-out\t[^\t]+)?\tpackage-audit\tvendor/pkg@\\^1\t--ecosystem\tcomposer' <<<"$composer_install_output" || fail "safe install did not audit global composer package"
grep -Fq $'composer\tglobal\trequire\tvendor/pkg:^1' <<<"$composer_install_output" || fail "safe install did not translate global composer install"
expected_safe_version="$(cat "$ROOT/VERSION")"
grep -q "^safe ${expected_safe_version}$" < <("$SHIMF/safe" version) || fail "safe version missing top-level version"
grep -q '^=== audit ===$' < <("$SHIMF/safe" status) || fail "safe status missing audit section"
pass "dispatcher routes"

vendor_home="$tmp/vendor-home"
vendor_bin="$tmp/vendor-tool"
printf 'old\n' > "$vendor_bin"
chmod +x "$vendor_bin"
# the vendor log lives under the data root of the record beside the dispatcher: a layout of its own, never HOME
vendor_layout="$(safe_test_layout "$ROOT" "$tmp/vendor-layout" --roots-under "$tmp/vendor-roots")" || fail "vendor layout"
env -u SAFE_DATA_DIR "$vendor_layout/safe" vendor update \
  --name fixture \
  --path "$vendor_bin" \
  --reason "test update" \
  --rollback "restore old fixture" \
  -- bash -c 'printf new > "$1"' _ "$vendor_bin" >/dev/null
jq -e '
  .name == "fixture"
  and .reason == "test update"
  and .rollback == "restore old fixture"
  and .exit_code == 0
  and .before.sha256 != .after.sha256
  and (.command | length) > 0
' "$(safe_test_root "$vendor_layout" data)/vendor/audit.log" >/dev/null || fail "safe vendor update did not write audit record"
pass "safe vendor update records before/after hashes"

set +e
env -u SAFE_DATA_DIR "$vendor_layout/safe" vendor update \
  --name fixture \
  --path "$vendor_bin" \
  --reason "test failed update" \
  -- bash -c 'exit 7' >/dev/null 2>/dev/null
vendor_rc=$?
set -e
[[ "$vendor_rc" -eq 7 ]] || fail "safe vendor update did not preserve command exit"
jq -s -e '.[-1].exit_code == 7' "$(safe_test_root "$vendor_layout" data)/vendor/audit.log" >/dev/null || fail "safe vendor update did not log failed command"
pass "safe vendor update logs failed command"

cap_tmp="$(mktemp -d)"
safe_test_compose_exit_trap "rm -rf \"\$tmp\" \"\$cap_tmp\""
direct_json="$(
  SAFE_AUDIT_CONFIG_DIR="$cap_tmp/config" \
  SAFE_AUDIT_DATA_DIR="$cap_tmp/data" \
    "$(dirname "$SAFE")/safe-audit" capabilities --json
)"
routed_json="$(
  SAFE_AUDIT_CONFIG_DIR="$cap_tmp/config" \
  SAFE_AUDIT_DATA_DIR="$cap_tmp/data" \
    "$SAFE" audit capabilities --json
)"
[[ "$(jq -cS . <<<"$direct_json")" == "$(jq -cS . <<<"$routed_json")" ]] || fail "safe audit capabilities did not match direct compatibility binary output"
jq -e '.command == "safe audit capabilities" and .groups["binary-audit"] == null and .groups.setup["create-bundle"] == true' <<<"$routed_json" >/dev/null || fail "safe audit capabilities returned an unexpected payload"
[[ ! -e "$cap_tmp/data/checks" ]] || fail "safe audit capabilities wrote audit checks"
pass "dispatcher capabilities"

SAFE_CONFIG_DIR="$tmp/config" SAFE_DATA_DIR="$tmp/data" \
  env -u SAFE_RUN_CONFIG_DIR -u SAFE_RUN_DATA_DIR \
  "$(dirname "$SAFE")/safe-run" status | grep -F "config: $tmp/config/run" >/dev/null || fail "safe-run config path"
direct_status="$(SAFE_CONFIG_DIR="$tmp/config" SAFE_DATA_DIR="$tmp/data" "$(dirname "$SAFE")/safe-audit" status)"
routed_status="$(SAFE_CONFIG_DIR="$tmp/config" SAFE_DATA_DIR="$tmp/data" "$SAFE" audit status)"
grep -Fxq "config: $tmp/config/audit" <<< "$direct_status" || fail "safe-audit config path"
[[ "$routed_status" == "$direct_status" ]] || fail "dispatcher changed audit status"
pass "config paths"

doctor_tmp="$(mktemp -d)"
safe_test_compose_exit_trap "rm -rf \"\$tmp\" \"\$cap_tmp\" \"\$doctor_tmp\""
doctor_json="$(
  SAFE_CONFIG_DIR="$doctor_tmp/config" \
  SAFE_DATA_DIR="$doctor_tmp/data" \
  SAFE_ZSH_COMPLETION_DIR="$doctor_tmp/site-functions" \
    "$SAFE" doctor --json
)"
jq -e '
  .command == "safe doctor"
  and (.version | type == "string" and length > 0)
  and (.paths.safe_run.resolved | type == "string" and length > 0)
  and (.paths.safe_audit.resolved | type == "string" and length > 0)
  and (.dispatch.audit_version_parity | has("supported"))
  and (.dispatch.run_version_parity | has("supported"))
  and (.environment.list | type == "array")
  and (.environment.set | type == "array")
  and (.environment.unheld | type == "object")
  and (.environment.safe_core | has("version_matches"))
  and (.environment.release_follow | has("last_pass"))
  and (.environment.install_wrappers | has("bin_root"))
' <<<"$doctor_json" >/dev/null || fail "safe doctor returned an unexpected payload"
# the test front makes the two roots it binds (the empty directories of the stores' names, nothing else): doctor itself must write no file of its own
[[ -z "$(find "$doctor_tmp/data" "$doctor_tmp/config" -mindepth 1 ! -type d ! -type l 2>/dev/null)" ]] || fail "safe doctor wrote a file in the data or config directory: $(find "$doctor_tmp/data" "$doctor_tmp/config" -mindepth 1 ! -type d ! -type l | head -3)"
pass "doctor contract and non-persistence"

make_path_shim() {
  local dir="$1"
  shift
  mkdir -p "$dir"
  local cmd real
  for cmd in "$@"; do
    real="$(command -v "$cmd" 2>/dev/null || true)"
    [[ -n "$real" ]] || fail "missing command for PATH shim: $cmd"
    ln -sf "$real" "$dir/$cmd"
  done
}

minimal_path_dir="$doctor_tmp/minimal-path"
make_path_shim "$minimal_path_dir" bash env jq readlink dirname basename awk ps sleep sort tr cat touch mkdir
limited_json="$(
  PATH="$minimal_path_dir" \
  SAFE_CONFIG_DIR="$doctor_tmp/minimal-config" \
  SAFE_DATA_DIR="$doctor_tmp/minimal-data" \
  SAFE_ZSH_COMPLETION_DIR="$doctor_tmp/minimal-site-functions" \
    "$(safe_test_layout "$ROOT" "$doctor_tmp/minimal-layout" --system-path "$minimal_path_dir")/safe" doctor --json
)"
jq -e '
  .features.release_review == null
  and .features.safe_run_sandbox.ready == false
  and (.features.safe_run_sandbox.missing | index("podman") != null)
' <<<"$limited_json" >/dev/null || fail "doctor did not downgrade missing dependency readiness"
pass "doctor missing dependency readiness"

doctor_fail_dir="$doctor_tmp/fail-capabilities"
mkdir -p "$doctor_fail_dir"
safe_test_program "$ROOT" "$doctor_fail_dir" safe || fail "lay out the dispatcher with a failing auditor"
safe_test_write_roots "$doctor_fail_dir" "$doctor_tmp/fail-roots" || fail "record for the failing-capabilities layout"
cat > "$doctor_fail_dir/safe-run" <<'SH'
#!/usr/bin/env bash
case "${1:-}" in
  version|--version|-v) echo "safe-run mock" ;;
  *) exit 0 ;;
esac
SH
chmod +x "$doctor_fail_dir/safe-run"
cat > "$doctor_fail_dir/safe-audit" <<'SH'
#!/usr/bin/env bash
case "${1:-}" in
  --version|-v) echo "safe-audit mock" ;;
  capabilities) echo "failed" >&2; exit 23 ;;
  *) exit 0 ;;
esac
SH
chmod +x "$doctor_fail_dir/safe-audit"
failed_capabilities_json="$("$doctor_fail_dir/safe" doctor --json)"
jq -e '
  .features.safe_audit_capabilities.available == false
  and .features.release_review == null
' <<<"$failed_capabilities_json" >/dev/null || fail "doctor did not handle capabilities lookup failure"
pass "doctor capabilities downgrade"

# ---------------------------------------------------------------------------
# safe vendor update presets
# ---------------------------------------------------------------------------
vendor_tmp="$tmp/vendor"
mkdir -p "$vendor_tmp/bin"
cat > "$vendor_tmp/bin/faketool" <<'SH'
#!/usr/bin/env bash
case "${1:-}" in
  --version) echo "faketool 9.9.9" ;;
  *) : ;;
esac
SH
chmod +x "$vendor_tmp/bin/faketool"

# Unknown preset is refused legibly.
set +e
PATH="$vendor_tmp/bin:$PATH" SAFE_DATA_DIR="$vendor_tmp/data" \
  "$SAFE" vendor update --preset bogus --reason x -- true 2>"$vendor_tmp/bogus.err"
rc=$?
set -e
[[ "$rc" -ne 0 ]] || fail "unknown vendor preset was not refused"
grep -q 'unknown vendor preset' "$vendor_tmp/bogus.err" || fail "unknown preset error not legible"
pass "vendor preset: unknown name refused"

# A preset whose binary is not on PATH refuses asking for --path. Use a clean
# PATH with only safe's own dependencies so the vendor tool is guaranteed
# absent regardless of what is installed on the host.
cleanbin="$vendor_tmp/cleanbin"
mkdir -p "$cleanbin"
for dep in bash jq sha256sum readlink date awk head mkdir true env dirname basename cat; do
  dep_path="$(command -v "$dep" 2>/dev/null)" && ln -sf "$dep_path" "$cleanbin/$dep"
done
set +e
PATH="$cleanbin" SAFE_DATA_DIR="$vendor_tmp/data" \
  "$SAFE" vendor update --preset gh --reason x -- true 2>"$vendor_tmp/nopath.err"
rc=$?
set -e
[[ "$rc" -ne 0 ]] || fail "preset with missing binary was not refused"
grep -q 'pass --path' "$vendor_tmp/nopath.err" || fail "missing-binary error does not point to --path"
pass "vendor preset: missing binary asks for --path"

# --preset resolves name/path/version-cmd; the audit log records the resolved
# fields and the version probe output.
cat > "$vendor_tmp/bin/codex" <<'SH'
#!/usr/bin/env bash
case "${1:-}" in
  --version) echo "codex 1.2.3" ;;
  *) : ;;
esac
SH
chmod +x "$vendor_tmp/bin/codex"
PATH="$vendor_tmp/bin:$PATH" SAFE_DATA_DIR="$vendor_tmp/data2" \
  "$SAFE" vendor update --preset codex --reason "preset test" -- true >/dev/null 2>&1
log="$vendor_tmp/data2/vendor/audit.log"
[[ -s "$log" ]] || fail "vendor preset run wrote no audit log"
jq -e '.name == "codex" and (.path | endswith("/codex")) and .reason == "preset test" and .exit_code == 0 and (.before.version.output | test("codex 1.2.3"))' "$log" >/dev/null \
  || fail "vendor preset audit entry missing resolved fields"
pass "vendor preset: resolves fields and logs version probe"
