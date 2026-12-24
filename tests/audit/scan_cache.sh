#!/usr/bin/env bash
# Scan cache suite: a --deps-only scan whose dependency evidence is unchanged
# replays the recorded result instead of re-running scanners. Hermetic — every
# scanner is a logging stub on PATH, so "did the scanners run again?" is a
# direct assertion on the invocation log, not a timing guess.
#
# The cache may only ever SKIP work. Every doubt (corrupt entry, missing or
# malformed timestamp, expired TTL, unhashable evidence) must fall through to a
# real scan, so those paths are asserted here too.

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
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/report-core" || exit 1
SAFE_AUDIT="$(safe_test_front "$(safe_test_layout "$ROOT" "$TEST_ROOT/layout" --tools-dir "$MOCKBIN" --probe-dir "$MOCKBIN")")/safe-audit"

# Every scanner logs its invocation and emits the minimal valid document the
# scan pipeline expects on stdout.
for tool in osv-scanner grype syft govulncheck cargo-audit pip-audit socket npm composer cargo; do
  cat > "$MOCKBIN/$tool" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$(basename -- "$0")" >> "${SCANNER_LOG:-/dev/null}"
# Lets a case mutate the dependency evidence WHILE the scanners are running,
# which is the window between key derivation and cache store.
[[ -n "${MUTATE_TARGET:-}" && -f "${MUTATE_TARGET:-}" ]] && printf '\n' >> "$MUTATE_TARGET"
case "$(basename -- "$0")" in
  osv-scanner) printf '{"results":[]}\n' ;;
  grype)
    printf '%s\n' "${GRYPE_DB_AUTO_UPDATE-unset}" > "$HOME/grype-update"
    if [[ -e "$HOME/reject-db" ]]; then exit 1; fi
    printf '{"matches":[]}\n' ;;
  syft)        printf '{"components":[],"metadata":{"tools":[{"name":"syft"}]}}\n' ;;
  # Clean, VALID output in each scanner own shape: an unreadable answer would
  # be status:"error", which correctly refuses to cache and would make every
  # assertion here about the wrong thing.
  npm)         printf '{"metadata":{"vulnerabilities":{"info":0,"low":0,"moderate":0,"high":0,"critical":0,"total":0}}}\n' ;;
  composer)    printf '{"advisories":{}}\n' ;;
  cargo)       printf '{"vulnerabilities":{"list":[]}}\n' ;;
  pip-audit)   printf '{"dependencies":[]}\n' ;;
  govulncheck) printf '{"config":{"protocol_version":"v1.0.0"}}\n' ;;
  *)           printf '{}\n' ;;
esac
exit 0
STUB
  chmod +x "$MOCKBIN/$tool"
done

# `composer` needs more than the shared stub: the cache policy branches on
# WHICH state answered the audit, and composer decides that from the working
# directory. This models the three real lanes — nothing declared, no readable
# installed tree (refuse, and safe reruns with --locked), an installed tree
# that answers — including composer's rule that a recorded package whose
# install directory is absent is dropped from the repository.
cat > "$MOCKBIN/composer" <<'STUB'
#!/usr/bin/env bash
printf 'composer
' >> "${SCANNER_LOG:-/dev/null}"
[[ -n "${MUTATE_TARGET:-}" && -f "${MUTATE_TARGET:-}" ]] && printf '
' >> "$MUTATE_TARGET"
if [[ " $* " == *" --locked "* ]]; then
  printf '{"advisories":{}}
'
  exit 0
fi
if ! jq -e '((.require // {}) | length) > 0' composer.json >/dev/null 2>&1; then
  printf 'No packages - skipping audit.
' >&2
  exit 0
fi
vendor="$(jq -r '.config["vendor-dir"] // "vendor"' composer.json 2>/dev/null || printf 'vendor')"
[[ -n "$vendor" ]] || vendor="vendor"
installed=0
while IFS= read -r name; do
  [[ -n "$name" ]] || continue
  [[ -d "$vendor/$name" ]] && installed=1
done < <(jq -r '.packages[]?.name // empty' "$vendor/composer/installed.json" 2>/dev/null)
if (( installed == 0 )); then
  printf 'No installed packages found. Please run "composer install" before running "audit" or pass "--locked" to audit the lock file.
' >&2
  exit 1
fi
printf '{"advisories":{}}
'
exit 0
STUB
chmod +x "$MOCKBIN/composer"

CASE_DIR=""
CASE_HOME=""
CASE_PROJECT=""
CASE_RESULT=""
SCANNER_LOG=""
OUT_FILE=""

prepare_case() {
  local name="$1"
  CASE_DIR="$TEST_ROOT/case-$name"
  CASE_HOME="$CASE_DIR/home"
  CASE_PROJECT="$CASE_DIR/project"
  SCANNER_LOG="$CASE_DIR/scanners.log"
  OUT_FILE="$CASE_DIR/scan.out"
  mkdir -p "$CASE_HOME" "$CASE_PROJECT" "$CASE_DIR/audit-config" "$CASE_DIR/audit-data"
  : > "$SCANNER_LOG"
  printf '{"name":"demo","version":"1.0.0"}\n' > "$CASE_PROJECT/package.json"
  printf '{"lockfileVersion":3,"packages":{}}\n' > "$CASE_PROJECT/package-lock.json"
}

# run_scan [scan flags...]
run_scan() {
  : > "$SCANNER_LOG"
  set +e
  (
    cd "$CASE_PROJECT" || exit 99
    env \
      HOME="$CASE_HOME" \
      PATH="$MOCKBIN:/usr/bin:/bin" \
      SCANNER_LOG="$SCANNER_LOG" \
      MUTATE_TARGET="${MUTATE_TARGET:-}" \
      SAFE_AUDIT_SCAN_CACHE_TTL_SECONDS="${SAFE_AUDIT_SCAN_CACHE_TTL_SECONDS:-86400}" \
      SAFE_AUDIT_CONFIG_DIR="$CASE_DIR/audit-config" \
      SAFE_AUDIT_DATA_DIR="$CASE_DIR/audit-data" \
      "$SAFE_AUDIT" repo-audit . --deps-only "$@"
  ) > "$OUT_FILE" 2>&1
  STATUS=$?
  set -e
}

run_scan_source_mode() {
  : > "$SCANNER_LOG"
  set +e
  (
    cd "$CASE_PROJECT" || exit 99
    env \
      HOME="$CASE_HOME" \
      PATH="$MOCKBIN:/usr/bin:/bin" \
      SCANNER_LOG="$SCANNER_LOG" \
      MUTATE_TARGET="${MUTATE_TARGET:-}" \
      SAFE_AUDIT_SCAN_CACHE_TTL_SECONDS="${SAFE_AUDIT_SCAN_CACHE_TTL_SECONDS:-86400}" \
      SAFE_AUDIT_CONFIG_DIR="$CASE_DIR/audit-config" \
      SAFE_AUDIT_DATA_DIR="$CASE_DIR/audit-data" \
      "$SAFE_AUDIT" repo-audit .
  ) > "$OUT_FILE" 2>&1
  STATUS=$?
  set -e
}

scanner_invocations() {
  wc -l < "$SCANNER_LOG" | tr -d ' '
}

cache_entries() {
  find "$CASE_DIR/audit-data/scan-cache" -maxdepth 1 -name '*.json' 2>/dev/null | wc -l | tr -d ' '
}

assert_hit() {
  local label="$1"
  if ! grep -Fq 'scan cache hit' "$OUT_FILE"; then
    printf 'expected a cache hit; output:\n%s\n' "$(cat "$OUT_FILE")" >&2
    fail "$label"
    return 1
  fi
  return 0
}

assert_no_hit() {
  local label="$1"
  if grep -Fq 'scan cache hit' "$OUT_FILE"; then
    printf 'unexpected cache hit; output:\n%s\n' "$(cat "$OUT_FILE")" >&2
    fail "$label"
    return 1
  fi
  return 0
}

assert_scanners_ran() {
  local label="$1"
  if [[ "$(scanner_invocations)" -eq 0 ]]; then
    printf 'expected scanner invocations, log is empty\n' >&2
    fail "$label"
    return 1
  fi
  return 0
}

assert_no_scanners() {
  local label="$1"
  if [[ "$(scanner_invocations)" -ne 0 ]]; then
    printf 'expected no scanner invocations, got:\n%s\n' "$(cat "$SCANNER_LOG")" >&2
    fail "$label"
    return 1
  fi
  return 0
}

assert_verdict_rendered() {
  local label="$1"
  if ! grep -Fq 'VERDICT:' "$OUT_FILE"; then
    printf 'cached replay did not render a verdict; output:\n%s\n' "$(cat "$OUT_FILE")" >&2
    fail "$label"
    return 1
  fi
  return 0
}

cache_entry_path() {
  find "$CASE_DIR/audit-data/scan-cache" -maxdepth 1 -name '*.json' | head -n 1
}

case_cold_scan_runs_scanners_and_caches() {
  prepare_case "cold-scan"
  run_scan
  [[ "$STATUS" -eq 0 ]] || { printf 'scan exited %s\n%s\n' "$STATUS" "$(cat "$OUT_FILE")" >&2; fail "$FUNCNAME"; return; }
  assert_no_hit "$FUNCNAME" || return
  assert_scanners_ran "$FUNCNAME" || return
  [[ "$(cache_entries)" -eq 1 ]] || { printf 'expected 1 cache entry, got %s\n' "$(cache_entries)" >&2; fail "$FUNCNAME"; return; }
  pass "$FUNCNAME"
}

case_unchanged_evidence_hits_cache_without_scanners() {
  prepare_case "cache-hit"
  run_scan
  assert_scanners_ran "$FUNCNAME" || return
  local cold_verdict
  cold_verdict="$(grep -E '^VERDICT:' "$OUT_FILE" | head -n 1)"

  run_scan
  [[ "$STATUS" -eq 0 ]] || { printf 'cached scan exited %s\n' "$STATUS" >&2; fail "$FUNCNAME"; return; }
  assert_hit "$FUNCNAME" || return
  # The whole point: the scanners are not re-run.
  assert_no_scanners "$FUNCNAME" || return
  assert_verdict_rendered "$FUNCNAME" || return
  # And the replayed verdict is the recorded one, not a fresh guess.
  [[ "$(grep -E '^VERDICT:' "$OUT_FILE" | head -n 1)" == "$cold_verdict" ]] || { fail "$FUNCNAME"; return; }
  pass "$FUNCNAME"
}

case_lockfile_change_invalidates() {
  prepare_case "invalidate"
  run_scan
  assert_scanners_ran "$FUNCNAME" || return
  run_scan
  assert_hit "$FUNCNAME" || return

  printf '{"lockfileVersion":3,"packages":{"node_modules/x":{"version":"1.0.0"}}}\n' > "$CASE_PROJECT/package-lock.json"
  run_scan
  assert_no_hit "$FUNCNAME" || return
  assert_scanners_ran "$FUNCNAME" || return
  [[ "$(cache_entries)" -eq 2 ]] || { printf 'expected 2 cache entries, got %s\n' "$(cache_entries)" >&2; fail "$FUNCNAME"; return; }

  # The new evidence caches in its own right.
  run_scan
  assert_hit "$FUNCNAME" || return
  assert_no_scanners "$FUNCNAME" || return
  pass "$FUNCNAME"
}

case_manifest_change_invalidates() {
  prepare_case "invalidate-manifest"
  run_scan
  run_scan
  assert_hit "$FUNCNAME" || return
  # Manifests are evidence too, not just lockfiles.
  printf '{"name":"demo","version":"1.0.1","dependencies":{"left-pad":"^1.3.0"}}\n' > "$CASE_PROJECT/package.json"
  run_scan
  assert_no_hit "$FUNCNAME" || return
  assert_scanners_ran "$FUNCNAME" || return
  pass "$FUNCNAME"
}

case_workspace_covered_rows_follow_the_root_lockfile_and_member_manifest() {
  prepare_case "ws-covered"
  mkdir -p "$CASE_PROJECT/packages/ui"
  printf '{"name":"ws","version":"1.0.0","workspaces":["packages/*"]}\n' > "$CASE_PROJECT/package.json"
  printf '{"name":"@ws/ui","version":"1.0.0","dependencies":{"kept":"1.0.0"}}\n' > "$CASE_PROJECT/packages/ui/package.json"
  local lock_ok='{"lockfileVersion":3,"packages":{"":{"name":"ws","workspaces":["packages/*"]},"packages/ui":{"name":"@ws/ui","version":"1.0.0","dependencies":{"kept":"1.0.0"}},"node_modules/@ws/ui":{"resolved":"packages/ui","link":true},"node_modules/kept":{"version":"1.0.0"}}}'
  printf '%s\n' "$lock_ok" > "$CASE_PROJECT/package-lock.json"
  local covered_line="npm-audit: covered (covered by the workspace root's lockfile)"

  run_scan
  [[ "$STATUS" -eq 0 ]] || { printf 'scan exited %s\n%s\n' "$STATUS" "$(cat "$OUT_FILE")" >&2; fail "$FUNCNAME"; return; }
  grep -Fq "$covered_line" "$OUT_FILE" || { printf 'cold scan: no covered row\n%s\n' "$(cat "$OUT_FILE")" >&2; fail "$FUNCNAME"; return; }
  [[ "$(cache_entries)" -eq 1 ]] || { printf 'a covered result must be cached (entries: %s)\n' "$(cache_entries)" >&2; fail "$FUNCNAME"; return; }
  run_scan
  assert_hit "$FUNCNAME" || return
  assert_no_scanners "$FUNCNAME" || return
  grep -Fq "$covered_line" "$OUT_FILE" || { printf 'cached replay: no covered row\n%s\n' "$(cat "$OUT_FILE")" >&2; fail "$FUNCNAME"; return; }

  # (a) The member leaves the root lockfile: the cached "covered" must not be replayed.
  printf '{"lockfileVersion":3,"packages":{"":{"name":"ws","workspaces":["packages/*"]}}}\n' > "$CASE_PROJECT/package-lock.json"
  run_scan
  assert_no_hit "$FUNCNAME (member removed from the lockfile)" || return
  assert_scanners_ran "$FUNCNAME (member removed from the lockfile)" || return
  grep -Fq "$covered_line" "$OUT_FILE" && { printf 'stale covered after the member left the lockfile\n%s\n' "$(cat "$OUT_FILE")" >&2; fail "$FUNCNAME"; return; }
  grep -Fq 'npm-audit: unsupported (no lockfile: these npm dependencies are not audited)' "$OUT_FILE" \
    || { printf 'member not a gap after removal\n%s\n' "$(cat "$OUT_FILE")" >&2; fail "$FUNCNAME"; return; }

  # (b) The member's entry in the lockfile changes: its manifest is now ahead of the lockfile.
  printf '%s\n' "$lock_ok" | sed 's/"kept":"1.0.0"}},"node_modules/"kept":"0.9.0"}},"node_modules/' > "$CASE_PROJECT/package-lock.json"
  run_scan
  assert_no_hit "$FUNCNAME (member entry changed)" || return
  grep -Fq "$covered_line" "$OUT_FILE" && { printf 'stale covered after the entry changed\n' >&2; fail "$FUNCNAME"; return; }

  # (c) Back to the matching lockfile: covered again, then cached.
  printf '%s\n' "$lock_ok" > "$CASE_PROJECT/package-lock.json"
  run_scan
  grep -Fq "$covered_line" "$OUT_FILE" || { printf 'covered not restored\n%s\n' "$(cat "$OUT_FILE")" >&2; fail "$FUNCNAME"; return; }
  run_scan
  assert_hit "$FUNCNAME (restored)" || return

  # (d) The member's manifest moves ahead of the lockfile after a cached covered result.
  printf '{"name":"@ws/ui","version":"1.0.0","dependencies":{"kept":"1.0.0","ahead":"2.0.0"}}\n' > "$CASE_PROJECT/packages/ui/package.json"
  run_scan
  assert_no_hit "$FUNCNAME (manifest ahead)" || return
  assert_scanners_ran "$FUNCNAME (manifest ahead)" || return
  grep -Fq "$covered_line" "$OUT_FILE" && { printf 'stale covered after the manifest moved ahead\n%s\n' "$(cat "$OUT_FILE")" >&2; fail "$FUNCNAME"; return; }
  grep -Fq "npm-audit: unsupported (workspace member manifest out of step with the workspace root's lockfile: these npm dependencies are not audited)" "$OUT_FILE" \
    || { printf 'out-of-step member not named a gap\n%s\n' "$(cat "$OUT_FILE")" >&2; fail "$FUNCNAME"; return; }

  # (d2) A dependency's record leaves the lockfile (the member's entry still agrees with its manifest): the cached covered is not replayed
  printf '%s\n' "${lock_ok/,\"node_modules\/kept\":\{\"version\":\"1.0.0\"\}/}" > "$CASE_PROJECT/package-lock.json"
  jq -e '.packages["node_modules/kept"] == null' "$CASE_PROJECT/package-lock.json" >/dev/null || { fail "$FUNCNAME (setup: the record was not removed)"; return; }
  printf '{"name":"@ws/ui","version":"1.0.0","dependencies":{"kept":"1.0.0"}}\n' > "$CASE_PROJECT/packages/ui/package.json"
  run_scan
  assert_no_hit "$FUNCNAME (dependency record removed)" || return
  grep -Fq "$covered_line" "$OUT_FILE" && { printf 'stale covered after the record left the lockfile\n%s\n' "$(cat "$OUT_FILE")" >&2; fail "$FUNCNAME"; return; }
  grep -Fq "npm-audit: unsupported (workspace member declares a dependency the workspace root's lockfile does not resolve: these npm dependencies are not audited)" "$OUT_FILE" \
    || { printf 'unresolved member not named a gap\n%s\n' "$(cat "$OUT_FILE")" >&2; fail "$FUNCNAME"; return; }
  printf '%s\n' "$lock_ok" > "$CASE_PROJECT/package-lock.json"

  # (e) The root lockfile becomes a symbolic link to identical bytes: a different kind of evidence, never a hit,
  # and a symbolic-link lockfile covers nothing.
  printf '{"name":"@ws/ui","version":"1.0.0","dependencies":{"kept":"1.0.0"}}\n' > "$CASE_PROJECT/packages/ui/package.json"
  run_scan
  grep -Fq "$covered_line" "$OUT_FILE" || { fail "$FUNCNAME (setup)"; return; }
  cp -- "$CASE_PROJECT/package-lock.json" "$CASE_DIR/real-lock.json"
  rm -- "$CASE_PROJECT/package-lock.json"
  ln -s "$CASE_DIR/real-lock.json" "$CASE_PROJECT/package-lock.json"
  run_scan
  assert_no_hit "$FUNCNAME (lockfile became a symbolic link)" || return
  grep -Fq "$covered_line" "$OUT_FILE" && { printf 'stale covered after a symlink swap\n' >&2; fail "$FUNCNAME"; return; }
  pass "$FUNCNAME"
}

case_workspace_private_filter_keys_the_original_lockfile() {
  # Under --filter-private-npm the scanners read a copy of the root lockfile from which the private dependency is gone (also from the member's
  # entry); the member's coverage still compares the manifest with the original. A change only the original shows must not replay a cached "covered".
  prepare_case "ws-private-filter"
  local saved_audit="$SAFE_AUDIT" layout cfg
  safe_core_test_prepare "$ROOT" "$CASE_DIR/safe-core" || { fail "$FUNCNAME: safe-core cannot be built"; return; }
  layout="$(safe_test_layout "$ROOT" "$CASE_DIR/layout" --tools-dir "$MOCKBIN" --probe-dir "$MOCKBIN")"
  cfg="$CASE_DIR/run-config"
  mkdir -p "$cfg"
  "$layout/safe-core" private-trust registry-add --policy "$cfg/private-registries.json" --id corp --ecosystem npm \
    --origin https://npm.corp.example/api/npm --namespace '@corp/*' >/dev/null || { fail "$FUNCNAME: cannot register the private namespace"; return; }
  SAFE_AUDIT="$(safe_test_front "$layout")/safe-audit"
  export SAFE_RUN_CONFIG_DIR="$cfg"
  mkdir -p "$CASE_PROJECT/packages/ui"
  printf '{"name":"ws","version":"1.0.0","workspaces":["packages/*"]}\n' > "$CASE_PROJECT/package.json"
  printf '{"name":"@ws/ui","version":"1.0.0","dependencies":{"@corp/lib":"^1.0.0","kept":"1.0.0"}}\n' > "$CASE_PROJECT/packages/ui/package.json"
  local lock='{"lockfileVersion":3,"packages":{"":{"name":"ws","workspaces":["packages/*"]},"packages/ui":{"name":"@ws/ui","version":"1.0.0","dependencies":{"@corp/lib":"SPEC","kept":"1.0.0"}},"node_modules/@ws/ui":{"resolved":"packages/ui","link":true},"node_modules/@corp/lib":{"version":"1.0.0","resolved":"https://npm.corp.example/api/npm/@corp/lib/-/lib-1.0.0.tgz","integrity":"sha512-x"},"node_modules/kept":{"version":"1.0.0"}}}'
  printf '%s\n' "${lock/SPEC/^1.0.0}" > "$CASE_PROJECT/package-lock.json"
  local covered_line="npm-audit: covered (covered by the workspace root's lockfile)"
  run_scan --filter-private-npm
  grep -Fq "$covered_line" "$OUT_FILE" || { printf 'cold scan: no covered row\n%s\n' "$(cat "$OUT_FILE")" >&2; SAFE_AUDIT="$saved_audit"; unset SAFE_RUN_CONFIG_DIR; fail "$FUNCNAME"; return; }
  grep -Fq 'Private npm filter: 1 private-registry lockfile entry(ies) omitted' "$OUT_FILE" \
    || { printf 'the filter did not run on the fixture\n%s\n' "$(cat "$OUT_FILE")" >&2; SAFE_AUDIT="$saved_audit"; unset SAFE_RUN_CONFIG_DIR; fail "$FUNCNAME"; return; }
  run_scan --filter-private-npm
  assert_hit "$FUNCNAME" || { SAFE_AUDIT="$saved_audit"; unset SAFE_RUN_CONFIG_DIR; return; }
  # only the original differs: the private dependency's spec in the member's entry
  printf '%s\n' "${lock/SPEC/^2.0.0}" > "$CASE_PROJECT/package-lock.json"
  run_scan --filter-private-npm
  SAFE_AUDIT="$saved_audit"; unset SAFE_RUN_CONFIG_DIR
  assert_no_hit "$FUNCNAME (original lockfile changed, filtered copy the same)" || return
  grep -Fq "$covered_line" "$OUT_FILE" && { printf 'stale covered\n%s\n' "$(cat "$OUT_FILE")" >&2; fail "$FUNCNAME"; return; }
  pass "$FUNCNAME"
}

case_no_cache_flag_bypasses() {
  prepare_case "grype-local"
  run_scan --no-cache --grype-local-db --filter-private-npm
  grep -qx false "$CASE_HOME/grype-update" || { fail "bounded Grype update"; return; }
  : > "$CASE_HOME/reject-db"
  run_scan --no-cache --grype-local-db --result-out "$CASE_DIR/db-error.json"
  jq -e '.tool_status.grype.status == "error"' "$CASE_DIR/db-error.json" >/dev/null || { fail "unusable Grype DB"; return; }
  prepare_case "no-cache-flag"
  run_scan
  grep -qx unset "$CASE_HOME/grype-update" || { fail "ordinary Grype refresh"; return; }
  run_scan
  assert_hit "$FUNCNAME" || return

  run_scan --no-cache
  assert_no_hit "$FUNCNAME" || return
  assert_scanners_ran "$FUNCNAME" || return

  # --no-cache bypasses the read; the following plain scan still hits.
  run_scan
  assert_hit "$FUNCNAME" || return
  pass "$FUNCNAME"
}

case_source_mode_is_never_cached() {
  prepare_case "source-mode"
  run_scan_source_mode
  assert_no_hit "$FUNCNAME" || return
  [[ "$(cache_entries)" -eq 0 ]] || { printf 'source scan wrote a cache entry\n' >&2; fail "$FUNCNAME"; return; }
  run_scan_source_mode
  assert_no_hit "$FUNCNAME" || return
  assert_scanners_ran "$FUNCNAME" || return
  pass "$FUNCNAME"
}

case_expired_entry_falls_through() {
  prepare_case "expired"
  run_scan
  run_scan
  assert_hit "$FUNCNAME" || return

  # Backdate the entry past the 24h TTL.
  local entry tmp
  entry="$(cache_entry_path)"
  [[ -n "$entry" ]] || { fail "$FUNCNAME"; return; }
  tmp="$entry.tmp"
  jq --argjson t "$(( $(date +%s) - 90000 ))" '._cache.created_epoch = $t' "$entry" > "$tmp"
  mv "$tmp" "$entry"

  run_scan
  assert_no_hit "$FUNCNAME" || return
  assert_scanners_ran "$FUNCNAME" || return
  pass "$FUNCNAME"
}

case_corrupt_entry_falls_through() {
  prepare_case "corrupt"
  run_scan
  run_scan
  assert_hit "$FUNCNAME" || return

  local entry
  entry="$(cache_entry_path)"
  printf 'not json at all\n' > "$entry"
  run_scan
  assert_no_hit "$FUNCNAME" || return
  assert_scanners_ran "$FUNCNAME" || return
  [[ "$STATUS" -eq 0 ]] || { printf 'corrupt cache broke the scan (exit %s)\n' "$STATUS" >&2; fail "$FUNCNAME"; return; }

  # A structurally valid entry that is not a scan result is refused too.
  run_scan
  entry="$(cache_entry_path)"
  printf '{"_cache":{"created_epoch":%s},"unrelated":true}\n' "$(date +%s)" > "$entry"
  run_scan
  assert_no_hit "$FUNCNAME" || return
  assert_scanners_ran "$FUNCNAME" || return
  pass "$FUNCNAME"
}

case_missing_timestamp_falls_through() {
  prepare_case "no-timestamp"
  run_scan
  local entry tmp
  entry="$(cache_entry_path)"
  tmp="$entry.tmp"
  jq 'del(._cache.created_epoch)' "$entry" > "$tmp"
  mv "$tmp" "$entry"
  run_scan
  assert_no_hit "$FUNCNAME" || return
  assert_scanners_ran "$FUNCNAME" || return
  pass "$FUNCNAME"
}

case_no_evidence_is_not_cacheable() {
  prepare_case "no-evidence"
  rm -f "$CASE_PROJECT/package.json" "$CASE_PROJECT/package-lock.json"
  printf 'nothing to see\n' > "$CASE_PROJECT/README.md"
  run_scan
  [[ "$(cache_entries)" -eq 0 ]] || { printf 'cached a scan with no dependency evidence\n' >&2; fail "$FUNCNAME"; return; }
  run_scan
  assert_no_hit "$FUNCNAME" || return
  pass "$FUNCNAME"
}

# --------------------------------------------------------------------------
# An entry is only replayable for the request that produced it, from a safe
# that computes verdicts the same way. Everything else is a miss — never an
# error, and never someone else's verdict.
# --------------------------------------------------------------------------

# edit_entry <jq program>
edit_entry() {
  local entry tmp
  entry="$(cache_entry_path)"
  [[ -n "$entry" ]] || return 1
  tmp="$entry.tmp"
  jq "$1" "$entry" > "$tmp" && mv "$tmp" "$entry"
}

# assert_miss_after_edit <label> <jq program>
assert_miss_after_edit() {
  local label="$1" program="$2"
  edit_entry "$program" || { printf 'no cache entry to edit\n' >&2; fail "$label"; return 1; }
  run_scan
  # Exit status matters as much as the miss: a cache problem that aborts the
  # scan reads to a PATH wrapper as "scan failed", and the wrapper's
  # non-critical-failure branch then lets the install proceed unscanned.
  [[ "$STATUS" -eq 0 ]] || { printf 'scan exited %s after cache edit\n%s\n' "$STATUS" "$(cat "$OUT_FILE")" >&2; fail "$label"; return 1; }
  assert_no_hit "$label" || return 1
  assert_scanners_ran "$label" || return 1
  return 0
}

case_foreign_envelope_falls_through() {
  prepare_case "foreign-envelope"
  run_scan
  run_scan
  assert_hit "$FUNCNAME" || return

  # A full, fresh, structurally perfect document that answers a DIFFERENT
  # question: same file, wrong key.
  assert_miss_after_edit "$FUNCNAME" '._cache.key = "wrong-key"' || return
  run_scan
  assert_hit "$FUNCNAME" || return
  assert_miss_after_edit "$FUNCNAME" '._cache.target = "/somewhere/else"' || return
  run_scan
  assert_hit "$FUNCNAME" || return
  assert_miss_after_edit "$FUNCNAME" '._cache.machine = "other-host"' || return
  run_scan
  assert_hit "$FUNCNAME" || return
  assert_miss_after_edit "$FUNCNAME" '._cache.mode = "full"' || return
  pass "$FUNCNAME"
}

case_schema_drift_falls_through() {
  prepare_case "schema-drift"
  run_scan
  run_scan
  assert_hit "$FUNCNAME" || return
  # An entry written by a safe that scored verdicts differently.
  assert_miss_after_edit "$FUNCNAME" '._cache.schema = 0' || return
  run_scan
  assert_hit "$FUNCNAME" || return
  assert_miss_after_edit "$FUNCNAME" 'del(._cache.schema)' || return
  pass "$FUNCNAME"
}

case_previous_schema_entry_misses() {
  # Entries from before read-only Cargo auditing must miss: they may reflect
  # generated dependency evidence rather than the current missing-lock warning.
  prepare_case "previous-schema"
  run_scan
  run_scan
  # A freshly written entry is at the current schema and hits.
  assert_hit "$FUNCNAME" || return
  # The same entry, minted by the previous schema, must not.
  assert_miss_after_edit "$FUNCNAME" '._cache.schema = 2' || return
  # A v4 entry cannot tell whether requirements.lock used to exist.
  assert_miss_after_edit "$FUNCNAME" '._cache.schema = 4' || return
  # A v5 entry counted OSV scores by substring: a CVSS v3 vector read as low.
  assert_miss_after_edit "$FUNCNAME" '._cache.schema = 5' || return
  pass "$FUNCNAME"
}

case_malformed_timestamp_falls_through() {
  prepare_case "bad-timestamp"
  run_scan
  run_scan
  assert_hit "$FUNCNAME" || return
  # "08" is not a bash number in arithmetic context: read carelessly it aborts
  # the scan instead of missing the cache.
  assert_miss_after_edit "$FUNCNAME" '._cache.created_epoch = "08"' || return
  run_scan
  assert_hit "$FUNCNAME" || return
  assert_miss_after_edit "$FUNCNAME" '._cache.created_epoch = "not-a-time"' || return
  run_scan
  assert_hit "$FUNCNAME" || return
  # A timestamp from the future is a broken clock, not a fresh entry.
  assert_miss_after_edit "$FUNCNAME" '._cache.created_epoch = (now + 86400 | floor)' || return
  pass "$FUNCNAME"
}

case_invalid_verdict_falls_through() {
  prepare_case "bad-verdict"
  run_scan
  run_scan
  assert_hit "$FUNCNAME" || return
  assert_miss_after_edit "$FUNCNAME" '.verdict = "MAYBE"' || return
  run_scan
  assert_hit "$FUNCNAME" || return
  assert_miss_after_edit "$FUNCNAME" '.cve_scan.critical = "0"' || return
  run_scan
  assert_hit "$FUNCNAME" || return
  assert_miss_after_edit "$FUNCNAME" 'del(.audit_totals)' || return
  run_scan
  assert_hit "$FUNCNAME" || return
  # A valid cache envelope still needs a renderable report.
  assert_miss_after_edit "$FUNCNAME" '.source_scan.scanned_files = "bad"' || return
  pass "$FUNCNAME"
}

case_replay_rechecks_report_identity_and_coverage() {
  prepare_case "replay-coverage"
  run_scan
  local edit
  for edit in '.target = "/other"' 'del(.tool_status.syft)' \
      '.tool_status.grype.status = "partial"' '.cve_scan.critical = 5' \
      '.ecosystem_audits += [{"scanner":"composer-audit","status":"ok","evidence":"installed"}]'; do
    run_scan
    assert_hit "$FUNCNAME" || return
    assert_miss_after_edit "$FUNCNAME" "$edit" || return
  done
  pass "$FUNCNAME"
}

case_ttl_variable_changes_nothing() {
  # the cache lifetime is a constant of the auditor (ticket 1682, B3): a variable naming it (an unusable one included) is purged at the entry and changes nothing
  prepare_case "ttl-variable"
  SAFE_AUDIT_SCAN_CACHE_TTL_SECONDS="abc" run_scan
  [[ "$STATUS" -eq 0 ]] || { printf 'the TTL variable broke the scan (exit %s)\n' "$STATUS" >&2; fail "$FUNCNAME"; return; }
  [[ "$(cache_entries)" -eq 1 ]] || { printf 'the scan stored no entry: the variable was read\n' >&2; fail "$FUNCNAME"; return; }
  SAFE_AUDIT_SCAN_CACHE_TTL_SECONDS="abc" run_scan
  assert_hit "$FUNCNAME" || return
  pass "$FUNCNAME"
}

case_evidence_changed_during_scan_is_not_cached() {
  prepare_case "evidence-race"
  # The scanners mutate the lockfile while they run: the result describes
  # bytes that are no longer on disk, so it must not be filed under the key
  # those bytes produced.
  MUTATE_TARGET="$CASE_PROJECT/package-lock.json" run_scan
  [[ "$STATUS" -eq 0 ]] || { printf 'scan exited %s\n' "$STATUS" >&2; fail "$FUNCNAME"; return; }
  [[ "$(cache_entries)" -eq 0 ]] || { printf 'cached a result whose evidence changed mid-scan\n' >&2; fail "$FUNCNAME"; return; }

  # Once the evidence settles, the next scan caches normally.
  run_scan
  [[ "$(cache_entries)" -eq 1 ]] || { printf 'expected 1 entry after a settled scan, got %s\n' "$(cache_entries)" >&2; fail "$FUNCNAME"; return; }
  pass "$FUNCNAME"
}

case_source_reading_scanner_is_not_cached() {
  prepare_case "govulncheck"
  # govulncheck reads ./... — Go source the evidence hash does not cover — so
  # a Go project's result is never replayable.
  rm -f "$CASE_PROJECT/package.json" "$CASE_PROJECT/package-lock.json"
  printf 'module demo\n\ngo 1.22\n' > "$CASE_PROJECT/go.mod"
  printf 'package main\n\nfunc main() {}\n' > "$CASE_PROJECT/main.go"
  run_scan
  [[ "$STATUS" -eq 0 ]] || { printf 'scan exited %s\n%s\n' "$STATUS" "$(cat "$OUT_FILE")" >&2; fail "$FUNCNAME"; return; }
  grep -Fq 'govulncheck' "$SCANNER_LOG" || { printf 'govulncheck never ran; nothing was proven\n%s\n' "$(cat "$SCANNER_LOG")" >&2; fail "$FUNCNAME"; return; }
  [[ "$(cache_entries)" -eq 0 ]] || { printf 'cached a result that read Go source\n' >&2; fail "$FUNCNAME"; return; }
  run_scan
  assert_no_hit "$FUNCNAME" || return
  assert_scanners_ran "$FUNCNAME" || return
  pass "$FUNCNAME"
}

case_result_out_hands_back_a_private_copy() {
  prepare_case "result-out"
  local out="$CASE_DIR/result-copy.json"
  run_scan --result-out "$out"
  [[ -s "$out" ]] || { printf '--result-out wrote nothing\n' >&2; fail "$FUNCNAME"; return; }
  jq -e '(.verdict | type) == "string" and ((.audit_totals.critical | type) == "number")' "$out" >/dev/null || {
    printf '--result-out copy is not a result document:\n%s\n' "$(cat "$out")" >&2; fail "$FUNCNAME"; return; }

  # A replay must hand back the same copy, or a caller that decides from the
  # file would be reading a stale one from an earlier run.
  local replayed="$CASE_DIR/result-copy-2.json"
  run_scan --result-out "$replayed"
  assert_hit "$FUNCNAME" || return
  [[ -s "$replayed" ]] || { printf 'cache replay did not honor --result-out\n' >&2; fail "$FUNCNAME"; return; }
  [[ "$(jq -r '.verdict' "$replayed")" == "$(jq -r '.verdict' "$out")" ]] || { fail "$FUNCNAME"; return; }

  # A destination that cannot receive the result is refused BEFORE any
  # scanning happens — proven by the scanner log staying empty, not by the
  # exit code alone.
  : > "$SCANNER_LOG"
  run_scan --result-out "$CASE_DIR/nope/deeper/result.json"
  [[ "$STATUS" -ne 0 ]] || { printf 'unwritable --result-out did not fail\n' >&2; fail "$FUNCNAME"; return; }
  assert_no_scanners "$FUNCNAME" || return

  # A directory would otherwise become "a file created inside it", and the
  # caller would read a path that is still a directory.
  : > "$SCANNER_LOG"
  mkdir -p "$CASE_DIR/adir"
  run_scan --result-out "$CASE_DIR/adir"
  [[ "$STATUS" -ne 0 ]] || { printf 'a directory was accepted as --result-out\n' >&2; fail "$FUNCNAME"; return; }
  [[ -d "$CASE_DIR/adir" ]] || { fail "$FUNCNAME"; return; }
  [[ -z "$(find "$CASE_DIR/adir" -mindepth 1 2>/dev/null)" ]] || { printf 'wrote into the directory instead of refusing\n' >&2; fail "$FUNCNAME"; return; }
  assert_no_scanners "$FUNCNAME" || return
  [[ "$(stat -c %a "$out")" == 600 && "$(stat -c %a "$replayed")" == 600 ]] || { fail "$FUNCNAME"; return; }
  ln -s "$out" "$CASE_DIR/symlink"
  run_scan --result-out "$CASE_DIR/symlink"
  [[ "$STATUS" -ne 0 && -L "$CASE_DIR/symlink" ]] || { fail "$FUNCNAME"; return; }
  assert_no_scanners "$FUNCNAME" || return
  pass "$FUNCNAME"
}

# derive_key <logical target> <staging root> [filtered lockfile]
# Calls the key function directly: staging-path independence is a property of
# the key, not something a local scan can express (its root IS its target).
derive_key() {
  local target="$1" root="$2"
  SA="$SAFE_AUDIT" TARGET="$target" ROOT="$root" FILTERED="${3:-}" bash -c '
    set -euo pipefail
    source "$SA" --no-init help >/dev/null 2>&1
    CURRENT_LOCKFILES=("$ROOT/package-lock.json")
    CURRENT_MANIFESTS=("$ROOT/package.json")
    CURRENT_PROJECT_ROOTS=("$ROOT")
    if [[ -n "$FILTERED" ]]; then
      # The private filter indexes the resolved directory and npm basename.
      SCAN_FILTER_PRIVATE_NPM=1
      SCAN_PRIVATE_NPM_HAS_NS=1
      SCAN_PRIVATE_NPM_FILTERED=1
      SCAN_PRIVATE_NPM_OMITTED=1
      SCAN_PRIVATE_NPM_LOCK_MAP["$(path_abs "$ROOT")/package-lock.json"]="$FILTERED"
    fi
    binding=$(scan_cache_key local "$TARGET" "$ROOT")
    printf "%s" "${binding%%:*}"
  ' 2>/dev/null
}

case_key_is_independent_of_the_staging_directory() {
  prepare_case "staging-independence"
  # A remote scan stages the target into a fresh mktemp directory every run.
  # If the absolute staging path entered the key, two scans of an unchanged
  # remote target would never hit — exactly where a hit is worth most.
  local a="$CASE_DIR/stage-a" b="$CASE_DIR/stage-b"
  mkdir -p "$a" "$b"
  printf '{"name":"demo","version":"1.0.0"}\n' | tee "$a/package.json" > "$b/package.json"
  printf '{"lockfileVersion":3,"packages":{}}\n' | tee "$a/package-lock.json" > "$b/package-lock.json"

  local key_a key_b key_other
  key_a="$(derive_key "/remote/project" "$a")"
  key_b="$(derive_key "/remote/project" "$b")"
  key_other="$(derive_key "/a/different/project" "$b")"

  [[ -n "$key_a" && "$key_a" == "$key_b" ]] || { printf 'staging path leaked into the key: %s vs %s\n' "$key_a" "$key_b" >&2; fail "$FUNCNAME"; return; }
  # The logical target still separates projects.
  [[ "$key_a" != "$key_other" ]] || { printf 'different targets produced the same key\n' >&2; fail "$FUNCNAME"; return; }

  # Content still decides: change a byte, get a different key.
  printf '{"lockfileVersion":3,"packages":{"x":{}}}\n' > "$b/package-lock.json"
  local key_changed
  key_changed="$(derive_key "/remote/project" "$b")"
  [[ "$key_changed" != "$key_a" ]] || { printf 'content change did not change the key\n' >&2; fail "$FUNCNAME"; return; }
  pass "$FUNCNAME"
}

case_symlinked_evidence_is_hashed() {
  prepare_case "symlinked-evidence"
  # Discovery walks regular files, so a symlinked lockfile is invisible to it
  # while `npm audit` reads it happily. It has to reach the key some other
  # way, or a change behind the link would replay the old verdict.
  local elsewhere="$CASE_DIR/elsewhere-lock.json"
  printf '{"lockfileVersion":3,"packages":{}}\n' > "$elsewhere"
  ln -s "$elsewhere" "$CASE_PROJECT/npm-shrinkwrap.json"

  run_scan
  [[ "$(cache_entries)" -eq 1 ]] || { printf 'expected 1 cache entry, got %s\n%s\n' "$(cache_entries)" "$(cat "$OUT_FILE")" >&2; fail "$FUNCNAME"; return; }
  run_scan
  assert_hit "$FUNCNAME" || return

  # Change only the symlink TARGET: same paths, different bytes.
  printf '{"lockfileVersion":3,"packages":{"node_modules/x":{"version":"1.0.0"}}}\n' > "$elsewhere"
  run_scan
  assert_no_hit "$FUNCNAME" || return
  assert_scanners_ran "$FUNCNAME" || return
  pass "$FUNCNAME"
}

case_filtered_lockfile_link_tracks_both_inputs() {
  prepare_case "filtered-link"
  local original="$CASE_DIR/original" filtered="$CASE_DIR/filtered" first second third
  mv "$CASE_PROJECT/package-lock.json" "$original"
  ln -s "$original" "$CASE_PROJECT/package-lock.json"
  printf '{}\n' > "$filtered"
  first="$(derive_key /fixture "$CASE_PROJECT" "$filtered")" || { fail "$FUNCNAME"; return; }
  printf '{"packages":{}}\n' > "$filtered"
  second="$(derive_key /fixture "$CASE_PROJECT" "$filtered")" || { fail "$FUNCNAME"; return; }
  printf '\n' >> "$original"
  third="$(derive_key /fixture "$CASE_PROJECT" "$filtered")" || { fail "$FUNCNAME"; return; }
  [[ -n "$first" && "$first" != "$second" && "$second" != "$third" ]] || { fail "$FUNCNAME"; return; }
  pass "$FUNCNAME"
}

case_registry_config_is_part_of_the_key() {
  prepare_case "npmrc-evidence"
  run_scan
  run_scan
  assert_hit "$FUNCNAME" || return
  # .npmrc is not dependency evidence, but it selects the registry npm audit
  # asks — a different registry can return a different answer.
  printf 'registry=https://registry.example.test/\n' > "$CASE_PROJECT/.npmrc"
  run_scan
  assert_no_hit "$FUNCNAME" || return
  assert_scanners_ran "$FUNCNAME" || return
  pass "$FUNCNAME"
}

case_python_marker_invalidates_cached_selection() {
  prepare_case "python-marker"
  run_scan
  run_scan
  assert_hit "$FUNCNAME (initial)" || return
  touch "$CASE_PROJECT/requirements.lock"
  run_scan --result-out "$CASE_DIR/readback"
  assert_no_hit "$FUNCNAME (added)" || return
  assert_scanners_ran "$FUNCNAME" || return
  jq -e 'any(.ecosystem_audits[]; .scanner == "pip-audit" and .status == "skipped")' "$CASE_DIR/readback" >/dev/null ||
    { fail "$FUNCNAME (no Python row)"; return; }
  rm "$CASE_PROJECT/requirements.lock"
  run_scan
  assert_hit "$FUNCNAME (original selection restored)" || return
  pass "$FUNCNAME"
}

case_python_build_config_is_part_of_the_key() {
  # Ticket 313: pip-audit audits a pyproject by path, and resolving a project with dynamic dependencies reads setup.cfg or setup.py beside it.
  # A change to either alone, pyproject.toml unchanged, must not replay the earlier pip-audit verdict.
  prepare_case "python-build-config"
  printf '[build-system]\nrequires = ["setuptools"]\nbuild-backend = "setuptools.build_meta"\n[project]\nname = "demo"\nversion = "1.0.0"\ndynamic = ["dependencies"]\n' > "$CASE_PROJECT/pyproject.toml"
  printf '[options]\ninstall_requires =\n    requests==2.31.0\n' > "$CASE_PROJECT/setup.cfg"
  run_scan
  run_scan
  assert_hit "$FUNCNAME" || return
  printf '[options]\ninstall_requires =\n    requests==2.0.0\n' > "$CASE_PROJECT/setup.cfg"
  run_scan
  assert_no_hit "$FUNCNAME (setup.cfg changed)" || return
  assert_scanners_ran "$FUNCNAME (setup.cfg changed)" || return
  grep -q '^pip-audit' "$SCANNER_LOG" || { printf 'pip-audit did not run again:\n%s\n' "$(cat "$SCANNER_LOG")" >&2; fail "$FUNCNAME (setup.cfg changed: pip-audit)"; return; }
  run_scan
  assert_hit "$FUNCNAME (setup.cfg unchanged since)" || return
  printf 'from setuptools import setup\nsetup(install_requires=["urllib3==1.26.0"])\n' > "$CASE_PROJECT/setup.py"
  run_scan
  assert_no_hit "$FUNCNAME (setup.py appeared)" || return
  assert_scanners_ran "$FUNCNAME (setup.py appeared)" || return
  pass "$FUNCNAME"
}

case_scanner_set_change_invalidates() {
  prepare_case "scanner-set"
  printf 'requests==2.32.0\n' > "$CASE_PROJECT/requirements.txt"
  run_scan
  run_scan
  assert_hit "$FUNCNAME" || return

  # Remove a scanner without touching a single evidence file. The uncached
  # answer changes — that ecosystem is no longer covered — so replaying the
  # old GO would suppress a warning the real scan now produces.
  local stashed="$CASE_DIR/pip-audit.stashed"
  mv "$MOCKBIN/pip-audit" "$stashed"
  run_scan --allow-missing-tools
  local missed=0
  grep -Fq 'scan cache hit' "$OUT_FILE" || missed=1
  mv "$stashed" "$MOCKBIN/pip-audit"
  [[ "$missed" -eq 1 ]] || { printf 'a removed scanner still replayed the cached verdict\n' >&2; fail "$FUNCNAME"; return; }

  # Restoring it restores the original key, so the first entry is reusable.
  run_scan
  assert_hit "$FUNCNAME" || return
  pass "$FUNCNAME"
}

case_config_created_during_the_scan_is_not_cached() {
  prepare_case "config-race"
  # `.safe-audit` decides which ecosystems run. Creating it mid-scan changes
  # what the scanners did while every previously-known file still hashes the
  # same — only re-enumerating the evidence SET catches that.
  MUTATE_TARGET="" run_scan
  local entry_count_before
  entry_count_before="$(cache_entries)"
  [[ "$entry_count_before" -ge 1 ]] || { fail "$FUNCNAME"; return; }

  rm -f "$CASE_DIR/audit-data/scan-cache"/*.json
  cat > "$MOCKBIN/syft" <<STUB
#!/usr/bin/env bash
printf '%s\n' "syft" >> "\${SCANNER_LOG:-/dev/null}"
printf 'ecosystems:\n  npm: false\n' > "$CASE_PROJECT/.safe-audit"
printf '{"components":[],"metadata":{"tools":[{"name":"syft"}]}}\n'
exit 0
STUB
  chmod +x "$MOCKBIN/syft"
  run_scan
  # Restore the shared stub before asserting, so a failure cannot cascade.
  cat > "$MOCKBIN/syft" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "syft" >> "${SCANNER_LOG:-/dev/null}"
printf '{"components":[],"metadata":{"tools":[{"name":"syft"}]}}\n'
exit 0
STUB
  chmod +x "$MOCKBIN/syft"
  rm -f "$CASE_PROJECT/.safe-audit"

  [[ "$(cache_entries)" -eq 0 ]] || { printf 'cached a result whose config appeared mid-scan\n' >&2; fail "$FUNCNAME"; return; }
  pass "$FUNCNAME"
}

# A composer fixture lives in these cases only: the shared prepare_case is
# npm-shaped and other cases assert exact cache-entry counts against it.
# composer_evidence reads the field the cache policy branches on.
prepare_composer_case() {
  local name="$1"
  prepare_case "$name"
  CASE_RESULT="$CASE_DIR/result.json"
}

composer_evidence() {
  jq -r '.ecosystem_audits[] | select(.scanner == "composer-audit") | .evidence // "<absent>"' \
    "$CASE_RESULT" 2>/dev/null
}

case_installed_tree_composer_result_is_never_cached() {
  prepare_composer_case "composer-installed-uncacheable"
  # An installed tree that answers: `composer audit` read vendor/, which no
  # hash represents, so this result must never be filed.
  printf '{"name":"demo/app","require":{"vendor/pkg":"^1.0"}}\n' > "$CASE_PROJECT/composer.json"
  printf '{"content-hash":"c0ffee","packages":[]}\n' > "$CASE_PROJECT/composer.lock"
  mkdir -p "$CASE_PROJECT/vendor/composer" "$CASE_PROJECT/vendor/vendor/pkg"
  printf '{"packages":[{"name":"vendor/pkg","version":"1.0.0"}]}\n' \
    > "$CASE_PROJECT/vendor/composer/installed.json"
  run_scan --result-out "$CASE_RESULT"
  [[ "$STATUS" -eq 0 ]] || { printf 'scan exited %s\n%s\n' "$STATUS" "$(cat "$OUT_FILE")" >&2; fail "$FUNCNAME"; return; }
  [[ "$(composer_evidence)" == "installed" ]] || { printf 'evidence=%s\n' "$(composer_evidence)" >&2; fail "$FUNCNAME"; return; }
  [[ "$(cache_entries)" -eq 0 ]] || { printf 'cached an installed-tree composer result\n' >&2; fail "$FUNCNAME"; return; }

  # And the next scan is a real one, every time.
  run_scan --result-out "$CASE_RESULT"
  assert_no_hit "$FUNCNAME" || return
  assert_scanners_ran "$FUNCNAME" || return
  pass "$FUNCNAME"
}

case_lock_fallback_composer_result_is_cached() {
  prepare_composer_case "composer-lock-cacheable"
  # No installed tree at all — a path package, or a checkout audited before
  # its build. composer.lock answered and composer.lock is in the key.
  printf '{"name":"demo/app","require":{"vendor/pkg":"^1.0"}}\n' > "$CASE_PROJECT/composer.json"
  printf '{"content-hash":"c0ffee","packages":[]}\n' > "$CASE_PROJECT/composer.lock"
  run_scan --result-out "$CASE_RESULT"
  [[ "$(composer_evidence)" == "lock" ]] || { printf 'evidence=%s\n' "$(composer_evidence)" >&2; fail "$FUNCNAME"; return; }
  [[ "$(cache_entries)" -eq 1 ]] || { printf 'expected 1 cache entry, got %s\n' "$(cache_entries)" >&2; fail "$FUNCNAME"; return; }

  run_scan --result-out "$CASE_RESULT"
  assert_hit "$FUNCNAME" || return
  assert_no_scanners "$FUNCNAME" || return
  pass "$FUNCNAME"
}

case_dependency_free_composer_result_is_cached() {
  prepare_composer_case "composer-none-cacheable"
  # Nothing declared: composer audits nothing and says so. There is no unkeyed
  # state behind that answer, so it replays like any other.
  printf '{"name":"demo/app"}\n' > "$CASE_PROJECT/composer.json"
  run_scan --result-out "$CASE_RESULT"
  [[ "$(composer_evidence)" == "none" ]] || { printf 'evidence=%s\n' "$(composer_evidence)" >&2; fail "$FUNCNAME"; return; }
  [[ "$(cache_entries)" -eq 1 ]] || { printf 'expected 1 cache entry, got %s\n' "$(cache_entries)" >&2; fail "$FUNCNAME"; return; }

  run_scan --result-out "$CASE_RESULT"
  assert_hit "$FUNCNAME" || return
  assert_no_scanners "$FUNCNAME" || return
  pass "$FUNCNAME"
}

case_install_path_appearing_cannot_replay_a_stale_result() {
  prepare_composer_case "composer-install-path"
  # The shape review r3 blocked on. installed.json records a package whose
  # install directory is absent, so composer empties its repository and the
  # lock answers. Creating ONLY that directory changes the audited package set
  # while installed.json, composer.lock and every other hashed byte stay
  # identical — no key can see it. The record says `installed` because the
  # installed tree decided the lane, so nothing was cached to replay.
  printf '{"name":"demo/app","require":{"vendor/pkg":"^1.0"}}\n' > "$CASE_PROJECT/composer.json"
  printf '{"content-hash":"c0ffee","packages":[]}\n' > "$CASE_PROJECT/composer.lock"
  mkdir -p "$CASE_PROJECT/vendor/composer"
  printf '{"packages":[{"name":"vendor/pkg","version":"1.0.0"}]}\n' \
    > "$CASE_PROJECT/vendor/composer/installed.json"
  local installed_sha
  installed_sha="$(sha256sum < "$CASE_PROJECT/vendor/composer/installed.json")"
  run_scan --result-out "$CASE_RESULT"
  [[ "$(composer_evidence)" == "installed" ]] || { printf 'evidence=%s\n' "$(composer_evidence)" >&2; fail "$FUNCNAME"; return; }
  [[ "$(cache_entries)" -eq 0 ]] || { printf 'cached a result the install paths decided\n' >&2; fail "$FUNCNAME"; return; }

  mkdir -p "$CASE_PROJECT/vendor/vendor/pkg"
  run_scan --result-out "$CASE_RESULT"
  assert_no_hit "$FUNCNAME" || return
  assert_scanners_ran "$FUNCNAME" || return
  [[ "$(sha256sum < "$CASE_PROJECT/vendor/composer/installed.json")" == "$installed_sha" ]] \
    || { printf 'installed.json moved; this case no longer isolates install-path state\n' >&2; fail "$FUNCNAME"; return; }
  [[ "$(cache_entries)" -eq 0 ]] || { printf 'cached an installed-tree result after the path appeared\n' >&2; fail "$FUNCNAME"; return; }
  pass "$FUNCNAME"
}

case_ecosystem_audit_counts_reach_the_totals() {
  prepare_case "audit-totals"
  run_scan
  local entry
  entry="$(cache_entry_path)"
  [[ -n "$entry" ]] || { fail "$FUNCNAME"; return; }
  # audit_totals is the aggregate gating consumers read: it must exist and
  # never sit below the CVE-scan counts it contains.
  jq -e '
    (.audit_totals | type) == "object"
    and (.audit_totals.critical >= .cve_scan.critical)
    and (.audit_totals.high >= .cve_scan.high)
  ' "$entry" >/dev/null || { printf 'audit_totals missing or below cve_scan:\n%s\n' "$(jq -c '{audit_totals, cve_scan: {critical: .cve_scan.critical, high: .cve_scan.high}}' "$entry")" >&2; fail "$FUNCNAME"; return; }
  pass "$FUNCNAME"
}

main() {
  local case
  for case in \
    case_cold_scan_runs_scanners_and_caches \
    case_unchanged_evidence_hits_cache_without_scanners \
    case_lockfile_change_invalidates \
    case_workspace_covered_rows_follow_the_root_lockfile_and_member_manifest \
    case_workspace_private_filter_keys_the_original_lockfile \
    case_manifest_change_invalidates \
    case_no_cache_flag_bypasses \
    case_source_mode_is_never_cached \
    case_expired_entry_falls_through \
    case_corrupt_entry_falls_through \
    case_missing_timestamp_falls_through \
    case_no_evidence_is_not_cacheable \
    case_foreign_envelope_falls_through \
    case_schema_drift_falls_through \
    case_previous_schema_entry_misses \
    case_malformed_timestamp_falls_through \
    case_invalid_verdict_falls_through \
    case_replay_rechecks_report_identity_and_coverage \
    case_ttl_variable_changes_nothing \
    case_evidence_changed_during_scan_is_not_cached \
    case_source_reading_scanner_is_not_cached \
    case_result_out_hands_back_a_private_copy \
    case_key_is_independent_of_the_staging_directory \
    case_symlinked_evidence_is_hashed \
    case_filtered_lockfile_link_tracks_both_inputs \
    case_registry_config_is_part_of_the_key \
    case_python_build_config_is_part_of_the_key \
    case_python_marker_invalidates_cached_selection \
    case_scanner_set_change_invalidates \
    case_config_created_during_the_scan_is_not_cached \
    case_installed_tree_composer_result_is_never_cached \
    case_lock_fallback_composer_result_is_cached \
    case_dependency_free_composer_result_is_cached \
    case_install_path_appearing_cannot_replay_a_stale_result \
    case_ecosystem_audit_counts_reach_the_totals
  do
    "$case"
  done

  printf '\n%s passed, %s failed\n' "$PASS_COUNT" "$FAIL_COUNT"
  [[ "$FAIL_COUNT" -eq 0 ]]
}

main "$@"
