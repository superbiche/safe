#!/usr/bin/env bash
# Parallel suite runner. Every suite is scratch-isolated (own mktemp dirs);
# default suites use a clean PATH and live tool probes opt into real tools, so
# they run concurrently: wall-clock is the slowest suite, not the sum.
#
# Excluded by design: the two CVSS development cross-checks need the FIRST
# oracle bootstrapped into tmp/cvss4-ref/; the committed known-answer suite
# covers the scorer. The socket and syft probes remain excluded per their own
# headers; the four tool probes below are release-gate members.
set -u

# The live probes opt into real tool discovery themselves. Do not let an
# ambient opt leak into the aggregate's non-live children.
unset SAFE_TEST_ISOLATION_KEEP_TOOLS

ROOT=$(cd "$(dirname "$0")/.." && pwd)
# docs_drift needs the real drift binary (a mise tool); resolve it while the
# caller's PATH, mise roots and safe gate still apply.
SAFE_TEST_DRIFT_BIN="${SAFE_TEST_DRIFT_BIN:-$(cd "$ROOT" && mise which drift 2>/dev/null || command -v drift 2>/dev/null || true)}"
export SAFE_TEST_DRIFT_BIN
# SAFE_TEST_ISOLATION_MARKER: the aggregate runner owns the outer scratch tree.
# shellcheck source=tests/lib/test-isolation.sh
. "$ROOT/tests/lib/test-isolation.sh"
safe_test_setup_isolation aggregate || exit 1
# the aggregate owns the check of the checkout's .safe-dev-roots (once, below); the suites do not repeat it
export SAFE_TEST_AGGREGATE=1
# one Go build cache for all of them: each suite builds safe-core from the same tree
export SAFE_TEST_GO_CACHE="${SAFE_TEST_GO_CACHE:-$SAFE_TEST_ROOT/go-cache}"

SUITES=(
  tests/go/run.sh
  tests/live/npm_config_oracle.sh
  tests/live/standing_pin_npm_oracle.sh
  tests/live/project_lane_no_scripts.sh
  tests/live/project_lane_workspaces.sh
  tests/live/project_lane_private_origins.sh
  tests/live/lockdiff_config_audit.sh
  tests/live/npm_spec_oracle.sh
  tests/live/npm_abbrev_oracle.sh
  tests/live/npm_option_oracle.sh
  tests/live/private_registry_npm_oracle.sh
  tests/live/composer_abbrev_oracle.sh
  tests/live/shim_delegation.sh
  tests/install/run.sh
  tests/install/approval_reuse.sh
  tests/install/socket_command_consent.sh
  tests/install/unattended_green.sh
  tests/install/host_extraction_npm_reading.sh
  tests/install/gate_adverse_warn_override.sh
  tests/install/reuse.sh
  tests/install/gate_block_override.sh
  tests/install/lane_clean.sh
  tests/install/private_registry.sh
  tests/install/gate_targets.sh
  tests/install/lane_exec.sh
  tests/install/lane_newline_dirs.sh
  tests/install/project_lane_workspaces.sh
  tests/install/project_lane_private_origins.sh
  tests/install/project_lane_pnpm.sh
  tests/install/project_lane_composer.sh
  tests/install/project_lane_uv.sh
  tests/install/project_lane_closure_records.sh
  tests/install/project_lane_bun.sh
  tests/install/project_lane_yarn.sh
  tests/install/project_lane_go.sh
  tests/install/project_lane_cargo.sh
  tests/audit/check_version_aware.sh
  tests/audit/socket_tier.sh
  tests/audit/evidence_only.sh
  tests/audit/cli_args.sh
  tests/audit/tools_scan.sh
  tests/audit/smoke.sh
  tests/audit/ecosystem_audits.sh
  tests/audit/scan_cache.sh
  tests/audit/scan_report.sh
  tests/audit/tool_resolution.sh
  tests/audit/scanner_bundle.sh
  tests/audit/lockfile_coverage.sh
  tests/audit/cvss4_known_answers.sh
  tests/audit/scanner_batch.sh
  tests/audit/severity_source.sh
  tests/audit/tempfile_hygiene.sh
  tests/contract/drift.sh
  tests/contract/roots_record.sh
  tests/contract/roots_lint.sh
  tests/contract/roots_environment.sh
  tests/contract/env_lint.sh
  tests/contract/env_inherit.sh
  tests/contract/roots_ignored.sh
  tests/install/roots.sh
  tests/install/setup.sh
  tests/contract/docs_drift.sh
  tests/contract/lane_auditor.sh
  tests/contract/lane_acceptance.sh
  tests/contract/gate_components.sh
  tests/contract/gate_interpreter.sh
  tests/contract/gate_tools.sh
  tests/contract/home_isolation.sh
  tests/contract/isolation_environment.sh
  tests/contract/stale_root_cleanup.sh
  tests/contract/aggregate_runner.sh
  tests/contract/wrapper_detect_parity.sh
  tests/contract/report_fp.sh
  tests/run/cli_args.sh
  tests/run/config.sh
  tests/run/history.sh
  tests/run/lists.sh
  tests/run/writes.sh
  tests/run/block.sh
  tests/run/sandbox_known.sh
  tests/run/sandbox_args.sh
  tests/run/sandbox_install.sh
  tests/run/sandbox_exec.sh
  tests/run/sandbox_entry.sh
  tests/run/decision.sh
  tests/run/host_allow_review.sh
  tests/run/host_store.sh
  tests/run/host_revoke.sh
  tests/run/host_update.sh
  tests/run/host_integrity.sh
  tests/run/host_allow_export_import.sh
  tests/run/host_export.sh
  tests/run/signed_export.sh
  tests/run/host_import.sh
  tests/run/host_statement.sh
  tests/run/host_ledger.sh
  tests/run/follow_signers.sh
  tests/run/gpg_status.sh
  tests/run/signer_write.sh
  tests/run/host_allow_follow.sh
  tests/run/private_local.sh
  tests/run/private_registry_follow.sh
  tests/run/release_follow.sh
  tests/run/release_tags.sh
  tests/run/release_archive.sh
  tests/run/release_fetch.sh
  tests/run/release_state.sh
  tests/run/safe_audit_integration.sh
  tests/run/scripts_allow.sh
  tests/run/scripts_store.sh
  tests/run/trust_store_one_root.sh
  tests/integration/dispatcher.sh
  tests/integration/dispatcher_routes.sh
)

# Parity-belt guard (AGENTS.md § Tests): every depth-2 test script must be
# registered in SUITES or excluded here — a migration slice cannot add or
# strand a belt suite silently.
EXCLUDED=(
  tests/audit/cvss4_exhaustive.sh   # dev cross-check needing a bootstrapped oracle
  tests/audit/fetch_cvss4_ref.sh    # dev bootstrap helper for that oracle
  tests/live/project_lane_binding.sh # opt-in live npm registry probe (SAFE_LIVE_NETWORK=1), excluded per its own header
  tests/live/lane_acceptance.sh     # opt-in live acceptance of the npm project lane: runs the INSTALLED gate on this machine (SAFE_LIVE_NETWORK=1 and --installed-gate), excluded per its own header
  tests/live/lane_timings.sh        # opt-in live timing measurement of the npm project lane (SAFE_LIVE_NETWORK=1), excluded per its own header
  tests/live/lane_sweep.sh          # opt-in live sweep of real dependency graphs through the npm project lane (SAFE_LIVE_NETWORK=1), excluded per its own header
  tests/live/lane_manager_answer.sh # opt-in live probe of the real mise binary (ticket 2883, a84), excluded per its own header
  tests/live/mise_shims.sh # opt-in Linux shim probe with a real mise binary, including 2026.12.10+
  tests/live/socket_envelope.sh     # opt-in live network probe, excluded per its own header
  tests/live/syft_exclude_oracle.sh # opt-in live probe needing an installed syft, excluded per its own header
  tests/lib/test-isolation.sh       # shared HOME/state isolation helper, not a suite
  tests/lib/safe-core.sh            # shared helper, not a suite
  tests/lib/lib-roots.sh            # the roots a suite hands the gate library it sources itself, sourced by tests/lib/gate-lib-under-test.sh, not a suite
  tests/lib/gate-lib-under-test.sh  # sources the roots, then lib/gate-lib.sh: for the suites that source the library without a dispatcher, not a suite
  tests/lib/lane_no_socket.sh       # the premise check of the live lane scenario (no Socket program reachable), sourced by it and held by tests/contract/lane_auditor.sh, not a suite
  tests/lib/lane_shape.sh           # the one definition of the lane's auditor answers (tests/lib/lane_auditor_shapes.json), sourced by suites, not a suite
  tests/lib/lane_stand_in_auditor.sh # the live binding suite's stand-in auditor, run by it and held to the contract by tests/contract/lane_auditor.sh, not a suite
  tests/lib/real-tool.sh            # shared helper (real-toolchain resolver), not a suite
  tests/lib/node-by-npm-version.sh  # shared helper (resolve mise Node dir by npm version), not a suite
  tests/lib/live-request-log.sh     # the live suites' request log: a "no request" row names what arrived, sourced by them, not a suite
  tests/lib/lane-npm-args.sh        # the live suites' source of the lane's remote-source argument (asks the lane under test), sourced by them and held by tests/install/run.sh, not a suite
  tests/lib/lane-calls.sh           # one step of the npm project lane by itself, of the Bash lane or of the compiled one, sourced by suites, not a suite
  tests/lib/lane-config-stub.sh     # configuration replies shared by the install suites' npm and Node stand-ins, not a suite
  tests/lib/hex.sh                  # bytes from hexadecimal digits and a lockfile's integrity, in bash alone, sourced by the suites, not a suite
  tests/lib/npm-bundles.sh          # tarballs of the packages that bundle others, and the npm stand-ins' `pack`, sourced by the install suites, not a suite
  tests/lib/npm-option-gate-oracle.sh # the gate-level half of tests/live/npm_option_oracle.sh (SAFE_ORACLE_GATE=1), not a suite
  tests/lib/npm-option-judge.sh     # the judge the gate-level oracle sources, not a suite
  tests/lib/npm-option-corpus.sh    # the corpus decoder the gate-level oracle sources, not a suite
  tests/fixtures/release_follow_pre_fix.sh # checked-in pre-fix driver for the release-follow non-vacuity case, not a suite
)
for f in "$ROOT"/tests/*/*.sh; do
  rel=${f#"$ROOT"/}
  found=0
  for s in "${SUITES[@]}" "${EXCLUDED[@]}"; do
    [[ $rel == "$s" ]] && { found=1; break; }
  done
  if (( ! found )); then
    printf 'run-all: %s is not in SUITES or EXCLUDED — register it (parity belt, AGENTS.md § Tests)\n' "$rel" >&2
    exit 2
  fi
done

# The aggregate runner never lets the Go belt skip itself into a false green.
export SAFE_TEST_STRICT=1

# Large hosts otherwise start dozens of process-heavy suites at once.
workers=$(nproc 2>/dev/null || echo 4)
(( workers <= 16 )) || workers=16
JOBS="${SAFE_TEST_JOBS:-$workers}"
if ! [[ "$JOBS" =~ ^[1-9][0-9]*$ ]]; then
  printf 'run-all: SAFE_TEST_JOBS must be a positive integer (got %s)\n' "$JOBS" >&2
  exit 2
fi
# One aggregate at a time for one user: two of them share the processors and the
# scratch file system, and each then fails on limits that have nothing to do
# with the change under test. The lock goes with this process, however it ends.
# Naming another lock file is how a second one is started on purpose.
lock="${SAFE_TEST_AGGREGATE_LOCK:-}"
if [[ -z "$lock" ]]; then
  if [[ -d "/run/user/$UID" && -w "/run/user/$UID" ]]; then lock="/run/user/$UID/safe-run-all.lock"
  else lock="/tmp/safe-run-all-$UID.lock"; fi
fi
if command -v flock >/dev/null 2>&1; then
  { exec 9>>"$lock"; } 2>/dev/null || { printf 'run-all: the lock %s cannot be opened; nothing was run\n' "$lock" >&2; exit 2; }
  if ! flock -n -x 9; then
    printf 'run-all: another aggregate is running (%s); nothing was run. Start this one when it ends, or name another lock in SAFE_TEST_AGGREGATE_LOCK\n' "$(tail -n 1 "$lock" 2>/dev/null)" >&2
    exit 2
  fi
  printf 'pid %s in %s\n' "$$" "$ROOT" > "$lock"
fi
# A full scratch file system shows as failed cases that name something else, so
# the room is checked first. The largest suites were each seen to hold about
# 1 GiB, and JOBS of them run at once.
scratch_dir="${SAFE_TEST_PARENT_TMPDIR:-/tmp}"
scratch_need="${SAFE_TEST_SCRATCH_GIB:-$JOBS}"
if ! [[ "$scratch_need" =~ ^[0-9]{1,6}$ ]]; then
  printf 'run-all: SAFE_TEST_SCRATCH_GIB must be a number of GiB (got %s)\n' "$scratch_need" >&2
  exit 2
fi
scratch_free="$(df -Pk -- "$scratch_dir" 2>/dev/null | awk 'NR == 2 { print $4 }')"
if [[ "$scratch_free" =~ ^[0-9]+$ ]] && (( scratch_free < 10#$scratch_need * 1048576 )); then
  printf 'run-all: %s has %s GiB free and this run needs %s (1 GiB for each of its %s jobs); nothing was run. Free some room, lower SAFE_TEST_JOBS, or set TMPDIR to a larger file system\n' \
    "$scratch_dir" "$(( scratch_free / 1048576 ))" "$scratch_need" "$JOBS" >&2
  exit 2
fi
# Schedule install partitions as ordinary jobs so the global parallelism
# limit still applies. Leave half the slots for other suites and cap the
# repeated install setup cost. An explicit 1 keeps the original ordering.
partitions_default=$(( (JOBS + 1) / 2 ))
(( partitions_default <= 8 )) || partitions_default=8
shards="${SAFE_TEST_INSTALL_SHARDS:-$partitions_default}"
if [[ ! "$shards" =~ ^[1-9][0-9]?$ ]]; then
  printf 'run-all: SAFE_TEST_INSTALL_SHARDS must be between 1 and 99\n' >&2
  exit 2
fi
if (( shards > 1 )); then
  partitions=()
  for suite in "${SUITES[@]}"; do
    if [[ "$suite" == tests/install/run.sh ]]; then
      for ((i=1; i<=shards; i++)); do partitions+=("$suite#$i/$shards"); done
    else
      partitions+=("$suite")
    fi
  done
  SUITES=("${partitions[@]}")
fi
logdir=$(mktemp -d "${SAFE_TEST_PARENT_TMPDIR:-/tmp}/safe-tests.XXXXXX")

run_all_cleanup() {
  if [[ -n "${SAFE_TEST_INTERRUPTED_SIGNAL:-}" ]]; then
    local pids
    pids="$(jobs -p 2>/dev/null || true)"
    if [[ -n "$pids" ]]; then
      # Signal active child suites so their own traps clean up their scratch trees.
      # shellcheck disable=SC2086
      kill -TERM $pids 2>/dev/null || true
      # shellcheck disable=SC2086
      wait $pids 2>/dev/null || true
    fi
    [[ -z "${logdir:-}" ]] || rm -rf -- "$logdir"
  fi
}
safe_test_compose_exit_trap run_all_cleanup

slug() { printf '%s' "$1" | tr '/' '_'; }

run_suite() {
  local suite="$1" log rc start elapsed child_pid=""
  local -a args=()
  [[ "$suite" != *'#'* ]] || args=(--shard "${suite#*#}")
  log="$logdir/$(slug "$suite").log"
  start=$SECONDS
  trap '[[ -z "${child_pid:-}" ]] || { kill -TERM "$child_pid" 2>/dev/null || true; wait "$child_pid" 2>/dev/null || true; }; exit 143' INT TERM HUP
  env -u SAFE_TEST_ISOLATION_KEEP_TOOLS bash "$ROOT/${suite%%#*}" "${args[@]}" > "$log" 2>&1 &
  child_pid=$!
  wait "$child_pid"
  rc=$?
  trap - INT TERM HUP
  elapsed=$(( SECONDS - start ))
  printf '%s\n%s\n' "$rc" "$elapsed" > "$logdir/$(slug "$suite").rc"
}

running=0
for suite in "${SUITES[@]}"; do
  if (( running >= JOBS )); then
    wait -n
    running=$((running - 1))
  fi
  # a process a suite leaves behind must not keep the lock
  run_suite "$suite" 9>&- &
  running=$((running + 1))
done
wait

fail_count=0
for suite in "${SUITES[@]}"; do
  rcfile="$logdir/$(slug "$suite").rc"
  log="$logdir/$(slug "$suite").log"
  if [[ ! -f "$rcfile" ]]; then
    printf 'FAIL %-42s (no result recorded)\n' "$suite"
    fail_count=$((fail_count + 1))
    continue
  fi
  { read -r rc; read -r elapsed; } < "$rcfile"
  summary=$(tail -n 1 "$log" 2>/dev/null || true)
  if [[ "$rc" == "0" ]]; then
    printf 'ok   %-42s %3ss  %s\n' "$suite" "$elapsed" "$summary"
  else
    printf 'FAIL %-42s %3ss  rc=%s  log: %s\n' "$suite" "$elapsed" "$rc" "$log"
    fail_count=$((fail_count + 1))
  fi
done

# A successful shard must account for its share of the same suite. Do
# not accept a missing partition, a repeated case or an incomplete union.
if (( shards > 1 )) && ! awk -v expected="$shards" '
  $1 == "#" && $2 == "install-total" {
    if (total && total != $3) bad=1
    total=$3; reports++
  }
  $1 == "#" && $2 == "install-case" {
    if (seen[$3]++) bad=1
    ran++
  }
  END { exit (bad || reports != expected || !total || ran != total) }
' "$logdir"/tests_install_run.sh#*.log; then
  printf 'FAIL install suite partitions did not cover each registered case once\n'
  fail_count=$((fail_count + 1))
fi

if safe_test_dev_roots_used; then
  printf 'FAIL %s was used: a suite ran a program from the checkout with no layout of its own (safe_test_layout / safe_test_default_layout)\n' "$(safe_test_dev_roots_dir)"
  fail_count=$((fail_count + 1))
fi

if (( fail_count > 0 )); then
  printf 'run-all: %d of %d suites FAILED — logs kept in %s\n' "$fail_count" "${#SUITES[@]}" "$logdir" >&2
  exit 1
fi
rm -rf "$logdir"
printf 'run-all: all %d suites passed\n' "${#SUITES[@]}"
