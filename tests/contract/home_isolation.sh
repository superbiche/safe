#!/usr/bin/env bash
# Contract guard for test HOME and safe-state isolation.
# SAFE_TEST_ISOLATION_MARKER: the contract verifies the isolation contract.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=tests/lib/test-isolation.sh
. "$ROOT/tests/lib/test-isolation.sh"
safe_test_setup_isolation || exit 1

pass() { printf 'ok - %s\n' "$*"; }
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }

fixture_allowlist=(
  "$ROOT/tests/fixtures/release_follow_pre_fix.sh"
)

# A script whose SUBJECT is the gate installed on the machine cannot isolate the home it is about. It is allowed here by name, and only while it says
# so (its marker), refuses to start without its two explicit opt-ins (the variable and the flag), sources no isolation it would then not honour, and
# is kept out of the aggregate (the exclusion list of tests/run-all.sh). Everything else under tests/ isolates.
installed_gate_allowlist=(
  "$ROOT/tests/live/lane_acceptance.sh"
)

while IFS= read -r -d '' suite; do
  [[ "$suite" == "$ROOT/tests/lib/"* ]] && continue
  installed_known=0
  for installed in "${installed_gate_allowlist[@]}"; do
    [[ "$suite" == "$installed" ]] && installed_known=1
  done
  if (( installed_known )); then
    rel="${suite#"$ROOT"/}"
    grep -Eq '^[[:space:]]*#[[:space:]]*SAFE_TEST_INSTALLED_GATE_MARKER([[:space:]:]|$)' "$suite" || fail "installed-gate script lacks its marker: $rel"
    grep -Fxq 'if [[ "${SAFE_LIVE_NETWORK:-}" != "1" || "${INSTALLED}" != 1 ]]; then' "$suite" || \
      fail "installed-gate script does not hold its two opt-ins (SAFE_LIVE_NETWORK=1 and --installed-gate): $rel"
    ! grep -Eq '^[[:space:]]*(source|\.)[[:space:]].*test-isolation\.sh' "$suite" || fail "installed-gate script sources an isolation it does not honour: $rel"
    sed -n '/^EXCLUDED=(/,/^)/p' "$ROOT/tests/run-all.sh" | grep -Eq "^[[:space:]]*${rel//./\\.}([[:space:]]|\$)" || \
      fail "installed-gate script is not in the aggregate's exclusion list: $rel"
    ! sed -n '/^SUITES=(/,/^)/p' "$ROOT/tests/run-all.sh" | grep -Fq "$rel" || fail "installed-gate script is registered as a suite of the aggregate: $rel"
    continue
  fi
  if [[ "$suite" == "$ROOT/tests/fixtures/"* ]]; then
    fixture_known=0
    for fixture in "${fixture_allowlist[@]}"; do
      if [[ "$suite" == "$fixture" ]]; then
        fixture_known=1
        break
      fi
    done
    if (( fixture_known )); then
      [[ ! -x "$suite" ]] || fail "fixture must not be executable: ${suite#"$ROOT"/}"
      grep -Fq 'SAFE_RELEASE_FOLLOW_PRE_FIX_FIXTURE' "$suite" || \
        fail "fixture lacks its explicit test-only invocation guard: ${suite#"$ROOT"/}"
      continue
    fi
  fi
  grep -Eq '^[[:space:]]*#[[:space:]]*SAFE_TEST_ISOLATION_MARKER([[:space:]:]|$)' "$suite" || fail "missing isolation marker: ${suite#"$ROOT"/}"
  grep -Eq '^[[:space:]]*(source|\.)[[:space:]].*test-isolation\.sh' "$suite" || fail "missing isolation helper source: ${suite#"$ROOT"/}"
  grep -Eq '^[[:space:]]*safe_test_setup_isolation([[:space:]]|\||$)' "$suite" || fail "missing isolation call: ${suite#"$ROOT"/}"
  grep -Eq '^[[:space:]]*trap .* EXIT' "$suite" && fail "suite replaces composed EXIT trap: ${suite#"$ROOT"/}"
done < <(find "$ROOT/tests" -mindepth 2 -type f -name '*.sh' -print0)
pass 'every suite carries the isolation helper and marker'

case_fixture_allowlist_rejects_unknown_fixture() {
  local sandbox="$SAFE_TEST_ROOT/fixture-allowlist" contract
  mkdir -p "$sandbox"
  cp -rL "$ROOT/tests" "$sandbox/"
  contract="$sandbox/tests/contract/home_isolation.sh"
  printf '%s\n' '#!/usr/bin/env bash' '# SAFE_RELEASE_FOLLOW_PRE_FIX_FIXTURE' > "$sandbox/tests/fixtures/rogue.sh"
  chmod 644 "$sandbox/tests/fixtures/rogue.sh"
  sed -i '/^case_fixture_allowlist_rejects_unknown_fixture$/d' "$contract"
  if bash "$contract" >"$sandbox/output" 2>&1; then
    fail 'unknown fixture bypassed the home-isolation tripwire'
  else
    pass 'unknown fixture is rejected by the home-isolation tripwire'
  fi
}

case_fixture_allowlist_rejects_unknown_fixture

# The installed-gate exception is by name and conditional: a second script that claims the marker is refused, and the allowed one is refused as soon
# as it loses an opt-in or enters the aggregate.
case_installed_gate_exception_is_by_name_and_holds_its_conditions() {
  local variant sandbox contract target why
  for variant in rogue no-opt-in in-suites not-excluded no-marker; do
    sandbox="$SAFE_TEST_ROOT/installed-gate-$variant"
    mkdir -p "$sandbox"
    cp -rL "$ROOT/tests" "$sandbox/"
    contract="$sandbox/tests/contract/home_isolation.sh"
    target="$sandbox/tests/live/lane_acceptance.sh"
    sed -i -e '/^case_fixture_allowlist_rejects_unknown_fixture$/d' -e '/^case_installed_gate_exception_is_by_name_and_holds_its_conditions$/d' "$contract"
    bash "$contract" >"$sandbox/control" 2>&1 || fail "installed-gate exception: the untouched copy is refused ($variant): $(tail -n 1 "$sandbox/control")"
    case "$variant" in
      rogue) printf '%s\n' '#!/usr/bin/env bash' '# SAFE_TEST_INSTALLED_GATE_MARKER: not on the list' > "$sandbox/tests/live/rogue_installed.sh" ;;
      no-opt-in) sed -i 's/^if \[\[ "\${SAFE_LIVE_NETWORK:-}" != "1" || "\${INSTALLED}" != 1 \]\]; then$/if [[ "${INSTALLED}" != 1 ]]; then/' "$target" ;;
      in-suites) sed -i 's#^SUITES=(#SUITES=(\n  tests/live/lane_acceptance.sh#' "$sandbox/tests/run-all.sh" ;;
      not-excluded) sed -i '/^  tests\/live\/lane_acceptance\.sh /d' "$sandbox/tests/run-all.sh" ;;
      no-marker) sed -i '/SAFE_TEST_INSTALLED_GATE_MARKER/d' "$target" ;;
    esac
    if bash "$contract" >"$sandbox/output" 2>&1; then
      fail "installed-gate exception accepted the variant: $variant"
    fi
    # refused for ITS reason, not for another
    case "$variant" in
      rogue) why='missing isolation marker: tests/live/rogue_installed.sh' ;;
      no-opt-in) why='does not hold its two opt-ins' ;;
      in-suites) why='is registered as a suite of the aggregate' ;;
      not-excluded) why="is not in the aggregate's exclusion list" ;;
      no-marker) why='installed-gate script lacks its marker' ;;
    esac
    grep -Fq "$why" "$sandbox/output" || fail "installed-gate exception: $variant is refused for another reason: $(tail -n 1 "$sandbox/output")"
  done
  pass 'the installed-gate exception is by name and holds its marker, its two opt-ins and its exclusion from the aggregate'
}

case_installed_gate_exception_is_by_name_and_holds_its_conditions

grep -Eq '^[[:space:]]*unset SAFE_TEST_ISOLATION_KEEP_TOOLS$' "$ROOT/tests/run-all.sh" || fail 'aggregate does not clear ambient live-tool opt'
grep -Eq '^[[:space:]]*env -u SAFE_TEST_ISOLATION_KEEP_TOOLS bash ' "$ROOT/tests/run-all.sh" || fail 'aggregate does not clear live-tool opt for child suites'
pass 'aggregate keeps the live-tool opt local to live probes'

live_tool_suites=(
  "$ROOT/tests/live/npm_config_oracle.sh"
  "$ROOT/tests/live/npm_abbrev_oracle.sh"
  "$ROOT/tests/live/composer_abbrev_oracle.sh"
  "$ROOT/tests/live/shim_delegation.sh"
)
for suite in "${live_tool_suites[@]}"; do
  grep -Fq 'export SAFE_TEST_ISOLATION_KEEP_TOOLS=1' "$suite" || \
    fail "live tool suite does not preserve real tool discovery: ${suite#"$ROOT"/}"
done
pass 'live tool suites opt into real PATH and mise roots explicitly'

fake_real_home="$SAFE_TEST_ROOT/fake-real-home"
mkdir -p "$fake_real_home/.config/safe/run" "$fake_real_home/.local/share/safe"
if (
  SAFE_TEST_INVOKING_HOME="$fake_real_home/" \
  SAFE_CONFIG_DIR="$fake_real_home/.config/safe" \
  SAFE_DATA_DIR="$fake_real_home/.local/share/safe" \
  safe_test_assert_isolated_paths
); then
  fail 'runtime guard accepted safe paths under the invoking HOME'
else
  pass 'runtime guard rejects safe paths under the invoking HOME'
fi

if SAFE_TEST_INVOKING_HOME='' safe_test_assert_isolated_paths; then
  fail 'runtime guard accepted an empty invoking HOME'
else
  pass 'runtime guard rejects an empty invoking HOME'
fi

# shellcheck disable=SC2016 # this child shell expands its own environment.
if env SAFE_TEST_INVOKING_HOME="$fake_real_home/" \
  npm_config_userconfig="$fake_real_home/.npmrc" \
  bash -c 'source "$1"; safe_test_setup_isolation; [[ "${npm_config_userconfig:-}" != "$2/.npmrc" ]] && safe_test_assert_isolated_paths' \
  bash "$ROOT/tests/lib/test-isolation.sh" "$fake_real_home"; then
  pass 'hostile npm config paths are neutralized before suite code'
else
  fail 'hostile npm config path was not neutralized or rejected'
fi

npm_prefix_stub="$SAFE_TEST_ROOT/npm-prefix-stub"
valid_npm_prefix="$SAFE_TEST_ROOT/valid-npm-prefix"
cat > "$npm_prefix_stub" <<'STUB'
#!/usr/bin/env bash
if [[ $# -ge 2 && "$1" == prefix && "$2" == -g ]]; then
  if [[ "$PREFIX_MODE" == blocked ]]; then
    printf 'safe: BLOCKED npm — safe gate library not found\n'
    exit 100
  elif [[ "$PREFIX_MODE" == warning ]]; then
    printf 'npm: warning: using the configured global prefix\n' >&2
  elif [[ "$PREFIX_MODE" == error ]]; then
    printf 'npm: unable to determine global prefix\n' >&2
    exit 7
  fi
  printf '%s\n' "$PREFIX_PATH"
  exit 0
fi
exit 2
STUB
chmod +x "$npm_prefix_stub"
mkdir -p "$valid_npm_prefix"

if warning_prefix="$(PREFIX_MODE=warning PREFIX_PATH="$valid_npm_prefix" \
  safe_test_npm_global_prefix "$npm_prefix_stub")" \
  && [[ "$warning_prefix" == "$valid_npm_prefix" ]]; then
  pass 'npm warning on stderr does not invalidate a valid stdout prefix'
else
  fail 'npm warning on stderr invalidated a valid stdout prefix'
fi

blocked_message=""
blocked_rc=0
blocked_message="$(PREFIX_MODE=blocked PREFIX_PATH="$valid_npm_prefix" \
  safe_test_npm_global_prefix "$npm_prefix_stub")" || blocked_rc=$?
if [[ "$blocked_rc" -ne 0 && "$blocked_message" == \
  'SKIP: npm delegate is gate-bound and refuses under the scratch HOME; live abbreviation oracle skipped' ]]; then
  pass 'gate-bound npm refusal selects the exact abbreviation-oracle SKIP'
else
  fail 'gate-bound npm refusal did not select the exact abbreviation-oracle SKIP'
fi

error_message=""
error_rc=0
error_message="$(PREFIX_MODE=error PREFIX_PATH="$valid_npm_prefix" \
  safe_test_npm_global_prefix "$npm_prefix_stub")" || error_rc=$?
if [[ "$error_rc" -ne 0 && "$error_message" == \
  'SKIP: npm global prefix unavailable (rc=7); live abbreviation oracle skipped' ]]; then
  pass 'non-gate npm prefix failure reports its return code'
else
  fail 'non-gate npm prefix failure was mislabeled'
fi

if prefix="$(PREFIX_MODE=valid PREFIX_PATH="$valid_npm_prefix" \
  safe_test_npm_global_prefix "$npm_prefix_stub")" \
  && [[ "$prefix" == "$valid_npm_prefix" ]] \
  && [[ ! -r "$prefix/lib/node_modules/npm/lib/utils/cmd-list.js" ]]; then
  pass 'a valid prefix with no npm command map remains a failure condition'
else
  fail 'a valid prefix without cmd-list.js did not remain a failure condition'
fi

keep_home="$SAFE_TEST_ROOT/keep-tools-home"
keep_tool="$keep_home/tools"
mkdir -p "$keep_tool"
if (
  unset SAFE_TEST_INVOKING_HOME MISE_CONFIG_DIR MISE_DATA_DIR MISE_CACHE_DIR \
    SAFE_TEST_ORIGINAL_PATH SAFE_TEST_ORIGINAL_MISE_CONFIG_DIR \
    SAFE_TEST_ORIGINAL_MISE_DATA_DIR SAFE_TEST_ORIGINAL_MISE_CACHE_DIR \
    SAFE_TEST_ORIGINAL_NPM_PREFIX SAFE_TEST_ORIGINAL_NPM_PREFIX_PRESENT
  export HOME="$keep_home" PATH="$keep_tool:/usr/bin"
  export SAFE_TEST_ISOLATION_KEEP_TOOLS=1
  . "$ROOT/tests/lib/test-isolation.sh"
  safe_test_setup_isolation
  case ":$PATH:" in
    *":$keep_tool:"*) ;;
    *) exit 1 ;;
  esac
  tool_home="$(safe_test_real_home)"
  [[ "$MISE_CONFIG_DIR" == "$tool_home/.config/mise" ]] || exit 1
  [[ "$MISE_DATA_DIR" == "$tool_home/.local/share/mise" ]] || exit 1
  [[ "$MISE_CACHE_DIR" == "$tool_home/.cache/mise" ]] || exit 1
); then
  pass 'keep-tools opt preserves real tool PATH and mise roots'
else
  fail 'keep-tools opt did not preserve real tool discovery'
fi

# The machine's version manager is out of reach of a hermetic suite (ticket 2884, safe_test_mask_system_manager): every system directory's `mise` is the stand-in here,
# whatever PATH a case spells; the aggregate is not masked (a live suite it starts keeps the real manager) and the live probe that asks the real manager opts out.
mask_targets=()
for d in /usr/local/bin /usr/bin /bin /usr/local/sbin /usr/sbin /sbin; do [[ -f "$d/mise" ]] && mask_targets+=("$d/mise"); done
if (( ${#mask_targets[@]} == 0 )); then
  pass 'no system directory holds a mise here: nothing to mask'
elif [[ -z "${SAFE_TEST_MANAGER_MASKED:-}" ]]; then
  if [[ "${SAFE_TEST_STRICT:-}" == 1 ]]; then fail "a system mise (${mask_targets[*]}) is not masked in this suite"; else printf '# SKIP: a system mise (%s) is not masked here (this run was given the real manager on purpose, SAFE_TEST_REAL_MANAGER=1)\n' "${mask_targets[*]}"; fi
else
  mask_ok=1
  for t in "${mask_targets[@]}"; do
    LC_ALL=C head -c 200 -- "$t" | grep -q 'safe-test stand-in' || { mask_ok=0; printf '# not the stand-in: %s\n' "$t" >&2; }
  done
  [[ "$(env -i PATH=/usr/bin:/bin mise settings get yes 2>/dev/null)" == false && "$(env -i PATH=/usr/bin:/bin mise settings get trusted_config_paths 2>/dev/null)" == '[]' ]] || mask_ok=0
  mask_rc=0; env -i PATH=/usr/bin:/bin mise which npm >/dev/null 2>&1 || mask_rc=$?; [[ "$mask_rc" == 127 ]] || mask_ok=0
  [[ "$(/usr/bin/id -u)" == "$(stat -c %u "$SAFE_TEST_ROOT")" ]] || mask_ok=0
  (( mask_ok )) && pass "every system mise (${mask_targets[*]}) is the stand-in under any PATH: it answers the two trust questions as a manager that trusts file by file, refuses the rest (127), and the suite runs as its own user" \
    || fail "the system mise is not masked as it should be (${mask_targets[*]})"
fi
# Where no user namespace can be made, the isolation refuses instead of running unmasked (review round 1, F2); SAFE_TEST_REAL_MANAGER=1 is the deliberate way out.
if (( ${#mask_targets[@]} )); then
  mask_probe='. "$1"; safe_test_mask_system_manager; printf "rc=%s\n" "$?"'
  mask_out="$(env -u SAFE_TEST_MANAGER_MASKED -u SAFE_TEST_ISOLATION_KEEP_TOOLS -u SAFE_TEST_REAL_MANAGER SAFE_TEST_NAMESPACE_PROBE=/usr/bin/false /usr/bin/bash -c "$mask_probe" _ "$ROOT/tests/lib/test-isolation.sh" 2>&1)"
  if [[ "$mask_out" == 'safe-test: REFUSED: no user namespace can be made here, so '*' cannot be masked, '*'SAFE_TEST_REAL_MANAGER=1 '*$'\n''rc=1' ]]; then pass 'no user namespace: the isolation refuses with one line that names the way out, and the suite does not run'
  else fail "no user namespace: the isolation did not refuse: $mask_out"; fi
  mask_out="$(env -u SAFE_TEST_MANAGER_MASKED -u SAFE_TEST_ISOLATION_KEEP_TOOLS SAFE_TEST_REAL_MANAGER=1 SAFE_TEST_NAMESPACE_PROBE=/usr/bin/false /usr/bin/bash -c "$mask_probe" _ "$ROOT/tests/lib/test-isolation.sh" 2>&1)"
  [[ "$mask_out" == 'rc=0' ]] && pass 'no user namespace and SAFE_TEST_REAL_MANAGER=1: the run goes on, on that word' || fail "SAFE_TEST_REAL_MANAGER=1 without a namespace: $mask_out"
fi
grep -Eq '^safe_test_setup_isolation aggregate \|\| exit 1$' "$ROOT/tests/run-all.sh" && pass 'the aggregate is not masked: a live suite it starts can keep the real manager' || fail 'the aggregate does not pass `aggregate` to the isolation'
grep -Eq '^SAFE_TEST_REAL_MANAGER=1$' "$ROOT/tests/live/lane_manager_answer.sh" && pass 'the live probe of the manager opts out of the mask' || fail 'tests/live/lane_manager_answer.sh does not opt out of the mask'
