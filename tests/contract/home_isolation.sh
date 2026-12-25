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
  ln -s "$ROOT/bin" "$ROOT/share" "$sandbox/"   # the lists the isolation reads (ticket 2114)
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
    ln -s "$ROOT/bin" "$ROOT/share" "$sandbox/"
    contract="$sandbox/tests/contract/home_isolation.sh"
    target="$sandbox/tests/live/lane_acceptance.sh"
    sed -i -e '/^case_fixture_allowlist_rejects_unknown_fixture$/d' -e '/^case_installed_gate_exception_is_by_name_and_holds_its_conditions$/d' -e '/^  case_gnupg_daemons_end_with_the_suite exit own$/,/^  case_gnupg_daemons_end_with_the_suite signal inherited$/s/.*/  :/' "$contract"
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
  "$ROOT/tests/live/npm_option_oracle.sh"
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
    printf 'safe: BLOCKED npm — safe is not installed\n'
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
# The scanners a machine has in a system directory are hidden from a `status` suite (ticket 2949), so that no scan of a scratch project starts a real one. The names are the `probed` rows of
# share/tools.list: a copy of the isolation beside a list that names a program every machine has shows it, whatever scanners this one has.
case_status_isolation_hides_the_system_scanners() {
  local tree="$SAFE_TEST_ROOT/hidden-scanners" out tool=pathchk
  [[ -x "/usr/bin/$tool" ]] || { fail "the hidden-scanner case needs /usr/bin/$tool"; return 0; }
  mkdir -p "$tree/tests/lib" "$tree/share"
  cp "$ROOT/tests/lib/test-isolation.sh" "$tree/tests/lib/"
  cp "$ROOT/share/env.list" "$tree/share/"   # the list the isolation reads (ticket 2114)
  printf 'cat\tplain\tx\tx\tstart\tx\n%s\tprobed\tx\tx\tuse\tx\n' "$tool" > "$tree/share/tools.list"
  # shellcheck disable=SC2016 # the child shell expands its own parameters
  local probe='. "$1"; safe_test_setup_isolation $2 || exit 1; [[ -f "/usr/bin/$3" ]] && printf "%s:" present; [[ -x "/usr/bin/$3" ]] && printf "executable" || printf "hidden"'
  out="$(env -u SAFE_TEST_MANAGER_MASKED /usr/bin/bash -c "$probe" _ "$tree/tests/lib/test-isolation.sh" status "$tool" 2>&1)"
  if [[ "$out" == *'REFUSED: no user namespace'* && "${SAFE_TEST_STRICT:-}" != 1 ]]; then printf '# SKIP: no user namespace here: hidden scanners\n'; return 0; fi
  out+=" $(env -u SAFE_TEST_MANAGER_MASKED /usr/bin/bash -c "$probe" _ "$tree/tests/lib/test-isolation.sh" "" "$tool" 2>&1)"
  [[ "$out" == 'present:hidden present:executable' && -x "/usr/bin/$tool" && -x /usr/bin/cat ]] && pass 'a status suite sees a scanner of a system directory as not installed; another suite and the machine keep it' \
    || fail "the system scanners are not hidden from a status suite: $out"
}
case_status_isolation_hides_the_system_scanners
grep -Eq '^safe_test_setup_isolation aggregate \|\| exit 1$' "$ROOT/tests/run-all.sh" && pass 'the aggregate is not masked: a live suite it starts can keep the real manager' || fail 'the aggregate does not pass `aggregate` to the isolation'
grep -Eq '^SAFE_TEST_REAL_MANAGER=1$' "$ROOT/tests/live/lane_manager_answer.sh" && pass 'the live probe of the manager opts out of the mask' || fail 'tests/live/lane_manager_answer.sh does not opt out of the mask'

# GnuPG daemons (ticket 2064): gpg starts gpg-agent and keyboxd detached, so a suite that used a keyring left them behind, bound to a homedir that is gone; and with a
# homedir that is the default of its HOME they sat on the operator's sockets, /run/user/<uid>/gnupg/S.*. A child suite starts both daemons from its GNUPGHOME and from a
# nested HOME with no GNUPGHOME (what an installed program does), then ends by itself or by a signal, and none may be left. With a mask of its own, nothing may appear in the
# socket directory outside it. Under the mask of its parent the sockets outlive it, as the machine's do: there the daemons do not notice anything by themselves (they exit when
# their socket is removed), so that only the teardown ends them. The cases run only where the machine's own sockets are out of reach.
gnupg_sockets="/run/user/$(id -u)/gnupg"
gnupg_cases=1
gnupg_mask_seen() { grep -qF -- " $gnupg_sockets " /proc/self/mountinfo; }
if [[ ! -d "${gnupg_sockets%/*}" || ! -O "${gnupg_sockets%/*}" ]]; then
  pass 'this user has no runtime directory here: GnuPG keeps every socket in its homedir, nothing to mask'
elif gnupg_mask_seen; then
  pass "the GnuPG socket directory of the machine ($gnupg_sockets) is masked in a hermetic suite"
elif [[ "${SAFE_TEST_STRICT:-}" == 1 ]]; then
  fail "the GnuPG socket directory of the machine ($gnupg_sockets) is not masked in this suite"
else
  gnupg_cases=0
  printf '# SKIP: %s is not masked here (the real manager was asked for, or no user namespace can be made)\n' "$gnupg_sockets"
fi
cat > "$SAFE_TEST_ROOT/gnupg-child.sh" <<'CHILD'
set -uo pipefail
. "$1"
safe_test_setup_isolation || exit 1
report="$2" how="$3"
nested="$SAFE_TEST_ROOT/nested-home"
mkdir -p "$nested"; mkdir -m 0700 "$nested/.gnupg"
[[ "$4" != keyboxd ]] || printf 'use-keyboxd\n' | tee "$GNUPGHOME/common.conf" > "$nested/.gnupg/common.conf"
for from in own nested; do
  run=(env); [[ "$from" == own ]] || run=(env -u GNUPGHOME HOME="$nested")
  "${run[@]}" gpg --batch --list-keys >/dev/null 2>&1
  "${run[@]}" gpg-connect-agent /bye >/dev/null 2>&1
done
if [[ "$how" == signal ]]; then
  sleep 60 & waiting=$!
  safe_test_compose_exit_trap "kill $waiting 2>/dev/null"
fi
{ printf '%s\n' "$SAFE_TEST_ROOT"; ps -wweo args= | grep -F -- "--homedir $SAFE_TEST_ROOT/" | grep -v grep; } > "$report.part"
mv -- "$report.part" "$report"
[[ "$how" != signal ]] || wait "$waiting"
CHILD
case_gnupg_daemons_end_with_the_suite() {
  local how="$1" mask="$2" label="$1, $2 mask" report="$SAFE_TEST_ROOT/gnupg-$1-$2.report" with=agent want=2 before after child child_rc=0 root started left tries=0
  local -a own=()
  [[ "$mask" != own ]] || own=(-u SAFE_TEST_MANAGER_MASKED)
  if ! command -v gpg >/dev/null 2>&1 || ! command -v gpg-connect-agent >/dev/null 2>&1; then
    if [[ "${SAFE_TEST_STRICT:-}" == 1 ]]; then fail 'gpg and gpg-connect-agent are needed by the GnuPG teardown cases'; else printf '# SKIP: no gpg here: GnuPG teardown (%s)\n' "$how"; fi
    return 0
  fi
  if [[ -x "$(gpgconf --list-dirs libexecdir)/keyboxd" ]]; then with=keyboxd want=4; fi
  before="$(ls -A -- "$gnupg_sockets" 2>/dev/null || true)"
  "${SAFE_TEST_DEFAULT_SIGNALS[@]}" env ${own[@]+"${own[@]}"} /usr/bin/bash "$SAFE_TEST_ROOT/gnupg-child.sh" "$ROOT/tests/lib/test-isolation.sh" "$report" "$how" "$with" > "$report.out" 2>&1 & child=$!
  if [[ "$how" == signal ]]; then
    while [[ ! -s "$report" ]] && kill -0 "$child" 2>/dev/null && (( tries++ < 300 )); do sleep 0.1; done
    kill -TERM "$child" 2>/dev/null || true
  fi
  wait "$child" || child_rc=$?
  after="$(ls -A -- "$gnupg_sockets" 2>/dev/null || true)"
  root="$(head -n 1 -- "$report" 2>/dev/null || true)"
  started="$(tail -n +2 -- "$report" 2>/dev/null | grep -c . || true)"
  if [[ -z "$root" || "$started" != "$want" ]]; then
    fail "GnuPG teardown ($label): the child suite did not start its $want daemons: $(cat "$report" "$report.out" 2>/dev/null)"
    return 0
  fi
  left="$(ps -wweo pid=,args= | grep -F -- "--homedir $root/" | grep -v grep || true)"
  if [[ -z "$left" && ! -e "$root" ]] && { [[ "$how" == exit && "$child_rc" == 0 ]] || [[ "$how" == signal && "$child_rc" == 143 ]]; }; then
    pass "GnuPG teardown ($label): the $want daemons a suite started from its GNUPGHOME and from a nested HOME ended with it"
  else
    fail "GnuPG teardown ($label): rc=$child_rc, left behind: ${left:-no daemon} $([[ ! -e "$root" ]] || printf '(and %s)' "$root")"
  fi
  [[ "$mask" == own ]] || return 0
  if [[ "$before" == "$after" ]]; then
    pass "GnuPG teardown ($label): nothing appeared in the socket directory outside the child suite"
  else
    fail "GnuPG teardown ($label): sockets outside the child suite changed: before [$before] after [$after]"
  fi
}
if (( gnupg_cases )); then
  case_gnupg_daemons_end_with_the_suite exit own
  case_gnupg_daemons_end_with_the_suite exit inherited
  case_gnupg_daemons_end_with_the_suite signal inherited
fi
# A GNUPGHOME that ends in .gnupg is the default homedir of the HOME above it: a suite names a directory of its own and links .gnupg to it.
default_homedirs="$(grep -rnE --include='*.sh' "GNUPGHOME=[\"']?[^ \"']*/\.gnupg" "$ROOT/tests" | grep -v '^[^:]*/home_isolation\.sh:' || true)"
if [[ -z "$default_homedirs" ]]; then pass 'no suite gives GNUPGHOME the default homedir of a HOME'; else fail "a suite gives GNUPGHOME a default homedir: $default_homedirs"; fi

# Regression (ticket 2240): ambient caller credentials and exported functions
# are scrubbed to a non-secret allowlist by safe_test_setup_isolation, while
# recognized agent markers and safe test-control vars are preserved. The caller's
# certificate bundle goes too: a program of safe names it on stderr, one line more
# than a suite expects (ticket 2949).
case_ambient_env_scrub_preserves_agent_markers() {
  local probe_out sentinel_a sentinel_b sentinel_c sentinel_fn
  sentinel_a='synth-cred-alpha-2240'
  sentinel_b='synth-cred-beta-2240'
  sentinel_c='synth-cred-gamma-2240'
  sentinel_fn='synth-func-delta-2240'
  probe_out="$(
    env -i \
      PATH=/usr/bin:/bin \
      HOME="$SAFE_TEST_ROOT/caller-home" \
      TMPDIR="$SAFE_TEST_ROOT/tmp" \
      SAFE_TEST_REAL_MANAGER=1 \
      SAFE_TEST_SENTINEL_CTL=keep-me-2240 \
      CLAUDECODE=1 \
      CODEX_CI=1 \
      CODEX_THREAD_ID=synth-thread-2240 \
      OPENCODE=1 \
      SYNTHETIC_API_TOKEN="$sentinel_a" \
      FIBERY_API_TOKEN="$sentinel_b" \
      AWS_SECRET_ACCESS_KEY="$sentinel_c" \
      SSL_CERT_FILE="/$sentinel_a/bundle.pem" SSL_CERT_DIR="/$sentinel_a" NODE_OPTIONS="--title=$sentinel_a" \
      "BASH_FUNC_synth_leak%%=() { printf '%s\n' '$sentinel_fn'; }" \
      /usr/bin/bash -c '
        set -euo pipefail
        source "$1"
        safe_test_setup_isolation
        env_dump="$(env)"
        for needle in "$2" "$3" "$4" "$5"; do
          if grep -Fq "$needle" <<<"$env_dump"; then
            printf "LEAK:%s\n" "$needle"
            exit 1
          fi
        done
        if declare -F synth_leak >/dev/null 2>&1; then
          printf "LEAK:func\n"
          exit 1
        fi
        printf "MARKERS:%s:%s:%s:%s:%s\n" \
          "${CLAUDECODE:-}" "${CODEX_CI:-}" "${CODEX_THREAD_ID:-}" "${OPENCODE:-}" "${SAFE_TEST_SENTINEL_CTL:-}"
      ' _ "$ROOT/tests/lib/test-isolation.sh" "$sentinel_a" "$sentinel_b" "$sentinel_c" "$sentinel_fn" 2>&1
  )" || fail "ambient env scrub probe failed: $probe_out"
  [[ "$probe_out" == "MARKERS:1:1:synth-thread-2240:1:keep-me-2240" ]] \
    || fail "agent markers or test controls not preserved after env scrub: $probe_out"
  pass 'safe_test_setup_isolation scrubs ambient caller credentials and functions while preserving agent markers'
}
case_ambient_env_scrub_preserves_agent_markers

# Regression (ticket 2240): teardown runs on SIGTERM, SIGINT and SIGHUP, removing
# SAFE_TEST_ROOT (including read-only directories), composed trap scratch, and
# dev-roots stamp, without disturbing another session/parent SAFE_TEST_ROOT.
case_interrupt_teardown_cleans_own_tree_only() {
  local sig ready_file child_rc child_root child_composed child_stamp
  local outer_sentinel="$SAFE_TEST_ROOT/outer-owner-sentinel"
  : > "$outer_sentinel"
  for sig in TERM INT HUP aggregate; do
    ready_file="$SAFE_TEST_ROOT/interrupt-ready-$sig"
    rm -f "$ready_file"
    # Spawn via python3 so SIGINT is not inherited as SIG_IGN (POSIX forces
    # SIG_IGN on `&` background jobs in non-interactive shells).
    child_rc=0
    python3 - "$sig" "$ROOT/tests/lib/test-isolation.sh" "$ready_file" "$SAFE_TEST_ROOT/caller-home" "$SAFE_TEST_ROOT/tmp" <<'PY' || child_rc=$?
import os, pathlib, signal, subprocess, sys, time

sig_name, iso_path, ready_file, caller_home, parent_tmp = sys.argv[1:6]
aggregate = sig_name == 'aggregate'
sig = signal.SIGTERM if aggregate else getattr(signal, 'SIG' + sig_name)
script = r'''
set -euo pipefail
source "$1"
safe_test_setup_isolation
composed="$(mktemp -d "$SAFE_TEST_PARENT_TMPDIR/safe-test-composed.XXXXXX")"
cleanup_probe() {
  kill -TERM "$sleeper" 2>/dev/null || true
  wait "$sleeper" 2>/dev/null || true
  rm -rf -- "$composed"
}
sleep 30 &
sleeper=$!
safe_test_compose_exit_trap cleanup_probe
mkdir -p "$SAFE_TEST_ROOT/ro-dir"
printf "locked\n" > "$SAFE_TEST_ROOT/ro-dir/file"
chmod 555 "$SAFE_TEST_ROOT/ro-dir"
printf "%s\n%s\n%s\n" "$SAFE_TEST_ROOT" "$composed" "${SAFE_TEST_DEV_ROOTS_STAMP:-}" > "$2.tmp"
printf "%s\n" "$sleeper" >> "$2.tmp"
mv -f "$2.tmp" "$2"
wait "$sleeper"
'''
env = {
    'PATH': '/usr/bin:/bin',
    'HOME': caller_home,
    'TMPDIR': parent_tmp,
    'SAFE_TEST_REAL_MANAGER': '1',
}
def restore_signals():
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    signal.signal(signal.SIGHUP, signal.SIG_DFL)

command = ['/usr/bin/bash', '-c', script, '_', iso_path, ready_file]
if aggregate:
    # Drive the actual runner, with its suite list reduced to one synthetic job.
    tests = pathlib.Path(parent_tmp) / 'probe' / 'tests'
    (tests / 'lib').mkdir(parents=True)
    (tests / 'install').mkdir()
    (tests / 'lib' / 'test-isolation.sh').symlink_to(iso_path)
    runner = (pathlib.Path(iso_path).parents[1] / 'run-all.sh').read_text()
    start = runner.index('SUITES=(\n')
    end = runner.index('\n)', start)
    (tests / 'run-all.sh').write_text(runner[:start] + 'SUITES=(tests/install/run.sh' + runner[end:])
    (tests / 'install' / 'run.sh').write_text('set -- "$SAFE_TEST_PROBE_LIB" "$SAFE_TEST_PROBE_READY"\n' + script)
    env.update(SAFE_TEST_PROBE_LIB=iso_path, SAFE_TEST_PROBE_READY=ready_file, SAFE_TEST_JOBS='1',
               SAFE_TEST_AGGREGATE_LOCK=str(tests / 'lock'))
    command = ['/usr/bin/bash', str(tests / 'run-all.sh')]
proc = subprocess.Popen(
    command,
    env=env,
    preexec_fn=restore_signals,
)
deadline = time.monotonic() + 5.0
while time.monotonic() < deadline and (not os.path.exists(ready_file) or os.path.getsize(ready_file) == 0):
    if proc.poll() is not None:
        sys.exit(90)
    time.sleep(0.02)
if not os.path.exists(ready_file) or os.path.getsize(ready_file) == 0:
    proc.kill()
    proc.wait()
    sys.exit(91)
proc.send_signal(sig)
try:
    rc = proc.wait(timeout=5.0)
except subprocess.TimeoutExpired:
    proc.kill()
    proc.wait()
    sys.exit(92)
if rc != -sig:
    sys.exit(93)
sleeper = int(pathlib.Path(ready_file).read_text().splitlines()[3])
try:
    os.kill(sleeper, 0)
except ProcessLookupError:
    pass
else:
    sys.exit(94)
if aggregate and list(pathlib.Path(parent_tmp).glob('safe-tests.*')):
    sys.exit(95)
sys.exit(0)
PY
    [[ "$child_rc" -eq 0 ]] || fail "interrupt ($sig): probe driver failed (rc=$child_rc)"
    [[ -s "$ready_file" ]] || fail "interrupt ($sig): child never wrote ready file"
    { read -r child_root; read -r child_composed; read -r child_stamp; } < "$ready_file"
    [[ -n "$child_root" && -n "$child_composed" ]] || fail "interrupt ($sig): empty child paths"
    [[ ! -e "$child_root" ]] || fail "interrupt ($sig): SAFE_TEST_ROOT was left behind: $child_root"
    [[ ! -e "$child_composed" ]] || fail "interrupt ($sig): composed trap dir was left behind: $child_composed"
    [[ -z "$child_stamp" || ! -e "$child_stamp" ]] || fail "interrupt ($sig): dev-roots stamp was left behind: $child_stamp"
    [[ -f "$outer_sentinel" ]] || fail "interrupt ($sig): outer SAFE_TEST_ROOT was disturbed"
  done
  pass 'TERM, INT, HUP and aggregate forwarding reap the child and clean only owned scratch'
}
case_interrupt_teardown_cleans_own_tree_only

# Check the actual install dispatcher and runner without re-running real cases.
# The probe checkout above contains the aggregate with only the install suite.
case_install_shards_cover_registration_once() {
  local probe="$SAFE_TEST_ROOT/tmp/probe/tests" rc=0
  {
    cat <<'SH'
set -eu
PASS_COUNT=0 FAIL_COUNT=0
run_case_with_hygiene_guard() { PASS_COUNT=$(( PASS_COUNT + 1 )); }
fail() { exit 1; }
SH
    sed -n '/^main() {$/,$p' "$ROOT/tests/install/run.sh"
  } > "$probe/install/run.sh"
  env -u SAFE_TEST_INSTALL_SHARDS SAFE_TEST_AGGREGATE_LOCK="$probe/lock" SAFE_TEST_JOBS=4 bash "$probe/run-all.sh" > "$probe/default" ||
    fail 'default install partitions rejected'
  grep -Fq 'all 2 suites passed' "$probe/default" || fail 'four slots should split install into two jobs'
  local -a runner=(env SAFE_TEST_AGGREGATE_LOCK="$probe/lock" SAFE_TEST_JOBS=2 SAFE_TEST_INSTALL_SHARDS=3 bash "$probe/run-all.sh")
  "${runner[@]}" > "$probe/good" || fail 'valid install partitions rejected'
  grep -Fq 'all 3 suites passed' "$probe/good" || fail 'aggregate did not schedule three partitions'
  # Duplicate a partition without changing the count of result files.
  sed -i 's/^main "\$@"$/main --shard 1\/3/' "$probe/install/run.sh"
  "${runner[@]}" > "$probe/bad" 2>&1 || rc=$?
  [[ $rc == 1 ]] && grep -Fq 'did not cover each registered case once' "$probe/bad" \
    || fail 'duplicate or missing partition accepted'
  pass 'aggregate partitions cover the install suite once and reject duplicates'
}
case_install_shards_cover_registration_once

# Regression (ticket 2240): install harness must never dump the full process
# environment (printenv) into .stub-env0.
! grep -Eq 'printenv[[:space:]].*\.stub-env0' "$ROOT/tests/install/run.sh" \
  || fail 'tests/install/run.sh still dumps full process env into .stub-env0'
pass 'tests/install/run.sh writes only explicit synthetic knobs to .stub-env0'
