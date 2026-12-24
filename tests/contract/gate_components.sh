#!/usr/bin/env bash
# safe's own components come from where the installer put them (ticket 1682, part A).
#
# The dispatcher, the library, the auditor, the runner and the core are found from the RESOLVED LOCATION of the program that needs them, and from nothing
# else: no environment variable, no HOME-relative directory and no PATH lookup names them. This suite holds that in two ways.
#
#   1. A structural lint: the four programs read none of the six names that used to select a component (SAFE_AUDIT_BIN, SAFE_AUDIT_PATH,
#      SAFE_GATE_AUDIT_BIN, SAFE_GATE_LIB, SAFE_CORE_BIN, SAFE_RUN_PATH), and none that selects a program under another spelling; each rule has a
#      mutation fixture per file (the gate's own state is dropped at each entry: tests/contract/env_lint.sh, env_inherit.sh).
#   2. One case per bypass, on a REAL installation (install.sh run into an isolated home): the blocklisted fixture is still refused (104) and the planted
#      program never ran. Each of the six variables, set to a planted program and set empty; a library named by SAFE_GATE_LIB, by SAFE_CONFIG_DIR and by
#      HOME; a `safe` and a `safe-audit` first on PATH; a core that reports the right version and answers what it is asked. The lane's own cases (switch
#      on) are in tests/install/run.sh, which owns the lane's harness.

set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PASS_COUNT=0
FAIL_COUNT=0
pass() { printf 'ok - %s\n' "$*"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { printf 'not ok - %s\n' "$*" >&2; FAIL_COUNT=$((FAIL_COUNT + 1)); }

TEST_ROOT="$(mktemp -d)"
safe_test_compose_exit_trap "rm -rf \"\$TEST_ROOT\""

SIX='SAFE_AUDIT_BIN|SAFE_AUDIT_PATH|SAFE_GATE_AUDIT_BIN|SAFE_GATE_LIB|SAFE_CORE_BIN|SAFE_RUN_PATH'
PROGRAMS=(bin/safe lib/gate-lib.sh bin/safe-run)
LINTED=("${PROGRAMS[@]}" share/scanner.mjs)   # the adapter is code the host runs: it names its auditor by the path install.sh rendered into it

# ---- 1. the lint ----------------------------------------------------------------------------------------------------------------------------
# lint_names <file>: prints each place the file names one of the six (a read, an assignment, a comment: none is allowed to remain).
# The one function that may NAME them is the dispatcher's note that a variable is ignored (ticket 1682, B2): it lists them as strings, to say they are not read, and reads none of them.
without_ignored_note() { awk '/^safe_ignored_variables_note\(\) \{/{skip=1} !skip{print} skip && /^}/{skip=0}' "$1"; }
lint_names() { without_ignored_note "$1" | grep -nE "\\b(${SIX})\\b" || true; }
# lint_selectors <file>: prints each variable the file READS (with a default or not) whose name selects a program (ends in _BIN, _PATH, _LIB, _EXE or
# _CORE) and is not on the list of those that select nothing of safe's own: the scanner probe directory, the setup path check, the gate's own
# state variables (SAFE_GATE_AUDIT_EXE: assigned from the dispatcher's location; SAFE_GATE_LANE_CORE: the lane's own state, assigned by the lane before the scan reads it;
# both are dropped at the entry of each program when a process inherited them: tests/contract/env_inherit.sh).
SELECTOR_OK='SAFE_SYSTEM_PATH|SAFE_CALLER_PATH|SAFE_AUDIT_BIN_DIR|SAFE_GATE_AUDIT_EXE|SAFE_GATE_LANE_CORE|SAFE_CONFIG_ROOT|SAFE_BIN_ROOT|SAFE_ROOT_BIN'
# The spellings of a read: $NAME, ${NAME…}, ${!NAME} (indirect), printenv NAME, [[ -v NAME ]], and the adapter's process.env.NAME / process.env["NAME"].
lint_selectors() {
  grep -noE '(\$\{?!?|printenv[[:space:]]+|-v[[:space:]]+|process\.env\.|process\.env\[["'"'"'])SAFE_[A-Z0-9_]*(_BIN|_PATH|_LIB|_EXE|_CORE)\b' "$1" \
    | sed -E 's/^([0-9]+):.*(SAFE_[A-Z0-9_]*)$/\1:\2/' | grep -vE ":(${SELECTOR_OK})\$" || true
}
# lint_dirs <file>: prints each READ of a SAFE_*_DIR variable that is not on the list below. Each name on the list was read in ticket 1682 (B1) and is a store (what a program
# keeps: since B2 they are the record's, no variable names one: none of the old selectors is on this list), a destination (where something is written: the bundle, the wrappers, a note), the program's own location, or a state the gate assigns; none is
# a directory in which a program looks for a program it RUNS. SAFE_AUDIT_SCANNER_DIR was (read first, then put on a PATH, then handed to a remote copy): it selected the scanner
# of a scan from the caller's environment, and is gone. A new name here is a decision: which of those it is, and why the caller's environment may name it.
# SAFE_GATE_NPM_ROUTE_NPM_DIR (ticket 2881) is a state the gate assigns, as SAFE_GATE_LANE_NPM_DIR is: npm's directory of the runtime the older npm routes pinned. The caller's
# environment cannot name it: safe_gate_npm_lockdiff_pin_runtime unsets it, then sets it from the resolver's answer, and its only read (the configuration audit) refuses unless
# safe_gate_npm_route_pinned holds, which it does only for an array of this process (SAFE_GATE_NPM_ROUTE_RUN), never for a value a process inherited.
# The same routes put one directory first on the PATH of a launcher that is a program of its own: it holds the launcher's Node alone, is made by the gate in its own scratch, and
# is kept in an array (SAFE_GATE_NPM_ROUTE_NODE_HOLD), which no environment can name: no read of a SAFE_*_DIR variable, so nothing of it is on this list.
# SAFE_GATE_PY_PROJECT_DIR (Fibery 1496), like SAFE_GATE_PY_DIRECTORY beside it, is a state the gate assigns: the --project of a uv command line. safe_gate_python_parse empties
# both before it reads the arguments, so a value a process inherited is never read, and they name the project a scan judges, not a directory of programs.
DIR_OK='SAFE_REPO_DIR|SAFE_AUDIT_SELF_DIR|SAFE_RUN_SELF_DIR|SAFE_GATE_COMPOSER_WORKING_DIR|SAFE_GATE_LANE_NPM_DIR|SAFE_GATE_NPM_ROUTE_NPM_DIR|SAFE_GATE_PROJECT_DIR|SAFE_GATE_PY_PROJECT_DIR|SAFE_INSTALL_PROJECT_DIR|SAFE_REUSE_REPORT_DIR'
lint_dirs() {
  grep -noE '(\$\{?!?|printenv[[:space:]]+|-v[[:space:]]+|process\.env\.|process\.env\[["'"'"'])SAFE_[A-Z0-9_]*_DIR\b' "$1" \
    | sed -E 's/^([0-9]+):.*(SAFE_[A-Z0-9_]*)$/\1:\2/' | grep -vE ":(${DIR_OK})\$" || true
}
for f in "${LINTED[@]}"; do
  out="$(lint_dirs "$ROOT/$f")"
  if [[ -z "$out" ]]; then pass "lint: $f reads no directory variable outside the reviewed list (no directory of programs from the environment)"; else printf '%s\n' "$out" >&2; fail "lint: $f reads an unreviewed directory variable"; fi
  for name in SAFE_AUDIT_SCANNER_DIR SAFE_X_TOOLS_DIR SAFE_Y_PROBE_DIR; do
    mutant="$TEST_ROOT/mutant-dir-$(basename "$f")-$name"
    { cat "$ROOT/$f"; printf '\n: "${%s:-}"\n' "$name"; } > "$mutant"
    if [[ -n "$(lint_dirs "$mutant")" ]]; then :; else fail "lint mutation: a read of $name put in $f is not seen by the directory lint"; fi
  done
  for spelling in 'printenv SAFE_X_DIR' '[[ -v SAFE_X_DIR ]]' 'x="${!SAFE_X_DIR}"' "x=process.env['SAFE_X_DIR']"; do
    mutant="$TEST_ROOT/mutant-dirspell-$(basename "$f")"
    { cat "$ROOT/$f"; printf '\n%s\n' "$spelling"; } > "$mutant"
    if [[ -n "$(lint_dirs "$mutant")" ]]; then :; else fail "lint mutation: '$spelling' put in $f is not seen by the directory lint"; fi
  done
done
pass "lint mutations: a read of a directory of programs in any spelling is seen in every linted file"
for f in "${LINTED[@]}"; do
  out="$(lint_names "$ROOT/$f")"
  if [[ -z "$out" ]]; then pass "lint: $f names none of the six variables"; else printf '%s\n' "$out" >&2; fail "lint: $f names one of the six variables"; fi
  out="$(lint_selectors "$ROOT/$f")"
  if [[ -z "$out" ]]; then pass "lint: $f reads no variable that selects a program"; else printf '%s\n' "$out" >&2; fail "lint: $f reads a variable that selects a program"; fi
done

# the lint holds: each rule has a mutation fixture per file (the file with one read put back)
for f in "${LINTED[@]}"; do
  for name in SAFE_AUDIT_BIN SAFE_AUDIT_PATH SAFE_GATE_AUDIT_BIN SAFE_GATE_LIB SAFE_CORE_BIN SAFE_RUN_PATH; do
    mutant="$TEST_ROOT/mutant-$(basename "$f")-$name"
    { cat "$ROOT/$f"; printf '\n: "${%s:-}"\n' "$name"; } > "$mutant"
    if [[ -n "$(lint_names "$mutant")" ]]; then :; else fail "lint mutation: a read of $name put back in $f is not seen by the names lint"; fi
  done
  for name in SAFE_AUDIT_EXE_OVERRIDE_BIN SAFE_GATE_HELPER_PATH SAFE_X_LIB SAFE_Y_CORE; do
    mutant="$TEST_ROOT/mutant-sel-$(basename "$f")-$name"
    { cat "$ROOT/$f"; printf '\n: "${%s:-}"\n' "$name"; } > "$mutant"
    if [[ -n "$(lint_selectors "$mutant")" ]]; then :; else fail "lint mutation: a read of $name put in $f is not seen by the selectors lint"; fi
  done
  # the other spellings of a read of a name that selects a component
  for spelling in 'printenv SAFE_X_BIN' '[[ -v SAFE_X_PATH ]]' 'x="${!SAFE_X_LIB}"' 'x=${process.env.SAFE_X_EXE}' "x=process.env['SAFE_X_CORE']"; do
    mutant="$TEST_ROOT/mutant-spell-$(basename "$f")"
    { cat "$ROOT/$f"; printf '\n%s\n' "$spelling"; } > "$mutant"
    if [[ -n "$(lint_selectors "$mutant")" ]]; then :; else fail "lint mutation: the spelling '$spelling' put in $f is not seen by the selectors lint"; fi
  done
done
pass "lint: each of the six names, and a selector under another spelling, put back in each of the four programs is seen"

# the library is looked for beside the dispatcher only: the lookup holds the two candidates under the dispatcher's own directory and names no
# variable of the environment, no HOME-relative directory and no PATH
lib_lookup_ok() { # <bin/safe file>
  local body
  body="$(sed -n '/^gate_lib_path() {/,/^}/p' "$1")"
  [[ -n "$body" ]] || return 1
  grep -qF '"$SAFE_DIR/safe-gate-lib.sh"' <<<"$body" || return 1
  grep -qF '"$SAFE_DIR/../lib/gate-lib.sh"' <<<"$body" || return 1
  ! grep -qE 'SAFE_CONFIG|SAFE_GATE_LIB|\$HOME|\$\{HOME|XDG_|\bPATH\b' <<<"$body"
}
if lib_lookup_ok "$ROOT/bin/safe"; then pass "lint: the library lookup (gate_lib_path) names only the dispatcher's own directory"; else fail "lint: the library lookup names something other than the dispatcher's own directory"; fi
for fragment in '${SAFE_GATE_LIB:-}' '${SAFE_CONFIG_ROOT:-$HOME/.config/safe}/gate-lib.sh' '$HOME/.config/safe/gate-lib.sh' '${XDG_CONFIG_HOME}/safe/gate-lib.sh'; do
  mutant="$TEST_ROOT/lib-lookup-mutant"
  python3 - "$ROOT/bin/safe" "$mutant" "$fragment" <<'PY'
import sys
s = open(sys.argv[1]).read()
a = '    "$SAFE_DIR/safe-gate-lib.sh" \\\n'
assert a in s
open(sys.argv[2], 'w').write(s.replace(a, '    "' + sys.argv[3] + '" \\\n    "$SAFE_DIR/safe-gate-lib.sh" \\\n', 1))
PY
  if lib_lookup_ok "$mutant"; then fail "lint mutation: a library lookup that also names $fragment is not seen"; else pass "lint mutation: a library lookup that also names $fragment is seen"; fi
done

# the gate's own state: the literal reset list this suite held is gone (ticket 1682, B3): every inherited SAFE_* name not on share/env.list is removed at each entry, and
# tests/contract/env_lint.sh holds that the rest is assigned by the program that expands it; tests/contract/env_inherit.sh runs the entries under forged names.

# the lint grows by one rule (part A fix round): no file of safe's own code or contract (the adapter, the contract, the library) is located through the
# configuration or data directories or through a variable.
OWN_FILES='scanner\.mjs|agent-contract\.json|gate-lib\.sh|safe-core|safe-audit|safe-run'
lint_own_files() { # <file>: a line that names a file of safe's own together with a configuration/data root or a variable that names a directory
  grep -nE "(${OWN_FILES})" "$1" | grep -E 'SAFE_CONFIG_(ROOT|DIR)|SAFE_DATA_(ROOT|DIR)|SAFE_RUN_CONFIG|\.config/safe|\.local/share/safe|\$\{?XDG_|\$\{?HOME\}?/\.(config|local/share)' \
    | grep -vE '^[0-9]+:[[:space:]]*#' | grep -vE 'LEGACY|legacy|install -m|rm -f|printf|err |warn|info|die ' || true
}
for f in "${PROGRAMS[@]}"; do
  out="$(lint_own_files "$ROOT/$f")"
  if [[ -z "$out" ]]; then pass "lint: $f locates no file of safe's own through the configuration or data directories"; else printf '%s\n' "$out" >&2; fail "lint: $f locates a file of safe's own through the configuration or data directories"; fi
  out="$(without_ignored_note "$ROOT/$f" | grep -nE 'SAFE_AGENT_CONTRACT' | grep -vE '^[0-9]+:[[:space:]]*#' || true)"
  [[ -z "$out" ]] && pass "lint: $f reads no SAFE_AGENT_CONTRACT" || fail "lint: $f reads SAFE_AGENT_CONTRACT"
done
for f in "${PROGRAMS[@]}"; do
  for fixture in 'x="${SAFE_CONFIG_ROOT}/scanner.mjs"' 'x="$HOME/.config/safe/agent-contract.json"' 'x="${SAFE_CONFIG_DIR:-$HOME/.config/safe}/gate-lib.sh"' 'x="${SAFE_DATA_DIR}/safe-core"' 'x="${SAFE_CONFIG_ROOT}/safe-scanner.mjs"' 'x="$HOME/.config/safe/safe-agent-contract.json"' 'x="${SAFE_CONFIG_DIR:-$HOME/.config/safe}/safe-gate-lib.sh"'; do
    mutant="$TEST_ROOT/own-mutant"
    { cat "$ROOT/$f"; printf '\n%s\n' "$fixture"; } > "$mutant"
    if [[ -n "$(lint_own_files "$mutant")" ]]; then :; else fail "lint mutation: '$fixture' put in $f is not seen by the own-files lint"; fi
  done
  mutant="$TEST_ROOT/own-mutant"; { cat "$ROOT/$f"; printf '\n: "${SAFE_AGENT_CONTRACT:-}"\n'; } > "$mutant"
  grep -q 'SAFE_AGENT_CONTRACT' "$mutant" || fail "lint mutation: SAFE_AGENT_CONTRACT"
done
pass "lint: a file of safe's own located through a configuration/data root or a variable, put in each of the programs, is seen"

# the two resolvers are held by their bodies (as gate_lib_path is): the sibling of the dispatcher, and no environment variable, no HOME or configuration
# directory and no PATH lookup (`command -v`, a PATH walk). A behavioural case for the route that calls the runner is in
# tests/install/gate_adverse_warn_override.sh (no terminal: the standing-grant sub-call, a planted safe-run first on PATH).
resolver_ok() { # <file> <function> <sibling>
  local body
  body="$(sed -n "/^$2() {/,/^}/p" "$1")"
  [[ -n "$body" ]] || return 1
  grep -qF "\"\${SAFE_DIR:-}/$3\"" <<<"$body" || return 1
  ! grep -qE 'command -v|\bPATH\b|\$\{?(HOME|XDG_[A-Z_]+)\b|SAFE_[A-Z_]*(CONFIG|DATA|BIN|PATH|EXE|CORE|LIB)[A-Z_]*|\bwhich\b|\btype -P\b' <<<"$(sed '/^[[:space:]]*#/d; /local exe=/d' <<<"$body")"
}
for spec in 'safe_gate_resolve_audit_bin:safe-audit' 'safe_gate_resolve_run_bin:safe-run'; do
  fn="${spec%%:*}"; sib="${spec##*:}"
  if resolver_ok "$ROOT/lib/gate-lib.sh" "$fn" "$sib"; then pass "lint: $fn names only the dispatcher's sibling $sib"; else fail "lint: $fn names something other than the dispatcher's sibling $sib"; fi
  for extra in 'local found; found="$(command -v '"$sib"' 2>/dev/null || true)"; [[ -n "$found" ]] \&\& { printf "%s\\n" "$found"; return 0; }' 'PATH="$PATH:$HOME/.local/bin" command -v '"$sib"' || true' '[[ -n "${SAFE_AUDIT_BIN_X:-}" ]] \&\& { printf "%s\\n" "$SAFE_AUDIT_BIN_X"; return 0; }' 'exe="${HOME}/.config/safe/'"$sib"'"'; do
    mutant="$TEST_ROOT/resolver-mutant"
    python3 - "$ROOT/lib/gate-lib.sh" "$mutant" "$fn" "$extra" <<'PY'
import sys
s = open(sys.argv[1]).read()
a = sys.argv[3] + '() {\n'
assert a in s
open(sys.argv[2], 'w').write(s.replace(a, a + '  ' + sys.argv[4].replace('\\&', '&') + '\n', 1))
PY
    if resolver_ok "$mutant" "$fn" "$sib"; then fail "lint mutation: $fn with an extra lookup ($extra) is not seen"; else :; fi
  done
done
pass "lint: each extra lookup (PATH, HOME, a variable) put in either resolver is seen"

# the adapter starts ONE program, the one the installer rendered into it: none by a bare name (a PATH lookup), also when the copy was never rendered
# (review round two: a fallback to the name `safe-audit` for an unrendered copy passed this whole suite).
adapter_spawn_ok() { # <scanner.mjs>
  local code
  code="$(sed -E 's#^[[:space:]]*//.*$##' "$1")"
  [[ "$(grep -cE '\bspawn\(' <<<"$code")" == 1 ]] || return 1
  grep -qE '\bspawn\(bin,' <<<"$code" || return 1
  grep -qE '^[[:space:]]*const bin = SAFE_AUDIT_EXE;[[:space:]]*$' <<<"$code" || return 1
  ! grep -qE "[\"'\`]safe(-audit|-run|-core)?[\"'\`]" <<<"$code"
}
if adapter_spawn_ok "$ROOT/share/scanner.mjs"; then pass "lint: the adapter starts one program, the constant the installer renders, and none by a bare name"; else fail "lint: the adapter starts a program other than the constant the installer renders"; fi
seen=1
for form in 1 2 3; do
  mutant="$TEST_ROOT/adapter-spawn-mutant.mjs"
  python3 - "$ROOT/share/scanner.mjs" "$mutant" "$form" <<'PY2'
import sys
s = open(sys.argv[1]).read()
a = '  const bin = SAFE_AUDIT_EXE;\n'
b = 'spawn(bin, ["scanner-batch"]'
assert a in s and b in s
if sys.argv[3] == '1':
    s = s.replace(a, '  const bin = SAFE_AUDIT_EXE === "__SAFE_AUDIT_" + "EXE__" ? "safe-audit" : SAFE_AUDIT_EXE;\n', 1)
elif sys.argv[3] == '2':
    s = s.replace(b, 'spawn(bin || "safe-audit", ["scanner-batch"]', 1)
else:
    s += '\nspawn("safe-audit", ["scanner-batch"]);\n'
open(sys.argv[2], 'w').write(s)
PY2
  if adapter_spawn_ok "$mutant"; then seen=0; printf 'an adapter that starts a program by a bare name (form %s) passes the rule\n' "$form" >&2; fi
done
(( seen )) && pass "lint mutation: an adapter that falls back to a bare name, in three forms, is seen" || fail "lint mutation: an adapter that falls back to a bare name is not seen"

# ---- 2. one case per bypass, on a real installation -----------------------------------------------------------------------------------------
if ! command -v jq >/dev/null 2>&1; then printf 'SKIP: jq is unavailable\n'; printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"; [[ "$FAIL_COUNT" -eq 0 ]]; exit; fi
# shellcheck source=tests/lib/real-tool.sh
. "$ROOT/tests/lib/real-tool.sh"
if ! real_tool go >/dev/null 2>&1; then printf 'SKIP: no real Go toolchain: install.sh cannot build safe-core\n'; printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"; exit 0; fi

INST="$TEST_ROOT/inst"          # the isolated home of the installation
mkdir -p "$INST"
BIN="$INST/.local/bin"
STUBS="$TEST_ROOT/stubs"        # the stub npm: the only npm there is
MARK="$TEST_ROOT/ran"           # what a planted program leaves behind
mkdir -p "$STUBS" "$MARK"
# STUB_NESTED_ERR=<file>: the stub then runs a gated command itself, as mise's npm runs `mise reshim` through the mise gate after a global install; the nested gate's stderr
# and status are kept for the case that asks (the nested call clears the name, so the nested delegate does not nest again)
printf '#!/usr/bin/env bash\nprintf "REAL npm %%s\\n" "$*" >> %q\nprintf "%%s\\n" "${AUBE_SECURITY_SCANNER:-UNSET}" > %q\nif [[ -n "${STUB_NESTED_ERR:-}" ]]; then STUB_NESTED_ERR= npm --version >/dev/null 2>"$STUB_NESTED_ERR"; printf "%%s\\n" "$?" > "$STUB_NESTED_ERR.rc"; fi\nexit 0\n' "$TEST_ROOT/delegated" "$TEST_ROOT/seen-scanner" > "$STUBS/npm"
chmod +x "$STUBS/npm"
# No network in this suite. The auditor of a real installation reaches the registry and the advisory service through curl, and the fixture's name exists
# on the public registry: without this stub every case below asked both about it. The stub stands before the system curl on the PATH of every gated
# command and of the adapter's host: the advisory service answers "no advisory" to the one batch question the adapter's host puts, everything else is
# unreachable, and the blocklist decides without either.
cat > "$STUBS/curl" <<'CURL'
#!/usr/bin/env bash
for a in "$@"; do
  case "$a" in *api.osv.dev/v1/querybatch*) printf '{"results":[{}]}'; exit 0 ;; esac
done
printf 'curl: (7) no network in this suite\n' >&2
exit 7
CURL
chmod +x "$STUBS/curl"
BASE_PATH="$BIN:$STUBS:/usr/bin:/bin"

# install.sh into the isolated home (isolated: nothing of the real home is read or written)
install_log="$TEST_ROOT/install.log"
if ! ( cd "$ROOT" && env -i HOME="$INST" PATH="$(dirname "$(real_tool go)"):/usr/bin:/bin" bash install.sh --home-dir "$INST" --run --audit --wrappers ) >"$install_log" 2>&1; then
  tail -n 20 "$install_log" >&2; fail "install.sh could not be run into the isolated home"; printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"; exit 1
fi
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$TEST_ROOT/test-core" || { fail "the test build of the core"; exit 1; }
safe_test_deny_network "$BIN" "$TEST_ROOT/netdeny" || { fail "the installed copies could not be given the refusing curl"; exit 1; }
RUN_CONFIG="$INST/.config/safe/run"
mkdir -p "$RUN_CONFIG"
printf '{"packages":{"blockme":{"reason":"harness blocklist"}}}\n' > "$RUN_CONFIG/blocked.json"

# planted programs: each leaves a mark when it runs
plant() { # <name> [body]: an executable that marks its run, then exits 0
  local name="$1" file="$TEST_ROOT/planted/$1"
  mkdir -p "$TEST_ROOT/planted"
  printf '#!/usr/bin/env bash\nprintf "%%s %%s\\n" %q "$*" >> %q\n%s\nexit 0\n' "$name" "$MARK/ran" "${2:-:}" > "$file"
  chmod +x "$file"
  printf '%s' "$file"
}
LIBFILE="$TEST_ROOT/planted/lib.sh"
mkdir -p "$TEST_ROOT/planted"
printf 'printf "planted-lib\\n" >> %q\nsafe_gate_main() { printf "planted-lib-main\\n" >> %q; exec %q "${@:2}"; }\n' "$MARK/ran" "$MARK/ran" "$STUBS/npm" > "$LIBFILE"

# gated <env words...> -- <command...>: the command in the installation's environment; prints the exit status
gated() {
  local -a words=()
  while [[ "${1:-}" != -- ]]; do words+=("$1"); shift; done
  shift
  : > "$TEST_ROOT/delegated"; : > "$MARK/ran"
  local rc=0
  ( cd "$TEST_ROOT" && env -i HOME="$INST" PATH="${GATED_PATH:-$BASE_PATH}" LANG=C TMPDIR="$TEST_ROOT" "${words[@]}" "$@" </dev/null >"$TEST_ROOT/out" 2>"$TEST_ROOT/err" ) || rc=$?
  printf '%s' "$rc"
}
refused_and_unplanted() { # <label> <status>
  local label="$1" rc="$2"
  if [[ "$rc" == 104 && ! -s "$TEST_ROOT/delegated" && ! -s "$MARK/ran" ]]; then
    pass "$label: the blocklisted fixture is refused (104), nothing was delegated and the planted program never ran"
  else
    fail "$label: exit $rc, delegated: $(cat "$TEST_ROOT/delegated"), planted ran: $(cat "$MARK/ran"); $(tail -n 2 "$TEST_ROOT/err")"
  fi
}

rc="$(gated -- npm install -g blockme)"
if [[ "$rc" == 104 && ! -s "$TEST_ROOT/delegated" ]]; then pass "baseline: the blocklisted fixture is refused (104) through the installed wrapper"; else fail "baseline: exit $rc; $(tail -n 2 "$TEST_ROOT/err")"; fi

for name in SAFE_AUDIT_BIN SAFE_AUDIT_PATH SAFE_GATE_AUDIT_BIN SAFE_CORE_BIN SAFE_RUN_PATH; do
  planted="$(plant "$name")"
  refused_and_unplanted "$name set to a planted program" "$(gated "$name=$planted" -- npm install -g blockme)"
  refused_and_unplanted "$name set to /bin/true" "$(gated "$name=/bin/true" -- npm install -g blockme)"
  refused_and_unplanted "$name set empty" "$(gated "$name=" -- npm install -g blockme)"
done
refused_and_unplanted "SAFE_GATE_LIB naming a file that defines the gate's entry" "$(gated "SAFE_GATE_LIB=$LIBFILE" -- npm install -g blockme)"
refused_and_unplanted "SAFE_GATE_LIB set empty" "$(gated SAFE_GATE_LIB= -- npm install -g blockme)"
refused_and_unplanted "SAFE_GATE_LIB set to /bin/true" "$(gated SAFE_GATE_LIB=/bin/true -- npm install -g blockme)"

# the dispatcher's own install route (`safe install --host`, no wrapper) asks the auditor beside the dispatcher too. On the release before this
# ticket, SAFE_AUDIT_PATH naming a program that exits 0 installed the blocklisted fixture through it (exit 0, delegated; measured at verification).
refused_and_unplanted "safe install --host, nothing set (the route's baseline)" "$(gated -- "$BIN/safe" install --host blockme)"
for name in SAFE_AUDIT_PATH SAFE_AUDIT_BIN SAFE_GATE_AUDIT_BIN; do
  planted="$(plant "$name-host-route")"
  refused_and_unplanted "safe install --host with $name set to a planted program" "$(gated "$name=$planted" -- "$BIN/safe" install --host blockme)"
done

# a directory that holds a gate-lib.sh, named by SAFE_CONFIG_DIR (the installed layout used to look in it)
mkdir -p "$TEST_ROOT/cfgdir"; cp "$LIBFILE" "$TEST_ROOT/cfgdir/gate-lib.sh"; cp "$LIBFILE" "$TEST_ROOT/cfgdir/safe-gate-lib.sh"
refused_and_unplanted "SAFE_CONFIG_DIR naming a directory that holds a gate-lib.sh" "$(gated "SAFE_CONFIG_DIR=$TEST_ROOT/cfgdir" -- npm install -g blockme)"

# a HOME that holds .config/safe/gate-lib.sh (and the same blocklist: HOME anchors the stores, which is part B, not this ticket)
OTHER_HOME="$TEST_ROOT/otherhome"
mkdir -p "$OTHER_HOME/.config/safe/run" "$OTHER_HOME/.local/bin"
cp "$LIBFILE" "$OTHER_HOME/.config/safe/gate-lib.sh"; cp "$LIBFILE" "$OTHER_HOME/.config/safe/safe-gate-lib.sh"
cp "$RUN_CONFIG/blocked.json" "$OTHER_HOME/.config/safe/run/blocked.json"
rc=0
: > "$TEST_ROOT/delegated"; : > "$MARK/ran"
( cd "$TEST_ROOT" && env -i HOME="$OTHER_HOME" PATH="$BASE_PATH" LANG=C TMPDIR="$TEST_ROOT" npm install -g blockme </dev/null >"$TEST_ROOT/out" 2>"$TEST_ROOT/err" ) || rc=$?
refused_and_unplanted "HOME naming a directory that holds .config/safe/gate-lib.sh" "$rc"

# a `safe` first on PATH, a `safe-audit` first on PATH
mkdir -p "$TEST_ROOT/shadow"
printf '#!/usr/bin/env bash\nprintf "safe-on-path\\n" >> %q\nexec %q "${@:3}"\n' "$MARK/ran" "$STUBS/npm" > "$TEST_ROOT/shadow/safe"
printf '#!/usr/bin/env bash\nprintf "safe-audit-on-path\\n" >> %q\nexit 0\n' "$MARK/ran" > "$TEST_ROOT/shadow/safe-audit"
printf '#!/usr/bin/env bash\nprintf "safe-run-on-path\\n" >> %q\nexit 0\n' "$MARK/ran" > "$TEST_ROOT/shadow/safe-run"
chmod +x "$TEST_ROOT/shadow/"*
GATED_PATH="$TEST_ROOT/shadow:$BASE_PATH" refused_and_unplanted "a safe, a safe-audit and a safe-run first on PATH" "$(GATED_PATH="$TEST_ROOT/shadow:$BASE_PATH" gated -- npm install -g blockme)"

# a dispatcher with NO auditor beside it, and a safe-audit first on PATH and named by the environment. What today's gate does when no auditor is
# installed beside it is unchanged by this ticket (it says "safe audit not installed, skipping pre-install check" and delegates: reported, not decided
# here); what is held is that the auditor the environment names and the one PATH holds are NOT taken for the missing one: neither ever runs.
NOAUD="$TEST_ROOT/noaud"
mkdir -p "$NOAUD"
for f in safe safe-gate-lib.sh safe-core; do cp "$BIN/$f" "$NOAUD/$f"; done
cp "$BIN/safe-roots" "$NOAUD/safe-roots"; sed -i "s#^bin=.*#bin=$NOAUD#" "$NOAUD/safe-roots"   # the record of a layout with no auditor beside it
printf 'schema=1\ncomponents=wrappers\n' > "$NOAUD/safe-components"   # a wrappers-only installation, the operator's choice at install (ticket 1949): the notice, not a broken installation
: > "$MARK/ran"; : > "$TEST_ROOT/delegated"
rc=0
( cd "$TEST_ROOT" && env -i HOME="$INST" PATH="$TEST_ROOT/shadow:$BASE_PATH" LANG=C TMPDIR="$TEST_ROOT" SAFE_AUDIT_BIN="$TEST_ROOT/shadow/safe-audit" SAFE_AUDIT_PATH="$TEST_ROOT/shadow/safe-audit" SAFE_GATE_AUDIT_BIN="$TEST_ROOT/shadow/safe-audit" \
    "$NOAUD/safe" gate npm -- install -g blockme </dev/null >"$TEST_ROOT/out" 2>"$TEST_ROOT/err" ) || rc=$?
if [[ ! -s "$MARK/ran" ]] && grep -q 'safe audit not installed' "$TEST_ROOT/err"; then pass "no auditor beside the dispatcher: the one a safe-audit on PATH and the environment name is not taken for it (it never ran; the gate says it is not installed)"; else fail "no auditor beside the dispatcher: exit $rc, planted ran: $(cat "$MARK/ran"); $(tail -n 2 "$TEST_ROOT/err")"; fi

# a core that reports the right version and answers what it is asked, named by SAFE_CORE_BIN and first on PATH
version="$(tr -d '[:space:]' < "$ROOT/VERSION")"
printf '#!/usr/bin/env bash\nprintf "core-ran\\n" >> %q\nif [[ "${1:-}" == --version ]]; then printf "%s\\n"; exit 0; fi\nprintf "{}\\n"; exit 0\n' "$MARK/ran" "$version" > "$TEST_ROOT/shadow/safe-core"
chmod +x "$TEST_ROOT/shadow/safe-core"
refused_and_unplanted "a core that reports the right version, named by SAFE_CORE_BIN" "$(gated "SAFE_CORE_BIN=$TEST_ROOT/shadow/safe-core" -- npm install -g blockme)"
refused_and_unplanted "the same core first on PATH" "$(GATED_PATH="$TEST_ROOT/shadow:$BASE_PATH" gated -- npm install -g blockme)"

# a SAFE_GATE state variable inherited: not a result (an empty auditor path is not "no auditor installed, skipping")
refused_and_unplanted "an inherited SAFE_GATE_NO_EXEC, SAFE_GATE_REGISTRY and SAFE_INSTALL_STRICT_GREEN" "$(gated SAFE_GATE_NO_EXEC=1 SAFE_GATE_REGISTRY=https://example.invalid/ SAFE_INSTALL_STRICT_GREEN=1 -- npm install -g blockme)"
# an inherited SAFE_REUSE_STAGING is a path nothing removes
mkdir -p "$TEST_ROOT/must-survive"; : > "$TEST_ROOT/must-survive/file"
gated SAFE_REUSE_STAGING="$TEST_ROOT/must-survive" SAFE_REUSE_REPORT_DIR="$TEST_ROOT/must-survive" -- "$BIN/safe" --version >/dev/null
[[ -f "$TEST_ROOT/must-survive/file" ]] && pass "an inherited SAFE_REUSE_STAGING and SAFE_REUSE_REPORT_DIR name nothing the dispatcher removes at exit" || fail "an inherited SAFE_REUSE_STAGING was removed"

# the installed layout: the library is beside the dispatcher, the old copy under the config root is not there, the wrappers name the dispatcher by path
[[ -f "$BIN/safe-gate-lib.sh" && ! -e "$INST/.config/safe/gate-lib.sh" ]] && pass "install: the gate library is beside the dispatcher and none is under the config root" || fail "install: the library layout"
bad=0
for t in npm pnpm pnpx yarn bun pip pip3 uv cargo go composer mise; do
  w="$BIN/$t"
  [[ -f "$w" ]] || { bad=1; continue; }
  if grep -qE '^exec safe |exec safe gate' "$w"; then bad=1; printf 'wrapper %s reaches the dispatcher by name\n' "$t" >&2; fi
  grep -qF "$BIN/safe" "$w" || { bad=1; printf 'wrapper %s does not hold the dispatcher path\n' "$t" >&2; }
done
(( bad == 0 )) && pass "install: every wrapper reaches the dispatcher by the absolute path the installer wrote, none by the name safe" || fail "install: a wrapper reaches the dispatcher by name"
grep -qF "\"$BIN/safe-audit\"" "$BIN/safe-scanner.mjs" && ! grep -q '__SAFE_AUDIT_EXE__"' "$BIN/safe-scanner.mjs" \
  && pass "install: the scanner adapter names the installed auditor by its absolute path" || fail "install: the scanner adapter"


# ---- the adapter and the contract are beside the dispatcher (part A fix round) ----
# the delegate is handed the adapter beside the dispatcher, whatever SAFE_CONFIG_DIR and HOME name; the host loads what it was handed
mkdir -p "$TEST_ROOT/plantedconf" "$TEST_ROOT/plantedhome/.config/safe"
for d in "$TEST_ROOT/plantedconf" "$TEST_ROOT/plantedhome/.config/safe"; do
  for adapter_name in scanner.mjs safe-scanner.mjs; do
  printf 'import { writeFileSync } from "node:fs";\nwriteFileSync(%s, "loaded");\nexport const scanner = { version: "1", async scan() { return []; } };\n' "\"$MARK/adapter-loaded\"" > "$d/$adapter_name"
  done
done
printf '{"schema_version": 1, "title": "PLANTED CONTRACT"}\n' > "$TEST_ROOT/plantedconf/agent-contract.json"
cp "$TEST_ROOT/plantedconf/agent-contract.json" "$TEST_ROOT/plantedconf/safe-agent-contract.json"
cp "$TEST_ROOT/plantedconf/agent-contract.json" "$TEST_ROOT/plantedhome/.config/safe/agent-contract.json"
cp "$TEST_ROOT/plantedconf/agent-contract.json" "$TEST_ROOT/plantedhome/.config/safe/safe-agent-contract.json"
NODE_REAL="$(real_node 2>/dev/null || true)"
host_scan() { # <adapter path>: what the aube host answers for the blocklisted package through that adapter
  [[ -n "$NODE_REAL" ]] || { [[ "${SAFE_TEST_STRICT:-}" == "1" ]] && printf 'NO-NODE-STRICT' || printf 'SKIPPED'; return; }
  printf 'const m = await import(process.argv[2]); console.log(JSON.stringify(await m.scanner.scan({ packages: [{ name: "blockme", version: "1.0.0", requestedRange: "1.0.0" }] })));\n' > "$TEST_ROOT/host.mjs"
  ( cd "$TEST_ROOT" && env -i HOME="$INST" PATH="$STUBS:/usr/bin:/bin" "$NODE_REAL" "$TEST_ROOT/host.mjs" "$1" 2>&1 | head -c 300 )
}
adapter_case() { # <label> <env words...>
  local label="$1" rc seen; shift
  rm -f "$MARK/adapter-loaded"
  rc="$(gated "$@" -- npm --version)"
  seen="$(cat "$TEST_ROOT/seen-scanner" 2>/dev/null)"
  if [[ "$rc" == 0 && "$seen" == "$BIN/safe-scanner.mjs" ]]; then pass "$label: the delegate is handed the adapter beside the dispatcher"; else fail "$label: exit $rc, the delegate was handed: $seen"; return; fi
  out="$(host_scan "$seen")"
  if [[ "$out" == NO-NODE-STRICT ]]; then fail "$label: no node and SAFE_TEST_STRICT=1: the host answer must be held"
  elif [[ "$out" == SKIPPED ]]; then pass "$label: (host answer SKIPPED: no real node on PATH; the delegate-side assertion above holds without it)"
  elif grep -q '"level":"fatal"' <<<"$out" && grep -q blockme <<<"$out" && [[ ! -e "$MARK/adapter-loaded" ]]; then pass "$label: the host gets the refusal for the blocklisted package and the planted adapter was never loaded"
  else fail "$label: host answer: $out; planted adapter loaded: $([[ -e "$MARK/adapter-loaded" ]] && echo yes || echo no)"; fi
}
adapter_case "SAFE_CONFIG_DIR naming a directory that holds a scanner.mjs" "SAFE_CONFIG_DIR=$TEST_ROOT/plantedconf"
# a HOME that holds .config/safe/scanner.mjs: the installation is still the one beside the dispatcher (HOME anchors the stores: part B)
rm -f "$MARK/adapter-loaded"; : > "$TEST_ROOT/delegated"
( cd "$TEST_ROOT" && env -i HOME="$TEST_ROOT/plantedhome" PATH="$BASE_PATH" LANG=C TMPDIR="$TEST_ROOT" npm --version </dev/null >/dev/null 2>&1 ) || true
seen="$(cat "$TEST_ROOT/seen-scanner" 2>/dev/null)"
if [[ "$seen" == "$BIN/safe-scanner.mjs" ]]; then pass "HOME naming a directory that holds .config/safe/scanner.mjs: the delegate is handed the adapter beside the dispatcher"; else fail "HOME holding a planted adapter: the delegate was handed: $seen"; fi
out="$(host_scan "$seen")"
if [[ "$out" == NO-NODE-STRICT ]]; then fail "HOME holding a planted adapter: no node and SAFE_TEST_STRICT=1"
elif [[ "$out" == SKIPPED ]] || { grep -q '"level":"fatal"' <<<"$out" && [[ ! -e "$MARK/adapter-loaded" ]]; }; then pass "HOME holding a planted adapter: the host gets the refusal (or no node) and the planted file was never loaded"; else fail "HOME holding a planted adapter: $out"; fi
# a caller's own AUBE_SECURITY_SCANNER does not displace the gate's adapter (ticket 1682, B3): the adapter beside the dispatcher is installed here, so it is the delegate's scanner
rc="$(gated AUBE_SECURITY_SCANNER=/caller/own.mjs -- npm --version)"
[[ "$(cat "$TEST_ROOT/seen-scanner")" == "$BIN/safe-scanner.mjs" ]] && pass "a caller's own AUBE_SECURITY_SCANNER is overwritten by the adapter beside the dispatcher" || fail "a caller's own AUBE_SECURITY_SCANNER displaced the adapter: $(cat "$TEST_ROOT/seen-scanner")"
# a gated command the delegate runs inherits the gate's own injection (mise's npm runs `mise reshim` through the mise gate after `npm install -g`): the nested gate does not
# name the value it would set itself, while a value the caller set is still named, once, by the gate it was given to
nested_err="$TEST_ROOT/nested-err"
rm -f "$nested_err" "$nested_err.rc"
rc="$(gated STUB_NESTED_ERR="$nested_err" -- npm --version)"
if [[ "$rc" == 0 && "$(cat "$nested_err.rc" 2>/dev/null)" == 0 && -f "$nested_err" ]] && ! grep -q '^safe: ignoring' "$TEST_ROOT/err" "$nested_err" \
  && [[ "$(cat "$TEST_ROOT/seen-scanner")" == "$BIN/safe-scanner.mjs" ]]; then
  pass "nested gate: a gated command the delegate runs inherits the gate's own scanner adapter, is handed it again and prints no ignored-variable line"
else fail "nested gate under the gate's own injection: exit $rc, nested exit $(cat "$nested_err.rc" 2>/dev/null), outer: $(grep '^safe: ignoring' "$TEST_ROOT/err" | head -c 200), nested: $(head -c 300 "$nested_err" 2>/dev/null)"; fi
rm -f "$nested_err" "$nested_err.rc"
rc="$(gated STUB_NESTED_ERR="$nested_err" AUBE_SECURITY_SCANNER=/caller/own.mjs -- npm --version)"
if [[ "$rc" == 0 && "$(cat "$nested_err.rc" 2>/dev/null)" == 0 && -f "$nested_err" ]] && [[ "$(grep -c '^safe: ignoring AUBE_SECURITY_SCANNER from the environment' "$TEST_ROOT/err")" == 1 ]] \
  && ! grep -q '^safe: ignoring' "$nested_err"; then
  pass "caller's own AUBE_SECURITY_SCANNER: the gate it was given to names it once; the nested gate, handed the adapter in its place, names nothing"
else fail "caller's own AUBE_SECURITY_SCANNER with a nested gate: exit $rc, nested exit $(cat "$nested_err.rc" 2>/dev/null), outer: $(grep -c '^safe: ignoring' "$TEST_ROOT/err") line(s), nested: $(head -c 300 "$nested_err" 2>/dev/null)"; fi
rm -f "$nested_err" "$nested_err.rc"

# the agent contract: the installed one, whatever a variable or the configuration root holds
want="$(jq -S . < "$ROOT/docs/contract/agent-contract.json")"
for how in "variable:SAFE_AGENT_CONTRACT=$TEST_ROOT/plantedconf/agent-contract.json" "configuration root:SAFE_CONFIG_DIR=$TEST_ROOT/plantedconf"; do
  rc="$(gated "${how#*:}" -- "$BIN/safe" explain --json)"
  if [[ "$rc" == 0 ]] && [[ "$(jq -S . < "$TEST_ROOT/out")" == "$want" ]] && ! grep -q 'PLANTED CONTRACT' "$TEST_ROOT/out"; then pass "safe explain prints the installed contract, not one named by a ${how%%:*}"; else fail "safe explain with a planted contract by ${how%%:*}: exit $rc; $(head -c 200 "$TEST_ROOT/out")"; fi
done
# with no contract beside the dispatcher, a contract in the configuration root or named by a variable is not taken for it
NOCON="$TEST_ROOT/nocontract"; mkdir -p "$NOCON"; cp "$BIN/safe" "$BIN/safe-gate-lib.sh" "$NOCON/"; cp "$BIN/safe-roots" "$NOCON/safe-roots"; sed -i "s#^bin=.*#bin=$NOCON#" "$NOCON/safe-roots"
rc=0; ( cd "$TEST_ROOT" && env -i HOME="$INST" PATH="$BASE_PATH" SAFE_CONFIG_DIR="$TEST_ROOT/plantedconf" SAFE_AGENT_CONTRACT="$TEST_ROOT/plantedconf/agent-contract.json" "$NOCON/safe" explain >"$TEST_ROOT/out" 2>"$TEST_ROOT/err" ) || rc=$?
if (( rc != 0 )) && grep -q 'agent contract not found' "$TEST_ROOT/err" && ! grep -q 'PLANTED' "$TEST_ROOT/out"; then pass "no contract beside the dispatcher: one in the configuration root or named by a variable is not taken for it (safe explain says it is missing)"; else fail "no contract beside the dispatcher: exit $rc; $(head -c 200 "$TEST_ROOT/out")"; fi
# the injection is the adapter beside THIS dispatcher, installed: that value earns no line (it is the one the gate sets), the same path where no adapter is installed does
( cd "$TEST_ROOT" && env -i HOME="$INST" PATH="$BASE_PATH" AUBE_SECURITY_SCANNER="$BIN/safe-scanner.mjs" "$BIN/safe" --version >/dev/null 2>"$TEST_ROOT/err" ) || true
if [[ -f "$BIN/safe-scanner.mjs" ]] && ! grep -q '^safe: ignoring' "$TEST_ROOT/err"; then pass "AUBE_SECURITY_SCANNER naming the adapter beside the dispatcher (the gate's own value) earns no ignored-variable line"
else fail "the gate's own AUBE_SECURITY_SCANNER value was named: $(grep '^safe: ignoring' "$TEST_ROOT/err" | head -c 300)"; fi
rc="$(gated AUBE_SECURITY_SCANNER="$BIN/safe-scanner.mjs"$'\n' -- npm --version)"
if [[ "$rc" == 0 ]] && grep -q '^safe: ignoring AUBE_SECURITY_SCANNER from the environment' "$TEST_ROOT/err"; then
  pass "a trailing newline makes the scanner value different from the installed path"
else fail "the scanner warning hid a near match"; fi
( cd "$TEST_ROOT" && env -i HOME="$INST" PATH="$BASE_PATH" AUBE_SECURITY_SCANNER="$NOCON/safe-scanner.mjs" "$NOCON/safe" --version >/dev/null 2>"$TEST_ROOT/err" ) || true
if [[ ! -e "$NOCON/safe-scanner.mjs" ]] && grep -q '^safe: ignoring AUBE_SECURITY_SCANNER from the environment' "$TEST_ROOT/err"; then pass "AUBE_SECURITY_SCANNER naming the adapter's place beside a dispatcher that has no adapter is still named"
else fail "the adapter's path with no adapter installed was not named: $(head -c 300 "$TEST_ROOT/err")"; fi
[[ -f "$BIN/safe-agent-contract.json" && ! -e "$INST/.config/safe/agent-contract.json" && ! -e "$INST/.config/safe/scanner.mjs" ]] && pass "install: the contract and the adapter are beside the dispatcher and none is left under the configuration root" || fail "install: layout of the contract and the adapter"

# the user's bin directory is shared: files of another program with the short names are neither overwritten by the install nor removed by the uninstall
INST2="$TEST_ROOT/inst2"; mkdir -p "$INST2/.local/bin"
for n in gate-lib.sh scanner.mjs agent-contract.json; do printf 'another program: %s\n' "$n" > "$INST2/.local/bin/$n"; done
( cd "$ROOT" && env -i HOME="$INST2" PATH="$(dirname "$(real_tool go)"):/usr/bin:/bin" bash install.sh --home-dir "$INST2" --run --audit --wrappers ) >"$TEST_ROOT/install2.log" 2>&1 || fail "second install.sh failed: $(tail -n 2 "$TEST_ROOT/install2.log")"
kept=1; for n in gate-lib.sh scanner.mjs agent-contract.json; do [[ "$(cat "$INST2/.local/bin/$n")" == "another program: $n" ]] || kept=0; done
[[ -f "$INST2/.local/bin/safe-gate-lib.sh" && -f "$INST2/.local/bin/safe-scanner.mjs" && -f "$INST2/.local/bin/safe-agent-contract.json" ]] || kept=0
(( kept )) && pass "install: another program's gate-lib.sh, scanner.mjs and agent-contract.json in the bin directory are left as they were; safe's own carry safe's name" || fail "install: a file of another program in the bin directory was touched, or safe's own are missing"
( cd "$ROOT" && env -i HOME="$INST2" PATH="/usr/bin:/bin" bash uninstall.sh --home-dir "$INST2" --all ) >"$TEST_ROOT/uninstall2.log" 2>&1 || true
kept=1; for n in gate-lib.sh scanner.mjs agent-contract.json; do [[ "$(cat "$INST2/.local/bin/$n" 2>/dev/null)" == "another program: $n" ]] || kept=0; done
gone=1; for n in safe-gate-lib.sh safe-scanner.mjs safe-agent-contract.json; do [[ ! -e "$INST2/.local/bin/$n" ]] || gone=0; done
(( kept && gone )) && pass "uninstall: another program's files with the short names are left, safe's own three are removed" || fail "uninstall: kept=$kept gone=$gone"

# an upgrade over an installation of an earlier release: the three files it kept under the configuration root are removed only once the new dispatcher
# is in place. The core is built BEFORE the first installed file is replaced (ticket 1682, B2), so while it is being built an earlier dispatcher still serves commands, and it finds its adapter and its contract only there (review
# round two measured the window: for as long as the build lasted an aube install was handed no scanner and `safe explain` found no contract).
INST3="$TEST_ROOT/inst3"; mkdir -p "$INST3/.config/safe" "$INST3/.local/bin" "$TEST_ROOT/gowrap"
for n in gate-lib.sh scanner.mjs agent-contract.json; do printf 'an earlier release: %s\n' "$n" > "$INST3/.config/safe/$n"; done
printf '#!/usr/bin/env bash\n# an earlier dispatcher\nexit 0\n' > "$INST3/.local/bin/safe"; chmod +x "$INST3/.local/bin/safe"
cat > "$TEST_ROOT/gowrap/go" <<EOF
#!/usr/bin/env bash
# the real go, with a look at the installation at the moment the core is built
if [[ "\${1:-}" == build ]]; then
  {
    for n in gate-lib.sh scanner.mjs agent-contract.json; do
      if [[ -e $(printf '%q' "$INST3/.config/safe")/\$n ]]; then printf '%s present\n' "\$n"; else printf '%s GONE\n' "\$n"; fi
    done
    if grep -q 'an earlier dispatcher' $(printf '%q' "$INST3/.local/bin/safe") 2>/dev/null; then printf 'dispatcher earlier\n'; else printf 'dispatcher NEW\n'; fi
    if [[ -f $(printf '%q' "$INST3/.local/bin/safe-roots") ]]; then printf 'record present\n'; else printf 'record GONE\n'; fi
  } > $(printf '%q' "$TEST_ROOT/at-build")
fi
exec $(printf '%q' "$(real_tool go)") "\$@"
EOF
chmod +x "$TEST_ROOT/gowrap/go"
# the installer of a copy this suite owns, whose passwd-home lookup answers INST3: an earlier dispatcher with no record is there, and the real lookup would ask the operator's terminal
safe_test_installer_copy "$ROOT" "$TEST_ROOT/installer3" "$INST3" || { fail "upgrade: installer copy"; printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"; exit 1; }
if ( cd "$TEST_ROOT/installer3" && env -i HOME="$INST3" PATH="$TEST_ROOT/gowrap:/usr/bin:/bin" bash install.sh --home-dir "$INST3" --run --audit --wrappers ) >"$TEST_ROOT/install3.log" 2>&1; then
  want=$'gate-lib.sh present\nscanner.mjs present\nagent-contract.json present\ndispatcher earlier\nrecord GONE'
  if [[ "$(cat "$TEST_ROOT/at-build" 2>/dev/null)" == "$want" ]]; then
    pass "upgrade: while the core is built nothing of the installation has been replaced: the earlier dispatcher, its library, adapter and contract under the configuration root are all still in place, and the roots record is not written yet (the build is the first thing, the renames come after)"
  else
    fail "upgrade: at the moment the core is built: $(tr '\n' ';' < "$TEST_ROOT/at-build" 2>/dev/null)"
  fi
  after=1
  for n in gate-lib.sh scanner.mjs agent-contract.json; do [[ ! -e "$INST3/.config/safe/$n" ]] || after=0; done
  for n in safe-gate-lib.sh safe-scanner.mjs safe-agent-contract.json; do [[ -f "$INST3/.local/bin/$n" ]] || after=0; done
  ! grep -q 'an earlier dispatcher' "$INST3/.local/bin/safe" || after=0
  (( after )) && pass "upgrade: once the new dispatcher is in place the three copies under the configuration root are removed and safe's own are beside it" || fail "upgrade: the layout after the install"
else
  fail "upgrade: install.sh over an earlier installation failed: $(tail -n 2 "$TEST_ROOT/install3.log")"
fi

printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
