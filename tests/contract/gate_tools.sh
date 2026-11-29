#!/usr/bin/env bash
# What the programs run, and where they look for it (ticket 1682, B1).
#
# The three programs assign their own PATH (/usr/bin:/bin) before their first external command and keep the caller's PATH aside; share/tools.list is the one list
# of what they run, with a class per tool (plain: the system directories only; delegate and project: the caller's PATH; probed: the tool cache and the install
# directories, never the caller's PATH). Held three ways:
#   1. a static lint: the assignment comes first; the caller's PATH is read by one accessor per program; each rule has a fixture that fails it;
#   2. a recording shim for EVERY plain name of the list, first on the caller's PATH, over the main flows of a real installation (a gated install, a pass-through,
#      an audit, a doctor, a status): none ran;
#   3. the missing-tool refusal, the installer's check of the list, the real floor of the deadlines, and the doctor's per-tool report.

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
finish() { printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"; [[ "$FAIL_COUNT" -eq 0 ]]; }

TEST_ROOT="$(mktemp -d)"
safe_test_compose_exit_trap "rm -rf \"\$TEST_ROOT\""
PROGRAMS=(bin/safe bin/safe-audit bin/safe-run)
ALL_CODE=(bin/safe bin/safe-audit bin/safe-run lib/gate-lib.sh)

# ---- 1. the lint --------------------------------------------------------------------------------------------------------------------------------
# lint_path_first <file>: the line of `PATH="$SAFE_SYSTEM_PATH"` must come before the first line that runs anything (a command substitution, a backtick, a pipe to a tool)
lint_path_first() {
  local assign first
  assign="$(grep -nE '^PATH="\$SAFE_SYSTEM_PATH"$' "$1" | head -n1 | cut -d: -f1)"
  first="$(grep -nE '\$\(|`' "$1" | grep -vE '^[0-9]+:[[:space:]]*#' | head -n1 | cut -d: -f1)"
  [[ -n "$assign" && -n "$first" ]] && (( assign < first ))
}
for f in "${PROGRAMS[@]}"; do
  if lint_path_first "$ROOT/$f"; then pass "lint: $f assigns its own PATH before its first external command"; else fail "lint: $f does not assign PATH before its first command"; fi
  mutant="$TEST_ROOT/pathfirst-$(basename "$f")"
  { sed -n '1,2p' "$ROOT/$f"; printf 'x="$(readlink -f "$0")"\n'; sed -n '3,$p' "$ROOT/$f"; } > "$mutant"
  if lint_path_first "$mutant"; then fail "lint mutation: a command put before the PATH assignment in $f is not seen"; else pass "lint mutation: a command put before the PATH assignment in $f is seen"; fi
done

# lint_caller_reads <file>: every line that reads SAFE_CALLER_PATH other than its assignment/export at the top and its accessor
lint_caller_reads() {
  grep -nE 'SAFE_CALLER_PATH' "$1" | grep -vE '^[0-9]+:[[:space:]]*#' \
    | grep -vE '^[0-9]+:(SAFE_CALLER_PATH="\$\{(SAFE_CALLER_PATH-\$\{PATH-\}|PATH-)\}"|export SAFE_CALLER_PATH|safe_caller_path\(\) \{ printf )' || true
}
for f in "${ALL_CODE[@]}"; do
  out="$(lint_caller_reads "$ROOT/$f")"
  if [[ -z "$out" ]]; then pass "lint: $f reads the caller's PATH only in its accessor"; else printf '%s\n' "$out" >&2; fail "lint: $f reads SAFE_CALLER_PATH outside its accessor"; fi
  mutant="$TEST_ROOT/callerread-$(basename "$f")"
  { cat "$ROOT/$f"; printf '\nx="$SAFE_CALLER_PATH"\n'; } > "$mutant"
  [[ -n "$(lint_caller_reads "$mutant")" ]] && pass "lint mutation: a read of the caller's PATH put in $f is seen" || fail "lint mutation: a read of the caller's PATH put in $f is not seen"
done

# lint_path_reads <file>: no program reads the PATH it was started with as a lookup path: `$PATH` / `${PATH` appears only where it names the caller's PATH (the accessor,
# the block), in text sent to a remote or login shell (a script, a ssh string, a jq program), or in a comment
lint_path_reads() {
  grep -nE '\$\{?PATH\b' "$1" | grep -vE '^[0-9]+:[[:space:]]*#' \
    | grep -vE 'SAFE_CALLER_PATH|DETECT_EXTRA|ssh_batch|run_machine_capture|PATH="\$SAFE_AUDIT_SCANNER_DIR:\$PATH"|repair: PATH=' || true
}
for f in "${ALL_CODE[@]}"; do
  out="$(lint_path_reads "$ROOT/$f")"
  if [[ -z "$out" ]]; then pass "lint: $f looks nothing up through the PATH it was started with"; else printf '%s\n' "$out" >&2; fail "lint: $f reads \$PATH"; fi
  mutant="$TEST_ROOT/pathread-$(basename "$f")"
  { cat "$ROOT/$f"; printf '\nx="$PATH:/opt"\n'; } > "$mutant"
  [[ -n "$(lint_path_reads "$mutant")" ]] && pass "lint mutation: a read of \$PATH put in $f is seen" || fail "lint mutation: a read of \$PATH put in $f is not seen"
done

# the constants: SAFE_SYSTEM_PATH is assigned once per program, to the two system directories; the floor is assigned once
for f in "${PROGRAMS[@]}"; do
  if [[ "$(grep -c '^SAFE_SYSTEM_PATH=/usr/bin:/bin$' "$ROOT/$f")" == 1 && "$(grep -c '^SAFE_DEADLINE_FLOOR=5$' "$ROOT/$f")" == 1 ]]; then pass "lint: $f holds the system PATH and the deadline floor once each"; else fail "lint: $f constants"; fi
done

# the tools list: every row has four columns and a known class; every plain tool the layout needs exists in the two directories on this machine (what install.sh checks)
bad=""
while IFS=$'\t' read -r n c p w; do
  [[ -z "$n" || "$n" == \#* ]] && continue
  case "$c" in plain|delegate|project|probed) ;; *) bad+=" $n(class $c)" ;; esac
  [[ -n "$p" || "$c" != plain ]] || bad+=" $n(no package)"
  case "$w" in start|use) ;; *) bad+=" $n(when $w)" ;; esac
done < "$ROOT/share/tools.list"
[[ -z "$bad" ]] && pass "tools list: every row has a name, a known class, a package for a plain tool and a start/use column" || fail "tools list rows:$bad"
caller_class="$(awk -F'\t' '$1 !~ /^#/ && ($2=="delegate" || $2=="project") {print $1}' "$ROOT/share/tools.list" | sort | paste -sd' ')"
[[ "$caller_class" == "bun cargo composer go mise node npm pip pip3 pnpm pnpx uv yarn" ]] && pass "tools list: what is found on the caller's PATH is the twelve delegates and node, nothing else ($caller_class)" || fail "tools list: the caller's PATH class is: $caller_class"
for forbidden in podman python3 socket; do
  cls="$(awk -F'\t' -v t="$forbidden" '$1==t {print $2}' "$ROOT/share/tools.list")"
  [[ "$cls" != delegate && "$cls" != project ]] && pass "tools list: $forbidden (class ${cls:-none}) is not looked up on the caller's PATH" || fail "tools list: $forbidden is on the caller's PATH class"
done

# ---- 2. a real installation ----------------------------------------------------------------------------------------------------------------------
if ! command -v jq >/dev/null 2>&1; then printf 'SKIP: jq is unavailable\n'; finish; exit; fi
# shellcheck source=tests/lib/real-tool.sh
. "$ROOT/tests/lib/real-tool.sh"
if ! real_tool go >/dev/null 2>&1; then printf 'SKIP: no real Go toolchain: install.sh cannot build safe-core\n'; finish; exit; fi
GO_DIR="$(dirname "$(real_tool go)")"

INST="$TEST_ROOT/inst"; mkdir -p "$INST"
BIN="$INST/.local/bin"
STUBS="$TEST_ROOT/stubs"; MARK="$TEST_ROOT/ran"; SHIMS="$TEST_ROOT/shims"; mkdir -p "$STUBS" "$MARK" "$SHIMS"
printf '#!/usr/bin/env bash\nprintf "REAL npm %%s\\n" "$*" >> %q\nexit 0\n' "$TEST_ROOT/delegated" > "$STUBS/npm"; chmod +x "$STUBS/npm"
if ! ( cd "$ROOT" && env -i HOME="$INST" PATH="$GO_DIR:/usr/bin:/bin" bash install.sh --run --audit --wrappers ) >"$TEST_ROOT/install.log" 2>&1; then
  tail -n 20 "$TEST_ROOT/install.log" >&2; fail "install.sh could not be run into the isolated home"; finish; exit 1
fi
RUN_CONFIG="$INST/.config/safe/run"; mkdir -p "$RUN_CONFIG"
printf '{"packages":{"blockme":{"reason":"harness blocklist"}}}\n' > "$RUN_CONFIG/blocked.json"
[[ -f "$BIN/safe-tools.list" ]] && cmp -s "$BIN/safe-tools.list" "$ROOT/share/tools.list" && pass "install: the tools list is installed beside the dispatcher as safe-tools.list" || fail "install: safe-tools.list"
for prog in safe safe-audit safe-run; do
  [[ "$(grep -c '^SAFE_SYSTEM_PATH=/usr/bin:/bin$' "$BIN/$prog")" == 1 ]] || fail "install: $prog does not hold the production PATH"
done
pass "install: the installed programs hold exactly the production PATH /usr/bin:/bin"
# from here the installed copies are the suite's own: the refusing curl stands in front of the system directories (no network in this suite)
. "$ROOT/tests/lib/safe-core.sh"
safe_test_deny_network "$BIN" "$TEST_ROOT/netdeny" || { fail "the installed copies could not be given the refusing curl"; finish; exit 1; }

# a recording shim for EVERY plain name, first on the caller's PATH
plain_names="$(awk -F'\t' '$1 !~ /^#/ && $2=="plain" {print $1}' "$ROOT/share/tools.list")"
for n in $plain_names; do
  # the shim records its run, then runs the real tool (so a flow that wrongly reached it still finishes: the mark is the verdict)
  printf '#!/usr/bin/bash\nprintf "%%s\\n" %q >> %q\nexec /usr/bin/%s "$@"\n' "$n" "$MARK/ran" "$n" > "$SHIMS/$n"
  chmod +x "$SHIMS/$n"
done
CALLER_PATH="$SHIMS:$BIN:$STUBS:/usr/bin:/bin"
gated() { # <command...>: exit status; stdout/stderr in $TEST_ROOT/out, err
  local rc=0
  : > "$TEST_ROOT/delegated"; : > "$MARK/ran"
  ( cd "$TEST_ROOT" && env -i HOME="$INST" PATH="$CALLER_PATH" LANG=C TMPDIR="$TEST_ROOT" "$@" </dev/null >"$TEST_ROOT/out" 2>"$TEST_ROOT/err" ) || rc=$?
  printf '%s' "$rc"
}
none_ran() { # <label>
  if [[ ! -s "$MARK/ran" ]]; then pass "$1: none of the $(wc -w <<<"$plain_names") shims ran"; else fail "$1: shims ran: $(sort -u "$MARK/ran" | paste -sd' ')"; fi
}
rc="$(gated npm install -g blockme)"
[[ "$rc" == 104 && ! -s "$TEST_ROOT/delegated" ]] && pass "gated install of the blocklisted fixture: refused (104) with every plain name shimmed first on PATH" || fail "gated install: exit $rc; $(tail -n 2 "$TEST_ROOT/err")"
none_ran "gated install (refused)"
# the dispatcher's own install route (`safe install --host`) asks the auditor itself, not through the library: the same shims, the same refusal
rc="$(gated "$BIN/safe" install --host --yes blockme@1.0.0)"
[[ "$rc" == 104 && ! -s "$TEST_ROOT/delegated" ]] && pass "safe install --host of the blocklisted fixture: refused (104), nothing delegated" || fail "safe install --host: exit $rc; $(tail -n 2 "$TEST_ROOT/err")"
none_ran "safe install --host (refused)"
rc="$(gated npm --version)"
[[ "$rc" == 0 && "$(cat "$TEST_ROOT/delegated")" == "REAL npm --version" ]] && pass "a pass-through: the delegate (the caller's own npm) ran" || fail "pass-through: exit $rc; delegated: $(cat "$TEST_ROOT/delegated")"
none_ran "pass-through"
rc="$(gated "$BIN/safe-audit" tools-report --json)"
[[ "$rc" == 0 ]] && jq -e '.tools | length > 60' "$TEST_ROOT/out" >/dev/null && pass "safe audit tools-report --json answers" || fail "tools-report: exit $rc; $(head -c 200 "$TEST_ROOT/err")"
none_ran "audit (tools-report)"
rc="$(gated "$BIN/safe" doctor --json)"
[[ "$rc" == 0 ]] && jq -e '.tools.tools | length > 60' "$TEST_ROOT/out" >/dev/null && pass "safe doctor --json answers" || fail "doctor: exit $rc; $(head -c 200 "$TEST_ROOT/err")"
none_ran "doctor"
rc="$(gated "$BIN/safe" status)"
[[ "$rc" == 0 ]] && grep -q '^tools:' "$TEST_ROOT/out" && pass "safe status prints the tools line" || fail "status: exit $rc"
none_ran "status"
rc="$(gated "$BIN/safe-run" --version)"
none_ran "safe-run"
rc="$(gated "$BIN/safe" audit package-audit blockme@1.0.0 --ecosystem npm)"
none_ran "audit (package-audit of the blocklisted fixture, exit $rc)"

# what doctor says per tool
doc="$(env -i HOME="$INST" PATH="$CALLER_PATH" LANG=C "$BIN/safe" doctor --json)"
jq -e '[.tools.tools[] | has("name") and has("class") and has("path") and has("present") and has("package")] | all' <<<"$doc" >/dev/null && pass "doctor --json: every tool carries name, class, path, present and package" || fail "doctor --json: a tool lacks a field"
jq -e --arg deny "$TEST_ROOT/netdeny/" '[.tools.tools[] | select(.class == "plain" and .present) | .path | startswith("/usr/bin/") or startswith("/bin/") or startswith($deny)] | all' <<<"$doc" >/dev/null && pass "doctor --json: every plain tool resolved in the system directories (or the suite's own refusing curl), the shims first on PATH notwithstanding" || fail "doctor --json: a plain tool resolved elsewhere"
jq -e '[.tools.tools[] | select(.name == "npm")][0] | .class == "delegate" and (.path | endswith("/stubs/npm"))' <<<"$doc" >/dev/null && pass "doctor --json: npm (a delegate) resolved on the caller's PATH, past the gate wrapper" || fail "doctor --json: npm: $(jq -c '[.tools.tools[] | select(.name == "npm")][0]' <<<"$doc")"
jq -e '.tools.looked_up_on_caller_path | index("node") and index("npm") and (index("podman") | not) and (index("curl") | not)' <<<"$doc" >/dev/null && pass "doctor --json: what is looked up on the caller's PATH is the delegates and node" || fail "doctor --json: looked_up_on_caller_path"

# a scanner only on the caller's PATH is not found by a scan and is named
mkdir -p "$TEST_ROOT/onpath"
printf '#!/usr/bin/env bash\nprintf "scanner-ran\\n" >> %q\nprintf "{\\"results\\":[]}\\n"\n' "$MARK/scanner" > "$TEST_ROOT/onpath/osv-scanner"; chmod +x "$TEST_ROOT/onpath/osv-scanner"
doc="$(env -i HOME="$INST" PATH="$TEST_ROOT/onpath:$CALLER_PATH" LANG=C "$BIN/safe" doctor --json)"
jq -e '(.tools.unrecorded_on_caller_path | index("osv-scanner")) and ([.tools.tools[] | select(.name == "osv-scanner")][0] | .present == false)' <<<"$doc" >/dev/null && pass "a scanner only on the caller's PATH is not found, and doctor names it" || fail "unrecorded scanner: $(jq -c '.tools.unrecorded_on_caller_path' <<<"$doc")"
status_out="$(env -i HOME="$INST" PATH="$TEST_ROOT/onpath:$CALLER_PATH" LANG=C "$BIN/safe" status 2>&1)"
grep -q 'NOT found by a scan: osv-scanner' <<<"$status_out" && pass "safe status names it too" || fail "safe status does not name the unrecorded scanner"
[[ ! -e "$MARK/scanner" ]] && pass "and the scanner on the caller's PATH never ran" || fail "the scanner on the caller's PATH ran"

# ---- 3. the refusal, the installer's check, the floor -------------------------------------------------------------------------------------------
# a copy of the installation whose system directory lacks one plain tool: the refusal names the tool, the directory and the package
NOTIME="$TEST_ROOT/notimeout-sys"; mkdir -p "$NOTIME"
for b in /usr/bin/*; do ln -s "$b" "$NOTIME/$(basename "$b")" 2>/dev/null || true; done
rm -f "$NOTIME/timeout"
COPY="$TEST_ROOT/copy"; mkdir -p "$COPY"; cp "$BIN"/safe "$BIN"/safe-audit "$BIN"/safe-run "$BIN"/safe-core "$BIN"/safe-gate-lib.sh "$BIN"/safe-agent-contract.json "$BIN"/safe-tools.list "$COPY/"
for prog in safe safe-audit safe-run; do sed -i "s#^SAFE_SYSTEM_PATH=.*\$#SAFE_SYSTEM_PATH=$NOTIME#" "$COPY/$prog"; done
rc=0; ( cd "$TEST_ROOT" && env -i HOME="$INST" PATH="$CALLER_PATH" LANG=C "$COPY/safe" gate npm -- install -g blockme </dev/null >"$TEST_ROOT/out" 2>"$TEST_ROOT/err" ) || rc=$?
last="$(tail -n 1 "$TEST_ROOT/err")"
if [[ "$rc" == 100 && "$last" == "safe: BLOCKED — timeout is missing: safe looks for its tools only in $NOTIME; install coreutils, then retry; details: safe doctor" ]]; then pass "a missing plain tool refuses 100 as the last stderr line: the tool, the directories, the package"; else fail "missing timeout: exit $rc; last line: $last"; fi
[[ ! -s "$TEST_ROOT/delegated" ]] && pass "and nothing was delegated" || fail "a delegate ran after the refusal"
# the same on a tool of the 'use' rows: the refusal comes where it is first needed (curl is not checked at start)
NOCURL="$TEST_ROOT/nocurl-sys"; mkdir -p "$NOCURL"; for b in /usr/bin/*; do ln -s "$b" "$NOCURL/$(basename "$b")" 2>/dev/null || true; done; rm -f "$NOCURL/curl"
for prog in safe safe-audit safe-run; do sed -i "s#^SAFE_SYSTEM_PATH=.*\$#SAFE_SYSTEM_PATH=$NOCURL#" "$COPY/$prog"; done
rc=0; out="$(env -i HOME="$INST" PATH="$CALLER_PATH" LANG=C "$COPY/safe-audit" bash_probe 2>&1)" || rc=$?
rc=0; ( set +e; cd "$TEST_ROOT" && env -i HOME="$INST" PATH="$CALLER_PATH" LANG=C "$COPY/safe-audit" tools-report --json </dev/null >"$TEST_ROOT/out" 2>"$TEST_ROOT/err" ); 
jq -e '[.tools[] | select(.name == "curl")][0] | .present == false and .package == "curl"' "$TEST_ROOT/out" >/dev/null && pass "the report of a layout without curl says curl is missing and names its package, without refusing" || fail "tools-report without curl: $(head -c 200 "$TEST_ROOT/out")"

# install.sh checks the list before it installs anything
NOLIST="$TEST_ROOT/nolist-repo"; mkdir -p "$NOLIST" "$TEST_ROOT/inst-nolist"; cp -R "$ROOT/." "$NOLIST/" 2>/dev/null || true
sed -i 's#\[\[ -x "/usr/bin/\$_tool" \&\& ! -d "/usr/bin/\$_tool" \]\] || \[\[ -x "/bin/\$_tool" \&\& ! -d "/bin/\$_tool" \]\]#[[ -x "/nonexistent/$_tool" ]]#' "$NOLIST/install.sh"
rc=0; ( cd "$NOLIST" && env -i HOME="$TEST_ROOT/inst-nolist" PATH="$GO_DIR:/usr/bin:/bin" bash install.sh --run --audit --wrappers ) >"$TEST_ROOT/nolist.log" 2>&1 || rc=$?
if (( rc != 0 )) && grep -q 'missing system tools (safe looks for them only in /usr/bin and /bin): jq (jq);' "$TEST_ROOT/nolist.log" && grep -q 'nothing was installed' "$TEST_ROOT/nolist.log" && [[ ! -e "$TEST_ROOT/inst-nolist/.local/bin/safe" ]]; then pass "install.sh with plain tools missing refuses before installing, naming each tool and its package"; else fail "install.sh missing tools: rc=$rc; $(tail -n 2 "$TEST_ROOT/nolist.log")"; fi
rm -rf "$NOLIST"

# the deadlines: the real floor on the real installation
floor_case() { # <value> <expect line: yes|no>
  local out; out="$(env -i HOME="$INST" PATH="$CALLER_PATH" LANG=C SAFE_AUDIT_SOCKET_TIMEOUT="$1" "$BIN/safe" --version 2>&1 >/dev/null || true)"
  if [[ "$2" == yes && "$out" == "safe: SAFE_AUDIT_SOCKET_TIMEOUT=$1 is outside 5..99999 seconds; the default applies" ]]; then pass "deadline $1: the default applies and one line says so"
  elif [[ "$2" == no && -z "$out" ]]; then pass "deadline $1: accepted, silent"
  else fail "deadline $1: expected $2, stderr: $out"; fi
}
floor_case 4 yes; floor_case 0 yes; floor_case 5 no; floor_case 99999 no; floor_case 100000 yes; floor_case abc yes; floor_case -3 yes; floor_case 2.5 yes
floor_case "" no
# each program holds the floor ITSELF: `safe --version` runs all three, so the line above would pass with one of them lowered. `safe --help` starts no other program;
# safe-audit and safe-run are started directly, each with a variable of its own.
program_floor_case() { # <program> <argument> <variable> <value> <expect yes|no>
  local out; out="$(env -i HOME="$INST" PATH="$CALLER_PATH" LANG=C "$3=$4" "$BIN/$1" "$2" 2>&1 >/dev/null || true)"
  if [[ "$5" == yes && "$out" == "safe: $3=$4 is outside 5..99999 seconds; the default applies" ]]; then pass "$1 $2: $3=$4 gives the default and one line"
  elif [[ "$5" == no && -z "$out" ]]; then pass "$1 $2: $3=$4 accepted, silent"
  else fail "$1 $2: $3=$4 expected $5, stderr: $out"; fi
}
for v in 4 0; do
  program_floor_case safe --help SAFE_AUDIT_SOCKET_TIMEOUT "$v" yes
  program_floor_case safe-audit --version SAFE_AUDIT_SOCKET_TIMEOUT "$v" yes
  program_floor_case safe-run --version SAFE_RUN_PREFLIGHT_TIMEOUT "$v" yes
done
program_floor_case safe --help SAFE_AUDIT_SOCKET_TIMEOUT 5 no
program_floor_case safe-audit --version SAFE_AUDIT_SOCKET_TIMEOUT 5 no
program_floor_case safe-run --version SAFE_RUN_PREFLIGHT_TIMEOUT 5 no
# a layout can lower the floor, and only a layout
. "$ROOT/tests/lib/safe-core.sh"
LOW="$(safe_test_layout "$ROOT" "$TEST_ROOT/layout-low" --floor 1)"
out="$(env -i HOME="$INST" PATH="$CALLER_PATH" LANG=C SAFE_AUDIT_SOCKET_TIMEOUT=1 "$LOW/safe" --version 2>&1 >/dev/null || true)"
[[ -z "$out" ]] && pass "safe_test_layout --floor 1: the copy accepts 1; the installation above did not" || fail "layout --floor: $out"
# the adapter's deadline (milliseconds)
if node="$(real_node 2>/dev/null)"; then
  printf 'const m = await import(process.argv[2]); console.log("loaded");\n' > "$TEST_ROOT/load.mjs"
  out="$(env -i HOME="$INST" PATH=/usr/bin:/bin SAFE_SCANNER_TIMEOUT_MS=3 "$node" "$TEST_ROOT/load.mjs" "$BIN/safe-scanner.mjs" 2>&1 || true)"
  [[ "$out" == *"SAFE_SCANNER_TIMEOUT_MS=3 is outside 5..99999 milliseconds; the default applies"* ]] && pass "the adapter: 3 ms is outside 5..99999, the default applies, one line" || fail "adapter deadline: $out"
  out="$(env -i HOME="$INST" PATH=/usr/bin:/bin SAFE_SCANNER_TIMEOUT_MS=500 "$node" "$TEST_ROOT/load.mjs" "$BIN/safe-scanner.mjs" 2>&1 || true)"
  [[ "$out" == loaded ]] && pass "the adapter: 500 ms is accepted, silent" || fail "adapter deadline 500: $out"
elif [[ "${SAFE_TEST_STRICT:-}" == 1 ]]; then fail "no node and SAFE_TEST_STRICT=1: the adapter's deadline is not held"
else pass "the adapter's deadline (SKIPPED: no node)"; fi

# ---- 4. the two shell hops of the library (white box: the flows that reach them need a version manager's shim) -------------------------------------
# A BASH_ENV file that marks its run. The library's `exec -a` hops start `"$BASH" -p -c`: the file is not read. (Without -p it is: the case fails on the library before B1.)
printf 'printf "BASH_ENV-read\\n" >> %q\n' "$MARK/benv" > "$TEST_ROOT/benv.sh"
# the target is a script that is itself started with -p, so that only the hop could read BASH_ENV
printf '#!/usr/bin/bash -p\nprintf "target-ran\\n"\n' > "$TEST_ROOT/target"; chmod +x "$TEST_ROOT/target"
: > "$MARK/benv"
out="$(env -i HOME="$INST" PATH=/usr/bin:/bin BASH_ENV="$TEST_ROOT/benv.sh" "$BIN/safe-gate-lib.sh" 2>/dev/null; env -i HOME="$INST" PATH=/usr/bin:/bin BASH_ENV="$TEST_ROOT/benv.sh" /usr/bin/bash -p -c '
  source "$1"
  SAFE_GATE_ENV_SCRUB=("npm_config_a-b")
  safe_gate_resolve_delegate() { printf -v "$2" "%s" "$3"; printf -v "$3" "%s" "shim-name"; }
  safe_gate_resolve_delegate() { local __r="$2" __a="$3"; printf -v "$__r" "%s" "'"$TEST_ROOT"'/target"; printf -v "$__a" "%s" "shim-name"; return 0; }
  safe_gate_exec_real somebin' _ "$BIN/safe-gate-lib.sh" 2>&1)" || true
if [[ "$out" == *"target-ran"* && ! -s "$MARK/benv" ]]; then pass "the library's argv0 hop (bash -p -c) ran the target and did not read BASH_ENV"; else fail "argv0 hop: $out; BASH_ENV read: $(cat "$MARK/benv")"; fi
: > "$MARK/benv"
out="$(env -i HOME="$INST" PATH=/usr/bin:/bin BASH_ENV="$TEST_ROOT/benv.sh" /usr/bin/bash -p -c '
  source "$1"
  SAFE_GATE_ENV_SCRUB=("npm_config_a-b")
  SAFE_GATE_SUBCMD_IDX=1
  safe_gate_resolve_delegate() { local __r="$2" __a="$3"; printf -v "$__r" "%s" "'"$TEST_ROOT"'/target"; printf -v "$__a" "%s" "shim-name"; return 0; }
  safe_gate_project_lane_pin_npm_line install "'"$TEST_ROOT"'" install x
  printf "ANSWER=%s\n" "$SAFE_GATE_PIN_ANSWER"' _ "$BIN/safe-gate-lib.sh" 2>&1)" || true
if [[ "$out" == *"ANSWER=target-ran"* && ! -s "$MARK/benv" ]]; then pass "the lane's pin hop (bash -p -c) asked its question and did not read BASH_ENV"; else fail "pin hop: $out; BASH_ENV read: $(cat "$MARK/benv")"; fi

finish
