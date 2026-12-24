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
safe_test_setup_isolation status || exit 1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PASS_COUNT=0
FAIL_COUNT=0
pass() { printf 'ok - %s\n' "$*"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { printf 'not ok - %s\n' "$*" >&2; FAIL_COUNT=$((FAIL_COUNT + 1)); }
finish() { printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"; [[ "$FAIL_COUNT" -eq 0 ]]; }

TEST_ROOT="$(mktemp -d)"
safe_test_compose_exit_trap "rm -rf \"\$TEST_ROOT\""
PROGRAMS=(bin/safe bin/safe-audit bin/safe-run)
SCRIPTS=(install.sh uninstall.sh)   # the installer and the uninstaller run under the system directories too
ALL_CODE=(bin/safe bin/safe-audit bin/safe-run lib/gate-lib.sh install.sh uninstall.sh)

# ---- 1. the lint --------------------------------------------------------------------------------------------------------------------------------
# lint_path_first <file>: the line of `PATH="$SAFE_SYSTEM_PATH"` must come before the first line that runs anything (a command substitution, a backtick, a pipe to a tool)
lint_path_first() {
  local assign first
  assign="$(grep -nE '^PATH="\$SAFE_SYSTEM_PATH"$' "$1" | head -n1 | cut -d: -f1)"
  first="$(grep -nE '\$\(|`' "$1" | grep -vE '^[0-9]+:[[:space:]]*#' | head -n1 | cut -d: -f1)"
  [[ -n "$assign" && -n "$first" ]] && (( assign < first ))
}
for f in "${PROGRAMS[@]}" "${SCRIPTS[@]}"; do
  if lint_path_first "$ROOT/$f"; then pass "lint: $f assigns its own PATH before its first external command"; else fail "lint: $f does not assign PATH before its first command"; fi
  mutant="$TEST_ROOT/pathfirst-$(basename "$f")"
  { sed -n '1,2p' "$ROOT/$f"; printf 'x="$(readlink -f "$0")"\n'; sed -n '3,$p' "$ROOT/$f"; } > "$mutant"
  if lint_path_first "$mutant"; then fail "lint mutation: a command put before the PATH assignment in $f is not seen"; else pass "lint mutation: a command put before the PATH assignment in $f is seen"; fi
done

# Files covered by the out-variable caller-PATH accessor rule (ticket 2917): the programs, the library, the installer and the uninstaller.
CALLER_PATH_CODE=("${ALL_CODE[@]}")

# lint_caller_reads <file>: every line that reads SAFE_CALLER_PATH other than its assignment at the top and its out-variable accessor
lint_caller_reads() {
  grep -nE 'SAFE_CALLER_PATH' "$1" | grep -vE '^[0-9]+:[[:space:]]*#' \
    | grep -vE '^[0-9]+:(SAFE_CALLER_PATH="\$\{PATH-\}"|safe_caller_path\(\) \{ printf -v "\$1" '\''%s'\'' "\$\{SAFE_CALLER_PATH-\$\{PATH-\}\}"; \})$' || true
}
for f in "${CALLER_PATH_CODE[@]}"; do
  out="$(lint_caller_reads "$ROOT/$f")"
  if [[ -z "$out" ]]; then pass "lint: $f reads the caller's PATH only in its out-variable accessor"; else printf '%s\n' "$out" >&2; fail "lint: $f reads SAFE_CALLER_PATH outside its accessor"; fi
  mutant="$TEST_ROOT/callerread-$(basename "$f")"
  { cat "$ROOT/$f"; printf '\nx="$SAFE_CALLER_PATH"\n'; } > "$mutant"
  [[ -n "$(lint_caller_reads "$mutant")" ]] && pass "lint mutation: a read of the caller's PATH put in $f is seen" || fail "lint mutation: a read of the caller's PATH put in $f is not seen"
  mutant_print="$TEST_ROOT/callerread-print-$(basename "$f")"
  { cat "$ROOT/$f"; printf '\nsafe_caller_path() { printf '\''%%s'\'' "${SAFE_CALLER_PATH-${PATH-}}"; }\n'; } > "$mutant_print"
  [[ -n "$(lint_caller_reads "$mutant_print")" ]] && pass "lint mutation: a printing safe_caller_path put in $f is seen" || fail "lint mutation: a printing safe_caller_path put in $f is not seen"
done
# Every program, the library and the installer hold the exact same accessor definition
accessor_want='safe_caller_path() { printf -v "$1" '\''%s'\'' "${SAFE_CALLER_PATH-${PATH-}}"; }'
accessor_bad=""
for f in "${CALLER_PATH_CODE[@]}"; do
  def="$(grep -E '^safe_caller_path\(\)' "$ROOT/$f" || true)"
  [[ "$def" == "$accessor_want" ]] || accessor_bad+=" $f"
done
[[ -z "$accessor_bad" ]] && pass "lint: all six copies of safe_caller_path are byte-identical out-variable accessors" || fail "lint: safe_caller_path differs or is missing in:$accessor_bad"

# lint_caller_path_subst <file>: no reader of the caller's PATH goes through a command substitution, a pipe, a here-string,
# a no-argument call to safe_caller_path, or safe_caller_val/safe_caller_var PATH (ticket 2917).
cmdv_want='safe_caller_command_v() { local _cp=""; safe_caller_path _cp; PATH="$_cp" command -v "$1" 2>/dev/null || true; }'
lint_caller_path_subst() {
  local clean call_re='^[[:space:]]*safe_caller_path[[:space:]]+[A-Za-z_][A-Za-z0-9_]*[[:space:]]*(#.*)?$'
  clean="$(grep -nE 'safe_caller_path|safe_caller_(val|var)[[:space:]]+["'\'']?PATH\b' "$1" | grep -vE '^[0-9]+:[[:space:]]*#' || true)"
  [[ -n "$clean" ]] || return 0
  printf '%s\n' "$clean" | while IFS= read -r hit; do
    local body="${hit#*:}"
    if [[ "$body" == "$accessor_want" || "$body" == "$cmdv_want" ]]; then continue; fi
    if [[ "$body" =~ $call_re ]]; then continue; fi
    printf '%s\n' "$hit"
  done || true
}
for f in "${CALLER_PATH_CODE[@]}"; do
  out="$(lint_caller_path_subst "$ROOT/$f")"
  if [[ -z "$out" ]]; then pass "lint: $f never reads the caller's PATH through a command substitution or pipe"; else printf '%s\n' "$out" >&2; fail "lint: $f reads the caller's PATH through a substitution or non-accessor form"; fi
done
for bad_line in \
  'x="$(safe_caller_path)"' \
  'x="`safe_caller_path`"' \
  'PATH="$(safe_caller_path)" type -P npm' \
  'IFS=: read -r -a d <<< "$(safe_caller_path)"' \
  'safe_caller_path | cat' \
  'x="$(safe_caller_val PATH)"' \
  'x="$(safe_caller_var PATH)"'; do
  mutant="$TEST_ROOT/caller-subst-mutant"
  { cat "$ROOT/bin/safe"; printf '\n%s\n' "$bad_line"; } > "$mutant"
  [[ -n "$(lint_caller_path_subst "$mutant")" ]] && pass "lint mutation: '$bad_line' is seen" || fail "lint mutation: '$bad_line' is not seen"
done

# The rule above reads one line at a time. Three more follow (ticket 2917, review F1 and G1).
# lint_caller_path_span <file>: a help for the plain forms, not a parser. It reports a call of the accessor that stands inside a substitution opened on an earlier
# line: $( ... ), <( ... ), >( ... ) or a backquote pair still open where the call comes. Such a call is alone on its line and passes the rule above, and the
# substitution around it then prints the value and loses its trailing newlines. A block starts at a function header in column 0 and ends at a closing brace in
# column 0. Parentheses are counted only inside an open substitution, and a `case` inside one holds it open to the end of the block. It reads no quote, no comment
# and no here-document: a parenthesis inside one of them can end a span early (a miss), and a `case` inside a substitution that closed can report a call after it
# (a false alarm). Nothing rests on this rule alone.
# lint_caller_env_path <file>: no line names the PATH entry of the caller's environment copy (SAFE_CALLER_ENV[PATH], quoted or not). The copy is written through
# safe_delegate_set and handed back whole by the restore; nothing reads that entry by name.
# lint_caller_path_sites <file>: the inventory, which is what holds. No scan of the text can say what bash will parse around a call, nor follow the value a call
# filled into a later substitution. What can be held is the set of readers: every call of the accessor, by the function it stands in and the variable it fills,
# against the list below. A reader that is added, moved, renamed or taken away fails here until the list says so, and a reader enters the list with its case in
# section 4, which gives it a caller PATH that ends with a newline and reads the bytes it hands on. Section 4 has such a case for every entry of the five
# files it drives; the uninstaller's reader has its case in tests/install/run.sh (case_uninstall_mise_shims_refuses_relative_path_entry).
lint_caller_path_span() {
  awk '
    function scan(s,   i, n, c, two) {
      n = length(s)
      for (i = 1; i <= n; i++) {
        c = substr(s, i, 1)
        if (c == "\\") { i++; continue }
        if (c == "`") { bq = !bq; continue }
        if (depth == 0) {
          two = substr(s, i, 2)
          if (two == "$(" || two == "<(" || two == ">(") { depth = 1; i++ }
        } else if (c == "(") depth++
        else if (c == ")") { if (!(held && depth == 1)) depth-- }
      }
    }
    /^[A-Za-z_][A-Za-z0-9_]*\(\)[[:space:]]*[{(]/ || /^\}/ { depth = 0; bq = 0; held = 0 }
    /^[[:space:]]*#/ { next }
    {
      if ((depth > 0 || bq) && $0 ~ /^[[:space:]]*safe_caller_path[[:space:]]+[A-Za-z_][A-Za-z0-9_]*[[:space:]]*(#.*)?$/) print NR ":" $0
      if ((depth > 0 || bq) && $0 ~ /(^|[^A-Za-z0-9_])case[[:space:]]/) held = 1
      scan($0)
      if (depth > 0 && $0 ~ /(^|[^A-Za-z0-9_])case[[:space:]]/) held = 1
      if (depth == 0 && !bq) held = 0
    }
  ' "$1"
}
lint_caller_env_path() {
  grep -nE 'SAFE_CALLER_ENV\[[[:space:]]*\$?["'\'']?PATH["'\'']?[[:space:]]*\]' "$1" | grep -vE '^[0-9]+:[[:space:]]*#' || true
}
for f in "${CALLER_PATH_CODE[@]}"; do
  out="$(lint_caller_path_span "$ROOT/$f")"
  if [[ -z "$out" ]]; then pass "lint: $f calls the accessor inside no substitution opened on an earlier line"; else printf '%s\n' "$out" >&2; fail "lint: $f calls safe_caller_path inside a substitution that spans lines"; fi
  out="$(lint_caller_env_path "$ROOT/$f")"
  if [[ -z "$out" ]]; then pass "lint: $f names the PATH entry of the caller's environment copy nowhere"; else printf '%s\n' "$out" >&2; fail "lint: $f reads SAFE_CALLER_ENV[PATH] by name"; fi
done
span_mutant() { # $1 seen|clean, $2 what the mutant is; the mutant's text on stdin, put after the dispatcher
  local mutant="$TEST_ROOT/caller-span-mutant" got
  { cat "$ROOT/bin/safe"; printf '\n'; cat; } > "$mutant"
  got="$(lint_caller_path_span "$mutant")"
  case "$1" in
    seen) [[ -n "$got" ]] && pass "lint mutation: the accessor called inside $2 is seen" || fail "lint mutation: the accessor called inside $2 is not seen" ;;
    clean) [[ -z "$got" ]] && pass "lint control: the accessor called $2 is not taken for a call inside a substitution" || { printf '%s\n' "$got" >&2; fail "lint control: the accessor called $2 is taken for a call inside a substitution"; } ;;
  esac
}
span_mutant seen 'a command substitution that spans lines (review F1)' <<'MUTANT'
span_mutant_reader() {
  caller_path="$(
    safe_caller_path caller_path
    printf '%s' "$caller_path"
  )"
}
MUTANT
span_mutant seen 'a process substitution that spans lines' <<'MUTANT'
span_mutant_reader() {
  mapfile -t dirs < <(
    safe_caller_path caller_path
    printf '%s\n' "$caller_path"
  )
}
MUTANT
span_mutant seen 'a backquote substitution that spans lines' <<'MUTANT'
span_mutant_reader() {
  caller_path=`
    safe_caller_path caller_path
    printf '%s' "$caller_path"
  `
}
MUTANT
span_mutant seen 'a substitution that holds a case before the call' <<'MUTANT'
span_mutant_reader() {
  caller_path="$(
    case "$1" in
      a) printf a ;;
      *) printf b ;;
    esac
    safe_caller_path caller_path
    printf '%s' "$caller_path"
  )"
}
MUTANT
span_mutant seen 'a substitution left open after an inner one closed' <<'MUTANT'
span_mutant_reader() {
  caller_path="$(printf '%s' "$(printf a)"
    safe_caller_path caller_path
    printf '%s' "$caller_path"
  )"
}
MUTANT
span_mutant clean 'before a substitution that spans lines' <<'MUTANT'
span_mutant_reader() {
  safe_caller_path caller_path
  out="$(
    printf a
  )"
}
MUTANT
span_mutant clean 'after a substitution that spans lines and closed' <<'MUTANT'
span_mutant_reader() {
  out="$(jq -r '
    .a | select(.b)
  ' <<<"$doc")"
  safe_caller_path caller_path
}
MUTANT
span_mutant clean 'after the arms of a case that hold one-line substitutions' <<'MUTANT'
span_mutant_reader() {
  case "$1" in
    probed) out="$(printf a)" ;;
    *) out="$(printf b)" ;;
  esac
  safe_caller_path caller_path
}
MUTANT
for bad_line in \
  'x="$(printf '\''%s'\'' "${SAFE_CALLER_ENV[PATH]}")"' \
  'x="${SAFE_CALLER_ENV["PATH"]}"' \
  'x="${SAFE_CALLER_ENV['\''PATH'\'']}"'; do
  mutant="$TEST_ROOT/caller-env-path-mutant"
  { cat "$ROOT/bin/safe"; printf '\n%s\n' "$bad_line"; } > "$mutant"
  [[ -n "$(lint_caller_env_path "$mutant")" ]] && pass "lint mutation: '$bad_line' is seen" || fail "lint mutation: '$bad_line' is not seen"
done
lint_caller_path_sites() {
  awk '
    { here = fn }
    /^[A-Za-z_][A-Za-z0-9_]*\(\)[[:space:]]*[{(]/ {
      here = $0; sub(/\(\).*/, "", here)
      fn = ($0 ~ /\}[[:space:]]*$/) ? "-" : here
    }
    /^\}/ { fn = "-"; here = "-" }
    /^[[:space:]]*#/ { next }
    match($0, /(^|[^A-Za-z0-9_])safe_caller_path[[:space:]]+[A-Za-z_][A-Za-z0-9_]*/) {
      s = substr($0, RSTART, RLENGTH)
      sub(/^.*safe_caller_path[[:space:]]+/, "", s)
      print (here == "" ? "-" : here) ":" s
    }
  ' "$1"
}
# <function>:<variable>, in the order of the file; "-" is the top level. Each entry has its case in section 4 (named there by the reader's program).
declare -A CALLER_PATH_SITES=(
  [bin/safe]='safe_caller_command_v:_cp'
  [bin/safe-audit]='resolve_local_tool:caller_path safe_tool_exec:caller_path missing_project_audit_tools_for_current_projects:caller_path private_real_tool:rest tools_report_command:caller_path'
  [bin/safe-run]='safe_run_first_path_candidate:rest exec_run_launch:caller_path safe_run_real_manager:rest dispatch_run:caller_path run_native_report:caller_path _link_collect_targets:caller_path run_native_link:caller_path'
  [lib/gate-lib.sh]='safe_gate_resolve_real_into:_rr_rest safe_gate_exec_real:caller_path safe_gate_npm_delegate_run:caller_path'
  [install.sh]='resolve_real_go:rest -:_caller_path -:_lane_caller_path'
  [uninstall.sh]='resolve_real_mise:_rm_rest'
)
caller_path_sites_of() { local got; got="$(lint_caller_path_sites "$1" | tr '\n' ' ')"; printf '%s' "${got% }"; }
for f in "${CALLER_PATH_CODE[@]}"; do
  out="$(caller_path_sites_of "$ROOT/$f")"
  if [[ "$out" == "${CALLER_PATH_SITES[$f]}" ]]; then pass "lint: $f calls the accessor exactly where the inventory says"
  else fail "lint: the calls of safe_caller_path in $f are not the inventory's: got '$out', the list holds '${CALLER_PATH_SITES[$f]}' (a new reader needs its case in section 4)"; fi
done
sites_mutant() { # $1 what the mutant is; the mutant's text on stdin, put after bin/safe-run
  local mutant="$TEST_ROOT/caller-sites-mutant"
  { cat "$ROOT/bin/safe-run"; printf '\n'; cat; } > "$mutant"
  [[ "$(caller_path_sites_of "$mutant")" != "${CALLER_PATH_SITES[bin/safe-run]}" ]] && pass "lint mutation: $1 is seen by the inventory" || fail "lint mutation: $1 is not seen by the inventory"
}
sites_mutant 'a new reader inside a substitution whose first line holds a quoted parenthesis (review G1)' <<'MUTANT'
sites_mutant_reader() {
  caller_path="$( [[ "$mode" == ')' ]] || true
    safe_caller_path caller_path
    printf '%s' "$caller_path"
  )"
}
MUTANT
sites_mutant 'a new reader inside a substitution that holds a here-document and a comment with parentheses' <<'MUTANT'
sites_mutant_reader() {
  caller_path="$(cat <<TEXT
a ) b
TEXT
    safe_caller_path caller_path # )
    printf '%s' "$caller_path"
  )"
}
MUTANT
sites_mutant 'a new reader after a group that closes in column 0' <<'MUTANT'
{
  :
}
caller_path="$(
  safe_caller_path caller_path
  printf '%s' "$caller_path"
)"
MUTANT
sites_mutant 'a new reader written on one line with other commands' <<'MUTANT'
sites_mutant_reader() { local p=""; safe_caller_path p; printf '%s' "$p"; }
MUTANT
mutant="$TEST_ROOT/caller-sites-mutant"
grep -vE '^[[:space:]]*safe_caller_path caller_path$' "$ROOT/bin/safe-run" > "$mutant"
[[ "$(caller_path_sites_of "$mutant")" != "${CALLER_PATH_SITES[bin/safe-run]}" ]] && pass "lint mutation: a reader taken away is seen by the inventory" || fail "lint mutation: a reader taken away is not seen by the inventory"
sed -E 's/^([[:space:]]*)safe_caller_path rest$/\1safe_caller_path other/' "$ROOT/bin/safe-run" > "$mutant"
[[ "$(caller_path_sites_of "$mutant")" != "${CALLER_PATH_SITES[bin/safe-run]}" ]] && pass "lint mutation: a reader that fills another variable is seen by the inventory" || fail "lint mutation: a reader that fills another variable is not seen by the inventory"

# lint_path_reads <file>: no program reads the PATH it was started with as a lookup path: `$PATH` / `${PATH` appears only where it names the caller's PATH (the accessor,
# the assignment), in text sent to a remote or login shell (a script, a ssh string, a jq program), in the text of the generated mise wrapper (it runs as the
# caller's own shim and walks the caller's PATH for the real manager: `__p="${PATH-}:"`, ticket 2888), or in a comment.
# The two direct `$PATH` reads admitted for ticket 2881 now go through the out-variable accessor and their exemption is removed (ticket 2917).
lint_path_reads() {
  grep -nE '\$\{?PATH\b' "$1" | grep -vE '^[0-9]+:[[:space:]]*#' \
    | grep -vE 'SAFE_CALLER_PATH|ssh_batch|run_machine_capture|PATH="\$scanner_dir:\$PATH"|repair: PATH=|^[0-9]+:  __p="\$\{PATH-\}:"$' || true
}
for f in "${ALL_CODE[@]}"; do
  out="$(lint_path_reads "$ROOT/$f")"
  if [[ -z "$out" ]]; then pass "lint: $f looks nothing up through the PATH it was started with"; else printf '%s\n' "$out" >&2; fail "lint: $f reads \$PATH"; fi
  mutant="$TEST_ROOT/pathread-$(basename "$f")"
  { cat "$ROOT/$f"; printf '\nx="$PATH:/opt"\n'; } > "$mutant"
  [[ -n "$(lint_path_reads "$mutant")" ]] && pass "lint mutation: a read of \$PATH put in $f is seen" || fail "lint mutation: a read of \$PATH put in $f is not seen"
done
mutant="$TEST_ROOT/pathread-former-2881"
cat > "$mutant" <<'MUTANT'
    PATH="${route_node_dir}${PATH:+:${PATH}}"
        launch+=("${BASH}" --norc --noprofile -p -c 'PATH="$1${PATH:+:${PATH}}"; export PATH; shift; exec "$@"' safe-gate "${node_dir}")
MUTANT
[[ "$(lint_path_reads "$mutant" | wc -l)" -eq 2 ]] && pass "lint mutation: both former ticket-2881 direct reads of \$PATH are now seen" || fail "lint mutation: former ticket-2881 direct reads of \$PATH are not seen"

# the constants: SAFE_SYSTEM_PATH is assigned once per program, to the two system directories; the floor is assigned once
for f in "${SCRIPTS[@]}"; do
  if [[ "$(grep -c '^SAFE_SYSTEM_PATH=/usr/bin:/bin$' "$ROOT/$f")" == 1 ]]; then pass "lint: $f holds the system PATH once"; else fail "lint: $f constants"; fi
done
for f in "${PROGRAMS[@]}"; do
  if [[ "$(grep -c '^SAFE_SYSTEM_PATH=/usr/bin:/bin$' "$ROOT/$f")" == 1 && "$(grep -c '^SAFE_DEADLINE_FLOOR=5$' "$ROOT/$f")" == 1 ]]; then pass "lint: $f holds the system PATH and the deadline floor once each"; else fail "lint: $f constants"; fi
done

# the tools list: every row has seven columns and a known class; every plain tool the layout needs exists in the two directories on this machine (what install.sh checks)
bad=""
while IFS=$'\t' read -r n c p pd w nb rep extra; do
  [[ -z "$n" || "$n" == \#* ]] && continue
  case "$c" in plain|delegate|project|probed) ;; *) bad+=" $n(class $c)" ;; esac
  [[ -n "$p" && -n "$pd" || "$c" != plain ]] || bad+=" $n(no package)"
  case "$w" in start|use) ;; *) bad+=" $n(when $w)" ;; esac
  [[ -n "$nb" && "$rep" =~ ^(needs|-)$ && -z "$extra" ]] || bad+=" $n(columns)"
done < "$ROOT/share/tools.list"
[[ -z "$bad" ]] && pass "tools list: every row has a name, a known class, both packages for a plain tool, a start/use column, a needed-by text and a report flag" || fail "tools list rows:$bad"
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
if ! ( cd "$ROOT" && env -i HOME="$INST" PATH="$GO_DIR:/usr/bin:/bin" bash install.sh --home-dir "$INST" --run --audit --wrappers ) >"$TEST_ROOT/install.log" 2>&1; then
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
# a C compiler is not a plain tool of the list, but a build that uses cgo starts one found on the caller's PATH: recorded too
for n in gcc cc c99; do printf '#!/usr/bin/bash\nprintf "%%s\n" %q >> %q\nexec /usr/bin/%s "$@"\n' "$n" "$MARK/ran" "$n" > "$SHIMS/$n"; chmod +x "$SHIMS/$n"; done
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

# the installer and the uninstaller run under the system directories: a recording shim for every plain tool first on the PATH of the session that runs them. None ran, and the
# installed files are those of an install without the shims (the installation above), byte for byte but for the path of the home they were written into and the one PATH line
# this suite rewrote in the installation above (the refusing curl).
INST_B="$TEST_ROOT/inst-shimmed"; mkdir -p "$INST_B"; : > "$MARK/ran"
# The tree is a git repository of its own, with a commit (`go build` stamps the revision of a repository it builds in, and starts `git` for it: in a worktree, where .git is a file, a suite
# may not see it; in a clone it does). The scratch repository is made here, from the files of the checkout (it works the same in a worktree, a clone and an archive copy), so the case does not depend on where the suite runs.
GITREPO="$(mktemp -d "$TEST_ROOT/gitrepo.XXXXXX")"
( cd "$ROOT" && tar --exclude=./.git --exclude=./tmp --exclude='*.log' -cf - . ) | tar -xf - -C "$GITREPO"
( cd "$GITREPO" && git init -q . && git add -A && git -c user.name=t -c user.email=t@example.invalid commit -q -m scratch ) >/dev/null 2>&1 || fail "the scratch git repository could not be made"
[[ -d "$GITREPO/.git" ]] || fail "the scratch repository has no .git directory"
# the Go toolchain is the caller's own: a `go` of the caller's PATH (it records the PATH it was run with, then is the real one) is what the installer builds with, and runs with the caller's PATH
GOSTUB="$TEST_ROOT/gostub"; mkdir -p "$GOSTUB"; printf '#!/usr/bin/bash -p
printf "%%s\n" "$PATH" > %q
exec %q "$@"
' "$MARK/go-path" "$(real_tool go)" > "$GOSTUB/go"; chmod +x "$GOSTUB/go"; : > "$MARK/go-path"
CALLER_PATH_B="$SHIMS:$GOSTUB:$GO_DIR:/usr/bin:/bin"
if ( cd "$GITREPO" && env -i HOME="$INST_B" PATH="$CALLER_PATH_B" bash install.sh --home-dir "$INST_B" --run --audit --wrappers ) >"$TEST_ROOT/install-shimmed.log" 2>&1; then
  [[ ! -s "$MARK/ran" ]] && pass "install.sh, building in a git repository, with a recording shim for every plain tool, git and a C compiler first on its PATH: none ran" || fail "install.sh: shims ran: $(sort -u "$MARK/ran" | paste -sd' ')"
  [[ "$("$INST_B/.local/bin/safe-core" --version 2>/dev/null)" == "$(tr -d '[:space:]' < "$ROOT/VERSION")" ]] && pass "and the core it built reports the version of the repository" || fail "the core built from the scratch repository reports '$("$INST_B/.local/bin/safe-core" --version 2>&1 | head -c 80)'"
  [[ "$(head -n 1 "$MARK/go-path")" == "$CALLER_PATH_B" ]] && pass "the Go toolchain of the caller's PATH was the one that built, and it ran with the caller's PATH" || fail "go ran with PATH '$(head -n 1 "$MARK/go-path")'"
  same=1
  while IFS= read -r rel; do
    [[ -f "$INST_B/.local/bin/$rel" ]] || { same=0; printf 'missing in the shimmed install: %s\n' "$rel" >&2; continue; }
    if [[ "$rel" == safe-core ]]; then cmp -s "$INST/.local/bin/$rel" "$INST_B/.local/bin/$rel" || { same=0; printf 'differs: %s\n' "$rel" >&2; }
    else cmp -s <(sed "s#$INST#@HOME@#g; s#^SAFE_SYSTEM_PATH=.*\$#SAFE_SYSTEM_PATH=@#" "$INST/.local/bin/$rel") <(sed "s#$INST_B#@HOME@#g; s#^SAFE_SYSTEM_PATH=.*\$#SAFE_SYSTEM_PATH=@#" "$INST_B/.local/bin/$rel") || { same=0; printf 'differs: %s\n' "$rel" >&2; }; fi
  done < <(cd "$INST/.local/bin" && for w in npm pnpm pnpx yarn bun pip pip3 uv cargo go composer mise safe safe-run safe-audit safe-core safe-gate-lib.sh safe-tools.list safe-agent-contract.json safe-scanner.mjs; do [[ -f "$w" ]] && printf '%s\n' "$w"; done | sort -u)
  (( same )) && pass "the files the shimmed install wrote are byte for byte those of the install without shims (the home path apart)" || fail "the shimmed install differs from the plain one"
else
  tail -n 8 "$TEST_ROOT/install-shimmed.log" >&2; fail "install.sh did not run with the shims first on its PATH"
fi
: > "$MARK/ran"
if ( cd "$ROOT" && env -i HOME="$INST_B" PATH="$SHIMS:/usr/bin:/bin" bash uninstall.sh --home-dir "$INST_B" ) >"$TEST_ROOT/uninstall-shimmed.log" 2>&1; then
  [[ ! -s "$MARK/ran" ]] && pass "uninstall.sh with a recording shim for every plain tool first on its PATH: none ran" || fail "uninstall.sh: shims ran: $(sort -u "$MARK/ran" | paste -sd' ')"
  [[ ! -e "$INST_B/.local/bin/safe" && ! -e "$INST_B/.local/bin/npm" ]] && pass "and it removed what it installed" || fail "uninstall.sh left the dispatcher or a wrapper"
else
  tail -n 8 "$TEST_ROOT/uninstall-shimmed.log" >&2; fail "uninstall.sh did not run with the shims first on its PATH"
fi

# the uninstaller checks the plain tools it runs against the list before it removes anything
UNI="$TEST_ROOT/uninstall-copy"; mkdir -p "$UNI/share"; cp "$ROOT/uninstall.sh" "$UNI/"; { cat "$ROOT/share/tools.list"; printf 'nosuch-uninstall-tool\tplain\tnosuch-pkg\tnosuch-pkg-debian\tstart\tevery run\t-\n'; } > "$UNI/share/tools.list"
rc=0; ( cd "$TEST_ROOT" && env -i HOME="$INST" PATH="/usr/bin:/bin" bash "$UNI/uninstall.sh" --home-dir "$INST" ) >"$TEST_ROOT/uninstall-refused.log" 2>&1 || rc=$?
if (( rc != 0 )) && grep -q 'nosuch-uninstall-tool (nosuch-pkg, Debian: nosuch-pkg-debian)' "$TEST_ROOT/uninstall-refused.log" && grep -q 'nothing was removed' "$TEST_ROOT/uninstall-refused.log" && [[ -e "$BIN/safe" ]]; then pass "uninstall.sh: a missing tool of the list is a refusal naming both packages, and nothing is removed"; else fail "uninstall.sh with a missing tool: rc=$rc: $(tail -n 3 "$TEST_ROOT/uninstall-refused.log")"; fi

# ticket 2940: the uninstaller's start-tool check holds for every form of the call (bare, ./, bash ./, abs, symlink to dir, symlink to script),
# with and without an installed safe-tools.list, with sed or grep missing in a layout farm, and refuses when no readable tools list exists —
# nothing is removed after a refusal, and the result is identical with and without CLAUDECODE=1.
U2940="$TEST_ROOT/u2940"
mkdir -p "$U2940/farm-all" "$U2940/farm-nosed" "$U2940/farm-nogrep"
for _b in /usr/bin/*; do
  _bn="${_b##*/}"
  ln -s "$_b" "$U2940/farm-all/$_bn" 2>/dev/null || true
  [[ "$_bn" == sed ]] || ln -s "$_b" "$U2940/farm-nosed/$_bn" 2>/dev/null || true
  [[ "$_bn" == grep ]] || ln -s "$_b" "$U2940/farm-nogrep/$_bn" 2>/dev/null || true
done
u2940_mk_target() { # <target-home> <with-installed-list: yes|no>
  local th="$1" with_list="$2"
  rm -rf "$th"
  mkdir -p "$th/.local/bin" "$th/.config/safe/run" "$th/.local/share/safe/skills/safe" \
           "$th/.local/share/zsh/site-functions" "$th/.cache/safe"
  printf '#!/usr/bin/bash -p\nexit 0\n' > "$th/.local/bin/safe"
  printf '#!/usr/bin/bash -p\nexit 0\n' > "$th/.local/bin/safe-run"
  chmod +x "$th/.local/bin/safe" "$th/.local/bin/safe-run"
  printf 'schema=1\nhome=%s\nconfig=%s/.config/safe\ndata=%s/.local/share/safe\nbin=%s/.local/bin\ncompletions=%s/.local/share/zsh/site-functions\ncache=%s/.cache/safe\nzshrc=%s/.zshrc\n' \
    "$th" "$th" "$th" "$th" "$th" "$th" "$th" > "$th/.local/bin/safe-roots"
  printf '#!/usr/bin/bash -p\n# safe-gate-wrapper v1 tool=npm\nexec %s/.local/bin/safe gate npm -- "$@"\n' "$th" > "$th/.local/bin/npm"
  printf '#!/usr/bin/bash -p\n# safe-gate-wrapper v1 tool=uv\nexec %s/.local/bin/safe gate uv -- "$@"\n' "$th" > "$th/.local/bin/uv"
  printf '#!/usr/bin/bash -p\necho real-uv\n' > "$th/.local/bin/uv.original"
  chmod +x "$th/.local/bin/npm" "$th/.local/bin/uv" "$th/.local/bin/uv.original"
  printf 'source "$HOME/.config/safe/install-wrappers.zsh"\n# keep\n' > "$th/.zshrc"
  [[ "$with_list" != yes ]] || cp "$ROOT/share/tools.list" "$th/.local/bin/safe-tools.list"
}
u2940_digest() { ( cd "$1" && find . -mindepth 1 \( -type f -o -type l \) | LC_ALL=C sort | while IFS= read -r p; do if [[ -L "$p" ]]; then printf 'L %s -> %s\n' "$p" "$(readlink "$p")"; else printf 'F %s %s\n' "$p" "$(sha256sum "$p" | cut -d' ' -f1)"; fi; done | sha256sum | cut -d' ' -f1 ); }
u2940_run_form() { # <form> <copy> <target> <claude:0|1> <out> <err>
  local form="$1" ucopy="$2" th="$3" claude="$4" outf="$5" errf="$6" rc=0 sym
  local -a cenv=()
  [[ "$claude" != 1 ]] || cenv=(CLAUDECODE=1)
  case "$form" in
    ./uninstall.sh)
      ( cd "$ucopy" && env -i HOME="$th" PATH="/usr/bin:/bin" ${cenv[@]+"${cenv[@]}"} ./uninstall.sh --home-dir "$th" ) >"$outf" 2>"$errf" || rc=$?
      ;;
    bash_bare)
      ( cd "$ucopy" && env -i HOME="$th" PATH="/usr/bin:/bin" ${cenv[@]+"${cenv[@]}"} /usr/bin/bash uninstall.sh --home-dir "$th" ) >"$outf" 2>"$errf" || rc=$?
      ;;
    bash_dot)
      ( cd "$ucopy" && env -i HOME="$th" PATH="/usr/bin:/bin" ${cenv[@]+"${cenv[@]}"} /usr/bin/bash ./uninstall.sh --home-dir "$th" ) >"$outf" 2>"$errf" || rc=$?
      ;;
    bash_abs)
      ( cd "$U2940" && env -i HOME="$th" PATH="/usr/bin:/bin" ${cenv[@]+"${cenv[@]}"} /usr/bin/bash "$ucopy/uninstall.sh" --home-dir "$th" ) >"$outf" 2>"$errf" || rc=$?
      ;;
    symdir)
      sym="$U2940/symdir-link"; rm -f "$sym"; ln -s "$ucopy" "$sym"
      ( cd "$U2940" && env -i HOME="$th" PATH="/usr/bin:/bin" ${cenv[@]+"${cenv[@]}"} /usr/bin/bash "$sym/uninstall.sh" --home-dir "$th" ) >"$outf" 2>"$errf" || rc=$?
      ;;
    symfile)
      sym="$U2940/symfile-link"; rm -f "$sym"; ln -s "$ucopy/uninstall.sh" "$sym"
      ( cd "$U2940" && env -i HOME="$th" PATH="/usr/bin:/bin" ${cenv[@]+"${cenv[@]}"} /usr/bin/bash "$sym" --home-dir "$th" ) >"$outf" 2>"$errf" || rc=$?
      ;;
  esac
  printf '%s' "$rc"
}
u2940_bad=""
for _form in ./uninstall.sh bash_bare bash_dot bash_abs symdir symfile; do
  for _has_list in yes no; do
    for _farm_kind in all nosed nogrep; do
      _th="$U2940/th-${_form//[^a-zA-Z0-9]/_}-${_has_list}-${_farm_kind}"
      _uc="$U2940/uc-${_form//[^a-zA-Z0-9]/_}-${_has_list}-${_farm_kind}"
      u2940_mk_target "$_th" "$_has_list"
      safe_test_installer_copy "$ROOT" "$_uc" "$_th" || { fail "u2940 installer copy failed"; break 3; }
      sed -i "s#^SAFE_SYSTEM_PATH=/usr/bin:/bin\$#SAFE_SYSTEM_PATH=$U2940/farm-${_farm_kind}#" "$_uc/uninstall.sh"
      _before="$(u2940_digest "$_th")"
      _rc="$(u2940_run_form "$_form" "$_uc" "$_th" 0 "$U2940/out" "$U2940/err")"
      if [[ "$_farm_kind" == all ]]; then
        if [[ "$_rc" != 0 || -e "$_th/.local/bin/safe" || -e "$_th/.local/bin/npm" || -e "$_th/.local/bin/uv.original" || ! -e "$_th/.local/bin/uv" ]]; then
          u2940_bad+=" [$_form/$_has_list/all: rc=$_rc err=$(tail -n 1 "$U2940/err")]"
        fi
      else
        _want_tool="sed"; [[ "$_farm_kind" == nogrep ]] && _want_tool="grep"
        _after="$(u2940_digest "$_th")"
        _err_txt="$(cat "$U2940/err")"
        _err_one="$(tr '\n' ' ' < "$U2940/err")"
        if [[ "$_rc" == 0 || "$_after" != "$_before" || "$_err_txt" != *"missing system tools"*"$_want_tool"* || "$_err_txt" != *"nothing was removed"* ]]; then
          u2940_bad+=" [$_form/$_has_list/$_farm_kind: rc=$_rc changed=$([[ "$_after" == "$_before" ]] && echo no || echo YES) err=${_err_one:0:120}]"
        fi
        # Same refusal with CLAUDECODE=1 on the bare form and symlink form without installed list
        if [[ "$_has_list" == no && ( "$_form" == bash_bare || "$_form" == symfile ) ]]; then
          _rc_c="$(u2940_run_form "$_form" "$_uc" "$_th" 1 "$U2940/out-c" "$U2940/err-c")"
          if [[ "$_rc_c" != "$_rc" || "$(cat "$U2940/err-c")" != "$_err_txt" || "$(u2940_digest "$_th")" != "$_before" ]]; then
            u2940_bad+=" [$_form/$_farm_kind/CLAUDECODE: rc=$_rc_c vs $_rc]"
          fi
        fi
      fi
    done
  done
done
if [[ -z "$u2940_bad" ]]; then
  pass "uninstall.sh: start-tool check holds for every call form (./, bare, bash ./, abs, dir/file symlinks), with and without installed list, for missing sed and grep, with nothing removed and CLAUDECODE parity"
else
  fail "uninstall.sh call forms:$u2940_bad"
fi
# Objective 2: when no tools list is readable (neither beside the script nor installed), refuse before removing anything and name both checked lists.
u2940_nolist_bad=""
for _claude in 0 1; do
  _th="$U2940/th-nolist-$_claude"
  _uc="$U2940/uc-nolist-$_claude"
  u2940_mk_target "$_th" no
  safe_test_installer_copy "$ROOT" "$_uc" "$_th" || { fail "u2940 nolist copy failed"; break; }
  rm -f "$_uc/share/tools.list"
  _before="$(u2940_digest "$_th")"
  _rc="$(u2940_run_form bash_bare "$_uc" "$_th" "$_claude" "$U2940/out" "$U2940/err")"
  _after="$(u2940_digest "$_th")"
  _nlines="$(grep -c . "$U2940/err" || true)"
  _line="$(cat "$U2940/err")"
  _line_one="$(tr '\n' ' ' < "$U2940/err")"
  if [[ "$_rc" == 0 || "$_after" != "$_before" || "$_nlines" != 1 || "$_line" != *"./share/tools.list"* || "$_line" != *"$_th/.local/bin/safe-tools.list"* || "$_line" != *"nothing was removed"* ]]; then
    u2940_nolist_bad+=" [nolist claude=$_claude: rc=$_rc lines=$_nlines changed=$([[ "$_after" == "$_before" ]] && echo no || echo YES) err=${_line_one:0:140}]"
  fi
done
# Also an empty tools list (zero start-tool rows) must refuse and remove nothing.
_th="$U2940/th-emptylist"; _uc="$U2940/uc-emptylist"
u2940_mk_target "$_th" no
safe_test_installer_copy "$ROOT" "$_uc" "$_th" || fail "u2940 emptylist copy failed"
: > "$_uc/share/tools.list"
_before="$(u2940_digest "$_th")"
_rc="$(u2940_run_form bash_bare "$_uc" "$_th" 0 "$U2940/out" "$U2940/err")"
_after="$(u2940_digest "$_th")"
_line="$(cat "$U2940/err")"
if [[ "$_rc" == 0 || "$_after" != "$_before" || "$_line" != *"nothing was removed"* ]]; then
  u2940_nolist_bad+=" [emptylist: rc=$_rc changed=$([[ "$_after" == "$_before" ]] && echo no || echo YES) err=${_line:0:140}]"
fi
if [[ -z "$u2940_nolist_bad" ]]; then
  pass "uninstall.sh: refuses on one line naming both checked lists (or empty list) before removing anything, with and without CLAUDECODE=1"
else
  fail "uninstall.sh missing/empty tools list:$u2940_nolist_bad"
fi

# Ticket 2950: the roots' own rules run realpath and dirname. With one of them missing, the installer and the uninstaller say the start-tool refusal and nothing else: no "command
# not found", no roots refusal decided on two empty answers; nothing is removed or written. The uninstaller also with only the installed list, and with --purge.
for _tool in realpath dirname; do
  mkdir -p "$U2940/farm-no$_tool"
  for _b in /usr/bin/*; do [[ "${_b##*/}" == "$_tool" ]] || ln -s "$_b" "$U2940/farm-no$_tool/${_b##*/}" 2>/dev/null || true; done
done
u2950_one_refusal() { # <err file> <prefix> <tool> <tail>: the one line of the refusal, the colour of its label apart
  local line; line="$(sed $'s/\033\\[[0-9;]*m//g' "$1")"
  [[ "$(grep -c . "$1")" == 1 && "$line" == "$2: missing system tools (safe looks for them only in $U2940/farm-no$3): $3 (coreutils"*"install the packages, then rerun; $4" ]]
}
u2950_bad=""
for _tool in realpath dirname; do
  for _has_list in yes no; do
    for _flag in "" --purge; do
      _th="$U2940/th-2950-$_tool-$_has_list$_flag"; _uc="$U2940/uc-2950"
      u2940_mk_target "$_th" "$_has_list"
      safe_test_installer_copy "$ROOT" "$_uc" "$_th" || { fail "u2950 installer copy failed"; break 3; }
      sed -i "s#^SAFE_SYSTEM_PATH=/usr/bin:/bin\$#SAFE_SYSTEM_PATH=$U2940/farm-no$_tool#" "$_uc/uninstall.sh" "$_uc/install.sh"
      _before="$(u2940_digest "$_th")"
      # the list beside the script on one half of the runs, the installed copy on the other
      [[ "$_has_list" == no ]] || rm -f "$_uc/share/tools.list"
      _rc=0; ( cd "$U2940" && env -i HOME="$_th" PATH="/usr/bin:/bin" /usr/bin/bash "$_uc/uninstall.sh" $_flag ) >"$U2940/out" 2>"$U2940/err" || _rc=$?
      if [[ "$_rc" != 1 || "$(u2940_digest "$_th")" != "$_before" ]] || ! u2950_one_refusal "$U2940/err" uninstall "$_tool" 'nothing was removed'; then
        u2950_bad+=" [uninstall $_tool/list=$_has_list/${_flag:-default}: rc=$_rc err=$(tr '\n' ' ' < "$U2940/err" | cut -c1-220)]"
      fi
      [[ "$_has_list" == no && -z "$_flag" ]] || continue
      _rc=0; ( cd "$U2940" && env -i HOME="$_th" PATH="/usr/bin:/bin" /usr/bin/bash "$_uc/install.sh" --wrappers ) >"$U2940/out" 2>"$U2940/err" || _rc=$?
      if [[ "$_rc" != 1 || "$(u2940_digest "$_th")" != "$_before" ]] || ! u2950_one_refusal "$U2940/err" install "$_tool" 'nothing was installed'; then
        u2950_bad+=" [install $_tool: rc=$_rc err=$(tr '\n' ' ' < "$U2940/err" | cut -c1-220)]"
      fi
    done
  done
done
if [[ -z "$u2950_bad" ]]; then pass "install.sh and uninstall.sh without realpath or without dirname: the start-tool refusal is the one line, before the roots are read, and nothing changes"
else fail "a missing tool of the roots' own rules:$u2950_bad"; fi

# a scanner's child never gets a PATH that starts with the caller's. A scanner that is a version manager's shim (here: a link to safe's own mise wrapper) resolves to the first `mise` on its PATH:
# a stub `mise` in the layout's system directory, and a planted one first on the caller's PATH. Over every scanner function of the auditor, and over `safe audit repo-audit`: the stub answers,
# the planted one never runs.
MPLANT="$TEST_ROOT/mplant"; MSTUB="$TEST_ROOT/mstub-sys"; MLINKS="$TEST_ROOT/mlinks"; mkdir -p "$MPLANT" "$MSTUB" "$MLINKS" "$TEST_ROOT/ophome-empty"
printf '#!/usr/bin/bash -p\nprintf "PLANTED-MISE as %%s\\n" "${0##*/}" >> %q\n' "$MARK/mise" > "$MPLANT/mise"; printf '#!/usr/bin/bash -p\nprintf "STUB-MISE\\n" >> %q\n' "$MARK/mise" > "$MSTUB/mise"; printf '#!/usr/bin/bash -p\nexit 0\n' > "$MPLANT/npm"; chmod +x "$MPLANT/mise" "$MSTUB/mise" "$MPLANT/npm"   # (the project's own npm, the caller's: a project audit needs one)
mkdir -p "$TEST_ROOT/scanproj"; printf '{"name":"scan-project","version":"1.0.0","lockfileVersion":3}\n' > "$TEST_ROOT/scanproj/package.json"
for t in grype osv-scanner syft pip-audit govulncheck cargo-audit; do ln -sf "$BIN/mise" "$MLINKS/$t"; done
# Discovery runs before the first scanner in the repo-audit probe.
# The installed core is a release and holds no port under test: the layouts then take a test build.
LAYOUT_CORE="$BIN/safe-core"
if [[ -n "${SAFE_TEST_PORT:-}" ]]; then safe_core_test_prepare "$ROOT" "$TEST_ROOT/layout-core" || exit 1; LAYOUT_CORE="$SAFE_TEST_CORE"; fi
ML="$(SAFE_TEST_CORE="$LAYOUT_CORE" safe_test_layout "$ROOT" "$TEST_ROOT/layout-mise" --tools-dir "$MSTUB" --probe-dir "$MLINKS" --operator-home "$TEST_ROOT/ophome-empty")"
for t in grype osv-scanner syft pip-audit govulncheck cargo-audit; do
  : > "$MARK/mise"
  ( cd "$TEST_ROOT" && env -i HOME="$INST" PATH="$MPLANT:/usr/bin:/bin" LANG=C SAFE_TEST_AUDIT="$ML.front/safe-audit" SAFE_TEST_TOOL="$t" /usr/bin/bash --norc --noprofile -p -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; "$SAFE_TEST_TOOL" --version' </dev/null >/dev/null 2>&1 ) || true
  if grep -q 'STUB-MISE' "$MARK/mise" && ! grep -q PLANTED "$MARK/mise"; then pass "scanner $t (a link to safe's mise wrapper): the stub mise answered, the planted one first on the caller's PATH never ran"
  else fail "scanner $t: mise that ran: $(sort -u "$MARK/mise" | paste -sd' ')"; fi
done
: > "$MARK/mise"
( cd "$TEST_ROOT" && env -i HOME="$INST" PATH="$MPLANT:/usr/bin:/bin" LANG=C SAFE_AUDIT_CONFIG_DIR="$TEST_ROOT/mise-cfg" SAFE_AUDIT_DATA_DIR="$TEST_ROOT/mise-data" /usr/bin/bash --norc --noprofile -p "$ML.front/safe-audit" repo-audit "$TEST_ROOT/scanproj" </dev/null >"$TEST_ROOT/mise-ra.out" 2>&1 ) || true
if grep -q 'STUB-MISE' "$MARK/mise" && ! grep -q PLANTED "$MARK/mise"; then pass "safe audit repo-audit with the scanners behind safe's mise wrapper: the stub answered, the planted mise never ran"
else fail "repo-audit: mise that ran: $(sort -u "$MARK/mise" | paste -sd' '); $(tail -n 4 "$TEST_ROOT/mise-ra.out" | cut -c1-200)"; fi

# safe-run's own scanner lookup (it cannot be sourced: its probe-directory block and its function are evaluated as laid out in the copy): a scanner under a HOME the caller names, one in the
# directory the old variable named and one under the operator's home: the operator's is the answer, whatever HOME and the environment hold.
SRHOME="$TEST_ROOT/sr-op"; SRCALLER="$TEST_ROOT/sr-caller"; SRVAR="$TEST_ROOT/sr-var"; mkdir -p "$SRHOME/.local/bin" "$SRCALLER/.local/bin" "$SRVAR" "$TEST_ROOT/sr-cfg"
for d in "$SRHOME/.local/bin" "$SRCALLER/.local/bin" "$SRVAR"; do printf '#!/usr/bin/bash -p\nexit 0\n' > "$d/syft"; chmod +x "$d/syft"; done
SRL="$(safe_test_layout "$ROOT" "$TEST_ROOT/layout-srun" --operator-home "$SRHOME")"
sr_found="$(env -i HOME="$SRCALLER" PATH=/usr/bin:/bin SAFE_AUDIT_SCANNER_DIR="$SRVAR" SAFE_AUDIT_CONFIG_DIR="$TEST_ROOT/sr-cfg" /usr/bin/bash -c '
  SAFE_ROOT_HOME="$2"
  eval "$(sed -n "/^SAFE_OPERATOR_HOME=/p; /^TOOL_PROBE_DIRS=(/,/^)/p; /^safe_run_scanner() {/,/^}/p" "$1")"
  safe_run_scanner syft' _ "$SRL/safe-run" "$(safe_test_root "$SRL" home)" 2>&1)" || true
[[ "$sr_found" == "$SRHOME/.local/bin/syft" ]] && pass "safe-run's scanner lookup: the operator's own directory answers, not a HOME the caller names and not a directory the environment names" || fail "safe-run's scanner lookup answered '$sr_found'"

# and through the runner itself: `run_sandbox` (a fake podman in the layout's tools directory), whose post-sandbox audit executes the scanner it resolves. A scanner under the HOME the caller names, one in the
# old variable's directory and the operator's own, each recording its run: only the operator's runs.
SRPOD="$TEST_ROOT/sr-podman"; mkdir -p "$SRPOD" "$TEST_ROOT/sr-cfg2"; : > "$MARK/srun"
printf '#!/usr/bin/bash -p\ncase "$1" in image|rm|start) exit 0 ;; create) printf "container1234567890\\n" ;; esac\n' > "$SRPOD/podman"; chmod +x "$SRPOD/podman"
for t in syft grype; do
  for d in "$SRCALLER/.local/bin" "$SRVAR"; do printf '#!/usr/bin/bash -p\nprintf "PLANTED-%s\\n" >> %q\nprintf "{\\"matches\\":[]}\\n"\n' "$t" "$MARK/srun" > "$d/$t"; chmod +x "$d/$t"; done
  printf '#!/usr/bin/bash -p\nprintf "OPERATOR-%s\\n" >> %q\nprintf "{\\"matches\\":[]}\\n"\n' "$t" "$MARK/srun" > "$SRHOME/.local/bin/$t"; chmod +x "$SRHOME/.local/bin/$t"
done
SRL2="$(safe_test_layout "$ROOT" "$TEST_ROOT/layout-srun2" --tools-dir "$SRPOD" --operator-home "$SRHOME")"
( cd "$TEST_ROOT" && env -i HOME="$SRCALLER" PATH=/usr/bin:/bin SAFE_AUDIT_SCANNER_DIR="$SRVAR" SAFE_RUN_CONFIG_DIR="$TEST_ROOT/sr-cfg2/run" SAFE_RUN_DATA_DIR="$TEST_ROOT/sr-cfg2/data" SAFE_AUDIT_CONFIG_DIR="$TEST_ROOT/sr-cfg2/audit" SAFE_TEST_RUN="$SRL2/safe-run" /usr/bin/bash -c '
  set -- version; source "$SAFE_TEST_RUN" >/dev/null; ensure_dirs; RUNNER_KIND=npm; PKG_NAME=podpkg; PKG_VERSION=1.0.0; run_sandbox podpkg 1.0.0' safe-run </dev/null >"$TEST_ROOT/srun.out" 2>&1 ) || true
if grep -q 'OPERATOR-syft' "$MARK/srun" && ! grep -q PLANTED "$MARK/srun"; then pass "a sandboxed run (run_sandbox): the post-sandbox audit ran the operator's scanner and none of a caller-named HOME's or of the old variable's directory"
else fail "run_sandbox: scanners that ran: $(sort -u "$MARK/srun" | paste -sd' '); $(tail -n 3 "$TEST_ROOT/srun.out")"; fi

# SAFE_AUDIT_SCANNER_DIR selected nothing from the environment any more (ticket 1682, B1): a directory of fake scanners (grype, osv-scanner, syft, socket) and fake plain tools
# (timeout, jq, sed, curl), each recording its run, named by the variable, over a project install, a package install, `safe audit repo-audit` and a run. The result is the same
# as without the variable, and none of them ran.
ENVDIR="$TEST_ROOT/envdir"; mkdir -p "$ENVDIR" "$TEST_ROOT/scanproj" "$TEST_ROOT/ophome-empty"
for n in grype osv-scanner syft socket timeout jq sed curl; do printf '#!/usr/bin/bash -p\nprintf "%%s\\n" %q >> %q\nexit 0\n' "$n" "$MARK/envdir" > "$ENVDIR/$n"; chmod +x "$ENVDIR/$n"; done
printf '{"name":"scan-project","version":"1.0.0","lockfileVersion":3}\n' > "$TEST_ROOT/scanproj/package.json"
printf '{"name":"scan-project","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"scan-project","version":"1.0.0"}}}\n' > "$TEST_ROOT/scanproj/package-lock.json"
envdir_case() { # <label> <command...>: the same exit status and the same last stderr line with the variable as without it; nothing in the directory ran
  local label="$1"; shift; local rc_a rc_b last_a last_b
  : > "$MARK/envdir"
  rc_a="$(cd "$TEST_ROOT/scanproj" && gated "$@")"; last_a="$(tail -n 1 "$TEST_ROOT/err")"
  rc_b="$(cd "$TEST_ROOT/scanproj" && SAFE_AUDIT_SCANNER_DIR="$ENVDIR" gated "$@")"; last_b="$(tail -n 1 "$TEST_ROOT/err")"
  if [[ "$rc_a" == "$rc_b" && "$last_a" == "$last_b" && ! -s "$MARK/envdir" ]]; then pass "$label: SAFE_AUDIT_SCANNER_DIR changes nothing (exit $rc_b) and no program of the directory ran"
  else fail "$label: without the variable exit $rc_a, with it $rc_b; ran: $(sort -u "$MARK/envdir" | paste -sd' '); last line was '${last_a:0:90}', is '${last_b:0:90}'"; fi
}
gated() { # as above, with the environment of the caller carried through env -i (the variable is part of it)
  local rc=0
  : > "$TEST_ROOT/delegated"; : > "$MARK/ran"
  ( cd "${GATED_CWD:-$TEST_ROOT}" && env -i HOME="$INST" PATH="$CALLER_PATH" LANG=C TMPDIR="$TEST_ROOT" ${SAFE_AUDIT_SCANNER_DIR:+SAFE_AUDIT_SCANNER_DIR="$SAFE_AUDIT_SCANNER_DIR"} "$@" </dev/null >"$TEST_ROOT/out" 2>"$TEST_ROOT/err" ) || rc=$?
  printf '%s' "$rc"
}
GATED_CWD="$TEST_ROOT/scanproj"
# An installed program reads the passwd entry's home for its scanner directories, which on this machine is the operator's real home: every route here that can reach a scan, a detection or `socket`
# run on the installed files laid out beside an empty operator's home (safe_test_layout, with the refusing curl): the machine's own scanners and `socket` are never reached.
ELAY="$(SAFE_TEST_CORE="$LAYOUT_CORE" safe_test_layout "$ROOT" "$TEST_ROOT/layout-envdir" --tools-dir "$TEST_ROOT/netdeny" --operator-home "$TEST_ROOT/ophome-empty")"
envdir_case "a project install (npm install of a project with no dependency)" "$ELAY.front/safe" gate npm -- install
envdir_case "a package install (npm install -g of a package the blocklist does not hold)" "$ELAY.front/safe" gate npm -- install -g cleanpkg@1.0.0
envdir_case "safe audit repo-audit" "$ELAY.front/safe" audit repo-audit "$TEST_ROOT/scanproj"
mkdir -p "$TEST_ROOT/runlinks"; ln -sf "$ELAY.front/safe-run" "$TEST_ROOT/runlinks/npx"
envdir_case "a run (npx of a package the blocklist does not hold)" "$TEST_ROOT/runlinks/npx" cleanpkg@1.0.0
unset GATED_CWD

# a scanner only on the caller's PATH is not found by a scan and is named
mkdir -p "$TEST_ROOT/onpath"
printf '#!/usr/bin/env bash\nprintf "scanner-ran\\n" >> %q\nprintf "{\\"results\\":[]}\\n"\n' "$MARK/scanner" > "$TEST_ROOT/onpath/osv-scanner"; chmod +x "$TEST_ROOT/onpath/osv-scanner"
# (a layout whose operator's home is an empty directory: an installed program reads the passwd entry, which on a machine of the fleet holds scanners of its own)
. "$ROOT/tests/lib/safe-core.sh"; mkdir -p "$TEST_ROOT/ophome-empty"
UNREC="$(SAFE_TEST_CORE="$LAYOUT_CORE" safe_test_layout "$ROOT" "$TEST_ROOT/layout-unrec" --operator-home "$TEST_ROOT/ophome-empty")"
doc="$(env -i HOME="$INST" PATH="$TEST_ROOT/onpath:$CALLER_PATH" LANG=C "$UNREC.front/safe" doctor --json)"
jq -e '(.tools.unrecorded_on_caller_path | index("osv-scanner")) and ([.tools.tools[] | select(.name == "osv-scanner")][0] | .present == false)' <<<"$doc" >/dev/null && pass "a scanner only on the caller's PATH is not found, and doctor names it" || fail "unrecorded scanner: $(jq -c '.tools.unrecorded_on_caller_path' <<<"$doc")"
status_out="$(env -i HOME="$INST" PATH="$TEST_ROOT/onpath:$CALLER_PATH" LANG=C "$UNREC.front/safe" status 2>&1)"
grep -q 'NOT found by a scan: osv-scanner' <<<"$status_out" && pass "safe status names it too" || fail "safe status does not name the unrecorded scanner"
[[ ! -e "$MARK/scanner" ]] && pass "and the scanner on the caller's PATH never ran" || fail "the scanner on the caller's PATH ran"

# ---- 3. the refusal, the installer's check, the floor -------------------------------------------------------------------------------------------
# a copy of the installation whose system directory lacks one plain tool: the refusal names the tool, the directory and the package
NOTIME="$TEST_ROOT/notimeout-sys"; mkdir -p "$NOTIME"
for b in /usr/bin/*; do ln -s "$b" "$NOTIME/$(basename "$b")" 2>/dev/null || true; done
rm -f "$NOTIME/timeout"
COPY="$TEST_ROOT/copy"; mkdir -p "$COPY"; cp "$BIN"/safe "$BIN"/safe-audit "$BIN"/safe-run "$BIN"/safe-core "$BIN"/safe-gate-lib.sh "$BIN"/safe-agent-contract.json "$BIN"/safe-tools.list "$COPY/"; cp "$BIN/safe-roots" "$COPY/safe-roots"; sed -i "s#^bin=.*#bin=$COPY#" "$COPY/safe-roots"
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

# the wrapper lines of `status` and `doctor` resolve each wrapper on the CALLER's PATH (where the operator's own bin directory is, not in /usr/bin:/bin): a healthy installation is
# reported healthy. (A plain `command -v` inside the program looks in the gate's own PATH and reports every wrapper missing.)
out="$(cd "$TEST_ROOT" && env -i HOME="$INST" PATH="$BIN:/usr/bin:/bin" LANG=C "$BIN/safe" status 2>/dev/null)" || true
if grep -qE '^wrappers: +ok \(12/12 installed in ' <<<"$out"; then pass "status: every wrapper of a healthy installation is reported installed (12/12)"; else fail "status wrappers line: $(grep '^wrappers' <<<"$out")"; fi
out="$(cd "$TEST_ROOT" && env -i HOME="$INST" PATH="$BIN:/usr/bin:/bin" LANG=C "$BIN/safe" doctor --json 2>/dev/null)" || true
if jq -e '.environment.install_wrappers.gate_wrappers_healthy == true and ([.environment.install_wrappers.gate_wrappers[]] | length == 12 and all(. == "installed"))' <<<"$out" >/dev/null 2>&1; then pass "doctor --json: the twelve wrappers of a healthy installation are all 'installed'"; else fail "doctor --json wrappers: $(jq -c '.environment.install_wrappers.gate_wrappers // .' <<<"$out" 2>/dev/null | head -c 300)"; fi

# the commands that REPORT work with one plain tool missing, and say which; where the missing tool is the one they cannot be made without (jq builds them) they refuse with the
# missing-tool line and print nothing (never half a report). Each of the six reporting commands, for tools of different kinds.
report_missing_case() { # <tool> <works|refuses> <package text>
  local tool="$1" expect="$2" pkg="$3" sys="$TEST_ROOT/report-$1-sys" cmd out_rc nerr
  mkdir -p "$sys"; for b in /usr/bin/*; do ln -s "$b" "$sys/$(basename "$b")" 2>/dev/null || true; done; rm -f "$sys/$tool"
  for prog in safe safe-audit safe-run; do sed -i "s#^SAFE_SYSTEM_PATH=.*\$#SAFE_SYSTEM_PATH=$sys#" "$COPY/$prog"; done
  for cmd in "--version" "status" "doctor" "doctor --json" "audit tools-report" "audit tools-report --json"; do
    out_rc=0; ( set +e; cd "$TEST_ROOT" && env -i HOME="$INST" PATH="$CALLER_PATH" LANG=C "$COPY/safe" $cmd </dev/null >"$TEST_ROOT/out" 2>"$TEST_ROOT/err" ) || out_rc=$?
    nerr="$(grep -c . "$TEST_ROOT/err" || true)"
    if [[ "$expect" == refuses ]]; then
      if [[ "$out_rc" == 100 && ! -s "$TEST_ROOT/out" && "$nerr" == 1 && "$(cat "$TEST_ROOT/err")" == "safe: BLOCKED — $tool is missing: safe looks for its tools only in $sys; install $pkg, then retry; details: safe doctor" ]]; then
        pass "safe $cmd without $tool: the one-line missing-tool refusal, exit 100, nothing on stdout"
      else fail "safe $cmd without $tool: exit $out_rc, stdout $(wc -c < "$TEST_ROOT/out") bytes, stderr: $(head -c 300 "$TEST_ROOT/err")"; fi
    else
      local ok=1
      [[ "$out_rc" == 0 && -s "$TEST_ROOT/out" ]] || ok=0
      grep -q "safe: note — 1 plain tool(s) missing from $sys: $tool ($pkg);" "$TEST_ROOT/err" || ok=0
      ! grep -q 'BLOCKED' "$TEST_ROOT/err" || ok=0
      case "$cmd" in
        "doctor --json") jq -e --arg t "$tool" '[.tools.tools[] | select(.name == $t)][0] | .present == false' "$TEST_ROOT/out" >/dev/null 2>&1 || ok=0 ;;
        "audit tools-report --json") jq -e --arg t "$tool" '[.tools[] | select(.name == $t)][0] | .present == false' "$TEST_ROOT/out" >/dev/null 2>&1 || ok=0 ;;
      esac
      (( ok )) && pass "safe $cmd without $tool: the whole report, exit 0, and the note names $tool" || fail "safe $cmd without $tool: exit $out_rc, stdout $(wc -l < "$TEST_ROOT/out") lines, stderr: $(head -c 300 "$TEST_ROOT/err")"
    fi
  done
}
report_missing_case tr works coreutils
report_missing_case timeout works coreutils
report_missing_case curl works curl
report_missing_case jq refuses jq
# EVERY row needed at start, removed in turn from a layout's own system directory (a symlink farm of /usr/bin; the real directories are never touched): the six reporting commands, a bare
# `safe audit`, both audit version spellings on both entry points, `safe-run --version` and one gated install, each classified. A report is a full one (exit 0, output); a refusal is the decided single line, exit 100, and
# not one byte of output before it; nothing else is allowed: never 127, never half an output, never a diagnosis that is false. The list says which rows the reports cannot be made without
# (the `report` column); `readlink`, which locates the program's own siblings, is refused by the hard-wired line.
SWEEP="$TEST_ROOT/sweep"; mkdir -p "$SWEEP/farm" "$SWEEP/ophome"
for b in /usr/bin/*; do ln -s "$b" "$SWEEP/farm/${b##*/}" 2>/dev/null || true; done
SWL="$(SAFE_TEST_CORE="$LAYOUT_CORE" safe_test_layout "$ROOT" "$SWEEP/lay" --system-path "$SWEEP/farm" --operator-home "$SWEEP/ophome")"
sweep_bad=""; sweep_n=0
while IFS=$'\t' read -r n c p pd w nb rep; do
  [[ "$c" == plain && "$w" == start ]] || continue
  rm -f "$SWEEP/farm/$n"
  for cmd in "safe --version" "safe status" "safe doctor" "safe doctor --json" "safe audit tools-report" "safe audit tools-report --json" "safe audit" "safe audit -v" "safe audit --version" "safe-run --version" "safe-audit -v" "safe-audit --version" "safe gate npm -- install -g blockme"; do
    set -- $cmd; prog="$1"; shift
    out_rc=0; ( set +e; cd "$SWEEP" && env -i HOME="$INST" PATH=/usr/bin:/bin LANG=C "$SWL/$prog" "$@" </dev/null >"$SWEEP/out" 2>"$SWEEP/err" ) || out_rc=$?
    mapfile -t errlines < "$SWEEP/err"; last=""; (( ${#errlines[@]} )) && last="${errlines[${#errlines[@]}-1]}"
    refusal=0; [[ "$out_rc" == 100 && ! -s "$SWEEP/out" && "${#errlines[@]}" == 1 && "$last" == "safe: BLOCKED — $n is missing: "* ]] && refusal=1
    report=0; [[ "$out_rc" == 0 && -s "$SWEEP/out" ]] && report=1
    sweep_n=$((sweep_n + 1))
    if [[ " ${SAFE_TEST_PORT:-} " == *" $prog "* ]]; then
      # a compiled program starts without these tools: a Bash program behind it may miss one, and its refusal stands on the last line, a gated install never goes through
      if [[ "$out_rc" == 100 && "$last" == "safe: BLOCKED"* ]] || { (( report )) && [[ "$cmd" != "safe gate"* ]]; }; then :; else sweep_bad+=" [$n: $cmd: neither a refusal nor a full report: exit $out_rc: $last]"; fi
    elif [[ "$prog" == safe-run || "$prog" == safe-audit || "$cmd" == "safe gate"* || "$rep" == needs || "$n" == readlink ]]; then
      # a program run on its own has no note to print, and a gated install, a row the reports need and readlink refuse
      if [[ "$cmd" == "safe gate"* || "$rep" == needs || "$n" == readlink ]]; then (( refusal )) || sweep_bad+=" [$n: $cmd: not the refusal: exit $out_rc, $(wc -c < "$SWEEP/out") bytes, ${#errlines[@]} stderr lines]"
      else (( report )) || sweep_bad+=" [$n: $cmd: not a full report although the list does not say it needs $n: exit $out_rc]"; fi
    else
      (( report )) || sweep_bad+=" [$n: $cmd: not a full report although the list does not say it needs $n: exit $out_rc, $(wc -c < "$SWEEP/out") bytes, ${#errlines[@]} stderr lines]"
    fi
  done
  ln -s "/usr/bin/$n" "$SWEEP/farm/$n"
done < "$ROOT/share/tools.list"
[[ -z "$sweep_bad" && "$sweep_n" -ge 250 ]] && pass "every row needed at start, missing in turn ($sweep_n runs of the reporting commands and a gated install): a full report, or the one-line refusal with no output; never 127, never half an output" || fail "the missing-tool sweep:$sweep_bad (runs: $sweep_n)"

# a missing tool in the EXIT trap of a run that succeeded does not replace its result with a refusal (ps and sleep serve the cleanup only)
for t in ps sleep; do
  sys="$TEST_ROOT/exit-$t-sys"; mkdir -p "$sys"; for b in /usr/bin/*; do ln -s "$b" "$sys/$(basename "$b")" 2>/dev/null || true; done; rm -f "$sys/$t"
  for prog in safe safe-audit safe-run; do sed -i "s#^SAFE_SYSTEM_PATH=.*\$#SAFE_SYSTEM_PATH=$sys#" "$COPY/$prog"; done
  rc=0; ( set +e; cd "$TEST_ROOT" && env -i HOME="$INST" PATH="$CALLER_PATH" LANG=C "$COPY/safe-audit" status </dev/null >"$TEST_ROOT/out" 2>"$TEST_ROOT/err" ) || rc=$?
  [[ "$rc" == 0 && -s "$TEST_ROOT/out" ]] && ! grep -q BLOCKED "$TEST_ROOT/err" && pass "safe-audit status without $t: the run's own result stands (the exit cleanup is best effort)" || fail "safe-audit status without $t: exit $rc: $(head -c 300 "$TEST_ROOT/err")"
done
# the state that decides this is the gate's own: a caller's value of the old name or of the new one changes nothing
for prog in safe safe-audit safe-run; do sed -i "s#^SAFE_SYSTEM_PATH=.*\$#SAFE_SYSTEM_PATH=$NOTIME#" "$COPY/$prog"; done
rc=0; ( set +e; cd "$TEST_ROOT" && env -i HOME="$INST" PATH="$CALLER_PATH" LANG=C SAFE_TOOLS_SOFT=1 SAFE_TOOLS_REPORT=1 "$COPY/safe" gate npm -- install -g blockme </dev/null >"$TEST_ROOT/out" 2>"$TEST_ROOT/err" ) || rc=$?
[[ "$rc" == 100 ]] && grep -q 'timeout is missing' "$TEST_ROOT/err" && pass "SAFE_TOOLS_SOFT and SAFE_TOOLS_REPORT in the caller's environment change nothing: the gated command still refuses 100 for the missing tool" || fail "SAFE_TOOLS_*: exit $rc: $(tail -n 2 "$TEST_ROOT/err")"

# install.sh checks the list before it installs anything
NOLIST="$TEST_ROOT/nolist-repo"; mkdir -p "$TEST_ROOT/inst-nolist"
safe_test_installer_copy "$ROOT" "$NOLIST" "$TEST_ROOT/inst-nolist" || exit 1
sed -i 's#^SAFE_SYSTEM_PATH=/usr/bin:/bin$#SAFE_SYSTEM_PATH=/nonexistent#' "$NOLIST/install.sh"
rc=0; ( cd "$NOLIST" && env -i HOME="$TEST_ROOT/inst-nolist" PATH="$GO_DIR:/usr/bin:/bin" bash install.sh --home-dir "$TEST_ROOT/inst-nolist" --run --audit --wrappers ) >"$TEST_ROOT/nolist.log" 2>&1 || rc=$?
if (( rc != 0 )) && grep -q 'missing system tools (safe looks for them only in /nonexistent): jq (jq);' "$TEST_ROOT/nolist.log" && grep -q 'nothing was installed' "$TEST_ROOT/nolist.log" && [[ ! -e "$TEST_ROOT/inst-nolist/.local/bin/safe" ]]; then pass "install.sh with plain tools missing refuses before installing, naming each tool and its package"; else fail "install.sh missing tools: rc=$rc; $(tail -n 2 "$TEST_ROOT/nolist.log")"; fi
rm -rf "$NOLIST"
# a row a FEATURE needs is a warning at install, not a refusal; a row the gate cannot start without is the refusal. A made-up tool in each position (the list is the copy's own).
for kind in use start; do
  NOFEAT="$TEST_ROOT/nofeat-$kind"; mkdir -p "$TEST_ROOT/inst-nofeat-$kind"
  safe_test_installer_copy "$ROOT" "$NOFEAT" "$TEST_ROOT/inst-nofeat-$kind" || exit 1
  printf 'nosuch-%s-tool\tplain\tnosuch-pkg\tnosuch-pkg-debian\t%s\ta made-up feature\t-\n' "$kind" "$kind" >> "$NOFEAT/share/tools.list"
  rc=0; ( cd "$NOFEAT" && env -i HOME="$TEST_ROOT/inst-nofeat-$kind" PATH="$GO_DIR:/usr/bin:/bin" bash install.sh --home-dir "$TEST_ROOT/inst-nofeat-$kind" --run --audit --wrappers ) >"$TEST_ROOT/nofeat-$kind.log" 2>&1 || rc=$?
  if [[ "$kind" == use ]]; then
    if (( rc == 0 )) && grep -q 'missing system tools that a feature needs (safe looks for them only in /usr/bin and /bin): nosuch-use-tool (nosuch-pkg (Debian: nosuch-pkg-debian)) for a made-up feature;' "$TEST_ROOT/nofeat-$kind.log" && [[ -x "$TEST_ROOT/inst-nofeat-$kind/.local/bin/safe" ]]; then pass "install.sh: a missing tool that a feature needs is a warning naming the feature and both packages, and the install goes on"; else fail "install.sh with a missing 'use' tool: rc=$rc: $(tail -n 3 "$TEST_ROOT/nofeat-$kind.log")"; fi
  else
    if (( rc != 0 )) && grep -q 'missing system tools (safe looks for them only in /usr/bin and /bin): nosuch-start-tool (nosuch-pkg (Debian: nosuch-pkg-debian));' "$TEST_ROOT/nofeat-$kind.log" && [[ ! -e "$TEST_ROOT/inst-nofeat-$kind/.local/bin/safe" ]]; then pass "install.sh: a missing tool the gate cannot start without is the refusal, naming both packages, and nothing is installed"; else fail "install.sh with a missing 'start' tool: rc=$rc: $(tail -n 3 "$TEST_ROOT/nofeat-$kind.log")"; fi
  fi
  rm -rf "$NOFEAT"
done
# ticket 2940 (objective 3): install.sh bare form (`bash install.sh`) resolves its checkout directory and share/tools.list cleanly.
IBARE="$TEST_ROOT/inst-bare-copy"; IBHOME="$TEST_ROOT/inst-bare-home"; mkdir -p "$IBHOME"
safe_test_installer_copy "$ROOT" "$IBARE" "$IBHOME" || fail "install.sh bare copy"
rc=0; ( cd "$IBARE" && env -i HOME="$IBHOME" PATH="$GO_DIR:/usr/bin:/bin" /usr/bin/bash install.sh --print-record ) >"$TEST_ROOT/inst-bare-pr.out" 2>"$TEST_ROOT/inst-bare-pr.err" || rc=$?
if [[ "$rc" == 0 ]] && grep -qx "home=$IBHOME" "$TEST_ROOT/inst-bare-pr.out" && [[ ! -s "$TEST_ROOT/inst-bare-pr.err" ]]; then
  pass "install.sh bare form (--print-record): finds its own directory and prints the record"
else
  fail "install.sh bare --print-record: rc=$rc err=$(cat "$TEST_ROOT/inst-bare-pr.err")"
fi
printf 'nosuch-bare-start-tool\tplain\tnosuch-pkg\tnosuch-pkg-debian\tstart\tevery run\t-\n' >> "$IBARE/share/tools.list"
rc=0; ( cd "$IBARE" && env -i HOME="$IBHOME" PATH="$GO_DIR:/usr/bin:/bin" /usr/bin/bash install.sh --home-dir "$IBHOME" --wrappers ) >"$TEST_ROOT/inst-bare-miss.out" 2>"$TEST_ROOT/inst-bare-miss.err" || rc=$?
if (( rc != 0 )) && grep -q 'nosuch-bare-start-tool (nosuch-pkg (Debian: nosuch-pkg-debian));' "$TEST_ROOT/inst-bare-miss.err" && grep -q 'nothing was installed' "$TEST_ROOT/inst-bare-miss.err" && [[ ! -e "$IBHOME/.local/bin/safe" ]]; then
  pass "install.sh bare form: finds share/tools.list and refuses a missing start tool before installing anything"
else
  fail "install.sh bare missing start tool: rc=$rc err=$(tail -n 2 "$TEST_ROOT/inst-bare-miss.err")"
fi
rm -rf "$IBARE" "$IBHOME"
# Ticket 2950: install.sh started through a link to the script (absolute, relative, a link to a link) finds its checkout, as uninstall.sh does; and so does its --uninstall.
ILINK="$TEST_ROOT/inst-link-copy"; ILHOME="$TEST_ROOT/inst-link-home"; ILDIR="$TEST_ROOT/inst-link-dir"; mkdir -p "$ILHOME" "$ILDIR"
safe_test_installer_copy "$ROOT" "$ILINK" "$ILHOME" || fail "install.sh link copy"
ln -s "$ILINK/install.sh" "$ILDIR/abs"; ln -s ../inst-link-copy/install.sh "$ILDIR/rel"; ln -s rel "$ILDIR/chain"
for _l in abs rel chain; do
  rc=0; ( cd "$ILDIR" && env -i HOME="$ILHOME" PATH="$GO_DIR:/usr/bin:/bin" /usr/bin/bash "$_l" --print-record ) >"$TEST_ROOT/inst-link.out" 2>"$TEST_ROOT/inst-link.err" || rc=$?
  if [[ "$rc" == 0 && ! -s "$TEST_ROOT/inst-link.err" ]] && grep -qx "home=$ILHOME" "$TEST_ROOT/inst-link.out"; then pass "install.sh through a link to the script ($_l): finds share/tools.list of its checkout"
  else fail "install.sh through a link ($_l): rc=$rc err=$(tail -n 2 "$TEST_ROOT/inst-link.err")"; fi
done
rc=0; ( cd "$TEST_ROOT" && env -i HOME="$ILHOME" PATH="$GO_DIR:/usr/bin:/bin" "$ILDIR/chain" --wrappers ) >"$TEST_ROOT/inst-link.log" 2>&1 || rc=$?
if [[ "$rc" == 0 && -x "$ILHOME/.local/bin/safe" ]] && grep -qF '# safe-gate-wrapper v1 tool=npm' "$ILHOME/.local/bin/npm" && cmp -s "$ILHOME/.local/bin/safe-tools.list" "$ROOT/share/tools.list"; then pass "install.sh through a link to the script installs from its own checkout"
else fail "install through a link: rc=$rc $(tail -n 2 "$TEST_ROOT/inst-link.log")"; fi
rc=0; ( cd "$TEST_ROOT" && env -i HOME="$ILHOME" PATH="/usr/bin:/bin" "$ILDIR/abs" --uninstall ) >"$TEST_ROOT/inst-link.log" 2>&1 || rc=$?
if [[ "$rc" == 0 && ! -e "$ILHOME/.local/bin/safe" && ! -e "$ILHOME/.local/bin/npm" ]]; then pass "install.sh --uninstall through a link to the script runs the uninstaller of its own checkout"
else fail "install.sh --uninstall through a link: rc=$rc $(tail -n 2 "$TEST_ROOT/inst-link.log")"; fi
rm -rf "$ILINK" "$ILHOME" "$ILDIR"

# the deadlines: the real floor on the real installation
floor_case() { # <value> <expect line: yes|no>
  local out; out="$(env -i HOME="$INST" PATH="$CALLER_PATH" LANG=C SAFE_AUDIT_SOCKET_TIMEOUT="$1" "$BIN/safe" --version 2>&1 >/dev/null || true)"
  if [[ "$2" == yes && "$out" == "safe: SAFE_AUDIT_SOCKET_TIMEOUT=$1 is outside 5..99999 seconds; the default applies" ]]; then pass "deadline $1: the default applies and one line says so"
  elif [[ "$2" == below && "$out" == "safe: SAFE_AUDIT_SOCKET_TIMEOUT=$1 is below the 15 seconds safe uses when it is not set; a caller can lengthen a deadline, never shorten it: the default applies" ]]; then pass "deadline $1: under the default (15), the default applies and one line says so"
  elif [[ "$2" == no && -z "$out" ]]; then pass "deadline $1: accepted, silent"
  else fail "deadline $1: expected $2, stderr: $out"; fi
}
floor_case 4 yes; floor_case 0 yes; floor_case 5 below; floor_case 14 below; floor_case 15 no; floor_case 99999 no; floor_case 100000 yes; floor_case abc yes; floor_case -3 yes; floor_case 2.5 yes
floor_case "" no
# each program holds the floor ITSELF: `safe --version` runs all three, so the line above would pass with one of them lowered. `safe --help` starts no other program;
# safe-audit and safe-run are started directly, each with a variable of its own.
program_floor_case() { # <program> <argument> <variable> <value> <expect yes|no>
  local out; out="$(env -i HOME="$INST" PATH="$CALLER_PATH" LANG=C "$3=$4" "$BIN/$1" "$2" 2>&1 >/dev/null || true)"
  if [[ "$5" == yes && "$out" == "safe: $3=$4 is outside 5..99999 seconds; the default applies" ]]; then pass "$1 $2: $3=$4 gives the default and one line"
  elif [[ "$5" == below && "$out" == "safe: $3=$4 is below the "*" seconds safe uses when it is not set; a caller can lengthen a deadline, never shorten it: the default applies" ]]; then pass "$1 $2: $3=$4 is under the default: the default applies, one line"
  elif [[ "$5" == no && -z "$out" ]]; then pass "$1 $2: $3=$4 accepted, silent"
  else fail "$1 $2: $3=$4 expected $5, stderr: $out"; fi
}
for v in 4 0; do
  program_floor_case safe --help SAFE_AUDIT_SOCKET_TIMEOUT "$v" yes
  program_floor_case safe-audit --version SAFE_AUDIT_SOCKET_TIMEOUT "$v" yes
  program_floor_case safe-run --version SAFE_RUN_PREFLIGHT_TIMEOUT "$v" yes
done
program_floor_case safe --help SAFE_AUDIT_SOCKET_TIMEOUT 5 below
program_floor_case safe-audit --version SAFE_AUDIT_SOCKET_TIMEOUT 5 below
program_floor_case safe-run --version SAFE_RUN_PREFLIGHT_TIMEOUT 5 below
program_floor_case safe --help SAFE_AUDIT_SOCKET_TIMEOUT 15 no
program_floor_case safe-audit --version SAFE_AUDIT_SOCKET_TIMEOUT 15 no
program_floor_case safe-run --version SAFE_RUN_PREFLIGHT_TIMEOUT 90 no
# a layout can lower the floor, and only a layout
. "$ROOT/tests/lib/safe-core.sh"
LOW="$(safe_test_layout "$ROOT" "$TEST_ROOT/layout-low" --floor 1)"
out="$(env -i HOME="$INST" PATH="$CALLER_PATH" LANG=C SAFE_AUDIT_SOCKET_TIMEOUT=1 "$LOW/safe" --version 2>&1 >/dev/null || true)"
[[ -z "$out" ]] && pass "safe_test_layout --floor 1: the copy accepts 1; the installation above did not" || fail "layout --floor: $out"
# the adapter's deadline (milliseconds)
if node="$(real_node 2>/dev/null)"; then
  printf 'const m = await import(process.argv[2]); console.log("loaded");\n' > "$TEST_ROOT/load.mjs"
  adapter_deadline() { # <value> <expect: line|silent>
    local out; out="$(env -i HOME="$INST" PATH=/usr/bin:/bin SAFE_SCANNER_TIMEOUT_MS="$1" "$node" "$TEST_ROOT/load.mjs" "$BIN/safe-scanner.mjs" 2>&1 || true)"
    if [[ "$2" == line && "$out" == *"safe: SAFE_SCANNER_TIMEOUT_MS=$1 is outside 5000..25000 milliseconds; the default applies"* ]]; then pass "the adapter: $1 ms is outside 5000..25000, the default applies, one line"
    elif [[ "$2" == silent && "$out" == loaded ]]; then pass "the adapter: $1 ms is accepted, silent"
    else fail "adapter deadline $1 ($2): $out"; fi
  }
  adapter_deadline 3 line; adapter_deadline 500 line; adapter_deadline 4999 line; adapter_deadline 5000 silent; adapter_deadline 25000 silent; adapter_deadline 30000 line; adapter_deadline 99999 line
elif [[ "${SAFE_TEST_STRICT:-}" == 1 ]]; then fail "no node and SAFE_TEST_STRICT=1: the adapter's deadline is not held"
else pass "the adapter's deadline (SKIPPED: no node)"; fi

# (the library's two shell hops are driven by tests/contract/gate_interpreter.sh, section 4, under every vector)

# ---- 4. the caller's PATH preserves trailing newlines everywhere (ticket 2917) ------------------------------------------------------------------
# Every reader of the caller's PATH (built PATH for a started program; lookup on the caller's PATH) receives the exact bytes of
# the caller's PATH: a directory named by a trailing newline (or two) never loses its newline and turns into an empty entry (CWD).
# Controls (trailing colon, empty PATH, unset PATH) behave identically to the base. Terminal cases hold with and without CLAUDECODE=1.
NL_ROOT="$TEST_ROOT/nl-path"
NL_CWD="$NL_ROOT/cwd"
NL_OTHER="$NL_ROOT/other"
NL_EMPTY="$NL_ROOT/empty"
NL_ABSNL="$NL_ROOT/absnl/"$'\n'
NL_OPHOME="$NL_ROOT/ophome"
NL_PROBE="$NL_ROOT/probe"
mkdir -p "$NL_CWD" "$NL_CWD/"$'\n' "$NL_CWD/"$'\n\n' "$NL_OTHER" "$NL_EMPTY" "$NL_ABSNL" "$NL_OPHOME" "$NL_PROBE"

# Logging fake programs in CWD (must neither be found nor started when PATH ends in a newline-named directory)
for _t in npm npx mise osv-scanner pip-audit cargo go; do
  cat > "$NL_CWD/$_t" <<'FAKE'
#!/usr/bin/bash
printf 'CWD_FAKE %s\n' "${0##*/}" >> "${0%/*}/cwd-ran.log"
exit 0
FAKE
  chmod +x "$NL_CWD/$_t"
done
# Decoy tools in the parent of NL_ABSNL and real tools inside NL_ABSNL (catching any truncation at '\n', including read -a)
for _t in npm mise go; do
  cat > "$NL_ROOT/absnl/$_t" <<'FAKE'
#!/usr/bin/bash
printf 'DECOY %s\n' "${0##*/}" >> "${0%/*}/decoy-ran.log"
exit 0
FAKE
  chmod +x "$NL_ROOT/absnl/$_t"
  cat > "$NL_ABSNL/$_t" <<'FAKE'
#!/usr/bin/bash
printf '%q\n' "$PATH"
FAKE
  chmod +x "$NL_ABSNL/$_t"
done

# Probed scanner and delegate stubs that record the exact PATH (printf %q) they received
cat > "$NL_PROBE/osv-scanner" <<'FAKE'
#!/usr/bin/bash
case "${1:-}" in --version|version) printf 'osv-scanner 1.0.0\n'; exit 0 ;; esac
printf '{"results":[]}\n'
FAKE
cat > "$NL_PROBE/syft" <<'FAKE'
#!/usr/bin/bash
case "${1:-}" in --version|version) printf 'syft 1.0.0\n'; exit 0 ;; esac
printf '{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}\n'
FAKE
cat > "$NL_PROBE/grype" <<'FAKE'
#!/usr/bin/bash
case "$*" in
  *"--version"*|version*) printf 'grype 1.0.0\n' ;;
  *"db status"*) printf '{"schemaVersion":"6","built":"2099-01-01T00:00:00Z","valid":true}\n' ;;
  *"db update"*) ;;
  *) printf '{"matches":[]}\n' ;;
esac
FAKE
cat > "$NL_PROBE/govulncheck" <<'FAKE'
#!/usr/bin/bash
printf '%q\n' "$PATH" >> "${0%/*}/govuln-path.log"
printf '{"config":{"protocol_version":"v1.0.0"}}\n'
FAKE
cat > "$NL_OTHER/npm" <<'FAKE'
#!/usr/bin/bash
printf '%q\n' "$PATH" >> "${0%/*}/npm-path.log"
printf '{}\n'
FAKE
chmod +x "$NL_PROBE/osv-scanner" "$NL_PROBE/syft" "$NL_PROBE/grype" "$NL_PROBE/govulncheck" "$NL_OTHER/npm"

# The real repo-audit below normalizes npm output before starting govulncheck.
# Use the core built by this suite's isolated install for both steps.
NL_LAY="$(SAFE_TEST_CORE="$LAYOUT_CORE" safe_test_layout "$ROOT" "$NL_ROOT/layout" --strict-env --probe-dir "$NL_PROBE" --roots-under "$NL_ROOT/roots" --operator-home "$NL_OPHOME")"

# 4a. Built PATH for a started program: exec_run_launch and dispatch_run
NL_RUNPROJ="$NL_ROOT/runproj"
mkdir -p "$NL_RUNPROJ/node_modules/.bin" "$NL_RUNPROJ/"$'\n' "$NL_RUNPROJ/"$'\n\n'
cat > "$NL_RUNPROJ/node_modules/.bin/mytool" <<'FAKE'
#!/usr/bin/bash
printf '%q\n' "$PATH"
FAKE
chmod +x "$NL_RUNPROJ/node_modules/.bin/mytool"
ln -sf "$NL_LAY/safe-run" "$NL_ROOT/npx"
for _tail in $'\n' $'\n\n'; do
  _gate="$NL_RUNPROJ/$_tail"
  cat > "$_gate/npm" <<'FAKE'
#!/usr/bin/bash
# safe-gate-wrapper v1 tool=npm
printf '%q\n' "$PATH"
FAKE
  chmod +x "$_gate/npm"
  _got="$(PATH="$_gate" "$NL_LAY/safe-run" --no-init npm --version 2>/dev/null)"
  [[ "$_got" == "$(printf '%q' "$_gate")" ]] && pass "safe-run gate PATH (${#_tail} trailing LF): lookup and delegate agree" \
    || fail "safe-run gate PATH (${#_tail} trailing LF): lookup or delegate lost bytes"
done
for _cc in "" "CLAUDECODE=1"; do
  _lbl="${_cc:-no-agent}"
  for _tail in $'\n' $'\n\n'; do
    _p="$NL_OTHER:$_tail"
    _want="$(printf '%q' "$NL_RUNPROJ/node_modules/.bin:$_p")"
    _got="$(cd "$NL_RUNPROJ" && env -i HOME="$NL_OPHOME" PATH="$_p" ${_cc:+"$_cc"} "$NL_ROOT/npx" mytool 2>/dev/null)"
    [[ "$_got" == "$_want" ]] && pass "safe-run local_bin PATH ($_lbl, ${#_tail} trailing LF): exact bytes preserved" \
      || fail "safe-run local_bin PATH ($_lbl, ${#_tail} trailing LF): got '$_got' want '$_want'"
  done
done
# Controls for bin/safe-run:1961 (trailing colon, empty PATH, unset PATH)
_got_c="$(cd "$NL_RUNPROJ" && env -i HOME="$NL_OPHOME" PATH="$NL_OTHER:" "$NL_ROOT/npx" mytool 2>/dev/null)"
_got_e="$(cd "$NL_RUNPROJ" && env -i HOME="$NL_OPHOME" PATH="" "$NL_ROOT/npx" mytool 2>/dev/null)"
_got_u="$(cd "$NL_RUNPROJ" && env -i HOME="$NL_OPHOME" "$NL_ROOT/npx" mytool 2>/dev/null)"
[[ "$_got_c" == "$(printf '%q' "$NL_RUNPROJ/node_modules/.bin:$NL_OTHER:")" \
   && "$_got_e" == "$(printf '%q' "$NL_RUNPROJ/node_modules/.bin:")" \
   && "$_got_u" == "$NL_RUNPROJ/node_modules/.bin:"* ]] \
  && pass "safe-run local_bin PATH controls (trailing colon, empty, unset): match base" \
  || fail "safe-run local_bin PATH controls: colon='$_got_c' empty='$_got_e' unset='$_got_u'"

# 4b. Built PATH for a started program: bin/safe-audit:1213 (probed scanner via govulncheck) and :1214 (delegate tool via npm) in real repo-audit
NL_AUDPROJ="$NL_ROOT/audproj"
mkdir -p "$NL_AUDPROJ" "$NL_AUDPROJ/"$'\n' "$NL_AUDPROJ/"$'\n\n'
printf '{"name":"nl-proj","version":"1.0.0"}\n' > "$NL_AUDPROJ/package.json"
printf '{"name":"nl-proj","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"nl-proj","version":"1.0.0"}}}\n' > "$NL_AUDPROJ/package-lock.json"
printf 'module example.test/nl\n\ngo 1.22\n' > "$NL_AUDPROJ/go.mod"
cp "$NL_CWD/npm" "$NL_AUDPROJ/npm"; cp "$NL_CWD/go" "$NL_AUDPROJ/go"
_probe_path="$NL_PROBE:$NL_OPHOME/.local/bin:$NL_OPHOME/.npm-global/bin:$NL_OPHOME/go/bin:$NL_OPHOME/.cargo/bin:$NL_OPHOME/.local/share/mise/shims"
# The PATH a scanner starts with. The compiled auditor gives it the usual places of a toolchain in place of the caller's PATH.
_probed_path() { local after="$1"; ! safe_test_ported safe-audit || after=":/usr/local/bin:/usr/local/go/bin"; printf '%q' "$_probe_path:/usr/bin:/bin$after"; }
for _cc in "" "CLAUDECODE=1"; do
  _lbl="${_cc:-no-agent}"
  for _tail in $'\n' $'\n\n'; do
    _p="$NL_OTHER:$_tail"
    : > "$NL_PROBE/govuln-path.log"; : > "$NL_OTHER/npm-path.log"; rm -f "$NL_AUDPROJ/cwd-ran.log"
    ( cd "$NL_AUDPROJ" && env -i HOME="$NL_OPHOME" PATH="$_p" ${_cc:+"$_cc"} "$NL_LAY/safe-audit" repo-audit . --deps-only --no-cache --allow-missing-tools --result-out "$NL_ROOT/ra.json" ) >/dev/null 2>&1 || true
    _want_probed="$(_probed_path ":$_p")"
    _want_delegate="$(printf '%q' "$_p:$_probe_path:/usr/bin:/bin")"
    _got_probed="$(head -n 1 "$NL_PROBE/govuln-path.log" 2>/dev/null || true)"
    _got_delegate="$(head -n 1 "$NL_OTHER/npm-path.log" 2>/dev/null || true)"
    if [[ "$_got_probed" == "$_want_probed" && "$_got_delegate" == "$_want_delegate" && ! -e "$NL_AUDPROJ/cwd-ran.log" ]]; then
      pass "safe-audit safe_tool_exec probed & delegate PATH ($_lbl, ${#_tail} trailing LF): exact bytes preserved, no CWD fake ran"
    else
      fail "safe-audit safe_tool_exec ($_lbl, ${#_tail} trailing LF): probed='$_got_probed' (want '$_want_probed') delegate='$_got_delegate' (want '$_want_delegate') cwd_ran=$([[ -e "$NL_AUDPROJ/cwd-ran.log" ]] && echo YES || echo no)"
    fi
  done
done
# Controls for bin/safe-audit:1213,1214 (trailing colon, empty, unset)
: > "$NL_PROBE/govuln-path.log"; : > "$NL_OTHER/npm-path.log"
( cd "$NL_AUDPROJ" && env -i HOME="$NL_OPHOME" PATH="$NL_OTHER:" "$NL_LAY/safe-audit" repo-audit . --deps-only --no-cache --allow-missing-tools --result-out "$NL_ROOT/ra-c.json" ) >/dev/null 2>&1 || true
_got_pc="$(head -n 1 "$NL_PROBE/govuln-path.log" 2>/dev/null || true)"
_got_dc="$(head -n 1 "$NL_OTHER/npm-path.log" 2>/dev/null || true)"
: > "$NL_PROBE/govuln-path.log"
( cd "$NL_AUDPROJ" && env -i HOME="$NL_OPHOME" PATH="" "$NL_LAY/safe-audit" repo-audit . --deps-only --no-cache --allow-missing-tools --result-out "$NL_ROOT/ra-e.json" ) >/dev/null 2>&1 || true
_got_pe="$(head -n 1 "$NL_PROBE/govuln-path.log" 2>/dev/null || true)"
: > "$NL_PROBE/govuln-path.log"
( cd "$NL_AUDPROJ" && env -i HOME="$NL_OPHOME" "$NL_LAY/safe-audit" repo-audit . --deps-only --no-cache --allow-missing-tools --result-out "$NL_ROOT/ra-u.json" ) >/dev/null 2>&1 || true
_got_pu="$(head -n 1 "$NL_PROBE/govuln-path.log" 2>/dev/null || true)"
[[ "$_got_pc" == "$(_probed_path ":$NL_OTHER:")" \
   && "$_got_dc" == "$(printf '%q' "$NL_OTHER::$_probe_path:/usr/bin:/bin")" \
   && "$_got_pe" == "$(_probed_path ":")" \
   && "$_got_pu" == "$_probe_path:/usr/bin:/bin:"* ]] \
  && pass "safe-audit safe_tool_exec PATH controls (trailing colon, empty, unset): match base" \
  || fail "safe-audit safe_tool_exec controls: pc='$_got_pc' dc='$_got_dc' pe='$_got_pe' pu='$_got_pu'"

# 4c. Built PATH for a started program: lib/gate-lib.sh:540 (safe_gate_exec_real) and :5583 (safe_gate_npm_delegate_run)
# Both former ticket-2881 direct $PATH lines now use safe_caller_path + safe_delegate_set; verify exact bytes with trailing LF.
NL_PIN_NODE="$NL_ROOT/pin-node"; mkdir -p "$NL_PIN_NODE"
cat > "$NL_PIN_NODE/node" <<'FAKE'
#!/usr/bin/bash
exit 0
FAKE
cat > "$NL_PIN_NODE/launcher" <<'FAKE'
#!/usr/bin/bash
printf '%q\n' "$PATH"
FAKE
chmod +x "$NL_PIN_NODE/node" "$NL_PIN_NODE/launcher"
_pin_p="$NL_OTHER:"$'\n'
_pin_out="$(cd "$NL_CWD" && env -i HOME="$NL_OPHOME" PATH="/usr/bin:/bin" ROOT="$ROOT" NL_PIN_NODE="$NL_PIN_NODE" PIN_P="$_pin_p" /usr/bin/bash --norc --noprofile -p -c '
  source "$ROOT/tests/lib/gate-lib-under-test.sh" || exit 96
  SAFE_CALLER_PATH="$PIN_P"
  SAFE_GATE_NPM_ROUTE_RUN=("$NL_PIN_NODE/launcher")
  SAFE_GATE_NPM_ROUTE_NODE_HOLD=("$NL_PIN_NODE" "0")
  safe_gate_npm_route_node_dir() { printf "%s" "$NL_PIN_NODE"; }
  safe_gate_scratch_keeper_close() { return 0; }
  p_del="$(safe_gate_npm_delegate_run --version 2>/dev/null)"
  p_exec="$( ( safe_gate_exec_real npm --version ) 2>/dev/null )"
  printf "%s\t%s" "$p_del" "$p_exec"
')"
_pin_want="$(printf '%q' "$NL_PIN_NODE:$_pin_p")"
if [[ "$_pin_out" == "${_pin_want}"$'\t'"${_pin_want}" ]]; then
  pass "gate-lib pinned-Node PATH (safe_gate_exec_real & safe_gate_npm_delegate_run, trailing LF): exact bytes preserved via accessor"
else
  fail "gate-lib pinned-Node PATH: got '$_pin_out' want '${_pin_want}<TAB>${_pin_want}'"
fi

# 4d. Built PATH & lookup in install.sh: :139 (resolve_real_go), :1347 ($GO_BIN build), :1429 ($BIN_DIR/safe doctor --json)
NL_REPO="$NL_ROOT/inst-repo"; NL_INST="$NL_ROOT/inst-home"; NL_GOBIN_DIR="$NL_ROOT/go-nl/"$'\n'
mkdir -p "$NL_REPO" "$NL_INST" "$NL_GOBIN_DIR" "$NL_ROOT/go-empty"
( cd "$ROOT" && tar --exclude=./.git --exclude=./tmp --exclude='*.log' -cf - . ) | tar -xf - -C "$NL_REPO"
# Decoy go in parent of NL_GOBIN_DIR; real-wrapping go inside NL_GOBIN_DIR that records printf %q of PATH
cat > "$NL_ROOT/go-nl/go" <<'FAKE'
#!/usr/bin/bash
printf 'DECOY_GO\n' >> "${0%/*}/decoy-go.log"
exit 1
FAKE
chmod +x "$NL_ROOT/go-nl/go"
printf '#!/usr/bin/bash -p\nprintf "%%q\\n" "$PATH" > %q\nexec %q "$@"\n' "$NL_ROOT/inst-go-path.log" "$(real_tool go)" > "$NL_GOBIN_DIR/go"
chmod +x "$NL_GOBIN_DIR/go"
# Record the exact PATH handed to $BIN_DIR/safe doctor --json at install.sh:1429
python3 - "$NL_REPO/bin/safe" "$NL_ROOT/inst-doc-path.log" <<'PY'
import sys
p, log = sys.argv[1], sys.argv[2]
src = open(p, encoding="utf-8").read()
anchor = 'SAFE_CALLER_PATH="${PATH-}"\n'
assert anchor in src
hook = anchor + f'if [[ "${{1:-}}" == doctor && "${{2:-}}" == --json ]]; then printf "%q\\n" "$SAFE_CALLER_PATH" > "{log}"; fi\n'
open(p, "w", encoding="utf-8").write(src.replace(anchor, hook, 1))
PY
_inst_p="$NL_ROOT/go-empty:$NL_GOBIN_DIR"
_inst_want="$(printf '%q' "$_inst_p")"
rm -f "$NL_ROOT/go-nl/decoy-go.log" "$NL_ROOT/inst-go-path.log" "$NL_ROOT/inst-doc-path.log"
if ( cd "$NL_CWD" && env -i HOME="$NL_INST" PATH="$_inst_p" /usr/bin/bash "$NL_REPO/install.sh" --home-dir "$NL_INST" --run --audit --wrappers ) >"$NL_ROOT/inst-nl.log" 2>&1; then
  _got_go_p="$(cat "$NL_ROOT/inst-go-path.log" 2>/dev/null || true)"
  _got_doc_p="$(cat "$NL_ROOT/inst-doc-path.log" 2>/dev/null || true)"
  if [[ "$_got_go_p" == "$_inst_want" && "$_got_doc_p" == "$_inst_want" && ! -e "$NL_ROOT/go-nl/decoy-go.log" ]]; then
    pass "install.sh (:139 resolve_real_go, :1347 go build, :1429 safe doctor): exact trailing-LF PATH preserved and decoy never ran"
  else
    fail "install.sh trailing-LF PATH: go='$_got_go_p' doc='$_got_doc_p' want='$_inst_want' decoy=$([[ -e "$NL_ROOT/go-nl/decoy-go.log" ]] && echo YES || echo no)"
  fi
else
  tail -n 10 "$NL_ROOT/inst-nl.log" >&2
  fail "install.sh with trailing-LF go directory on PATH failed"
fi

# 4e. Lookups with trailing-LF PATH ($NL_OTHER:$'\n'): CWD's fake is neither found nor started; controls match base
# 4e-1: bin/safe:364 (safe_caller_command_v via doctor --json runner_links.npx)
for _cc in "" "CLAUDECODE=1"; do
  _lbl="${_cc:-no-agent}"
  rm -f "$NL_CWD/cwd-ran.log"
  _doc_nl="$(cd "$NL_CWD" && env -i HOME="$NL_OPHOME" PATH="$NL_OTHER:"$'\n' ${_cc:+"$_cc"} "$NL_LAY/safe" doctor --json 2>/dev/null | jq -r '.environment.install_wrappers.runner_links.npx | .state + ":" + (.resolved // "null")')"
  [[ "$_doc_nl" == "missing:null" && ! -e "$NL_CWD/cwd-ran.log" ]] \
    && pass "safe:364 lookup ($_lbl, trailing LF): CWD fake npx neither found nor started" \
    || fail "safe:364 lookup ($_lbl, trailing LF): got '$_doc_nl' cwd_ran=$([[ -e "$NL_CWD/cwd-ran.log" ]] && echo YES || echo no)"
done
_doc_c="$(cd "$NL_CWD" && env -i HOME="$NL_OPHOME" PATH="$NL_OTHER:" "$NL_LAY/safe" doctor --json 2>/dev/null | jq -r '.environment.install_wrappers.runner_links.npx | .state + ":" + (.resolved // "null")')"
_doc_e="$(cd "$NL_CWD" && env -i HOME="$NL_OPHOME" PATH="" "$NL_LAY/safe" doctor --json 2>/dev/null | jq -r '.environment.install_wrappers.runner_links.npx | .state + ":" + (.resolved // "null")')"
_doc_u="$(cd "$NL_CWD" && env -i HOME="$NL_OPHOME" "$NL_LAY/safe" doctor --json 2>/dev/null | jq -r '.environment.install_wrappers.runner_links.npx | .state + ":" + (.resolved // "null")')"
[[ "$_doc_c" == "ungated:./npx" && "$_doc_e" == "ungated:./npx" && "$_doc_u" == "missing:null" ]] \
  && pass "safe:364 lookup controls (trailing colon, empty, unset): match base" \
  || fail "safe:364 lookup controls: colon='$_doc_c' empty='$_doc_e' unset='$_doc_u'"

# 4e-2: bin/safe-audit:14207 (tools-report), :1171 (resolve_local_tool), :10166/:10172 (private_real_tool)
for _cc in "" "CLAUDECODE=1"; do
  _lbl="${_cc:-no-agent}"
  rm -f "$NL_CWD/cwd-ran.log"
  _tr_nl="$(cd "$NL_CWD" && env -i HOME="$NL_OPHOME" PATH="$NL_OTHER:"$'\n' ${_cc:+"$_cc"} "$NL_LAY/safe-audit" tools-report --json 2>/dev/null | jq -c '{unrec: .unrecorded_on_caller_path, cargo: ([.tools[] | select(.name=="cargo")][0].present)}')"
  [[ "$_tr_nl" == '{"unrec":[],"cargo":false}' && ! -e "$NL_CWD/cwd-ran.log" ]] \
    && pass "safe-audit:14207 tools-report ($_lbl, trailing LF): CWD fake pip-audit/cargo neither found nor started" \
    || fail "safe-audit:14207 tools-report ($_lbl, trailing LF): got '$_tr_nl'"
done
_tr_c="$(cd "$NL_CWD" && env -i HOME="$NL_OPHOME" PATH="$NL_OTHER:" "$NL_LAY/safe-audit" tools-report --json 2>/dev/null | jq -c '.unrecorded_on_caller_path')"
_tr_e="$(cd "$NL_CWD" && env -i HOME="$NL_OPHOME" PATH="" "$NL_LAY/safe-audit" tools-report --json 2>/dev/null | jq -c '.unrecorded_on_caller_path')"
_tr_u="$(cd "$NL_CWD" && env -i HOME="$NL_OPHOME" "$NL_LAY/safe-audit" tools-report --json 2>/dev/null | jq -c '.unrecorded_on_caller_path')"
[[ "$_tr_c" == '["pip-audit"]' && "$_tr_e" == '["pip-audit"]' && "$_tr_u" == '[]' ]] \
  && pass "safe-audit:14207 tools-report controls (trailing colon, empty, unset): match base" \
  || fail "safe-audit:14207 controls: colon='$_tr_c' empty='$_tr_e' unset='$_tr_u'"

rm -f "$NL_CWD/cwd-ran.log" "$NL_ROOT/absnl/decoy-ran.log"
_aud_lkp="$(cd "$NL_CWD" && env -i HOME="$NL_OPHOME" PATH="/usr/bin:/bin" LAUD="$(safe_test_shell "$NL_LAY" safe-audit)" OTHER="$NL_OTHER" ABSNL="$NL_ABSNL" /usr/bin/bash --norc --noprofile -p -c '
  set -- --version; source "$LAUD" >/dev/null
  SAFE_CALLER_PATH="$OTHER:"$'\''\n'\''
  r1="$(resolve_local_tool cargo 2>/dev/null || true)"
  rc2=0; r2="$(private_real_tool mise "" every-entry 2>/dev/null)" || rc2=$?
  SAFE_CALLER_PATH="$ABSNL"
  rc3=0; r3="$(private_real_tool mise "" every-entry 2>/dev/null)" || rc3=$?
  rc4=0; r4="$(private_real_tool npm 2>/dev/null)" || rc4=$?
  printf "%q|%d:%q|%d:%q|%d:%q" "$r1" "$rc2" "$r2" "$rc3" "$r3" "$rc4" "$r4"
' safe-audit 2>/dev/null)"
_aud_want="$(printf "%q|%d:%q|%d:%q|%d:%q" "" 1 "" 0 "$NL_ABSNL/mise" 0 "$NL_ABSNL/npm")"
[[ "$_aud_lkp" == "$_aud_want" && ! -e "$NL_CWD/cwd-ran.log" && ! -e "$NL_ROOT/absnl/decoy-ran.log" ]] \
  && pass "safe-audit lookups (:1171 resolve_local_tool, :10166/:10172 private_real_tool): CWD fake & parent decoy neither found nor started" \
  || fail "safe-audit lookups: got '$_aud_lkp' want '$_aud_want'"

# Project tool checks must distinguish a newline component from CWD in both directions.
NL_NPM_BIN="$NL_ROOT/only-with-lf/"$'\n'
mkdir -p "$NL_ROOT/needs-npm" "$NL_NPM_BIN"
printf '{}\n' > "$NL_ROOT/needs-npm/package.json"
cp "$NL_CWD/npm" "$NL_NPM_BIN/npm"
rm -f "$NL_CWD/cwd-ran.log"
if (
  cd "$NL_CWD" || exit 1
  set -- --version
  source "$(safe_test_shell "$NL_LAY" safe-audit)" >/dev/null || exit 1
  CURRENT_PROJECT_ROOTS=("$NL_ROOT/needs-npm")
  for SAFE_CALLER_PATH in "$NL_EMPTY:"$'\n' "$NL_EMPTY:"$'\n\n'; do
    got=$(missing_project_audit_tools_for_current_projects) && [[ "$got" == npm ]] || exit 1
  done
  for SAFE_CALLER_PATH in "$NL_NPM_BIN" "$NL_EMPTY:" ""; do
    got=$(missing_project_audit_tools_for_current_projects) && [[ -z "$got" ]] || exit 1
  done
  unset SAFE_CALLER_PATH
  PATH="$NL_EMPTY"
  got=$(missing_project_audit_tools_for_current_projects) && [[ "$got" == npm ]]
) && [[ ! -e "$NL_CWD/cwd-ran.log" && ! -e "$NL_NPM_BIN/cwd-ran.log" ]]; then
  pass "safe-audit missing project tools preserve caller PATH and never start npm"
else
  fail "safe-audit missing project tools misread caller PATH or started npm"
fi

# 4e-3: bin/safe-run:800 (safe_run_first_path_candidate), :1328 (safe_run_real_manager), :4851 (_link_collect_targets)
rm -f "$NL_CWD/cwd-ran.log" "$NL_ROOT/absnl/decoy-ran.log"
_run_lkp="$(cd "$NL_CWD" && env -i HOME="$NL_OPHOME" PATH="/usr/bin:/bin" LRUN="$NL_LAY/safe-run" OTHER="$NL_EMPTY" ABSNL="$NL_ABSNL" /usr/bin/bash --norc --noprofile -p -c '
  set -- version; source "$LRUN" >/dev/null
  SAFE_CALLER_PATH="$OTHER:"$'\''\n'\''
  rc1=0; r1="$(safe_run_first_path_candidate npm)" || rc1=$?
  rc2=0; r2="$(safe_run_real_manager)" || rc2=$?
  _link_collect_targets 2>/dev/null; r3="${LINK_TARGET_PATHS[*]-}"
  SAFE_CALLER_PATH="$ABSNL"
  rc4=0; r4="$(safe_run_first_path_candidate npm)" || rc4=$?
  rc5=0; r5="$(safe_run_real_manager)" || rc5=$?
  SAFE_CALLER_PATH="$OTHER:"
  rc6=0; r6="$(safe_run_first_path_candidate npm)" || rc6=$?
  SAFE_CALLER_PATH=""
  rc7=0; r7="$(safe_run_first_path_candidate npm)" || rc7=$?
  rc8=0; safe_run_real_manager >/dev/null || rc8=$?
  unset SAFE_CALLER_PATH PATH
  rc9=0; r9="$(safe_run_first_path_candidate npm)" || rc9=$?
  printf "%d:%q|%d:%q|%q|%d:%q|%d:%q|%d:%q|%d:%q|%d|%d:%q" "$rc1" "$r1" "$rc2" "$r2" "$r3" "$rc4" "$r4" "$rc5" "$r5" "$rc6" "$r6" "$rc7" "$r7" "$rc8" "$rc9" "$r9"
' safe-run 2>/dev/null)"
_run_want="$(printf "%d:%q|%d:%q|%q|%d:%q|%d:%q|%d:%q|%d:%q|%d|%d:%q" 1 "" 1 "" "" 0 "$NL_ABSNL/npm" 0 "$NL_ABSNL/mise" 0 "./npm" 1 "" 2 1 "")"
[[ "$_run_lkp" == "$_run_want" && ! -e "$NL_CWD/cwd-ran.log" && ! -e "$NL_ROOT/absnl/decoy-ran.log" ]] \
  && pass "safe-run lookups (:800, :1328, :4851) + controls: CWD fakes & decoy never found/started, controls match base" \
  || fail "safe-run lookups: got '$_run_lkp' want '$_run_want'"

# Exercise the installed link writer with only the synthetic directory on PATH.
link_dir="$NL_ROOT/link/"$'\n'
mkdir -p "$link_dir"
printf 'fixture\n' >"$link_dir/npx"
chmod +x "$link_dir/npx"
if PATH="$link_dir" "$NL_LAY/safe-run" link >"$NL_ROOT/link.log" 2>&1 &&
   [[ -L "$link_dir/npx" && $(<"$link_dir/npx.original") == fixture ]] &&
   PATH="$link_dir" "$NL_LAY/safe-run" unlink >>"$NL_ROOT/link.log" 2>&1 &&
   [[ ! -L "$link_dir/npx" && $(<"$link_dir/npx") == fixture ]]; then
  pass "safe-run links and restores a runner in a trailing-LF directory"
else
  fail "safe-run link lost part of the caller path"
fi

# run_native_report passes the complete path only to the status collector.
# The located manager sees the system path, never the lookup path.
status_nl="$NL_ROOT/status/"$'\n'
mkdir -p "$status_nl"
printf '#!/bin/sh\nprintf "%%s\\n" "$PATH" >> "%s"\nexit 1\n' "$NL_ROOT/manager-path" >"$status_nl/mise"
chmod +x "$status_nl/mise"
if (cd "$NL_CWD" && PATH="$status_nl" "$NL_LAY/safe-run" --no-init status) >/dev/null 2>&1 &&
   [[ -s "$NL_ROOT/manager-path" && $(sort -u "$NL_ROOT/manager-path") == /usr/bin:/bin ]]; then
  pass "safe-run status finds mise inside a trailing-LF directory with a clean probe PATH"
else
  fail "safe-run status failed to locate mise or propagated its lookup PATH"
fi

# 4e-4: lib/gate-lib.sh:294/:300 (safe_gate_resolve_real_into & safe_gate_resolve_manager)
rm -f "$NL_CWD/cwd-ran.log" "$NL_ROOT/absnl/decoy-ran.log"
_gl_lkp="$(cd "$NL_CWD" && env -i HOME="$NL_OPHOME" PATH="/usr/bin:/bin" ROOT="$ROOT" OTHER="$NL_OTHER" ABSNL="$NL_ABSNL" /usr/bin/bash --norc --noprofile -p -c '
  source "$ROOT/tests/lib/gate-lib-under-test.sh" || exit 96
  SAFE_CALLER_PATH="$OTHER:"$'\''\n'\''
  rc1=0; m1=""; safe_gate_resolve_manager m1 || rc1=$?
  rc2=0; t2=""; safe_gate_resolve_real_into t2 cargo || rc2=$?
  SAFE_CALLER_PATH="$ABSNL"
  rc3=0; m3=""; safe_gate_resolve_manager m3 || rc3=$?
  rc4=0; t4=""; safe_gate_resolve_real_into t4 npm || rc4=$?
  SAFE_CALLER_PATH="$OTHER:"
  rc5=0; m5=""; safe_gate_resolve_manager m5 || rc5=$?
  rc6=0; t6=""; safe_gate_resolve_real_into t6 cargo || rc6=$?
  SAFE_CALLER_PATH=""
  rc7=0; m7=""; safe_gate_resolve_manager m7 || rc7=$?
  rc8=0; t8=""; safe_gate_resolve_real_into t8 cargo || rc8=$?
  unset SAFE_CALLER_PATH PATH
  rc9=0; m9=""; safe_gate_resolve_manager m9 || rc9=$?
  rc10=0; t10=""; safe_gate_resolve_real_into t10 cargo || rc10=$?
  printf "%d:%q|%d:%q|%d:%q|%d:%q|%d|%d|%d|%d|%d|%d" "$rc1" "$m1" "$rc2" "$t2" "$rc3" "$m3" "$rc4" "$t4" "$rc5" "$rc6" "$rc7" "$rc8" "$rc9" "$rc10"
')"
_gl_want="$(printf "%d:%q|%d:%q|%d:%q|%d:%q|%d|%d|%d|%d|%d|%d" 1 "" 1 "" 0 "$NL_ABSNL/mise" 0 "$NL_ABSNL/npm" 2 1 2 1 2 1)"
[[ "$_gl_lkp" == "$_gl_want" && ! -e "$NL_CWD/cwd-ran.log" && ! -e "$NL_ROOT/absnl/decoy-ran.log" ]] \
  && pass "gate-lib lookups (:294 every-entry, :300 default) + controls: CWD fakes & decoy never found/started, controls match base" \
  || fail "gate-lib lookups: got '$_gl_lkp' want '$_gl_want'"

finish
