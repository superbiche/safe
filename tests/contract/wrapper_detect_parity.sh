#!/usr/bin/env bash

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1
# Regression: the belt's `real_tool_is_wrapper` (tests/lib/real-tool.sh) must
# agree with the gate's `safe_gate_is_wrapper` (lib/gate-lib.sh) on what a safe
# gate wrapper is. They are deliberately SEPARATE copies — the parity belt must
# not source the gate library it exists to test — so nothing but this suite
# stops them drifting apart. PR #142 review F1 was exactly such a drift: the
# belt scanned the whole 4096-byte probe while the gate accepts the marker only
# in the first two lines, so a real `go` with the marker in a later comment was
# a wrapper to the belt and real to the gate.

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
# gate-lib defines safe_gate_is_wrapper + SAFE_GATE_MARKER_PROBE_BYTES; real-tool
# defines real_tool_is_wrapper. Both are plain libraries, safe to source.
source "$ROOT/lib/gate-lib.sh"
source "$ROOT/tests/lib/real-tool.sh"
# The three programs and the uninstaller carry their own copies of the reader (they share no library). The fixtures and the failed read below are put
# to each copy, taken from the program's own text.
eval "$(
  sed -n '/^safe_run_read_wrapper_header() {$/,/^}$/p; /^safe_run_is_wrapper() {$/,/^}$/p; /^safe_run_target_is_gate_bound() {$/,/^}$/p' "$ROOT/bin/safe-run"
  sed -n '/^safe_run_real_manager() {$/,/^}$/p; /^host_runner_unavailable() {$/,/^}$/p; /^safe_run_find_gate_bound_target() {$/,/^}$/p' "$ROOT/bin/safe-run"
  sed -n '/^private_classify_wrapper() {$/,/^}$/p' "$ROOT/bin/safe-audit"
  sed -n '/^gate_wrapper_marked() {$/,/^}$/p; /^mise_wrapper_routes_runner() {$/,/^}$/p' "$ROOT/bin/safe"
  sed -n '/^uninstall_is_wrapper() {$/,/^}$/p; /^resolve_real_mise() {$/,/^}$/p' "$ROOT/uninstall.sh"
)"

PASS_COUNT=0
FAIL_COUNT=0
pass() { PASS_COUNT=$((PASS_COUNT + 1)); printf 'ok - %s\n' "$1"; }
fail() { FAIL_COUNT=$((FAIL_COUNT + 1)); printf 'not ok - %s\n' "$1" >&2; }

for fn in safe_run_read_wrapper_header safe_run_is_wrapper safe_run_target_is_gate_bound safe_run_real_manager host_runner_unavailable safe_run_find_gate_bound_target private_classify_wrapper gate_wrapper_marked mise_wrapper_routes_runner uninstall_is_wrapper resolve_real_mise; do
  if declare -F "$fn" >/dev/null; then pass "the copy $fn was found in its program's text"; else fail "the copy $fn was not found in its program's text"; fi
done

# The five checks that answer "is this one of safe's wrappers" (the gate's, the tests' own, safe-run's, safe-audit's, the uninstaller's) must return the
# SAME verdict (0=wrapper, 1=not a wrapper, 2=could not classify) and print nothing on stderr on every fixture.
check_parity() {
  local name="$1" file="$2" expect="${3:-}" g=0 b=0 r=0 a=0 u=0 g_err="" b_err="" r_err="" a_err="" u_err="" _m=""
  g_err="$(safe_gate_is_wrapper "$file" 2>&1 >/dev/null)" || g=$?
  b_err="$(real_tool_is_wrapper "$file" 2>&1 >/dev/null)" || b=$?
  r_err="$(safe_run_is_wrapper "$file" 2>&1 >/dev/null)" || r=$?
  a_err="$(private_classify_wrapper "$file" _m 2>&1 >/dev/null)" || a=$?
  u_err="$(uninstall_is_wrapper "$file" 2>&1 >/dev/null)" || u=$?
  if [[ "$g" == "$b" && "$g" == "$r" && "$g" == "$a" && "$g" == "$u" && -z "$g_err$b_err$r_err$a_err$u_err" ]] && [[ -z "$expect" || "$g" == "$expect" ]]; then
    pass "$name (gate, belt, safe-run, safe-audit, uninstaller: rc=$g, stderr empty)"
  else
    fail "$name (gate rc=$g err=[$g_err], belt rc=$b err=[$b_err], safe-run rc=$r err=[$r_err], safe-audit rc=$a err=[$a_err], uninstaller rc=$u err=[$u_err], expect=${expect:-any})"
  fi
}

tmp=$(mktemp -d)
safe_test_compose_exit_trap "chmod -R u+rwx \"\$tmp\" 2>/dev/null || true; rm -rf \"\$tmp\""

printf '# safe-gate-wrapper v1 tool=go\nexec safe gate go -- "$@"\n' > "$tmp/l1"
check_parity "marker on line 1 is a wrapper" "$tmp/l1" 0

printf '#!/usr/bin/env bash\n# safe-gate-wrapper v1 tool=go\nexec safe gate go -- "$@"\n' > "$tmp/l2"
check_parity "marker on line 2 (canonical wrapper) is a wrapper" "$tmp/l2" 0

# The F1 divergence: a marker past line 2 must NOT count for either detector.
printf '#!/usr/bin/env bash\necho hi\n# safe-gate-wrapper stray comment\n' > "$tmp/l3"
check_parity "marker past line 2 is NOT a wrapper" "$tmp/l3" 1

printf '#!/usr/bin/env bash\necho real toolchain\n' > "$tmp/none"
check_parity "no marker is not a wrapper" "$tmp/none" 1

# ELF-shaped real binary (NUL bytes, no marker), like /usr/bin/go.
printf '\177ELF\0\0\0\0 real go binary \n' > "$tmp/elf"
check_parity "binary without marker is not a wrapper" "$tmp/elf" 1

# A marker beyond the 4096-byte probe must not count for either.
{ printf '#!/usr/bin/env bash\n'; head -c 5000 /dev/zero | tr '\0' 'x'; printf '\n# safe-gate-wrapper past the probe\n'; } > "$tmp/far"
check_parity "marker beyond the 4096-byte probe is not a wrapper" "$tmp/far" 1

# First line longer than the 4096-byte bound, followed by marker on line 2.
{ head -c 5000 /dev/zero | tr '\0' 'x'; printf '\n# safe-gate-wrapper v1 tool=go\n'; } > "$tmp/l1_long"
check_parity "first line longer than bound is not a wrapper" "$tmp/l1_long" 1

# CRLF line endings.
printf '#!/usr/bin/env bash\r\n# safe-gate-wrapper v1 tool=go\r\nexec safe gate go -- "$@"\r\n' > "$tmp/crlf"
check_parity "CRLF line 2 marker is a wrapper" "$tmp/crlf" 0

# No trailing newline (line 1 and line 2).
printf '# safe-gate-wrapper v1 tool=go' > "$tmp/l1_nonl"
check_parity "marker on line 1 with no trailing newline is a wrapper" "$tmp/l1_nonl" 0
printf '#!/usr/bin/env bash\n# safe-gate-wrapper v1 tool=go' > "$tmp/l2_nonl"
check_parity "marker on line 2 with no trailing newline is a wrapper" "$tmp/l2_nonl" 0

# Empty file.
: > "$tmp/empty"
check_parity "empty file is not a wrapper" "$tmp/empty" 1

# Execute-only binary (chmod 111): cannot be a bash wrapper script, so must be
# classified as not a wrapper (real binary), never refused (ticket 2938).
printf '\177ELF\0\0\0\0 execute-only binary\n' > "$tmp/exec_only"
chmod 111 "$tmp/exec_only"
check_parity "execute-only binary is not a wrapper" "$tmp/exec_only" 1

# Unreadable non-executable file (chmod 000): neither detector may answer
# "not a wrapper" when it could not read the file (ticket 2938; skipped only if
# running as root where open(O_RDONLY) succeeds on mode 000).
printf '#!/usr/bin/env bash\n# safe-gate-wrapper v1 tool=go\n' > "$tmp/unreadable"
chmod 000 "$tmp/unreadable"
if [[ "$EUID" -ne 0 ]]; then
  check_parity "unreadable file (chmod 000) returns rc=2 (could not classify)" "$tmp/unreadable" 2
fi

# Large binaries (4 MiB, no newline): both with NUL bytes (ELF-shaped) and
# without NUL bytes (all printable, marker placed right past byte 4096).
# Both must return 1 ("not a wrapper"), print zero stderr, and perform a
# bounded read (verified via Linux /proc/self/io rchar delta <= 16384 bytes).
{ printf '\177ELF\0\0\0\0'; head -c 4194304 /dev/zero; } > "$tmp/large_elf_nul"
{ head -c 4096 /dev/zero | tr '\0' 'A'; printf '# safe-gate-wrapper v1 tool=go'; head -c 4190208 /dev/zero | tr '\0' 'B'; } > "$tmp/large_nonul"
check_parity "4 MiB ELF+NUL binary without newline is not a wrapper, zero stderr" "$tmp/large_elf_nul" 1
check_parity "4 MiB non-NUL binary without newline (marker at byte 4097) is not a wrapper, zero stderr" "$tmp/large_nonul" 1

if [[ -r /proc/self/io ]]; then
  _read_rchar() {
    local k v
    while read -r k v; do
      [[ "$k" == "rchar:" ]] && { printf -v "$1" '%s' "$v"; return 0; }
    done < /proc/self/io
    return 1
  }
  for f in large_elf_nul large_nonul; do
    r0=0 r1=0 grc=0
    _read_rchar r0
    safe_gate_is_wrapper "$tmp/$f" || grc=$?
    _read_rchar r1
    delta=$((r1 - r0))
    if (( grc == 1 && delta <= 16384 )); then
      pass "bounded read on 4 MiB $f (safe_gate_is_wrapper rc=$grc, rchar delta=$delta bytes)"
    else
      fail "bounded read on 4 MiB $f (safe_gate_is_wrapper rc=$grc, rchar delta=$delta bytes)"
    fi
    r0=0 r1=0 brc=0
    _read_rchar r0
    real_tool_is_wrapper "$tmp/$f" || brc=$?
    _read_rchar r1
    delta=$((r1 - r0))
    if (( brc == 1 && delta <= 16384 )); then
      pass "bounded read on 4 MiB $f (real_tool_is_wrapper rc=$brc, rchar delta=$delta bytes)"
    else
      fail "bounded read on 4 MiB $f (real_tool_is_wrapper rc=$brc, rchar delta=$delta bytes)"
    fi
  done
fi

# Pure builtins: both detectors still classify accurately with an empty PATH
# (no head, tr, sed, or grep available).
empty_path_out="$(PATH="" /usr/bin/bash -c '
  source "$1/lib/gate-lib.sh" 2>/dev/null || true
  source "$1/tests/lib/real-tool.sh"
  safe_gate_is_wrapper "$2" && g1=0 || g1=$?
  real_tool_is_wrapper "$2" && b1=0 || b1=$?
  safe_gate_is_wrapper "$3" && g2=0 || g2=$?
  real_tool_is_wrapper "$3" && b2=0 || b2=$?
  mt="$(safe_gate_wrapper_marker_tool "$2")"
  printf "%s:%s:%s:%s:%s" "$g1" "$b1" "$g2" "$b2" "$mt"
' _ "$ROOT" "$tmp/l2" "$tmp/none")"
if [[ "$empty_path_out" == "0:0:1:1:go" ]]; then
  pass "both detectors and safe_gate_wrapper_marker_tool work with empty PATH (no head/tr/sed/grep)"
else
  fail "empty PATH classification mismatch: got [$empty_path_out], want [0:0:1:1:go]"
fi

# Ticket 2940: lib/gate-lib.sh sourced alone (without bin/safe already loaded)
# loads the dispatcher's environment-entry accessors with bash builtins only —
# no sed, zero stderr with empty PATH or missing sed, works for bare-name
# sourcing too, identical with and without CLAUDECODE=1, and loads the exact
# same functions as sed extracts from bin/safe.
entry_fns=(
  safe_caller_var safe_caller_names safe_caller_home safe_caller_env_restore
  safe_start_mode safe_start safe_exec safe_exec_delegate safe_as_caller
  safe_delegate_set safe_delegate_unset safe_caller_val safe_env_scratch
  safe_scratch_ensure safe_env_network safe_deadline_default
)
sed_ref_defs="$(/usr/bin/bash -c '
  eval "$(/usr/bin/sed -n '\''/^# One variable of the caller.s: its value/,/^# --- end of the environment entry ---$/p'\'' "$1/bin/safe")"
  shift
  declare -f "$@"
' _ "$ROOT" "${entry_fns[@]}")"
nosed_farm="$tmp/farm-nosed"
mkdir -p "$nosed_farm"
for _b in /usr/bin/*; do
  [[ "${_b##*/}" == sed ]] || ln -s "$_b" "$nosed_farm/${_b##*/}" 2>/dev/null || true
done
for _mode in "empty-path" "no-sed-farm" "bare-name" "empty-path-claude"; do
  _ep_rc=0
  : > "$tmp/gatelib.out"; : > "$tmp/gatelib.err"
  case "$_mode" in
    empty-path)
      env -i PATH="" /usr/bin/bash -c 'source "$1/lib/gate-lib.sh" && shift && declare -f "$@"' _ "$ROOT" "${entry_fns[@]}" >"$tmp/gatelib.out" 2>"$tmp/gatelib.err" || _ep_rc=$?
      ;;
    no-sed-farm)
      env -i PATH="$nosed_farm" /usr/bin/bash -c 'source "$1/lib/gate-lib.sh" && shift && declare -f "$@"' _ "$ROOT" "${entry_fns[@]}" >"$tmp/gatelib.out" 2>"$tmp/gatelib.err" || _ep_rc=$?
      ;;
    bare-name)
      ( cd "$ROOT/lib" && env -i PATH="" /usr/bin/bash -c 'shopt -u sourcepath; source gate-lib.sh && declare -f "$@"' _ "${entry_fns[@]}" ) >"$tmp/gatelib.out" 2>"$tmp/gatelib.err" || _ep_rc=$?
      ;;
    empty-path-claude)
      env -i PATH="" CLAUDECODE=1 /usr/bin/bash -c 'source "$1/lib/gate-lib.sh" && shift && declare -f "$@"' _ "$ROOT" "${entry_fns[@]}" >"$tmp/gatelib.out" 2>"$tmp/gatelib.err" || _ep_rc=$?
      ;;
  esac
  if (( _ep_rc == 0 )) && [[ ! -s "$tmp/gatelib.err" ]] && [[ "$(cat "$tmp/gatelib.out")" == "$sed_ref_defs" ]]; then
    pass "lib/gate-lib.sh sourced alone ($_mode): zero stderr and byte-for-byte identical environment-entry functions without sed"
  else
    fail "lib/gate-lib.sh sourced alone ($_mode): rc=$_ep_rc err=[$(cat "$tmp/gatelib.err")] defs_match=$([[ "$(cat "$tmp/gatelib.out")" == "$sed_ref_defs" ]] && echo yes || echo no)"
  fi
done

# The other side of that loader (ticket 2950): a dispatcher whose entry block has no end marker gives nothing at all (never the program to its
# last line), a library with no dispatcher near it neither, and one line on stderr says so instead of a later "command not found".
mkdir -p "$tmp/lone-a/lib" "$tmp/lone-b/lib" "$tmp/lone-b/bin"
cp "$ROOT/lib/gate-lib.sh" "$tmp/lone-a/lib/"; cp "$ROOT/lib/gate-lib.sh" "$tmp/lone-b/lib/"
{ grep -vxF '# --- end of the environment entry ---' "$ROOT/bin/safe"; printf 'printf "THE DISPATCHER RAN\\n"\n'; } > "$tmp/lone-b/bin/safe"
for _lone in lone-a lone-b; do
  lone_rc=0
  lone_out="$(env -i PATH="" /usr/bin/bash -c 'source "$1"; declare -F safe_caller_val safe_start; declare -F safe_gate_is_wrapper' _ "$tmp/$_lone/lib/gate-lib.sh" 2>&1)" || lone_rc=$?
  if (( lone_rc == 0 )) && [[ "$lone_out" == "safe gate library: sourced without its dispatcher: no whole environment entry in safe beside $tmp/$_lone/lib/gate-lib.sh, "*$'\n'safe_gate_is_wrapper && "$(grep -c . <<<"$lone_out")" == 2 ]]; then
    pass "lib/gate-lib.sh sourced alone ($_lone, no whole entry block): nothing of the dispatcher is taken and one line says so"
  else
    fail "lib/gate-lib.sh sourced alone ($_lone): rc=$lone_rc out=[$lone_out]"
  fi
done

# Direct assertion of the F1 regression (belt must treat a line-3 marker as real).
if real_tool_is_wrapper "$tmp/l3"; then
  fail "F1 regression: belt still flags a line-3 marker as a wrapper"
else
  pass "F1 regression: belt treats a line-3 marker as a real toolchain"
fi

# A read that fails after the file opened (ticket 2938). bash gives it a failure status and no bytes, as it does at the end of a file:
# pinned here on a directory, the one thing a test can open and not read. Every copy of the reader must then answer 2 on a file that
# holds bytes, and a lookup must neither return nor start the candidate. The failing read below is that answer of bash put in place
# of the builtin for the reader's call only (the one that names a descriptor): every other read stays the builtin's.
pin_rc=0 pin_buf=""
exec {pin_fd}< "$tmp"
IFS= read -r -d '' -n 16 -u "$pin_fd" pin_buf 2>/dev/null || pin_rc=$?
exec {pin_fd}<&-
if (( pin_rc != 0 )) && [[ -z "$pin_buf" ]]; then
  pass "bash reports a failed read with a failure status and no bytes (rc=$pin_rc)"
else
  fail "bash's answer to a failed read changed (rc=$pin_rc, bytes=[$pin_buf]): read the readers' failed-read rule again"
fi

failing_read='read() { local a; for a in "$@"; do [[ "$a" != -u ]] || return 1; done; builtin read "$@"; }'
check_failed_read() {
  local name="$1" rc=0
  shift
  ( eval "$failing_read"; "$@" ) >/dev/null 2>&1 || rc=$?
  if (( rc == 2 )); then
    pass "a failed read is \"could not classify\": $name"
  else
    fail "a failed read is \"could not classify\": $name (rc=$rc, want 2)"
  fi
}
check_failed_read "safe_gate_is_wrapper (lib/gate-lib.sh), a wrapper" safe_gate_is_wrapper "$tmp/l2"
check_failed_read "safe_gate_is_wrapper (lib/gate-lib.sh), a file with no marker" safe_gate_is_wrapper "$tmp/none"
check_failed_read "real_tool_is_wrapper (tests/lib/real-tool.sh)" real_tool_is_wrapper "$tmp/l2"
check_failed_read "safe_run_is_wrapper (bin/safe-run)" safe_run_is_wrapper "$tmp/l2"
check_failed_read "safe_run_target_is_gate_bound (bin/safe-run)" safe_run_target_is_gate_bound "$tmp/l2" go
check_failed_read "private_classify_wrapper (bin/safe-audit)" private_classify_wrapper "$tmp/l2" _m
check_failed_read "gate_wrapper_marked (bin/safe)" gate_wrapper_marked "$tmp/l2" go
check_failed_read "mise_wrapper_routes_runner (bin/safe)" mise_wrapper_routes_runner "$tmp/l2" npx
check_failed_read "uninstall_is_wrapper (uninstall.sh), a wrapper" uninstall_is_wrapper "$tmp/l2"
check_failed_read "uninstall_is_wrapper (uninstall.sh), a file with no marker" uninstall_is_wrapper "$tmp/none"
check_failed_read "safe_gate_wrapper_marker_tool (lib/gate-lib.sh): no marker is never said of a file that was not read" safe_gate_wrapper_marker_tool "$tmp/l2"

# A read that fails AFTER some bytes were returned (review round 1, F1): a real failure, no emulation. A child maps one page of 'A'
# and nothing after it; this shell reads the child's memory from 100 bytes before the end of that page, with the readers' own form.
# The kernel returns 100 bytes and fails the next read. bash must give a failure status and assign nothing: then a status 1 that
# comes with bytes is the end of a file and nothing else, and the readers' rule (status 1, no bytes, a file that holds bytes)
# catches a read that failed at any byte. Skipped, and said, where the child's memory cannot be read.
mid_dir="$tmp/midstream"; mkdir -p "$mid_dir"
cat > "$mid_dir/child.py" <<'EOF'
import ctypes, mmap, sys, time
mm = mmap.mmap(-1, 8192, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
mm[:4096] = b'A' * 4096
addr = ctypes.addressof(ctypes.c_char.from_buffer(mm))
libc = ctypes.CDLL(None, use_errno=True)
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
if libc.munmap(addr + 4096, 4096) != 0:
    sys.exit(3)
print(addr, flush=True)
time.sleep(120)
EOF
mid_child="" mid_addr="" mid_note=""
if [[ -x /usr/bin/python3 && -x /usr/bin/dd && -x /usr/bin/mkfifo ]]; then
  /usr/bin/mkfifo "$mid_dir/addr"
  /usr/bin/python3 -I "$mid_dir/child.py" > "$mid_dir/addr" 2>/dev/null &
  mid_child=$!
  IFS= read -r -t 20 mid_addr < "$mid_dir/addr" || mid_addr=""
fi
if [[ "$mid_addr" =~ ^[0-9]+$ ]] && { exec {mid_fd}< "/proc/$mid_child/mem"; } 2>/dev/null; then
  /usr/bin/dd bs=1 skip=$(( mid_addr + 3096 )) count=0 <&"$mid_fd" 2>/dev/null
  ctl_buf="" ctl_rc=0
  IFS= read -r -d '' -n 500 -u "$mid_fd" ctl_buf 2>/dev/null || ctl_rc=$?
  exec {mid_fd}<&-
  exec {mid_fd}< "/proc/$mid_child/mem"
  /usr/bin/dd bs=1 skip=$(( mid_addr + 3996 )) count=0 <&"$mid_fd" 2>/dev/null
  mid_buf="untouched" mid_rc=0
  IFS= read -r -d '' -n 4096 -u "$mid_fd" mid_buf 2>/dev/null || mid_rc=$?
  exec {mid_fd}<&-
  if (( ctl_rc != 0 )) || [[ "${#ctl_buf}" != 500 ]]; then
    mid_note="the child's memory was not read as expected (control read: rc=$ctl_rc, ${#ctl_buf} bytes)"
  elif (( mid_rc != 0 )) && [[ "$mid_buf" == "untouched" ]]; then
    pass "bash assigns nothing when a read fails after 100 bytes were returned (rc=$mid_rc): a status 1 that comes with bytes is the end of a file"
  else
    fail "bash's answer to a read that fails after some bytes changed (rc=$mid_rc, ${#mid_buf} bytes assigned): the readers' failed-read rule must be read again"
  fi
else
  mid_note="the memory of a child cannot be read here"
fi
[[ -z "$mid_child" ]] || { kill "$mid_child" 2>/dev/null; wait "$mid_child" 2>/dev/null; }
[[ -z "$mid_note" ]] || printf 'ok - SKIP: a read that fails after some bytes was not measured: %s\n' "$mid_note"

# The lookups. The candidates are real programs that log when they run; they are readable and executable, so only the failed read
# makes them unclassifiable. PATH holds their directory alone: the lookups need no program.
mkdir -p "$tmp/cand"
cat > "$tmp/cand/go" <<'EOF'
#!/usr/bin/bash
printf 'RAN %s %s\n' "${0##*/}" "$*" >> "${0%/*}/ran.log"
EOF
cp "$tmp/cand/go" "$tmp/cand/mise"
chmod +x "$tmp/cand/go" "$tmp/cand/mise"
lookup_clean="$( (
  unset SAFE_CALLER_PATH
  PATH="$tmp/cand"
  rc=0; out="$(safe_gate_resolve_real go)" || rc=$?
  printf 'real:%s:[%s]' "$rc" "$out"
) 2>&1 )"
if [[ "$lookup_clean" == "real:0:[$tmp/cand/go]" ]]; then
  pass "the lookup returns a candidate it read and found unmarked"
else
  fail "the lookup with a clean read: got [$lookup_clean]"
fi
lookup_failed="$( (
  eval "$failing_read"
  unset SAFE_CALLER_PATH
  PATH="$tmp/cand"
  rc=0; out="$(safe_gate_resolve_real go)" || rc=$?
  printf 'real:%s:[%s] ' "$rc" "$out"
  rc=0; m="unset"; safe_gate_resolve_manager m || rc=$?
  printf 'manager:%s:[%s]:[%s] ' "$rc" "$m" "$SAFE_GATE_UNCLASSIFIED_CANDIDATE"
  rc=0; err="$(safe_gate_resolve_delegate go d_real d_argv0 2>&1 >/dev/null)" || rc=$?
  printf 'delegate:%s:[%s]' "$rc" "$err"
) 2>&1 )"
want_failed="real:3:[] manager:3:[]:[$tmp/cand/mise] delegate:100:[safe: BLOCKED go — $tmp/cand/go could not be read, so safe cannot tell its own wrapper from the real go; nothing was started; run the command again, and if that file still cannot be read, make it readable or take its directory out of PATH; details: safe explain]"
if [[ "$lookup_failed" == "$want_failed" && ! -e "$tmp/cand/ran.log" ]]; then
  pass "a candidate whose read failed is neither returned nor started; the refusal is one line that names the file and the way out (lookup 3, manager 3, delegate 100)"
else
  fail "a candidate whose read failed: got [$lookup_failed] ran=[$(cat "$tmp/cand/ran.log" 2>/dev/null)]"
fi

# An entry of the caller's PATH that ends in a slash names the same file as one that does not, and is spelled the same way in every
# line that shows it (ticket 2950): the gate, safe-run and the uninstaller agree.
slash_out="$( (
  unset SAFE_CALLER_PATH
  PATH="$tmp/cand/"
  safe_gate_resolve_real mise
  safe_run_real_manager
  m=""; resolve_real_mise m; printf '%s\n' "$m"
) 2>&1 )"
if [[ "$slash_out" == "$tmp/cand/mise"$'\n'"$tmp/cand/mise"$'\n'"$tmp/cand/mise" ]]; then
  pass "a PATH entry that ends in a slash: the gate, safe-run and the uninstaller name the manager without a double slash"
else
  fail "a PATH entry that ends in a slash: got [$slash_out]"
fi

# The uninstaller's lookup of the manager it points the shims at again (ticket 2950): a candidate whose read failed is named and is not
# the manager, and the next one on PATH is not taken in its place. An execute-only program is the real tool here as in the gate.
mkdir -p "$tmp/cand-next" "$tmp/cand-xonly"; cp "$tmp/cand/mise" "$tmp/cand-next/mise"; printf '\177ELF\0\0\0\0 execute-only\n' > "$tmp/cand-xonly/mise"
chmod 111 "$tmp/cand-xonly/mise"
un_failed="$( (
  unset SAFE_CALLER_PATH
  PATH="$tmp/cand-xonly:$tmp/cand"
  rc=0; m=""; resolve_real_mise m || rc=$?; printf 'execute-only:%s:[%s] ' "$rc" "$m"
  eval "$failing_read"
  PATH="$tmp/cand:$tmp/cand-next"
  rc=0; m=""; resolve_real_mise m || rc=$?; printf 'failed-read:%s:[%s]' "$rc" "$m"
) 2>&1 )"
if [[ "$un_failed" == "execute-only:0:[$tmp/cand-xonly/mise] failed-read:3:[$tmp/cand/mise]" ]]; then
  pass "the uninstaller's lookup: a mise whose read failed is named and never the manager (3), and an execute-only one is the real tool, as for the gate"
else
  fail "the uninstaller's lookup: got [$un_failed]"
fi

# The file's name is printed as a shell word: a byte of the path does not act on the terminal (review round 1, F3).
esc_dir="$tmp/ca"$'\033'"[31mnd"; mkdir -p "$esc_dir"; cp "$tmp/cand/go" "$esc_dir/go"; chmod +x "$esc_dir/go"
esc_line="$( (
  eval "$failing_read"
  unset SAFE_CALLER_PATH
  PATH="$esc_dir"
  safe_gate_resolve_delegate go d_real d_argv0 2>&1 >/dev/null
) 2>&1 )" || true
if [[ "$esc_line" == "safe: BLOCKED go — "*"could not be read"* && "$esc_line" != *$'\033'* && "$esc_line" == *'\E[31mnd/go'* ]]; then
  pass "the refusal names a file whose path holds an escape character as a shell word, with no raw escape"
else
  fail "the refusal for a path with an escape character: [$(printf '%q' "$esc_line")]"
fi

# The callers that silence the delegate's refusal and say it under their own label say THAT refusal (it was the relative-entry line
# for every refusal).
silenced="$( (
  eval "$failing_read"
  unset SAFE_CALLER_PATH
  PATH="$tmp/cand"
  safe_gate_resolve_delegate go d_real d_argv0 >/dev/null 2>&1 || true
  safe_gate_delegate_refusal_say "go build" 2>&1
) 2>&1 )"
if [[ "$silenced" == "safe: BLOCKED go build — $tmp/cand/go could not be read, so safe cannot tell its own wrapper from the real go; nothing was started; "* ]]; then
  pass "a caller that silenced the delegate's refusal says the refusal that was recorded, under its own label"
else
  fail "the silenced refusal said again: [$silenced]"
fi

# One read per candidate (review round 1, F2). A manager's shim named npm, then an npm further along PATH: a second read of the shim
# that fails must not make the lookup go on to the other npm. The read below succeeds once and fails afterwards.
mkdir -p "$tmp/shimdir" "$tmp/later" "$tmp/mgr"
printf '#!/usr/bin/bash -p\n# safe-gate-wrapper v1 tool=mise\nexit 98\n' > "$tmp/shimdir/npm"
printf '#!/usr/bin/bash\nexit 0\n' > "$tmp/later/npm"
cp "$tmp/cand/go" "$tmp/mgr/mise"
chmod +x "$tmp/shimdir/npm" "$tmp/later/npm" "$tmp/mgr/mise"
first_read_only='reads=0; read() { local a; for a in "$@"; do if [[ "$a" == -u ]]; then reads=$((reads + 1)); (( reads == 1 )) || return 1; fi; done; builtin read "$@"; }'
counted_read='reads=0; read() { local a; for a in "$@"; do [[ "$a" != -u ]] || reads=$((reads + 1)); done; builtin read "$@"; }'
shim_once="$( (
  eval "$first_read_only"
  unset SAFE_CALLER_PATH
  PATH="$tmp/shimdir:$tmp/later"
  rc=0; found=""; safe_gate_resolve_real_into found npm || rc=$?
  printf 'rc=%s found=[%s] shim=%s reads=%s' "$rc" "$found" "$SAFE_GATE_RESOLVED_MANAGER_SHIM" "$reads"
) 2>&1 )"
if [[ "$shim_once" == "rc=0 found=[$tmp/shimdir/npm] shim=1 reads=1" ]]; then
  pass "the lookup reads a manager's shim once and returns it: a read that fails afterwards cannot make it go on to the next npm"
else
  fail "the lookup on a manager's shim with only the first read working: got [$shim_once]"
fi
delegate_reads="$( (
  eval "$counted_read"
  unset SAFE_CALLER_PATH
  PATH="$tmp/shimdir:$tmp/mgr"
  rc=0; d_real="" d_argv0=""; safe_gate_resolve_delegate npm d_real d_argv0 || rc=$?
  printf 'rc=%s real=[%s] argv0=[%s] reads=%s' "$rc" "$d_real" "$d_argv0" "$reads"
) 2>&1 )"
if [[ "$delegate_reads" == "rc=0 real=[$tmp/mgr/mise] argv0=[npm] reads=2" && ! -e "$tmp/mgr/ran.log" ]]; then
  pass "the delegate behind a manager's shim is resolved with one read of the shim and one of the manager, and nothing is started"
else
  fail "the delegate behind a manager's shim: got [$delegate_reads] ran=[$(cat "$tmp/mgr/ran.log" 2>/dev/null)]"
fi

# The displaced copy (review round 2, G1). install.sh moves a tool whose only installation sits at the wrapper's path to
# <tool>.original, and the lookup falls back to it when no tool is further along PATH. It is a candidate like any other: read
# before it is returned. It was returned after a test of -f and -x only.
mkdir -p "$tmp/disp" "$tmp/disp2" "$tmp/dispreal"
printf '#!/usr/bin/bash -p\n# safe-gate-wrapper v1 tool=uv\nexit 98\n' > "$tmp/disp/uv"
cp "$tmp/cand/go" "$tmp/disp/uv.original"
cp "$tmp/disp/uv" "$tmp/disp2/uv"
cp "$tmp/disp/uv" "$tmp/disp2/uv.original"
cp "$tmp/cand/go" "$tmp/dispreal/uv"
chmod +x "$tmp/disp/uv" "$tmp/disp/uv.original" "$tmp/disp2/uv" "$tmp/disp2/uv.original" "$tmp/dispreal/uv"
second_read_fails='reads=0; read() { local a; for a in "$@"; do if [[ "$a" == -u ]]; then reads=$((reads + 1)); (( reads != 2 )) || return 1; fi; done; builtin read "$@"; }'
disp_clean="$( (
  eval "$counted_read"
  unset SAFE_CALLER_PATH
  PATH="$tmp/disp"
  rc=0; found=""; safe_gate_resolve_real_into found uv || rc=$?
  printf 'alone:%s:[%s]:reads=%s ' "$rc" "$found" "$reads"
  PATH="$tmp/disp:$tmp/dispreal"
  rc=0; found=""; safe_gate_resolve_real_into found uv || rc=$?
  printf 'before-a-tool:%s:[%s]' "$rc" "$found"
) 2>&1 )"
if [[ "$disp_clean" == "alone:0:[$tmp/disp/uv.original]:reads=2 before-a-tool:0:[$tmp/dispreal/uv]" ]]; then
  pass "a displaced copy that was read and is not a wrapper is the fallback, and a tool further along PATH still wins"
else
  fail "the displaced copy with clean reads: got [$disp_clean]"
fi
disp_wrapper="$( (
  unset SAFE_CALLER_PATH
  PATH="$tmp/disp2"
  rc=0; found=""; safe_gate_resolve_real_into found uv || rc=$?
  printf 'real:%s:[%s] ' "$rc" "$found"
  rc=0; d_real="" d_argv0=""; safe_gate_resolve_delegate uv d_real d_argv0 2>/dev/null || rc=$?
  printf 'delegate:%s:[%s]' "$rc" "$d_real"
) 2>&1 )"
if [[ "$disp_wrapper" == "real:1:[] delegate:127:[]" ]]; then
  pass "a displaced copy that is itself one of safe's wrappers is never the tool (lookup 1, delegate 127)"
else
  fail "a wrapper at <tool>.original: got [$disp_wrapper]"
fi
disp_unread="$( (
  unset SAFE_CALLER_PATH
  PATH="$tmp/disp"
  eval "$second_read_fails"
  rc=0; found=""; safe_gate_resolve_real_into found uv || rc=$?
  printf 'real:%s:[%s]:[%s] ' "$rc" "$found" "$SAFE_GATE_UNCLASSIFIED_CANDIDATE"
  eval "$second_read_fails"
  rc=0; err="$(safe_gate_resolve_delegate uv d_real d_argv0 2>&1 >/dev/null)" || rc=$?
  printf 'delegate:%s:[%s] ' "$rc" "$err"
  PATH="$tmp/disp:$tmp/dispreal"
  eval "$second_read_fails"
  rc=0; found=""; safe_gate_resolve_real_into found uv || rc=$?
  printf 'before-a-tool:%s:[%s]' "$rc" "$found"
) 2>&1 )"
want_unread="real:3:[]:[$tmp/disp/uv.original] delegate:100:[safe: BLOCKED uv — $tmp/disp/uv.original could not be read, so safe cannot tell its own wrapper from the real uv, which was moved aside there when safe was installed; nothing was started; run the command again, and if that file still cannot be read, make it readable; details: safe explain] before-a-tool:0:[$tmp/dispreal/uv]"
if [[ "$disp_unread" == "$want_unread" && ! -e "$tmp/disp/ran.log" ]]; then
  pass "a displaced copy whose read failed is neither returned nor started, the refusal names it and does not say to take safe's own directory out of PATH, and a tool further along PATH is still the answer"
else
  fail "a displaced copy whose read failed: got [$disp_unread] ran=[$(cat "$tmp/disp/ran.log" 2>/dev/null)]"
fi

# safe-run's own lookup of the manager, and what it says (review round 1, F3 and N2).
run_failed="$( (
  eval "$failing_read"
  err() { printf '%s\n' "$*" >&2; }
  unset SAFE_CALLER_PATH
  PATH="$tmp/cand"
  rc=0; out="$(safe_run_real_manager)" || rc=$?
  printf 'manager:%s:[%s] ' "$rc" "$out"
  rc=0; msg="$( (host_runner_unavailable npx 4 "$out") 2>&1 )" || rc=$?
  printf 'refusal:%s:[%s] ' "$rc" "$msg"
  safe_run_first_path_candidate() { printf '%s\n' "$tmp/l2"; }
  safe_run_target_is_self() { return 1; }
  rc=0; out="$(safe_run_find_gate_bound_target go)" || rc=$?
  printf 'gate-target:%s:[%s]' "$rc" "$out"
) 2>&1 )"
want_run="manager:3:[$tmp/cand/mise] refusal:100:[BLOCKED: npx — $tmp/cand/mise could not be read, so safe cannot tell its own wrapper from the real mise: the real npx is not linked, so the manager would be asked for it; nothing was started; run the command again, and if that file still cannot be read, make it readable, take its directory out of PATH, or run: safe run link; details: safe explain] gate-target:3:[]"
if [[ "$run_failed" == "$want_run" && ! -e "$tmp/cand/ran.log" ]]; then
  pass "safe-run: a mise whose read failed is not the manager, the refusal names it and the way out, and a gate target that could not be read is not called unbound"
else
  fail "safe-run with a failed read: got [$run_failed]"
fi

# A live npm probe needs the Node shipped beside that npm, without
# promoting its entire directory or binding a wrapper as an interpreter.
if (
  export SAFE_TEST_ROOT="$tmp/npm-probe"
  mkdir -p "$SAFE_TEST_ROOT/bin" "$tmp/bundle" || exit 1
  original_path="$PATH"
  safe_test_bind_npm_node "$tmp/bundle/npm" && [[ ! -L "$SAFE_TEST_ROOT/bin/node" ]] || exit 1
  printf '#!/bin/sh\n# safe-gate-wrapper\n' > "$tmp/bundle/node"
  chmod +x "$tmp/bundle/node"
  if safe_test_bind_npm_node "$tmp/bundle/npm"; then exit 1; fi
  printf '#!/bin/sh\nexit 0\n' > "$tmp/bundle/node"
  safe_test_bind_npm_node "$tmp/bundle/npm" || exit 1
  [[ "$PATH" == "$original_path" && "$SAFE_TEST_ROOT/bin/node" -ef "$tmp/bundle/node" ]]
); then
  pass "npm probes bind only the sibling Node and refuse a wrapper"
else
  fail "npm probe interpreter binding"
fi

printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
