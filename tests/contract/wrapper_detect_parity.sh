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
# The three programs carry their own copies of the reader (they share no library). The fixtures and the failed read below are put
# to each copy, taken from the program's own text.
eval "$(
  sed -n '/^safe_run_read_wrapper_header() {$/,/^}$/p; /^safe_run_is_wrapper() {$/,/^}$/p; /^safe_run_target_is_gate_bound() {$/,/^}$/p' "$ROOT/bin/safe-run"
  sed -n '/^private_classify_wrapper() {$/,/^}$/p' "$ROOT/bin/safe-audit"
  sed -n '/^gate_wrapper_marked() {$/,/^}$/p; /^mise_wrapper_routes_runner() {$/,/^}$/p' "$ROOT/bin/safe"
)"

PASS_COUNT=0
FAIL_COUNT=0
pass() { PASS_COUNT=$((PASS_COUNT + 1)); printf 'ok - %s\n' "$1"; }
fail() { FAIL_COUNT=$((FAIL_COUNT + 1)); printf 'not ok - %s\n' "$1" >&2; }

for fn in safe_run_read_wrapper_header safe_run_is_wrapper safe_run_target_is_gate_bound private_classify_wrapper gate_wrapper_marked mise_wrapper_routes_runner; do
  if declare -F "$fn" >/dev/null; then pass "the copy $fn was found in its program's text"; else fail "the copy $fn was not found in its program's text"; fi
done

# The four checks that answer "is this one of safe's wrappers" (the gate's, the tests' own, safe-run's, safe-audit's) must return the
# SAME verdict (0=wrapper, 1=not a wrapper, 2=could not classify) and print nothing on stderr on every fixture.
check_parity() {
  local name="$1" file="$2" expect="${3:-}" g=0 b=0 r=0 a=0 g_err="" b_err="" r_err="" a_err="" _m=""
  g_err="$(safe_gate_is_wrapper "$file" 2>&1 >/dev/null)" || g=$?
  b_err="$(real_tool_is_wrapper "$file" 2>&1 >/dev/null)" || b=$?
  r_err="$(safe_run_is_wrapper "$file" 2>&1 >/dev/null)" || r=$?
  a_err="$(private_classify_wrapper "$file" _m 2>&1 >/dev/null)" || a=$?
  if [[ "$g" == "$b" && "$g" == "$r" && "$g" == "$a" && -z "$g_err$b_err$r_err$a_err" ]] && [[ -z "$expect" || "$g" == "$expect" ]]; then
    pass "$name (gate, belt, safe-run, safe-audit: rc=$g, stderr empty)"
  else
    fail "$name (gate rc=$g err=[$g_err], belt rc=$b err=[$b_err], safe-run rc=$r err=[$r_err], safe-audit rc=$a err=[$a_err], expect=${expect:-any})"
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
  printf 'manager:%s:[%s] ' "$rc" "$m"
  rc=0; err="$(safe_gate_resolve_delegate go d_real d_argv0 2>&1 >/dev/null)" || rc=$?
  printf 'delegate:%s:[%s]' "$rc" "$err"
) 2>&1 )"
want_failed="real:3:[] manager:3:[] delegate:100:[safe: BLOCKED go — a go candidate on PATH could not be read to check for safe's wrapper marker; nothing was started; details: safe explain]"
if [[ "$lookup_failed" == "$want_failed" && ! -e "$tmp/cand/ran.log" ]]; then
  pass "a candidate whose read failed is neither returned nor started (lookup 3, manager 3, delegate refused 100 in one line)"
else
  fail "a candidate whose read failed: got [$lookup_failed] ran=[$(cat "$tmp/cand/ran.log" 2>/dev/null)]"
fi

printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
