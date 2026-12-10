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

PASS_COUNT=0
FAIL_COUNT=0
pass() { PASS_COUNT=$((PASS_COUNT + 1)); printf 'ok - %s\n' "$1"; }
fail() { FAIL_COUNT=$((FAIL_COUNT + 1)); printf 'not ok - %s\n' "$1" >&2; }

# Both detectors must return the SAME verdict (0=wrapper, 1=real, 2=unreadable)
# and print nothing on stderr on every fixture.
check_parity() {
  local name="$1" file="$2" expect="${3:-}" g=0 b=0 g_err="" b_err=""
  g_err="$(safe_gate_is_wrapper "$file" 2>&1 >/dev/null)" || g=$?
  b_err="$(real_tool_is_wrapper "$file" 2>&1 >/dev/null)" || b=$?
  if [[ "$g" == "$b" && -z "$g_err" && -z "$b_err" ]] && [[ -z "$expect" || "$g" == "$expect" ]]; then
    pass "$name (both rc=$g, stderr empty)"
  else
    fail "$name (gate rc=$g err=[$g_err], belt rc=$b err=[$b_err], expect=${expect:-any})"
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

printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
