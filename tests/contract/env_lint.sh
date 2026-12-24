#!/usr/bin/env bash
# The environment lint (ticket 1682, B3), derived from the code: tests/contract/env_lint.py holds that every SAFE_* name a program expands is assigned by it or on share/env.list, that nothing
# off the list is exported or put in front of a program of safe, that a program of safe is started only through safe_start / safe_exec / safe_as_caller, that the entry is the first thing each
# program runs and keeps exactly the names of the list, and that no Go file outside a test reads a SAFE_* name or the whole environment. One fixture per rule must be caught.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LINT="$ROOT/tests/contract/env_lint.py"
PASS_COUNT=0; FAIL_COUNT=0
pass() { printf 'ok - %s\n' "$*"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { printf 'not ok - %s\n' "$*" >&2; FAIL_COUNT=$((FAIL_COUNT + 1)); }

out="$(python3 -I "$LINT" --root "$ROOT" 2>&1)" && rc=0 || rc=$?
if [[ "$rc" == 0 && -z "$out" ]]; then pass "the tree: every SAFE_* name is assigned by its program or listed, no channel by variable, every program of safe is started through the start functions, the entry is first, Go reads none"
else fail "the tree: $out"; fi

# a mutant of the tree: one file changed, the lint run over the copy
T="$SAFE_TEST_ROOT/mutant"; mkdir -p "$T/bin" "$T/lib" "$T/share" "$T/cmd/x"
cp "$ROOT/bin/safe" "$ROOT/bin/safe-run" "$ROOT/bin/safe-audit" "$T/bin/"; cp "$ROOT/lib/gate-lib.sh" "$T/lib/"; cp "$ROOT/share/env.list" "$T/share/"; mkdir -p "$T/tests/contract"; cp "$ROOT/tests/contract/env_lint.allow" "$T/tests/contract/"
mutant() { # <rule> <file> <sed script or python edit as sed -E> : the lint must name <rule> for the changed copy
  local rule="$1" file="$2"; shift 2
  cp "$ROOT/$file" "$T/$file"
  sed -i -E "$@" "$T/$file"
  local res; res="$(python3 -I "$LINT" --root "$T" 2>&1)" || true
  if [[ "$res" == *"$rule"* ]]; then pass "mutation ($rule): $* is caught"; else fail "mutation ($rule): not caught: $(printf '%s' "$res" | head -c 200)"; fi
  cp "$ROOT/$file" "$T/$file"
}
mutant "assigned" bin/safe-audit '0,/^SAFE_AUDIT_NO_INIT=0$/s//SAFE_AUDIT_NO_INIT="${SAFE_AUDIT_FORGOTTEN_READ:-0}"/'
mutant "channel" bin/safe 's/^(  SAFE_GATE_SOCKET_CONSENT_GIVEN=1 safe_gate_project_lane_socket_call.*)$/\1/; 0,/^safe_exec_runner\(\) \{$/s//export SAFE_UNLISTED_CHANNEL=1\nsafe_exec_runner() {/'
mutant "start" lib/gate-lib.sh '0,/safe_start "\$\{SAFE_GATE_AUDIT_EXE\}" record-installed/s//"${SAFE_GATE_AUDIT_EXE}" record-installed/'
mutant "entry" bin/safe-run '0,/^# --- The environment entry/s//readlink -f "$0"\n&/'
cp "$ROOT/share/env.list" "$T/share/env.list"; printf 'SAFE_NEW_UNLISTED_KEEP\tsafe\ta name added to the list and not to the entry\n' >> "$T/share/env.list"
res="$(python3 -I "$LINT" --root "$T" 2>&1)" || true
[[ "$res" == *"entry"* ]] && pass "mutation (entry): a name added to share/env.list and not to the entry is caught" || fail "mutation list: $(printf '%s' "$res" | head -c 200)"
cp "$ROOT/share/env.list" "$T/share/env.list"
printf 'package x\nimport "os"\nfunc f() { _ = os.Getenv("SAFE_X") }\n' > "$T/cmd/x/main.go"
res="$(python3 -I "$LINT" --root "$T" 2>&1)" || true
[[ "$res" == *"go:"* ]] && pass "mutation (go): a Go file reading a SAFE_* name is caught" || fail "mutation go: $(printf '%s' "$res" | head -c 200)"
printf 'package x\nfunc f() { _, _ = h.Caller.Lookup("SAFE_UNLISTED_GO") }\n' > "$T/cmd/x/main.go"
res="$(python3 -I "$LINT" --root "$T" 2>&1)" || true
[[ "$res" == *"go: looks up SAFE_UNLISTED_GO"* ]] && pass "mutation (go): a SAFE_* name looked up in the set-aside environment and not on the list is caught" || fail "mutation go lookup: $(printf '%s' "$res" | head -c 200)"
rm -f "$T/cmd/x/main.go"
mkdir -p "$T/internal/host"
printf 'package host\nvar a = callerenv.Capture(os.Environ())\n' > "$T/internal/host/host.go"
res="$(python3 -I "$LINT" --root "$T" 2>&1)" || true
[[ "$res" != *"internal/host/host.go"* ]] && pass "the entry of the ported programs takes the whole environment once" || fail "go entry: $(printf '%s' "$res" | head -c 200)"
printf 'package host\nvar a = callerenv.Capture(os.Environ())\nvar b = callerenv.Capture(os.Environ())\n' > "$T/internal/host/host.go"
res="$(python3 -I "$LINT" --root "$T" 2>&1)" || true
[[ "$res" == *"internal/host/host.go:3: go:"* ]] && pass "mutation (go): a second read of the whole environment is caught" || fail "mutation go entry: $(printf '%s' "$res" | head -c 200)"
rm -rf "$T/internal/host"

rm -f "$T/cmd/x/main.go"
# the computed name (the reviewer's mutation): a read of the caller's environment under a name nobody can list
mutant "computed" bin/safe-audit '0,/^SAFE_AUDIT_NO_INIT=0$/s//SAFE_AUDIT_NO_INIT=0\nunlisted_n="$(printf "%s" SOME_NAME)"; unlisted_v="$(safe_caller_val "$unlisted_n")"/'
mutant "computed" bin/safe-audit '0,/^SAFE_AUDIT_NO_INIT=0$/s//SAFE_AUDIT_NO_INIT=0\nunlisted_n="$(printf "%s" SOME_NAME)"; unlisted_v="${!unlisted_n-}"/'
mutant "computed" bin/safe-run '0,/^# --- end of the environment entry ---$/s//&\nunlisted_n="$(printf "%s" SOME_NAME)"; unlisted_v="$(safe_caller_val "${unlisted_n}x")"/'
# the literal-loop exception ends with the loop (review round 2): a name given another value after the `done`, or inside the loop, is a computed name again
mutant "computed" bin/safe-audit '0,/^SAFE_AUDIT_NO_INIT=0$/s//SAFE_AUDIT_NO_INIT=0\nfor lit_n in FIRST_NAME SECOND_NAME; do :; done\nlit_n="$(printf "%s" SOME_NAME)"; unlisted_v="$(safe_caller_val "$lit_n")"/'
mutant "computed" bin/safe-audit '0,/^SAFE_AUDIT_NO_INIT=0$/s//SAFE_AUDIT_NO_INIT=0\nfor lit_n in FIRST_NAME SECOND_NAME; do\n  :\ndone\nunlisted_v="$(safe_caller_val "$lit_n")"/'
mutant "computed" bin/safe-audit '0,/^SAFE_AUDIT_NO_INIT=0$/s//SAFE_AUDIT_NO_INIT=0\nfor lit_n in FIRST_NAME SECOND_NAME; do\n  lit_n="$(printf "%s" SOME_NAME)"\n  unlisted_v="${!lit_n-}"\ndone/'
# a literal loop is not refused; an allow entry that nothing uses is
cp "$ROOT/bin/safe-audit" "$T/bin/safe-audit"; sed -i -E '0,/^SAFE_AUDIT_NO_INIT=0$/s//SAFE_AUDIT_NO_INIT=0\nfor lit_n in FIRST_NAME SECOND_NAME; do unlisted_v="$(safe_caller_val "$lit_n")"; done/' "$T/bin/safe-audit"
res="$(python3 -I "$LINT" --root "$T" 2>&1)" || true
[[ "$res" != *"computed"* ]] && pass "a name that is the variable of a literal for-loop is accepted" || fail "literal loop refused: $(printf '%s' "$res" | head -c 200)"
cp "$ROOT/bin/safe-audit" "$T/bin/safe-audit"
mkdir -p "$T/tests/contract"; cp "$ROOT/tests/contract/env_lint.allow" "$T/tests/contract/"; printf 'bin/safe\tnothing of this line exists\tstale claim\n' >> "$T/tests/contract/env_lint.allow"
res="$(python3 -I "$LINT" --root "$T" 2>&1)" || true
[[ "$res" == *"stale"* ]] && pass "an allow entry no site uses is caught as stale" || fail "stale allow entry: $(printf '%s' "$res" | head -c 200)"

printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
