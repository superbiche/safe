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
cp "$ROOT/bin/safe" "$ROOT/bin/safe-run" "$ROOT/bin/safe-audit" "$T/bin/"; cp "$ROOT/lib/gate-lib.sh" "$T/lib/"; cp "$ROOT/share/env.list" "$T/share/"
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

printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
