#!/usr/bin/env bash
# The environment lint (ticket 1682, B3), derived from the code: tests/contract/env_lint.py holds that the programs take their caller's environment once, that a SAFE_* name they look up in it is on
# share/env.list, that the names their entry accepts are the rows of that list, and that a read under a name that is not a literal has a written reason. One fixture per rule must be caught.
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
lint() { python3 -I "$LINT" --root "$1" 2>&1 || true; }

out="$(lint "$ROOT")"
if [[ -z "$out" ]]; then pass "the tree: the caller's environment is taken once, every SAFE_* name looked up in it is listed, every computed read has its reason"
else fail "the tree: $out"; fi
# The installer script is the one shell program: it takes one SAFE_* name, which the releases up to 1.81.1 set, and no other.
names="$(grep -ohE 'SAFE_[A-Z0-9_]+' "$ROOT/install.sh" "$ROOT/uninstall.sh" | LC_ALL=C sort -u | tr '\n' ' ')"
[[ "$names" == "SAFE_RELEASE_FOLLOW_CHECKOUT SAFE_RELEASE_FOLLOW_FLAGS_JSON " ]] && pass "install.sh and uninstall.sh name no other SAFE_* variable than the two of an older release" || fail "install.sh names: $names"

# mutants of the tree: the lint runs over a copy
T="$SAFE_TEST_ROOT/mutant"; mkdir -p "$T"
fresh() { rm -rf "${T:?}"/*; mkdir -p "$T/share" "$T/tests/contract"; cp -r "$ROOT/cmd" "$ROOT/internal" "$T/"; cp "$ROOT/share/env.list" "$T/share/"; cp "$ROOT/tests/contract/env_lint.allow" "$T/tests/contract/"; }
caught() { # <what the finding says> <the mutation>
  local res; res="$(lint "$T")"
  if [[ "$res" == *"$1"* ]]; then pass "mutation: $2 is caught"; else fail "mutation: $2 is not caught: $(head -c 200 <<<"$res")"; fi
  fresh
}
fresh
[[ -z "$(lint "$T")" ]] && pass "the copy without a mutation is clean" || fail "the copy: $(lint "$T" | head -c 200)"
printf 'SAFE_NEW_UNLISTED_KEEP\tsafe\ta name added to the list and not to the entry\n' >> "$T/share/env.list"
caught "entry: Deadlines" "a name on share/env.list that the entry does not accept"
sed -i 's/"CLAUDECODE", //' "$T/internal/callerenv/env.go"
caught "entry: AgentMarkers" "an agent marker the entry forgets"
mkdir -p "$T/cmd/x"; printf 'package x\nimport "os"\nfunc f() { _ = os.Getenv("SAFE_X") }\n' > "$T/cmd/x/main.go"
caught "cmd/x/main.go:3: go: reads" "a Go file that reads a SAFE_* name"
mkdir -p "$T/cmd/x"; printf 'package x\nfunc f() { _, _ = h.Caller.Lookup("SAFE_UNLISTED_GO") }\n' > "$T/cmd/x/main.go"
caught "go: looks up SAFE_UNLISTED_GO" "a SAFE_* name looked up in the set-aside environment and not on the list"
mkdir -p "$T/cmd/x"; printf 'package x\nfunc f() { _ = h.Caller.Get("SAFE_CONFIG_DIR") }\n' > "$T/cmd/x/main.go"
caught "go: looks up SAFE_CONFIG_DIR" "a name the list says is ignored, looked up all the same"
printf 'var again = callerenv.Capture(os.Environ())\n' >> "$T/internal/host/host.go"
caught "go: reads a SAFE_* name or the whole environment" "a second read of the whole environment"
mkdir -p "$T/cmd/x"; printf 'package x\nfunc f(name string) { _ = h.Caller.Get("SOME_" + name) }\n' > "$T/cmd/x/main.go"
caught "cmd/x/main.go:2: computed" "a read under a computed name"
printf 'cmd/safe-core/main.go\tnothing of this line exists\tstale claim\n' >> "$T/tests/contract/env_lint.allow"
caught "stale" "an allow entry no site uses"

printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
