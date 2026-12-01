#!/usr/bin/env bash
# The roots lint (ticket 1682, B2): no program, library, adapter, installer or Go file expands a root selector, HOME or XDG_* (or names the caller's keyring or version-manager directory)
# outside the functions listed in tests/contract/roots-allow.txt, each with the one sentence that says why it belongs to the caller. One fixture per rule under tests/fixtures/roots-lint/
# must be caught; a clean fixture must pass; an exception without its sentence, and one for a function that no longer needs it, are findings of their own.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LINT="$ROOT/tests/contract/roots_lint.py"
PASS_COUNT=0; FAIL_COUNT=0
pass() { printf 'ok - %s\n' "$*"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { printf 'not ok - %s\n' "$*" >&2; FAIL_COUNT=$((FAIL_COUNT + 1)); }

out="$(python3 -I "$LINT" --root "$ROOT" --allow "$ROOT/tests/contract/roots-allow.txt" 2>&1)" && rc=0 || rc=$?
if [[ "$rc" == 0 && -z "$out" ]]; then pass "the tree expands no root selector, HOME or XDG_* outside the functions listed in roots-allow.txt (each with its sentence)"
else fail "the tree: $out"; fi

fixture() { # <name> <rule text expected in the findings | CLEAN> <file>...
  local name="$1" want="$2" dir="$ROOT/tests/fixtures/roots-lint/$1"; shift 2
  local files=("$@") res rc2=0
  res="$(python3 -I "$LINT" --root "$dir" --allow "$dir/allow.txt" --files "${files[@]}" 2>&1)" || rc2=$?
  if [[ "$want" == CLEAN ]]; then
    [[ "$rc2" == 0 && -z "$res" ]] && pass "fixture $name: an expansion inside a listed function, with its sentence, is accepted" || fail "fixture $name: expected clean, got rc=$rc2 $res"
  else
    [[ "$rc2" == 1 && "$res" == *"$want"* ]] && pass "fixture $name: caught ($want)" || fail "fixture $name: expected a finding with '$want', got rc=$rc2 '$res'"
  fi
}
fixture selector "selector in x" bin/safe
fixture home-top "home in <top>" bin/safe
fixture xdg "xdg in x" bin/safe
fixture caller-dir "caller-dir in x" bin/safe
fixture go-home "go-home in main" cmd/x/main.go
fixture go-userhome "go-home in main" cmd/x/main.go
fixture go-selector "go-selector in main" cmd/x/main.go
fixture go-xdg "go-xdg in main" cmd/x/main.go
fixture empty-sentence "an exception without its one sentence" bin/safe
fixture clean CLEAN bin/safe
# a listed function that no longer expands anything is itself a finding (checked over the whole tree of the fixture, not a file list)
res="$(python3 -I "$LINT" --root "$ROOT/tests/fixtures/roots-lint/stale-allow" --allow "$ROOT/tests/fixtures/roots-lint/stale-allow/allow.txt" 2>&1)" && rc2=0 || rc2=$?
[[ "$rc2" == 1 && "$res" == *"no longer expands a root"* ]] && pass "fixture stale-allow: an exception for a function that no longer needs it is caught" || fail "fixture stale-allow: rc=$rc2 '$res'"

printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
