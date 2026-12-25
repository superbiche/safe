#!/usr/bin/env bash
# LIVE suite — puts the runner in front of the marker lines of the machine's
# actual gate wrappers, with a body that only says it was started. The hermetic install suite covers refusal and exec
# behavior; this catches an installed wrapper/marker topology that fixtures
# cannot represent.
set -uo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
export SAFE_TEST_ISOLATION_KEEP_TOOLS=1
safe_test_setup_isolation || exit 1
export SAFE_TEST_FRONT_HOME=1   # the cases set HOME per case (or per command) and stage the operator's scanners, exports and Sync directory under it: the front takes it as the home of the record (a test parameter: no program reads HOME for a root)

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/tests/lib/safe-core.sh"
LAYOUT_OF_THE_SUITE="$(safe_test_default_layout "$ROOT")" || { echo "FAIL - the programs of the suite could not be laid out"; exit 1; }   # the programs this suite runs: a layout of its own (never bin/ of the checkout: that would use the checkout's shared dev roots)
SAFE_RUN="$(safe_test_front "$LAYOUT_OF_THE_SUITE")/safe-run"
PASS=0
FAIL=0

pass() { printf 'ok - %s\n' "$1"; PASS=$((PASS + 1)); }
fail() { printf 'FAIL - %s\n' "$1"; FAIL=$((FAIL + 1)); }

# The machine's wrapper of a tool: the first program of that name on PATH whose
# second line is the tool's own marker. A session may put the real tool, or a
# version manager's shim, before it: that order must not change the answer.
wrapper_of() { # <tool>
  local candidate second
  while IFS= read -r candidate; do
    second="$(head -n 2 -- "$candidate" 2>/dev/null | tr -d '\0' | tail -n 1)"
    [[ "$second" != "# safe-gate-wrapper v1 tool=$1" ]] || { printf '%s\n' "$candidate"; return 0; }
  done < <(type -aP "$1")
  return 1
}
# That wrapper, copied into <dir> with its own first two lines (the interpreter
# and the marker) and a body that prints a mark.
stand_in() { # <dir> <tool>
  local found
  found="$(wrapper_of "$2")" || return 1
  mkdir -p "$1" || return 1
  { head -n 2 -- "$found" | tr -d '\0'; printf '\nprintf "STARTED %%s\\n" "$*"\n'; } > "$1/$2" 2>/dev/null
  chmod +x "$1/$2"
}
starts() { # <path> <tool>: whether the runner hands the tool to the wrapper it finds on <path>
  [[ "$(PATH="$1" "$SAFE_RUN" --no-init "$2" --version 2>/dev/null </dev/null)" == "STARTED --version" ]]
}

WORK=$(mktemp -d "${TMPDIR:-/tmp}/safe-live-shim-delegation.XXXXXX") || exit 1
safe_test_compose_exit_trap "rm -rf -- \"\$WORK\""

found=0
missing=()
for tool in npm go mise; do
  if stand_in "$WORK/wrappers" "$tool" && starts "$WORK/wrappers" "$tool"; then
    found=$((found + 1))
    pass "the runner takes the machine's ${tool} for its gate wrapper"
  else
    missing+=("$tool")
  fi
done

if (( found == 0 )); then
  printf 'SKIP: no gate-bound npm/go/mise target on PATH; live shim-delegation checks skipped\n'
  exit 0
fi

if (( found != 3 )); then
  fail "partial gate surface: missing ${missing[*]}"
else
  # A marked wrapper remains gate-bound through a symlink at the requested name.
  mkdir -p "$WORK/linked"
  ln -s "$WORK/wrappers/npm" "$WORK/linked/npm"
  if starts "$WORK/linked" npm; then
    pass "the npm marker is accepted through a symlink"
  else
    fail "a symlink to the npm gate wrapper was not accepted"
  fi

  # A mise argv0 shim may be named npm but its marker names mise; accepting it
  # would bypass `safe gate npm`.
  mkdir -p "$WORK/wrong-marker"
  ln -s "$WORK/wrappers/mise" "$WORK/wrong-marker/npm"
  if starts "$WORK/wrong-marker" npm; then
    fail "an npm path whose marker belongs to mise was accepted"
  else
    pass "a mise-marked npm shim is refused"
  fi
fi

printf '%s passed, %s failed\n' "$PASS" "$FAIL"
(( FAIL == 0 ))
