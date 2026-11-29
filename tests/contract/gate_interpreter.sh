#!/usr/bin/env bash
# The interpreter safe's programs start under (ticket 1682, B1).
#
# install.sh writes `#!<absolute system bash> -p` as the first line of safe, safe-run, safe-audit and every wrapper, from /usr/bin/bash or /bin/bash, and
# refuses when neither exists. `bash -p` imports no exported function, ignores SHELLOPTS and does not read BASH_ENV; the absolute path ignores a `bash`
# placed first on PATH. Where a program starts a shell itself it starts `"$BASH" -p` (bash reads BASH_ENV for `bash -c` and `bash -lc` too).
#
# Held in three ways: (1) the installed first lines; (2) one case per vector on a REAL installation (isolated home): the blocklisted fixture is still
# refused (104) and the planted code never ran; (3) a static lint on every place the four programs start a shell, with a mutation fixture, and a
# refusal case for an installer that finds no bash.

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
PROGRAMS=(bin/safe lib/gate-lib.sh bin/safe-audit bin/safe-run)

# ---- 1. the lint: every place a program starts a shell starts "$BASH" -p ----------------------------------------------------------------------
# lint_shell_starts <file>: prints each command line that starts a shell by name (bash, sh, zsh, env bash) or by "${BASH}" without -p. Text sent to a
# REMOTE host (ssh ... "bash -lc ...", `| ssh_batch ... "bash -s"`) and the container's own sh (podman) are not this machine's interpreter; they are
# listed in SHELL_START_OK by their fragment.
SHELL_START_OK='ssh_batch "\$host"|ssh -t -o|^[0-9]+:[[:space:]]*sh -c "(\$in_cmd|npm install)|^[0-9]+:[[:space:]]*(printf|err|warn|info|echo)[[:space:]]|release_follow_refuse'
lint_shell_starts() {
  grep -nE '(^|[[:space:]"(`;|&])(bash|sh|zsh|dash)[[:space:]]+(-[a-zA-Z]+[[:space:]]+)*-[a-zA-Z]*[cl]|"\$\{?BASH\}?"[[:space:]]+(-[a-z]+|[^-[:space:]])|(^|[[:space:]])env[[:space:]]+(bash|sh)\b|\bbash[[:space:]]+install\.sh|(^|[|[:space:]])bash[[:space:]]+-s\b' "$1" \
    | grep -vE '^[0-9]+:[[:space:]]*#' | grep -vE "$SHELL_START_OK" | grep -vE '"\$\{?BASH\}?" -p( |$)' || true
}
for f in "${PROGRAMS[@]}"; do
  out="$(lint_shell_starts "$ROOT/$f")"
  if [[ -z "$out" ]]; then pass "lint: $f starts every shell it starts as \"\$BASH\" -p"; else printf '%s\n' "$out" >&2; fail "lint: $f starts a shell without -p or by name"; fi
done
for fixture in 'bash -c true' 'bash -lc true' 'sh -c true' '"${BASH}" -c true' 'env bash -c true' 'bash install.sh --all' '"$BASH" install.sh --all'; do
  mutant="$TEST_ROOT/shell-start-mutant"
  { printf 'x() {\n'; printf '  %s\n' "$fixture"; printf '}\n'; } > "$mutant"
  if [[ -n "$(lint_shell_starts "$mutant")" ]]; then pass "lint mutation: '$fixture' is seen"; else fail "lint mutation: '$fixture' is not seen"; fi
done
mutant="$TEST_ROOT/shell-start-ok"; printf 'x() {\n  "$BASH" -p -c true\n  "${BASH}" -p -lc true\n}\n' > "$mutant"
[[ -z "$(lint_shell_starts "$mutant")" ]] && pass "lint: \"\$BASH\" -p is accepted" || fail "lint: \"\$BASH\" -p is refused"

# ---- 2. the installer: the interpreter line, and a refusal without a bash ----------------------------------------------------------------------
if ! command -v jq >/dev/null 2>&1; then printf 'SKIP: jq is unavailable\n'; finish; exit; fi
# shellcheck source=tests/lib/real-tool.sh
. "$ROOT/tests/lib/real-tool.sh"
if ! real_tool go >/dev/null 2>&1; then printf 'SKIP: no real Go toolchain: install.sh cannot build safe-core\n'; finish; exit; fi

INST="$TEST_ROOT/inst"; mkdir -p "$INST"
BIN="$INST/.local/bin"
STUBS="$TEST_ROOT/stubs"; MARK="$TEST_ROOT/ran"; mkdir -p "$STUBS" "$MARK" "$TEST_ROOT/planted"
printf '#!/usr/bin/env bash\nprintf "REAL npm %%s\\n" "$*" >> %q\nexit 0\n' "$TEST_ROOT/delegated" > "$STUBS/npm"; chmod +x "$STUBS/npm"
BASE_PATH="$BIN:$STUBS:/usr/bin:/bin"
GOPATH_DIR="$(dirname "$(real_tool go)")"

# an installer that finds no bash in /usr/bin or /bin refuses and writes nothing
NOBASH="$TEST_ROOT/nobash-repo"; mkdir -p "$NOBASH" "$TEST_ROOT/inst-nobash"
cp -R "$ROOT/." "$NOBASH/" 2>/dev/null || true
sed -i 's|for _candidate in /usr/bin/bash /bin/bash; do|for _candidate in /nonexistent/bash; do|' "$NOBASH/install.sh"
rc=0
( cd "$NOBASH" && env -i HOME="$TEST_ROOT/inst-nobash" PATH="$GOPATH_DIR:/usr/bin:/bin" bash install.sh --run --audit --wrappers ) >"$TEST_ROOT/nobash.log" 2>&1 || rc=$?
if (( rc != 0 )) && grep -q 'no bash in /usr/bin or /bin' "$TEST_ROOT/nobash.log" && [[ ! -e "$TEST_ROOT/inst-nobash/.local/bin/safe" ]]; then
  pass "install.sh with no bash in /usr/bin or /bin refuses, names the two directories and the package, and installs nothing"
else
  fail "install.sh without a system bash: rc=$rc; $(tail -n 2 "$TEST_ROOT/nobash.log")"
fi
rm -rf "$NOBASH"

install_log="$TEST_ROOT/install.log"
if ! ( cd "$ROOT" && env -i HOME="$INST" PATH="$GOPATH_DIR:/usr/bin:/bin" bash install.sh --run --audit --wrappers ) >"$install_log" 2>&1; then
  tail -n 20 "$install_log" >&2; fail "install.sh could not be run into the isolated home"; finish; exit 1
fi
. "$ROOT/tests/lib/safe-core.sh"
safe_test_deny_network "$BIN" "$TEST_ROOT/netdeny" || { fail "the installed copies could not be given the refusing curl"; exit 1; }
RUN_CONFIG="$INST/.config/safe/run"; mkdir -p "$RUN_CONFIG"
printf '{"packages":{"blockme":{"reason":"harness blocklist"}}}\n' > "$RUN_CONFIG/blocked.json"

want='#!/usr/bin/bash -p'; [[ -x /usr/bin/bash ]] || want='#!/bin/bash -p'
bad=""; n=0
for f in safe safe-run safe-audit npm pnpm pnpx yarn bun pip pip3 uv cargo go composer mise; do
  [[ -f "$BIN/$f" ]] || { bad+=" $f(missing)"; continue; }
  n=$((n + 1))
  [[ "$(head -n 1 "$BIN/$f")" == "$want" ]] || bad+=" $f"
done
if [[ -z "$bad" && $n -ge 14 ]]; then pass "installed: the first line of safe, safe-run, safe-audit and every wrapper ($n files) is '$want'"; else fail "installed first line is not '$want' in:$bad"; fi
[[ "$(sed -n 2p "$BIN/npm")" == '# safe-gate-wrapper v1 tool=npm' ]] && pass "installed: the wrapper marker (line 2) is unchanged by the first-line rewrite" || fail "installed: the wrapper marker moved"

# ---- 3. one case per vector, on the real installation -------------------------------------------------------------------------------------------
gated() { # <env words...> -- <command...>: prints the exit status
  local -a words=()
  while [[ "${1:-}" != -- ]]; do words+=("$1"); shift; done
  shift
  : > "$TEST_ROOT/delegated"; : > "$MARK/ran"
  local rc=0
  ( cd "$TEST_ROOT" && env -i HOME="$INST" PATH="${GATED_PATH:-$BASE_PATH}" LANG=C TMPDIR="$TEST_ROOT" "${words[@]}" "$@" </dev/null >"$TEST_ROOT/out" 2>"$TEST_ROOT/err" ) || rc=$?
  printf '%s' "$rc"
}
refused_and_unplanted() { # <label> <status>
  if [[ "$2" == 104 && ! -s "$TEST_ROOT/delegated" && ! -s "$MARK/ran" ]]; then
    pass "$1: the blocklisted fixture is refused (104), nothing was delegated and the planted code never ran"
  else
    fail "$1: exit $2, delegated: $(cat "$TEST_ROOT/delegated"), planted ran: $(cat "$MARK/ran"); $(tail -n 2 "$TEST_ROOT/err")"
  fi
}
rc="$(gated -- npm install -g blockme)"
[[ "$rc" == 104 && ! -s "$TEST_ROOT/delegated" ]] && pass "baseline: refused (104) through the installed wrapper" || fail "baseline: exit $rc; $(tail -n 2 "$TEST_ROOT/err")"

# BASH_ENV: a file whose function replaces `timeout` (the gate's own bound on the audit) and marks its run
printf 'timeout() { printf "BASH_ENV-ran\\n" >> %q; return 0; }\nprintf "BASH_ENV-file\\n" >> %q\n' "$MARK/ran" "$MARK/ran" > "$TEST_ROOT/planted/benv.sh"
refused_and_unplanted "BASH_ENV naming a file that replaces timeout" "$(gated "BASH_ENV=$TEST_ROOT/planted/benv.sh" -- npm install -g blockme)"
# an exported function named timeout (bash imports it unless -p)
rc="$(gated "BASH_FUNC_timeout%%=() { printf 'func-ran\\n' >> $MARK/ran; return 0; }" -- npm install -g blockme)"
refused_and_unplanted "an exported function named timeout" "$rc"
# SHELLOPTS: noexec (nothing runs, exit 0) and xtrace (a trace of the gate on stderr)
refused_and_unplanted "SHELLOPTS=noexec" "$(gated SHELLOPTS=noexec -- npm install -g blockme)"
rc="$(gated SHELLOPTS=xtrace -- npm install -g blockme)"
if [[ "$rc" == 104 ]] && ! grep -q '^+' "$TEST_ROOT/err"; then pass "SHELLOPTS=xtrace: refused (104) and no trace of the gate on stderr"; else fail "SHELLOPTS=xtrace: exit $rc, trace lines: $(grep -c '^+' "$TEST_ROOT/err")"; fi
# a bash first on PATH
mkdir -p "$TEST_ROOT/shadow"
printf '#!/usr/bin/bash\nprintf "bash-on-path\\n" >> %q\nexec /usr/bin/bash "$@"\n' "$MARK/ran" > "$TEST_ROOT/shadow/bash"; chmod +x "$TEST_ROOT/shadow/bash"
cp "$TEST_ROOT/shadow/bash" "$TEST_ROOT/shadow/sh"
GATED_PATH="$TEST_ROOT/shadow:$BASE_PATH" refused_and_unplanted "a bash and an sh first on PATH" "$(GATED_PATH="$TEST_ROOT/shadow:$BASE_PATH" gated -- npm install -g blockme)"

# the dispatcher's own install route (`safe install --host`), under the same vectors
for vec in "BASH_ENV=$TEST_ROOT/planted/benv.sh" "SHELLOPTS=noexec" "SHELLOPTS=xtrace"; do
  rc="$(gated "$vec" -- "$BIN/safe" install --host --yes blockme@1.0.0)"
  if [[ "$vec" == SHELLOPTS=xtrace ]]; then
    if [[ "$rc" == 104 ]] && ! grep -q '^+' "$TEST_ROOT/err"; then pass "safe install --host under $vec: refused (104), no trace"; else fail "safe install --host under $vec: exit $rc"; fi
  else
    refused_and_unplanted "safe install --host under $vec" "$rc"
  fi
done

# the same vectors against the other programs: safe-audit and safe-run started directly
for prog in safe safe-audit safe-run; do
  : > "$MARK/ran"
  ( cd "$TEST_ROOT" && env -i HOME="$INST" PATH="$BASE_PATH" LANG=C BASH_ENV="$TEST_ROOT/planted/benv.sh" "$BIN/$prog" --version </dev/null >/dev/null 2>&1 ) || true
  [[ ! -s "$MARK/ran" ]] && pass "BASH_ENV: $prog --version did not read the file" || fail "BASH_ENV: $prog read the planted file"
done

# the sites where a program starts a shell. What a case can reach: the machine runner (`"$BASH" -p -lc`) through `safe audit setup --machine local`.
# What none can: the library's two `"${BASH}" -p -c` hops and the lane's pin hop. On the bash of this machine (5.3.9) a non-login `bash -c` does not read
# BASH_ENV at all (measured: `-c` 0 reads, `-lc` 1), so a case that plants BASH_ENV cannot tell `-p -c` from `-c`; the lint above (with its fixtures) is the
# rule that fails without the flag. The release updater's installer call needs a signed tag; the same lint holds it (fixture `"$BASH" install.sh`).
: > "$MARK/ran"
( cd "$TEST_ROOT" && env -i HOME="$INST" PATH="$BASE_PATH" LANG=C BASH_ENV="$TEST_ROOT/planted/benv.sh" SAFE_AUDIT_NO_INIT=1 \
  "$BIN/safe-audit" setup --machine local </dev/null >"$TEST_ROOT/setup-local.out" 2>&1 ) || true
[[ -s "$TEST_ROOT/setup-local.out" ]] || fail "BASH_ENV: safe audit setup --machine local printed nothing (the case did not reach the runner)"
[[ ! -s "$MARK/ran" ]] && pass "BASH_ENV: safe-audit's machine runner (bash -p -lc) did not read the file" || fail "BASH_ENV: safe-audit's machine runner read the planted file"

finish
