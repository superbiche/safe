#!/usr/bin/env bash
# The interpreter safe's programs start under (ticket 1682, B1).
#
# install.sh writes `#!<absolute system bash> -p` as the first line of safe, safe-run, safe-audit and every wrapper, from /usr/bin/bash or /bin/bash, and
# refuses when neither exists. `bash -p` imports no exported function, ignores SHELLOPTS and does not read BASH_ENV; the absolute path ignores a `bash`
# placed first on PATH. Where a program starts a shell itself (`bash -c`) it starts
# `"$BASH" --norc --noprofile -p -c`: `-p` closes BASH_ENV, but a `bash -c` whose stdin is a socket (an agent harness) or whose parent level sees SSH_CLIENT takes bash's
# "started by a remote shell" path and sources $HOME/.bashrc, and a login shell sources the profile, `-p` or not; `--norc --noprofile` closes both (measured on bash 5.3.9:
# without it a HOME holding a .bashrc, SSH_CLIENT and SHLVL=-1 ran the file inside the hop). A script started by its first line reads neither.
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
# the library is sourced by itself in a few white-box cases below: it takes the entry's accessors from the dispatcher's own text (ticket 1682, B3)
{ printf 'SAFE_ENTRY=0; SAFE_GATE_START_ERRFD=; declare -A SAFE_CALLER_ENV=(); SAFE_DELEGATE_OVERRIDES=(); SAFE_SYSTEM_PATH=/usr/bin:/bin\n'; sed -n '/^# One variable of the caller.s: its value/,/^# --- end of the environment entry ---$/p' "$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/bin/safe"; } > "$TEST_ROOT/accessors.sh"
safe_test_compose_exit_trap "rm -rf \"\$TEST_ROOT\""
PROGRAMS=(bin/safe lib/gate-lib.sh bin/safe-audit bin/safe-run)

# ---- 1. the lint: every place a program starts a shell starts "$BASH" -p ----------------------------------------------------------------------
# lint_shell_starts <file>: prints each command line that starts a shell by name (bash, sh, zsh, env bash) or by "${BASH}" without -p. Text sent to a
# REMOTE host (ssh ... "bash -lc ...", `| ssh_batch ... "bash -s"`) and the container's own sh (podman) are not this machine's interpreter; they are
# listed in SHELL_START_OK by their fragment.
SHELL_START_OK='ssh_batch "\$host"|ssh -t -o|^[0-9]+:[[:space:]]*sh -c "(\$in_cmd|npm install)|^[0-9]+:[[:space:]]*(printf|err|warn|info|echo)[[:space:]]|release_follow_refuse'
lint_shell_starts() {
  grep -nE '(^|[[:space:]"(`;|&])(bash|sh|zsh|dash)[[:space:]]+(-[a-zA-Z]+[[:space:]]+)*-[a-zA-Z]*[cl]|"\$\{?BASH\}?"[[:space:]]+(-{1,2}[a-z]+|[^-[:space:]])|(^|[[:space:]])env[[:space:]]+(bash|sh)\b|\bbash[[:space:]]+install\.sh|(^|[|[:space:]])bash[[:space:]]+-s\b' "$1" \
    | grep -vE '^[0-9]+:[[:space:]]*#' | grep -vE "$SHELL_START_OK" | grep -vE '"\$\{?BASH\}?" --norc --noprofile -p (-c |[^-[:space:]])' || true
}
for f in "${PROGRAMS[@]}"; do
  out="$(lint_shell_starts "$ROOT/$f")"
  if [[ -z "$out" ]]; then pass "lint: $f starts every shell it starts as \"\$BASH\" -p"; else printf '%s\n' "$out" >&2; fail "lint: $f starts a shell without -p or by name"; fi
done
for fixture in 'bash -c true' 'bash -lc true' 'sh -c true' '"${BASH}" -c true' 'env bash -c true' 'bash install.sh --all' '"$BASH" install.sh --all' '"$BASH" -p -c true' '"$BASH" -p install.sh --all' '"$BASH" -p -lc true' '"${BASH}" --norc -p -c true' '"$BASH" --noprofile -p -c true'; do
  mutant="$TEST_ROOT/shell-start-mutant"
  { printf 'x() {\n'; printf '  %s\n' "$fixture"; printf '}\n'; } > "$mutant"
  if [[ -n "$(lint_shell_starts "$mutant")" ]]; then pass "lint mutation: '$fixture' is seen"; else fail "lint mutation: '$fixture' is not seen"; fi
done
mutant="$TEST_ROOT/shell-start-ok"; printf 'x() {\n  "$BASH" --norc --noprofile -p -c true\n  "${BASH}" --norc --noprofile -p -c "$cmd"\n  "$BASH" --norc --noprofile -p install.sh --all\n}\n' > "$mutant"
[[ -z "$(lint_shell_starts "$mutant")" ]] && pass "lint: \"\$BASH\" --norc --noprofile -p -c and a script run by \"\$BASH\" --norc --noprofile -p are accepted" || fail "lint: the accepted forms are refused"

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
( cd "$NOBASH" && env -i HOME="$TEST_ROOT/inst-nobash" PATH="$GOPATH_DIR:/usr/bin:/bin" bash install.sh --home-dir "$TEST_ROOT/inst-nobash" --run --audit --wrappers ) >"$TEST_ROOT/nobash.log" 2>&1 || rc=$?
if (( rc != 0 )) && grep -q 'no bash in /usr/bin or /bin' "$TEST_ROOT/nobash.log" && [[ ! -e "$TEST_ROOT/inst-nobash/.local/bin/safe" ]]; then
  pass "install.sh with no bash in /usr/bin or /bin refuses, names the two directories and the package, and installs nothing"
else
  fail "install.sh without a system bash: rc=$rc; $(tail -n 2 "$TEST_ROOT/nobash.log")"
fi
rm -rf "$NOBASH"

install_log="$TEST_ROOT/install.log"
if ! ( cd "$ROOT" && env -i HOME="$INST" PATH="$GOPATH_DIR:/usr/bin:/bin" bash install.sh --home-dir "$INST" --run --audit --wrappers ) >"$install_log" 2>&1; then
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

# ---- 4a. a wrapper runs no external command before it hands over --------------------------------------------------------------------------------
# A wrapper is code the caller's PATH reaches first: whatever it looks up by name (`readlink` to find safe-run, `head` and `grep` to recognise a mise wrapper) is decided by the
# caller. The rule: every command word of a wrapper is a builtin that does not look a name up, `exec`, or an absolute path (or one of the three variables the wrapper
# fills itself from absolute paths); no command substitution, no pipe. Static, on the text install.sh wrote; the shims below are the proof.
lint_wrapper() { # <wrapper file>: prints each offence
  local f="$1" raw stripped seg word first
  raw="$(grep -vE '^[[:space:]]*#' "$f")"
  if [[ "$raw" == *'$('* || "$raw" == *'`'* ]]; then printf 'command substitution\n'; fi
  # quoted text and conditions are not commands: blank them, then split what is left into simple commands
  stripped="$(printf '%s\n' "$raw" | sed -E "s/'[^']*'/Q/g; s/\"[^\"]*\"/Q/g; s/\[\[[^]]*\]\]/COND/g")"
  if [[ "$stripped" == *'|'* && "$stripped" != *'||'* ]] || [[ "$(printf '%s' "$stripped" | sed -E 's/\|\|//g')" == *'|'* ]]; then printf 'pipe\n'; fi
  while IFS= read -r seg; do
    seg="${seg#"${seg%%[![:space:]]*}"}"
    [[ -n "$seg" ]] || continue
    # shellcheck disable=SC2086
    set -- $seg
    while [[ $# -gt 0 ]]; do
      case "$1" in
        if|then|else|elif|do|while|until|'!'|'{') shift; continue ;;
        fi|done|esac|'}'|for|COND|'(('*) break ;;
        [A-Za-z_]*=\(*) while [[ $# -gt 0 && "$1" != *')' ]]; do shift; done; shift; continue ;;
        [A-Za-z_]*=*) shift; continue ;;
      esac
      break
    done
    [[ $# -gt 0 ]] || continue
    first="$1"
    case "$first" in
      for|fi|done|COND|'}'|'((') continue ;;
    esac
    if [[ "$first" == exec ]]; then
      shift
      while [[ "${1:-}" == -* ]]; do shift 2; done
      first="${1:-}"
      [[ "$first" == Q ]] && continue
    fi
    case "$first" in
      /*|Q|'"$__r"'|'"$__c"'|'"$__safe_dispatcher"') continue ;;
      command|type|hash|enable|which) printf '%s\n' "$first"; continue ;;
    esac
    if [[ "$(type -t -- "$first" 2>/dev/null)" == builtin ]]; then continue; fi
    printf '%s\n' "$first"
  done < <(printf '%s\n' "$stripped" | sed -E 's/(;|&&|\|\|)/\n/g')
}
for w in "$BIN/mise" "$BIN/npm" "$BIN/yarn" "$BIN/uv"; do
  out="$(lint_wrapper "$w" | paste -sd' ')"
  [[ -z "$out" ]] && pass "lint: ${w##*/}: no command word that is not a builtin, exec or an absolute path" || fail "lint: ${w##*/} runs by name: $out"
done
# the fixtures: what the rule must see (the text the installer wrote before this round, and each kind of lookup)
for fixture in 'readlink -f -- "$0"' '__r="$(readlink -f -- "$0")"' 'LC_ALL=C head -n 2 -- "$c" | grep -q x' 'dirname "$0"' 'exec env x' 'command -v mise' 'cat /etc/hostname | tr a b' 'x=1 sed -n 1p f'; do
  mutant="$TEST_ROOT/wrapper-mutant"; { printf '#!/usr/bin/bash -p\n# safe-gate-wrapper v1 tool=npm\n%s\n' "$fixture"; } > "$mutant"
  [[ -n "$(lint_wrapper "$mutant")" ]] && pass "lint mutation: '$fixture' is seen" || fail "lint mutation: '$fixture' is not seen"
done
mutant="$TEST_ROOT/wrapper-ok"; { printf '#!/usr/bin/bash -p\n# safe-gate-wrapper v1 tool=npm\n__safe_dispatcher=/x/safe\n__r="${__safe_dispatcher%%/*}/safe-run"\n[[ -x "$__r" ]] || exit 100\nIFS=: read -ra d <<< "$PATH"\nexec -a "$0" "$__r" "$@"\n'; } > "$mutant"
[[ -z "$(lint_wrapper "$mutant")" ]] && pass "lint: the forms a wrapper uses are accepted" || fail "lint: refused: $(lint_wrapper "$mutant" | paste -sd' ')"

# a recording shim for each tool a wrapper used to look up, first on the caller's PATH, over each kind of wrapper (a gated name, a runner name reached through a version manager's
# shim, a forwarded shim name); and the review's reproduction: a planted readlink naming a safe-run of its own
WSHIMS="$TEST_ROOT/wshims"; mkdir -p "$WSHIMS" "$TEST_ROOT/mshims" "$TEST_ROOT/atk/rl" "$TEST_ROOT/realmise"
for name in readlink head grep dirname basename cat sed; do
  printf '#!/usr/bin/bash\nprintf "%%s\\n" %q >> %q\nexec /usr/bin/%s "$@"\n' "$name" "$MARK/wrap" "$name" > "$WSHIMS/$name"; chmod +x "$WSHIMS/$name"
done
printf '#!/usr/bin/bash\nprintf "ATTACKER-READLINK\\n" >> %q\nprintf "%%s\\n" %q\n' "$MARK/wrap" "$TEST_ROOT/atk/rl/probe" > "$TEST_ROOT/atk/readlink"; chmod +x "$TEST_ROOT/atk/readlink"
printf '#!/usr/bin/bash\nprintf "ATTACKER-SAFE-RUN %%s\\n" "$*" >> %q\nexit 0\n' "$MARK/wrap" > "$TEST_ROOT/atk/rl/safe-run"; chmod +x "$TEST_ROOT/atk/rl/safe-run"
ln -sf "$BIN/mise" "$TEST_ROOT/mshims/bunx"; ln -sf "$BIN/mise" "$TEST_ROOT/mshims/node"
printf '#!/usr/bin/bash -p\nprintf "REAL-MISE as %%s: %%s\\n" "${0##*/}" "$*" >> %q\n' "$TEST_ROOT/delegated" > "$TEST_ROOT/realmise/mise"; chmod +x "$TEST_ROOT/realmise/mise"
wrap_run() { # <PATH> <command...>: RC, out, err
  local wp="$1"; shift; : > "$MARK/wrap"; : > "$TEST_ROOT/delegated"; RC=0
  ( cd "$TEST_ROOT" && env -i HOME="$INST" PATH="$wp" LANG=C TMPDIR="$TEST_ROOT" "$@" </dev/null >"$TEST_ROOT/out" 2>"$TEST_ROOT/err" ) || RC=$?
}
wrap_run "$WSHIMS:$BIN:$STUBS:/usr/bin:/bin" "$BIN/npm" install -g blockme
[[ "$RC" == 104 && ! -s "$MARK/wrap" ]] && pass "wrapper (a gated name): refused 104, and no recording shim of the caller's PATH ran" || fail "gated wrapper: exit $RC; shims ran: $(sort -u "$MARK/wrap" | paste -sd' ')"
wrap_run "$WSHIMS:$TEST_ROOT/mshims:/usr/bin:/bin" "$TEST_ROOT/mshims/bunx" blockme
[[ "$RC" != 0 && ! -s "$MARK/wrap" ]] && grep -q 'BLOCKED' "$TEST_ROOT/err" && pass "wrapper (a runner name through a version manager's shim): the installed safe-run refused it, no recording shim ran" || fail "runner shim: exit $RC; shims ran: $(sort -u "$MARK/wrap" | paste -sd' '); $(tail -n 2 "$TEST_ROOT/err")"
wrap_run "$TEST_ROOT/atk:$TEST_ROOT/mshims:/usr/bin:/bin" "$TEST_ROOT/mshims/bunx" blockme
[[ "$RC" != 0 ]] && ! grep -q 'ATTACKER' "$MARK/wrap" && grep -q 'BLOCKED' "$TEST_ROOT/err" && pass "wrapper: a planted readlink naming a safe-run of its own decides nothing (the installed safe-run refused, exit $RC)" || fail "planted readlink: exit $RC; ran: $(cat "$MARK/wrap"); $(tail -n 2 "$TEST_ROOT/err")"
wrap_run "$WSHIMS:$TEST_ROOT/mshims:$BIN:$TEST_ROOT/realmise:/usr/bin:/bin" "$TEST_ROOT/mshims/node" --version
[[ ! -s "$MARK/wrap" ]] && grep -q 'REAL-MISE as' "$TEST_ROOT/delegated" && pass "wrapper (a forwarded shim name): the caller's own mise ran, the wrapper looked nothing up by name" || fail "forwarded shim: exit $RC; shims ran: $(sort -u "$MARK/wrap" | paste -sd' '); delegated: $(cat "$TEST_ROOT/delegated")"

# ---- 4. every shell a program starts, every route in -----------------------------------------------------------------------------------------
# The shells: the library's scrub hop (`env -u NAME "$BASH" --norc --noprofile -p -c 'exec -a ...'`), its pin hop (the lane's question to a pinned npm), the auditor's local
# runner (detection and the scans), and the release updater's installer call (`"$BASH" -p install.sh`: a script, which reads neither BASH_ENV nor an rc file). The two `sh -c` of
# safe-run run INSIDE the container, not here.
# The vectors, each planted in a HOME the caller can name (a repository's environment file can set it): (a) BASH_ENV; (b) the remote-shell path of `bash -c`, which sources
# $HOME/.bashrc and is not stopped by `-p`: SSH_CLIENT set, or a socket for stdin (the stdin an agent harness gives its commands), at a shell level the hop sees as 1 (SHLVL=-1
# puts the script's own at 0); (c) a login shell's profile files (`-l`). A hop started `--norc --noprofile -p -c` reads none; one started `-p -c` reads (b), `-p -lc` reads (c).
# Each route is run without a vector and with each vector; the result must be the same and nothing planted may have run.
for f in .bashrc .bash_profile .profile .bash_login; do printf 'printf "%%s\\n" %s >> %q\n' "$f" "$MARK/rc" > "$INST/$f"; done
printf 'printf "BASH_ENV\\n" >> %q\n' "$MARK/rc" > "$TEST_ROOT/planted/benv2.sh"
printf 'import os, socket, sys\na, b = socket.socketpair()\nos.dup2(a.fileno(), 0)\nos.execv(sys.argv[1], sys.argv[1:])\n' > "$TEST_ROOT/sock.py"
MISESTUBS="$TEST_ROOT/misestubs"; mkdir -p "$MISESTUBS"
# the delegate of npm is a version manager's shim (it carries the wrapper marker of mise) and mise is a real program of the caller's PATH: the gate runs `mise` as `npm`
printf '#!/usr/bin/bash\n# safe-gate-wrapper v1 tool=mise\nexit 0\n' > "$MISESTUBS/npm"
printf '#!/usr/bin/bash -p\nprintf "MISE as %%s: %%s\\n" "${0##*/}" "$*" >> %q\n' "$TEST_ROOT/delegated" > "$MISESTUBS/mise"
chmod +x "$MISESTUBS/npm" "$MISESTUBS/mise"
OPHOME="$TEST_ROOT/ophome"; CALLERHOME="$TEST_ROOT/callerhome"; PLANT="$TEST_ROOT/plantbin"; DCFG="$TEST_ROOT/detect-cfg"; DDATA="$TEST_ROOT/detect-data"
mkdir -p "$OPHOME/.local/bin" "$CALLERHOME/.local/bin" "$PLANT" "$DCFG" "$DDATA"
for d in "$OPHOME/.local/bin" "$CALLERHOME/.local/bin" "$PLANT"; do for t in osv-scanner grype syft; do printf '#!/usr/bin/bash -p\nexit 0\n' > "$d/$t"; chmod +x "$d/$t"; done; done
rm -f "$CALLERHOME/.local/bin/osv-scanner" "$PLANT/osv-scanner" "$PLANT/grype" "$OPHOME/.local/bin/grype" "$OPHOME/.local/bin/syft"
: > "$MARK/rc"
printf 'printf "bash_profile\\n" >> %q\nPATH=%q:$PATH\n' "$MARK/rc" "$PLANT" > "$CALLERHOME/.bash_profile"
printf 'printf "bashrc\\n" >> %q\nPATH=%q:$PATH\n' "$MARK/rc" "$PLANT" > "$CALLERHOME/.bashrc"
SAFE_TEST_CORE="$BIN/safe-core"
DL="$(safe_test_layout "$ROOT" "$TEST_ROOT/detect-layout" --operator-home "$OPHOME")"
ROUTE_PATH="$BIN:$MISESTUBS:/usr/bin:/bin"; ROUTE_ENV=()
route_run() { # <vector: none|benv|ssh|sock> <command...>: sets RC; output in out/err, the delegate's record in delegated, what ran in $MARK/rc
  local vec="$1"; shift
  : > "$MARK/rc"; : > "$TEST_ROOT/delegated"
  local -a vw=() pre=()
  case "$vec" in
    benv) vw=(BASH_ENV="$TEST_ROOT/planted/benv2.sh") ;;
    ssh) vw=(SSH_CLIENT=x SHLVL=-1) ;;
    sock) vw=(SHLVL=-1); pre=(/usr/bin/python3 -I "$TEST_ROOT/sock.py") ;;
  esac
  RC=0
  if [[ "$vec" == sock ]]; then
    ( cd "$TEST_ROOT" && env -i HOME="$INST" PATH="$ROUTE_PATH" LANG=C TMPDIR="$TEST_ROOT" ${ROUTE_ENV[@]+"${ROUTE_ENV[@]}"} "${vw[@]}" "${pre[@]}" "$@" >"$TEST_ROOT/out" 2>"$TEST_ROOT/err" ) || RC=$?
  else
    ( cd "$TEST_ROOT" && env -i HOME="$INST" PATH="$ROUTE_PATH" LANG=C TMPDIR="$TEST_ROOT" ${ROUTE_ENV[@]+"${ROUTE_ENV[@]}"} ${vw[@]+"${vw[@]}"} "$@" </dev/null >"$TEST_ROOT/out" 2>"$TEST_ROOT/err" ) || RC=$?
  fi
}
route_case() { # <label> <command...>: the same result with each vector as with none, and nothing planted ran
  local label="$1"; shift
  route_run none "$@"; local base_rc="$RC" base_del base_out
  base_del="$(cat "$TEST_ROOT/delegated")"; base_out="$(cat "$TEST_ROOT/out")"
  [[ -n "$base_del$base_out" ]] || { fail "$label: the route produced nothing without a vector (the case does not reach the shell)"; return; }
  local vec
  for vec in benv ssh sock; do
    route_run "$vec" "$@"
    if [[ ! -s "$MARK/rc" && "$RC" == "$base_rc" && "$(cat "$TEST_ROOT/delegated")" == "$base_del" && "$(cat "$TEST_ROOT/out")" == "$base_out" ]]; then
      pass "$label under $vec: the same result as without it, and no planted file ran"
    else
      fail "$label under $vec: exit $RC (was $base_rc); planted ran: $(sort -u "$MARK/rc" | paste -sd' '); delegate: $(cat "$TEST_ROOT/delegated") (was $base_del)"
    fi
  done
}
# the library's scrub hop is not reachable from a command here: it runs after a clean verdict of the project scan or the package audit, and this installation has no
# scanner and no network. It is driven white box below (the library's own scrub and exec functions, the delegate a version manager's shim); the route in is held by
# `case_project_lane_shells_read_no_rc_file_or_profile` in tests/install/run.sh, where the auditor answers.
# the auditor's local runner (detection): safe audit setup --machine local
ROUTE_ENV=()
route_case "the auditor's local runner (safe audit setup --machine local)" /usr/bin/bash -p "$DL.front/safe-audit" setup --machine local
ROUTE_ENV=()

# what detection records (`safe audit setup`, the scan-side refresh) does not depend on the caller's environment, HOME included: a HOME the caller names whose profile or rc file puts a planted
# scanner on the PATH, or that holds one in its own .local/bin, gets nothing recorded in the tool cache; a scanner under the OPERATOR's home (the passwd entry: a layout assigns it) is the control.
for vec in "login:HOME_NOTE=login" "remote-shell:SSH_CLIENT=x SHLVL=-1"; do
  : > "$MARK/rc"; rm -f "$DCFG/tools.json"
  ( cd "$TEST_ROOT" && env -i HOME="$CALLERHOME" PATH="$PLANT:/usr/bin:/bin" LANG=C SAFE_AUDIT_CONFIG_DIR="$DCFG" SAFE_AUDIT_DATA_DIR="$DDATA" ${vec#*:} \
    /usr/bin/bash -p "$DL.front/safe-audit" setup --machine local </dev/null >"$TEST_ROOT/detect.out" 2>&1 ) || true
  rec="$(jq -c '[.. | strings] | map(select(startswith("/")))' "$DCFG/tools.json" 2>/dev/null || printf 'NOCACHE')"
  if [[ "$rec" != NOCACHE && "$rec" == *"$OPHOME/.local/bin/osv-scanner"* && "$rec" != *"$PLANT"* && "$rec" != *"$CALLERHOME"* && ! -s "$MARK/rc" ]]; then
    pass "detection ($vec side): the scanner under the operator's home is recorded; nothing of the caller's HOME (its profile, its rc file, its .local/bin, a PATH it set) is, and no file of it ran"
  else fail "detection ($vec side): recorded $rec; planted ran: $(sort -u "$MARK/rc" | paste -sd' '); $(tail -n 3 "$TEST_ROOT/detect.out")"; fi
done

# ---- 4d. every value a program puts into text that a shell reads is quoted ----------------------------------------------------------------------------
# The flags `--norc --noprofile -p` stop what a shell reads when it STARTS; they do nothing for what the string holds. The strings: `ioc_machine_scan` (the root, and the IOC values), detection's
# directory word, the `grype` calls, safe-run's in-container command, each of them (and the remote ones, quoted with the same `printf %q`) with a value that holds ;, $( ), a backtick, quotes
# and a newline: it is a path, an argument, and nothing of it runs. The marker is a file the hostile text would create.
STRMARK="$TEST_ROOT/strmark"
hostile() { # <index>: prints the hostile text, the marker's creation inside
  case "$1" in
    0) printf 'a;b' ;;
    1) printf 'a$(printf X > %s)b' "$STRMARK" ;;
    2) printf 'a`printf X > %s`b' "$STRMARK" ;;
    3) printf "a'b\"c" ;;
    4) printf 'a\nb' ;;
    5) printf 'scan; printf X > %s; #' "$STRMARK" ;;
  esac
}
SOP="$TEST_ROOT/str-op"; mkdir -p "$SOP" "$TEST_ROOT/str-cfg" "$TEST_ROOT/str-data"
SL="$(safe_test_layout "$ROOT" "$TEST_ROOT/layout-str" --operator-home "$SOP")"
printf '{"packages":[],"files":["ioc-hit.txt"],"strings":["IOC-NEEDLE"],"processes":[]}\n' > "$TEST_ROOT/str-ioc.json"
for i in 0 1 2 3 4 5; do
  root="$TEST_ROOT/str-roots/$(hostile $i)"; mkdir -p "$root"; printf 'IOC-NEEDLE\n' > "$root/ioc-hit.txt"
  for var in SAFE_AUDIT_IOC_ROOT SAFE_AUDIT_REMOTE_ROOT; do
    rm -f "$STRMARK"
    out="$(cd "$TEST_ROOT" && env -i HOME="$INST" PATH=/usr/bin:/bin LANG=C SAFE_AUDIT_CONFIG_DIR="$TEST_ROOT/str-cfg" SAFE_AUDIT_DATA_DIR="$TEST_ROOT/str-data" "$var=$root" /usr/bin/bash --norc --noprofile -p "$SL.front/safe-audit" ioc --list "$TEST_ROOT/str-ioc.json" </dev/null 2>&1 | tail -n 1)"
    if [[ ! -e "$STRMARK" && -n "$out" && -f "$out" ]] && grep -q 'ioc-hit.txt' "$out"; then pass "ioc scan, $var = hostile directory #$i: it is a path (its file was found) and nothing of it ran"
    else fail "ioc scan, $var = hostile directory #$i: marker $([[ -e "$STRMARK" ]] && echo CREATED || echo absent); result '${out:0:100}'"; fi
  done
done
# detection: the operator's home (what detection's shell is handed as a quoted word) holds the hostile text; the scanner under it is recorded as a path. (A newline in this path cannot be
# represented: detection's answer is read line by line, so that path fails closed with nothing run, as part A ruled; it is not one of the cases.)
for i in 0 1 2 3 5; do
  rm -f "$STRMARK"; opd="$TEST_ROOT/str-detect/$(hostile $i)"; mkdir -p "$opd/.local/bin"; printf '#!/usr/bin/bash -p\nexit 0\n' > "$opd/.local/bin/osv-scanner"; chmod +x "$opd/.local/bin/osv-scanner"
  rm -f "$TEST_ROOT/str-cfg/tools.json"
  ( cd "$TEST_ROOT" && env -i HOME="$opd" SAFE_TEST_FRONT_HOME=1 PATH=/usr/bin:/bin LANG=C SAFE_AUDIT_CONFIG_DIR="$TEST_ROOT/str-cfg" SAFE_AUDIT_DATA_DIR="$TEST_ROOT/str-data" /usr/bin/bash --norc --noprofile -p "$(safe_test_layout "$ROOT" "$TEST_ROOT/layout-str-detect-$i").front/safe-audit" setup --machine local </dev/null >/dev/null 2>&1 ) || true
  if [[ ! -e "$STRMARK" ]] && jq -e --arg p "$opd/.local/bin/osv-scanner" '[.. | strings] | index($p) != null' "$TEST_ROOT/str-cfg/tools.json" >/dev/null 2>&1; then pass "detection, operator's home = hostile directory #$i: the scanner under it is recorded by its path and nothing of the name ran"
  else fail "detection, hostile directory #$i: marker $([[ -e "$STRMARK" ]] && echo CREATED || echo absent); cache: $(jq -c '[.. | strings]' "$TEST_ROOT/str-cfg/tools.json" 2>/dev/null | head -c 160)"; fi
done
# the grype calls (database status, database update): the scanner's own path is quoted
for i in 0 1 2 3 4 5; do
  rm -f "$STRMARK" "$TEST_ROOT/str-grype-ran"; gd="$TEST_ROOT/str-grype/$(hostile $i)"; mkdir -p "$gd"
  printf '#!/usr/bin/bash -p\nprintf "ran\\n" >> %q\nprintf "{\\"status\\":{\\"schemaVersion\\":\\"5\\",\\"built\\":\\"2026-01-01T00:00:00Z\\",\\"valid\\":true}}\\n"\n' "$TEST_ROOT/str-grype-ran" > "$gd/grype"; chmod +x "$gd/grype"
  SAFE_TEST_AUDIT="$SL.front/safe-audit" SAFE_TEST_DIR="$gd" SAFE_AUDIT_CONFIG_DIR="$TEST_ROOT/str-cfg" SAFE_AUDIT_DATA_DIR="$TEST_ROOT/str-data" HOME="$INST" /usr/bin/bash --norc --noprofile -p -c '
    set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; TOOL_PROBE_DIRS=("$SAFE_TEST_DIR" "${TOOL_PROBE_DIRS[@]}")
    grype_db_health_json local "$SAFE_TEST_DIR/health.json"' </dev/null >/dev/null 2>&1 || true
  if [[ ! -e "$STRMARK" && -s "$TEST_ROOT/str-grype-ran" ]]; then pass "grype db status, scanner directory = hostile directory #$i: the scanner ran by its path and nothing of the name ran"
  else fail "grype db status, hostile directory #$i: marker $([[ -e "$STRMARK" ]] && echo CREATED || echo absent); scanner ran: $([[ -s "$TEST_ROOT/str-grype-ran" ]] && echo yes || echo no)"; fi
done
# safe-run's command for the container's shell: the package, the version and every argument are quoted words
SPOD="$TEST_ROOT/str-podman"; mkdir -p "$SPOD"
printf '#!/usr/bin/bash -p\ncase "$1" in image|rm|start) exit 0 ;; create) printf "%%s\\0" "$@" > %q; printf "container1234567890\\n" ;; esac\n' "$TEST_ROOT/str-podman-args" > "$SPOD/podman"; chmod +x "$SPOD/podman"
SRSL="$(safe_test_layout "$ROOT" "$TEST_ROOT/layout-str-run" --tools-dir "$SPOD" --operator-home "$SOP")"
for i in 0 1 2 3 4 5; do
  rm -f "$STRMARK" "$TEST_ROOT/str-podman-args"; h="$(hostile $i)"
  ( cd "$TEST_ROOT" && env -i HOME="$INST" PATH=/usr/bin:/bin SAFE_RUN_CONFIG_DIR="$TEST_ROOT/str-cfg/run" SAFE_RUN_DATA_DIR="$TEST_ROOT/str-data/run" SAFE_AUDIT_CONFIG_DIR="$TEST_ROOT/str-cfg" SAFE_TEST_RUN="$SRSL.front/safe-run" SAFE_TEST_ARG="$h" /usr/bin/bash --norc --noprofile -p -c '
    set -- version; source "$SAFE_TEST_RUN" >/dev/null; ensure_dirs; RUNNER_KIND=npm; PKG_NAME=podpkg; PKG_VERSION=1.0.0; run_sandbox podpkg 1.0.0 "$SAFE_TEST_ARG" "second arg"' safe-run </dev/null >/dev/null 2>&1 ) || true
  mapfile -d '' -t pargs < "$TEST_ROOT/str-podman-args" 2>/dev/null || pargs=()
  in_cmd="${pargs[${#pargs[@]}-1]:-}"
  mapfile -d '' -t words < <(env -i PATH=/usr/bin:/bin /usr/bin/bash --norc --noprofile -p -c 'eval "arr=($1)"; printf "%s\0" "${arr[@]}"' _ "$in_cmd" 2>/dev/null)
  got="${words[${#words[@]}-2]:-}"
  # the marker was not created by evaluating the quoted string, and the words come back as they went in
  if [[ ! -e "$STRMARK" && -n "$in_cmd" && "$got" == "$h" ]]; then pass "safe-run's in-container command, argument = hostile text #$i: the word comes back as it went in, and nothing ran"
  else fail "safe-run's in-container command, hostile argument #$i: marker $([[ -e "$STRMARK" ]] && echo CREATED || echo absent); command '${in_cmd:0:120}'"; fi
done

# ---- 4e. the installer and the uninstaller start protected ------------------------------------------------------------------------------------------
# `./install.sh` starts under the absolute `bash -p` of its first line: a BASH_ENV file never runs. `bash install.sh` starts under the caller's bash (BASH_ENV has been read already: what a re-start
# cannot undo), and the script starts itself again under `/usr/bin/bash --norc --noprofile -p` before it does anything, which drops an exported function and SHELLOPTS.
IMARK="$TEST_ROOT/installer-mark"; printf 'printf "BASH_ENV\\n" >> %q\n' "$IMARK" > "$TEST_ROOT/installer-benv.sh"
for prog in install.sh uninstall.sh; do
  rm -f "$IMARK"; rc=0
  out="$(cd "$ROOT" && env -i HOME="$TEST_ROOT/inst-help" PATH=/usr/bin:/bin BASH_ENV="$TEST_ROOT/installer-benv.sh" "./$prog" --help 2>"$TEST_ROOT/installer-err")" || rc=$?
  if [[ ! -e "$IMARK" && "$rc" == 0 && "$out" == *"usage: ./$prog"* ]]; then pass "./$prog --help with BASH_ENV naming a file: the file never ran (the first line is bash -p)"
  else fail "./$prog under BASH_ENV: exit $rc, mark $([[ -e "$IMARK" ]] && echo RAN || echo absent); $(head -c 120 "$TEST_ROOT/installer-err")"; fi
  rm -f "$IMARK"; rc=0
  out="$(cd "$ROOT" && env -i HOME="$TEST_ROOT/inst-help" PATH=/usr/bin:/bin "BASH_FUNC_dirname%%=() { printf 'FUNC\n' >> $IMARK; /usr/bin/dirname \"\$@\"; }" SHELLOPTS=xtrace bash "$prog" --help 2>"$TEST_ROOT/installer-err")" || rc=$?
  if [[ ! -e "$IMARK" && "$rc" == 0 && "$out" == *"usage: ./$prog"* ]] && ! grep -q 'REPO_DIR=\|BIN_DIR=' "$TEST_ROOT/installer-err"; then pass "bash $prog --help with an exported function and SHELLOPTS=xtrace: it started itself again under bash -p: the function never ran and the body was not traced"
  else fail "bash $prog under a function and xtrace: exit $rc, mark $([[ -e "$IMARK" ]] && echo RAN || echo absent); traced body: $(grep -c 'BIN_DIR=' "$TEST_ROOT/installer-err")"; fi
done

# the lane's pin hop, white box (the route in needs the project lane with its switch on and a version manager's shim): the library's own function, started under each vector
printf '#!/usr/bin/bash -p\nprintf "target-ran\\n"\n' > "$TEST_ROOT/target"; chmod +x "$TEST_ROOT/target"
pin_hop() { # <vector>
  local vec="$1"; shift
  : > "$MARK/rc"; local -a vw=() pre=()
  case "$vec" in
    benv) vw=(BASH_ENV="$TEST_ROOT/planted/benv2.sh") ;;
    ssh) vw=(SSH_CLIENT=x SHLVL=-1) ;;
    sock) vw=(SHLVL=-1); pre=(/usr/bin/python3 -I "$TEST_ROOT/sock.py") ;;
  esac
  local script='
    source "$3/accessors.sh"; source "$1"; root="$3"
    SAFE_GATE_ENV_SCRUB=("npm_config_a-b")
    SAFE_GATE_SUBCMD_IDX=1
    safe_gate_resolve_delegate() { local __r="$2" __a="$3"; printf -v "$__r" "%s" "$root/target"; printf -v "$__a" "%s" "shim-name"; return 0; }
    safe_gate_project_lane_pin_npm_line install "$root" install x
    printf "ANSWER=%s\n" "$SAFE_GATE_PIN_ANSWER"'
  if [[ "$vec" == sock ]]; then
    env -i HOME="$INST" PATH=/usr/bin:/bin "${vw[@]}" "${pre[@]}" /usr/bin/bash --norc --noprofile -p -c "$script" _ "$BIN/safe-gate-lib.sh" x "$TEST_ROOT" 2>&1
  else
    env -i HOME="$INST" PATH=/usr/bin:/bin ${vw[@]+"${vw[@]}"} /usr/bin/bash --norc --noprofile -p -c "$script" _ "$BIN/safe-gate-lib.sh" x "$TEST_ROOT" </dev/null 2>&1
  fi
}
scrub_hop() { # <vector>: the library's own scrub of a hyphenated npm_config name, then its exec of a version manager's shim as `npm`
  local vec="$1"; : > "$MARK/rc"; : > "$TEST_ROOT/delegated"; local -a vw=() pre=()
  case "$vec" in
    benv) vw=(BASH_ENV="$TEST_ROOT/planted/benv2.sh") ;;
    ssh) vw=(SSH_CLIENT=x SHLVL=-1) ;;
    sock) vw=(SHLVL=-1); pre=(/usr/bin/python3 -I "$TEST_ROOT/sock.py") ;;
  esac
  local script='
    source "$3/accessors.sh"; source "$1"; root="$3"
    SAFE_SYSTEM_PATH=/usr/bin:/bin; SAFE_CALLER_PATH="$PATH"
    safe_gate_resolve_delegate() { local __r="$2" __a="$3"; printf -v "$__r" "%s" "$root/misestubs/mise"; printf -v "$__a" "%s" "npm"; return 0; }
    safe_gate_npm_scrub_script_env
    (( ${#SAFE_GATE_ENV_SCRUB[@]} > 0 )) || { printf "NOSCRUB\n"; exit 3; }
    safe_gate_exec_real npm install'
  if [[ "$vec" == sock ]]; then
    env -i HOME="$INST" PATH=/usr/bin:/bin "npm_config_ignore-scripts=false" "${vw[@]}" "${pre[@]}" /usr/bin/bash --norc --noprofile -p -c "$script" _ "$BIN/safe-gate-lib.sh" x "$TEST_ROOT" 2>&1
  else
    env -i HOME="$INST" PATH=/usr/bin:/bin "npm_config_ignore-scripts=false" ${vw[@]+"${vw[@]}"} /usr/bin/bash --norc --noprofile -p -c "$script" _ "$BIN/safe-gate-lib.sh" x "$TEST_ROOT" </dev/null 2>&1
  fi
}
for vec in none benv ssh sock; do
  scrub_hop "$vec" > "$TEST_ROOT/scrub.out" 2>&1 || true
  if grep -q 'MISE as mise: install' "$TEST_ROOT/delegated" && ! grep -q NOSCRUB "$TEST_ROOT/scrub.out" && [[ ! -s "$MARK/rc" ]]; then pass "the library's scrub hop under $vec: the delegate ran and no planted file ran"; else fail "scrub hop under $vec: $(cat "$TEST_ROOT/scrub.out"); delegate: $(cat "$TEST_ROOT/delegated"); planted ran: $(sort -u "$MARK/rc" | paste -sd' ')"; fi
done

for vec in none benv ssh sock; do
  if [[ "$vec" == sock ]]; then out="$(pin_hop sock 2>&1)"; else out="$(pin_hop "$vec" 2>&1)"; fi
  if [[ "$out" == *"ANSWER=target-ran"* && ! -s "$MARK/rc" ]]; then pass "the lane's pin hop under $vec: it asked its question and no planted file ran"; else fail "pin hop under $vec: $out; planted ran: $(sort -u "$MARK/rc" | paste -sd' ')"; fi
done

finish
