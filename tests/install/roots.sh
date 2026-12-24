#!/usr/bin/env bash
# The installer and the uninstaller and the roots (ticket 1682, B2). Nothing here runs the installer over a real home: every run is either the unmodified installer
# asked only to print the record it would write (--print-record writes nothing), or a COPY this suite owns whose ONE passwd-home lookup answers a scratch directory
# (safe_test_installer_copy checks the edit). The cases hold: the record is written from the passwd home's own string and from arguments; HOME decides nothing and a HOME that
# is not the passwd home is refused unless --home-dir names the home; a root variable equal to what is chosen has no effect and one that differs is refused with the
# variable, both values and the arguments; changing the roots of an installation that is there (a record, or a dispatcher with no record) needs a typed confirmation at an
# operator terminal and is 102 anywhere else; the record is written before the programs and removed last; generated files carry absolute paths; the units keep %h only for the
# default roots; the service manager is never called for a home that is not the passwd home; the uninstaller removes what the record names.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=tests/lib/safe-core.sh
. "$ROOT/tests/lib/safe-core.sh"

PASS_COUNT=0; FAIL_COUNT=0
pass() { printf 'ok - %s\n' "$*"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { printf 'not ok - %s\n' "$*" >&2; FAIL_COUNT=$((FAIL_COUNT + 1)); }
finish() { printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"; [[ "$FAIL_COUNT" -eq 0 ]]; }

W="$SAFE_TEST_ROOT/roots-install"; mkdir -p "$W/tmp" "$W/caller-home"
PWH="$W/passwd-home"; mkdir -p "$PWH"
GO_DIR=""
if GO_BIN="$(real_tool go 2>/dev/null)"; then GO_DIR="$(dirname "$GO_BIN")"; fi
COPY="$W/copy"
safe_test_installer_copy "$ROOT" "$COPY" "$PWH" || { fail "the installer copy could not be made"; finish; exit 1; }

# env -i run of the copy: HOME is the (fake) passwd home unless a case says otherwise; the Go toolchain is the only thing the caller's PATH lends it.
run_copy() { # <script> args... -> out in $W/out, rc in $RC
  local script="$1"; shift
  RC=0
  ( cd "$W" && env -i HOME="${CASE_HOME:-$PWH}" PATH="${GO_DIR:+$GO_DIR:}/usr/bin:/bin" TMPDIR="$W/tmp" ${CASE_ENV:-} \
      bash "$COPY/$script" $([[ "$script" == install.sh ]] && printf -- '--go-cache-dir\n%s' "$W/gocache") "$@" ) >"$W/out" 2>&1 || RC=$?
}
last_line() { tail -n 1 "$W/out" | sed 's/\x1b\[[0-9;]*m//g'; }
digest() { ( cd "$1" 2>/dev/null && find . -type f -o -type l | LC_ALL=C sort | xargs -r -d '\n' sha256sum 2>/dev/null | sha256sum ); }

# --- the real lookup, on the unmodified installer: it prints, it writes nothing ---------------------------------------------------------------
real_home="$(getent passwd "$(id -u)" | cut -d: -f6)"
before="$(digest "$W/tmp")"
out="$(cd "$W/tmp" && env -i PATH=/usr/bin:/bin bash "$ROOT/install.sh" --print-record 2>&1)" && rc=0 || rc=$?
if [[ "$rc" == 0 && "$out" == *$'\n'"home=$real_home"$'\n'* && "$out" == *$'\n'"config=$real_home/.config/safe"$'\n'* && "$out" == *$'\n'"bin=$real_home/.local/bin"$'\n'* \
      && "$(digest "$W/tmp")" == "$before" && "$(grep -c '=' <<<"$out")" == 8 ]]; then
  pass "the unmodified installer's own passwd lookup gives the passwd home's defaults (--print-record, nothing written)"
else fail "unmodified --print-record: rc=$rc out=$out"; fi
out="$(cd "$W/tmp" && env -i HOME="$W/home-other" PATH=/usr/bin:/bin bash "$ROOT/install.sh" --print-record 2>&1)" && rc=0 || rc=$?
if [[ "$rc" == 100 && "$out" == *"HOME is $W/home-other, not the passwd home $real_home"* && "$out" == *"--home-dir"* && ! -e "$W/home-other" ]]; then
  pass "the unmodified installer refuses a HOME that is not the passwd home and names --home-dir"
else fail "unmodified installer with another HOME: rc=$rc out=$out"; fi
out="$(cd "$W/tmp" && env -i HOME="$W/home-other" PATH=/usr/bin:/bin bash "$ROOT/install.sh" --bin-dir "$W/home-other/bin" --print-record 2>&1)" && rc=0 || rc=$?
[[ "$rc" == 100 ]] && pass "another root as an argument does not lift the HOME refusal (only --home-dir does)" || fail "--bin-dir lifted the HOME refusal: rc=$rc"
out="$(cd "$W/tmp" && env -i HOME="$W/home-other" PATH=/usr/bin:/bin bash "$ROOT/install.sh" --home-dir "$W/home-other" --print-record 2>&1)" && rc=0 || rc=$?
if [[ "$rc" == 0 && "$out" == *$'\n'"home=$W/home-other"$'\n'* && "$out" == *$'\n'"data=$W/home-other/.local/share/safe"$'\n'* && ! -e "$W/home-other" ]]; then
  pass "--home-dir names the home; every default derives from it; nothing is created"
else fail "--home-dir: rc=$rc out=$out"; fi

# --- the copy: HOME spelling, root variables ----------------------------------------------------------------------------------------------------
ln -s "$PWH" "$W/home-alias"
CASE_HOME="$W/home-alias" run_copy install.sh --print-record
if [[ "$RC" == 0 ]] && grep -qx "home=$PWH" "$W/out"; then pass "a HOME that is another spelling of the passwd home is no refusal, and the record carries the passwd home's own string"
else fail "HOME alias: rc=$RC $(cat "$W/out")"; fi
declare -A WANT=( [SAFE_BIN_DIR]="$PWH/.local/bin" [SAFE_CONFIG_DIR]="$PWH/.config/safe" [SAFE_DATA_DIR]="$PWH/.local/share/safe" [SAFE_RUN_CONFIG_DIR]="$PWH/.config/safe/run"
                  [SAFE_RUN_DATA_DIR]="$PWH/.local/share/safe/run" [SAFE_AUDIT_CONFIG_DIR]="$PWH/.config/safe/audit" [SAFE_AUDIT_DATA_DIR]="$PWH/.local/share/safe/audit"
                  [SAFE_ZSH_COMPLETION_DIR]="$PWH/.local/share/zsh/site-functions" [SAFE_ZSHRC]="$PWH/.zshrc" )
ok_equal=1; ok_differ=1
for v in "${!WANT[@]}"; do
  CASE_ENV="$v=${WANT[$v]}/" run_copy install.sh --print-record
  [[ "$RC" == 0 ]] || { ok_equal=0; echo "equal $v: rc=$RC $(cat "$W/out")" >&2; }
  CASE_ENV="$v=$W/elsewhere" run_copy install.sh --print-record
  if [[ "$RC" != 100 || "$(last_line)" != *"$v=$W/elsewhere is set and differs from the root chosen here (${WANT[$v]})"* || "$(last_line)" != *"--bin-dir"* ]]; then ok_differ=0; echo "differ $v: rc=$RC $(cat "$W/out")" >&2; fi
done
(( ok_equal )) && pass "each of the nine root variables, set and equal to what is chosen, has no effect and stops nothing" || fail "an equal root variable stopped the installer"
(( ok_differ )) && pass "each of the nine root variables, set and different, is refused on one line naming the variable, both values and the arguments" || fail "a differing root variable was not refused as specified"
CASE_ENV="XDG_CONFIG_HOME=$W/xdg" run_copy install.sh --print-record
[[ "$RC" == 0 ]] && ! grep -q "$W/xdg" "$W/out" && pass "XDG_CONFIG_HOME decides nothing (the installer ignores it)" || fail "XDG variable was read"
CASE_ENV="SAFE_AGENT_SKILL_DIRS=$W/skills" run_copy install.sh --print-record
if [[ "$RC" == 100 && "$(last_line)" == *"SAFE_AGENT_SKILL_DIRS=$W/skills is set and differs"* && "$(last_line)" == *"--agent-skill-dir"* ]]; then pass "SAFE_AGENT_SKILL_DIRS set and different is refused on one line naming --agent-skill-dir (installer)"
else fail "SAFE_AGENT_SKILL_DIRS differing: rc=$RC $(cat "$W/out")"; fi
CASE_ENV="SAFE_AGENT_SKILL_DIRS=$PWH/.claude/skills:$PWH/.codex/skills/" run_copy install.sh --print-record
[[ "$RC" == 0 ]] && pass "SAFE_AGENT_SKILL_DIRS equal to the list this run uses has no effect" || fail "SAFE_AGENT_SKILL_DIRS equal was refused: $(cat "$W/out")"
CASE_ENV="SAFE_AGENT_SKILL_DIRS=$W/skills" run_copy uninstall.sh
if [[ "$RC" == 100 && "$(last_line)" == *"SAFE_AGENT_SKILL_DIRS=$W/skills is set and differs"* && "$(last_line)" == *"--agent-skill-dir"* ]]; then pass "SAFE_AGENT_SKILL_DIRS set and different is refused on one line naming --agent-skill-dir (uninstaller)"
else fail "SAFE_AGENT_SKILL_DIRS differing, uninstaller: rc=$RC $(cat "$W/out")"; fi
run_copy install.sh --bin-dir relative/bin --print-record
[[ "$RC" == 100 ]] && pass "a relative root argument is refused" || fail "a relative root was accepted: rc=$RC"

# --- changing the roots of an installation that is there ------------------------------------------------------------------------------------------
NB="$W/inst-a/bin"; mkdir -p "$NB"
printf 'schema=1\nhome=%s\nconfig=%s/cfg\ndata=%s/dat\nbin=%s\ncompletions=%s/comp\ncache=%s/cache\nzshrc=%s/zshrc\n' "$W/inst-a" "$W/inst-a" "$W/inst-a" "$NB" "$W/inst-a" "$W/inst-a" "$W/inst-a" > "$NB/safe-roots"
ARGS_A=(--home-dir "$W/inst-a" --bin-dir "$NB" --config-dir "$W/inst-a/cfg" --data-dir "$W/inst-a/dat" --completions-dir "$W/inst-a/comp" --cache-dir "$W/inst-a/cache" --zshrc "$W/inst-a/zshrc")
d0="$(digest "$W/inst-a")"
run_copy install.sh "${ARGS_A[@]}" --print-record
[[ "$RC" == 0 ]] && pass "the same roots as the existing record: no prompt" || fail "same roots refused: $(cat "$W/out")"
run_copy install.sh --home-dir "$W/inst-a" --bin-dir "$NB" --run
if [[ "$RC" == 102 && "$(last_line)" == *"the roots differ from this installation's"* && "$(digest "$W/inst-a")" == "$d0" ]]; then pass "roots that differ from an existing record: 102 without a terminal, nothing moved"
else fail "differing roots without a terminal: rc=$RC $(cat "$W/out")"; fi
# a terminal: the typed confirmation names the old and the new roots
pty_run() { # <typed answer> <marker-or-empty> <script args...>: runs the copy under a pseudo-terminal; prints "<rc> <asked>" then the screen
  export ANSWER="$1" MARKER="$2" COPY="${PTY_COPY:-$COPY}" W GO_DIR HOMEV="${CASE_HOME:-$PWH}" SCRIPT="${PTY_SCRIPT:-install.sh}"; shift 2
  ARGV="$*" python3 -I - <<'PY'
import os, pty, select, signal, sys, time
env = {'HOME': os.environ['HOMEV'], 'PATH': (os.environ['GO_DIR'] + ':' if os.environ['GO_DIR'] else '') + '/usr/bin:/bin', 'TMPDIR': os.environ['W'] + '/tmp'}
if os.environ['MARKER']:
    env[os.environ['MARKER']] = 'fixture-agent'
args = os.environ['ARGV'].split('\x1f') if '\x1f' in os.environ['ARGV'] else os.environ['ARGV'].split()
if os.environ['SCRIPT'] == 'install.sh': args = ['--go-cache-dir', os.environ['W'] + '/gocache'] + args
pid, fd = pty.fork()
if pid == 0:
    os.chdir(os.environ['W'])
    os.execve('/usr/bin/bash', ['bash', os.environ['COPY'] + '/' + os.environ['SCRIPT']] + args, env)
buf = b''; asked = 0; deadline = time.monotonic() + 60
while time.monotonic() < deadline:
    if not select.select([fd], [], [], 0.1)[0]:
        continue
    try:
        chunk = os.read(fd, 65536)
    except OSError:
        break
    if not chunk:
        break
    buf += chunk
    if b'to proceed:' in buf and not asked:
        os.write(fd, os.environ['ANSWER'].encode() + b'\n'); asked = 1
else:
    os.kill(pid, signal.SIGKILL); sys.stderr.write('timed out: %r\n' % buf); sys.exit(1)
_, rc = os.waitpid(pid, 0)
sys.stdout.write('%d %d\n' % (os.waitstatus_to_exitcode(rc), asked))
sys.stdout.write(buf.decode(errors='replace'))
PY
}
run_pty() { local answer="$1" marker="$2"; shift 2; pty_run "$answer" "$marker" "$@" > "$W/pty.out" 2>&1 || true; }
run_pty "yes" "" --home-dir "$W/inst-a" --bin-dir "$NB" --run
[[ "$(head -n1 "$W/pty.out")" == "102 1" ]] && pass "any other typed answer is 102 and nothing changes" || fail "a wrong answer proceeded: $(cat "$W/pty.out")"
run_pty "change roots" CLAUDECODE --home-dir "$W/inst-a" --bin-dir "$NB" --run
[[ "$(head -n1 "$W/pty.out")" == "102 0" ]] && pass "an agent session holding a terminal is never the operator: 102, no prompt" || fail "an agent marker was answered: $(cat "$W/pty.out")"
[[ "$(digest "$W/inst-a")" == "$d0" ]] || fail "a refused change moved something"
# --print-record writes nothing, so it prints always: over an installation whose roots differ it needs no confirmation and is not 102; one stderr line says an install would
run_copy install.sh --home-dir "$W/inst-a" --bin-dir "$NB" --print-record
if [[ "$RC" == 0 && "$(grep -c '^home=' "$W/out")" == 1 && "$(grep -c 'would need the typed confirmation' "$W/out")" == 1 && "$(digest "$W/inst-a")" == "$d0" ]]; then
  pass "--print-record over an installation whose roots differ prints the record, exits 0, and says on one line that an install would need the confirmation"
else fail "print-record over differing roots: rc=$RC $(cat "$W/out")"; fi
run_pty "change roots" "" --home-dir "$W/inst-a" --bin-dir "$NB" --run
if [[ "$(head -n1 "$W/pty.out")" == "0 1" ]] && grep -q "old: .*config=$W/inst-a/cfg" "$W/pty.out" && grep -q "new: .*config=$W/inst-a/.config/safe" "$W/pty.out" && grep -q 'config=' "$W/pty.out"; then
  pass "at an operator terminal the typed confirmation names the old and the new roots, and the typed phrase proceeds"
else fail "typed confirmation: $(cat "$W/pty.out")"; fi
# a dispatcher with no record (an installation of an earlier release): arguments that are not the passwd home's defaults need the terminal
OB="$W/inst-old/bin"; mkdir -p "$OB"; printf '#!/usr/bin/bash -p\n' > "$OB/safe"
run_copy install.sh --home-dir "$W/inst-old" --bin-dir "$OB" --run
if [[ "$RC" == 102 && "$(last_line)" == *"a dispatcher with no record is installed in $OB"* ]]; then pass "a dispatcher with no record and roots that are not the passwd home's defaults: 102"
else fail "dispatcher without record: rc=$RC $(cat "$W/out")"; fi
mkdir -p "$PWH/.local/bin"; printf '#!/usr/bin/bash -p\n' > "$PWH/.local/bin/safe"
run_copy install.sh --print-record
[[ "$RC" == 0 ]] && pass "the passwd home's defaults over a dispatcher with no record: no prompt (the upgrade of every installed machine)" || fail "defaults over an old dispatcher refused: $(cat "$W/out")"
rm -rf "$PWH/.local"
run_copy install.sh --home-dir "$W/inst-fresh" --bin-dir "$W/inst-fresh/bin" --print-record
[[ "$RC" == 0 ]] && pass "a fresh install into an empty bin directory with arguments stays unattended" || fail "fresh install with arguments refused: $(cat "$W/out")"

if [[ -z "$GO_DIR" ]]; then printf 'SKIP: no real Go toolchain: the installer cannot build safe-core, the install cases are not run\n'; finish; exit; fi

# --- a real install into a layout of arguments -----------------------------------------------------------------------------------------------------
L="$W/layout"; LB="$L/bin"
ARGS_L=(--home-dir "$L/home" --bin-dir "$LB" --config-dir "$L/cfg" --data-dir "$L/dat" --completions-dir "$L/comp" --cache-dir "$L/cache" --zshrc "$L/zshrc")
# hooks in a COPY: what is prepared before the first installed file is replaced, and in which order the replacements run
HOOK="$W/hook"; rm -rf "$HOOK"; cp -a "$COPY" "$HOOK"; : > "$W/hook.log"
python3 -I - "$HOOK/install.sh" "$W/hook.log" <<'PY'
import sys
p, log = sys.argv[1:3]
s = open(p).read()
def put(mark, text):
    global s
    assert s.count(mark) == 1, mark
    s = s.replace(mark, text)
# the start of the preparation, its end (the core is built, everything staged), and each replacement of commit_staged
put('SAFE_CORE_BUILD="$(mktemp', 'printf "prepare-start\\n" >> \'' + log + '\'\nSAFE_CORE_BUILD="$(mktemp')
put('rm -f -- "$SAFE_CORE_BUILD"; SAFE_CORE_BUILD=""\n', 'printf "prepared\\n" >> \'' + log + '\'\nrm -f -- "$SAFE_CORE_BUILD"; SAFE_CORE_BUILD=""\n')
put('  for pair in "${STAGED[@]}"; do mv -fT --', '  for pair in "${STAGED[@]}"; do printf "mv:%s\\n" "${pair#*$\'\\t\'}" >> \'' + log + '\'; mv -f --')
open(p, 'w').write(s)
PY
RC=0; ( cd "$W" && env -i HOME="$W/caller-home" PATH="$GO_DIR:/usr/bin:/bin" TMPDIR="$W/tmp" bash "$HOOK/install.sh" --go-cache-dir "$W/gocache" "${ARGS_L[@]}" --all ) >"$W/out" 2>&1 || RC=$?
first_mv="$(grep -n '^mv:' "$W/hook.log" | head -1 | cut -d: -f1)"
want_order="mv:$LB/safe-roots mv:$LB/safe-components mv:$LB/safe-gate-lib.sh"
got_order="$(grep '^mv:' "$W/hook.log" | head -3 | tr '\n' ' ' | sed 's/ $//')"
last_mv="$(grep '^mv:' "$W/hook.log" | tail -1)"
if [[ "$RC" == 0 && "$(sed -n 1,2p "$W/hook.log" | tr '\n' ' ')" == "prepare-start prepared " && "$got_order" == "$want_order" && "$last_mv" == "mv:$LB/safe" && "$(grep -c '^mv:' "$W/hook.log")" == "$(sed -n '$=' "$W/hook.log" | awk -v f="$first_mv" '{print $1 - f + 1}')" ]]; then
  pass "everything is prepared (the core built, every file staged) before the first replacement; the roots record, the components record, then the library are replaced first, the dispatcher last, and the replacements are one run of renames"
else fail "install order: rc=$RC log=$(tr '\n' ' ' < "$W/hook.log") $(tail -n 3 "$W/out")"; fi
# the components record (ticket 1949, 1682 B3): written in the same unit, listing what the run installed; a later partial run keeps what an earlier one recorded
if [[ "$(cat "$LB/safe-components" 2>/dev/null)" == $'schema=1\ncomponents=audit,run,wrappers' ]]; then pass "the install writes the components record beside the roots record: schema 1 and audit, run, wrappers"
else fail "components record after --all: $(cat "$LB/safe-components" 2>&1)"; fi
RC=0; ( cd "$W" && env -i HOME="$W/caller-home" PATH="$GO_DIR:/usr/bin:/bin" TMPDIR="$W/tmp" bash "$COPY/install.sh" --go-cache-dir "$W/gocache" "${ARGS_L[@]}" --wrappers ) >"$W/out" 2>&1 || RC=$?
if [[ "$RC" == 0 && "$(cat "$LB/safe-components")" == $'schema=1\ncomponents=audit,run,wrappers' ]]; then pass "a later --wrappers run does not unrecord the auditor and the runner"
else fail "components record after --wrappers: rc=$RC $(cat "$LB/safe-components" 2>&1)"; fi
# a build that fails leaves nothing beside the programs (the staged core and the build scratch are removed)
mkdir -p "$W/failgo"; printf '#!/usr/bin/bash\nexit 1\n' > "$W/failgo/go"; chmod +x "$W/failgo/go"
FL="$W/layout-fail"; mkdir -p "$FL"
ARGS_F=(--home-dir "$FL/home" --bin-dir "$FL/bin" --config-dir "$FL/cfg" --data-dir "$FL/dat" --completions-dir "$FL/comp" --cache-dir "$FL/cache" --zshrc "$FL/zshrc")
RC=0; ( cd "$W" && env -i HOME="$W/caller-home" PATH="$W/failgo:/usr/bin:/bin" TMPDIR="$W/tmp" bash "$COPY/install.sh" --go-cache-dir "$W/gocache3" "${ARGS_F[@]}" --all ) >"$W/out" 2>&1 || RC=$?
if [[ "$RC" != 0 && -z "$(ls -A "$FL/bin" 2>/dev/null)" ]]; then pass "a failed build leaves nothing beside the programs (no staged core, no build scratch, no staged file)"
else fail "failed build: rc=$RC leftovers: $(ls -A "$FL/bin" 2>&1 | tr '\n' ' ')"; fi
# the build caches are the installer's, never the caller's: GOCACHE in the environment names nothing, and the installer's scratch is not the caller's TMPDIR
mkdir -p "$W/env-gocache" "$W/env-tmp"
RC=0; ( cd "$W" && env -i HOME="$W/caller-home" PATH="$GO_DIR:/usr/bin:/bin" TMPDIR="$W/env-tmp" GOCACHE="$W/env-gocache" GOMODCACHE="$W/env-gocache" GOPATH="$W/env-gocache" bash "$COPY/install.sh" --go-cache-dir "$W/gocache2" "${ARGS_L[@]}" --all ) >"$W/out" 2>&1 || RC=$?
if [[ "$RC" == 0 && -z "$(ls -A "$W/env-gocache")$(ls -A "$W/env-tmp")" && -n "$(ls -A "$W/gocache2")" ]]; then pass "GOCACHE, GOMODCACHE, GOPATH and TMPDIR of the caller are not used by the build: the caller's directories stay empty, --go-cache-dir's is the one that fills"
else fail "go build environment: rc=$RC env dirs: $(ls -A "$W/env-gocache"; ls -A "$W/env-tmp")"; fi
want="schema=1
home=$L/home
config=$L/cfg
data=$L/dat
bin=$LB
completions=$L/comp
cache=$L/cache
zshrc=$L/zshrc"
[[ "$(cat "$LB/safe-roots")" == "$want" && "$(stat -c %a "$LB/safe-roots")" == 644 ]] && pass "the record names exactly the roots given as arguments" || fail "record text: $(cat "$LB/safe-roots")"
[[ -d "$L/cfg/run" && -d "$L/dat/run" && ! -e "$PWH/.config" && ! -e "$PWH/.local" ]] && pass "stores are seeded under the given roots and nothing is written under the passwd home" || fail "install leaked into the passwd home or missed the roots: $(find "$PWH" -maxdepth 3 2>&1 | head -6 | tr "\n" " ") run=$(ls -d "$L"/cfg/run "$L"/dat/run 2>&1 | tr "\n" " ")"
# generated files carry absolute paths and no selector
if grep -qx "  local bin_dir='$LB'" "$L/cfg/install-wrappers.zsh" && grep -qF "local machines_file='$L/cfg/audit/machines.json'" "$L/comp/_safe" \
   && ! grep -q 'SAFE_BIN_DIR\|SAFE_CONFIG_DIR\|\$HOME' "$L/cfg/install-wrappers.zsh" "$L/comp/_safe"; then
  pass "the zsh stub and the completion carry the absolute roots the installer wrote, and read no selector or HOME"
else fail "generated files: $(grep -n 'bin_dir=\|machines_file=' "$L/cfg/install-wrappers.zsh" "$L/comp/_safe")"; fi
RC=0; ( cd "$W" && env -i HOME="$W/caller-home" PATH="$GO_DIR:/usr/bin:/bin" TMPDIR="$W/tmp" bash "$COPY/install.sh" --go-cache-dir "$W/gocache" "${ARGS_L[@]}" --wrappers ) >"$W/out" 2>&1 || RC=$?
if [[ "$RC" == 0 ]] && grep -qx "source '$L/cfg/install-wrappers.zsh'" "$L/zshrc" && grep -qx "fpath=('$L/comp' \$fpath)" "$L/zshrc"; then
  pass "the two lines of the operator's .zshrc carry absolute paths for roots that are not the defaults"
else fail "zshrc lines (rc=$RC): $(cat "$L/zshrc" 2>&1)"; fi
# the default roots keep today's spelling (a file that may be shared between machines)
D="$W/dflt"; mkdir -p "$D"
RC=0; ( cd "$W" && env -i HOME="$D" PATH="$GO_DIR:/usr/bin:/bin" TMPDIR="$W/tmp" bash "$COPY/install.sh" --go-cache-dir "$W/gocache" --home-dir "$D" --wrappers ) >"$W/out" 2>&1 || RC=$?
if [[ "$RC" == 0 ]] && grep -qxF 'source "$HOME/.config/safe/install-wrappers.zsh"' "$D/.zshrc" && grep -qxF 'fpath=("$HOME/.local/share/zsh/site-functions" $fpath)' "$D/.zshrc"; then
  pass "the default roots keep today's two lines in .zshrc, byte for byte"
else fail "default zshrc lines (rc=$RC): $(cat "$D/.zshrc" 2>&1)"; fi

# --- the units, and the service manager ----------------------------------------------------------------------------------------------------------
STUB="$W/stubbin"; mkdir -p "$STUB"; printf '#!/usr/bin/bash -p\nprintf "%%s\\n" "$*" >> %q\nexit 0\n' "$W/systemctl.log" > "$STUB/systemctl"; chmod +x "$STUB/systemctl"
SC="$W/copy-systemctl"; cp -a "$COPY" "$SC"
sed -i "s#^SAFE_SYSTEM_PATH=/usr/bin:/bin\$#SAFE_SYSTEM_PATH=$STUB:/usr/bin:/bin#" "$SC/install.sh"; grep -q "^SAFE_SYSTEM_PATH=$STUB:" "$SC/install.sh" || fail "the stub directory did not take"
run_units() { # <home-dir> [more args]: install --review-timer with the stub systemctl
  : > "$W/systemctl.log"; RC=0
  ( cd "$W" && env -i HOME="$PWH" PATH="$GO_DIR:/usr/bin:/bin" TMPDIR="$W/tmp" bash "$SC/install.sh" --go-cache-dir "$W/gocache" --no-wrappers --review-timer "$@" ) >"$W/out" 2>&1 || RC=$?
}
U="$PWH/.config/systemd/user"
run_units
if [[ "$RC" == 0 ]] && grep -q '%h/.local/bin/safe-run' "$U/safe-host-allow-review.service" && grep -q 'enable --now safe-host-allow-review.timer' "$W/systemctl.log"; then
  pass "the default roots: the unit keeps %h (the service manager's own home) and the timer is enabled"
else fail "default units (rc=$RC): $(cat "$U/safe-host-allow-review.service" 2>&1) log: $(cat "$W/systemctl.log")"; fi
rm -rf "$PWH/.config" "$PWH/.local"
U2="$W/unit-home/.config/systemd/user"
run_units --home-dir "$W/unit-home" --bin-dir "$W/unit-home/mybin"
if [[ "$RC" == 0 && ! -s "$W/systemctl.log" ]] && grep -qF "ExecStart=\"$W/unit-home/mybin/safe-run\"" "$U2/safe-host-allow-review.service" && ! grep -q '%h' "$U2/safe-host-allow-review.service" && grep -q 'NOT enabled' "$W/out"; then
  pass "a home that is not the passwd home: absolute paths in the unit, the service manager is never called, and the installer says the units were written and not enabled"
else fail "relocated units (rc=$RC): $(cat "$U2/safe-host-allow-review.service" 2>&1) log: $(cat "$W/systemctl.log")"; fi

# a path with $, a space, a quote and & in it: the lines are single-quoted (nothing is expanded at a shell start), the unit has the path as written, the uninstaller strips the same text
SP="$W/sp \$HOME 'q' a&b"; SB="$SP/bin"; mkdir -p "$SP"
ARGS_S=(--home-dir "$SP/home" --bin-dir "$SB" --config-dir "$SP/cfg" --data-dir "$SP/dat" --completions-dir "$SP/comp" --cache-dir "$SP/cache" --zshrc "$SP/zshrc")
RC=0; : > "$W/systemctl.log"; ( cd "$W" && env -i HOME="$W/caller-home" PATH="$GO_DIR:/usr/bin:/bin" TMPDIR="$W/tmp" bash "$SC/install.sh" --go-cache-dir "$W/gocache" "${ARGS_S[@]}" --wrappers --review-timer ) >"$W/out" 2>&1 || RC=$?
src_line="$(grep '^source ' "$SP/zshrc" 2>/dev/null)"; fp_line="$(grep '^fpath=' "$SP/zshrc" 2>/dev/null)"
got_src="$(bash -c "set -f; f() { printf '%s' \"\$1\"; }; eval \"f \${1#source }\"" _ "$src_line" 2>&1)"
got_fp="$(bash -c 'set -f; f() { printf "%s" "$1"; }; l="$1"; l="${l#fpath=(}"; l="${l% \$fpath)}"; eval "f $l"' _ "$fp_line" 2>&1)"
if [[ "$RC" == 0 && "$got_src" == "$SP/cfg/install-wrappers.zsh" && "$got_fp" == "$SP/comp" && "$src_line" == "source '"* ]]; then
  pass "a path with \$, a space, a quote and & in the .zshrc lines: single-quoted, read back as the path itself"
else fail "special-character zshrc lines (rc=$RC): src=[$src_line] fp=[$fp_line] got=[$got_src][$got_fp] $(tail -n 3 "$W/out")"; fi
if grep -qF "ExecStart=\"$SB/safe-run\"" "$SP/home/.config/systemd/user/safe-host-allow-review.service"; then
  pass "an & in a path is written into a unit as it is (no regexp replacement)"
else fail "unit with & in the path: $(cat "$SP/home/.config/systemd/user/safe-host-allow-review.service" 2>&1)"; fi
ds0="$(digest "$SP")"
RC=0; ( cd "$W" && env -i HOME="$PWH" PATH="/usr/bin:/bin" bash "$COPY/uninstall.sh" --bin-dir "$SB" --all ) >"$W/out" 2>&1 || RC=$?
if [[ "$RC" == 102 && "$(digest "$SP")" == "$ds0" && "$(last_line)" == *"--all would remove these directories recursively"* ]]; then pass "--all over roots that are not the defaults: 102 without a terminal (the message names the flag), nothing removed"
else fail "--all without a terminal over non-default roots: rc=$RC $(cat "$W/out")"; fi
( IFS=$'\x1f'; PTY_SCRIPT=uninstall.sh run_pty "remove roots" "" --bin-dir "$SB" --all )
if [[ "$(head -n1 "$W/pty.out")" == "0 1" && ! -e "$SB/safe-roots" ]] && ! grep -q 'install-wrappers.zsh\|fpath=' "$SP/zshrc"; then
  pass "the uninstaller strips the single-quoted lines it wrote"
else fail "uninstall of the special layout: $(head -n 12 "$W/pty.out") $(cat "$SP/zshrc" 2>&1)"; fi

# --- the uninstaller removes what the record names, and removes the record last -----------------------------------------------------------------------
UN="$W/copy-uninstall"; cp -a "$COPY" "$UN"
python3 -I - "$UN/uninstall.sh" "$W/un.log" <<'PY'
import sys
p, log = sys.argv[1:3]
s = open(p).read()
mark = 'rm -f -- "$BIN_DIR/safe-roots"\n'
assert s.count(mark) == 1
probe = 'printf "safe:%s config:%s\\n" "$([[ -e "$BIN_DIR/safe" ]] && echo present || echo gone)" "$([[ -e "$CONFIG_BASE" ]] && echo present || echo gone)" >> ' + "'" + log + "'\n"
open(p, 'w').write(s.replace(mark, probe + mark))
PY
: > "$W/un.log"
RC=0; ( cd "$W" && env -i HOME="$PWH" PATH="/usr/bin:/bin" bash "$UN/uninstall.sh" --bin-dir "$LB" --all ) >"$W/out" 2>&1 || RC=$?
[[ "$RC" == 102 && -e "$L/cfg" && -e "$LB/safe-roots" && ! -s "$W/un.log" ]] && pass "uninstall --all over the installed layout without a terminal: 102, nothing removed" || fail "uninstall --all unattended over a relocated layout: rc=$RC $(cat "$W/out")"
PTY_COPY="$UN" PTY_SCRIPT=uninstall.sh run_pty "remove roots" "" --bin-dir "$LB" --all
RC=$(head -n1 "$W/pty.out" | cut -d' ' -f1)
if [[ "$RC" == 0 && ! -e "$L/cfg" && ! -e "$L/dat" && ! -e "$LB/safe" && ! -e "$LB/safe-roots" && "$(cat "$W/un.log")" == "safe:gone config:gone" ]] && ! grep -q "$L/cfg/install-wrappers.zsh" "$L/zshrc"; then
  pass "uninstall --bin-dir reads the record: it removes the config and data it names, strips the absolute zshrc lines, and removes the record last"
else fail "uninstall (rc=$RC): $(head -n 14 "$W/pty.out") log: $(cat "$W/un.log"); left: $(ls "$L" "$LB" 2>&1)"; fi
RC=0; ( cd "$W" && env -i HOME="$W/home-other" PATH="/usr/bin:/bin" bash "$COPY/uninstall.sh" ) >"$W/out" 2>&1 || RC=$?
[[ "$RC" == 100 ]] && pass "the uninstaller refuses a HOME that is not the passwd home, like the installer" || fail "uninstall with another HOME: rc=$RC"

# --- --purge and --all remove what the record names: only directories of safe's own (review B1) --------------------------------------------------------
G="$W/guard"; mkdir -p "$G"
guard_args() { # <config> <data> <cache> [bin] -> ARGS_G: a layout whose three removable roots are the given ones
  ARGS_G=(--home-dir "$G/home" --bin-dir "${4:-$G/bin}" --config-dir "$1" --data-dir "$2" --completions-dir "$G/comp" --cache-dir "$3" --zshrc "$G/home/.zshrc")
}
ok_refused=1
for spec in "home:$G/home:$G/d:$G/c" "slash:/:$G/d:$G/c" "ancestor:$W:$G/d:$G/c" "bin:$G/bin:$G/d:$G/c" "comp:$G/cfg:$G/comp:$G/c" "zshdir:$G/cfg:$G/d:$G/home" "same:$G/same:$G/d:$G/same" "contains:$G/cfg:$G/cfg/data:$G/c"; do
  IFS=: read -r label cfg dat cac <<<"$spec"
  guard_args "$cfg" "$dat" "$cac"
  d0="$(digest "$G")"
  run_copy install.sh "${ARGS_G[@]}" --print-record
  if [[ "$RC" != 100 || "$(last_line)" != *"is not a directory of safe's own"* || "$(last_line)" != *"$cfg"* && "$(last_line)" != *"$dat"* && "$(last_line)" != *"$cac"* || "$(digest "$G")" != "$d0" ]]; then ok_refused=0; echo "guard $label: rc=$RC $(cat "$W/out")" >&2; fi
done
(( ok_refused )) && pass "the installer refuses, on one line and before writing anything, a config/data/cache root that is /, the home, an ancestor of the home, or is or contains another root" || fail "a root that is not a directory of safe's own was accepted"
# the review's reproduction: a record with config=<home> (by hand, or by an earlier head) and the uninstaller with --purge / --all
PB="$G/pbin"; mkdir -p "$PB" "$G/purgehome"
printf 'keep\n' > "$G/purgehome/personal.txt"
printf 'schema=1\nhome=%s\nconfig=%s\ndata=%s\nbin=%s\ncompletions=%s\ncache=%s\nzshrc=%s\n' "$G/purgehome" "$G/purgehome" "$G/purgehome/data" "$PB" "$G/purgehome/comp" "$G/purgehome/cache" "$G/purgehome/.zshrc" > "$PB/safe-roots"
for flag in --purge --all; do
  RC=0; ( cd "$W" && env -i HOME="$PWH" PATH="/usr/bin:/bin" bash "$COPY/uninstall.sh" --home-dir "$G/purgehome" --bin-dir "$PB" "$flag" ) >"$W/out" 2>&1 || RC=$?
  if [[ "$RC" == 100 && -f "$G/purgehome/personal.txt" && -e "$PB/safe-roots" && "$(last_line)" == *"is not a directory of safe's own"* ]]; then pass "uninstall $flag over a record that names config=<home>: 100, the personal file is still there, the record too"
  else fail "uninstall $flag over config=<home>: rc=$RC file=$(ls "$G/purgehome" 2>&1) $(cat "$W/out")"; fi
done
# a root that is not the default of the record's home takes a typed confirmation that lists every directory removed
PH="$G/phome"; PBB="$G/pbb"; mkdir -p "$PH" "$PBB"
mk_purge_layout() {
  rm -rf "$PH" "$PBB"; mkdir -p "$PH/cfg-x/run" "$PH/dat-x" "$PH/cache-x" "$PBB"; printf 'x\n' > "$PH/cfg-x/run/a"; printf 'x\n' > "$PH/dat-x/b"
  printf 'schema=1\nhome=%s\nconfig=%s/cfg-x\ndata=%s/dat-x\nbin=%s\ncompletions=%s/comp\ncache=%s/cache-x\nzshrc=%s/.zshrc\n' "$PH" "$PH" "$PH" "$PBB" "$PH" "$PH" "$PH" > "$PBB/safe-roots"
}
mk_purge_layout; dp0="$(digest "$PH")"
RC=0; ( cd "$W" && env -i HOME="$PWH" PATH="/usr/bin:/bin" bash "$COPY/uninstall.sh" --home-dir "$PH" --bin-dir "$PBB" --purge ) >"$W/out" 2>&1 || RC=$?
if [[ "$RC" == 102 && "$(digest "$PH")" == "$dp0" && "$(last_line)" == *"--purge would remove these directories recursively"* ]]; then pass "--purge of roots that are not the defaults: 102 without a terminal, nothing removed"
else fail "purge without a terminal: rc=$RC $(cat "$W/out")"; fi
PTY_SCRIPT=uninstall.sh run_pty "no" "" --home-dir "$PH" --bin-dir "$PBB" --purge
[[ "$(head -n1 "$W/pty.out")" == "102 1" && "$(digest "$PH")" == "$dp0" ]] && pass "--purge: any other typed answer is 102 and nothing was removed" || fail "purge, wrong answer: $(cat "$W/pty.out")"
PTY_SCRIPT=uninstall.sh run_pty "remove roots" CLAUDECODE --home-dir "$PH" --bin-dir "$PBB" --purge
[[ "$(head -n1 "$W/pty.out")" == "102 0" && "$(digest "$PH")" == "$dp0" ]] && pass "--purge: an agent session holding a terminal is never the operator (102, no prompt, nothing removed)" || fail "purge, agent marker: $(cat "$W/pty.out")"
PTY_SCRIPT=uninstall.sh run_pty "remove roots" "" --home-dir "$PH" --bin-dir "$PBB" --purge
if [[ "$(head -n1 "$W/pty.out")" == "0 1" ]] && grep -q "$PH/cfg-x" "$W/pty.out" && grep -q "$PH/dat-x" "$W/pty.out" && grep -q "$PH/cache-x" "$W/pty.out" && [[ ! -e "$PH/cfg-x" && ! -e "$PH/dat-x" && ! -e "$PH/cache-x" && ! -e "$PBB/safe-roots" ]]; then
  pass "--purge: the typed phrase proceeds after listing every directory it removes"
else fail "purge, typed: $(cat "$W/pty.out") left: $(ls "$PH")"; fi

# --- a record that is there and cannot be read is never a fallback to the defaults (review B3) --------------------------------------------------------
BR="$G/broken"; BB="$BR/bin"; BH="$BR/home"
mk_broken() { rm -rf "$BR"; mkdir -p "$BB" "$BH/.config/safe" "$BR/relocated-config" "$BH/.local/share/safe"; printf 'default config\n' > "$BH/.config/safe/keep.txt"; printf 'actual config\n' > "$BR/relocated-config/keep.txt"; printf '#!/usr/bin/bash -p\n' > "$BB/safe"
  printf 'schema=1\nhome=%s\nconfig=%s\ndata=%s\nbin=%s\ncompletions=%s\ncache=%s\nzshrc=%s\nunknown=bad\n' "$BH" "$BR/relocated-config" "$BH/.local/share/safe" "$BB" "$BH/comp" "$BH/.cache/safe" "$BH/.zshrc" > "$BB/safe-roots"; }
mk_broken; db0="$(digest "$BR")"
RC=0; ( cd "$W" && env -i HOME="$PWH" PATH="/usr/bin:/bin" bash "$COPY/uninstall.sh" --home-dir "$BH" --bin-dir "$BB" --purge ) >"$W/out" 2>&1 || RC=$?
if [[ "$RC" == 100 && "$(digest "$BR")" == "$db0" && "$(last_line)" == *"cannot be read, so the roots of this installation are unknown"* ]]; then pass "uninstall over a record that is there and cannot be read: 100, nothing removed, no fallback to the defaults"
else fail "uninstall over a broken record: rc=$RC $(cat "$W/out")"; fi
RC=0; ( cd "$W" && env -i HOME="$PWH" PATH="/usr/bin:/bin" bash "$COPY/uninstall.sh" --home-dir "$BH" --bin-dir "$BB" --config-dir "$BR/relocated-config" --data-dir "$BH/.local/share/safe" --completions-dir "$BH/comp" --cache-dir "$BH/.cache/safe" --zshrc "$BH/.zshrc" --purge ) >"$W/out" 2>&1 || RC=$?
if [[ "$RC" == 102 || "$RC" == 0 ]] && [[ "$RC" == 0 ]]; then
  [[ ! -e "$BR/relocated-config" && -f "$BH/.config/safe/keep.txt" ]] && pass "uninstall over a broken record with every root given as an argument removes what the arguments name, and only that" || fail "uninstall with arguments over a broken record: left $(ls "$BR" "$BH/.config/safe")"
else
  # the arguments name a root that is not the default of the home: --purge asks at a terminal; that is the typed case
  PTY_SCRIPT=uninstall.sh run_pty "remove roots" "" --home-dir "$BH" --bin-dir "$BB" --config-dir "$BR/relocated-config" --data-dir "$BH/.local/share/safe" --completions-dir "$BH/comp" --cache-dir "$BH/.cache/safe" --zshrc "$BH/.zshrc" --purge
  [[ "$(head -n1 "$W/pty.out")" == "0 1" && ! -e "$BR/relocated-config" && -f "$BH/.config/safe/keep.txt" ]] && pass "uninstall over a broken record with every root given as an argument removes what the arguments name (after the typed confirmation: the config is not the default), and only that" || fail "uninstall with arguments over a broken record: $(cat "$W/pty.out") left $(ls "$BR" "$BH/.config/safe")"
fi
mk_broken; db0="$(digest "$BR")"
run_copy install.sh --home-dir "$BH" --bin-dir "$BB" --run
if [[ "$RC" == 102 && "$(digest "$BR")" == "$db0" && "$(last_line)" == *"the roots of that installation are unknown"* ]]; then pass "the installer over a record that is there and cannot be read: the roots of that installation are unknown, so 102 without a terminal, nothing written"
else fail "install over a broken record: rc=$RC $(cat "$W/out")"; fi
run_copy install.sh --home-dir "$BH" --bin-dir "$BB" --print-record
[[ "$RC" == 0 && "$(grep -c 'could not be read\|cannot be read' "$W/out")" == 1 ]] && pass "--print-record over a record that cannot be read prints, exits 0, and says one install would need the confirmation" || fail "print-record over a broken record: rc=$RC $(cat "$W/out")"
PTY_SCRIPT=install.sh run_pty "change roots" "" --home-dir "$BH" --bin-dir "$BB" --run
if [[ "$(head -n1 "$W/pty.out")" == "0 1" ]] && grep -q 'cannot be read' "$W/pty.out" && grep -q "new: .*config=$BH/.config/safe" "$W/pty.out"; then pass "at an operator terminal the typed confirmation says the record could not be read and lists the roots this run writes"
else fail "install over a broken record, typed: $(cat "$W/pty.out")"; fi

# --- the upgrade is prepared before it is installed; an old dispatcher beside the library of this tree is refused cleanly (review B2) ---------------------------------------------
safe_core_test_prepare "$ROOT" "$W/core-built" || { [[ "${SAFE_TEST_STRICT:-}" != 1 ]] || fail "safe-core cannot be built for the upgrade cases"; }
U="$W/upgrade"; UB="$U/bin"
ARGS_U=(--home-dir "$U/home" --bin-dir "$UB" --config-dir "$U/cfg" --data-dir "$U/dat" --completions-dir "$U/comp" --cache-dir "$U/cache" --zshrc "$U/zshrc")
run_copy install.sh "${ARGS_U[@]}" --run
[[ "$RC" == 0 ]] || fail "the installation the upgrade cases start from: $(tail -n 3 "$W/out")"
upgrade_digest() { digest "$UB"; digest "$U/cfg"; digest "$U/dat"; ( cd "$U" && find bin cfg dat -mindepth 1 -type d 2>/dev/null | LC_ALL=C sort ); }   # directories count too: a leftover build scratch (`.safe-go-tmp.*`) is one   # (the Go toolchain keeps its own telemetry counters under the home it is given: not safe's)
ver0="$(env -i HOME="$U/home" PATH=/usr/bin:/bin "$UB/safe" --version 2>&1)"; du0="$(upgrade_digest)"
BAD="$W/copy-bad-build"; rm -rf "$BAD"; cp -a "$COPY" "$BAD"; printf 'this is not go\n' >> "$BAD/cmd/safe-core/main.go"; printf '# a library this tree would install\n' >> "$BAD/lib/gate-lib.sh"   # a library that differs from the installed one: a replaced library would show
RC=0; ( cd "$W" && env -i HOME="$W/caller-home" PATH="$GO_DIR:/usr/bin:/bin" TMPDIR="$W/tmp" bash "$BAD/install.sh" --go-cache-dir "$W/gocache" "${ARGS_U[@]}" --run ) >"$W/out" 2>&1 || RC=$?
if [[ "$RC" != 0 && "$(upgrade_digest)" == "$du0" && "$(env -i HOME="$U/home" PATH=/usr/bin:/bin "$UB/safe" --version 2>&1)" == "$ver0" ]] && grep -qi 'safe-core build failed' "$W/out"; then
  pass "a failed build leaves the installation that was there whole: not one file replaced or left beside it, and the dispatcher still answers"
else fail "failed build: rc=$RC changed=$([[ "$(upgrade_digest)" == "$du0" ]] && echo no || echo YES) $(tail -n 3 "$W/out")"; fi
# the dispatcher of each pin beside the library of this tree, with the record: the one that reads its library beside itself is refused on one final line; the other never sees it
old_beside() { # <pin> [NAME=value ...]: the environment words are exported into the run (a caller's environment)
  local pin="$1" M="$W/old-$1"; shift; rm -rf "$M"; mkdir -p "$M/bin" "$M/tools" "$M/home" "$M/config" "$M/data" "$M/cache" "$M/comp"
  git -C "$ROOT" archive "$pin" bin share docs VERSION | tar -x -C "$M"
  cp "$W/core-built" "$M/bin/safe-core"; cp "$ROOT/lib/gate-lib.sh" "$M/bin/safe-gate-lib.sh"
  printf 'schema=1\nhome=%s\nconfig=%s\ndata=%s\nbin=%s\ncompletions=%s\ncache=%s\nzshrc=%s\n' "$M/home" "$M/config" "$M/data" "$M/bin" "$M/comp" "$M/cache" "$M/home/.zshrc" > "$M/bin/safe-roots"
  printf '#!/usr/bin/bash -p\nprintf "FAKE_NPM\\n" >> %q\n' "$M/npm.ran" > "$M/tools/npm"; chmod +x "$M/tools/npm"
  RC=0; ( cd "$W" && env -i HOME="$M/home" PATH="$M/tools:/usr/bin:/bin" "$@" bash -p "$M/bin/safe" gate npm -- install fixture@1.0.0 ) >"$W/out" 2>&1 || RC=$?
  OLD_DIR="$M"
}
if git -C "$ROOT" cat-file -e 0810901^{commit} 2>/dev/null && git -C "$ROOT" cat-file -e b78180c^{commit} 2>/dev/null; then
  old_beside 0810901
  if [[ "$RC" == 100 && "$(last_line)" == *"safe is being upgraded"* && "$(grep -c '^safe: BLOCKED' "$W/out")" == 1 && ! -e "$OLD_DIR/npm.ran" ]] && ! grep -q 'unbound variable' "$W/out"; then
    pass "the dispatcher of 0810901 beside this tree's library: 100 on one final line saying safe is being upgraded, nothing ran, no unbound variable"
  else fail "0810901 beside the new library: rc=$RC $(cat "$W/out")"; fi
  # the same window, with the caller's environment naming the roots: a dispatcher of an earlier release assigns no SAFE_ROOT_* name and removes none, so what the caller exported is what the library would
  # read; it holds a grant and a script grant for the fixture. The library refuses (a root that is exported was not assigned by a dispatcher that read a record).
  ST="$W/second-tree"; rm -rf "$ST"; mkdir -p "$ST/config/run" "$ST/data/run"; 
  printf '{"packages":{"fixture":{"version":"1.0.0","sha":"a","ecosystem":"npm","added":"2026-08-27"}}}\n' > "$ST/config/run/host-allow.json"
  printf '{"packages":{"fixture":{"version":"1.0.0","scripts":["postinstall"],"added":"2026-08-27"}}}\n' > "$ST/config/run/scripts-allow.json"
  touch "$W/second-tree-stamp"; sleep 0.05
  old_beside 0810901 SAFE_ROOT_HOME="$ST" SAFE_ROOT_CONFIG="$ST/config" SAFE_ROOT_DATA="$ST/data" SAFE_ROOT_RUN_CONFIG="$ST/config/run" SAFE_ROOT_RUN_DATA="$ST/data/run" SAFE_ROOT_AUDIT_CONFIG="$ST/config/audit" SAFE_ROOT_AUDIT_DATA="$ST/data/audit"
  if [[ "$RC" == 100 && "$(last_line)" == *"safe is being upgraded"* && "$(grep -c '^safe: BLOCKED' "$W/out")" == 1 && ! -e "$OLD_DIR/npm.ran" ]] && ! grep -q 'unbound variable\|host-allow\|scripts-allow' "$W/out" && [[ -z "$(find "$ST" -newer "$W/second-tree-stamp" -type f 2>/dev/null)" ]]; then
    pass "the dispatcher of 0810901 beside this tree's library, the caller exporting SAFE_ROOT_* naming a tree with a grant and a script grant: 100 on one line, nothing ran, the grants are not honoured"
  else fail "0810901 beside the new library with exported roots: rc=$RC $(cat "$W/out") ran=$(ls "$OLD_DIR" | tr '\n' ' ')"; fi
  old_beside b78180c
  if [[ "$RC" != 1 ]] && ! grep -q 'unbound variable' "$W/out" && [[ ! -e "$OLD_DIR/npm.ran" ]]; then
    pass "the dispatcher of b78180c (it reads its library from the configuration root, never beside itself) is not broken by the library of this tree: no unbound variable, nothing ran"
  else fail "b78180c beside the new library: rc=$RC $(cat "$W/out")"; fi
elif [[ "${SAFE_TEST_STRICT:-}" == 1 ]]; then fail "the pinned releases b78180c and 0810901 are not in this clone: the upgrade-window cases cannot run"
else printf 'SKIP: the pinned releases are not in this clone\n'; fi

# --- the installer writes only a record its readers accept ---------------------------------------------------------------------------------------------
LONG="$W/longroots"; mkdir -p "$LONG/bin"; seg="$(head -c 230 /dev/zero | tr '\0' 'a')"
ARGS_LONG=(--home-dir "$LONG/home" --bin-dir "$LONG/bin" --config-dir "$LONG/c/$seg/$seg/$seg/$seg" --data-dir "$LONG/d/$seg/$seg/$seg/$seg" --completions-dir "$LONG/m/$seg/$seg/$seg/$seg" --cache-dir "$LONG/k/$seg/$seg/$seg/$seg" --zshrc "$LONG/z/$seg/$seg/$seg/$seg")
RC=0; ( cd "$W" && env -i HOME="$W/caller-home" PATH="$GO_DIR:/usr/bin:/bin" TMPDIR="$W/tmp" bash "$COPY/install.sh" --go-cache-dir "$W/gocache" "${ARGS_LONG[@]}" --run ) >"$W/out" 2>&1 || RC=$?
if [[ "$RC" != 0 && "$(last_line)" == *"more than 4096 bytes"* && -z "$(ls -A "$LONG/bin")" ]]; then pass "a layout whose record the readers would refuse (more than 4096 bytes) is refused before anything is replaced: no record, no staged file left"
else fail "a record over the readers' bound: rc=$RC left=[$(ls -A "$LONG/bin")] $(tail -n 2 "$W/out")"; fi

# --- an existing record the readers refuse for its size or a NUL byte is a record that cannot be read, for the installer and the uninstaller too (one meaning of "readable") ---------------------
for kind in big nul; do
  OB="$W/oversized-$kind"; OBB="$OB/bin"; OH="$OB/home"; rm -rf "$OB"; mkdir -p "$OBB" "$OH/.config/safe" "$OB/relocated"
  printf 'default config\n' > "$OH/.config/safe/keep.txt"; printf 'actual config\n' > "$OB/relocated/keep.txt"; printf '#!/usr/bin/bash -p\n' > "$OBB/safe"
  { printf 'schema=1\nhome=%s\nconfig=%s\ndata=%s\nbin=%s\ncompletions=%s\ncache=%s\nzshrc=%s\n' "$OH" "$OB/relocated" "$OH/.local/share/safe" "$OBB" "$OH/comp" "$OH/.cache/safe" "$OH/.zshrc"
    if [[ "$kind" == big ]]; then printf '# '; head -c 5000 /dev/zero | tr '\0' 'x'; printf '\n'; else printf '\0'; fi; } > "$OBB/safe-roots"
  do0="$(digest "$OB")"
  RC=0; ( cd "$W" && env -i HOME="$PWH" PATH="/usr/bin:/bin" bash "$COPY/uninstall.sh" --home-dir "$OH" --bin-dir "$OBB" --purge ) >"$W/out" 2>&1 || RC=$?
  if [[ "$RC" == 100 && "$(digest "$OB")" == "$do0" && "$(last_line)" == *"cannot be read, so the roots of this installation are unknown"* ]]; then pass "uninstall over a record the readers refuse ($kind): the broken-record case, 100, nothing removed"
  else fail "uninstall over an oversized/NUL record ($kind): rc=$RC $(cat "$W/out")"; fi
  run_copy install.sh --home-dir "$OH" --bin-dir "$OBB" --run
  if [[ "$RC" == 102 && "$(digest "$OB")" == "$do0" && "$(last_line)" == *"the roots of that installation are unknown"* ]]; then pass "install over a record the readers refuse ($kind): the roots of that installation are unknown, 102 without a terminal, nothing written"
  else fail "install over an oversized/NUL record ($kind): rc=$RC $(cat "$W/out")"; fi
done

# --- a root read from a record is removed under one spelling (a trailing slash is stripped, as for an argument) -------------------------------------------------------------------------------------
SL="$W/slash"; SLB="$SL/bin"; SLH="$SL/home"; rm -rf "$SL"; mkdir -p "$SLB" "$SLH/.config" "$SL/elsewhere" "$SLH/.local/share/safe" "$SLH/.cache/safe"
printf 'kept elsewhere\n' > "$SL/elsewhere/keep.txt"; ln -s "$SL/elsewhere" "$SLH/.config/safe"; printf '#!/usr/bin/bash -p\n' > "$SLB/safe"
printf 'schema=1\nhome=%s\nconfig=%s/\ndata=%s\nbin=%s\ncompletions=%s\ncache=%s\nzshrc=%s\n' "$SLH" "$SLH/.config/safe" "$SLH/.local/share/safe" "$SLB" "$SLH/.local/share/zsh/site-functions" "$SLH/.cache/safe" "$SLH/.zshrc" > "$SLB/safe-roots"
RC=0; ( cd "$W" && env -i HOME="$PWH" PATH="/usr/bin:/bin" bash "$COPY/uninstall.sh" --home-dir "$SLH" --bin-dir "$SLB" --all ) >"$W/out" 2>&1 || RC=$?
if [[ "$RC" == 0 && ! -e "$SLH/.config/safe" && ! -L "$SLH/.config/safe" && -f "$SL/elsewhere/keep.txt" ]]; then pass "a record's config with a trailing slash, the default path being a link to a directory elsewhere: --all removes the link and leaves the directory it pointed to"
else fail "trailing slash in a record, link as the root: rc=$RC link=$([[ -L "$SLH/.config/safe" ]] && echo present || echo gone) elsewhere=$(ls "$SL/elsewhere" 2>&1) $(tail -n 3 "$W/out")"; fi

finish
