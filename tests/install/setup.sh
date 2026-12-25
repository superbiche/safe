#!/usr/bin/env bash
# The Go installer and uninstaller (internal/setup) as a user runs them: a process of their own, started by a bootstrap, with the passwd home, the terminal and the service
# manager that a Go test cannot give them. What they decide is tested in internal/setup/setup_test.go. Every home is a scratch directory and systemctl is a stub.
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

W="$SAFE_TEST_ROOT/setup"; H="$W/home"; BIN="$H/.local/bin"; UNITS="$H/.config/systemd/user"
mkdir -p "$H" "$W/stub"
if ! safe_core_test_prepare "$ROOT" "$W/safe-core"; then
  [[ "${SAFE_TEST_STRICT:-0}" != 1 ]] || { fail "no Go toolchain"; finish; exit 1; }
  finish; exit
fi
VERSION="$(tr -d '[:space:]' < "$ROOT/VERSION")"

# The stub is found where safe looks for its own tools. It waits while $W/wait is there.
cat > "$W/stub/systemctl" <<EOF
#!/usr/bin/bash
printf '%s [%s] [%s]\n' "\$*" "\${XDG_RUNTIME_DIR:-}" "\${HOME:-}" >> '$W/systemctl.log'
[[ ! -e '$W/wait' ]] || { printf '%s\n' "\$\$" > '$W/waiting'; exec sleep 60; }
EOF
chmod 0755 "$W/stub/systemctl"
SRC="$W/checkout"
safe_test_installer "$ROOT" "$SRC" "$H" || { fail "the installer could not be laid out"; finish; exit 1; }
printf 'system_path=%s:/usr/bin:/bin\n' "$W/stub" >> "$SRC/built/safe-test-seams"

run() { # <install.sh|uninstall.sh> args...: in an empty environment. The output is in $W/out, the status in RC.
  local script="$1"; shift
  RC=0
  ( cd "$W" && env -i HOME="${CASE_HOME:-$H}" PATH=/usr/bin:/bin ${CASE_ENV:+"$CASE_ENV"} "$SRC/$script" "$@" ) >"$W/out" 2>&1 </dev/null || RC=$?
}
last_line() { tail -n 1 "$W/out"; }
files() { ( cd "$1" && find . -printf '%p %y %l %s %T@\n' | LC_ALL=C sort ); }

# at_terminal <answer> <agent marker or ""> <script> args...: the same at a terminal. The first line of $W/screen is the status and how many questions were asked.
at_terminal() {
  python3 -I - "$W" "$H" "$1" "$2" "$SRC/$3" "${@:4}" > "$W/screen" 2>&1 <<'PY'
import os, pty, select, signal, sys, time
work, home, answer, marker, *argv = sys.argv[1:]
env = {'HOME': home, 'PATH': '/usr/bin:/bin'}
if marker:
    env[marker] = 'fixture-agent'
pid, fd = pty.fork()
if pid == 0:
    os.chdir(work)
    os.execve(argv[0], argv, env)
screen, asked, deadline = b'', 0, time.monotonic() + 120
while time.monotonic() < deadline:
    if not select.select([fd], [], [], 0.1)[0]:
        continue
    try:
        chunk = os.read(fd, 65536)
    except OSError:
        break
    screen += chunk
    if screen.count(b'to proceed:') > asked:
        asked += 1
        os.write(fd, answer.encode() + b'\n')
else:
    os.kill(pid, signal.SIGKILL)
print(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), asked)
print(screen.decode(errors='replace'))
PY
}

# --- the passwd home and HOME ----------------------------------------------------------------------------------------------------------------------
run install.sh --print-record
if [[ $RC == 0 && "$(cat "$W/out")" == "schema=1"$'\n'"home=$H"$'\n'* && -z "$(ls -A "$H")" ]]; then pass "--print-record prints the record of the passwd home and writes nothing"
else fail "--print-record: rc=$RC $(cat "$W/out")"; fi
CASE_HOME="$W/elsewhere" run install.sh
if [[ $RC == 100 && "$(wc -l < "$W/out")" == 1 && "$(last_line)" == *"HOME is $W/elsewhere, not the passwd home $H"* && ! -e "$W/elsewhere" && -z "$(ls -A "$H")" ]]; then
  pass "a HOME that is not the passwd home is refused on one line, and nothing is written"
else fail "another HOME: rc=$RC $(cat "$W/out")"; fi
CASE_HOME="$W/elsewhere" run install.sh --bin-dir "$W/elsewhere/bin"
if [[ $RC == 100 && ! -e "$W/elsewhere" ]]; then pass "another root does not lift that refusal: only --home-dir names the home"
else fail "--bin-dir with another HOME: rc=$RC $(cat "$W/out")"; fi
ln -s home "$W/alias"
CASE_HOME="$W/alias" run install.sh --print-record
if [[ $RC == 0 ]] && grep -qx "home=$H" "$W/out"; then pass "another spelling of the passwd home is no refusal, and the record has the system's own"
else fail "an alias of the home: rc=$RC $(cat "$W/out")"; fi

# --- a system without some of the tools ---------------------------------------------------------------------------------------------------------------
mkdir "$W/farm"
mv "$SRC/built/safe-test-seams" "$W/seams"; printf 'passwd_home=%s\nsystem_path=%s\n' "$H" "$W/farm" > "$SRC/built/safe-test-seams"
run install.sh
if [[ $RC == 1 && "$(cat "$W/out")" == *"missing system tools (safe looks for them only in $W/farm): bash (bash) for the PATH wrappers and the installer of a release; install the packages, then rerun; nothing was installed" && "$(wc -l < "$W/out")" == 1 && -z "$(ls -A "$H")" ]]; then
  pass "a machine without the bash of the wrappers: one line names it and its package, and nothing changes"
else fail "without bash: rc=$RC $(cat "$W/out")"; fi
# (bash and nothing else: no jq, no curl, not one of the tools a feature needs)
ln -s /usr/bin/bash "$W/farm/"
run install.sh --home-dir "$W/other"
if [[ $RC == 0 && -e "$W/other/.local/bin/safe" ]] && grep -q "missing system tools that a feature needs (safe looks for them only in $W/farm): curl (curl) for the Socket, OSV, KEV and registry checks; git (git-core (Debian: git)) for " "$W/out"; then
  pass "a machine with bash alone: safe is installed, and a warning names each tool and the feature that needs it"
else fail "with bash alone: rc=$RC $(cat "$W/out")"; fi
rm "$W/farm/bash"
run uninstall.sh --home-dir "$W/other"
if [[ $RC == 0 && ! -e "$W/other/.local/bin/safe" ]]; then pass "removing safe needs none of them"
else fail "uninstall.sh without a tool: rc=$RC $(cat "$W/out")"; fi
mv -f "$W/seams" "$SRC/built/safe-test-seams"

# --- an installation in the usual places, over a dispatcher from before the record of the roots --------------------------------------------------------
mkdir -p "$BIN"; printf '#!/usr/bin/env bash\nexit 0\n' > "$BIN/safe"; chmod 0755 "$BIN/safe"
run install.sh --all --review-timer --tools-scan-timer
if [[ $RC == 0 && "$("$BIN/safe" --version 2>/dev/null | head -n 1)" == "safe $VERSION" && "$(readlink "$BIN/safe")" == safe-core ]]; then pass "the installed dispatcher answers as this version"
else fail "the installation: rc=$RC $(cat "$W/out")"; fi
if grep -q '^ExecStart="%h/.local/bin/safe-run"' "$UNITS/safe-host-allow-review.service" && grep -q '^ExecStart="%h/.local/bin/safe"' "$UNITS/safe-tools-scan.service" \
   && grep -qxF -- "--user enable --now safe-host-allow-review.timer [/run/user/$(id -u)] [$H]" "$W/systemctl.log" \
   && grep -qxF -- "--user enable --now safe-tools-scan.timer [/run/user/$(id -u)] [$H]" "$W/systemctl.log"; then
  pass "the units keep %h, and both timers are started by the service manager of the user, from a session that does not name its runtime directory"
else fail "the timers: $(cat "$W/systemctl.log" "$UNITS"/*.service)"; fi
if command -v systemd-analyze >/dev/null 2>&1; then
  if systemd-analyze --user verify "$UNITS/safe-host-allow-review.timer" "$UNITS/safe-tools-scan.timer" >"$W/verify" 2>&1 || ! grep -v 'is not executable\|No such file' "$W/verify" | grep -q 'safe-'; then
    pass "systemd reads the units without a complaint about their text"
  else fail "systemd-analyze verify: $(cat "$W/verify")"; fi
fi
if printf 'source %q\nCOMP_WORDS=(safe aud) COMP_CWORD=1; _safe; [[ "${COMPREPLY[*]}" == audit ]] || exit 1\nCOMP_WORDS=(safe audit setup lo) COMP_CWORD=3; _safe; [[ " ${COMPREPLY[*]} " == *" local "* ]]\n' \
     "$H/.local/share/bash-completion/completions/safe" | env -i PATH=/usr/bin:/bin bash --norc --noprofile; then pass "the bash completion completes a command and a machine of the operator's list"
else fail "the bash completion"; fi

# --- nothing is ever missing while a release replaces another ------------------------------------------------------------------------------------------
printf '#!/usr/bin/bash\necho real uv\n' > "$W/uv"; chmod 0755 "$W/uv"
rm -f "$BIN/uv"; cp "$W/uv" "$BIN/uv"
rm -f "$W/stop" "$W/missing"
(
  while [[ ! -e "$W/stop" ]]; do
    for name in safe safe-run safe-audit safe-core safe-roots uv npm mise; do [[ -e "$BIN/$name" ]] || echo "$name" >> "$W/missing"; done
  done
) & watcher=$!
( while [[ ! -e "$W/stop" ]]; do [[ "$("$BIN/safe" --version 2>&1 | head -n 1)" == "safe $VERSION" ]] || echo "safe does not answer" >> "$W/missing"; done ) & asker=$!
rcs=""
for _ in 1 2 3; do run install.sh; rcs+="$RC "; done
touch "$W/stop"; wait "$watcher" "$asker" || true
if [[ "$rcs" == "0 0 0 " && ! -e "$W/missing" && "$("$BIN/uv.original")" == "real uv" ]]; then
  pass "three installations over one that is used: every program and wrapper is there at every moment, and the dispatcher always answers"
else fail "while installing: rc=$rcs $(sort "$W/missing" 2>/dev/null | uniq -c) $(tail -n 3 "$W/out")"; fi

# --- a run that is stopped ---------------------------------------------------------------------------------------------------------------------------
rm -f "$W/waiting"; touch "$W/wait"
( cd "$W" && exec env -i HOME="$H" PATH=/usr/bin:/bin "$SRC/install.sh" --review-timer ) >"$W/out" 2>&1 </dev/null & installer=$!
for _ in $(seq 600); do [[ ! -s "$W/waiting" ]] || break; sleep 0.1; done
kill -TERM "$installer"; RC=0; wait "$installer" || RC=$?
rm -f "$W/wait"
if [[ $RC == 143 && -s "$W/waiting" ]] && ! kill -0 "$(cat "$W/waiting")" 2>/dev/null && [[ "$("$BIN/safe" --version 2>/dev/null | head -n 1)" == "safe $VERSION" ]] && ! find "$H" -name '.safe-stage*' | grep -q .; then
  pass "an installer that is asked to stop ends what it started, returns 143, and leaves an installation that works and no staged file"
else fail "stopped: rc=$RC $(cat "$W/out") $(find "$H" -name '.safe-stage*')"; fi

# --- what only the operator may change ----------------------------------------------------------------------------------------------------------------
before="$(files "$H")"
at_terminal "yes" "" install.sh --data-dir "$H/data"
if [[ "$(head -n 1 "$W/screen")" == "102 1" && "$(files "$H")" == "$before" ]]; then pass "another answer than the words changes nothing (102)"
else fail "a wrong answer: $(cat "$W/screen")"; fi
at_terminal "change roots" CLAUDECODE install.sh --data-dir "$H/data"
if [[ "$(head -n 1 "$W/screen")" == "102 0" && "$(files "$H")" == "$before" ]]; then pass "an agent session at a terminal is asked nothing and changes nothing (102)"
else fail "an agent session: $(cat "$W/screen")"; fi
at_terminal "change roots" "" install.sh --data-dir "$H/data"
if [[ "$(head -n 1 "$W/screen")" == "0 1" ]] && grep -q "old: .*data=$H/.local/share/safe " "$W/screen" && grep -q "new: .*data=$H/data " "$W/screen" && grep -qx "data=$H/data" "$BIN/safe-roots"; then
  pass "the words of the operator change the roots, after the old and the new ones are shown"
else fail "the change of roots: $(cat "$W/screen")"; fi

# --- the uninstaller -----------------------------------------------------------------------------------------------------------------------------------
before="$(files "$H")"
run uninstall.sh --purge
if [[ $RC == 102 && "$(files "$H")" == "$before" ]]; then pass "--purge over roots that are not the usual ones is refused without the operator, and removes nothing"
else fail "--purge without a terminal: rc=$RC $(cat "$W/out")"; fi
: > "$W/systemctl.log"
at_terminal "remove roots" "" uninstall.sh --purge
if [[ "$(head -n 1 "$W/screen")" == "0 1" && "$(ls -A "$BIN")" == uv && "$("$BIN/uv")" == "real uv" && ! -e "$H/data" && ! -e "$H/.config/safe" && ! -e "$H/.cache/safe" ]]; then
  pass "after the words, nothing of safe is left in the programs, the stores and the caches, and the tool it had moved aside is back"
else fail "--purge: $(cat "$W/screen") $(ls -A "$BIN")"; fi
if [[ -z "$(ls -A "$UNITS")" ]] && grep -q -- '--user disable --now safe-tools-scan.timer' "$W/systemctl.log"; then pass "the timers are stopped and removed"
else fail "the timers after an uninstall: $(ls -A "$UNITS") $(cat "$W/systemctl.log")"; fi

finish
