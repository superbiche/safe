#!/usr/bin/env bash
# Command-local rate-limit consent, without weakening other verdicts.
set -uo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
tmp=$(mktemp -d)
# What the suite writes to stderr is kept and given back at the end: the last check reads it (ticket 1497).
exec {suite_stderr}>&2 2>>"$tmp/suite.stderr"
safe_test_compose_exit_trap "cat \"\$tmp/suite.stderr\" >&\"\$suite_stderr\"; rm -rf \"\$tmp\""
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }
pass() { printf 'ok - %s\n' "$*"; }
source "$ROOT/tests/lib/gate-lib-under-test.sh"
safe_gate_audit_available() { return 0; }
safe_gate_audit_op() { printf install; }
safe_gate_host_allow_matches() { return 1; }
safe_gate_audit_log() { :; }
safe_gate_run_audit() { calls=$((calls+1)); return "$audit_rc"; }
safe_gate_operator_terminal() { return "$terminal_rc"; }
safe_gate_confirm_socket_command() { prompts=$((prompts+1)); return "$confirm_rc"; }
safe_gate_dispatch() { safe_gate_npm_like "$@"; }
run_check() { actual=0; safe_gate_check "$1" npm >"$tmp/out" 2>"$tmp/err" || actual=$?; }
calls=0; prompts=0; audit_rc=12; terminal_rc=0; confirm_rc=0
SAFE_GATE_SOCKET_COMMAND_CONSENT=0
run_check a@1.0.0; [[ $actual == 0 ]] || fail 'initial acceptance'
run_check b@1.0.0; [[ $actual == 0 && $calls == 2 && $prompts == 1 ]] || fail 'one prompt, both audits run'
pass 'one consent covers subsequent pure rate limits while all audits run'
audit_rc=20; run_check bad@1.0.0
[[ $actual == 104 ]] || fail 'BLOCK survives consent'
audit_rc=10; safe_gate_install_is_interactive() { return 1; }; run_check warn@1.0.0
[[ $actual == 100 ]] || fail 'adverse WARN survives consent'
audit_rc=11; terminal_rc=1; run_check outage@1.0.0; terminal_rc=0
[[ $actual == 102 ]] || fail 'other infrastructure still needs independent consent'
pass 'consent does not cover BLOCK, adverse WARN or another outage'
audit_rc=12; terminal_rc=1; run_check a@1.0.0
[[ $actual == 102 && $prompts == 1 ]] || fail 'nonterminal cannot reuse consent'
terminal_rc=0; confirm_rc=1; SAFE_GATE_SOCKET_COMMAND_CONSENT=0; run_check a@1.0.0
[[ $actual == 100 && $SAFE_GATE_SOCKET_COMMAND_CONSENT == 0 ]] || fail 'decline preserves refusal'
pass 'nonterminal and declined consent refuse'
terminal_rc=1; confirm_rc=0; audit_rc=12
safe_gate_host_allow_matches() { return 0; }
run_check allowed@1.0.0
[[ $actual == 0 ]] || fail 'existing grant must remain effective on rate-only WARN'
safe_gate_host_allow_matches() { return 1; }
pass 'pre-existing exact grant remains effective without new consent'

# Exercise the real entrypoint reset, including forged inherited consent.
safe_gate_npm_like() { [[ $SAFE_GATE_SOCKET_COMMAND_CONSENT == 0 ]] || return 99; }
export SAFE_GATE_SOCKET_COMMAND_CONSENT=1
safe_gate_main npm install a@1.0.0 || fail 'entrypoint reset'
pass 'new wrapper command resets inherited consent'
terminal_rc=1; calls=0; actual=0; audit_rc=0
safe_gate_check_many npm a@1.0.0 b@1.0.0 c@1.0.0 d@1.0.0 || fail 'four clean targets should pass'
[[ $calls == 4 ]] || fail 'all four audits required'
for audit_rc in 11 12 13 14; do
 calls=0; actual=0
 safe_gate_check_many npm a@1.0.0 b@1.0.0 c@1.0.0 d@1.0.0 >"$tmp/out" 2>"$tmp/err" || actual=$?
 [[ $actual == 102 && $calls == 1 ]] || fail "audit $audit_rc must still refuse 102"
done
pass 'four clean targets are audited; other terminal-only outcomes still refuse 102'
# bin/safe sibling path: function definitions only, with isolated shell options.
export ROOT tmp
mkdir -p "$tmp/bin"
cat >"$tmp/bin/npm" <<'STUB'
#!/usr/bin/env bash
exit 0
STUB
chmod +x "$tmp/bin/npm"
export PATH="$tmp/bin:$PATH"
bash <<'INNER' || exit 1
source <(sed -e '/^argv0=/,$d' -e '/^safe_roots_load /d' "$ROOT/bin/safe")
source "$ROOT/tests/lib/gate-lib-under-test.sh"
source "$ROOT/tests/lib/safe-core.sh"
set +e
SAFE_TEST_AUDIT="$tmp/audit"
printf '#!/bin/sh\nexit 12\n' >"$SAFE_TEST_AUDIT"; chmod +x "$SAFE_TEST_AUDIT"
safe_test_as_dispatcher "$tmp" "$SAFE_TEST_AUDIT"
safe_gate_operator_terminal() { return 0; }
safe_gate_confirm_socket_command() { printf 'prompt\n' >>"$tmp/prompts"; }
safe_install_gate_log() { :; }
SAFE_GATE_SOCKET_COMMAND_CONSENT=0
safe_install_audit_package a@1 npm || exit 1
safe_install_audit_package b@1 npm || exit 1
[[ $(wc -l <"$tmp/prompts") == 1 ]] || exit 1
safe_gate_operator_terminal() { return 1; }
safe_install_host_allow_matches() { return 0; }
safe_install_audit_package allowed@1 npm || exit 1
safe_install_host_allow_matches() { return 1; }
# cmd_install owns reset; stub only downstream boundaries, no network/delegate.
gate_lib_path() { printf '%s' "$tmp/empty-lib"; }
: >"$tmp/empty-lib"
safe_install_audit_specs() { printf 'a@1\n'; }
safe_install_audit_package() { [[ $SAFE_GATE_SOCKET_COMMAND_CONSENT == 0 ]]; }
safe_install_build_command() { install_cmd=(npm install a@1); }
safe_gate_dispatch() { [[ $SAFE_GATE_SOCKET_COMMAND_CONSENT == 0 ]]; }
cmd_install --host --yes a@1 || exit 1
INNER
pass 'safe install sibling prompts once and resets each invocation'
# Real terminal eligibility must reject explicit agent markers even in a PTY.
# This is a fixture shell with no installs or prompts, not a live override.
export ROOT
python3 <<'PY' || exit 1
import os, pty, subprocess
root=os.environ['ROOT']
for marker in ('CODEX_THREAD_ID','CODEX_CI','CLAUDECODE','OPENCODE'):
 m,s=pty.openpty()
 env=os.environ.copy(); env[marker]='fixture-agent'
 p=subprocess.run(['bash','-c','source "$ROOT/tests/lib/gate-lib-under-test.sh"; safe_gate_operator_terminal'],stdin=s,stdout=s,stderr=s,env=env)
 os.close(s); os.close(m)
 assert p.returncode != 0, marker
PY
pass 'real terminal predicate rejects recognized agent sessions with PTYs'
source "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$tmp/safe-core" || fail "build gate prompts"
# A broken reply must not manufacture either an approval or a deliberate no.
(
  set -eu
  source "$ROOT/tests/lib/gate-lib-under-test.sh"
  SAFE_DIR="$tmp/replies"
  mkdir "$SAFE_DIR"
  cd "$SAFE_DIR"
  cat >safe-core <<'CORE'
#!/usr/bin/env bash
set -eu
[[ $1 == gate-confirm ]]
mapfile -d '' -t request <&3
[[ ${#request[@]} == 2 && ${request[1]} == end && ${request[0]} == "$TEST_PKG" ]]
reply=(gate-confirm/1 "$2" "$TEST_PKG" no end)
case $(cat fault) in
  silent) exit 0 ;;
  failed) exit 1 ;;
  late) printf '%s\0' "${reply[@]}"; exit 1 ;;
  header) reply[0]=other ;;
  kind) reply[1]=other ;;
  package) reply[2]=other ;;
  answer) reply[3]=other ;;
  short) unset 'reply[-1]' ;;
  footer) reply[4]=other ;;
  extra) reply+=(yes) ;;
  yes) reply[3]=yes ;;
esac
printf '%s\0' "${reply[@]}"
CORE
  chmod +x safe-core
  for kind in socket rate-limit pending tolerated; do
    export TEST_PKG='fixture@1.2.3'
    if [[ $kind == rate-limit ]]; then TEST_PKG=''; fi
    for fault in silent failed late header kind package answer short footer extra yes no; do
      echo "$fault" >fault
      case $fault in yes) expected=0 ;; no) expected=1 ;; *) expected=2 ;; esac
      rc=0
      safe_gate_confirm "$kind" "$TEST_PKG" || rc=$?
      [[ $rc == "$expected" ]] || fail "$kind $fault rc=$rc"
    done
  done
  rm safe-core
  rc=0
  safe_gate_confirm_socket_consent fixture@1 || rc=$?
  [[ $rc == 2 ]]
) || exit 1
pass 'only a complete response for the requested confirmation and package can count as an answer'
(
  source "$ROOT/tests/lib/gate-lib-under-test.sh"
  scratch="$tmp" lane_ask_out="$tmp/lane-answer"
  safe_gate_confirm_socket_consent() { return "$prompt_status"; }
  for prompt_status in 0 1 2 143; do
    rc=0 read_failed=0
    safe_gate_project_lane_query 'declined' safe_gate_confirm_socket_consent fixture@1 || rc=$?
    case $prompt_status in
      0|1) [[ $rc == "$prompt_status" && $read_failed == 0 ]] || exit 1 ;;
      *) [[ $rc == 3 && $read_failed == 1 ]] || exit 1 ;;
    esac
  done
) || fail 'project lane consent status'
pass 'project lane distinguishes explicit no from a failed read or interrupted prompt'
# Real /dev/tty prompt in an isolated fixture, with synthetic environment.
cat >"$tmp/terminal-fixture" <<'FIXTURE'
source "$ROOT/tests/lib/gate-lib-under-test.sh"
SAFE_DIR="${BASH_SOURCE[0]%/*}"
safe_gate_audit_available() { return 0; }
safe_gate_audit_op() { printf install; }
safe_gate_run_audit() { return 12; }
safe_gate_audit_log() { :; }
safe_gate_npm_like() { safe_gate_check_many npm a@1.0.0 b@1.0.0 c@1.0.0; }
safe_gate_main npm install || exit $?
safe_gate_main npm install || exit $?
FIXTURE
export fixture_path="$tmp/terminal-fixture"
python3 <<'PY' || exit 1
import os, pty, select, time, signal
pid,fd=pty.fork()
if pid==0:
 os.execve('/bin/bash',['bash',os.environ['fixture_path']],{'PATH':'/usr/bin:/bin','ROOT':os.environ['ROOT'],'HOME':os.environ['HOME']})
buf=b''; count=0; deadline=time.monotonic()+10
try:
 while time.monotonic()<deadline:
  if not select.select([fd],[],[],0.1)[0]: continue
  try: chunk=os.read(fd,65536)
  except OSError: break
  if not chunk: break
  buf+=chunk
  prompts=buf.count(b'continue this install without Socket scores? [y/N]')
  if prompts>count:
   os.write(fd,b'y\n'); count=prompts
 else:
  os.kill(pid,signal.SIGKILL); raise AssertionError('fixture timed out: '+repr(buf))
 _,rc=os.waitpid(pid,0)
 assert os.waitstatus_to_exitcode(rc)==0,repr(buf)
 assert count==2,repr(buf)
 assert buf.count(b'missing Socket score accepted for this command')==6,repr(buf)
finally: os.close(fd)
PY
pass 'real terminal prompts once per command and asks again for the next command'
# Operator terminal with captured output (ruling 2026-11-02): a parent that
# pipes stdout/stderr (subprocess capture_output) still has the operator at the
# keyboard. The predicate holds on a terminal stdin, and the repo-audit
# critical prompt reaches /dev/tty instead of the captured streams.
python3 <<'PY' || exit 1
import os, pty, subprocess
root=os.environ['ROOT']
env={k:v for k,v in os.environ.items() if k not in ('CODEX_THREAD_ID','CODEX_CI','CLAUDECODE','OPENCODE')}
m,s=pty.openpty()
p=subprocess.run(['bash','-c','source "$ROOT/tests/lib/gate-lib-under-test.sh"; safe_gate_operator_terminal'],stdin=s,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env)
assert p.returncode==0,'terminal stdin with captured output must be the operator terminal'
p=subprocess.run(['bash','-c','source "$ROOT/tests/lib/gate-lib-under-test.sh"; safe_gate_operator_terminal'],stdin=subprocess.DEVNULL,stdout=s,stderr=s,env=env)
assert p.returncode!=0,'a non-terminal stdin is never the operator terminal'
os.close(s); os.close(m)
PY
pass 'operator terminal holds on a terminal stdin when stdout and stderr are captured'
cat >"$tmp/captured-critical-fixture" <<'FIXTURE'
exec >"$CAPTURE_DIR/out" 2>"$CAPTURE_DIR/err"
source "$ROOT/tests/lib/gate-lib-under-test.sh"
rc=0
safe_gate_confirm_critical || rc=$?
printf '%s\n' "$rc" >"$CAPTURE_DIR/rc"
FIXTURE
mkdir -p "$tmp/captured"
export fixture_path="$tmp/captured-critical-fixture" CAPTURE_DIR="$tmp/captured"
python3 <<'PY' || exit 1
import os, pty, select, time, signal
cap=os.environ['CAPTURE_DIR']
for answer,want in ((b'y\n','0'),(b'n\n','1')):
 pid,fd=pty.fork()
 if pid==0:
  os.execve('/bin/bash',['bash',os.environ['fixture_path']],{'PATH':'/usr/bin:/bin','ROOT':os.environ['ROOT'],'HOME':os.environ['HOME'],'CAPTURE_DIR':cap})
 buf=b''; answered=False; deadline=time.monotonic()+10
 try:
  while time.monotonic()<deadline:
   if not select.select([fd],[],[],0.1)[0]: continue
   try: chunk=os.read(fd,65536)
   except OSError: break
   if not chunk: break
   buf+=chunk
   if not answered and b'proceed despite the critical findings' in buf:
    os.write(fd,answer); answered=True
  else:
   os.kill(pid,signal.SIGKILL); raise AssertionError('fixture timed out: '+repr(buf))
  os.waitpid(pid,0)
 finally: os.close(fd)
 assert answered,repr(buf)
 assert open(cap+'/rc').read().strip()==want,(answer,open(cap+'/rc').read(),open(cap+'/err').read())
 captured=open(cap+'/out').read()+open(cap+'/err').read()
 assert 'proceed despite' not in captured,captured
PY
pass 'repo-audit critical prompt reaches the terminal while a parent captures stdout and stderr'
# Captured-output operator mode (ruling 2026-11-02, review F1/F2): through the
# real entry points, what a prompt asks about reaches the terminal while the
# parent keeps its captured streams; safe-run's trust escalation accepts the
# operator terminal with captured stdout and still refuses agent markers.
mkdir -p "$tmp/cap-fix/bin" "$tmp/cap-fix/project" "$tmp/cap-fix/home"
cat >"$tmp/cap-fix/audit" <<'AUDIT'
#!/bin/bash
if [[ "$1" == repo-audit ]]; then
  while [[ $# -gt 0 ]]; do
    if [[ "$1" == --result-out ]]; then shift; printf '{"audit_totals":{"critical":1}}' >"$1"; fi
    shift
  done
  echo 'CRITICAL_DETAIL fixture-vulnerable@1.0.0 GHSA-fixture'
fi
AUDIT
printf '#!/bin/bash\necho REAL_UV_FIXTURE "$@"\n' >"$tmp/cap-fix/bin/uv"
chmod +x "$tmp/cap-fix/audit" "$tmp/cap-fix/bin/uv"
printf '[project]\nname="fixture"\nversion="1.0.0"\n' >"$tmp/cap-fix/project/pyproject.toml"
printf '%s' '{"package":"fixture","resolved_versions":["1.0.0"],"block":{"class":"malware","advisories":[]}}' >"$tmp/cap-fix/block.json"
cat >"$tmp/cap-fix/uvscan" <<'FIX'
source "$ROOT/tests/lib/gate-lib-under-test.sh"
SAFE_DIR="$FIX"; ln -sf "$FIX/audit" "$FIX/safe-audit"
export PATH="$FIX/bin:$PATH"
cd "$FIX/project"
safe_gate_main uv sync --frozen
FIX
cat >"$tmp/cap-fix/block" <<'FIX'
source "$ROOT/tests/lib/gate-lib-under-test.sh"
safe_gate_audit_log() { :; }
safe_gate_dispatch() { safe_gate_block_terminus 20 fixture@1.0.0 npm 'npm install' "$FIX/block.json"; }
safe_gate_main npm install fixture@1.0.0
FIX
cat >"$tmp/cap-fix/parent.py" <<'FIX'
import subprocess, pathlib, sys
p = subprocess.run(sys.argv[3:], capture_output=True, text=True)
out = pathlib.Path(sys.argv[2])
(out / 'stdout').write_text(p.stdout); (out / 'stderr').write_text(p.stderr); (out / 'rc').write_text(str(p.returncode))
FIX
export CAP_FIX="$tmp/cap-fix"
. "$ROOT/tests/lib/safe-core.sh"
# The uv scan reads its verdict from the sibling of the fixture auditor.
cp "$SAFE_TEST_CORE" "$tmp/cap-fix/safe-core" || fail "copy scan verdict reader"
HA0_RUN="$(safe_test_layout "$ROOT" "$tmp/cap-fix/ha0")/safe-run"; export HA0_RUN   # safe-run of a layout of its own, never bin/ of the checkout
python3 <<'PY' || exit 1
import os, pathlib, pty, select, signal, time
root = os.environ['ROOT']; fix = pathlib.Path(os.environ['CAP_FIX'])
def run(name, argv, answer, extra_env=None):
    cap = fix / ('capture-' + name); cap.mkdir(exist_ok=True)
    env = {'PATH': '/usr/bin:/bin', 'ROOT': root, 'FIX': str(fix), 'HOME': str(fix / 'home'), 'SAFE_RUN_NO_INIT': '1'}
    env.update(extra_env or {})
    pid, fd = pty.fork()
    if pid == 0:
        os.execve('/usr/bin/python3', ['python3', str(fix / 'parent.py'), name, str(cap)] + argv, env)
    buf = b''; sent = answer is None; deadline = time.monotonic() + 20
    try:
        while time.monotonic() < deadline:
            if not select.select([fd], [], [], 0.1)[0]: continue
            try: chunk = os.read(fd, 65536)
            except OSError: break
            if not chunk: break
            buf += chunk
            if not sent and (b'[y/N]' in buf or b'anything else cancels:' in buf):
                os.write(fd, answer); sent = True
        else:
            os.kill(pid, signal.SIGKILL); raise AssertionError(name + ' timed out: ' + repr(buf))
        os.waitpid(pid, 0)
    finally:
        os.close(fd)
    return dict(terminal=buf.decode(errors='replace'), rc=(cap / 'rc').read_text(),
                stdout=(cap / 'stdout').read_text(), stderr=(cap / 'stderr').read_text())
r = run('uvscan', ['/bin/bash', str(fix / 'uvscan')], b'y\n')
assert r['rc'] == '0' and 'REAL_UV_FIXTURE sync --frozen' in r['stdout'], r
assert 'CRITICAL_DETAIL' in r['terminal'] and 'CRITICAL_DETAIL' in r['stdout'], r
assert 'proceed despite' in r['terminal'] and 'proceed despite' not in r['stderr'] + r['stdout'], r
r = run('block', ['/bin/bash', str(fix / 'block')], b'n\n')
assert r['rc'] != '0', r
assert 'malicious' in r['terminal'] and 'malicious' in r['stderr'], r
r = run('hostallow', [os.environ['HA0_RUN'], 'host-allow', 'add', 'fixture@1.0.0', '--fixture-unknown'], None)
assert 'requires an interactive operator terminal' not in r['stderr'] and 'unknown flag: --fixture-unknown' in r['stderr'], r
for marker in ('CODEX_THREAD_ID', 'CODEX_CI', 'CLAUDECODE', 'OPENCODE'):
    r = run('hostallow-' + marker, [os.environ['HA0_RUN'], 'host-allow', 'add', 'fixture@1.0.0', '--fixture-unknown'], None, {marker: 'fixture-agent'})
    assert r['rc'] == '102' and 'requires an interactive operator terminal' in r['stderr'], (marker, r)
PY
pass 'captured-output operator mode mirrors findings to the terminal and safe-run grants accept it'
# Standalone `safe run host-allow add` (review F4 of the operator-terminal
# change): with no install gate around it, safe-run mirrors its own stderr to
# the terminal and asks its flagged-package question there, while the parent
# keeps the diagnostics on its captured stderr and never receives the question.
cat >"$tmp/cap-fix/ha-audit" <<'AUDIT'
#!/bin/bash
if [[ $(cat "$0.mode") == block ]]; then
  printf '%s' '{"package":"fixture","ecosystem":"npm","verdict":"BLOCK","block":{"class":"advisory","advisories":["GHSA-fixt-ure1-0000"]},"resolved_versions":["1.0.0"]}'
  exit 20
fi
printf '%s' '{"verdict":"WARN","warn_causes":["socket_low_score"]}'
exit 10
AUDIT
chmod +x "$tmp/cap-fix/ha-audit"
mkdir -p "$tmp/cap-fix/ha-layout"
. "$ROOT/tests/lib/safe-core.sh"
safe_test_write_roots "$tmp/cap-fix/ha-layout" "$tmp/cap-fix/ha-roots" || exit 1   # a layout of its own has its record
install -m 0755 "$SAFE_TEST_CORE" "$tmp/cap-fix/ha-layout/safe-core"
install -m 0755 "$SAFE_TEST_CORE" "$tmp/cap-fix/ha-layout/safe-run"
install -m 0755 "$tmp/cap-fix/ha-audit" "$tmp/cap-fix/ha-layout/safe-audit"
python3 <<'PY' || exit 1
import os, pathlib, pty, select, signal, time
root = os.environ['ROOT']; fix = pathlib.Path(os.environ['CAP_FIX'])
def run(name, argv, mode):
    (fix / "ha-layout" / "safe-audit.mode").write_text(mode)
    cap = fix / ('capture-' + name); cap.mkdir(exist_ok=True)
    env = {'PATH': '/usr/bin:/bin', 'ROOT': root, 'FIX': str(fix), 'HOME': str(fix / 'home'), 'SAFE_RUN_NO_INIT': '1',
           'FIXTURE_AUDIT_MODE': mode}
    pid, fd = pty.fork()
    if pid == 0:
        os.execve('/usr/bin/python3', ['python3', str(fix / 'parent.py'), name, str(cap)] + argv, env)
    buf = b''; sent = False; deadline = time.monotonic() + 20
    try:
        while time.monotonic() < deadline:
            if not select.select([fd], [], [], 0.1)[0]: continue
            try: chunk = os.read(fd, 65536)
            except OSError: break
            if not chunk: break
            buf += chunk
            if not sent and (b'[y/N]' in buf or b'to accept them:' in buf):
                os.write(fd, b'n\n'); sent = True
        else:
            os.kill(pid, signal.SIGKILL); raise AssertionError(name + ' timed out: ' + repr(buf))
        os.waitpid(pid, 0)
    finally:
        os.close(fd)
    return dict(terminal=buf.decode(errors='replace'), rc=(cap / 'rc').read_text(),
                stdout=(cap / 'stdout').read_text(), stderr=(cap / 'stderr').read_text())
r = run('ha-warn', [str(fix / 'ha-layout' / 'safe-run'), 'host-allow', 'add', 'fixture@1.0.0'], 'warn')
assert 'flagged fixture@1.0.0 for review' in r['terminal'] and 'add to host-allow anyway? [y/N]' in r['terminal'], r
assert 'flagged fixture@1.0.0 for review' in r['stderr'], r
assert 'anyway?' not in r['stderr'] + r['stdout'] and r['rc'] != '0' and 'aborted' in r['stderr'], r
r = run('ha-block', [str(fix / 'ha-layout' / 'safe-run'), 'host-allow', 'add', 'fixture@1.0.0', '--accept-block'], 'block')
assert 'GHSA-fixt-ure1-0000' in r['terminal'] and 'type fixture@1.0.0 to accept them:' in r['terminal'], r
assert 'GHSA-fixt-ure1-0000' in r['stderr'] and 'to accept them' not in r['stderr'] + r['stdout'], r
assert r['rc'] != '0' and 'aborted' in r['stderr'], r
PY
pass 'standalone host-allow add shows its warning and question on the terminal while stderr stays captured'
# Mise retains isolated env/cwd audits but consent belongs to the command parent.
source "$ROOT/tests/lib/gate-lib-under-test.sh"
safe_gate_audit_available() { return 0; }
safe_gate_run_audit() { return 12; }
safe_gate_audit_op() { printf install; }
safe_gate_operator_terminal() { return 0; }
safe_gate_audit_log() { :; }
safe_gate_mise_apply_overlay() { :; }
safe_gate_confirm_socket_command() { printf 'prompt\n' >>"$tmp/mise-prompts"; }
SAFE_GATE_SOCKET_COMMAND_CONSENT=0
safe_gate_mise_check_with_env '' a@1.0.0 npm || fail 'mise first package'
safe_gate_mise_check_with_env '' b@1.0.0 npm || fail 'mise second package'
[[ $(wc -l <"$tmp/mise-prompts") == 1 ]] || fail 'mise consent lost between isolated audits'
pass 'mise asks once across isolated package audits'
# Explicit and configuration-derived targets all retain their audits.
safe_gate_operator_terminal() { return 1; }
safe_gate_mise_parse_sub() { SAFE_GATE_MISE_SPECS=(); SAFE_GATE_MISE_MODE=0; }
safe_gate_mise_collect_entries() { local -n dest="$3"; dest=(a@1.0.0 b@1.0.0 c@1.0.0 d@1.0.0); }
safe_gate_mise_filter_excluded() { :; }
safe_gate_mise_min_age_guard() { :; }
safe_gate_mise_overlay_or_refuse() { SAFE_GATE_MISE_OVERLAY=''; }
safe_gate_mise_check_spec() { checks=$((checks+1)); }
checks=0
safe_gate_mise_gate_install install || fail 'configuration set must not count as explicit batch'
[[ $checks == 4 ]] || fail 'configuration audits must remain complete'
safe_gate_mise_parse_sub() { SAFE_GATE_MISE_SPECS=(a@1.0.0 b@1.0.0 c@1.0.0 d@1.0.0); SAFE_GATE_MISE_MODE=0; }
for sub in install upgrade use exec; do
 checks=0; actual=0
 gate_sub="$sub"; [[ "$sub" == upgrade ]] && gate_sub=install
 "safe_gate_mise_gate_$gate_sub" "$sub" >"$tmp/out" 2>"$tmp/err" || actual=$?
 [[ $actual == 0 && $checks == 4 ]] || fail "mise $sub must audit all four explicit targets"
done
pass 'mise explicit install/upgrade/use/exec and configured sets audit all four targets'
# Inner preflight cannot import consent from mise's arbitrary environment overlay.
safe_gate_mise_parse_sub() { SAFE_GATE_MISE_SPECS=(); SAFE_GATE_MISE_CMD=(npm install a@1.0.0); SAFE_GATE_MISE_CTX=(); }
safe_gate_mise_exec_auto_install_enabled() { return 1; }
safe_gate_mise_unmodeled_source() { return 1; }
safe_gate_mise_overlay_scripts_policy() { return 1; }
safe_gate_mise_apply_overlay() { SAFE_GATE_SOCKET_COMMAND_CONSENT="$injected"; export SAFE_GATE_SOCKET_COMMAND_CONSENT; }
safe_gate_dispatch() { [[ "$SAFE_GATE_SOCKET_COMMAND_CONSENT" == "$expected" ]] && ! export -p | grep -q 'declare -x SAFE_GATE_SOCKET_COMMAND_CONSENT='; }
for expected in 0 1; do
 SAFE_GATE_SOCKET_COMMAND_CONSENT="$expected"; injected=$((1-expected))
 safe_gate_mise_gate_exec exec || fail 'inner preflight must preserve original, nonexported consent'
done
pass 'mise inner preflight preserves consent without trusting overlay variables'

# A parent-context grant must never be applied to a different mise audit source.
source "$ROOT/tests/lib/gate-lib-under-test.sh"
safe_gate_audit_available() { return 0; }
safe_gate_run_audit() { return 12; }
safe_gate_audit_op() { printf install; }
safe_gate_audit_log() { :; }
safe_gate_mise_apply_overlay() { source_context=overlay; }
safe_gate_host_allow_matches() { [[ "${source_context:-parent}" == parent ]]; }
safe_gate_operator_terminal() { return 1; }
SAFE_GATE_SOCKET_COMMAND_CONSENT=0; actual=0
safe_gate_mise_check_with_env '' a@1.0.0 npm >"$tmp/out" 2>"$tmp/err" || actual=$?
[[ $actual == 102 ]] || fail 'parent grant must not clear different audit source'
pass 'mise grant matching stays in audit source context before consent deferral'

# ---------------------------------------------------------------------------
# 2026-09-22 fresh-release consent (gate exit 13) and sandbox fallback.
# ---------------------------------------------------------------------------

# bin/safe lane: consent re-run, decline, non-TTY refusal, recursion guard.
export ROOT tmp
bash <<'INNER' || exit 1
source <(sed -e '/^argv0=/,$d' -e '/^safe_roots_load /d' "$ROOT/bin/safe")
source "$ROOT/tests/lib/gate-lib-under-test.sh"
source "$ROOT/tests/lib/safe-core.sh"
set +e
SAFE_TEST_AUDIT="$tmp/audit"
cat >"$SAFE_TEST_AUDIT" <<'STUB'
#!/usr/bin/env bash
# Plumbing subcommands (the gate's install recording) are not package
# audits: answer them without touching the audit call count.
case "$1" in
  effective-sources) printf 'implicit-default\n'; exit 0 ;;
  record-installed) exit 0 ;;
esac
n=$(cat "$CALLS" 2>/dev/null || echo 0); n=$((n+1)); printf '%s' "$n" >"$CALLS"
# the consent is the ARGUMENT --socket-consent (ticket 1682, B3), no variable
case " $* " in *' --socket-consent '*) printf 'granted\n' >>"$ENVLOG" ;; *) printf 'unset\n' >>"$ENVLOG" ;; esac
[[ "$n" == 1 ]] && exit 13
exit 0
STUB
chmod +x "$SAFE_TEST_AUDIT"
safe_test_as_dispatcher "$tmp" "$SAFE_TEST_AUDIT"
: >"$tmp/consent-env"; export CALLS="$tmp/calls" ENVLOG="$tmp/consent-env"
safe_gate_operator_terminal() { return 0; }
safe_gate_confirm_socket_consent() { printf 'y\n' >>"$tmp/consent-answers"; return 0; }
safe_install_gate_log() { :; }
rm -f "$tmp/calls"
safe_install_audit_package fresh@1 npm || exit 1
[[ "$(cat "$tmp/calls")" == 2 ]] || exit 1
[[ "$(tail -n1 "$tmp/consent-env")" == granted ]] || exit 1
[[ ! -e "$SAFE_ROOT_RUN_CONFIG/install-known.json" ]] || true
# Declined consent proceeds without a re-run.
: >"$tmp/consent-answers"; rm -f "$tmp/calls"
safe_gate_confirm_socket_consent() { printf 'n\n' >>"$tmp/consent-answers"; return 1; }
safe_install_audit_package fresh@1 npm || exit 1
[[ "$(cat "$tmp/calls")" == 1 ]] || exit 1
# Neither a lost answer nor an unsuccessful helper is a deliberate no.
safe_gate_confirm_socket_consent() { return 2; }
safe_gate_mark_installed() { touch "$tmp/unanswered-mark"; }
rm -f "$tmp/calls"
rc=0; ( safe_install_audit_package fresh@1 npm ) 2>"$tmp/unanswered.err" || rc=$?
[[ $rc == 102 && $(cat "$tmp/calls") == 1 && ! -e "$tmp/unanswered-mark" ]] || exit 1
grep -q 'could not confirm' "$tmp/unanswered.err" || exit 1
# Non-TTY refuses 102 (refuse exits, so run it in a subshell).
safe_gate_operator_terminal() { return 1; }
rm -f "$tmp/calls"
rc=0; ( safe_install_audit_package fresh@1 npm ) 2>"$tmp/nontty.err" || rc=$?
[[ $rc == 102 ]] || { printf 'non-tty got %s\n' "$rc" >&2; exit 1; }
# The audit itself always runs before the gate dispatches on its exit; the
# refusal is about the CONSENT, not about skipping the audit.
# Broken consent channel refuses 100 (recursion guard).
safe_gate_operator_terminal() { return 0; }
rm -f "$tmp/calls"
rc=0; ( SAFE_INSTALL_CONSENT_RECURSION=1 safe_install_audit_package fresh@1 npm ) 2>/dev/null || rc=$?
[[ $rc == 100 ]] || { printf 'guard got %s\n' "$rc" >&2; exit 1; }
exit 0
INNER
pass 'bin/safe consent: Y re-runs with granted env, n proceeds, non-TTY refuses 102, guard refuses 100'

# An inherited/exported consent grant is scrubbed at cmd_install entry: the
# forged grant must not reach the audit, so a fresh release still refuses 102
# through the REAL safe_install_audit_package dispatch.
bash <<'INNER' || exit 1
source <(sed -e '/^argv0=/,$d' -e '/^safe_roots_load /d' "$ROOT/bin/safe")
source "$ROOT/tests/lib/gate-lib-under-test.sh"
source "$ROOT/tests/lib/safe-core.sh"
set +e
mkdir -p "$tmp/run-config"
export SAFE_RUN_CONFIG_DIR="$tmp/run-config"
printf '{"packages":{}}\n' >"$SAFE_RUN_CONFIG_DIR/blocked.json"
SAFE_TEST_AUDIT="$tmp/audit2"
cat >"$SAFE_TEST_AUDIT" <<'STUB'
#!/usr/bin/env bash
case " $* " in *' --socket-consent '*) printf 'granted' > "$ENVLOG2" ;; *) printf 'unset' > "$ENVLOG2" ;; esac
exit 13
STUB
chmod +x "$SAFE_TEST_AUDIT"
safe_test_as_dispatcher "$tmp" "$SAFE_TEST_AUDIT"
export ENVLOG2="$tmp/consent-env2"; : >"$ENVLOG2"
export SAFE_AUDIT_DATA_DIR="$tmp/audit-data"
export SAFE_INSTALL_MANAGER=npm
gate_lib_path() { printf '%s' "$ROOT/tests/lib/gate-lib-under-test.sh"; }
manager=npm; global_mode=0
export SAFE_GATE_SOCKET_CONSENT_GIVEN=1
rc=0; ( cmd_install --host --yes fresh@1 ) 2>/dev/null || rc=$?
[[ $rc == 102 ]] || { printf 'scrub got %s\n' "$rc" >&2; exit 1; }
[[ "$(cat "$ENVLOG2")" == unset ]] || exit 1
exit 0
INNER
pass 'cmd_install scrubs an inherited consent grant before the audit runs'

# Sandbox fallback: Y routes the whole command through safe run; the route
# suppresses later prompts; case 11 honors it too (review F8).
bash <<'INNER' || exit 1
source <(sed -e '/^argv0=/,$d' -e '/^safe_roots_load /d' "$ROOT/bin/safe")
source "$ROOT/tests/lib/gate-lib-under-test.sh"
source "$ROOT/tests/lib/safe-core.sh"
set +e
SAFE_TEST_AUDIT="$tmp/audit3"
printf '#!/bin/sh\nexit 12\n' >"$SAFE_TEST_AUDIT"; chmod +x "$SAFE_TEST_AUDIT"
printf '#!/bin/sh\necho sandboxed >>"$SANDBOXLOG"\nexit 0\n' >"$tmp/safe-run"; chmod +x "$tmp/safe-run"
safe_test_as_dispatcher "$tmp" "$SAFE_TEST_AUDIT" "$tmp/safe-run"
export SANDBOXLOG="$tmp/sandbox-log"; : >"$SANDBOXLOG"
safe_gate_operator_terminal() { return 0; }
safe_install_gate_log() { :; }
manager=npm; global_mode=0
safe_install_sandbox_capable || exit 1
manager=bun
safe_install_sandbox_capable && exit 1
manager=npm
safe_install_confirm_sandbox_fallback() { printf 'sandbox'; }
safe_install_audit_package ratey@1 npm || exit 1
[[ "${SAFE_INSTALL_SOCKET_FALLBACK:-}" == sandbox ]] || exit 1
safe_install_audit_package ratey2@1 npm || exit 1
safe_install_host_allow_matches() { return 1; }
printf '#!/bin/sh\nexit 11\n' >"$SAFE_TEST_AUDIT"
# Route active: case 11 proceeds without re-prompting (review F8).
safe_install_audit_package infry@1 npm || exit 1
[[ "$(wc -l <"$SANDBOXLOG")" == 0 ]] || exit 1
# Route unset: case 11 stays a non-interactive refusal.
rc=0; ( safe_gate_operator_terminal() { return 1; }; SAFE_INSTALL_SOCKET_FALLBACK="" safe_install_audit_package infry@1 npm ) 2>/dev/null || rc=$?
[[ $rc == 102 ]] || exit 1
# The route execs safe run from cmd_install.
gate_lib_path() { printf '%s' "$tmp/empty-lib"; }
safe_install_audit_specs() { printf 'a@1\n'; }
safe_install_audit_package() { SAFE_INSTALL_SOCKET_FALLBACK=sandbox; return 0; }
safe_install_build_command() { install_cmd=(npm install a@1); }
cmd_install --host --yes a@1 || exit 1
[[ "$(tail -n1 "$SANDBOXLOG")" == sandboxed ]] || exit 1
exit 0
INNER
pass 'sandbox fallback: npm-only capability, route covers later packages, cmd_install execs safe run'

# gate-lib lane: exit 13 consent with the same protocol; deferred 13 passes
# through to the mise parent; safe_gate_main scrubs an inherited grant.
bash <<'INNER' || exit 1
source "$ROOT/tests/lib/gate-lib-under-test.sh"
set +e
safe_gate_audit_available() { return 0; }
safe_gate_audit_op() { printf install; }
safe_gate_audit_log() { :; }
: >"$tmp/gate-consent-env"; export GENVLOG="$tmp/gate-consent-env"
safe_gate_run_audit() { printf '%s\n' "${SAFE_GATE_SOCKET_CONSENT_GIVEN:+granted}" >>"$GENVLOG"; if [[ ! -e "$tmp/gate-second" ]]; then : >"$tmp/gate-second"; return 13; fi; return 0; }
safe_gate_operator_terminal() { return 0; }
safe_gate_confirm_socket_consent() { printf 'y\n' >>"$tmp/consent-answers-g"; return 0; }
safe_gate_check fresh@1.0.0 npm || exit 1
[[ "$(tail -n1 "$tmp/gate-consent-env")" == granted ]] || exit 1
# Declined consent proceeds.
rm -f "$tmp/gate-second"
safe_gate_confirm_socket_consent() { printf 'n\n' >>"$tmp/consent-answers-g"; return 1; }
safe_gate_check fresh@1.0.0 npm || exit 1
(
  safe_gate_confirm_socket_consent() { return 2; }
  safe_gate_mark_installed() { touch "$tmp/unanswered-mark"; }
  safe_gate_mise_apply_overlay() { :; }
  for mode in wrapper mise; do
    rm -f "$tmp/gate-second"
    actual=0
    if [[ $mode == mise ]]; then
      safe_gate_mise_check_with_env '' fresh@1.0.0 npm 2>"$tmp/unanswered.err" || actual=$?
    else
      safe_gate_check fresh@1.0.0 npm 2>"$tmp/unanswered.err" || actual=$?
    fi
    [[ $actual == 102 && ! -e "$tmp/unanswered-mark" ]] || exit 1
    grep -q 'could not confirm' "$tmp/unanswered.err" || exit 1
  done
) || exit 1
# Deferred 13 reaches the mise parent unresolved.
rm -f "$tmp/gate-second"
actual=0
safe_gate_check fresh@1.0.0 npm defer-socket-consent 2>/dev/null || actual=$?
[[ $actual == 13 ]] || exit 1
# safe_gate_main scrubs an inherited grant before dispatch.
safe_gate_dispatch() { [[ ${SAFE_GATE_SOCKET_CONSENT_GIVEN+set} != set ]]; }
SAFE_GATE_SOCKET_CONSENT_GIVEN=1 safe_gate_main npm install || exit 1
exit 0
INNER
pass 'gate-lib consent: Y re-runs with granted env, n proceeds, deferral passes 13 through, main scrubs'

# gate-lib case 14 (pending Socket score, r1 review BLOCKER closure): the
# wrapper lane mirrors bin/safe — non-terminal 102, confirm 0, decline 100 —
# and the mise child defers 14 to its parent like a consent ask.
: >"$tmp/gate-consent-env"; rm -f "$tmp/gate-second"
safe_gate_operator_terminal() { return 0; }
safe_gate_run_audit() { return 14; }
safe_gate_confirm_pending() { printf 'y\n' >>"$tmp/pending-answers"; return 0; }
safe_gate_check fresh@1.0.0 npm || exit 1
[[ -s "$tmp/pending-answers" ]] || exit 1
safe_gate_confirm_pending() { printf 'n\n' >>"$tmp/pending-answers"; return 1; }
pending_rc=0
safe_gate_check fresh@1.0.0 npm 2>/dev/null || pending_rc=$?
[[ $pending_rc == 100 ]] || exit 1
safe_gate_operator_terminal() { return 1; }
pending_rc=0
safe_gate_check fresh@1.0.0 npm 2>/dev/null || pending_rc=$?
[[ $pending_rc == 102 ]] || exit 1
safe_gate_operator_terminal() { return 0; }
pending_rc=0
safe_gate_check fresh@1.0.0 npm defer-socket-consent 2>/dev/null || pending_rc=$?
[[ $pending_rc == 14 ]] || exit 1

pass 'gate-lib pending-14: non-terminal 102, confirm 0, decline 100, mise deferral passes 14 through'

# gate-lib case 15 (tolerated/host-allowed WARN pass): same terminal rule.
: >"$tmp/pending-answers"
safe_gate_run_audit() { return 15; }
safe_gate_confirm_tolerated() { printf 'y\n' >>"$tmp/pending-answers"; return 0; }
safe_gate_confirm_pending() { printf 'y\n' >>"$tmp/pending-answers"; return 0; }
tolerated_rc=0
safe_gate_check tol@1.0.0 npm 2>/dev/null || tolerated_rc=$?
[[ $tolerated_rc == 0 ]] || { printf 'tol-Y got %s\n' "$tolerated_rc" >&2; exit 1; }
safe_gate_confirm_pending() { printf 'n\n' >>"$tmp/pending-answers"; return 1; }
safe_gate_confirm_tolerated() { return 1; }
tolerated_rc=0
safe_gate_check tol@1.0.0 npm 2>/dev/null || tolerated_rc=$?
[[ $tolerated_rc == 100 ]] || { printf 'tol-decline got %s\n' "$tolerated_rc" >&2; exit 1; }
safe_gate_operator_terminal() { return 1; }
safe_gate_confirm_tolerated() { return 1; }
tolerated_rc=0
safe_gate_check tol@1.0.0 npm 2>/dev/null || tolerated_rc=$?
[[ $tolerated_rc == 102 ]] || exit 1
safe_gate_operator_terminal() { return 0; }
tolerated_rc=0
safe_gate_check tol@1.0.0 npm defer-socket-consent 2>/dev/null || tolerated_rc=$?
[[ $tolerated_rc == 15 ]] || exit 1
pass 'gate-lib tolerated-15: non-terminal 102, confirm 0, decline 100, mise deferral passes 15 through' 

# --- the stderr mirror of the operator's terminal (ticket 1682, B3): no variable says "already mirrored"; the parent does -------------------------------------------------------------------
# Chosen here because this suite already runs the terminal cases of the install gates under a pty, with the gate library sourced by itself. A pty child (stdin a terminal, stderr a captured pipe,
# no agent marker) calls the library's safe_gate_mirror_stderr; what the operator's terminal received is read from the pty master.
mirror_dir="$tmp/mirror"; mkdir -p "$mirror_dir"
cat > "$mirror_dir/body.sh" <<'BODY'
. "$ROOT/tests/lib/gate-lib-under-test.sh"
BODY
for prog in notsafe safe safe-audit; do
  cat > "$mirror_dir/$prog" <<'PROG'
#!/usr/bin/env bash
ROOT="$MIRROR_ROOT"; . "$MIRROR_DIR/body.sh"
case "${0##*/}" in
  notsafe|safe) exec 2> >(cat >>"$MIRROR_ERRFILE") ;;   # a parent: its stderr is captured by ITS parent (a pipe)
esac
[[ -z "${MIRROR_FORGE:-}" ]] || SAFE_GATE_TTY_MIRROR="$(readlink /proc/$$/fd/2)"; export SAFE_GATE_TTY_MIRROR
safe_gate_mirror_stderr
printf '%s-MARK\n' "${0##*/}" >&2
[[ -z "${MIRROR_CHILD:-}" ]] || MIRROR_CHILD= bash -p "$MIRROR_DIR/$MIRROR_CHILD"
sleep 0.3
PROG
done
chmod +x "$mirror_dir"/*
mirror_run() { # <parent program> <child program or ""> <forge 0|1>: prints what the terminal received
  MIRROR_ROOT="$ROOT" MIRROR_DIR="$mirror_dir" MIRROR_ERRFILE="$mirror_dir/err.$1" MIRROR_CHILD="$2" MIRROR_FORGE="$3" MIRROR_NOP="${4--p}" ROOT="$ROOT" python3 -I - "$mirror_dir/$1" <<'PY'
import os, pty, select, sys, time
script = sys.argv[1]
env = {'PATH': '/usr/bin:/bin', 'HOME': os.environ.get('HOME', '/'), 'ROOT': os.environ['ROOT'], 'MIRROR_ROOT': os.environ['MIRROR_ROOT'], 'MIRROR_DIR': os.environ['MIRROR_DIR'],
       'MIRROR_ERRFILE': os.environ['MIRROR_ERRFILE'], 'MIRROR_CHILD': os.environ['MIRROR_CHILD'], 'MIRROR_FORGE': os.environ['MIRROR_FORGE'], 'MIRROR_NOP': os.environ['MIRROR_NOP'], 'TERM': 'dumb'}
pid, fd = pty.fork()
if pid == 0:
    os.execve('/usr/bin/bash', ['bash'] + ([os.environ['MIRROR_NOP']] if os.environ['MIRROR_NOP'] else []) + [script], env)
buf = b''
end = time.monotonic() + 15
while time.monotonic() < end:
    if not select.select([fd], [], [], 0.2)[0]:
        if os.waitpid(pid, os.WNOHANG)[0] == pid:
            pid = 0
            break
        continue
    try:
        chunk = os.read(fd, 65536)
    except OSError:
        break
    if not chunk:
        break
    buf += chunk
if pid:
    try:
        os.kill(pid, 9)
        os.waitpid(pid, 0)
    except Exception:
        pass
sys.stdout.write(buf.decode('latin1'))
PY
}
rm -f "$mirror_dir"/err.*
out="$(mirror_run notsafe "" 1)"
[[ "$(grep -c 'notsafe-MARK' <<<"$out")" == 1 && "$(grep -c 'notsafe-MARK' "$mirror_dir/err.notsafe")" == 1 ]] \
  || { printf 'forged: terminal=[%s] captured=[%s]\n' "$out" "$(cat "$mirror_dir/err.notsafe" 2>/dev/null)" >&2; fail 'a forged SAFE_GATE_TTY_MIRROR under a parent that is not a program of safe does not suppress the mirror'; }
pass 'mirror: a forged SAFE_GATE_TTY_MIRROR (the value of its own stderr) under a parent that is not a program of safe still mirrors: the mark reaches the terminal and the captured stream'
out="$(mirror_run safe safe-audit 0)"
[[ "$(grep -c 'safe-audit-MARK' <<<"$out")" == 1 && "$(grep -c '^safe-MARK' <<<"$out")" == 1 ]] \
  || { printf 'nested: terminal=[%s]\n' "$out" >&2; fail 'a dispatcher then an auditor mirrors once'; }
pass 'mirror: a dispatcher then an auditor of the same directory mirrors once (the child reads that its parent is a program of safe whose stderr is its own)'
rm -f "$mirror_dir"/err.*
out="$(mirror_run safe safe-audit 0 '')"
[[ "$(grep -c 'safe-audit-MARK' <<<"$out")" == 2 ]] \
  || { printf 'no -p: terminal=[%s]\n' "$out" >&2; fail 'a parent started without -p as its first argument still mirrors'; }
pass 'mirror: a parent that is not started as `<interpreter> -p <program>` (no -p) is not read as a program of safe: the child mirrors again (any doubt mirrors)'
# A name the gate reads and nobody set ends the subshell it is read in, and a case that expects a refusal still passes.
! grep -F 'unbound variable' "$tmp/suite.stderr" || fail 'the gate read a variable that is not set'
pass 'no unbound variable in the stderr of this suite'
