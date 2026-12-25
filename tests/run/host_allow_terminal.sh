#!/usr/bin/env bash
# `safe run host-allow add` at a terminal whose output a parent captures (a script's subprocess with capture_output): the operator is still at
# the keyboard. What a question is about reaches the terminal, the parent keeps the diagnostics and never receives the question. An agent
# marker still refuses.
set -uo pipefail
# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
. "$ROOT/tests/lib/safe-core.sh"
tmp=$(mktemp -d)
safe_test_compose_exit_trap "rm -rf \"\$tmp\""
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }
pass() { printf 'ok - %s\n' "$*"; }
export ROOT tmp
safe_core_test_prepare "$ROOT" "$tmp/safe-core" || fail 'build the test programs'
mkdir -p "$tmp/cap-fix/home"
cat >"$tmp/cap-fix/parent.py" <<'FIX'
import subprocess, pathlib, sys
p = subprocess.run(sys.argv[3:], capture_output=True, text=True)
out = pathlib.Path(sys.argv[2])
(out / 'stdout').write_text(p.stdout); (out / 'stderr').write_text(p.stderr); (out / 'rc').write_text(str(p.returncode))
FIX
export CAP_FIX="$tmp/cap-fix"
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
r = run('hostallow', [os.environ['HA0_RUN'], 'host-allow', 'add', 'fixture@1.0.0', '--fixture-unknown'], None)
assert 'requires an interactive operator terminal' not in r['stderr'] and 'unknown flag: --fixture-unknown' in r['stderr'], r
for marker in ('CODEX_THREAD_ID', 'CODEX_CI', 'CLAUDECODE', 'OPENCODE'):
    r = run('hostallow-' + marker, [os.environ['HA0_RUN'], 'host-allow', 'add', 'fixture@1.0.0', '--fixture-unknown'], None, {marker: 'fixture-agent'})
    assert r['rc'] == '102' and 'requires an interactive operator terminal' in r['stderr'], (marker, r)
PY
pass 'with its output captured, host-allow add still takes the terminal of the operator, and refuses a session with an agent marker'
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
safe_test_program "$ROOT" "$tmp/cap-fix/ha-layout" safe-run || exit 1
safe_test_write_roots "$tmp/cap-fix/ha-layout" "$tmp/cap-fix/ha-roots" || exit 1   # a layout of its own has its record
install -m 0755 "$SAFE_TEST_CORE" "$tmp/cap-fix/ha-layout/safe-core"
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
