#!/usr/bin/env bash
# Capture the arguments before any package or container can run.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: use only the suite's layout.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/core"
layout=$(safe_test_default_layout "$ROOT")
set -- --no-init --version
source "$layout/safe-run" >/dev/null
# Exercise the Bash launcher with both limit readers. The public installed
# launcher and its completion receipt are covered by sandbox_install.sh.
cmd_install() { shell_install "$@"; }
# Mirror the executable entry locale when sourcing the runner.
export LC_ALL=C
work="$SAFE_TEST_ROOT/tmp"
cd "$work"
CONFIG_FILE=$work/config.json
printf '%s\n' '{"sandbox":{"pids_limit":64,"memory":"512M","cpus":"0.5","ulimit_nofile":128,"timeout_seconds":60}}' >"$CONFIG_FILE"
printf '%s\n' '{"engines":{"node":"^22.0.0"}}' >package.json
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }
# Valid requests for the former plans must stop before reading operands.
retired_plan() {
  local mode=$1 kind=$2 rc=0
  shift 2
  printf '%s\0' "$@" end >request
  {
    "$CORE_EXE" run-dispatch "$mode" "$kind" >out 2>err || rc=$?
    cmp request - || fail "$mode consumed input"
  } <request
  [[ $rc == 2 && ! -s out && ! -s err ]] || fail "$mode returned a plan"
}
retired_plan --install npm A@1.2.3 -w @S/P@2.0.0 --strict -s
for kind in npm bun uv pipx; do
  retired_plan --sandbox "$kind" '' '' '' 0 0 0 0 64 512m 0.5 128:128 60
done
echo 'ok - retired install and sandbox plans refuse without consuming input'

audit_log() { :; }
delegate_gated_tool() { exit 99; }
podman_available() { return 0; }
ensure_image() { echo "$1" >"$work/image"; }
safe_podman() { printf '%s\0' "$@"; return "${podman_rc:-0}"; }
# Stop normal runs at the first consumer of the validated identity.
read_package_route() { shift; shell_package_route "$@"; }
shell_package_route() { printf '%s\0' "$1" "$PKG_VERSION" "$PKG_VERSION_USER_SPECIFIED"; exit 0; }
invoke() {
  local want=$1 rc=0
  shift
  rm -f "$work/image"
  ( run_entry safe-run --no-init "$@" ) </dev/null >"$work/out" 2>"$work/err" || rc=$?
  [[ $rc == "$want" ]] || { cat "$work/err" >&2; fail "expected $want, got $rc for $*"; }
}
expect() {
  printf '%s\0' "$@" >"$work/want"
  cmp -s "$work/want" "$work/out" || fail "unexpected arguments for $1"
}
base=(--cap-drop=ALL --security-opt=no-new-privileges --read-only
      --tmpfs /tmp:rw,size=512m --tmpfs /root:rw,size=256m
      --pids-limit=64 --memory=512m --cpus=0.5 --ulimit nofile=128:128 --timeout=60)
for mode in built standalone; do
  CORE_EXE="$layout/safe-core"
  if [[ $mode == standalone ]]; then CORE_EXE="$layout/no-core"; fi
  invoke 0 install -w First@1.2.3 -s --proxy -n --strict @Org/Second@2.0.0
  expect run --rm --network=none "${base[@]}" --http-proxy=false -v "$PWD:/work:Z,ro" -w /work \
    -e HOME=/root "$NODE_IMAGE_ALT" sh -c 'npm install --ignore-scripts first@1.2.3 @org/second@2.0.0 '
  grep -q 'proxy ignored' "$work/err"
  [[ $(<"$work/image") == "$NODE_IMAGE_ALT" ]] || fail image
  podman_rc=17 invoke 17 install A@1.0.0 --allow-scripts --write --network --proxy A@1.0.0
  expect run --rm "${base[@]}" -v "$PWD:/work:Z,rw" -w /work -e HOME=/root "$NODE_IMAGE_ALT" \
    sh -c 'npm install  a@1.0.0 a@1.0.0 '
  invoke 1 install --proxy
  grep -q 'usage: safe run install' "$work/err"
  for word in -- '' @scope/ 'a@' 'bad name' 'x%20' 'K'; do
    invoke 1 install a@1.0.0 "$word"
    [[ ! -e "$work/image" && ! -s "$work/out" ]] || fail refusal
  done
  invoke 0 --runner-name bunx '@Org/Pkg@v@x'
  expect @org/pkg v@x 1
  invoke 0 --runner-name bunx $'@Org/Pkg \t@v@\xff\n'
  expect @org/pkg $'v@\xff\n' 1
  invoke 0 --runner-name npx ' Foo @@'
  expect foo @ 1
  invoke 0 --runner-name npx '@Org/Pkg'
  mapfile -d '' -t fields <"$work/out"
  [[ ${fields[0]} == @org/pkg && ${fields[2]} == 0 ]] || fail 'bare scoped name'
  for word in '' 'pkg@' @org @org/ @org/pkg@ @org/@1; do
    invoke 1 "$word"
    grep -Eq 'invalid (scoped )?package spec:' "$work/err" || fail 'syntax diagnostic'
    [[ ! -s $work/out ]] || fail 'malformed spec reached routing'
  done
  invoke 103 '@a@b/pkg@2'
  grep -q 'invalid package name' "$work/err"
  invoke 0 --runner-name uvx $' \tPy_Pkg @1.2.3\xff\n'
  expect Py_Pkg $'1.2.3\xff\n' 1
  invoke 103 --runner-name uvx bad-
  grep -q 'invalid package name' "$work/err"
  (
    if [[ $mode == standalone ]]; then
      sanitize_memory_limit() { printf 512m; return 1; }
    else
      # A complete-looking result with a failing checker must stop here.
      cat >"$work/partial" <<'STUB'
#!/usr/bin/env bash
"$REAL_CORE" "$@" || exit $?
if [[ $1 == run-config-check && $2 == limits ]]; then exit 3; fi
STUB
      chmod +x "$work/partial"
      export REAL_CORE=$CORE_EXE
      CORE_EXE=$work/partial
    fi
    invoke 100 install test@1.2.3
    [[ ! -e "$work/image" && ! -s "$work/out" ]] || fail 'partial limit'
  )
  echo "ok - $mode install switches, sandbox arguments and package identity"
done

# Intercept only the active package spec. Other phases use the real core.
cat >"$work/skew" <<'PY'
#!/usr/bin/env python3
import os, subprocess, sys
p = subprocess.run([os.environ['REAL_CORE'], *sys.argv[1:]], stdout=subprocess.PIPE)
data = p.stdout
if sys.argv[1:3] == ['run-dispatch', '--spec']:
    fault = os.environ['FAULT']
    if fault == 'late':
        sys.stdout.buffer.write(data)
        sys.exit(3)
    if fault == 'silent':
        sys.exit(0)
    fields = data.split(b'\0')
    if fault == 'short':
        del fields[-3]
    elif fault == 'extra':
        fields.insert(-2, b'x')
    else:
        pos, value = fault.split('=', 1)
        fields[int(pos)] = value.encode()
    data = b'\0'.join(fields)
sys.stdout.buffer.write(data)
sys.exit(p.returncode)
PY
chmod +x "$work/skew"
export REAL_CORE="$layout/safe-core" FAULT
CORE_EXE=$work/skew
for FAULT in silent short extra late 0=--package 1=uv 2=bare 3=other 4=0 4=01 4=1+0 4=2 4=3 4=9999999999; do
  invoke 100 A@1@2
  [[ ! -e "$work/image" && ! -s "$work/out" ]] || fail "--spec $FAULT"
  grep -q 'dispatcher unusable' "$work/err"
done
echo 'ok - broken or inconsistent package specs stop before routing'
