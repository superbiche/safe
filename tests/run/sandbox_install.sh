#!/usr/bin/env bash
# SAFE_TEST_ISOLATION_MARKER: no real Podman, containers or package traffic.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
source "$ROOT/tests/lib/test-isolation.sh"
safe_test_setup_isolation status
source "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/core"
work=$SAFE_TEST_ROOT/tmp
layout=$(safe_test_layout "$ROOT" "$work/layout" --strict-env --roots-under "$work/roots")
fail() { echo "not ok - $*" >&2; exit 1; }
engine=${SAFE_TEST_MANAGER_MASKED:-}/podman
if [[ ! -f /usr/bin/podman && ! -f /bin/podman ]]; then
  PATH=/missing "$layout/safe-core" run install fixture@1.2.3 >"$work/out" 2>"$work/err" && fail "missing engine"
  grep -q 'podman not available' "$work/err"
  echo 'ok - no system engine, native refusal (Go fixture tests cover launch)'
  exit 0
fi
[[ -n ${SAFE_TEST_MANAGER_MASKED:-} && -f $engine ]] || fail 'missing mask'
for exe in /usr/bin/podman /bin/podman; do
  [[ ! -f $exe || $exe -ef $engine ]] || fail 'unmasked podman'
done
cat >"$engine" <<'STUB'
#!/usr/bin/bash
set -eu
[[ $HOME == "$PWD/roots/home" && $PATH == /usr/bin:/bin && $TMPDIR == "$PWD/roots/cache/tmp" ]] || exit 81
[[ ! -v CONTAINER_HOST && ! -v CONTAINERS_CONF && ! -v ALL_PROXY && ! -v SSL_CERT_FILE ]] || exit 82
[[ ! -e /proc/$$/fd/3 ]] || exit 83
echo "$1" >>calls
echo "${HTTPS_PROXY:-none}" >>proxy
if [[ $1 == image ]]; then
  [[ $2 == exists && $3 == docker.io/library/node:22 && ! -e missing ]]
  exit
fi
[[ $1 == run ]] || exit 84
printf '%s\0' "$@" >args
printf 'payload\0end\0'
echo 'container stderr' >&2
exit "$(<status)"
STUB
chmod 700 "$engine"
cd "$work"
mkdir -p roots/config/run decoy
printf '#!/bin/sh\ntouch decoy-ran\n' >decoy/podman
chmod +x decoy/podman
printf '%s\n' '{"sandbox":{"pids_limit":64,"memory":"512M","cpus":"0.5","ulimit_nofile":128,"timeout_seconds":60}}' >roots/config/run/config.json
printf '%s\n' '{"engines":{"node":"^22.0.0"}}' >package.json
log=roots/data/run/audit.log
invoke() {
  local want=$1 rc=0 input
  shift
  rm -f args proxy calls
  {
    PATH="$work/decoy" HTTPS_PROXY=http://fixture.invalid ALL_PROXY=unused SSL_CERT_FILE=unused CONTAINER_HOST=unused CONTAINERS_CONF=unused \
      "${cli[@]}" "$@" >out 2>err || rc=$?
    read -r input
  } <<<caller
  [[ $rc == "$want" && $input == caller && ! -e decoy-ran ]] || { cat err >&2; fail "wanted $want got $rc"; }
}
base=(--cap-drop=ALL --security-opt=no-new-privileges --read-only
      --tmpfs /tmp:rw,size=512m --tmpfs /root:rw,size=256m
      --pids-limit=64 --memory=512m --cpus=0.5 --ulimit nofile=128:128 --timeout=60)
for lane in native public;do
  cli=("$layout/safe-core" run --no-init install)
  if [[ $lane == public ]];then cli=("$layout/safe" run --no-init install);fi
  echo 0 >status
  invoke 0 -w First@1.2.3 -s --proxy -n --strict @Org/Second@2.0.0
  printf '%s\0' run --rm --pull=never --network=none "${base[@]}" --http-proxy=false -v "$PWD:/work:Z,ro" -w /work \
    -e HOME=/root docker.io/library/node:22 npm install --ignore-scripts first@1.2.3 @org/second@2.0.0 | cmp - args
  printf 'payload\0end\0' | cmp - out
  grep -q 'proxy ignored' err
  grep -q 'container stderr' err
  [[ $(<proxy) == $'none\nnone' && $(<calls) == $'image\nrun' ]]
  grep -Fq ' | install | first@1.2.3 @org/second@2.0.0 | SANDBOX | non-tty | NO_SCRIPTS' "$log"
  echo 17 >status
  invoke 17 A@1.0.0 --allow-scripts --write --network --proxy A@1.0.0
  printf '%s\0' run --rm --pull=never "${base[@]}" -v "$PWD:/work:Z,rw" -w /work \
    -e HOME=/root docker.io/library/node:22 npm install a@1.0.0 a@1.0.0 | cmp - args
  [[ $(<proxy) == $'http://fixture.invalid\nhttp://fixture.invalid' ]]
  grep -Fq ' | install | a@1.0.0 a@1.0.0 | SANDBOX | non-tty | ALLOW_SCRIPTS' "$log"
  cp "$log" saved
  invoke 1 --proxy
  [[ ! -e calls ]]
  for word in -- '' @scope/ 'a@' 'bad name' 'x%20' 'K'; do
    invoke 1 a@1.0.0 "$word"
    [[ ! -e calls && ! -s out ]]
  done
  mkdir -p 'with:colon'
  (
    cd 'with:colon'
    invoke 1 a@1.0.0
    [[ ! -e calls && ! -s out ]]
    grep -Fq 'use a path without a colon' err
  )
  touch .env
  invoke 1 a@1.0.0
  [[ ! -e calls ]] && grep -q 'refusing to expose' err || fail 'secret check'
  touch missing
  invoke 1 -s a@1.0.0
  [[ $(<calls) == image && ! -s out ]]
  cmp saved "$log"
  rm missing .env
  echo "ok - $lane isolation, raw output, flags, status, audit, secrets and missing image"
done

# Compare the installed launcher's warnings to the standalone reader.
# Match the native CPU ceiling for this comparison. nproc can see a
# different cgroup quota. The Go and Bash suites test each ceiling separately.
cfg=roots/config/run/config.json
cp "$cfg" saved-config
printf '%s\n' '{"sandbox":{"pids_limit":"18446744073709551632","memory":"255m","cpus":"0.1","ulimit_nofile":"65:64","timeout_seconds":3601}}' >"$cfg"
invoke 17 a@1.0.0
grep -F 'invalid sandbox.' err >native.warn
[[ $(wc -l <native.warn) == 5 && $(<calls) == $'image\nrun' ]]
(
  set -- --no-init --version
  source "$layout/safe-run" >/dev/null
  CORE_EXE="$layout/no-core"
  cpu_count() {
    if grep -azxq -- '--cpus=1' args; then printf 1; else printf 2; fi
  }
  read_sandbox_limits selected
  printf '%s\0' run --rm --pull=never --network=none "${base[@]:0:7}" \
    "--pids-limit=${selected[0]}" "--memory=${selected[1]}" "--cpus=${selected[2]}" --ulimit "nofile=${selected[3]}" "--timeout=${selected[4]}" \
    --http-proxy=false -v "$PWD:/work:Z,ro" -w /work -e HOME=/root docker.io/library/node:22 npm install --ignore-scripts a@1.0.0 >expected
) 2>standalone.warn
cmp native.warn standalone.warn
cmp expected args
printf '%s\n' '{"sandbox":{"memory":"1g\u0000"}}' >"$cfg"
invoke 100 a@1.0.0
[[ ! -e calls && ! -s out ]] && grep -q 'cannot read runner configuration' err || fail 'invalid limit reached Podman'
mv saved-config "$cfg"
echo 'ok - native and standalone limits and warnings match, unreadable limits stop before Podman'

cli=("$layout/safe" install --sandbox)
echo 0 >status
invoke 0 --strict 'A@1.2.3' $'@Org/Other@1.2.3@tag\nline'
printf '%s\0' npm install --ignore-scripts a@1.2.3 $'@org/other@1.2.3@tag\nline' >expected
tail -c "$(wc -c <expected)" args | cmp - expected
echo 'ok - dispatcher alias preserves version bytes in separate npm arguments'
cli=("$layout/safe" run --no-init install)
mv "$layout/safe-core" "$layout/real"
cat >"$layout/safe-core" <<'STUB'
#!/usr/bin/bash
[[ $1 == run-install ]] || exec "${0%/*}/real" "$@"
echo call >>writer
case $(<fault) in
  silent) exit 0 ;;
  short) printf 'run-install/1\0' >&3 ;;
  bad) printf 'run-install/1\0%s\0end\0' 256 >&3 ;;
  extra) printf 'run-install/1\0%s\0end\0extra\0' 0 >&3 ;;
  late) "${0%/*}/real" "$@";exit 3 ;;
esac
STUB
chmod +x "$layout/safe-core"
for f in silent short bad extra late; do
  : >writer
  echo "$f" >fault
  invoke 100 test@1.2.3
  [[ $(<writer) == call ]] && grep -q 'install unconfirmed' err || fail "$f receipt"
  if [[ $f == late ]];then [[ $(<calls) == $'image\nrun' ]];else [[ ! -e calls ]];fi
done
echo 'ok - corrupt and lost receipts never repeat a sandbox install'
