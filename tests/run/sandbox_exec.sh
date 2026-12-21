#!/usr/bin/env bash
# SAFE_TEST_ISOLATION_MARKER: isolated stores, engine and scanners.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
source "$ROOT/tests/lib/test-isolation.sh"
safe_test_setup_isolation status
source "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/core"
work=$SAFE_TEST_ROOT/tmp
layout=$(safe_test_layout "$ROOT" "$work/layout" --strict-env --roots-under "$work/roots")
cd "$work"
fail() { echo "not ok - $*" >&2; exit 1; }
mkdir -p roots/config/run roots/home/.local/bin decoy
cfg=$work/roots/config/run
log=$work/roots/data/run/audit.log
printf '%s\n' '{"packages":{"@org/pkg":{},"fixture":{}}}' >"$cfg/sandbox-known.json"
if [[ ! -f /usr/bin/podman && ! -f /bin/podman ]];then
  "$layout/safe-run" fixture@1.2.3 </dev/null >out 2>err && fail 'absent engine'
  grep -q 'podman not available' err
  echo 'ok - missing Podman, native lifecycle covered by Go fixtures'
  exit 0
fi
engine=${SAFE_TEST_MANAGER_MASKED:?}/podman
for exe in /usr/bin/podman /bin/podman; do
  [[ ! -f $exe || $exe -ef $engine ]] || fail 'unmasked podman'
done
printf -v id '%064x' 3312
echo "$id" >id
cat >"$engine" <<'STUB'
#!/usr/bin/bash
set -eu
[[ $HOME == "$PWD/roots/home" && $PATH == /usr/bin:/bin && ! -v CONTAINER_HOST && ! -e /proc/$$/fd/3 ]] || exit 81
echo "$1" >>calls
echo "${HTTPS_PROXY:-none}" >>proxy
case $1 in
 image)
  if [[ -e blocked-during-probe ]];then
    echo '{"packages":{"fixture":{}}}' >roots/config/run/blocked.json
  fi
  [[ $2 == exists && $3 == "$(<image)" ]];;
 create)
  printf '%s\0' "$@" >args
  if [[ -e bad ]]; then echo invalid; else cat id; fi;;
 start)
  [[ $2 == -a && $3 == "$(<id)" ]] || exit 83
  cat; printf 'payload\0rc=0\0';echo 'container stderr' >&2
  exit "$(<status)";;
 rm) [[ $2 == --force && $3 == "$(<id)" ]];;
 *) exit 88;;
esac
STUB
cat >roots/home/.local/bin/syft <<'STUB'
#!/usr/bin/bash
set -eu
[[ $1 == podman:"$(<id)" && $2 == -o && $3 == cyclonedx-json && ! -v HTTPS_PROXY && ! -e /proc/$$/fd/3 ]]
echo syft >>calls
echo '{}'
STUB
cat >roots/home/.local/bin/grype <<'STUB'
#!/usr/bin/bash
set -eu
[[ $1 == sbom:"$PWD"/roots/cache/tmp/* && $(cat "${1#sbom:}") == '{}' && ! -v HTTPS_PROXY ]]
echo grype >>calls
if [[ $2 == --fail-on ]];then echo 'critical report';exit 2;fi
cat findings
STUB
printf '#!/usr/bin/bash\ntouch decoy-ran\n' >decoy/podman
cp decoy/podman decoy/syft
cp decoy/podman decoy/grype
cp decoy/podman "$layout/safe-audit"
chmod +x "$engine" roots/home/.local/bin/* decoy/* "$layout/safe-audit"
ln -s safe-run "$layout/safe-pipx-run"
invoke() {
  local want=$1 runner=$2 rc=0
  local -a entry=("$layout/safe-run" --runner-name "$runner")
  if [[ $runner == pipx ]]; then entry=("$layout/safe-pipx-run"); fi
  shift 2
  : >calls;: >proxy
  PATH="$PWD/decoy" CONTAINER_HOST=ignored HTTPS_PROXY=http://fixture.invalid \
    "${entry[@]}" "$@" <<<caller >out 2>err || rc=$?
  [[ $rc == "$want" && ! -e decoy-ran ]] || { cat err >&2;fail "expected $want, got $rc"; }
}
echo 17 >status
echo docker.io/library/node:22 >image
echo '{"matches":[{"vulnerability":{"severity":"Critical"}},{"vulnerability":{"severity":"HIGH"}}]}' >findings
invoke 17 npx --node22 -w -n --proxy --strict @Org/Pkg@1.2.3 -- '' $'two\nlines' '--network' '$(false)'
[[ $(<calls) == $'image\ncreate\nstart\nsyft\ngrype\ngrype\nrm' ]]
printf 'caller\npayload\0rc=0\0' | cmp - out
grep -q 'container stderr' err
grep -q 'critical report' err
grep -Fq 'npx | @org/pkg@1.2.3 | SANDBOX | non-tty | EXIT_17 | sbom_vulns=1:critical' "$log"
printf '%s\0' npx --yes --ignore-scripts @org/pkg@1.2.3 '' $'two\nlines' '--network' '$(false)' >expected
tail -c "$(wc -c <expected)" args | cmp - expected
grep -aq -- '--pull=never' args && grep -aq -- '--network=none' args && grep -aq '/work:Z,ro' args || fail 'strict arguments'
[[ $(sort -u proxy) == none && $(grep -Fc -- '--proxy ignored' err) == 1 ]]
grep -aq -- '--http-proxy=false' args
echo 'ok - npm literal arguments, strict mount, critical report and nonzero exit audit'
echo 0 >status
echo '{"matches":[]}' >findings
echo '{"packages":{"fixture":{"version":"1.2.3","ecosystem":"npm"}}}' >"$cfg/host-allow.json"
for pair in 'bunx docker.io/oven/bun:1.3.14' 'uvx ghcr.io/astral-sh/uv:python3.12-bookworm-slim' 'pipx docker.io/library/python:3.12'; do
  read -r runner img <<<"$pair"
  echo "$img" >image
  invoke 0 "$runner" --py312 --write --network --proxy fixture@1.2.3 -- --flag
  [[ $(<calls) == $'image\ncreate\nstart\nsyft\ngrype\nrm' && $(sort -u proxy) == http://fixture.invalid ]]
  grep -aq '/work:Z,rw' args
  [[ $(grep -Fc "host-allow ignored for $runner" err) == 1 ]]
  if grep -Fq -- '--proxy ignored' err; then fail 'enabled proxy'; fi
  tail -2 "$log" | head -1 | grep -Fq "$runner | fixture@1.2.3 | INFO | non-tty | HOST_ALLOW_SKIPPED_NO_IGNORE_SCRIPTS | runner=$runner"
  grep -Fq "$runner | fixture@1.2.3 | SANDBOX | non-tty | OK | sbom_vulns=0" "$log"
done
rm "$cfg/host-allow.json"
echo 'ok - Bun, uv and pipx launch with explicit network and proxy, clean scan'
echo '{}' >findings
invoke 0 pipx --py312 fixture@1.2.3
tail -1 "$log" | grep -q 'sbom_vulns=skipped'
[[ -z $(find roots/cache/tmp -name 'sandbox-*' -print -quit) ]]
touch bad
invoke 1 pipx --py312 fixture@1.2.3
[[ $(<calls) == $'image\ncreate' ]]
rm bad
invoke 102 npx unknown@1.2.3
[[ ! -s calls ]]
echo '{"packages":{"@org/*":{}}}' >"$cfg/blocked.json"
invoke 100 npx @org/pkg@1.2.3
[[ ! -s calls ]]
touch blocked-during-probe
invoke 100 pipx --py312 fixture@1.2.3
[[ $(<calls) == image ]]
grep -q 'eligibility changed' err
rm blocked-during-probe
echo '{"packages":{}}' >"$cfg/blocked.json"
echo 'ok - invalid scan is skipped, malformed ID, unknown and blocked names never start'
mv "$layout/safe-core" "$layout/real"
cat >"$layout/safe-core" <<'STUB'
#!/usr/bin/bash
[[ $1 == run-package ]] || exec "${0%/*}/real" "$@"
echo call >>writer
case $(<fault) in
  silent) exit 0 ;;
  short) printf 'run-package/1\0' >&3 ;;
  wrong) printf 'run-install/1\0%s\0end\0' 0 >&3 ;;
  bad) printf 'run-package/1\0%s\0end\0' 256 >&3 ;;
  extra) printf 'run-package/1\0%s\0end\0extra\0' 0 >&3 ;;
  late) "${0%/*}/real" "$@";exit 3 ;;
esac
STUB
chmod +x "$layout/safe-core"
for f in silent short wrong bad extra late;do
  before=$(jq '.packages.fixture.times_used' "$cfg/sandbox-known.json")
  : >writer;echo "$f" >fault
  invoke 100 pipx --py312 fixture@1.2.3
  [[ $(<writer) == call ]] && grep -q 'sandbox execution unconfirmed' err || fail "$f receipt"
  if [[ $f == late ]];then
    [[ $(<calls) == $'image\ncreate\nstart\nsyft\ngrype\nrm' ]]
    before=$((before+1))
  else [[ ! -s calls ]];fi
  [[ $(jq '.packages.fixture.times_used' "$cfg/sandbox-known.json") == "$before" ]] || fail 'usage replay'
done
echo 'ok - no replay after receipt failure'
