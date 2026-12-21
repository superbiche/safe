#!/usr/bin/env bash
# SAFE_TEST_ISOLATION_MARKER: local binaries and the manager only record fixture calls.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
source "$ROOT/tests/lib/test-isolation.sh"
safe_test_setup_isolation status
source "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/core"
work=$SAFE_TEST_ROOT/tmp
layout=$(safe_test_layout "$ROOT" "$work/layout" --strict-env --roots-under "$work/roots")
cfg=$work/roots/config/run
project=$work/project
manager=$work/manager
bin=$work/installs/node/24/bin
mkdir -p "$cfg" "$project/node_modules/.bin" "$manager" "$bin"
cd "$project"
fail() { cat err >&2; echo "not ok - $*" >&2; exit 1; }
trap 'fail "line $LINENO"' ERR
invoke() {
  local want=$1 rc=0
  shift
  rm -f calls
  PATH="$manager" "$layout/safe-run" --no-init "$@" <<<caller >out 2>err || rc=$?
  [[ $rc == "$want" ]] || fail "expected $want, got $rc for $*"
  if [[ $want != 17 ]]; then [[ ! -e calls && ! -s out ]] || fail 'unexpected execution'; fi
}
cat >"$bin/npx" <<'STUB'
#!/usr/bin/bash
[[ $LAUNCH_VALUE == $'caller\nvalue\n' && ! -v SAFE_GATE_FORGED && ! -e /proc/$$/fd/3 ]] || exit 83
echo ran >>calls
printf '%s\0' "$@"
read -r word || exit 81
printf '%s' "$word"
exit 17
STUB
chmod +x "$bin/npx"
cp "$bin/npx" node_modules/.bin/fixture
cat >"$manager/mise" <<'STUB'
#!/usr/bin/bash
set -eu
[[ $* == 'which npx --tool=node' ]] || exit 82
[[ $LAUNCH_VALUE == $'caller\nvalue\n' && ! -v SAFE_GATE_FORGED && ! -e /proc/$$/fd/3 ]] || exit 83
if read -r line;then exit 84;fi
work=${0%/manager/mise}
if [[ -f changed ]];then echo '{"runners":{"npx_real":"/changed"}}' >"$work/roots/config/run/config.json";fi
if [[ -f revoke ]]; then echo '{"packages":{}}' >"$work/roots/config/run/host-allow.json"; fi
if [[ -f block ]]; then echo '{"packages":{"fixture":{}}}' >"$work/roots/config/run/blocked.json"; fi
printf '%s\n' "$work/installs/node/24/bin/npx"
[[ ! -f failed ]]
STUB
chmod +x "$manager/mise"
export LAUNCH_VALUE=$'caller\nvalue\n' SAFE_GATE_FORGED=never
pin() { echo '{"packages":{"fixture":{"version":"1.0.0","ecosystem":"npm"}}}' >"$cfg/host-allow.json"; }
for mode in built standalone; do
  if [[ $mode == standalone ]]; then mv "$layout/safe-core" "$layout/real"; fi
  rm -f "$cfg"/{host-allow,blocked,sandbox-known}.json
  cat >"$manager/npm" <<'STUB'
#!/usr/bin/bash
# safe-gate-wrapper v1 tool=npm
[[ $LAUNCH_VALUE == $'caller\nvalue\n' && ! -v SAFE_GATE_FORGED && ! -e /proc/$$/fd/3 ]] || exit 83
read -r word || exit 81
echo ran >>calls
printf '%s\0' "$0" "$word" "$@"
exit 17
STUB
  chmod +x "$manager/npm"
  invoke 17 --proxy npm -- '' -- $'arg\nline'
  printf '%s\0' "$manager/npm" caller '' -- $'arg\nline' >want
  cmp want out
  [[ $(<calls) == ran && $(wc -l <err) == 1 ]]
  grep -Fq 'sandbox flags do not apply' err
  invoke 100 --no-install npm
  grep -Fq 'no-install requested' err
  cp node_modules/.bin/fixture node_modules/.bin/npm
  invoke 17 --no-install npm -- '' --network
  printf '\0--network\0caller' >want
  cmp want out
  rm node_modules/.bin/npm
  invoke 17 -- npm --no-install --
  printf '%s\0' "$manager/npm" caller --no-install -- >want
  cmp want out
  invoke 100 --proxy ./npm
  if grep -Fq -- "--proxy ignored" err; then fail "path reached package notice"; fi
  grep -Fq 'command paths are unsupported' err
  invoke 102 npm@1.2.3
  ln -s npm "$manager/pnpm"
  invoke 100 pnpm
  grep -Fq 'not gate-bound' err
  rm "$manager/npm" "$manager/pnpm"
  ln -s "$layout/safe-run" "$manager/npm"
  invoke 100 npm
  grep -Fq 'resolves to safe run itself' err
  rm "$manager/npm"
  echo "ok - $mode gate delegation preserves arguments, rejects mismatched wrappers and respects local-only requests"
  invoke 102 unknown@1.2.3
  grep -q 'non-interactive' err
  invoke 100 --proxy --no-install unknown@1.2.3
  [[ $(grep -cF -- '--proxy ignored' err) == 1 ]]
  head -1 err | grep -qF -- '--proxy ignored'
  invoke 102 --network --proxy unknown@1.2.3
  if grep -qF -- '--proxy ignored' err; then fail 'network enabled'; fi
  pin
  audit=$work/roots/data/run/audit.log
  invoke 102 --runner-name bunx --proxy fixture@1.0.0
  [[ $(grep -cF -- '--proxy ignored' err) == 1 && $(grep -cF 'host-allow ignored for bunx' err) == 1 ]]
  sed -n '1p' err | grep -qF -- '--proxy ignored'
  sed -n '2p' err | grep -qF 'host-allow ignored for bunx'
  tail -2 "$audit" | head -1 | grep -Fq 'bunx | fixture@1.0.0 | INFO | non-tty | HOST_ALLOW_SKIPPED_NO_IGNORE_SCRIPTS | runner=bunx'
  tail -1 "$audit" | grep -Fq 'bunx | fixture@1.0.0 | UNKNOWN'
  echo "ok - $mode proxy and ignored pin notices precede package refusals in order"
  echo '{' >"$cfg/sandbox-known.json"
  invoke 17 --no-install Fixture -- '' $'arg\nline'
  printf '%s\0' '' $'arg\nline' >want
  printf caller >>want
  cmp want out
  invoke 100 --no-install fixture@1.0.0
  grep -q 'no-install requested' err
  invoke 17 fixture@1.0.0 -- '' $'arg\nline'
  printf '%s\0' --yes --ignore-scripts --package=fixture@1.0.0 -- fixture '' $'arg\nline' >want
  printf caller >>want
  cmp want out
  invoke 101 fixture@2.0.0
  grep -q 'pinned to fixture@1.0.0' err
  echo '{"packages":{"fixture":{},"@org/*":{}}}' >"$cfg/blocked.json"
  invoke 100 fixture
  grep -q 'operator blocklist' err
  invoke 100 @ORG/pkg@1.0.0
  grep -q 'operator blocklist' err
  rm "$cfg/blocked.json"
  echo '{"packages":{"fixture":{"version":"1.0.0","ecosystem":"python"}}}' >"$cfg/host-allow.json"
  invoke 100 fixture@1.0.0
  grep -q 'npm host pin' err
  rm "$cfg/sandbox-known.json"
  if [[ $mode == built ]];then
    pin
    for incomplete in 'PATH=/missing\0' 'run-launch/1\0' 'PATH=/missing\0PATH=/other\0run-launch/1\0';do
      rc=0
      "$layout/safe-core" run-launch host 1.0.0 npm fixture 1.0.0 1 0 \
        3< <(printf 'SAMPLE=private-marker\0%b' "$incomplete") </dev/null >out 2>err || rc=$?
      [[ $rc == 100 && ! -e calls && ! -s out ]]
      grep -q 'delegate environment' err
      ! grep -q private-marker err || fail 'environment in diagnostics'
    done
    echo 'ok - incomplete or duplicate delegate environment refused without logging values'
    touch changed
    invoke 100 fixture@1.0.0
    grep -q 'decision changed' err
    rm changed
    echo '{"runners":{"npx_real":"./node_modules/.bin/fixture"}}' >"$cfg/config.json"
    invoke 100 fixture@1.0.0
    grep -q 'must be absolute' err
    rm "$cfg/config.json"
    # A path supplied to the launch command must agree with the live route.
    rc=0
    "$layout/safe-core" run-launch local "$bin/npx" npm fixture latest 0 0 </dev/null >out 2>err || rc=$?
    [[ $rc == 100 && ! -e calls && ! -s out ]]
    grep -q 'decision changed' err
    echo 'ok - changed runner, relative saved path and wrong local target refused'
  fi
  for change in revoke block failed; do
    pin
    touch "$change"
    if [[ $change == failed ]]; then
      invoke 1 fixture@1.0.0
      grep -q 'not configured' err
    else
      invoke 100 fixture@1.0.0
      grep -q 'decision changed' err
    fi
    rm -f "$change" "$cfg/blocked.json"
  done
  echo "ok - $mode local and host argv, stdin, no-install, mismatch, block, ecosystem and manager changes"
done

pin
cat >"$layout/safe-core" <<'STUB'
#!/usr/bin/bash
set -eu
if [[ $1 != run-dispatch || ( $2 != --decision && $2 != --confirm ) ]]; then exec "${0%/*}/real" "$@"; fi
printf '%s\n' "$2" >>requests
mode=$(<fault)
if [[ $mode == stale && $2 == --decision ]]; then exec "${0%/*}/real" "$@"; fi
mapfile -d '' -t input
reply=("$2" "$3" "${input[@]:0:4}" host 1.0.0 0 end)
case $mode in
  silent) exit 0 ;;
  short) printf '%s\0' --decision; exit 0 ;;
  stale) reply[0]=--decision ;;
  name) reply[2]=other ;;
  version) reply[3]=2.0.0 ;;
  flag) reply[5]=1 ;;
  skipped) reply[8]=1 ;;
  bad-tier) reply[6]=execute ;;
  redirect) reply[6]=local;reply[7]=/wrong ;;
  wrong-pin) reply[7]=2.0.0 ;;
  extra) reply+=(extra) ;;
  late) printf '%s\0' "${reply[@]}"; exit 1 ;;
esac
printf '%s\0' "${reply[@]}"
STUB
chmod +x "$layout/safe-core"
for fault in silent short stale name version flag skipped bad-tier redirect wrong-pin extra late; do
  echo "$fault" >fault
  : >requests
  invoke 100 fixture@1.0.0
  grep -q 'dispatcher unusable' err
  if [[ $fault == stale ]]; then [[ $(<requests) == $'--decision\n--confirm' ]]; else [[ $(<requests) == --decision ]]; fi
done
echo 'ok - broken decisions and stale confirmations stop without execution or replay'

# The refusal writer may already have appended a record before losing the
# reply. Even a receipt claiming success must never start a package.
cat >"$layout/safe-core" <<'STUB'
#!/usr/bin/bash
set -eu
if [[ $1 != run-refuse ]]; then exec "${0%/*}/real" "$@"; fi
[[ $# == 3 && $2 == npm && $3 == mismatch ]]
echo call >>requests
mode=$(<fault)
frame=(run-refusal/1 npm mismatch 101)
case $mode in
  silent) exit 0 ;;
  short) printf '%s\0' run-refusal/1; exit 0 ;;
  wrong-kind) frame[1]=bun ;;
  wrong-reason) frame[2]=unknown ;;
  success) frame[3]=0 ;;
  extra) frame+=(extra) ;;
  late) "${0%/*}/real" "$@"; exit 1 ;;
esac
printf '%s\0' "${frame[@]}" end
STUB
audit=$work/roots/data/run/audit.log
for fault in silent short wrong-kind wrong-reason success extra late; do
  echo "$fault" >fault
  : >requests
  : >"$audit"
  invoke 100 fixture@2.0.0
  grep -Fq 'runner refusal unconfirmed' err
  [[ $(<requests) == call ]]
  if [[ $fault == late ]]; then
    [[ $(wc -l <"$audit") == 1 ]]
    grep -Fq 'fixture@2.0.0 | BLOCKED | non-tty | VERSION_MISMATCH | pinned=1.0.0' "$audit"
  else
    [[ ! -s $audit ]]
  fi
done
mv "$layout/real" "$layout/safe-core"
rm "$audit"
mkdir "$audit"
invoke 101 fixture@2.0.0
grep -Fq 'pinned to fixture@1.0.0' err
grep -Fq 'cannot append runner audit log' err
echo 'ok - broken refusal replies never replay an append and log failure preserves the refusal'
echo '{' >"$cfg/blocked.json"
invoke 100 fixture
grep -Fq 'audit-infrastructure breakage' err
grep -Fq 'cannot append runner audit log' err
echo 'ok - an unreadable blocklist does not hide a second audit log failure'

rm "$cfg/blocked.json"
pin
invoke 1 --runner-name bunx fixture@1.0.0
grep -Fq 'cannot append runner audit log' err
if grep -Fq 'using sandbox' err; then fail 'announced sandbox after failed append'; fi
rmdir "$audit"
mv "$layout/safe-core" "$layout/real"
cat >"$layout/safe-core" <<'STUB'
#!/usr/bin/bash
set -eu
if [[ $1 != run-notice ]]; then exec "${0%/*}/real" "$@"; fi
echo "$3" >>requests
frame=(run-notice/1 "$2" "$3" 0)
case $(<fault) in
  silent) exit 0 ;;
  short) printf '%s\0' run-notice/1; exit 0 ;;
  header) frame[0]=run-refusal/1 ;;
  wrong-kind) frame[1]=uv ;;
  wrong-reason) frame[2]=other ;;
  status) frame[3]=2 ;;
  extra) frame+=(extra) ;;
  late) "${0%/*}/real" "$@"; exit 1 ;;
esac
printf '%s\0' "${frame[@]}" end
STUB
chmod +x "$layout/safe-core"
for fault in silent short header wrong-kind wrong-reason status extra late; do
  echo "$fault" >fault
  : >requests
  : >"$audit"
  invoke 100 --proxy fixture@1.0.0
  grep -Fq 'runner notice unconfirmed' err
  [[ $(<requests) == proxy && ! -s $audit ]]
  : >requests
  invoke 100 --runner-name bunx fixture@1.0.0
  grep -Fq 'runner notice unconfirmed' err
  [[ $(<requests) == pin ]]
  if [[ $fault == late ]]; then
    [[ $(wc -l <"$audit") == 1 ]]
    grep -Fq 'HOST_ALLOW_SKIPPED_NO_IGNORE_SCRIPTS' "$audit"
  else
    [[ ! -s $audit ]]
  fi
done
echo 'ok - broken notice replies stop before launch without replaying the pin audit'
