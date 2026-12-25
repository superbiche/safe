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
echo "ok - gate delegation preserves arguments, rejects mismatched wrappers and respects local-only requests"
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
echo "ok - proxy and ignored pin notices precede package refusals in order"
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
pin
touch changed
invoke 100 fixture@1.0.0
grep -q 'decision changed' err
rm changed
echo '{"runners":{"npx_real":"./node_modules/.bin/fixture"}}' >"$cfg/config.json"
invoke 100 fixture@1.0.0
grep -q 'must be absolute' err
rm "$cfg/config.json"
echo 'ok - changed runner and relative saved path refused'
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
echo "ok - local and host argv, stdin, no-install, mismatch, block, ecosystem and manager changes"

pin
rm "$audit"
mkdir "$audit"
invoke 101 fixture@2.0.0
grep -Fq 'pinned to fixture@1.0.0' err
grep -Fq 'cannot append runner audit log' err
echo 'ok - log failure preserves the refusal'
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
