#!/usr/bin/env bash
# `safe report-fp` — the agent's escalation path for a suspected false positive.
#
# The property that matters most here is a NEGATIVE one. This is the only
# command an agent runs *because* it disagrees with a verdict, so if filing a
# report could quiet the gate — write an allowlist entry, flip a verdict, touch
# install-known — then an agent that can file reports is an agent that can
# bypass. Every case below therefore also asserts that nothing changed.
#
# Hermetic: safe-audit is a stub whose payload each case chooses.

set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

source "$ROOT/tests/lib/safe-core.sh"
TEST_ROOT=$SAFE_TEST_ROOT/tmp
safe_core_test_prepare "$ROOT" "$TEST_ROOT/core"
layout=$(safe_test_layout "$ROOT" "$TEST_ROOT/bin" --strict-env --roots-under "$TEST_ROOT/roots")
cd "$TEST_ROOT"
home=$TEST_ROOT/roots/home
mkdir -p .git "$home/.local/bin"
rm -f -- "$layout/safe-audit"
cat > "$layout/safe-audit" <<'STUB'
#!/usr/bin/bash
set -eu
dir=${0%/*}
[[ ! -v FIBERY_ROUTE_TOKEN && ! -v FIBERY_API_BASE_URL ]] || exit 99
printf '%s\0' "$@" > "$dir/argv"
/usr/bin/cat "$dir/payload"   # a program of safe gets the caller's PATH and sets its own
exit 104
STUB
chmod +x "$layout/safe-audit"
cat > "$TEST_ROOT/payload.json" <<'JSON'
{
  "spec": "happy-dom@20.11.1",
  "ecosystem": "npm",
  "verdict": "BLOCK",
  "resolution": {"status": "ok", "method": "dist-tag", "source": "https://registry.npmjs.org", "range": "latest"},
  "resolved_versions": ["20.11.1"],
  "warn_causes": ["osv_affecting"],
  "socket": {"status": "ok", "note": null},
  "osv": {
    "status": "ok",
    "vulns": [{"id": "GHSA-37j7-fg3j-429f"}, {"id": "GHSA-96g7-g7g9-jxw8"}],
    "classification": {
      "affecting": [
        {"id": "GHSA-37j7-fg3j-429f", "severity": "critical", "fixed": "20.0.0"},
        {"id": "GHSA-96g7-g7g9-jxw8", "severity": "high", "fixed": "15.10.2"}
      ],
      "remediated": [{"id": "GHSA-w4gp-fjgq-3q4g", "severity": "moderate", "fixed": "20.8.9"}]
    }
  }
}
JSON

cp payload.json bin/payload
args=(report-fp happy-dom@20.11.1 --source claude-code --ecosystem npm)
export FIBERY_API_BASE_URL=https://example.invalid FIBERY_ROUTE_TOKEN=fixture
printf 'kept\n' | { "$layout/safe" "${args[@]}" > note 2>err; read -r line; [[ $line == kept ]]; }
grep -q 'printed to stdout' err
for word in happy-dom claude-code 20.11.1 GHSA-37j7-fg3j-429f GHSA-w4gp-fjgq-3q4g 20.0.0 104 osv_affecting 'Nothing was auto-applied'; do
  grep -Fq "$word" note
done
printf '%s\0' package-audit happy-dom@20.11.1 --json --ecosystem npm | cmp - bin/argv
[[ ! -e inbox ]]
echo 'ok - complete evidence without a checkout record, no gate or allow operation, stdin preserved'

tracker=$home/.local/bin/liaison
cat > "$tracker" <<'STUB'
#!/usr/bin/bash
set -eu
[[ "$PWD" == "$HOME" && "$FIBERY_ROUTE_TOKEN" == fixture && "$FIBERY_API_BASE_URL" == https://example.invalid ]]
printf '%s\0' "$@" > args
cat > body
printf 'private-marker\n' >&2
case $(cat mode) in
 ok) echo '{"url":"https://superbiche.fibery.io/Superbiche/Tasks/42"}' ;;
 fail) exit 2 ;;
 late) echo '{"url":"https://superbiche.fibery.io/Superbiche/Tasks/42"}'; exit 2 ;;
 bad) echo '{"url":"https://example.invalid/private-marker"}' ;;
esac
STUB
chmod +x "$tracker"
echo ok > "$home/mode"
PATH=/missing "$layout/safe" "${args[@]}" --stdout > out 2>err
cmp note out
FIBERY_ROUTE_TOKEN='' "$layout/safe" "${args[@]}" > out 2>err
cmp note out
[[ ! -e "$home/body" ]]
"$layout/safe" "${args[@]}" > out 2>err
[[ $(cat out) == https://superbiche.fibery.io/Superbiche/Tasks/42 && ! -s err ]]
cmp note "$home/body"
printf '%s\0' fibery --workspace superbiche create --db Superbiche/Tasks --name 'Suspected false positive for happy-dom@20.11.1' --set Project=safe --no-initiative --body-file - --signer 'safe report-fp' | cmp - "$home/args"
for mode in bad fail late; do
  echo "$mode" > "$home/mode"
  rc=0
  "$layout/safe" "${args[@]}" > out 2>err || rc=$?
  [[ $rc == 1 ]]
  cmp note out
  grep -q 'unconfirmed' err
  if grep -q 'private-marker' err; then exit 1; fi
done
echo 'ok - signed tracker request, opt-out, missing configuration and unconfirmed delivery'
rm "$home/body"
for payload in '' 'not json' '"scalar"' '{}' '{"verdict":"GO"} {}' '{"verdict":"GO","verdict":"BLOCK"}' \
  '{"verdict":"WARN","resolution":42}' '{"verdict":"WARN","warn_causes":1}' \
  '{"verdict":"BLOCK","osv":{"classification":{"affecting":[null]}}}'; do
  printf '%s' "$payload" > bin/payload
  rc=0
  "$layout/safe" "${args[@]}" > out 2>err || rc=$?
  [[ $rc == 1 && ! -s out && ! -e "$home/body" ]]
  grep -Fq 'no readable JSON' err
done
echo 'ok - unusable input never reaches the tracker or prints a partial note'
for status in failed skipped; do
  jq --arg status "$status" '.socket={status:$status,note:"private-marker"}' payload.json > bin/payload
  "$layout/safe" report-fp --stdout '@scope/demo@1.2.3' > out 2>err
  grep -Fq '@scope/demo@1.2.3' out
  if grep -q private-marker out; then exit 1; fi
  if [[ $status == skipped ]]; then
    grep -q 'deliberately disabled by policy' out
    if grep -q 'the check failed' out; then exit 1; fi
  else
    grep -q 'the check failed' out
  fi
done
rc=0
"$layout/safe" report-fp > out 2>err || rc=$?
[[ $rc == 2 && ! -s out && ! -e inbox && ! -e "$home/body" ]]
[[ -z $(find roots/config roots/data -type f -print -quit) ]]
[[ -z $(find roots/cache -name '.report-fp-*' -print -quit) ]]
echo 'ok - scoped spec, Socket failure privacy, deliberate skip, usage and untouched trust stores'
