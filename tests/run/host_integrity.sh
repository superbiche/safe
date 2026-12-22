#!/usr/bin/env bash
# SAFE_TEST_ISOLATION_MARKER: no network or operator terminal.
set -euo pipefail
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/core"
work=$SAFE_TEST_ROOT/tmp
layout=$(safe_test_layout "$ROOT" "$work/layout" --strict-env --roots-under "$work/roots")
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }
core=$layout/safe-core
cfg=$work/roots/config/run
mkdir -p "$cfg"
for entry in native shell; do
  rc=0
  if [[ $entry == native ]];then
    cmd=("$core" run)
  else
    cmd=("$layout/safe-run")
  fi
  { "${cmd[@]}" --no-init host-allow add @org/pkg@1.2.3 --accept-block >"$work/out" 2>"$work/err" || rc=$?; read -r answer; } <<<caller
  [[ $rc == 102 && $answer == caller && ! -s $work/out && ! -e $cfg/host-allow.json ]] || fail "$entry accepted non-operator"
  grep -q 'interactive operator terminal' "$work/err"
done
set -- --no-init --version
source "$layout/safe-run" >/dev/null
curl() {
  printf '%s\n' "${!#}" >>"$work/calls"
  cat "$work/body"
  if [[ -e "$work/change" ]]; then printf '%s' '{"follow":{"signers":["typo"]}}' >"$cfg/config.json"; fi
  return "${curl_rc:-0}"
}
check() {
  local expected=$1 rc=0
  shift
  : >"$work/calls"
  { registry_verified_integrity "$@" >"$work/out" 2>"$work/err" || rc=$?; read -r answer; } <<<caller
  [[ $answer == caller ]] || fail 'consumed caller input'
  if [[ $expected == refuse ]]; then
    [[ $rc != 0 && ! -s $work/out ]] || fail "trusted a broken response: $*"
  else
    [[ $rc == 0 ]] && printf '%s' "$expected" | cmp - "$work/out" || fail "bad digest: $*"
  fi
}
npm='{"name":"@org/pkg","version":"1.2.3","dist":{"integrity":"sha512-fixture"}}'
args=(@org/pkg 1.2.3 npm)
printf %s "$npm" >"$work/body"
check sha512-fixture "${args[@]}"
grep -Fxq 'https://registry.npmjs.org/@org/pkg/1.2.3' "$work/calls"
curl_rc=22 check refuse "${args[@]}"
touch "$work/change"
check refuse "${args[@]}"
[[ -s $work/calls ]]
check refuse "${args[@]}"
[[ ! -s $work/calls ]] || fail 'sent a package with malformed signer policy'
rm "$work/change" "$cfg/config.json"
printf '%s\0' "$npm" >"$work/body"
check refuse "${args[@]}"
for bad in "${npm/pkg/other}" "${npm/1.2.3/1.2.4}" "$npm$npm" "${npm/\"name\"/\"name\":\"x\",\"name\"}";do
  printf '%s' "$bad" >"$work/body"
  check refuse "${args[@]}"
done
py='{"info":{"name":"my-pkg","version":"1!2.0"},"urls":[{"digests":{"sha256":"abc"}}]}'
printf '%s' "$py" >"$work/body"
check sha256-abc My_Pkg '1!2.0' py
check refuse Other '1!2.0' python
check refuse My_Pkg '1!2.1' pipx
echo 'ok - exact npm and PyPI identities, raw JSON, late transport error, changed signers and operator boundary'
mv "$core" "$core.real"
check refuse "${args[@]}"
[[ ! -s $work/calls ]] || fail 'missing core still contacted registry'
cat >"$core" <<'STUB'
#!/usr/bin/env bash
set -eu
[[ $1 != run-change-check ]] || exec "$0.real" "$@"
if [[ $1 == run-change ]]; then
  echo call >>"$0.changes"
  printf '%s\0' run-change/2 host-allow update 0 end
  exit 0
fi
[[ $1 == run-host-integrity ]]
if [[ $2 == public ]];then reply=(host-public/1 "$3" "$4" "$5" end)
else cat >/dev/null; reply=(host-integrity/1 "$3" "$4" "$5" sha512-fixture end);fi
if [[ $2 == "$(cat "$0.op")" ]];then
  case $(cat "$0.fault") in
    silent) exit 0 ;;
    short) printf '%s\0' "${reply[0]}"; exit 0 ;;
    name) reply[2]=other ;;
    version) reply[3]=9.0.0 ;;
    registry) reply[1]=python ;;
    extra) printf '%s\0' extra ;;
    late) printf '%s\0' "${reply[@]}"; exit 3 ;;
  esac
fi
printf '%s\0' "${reply[@]}"
STUB
chmod +x "$core"
printf '%s' "$npm" >"$work/body"
for op in public verify; do
  echo "$op" >"$core.op"
  for fault in silent short name version registry extra late; do
    echo "$fault" >"$core.fault"
    check refuse "${args[@]}"
    if [[ $op == public ]];then [[ ! -s $work/calls ]];else [[ -s $work/calls ]];fi
  done
done
rc=0
(run_grant_change host-allow add example@1.2.3) 2>"$work/err" || rc=$?
[[ $rc == 100 && $(wc -l <"$core.changes") == 1 ]] && grep -q 'change unconfirmed' "$work/err" || fail 'accepted the wrong change receipt'
echo 'ok - broken public checks stop before fetch, broken digest and add receipts never authorize a grant'
