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
printf '%s' '{"name":"private-marker","version":"1.2.3","dist":{"integrity":"sha512-fixture"}}' >"$work/body"
for op in public verify; do
  rc=0
  {
    "$core" run-host-integrity "$op" npm private-marker 1.2.3 >"$work/out" 2>"$work/err" || rc=$?
    cmp "$work/body" - || fail "$op read caller input"
  } <"$work/body"
  [[ $rc == 2 && ! -s $work/out && ! -e $cfg/host-allow.json ]] || fail "$op accepted"
  if grep -q 'private-marker' "$work/err"; then fail "$op leaked request"; fi
done
echo 'ok - operator boundary and retired integrity requests leave input and grants untouched'

# A standalone preview can still report existing pins. It cannot verify
# new ones or use the supplied digest as registry evidence.
mv "$core" "$core.real"
printf '%s' '{"schema":"safe-host-allow-export/1","packages":{"present":{"version":"1"},"new":{"version":"1","sha":"sha512-fixture"}}}' >"$work/import"
printf '%s' '{"packages":{"present":{"version":"1"}}}' >"$cfg/host-allow.json"
cp "$cfg/host-allow.json" "$work/before"
set -- --no-init --version
source "$layout/safe-run" >/dev/null
curl() { touch "$work/contact"; return 1; }
{ cmd_host_allow_import --dry-run "$work/import" >"$work/out" 2>"$work/err"; read -r answer; } <<<caller
[[ $answer == caller && ! -e $work/contact && ! -s $work/out ]] || fail 'standalone preview'
grep -q 'registry verification requires safe-core' "$work/err"
grep -q 'present@1 (already allowed)' "$work/err"
grep -q '0 to add, 2 skipped' "$work/err"
cmp "$work/before" "$cfg/host-allow.json"
echo 'ok - standalone preview keeps existing pins and refuses unverified additions offline'

cat >"$core" <<'STUB'
#!/usr/bin/env bash
set -eu
[[ $1 != run-change-check ]] || exec "$0.real" "$@"
if [[ $1 == run-change ]]; then
  echo call >>"$0.changes"
  printf '%s\0' run-change/2 host-allow update 0 end
  exit 0
fi
exit 1
STUB
chmod +x "$core"
rc=0
(run_grant_change host-allow add example@1.2.3) 2>"$work/err" || rc=$?
[[ $rc == 100 && $(wc -l <"$core.changes") == 1 ]] && grep -q 'change unconfirmed' "$work/err" || fail 'accepted the wrong change receipt'
echo 'ok - a mismatched add receipt never authorizes a grant or triggers a retry'
