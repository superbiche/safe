#!/usr/bin/env bash
# Revoke synthetic local pins without granting trust or contacting a registry.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: no real runner stores or packages.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/core"
work=$SAFE_TEST_ROOT/tmp
layout=$(safe_test_layout "$ROOT" "$work/layout" --strict-env --roots-under "$work/roots")
file=$work/roots/config/run/host-allow.json
shell=$layout/safe-run
core=$layout/safe-core
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }
check() {
  local want=$1 rc=0
  shift
  { "$@" >"$work/out" 2>"$work/err" || rc=$?; read -r v; } <<<caller
  [[ $v == caller && $rc == "$want" && ! -s $work/out && -s $work/err ]] || fail "$* returned $rc"
}
native() { PATH=/missing "$core" run --no-init "$@"; }
cfg=${file%/*}
ledger=$cfg/follow-state.json
log=$work/roots/data/run/audit.log
digest=$work/roots/config/audit/host-allow-digest
check 0 native host-allow rm absent
[[ ! -e $file && ! -e $file.lock && ! -e $log ]]
mkdir -p "$cfg"
printf '%s\n' '{"origin":{"generation":42}}' >"$ledger"
cp "$ledger" "$work/saved"
printf '%s\n' '{"packages":{"gone":{"version":"1.0.0"},"keep":{"version":"2.0.0"}}}' >"$file"
native host-allow review --no-audit --digest --json >"$work/full"
jq -e '.summary.total==2' "$work/full" >/dev/null
check 0 native host-allow rm GONE
grep -q 'digest: dropped gone' "$work/err"
jq -e '.summary.total==1 and [.entries[].name]==["keep"]' "$digest.json" >/dev/null
grep -q 'keep' "$digest.md"
! grep -q 'gone' "$digest.md" || fail 'stale Markdown'
grep -q 'safe run host-allow remove' "$digest.md"
grep -q ' | host-allow | gone | TRUST | non-tty | HOST_ALLOW_WRITE | op=remove entries=1$' "$log"
cmp "$ledger" "$work/saved"
echo 'ok - cold removal, signed generation, audit and both digest files'

exec {lock}>>"$file.lock"
flock -x "$lock"
native host-allow remove keep >"$work/out" 2>"$work/err" &
pid=$!
sleep .2
kill -0 "$pid" || fail 'writer ignored host lock'
printf '%s\n' '{"packages":{"keep":{},"peer":{"version":"3.0.0"}}}' >"$file"
flock -u "$lock"
exec {lock}>&-
wait "$pid"
jq -e '(.packages|keys)==["peer"] and .packages.peer.version=="3.0.0"' "$file" >/dev/null
[[ $(stat -c %a "$file") == 600 ]]
rm "$file.lock"
ln -s "$ledger" "$file.lock"
cp "$file" "$work/peer"
check 1 native host-allow rm peer
cmp "$file" "$work/peer"
rm "$file.lock"
mkfifo "$file.lock"
check 1 native host-allow rm peer
cmp "$file" "$work/peer"
rm "$file.lock"
cmp "$ledger" "$work/saved"
echo 'ok - shared lock preserves a concurrent edit and rejects unsafe locks'

origin=$work/roots/home/Sync/state/safe
mkdir -p "$origin"
dest=$origin/host-allow.$(hostname -s).json
printf 'previous\n' >"$dest"
check 0 native host-allow remove absent
grep -q 'no operator terminal' "$work/err"
[[ $(cat "$dest") == previous ]]
mv "$core" "$core.real"
cat >"$core" <<'STUB'
#!/usr/bin/env bash
if [[ $1 != run-change ]]; then exec "$0.real" "$@"; fi
echo call >>"$0.calls"
reply() { printf '%s\0' run-change/1 "$1" "$2" "$3" end; }
case $(cat "$0.fault") in
  silent) ;;
  short) printf 'run-change/1\0host-allow\0' ;;
  wrong) reply scripts-allow remove 0 ;;
  verb) reply host-allow add 0 ;;
  terminal) reply host-allow remove 102 ;;
  extra) reply host-allow remove 0; printf 'extra\0' ;;
  late) "$0.real" "$@"; exit 3 ;;
esac
STUB
chmod +x "$core"
for fault in silent short wrong verb terminal extra late; do
  : >"$core.calls"
  lines=$(wc -l <"$log")
  echo "$fault" >"$core.fault"
  check 100 "$shell" --no-init host-allow rm peer
  [[ $(wc -l <"$core.calls") == 1 ]]
  grep -q 'host-allow change unconfirmed' "$work/err"
  ! grep -q 'no operator terminal' "$work/err" || fail 'export after unconfirmed receipt'
  if [[ $fault == late ]]; then
    (( $(wc -l <"$log") == lines+1 ))
    jq -e '.packages=={}' "$file" >/dev/null
  else
    (( $(wc -l <"$log") == lines ))
    cmp "$file" "$work/peer"
  fi
  cmp "$ledger" "$work/saved"
done
echo 'ok - unconfirmed revocations never retry or trigger automatic export'

# A confirmed change must stand even if the second receipt is lost. Count
# both invocations and audit rows so a replay cannot hide behind an exit 0.
cat >"$core" <<'STUB'
#!/usr/bin/bash
set -eu
case $1 in
  run-change) echo change >>"$0.calls"; exec "$0.real" "$@" ;;
  run-refresh) echo refresh >>"$0.calls" ;;
  *) exec "$0.real" "$@" ;;
esac
[[ $# == 2 && $2 == host-allow ]]
frame=(run-refresh/1 host-allow handled)
case $(<"$0.fault") in
  silent) exit 0 ;;
  short) printf '%s\0' run-refresh/1; exit 0 ;;
  wrong) frame[1]=private-registry ;;
  header) frame[0]=run-change/1 ;;
  status) frame[2]=unknown ;;
  extra) frame+=(extra) ;;
  late) "$0.real" "$@"; exit 1 ;;
  good) exec "$0.real" "$@" ;;
esac
printf '%s\0' "${frame[@]}" end
STUB
for fault in silent short wrong header status extra late good; do
  cp "$work/peer" "$file"
  : >"$core.calls"
  echo "$fault" >"$core.fault"
  lines=$(wc -l <"$log")
  check 0 "$shell" --no-init host-allow remove peer
  [[ $(<"$core.calls") == $'change\nrefresh' && $(cat "$dest") == previous ]]
  (( $(wc -l <"$log") == lines+1 ))
  jq -e '.packages=={}' "$file" >/dev/null
  if [[ $fault == good ]];then
    grep -q 'no operator terminal' "$work/err"
    if grep -Fq 'unconfirmed' "$work/err";then fail 'rejected a valid receipt';fi
  else
    grep -Fq 'automatic refresh unconfirmed' "$work/err"
    grep -Fq 'safe run host-allow export --sign' "$work/err"
  fi
done
echo 'ok - lost refresh confirmation preserves the edit and never repeats either operation'
