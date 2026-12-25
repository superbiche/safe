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
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }
check() {
  local want=$1 rc=0
  shift
  { "$@" >"$work/out" 2>"$work/err" || rc=$?; read -r v; } <<<caller
  [[ $v == caller && $rc == "$want" && ! -s $work/out && -s $work/err ]] || fail "$* returned $rc"
}
native() { PATH=/missing "$layout/safe-run" --no-init "$@"; }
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
echo 'ok - without a terminal the signed export keeps its last version'
