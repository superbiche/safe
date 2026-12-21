#!/usr/bin/env bash
# Exercise the Go list reader on isolated stores.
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
export LC_ALL=C
work="$SAFE_TEST_ROOT/tmp"
cd "$work"
mkdir -p "$CONFIG_DIR" "$DATA_DIR" "$HOST_ALLOW_DIGEST_DIR"
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }
invoke() {
  local want=$1 rc=0
  shift
  (run_entry safe-run --no-init "$@") </dev/null >out 2>err || rc=$?
  [[ $rc == "$want" ]] || { cat err >&2; fail "expected $want, got $rc for $*"; }
  if [[ $CORE_EXE == "$real_core" ]]; then
    rc=0
    PATH=/missing "$real_core" run --no-init "$@" </dev/null >native.out 2>native.err || rc=$?
    [[ $rc == "$want" ]] || fail "native exit $rc for $*"
    cmp out native.out && cmp err native.err || fail "native output for $*"
  fi
}
real_core=$CORE_EXE

for kind in host-allow scripts-allow block; do
  case $kind in
    host-allow) file=$HOST_ALLOW_FILE ;;
    scripts-allow) file=$SCRIPTS_ALLOW_FILE ;;
    block) file=$BLOCKED_FILE ;;
  esac
  if [[ $kind == block ]]; then
    invoke 2 block list
    [[ ! -s out ]]
  else
    invoke 0 "$kind" ls
    grep -q '^PACKAGE ' out
  fi
  [[ ! -e $file ]] || fail "list seeded $file"
  printf '%s\n' '{"packages":{}}' >"$file"
  invoke 0 "$kind"
  cp out empty
  invoke 0 "$kind" list
  cmp empty out
  cat >"$file" <<'JSON'
{"packages":{
"z":{"version":"1","added":"2026-03-01","scripts":{"preinstall":"hidden","install":"hidden"},"reason":"hidden"},
"@s/a":{"version":"2","added":"2026-03-02","scripts":{},"ecosystem":"python","block_override":{"advisories":["B","A"]}},
"end":{"version":"3","scripts":null}
}}
JSON
  cp "$file" saved
  invoke 0 "$kind" list
  cmp saved "$file"
  cp out "expected.$kind"
  [[ ! -s err ]] && ! grep -q hidden out || fail "unexpected output for $kind"
  sed -n 2p out | grep -q '^z'
  sed -n 3p out | grep -q '^@s/a'
  case $kind in
    host-allow)
      grep -Eq '^z@1 +npm +2026-03-01 ' out
      grep -Eq '^@s/a@2 +python +2026-03-02 +\[BLOCK override: B, A\]$' out ;;
    scripts-allow)
      grep -Eq '^z@1 +2026-03-01 +install,preinstall$' out
      grep -Eq '^@s/a@2 +2026-03-02 +none$' out
      grep -Fq 'unreviewed(fetch failed)' out ;;
    block) grep -Eq '^@s/a +2026-03-02$' out ;;
  esac
  if (( EUID != 0 )); then
    # An unsearchable parent makes both -e and -L false for a real file.
    (trap 'chmod 700 "$CONFIG_DIR"' EXIT
     chmod 000 "$CONFIG_DIR"
     invoke 1 "$kind" list
     [[ ! -s out ]]) || fail "unsearchable $kind directory"
  fi
  rm "$file"
  ln -s "$work/saved" "$file"
  invoke 0 "$kind" ls
  cmp "expected.$kind" out
  rm saved
  invoke 1 "$kind"
  [[ ! -s out ]]
  rm "$file"
  mkfifo "$file"
  invoke 1 "$kind"
  [[ ! -s out ]]
  rm "$file"
  for data in '' '{}' '{"packages":{}} {}' '{"packages":{"first":{},"bad":null}}' \
      '{"packages":{"first":{},"bad":{"added":"a\tb"}}}'; do
    printf '%s' "$data" >"$file"
    invoke 1 "$kind"
    [[ ! -s out ]] && grep -Fq "cannot read $kind list" err || fail "partial list for $data"
  done
  case $kind in
    host-allow) bad='{"block_override":{"advisories":[null]}}' ;;
    scripts-allow) bad='{"scripts":[]}' ;;
    block) bad='{"added":42}' ;;
  esac
  printf '{"packages":{"first":{},"last":%s}}' "$bad" >"$file"
  invoke 1 "$kind"
  [[ ! -s out ]] || fail "partial list for invalid $kind row"
  printf '%s' '{"packages":{"a":{},"a":{}}}' >"$file"
  invoke 1 "$kind"
  [[ ! -s out ]]
  rm "$file"
done

projects=$CONFIG_DIR/one-shot-projects.json
invoke 0 one-shot-project
[[ ! -e $projects ]]
grep -q '^PROJECT ' out
printf '%s\n' '{"schema_version":1,"projects":[{"path":"/missing/é<>&\t\"\\","dev":0,"inode":0,"added":"2026-03-01"}]}' >"$projects"
chmod 600 "$projects"
invoke 0 one-shot-project ls
grep -Fq 'directory gone' out
grep -Fq 'é<>&\\t\\"\\\\' out
printf '%s\n' '{"projects":{}}' >"$projects"
invoke 3 one-shot-project list
[[ ! -s out ]]
grep -Fq 'cannot be trusted' err
printf '%s\n' '{"a\u0000b":1,"a\u0000b":2}' >"$projects"
invoke 3 one-shot-project
grep -Fq 'a\u0000b' err
rm "$projects"
echo 'ok - native and shell lists agree, including untrusted project stores'

export real_core FAULT
CORE_EXE="$work/fake-core"
cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/env bash
if [[ $1 != run-report ]]; then exec "$real_core" "$@"; fi
case "$FAULT" in
  silent) ;;
  wrong) printf 'run-report/1\0host-allow\0000\0junk\n\0\0end\0' ;;
  short) printf 'run-report/1\0%s\0000\0' "$2" ;;
  extra) "$real_core" "$@"; printf 'extra\0' ;;
  body) printf 'run-report/1\0%s\0000\0junk\n\0\0end\0' "$2" ;;
  late) "$real_core" "$@"; exit 3 ;;
esac
STUB
chmod +x "$CORE_EXE"
for FAULT in silent wrong short extra body late; do
  invoke 100 block list
  [[ ! -s out ]] || fail "partial frame for $FAULT"
  invoke 100 one-shot-project list
  [[ ! -s out ]] || fail "partial project frame for $FAULT"
done
echo 'ok - runner lists, store order, absent files and failed readers'

# A presenter failure can follow publication. Never retry either stage,
# even if the complete output has reached the caller before a lost receipt.
cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/env bash
case "$1" in
  run-report)
    echo producer >>producers
    [[ /proc/$$/fd/0 -ef /dev/null ]] || exit 3
    if [[ $FAULT == duplicate ]]; then
      printf '%s\0' run-report/1 private-json 0 $'{"registries":[],"registries":[],"conflicts":[]}\n' '' end
      exit 0
    fi
    exec "$real_core" "$@" ;;
  run-present) echo presenter >>presenters ;;
  *) exec "$real_core" "$@" ;;
esac
case $FAULT in
  late) "$real_core" "$@";exit 3 ;;
  good|duplicate) exec "$real_core" "$@" ;;
esac
cat >/dev/null
case $FAULT in
  silent) ;;
  wrong) printf '%s\0' run-present/1 host-allow 0 end ;;
  malformed) printf '%s\0' run-present/1 block bad:0 end ;;
  code) printf '%s\0' run-present/1 block 130 end ;;
  short) printf '%s\0' run-present/1 block 0 ;;
  extra) printf '%s\0' run-present/1 block 0 end extra ;;
esac
STUB
printf '%s\n' '{"packages":{}}' >"$BLOCKED_FILE"
for FAULT in silent wrong malformed code short extra late good duplicate; do
  : >producers
  : >presenters
  if [[ $FAULT == duplicate ]]; then
    invoke 100 private-registry ls --json
  elif [[ $FAULT == good ]]; then
    { (run_entry safe-run --no-init block ls) >out 2>err; read -r line; } <<<caller
    [[ $line == caller && ! -s err ]]
  else
    invoke 100 block ls
  fi
  [[ $(<producers) == producer && $(<presenters) == presenter ]] || fail "report replay: $FAULT"
  case $FAULT in
    late|good) printf '%-40s %s\n' PACKAGE ADDED | cmp - out ;;
    *) [[ ! -s out ]] || fail "unexpected report output: $FAULT" ;;
  esac
done
CORE_EXE=$real_core
rc=0
(run_entry safe-run --no-init block ls) >/dev/full 2>err || rc=$?
[[ $rc == 1 ]] || fail "report write failure: $rc"
echo 'ok - checked Go report publication, no replay, caller input and write failure'
