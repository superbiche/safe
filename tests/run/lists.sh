#!/usr/bin/env bash
# Compare the installed and standalone list readers on isolated stores.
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
}
real_core=$CORE_EXE
for mode in built standalone; do
  if [[ $mode == standalone ]]; then CORE_EXE="$work/no-core"; fi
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
    cp out "$mode.$kind.empty"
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
    cp out "$mode.$kind"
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
    cmp "$mode.$kind" out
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
    if [[ $mode == built ]]; then invoke 1 "$kind"; else invoke 0 "$kind"; fi
    rm "$file"
  done
done
for kind in host-allow scripts-allow block; do
  cmp "built.$kind" "standalone.$kind"
  cmp "built.$kind.empty" "standalone.$kind.empty"
done

export real_core FAULT
CORE_EXE="$work/fake-core"
cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/env bash
if [[ $1 != run-history ]]; then exec "$real_core" "$@"; fi
cat >/dev/null
case "$FAULT" in
  silent) ;;
  wrong) printf 'list:host-allow\0%-40s %s\n\0end\0' PACKAGE ADDED ;;
  short) printf 'list:block\0%-40s %s\n\0' PACKAGE ADDED ;;
  extra) printf 'list:block\0%-40s %s\n\0extra\0end\0' PACKAGE ADDED ;;
  body) printf 'list:block\0junk\n\0end\0' ;;
  late) printf 'list:block\0%-40s %s\n\0end\0' PACKAGE ADDED; exit 3 ;;
esac
STUB
chmod +x "$CORE_EXE"
for FAULT in silent wrong short extra body late; do
  invoke 100 block list
  [[ ! -s out ]] || fail "partial frame for $FAULT"
done
echo 'ok - runner lists, store order, absent files and failed readers'
