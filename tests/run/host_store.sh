#!/usr/bin/env bash
# Synthetic local host pins only. No package lookup or operator action.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: no real runner stores or packages.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/core"
work=$SAFE_TEST_ROOT/tmp
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }

exercise() (
  local mode=$1 layout file override prior v i pid
  local -a pids=()
  layout=$(safe_test_layout "$ROOT" "$work/$mode" --roots-under "$work/$mode-roots")
  set -- --no-init --version
  source "$layout/safe-run" >/dev/null
  if [[ $mode == standalone ]]; then CORE_EXE="$layout/no-core"; fi
  date() { if [[ $1 == -I ]]; then echo 2026-03-01; else command date "$@"; fi; }
  host_allow_auto_export() { echo export >>"$work/events"; }
  refresh_signed_export() { echo export >>"$work/events"; }
  audit_log() { echo "$2 $3 $5 $6" >>"$work/events"; }
  file=$HOST_ALLOW_FILE
  : >"$work/events"
  refuse() {
    local rc=0
    cp "$work/events" "$work/before"
    if [[ -f $file ]]; then cp "$file" "$work/saved"; fi
    ( "$@" ) >"$work/out" 2>"$work/err" || rc=$?
    if [[ ${stale_import:-0} == 1 ]]; then
      [[ $rc == 2 && ! -s $work/out ]] || fail "$mode stale import returned $rc"
    else
      [[ $rc == 1 && ! -s $work/out && -s $work/err ]] || fail "$mode $1 returned $rc"
    fi
    if [[ -f $file ]]; then cmp "$file" "$work/saved"; fi
    cmp "$work/events" "$work/before"
    if compgen -G "$CONFIG_DIR/.host-allow.*" >/dev/null; then fail 'staging leak'; fi
  }
  cmd_host_allow_remove missing 2>"$work/err"
  [[ ! -e $file && ! -e $file.lock && ! -s $work/events ]] || fail 'seeded on absent removal'
  ensure_dirs
  printf '%s\n' '{"extra":7,"packages":{"Z":{},"z":{"note":3},"other":{"added":"old"}}}' >"$file"
  override='{"advisories":["STUB:1","STUB-2"],"accepted":"2026-03-01"}'
  { edit_host_store import '@org/item' 1.2.3 sha512-STUB npm "" "" ""; read -r v; } <<<stdin
  [[ $v == stdin && $(stat -c %a "$file") == 600 ]]
  prior=$(import_local_pin "$file" '@org/item')
  edit_host_store import end '1!2.0' sha256-STUB python "" "" ""
  edit_host_store import '@org/item' 1.2.3 sha512-NEW npm "$override" "" "$prior"
  jq -e --argjson o "$override" '.packages["@org/item"].block_override==$o' "$file" >/dev/null
  cmd_host_allow_remove Z 2>/dev/null
  cmd_host_allow_remove ' OTHER ' 2>/dev/null
  jq -e '
    .extra == 7 and (.packages|keys_unsorted) == ["z","@org/item","end"] and
    (.packages["@org/item"] | del(.block_override)) == {version:"1.2.3",ecosystem:"npm",sha:"sha512-NEW",added:"2026-03-01"} and
    .packages.end == {version:"1!2.0",ecosystem:"python",sha:"sha256-STUB",added:"2026-03-01"} and
    .packages.z == {note:3}' "$file" >/dev/null
  jq -Sc . "$file" >"$work/$mode.json"
  if [[ $mode == built ]]; then
    # The native writer appends inside the lock, without calling audit_log.
    grep -Fq ' | host-allow | Z | TRUST | non-tty | HOST_ALLOW_WRITE | op=remove entries=4' "$AUDIT_LOG"
    grep -Fq ' | host-allow | other | TRUST | non-tty | HOST_ALLOW_WRITE | op=remove entries=3' "$AUDIT_LOG"
  else
    grep -Fxq 'Z TRUST HOST_ALLOW_WRITE op=remove entries=4' "$work/events"
    grep -Fxq 'other TRUST HOST_ALLOW_WRITE op=remove entries=3' "$work/events"
  fi
  diff -u - <(grep -v 'op=remove' "$work/events") <<'EVENTS'
@org/item@1.2.3 TRUST HOST_ALLOW_WRITE op=import entries=4
end@1!2.0 TRUST HOST_ALLOW_WRITE op=import entries=5
@org/item@1.2.3 TRUST HOST_ALLOW_WRITE op=import entries=5
export
export
EVENTS
  # An append failure follows publication. Report it for a grant, but
  # still propagate a removal and clean up its stale digest.
  (
    audit_log() { echo attempt >>"$work/appends"; return 1; }
    : >"$work/appends"
    local rc=0
    edit_host_store import sample 1.0.0 sha npm "" "" "" || rc=$?
    [[ $rc == 1 ]]
    rc=0
    edit_host_store import sample 1.0.0 sha npm "$override" "" "$(import_local_pin "$file" sample)" || rc=$?
    [[ $rc == 1 ]]
    jq -e '.packages.sample.block_override.advisories[0]=="STUB:1"' "$file" >/dev/null
    local attempts=3
    if [[ $mode == built ]]; then
      attempts=2
      mv "$AUDIT_LOG" "$AUDIT_LOG.saved"
      mkdir "$AUDIT_LOG"
    fi
    cmd_host_allow_remove sample 2>"$work/err"
    if [[ $mode == built ]]; then
      grep -q 'cannot confirm audit log append' "$work/err"
      rmdir "$AUDIT_LOG"
      mv "$AUDIT_LOG.saved" "$AUDIT_LOG"
    fi
    [[ $(wc -l <"$work/appends") == "$attempts" ]]
    [[ $(tail -1 "$work/events") == export ]]
    jq -e '.packages.sample==null' "$file" >/dev/null
    rc=0
    edit_host_store import sample 1.0.2 sha npm "" 2024-01-02 "" || rc=$?
    [[ $rc == 1 && $(wc -l <"$work/appends") == $((attempts+1)) ]]
    jq -e '.packages.sample.version=="1.0.2"' "$file" >/dev/null
    cmd_host_allow_remove sample 2>/dev/null
  )
  stale_import=1 refuse edit_host_store import '@org/item' 1.2.5 sha npm "" 2024-01-02 "$prior"
  prior=$(jq '.packages["@org/item"]' "$file")
  for i in {1..8}; do
    edit_host_store import "pkg$i" 1.0.0 sha512-STUB npm "" "" "" &
    pids+=("$!")
  done
  cmd_host_allow_remove '@org/item' 2>/dev/null
  for pid in "${pids[@]}"; do wait "$pid" || fail 'concurrent update'; done
  jq -e '(.packages|length)==10 and .packages["@org/item"]==null' "$file" >/dev/null
  stale_import=1 refuse edit_host_store import '@org/item' 1.2.5 sha npm "" 2024-01-02 "$prior"
  for v in '{}' 'null' '{"advisories":[],"accepted":"2026-03-01"}' '{} {}'; do
    refuse edit_host_store import pkg 1.2.3 sha npm "$v" "" ""
  done
  for v in '{' '{}' '{"packages":[]} ' '{"packages":{}} {}' '{"packages":{"pkg":"legacy"}}'; do
    printf '%s\n' "$v" >"$file"
    refuse cmd_host_allow_remove pkg
    refuse edit_host_store import foo 1.2.3 sha512-STUB npm "" 2024-01-02 ""
  done
  rm "$file"
  mkfifo "$file"
  refuse cmd_host_allow_remove pkg
  rm "$file"
  echo '{"packages":{"pkg":{}}}' >"$work/$mode.real"
  ln -s "$work/$mode.real" "$file"
  cmd_host_allow_remove pkg 2>/dev/null
  [[ ! -L $file ]]
  jq -e '.packages.pkg=={}' "$work/$mode.real" >/dev/null
  echo "ok - $mode ordered local pins, stale imports, audit events, concurrent writers, invalid stores"
)
exercise built
exercise standalone
cmp "$work/built.json" "$work/standalone.json"

# Obsolete staging requests stop before reading even valid inputs. Public
# transfers, including failures after publication, are covered separately.
retired_staging() (
  local layout dir=$work/staging host=origin stamp=2026-03-01T00:00:00Z
  local doc='{"schema":"safe-host-allow-export/1","exported":"2026-03-01","packages":{},"install_allowances":[],"closure_allowances":[]}'
  layout=$(safe_test_layout "$ROOT" "$work/retired" --roots-under "$work/retired-roots")
  mkdir "$dir"
  echo '{"packages":{"pkg":{"version":"1"}}}' >"$dir/store"
  cp "$dir/store" "$work/original"
  reject() {
    local rc=0
    { "$layout/safe-core" "$@" >"$work/out" 2>"$work/diag" || rc=$?
      cat >"$work/rest"
    } <"$work/request"
    [[ $rc == 2 && ! -s $work/out ]] || fail "$1 returned $rc"
    cmp "$work/request" "$work/rest"
    cmp "$work/original" "$dir/store"
    [[ $(ls -A "$dir") == store ]] || fail "$1 staged an edit"
  }
  printf '%s\0' pkg end >"$work/request"
  reject run-host-allow remove "$dir"
  printf '%s' "$doc" >"$work/request"
  reject run-host-import
  printf '%s\0' 2026-03-01 '{"packages":{}}' '{"packages":{}}' '[]' end >"$work/request"
  reject run-host-export
  printf '%s\0' "$doc" end >"$work/request"
  reject run-signed-export prepare "$host" "$stamp"
  jq -c --arg host "$host" --arg stamp "$stamp" '.schema="safe-host-allow-export/2"|.host=$host|.exported_at=$stamp' <<<"$doc" >"$work/request"
  printf '\0%s\0' signature end >>"$work/request"
  reject run-signed-export publish host-allow "$host" "$dir"
  echo 'ok - retired host staging commands leave operands and files untouched'
)
retired_staging
