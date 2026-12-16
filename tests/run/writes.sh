#!/usr/bin/env bash
# Exercise only synthetic logs and runners in private layouts.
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
  local mode=$1 layout tools k value pid
  local -a pids=()
  layout=$(safe_test_layout "$ROOT" "$work/$mode" --roots-under "$work/$mode-roots")
  set -- --no-init --version
  source "$layout/safe-run" >/dev/null
  if [[ $mode == standalone ]]; then CORE_EXE="$layout/no-core"; fi
  now_iso() { printf '%s\n' '2026-03-01T01:00:00+01:00'; }
  {
    audit_log npx 'pkg@1' LOCAL_BIN non-tty OK $'path=a\r\nb\n\n'
    log_host_allow_execution 'pkg<>&"' $'1\n\r' npx
    read -r value
    [[ $value == untouched ]] || fail "$mode consumed stdin"
  } <<<untouched
  [[ $(stat -c %a "$AUDIT_LOG") == 600 && $(stat -c %a "$HOST_ALLOW_LOG_FILE") == 600 ]]
  grep -Fxq '2026-03-01T01:00:00+01:00 | npx | pkg@1 | LOCAL_BIN | non-tty | OK | path=a  b' "$AUDIT_LOG"
  cp "$AUDIT_LOG" "$work/$mode.log"
  cp "$HOST_ALLOW_LOG_FILE" "$work/$mode.jsonl"
  for k in {1..12}; do
    (audit_log npx "pkg@$k" HOST_ALLOW non-tty OK; log_host_allow_execution pkg "$k" npx) &
    pids+=("$!")
  done
  for pid in "${pids[@]}"; do wait "$pid" || fail "$mode append"; done
  [[ $(wc -l <"$AUDIT_LOG") == 13 && $(wc -l <"$HOST_ALLOW_LOG_FILE") == 13 ]]
  jq -se 'length == 13 and ([.[].version]|unique|length)==13' "$HOST_ALLOW_LOG_FILE" >/dev/null
  mkfifo "$work/$mode.fifo"
  if (AUDIT_LOG="$work/$mode.fifo"; audit_log a b c d e) 2>/dev/null; then fail "$mode FIFO"; fi
  ensure_dirs
  tools="$work/$mode runners [1]"
  mkdir -p "$tools"
  SAFE_CALLER_PATH=$tools
  [[ $SAFE_ROOT_BIN == "$layout" && $CONFIG_FILE == "$work"/* ]] || fail "layout"
  sudo() { fail "unexpected sudo"; }
  for k in npx bunx uvx pipx; do printf '%s\n' "$k" >"$tools/$k"; chmod +x "$tools/$k"; done
  cat >"$CONFIG_FILE" <<'JSON'
{"install":{"project_lane":false},"other":"<&>","runners":{"npx_real":"old","extra":"keep","pipx_real":"/retired/.volta/x","npx-volta_real":"gone"}}
JSON
  cp "$CONFIG_FILE" "$work/$mode.saved"
  # Both verbs must take the same lock before they inspect or move runners.
  (
    exec {held}>>"$CONFIG_FILE.lock"
    flock -x "$held"
    flock() { command flock -n "${!#}"; }
    if cmd_link 2>/dev/null || cmd_unlink 2>/dev/null; then fail "unlocked $mode writer"; fi
    cmp "$CONFIG_FILE" "$work/$mode.saved"
    [[ ! -L "$tools/npx" && ! -e "$tools/npx.original" ]]
  )
  # A failure on the second symlink must also revert the first runner
  # and restore the original settings, including a non-null previous path.
  if (
    _sudo_if_needed() { shift; if [[ $1 == ln && ${!#} == */bunx ]]; then return 1; fi; "$@"; }
    cmd_link
  ) 2>"$work/err"; then fail "$mode accepted a failed link"; fi
  cmp "$CONFIG_FILE" "$work/$mode.saved"
  for k in npx bunx uvx; do
    [[ ! -L "$tools/$k" && ! -e "$tools/$k.original" && $(<"$tools/$k") == "$k" ]] || fail "rollback $k"
  done
  cmd_link 2>"$work/err" || { cat "$work/err"; fail "$mode link"; }
  for k in npx bunx uvx; do
    [[ -L "$tools/$k" && $(<"$tools/$k.original") == "$k" ]]
    read_run_setting value "$k"
    [[ $value == "$tools/$k.original" ]] || fail "$mode $k saved path"
  done
  [[ ! -L "$tools/pipx" && ! -e "$tools/pipx.original" ]]
  jq -e '.install.project_lane == false and .other=="<&>" and .runners.extra=="keep"
    and .runners.pipx_real==null and (.runners|has("npx-volta_real")|not)' "$CONFIG_FILE" >/dev/null
  [[ $(stat -c %a "$CONFIG_FILE") == 600 ]]
  (
    _prepare_runner_edit() { return 1; }
    if cmd_unlink 2>/dev/null; then fail "unlink accepted a failed preparation"; fi
    [[ -L "$tools/npx" && -f "$tools/npx.original" ]]
    read_run_setting value npx
    [[ $value == "$tools/npx.original" ]]
  )
  cmd_unlink 2>"$work/err" || { cat "$work/err"; fail "$mode unlink"; }
  for k in npx bunx uvx; do
    [[ ! -L "$tools/$k" && $(<"$tools/$k") == "$k" ]]
    jq -e --arg key "${k}_real" '.runners | has($key) and .[$key]==null' "$CONFIG_FILE" >/dev/null
  done
  jq -S . "$CONFIG_FILE" >"$work/$mode.cfg"
  printf '{} {}\n' >"$CONFIG_FILE"
  if cmd_link 2>/dev/null; then fail "$mode accepted two documents"; fi
  [[ $(<"$CONFIG_FILE") == '{} {}' && ! -L "$tools/npx" && ! -e "$tools/npx.original" ]]
  [[ -z $(find "$CONFIG_DIR" -name '.link.*' -print -quit) ]]
  echo "ok - $mode logs, link, rollback, repair and unlink"
)
exercise built
exercise standalone
for ext in log jsonl cfg; do cmp "$work/built.$ext" "$work/standalone.$ext"; done

layout=$(safe_test_layout "$ROOT" "$work/fault" --roots-under "$work/fault-roots")
set -- --no-init --version
source "$layout/safe-run" >/dev/null
ensure_dirs
export REAL_CORE="$CORE_EXE" FAULT
CORE_EXE=$work/skew
cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/env bash
if [[ $1 == run-history && $2 == append ]]; then
  "$REAL_CORE" "$@" || exit 3
  exit 3
fi
if [[ $1 != run-config || $2 != edit ]]; then exec "$REAL_CORE" "$@"; fi
case "$FAULT" in
  silent) cat >/dev/null ;;
  wrong) cat >/dev/null; printf 'edited\0save\0bunx\0end\0' ;;
  late) "$REAL_CORE" "$@"; exit 3 ;;
  unrelated) "$REAL_CORE" "$@" && jq '.other = true' "$3" >"$3.tmp" && mv "$3.tmp" "$3" ;;
  noop) cat >/dev/null; printf 'edited\0save\0npx\0end\0' ;;
esac
STUB
chmod +x "$CORE_EXE"
if audit_log npx p t c d 2>/dev/null; then fail 'accepted failed log writer'; fi
[[ $(wc -l <"$AUDIT_LOG") == 1 ]] || fail 'retried a late append'
SAFE_CALLER_PATH="$work/only"
mkdir "$SAFE_CALLER_PATH"
printf 'runner\n' >"$SAFE_CALLER_PATH/npx"
chmod +x "$SAFE_CALLER_PATH/npx"
cp "$CONFIG_FILE" "$work/saved"
for FAULT in silent wrong late unrelated noop; do
  if cmd_link 2>/dev/null; then fail "accepted $FAULT edit"; fi
  cmp "$CONFIG_FILE" "$work/saved"
  [[ ! -L "$SAFE_CALLER_PATH/npx" && ! -e "$SAFE_CALLER_PATH/npx.original" ]]
done
echo 'ok - broken write receipts, wrong changes and late failures'
