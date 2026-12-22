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

# Simulate only the system-directory preflight decision. Exercise real
# writers and moves on the same disposable runners as the ordinary path.
system_edits() (
  local rc expected
  export REAL_CORE="$CORE_EXE" CALLS="$work/calls" FAULT
  CORE_EXE=$work/handoff
  cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/bash
if [[ $1 == run-link ]]; then
  printf 'run-link/1\0%s\0%s\0end\0' "$2" 77
  exit 0
fi
[[ $1 == run-config && ( $2 == edit || $2 == verify-edit ) ]] || exec "$REAL_CORE" "$@"
echo "$2" >>"$CALLS"
if [[ $2 == edit ]]; then
  "$REAL_CORE" "$@" || exit 3
  if [[ $FAULT == duplicate ]]; then sed -i '1s/^{/{"other":"private-marker",/' "$3"; fi
  exit 0
fi
mapfile -d '' -t reply < <("$REAL_CORE" "$@" || printf 'failed\0')
[[ ${#reply[@]} == 7 ]] || exit 3
case $FAULT in
  silent) exit 0 ;;
  short) printf 'verified-edit/1\0'; exit 0 ;;
  header) reply[0]=verified ;;
  op) reply[1]=clear ;;
  runner) reply[2]=bunx ;;
  path) reply[3]+=.other ;;
  source) reply[4]=${reply[5]} ;;
  proposal) reply[5]=${reply[4]} ;;
  extra) reply+=(extra) ;;
  changed) printf ' ' >>"$3" ;;
  second) [[ ${reply[2]} != bunx ]] || exit 3 ;;
esac
printf '%s\0' "${reply[@]}"
[[ $FAULT != late ]]
STUB
  chmod +x "$CORE_EXE"
  jq() { fail 'unexpected jq during system edit'; }
  for FAULT in duplicate silent short header op runner path source proposal extra changed late second; do
    : >"$CALLS"
    rc=0
    { cmd_link 2>"$work/err" || rc=$?; read -r value; } <<<caller
    [[ $rc == 1 && $value == caller ]]
    grep -q 'cannot prepare' "$work/err"
    if grep -q private-marker "$work/err"; then fail 'leaked proposal'; fi
    expected=$'edit\nverify-edit'
    if [[ $FAULT == second ]]; then expected+=$'\n'"$expected"; fi
    [[ $(<"$CALLS") == "$expected" ]] || fail "replayed $FAULT"
    cmp "$CONFIG_FILE" "$work/built.saved"
    for k in npx bunx; do
      [[ ! -L "$tools/$k" && ! -e "$tools/$k.original" && $(<"$tools/$k") == "$k" ]]
    done
  done
  FAULT=good
  cmd_link 2>"$work/err" || { cat "$work/err"; fail 'system link'; }
  command jq -e '.runners | .pipx_real == null and (has("npx-volta_real")|not)' "$CONFIG_FILE" >/dev/null
  FAULT=second
  rc=0
  cmd_unlink 2>"$work/err" || rc=$?
  [[ $rc == 1 && ! -L "$tools/npx" && -L "$tools/bunx" && -f "$tools/bunx.original" ]]
  command jq -e --arg b "$tools/bunx.original" '.runners | .npx_real==null and .bunx_real==$b' "$CONFIG_FILE" >/dev/null
  FAULT=good
  cmd_unlink 2>"$work/err" || fail 'system unlink'
  for k in npx bunx uvx pipx; do
    [[ ! -L "$tools/$k" && ! -e "$tools/$k.original" && $(<"$tools/$k") == "$k" ]]
  done
  cp "$work/built.saved" "$CONFIG_FILE"
  echo 'ok - system handoff checks proposals before moves, rolls back link and preserves partial unlink'
)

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
  # The lock and injected Bash faults exercise the standalone and sudo path.
  # The normal calls below also run through the installed Go writer.
  # Both verbs must take the same lock before they inspect or move runners.
  (
    exec {held}>>"$CONFIG_FILE.lock"
    flock -x "$held"
    flock() { command flock -n "${!#}"; }
    if shell_link 2>/dev/null || shell_unlink 2>/dev/null; then fail "unlocked $mode writer"; fi
    cmp "$CONFIG_FILE" "$work/$mode.saved"
    [[ ! -L "$tools/npx" && ! -e "$tools/npx.original" ]]
  )
  # A failure on the second symlink must also revert the first runner
  # and restore the original settings, including a non-null previous path.
  if (
    _sudo_if_needed() { shift; if [[ $1 == ln && ${!#} == */bunx ]]; then return 1; fi; "$@"; }
    shell_link
  ) 2>"$work/err"; then fail "$mode accepted a failed link"; fi
  cmp "$CONFIG_FILE" "$work/$mode.saved"
  for k in npx bunx uvx; do
    [[ ! -L "$tools/$k" && ! -e "$tools/$k.original" && $(<"$tools/$k") == "$k" ]] || fail "rollback $k"
  done
  if [[ $mode == built ]]; then system_edits; fi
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
    if shell_unlink 2>/dev/null; then fail "unlink accepted a failed preparation"; fi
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
  if shell_link 2>/dev/null; then fail "accepted $FAULT edit"; fi
  cmp "$CONFIG_FILE" "$work/saved"
  [[ ! -L "$SAFE_CALLER_PATH/npx" && ! -e "$SAFE_CALLER_PATH/npx.original" ]]
done
echo 'ok - broken write receipts, wrong changes and late failures'

# The installed path carries one receipt for the entire transaction.
# Even a late failure after a real commit must never start a second writer.
cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/bash
[[ $1 == run-link ]] || exec "$REAL_CORE" "$@"
echo "$2" >>"$REAL_CORE.calls"
case "$FAULT" in
  silent) exit 0 ;;
  short) printf 'run-link/1\0%s\0' "$2" ;;
  bad) printf 'run-link/1\0%s\0%s\0end\0' "$2" 42 ;;
  wrong) printf 'run-link/1\0unlink\0%s\0end\0' 0 ;;
  late) "$REAL_CORE" "$@"; exit 3 ;;
  extra) printf 'run-link/1\0%s\0%s\0end\0extra\0' "$2" 77 ;;
esac
STUB
for FAULT in silent short bad wrong extra late; do
  : >"$REAL_CORE.calls"
  rc=0
  cmd_link >"$work/out" 2>"$work/err" || rc=$?
  [[ $rc == 100 && ! -s "$work/out" && $(<"$REAL_CORE.calls") == link ]]
  grep -q 'change unconfirmed' "$work/err"
  if [[ $FAULT == late ]]; then
    [[ -L "$SAFE_CALLER_PATH/npx" && $(<"$SAFE_CALLER_PATH/npx.original") == runner ]]
  else
    cmp "$CONFIG_FILE" "$work/saved"
    [[ ! -L "$SAFE_CALLER_PATH/npx" && ! -e "$SAFE_CALLER_PATH/npx.original" ]]
  fi
done
echo 'ok - missing, invalid and late link receipts stop without replay'
