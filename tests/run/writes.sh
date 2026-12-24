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

# Even a valid old writer request must stop before locking or editing.
retired_writers() (
  local rc word verb label
  reject() {
    rc=0
    { PATH="$tools" "$CORE_EXE" "$@" >"$work/out" 2>"$work/err" || rc=$?; read -r word; } <<<caller
    [[ $rc == 2 && $word == caller && ! -s $work/out && ! -s $work/err ]] || fail "retired $*"
  }
  for verb in link link-force unlink; do
    reject run-link "$verb"
    reject run-link "$verb" --checked
  done
  for label in interactive non-tty; do
    reject run-change block add "$label" 90 pkg
  done
  cmp "$CONFIG_FILE" "$work/built.saved"
  [[ ! -e $CONFIG_FILE.lock && ! -e $BLOCKED_FILE.lock && ! -L $tools/npx && ! -e $tools/npx.original ]]
  echo 'ok - retired writer requests stop before locking or editing'
)

# Exercise the real preflight and checker, stopping before any sudo path.
system_preflight() (
  local dir=$work/readonly FORCE_LINK=0
  mkdir "$dir"
  SAFE_CALLER_PATH=$dir
  cp -p "$tools/npx" "$dir/npx"
  shell_link() { echo "link $FORCE_LINK" >>"$work/handoffs"; }
  shell_unlink() { echo unlink >>"$work/handoffs"; }
  chmod 500 "$dir"
  if [[ -w $dir ]]; then chmod 700 "$dir"; return; fi # privileged test process
  cmd_link
  FORCE_LINK=1
  cmd_link
  cmp "$CONFIG_FILE" "$work/built.saved"
  [[ ! -L "$dir/npx" && ! -e "$dir/npx.original" ]]
  chmod 700 "$dir"
  mv "$dir/npx" "$dir/npx.original"
  ln -s "$SAFE_ROOT_BIN/safe-run" "$dir/npx"
  jq -n --arg p "$dir/npx.original" '{runners:{npx_real:$p}}' >"$CONFIG_FILE"
  chmod 500 "$dir"
  cmd_unlink
  chmod 700 "$dir"
  cp "$work/built.saved" "$CONFIG_FILE"
  [[ -L "$dir/npx" && -f "$dir/npx.original" ]]
  [[ $(<"$work/handoffs") == $'link 0\nlink 1\nunlink' ]]
  echo 'ok - link, forced link and unlink confirm read-only directories before handoff'
)

# Exercise the locked shell path directly on writable fixtures. The PATH
# entry is relative and its last byte must survive the directory check.
system_paths() (
  local dir=$'runner [1]\n' word
  cd "$work"
  mkdir "$dir"
  cp -p "$tools/npx" "$dir/npx"
  SAFE_CALLER_PATH=$dir
  { shell_link checked 2>err; read -r word; } <<<caller
  [[ $word == caller && -L "$dir/npx" && $(<"$dir/npx.original") == npx ]]
  jq -e --arg b "$work/$dir/npx.original" '.runners.npx_real==$b' "$CONFIG_FILE" >/dev/null
  cd "$tools"
  SAFE_CALLER_PATH=/missing
  { shell_unlink checked 2>"$work/err"; read -r word; } <<<caller
  [[ $word == caller && ! -L "$work/$dir/npx" && $(<"$work/$dir/npx") == npx ]]
  cp "$work/built.saved" "$CONFIG_FILE"
  echo 'ok - system link saves an absolute backup and restores it from another working directory'
)

# Simulate only the system-directory preflight decision. Exercise real
# writers and moves on the same disposable runners as the ordinary path.
system_edits() (
  local rc expected
  export REAL_CORE="$CORE_EXE" CALLS="$work/calls" FAULT
  CORE_EXE=$work/handoff
  cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/bash
if [[ $1 == run-link ]]; then
  printf '%s\0' run-link/2 "$2" 77 end
  exit 0
fi
if [[ $1 == run-link-check ]]; then
  /usr/bin/cat >/dev/null
  printf '%s\0' run-link-check/1 "$2" system end
  exit 0
fi
if [[ $1 == run-link-aliases ]]; then
  echo aliases >>"$CALLS"
  [[ /proc/$$/fd/0 -ef /dev/null ]] || exit 3
  case $FAULT in
    alias-silent) exit 0 ;;
    alias-late) "$REAL_CORE" "$@" || exit 3; exit 3 ;;
    alias-*) frame=(run-link-aliases/1 "$3" 0 end) ;;
    *) exec "$REAL_CORE" "$@" ;;
  esac
  case $FAULT in
    alias-header) frame[0]=old ;;
    alias-dir) frame[1]=private-marker ;;
    alias-code) frame[2]=00 ;;
    alias-short) unset 'frame[3]' ;;
    alias-extra) frame+=(other) ;;
  esac
  printf '%s\0' "${frame[@]}"
  exit 0
fi
if [[ $1 == run-link-plan && $FAULT == plan-* ]]; then
  echo "$3" >>"$CALLS"
  if [[ $3 == prepare ]]; then
    mapfile -d '' -t frame < <("$REAL_CORE" "$@" || printf 'failed\0')
    [[ ${#frame[@]} == 14 ]] || exit 3
    case $FAULT in
      plan-silent) exit 0 ;;
      plan-short) unset 'frame[13]' ;;
      plan-verb) frame[1]=link-force ;;
      plan-root) frame[2]+=.other ;;
      plan-target) frame[3]+=.other ;;
      plan-redirect) frame[5]=/private-marker/npx ;;
      plan-action) frame[6]=preserve ;;
      plan-omit) frame=("${frame[@]:0:10}" end) ;;
      plan-extra) frame+=(other) ;;
    esac
    printf '%s\0' "${frame[@]}"
    [[ $FAULT != plan-late ]]
    exit $?
  fi
  case $FAULT in
    plan-check-late) "$REAL_CORE" "$@" || exit 3; exit 3 ;;
    plan-check-*) /usr/bin/cat >/dev/null ;;
    *) exec "$REAL_CORE" "$@" ;;
  esac
  case $FAULT in
    plan-check-silent) exit 0 ;;
    plan-check-wrong) printf '%s\0' verified-link-plan/2 link-force end ;;
    plan-check-extra) printf '%s\0' verified-link-plan/2 "$2" end extra ;;
  esac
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
  check_plans() {
    local verb=$1 k
    cp "$CONFIG_FILE" "$work/before-plan"
    for FAULT in plan-{silent,short,verb,root,target,extra,late,redirect,action,omit,check-silent,check-wrong,check-extra,check-late}; do
      : >"$CALLS"
      rc=0
      { "$verb" >"$work/out" 2>"$work/err" || rc=$?; read -r value; } <<<caller
      [[ $rc == 100 && $value == caller && ! -s "$work/out" ]] || fail "$verb $FAULT $rc"
      grep -q 'runner plan unconfirmed' "$work/err"
      if grep -q private-marker "$work/err"; then fail 'leaked plan'; fi
      expected=prepare
      case $FAULT in plan-redirect|plan-action|plan-omit|plan-check-*) expected+=$'\nverify' ;; esac
      [[ $(<"$CALLS") == "$expected" ]] || fail "$verb replayed $FAULT"
      cmp "$CONFIG_FILE" "$work/before-plan"
      for k in npx bunx uvx; do
        if [[ $verb == cmd_link ]]; then
          [[ ! -L "$tools/$k" && ! -e "$tools/$k.original" && $(<"$tools/$k") == "$k" ]]
        else
          [[ -L "$tools/$k" && $(<"$tools/$k.original") == "$k" ]]
        fi
      done
    done
    echo "ok - $verb refuses incomplete, redirected and late plans before any move"
  }
  check_plans cmd_link
  for FAULT in duplicate silent short header op runner path source proposal extra changed late second; do
    : >"$CALLS"
    rc=0
    { cmd_link 2>"$work/err" || rc=$?; read -r value; } <<<caller
    [[ $rc == 1 && $value == caller ]]
    grep -q 'cannot prepare' "$work/err"
    if grep -q Volta "$work/err"; then fail 'retired cleanup ran'; fi
    if grep -q private-marker "$work/err"; then fail 'leaked proposal'; fi
    expected=$'edit\nverify-edit'
    if [[ $FAULT == second ]]; then expected+=$'\n'"$expected"; fi
    [[ $(<"$CALLS") == "$expected" ]] || fail "replayed $FAULT"
    cmp "$CONFIG_FILE" "$work/built.saved"
    for k in npx bunx; do
      [[ ! -L "$tools/$k" && ! -e "$tools/$k.original" && $(<"$tools/$k") == "$k" ]]
    done
  done
  for FAULT in alias-{silent,header,dir,code,short,extra,late}; do
    : >"$CALLS"
    rc=0
    { cmd_link >"$work/out" 2>"$work/err" || rc=$?; read -r value; } <<<caller
    [[ $rc == 100 && $value == caller && ! -s $work/out && $(grep -c '^aliases$' "$CALLS") == 1 ]] || fail "replayed $FAULT"
    grep -q 'runner aliases unconfirmed' "$work/err"
    if grep -q private-marker "$work/err"; then fail 'leaked alias reply'; fi
    cmp "$CONFIG_FILE" "$work/built.saved"
    for k in npx bunx uvx; do
      [[ ! -L "$tools/$k" && ! -e "$tools/$k.original" && $(<"$tools/$k") == "$k" ]]
    done
  done
  FAULT=good
  rm "$layout/safe-npx" "$layout/safe-uvx"
  echo prior >"$layout/safe-npx"
  mkdir "$layout/safe-uvx"
  rc=0
  cmd_link 2>"$work/err" || rc=$?
  [[ $rc == 1 && ! -L $layout/safe-npx && $(<"$layout/safe-npx") == prior && ! -e $layout/safe-uvx/safe-run ]]
  cmp "$CONFIG_FILE" "$work/built.saved"
  rmdir "$layout/safe-uvx"
  : >"$CALLS"
  cmd_link 2>"$work/err" || { cat "$work/err"; fail 'system link'; }
  [[ $(<"$CALLS") == $'edit\nverify-edit\nedit\nverify-edit\nedit\nverify-edit\naliases' ]] || fail 'unexpected configuration edits'
  if grep -q Volta "$work/err"; then fail 'retired cleanup ran'; fi
  echo 'ok - alias failures roll back runners and earlier aliases, broken replies never replay'
  check_plans cmd_unlink
  command jq -e '.runners | .pipx_real == "/retired/.volta/x" and .["npx-volta_real"] == "gone"' "$CONFIG_FILE" >/dev/null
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
  if [[ $mode == built ]]; then retired_writers; fi
  # A still-executable legacy path must never become the host runner.
  mkdir -p "$tools/.volta/bin"
  cp -p "$tools/npx" "$tools/.volta/bin/npx"
  jq --arg p "$tools/.volta/bin/npx" '.runners.npx_real=$p' "$work/$mode.saved" >"$CONFIG_FILE"
  if host_runner_binary npx >"$work/out" 2>"$work/err"; then fail "$mode selected Volta"; fi
  [[ ! -s "$work/out" ]] && grep -q 'retired Volta' "$work/err" || fail "$mode Volta exclusion"
  cp "$work/$mode.saved" "$CONFIG_FILE"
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
  if [[ $mode == built ]]; then system_preflight; system_paths; system_edits; fi
  cmd_link 2>"$work/err" || { cat "$work/err"; fail "$mode link"; }
  for k in npx bunx uvx; do
    [[ -L "$tools/$k" && $(<"$tools/$k.original") == "$k" ]]
    jq -e --arg key "${k}_real" --arg path "$tools/$k.original" '.runners[$key] == $path' "$CONFIG_FILE" >/dev/null || fail "$mode $k saved path"
  done
  [[ ! -L "$tools/pipx" && ! -e "$tools/pipx.original" ]]
  jq -e '.install.project_lane == false and .other=="<&>" and .runners.extra=="keep"
    and .runners.pipx_real=="/retired/.volta/x" and .runners["npx-volta_real"]=="gone"' "$CONFIG_FILE" >/dev/null
  [[ $(stat -c %a "$CONFIG_FILE") == 600 ]]
  (
    _prepare_runner_edit() { return 1; }
    if shell_unlink 2>/dev/null; then fail "unlink accepted a failed preparation"; fi
    [[ -L "$tools/npx" && -f "$tools/npx.original" ]]
    jq -e --arg path "$tools/npx.original" '.runners.npx_real == $path' "$CONFIG_FILE" >/dev/null
  )
  cmd_unlink 2>"$work/err" || { cat "$work/err"; fail "$mode unlink"; }
  for k in npx bunx uvx; do
    [[ ! -L "$tools/$k" && $(<"$tools/$k") == "$k" ]]
    jq -e --arg key "${k}_real" '.runners | has($key) and .[$key]==null' "$CONFIG_FILE" >/dev/null
  done
  jq -e '.runners | .pipx_real == "/retired/.volta/x" and .["npx-volta_real"] == "gone"' "$CONFIG_FILE" >/dev/null
  for k in safe-npx safe-bunx safe-uvx safe-pipx-run; do
    [[ -L $layout/$k && $layout/$k -ef $layout/safe-run ]] || fail "alias $k"
  done
  jq -S . "$CONFIG_FILE" >"$work/$mode.cfg"
  printf '{} {}\n' >"$CONFIG_FILE"
  if cmd_link 2>/dev/null; then fail "$mode accepted two documents"; fi
  [[ $(<"$CONFIG_FILE") == '{} {}' && ! -L "$tools/npx" && ! -e "$tools/npx.original" ]]
  [[ -z $(find "$CONFIG_DIR" -name '.link.*' -print -quit) ]]
  echo "ok - $mode logs, link, rollback, preserved legacy fields and unlink"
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

# Even a late failure after a real commit must never start a second writer.
shell_link() { fail 'unexpected system handoff'; }
cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/bash
if [[ $1 == run-link-check ]]; then
  echo "$2" >>"$REAL_CORE.checks"
  case $FAULT in
    check-late) "$REAL_CORE" "$@" || exit 3; exit 3 ;;
    check-*) /usr/bin/cat >/dev/null ;;
    *) exec "$REAL_CORE" "$@" ;;
  esac
  frame=(run-link-check/1 "$2" system end)
  case $FAULT in
    check-silent) exit 0 ;;
    check-short) unset 'frame[3]' ;;
    check-header) frame[0]=run-link/2 ;;
    check-verb) frame[1]=link-force ;;
    check-code) frame[2]=77 ;;
    check-extra) frame+=(extra) ;;
  esac
  printf '%s\0' "${frame[@]}"
  [[ $FAULT != check-failed ]]
  exit $?
fi
[[ $1 == run-link ]] || exec "$REAL_CORE" "$@"
echo "$2" >>"$REAL_CORE.calls"
[[ $3 == --checked-aliases ]] || exit 2
case "$FAULT" in
  silent) exit 0 ;;
  short) printf '%s\0' run-link/2 "$2" ;;
  old) printf '%s\0' run-link/1 "$2" 77 end ;;
  system) printf '%s\0' run-link/2 "$2" 77 end ;;
  bad) printf '%s\0' run-link/2 "$2" 42 end ;;
  wrong) printf '%s\0' run-link/2 unlink 0 end ;;
  late) "$REAL_CORE" "$@"; exit 3 ;;
  extra) printf '%s\0' run-link/2 "$2" 77 end extra ;;
  check-late) exec "$REAL_CORE" "$@" ;;
  check-*) printf '%s\0' run-link/2 "$2" 0 end ;;
esac
STUB
for FAULT in silent short old system bad wrong extra check-{silent,short,header,verb,code,extra,failed} late check-late; do
  : >"$REAL_CORE.calls"
  : >"$REAL_CORE.checks"
  rc=0
  { cmd_link >"$work/out" 2>"$work/err" || rc=$?; read -r word; } <<<caller
  [[ $rc == 100 && $word == caller && ! -s "$work/out" ]]
  [[ $(<"$REAL_CORE.calls") == link && $(<"$REAL_CORE.checks") == link ]]
  grep -q 'change unconfirmed' "$work/err"
  if [[ $FAULT == *late ]]; then
    [[ -L "$SAFE_CALLER_PATH/npx" && $(<"$SAFE_CALLER_PATH/npx.original") == runner ]]
    "$REAL_CORE" run --no-init unlink >/dev/null 2>"$work/err"
    [[ ! -L "$SAFE_CALLER_PATH/npx" && $(<"$SAFE_CALLER_PATH/npx") == runner ]]
  else
    cmp "$CONFIG_FILE" "$work/saved"
    [[ ! -L "$SAFE_CALLER_PATH/npx" && ! -e "$SAFE_CALLER_PATH/npx.original" ]]
  fi
done
echo 'ok - missing, invalid and late link receipts stop without replay'
