#!/usr/bin/env bash
# Exercise runner settings and first use on isolated layouts only.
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
  local mode=$1 layout key value pid
  local -a pids=() selected=()
  layout=$(safe_test_layout "$ROOT" "$work/$mode" --roots-under "$work/$mode-roots")
  set -- --no-init --version
  source "$layout/safe-run" >/dev/null
  if [[ $mode == standalone ]]; then CORE_EXE="$layout/no-core"; fi
  cpu_count() { printf 4; }
  read_run_setting value warn-env
  [[ $value == true && ! -e $CONFIG_FILE && ! -e $AUDIT_LOG ]] || fail "$mode seeded on read"
  if [[ $mode == standalone ]]; then
    read_sandbox_limits selected
    [[ ${selected[*]} == '256 2g 2 1024:1024 300' && ! -e $CONFIG_FILE ]] || fail "$mode defaults"
  fi

  for _ in {1..8}; do ensure_dirs & pids+=("$!"); done
  for pid in "${pids[@]}"; do wait "$pid" || fail "$mode concurrent seed"; done
  cmp "$CONFIG_FILE" "$ROOT/internal/runconfig/default.json"
  [[ ! -s $AUDIT_LOG && -f $AUDIT_LOG ]] || fail "$mode audit log"
  for file in "$CONFIG_FILE" "$AUDIT_LOG" "$HOST_ALLOW_FILE" "$SCRIPTS_ALLOW_FILE" "$INSTALL_KNOWN_FILE" "$SANDBOX_KNOWN_FILE" "$BLOCKED_FILE"; do
    [[ $(stat -c %a "$file") == 600 ]] || fail "$mode seed mode"
  done
  [[ -z $(find "$CONFIG_DIR" "$DATA_DIR" -name '.safe-seed-*' -print -quit) ]] || fail "$mode leaked temporary files"
  printf '%s\n' sentinel >"$AUDIT_LOG"
  printf '%s\n' '{"packages":{"kept":{}}}' >"$HOST_ALLOW_FILE"
  cat >"$CONFIG_FILE" <<'JSON'
{"runners":{"npx_real":"first\nsecond","bunx_real":"end","pipx_real":null},
 "follow":{"auto_export":false,"signing_key":"test-selector"},"warn_env_files":false,
 "sandbox":{"pids_limit":"018","memory":"16G","cpus":"0.5","ulimit_nofile":"064:066","timeout_seconds":"030"}}
JSON
  touch -d @123456 "$CONFIG_FILE" "$AUDIT_LOG"
  ensure_dirs
  [[ $(stat -c %Y "$CONFIG_FILE") == 123456 && $(stat -c %Y "$AUDIT_LOG") == 123456 &&
     $(<"$AUDIT_LOG") == sentinel ]] || fail "$mode changed operator state"
  jq -e '.packages.kept == {}' "$HOST_ALLOW_FILE" >/dev/null
  if [[ $mode == built ]]; then
    jq() { fail 'core selection called jq'; }
    awk() { fail 'core selection called awk'; }
  fi
  for key in npx bunx pipx uvx signing-key auto-export warn-env; do
    read_run_setting value "$key"
    case "$key" in
      npx) [[ $value == $'first\nsecond' ]] ;;
      bunx) [[ $value == end ]] ;;
      pipx|uvx) [[ -z $value ]] ;;
      signing-key) [[ $value == test-selector ]] ;;
      auto-export) [[ $value == false ]] ;;
      warn-env) [[ $value == true ]] ;;
    esac || fail "$mode $key"
  done
  if [[ $mode == standalone ]]; then
    read_sandbox_limits selected
    [[ ${selected[*]} == '018 16g 0.5 064:066 030' ]] || fail "$mode decimal limits"
    printf '%s\n' '{"sandbox":{"pids_limit":"18446744073709551632","memory":"255m","cpus":"4.1","ulimit_nofile":"65:64","timeout_seconds":3601}}' >"$CONFIG_FILE"
    cpu_count() { printf 1; }
    read_sandbox_limits selected 2>"$work/$mode.warn"
    [[ ${selected[*]} == '256 2g 1 1024:1024 300' && $(wc -l <"$work/$mode.warn") == 5 ]] || fail "$mode fallback"
  fi
  rm "$BLOCKED_FILE"
  ln -s "$work/absent" "$BLOCKED_FILE"
  if (ensure_dirs) 2>/dev/null; then fail "$mode dangling link"; fi
  [[ ! -e "$work/absent" ]] || fail "$mode created link target"
  echo "ok - $mode concurrent startup, existing stores, and selectors"
)
exercise built
exercise standalone
echo "ok - standalone sandbox defaults, decimal limits and fallback"

layout=$(safe_test_layout "$ROOT" "$work/fault" --roots-under "$work/fault-roots")
set -- --no-init --version
source "$layout/safe-run" >/dev/null
rc=0
{ "$CORE_EXE" run-config init "$CONFIG_DIR" "$DATA_DIR" >"$work/out" 2>"$work/err" || rc=$?
  read -r line
} <<<caller
[[ $rc == 2 && $line == caller && ! -s $work/out && ! -s $work/err &&
   ! -e $CONFIG_DIR && ! -e $DATA_DIR ]] || fail 'retired init seeded stores or consumed input'
echo 'ok - retired init stops even with the recorded directories'
printf '%s\0' limits 2 pids_limit 256 256 memory 2g 2g cpus 2 2 ulimit_nofile 1024:1024 1024:1024 timeout_seconds 300 300 end >"$work/frame"
for cmd in run-config run-config-check; do
  rc=0
  {
    "$CORE_EXE" "$cmd" limits "$CONFIG_FILE" 2 >"$work/out" 2>"$work/err" || rc=$?
    cmp "$work/frame" - || fail "$cmd limits consumed input"
  } <"$work/frame"
  [[ $rc == 2 && ! -s $work/out && ! -s $work/err && ! -e $CONFIG_DIR ]] || fail "$cmd limits"
done
echo 'ok - retired limit requests stop before reading the frame or creating stores'
safe_test_set_roots "$layout" "config=$work/moved"
if (ensure_dirs) 2>/dev/null; then fail 'accepted changed record before startup'; fi
[[ ! -e $CONFIG_DIR && ! -e $DATA_DIR && ! -e $work/moved/run ]] || fail 'wrote after record change'
safe_test_set_roots "$layout" "config=${CONFIG_DIR%/run}"
export REAL_CORE="$CORE_EXE" FAULT CALLS="$work/calls"
CORE_EXE=$work/skew
cat >"$CORE_EXE" <<'PY'
#!/usr/bin/env python3
import os,subprocess,sys
fault=os.environ['FAULT']
step=sys.argv[2]
if step=='setting':
    with open(os.environ['CALLS'],'a') as log:
        print(sys.argv[1],file=log)
    checking=sys.argv[1]=='run-config-check'
    if checking != fault.startswith('check-'):
        os.execv(os.environ['REAL_CORE'],[os.environ['REAL_CORE'],*sys.argv[1:]])
    fault=fault.removeprefix('check-')
if step in ('start','verify'):
    with open(os.environ['CALLS'],'a') as log:
        print(step,file=log)
    if step=='start' and fault=='unseeded':
        sys.stdout.buffer.write(b'\0'.join([b'start',b'ready',*map(os.fsencode,sys.argv[3:]),b'end',b'']))
        sys.exit(0)
    if step=='start' and fault.startswith('verify-'):
        os.execv(os.environ['REAL_CORE'],[os.environ['REAL_CORE'],*sys.argv[1:]])
    fault=fault.removeprefix('verify-')
if fault=='silent': sys.exit(0)
data=subprocess.check_output([os.environ['REAL_CORE'],*sys.argv[1:]])
if step=='start':
    if fault=='removed':
        os.unlink(os.path.join(sys.argv[3],'blocked.json'))
    if fault=='moved':
        record=os.path.join(os.path.dirname(os.environ['REAL_CORE']),'safe-roots')
        os.rename(record,record+'.saved')
fields=data.split(b'\0')
if fault=='selector': fields[2]=b'private-marker'
if fault=='kind': fields[1]=b'wrong'
if fault=='config': fields[2]=b'wrong'
if fault=='step': fields[0]=b'verify' if step=='start' else b'start'
if fault=='ready': fields[1]=b'other'
if fault=='late':
    sys.stdout.buffer.write(data)
    sys.exit(3)
if fault=='short': del fields[-3]
if fault=='extra': fields.insert(-2,b'extra')
if fault=='header': fields[0]=b'other'
if fault=='changed': fields[-3]=b'other'
sys.stdout.buffer.write(b'\0'.join(fields))
PY
chmod +x "$CORE_EXE"
for FAULT in unseeded removed; do
  : >"$CALLS"
  if (ensure_dirs) 2>/dev/null; then fail "accepted $FAULT layout"; fi
  [[ $(<"$CALLS") == $'start\nverify' && ! -e $BLOCKED_FILE ]] || fail "$FAULT replay"
done
FAULT=moved
: >"$CALLS"
if (ensure_dirs) 2>/dev/null; then fail 'accepted missing record after writer exit'; fi
[[ $(<"$CALLS") == $'start\nverify' && -f $BLOCKED_FILE ]] || fail 'lost record replay'
mv "$layout/safe-roots.saved" "$layout/safe-roots"
for FAULT in {,verify-}{silent,short,extra,late,header,changed,config,step,ready}; do
  : >"$CALLS"
  if (ensure_dirs) 2>/dev/null; then fail "$FAULT startup"; fi
  expected=start
  if [[ $FAULT == verify-* ]]; then expected+=$'\nverify'; fi
  [[ $(<"$CALLS") == "$expected" ]] || fail "$FAULT call order"
done
echo 'ok - missing stores and invalid startup receipts stop without replay'
for FAULT in silent short extra late header changed; do
  if (ensure_dirs) 2>/dev/null; then fail "$FAULT init"; fi
done
for FAULT in {,check-}{silent,short,extra,late,header,changed,kind,selector}; do
  : >"$CALLS"
  if read_run_setting unused npx; then fail "$FAULT runner"; fi
  expected=run-config
  if [[ $FAULT == check-* || $FAULT == selector || $FAULT == changed ]]; then expected+=$'\nrun-config-check'; fi
  [[ $(<"$CALLS") == "$expected" ]] || fail "$FAULT setting order"
done
echo 'ok - broken replies never supply settings or authorize startup'
