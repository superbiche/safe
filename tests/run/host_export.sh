#!/usr/bin/env bash
# Unsigned export of synthetic stores only. Signing and follower integration
# stay covered by host_allow_follow.sh.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: no live stores, registries or signing keys.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/core"
work=$SAFE_TEST_ROOT/tmp
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }

exercise() (
  local mode=$1 layout v
  layout=$(safe_test_layout "$ROOT" "$work/$mode" --roots-under "$work/$mode-roots")
  set -- --no-init --version
  source "$layout/safe-run" >/dev/null
  if [[ $mode == standalone ]]; then CORE_EXE="$layout/no-core"; fi

  compare_native() {
    [[ $mode == built ]] || return 0
    local v
    { PATH=/missing "$layout/safe-core" run host-allow export --json >"$work/native" 2>"$work/diag"; read -r v; } <<<caller
    [[ $v == caller ]]
    cmp "$work/err" "$work/diag"
    jq -e '.exported|test("^[0-9]{4}-[0-9]{2}-[0-9]{2}$")' "$work/native" >/dev/null
    cmp "$1" "$work/native"
  }
  refuse() {
    local rc=0
    (cmd_host_allow_export) >"$work/out" 2>"$work/err" || rc=$?
    [[ $rc == "${1:-1}" && ! -s $work/out && -s $work/err ]] || fail "$mode export refusal ($rc)"
    if [[ $mode == built && $CORE_EXE == "$layout/safe-core" ]]; then
      rc=0
      PATH=/missing "$CORE_EXE" run --no-init host-allow export >"$work/native" 2>"$work/diag" || rc=$?
      [[ $rc == 1 && ! -s $work/native && -s $work/diag ]] || fail "native export refusal ($rc)"
    fi
  }
  cmd_host_allow_export >"$work/out" 2>"$work/err"
  compare_native "$work/out"
  jq -e '.packages=={} and .install_allowances==[] and .closure_allowances==[]' "$work/out" >/dev/null
  [[ ! -e $HOST_ALLOW_FILE && ! -e $INSTALL_KNOWN_FILE && ! -e $CONFIG_FILE ]]
  mkdir -p "$CONFIG_DIR"
  cat >"$HOST_ALLOW_FILE" <<'JSON'
{"packages":{"z":{"version":"1","sha":"sha","ecosystem":"npm","added":"2026-02-01","block_override":{"advisories":["STUB:1"],"accepted":"2026-02-01"},"legacy":1},"a":{"version":"1","reason":"old"}}}
JSON
  cat >"$INSTALL_KNOWN_FILE" <<'JSON'
{"packages":{"uv:a":{"version":"1!2.0","verdict":"GO","first_allowed":"first"},
 "npm:bad":{"version":"1.x","verdict":"GO"},
 "npm:ignored":{"version":"1","verdict":"GO","source":"custom"},
 "npm:remote":{"version":"1","verdict":"ALLOWED_VIA_FOLLOWED_INSTALL"},
 "bun:demo":{"version":"1","verdict":"GO_PENDING_CONFIRMED"},
 "py:a":{"version":"1!2.0","verdict":"WARN_TTY_OVERRIDE","first_allowed":"second"}},
 "closure_confirmed":{"npm:dep@1.2.3":{"name":"dep","version":"1.2.3","ecosystem":"npm","source":"implicit-default","advisories":["STUB-2"],"wait":true,"first_allowed":"2026-02-01T10:00:00+01:00","last_used":"2026-02-01"},"bad":7}}
JSON
  cp "$INSTALL_KNOWN_FILE" "$work/known"
  cp "$HOST_ALLOW_FILE" "$work/pins"
  { cmd_host_allow_export --json >"$work/$mode.json" 2>"$work/err"; read -r v; } <<<stdin
  [[ $v == stdin ]]
  compare_native "$work/$mode.json"
  grep -q 'skipped 1 closure confirmation' "$work/err"
  jq -e '
    .schema=="safe-host-allow-export/1" and (.exported|test("^[0-9]{4}-[0-9]{2}-[0-9]{2}$")) and
    (.packages|keys_unsorted)==["z","a"] and .packages.z.block_override.advisories==["STUB:1"] and
    (.packages.z|has("legacy")|not) and (.packages.a|has("reason")|not) and
    [.install_allowances[].ecosystem]==["npm","python","python"] and
    [.install_allowances[].allowed]==["","first","second"] and
    .closure_allowances==[{ecosystem:"npm",name:"dep",version:"1.2.3",advisories:["STUB-2"],wait:true,allowed:"2026-02-01T10:00:00+01:00"}]' "$work/$mode.json" >/dev/null
  echo '{"install":{"project_lane":false}}' >"$CONFIG_FILE"
  cmd_host_allow_export >"$work/out" 2>"$work/err"
  compare_native "$work/out"
  [[ ! -s $work/err ]]
  jq -e '.closure_allowances==[] and (.install_allowances|length)==3' "$work/out" >/dev/null
  cmp "$INSTALL_KNOWN_FILE" "$work/known"
  cmp "$HOST_ALLOW_FILE" "$work/pins"
  echo '{}' >"$CONFIG_FILE"
  for v in '{}' '{"packages":false}' '{"packages":{}} {}' '{"packages":[]}'; do
    printf '%s\n' "$v" >"$INSTALL_KNOWN_FILE"
    refuse
  done
  printf '{"packages":{}}\0' >"$INSTALL_KNOWN_FILE"
  refuse
  rm "$INSTALL_KNOWN_FILE"
  mkfifo "$INSTALL_KNOWN_FILE"
  refuse
  rm "$INSTALL_KNOWN_FILE"
  ln -s "$work/missing" "$INSTALL_KNOWN_FILE"
  refuse
  rm "$INSTALL_KNOWN_FILE"
  jq -n '{packages:([range(3000)|{key:("npm:pkg"+tostring),value:{version:"1.2.3",verdict:"GO"}}]|from_entries)}' >"$INSTALL_KNOWN_FILE"
  cmd_host_allow_export >"$work/$mode.large" 2>"$work/err"
  compare_native "$work/$mode.large"
  jq -e '(.install_allowances|length)==3000' "$work/$mode.large" >/dev/null
  echo "ok - $mode portable pins, exact installs, selected closures, bad inputs and large exports"
  if [[ $mode == standalone ]]; then exit 0; fi
  printf '%s\n' '{"packages":{},"packages":{}}' >"$INSTALL_KNOWN_FILE"
  refuse
  printf '{"packages":{},"other":"\xff"}' >"$INSTALL_KNOWN_FILE"
  refuse
  cp "$work/known" "$INSTALL_KNOWN_FILE"
  export REAL_CORE=$CORE_EXE FAULT SNAPSHOT=$INSTALL_KNOWN_FILE
  CORE_EXE="$work/skew"
  cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/env bash
set -eu
if [[ $1 != run-transfer ]]; then exec "$REAL_CORE" "$@"; fi
mapfile -d '' -t frame < <("$REAL_CORE" "$@")
case $FAULT in
  silent) exit 0 ;;
  short) printf '%s\0' host-export end; exit 0 ;;
  header) frame[0]=other ;;
  extra) frame+=(extra) ;;
  pin) frame[3]=$(jq '.packages.z.sha="wrong"' <<<"${frame[3]}") ;;
  order) frame[3]=$(jq '.packages |= (to_entries|reverse|from_entries)' <<<"${frame[3]}") ;;
  field) frame[3]=$(jq '.extra=true' <<<"${frame[3]}") ;;
  install) frame[3]=$(jq '.install_allowances=[]' <<<"${frame[3]}") ;;
  closure) frame[3]=$(jq '.closure_allowances[0].wait=false' <<<"${frame[3]}") ;;
  changed) echo '{"packages":{}}' >"$SNAPSHOT" ;;
esac
printf '%s\0' "${frame[@]}"
if [[ $FAULT == late ]]; then exit 3; fi
STUB
  chmod +x "$CORE_EXE"
  for FAULT in silent short header extra pin order field install closure late; do refuse 100; done
  FAULT=changed
  cmd_host_allow_export >"$work/out" 2>"$work/err"
  cmp "$work/built.json" "$work/out"
  jq -e '.packages=={}' "$INSTALL_KNOWN_FILE" >/dev/null
  echo 'ok - broken frames and changed documents refused, store replacement cannot mix generations within one snapshot'
)
exercise built
exercise standalone
cmp "$work/built.json" "$work/standalone.json"
cmp "$work/built.large" "$work/standalone.large"

# Both unsigned operations use the same validated output channel. The
# producer's checksum alone cannot disambiguate a document with two keys.
(
  layout=$(safe_test_layout "$ROOT" "$work/transfers" --roots-under "$work/transfer-roots")
  set -- --no-init --version
  source "$layout/safe-run" >/dev/null
  export REAL_CORE="$CORE_EXE" FAULT CALLS="$work/calls"
  CORE_EXE=$work/transfer
  cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/bash
set -eu
case $1 in
  run-transfer)
    echo transfer >>"$CALLS"
    mapfile -d '' -t fields < <("$REAL_CORE" "$@")
    case $FAULT in
      duplicate|invalid)
        if [[ $FAULT == duplicate ]]; then
          fields[3]='{"schema":"private-marker",'${fields[3]#\{}
        else
          fields[3]='{"other":"private-marker",'${fields[3]#\{}
        fi
        sum=$(printf '%s' "${fields[3]}" | sha256sum)
        fields[4]=${sum%% *} ;;
      wrong) fields[1]=sign ;;
      digest) fields[4]=bad ;;
    esac
    printf '%s\0' "${fields[@]}"
    [[ $FAULT != failed ]] ;;
  run-present)
    echo present >>"$CALLS"
    case $FAULT in
      silent) cat >/dev/null; exit 0 ;;
      short) cat >/dev/null; printf 'run-present/1\0'; exit 0 ;;
      verb|code|extra)
        cat >/dev/null
        verb=$2 code=0
        if [[ $FAULT == verb ]]; then verb=status; fi
        if [[ $FAULT == code ]]; then code=102; fi
        printf '%s\0' run-present/1 "$verb" "$code" end
        if [[ $FAULT == extra ]]; then printf 'extra\0'; fi
        exit 0 ;;
      late) "$REAL_CORE" "$@"; exit 3 ;;
    esac
    exec "$REAL_CORE" "$@" ;;
  *) exec "$REAL_CORE" "$@" ;;
esac
STUB
  chmod +x "$CORE_EXE"
  jq() { fail 'unexpected jq in unsigned transfer'; }
  for verb in export private-export; do
    for FAULT in duplicate invalid wrong digest failed silent short verb code extra late ok; do
      : >"$CALLS"
      rc=0
      { run_host_transfer "$verb" >"$work/out" 2>"$work/err" || rc=$?; read -r word; } <<<caller
      [[ $word == caller && $(sort "$CALLS") == $'present\ntransfer' ]] || fail "$verb $FAULT replay"
      if [[ $FAULT == ok ]]; then
        [[ $rc == 0 && ! -s $work/err ]]
      else
        [[ $rc == 100 && -s $work/err ]] || fail "$verb $FAULT rc=$rc"
        if grep -q private-marker "$work/err"; then fail 'leaked export'; fi
      fi
      if [[ $FAULT == ok || $FAULT == late ]]; then
        command jq -se 'length == 1' "$work/out" >/dev/null
      else
        [[ ! -s $work/out ]] || fail "$verb $FAULT published"
      fi
    done
    rc=0
    run_host_transfer "$verb" >/dev/full 2>"$work/err" || rc=$?
    [[ $rc == 1 ]] || fail "$verb full device rc=$rc"
  done
  [[ ! -e $CONFIG_FILE && ! -e $AUDIT_LOG ]]
  echo 'ok - unsigned host and private documents checked before output, no replay after receipt loss'
)
