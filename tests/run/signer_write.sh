#!/usr/bin/env bash
# Synthetic configuration edits below the operator and GPG checks. The
# existing signed follow suite covers the public add/remove lifecycle.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: all configuration files are local to the layout.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/core"
work=$SAFE_TEST_ROOT/tmp
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }

exercise() (
  local variant=$1 layout rc a b c raw key i pid
  local -a pids=()
  layout=$(safe_test_layout "$ROOT" "$work/$variant" --roots-under "$work/$variant-roots" --strict-env)
  set -- --no-init --version
  source "$layout/safe-run" >/dev/null
  [[ $CONFIG_FILE == "$SAFE_TEST_ROOT"/*/config.json ]]
  if [[ $variant == standalone ]]; then CORE_EXE=$layout/missing; fi
  printf -v a '%040X' 10
  printf -v b '%064X' 11
  printf -v c '%040X' 12
  mkdir -p "$CONFIG_DIR"
  mkfifo "$CONFIG_FILE"
  if [[ $variant == built ]]; then
    for cmd in safe safe-audit; do
      timeout 10 "$layout/$cmd" --help >"$work/out"
      [[ -s $work/out ]]
    done
    timeout 10 "$layout/safe-run" --no-init host-allow follow --from "$work/absent" >"$work/out" 2>&1
    grep -q 'nothing to do' "$work/out"
    for action in add remove; do
      rc=0
      timeout 10 "$layout/safe-run" host-allow follow-signer "$action" "$a" </dev/null >"$work/out" 2>"$work/err" || rc=$?
      [[ $rc == 102 && ! -s $work/out && ! -e $CONFIG_FILE.lock ]] || fail "operator order $action rc=$rc"
    done
    echo 'ok - entry points do not wait on a FIFO and the operator check precedes writes'
  fi
  if write_follow_signer remove "$a" 2>/dev/null; then fail 'accepted FIFO'; fi
  [[ -p $CONFIG_FILE ]]
  rm "$CONFIG_FILE"
  write_follow_signer remove "$a"
  jq -e '.=={follow:{signers:[]}}' "$CONFIG_FILE" >/dev/null
  rm "$CONFIG_FILE"
  write_follow_signer add "$a"
  [[ $(stat -c %a "$CONFIG_FILE") == 600 ]]
  jq -e --arg a "$a" '.=={follow:{signers:[$a]}}' "$CONFIG_FILE" >/dev/null

  raw="{\"n\":9007199254740993,\"runners\":{\"npx_real\":\"saved\"},\"follow\":{\"auto_export\":false,\"signers\":[\"${c,,}\",\"$a\",\"$c\",\"${a,,}\"]}}"
  printf '%s\n' "$raw" >"$work/target"
  ln -sfT "$work/target" "$CONFIG_FILE"
  write_follow_signer remove "$a"
  [[ ! -L $CONFIG_FILE && $(<"$work/target") == "$raw" ]]
  jq -e --arg c "$c" '.follow.signers==[$c,$c]' "$CONFIG_FILE" >/dev/null
  {
    write_follow_signer add "$b"
    write_follow_signer add "$b"
    read -r line
    [[ $line == untouched ]]
  } <<<untouched
  jq -e --arg b "$b" --arg c "$c" '.follow.signers==([$b,$c]|sort) and .follow.auto_export==false and .runners.npx_real=="saved"' "$CONFIG_FILE" >/dev/null
  grep -q '9007199254740993' "$CONFIG_FILE"
  jq -Sc . "$CONFIG_FILE" >"$work/$variant.cfg"

  reject() {
    local rc=0
    cp "$CONFIG_FILE" "$work/before"
    write_follow_signer "$1" "$a" >"$work/out" 2>"$work/err" || rc=$?
    [[ $rc == "$2" && ! -s $work/out ]] || fail "$variant $1 got $rc expected $2"
    cmp "$CONFIG_FILE" "$work/before"
    [[ -z $(find "$CONFIG_DIR" -name '.signer.*' -print -quit) ]]
  }
  (
    local link_work config_fd link_config_changed=0
    _link_begin
    flock() { command flock -n "${!#}"; }
    reject add 1
    reject remove 1
    grep -q 'writer is busy' "$work/err"
  )
  rm "$CONFIG_FILE.lock"
  ln -s "$work/missing" "$CONFIG_FILE.lock"
  reject remove 1
  [[ ! -e $work/missing ]]
  rm "$CONFIG_FILE.lock"
  printf '{}\0{"lost":true}' >"$CONFIG_FILE"
  reject add 1
  reject remove 1
  for raw in '' null '[]' '{} {}' '{"follow":false}' '{"follow":{"signers":[null]}}' '{"follow":{"signers":["bad"]}}'; do
    printf '%s' "$raw" >"$CONFIG_FILE"
    reject add 1
    reject remove 1
  done
  if [[ $variant == built ]]; then
    printf '{"follow":{"signers":[],"sign\\u0065rs":[]}}' >"$CONFIG_FILE"
    reject add 1
    printf '{"other":"\377"}' >"$CONFIG_FILE"
    reject remove 1
  fi
  rm "$CONFIG_FILE"
  ln -s "$work/missing" "$CONFIG_FILE"
  if write_follow_signer add "$a" 2>/dev/null; then fail 'accepted broken link'; fi
  [[ -L $CONFIG_FILE && ! -e $work/missing ]]
  rm "$CONFIG_FILE"
  echo "ok - $variant ordered removal, first publication, malformed input and link lock"

  # A real link writer and both signer paths serialize on one lock.
  printf '{"follow":{"signers":["%s"]},"extra":7}\n' "$c" >"$CONFIG_FILE"
  (
    local link_work config_fd link_config_changed=0
    _link_begin
    _prepare_runner_edit save npx /test.original && _publish_runner_edit
  ) &
  pids+=("$!")
  for i in {1..8}; do
    printf -v key '%040X' "$i"
    (
      if (( i % 2 )); then CORE_EXE=$layout/missing; fi
      write_follow_signer add "$key"
    ) &
    pids+=("$!")
  done
  write_follow_signer remove "$c" &
  pids+=("$!")
  for pid in "${pids[@]}"; do wait "$pid" || fail "$variant concurrent writer"; done
  jq -e --arg c "$c" '.extra==7 and .runners.npx_real=="/test.original" and
    (.follow.signers | length==8 and index($c)==null and .==unique)' "$CONFIG_FILE" >/dev/null
  [[ -z $(find "$CONFIG_DIR" -name '.signer.*' -print -quit) ]]
  echo "ok - $variant concurrent link, additions and removal"

  if [[ $variant != built ]]; then return 0; fi
  export REAL_CORE=$CORE_EXE FAULT LIVE_FILE=$CONFIG_FILE
  CORE_EXE=$work/skew
  cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/env bash
set -eu
[[ $1 == run-config && $2 == signer-edit ]] || exit 2
case $FAULT in
  silent) cat >/dev/null; exit 0 ;;
  late) "$REAL_CORE" "$@"; exit 3 ;;
  changed) "$REAL_CORE" "$@"; echo '{"peer":true}' >"$LIVE_FILE"; exit 0 ;;
  extra) printf 'extra\0' ;;
esac
mapfile -d '' -t frame < <("$REAL_CORE" "$@")
case $FAULT in
  header) frame[0]=other ;;
  action) frame[1]=remove ;;
  key) frame[2]=other ;;
  nul) printf '\0{}' >>"$3/candidate" ;;
  missing) rm "$3/candidate" ;;
  link) ln -sfT "$3/snapshot" "$3/candidate" ;;
  unrelated) jq '.extra=9' "$3/candidate" >"$3/tmp"; mv "$3/tmp" "$3/candidate" ;;
esac
printf '%s\0' "${frame[@]}"
STUB
  chmod +x "$CORE_EXE"
  for FAULT in silent late extra header action key nul missing link unrelated; do
    reject add 100
    grep -q 'dispatcher unusable' "$work/err"
  done
  FAULT=changed
  for i in present absent; do
    if [[ $i == absent ]]; then rm "$CONFIG_FILE"; fi
    rc=0
    write_follow_signer add "$a" 2>"$work/err" || rc=$?
    [[ $rc == 1 && $(<"$CONFIG_FILE") == '{"peer":true}' ]] || fail "$i snapshot"
  done
  echo 'ok - unconfirmed, unrelated or stale proposals never replace the configuration'
)

exercise built
exercise standalone
cmp "$work/built.cfg" "$work/standalone.cfg"
