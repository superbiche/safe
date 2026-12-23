#!/usr/bin/env bash
# SAFE_TEST_ISOLATION_MARKER: no local checkout, keyring or user records.
set -euo pipefail
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/core"
work=$SAFE_TEST_ROOT/tmp
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }

exercise() (
  local variant=$1 layout file status cfg path replay_json valid data line note pin bad rc
  layout=$(safe_test_layout "$ROOT" "$work/$variant" --roots-under "$work/$variant-roots" --strict-env)
  BASH_ARGV0="$layout/./safe"
  source "$layout/safe" --help >/dev/null
  [[ $CORE_EXE == "$layout/safe-core" && -x $CORE_EXE && $SAFE_ROOT_CONFIG == "$work/"* ]] || fail 'wrong layout'
  if [[ $variant == standalone ]]; then CORE_EXE=$layout/missing; fi
  RELEASE_FOLLOW_DRY_RUN=1
  file=$SAFE_ROOT_CONFIG/release-follow.json
  status=$SAFE_ROOT_CONFIG/release-follow-status.json
  cfg=$SAFE_ROOT_RUN_CONFIG/config.json
  path="$work/$variant checkout & é"
  mkdir -p "$path" "$SAFE_ROOT_RUN_CONFIG"
  reject_record() {
    local rc=0 prior=absent
    if [[ -f $status ]]; then prior=$(sha256sum "$status"); fi
    release_follow_record "$1" replay_json >"$work/out" 2>"$work/err" || rc=$?
    if [[ $prior == absent ]]; then [[ ! -e $status ]] || fail 'dry run wrote status'
    else [[ $(sha256sum "$status") == "$prior" ]] || fail 'dry run changed status'; fi
    [[ $rc == 1 && ! -s $work/out ]] && grep -q 'operator override:' "$work/err" || fail "record refusal rc=$rc"
  }
  reject_record ''
  release_follow_record "$path" replay_json
  [[ $replay_json == '["--all"]' && ! -e $file && $RELEASE_FOLLOW_CHECKOUT == "$path" ]]
  valid=$(jq -cn --arg p "$path" '{schema:"safe-release-follow/1",checkout:$p,install_flags:["--run","--audit","--run","--with-completions"]}')
  printf '%s\n' "$valid" >"$file"
  {
    release_follow_record '' replay_json
    [[ $RELEASE_FOLLOW_CHECKOUT == "$path" && ${RELEASE_FOLLOW_INSTALL_FLAGS[*]} == '--run --audit --run --with-completions' ]]
    [[ $replay_json == '["--run","--audit","--run","--with-completions"]' ]]
    read -r line
    [[ $line == untouched ]]
  } <<<untouched
  printf '%s\n' '{"checkout":"relative","install_flags":["--no-wrappers"]}' >"$file"
  reject_record ''
  release_follow_record "$path" replay_json
  [[ $replay_json == '["--no-wrappers"]' && $RELEASE_FOLLOW_CHECKOUT == "$path" ]]
  for bad in '' "$valid$valid" '[]' 'null' '{}' '{"install_flags":[]}' '{"install_flags":[1]}' \
    '{"install_flags":["--run","--bin-dir"]}' '{"install_flags":["--run\n"]}' '{"schema":"other","install_flags":["--all"]}'; do
    printf '%s' "$bad" >"$file"
    reject_record "$path"
  done
  printf '%s\0' "$valid" >"$file"; reject_record ''
  rm "$file"; ln -s "$path" "$file"; reject_record "$path"
  rm "$file"; mkfifo "$file"; reject_record "$path"; rm "$file"
  local long_pin
  printf -v long_pin '%064X' 11
  printf -v pin '%040X' 10
  printf '{"follow":{"signers":["%s","%s","%s"]}}\n' "$pin" "${pin,,}" "${long_pin,,}" >"$cfg"
  {
    release_follow_load_signers "$cfg"
    read -r line
    [[ $line == untouched && $RELEASE_FOLLOW_SIGNERS == "[\"$long_pin\",\"$pin\"]" ]]
  } <<<untouched
  printf '{"follow":{"signers":["%s\\n"]}}\n' "$pin" >"$cfg"
  if release_follow_load_signers "$cfg"; then fail 'trailing newline in signer'; fi
  printf '{}\n{}\n' >"$cfg"
  if release_follow_load_signers "$cfg"; then fail 'multiple signer documents'; fi
  [[ $RELEASE_FOLLOW_SIGNERS == '[]' ]]
  echo "ok - $variant record, explicit checkout, ordered flags, signers and invalid inputs"

  local clock=1772323200 age want
  date() {
    case "$*" in
      '-u +%s') printf '%s\n' "$clock" ;;
      '-u +%Y-%m-%dT%H:%M:%SZ') printf '2026-03-01T00:00:00Z\n' ;;
      *) command date "$@" ;;
    esac
  }
  RELEASE_FOLLOW_STATUS_INSTALLED_BEFORE=1.2.3
  RELEASE_FOLLOW_STATUS_CANDIDATE=
  release_follow_status data line note
  [[ $data == '{}' && $line == 'release follow: never run' && -z $note ]]
  release_follow_status_write nothing-newer
  [[ $(stat -c %a "$status") == 600 ]]
  jq -e '.candidate==null and .verdict=="nothing-newer" and .installed_before=="1.2.3"' "$status" >/dev/null
  cp "$status" "$work/$variant.status"
  for age in '-1:0s' '59:59s' '60:1m' '3600:1h' '86400:1d' '259200:3d' '259201:3d'; do
    clock=$((1772323200 + ${age%:*}))
    want="release follow: nothing-newer ${age#*:} ago"
    release_follow_status data line note
    [[ $line == "$want" ]] || fail "$age: $line"
    if (( clock > 1772323200+259200 )); then [[ $note == *stale* ]]; else [[ -z $note ]]; fi
  done
  RELEASE_FOLLOW_STATUS_CANDIDATE=v1.2.4
  release_follow_status_write refused
  release_follow_status data line note
  [[ $note == *refused* && $line == 'release follow: refused 3d ago' ]]
  jq -e '.candidate=="v1.2.4"' "$status" >/dev/null
  local saved
  saved=$(cat "$status")
  for bad in "$saved$saved" 'null' "${saved/2026-03-01/2026-02-29}" "${saved/refused/unknown}" "${saved/installed_before/Installed_before}"; do
    printf '%s' "$bad" >"$status"
    release_follow_status data line note
    [[ $data == '{}' && $line == 'release follow: never run' && -z $note ]] || fail 'malformed status'
  done
  rm "$status"; mkdir "$status"
  if release_follow_status_write installed; then fail 'directory publication'; fi
  [[ -z $(ls -A "$status") ]]; rmdir "$status"
  for kind in link fifo; do
    if [[ $kind == link ]]; then ln -s "$work/$variant.status" "$status"; else mkfifo "$status"; fi
    release_follow_status data line note
    [[ $data == '{}' ]]
    if release_follow_status_write installed; then fail "wrote $kind"; fi
    rm "$status"
  done
  echo "ok - $variant exact time boundaries, refusal precedence and private atomic publication"
  [[ $variant == built ]] || return 0
  printf '{"install_flags":["--all"],"install\\u005fflags":["--run"]}' >"$file"; reject_record "$path"
  printf '{"install_flags":["--all"],"x":"\377"}' >"$file"; reject_record "$path"
  printf '{"follow":{"signers":[],"sign\\u0065rs":[]}}' >"$cfg"
  if release_follow_load_signers "$cfg"; then fail 'duplicate signer property'; fi
  printf '{"extra":"\377"}' >"$cfg"
  if release_follow_load_signers "$cfg"; then fail 'invalid UTF-8 signer configuration'; fi
  # The complete status, including a large extension, must reach doctor
  # without being turned into an argument.
  printf '%s,"extra":"%0160000d"}\n' "${saved%?}" 0 >"$status"
  "$layout/safe" doctor --json >"$work/doctor"
  jq -e '.environment.release_follow | (.last_pass.extra|length)==160000 and (.warning|contains("refused"))' "$work/doctor" >/dev/null
  printf '%s\n' "$valid" >"$file"
  printf '{}\n' >"$cfg"
  # Exercise the installer's actual union, including the independent jq check.
  local BIN_DIR=$layout
  source <(sed -n '/^release_follow_union_install_flags_json() {/,/^}/p' "$ROOT/install.sh")
  [[ $(release_follow_union_install_flags_json '["--no-wrappers"]' '["--wrappers","--review-timer"]') == '["--all","--review-timer"]' ]]
  export REAL_CORE=$CORE_EXE FAULT RECORD=$file
  BIN_DIR=$work/skew
  mkdir "$BIN_DIR"
  CORE_EXE=$BIN_DIR/safe-core
  cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/env bash
set -eu
case $FAULT in
  silent) cat >/dev/null; exit 0 ;;
  late) "$REAL_CORE" "$@"; exit 3 ;;
  short) cat >/dev/null; printf '%s\0' "$2" end; exit 0 ;;
  change) printf '{"checkout":"/other","install_flags":["--all"]}\n' >"$RECORD"; exec "$REAL_CORE" "$@" ;;
esac
mapfile -d '' -t frame < <("$REAL_CORE" "$@")
case $FAULT in
  header) frame[0]=other ;;
  body) frame[1]=other ;;
  last) frame[-2]=other ;;
  extra) frame+=(other) ;;
esac
printf '%s\0' "${frame[@]}"
STUB
  chmod +x "$CORE_EXE"
  FAULT=change
  release_follow_record '' replay_json
  [[ $RELEASE_FOLLOW_CHECKOUT == "$path" && $replay_json == '["--run","--audit","--run","--with-completions"]' ]]
  printf '%s\n' "$valid" >"$file"
  printf '{"follow":{"signers":["%s"]}}\n' "$pin" >"$cfg"
  RECORD=$cfg release_follow_load_signers "$cfg"
  [[ $RELEASE_FOLLOW_SIGNERS == "[\"$pin\"]" && $(<"$cfg") == *'/other'* ]]
  cp "$status" "$work/ref"
  for FAULT in silent late short header body last extra; do
    if release_follow_union_install_flags_json '["--run"]' '[]' >"$work/out"; then fail "union $FAULT"; fi
    [[ ! -s $work/out ]]
    reject_record ''
    grep -q 'parser unusable' "$work/err"
    rc=0
    (release_follow_load_signers "$cfg") 2>"$work/err" || rc=$?
    [[ $rc == 1 ]] && grep -q 'signer parser unusable' "$work/err" || fail "signers $FAULT"
    if release_follow_status_write installed; then fail "published $FAULT"; fi
    cmp "$status" "$work/ref"
    release_follow_status data line note
    [[ $line == 'release follow: status unavailable' && $data == '{}' && $note == *'rerun install.sh'* ]] || fail "report $FAULT"
  done
  echo 'ok - one record snapshot, full doctor output, and broken replies cannot select flags, signers or status'
)
exercise built
exercise standalone
cmp "$work/built.status" "$work/standalone.status"
