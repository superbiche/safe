#!/usr/bin/env bash
# Offline fetch diagnostics. release_follow.sh also exercises real Git.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: no local tags, installs or keyrings.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/core"
work=$SAFE_TEST_ROOT/tmp
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }

exercise() (
  local variant=$1 layout stage origin rc status contents quoted
  layout=$(safe_test_layout "$ROOT" "$work/$variant" --roots-under "$work/$variant-roots" --strict-env)
  BASH_ARGV0="$layout/./safe"
  source "$layout/safe" --help >/dev/null
  [[ $CORE_EXE == "$layout/safe-core" && -x $CORE_EXE && $SAFE_ROOT_CONFIG == "$work/"* ]] || fail 'wrong layout'
  if [[ $variant == standalone ]]; then CORE_EXE=$layout/missing; fi
  stage="$work/$variant-stage"
  mkdir "$stage"
  RELEASE_FOLLOW_DRY_RUN=1
  RELEASE_FOLLOW_AUDIT_DIR=$stage
  RELEASE_FOLLOW_AUDIT_LOG=$stage/audit.log
  RELEASE_FOLLOW_HOME=$SAFE_ROOT_HOME
  RELEASE_FOLLOW_CHECKOUT="$stage/release checkout"
  printf -v quoted '%q' "$RELEASE_FOLLOW_CHECKOUT"
  RELEASE_FOLLOW_GIT_PATH=/usr/bin/git
  RELEASE_FOLLOW_TIMEOUT_PATH=$stage/timeout
  origin='https://user@example.invalid/path?private-marker#suffix'
  status=$SAFE_ROOT_CONFIG/release-follow-status.json
  export FETCH_ENV_MARKER=outside
  printf '%s\n' "$RELEASE_FOLLOW_HOME" >"$stage/home"
  cat >"$stage/timeout" <<'STUB'
#!/usr/bin/env bash
set -eu
dir=${0%/*}
[[ $HOME == "$(<"$dir/home")" && $PATH == /usr/bin:/bin && $LC_ALL == C && ! -v FETCH_ENV_MARKER &&
   $GIT_CONFIG_NOSYSTEM == 1 && $GIT_CONFIG_GLOBAL == /dev/null && $GIT_CONFIG_SYSTEM == /dev/null &&
   $GIT_OPTIONAL_LOCKS == 0 && $GIT_NO_REPLACE_OBJECTS == 1 && $GIT_TERMINAL_PROMPT == 0 ]]
[[ $# == 10 && $1 == --foreground && $2 == 30 && $3 == /usr/bin/git && $4 == -C &&
   $5 == "$dir/release checkout" && ${*:6:3} == 'fetch --tags --no-write-fetch-head' &&
   $9 == "$(<"$dir/origin")" && ${10} == 'refs/tags/*:refs/tags/*' ]]
cat "$dir/transcript" >&2
: >"$dir/checked"
exit "$(<"$dir/rc")"
STUB
  chmod +x "$stage/timeout"
  fetch_fixture() {
    local result=0
    rm -f -- "$stage/checked"
    printf '%s\n' "$origin" >"$stage/origin"
    printf '%s\n' "$fetch_status" >"$stage/rc"
    release_follow_fetch "$origin" || result=$?
    # A fixture assertion failure must not look like a transport error.
    [[ -f $stage/checked ]] || return 88
    return "$result"
  }
  refuse() {
    rc=0
    fetch_fixture >"$stage/out" 2>"$stage/err" || rc=$?
    [[ $rc == 1 && ! -s $stage/out ]] || fail "$variant unexpected fetch status $rc"
    contents=$(cat "$stage/err")
    [[ $contents == *"$1"* && $contents == *'operator override:'* &&
       $contents != *private-marker* && $contents != *example.invalid* ]] || fail "$variant wrong or unsafe repair"
  }
  printf 'remote: [rejected] private-marker\n ! [rejected] v1.2.3 -> v1.2.3\n' >"$stage/transcript"
  local fetch_status=0 line
  {
    fetch_fixture >"$stage/out" 2>"$stage/err"
    read -r line
    [[ $line == untouched && ! -s $stage/out && ! -s $stage/err ]] || fail 'success affected by output'
  } <<<untouched
  fetch_status=1
  refuse "origin tag update rejected for v1.2.3; repair with git -C $quoted tag -d v1.2.3"
  awk 'BEGIN {for (i=0;i<20000;i++) print " ! [rejected] v1.2." i " -> v1.2." i}' >"$stage/transcript"
  refuse 'origin tag update rejected for v1.2.0;'
  printf '%0160000d\377\n ! [rejected]\t v01.2.3\r\n' 0 >"$stage/transcript"
  refuse 'origin tag update rejected for v01.2.3'
  printf ' ! [rejected] private-marker\n ! [rejected] v2.0.0\n' >"$stage/transcript"
  refuse "origin tag update was rejected; repair with git -C $quoted fetch --tags --force"
  printf ' ! [rejected] v1.\0002.3' >"$stage/transcript"
  refuse 'cannot read Git fetch result'
  fetch_status=0
  refuse 'cannot read Git fetch result'
  fetch_status=124
  printf 'remote: ! [rejected] v9.9.9\nprivate-marker\n' >"$stage/transcript"
  refuse 'transport failure fetching origin; origin must be fetchable'
  origin=/missing/repo.git
  refuse 'transport failure fetching origin /missing/repo.git;'
  [[ ! -e $status && ! -e $RELEASE_FOLLOW_AUDIT_LOG ]] || fail 'dry run wrote state'
  RELEASE_FOLLOW_DRY_RUN=0
  for origin in 'https://user@example.invalid/private-marker' 'ssh://example.invalid/path?private-marker' \
    'git@example.invalid:private-marker.git' '//example.invalid/private-marker' '/tmp/private-marker#suffix'; do
    refuse 'transport failure fetching origin; origin must be fetchable'
  done
  jq -e '.verdict == "refused"' "$status" >/dev/null || fail 'refusal not recorded'
  [[ $(grep -c 'RELEASE_FOLLOW_REFUSED reason=transport failure' "$RELEASE_FOLLOW_AUDIT_LOG") == 5 ]] || fail 'wrong audit count'
  if grep -Eq 'private-marker|example.invalid' "$RELEASE_FOLLOW_AUDIT_LOG"; then fail 'origin or remote text in log'; fi
  echo "ok - $variant first rejection, transport privacy, timeout, NUL, status, audit and dry run"
  [[ $variant == built ]] || return 0
  RELEASE_FOLLOW_DRY_RUN=1
  export REAL_CORE=$CORE_EXE FAULT
  CORE_EXE=$stage/skew
  cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/env bash
set -eu
if [[ $1 != release-state || $2 != fetch ]]; then exec "$REAL_CORE" "$@"; fi
[[ $# == 2 ]] || exit 2
case $FAULT in
  silent) cat >/dev/null; exit 0 ;;
  failed) cat >/dev/null; exit 1 ;;
  late) "$REAL_CORE" "$@"; exit 3 ;;
  short) printf 'fetch\0end\0'; exit 0 ;;
esac
mapfile -d '' -t frame < <("$REAL_CORE" "$@")
case $FAULT in
  header) frame[0]=other ;;
  redirect) frame[1]='private-marker' ;;
  footer) frame[2]=other ;;
  extra) frame+=(extra) ;;
esac
printf '%s\0' "${frame[@]}"
STUB
  chmod +x "$CORE_EXE"
  for FAULT in silent failed late short header redirect footer extra; do
    refuse 'safe-core release fetch parser unusable'
  done
  echo 'ok - broken replies never supply a repair command'
)
exercise built
exercise standalone
