#!/usr/bin/env bash
# Exercise only synthetic sandbox usage records in private layouts.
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
  local mode=$1 layout pid file v rc i
  local -a pids=()
  layout=$(safe_test_layout "$ROOT" "$work/$mode" --roots-under "$work/$mode-roots")
  set -- --no-init --version
  source "$layout/safe-run" >/dev/null
  if [[ $mode == standalone ]]; then CORE_EXE="$layout/no-core"; fi
  date() { if [[ $1 == -I ]]; then echo 2026-03-01; else command date "$@"; fi; }
  file=$SANDBOX_KNOWN_FILE
  if in_sandbox_known pkg; then fail 'absent store was a hit'; fi
  [[ ! -e $file && ! -e $file.lock ]] || fail 'seeded on read'
  ensure_dirs
  refuse() {
    local rc=0
    ( "$@" ) >"$work/out" 2>"$work/err" || rc=$?
    [[ $rc == 100 && ! -s $work/out && $(wc -l <"$work/err") == 1 ]] || fail "$mode $1 returned $rc"
    grep -q 'cannot use sandbox-known' "$work/err"
    if [[ -f $file ]]; then cmp "$file" "$work/saved"; fi
    if compgen -G "$CONFIG_DIR/.sandbox-known.*" >/dev/null; then fail 'staging leak'; fi
  }
  printf '%s\n' '{"extra":4,"packages":{"Other":{"count":5},"nil":null,"off":false,"end":{"old":7}}}' >"$file"
  for v in nil off other unknown; do
    if in_sandbox_known "$v"; then fail "unexpected hit: $v"; fi
  done
  in_sandbox_known Other
  in_sandbox_known end
  { mark_sandbox_known end $'--a b\n' refresh; read -r v; } <<<stdin
  [[ $v == stdin && $(stat -c %a "$file") == 600 ]]
  mark_sandbox_known '@org/item' ''
  mark_sandbox_known '@org/item' 1.2.3 refresh
  jq -e '.extra == 4 and .packages.Other == {count:5} and
    .packages["end"] == {last_version:"--a b\n",last_used:"2026-03-01",times_used:1} and
    .packages["@org/item"] == {last_version:"1.2.3",last_used:"2026-03-01",times_used:2}' "$file" >/dev/null
  jq -Sc . "$file" >"$work/$mode.json"
  cp "$file" "$work/saved"
  refuse mark_sandbox_known missing 2 refresh
  # A failed refresh must not announce or launch a container.
  (
    RUNNER_KIND=npm
    PKG_NAME=end
    PKG_VERSION=1.0.0
    PKG_VERSION_USER_SPECIFIED=1
    run_sandbox() { fail 'sandbox started'; }
    ln -s "$work/missing" "$file.lock.test"
    mv -fT "$file.lock.test" "$file.lock"
    refuse dispatch_run
    if grep -q 'running .* in Podman' "$work/err"; then fail 'announced Podman'; fi
    rm "$file.lock"
  )
  for i in {1..10}; do
    (if (( i % 2 )); then CORE_EXE="$layout/no-core"; fi
      mark_sandbox_known end v refresh && mark_sandbox_known "pkg$i" "$i") &
    pids+=("$!")
  done
  for pid in "${pids[@]}"; do wait "$pid" || fail 'concurrent update'; done
  jq -e '(.packages|length)==15 and .packages["end"].times_used==11' "$file" >/dev/null
  for v in '{' '{}' '{"packages":[]} ' '{"packages":{}} {}' '{"packages":{"pkg":"legacy"}}'; do
    printf '%s\n' "$v" >"$file"
    cp "$file" "$work/saved"
    refuse in_sandbox_known pkg
    refuse mark_sandbox_known pkg v
  done
  for v in -1 1.5 '"3"' 9007199254740991; do
    printf '{"packages":{"pkg":{"times_used":%s}}}\n' "$v" >"$file"
    cp "$file" "$work/saved"
    refuse mark_sandbox_known pkg v
  done
  rm "$file"
  mkfifo "$file"
  refuse in_sandbox_known pkg
  refuse mark_sandbox_known pkg v
  rm "$file"
  printf '{"packages":{"pkg":{}}}\n' >"$work/$mode.real"
  ln -s "$work/$mode.real" "$file"
  in_sandbox_known pkg
  mark_sandbox_known pkg v refresh
  [[ ! -L $file ]] && jq -e '.packages.pkg=={}' "$work/$mode.real" >/dev/null
  echo "ok - $mode sandbox use, mixed writers, invalid stores and read-only misses"
  if [[ $mode == standalone ]]; then exit 0; fi
  printf '{"packages":{"pkg":{},"pkg":{}}}\n' >"$file"
  cp "$file" "$work/saved"
  refuse in_sandbox_known pkg
  refuse mark_sandbox_known pkg v
  export REAL_CORE=$CORE_EXE FAULT
  CORE_EXE="$work/skew"
  cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/env bash
if [[ $4 == lookup ]]; then
  cat >/dev/null
  case $FAULT in
    silent) exit 0 ;;
    extra) printf '%s\0' lookup pkg true extra end ;;
    wrong) printf '%s\0' lookup other true end ;;
    late) printf '%s\0' lookup pkg true end; exit 3 ;;
  esac
else
  "$REAL_CORE" "$@" >"$3/frame" || exit 3
  case $FAULT in
    silent) exit 0 ;;
    extra) printf '%s\0' extra ;;
    wrong) printf '%s\0' remember other prepared end; exit 0 ;;
    edit) echo '{"packages":{"unrelated":{}}}' >"$3/candidate" ;;
  esac
  cat "$3/frame"
  if [[ $FAULT == late ]]; then exit 3; fi
fi
STUB
  chmod +x "$CORE_EXE"
  echo '{"packages":{}}' >"$file"
  cp "$file" "$work/saved"
  for FAULT in silent extra wrong late; do
    refuse in_sandbox_known pkg
    refuse mark_sandbox_known pkg 1
  done
  FAULT=edit
  refuse mark_sandbox_known pkg 1
  echo 'ok - broken lookup and edit replies cannot publish a sandbox entry'
)
exercise built
exercise standalone
cmp "$work/built.json" "$work/standalone.json"
