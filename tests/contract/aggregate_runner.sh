#!/usr/bin/env bash
# The aggregate runner itself (tests/run-all.sh), on a scratch tree whose suites are stand-ins: several suites that fail at once are
# each reported and fail the run, and a run that cannot give a result (no room, another aggregate running) starts nothing.
set -uo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PASS_COUNT=0; FAIL_COUNT=0
pass() { PASS_COUNT=$((PASS_COUNT + 1)); printf 'ok - %s\n' "$1"; }
fail() { FAIL_COUNT=$((FAIL_COUNT + 1)); printf 'not ok - %s\n' "$1"; }

W="$SAFE_TEST_ROOT/runner"; TREE="$W/tree"; STARTED="$W/started"
mkdir -p "$TREE/tests/lib" "$TREE/share" "$TREE/bin" "$W/tmp"
# the isolation reads the names the gate holds from these two
cp "$ROOT/share/env.list" "$TREE/share/env.list"
cp "$ROOT/bin/safe" "$TREE/bin/safe"
cp "$ROOT/tests/run-all.sh" "$TREE/tests/run-all.sh"
cp "$ROOT/tests/lib/test-isolation.sh" "$TREE/tests/lib/test-isolation.sh"
suites="$(sed -n '/^SUITES=(/,/^)/p' "$ROOT/tests/run-all.sh" | sed -n 's#^  \(tests/[a-zA-Z0-9_/.-]*\.sh\).*#\1#p')"
[[ "$(wc -l <<<"$suites")" -gt 50 ]] || { fail "the suites of the runner were not read"; exit 1; }
# A stand-in says it ran, then ends as the file named after it says; the install suite also accounts for its share of two cases.
while IFS= read -r suite; do
  mkdir -p "$TREE/${suite%/*}"
  cat > "$TREE/$suite" <<'STUB'
#!/usr/bin/env bash
name="$(basename "$(dirname "$0")")_$(basename "$0" .sh)"
printf '%s %s\n' "$name" "${2:-}" >> "$SAFE_TEST_STUB_STARTED"
if [[ "$name" == install_run && "${1:-}" == --shard ]]; then
  printf '# install-total 2\n# install-case case_%s\n' "${2%%/*}"
fi
[[ ! -e "$SAFE_TEST_STUB_ENDS/$name" ]] || { how="$(cat "$SAFE_TEST_STUB_ENDS/$name")"; [[ "$how" != kill ]] || kill -KILL "$$"; echo "stub failure"; exit "$how"; }
echo "1 passed, 0 failed"
STUB
done <<<"$suites"

aggregate() { # <directory of the ends> [VAR=value...] -> RC, $W/out, $W/err; the outer suite's isolation is not handed on
  local ends="$1"; shift
  : > "$STARTED"
  env -u SAFE_TEST_ROOT -u SAFE_TEST_MANAGER_MASKED -u SAFE_TEST_DEV_ROOTS_STAMP -u SAFE_TEST_DEV_ROOTS_STAMP_OWNER -u SAFE_TEST_PARENT_TMPDIR \
    TMPDIR="$W/tmp" SAFE_TEST_DRIFT_BIN=/usr/bin/false SAFE_TEST_JOBS=4 SAFE_TEST_INSTALL_SHARDS=2 SAFE_TEST_SCRATCH_GIB=0 SAFE_TEST_AGGREGATE_LOCK="$W/lock" \
    SAFE_TEST_STUB_STARTED="$STARTED" SAFE_TEST_STUB_ENDS="$ends" "$@" bash "$TREE/tests/run-all.sh" > "$W/out" 2> "$W/err"
  RC=$?
}
total=$(( $(wc -l <<<"$suites") + 1 ))   # the install suite runs as two partitions
seen() { printf 'rc=%s started=%s err=%s out=%s' "$RC" "$(wc -l < "$STARTED")" "$(cat "$W/err")" "$(grep -v '^ok ' "$W/out")"; }

mkdir -p "$W/none"
aggregate "$W/none"
if [[ "$RC" == 0 && "$(wc -l < "$STARTED")" == "$total" ]] && grep -qx "run-all: all $total suites passed" "$W/out"; then
  pass "every suite runs once, and a run with no failure passes"
else fail "a run with no failure: $(seen)"; fi

# Four jobs, and the first four suites to start all fail, each its own way; one more fails at the very end.
mkdir -p "$W/several"; i=0
while IFS= read -r suite; do
  name="$(basename "$(dirname "$suite")")_$(basename "$suite" .sh)"
  case "$i" in 0) echo 1 ;; 1) echo 104 ;; 2) echo 143 ;; 3) echo kill ;; *) false ;; esac > "$W/end" && cp "$W/end" "$W/several/$name"
  i=$((i + 1)); last="$name"
done <<<"$suites"
echo 7 > "$W/several/$last"
aggregate "$W/several"
if [[ "$RC" == 1 && "$(wc -l < "$STARTED")" == "$total" && "$(grep -c '^FAIL ' "$W/out")" == 5 ]] \
    && grep -q ' rc=1 ' "$W/out" && grep -q ' rc=104 ' "$W/out" && grep -q ' rc=143 ' "$W/out" && grep -q ' rc=137 ' "$W/out" && grep -q ' rc=7 ' "$W/out" \
    && grep -q "^run-all: 5 of $total suites FAILED" "$W/err"; then
  pass "suites that fail at once are each reported with their own status, the others still run, and the run fails"
else fail "several failures at once: $(seen)"; fi

mkdir -p "$W/shard"; echo 3 > "$W/shard/install_run"
aggregate "$W/shard"
if [[ "$RC" == 1 && "$(grep -c '^FAIL tests/install/run.sh#' "$W/out")" == 2 ]]; then pass "a failure of each install partition is reported"
else fail "failed partitions: $(seen)"; fi

refused() { [[ "$RC" == 2 && ! -s "$STARTED" && ! -s "$W/out" && "$(wc -l < "$W/err")" == 1 ]] && grep -q "$1" "$W/err"; }
aggregate "$W/none" SAFE_TEST_SCRATCH_GIB=999999
if refused 'GiB free and this run needs 999999'; then pass "too little room: refused in one line, no suite started"; else fail "too little room: $(seen)"; fi

if command -v flock >/dev/null 2>&1; then
  exec 8>>"$W/lock"; flock -n -x 8; echo 'pid 1 in /elsewhere' > "$W/lock"
  aggregate "$W/none"
  if refused 'another aggregate is running (pid 1 in /elsewhere)'; then pass "a second aggregate: refused in one line that names the first, no suite started"; else fail "a second aggregate: $(seen)"; fi
  exec 8>&-
  aggregate "$W/none"
  if [[ "$RC" == 0 ]]; then pass "the lock is free again when its holder ends"; else fail "after the holder ended: $(seen)"; fi
fi

printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
