#!/usr/bin/env bash
# Reporting only. Never invoke a real container engine or version manager.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: use only the suite's layout.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/core"
layout=$(safe_test_default_layout "$ROOT")
set -- --no-init --version
source "$layout/safe-run" >/dev/null
export LC_ALL=C
work="$SAFE_TEST_ROOT/tmp"
cd "$work"
mkdir -p "$CONFIG_DIR" "$DATA_DIR" "$HOST_ALLOW_DIGEST_DIR"
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }
invoke() {
  local want=$1 rc=0
  shift
  (run_entry safe-run --no-init "$@") </dev/null >out 2>err || rc=$?
  [[ $rc == "$want" ]] || { cat err >&2; fail "expected $want, got $rc for $*"; }
}
date() {
  [[ $1 == -d && $3 == +%s ]] || return 1
  case $2 in
    "24 hours ago"|"1 days ago"|"2 hours ago") echo 1772323200 ;;
    "0 seconds ago") echo 0 ;;
    *) return 1 ;;
  esac
}
podman_available() { [[ $engines == yes ]]; }
safe_podman() {
  if [[ $1 == --version ]]; then echo "podman fixture"; return; fi
  [[ $1 == image && $2 == exists && $3 == "$BUN_IMAGE" ]]
}
host_runner_binary() {
  case "$engines:$1" in
    yes:bunx) echo "/fake path/bunx" ;;
    yes:uvx) return 3 ;;
    no:bunx) echo "not readable"; return 4 ;;
    *) return 1 ;;
  esac
}
real_core=$CORE_EXE

invoke 0 audit --since invalid
grep -Fxq 'no audit log yet' out
engines=no
invoke 0 status
grep -Fq 'no review has run yet' out
grep -Fq 'blocked:        0' out
grep -Fq 'not\ readable could not be read' out
grep -Fq 'podman not available' err
[[ ! -e $CONFIG_FILE && ! -e $AUDIT_LOG ]] || fail "seed under --no-init"

cat >"$AUDIT_LOG" <<'LOG'
2026-03-01T01:59:59+02:00 | BLOCKED before
2026-03-01T00:01:00Z | OK after
2026-02-28T19:00:00-05:00 | VERSION_MISMATCH at
2026-03-01T02:00:00+02:00 | REFUSED at
2026-02-28T18:59:59-05:00 | BLOCKED before
malformed | BLOCKED
2026-03-01T00:00:00.001Z | BLOCKED after
1969-12-31T23:59:59Z | OK
1970-01-01T00:00:00Z | OK
LOG
invoke 0 audit
cmp "$AUDIT_LOG" out
invoke 0 audit --blocked
grep -E 'BLOCKED|REFUSED|VERSION_MISMATCH' "$AUDIT_LOG" | cmp - out
for spec in 24h '2 hours' 1d; do
  invoke 0 audit --since "$spec"
  grep -E ' (at|after)$' "$AUDIT_LOG" | cmp - out
  invoke 0 audit --since "$spec" --blocked
  sed -n '3p;4p;7p' "$AUDIT_LOG" | cmp - out
done
invoke 0 audit --since 0s
sed '6d;8d' "$AUDIT_LOG" | cmp - out
invoke 1 audit --since invalid
grep -Fq 'invalid --since value' err
printf '{"packages":{"a":1,"b":2}}\n' >"$HOST_ALLOW_FILE"
printf '{"packages":[]}\n' >"$BLOCKED_FILE"
ln -s "$work/missing" "$SANDBOX_KNOWN_FILE"
mkfifo "$INSTALL_KNOWN_FILE"
printf '{"runners":{"npx_real":"%s"}}\n' "$real_core" >"$CONFIG_FILE"
printf '{"summary":{"removable":2,"review-urgent":1},"generated":"2026-03-01T01:00:00Z"}\n' >"$HOST_ALLOW_DIGEST_JSON"
engines=yes
invoke 0 status
grep -Fq 'host-allow:     2' out
[[ $(grep -Fc '?(unreadable/malformed)' out) == 3 ]]
grep -Fq '2 removable, 1 review-urgent (reviewed 2026-03-01)' out
grep -Fxq "  [x] $BUN_IMAGE" out
grep -Fxq "  [x] npx -> $real_core" out
grep -Fq 'bunx -> /fake path/bunx (mise' out
grep -Fq 'uvx (not linked, and not asked of mise' out
printf '{} {}\n' >"$HOST_ALLOW_DIGEST_JSON"
invoke 0 status
grep -Fq 'review digest:  UNREADABLE' out
rm -f "$CONFIG_FILE" "$HOST_ALLOW_FILE" "$BLOCKED_FILE" "$INSTALL_KNOWN_FILE" \
  "$SANDBOX_KNOWN_FILE" "$HOST_ALLOW_DIGEST_JSON" "$AUDIT_LOG"
# The reader copies arbitrary log bytes without shell reinterpretation.
printf 'event\0data\377' >"$AUDIT_LOG"
invoke 0 audit
printf 'event\0data\377\n' | cmp - out
rm "$AUDIT_LOG"

# Exercise the native entry with no program on PATH. The shell's date
# fixture has a fixed clock, so use records far outside either boundary.
native_audit() {
  local want=$1 rc=0
  shift
  invoke "$want" audit "$@"
  PATH=/missing "$real_core" run --no-init audit "$@" >native 2>diagnostic || rc=$?
  [[ $rc == "$want" ]] && cmp native out && cmp diagnostic err || fail "native audit $* ($rc)"
}
native_audit 0 --since invalid
[[ ! -e $AUDIT_LOG ]]
printf '1969-12-31T23:59:59Z | REFUSED old\n2999-01-01T00:00:00Z | OK\nbad\0\377\n2999-01-01T00:00:00Z | BLOCKED tail' >"$AUDIT_LOG"
native_audit 0
native_audit 0 --blocked
native_audit 0 --since 24h --blocked
native_audit 0 --since bad --since '2 hours'
native_audit 0 --since 1d
native_audit 0 --since --blocked --since ''
native_audit 1 --since invalid
native_audit 1 --since
native_audit 1 --bad
rm "$AUDIT_LOG"
echo 'ok - native audit dispatch, raw bytes and last time filter'

export real_core
CORE_EXE="$work/fake-core"
cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/env bash
if [[ $1 != run-history ]]; then exec "$real_core" "$@"; fi
cat >/dev/null
case "$FAULT" in
  silent) ;;
  wrong) printf 'other\0junk\0end\0' ;;
  late) case $2 in
    audit) printf 'audit\0' ;;
    status) printf 'status\0safe run %s\n\n\0end\0' "$3" ;;
    since) printf 'date\00024 hours ago\0end\0' ;;
  esac; exit 3 ;;
esac
STUB
chmod +x "$CORE_EXE"
: >"$AUDIT_LOG"
export FAULT
for FAULT in silent wrong late; do
  invoke 100 status
  [[ ! -s out ]]
  invoke 100 audit --since 24h
  [[ ! -s out ]]
  invoke 1 audit
  [[ ! -s out ]]
done
echo 'ok - runner history, UTC cutoffs, store counters, status and failed readers'
