#!/usr/bin/env bash
# Reporting only. Never invoke a real container engine or version manager.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: use only the suite's layout.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation status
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
# No caller PATH entry can replace the system engine.
# Disable the private stand-in first to exercise the missing engine path.
if [[ -f /usr/bin/podman || -f /bin/podman ]]; then
  engine=$SAFE_TEST_MANAGER_MASKED/podman
  [[ $engine -ef /usr/bin/podman || $engine -ef /bin/podman ]] || fail 'unmasked podman'
  chmod 600 "$engine"
fi
mkdir -p 'fake path/installs/bun'
cat >'fake path/mise' <<'SH'
#!/bin/sh
echo "${0%/*}/installs/bun/bunx"
[ "$2" = bunx ]
SH
printf '#!/bin/sh\nexit 99\n' >'fake path/installs/bun/bunx'
chmod 700 'fake path/mise' 'fake path/installs/bun/bunx'
SAFE_CALLER_PATH="fake path:/usr/bin:/bin"
real_core=$CORE_EXE

# Exercise well-formed development requests with a real log and an
# actionable digest entry. No old reader may publish even a header.
(
  mkdir retired
  cd retired
  printf '1970-01-01T00:00:00Z BLOCKED private-marker\n' >"$AUDIT_LOG"
  cp "$AUDIT_LOG" saved
  rejected() {
    local rc=0
    {
      "$real_core" "$@" 3>raw >out 2>err || rc=$?
      cmp - request
    } <request
    [[ $rc == 2 && ! -s raw && ! -s out && ! -s err && ! -e digest ]] || fail "retired $*"
  }
  printf '%s\0' 24h end >request
  rejected run-report audit --blocked
  rejected run-history audit "$AUDIT_LOG" 1 0
  rejected run-history since
  printf '%s\0' absent npx missing '' bunx missing '' uvx missing '' end >request
  rejected run-history status v "$CONFIG_DIR" "$AUDIT_LOG" "$PWD/summary"
  printf '%s\0' "$BLOCKED_FILE" end >request
  rejected run-history list block
  printf '%s\0' 2026-03-01T10:00:00Z pkg 1 npm '' -1 removable 0 GO '[]' end >request
  rejected run-history review "$PWD/host" "$AUDIT_LOG" json "$PWD/digest"
  printf '%s\0' pkg end >request
  rejected run-history drop "$PWD/digest"
  cmp saved "$AUDIT_LOG"
  rm "$AUDIT_LOG"
)
echo 'ok - retired history requests leave input, output, log and digest alone'

invoke 0 audit --since invalid
grep -Fxq 'no audit log yet' out
invoke 0 status
grep -Fq 'no review has run yet' out
grep -Fq 'blocked:        0' out
grep -Fq 'not asked of mise: a version manager found through a relative PATH entry' out
grep -Fq 'podman not available' err
[[ ! -e $CONFIG_FILE && ! -e $AUDIT_LOG ]] || fail "seed under --no-init"

# Keep offset and fractional timestamps around a fixed instant. The Go
# unit tests exercise the exact cutoff. These dates straddle real time.
cat >"$AUDIT_LOG" <<'LOG'
2000-03-01T01:59:59+02:00 | BLOCKED before
2999-03-01T00:01:00Z | OK after
2999-02-28T19:00:00-05:00 | VERSION_MISMATCH at
2999-03-01T02:00:00+02:00 | REFUSED at
2000-02-28T18:59:59-05:00 | BLOCKED before
malformed | BLOCKED
2999-03-01T00:00:00.001Z | BLOCKED after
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
sed -n '2p;3p;4p;7p' "$AUDIT_LOG" | cmp - out
invoke 1 audit --since invalid
grep -Fq 'invalid --since value' err
printf '{"packages":{"a":1,"b":2}}\n' >"$HOST_ALLOW_FILE"
printf '{"packages":[]}\n' >"$BLOCKED_FILE"
ln -s "$work/missing" "$SANDBOX_KNOWN_FILE"
mkfifo "$INSTALL_KNOWN_FILE"
printf '{"runners":{"npx_real":"%s"}}\n' "$real_core" >"$CONFIG_FILE"
printf '{"summary":{"removable":2,"review-urgent":1},"generated":"2026-03-01T01:00:00Z"}\n' >"$HOST_ALLOW_DIGEST_JSON"
if [[ -n ${engine:-} ]]; then
  printf '#!/bin/sh\nif [ "$1" = --version ]; then echo fixture; exit 0; fi\n[ "$*" = "image exists %s" ]\n' "$BUN_IMAGE" >"$engine"
  chmod 700 "$engine"
fi
SAFE_CALLER_PATH="$work/fake path:/usr/bin:/bin"
invoke 0 status
grep -Fq 'host-allow:     2' out
[[ $(grep -Fc '?(unreadable/malformed)' out) == 3 ]]
grep -Fq '2 removable, 1 review-urgent (reviewed 2026-03-01)' out
if [[ -n ${engine:-} ]]; then grep -Fxq "  [x] $BUN_IMAGE" out; fi
grep -Fxq "  [x] npx -> $real_core" out
grep -Fq "bunx -> $work/fake path/installs/bun/bunx (mise" out
grep -Fq 'uvx (not linked;' out
printf '{} {}\n' >"$HOST_ALLOW_DIGEST_JSON"
invoke 0 status
grep -Fq 'review digest:  UNREADABLE' out
rm -f "$CONFIG_FILE" "$HOST_ALLOW_FILE" "$BLOCKED_FILE" "$INSTALL_KNOWN_FILE" \
  "$SANDBOX_KNOWN_FILE" "$HOST_ALLOW_DIGEST_JSON" "$AUDIT_LOG"
# The reader copies arbitrary log bytes without shell reinterpretation.
printf 'event\0data\377' >"$AUDIT_LOG"
invoke 0 audit
printf 'event\0data\377\n' | cmp - out
# A short consumer closes the stream after one line. This is an output
# failure, not a bad dispatcher frame.
printf 'first\n%04000000d\n' 1 >"$AUDIT_LOG"
rc=0
(run_entry safe-run --no-init audit) 2>err | head -n 1 >out || rc=$?
[[ $rc == 1 && $(cat out) == first ]] || fail "early close: $rc"
if grep -q 'dispatcher unusable' err; then fail 'early close reported as dispatcher failure'; fi
rm "$AUDIT_LOG"

# Exercise the native entry with no program on PATH.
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
# The raw output may look exactly like a receipt, including NULs. Neither
# the log nor a terminal word belongs to the shell's completion channel.
printf 'run-audit/1\0000\0000\000end\000rc=0\0\377\n' >"$AUDIT_LOG"
rc=0
{ (run_entry safe-run --no-init audit) >out 2>err || rc=$?; read -r line; } <<<caller
[[ $rc == 0 && $line == caller && ! -s err ]]
cmp "$AUDIT_LOG" out
"$real_core" run-report audit-stream 0 '' 3>raw >receipt
cmp "$AUDIT_LOG" raw
printf '%s\0' run-audit/1 0 0 end | cmp - receipt
rc=0
"$real_core" run-report audit-stream 0 '' 3>&- >receipt 2>err || rc=$?
[[ $rc != 0 && ! -s receipt ]] || fail 'missing output descriptor accepted'
rc=0
"$real_core" run-report audit-stream 0 '' 3</dev/null >receipt 2>err || rc=$?
[[ $rc != 0 && ! -s receipt ]] || fail 'read-only output descriptor accepted'
rc=0
(run_entry safe-run --no-init audit) >/dev/full 2>err || rc=$?
[[ $rc == 1 ]] || fail "output error: $rc"
if grep -q 'dispatcher unusable' err; then fail 'output error reported as dispatcher failure'; fi
rm "$AUDIT_LOG"
echo 'ok - native audit dispatch, raw bytes and last time filter'

export real_core
CORE_EXE="$work/fake-core"
cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/env bash
if [[ $1 != run-report ]]; then exec "$real_core" "$@"; fi
case "$FAULT" in
  silent) ;;
  wrong) printf 'other\0junk\0end\0' ;;
  late) "$real_core" "$@"; exit 3 ;;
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
  invoke 100 audit
  [[ ! -s out ]]
done
echo 'ok - runner history, UTC cutoffs, store counters, status and failed readers'

# A failed or stale producer can have streamed some bytes already. Never
# repeat them, and never accept a header alone as a completion receipt.
cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/env bash
if [[ $1 != run-report ]]; then exec "$real_core" "$@"; fi
echo call >>calls
[[ $# == 4 && $2 == audit-stream && $3 == 1 && $4 == 24h && /proc/$$/fd/0 -ef /dev/null ]] || exit 3
case "$FAULT" in
  silent) ;;
  old) printf 'audit\0' ;;
  short) printf '%s\0' run-audit/1 1 0 ;;
  filter) printf '%s\0' run-audit/1 0 0 end ;;
  code) printf '%s\0' run-audit/1 1 2 end ;;
  extra) printf '%s\0' run-audit/1 1 0 end junk ;;
  cut) printf '%s\0' run-audit/1 1 0; printf end ;;
  late) "$real_core" "$@"; exit 3 ;;
  good) exec "$real_core" "$@" ;;
esac
STUB
printf '2999-01-01T00:00:00Z | BLOCKED run-audit/1\0end\0\377\n' >"$AUDIT_LOG"
for FAULT in silent old short filter code extra cut late good; do
  : >calls
  want=100
  if [[ $FAULT == good ]]; then want=0; fi
  invoke "$want" audit --blocked --since 24h
  [[ $(wc -l <calls) == 1 ]] || fail "replayed stream: $FAULT"
  case $FAULT in
    late|good) cmp "$AUDIT_LOG" out ;;
    *) [[ ! -s out ]] || fail "receipt leaked to output: $FAULT" ;;
  esac
done
echo 'ok - separate audit stream and checked completion, no replay after a late failure'
