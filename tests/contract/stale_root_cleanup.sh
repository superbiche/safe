#!/usr/bin/env bash
# Abandoned test roots (ticket 3335). A suite that is killed leaves its root, <temporary directory>/safe-test-env.XXXXXX, with what it held; the next run removes it (tests/lib/test-isolation.sh,
# safe_test_reclaim_stale_roots). Held here: the root of a suite that runs is never touched, whatever its dates and its owner record say; an abandoned one goes, closed and read-only directories
# included, and nothing outside it changes; what is not provably an abandoned root of ours stays. Every directory of these cases is below this suite's own root.
set -uo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1
LIB="$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"

PASS_COUNT=0; FAIL_COUNT=0
pass() { printf 'ok - %s\n' "$*"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { printf 'not ok - %s\n' "$*" >&2; FAIL_COUNT=$((FAIL_COUNT + 1)); }
check() { local label="$1"; shift; if "$@"; then pass "$label"; else fail "$label: $(cat "$OUT" 2>/dev/null)"; fi; }

OUT="$SAFE_TEST_ROOT/out"
SEQ=0
# a temporary directory of its own for each case, in $P
new_parent() { P="$SAFE_TEST_ROOT/parent-$(( ++SEQ ))"; mkdir -p "$P"; }
# make_root <name> <lock: none|dead>: an abandoned root in $P with something in it, in $R. "dead" names a process that is gone.
make_root() {
  R="$P/$1"
  mkdir -p "$R/home/deep" "$R/tmp"; printf 'x\n' > "$R/home/deep/file"
  : > "$R/.safe-test-root"
  [[ "$2" == none ]] || printf '4194999 1\n' > "$R/.safe-test-lock"
}
old() { find "$1" -exec touch -h -d '3 days ago' -- {} +; }
reclaim() { safe_test_reclaim_stale_roots "$P" > "$OUT" 2>&1; }
# In a PID namespace of its own the run sees every process it is shown, as a run started from a shell does; this suite is in a user namespace, from which the machine's others cannot be read.
reclaim_seeing_all() { # <commands run first, in the same namespace>
  /usr/bin/unshare -r -m -p -f --mount-proc /usr/bin/bash -c '. "$1"; eval "$3"; safe_test_reclaim_stale_roots "$2"' _ "$LIB" "$P" "${1:-}" > "$OUT" 2>&1
}
NAMESPACES=1
/usr/bin/unshare -r -m -p -f --mount-proc /usr/bin/true 2>/dev/null || NAMESPACES=0
skip_without_namespaces() {
  (( ! NAMESPACES )) || return 1
  if [[ "${SAFE_TEST_STRICT:-}" == 1 ]]; then fail "$1: no PID namespace can be made here"; else printf '# SKIP: no PID namespace can be made here: %s\n' "$1"; fi
}

# --- 1. a suite that runs -------------------------------------------------------------------------------------------------------------------------------------------------------------------
# A real suite: its shell holds the lock and nothing else shows that it is there (its environment is the one it was started with, its directory is /). Everything of its root is made old.
new_parent
cat > "$SAFE_TEST_ROOT/suite.sh" <<'SUITE'
. "$1"
unset SAFE_TEST_ROOT
safe_test_setup_isolation || exit 1
cd /
printf '%s\n' "$SAFE_TEST_ROOT" > "$2.part"; mv -- "$2.part" "$2"
read -r _ < "$3"
SUITE
mkfifo "$SAFE_TEST_ROOT/go"
start_suite() { # <report>: a child suite whose root is in $P; its PID in $SUITE, its root in $R
  local report="$1" tries=0
  rm -f "$report"
  env -u SAFE_TEST_MANAGER_MASKED TMPDIR="$P" /usr/bin/bash "$SAFE_TEST_ROOT/suite.sh" "$LIB" "$report" "$SAFE_TEST_ROOT/go" > "$report.out" 2>&1 & SUITE=$!
  while [[ ! -s "$report" ]] && kill -0 "$SUITE" 2>/dev/null && (( tries++ < 300 )); do sleep 0.1; done
  R="$(cat "$report" 2>/dev/null)"
}
start_suite "$SAFE_TEST_ROOT/first"
if [[ "$R" == "$P"/safe-test-env.* && -d "$R" ]]; then
  old "$R"; reclaim
  check 'a running suite, three days old by every date: its root stays, and nothing is said' test -d "$R/home" -a ! -s "$OUT"
  printf '4194999 1\n' > "$R/.safe-test-lock"; old "$R"; reclaim
  check 'a running suite whose lock names a dead process: the lock it holds decides, its root stays' test -d "$R/home" -a ! -s "$OUT"
  # --- 2. the same suite, killed, and the next run ---------------------------------------------------------------------------------------------------------------------------------------
  mkdir -p "$R/ro/closed/inner"; printf 'x\n' > "$R/ro/closed/inner/file"; chmod 000 "$R/ro/closed"; chmod 555 "$R/ro"
  kill -KILL "$SUITE"; wait "$SUITE" 2>/dev/null
  killed="$R"; [[ -d "$killed" ]] || fail 'the killed suite left no root: the next case proves nothing'
  start_suite "$SAFE_TEST_ROOT/second"
  cp "$SAFE_TEST_ROOT/second.out" "$OUT"
  if [[ ! -e "$killed" && -d "$R" && "$(cat "$OUT")" == "safe-test: removed 1 abandoned test root(s) of interrupted runs in $P" ]]; then pass 'a suite that was killed leaves its root, and the next suite removes it and says so on one line'
  else fail "the next suite did not remove the killed one's root ($killed): $(cat "$OUT")"; fi
  printf 'go\n' > "$SAFE_TEST_ROOT/go"; wait "$SUITE" 2>/dev/null
  check 'the next suite ends and leaves nothing' test -z "$(find "$P" -mindepth 1 -name 'safe-test-env.*')"
else
  fail "the child suite did not start: $(cat "$SAFE_TEST_ROOT/first.out")"
fi

# a lock held by another process, which shows nothing else of the root
new_parent; make_root safe-test-env.Locked dead; old "$R"
( exec {fd}< "$R/.safe-test-lock"; flock -x "$fd"; : > "$P/held"; cd /; exec sleep 60 ) & holder=$!
until [[ -e "$P/held" ]] || ! kill -0 "$holder" 2>/dev/null; do sleep 0.05; done
reclaim; check 'a root whose lock a process still holds (one its suite had started): it stays' test -f "$R/home/deep/file" -a ! -s "$OUT"
kill "$holder"; wait "$holder" 2>/dev/null
reclaim; check 'the same root once that process has ended: it goes' test ! -e "$R" -a -s "$OUT"

# --- 3. an abandoned root --------------------------------------------------------------------------------------------------------------------------------------------------------------------
new_parent; make_root safe-test-env.Closed dead
outside="$SAFE_TEST_ROOT/outside"; mkdir -p "$outside/dir"; printf 'kept\n' > "$outside/dir/file"; printf 'object\n' > "$outside/object"; chmod 0444 "$outside/object"; chmod 0555 "$outside/dir"
mkdir -p "$R/closed/closed/read-only"; printf 'x\n' > "$R/closed/closed/read-only/file"; chmod 0400 "$R/closed/closed/read-only/file"
ln "$outside/object" "$R/closed/hard-link"; ln -s "$outside/dir" "$R/link-dir"; ln -s "$outside/object" "$R/closed/link-file"; ln -s "$outside" "$R/closed/closed/link-up"
chmod 0555 "$R/closed/closed/read-only"; chmod 0000 "$R/closed/closed"; chmod 0000 "$R/closed"
reclaim
check 'an abandoned root with closed (000, one inside another) and read-only (555) directories: it goes' test ! -e "$R"
if [[ "$(stat -c %a "$outside/dir") $(stat -c %a "$outside/object") $(stat -c %h "$outside/object") $(cat "$outside/dir/file")" == '555 444 1 kept' ]]; then pass 'what its links and hard links name outside it keeps its content and its mode'
else fail "outside the removed root: $(stat -c '%a %n' "$outside/dir" "$outside/object") $(cat "$outside/dir/file")"; fi

# --- 4. not provably an abandoned root of ours ------------------------------------------------------------------------------------------------------------------------------------------------
new_parent
mkdir -p "$P/safe-test-env.NoMark/data"; printf '4194999 1\n' > "$P/safe-test-env.NoMark/.safe-test-lock"
mkdir -p "$SAFE_TEST_ROOT/elsewhere"; make_root safe-test-env.Target dead; mv "$R" "$SAFE_TEST_ROOT/elsewhere/target"; ln -s "$SAFE_TEST_ROOT/elsewhere/target" "$P/safe-test-env.LinkTo"
make_root safe-test-env.MarkLn dead; rm "$R/.safe-test-root"; ln -s "$SAFE_TEST_ROOT/elsewhere/target/.safe-test-root" "$R/.safe-test-root"
make_root safe-test-env.LockLn dead; mv "$R/.safe-test-lock" "$P/a-lock"; ln -s "$P/a-lock" "$R/.safe-test-lock"
make_root safe-test-env.toolong dead; make_root other.AbCdEf dead; make_root safe-test-env.a-b.cd dead
make_root safe-test-env.Living dead; printf '%s %s\n' "$$" "$(safe_test_process_start "$$")" > "$R/.safe-test-lock"
make_root safe-test-env.InUse0 dead; ( cd "$R/home" && exec sleep 60 ) & user1=$!
make_root safe-test-env.InUse1 dead; ( cd / && exec env HOME="$R/home" sleep 60 ) & user2=$!
for _ in $(seq 1 100); do [[ "$(cat "/proc/$user1/comm" "/proc/$user2/comm" 2>/dev/null)" == $'sleep\nsleep' ]] && break; sleep 0.05; done
old "$P"; before="$(cd "$P" && find . | sort)"; reclaim
for row in 'NoMark:a directory without the marker' 'LinkTo:a link to a marked root' 'MarkLn:a root whose marker is a link' 'LockLn:a root whose lock is a link' 'toolong:a longer name' \
  'a-b.cd:a name mktemp does not give' 'Living:a lock nobody holds, its process alive' 'InUse0:a process that stands in it' 'InUse1:a process whose environment names it'; do
  check "left alone: ${row#*:}" test -e "$P/safe-test-env.${row%%:*}/." -a ! -s "$OUT"
done
check 'left alone: another prefix, and the root behind the link' test -f "$P/other.AbCdEf/home/deep/file" -a -f "$SAFE_TEST_ROOT/elsewhere/target/home/deep/file"
[[ "$(cd "$P" && find . | sort)" == "$before" ]] && pass 'not one name changed among them' || fail "names changed: $(diff <(printf '%s\n' "$before") <(cd "$P" && find . | sort))"
kill "$user1" "$user2"; wait "$user1" "$user2" 2>/dev/null
printf '%s 1\n' "$$" > "$P/safe-test-env.Living/.safe-test-lock"; reclaim
check 'a lock that names a PID used again by another process does not keep a root, nor do the two once their processes ended' \
  test ! -e "$P/safe-test-env.Living" -a ! -e "$P/safe-test-env.InUse0" -a ! -e "$P/safe-test-env.InUse1" -a -e "$P/safe-test-env.LinkTo/."

# --- 5. a root without a lock (a checkout from before it) -----------------------------------------------------------------------------------------------------------------------------------------
if ! skip_without_namespaces 'the roots without a lock'; then
  new_parent; make_root safe-test-env.Recent none; recent="$R"; make_root safe-test-env.Ancien none; ancient="$R"; make_root safe-test-env.OneNew none; one_new="$R"; make_root safe-test-env.OldUse none; in_use="$R"
  old "$ancient"; old "$one_new"; old "$in_use"; touch "$one_new/home/deep/file"
  reclaim_seeing_all "( cd '$in_use/home' && exec sleep 60 ) & sleep 0.3"
  check 'no lock: a day without a change and no process: it goes' test ! -e "$ancient" -a "$(cat "$OUT")" = "safe-test: removed 1 abandoned test root(s) of interrupted runs in $P"
  check 'no lock: made today, or one file changed today, or a process in it: it stays' test -f "$recent/home/deep/file" -a -f "$one_new/home/deep/file" -a -f "$in_use/home/deep/file"
  # where a process of this user cannot be read, nothing is known: this suite's own user namespace, seen from a sibling
  new_parent; make_root safe-test-env.Unseen none; old "$R"
  sleep 60 & unread=$!
  /usr/bin/unshare -r -m /usr/bin/bash -c '. "$1"; safe_test_reclaim_stale_roots "$2"' _ "$LIB" "$P" > "$OUT" 2>&1 &
  wait $!; kill "$unread"; wait "$unread" 2>/dev/null
  if [[ "$(/usr/bin/unshare -r /usr/bin/bash -c '{ : < "/proc/$1/environ"; } 2>/dev/null && printf read' _ "$$")" == read ]]; then printf '# SKIP: every process can be read from a namespace here\n'
  else check 'no lock, and a process of this user that cannot be read: it stays' test -d "$R" -a ! -s "$OUT"; fi

  # --- 6. a removal that fails, or is cut short: the root is still recognized, and the next run ends it --------------------------------------------------------------------------------------
  new_parent; make_root safe-test-env.Mounts dead; mkdir "$R/mounted"
  reclaim_seeing_all "/usr/bin/mount -t tmpfs none '$R/mounted' && : > '$R/mounted/file'"
  check 'a removal that cannot end (another file system in the root) says which root, and keeps its marker and its lock' \
    test "$(cat "$OUT")" = "safe-test: abandoned test root(s) that could not be removed entirely: $R" -a -f "$R/.safe-test-root" -a -f "$R/.safe-test-lock" -a ! -e "$R/home"
  reclaim; check 'the next run ends it' test ! -e "$R" -a -s "$OUT"
fi

# --- 7. once per run ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------
new_parent; make_root safe-test-env.Nested dead
env TMPDIR="$P" SAFE_TEST_ROOT="$SAFE_TEST_ROOT" /usr/bin/bash -c '. "$1"; safe_test_setup_isolation' _ "$LIB" > "$OUT" 2>&1
check 'a suite started by another suite looks for none: the outermost one did' test -d "$R" -a ! -s "$OUT"

printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
