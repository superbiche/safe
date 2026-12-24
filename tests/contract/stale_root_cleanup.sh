#!/usr/bin/env bash
# Abandoned test roots (ticket 3335). A suite that is killed leaves its root, <temporary directory>/safe-test-env.XXXXXX, with what it held; the next run removes it (tests/lib/test-isolation.sh,
# safe_test_reclaim_stale_roots). Held here: the root of a suite that runs is never touched, whatever its dates and its owner record say; an abandoned one goes, closed and read-only directories
# included, and nothing outside it changes; a root with something mounted in it is left whole; what is not provably an abandoned root of ours stays. Every directory of these cases is below
# this suite's own root, and every mount in a namespace that ends with its case.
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
fi

# --- 6. something is mounted in the root ------------------------------------------------------------------------------------------------------------------------------------------------------------
# Another file system, or a bind mount of a directory or a file of the SAME one, which has the device number of its surroundings: `find -xdev` and `rm --one-file-system` enter that one. The
# root stays whole: every name, mode, size and change time in it and in the mount (the change time shows a mode that was changed and put back), and in the directory the bind mount shows.
# In the namespace: <kind> <place of the mount in the root> <mode of the mounted directory> <command>, which gets the root. Exit 3: the mount is not what the case says it is.
cat > "$SAFE_TEST_ROOT/mounted.sh" <<'MOUNTED'
. "$1"; P="$2" R="$3" shown="$4" kind="$5" at="$6" mode="$7" run="$8"
state() { /usr/bin/find "$P" "$shown" -printf '%p|%y|%m|%s|%C@|%i\n'; /usr/bin/cat "$R/$at/keep" "$R/$at/closed/keep" "$R/$at" 2>/dev/null; }
m="$R/$at"; same="$(/usr/bin/stat -c %d "$R")"
case "$kind" in
  tmpfs) /usr/bin/mount -t tmpfs none "$m" && /usr/bin/mkdir "$m/closed" && printf 'in the mount\n' | /usr/bin/tee "$m/keep" > "$m/closed/keep" && /usr/bin/chmod 0500 "$m/closed" ;;
  *) /usr/bin/mount --bind "$shown" "$m" ;;
esac || exit 3
/usr/bin/chmod "$mode" "$m"
/usr/bin/mountpoint -q -- "$m" || exit 3
case "$kind" in tmpfs) [[ "$(/usr/bin/stat -c %d "$m")" != "$same" ]] ;; *) [[ "$(/usr/bin/stat -c %d "$m")" == "$same" ]] ;; esac || exit 3
before="$(state)"
"$run" "$R"
after="$(state)"
[[ "$before" == "$after" && "$before" == *"$m|"* ]] && exit 0
/usr/bin/diff <(printf '%s\n' "$before") <(printf '%s\n' "$after") | /usr/bin/head -5
exit 1
MOUNTED
# mounted_case <label> <kind: tmpfs|bind|file> <place> <mode> <run: reclaim_all|safe_test_remove_root> [<parent>]
mounted_case() {
  local label="$1" kind="$2" at="$3" mode="$4" run="$5" shown rc=0 said
  new_parent; P="$P${6:-}"; mkdir -p "$P"; make_root safe-test-env.Mounts dead
  shown="$P.shown"; mkdir -p "$shown"; mkdir -p "$(dirname "$R/$at")"
  if [[ "$kind" == file ]]; then rmdir "$shown"; printf 'shown\n' > "$shown"; : > "$R/$at"
  else mkdir -p "$R/$at" "$shown/closed"; printf 'shown\n' | tee "$shown/keep" > "$shown/closed/keep"; chmod 0500 "$shown/closed"; fi
  /usr/bin/unshare -r -m /usr/bin/bash -c 'reclaim_all() { safe_test_reclaim_stale_roots "$P"; }; . "$1" "${@:2}"' _ "$SAFE_TEST_ROOT/mounted.sh" "$LIB" "$P" "$R" "$shown" "$kind" "$at" "$mode" "$run" > "$OUT" 2>&1 || rc=$?
  said="safe-test: nothing is removed from $R: something is mounted at $R/$at"
  [[ "$run" != reclaim_all ]] || said+=$'\n'"safe-test: abandoned test root(s) that could not be removed entirely: $R"
  if [[ "$rc" == 0 && "$(cat "$OUT")" == "$said" ]]; then pass "left whole, $label"; else fail "$label (rc=$rc): $(cat "$OUT")"; fi
}
if ! /usr/bin/unshare -r -m /usr/bin/true 2>/dev/null; then
  if [[ "${SAFE_TEST_STRICT:-}" == 1 ]]; then fail 'the roots with a mount: no user namespace can be made here'; else printf '# SKIP: no user namespace can be made here: the roots with a mount\n'; fi
else
  for place in mounted home/deep/mounted; do
    for mode in 0555 0700 0000; do
      mounted_case "another file system at $place, mode $mode" tmpfs "$place" "$mode" reclaim_all
      mounted_case "a bind mount of the same file system at $place, mode $mode" bind "$place" "$mode" reclaim_all
    done
    mounted_case "a file of the same file system bound at $place" file "$place" 0444 reclaim_all
  done
  mounted_case 'a suite that removes its own root: another file system' tmpfs mounted 0555 safe_test_remove_root
  mounted_case 'a suite that removes its own root: a bind mount' bind home/deep/mounted 0555 safe_test_remove_root
  # what the kernel escapes in its list of mounts: a space with a digit after it, a tab, a newline, a backslash; and a percent sign, which it does not
  mounted_case 'a path with characters the list of mounts escapes' bind home/mounted 0555 safe_test_remove_root $'/a 1%s\t2\n3\\040x'
  # the root itself is a mount
  new_parent; make_root safe-test-env.Itself dead
  /usr/bin/unshare -r -m /usr/bin/bash -c '. "$1"; /usr/bin/mount --bind "$2" "$2" && safe_test_remove_root "$2"' _ "$LIB" "$R" > "$OUT" 2>&1
  check 'left whole, a root that is itself a mount' test -f "$R/home/deep/file" -a "$(cat "$OUT")" = "safe-test: nothing is removed from $R: something is mounted at $R"
  # a mount beside the root whose name begins with the root's: not in it
  new_parent; make_root safe-test-env.Beside dead; mkdir "$R.d"
  /usr/bin/unshare -r -m /usr/bin/bash -c '. "$1"; /usr/bin/mount -t tmpfs none "$2.d" && safe_test_remove_root "$2"' _ "$LIB" "$R" > "$OUT" 2>&1
  check 'a mount beside the root, whose name begins with the name of the root, does not keep it' test ! -e "$R" -a ! -s "$OUT"
  # a mounted namespace, as docker and `ip netns` keep them: its row has no path as its root
  new_parent; make_root safe-test-env.Spaces dead; : > "$P/namespace"
  /usr/bin/unshare -r -m -n /usr/bin/bash -c '. "$1"; /usr/bin/mount --bind /proc/self/ns/net "$3" && /usr/bin/grep -q " net:\[[0-9]*\] $3 " /proc/self/mountinfo && safe_test_remove_root "$2"' _ "$LIB" "$R" "$P/namespace" > "$OUT" 2>&1
  check 'a namespace mounted beside the root does not keep it' test ! -e "$R" -a ! -s "$OUT"
  # the list of mounts cannot be read (no /proc), or says nothing, or is something else: nothing is removed
  for row in 'cannot be read:true:the mounts of this machine cannot be read' 'is empty:: > /proc/self/mountinfo:the list of mounts of this machine is empty or cut short' \
    'is not one:printf "%s\n" "a b c d e f" > /proc/self/mountinfo:row 1 of the list of mounts of this machine cannot be understood'; do
    new_parent; make_root safe-test-env.NoList dead; chmod 0555 "$R/home/deep"; label="${row%%:*}"; why="${row##*:}"; row="${row#*:}"
    /usr/bin/unshare -r -m /usr/bin/bash -c '. "$1"; /usr/bin/mount -t tmpfs none /proc && /usr/bin/mkdir /proc/self && eval "$3" && safe_test_remove_root "$2"' _ "$LIB" "$R" "${row%:*}" > "$OUT" 2>&1
    check "left whole, the list of mounts $label" test -f "$R/home/deep/file" -a "$(stat -c %a "$R/home/deep")" = 555 -a "$(cat "$OUT")" = "safe-test: nothing is removed from $R: $why"
  done
  # A mount that appears while the root is being removed: a stand-in for the step that runs before the next check makes it. What it shows keeps its files and its mode.
  for step in rm chmod; do
    new_parent; make_root safe-test-env.Midway dead; mkdir "$R/late" "$R/closed" "$P/shown"; printf 'shown\n' > "$P/shown/keep"; chmod 0555 "$P/shown"; chmod 0500 "$R/closed"
    printf '#!/usr/bin/bash\n/usr/bin/mountpoint -q %q || /usr/bin/mount --bind %q %q\nexit 1\n' "$R/late" "$P/shown" "$R/late" > "$P/mounts"
    cp /usr/bin/rm "$P/real-rm"; printf '#!/usr/bin/bash\n[[ -e %q ]] && exec %q "$@"\n: > %q; exit 1\n' "$P/failed-once" "$P/real-rm" "$P/failed-once" > "$P/fails"; chmod 0755 "$P/mounts" "$P/fails"
    /usr/bin/unshare -r -m /usr/bin/bash -c '. "$1"; if [[ "$3" == rm ]]; then /usr/bin/mount --bind "$2/mounts" /usr/bin/rm; else /usr/bin/mount --bind "$2/fails" /usr/bin/rm && /usr/bin/mount --bind "$2/mounts" /usr/bin/chmod; fi && safe_test_remove_root "$4"' \
      _ "$LIB" "$P" "$step" "$R" > "$OUT" 2>&1
    check "a mount that appears during the $step of a removal ends it, and stays whole" \
      test "$(cat "$OUT")" = "safe-test: nothing is removed from $R: something is mounted at $R/late" -a -f "$P/shown/keep" -a "$(stat -c %a "$P/shown")" = 555 -a -f "$R/.safe-test-root"
  done
  # Once the mount is gone, the next run removes the root, and what the bind mount showed is still there.
  mounted_case 'the root of the next case' bind home/deep/mounted 0555 reclaim_all
  reclaim; check 'the same root once nothing is mounted in it: the next run removes it, and what was mounted there stays' \
    test ! -e "$R" -a "$(cat "$OUT")" = "safe-test: removed 1 abandoned test root(s) of interrupted runs in $P" -a "$(cat "$P.shown/keep" "$P.shown/closed/keep")" = $'shown\nshown' -a "$(stat -c %a "$P.shown")" = 555
fi

# The rows of the list, given to the function as it is in the library but for the name of the file. One row that is not whole, wherever it stands, and nothing is removed.
eval "$(sed -n '/^safe_test_nothing_mounted_in() {/,/^}/p' "$LIB" | sed 's/^safe_test_nothing_mounted_in/list_check/; s@/proc/self/mountinfo@/dev/stdin@')"
eval "$(sed -n '/^safe_test_nothing_mounted_in() {/,/^}/p' "$LIB" | sed 's/^safe_test_nothing_mounted_in/broken_check/; s@/usr/bin/cat /proc/self/mountinfo@broken_read@')"
GOOD='36 35 98:0 /mnt1 /unrelated rw,noatime shared:1 - ext3 /dev/root rw,errors=continue'
broken_read() { printf '%s\n' "$GOOD"; return 1; }
list_case() { # <label> <what is said after "nothing is removed from /the/root: ", nothing for a list that is accepted> <the list, byte for byte>
  local rc=0 want=1 said="${2:+safe-test: nothing is removed from /the/root: $2}"
  local verdict=refused; [[ -n "$2" ]] || { want=0; verdict=accepted; }
  printf '%s' "$3" | list_check /the/root > "$OUT" 2>&1 || rc=$?
  if [[ "$rc" == "$want" && "$(cat "$OUT")" == "$said" ]]; then pass "the list of mounts, $verdict: $1"; else fail "the list of mounts: $1 (rc=$rc): $(cat "$OUT")"; fi
}
list_case 'a row with one tag' '' "$GOOD"$'\n'
list_case 'no tag, several tags, a tag without a value, more words after the super options' '' $'1 0 0:1 / / rw - rootfs rootfs rw\n2 1 8:1 / /a rw shared:1 master:2 propagate_from:3 - ext4 /dev/sda1 rw\n3 1 8:2 / /b ro unbindable - xfs /dev/sdb rw,a b\n'
list_case 'a mounted namespace' '' $'9 1 0:4 net:[4026532736] /run/docker/netns/x rw shared:254 - nsfs nsfs rw\n'
list_case 'the four escapes, a percent sign and a byte that is no text' '' $'9 1 0:4 / /a\\040b\\011c\\012d\\134e%s\351 rw - tmpfs none rw\n'
list_case 'a mount in the root, with tags' 'something is mounted at /the/root/a 1' "$GOOD"$'\n9 1 0:4 / /the/root/a\\0401 rw shared:1 master:2 - tmpfs none rw\n'
bad_row() { # <label> <row>
  list_case "$1" 'row 1 of the list of mounts of this machine cannot be understood' "$2"$'\n'
  list_case "$1, after a good row and before another" 'row 2 of the list of mounts of this machine cannot be understood' "$GOOD"$'\n'"$2"$'\n'"$GOOD"$'\n'
}
bad_row 'super options that are empty' '36 35 98:0 / /unrelated rw shared:1 - ext3 /dev/root '
while IFS='|' read -r label bad; do bad_row "$label" "$bad"; done <<'ROWS'
five words|a b c d /unrelated
nothing in the row|
a mount ID that is no number|x6 35 98:0 / /unrelated rw shared:1 - ext3 /dev/root rw
a negative mount ID|-36 35 98:0 / /unrelated rw shared:1 - ext3 /dev/root rw
a parent ID that is no number|36 3x 98:0 / /unrelated rw shared:1 - ext3 /dev/root rw
a device without a minor number|36 35 98 / /unrelated rw shared:1 - ext3 /dev/root rw
a device whose major number is no number|36 35 a:0 / /unrelated rw shared:1 - ext3 /dev/root rw
a device whose minor number is no number|36 35 98:0x / /unrelated rw shared:1 - ext3 /dev/root rw
a root that is no path|36 35 98:0 mnt1 /unrelated rw shared:1 - ext3 /dev/root rw
a root that is nearly a namespace|36 35 0:4 net:[x] /unrelated rw shared:1 - nsfs nsfs rw
a mount point that is no path|36 35 98:0 / unrelated rw shared:1 - ext3 /dev/root rw
an escape of two digits|36 35 98:0 / /unrelated\04 rw shared:1 - ext3 /dev/root rw
an escape that is not octal|36 35 98:0 / /unrelated\089 rw shared:1 - ext3 /dev/root rw
an escape that is no byte|36 35 98:0 / /unrelated\400 rw shared:1 - ext3 /dev/root rw
a backslash with a letter|36 35 98:0 / /unrelated\n rw shared:1 - ext3 /dev/root rw
a backslash at the end|36 35 98:0 / /unrelated\ rw shared:1 - ext3 /dev/root rw
no mount options|36 35 98:0 / /unrelated - ext3 /dev/root rw
no separator|36 35 98:0 / /unrelated rw shared:1 ext3 /dev/root rw
a separator that is longer|36 35 98:0 / /unrelated rw shared:1 -- ext3 /dev/root rw
nothing after the separator|36 35 98:0 / /unrelated rw shared:1 -
no source and no super options|36 35 98:0 / /unrelated rw shared:1 - ext3
no super options|36 35 98:0 / /unrelated rw shared:1 - ext3 /dev/root
an empty source|36 35 98:0 / /unrelated rw shared:1 - tmpfs  rw
two spaces between fields|36 35  98:0 / /unrelated rw shared:1 - ext3 /dev/root rw
ROWS
list_case 'nothing in it' 'the list of mounts of this machine is empty or cut short' ''
list_case 'its last row without an end' 'the list of mounts of this machine is empty or cut short' "$GOOD"$'\n'"$GOOD"
list_check /the/root < / > "$OUT" 2>&1; check 'the list of mounts, refused: it cannot be read' test $? = 1 -a "$(cat "$OUT")" = 'safe-test: nothing is removed from /the/root: the mounts of this machine cannot be read'
broken_check /the/root > "$OUT" 2>&1; check 'the list of mounts, refused: the read fails after a good row' test $? = 1 -a "$(cat "$OUT")" = 'safe-test: nothing is removed from /the/root: the mounts of this machine cannot be read'
list_check /the/root < /proc/self/mountinfo > "$OUT" 2>&1; check "the list of mounts, accepted: this machine's own" test $? = 0 -a ! -s "$OUT"

# --- 7. a removal that is cut short ----------------------------------------------------------------------------------------------------------------------------------------------------------------
# rm leaves one entry of the root: the root is still recognized, and the next run ends it. The stand-in is the machine's rm but for that entry, in a namespace that ends with the case.
if /usr/bin/unshare -r -m /usr/bin/true 2>/dev/null; then
  new_parent; make_root safe-test-env.CutOff dead; mkdir "$R/stuck"
  cp /usr/bin/rm "$P/real-rm"
  printf '#!/usr/bin/bash\nrc=0 args=()\nfor a; do [[ "$a" != */stuck ]] && args+=("$a") || rc=1; done\n%q "${args[@]}" || rc=1\nexit "$rc"\n' "$P/real-rm" > "$P/rm"; chmod 0755 "$P/rm"
  /usr/bin/unshare -r -m /usr/bin/bash -c '. "$1"; /usr/bin/mount --bind "$2/rm" /usr/bin/rm && safe_test_reclaim_stale_roots "$2"' _ "$LIB" "$P" > "$OUT" 2>&1
  check 'a removal that is cut short says which root, and keeps its marker and its lock' \
    test "$(cat "$OUT")" = "safe-test: abandoned test root(s) that could not be removed entirely: $R" -a -f "$R/.safe-test-root" -a -f "$R/.safe-test-lock" -a -d "$R/stuck" -a ! -e "$R/home"
  reclaim; check 'the next run ends it' test ! -e "$R" -a -s "$OUT"
fi

# --- 8. once per run ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------
new_parent; make_root safe-test-env.Nested dead
env TMPDIR="$P" SAFE_TEST_ROOT="$SAFE_TEST_ROOT" /usr/bin/bash -c '. "$1"; safe_test_setup_isolation' _ "$LIB" > "$OUT" 2>&1
check 'a suite started by another suite looks for none: the outermost one did' test -d "$R" -a ! -s "$OUT"

printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
