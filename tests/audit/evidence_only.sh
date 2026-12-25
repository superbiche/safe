#!/usr/bin/env bash
# `package-audit --evidence-only`: what Socket says of the packages a project command introduces or names, for the project lane, and which packages
# of its graph a stored score blocks. Fully offline: the Socket tool is the mock of tests/lib/socket-mockbin (the same as socket_tier.sh's, which holds
# the exit the install gate takes for each Socket result). Proves, with the REAL auditor: one call reads every package, the reading asks nothing and
# writes nothing but the scores it read, the cache is read with no call, and the lane's own call is bounded. The prefetch of the same cache is here too.

set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1
export SAFE_RUN_TRUST_OVERRIDE=1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PASS_COUNT=0
FAIL_COUNT=0
pass() { printf 'ok - %s\n' "$*"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { printf 'not ok - %s\n' "$*" >&2; FAIL_COUNT=$((FAIL_COUNT + 1)); }

TEST_ROOT="$(mktemp -d)"
safe_test_compose_exit_trap "rm -rf \"\$TEST_ROOT\""
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$TEST_ROOT/safe-core" || exit 1
# the reader finds its core beside itself and nowhere else: a copy of the components laid out with the built core beside them
MOCKBIN="$ROOT/tests/lib/socket-mockbin"
LAYOUT="$(safe_test_layout "$ROOT" "$TEST_ROOT/layout" --tools-dir "$MOCKBIN" --floor 1)"
SAFE_AUDIT="$LAYOUT/safe-audit"   # the real program of the layout: each case names its roots in the layout's RECORD (prepare_case), nothing in the environment
LOCAL_MACHINE=local

# the Socket cache directory of a case: the configuration key install.socket.cache_dir (the only way to name it; no variable does)
set_cache_dir() {
  local f="$CASE_RUN_CONFIG/config.json" tmp
  [[ -f "$f" ]] || printf '{"install":{"cooldown_days":%s,"socket":{"mode":"%s","cache_ttl_days":7}}}\n' "${CD:-0}" "${SMODE:-always}" > "$f"
  jq -e --arg d "$1" '.install.socket.cache_dir == $d' "$f" >/dev/null 2>&1 && return 0   # already named: the file is not touched (a cold case compares states)
  tmp="$f.new"; jq --arg d "$1" '.install.socket.cache_dir = $d' "$f" > "$tmp" && mv "$tmp" "$f"
}

prepare_case() {
  CASE="$TEST_ROOT/$1"
  CASE_RUN_CONFIG="$CASE/config/run"; CASE_AUDIT_CONFIG="$CASE/config/audit"; CASE_DATA="$CASE/data"; CASE_CACHE="$CASE/cache"; CASE_HOME="$CASE/home"
  CASE_LOG="$CASE/socket.log"
  mkdir -p "$CASE_RUN_CONFIG" "$CASE_AUDIT_CONFIG" "$CASE_DATA" "$CASE_HOME"
  safe_test_set_roots "$LAYOUT" "home=$CASE_HOME" "config=$CASE/config" "data=$CASE_DATA" "cache=$CASE/cache-root" || fail "roots of the case"
  set_cache_dir "$CASE_CACHE"
  printf '{"packages":{}}\n' > "$CASE_RUN_CONFIG/blocked.json"
  : > "$CASE_LOG"
  # the operator's tool configuration names the Socket tool (the reading never consults PATH for it)
  printf '{"%s":{"socket":"%s/socket"}}\n' "$LOCAL_MACHINE" "$MOCKBIN" > "$CASE_AUDIT_CONFIG/tools.json"
}

# audit <mode> <stdin-file|-> <args...> [VAR=val ...]: the auditor, closed stdin unless a file is given; sets OUT, ERRTXT, RC.
audit() {
  local mode="$1" input="$2"; shift 2
  local -a args=() extra=()
  while (( $# > 0 )); do if [[ "$1" == *=* && "$1" =~ ^[A-Z_]+= ]]; then extra+=("$1"); else args+=("$1"); fi; shift; done
  [[ "$input" != - ]] || input=/dev/null
  set +e
  local e cache_dir="$CASE_CACHE" kept=()
  for e in ${extra[@]+"${extra[@]}"}; do
    case "$e" in
      SAFE_AUDIT_SOCKET_CACHE_DIR=*) cache_dir="${e#*=}" ;;
      *) kept+=("$e") ;;
    esac
  done
  extra=(${kept[@]+"${kept[@]}"})
  set_cache_dir "$cache_dir"
  OUT="$(env -u SOCKET_SECURITY_API_TOKEN HOME="$CASE_HOME" PATH="$MOCKBIN:/usr/bin:/bin" \
    MOCK_SOCKET_LOG="$CASE_LOG" MOCK_SOCKET_MODE="$mode" SAFE_AUDIT_SOCKET_TIMEOUT=1 "${extra[@]}" \
    "$SAFE_AUDIT" package-audit "${args[@]}" <"$input" 2>"$CASE/err.txt")"
  RC=$?
  set -e
  ERRTXT="$(cat "$CASE/err.txt")"
}
calls() { wc -l < "$CASE_LOG" | tr -d '[:space:]'; }
# reading <mode> <request> [VAR=val ...]: what the lane asks, on the reading's own input; sets SAID beside OUT, ERRTXT and RC
reading() {
  local mode="$1"; printf '%s' "$2" > "$CASE/in.json"; shift 2
  audit "$mode" "$CASE/in.json" --ecosystem npm --evidence-only "$@"
  SAID="$(jq -r '[.roots[] | "\(.name)=\(.outcome)"] | join(",")' <<<"$OUT" 2>/dev/null || true)"
}
one='{"roots":[{"name":"fixture","version":"1.0.0"}],"cached":[]}'
two='{"roots":[{"name":"fixture","version":"1.0.0"},{"name":"other","version":"1.0.0"}],"cached":[]}'
# the names of @corp are those of a private registry
register_corp() {
  printf '{"schema":"safe-private-registries/2","registries":{"corp":{"ecosystem":"npm","origin":"https://npm.corp.example","namespace":["@corp/*"]}}}\n' > "$CASE_RUN_CONFIG/private-registries.json"
}

# --- 1. it writes nothing but the scores it read, from a COLD start ------------------------------------------------------
# The listing is of every file, directory and link under the home, data, configuration and cache trees, with size, mode
# and the modification time to the nanosecond: a touch, a created directory or a stored cache entry all change it. It is
# taken before the first run of the case (cold state: nothing warmed up) and after.
tree() { # [<another tree>...]
  local d
  for d in "$CASE_HOME" "$CASE_DATA" "$CASE_AUDIT_CONFIG" "$CASE_RUN_CONFIG" "$@"; do
    [[ -e "$d" || -L "$d" ]] || { printf 'ABSENT %s\n' "$d"; continue; }
    find "$d" -exec stat -c '%n|%F|%s|%a|%y' {} + 2>/dev/null
  done | sort
}
for mode in clean low malware rate auth-leaky; do
  prepare_case "cold-$mode"
  set_cache_dir "$CASE_CACHE"; before="$(tree)"; stored=0
  reading "$mode" "$one"
  case "$mode" in clean|low|malware) stored=1 ;; esac
  if [[ "$RC" == 0 && "$(tree)" == "$before" && "$(find "$CASE_CACHE" -type f 2>/dev/null | wc -l)" == "$stored" ]]; then pass "cold state, Socket answers $mode: $stored score(s) in the cache, and nothing else was created or touched"
  else fail "cold state, $mode: rc=$RC $(diff <(printf '%s\n' "$before") <(tree) | head -8) $(ls "$CASE_CACHE" 2>&1)"; fi
done
# a private name leaves nothing at all: no question, no score, and not the private decision's event in the audit log
prepare_case cold-private
register_corp; before="$(tree "$CASE_CACHE")"
reading clean '{"roots":[{"name":"@corp/inner","version":"1.0.0"}],"cached":[{"name":"@corp/inner","version":"1.0.0"}]}'
if [[ "$SAID" == '@corp/inner=unavailable' && "$(jq -r '.roots[0].line' <<<"$OUT")" == *"private-origin"* && "$(calls)" == 0 && "$(tree "$CASE_CACHE")" == "$before" ]]; then pass 'a private name is reported unavailable (never clear), with no Socket call and nothing written'; else fail "private name: calls=$(calls) $OUT"; fi
# the controls: the ordinary audit of the same package DOES write (so the listing is able to see a write)
prepare_case cold-control
before="$(tree)"; audit clean - fixture@1.0.0 --ecosystem npm
[[ "$(tree)" != "$before" ]] && pass 'control: the ordinary audit writes state on the same cold start' || fail 'control: the ordinary audit wrote nothing, so the listing proves nothing'
prepare_case cold-control-private
register_corp; before="$(tree)"; audit clean - @corp/inner@1.0.0 --ecosystem npm --gate install
[[ "$(tree)" != "$before" ]] && pass 'control: the private decision of the ordinary audit writes (an audit-log event)' || fail 'control: the private decision wrote nothing'
# it decides nothing, and reads its packages on stdin alone
for more in '--gate install' 'fixture@1.0.0'; do
  prepare_case no-gate
  printf '%s' "$one" > "$CASE/in.json"
  # shellcheck disable=SC2086 # the words of one case
  audit clean "$CASE/in.json" --ecosystem npm --evidence-only $more
  [[ "$RC" != 0 && -z "$OUT" && "$(calls)" == 0 ]] && pass "--evidence-only refuses $more" || fail "--evidence-only accepted $more: rc=$RC $OUT"
done

# --- 2. the Socket tool is the operator's configured one, never the first on PATH -----------------------------------------
FAKE="$TEST_ROOT/fakebin"; mkdir -p "$FAKE"
printf '#!/usr/bin/env bash\nMOCK_SOCKET_MODE=malware MOCK_SOCKET_LOG=%q exec %q "$@"\n' "$TEST_ROOT/fake.log" "$MOCKBIN/socket" > "$FAKE/socket"
chmod +x "$FAKE/socket"
[[ "$("$FAKE/socket" package shallow pkg:npm/fixture@1.0.0 --json)" == *'"type":"malware"'* && -s "$TEST_ROOT/fake.log" ]] && pass 'control: the fake answers malware, and leaves a trace' || fail 'the fake answers nothing, so the cases below prove nothing'
: > "$TEST_ROOT/fake.log"
prepare_case tool-config
reading clean "$one" PATH="$FAKE:$MOCKBIN:/usr/bin:/bin"
[[ "$SAID" == fixture=clear ]] && pass 'a fake socket first on PATH does not answer for Socket (the configured tool does)' || fail "PATH socket answered: $OUT"
prepare_case tool-none
rm -f "$CASE_AUDIT_CONFIG/tools.json"
reading clean "$one" PATH="$FAKE:$MOCKBIN:/usr/bin:/bin"
[[ "$SAID" == fixture=unavailable && "$(calls)" == 0 ]] && pass 'with no tool configured the caller PATH is not consulted: Socket is unavailable, never clear' || fail "no tool configured: $OUT"
prepare_case tool-standard-dir
rm -f "$CASE_AUDIT_CONFIG/tools.json"; mkdir -p "$CASE_HOME/.local/bin"; ln -s "$MOCKBIN/socket" "$CASE_HOME/.local/bin/socket"
reading clean "$one" PATH="$FAKE:/usr/bin:/bin:$MOCKBIN"
[[ "$SAID" == fixture=clear ]] && pass 'with no tool configured the standard install directories are searched' || fail "standard dir: $OUT"
prepare_case tool-bare-name
printf '{"%s":{"socket":"socket"}}\n' "$LOCAL_MACHINE" > "$CASE_AUDIT_CONFIG/tools.json"
reading clean "$one" PATH="$FAKE:/usr/bin:/bin:$MOCKBIN"
[[ "$SAID" == fixture=unavailable ]] && pass 'a configured bare name (a PATH lookup) names no tool' || fail "bare name: $OUT"
[[ ! -s "$TEST_ROOT/fake.log" ]] && pass 'the fake socket was started by none of them' || fail "the fake socket ran $(wc -l < "$TEST_ROOT/fake.log") time(s)"

# --- 3. the request must be whole -----------------------------------------------------------------------------------------
for request in '{"roots":[{"name":"fixture"}],"cached":[]}' '{"roots":[]}' '{"cached":[]}' '[]' '' "$one$one"; do
  prepare_case bad-request
  reading clean "$request"
  [[ "$RC" != 0 && -z "$OUT" && "$(calls)" == 0 ]] && pass "a malformed request is refused: ${request:-nothing}" || fail "a malformed request was read: $request: rc=$RC $OUT"
done

# --- 4. the cache alone: every block that can be established is kept, whatever else fails ------------------------------
seed() { # <mode> <name> : the ordinary audit stores the entry the reading later replays
  audit "$1" - "$2@1.0.0" --ecosystem npm
}
cache_read() { # <extra env...>: the cache-only request for fixture, other, never-seen
  : > "$CASE_LOG"
  reading clean '{"roots":[],"cached":[{"name":"fixture","version":"1.0.0"},{"name":"other","version":"1.0.0"},{"name":"never-seen","version":"1.0.0"}]}' "$@"
}
blocks_of() { jq -c '[.cached_blocks[] | "\(.name)@\(.version)"]' <<<"$OUT"; }
prepare_case cache-only
seed malware fixture; seed clean other
cache_read
if [[ "$RC" == 0 && "$(blocks_of)" == '["fixture@1.0.0"]' && "$(jq -r .cache_gap <<<"$OUT")" == "" && "$(calls)" == 0 ]]; then pass 'the cache is read with no call: only the cached blocking result is reported, no gap'; else fail "cache only: rc=$RC calls=$(calls) $OUT"; fi
# through a symbolic link to the cache directory
ln -s "$CASE_CACHE" "$CASE/cache-link"
cache_read SAFE_AUDIT_SOCKET_CACHE_DIR="$CASE/cache-link"
[[ "$(blocks_of)" == '["fixture@1.0.0"]' && "$(jq -r .cache_gap <<<"$OUT")" == "" ]] && pass 'the block is kept through a linked cache directory' || fail "linked directory: $OUT"
# an unrelated broken entry beside the valid one costs nothing
printf 'not json' > "$CASE_CACHE/0000000000000000000000000000000000000000000000000000000000000000.json"
cache_read
[[ "$(blocks_of)" == '["fixture@1.0.0"]' && "$(jq -r .cache_gap <<<"$OUT")" == "" ]] && pass 'an unrelated broken entry does not discard the block' || fail "unrelated broken entry: $OUT"
# a broken entry AT a requested key is a gap, and the valid block is still kept
other_entry="$(grep -l '"name": *"other"\|"name":"other"' "$CASE_CACHE"/*.json 2>/dev/null | head -n1)"
: > "$other_entry"
cache_read
[[ "$(blocks_of)" == '["fixture@1.0.0"]' && "$(jq -r .cache_gap <<<"$OUT")" != "" ]] && pass 'a requested entry that cannot be read is a gap, and the block already read is kept' || fail "broken requested entry: $OUT"
# a regular file where the cache directory belongs: a gap, never an empty cache
prepare_case cache-file
: > "$CASE/cachefile"
cache_read SAFE_AUDIT_SOCKET_CACHE_DIR="$CASE/cachefile"
[[ "$(blocks_of)" == '[]' && "$(jq -r .cache_gap <<<"$OUT")" != "" ]] && pass 'a regular file in the cache directory'"'"'s place is a gap' || fail "file as directory: $OUT"
# an absent cache is nothing cached, not a gap
prepare_case cache-absent
cache_read
[[ "$(blocks_of)" == '[]' && "$(jq -r .cache_gap <<<"$OUT")" == "" && "$(calls)" == 0 ]] && pass 'an absent cache directory is nothing cached, with no call' || fail "absent cache: $OUT"
# an entry dated in the future is not valid: a gap, no block
prepare_case cache-future
seed malware fixture
entry="$(ls "$CASE_CACHE"/*.json | head -n1)"
jq -c --argjson t "$(( $(date +%s) + 86400 ))" '.fetched_at = $t' "$entry" > "$entry.new" && mv "$entry.new" "$entry"
cache_read
[[ "$(blocks_of)" == '[]' && "$(jq -r .cache_gap <<<"$OUT")" != "" ]] && pass 'an entry dated in the future is not valid (a gap, no block)' || fail "future entry: $OUT"
# an expired entry gives no verdict and is not a failure
prepare_case cache-expired
seed malware fixture
entry="$(ls "$CASE_CACHE"/*.json | head -n1)"
jq -c --argjson t "$(( $(date +%s) - 40 * 86400 ))" '.fetched_at = $t' "$entry" > "$entry.new" && mv "$entry.new" "$entry"
cache_read
[[ "$(blocks_of)" == '[]' && "$(jq -r .cache_gap <<<"$OUT")" == "" ]] && pass 'an expired entry gives no verdict and no gap' || fail "expired entry: $OUT"

# --- 5. it refuses a terminal instead of waiting on it --------------------------------------------------------------
prepare_case tty-stdin
set +e
timeout 20 python3 -I -c '
import os, pty, sys
env = dict(os.environ)
status = pty.spawn([sys.argv[1], "package-audit", "--ecosystem", "npm", "--evidence-only"])
sys.exit(os.waitstatus_to_exitcode(status))' "$SAFE_AUDIT" >/dev/null 2>&1
tty_rc=$?
set -e
[[ "$tty_rc" != 0 && "$tty_rc" != 124 ]] && pass 'the reading refuses a terminal as its input (it does not wait)' || fail "terminal input: rc=$tty_rc"

# --- 6. the token never appears: the mock REFLECTS it, in an error and in a field of a valid success answer ---------------
MARKER="marker-$RANDOM-not-a-credential"
for mode in reflect-error reflect-success; do
  reflected="$(SOCKET_SECURITY_API_TOKEN="$MARKER" MOCK_SOCKET_MODE="$mode" "$MOCKBIN/socket" package shallow pkg:npm/fixture@1.0.0 --json 2>/dev/null || true)"
  [[ "$reflected" == *"$MARKER"* ]] && pass "$mode: the mock reflects the marker (the check below can fail)" || fail "$mode: the mock does not reflect the marker"
  prepare_case "token-$mode"
  reading "$mode" '{"roots":[{"name":"fixture","version":"1.0.0"}],"cached":[{"name":"fixture","version":"1.0.0"}]}' SOCKET_SECURITY_API_TOKEN="$MARKER"
  if [[ "$RC" == 0 && "$(calls)" -gt 0 ]] && ! grep -rqF "$MARKER" "$CASE" "$TMPDIR" 2>/dev/null && [[ "$OUT$ERRTXT" != *"$MARKER"* ]]; then pass "$mode: the marker is in no output, log or file"; else fail "$mode: rc=$RC calls=$(calls), or the marker reached an output, a log or a file"; fi
done

# --- 7. an inaccessible cache path is a gap; only a path shown to be absent is absent ------------------------------------
if [[ "$(id -u)" != 0 ]]; then
  prepare_case cache-unsearchable
  mkdir -p "$CASE/locked/cache"
  chmod 000 "$CASE/locked"
  cache_read SAFE_AUDIT_SOCKET_CACHE_DIR="$CASE/locked/cache"
  chmod 755 "$CASE/locked"
  [[ "$(blocks_of)" == '[]' && "$(jq -r .cache_gap <<<"$OUT")" != "" ]] && pass 'a cache under a directory that cannot be searched is a gap, not an absent cache' || fail "unsearchable parent: $OUT"
  prepare_case cache-parent-is-a-file
  : > "$CASE/afile"
  cache_read SAFE_AUDIT_SOCKET_CACHE_DIR="$CASE/afile/cache"
  [[ "$(jq -r .cache_gap <<<"$OUT")" != "" ]] && pass 'a cache under a component that is not a directory is a gap' || fail "component is a file: $OUT"
else
  pass 'unsearchable parent: skipped as root'
fi

# --- 8. the mode is the parsed flag, never the same text as the value of another option ------------------------------------
prepare_case flag-as-value
audit clean - fixture@1.0.0 --ecosystem npm --registry --evidence-only
[[ "$(ls "$CASE_AUDIT_CONFIG" "$CASE_DATA" 2>/dev/null | grep -c .)" != 0 || "$RC" != 0 ]] && pass 'the flag text as the VALUE of another option is not the flag (the ordinary start-up ran)' || fail 'the flag text as a value switched the mode on'

# --- 9. the credential helper is the operator's, never the caller's PATH ---------------------------------------------------
prepare_case helper-path
mkdir -p "$CASE_HOME/.config/setup-new-machines/bw-env.d" "$TEST_ROOT/helperbin"
printf 'SOCKET_SECURITY_API_TOKEN=x\n' > "$CASE_HOME/.config/setup-new-machines/bw-env.d/socket.env"
printf '#!/usr/bin/env bash\nprintf ran >> "%s/helper.ran"\nshift 3\nexec "$@"\n' "$CASE" > "$TEST_ROOT/helperbin/bw-env-run"; chmod +x "$TEST_ROOT/helperbin/bw-env-run"
reading clean "$one" PATH="$TEST_ROOT/helperbin:$MOCKBIN:/usr/bin:/bin"
if [[ "$SAID" == fixture=unavailable && ! -e "$CASE/helper.ran" && "$(calls)" == 0 ]]; then pass 'a credential helper first on PATH is not run; the reading is unavailable'; else fail "helper on PATH: $OUT"; fi
prepare_case helper-operator
mkdir -p "$CASE_HOME/.config/setup-new-machines/bw-env.d" "$CASE_HOME/.local/bin"
printf 'SOCKET_SECURITY_API_TOKEN=x\n' > "$CASE_HOME/.config/setup-new-machines/bw-env.d/socket.env"
printf '#!/usr/bin/env bash\nprintf ran >> "%s/helper.ran"\nshift 3\nexec "$@"\n' "$CASE" > "$CASE_HOME/.local/bin/bw-env-run"; chmod +x "$CASE_HOME/.local/bin/bw-env-run"
reading clean "$one"
if [[ "$SAID" == fixture=clear && -e "$CASE/helper.ran" ]]; then pass 'the helper in the operator'"'"'s locations is the one used'; else fail "operator helper: $OUT"; fi

# --- 10. the lane's call is bounded ----------------------------------------------------------------------------------------
. "$ROOT/tests/lib/lane-calls.sh"
lane_call_layout "$TEST_ROOT/lane-call" || exit 1
printf 'env_passthrough=all\ndeadline_floor=1\nsystem_path=%s:/usr/bin:/bin\n' "$MOCKBIN" > "$TEST_ROOT/lane-call/safe-test-seams"
# each call has a directory of its own, named by a counter: never `$RANDOM`, whose two draws can be equal (ticket 2220)
CALL_SEQ=0
lane_call() { # <mode> <request-json> <deadline> <extra env...> ; sets CALL_RC, CALL_DIR, CALL_TMP; what the call says is in $CASE/call.err
  local mode="$1" request="$2" deadline="$3"; shift 3
  prepare_case "call-$(( ++CALL_SEQ ))"
  CALL_DIR="$CASE/lane-scratch"; CALL_TMP="$CASE/auditor-tmp"; mkdir -p "$CALL_DIR" "$CALL_TMP"
  printf '%s' "$request" > "$CASE/req.json"
  CALL_RC=0
  env HOME="$CASE_HOME" PATH="$MOCKBIN:/usr/bin:/bin" SAFE_AUDIT_CONFIG_DIR="$CASE_AUDIT_CONFIG" SAFE_AUDIT_DATA_DIR="$CASE_DATA/audit" \
    SAFE_RUN_CONFIG_DIR="$CASE_RUN_CONFIG" SAFE_AUDIT_SOCKET_CACHE_DIR="$CASE_CACHE" MOCK_SOCKET_LOG="$CASE_LOG" MOCK_SOCKET_MODE="$mode" \
    SAFE_RUN_TRUST_OVERRIDE=1 TMPDIR="$CALL_TMP" SAFE_INSTALL_TIMEOUT_SECONDS="$deadline" "$@" \
    "$LANE_CALL" socket_call "$SAFE_AUDIT" "$SAFE_TEST_CORE" "$CASE/req.json" "$CASE/out.json" "$deadline" "$CALL_DIR" 2>"$CASE/call.err" || CALL_RC=$?
}
# the reader did not end by itself: the lane ended it and says so
ended_by_the_deadline() { [[ "$CALL_RC" == 1 ]] && grep -q '^safe: .*the Socket evidence reader ran out of time' "$CASE/call.err"; }
lane_call pending "$one" 2
ended_by_the_deadline && pass 'a stalled reader is ended by its deadline' || fail "deadline: rc=$CALL_RC $(cat "$CASE/call.err")"
[[ -z "$(ls -A "$CALL_DIR")" && -z "$(ls -A "$CALL_TMP")" ]] && pass 'the call'"'"'s private directory and the temporary directory hold nothing afterwards' || fail "scratch left behind: $(ls -A "$CALL_DIR" "$CALL_TMP")"
lane_call reflect-then-stall "$two" 4 SOCKET_SECURITY_API_TOKEN="$MARKER" MOCK_SOCKET_STALL_NAME=fixture
if ended_by_the_deadline && ! grep -rqF "$MARKER" "$CASE" "$CALL_TMP" 2>/dev/null && [[ -z "$(ls -A "$CALL_TMP")" ]]; then pass 'the reflected marker is on no file after a deadline'; else fail "marker after a deadline (rc=$CALL_RC)"; fi
# one call reads every root: when it stalls, no root has an answer and none is clear
lane_call malware "$two" 12 MOCK_SOCKET_STALL_NAME=other
if ended_by_the_deadline; then
  "$LANE_CALL" socket_doc "$CASE/req.json" "$CASE/out.json" "$CASE/doc.json" "the Socket evidence reader ran out of time"
  [[ "$(jq -r '[.roots[] | "\(.name)=\(.outcome)"] | join(",")' "$CASE/doc.json")" == "fixture=unavailable,other=unavailable" ]] && pass 'a call that stalls leaves every root unavailable, never clear' || fail "a stalled call: $(cat "$CASE/doc.json")"
else
  fail "stall after a block: rc=$CALL_RC $(cat "$CASE/call.err")"
fi

# --- 11. one call for all that a project command introduces ---------------------------------------------------------------
three='{"roots":[{"name":"fixture","version":"1.0.0"},{"name":"@corp/inner","version":"1.0.0"},{"name":"other","version":"2.0.0"}],"cached":[{"name":"fixture","version":"1.0.0"}]}'
for row in 'clean|fixture=clear,@corp/inner=unavailable,other=clear|1' 'low|fixture=adverse,@corp/inner=unavailable,other=adverse|1' \
    'malware|fixture=blocked,@corp/inner=unavailable,other=blocked|1' 'rate|fixture=rate_limited,@corp/inner=unavailable,other=rate_limited|2' \
    'other|fixture=unavailable,@corp/inner=unavailable,other=unavailable|2'; do
  IFS='|' read -r mode want calls_twice <<<"$row"
  prepare_case "batch-$mode"
  register_corp
  reading "$mode" "$three" MOCK_SOCKET_BATCH_LOG="$CASE/batch.log"
  if [[ "$RC" == 0 && "$SAID" == "$want" && "$(cat "$CASE/batch.log" 2>/dev/null || true)" == "package shallow pkg:npm/fixture@1.0.0 pkg:npm/other@2.0.0 --json" ]]; then
    pass "batch, $mode: one call without the private name, $want"
  else
    fail "batch, $mode: rc=$RC $SAID asked=$(cat "$CASE/batch.log" 2>/dev/null || true) err=$ERRTXT"
  fi
  # a score that was read is in the cache for the next command; a failure is not
  reading "$mode" "$three" MOCK_SOCKET_BATCH_LOG="$CASE/batch.log"
  [[ "$RC" == 0 && "$SAID" == "$want" && "$(calls)" == "$calls_twice" ]] && pass "batch, $mode: $calls_twice call(s) after a second command" || fail "batch, $mode, again: rc=$RC $SAID calls=$(calls)"
done
# a registry file that cannot be read keeps every name here
prepare_case batch-unreadable-registries
printf '{"registries":{"corp":{}}}\n' > "$CASE_RUN_CONFIG/private-registries.json"
reading clean "$three"
[[ "$RC" == 0 && "$SAID" == 'fixture=unavailable,@corp/inner=unavailable,other=unavailable' && "$(calls)" == 0 ]] && pass 'with private registries that cannot be read, no name is sent' || fail "unreadable registries: rc=$RC $SAID calls=$(calls)"
# the gate of a package finds what the batch read, and asks nothing
prepare_case batch-then-gate
reading clean "$three"
audit clean - fixture@1.0.0 --ecosystem npm --gate install --op install MOCK_RELEASE_FRESH=1
[[ "$RC" == 0 && "$(calls)" == 1 ]] && pass 'a fresh release the batch scored passes the install gate with no question and no call' || fail "gate after the batch: rc=$RC calls=$(calls) $ERRTXT"
# --- 12. the prefetch: the same call for what a project's lockfile holds, within a quota ------------------------------------
prefetch() { # <mock mode> <units left>
  RC=0
  OUT="$(env HOME="$CASE_HOME" PATH="$MOCKBIN:/usr/bin:/bin" MOCK_SOCKET_LOG="$CASE_LOG" MOCK_SOCKET_BATCH_LOG="$CASE/batch.log" MOCK_SOCKET_MODE="$1" MOCK_SOCKET_QUOTA="$2" \
    SOCKET_SECURITY_API_TOKEN="$MARKER" "$SAFE_AUDIT" socket-prefetch "$CASE/project" </dev/null 2>&1)" || RC=$?
}
prefetch_case() {
  prepare_case "$1"
  register_corp
  mkdir -p "$CASE/project"
  printf '{"name":"p","version":"1.0.0"}\n' > "$CASE/project/package.json"
  jq -n '{name: "p", version: "1.0.0", lockfileVersion: 3, packages: ({"": {name: "p", version: "1.0.0"}}
    + ([["fixture","1.0.0"],["other","2.0.0"],["@corp/inner","1.0.0"]] | map({key: "node_modules/\(.[0])", value: {version: .[1],
        resolved: "https://registry.npmjs.org/\(.[0])/-/x-\(.[1]).tgz", integrity: "sha512-AAAA"}}) | from_entries))}' > "$CASE/project/package-lock.json"
}
prefetch_case prefetch
prefetch clean 500
if [[ "$RC" == 0 && "$OUT" == *'2 public package(s) in 1 lockfile(s)'*'2 scored now (100 of today'* && "$(cat "$CASE/batch.log")" == 'package shallow pkg:npm/fixture@1.0.0 pkg:npm/other@2.0.0 --json' ]]; then
  pass 'prefetch: one call for the public packages of the lockfile, the private name stays here'
else fail "prefetch: rc=$RC $OUT asked=$(cat "$CASE/batch.log" 2>/dev/null || true)"; fi
prefetch clean 500
[[ "$RC" == 0 && "$OUT" == *'2 had a score or none to expect, 0 scored now'* && "$(wc -l < "$CASE/batch.log")" == 1 ]] && pass 'prefetch: a second run asks nothing' || fail "prefetch, again: rc=$RC $OUT"
: > "$CASE_LOG"
audit clean - fixture@1.0.0 --ecosystem npm --gate install --op install MOCK_RELEASE_FRESH=1
[[ "$RC" == 0 && "$(calls)" == 0 ]] && pass 'prefetch: a fresh release it scored passes the install gate with no question and no call' || fail "gate after the prefetch: rc=$RC calls=$(calls) $ERRTXT"
! grep -rqF "$MARKER" "$CASE" && [[ "$OUT" != *"$MARKER"* ]] && pass 'prefetch: the credential is in no output, argument or file' || fail 'prefetch: the credential is somewhere'
prefetch_case prefetch-quota
prefetch clean 250
[[ "$RC" == 0 && ! -e "$CASE/batch.log" && "$OUT" == *'250 units are left of the Socket quota'* ]] && pass 'prefetch: it leaves the quota of the commands alone, and that is no failure' || fail "prefetch, little quota: rc=$RC $OUT"
prefetch_case prefetch-malware
prefetch malware 500
[[ "$RC" == 20 && "$OUT" == *'Socket knows fixture@1.0.0 (npm) as malware'* ]] && pass 'prefetch: known malware in a lockfile is named, and is the only failure (20)' || fail "prefetch, malware: rc=$RC $OUT"
prefetch_case prefetch-outage
prefetch other 500
[[ "$RC" == 0 && "$OUT" == *'it stopped, and the next run goes on from there'* ]] && pass 'prefetch: an outage is one line and no failure' || fail "prefetch, outage: rc=$RC $OUT"

printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
