#!/usr/bin/env bash
# What a SET variable that is not read any more does, and what the programs say about the roots (ticket 1682, B2). Held here: no variable, no HOME and no XDG variable decides a root (a store named by
# the environment is not read, a grant in it is not honoured, a block in the record's store is always consulted); the dispatcher says once, on one stderr line printed before anything else, which
# variables it ignores and what replaces them, and the programs it starts say nothing; a refusal stays the last line; HOME gets no line; `safe status`, `safe doctor` and `safe doctor --json` print the
# roots, say when they are not the passwd home's defaults, show the Socket cache directory in use and where it comes from (the configuration key or the default), and list the ignored variables; a
# development checkout with no record never touches the home.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=tests/lib/safe-core.sh
. "$ROOT/tests/lib/safe-core.sh"

PASS_COUNT=0; FAIL_COUNT=0
pass() { printf 'ok - %s\n' "$*"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { printf 'not ok - %s\n' "$*" >&2; FAIL_COUNT=$((FAIL_COUNT + 1)); }
command -v jq >/dev/null || { fail "jq is required"; exit 1; }

W="$SAFE_TEST_ROOT/ignored"; mkdir -p "$W"
safe_core_test_prepare "$ROOT" "$W/safe-core" || { [[ "${SAFE_TEST_STRICT:-}" != 1 ]] || { fail "safe-core cannot be built"; exit 1; }; exit 0; }
L="$(safe_test_layout "$ROOT" "$W/layout" --roots-under "$W/roots")" || { fail "layout"; exit 1; }
CFG="$(safe_test_root "$L" config)"; DATA="$(safe_test_root "$L" data)"
OTHER="$W/other"; mkdir -p "$OTHER/run" "$OTHER/audit" "$OTHER/data" "$CFG/run" "$DATA/run"
printf '{"packages":{}}\n' > "$CFG/run/host-allow.json"; printf '{"packages":{}}\n' > "$CFG/run/blocked.json"
printf '{"packages":{"elsewhere-pkg":{"version":"1.0.0","sha":"a","ecosystem":"npm","added":"2026-08-27"}}}\n' > "$OTHER/run/host-allow.json"
printf '{"packages":{}}\n' > "$OTHER/run/blocked.json"
printf '{"packages":{"malice-pkg":{"reason":"known-bad","added":"2026-08-27"}}}\n' > "$CFG/run/blocked.json"

# every name that used to name a root, pointing at another store, set at once
OLD=(SAFE_CONFIG_DIR="$OTHER" SAFE_DATA_DIR="$OTHER/data" SAFE_RUN_CONFIG_DIR="$OTHER/run" SAFE_RUN_DATA_DIR="$OTHER/data/run" SAFE_AUDIT_CONFIG_DIR="$OTHER/audit" SAFE_AUDIT_DATA_DIR="$OTHER/data/audit"
     SAFE_BIN_DIR="$OTHER/bin" SAFE_ZSH_COMPLETION_DIR="$OTHER/z" SAFE_ZSHRC="$OTHER/zshrc" SAFE_RUN_TRUST_OVERRIDE=1 SAFE_RUN_SEED_DIR="$OTHER/seed" SAFE_AUDIT_SOCKET_CACHE_DIR="$OTHER/socket"
     SAFE_AUDIT_AUDIT_LOG="$OTHER/log.jsonl" SAFE_AUDIT_HOST_ALLOW_LOG="$OTHER/ha.jsonl" SAFE_AUDIT_BIN_DIR="$OTHER/abin")

# --- 1. the programs read the record, and nothing a variable names ----------------------------------------------------------------------------------
probe_run() { env "${OLD[@]}" SAFE_RUN_NO_INIT=1 SAFE_TEST_RUN="$L/safe-run" bash -c "$1" safe-run 2>"$W/probe.err"; }
out="$(probe_run 'set -- version; source "$SAFE_TEST_RUN" >/dev/null; PKG_VERSION_USER_SPECIFIED=1; if in_host_allow elsewhere-pkg 1.0.0; then echo GRANTED; else echo DECLINED; fi')"
[[ "$out" == DECLINED ]] && pass "a grant in the store a variable names is not honoured (safe-run), with every old selector and the trust token set" || fail "grant elsewhere: $out"
out="$(probe_run 'set -- version; source "$SAFE_TEST_RUN" >/dev/null; for p in malice-pkg fine-pkg; do if in_blocked "$p"; then echo "$p BLOCKED"; else echo "$p CLEAR"; fi; done' | tr '\n' ';')"
[[ "$out" == "malice-pkg BLOCKED;fine-pkg CLEAR;" ]] && pass "a block in the record's store is consulted whatever store a variable names empty" || fail "block: $out"
out="$(probe_run 'set -- version; source "$SAFE_TEST_RUN" >/dev/null; printf "%s\n%s\n" "$CONFIG_DIR" "$DATA_DIR"')"
[[ "$out" == "$CFG/run"$'\n'"$DATA/run" ]] && pass "safe-run keeps its stores at <config>/run and <data>/run of the record" || fail "safe-run roots: $out"
out="$(env "${OLD[@]}" SAFE_AUDIT_NO_INIT=1 SAFE_TEST_AUDIT="$L/safe-audit" bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; printf "%s\n%s\n%s\n%s\n" "$CONFIG_DIR" "$DATA_DIR" "$RUN_STORE_DIR" "$(socket_cache_dir)"' 2>/dev/null)"
[[ "$out" == "$CFG/audit"$'\n'"$DATA/audit"$'\n'"$CFG/run"$'\n'"$(safe_test_root "$L" cache)/socket" ]] && pass "safe-audit keeps its state at <config>/audit, <data>/audit, <config>/run and <cache>/socket of the record" || fail "safe-audit roots: $out"
out="$(env "${OLD[@]}" bash -c "SAFE_ROOT_RUN_CONFIG='$CFG/run'; source '$L/safe-gate-lib.sh'; if safe_gate_host_allow_matches elsewhere-pkg@1.0.0 npm; then echo MATCH; else echo NOMATCH; fi" 2>/dev/null)"
[[ "$out" == NOMATCH ]] && pass "the install gate library takes no store from the environment" || fail "gate-lib: $out"

# the record's store decides for the dispatcher too: a grant in the record's store is honoured with the old variables pointing elsewhere
printf '{"packages":{"home-pkg":{"version":"1.0.0","sha":"a","ecosystem":"npm","added":"2026-08-27"}}}\n' > "$CFG/run/host-allow.json"
out="$(probe_run 'set -- version; source "$SAFE_TEST_RUN" >/dev/null; PKG_VERSION_USER_SPECIFIED=1; if in_host_allow home-pkg 1.0.0; then echo GRANTED; else echo DECLINED; fi')"
[[ "$out" == GRANTED ]] && pass "a grant in the record's store is honoured while every old selector names another directory" || fail "grant in the record's store: $out"
printf '{"packages":{}}\n' > "$CFG/run/host-allow.json"

# --- 2. the ignored-variable line --------------------------------------------------------------------------------------------------------------------
run_safe() { # <env words...> -- <args...> : stdout in $W/o, stderr in $W/e
  local -a envs=(); while (( $# )) && [[ "$1" != -- ]]; do envs+=("$1"); shift; done; shift
  RC=0; ( cd "$W" && env ${envs[@]+"${envs[@]}"} "$L/safe" "$@" ) >"$W/o" 2>"$W/e" || RC=$?
}
run_safe -- version
[[ ! -s "$W/e" ]] && pass "no variable set: no line" || fail "a line without a variable: $(cat "$W/e")"
run_safe HOME="$W/some-home" XDG_CONFIG_HOME="$W/xdg" -- version
[[ ! -s "$W/e" ]] && pass "HOME and XDG_* get no line (a harness isolates with them)" || fail "HOME/XDG line: $(cat "$W/e")"
run_safe SAFE_AUDIT_SOCKET_CACHE_DIR="$W/profile-cache" SAFE_CONFIG_DIR="$CFG" -- version
if [[ "$(grep -c '' "$W/e")" == 1 && "$(head -n1 "$W/e")" == "safe: ignoring SAFE_CONFIG_DIR, SAFE_AUDIT_SOCKET_CACHE_DIR from the environment"* && "$(cat "$W/e")" == *"install.socket.cache_dir"* ]]; then
  pass "a set variable is named once, on one stderr line, with its replacement (the Socket cache: the configuration key install.socket.cache_dir); a value equal to the record's still earns it"
else fail "ignored line: $(cat "$W/e")"; fi
run_safe "${OLD[@]}" SAFE_AUDIT_BIN="$W/x" SAFE_GATE_LIB="$W/y" SAFE_AGENT_CONTRACT="$W/c" -- version
if [[ "$(grep -c '' "$W/e")" == 1 && "$(cat "$W/e")" == *"SAFE_AUDIT_BIN"*"SAFE_GATE_LIB"*"SAFE_AGENT_CONTRACT"*"components are the ones beside safe"* && "$(cat "$W/e")" == *"nothing to bless"* ]]; then
  pass "every name part A, B1 and B2 ignore is on the one line"
else fail "all names: $(cat "$W/e")"; fi
# the line is the first thing printed, and a refusal stays the last line: a layout whose record is gone refuses 100 after it
mv "$L/safe-roots" "$W/roots.away"
run_safe SAFE_CONFIG_DIR="$CFG" -- status
if [[ "$RC" == 100 && "$(grep -c '' "$W/e")" == 2 && "$(sed -n 1p "$W/e")" == "safe: ignoring SAFE_CONFIG_DIR"* && "$(sed -n 2p "$W/e")" == *"the roots record is missing"* ]]; then
  pass "the ignored-variable line comes first and the refusal (exit 100, the roots record) stays the last line"
else fail "refusal order: rc=$RC $(cat "$W/e")"; fi
mv "$W/roots.away" "$L/safe-roots"
# the programs the dispatcher starts say nothing
run_safe "${OLD[@]}" -- audit --version
[[ "$(grep -c '^safe: ignoring' "$W/e")" == 1 ]] && pass "a command that starts safe-audit prints the line once (the child prints nothing)" || fail "child line: $(cat "$W/e")"
RC=0; env "${OLD[@]}" "$L/safe-audit" --version >"$W/o" 2>"$W/e" || RC=$?
[[ ! -s "$W/e" ]] && pass "safe-audit run on its own prints no ignored-variable line" || fail "safe-audit line: $(cat "$W/e")"
RC=0; env "${OLD[@]}" SAFE_RUN_NO_INIT=1 "$L/safe-run" --version >"$W/o" 2>"$W/e" || RC=$?
[[ ! -s "$W/e" ]] && pass "safe-run run on its own prints no ignored-variable line" || fail "safe-run line: $(cat "$W/e")"

# --- 3. status, doctor, doctor --json -----------------------------------------------------------------------------------------------------------------
KEYDIR="$W/socket-by-key"
printf '{"install":{"socket":{"cache_dir":"%s"}}}\n' "$KEYDIR" > "$CFG/run/config.json"
run_safe SAFE_AUDIT_SOCKET_CACHE_DIR="$W/socket-by-variable" SAFE_BIN_DIR="$OTHER/bin" -- doctor --json
if jq -e --arg k "$KEYDIR" --arg v "$W/socket-by-variable" '.roots.socket_cache.dir == $k and (.roots.socket_cache.origin | test("install.socket.cache_dir")) and (.ignored_variables | index("SAFE_AUDIT_SOCKET_CACHE_DIR") != null and index("SAFE_BIN_DIR") != null) and (.roots.socket_cache.dir != $v)' "$W/o" >/dev/null; then
  pass "doctor --json: the Socket cache directory is the key's, its origin says so, and the variable is in ignored_variables"
else fail "doctor --json socket cache: $(jq -c '.roots.socket_cache, .ignored_variables' "$W/o" 2>&1)"; fi
printf '{}\n' > "$CFG/run/config.json"
run_safe -- doctor --json
if jq -e --arg c "$(safe_test_root "$L" cache)/socket" '.roots.socket_cache.dir == $c and (.roots.socket_cache.origin | test("default"))' "$W/o" >/dev/null; then pass "doctor --json: without the key the Socket cache is the default under the cache root, and says so"; else fail "default socket cache: $(jq -c .roots.socket_cache "$W/o")"; fi
if jq -e --arg h "$(safe_test_root "$L" home)" --arg r "$L/safe-roots" '.roots.source == "record" and .roots.record == $r and .roots.home == $h and (.roots.defaults_of_passwd_home == false) and (.roots.differing | index("config") != null) and (.ignored_variables == [])' "$W/o" >/dev/null; then
  pass "doctor --json: the roots object names the record, the seven roots, and the keys that are not the passwd home's defaults"
else fail "roots object: $(jq -c .roots "$W/o")"; fi
# additions only: every key the document had before B2 is still there
if jq -e 'has("command") and has("version") and has("tools") and has("paths") and has("dispatch") and has("dependencies") and has("environment") and has("features") and (.paths | has("config_dir") and has("data_dir") and has("safe") and has("safe_run") and has("safe_audit"))' "$W/o" >/dev/null; then
  pass "doctor --json keeps every key it had (the new ones are additions)"
else fail "doctor --json lost a key: $(jq -c 'keys' "$W/o")"; fi
run_safe -- status
if grep -q '^=== roots ===' "$W/o" && grep -q 'NOT the defaults of the passwd home' "$W/o" && grep -q "socket cache: $(safe_test_root "$L" cache)/socket (the default, under the cache root)" "$W/o"; then pass "status prints the roots, the Socket cache and that they are not the passwd home's defaults"; else fail "status roots: $(sed -n 1,16p "$W/o")"; fi
run_safe -- doctor
grep -q 'NOT the defaults of the passwd home' "$W/o" && pass "doctor says so too" || fail "doctor text: $(sed -n 1,12p "$W/o")"

# --- 4. a development checkout with no record never touches the home ---------------------------------------------------------------------------------
DEV="$W/dev"; mkdir -p "$DEV/bin" "$DEV/lib" "$DEV/share" "$DEV/docs/contract"
for f in safe safe-run safe-audit; do cp "$ROOT/bin/$f" "$DEV/bin/$f"; done
cp "$ROOT/lib/gate-lib.sh" "$DEV/lib/"; cp "$ROOT/share/tools.list" "$DEV/share/"; cp "$ROOT/docs/contract/agent-contract.json" "$DEV/docs/contract/"; cp "$W/safe-core" "$DEV/bin/safe-core"
HOMEDIR="$W/dev-home"; mkdir -p "$HOMEDIR"
RC=0; ( cd "$W" && env HOME="$HOMEDIR" "$DEV/bin/safe" status ) >"$W/o" 2>"$W/e" || RC=$?
if [[ "$RC" == 0 && -z "$(find "$HOMEDIR" -mindepth 1 -print -quit)" ]] && grep -q 'development checkout: no record' "$W/o" && [[ -d "$DEV/.safe-dev-roots" ]]; then
  pass "a development checkout with no record: nothing is written under HOME, the report says it is a checkout's roots"
else fail "dev checkout: rc=$RC home=$(ls -A "$HOMEDIR") $(sed -n 1,6p "$W/o")"; fi
RC=0; ( cd "$W" && env HOME="$HOMEDIR" SAFE_RUN_NO_INIT=0 "$DEV/bin/safe-run" status ) >"$W/o" 2>"$W/e" || RC=$?
[[ "$RC" == 0 && -z "$(find "$HOMEDIR" -mindepth 1 -print -quit)" && -d "$DEV/.safe-dev-roots/config/run" ]] && pass "a development checkout's runner keeps its state under the checkout's .safe-dev-roots, never HOME" || fail "dev runner: home=$(ls -A "$HOMEDIR")"

printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
