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
safe_test_setup_isolation status || exit 1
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
probe_run() { env "${OLD[@]}" SAFE_TEST_RUN="$L/safe-run" bash -c "$1" safe-run 2>"$W/probe.err"; }
out="$(probe_run 'set -- --no-init version; source "$SAFE_TEST_RUN" >/dev/null; PKG_VERSION_USER_SPECIFIED=1; if in_host_allow elsewhere-pkg 1.0.0; then echo GRANTED; else echo DECLINED; fi')"
[[ "$out" == DECLINED ]] && pass "a grant in the store a variable names is not honoured (safe-run), with every old selector and the trust token set" || fail "grant elsewhere: $out"
out="$(probe_run 'set -- --no-init version; source "$SAFE_TEST_RUN" >/dev/null; for p in malice-pkg fine-pkg; do if in_blocked "$p"; then echo "$p BLOCKED"; else echo "$p CLEAR"; fi; done' | tr '\n' ';')"
[[ "$out" == "malice-pkg BLOCKED;fine-pkg CLEAR;" ]] && pass "a block in the record's store is consulted whatever store a variable names empty" || fail "block: $out"
out="$(probe_run 'set -- --no-init version; source "$SAFE_TEST_RUN" >/dev/null; printf "%s\n%s\n" "$CONFIG_DIR" "$DATA_DIR"')"
[[ "$out" == "$CFG/run"$'\n'"$DATA/run" ]] && pass "safe-run keeps its stores at <config>/run and <data>/run of the record" || fail "safe-run roots: $out"
out="$(env "${OLD[@]}" "$L/safe-audit" --no-init status 2>&1)"
[[ "$out" == *"config: $CFG/audit"$'\n'"data:   $DATA/audit"$'\n'* && "$out" != *"$OTHER"* ]] && pass "safe-audit keeps its state at <config>/audit and <data>/audit of the record" || fail "safe-audit roots: $out"
RC=0; env "${OLD[@]}" "$L/safe-audit" --no-init package-audit malice-pkg@1.0.0 >"$W/o" 2>"$W/e" </dev/null || RC=$?
[[ "$RC" == 20 ]] && grep -q '^Blocklist: *BLOCK' "$W/o" && pass "safe-audit reads the blocklist of the record's store whatever store a variable names empty" || fail "safe-audit blocklist: rc=$RC $(tail -n 3 "$W/o" "$W/e")"
out="$(env "${OLD[@]}" bash -c "SAFE_ROOT_RUN_CONFIG='$CFG/run'; source '$L/safe-gate-lib.sh'; if safe_gate_host_allow_matches elsewhere-pkg@1.0.0 npm; then echo MATCH; else echo NOMATCH; fi" 2>/dev/null)"
[[ "$out" == NOMATCH ]] && pass "the install gate library takes no store from the environment" || fail "gate-lib: $out"

# the record's store decides for the dispatcher too: a grant in the record's store is honoured with the old variables pointing elsewhere
printf '{"packages":{"home-pkg":{"version":"1.0.0","sha":"a","ecosystem":"npm","added":"2026-08-27"}}}\n' > "$CFG/run/host-allow.json"
out="$(probe_run 'set -- --no-init version; source "$SAFE_TEST_RUN" >/dev/null; PKG_VERSION_USER_SPECIFIED=1; if in_host_allow home-pkg 1.0.0; then echo GRANTED; else echo DECLINED; fi')"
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
if [[ "$(grep -c '' "$W/e")" == 1 && "$(head -n1 "$W/e")" == "safe: ignoring SAFE_AUDIT_SOCKET_CACHE_DIR, SAFE_CONFIG_DIR from the environment"* && "$(cat "$W/e")" == *"install.socket.cache_dir"* ]]; then
  pass "a set variable is named once, on one stderr line, with its replacement (the Socket cache: the configuration key install.socket.cache_dir); a value equal to the record's still earns it"
else fail "ignored line: $(cat "$W/e")"; fi
run_safe "${OLD[@]}" SAFE_AUDIT_BIN="$W/x" SAFE_GATE_LIB="$W/y" SAFE_AGENT_CONTRACT="$W/c" -- version
if [[ "$(grep -c '' "$W/e")" == 1 && "$(cat "$W/e")" == *"SAFE_AGENT_CONTRACT"*"SAFE_AUDIT_BIN"*"SAFE_GATE_LIB"*"components are the ones beside safe"* && "$(cat "$W/e")" == *"nothing to bless"* ]]; then
  pass "every name part A, B1 and B2 ignore is on the one line"
else fail "all names: $(cat "$W/e")"; fi
# a refusal stays the last line: a layout whose record is gone refuses 100. The Bash dispatcher names the variable before it reads the record, the compiled one after
mv "$L/safe-roots" "$W/roots.away"
run_safe SAFE_CONFIG_DIR="$CFG" -- status
if [[ "$RC" == 100 && "$(grep -v '^safe: ignoring SAFE_CONFIG_DIR' "$W/e")" == "$(tail -n1 "$W/e")" && "$(tail -n1 "$W/e")" == *"the roots record is missing"* ]]; then
  pass "a refusal (exit 100, the roots record) stays the last line after the ignored-variable line"
else fail "refusal order: rc=$RC $(cat "$W/e")"; fi
mv "$W/roots.away" "$L/safe-roots"
# the programs the dispatcher starts say nothing
run_safe "${OLD[@]}" -- audit --version
[[ "$(grep -c '^safe: ignoring' "$W/e")" == 1 ]] && pass "a command that starts safe-audit prints the line once (the child prints nothing)" || fail "child line: $(cat "$W/e")"
RC=0; env "${OLD[@]}" "$L/safe-audit" --version >"$W/o" 2>"$W/e" || RC=$?
[[ ! -s "$W/e" ]] && pass "safe-audit run on its own prints no ignored-variable line" || fail "safe-audit line: $(cat "$W/e")"
RC=0; env "${OLD[@]}" "$L/safe-run" --no-init --version >"$W/o" 2>"$W/e" || RC=$?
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
for f in safe safe-run; do cp "$ROOT/bin/$f" "$DEV/bin/$f"; done; cp "$W/safe-core" "$DEV/bin/safe-audit"
cp "$ROOT/lib/gate-lib.sh" "$DEV/lib/"; cp "$ROOT/share/tools.list" "$DEV/share/"; cp "$ROOT/docs/contract/agent-contract.json" "$DEV/docs/contract/"; cp "$W/safe-core" "$DEV/bin/safe-core"
HOMEDIR="$W/dev-home"; mkdir -p "$HOMEDIR"
RC=0; ( cd "$W" && env HOME="$HOMEDIR" "$DEV/bin/safe" status ) >"$W/o" 2>"$W/e" || RC=$?
if [[ "$RC" == 0 && -z "$(find "$HOMEDIR" -mindepth 1 -print -quit)" ]] && grep -q 'development checkout: no record' "$W/o" && [[ -d "$DEV/.safe-dev-roots" ]]; then
  pass "a development checkout with no record: nothing is written under HOME, the report says it is a checkout's roots"
else fail "dev checkout: rc=$RC home=$(ls -A "$HOMEDIR") $(sed -n 1,6p "$W/o")"; fi
RC=0; ( cd "$W" && env HOME="$HOMEDIR" "$DEV/bin/safe-run" status ) >"$W/o" 2>"$W/e" || RC=$?
[[ "$RC" == 0 && -z "$(find "$HOMEDIR" -mindepth 1 -print -quit)" && -d "$DEV/.safe-dev-roots/config/run" ]] && pass "a development checkout's runner keeps its state under the checkout's .safe-dev-roots, never HOME" || fail "dev runner: home=$(ls -A "$HOMEDIR")"


# --- 5. the passwd home, read as the installer reads it; and said when it cannot be read ---------------------------------------------------------------
# The report's lookup is the dispatcher's own text with the passwd file and the uid replaced by scratch ones (the real file and the caller's uid cannot be changed by a suite).
PWF="$W/passwd"; ME=4242
roots_json_with() { # <passwd file> <getent stub body> [HOME of the layout]: the document safe_roots_json prints, for the layout $L
  local file="$1" stub="$2"
  ( set +e
    text="$(sed -n '/^safe_roots_json()/,/^}/p;/^safe_socket_cache_resolve()/,/^}$/p' "$ROOT/bin/safe" | sed -e "s#/etc/passwd#$file#g" -e "s#\$UID#$ME#g")"
    getent() { eval "$stub"; }
    SAFE_ROOT_SOURCE=record SAFE_ROOT_RECORD="$L/safe-roots" SAFE_ROOT_HOME="$(safe_test_root "$L" home)" SAFE_ROOT_CONFIG="$(safe_test_root "$L" config)" SAFE_ROOT_DATA="$(safe_test_root "$L" data)" \
      SAFE_ROOT_BIN="$L" SAFE_ROOT_COMPLETIONS="$(safe_test_root "$L" completions)" SAFE_ROOT_CACHE="$(safe_test_root "$L" cache)" SAFE_ROOT_ZSHRC="$(safe_test_root "$L" zshrc)" SAFE_ROOT_RUN_CONFIG="$CFG/run"
    eval "$text"; safe_roots_json )
}
LH="$(safe_test_root "$L" home)"
# the user is in the file: the home is the file's
printf 'other:x:1:1::/nowhere:/bin/sh\nme:x:%s:%s::%s:/bin/bash\n' "$ME" "$ME" "$LH" > "$PWF"
if [[ "$(roots_json_with "$PWF" 'return 1' | jq -c '[.passwd_home, .defaults_of_passwd_home == false]')" == "[\"$LH\",true]" ]]; then pass "the passwd home is the one /etc/passwd names (the layout's other roots are not its defaults)"; else fail "passwd file: $(roots_json_with "$PWF" 'return 1' | jq -c .)"; fi
# the user is held by the name service only (systemd-homed, LDAP): the installer's answer, never "NOT the defaults" on a default machine
: > "$PWF"; mkdir -p "$W/nss"
D_HOME="$W/nss/home"; L2="$(safe_test_layout "$ROOT" "$W/layout-nss" --roots-under "$D_HOME" --root home="$D_HOME" --root config="$D_HOME/.config/safe" --root data="$D_HOME/.local/share/safe" --root bin="$W/layout-nss" --root completions="$D_HOME/.local/share/zsh/site-functions" --root cache="$D_HOME/.cache/safe" --root zshrc="$D_HOME/.zshrc")" || fail "layout of the name service case"
nss_json="$( ( set +e
  text="$(sed -n '/^safe_roots_json()/,/^}/p;/^safe_socket_cache_resolve()/,/^}$/p' "$ROOT/bin/safe" | sed -e "s#/etc/passwd#$PWF#g" -e "s#\$UID#$ME#g")"
  getent() { printf 'me:*:%s:%s::%s:/bin/bash\n' "$ME" "$ME" "$D_HOME"; }
  SAFE_ROOT_SOURCE=record SAFE_ROOT_RECORD="$L2/safe-roots" SAFE_ROOT_HOME="$D_HOME" SAFE_ROOT_CONFIG="$D_HOME/.config/safe" SAFE_ROOT_DATA="$D_HOME/.local/share/safe" SAFE_ROOT_BIN="$D_HOME/.local/bin" \
    SAFE_ROOT_COMPLETIONS="$D_HOME/.local/share/zsh/site-functions" SAFE_ROOT_CACHE="$D_HOME/.cache/safe" SAFE_ROOT_ZSHRC="$D_HOME/.zshrc" SAFE_ROOT_RUN_CONFIG="$CFG/run"
  eval "$text"; safe_roots_json ) )"
if [[ "$(jq -c '[.passwd_home, .defaults_of_passwd_home, .differing]' <<<"$nss_json")" == "[\"$D_HOME\",true,[]]" ]]; then pass "a user the name service holds (not /etc/passwd) is reported as on the defaults, as the installer's lookup answers"
else fail "name service passwd home: $nss_json"; fi
# nothing names the user: passwd_home "", defaults null, differing [], and the text says it could not be read
none_json="$(roots_json_with "$PWF" 'return 1')"
if [[ "$(jq -c '[.passwd_home, .defaults_of_passwd_home, .differing]' <<<"$none_json")" == '["",null,[]]' ]]; then pass "an unreadable passwd home: passwd_home \"\", defaults_of_passwd_home null, differing []"; else fail "unreadable passwd home: $none_json"; fi
report_text="$( ( set +e
  text="$(sed -n '/^safe_roots_json()/,/^}/p;/^safe_socket_cache_resolve()/,/^}$/p;/^safe_roots_report()/,/^}/p' "$ROOT/bin/safe" | sed -e "s#/etc/passwd#$PWF#g" -e "s#\$UID#$ME#g")"
  getent() { return 1; }
  SAFE_IGNORED_VARIABLES=()
  SAFE_ROOT_SOURCE=record SAFE_ROOT_RECORD="$L/safe-roots" SAFE_ROOT_HOME="$LH" SAFE_ROOT_CONFIG="$(safe_test_root "$L" config)" SAFE_ROOT_DATA="$(safe_test_root "$L" data)" SAFE_ROOT_BIN="$L" \
    SAFE_ROOT_COMPLETIONS="$(safe_test_root "$L" completions)" SAFE_ROOT_CACHE="$(safe_test_root "$L" cache)" SAFE_ROOT_ZSHRC="$(safe_test_root "$L" zshrc)" SAFE_ROOT_RUN_CONFIG="$CFG/run"
  eval "$text"; safe_roots_report ) )"
if grep -q 'passwd home could not be read' <<<"$report_text" && ! grep -q 'NOT the defaults' <<<"$report_text"; then pass "the text says the passwd home could not be read, never \"NOT the defaults\""; else fail "report text: $report_text"; fi

# --- 5b. the Socket cache directory: the key (absolute after ~), the default, and a value that is refused -------------------------------------------------
cache_report() { # <config.json text or ->: doctor --json's roots.socket_cache, status and doctor text
  if [[ "$1" == - ]]; then rm -f "$CFG/run/config.json"; else printf '%s\n' "$1" > "$CFG/run/config.json"; fi
  run_safe -- doctor --json; SC_JSON="$(jq -c '.roots.socket_cache' "$W/o" 2>/dev/null)"
  run_safe -- status; SC_STATUS="$(grep 'socket cache:' "$W/o")"
  run_safe -- doctor; SC_DOCTOR="$(grep 'socket cache:' "$W/o")"
}
CACHE_ROOT="$(safe_test_root "$L" cache)"
cache_report '{"install":{"socket":{"cache_dir":"~/synced/socket"}}}'
if [[ "$(jq -r '.dir' <<<"$SC_JSON")" == "$(safe_test_root "$L" home)/synced/socket" && "$(jq -r '.origin' <<<"$SC_JSON")" == "the configuration key install.socket.cache_dir" ]]; then pass "socket cache origin 1: the key (a leading ~/ is the record's home)"
else fail "socket cache origin, key: $SC_JSON"; fi
cache_report -
if [[ "$(jq -r '.dir' <<<"$SC_JSON")" == "$CACHE_ROOT/socket" && "$(jq -r '.origin' <<<"$SC_JSON")" == "the default, under the cache root" ]]; then pass "socket cache origin 2: the default under the record's cache root"
else fail "socket cache origin, default: $SC_JSON"; fi
cache_report '{"install":{"socket":{"cache_dir":"relative/cache"}}}'
if [[ "$(jq -r '.dir' <<<"$SC_JSON")" == "$CACHE_ROOT/socket" && "$(jq -r '.origin' <<<"$SC_JSON")" == *"not an absolute path (relative/cache)"* && "$SC_STATUS" == *"not an absolute path"* && "$SC_DOCTOR" == *"not an absolute path"* ]]; then
  pass "socket cache origin 3: a relative value is refused, the default is used, and the JSON, status and doctor say so"
else fail "socket cache origin, refused: $SC_JSON | $SC_STATUS | $SC_DOCTOR"; fi
rm -f "$CFG/run/config.json"

# --- 5c. the operator override the release updater prints carries the record's roots when they are not the defaults ----------------------------------------------------------
manual_line() { # <passwd home> <record layout dir> [bin]: the override line for that record, with the passwd file replaced
  local pwhome="$1" lay="$2" bindir="${3:-$2}"
  printf 'me:x:%s:%s::%s:/bin/bash\n' "$ME" "$ME" "$pwhome" > "$PWF"
  ( set +e
    text="$(sed -n '/^safe_roots_json()/,/^}/p;/^safe_socket_cache_resolve()/,/^}$/p;/^release_follow_manual_path()/,/^}/p' "$ROOT/bin/safe" | sed -e "s#/etc/passwd#$PWF#g" -e "s#\$UID#$ME#g")"
    getent() { return 1; }
    SAFE_ROOT_SOURCE=record SAFE_ROOT_RECORD="$lay/safe-roots" SAFE_ROOT_HOME="$(safe_test_root "$lay" home)" SAFE_ROOT_CONFIG="$(safe_test_root "$lay" config)" SAFE_ROOT_DATA="$(safe_test_root "$lay" data)" SAFE_ROOT_BIN="$bindir" \
      SAFE_ROOT_COMPLETIONS="$(safe_test_root "$lay" completions)" SAFE_ROOT_CACHE="$(safe_test_root "$lay" cache)" SAFE_ROOT_ZSHRC="$(safe_test_root "$lay" zshrc)" SAFE_ROOT_RUN_CONFIG="$CFG/run"
    eval "$text"; release_follow_manual_path "$W/checkout dir" 2>&1 )
}
dl="$(manual_line "$D_HOME" "$L2" "$D_HOME/.local/bin")"
if [[ "$dl" == *'./install.sh --all)' && "$dl" != *'--home-dir'* ]]; then pass "the override line for roots that are the passwd home's defaults is the plain ./install.sh --all"
else fail "override line, defaults: $dl"; fi
nl="$(manual_line "$W/another-passwd-home" "$L")"
if [[ "$nl" == *"--home-dir $LH"* && "$nl" == *"--config-dir $(safe_test_root "$L" config)"* && "$nl" == *"--bin-dir $L"* && "$nl" == *"--zshrc "* ]]; then pass "the override line for a relocated installation carries the record's roots as arguments"
else fail "override line, relocated: $nl"; fi

# --- 6. the suites' front guards the scratch, so the guard is held here ------------------------------------------------------------------------------
FRONT="$(safe_test_front "$L")"
RC=0; ( cd "$W" && env SAFE_RUN_CONFIG_DIR="/nonexistent-outside-the-scratch/run" "$FRONT/safe-run" --no-init status ) >"$W/o" 2>"$W/e" || RC=$?
if [[ "$RC" == 97 && ! -e /nonexistent-outside-the-scratch ]] && grep -q "outside the suite's scratch" "$W/e"; then pass "the front ends the case with its own failure for a name outside the suite's scratch (97, nothing made, the program never ran)"
else fail "front, a name outside the scratch: rc=$RC $(cat "$W/e") $(head -n 3 "$W/o")"; fi
# two names for one root: the layout's config root already holds a real run directory with content, and the case names another directory for it
mkdir -p "$W/named-run"
RC=0; ( cd "$W" && env SAFE_CONFIG_DIR="$CFG" SAFE_RUN_CONFIG_DIR="$W/named-run" "$FRONT/safe-run" --no-init status ) >"$W/o" 2>"$W/e" || RC=$?
if [[ "$RC" == 97 ]] && grep -q 'name one root, not two' "$W/e" && [[ -f "$CFG/run/host-allow.json" && ! -L "$CFG/run" ]]; then pass "the front fails loudly for two names for one root that already holds content, and leaves the content where it was"
else fail "front, two names for one root: rc=$RC $(cat "$W/e")"; fi

# --- 7. the guard that fires when a suite runs a checkout program: against a stamp, so a directory that was there before is no excuse ------------------------------------------------
FAKE="$W/fake-checkout"; mkdir -p "$FAKE/tests/lib" "$FAKE/.safe-dev-roots/config/run"
cp "$ROOT/tests/lib/test-isolation.sh" "$FAKE/tests/lib/"; printf 'old\n' > "$FAKE/.safe-dev-roots/config/run/left-by-an-earlier-run"
STAMP="$W/dev-roots-stamp"; touch "$STAMP"; sleep 0.05
guard() { ( set +eu; . "$FAKE/tests/lib/test-isolation.sh"; SAFE_TEST_DEV_ROOTS_STAMP="$STAMP"; unset SAFE_TEST_AGGREGATE; safe_test_check_dev_roots 2>/dev/null ); }
if guard; then pass "the guard is quiet when .safe-dev-roots was there before the run and nothing under it changed"; else fail "the guard fired on a directory left by an earlier run"; fi
printf 'used\n' > "$FAKE/.safe-dev-roots/config/run/written-by-this-run"
if ! guard; then pass "the guard fires when a suite used a .safe-dev-roots that was already there (a file newer than the stamp)"; else fail "the guard did not fire on a used, pre-existing .safe-dev-roots"; fi

printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
