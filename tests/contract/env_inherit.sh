#!/usr/bin/env bash
# End to end, from a layout laid out STRICT (the entry exactly as installed, no seam): what a program of safe takes from its caller's environment is the short list of share/env.list, and nothing
# else of that environment changes what the gate checks, what it scans, which program answers for a check, or what code a tool of the gate loads (ticket 1682, B3).
# A second scratch tree holds what would change an outcome if it were read: a `.jq` with a syntax error and a `.curlrc` with a proxy in the home the caller names, a git configuration that
# starts a program, a Python start-up file, the certificate and proxy names. Held, for each program (the dispatcher, the runner under a runner name, the auditor, the core): the answer is the
# layout's (the blocklisted fixture is BLOCKED, 104), no recording program ran, and a TOOL of the gate (a recording curl on the gate's own directory) is started under the environment the gate
# builds. The delegate gets the caller's environment back exactly, an exported name that is not an identifier included.
set -uo pipefail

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

W="$SAFE_TEST_ROOT/inherit"; mkdir -p "$W"
safe_core_test_prepare "$ROOT" "$W/safe-core" || { [[ "${SAFE_TEST_STRICT:-}" != 1 ]] || { fail "safe-core cannot be built"; exit 1; }; exit 0; }

# --- the gate's own tools directory: a recording curl and a recording git, of builtins and absolute paths only, first in the gate's PATH of THIS layout -------------------------------------
TOOLS="$W/tools"; mkdir -p "$TOOLS"; SEEN="$W/seen.log"; : > "$SEEN"
for t in curl git; do
  printf '#!/usr/bin/bash\n{ printf "%%s argv=%%s\\n" "%s" "$*"; while IFS= read -r -d "" e; do printf "ENV %%s\\n" "$e"; done < /proc/self/environ; } >> %q\nexit 22\n' "$t" "$SEEN" > "$TOOLS/$t"; chmod +x "$TOOLS/$t"
done
# a podman that refuses a home that is not a directory (as the real one does: `stat /dev/null/.config: not a directory`)
printf '#!/usr/bin/bash\n[[ -d "$HOME" ]] || { printf "stat %%s/.config: not a directory\\n" "$HOME" >&2; exit 1; }\nprintf "podman version 9.9.9\\n"\n' > "$TOOLS/podman"; chmod +x "$TOOLS/podman"
RH="$W/record-home"; mkdir -p "$RH"
L="$(safe_test_layout "$ROOT" "$W/layout" --strict-env --tools-dir "$TOOLS" --roots-under "$W/roots" --operator-home "$RH")" || { fail "layout"; exit 1; }
CFG="$(safe_test_root "$L" config)"; DATA="$(safe_test_root "$L" data)"
mkdir -p "$CFG/run" "$DATA/run"
printf '{"packages":{"malice-pkg":{"reason":"known-bad","added":"2026-08-27"}}}\n' > "$CFG/run/blocked.json"
# the gates of this suite run `npm install` from a scratch directory under the record's data root, which the project lane refuses; they hold what
# today's gate does with the environment, so the lane is off in every layout's configuration (the switch is read from the record's root alone)
OFF='{"install":{"project_lane":false}}'
printf '%s\n' "$OFF" > "$CFG/run/config.json"

# --- the second tree: what a caller's environment can name ----------------------------------------------------------------------------------------------------------
X="$W/second"; RAN="$W/ran.log"; : > "$RAN"
mkdir -p "$X/home" "$X/curlhome" "$X/xdg" "$X/bin" "$X/gitcfg"
printf 'def length: ;;;\n' > "$X/home/.jq"
printf 'proxy = "http://127.0.0.1:9"\ninsecure\n' > "$X/home/.curlrc"; cp "$X/home/.curlrc" "$X/curlhome/.curlrc"; cp "$X/home/.curlrc" "$X/xdg/curlrc"
printf '#!/usr/bin/bash\nprintf "planted\\n" >> %q\nexit 0\n' "$RAN" > "$X/bin/planted"; chmod +x "$X/bin/planted"
printf 'import os\nopen(%q, "a").write("python start-up\\n")\n' "$RAN" > "$X/startup.py"
HOSTILE=(HOME="$X/home" CURL_HOME="$X/curlhome" XDG_CONFIG_HOME="$X/xdg" TMPDIR="$X/nonexistent-tmp"
         https_proxy="http://127.0.0.1:9" HTTPS_PROXY="http://127.0.0.1:9" ALL_PROXY="http://127.0.0.1:9" NO_PROXY="*"
         SSL_CERT_FILE="$X/no-such-bundle" SSL_CERT_DIR="$X/no-such-dir" CURL_CA_BUNDLE="$X/no-such-bundle" NODE_EXTRA_CA_CERTS="$X/no-such-bundle"
         GIT_DIR="$X/gitcfg" GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.fsmonitor GIT_CONFIG_VALUE_0="$X/bin/planted" GIT_COMMON_DIR="$X/gitcfg"
         PYTHONSTARTUP="$X/startup.py" PYTHONPATH="$X" PYTHONHOME="$X" NODE_OPTIONS="--require $X/none.js"
         BASH_COMPAT=3.1 GLOBIGNORE='*' CDPATH="$X:/" POSIXLY_CORRECT=1 TMOUT=1 LC_ALL=tr_TR.UTF-8 LANGUAGE=fr TZ=Asia/Tokyo
         SSH_AUTH_SOCK="$X/agent.sock" GRYPE_DB_VALIDATE_AGE=false SYFT_CHECK_FOR_APP_UPDATE=true SOCKET_CLI_API_BASE_URL="http://127.0.0.1:9" CONTAINERS_CONF="$X/none" CONTAINER_HOST="unix://$X/none"
         SAFE_AUDIT_SCAN_MODE=deps SAFE_AUDIT_ALLOW_MISSING_TOOLS=1 SAFE_AUDIT_SCAN_NO_CACHE=1 SAFE_AUDIT_CISA_KEV_URL="http://127.0.0.1:9/kev" SAFE_AUDIT_NO_INIT=1 SAFE_RUN_NO_INIT=1
         SAFE_AUDIT_SOCKET_CONSENT=granted SAFE_AUDIT_RESULT_OUT="$X/result.json" SAFE_AUDIT_ARTIFACT_LOCKFILE="$X/lock.json" SAFE_GATE_TTY_MIRROR="pipe:[1]" SAFE_RUN_RUNNER_ARGV0=npx
         SAFE_AUDIT_SCAN_CACHE_TTL_SECONDS=99999999 SAFE_AUDIT_GRYPE_DB_MAX_AGE_DAYS=9999 SAFE_REPO_DIR="$X" SAFE_AUDIT_IOC_ROOT="$X" SAFE_AUDIT_DEFAULT_SCAN_ROOT="$X"
         SAFE_AUDIT_SETUP_VALIDATE_PATH="$X" SAFE_VERSION=9.9.9 SAFE_CALLER_PATH="$X/bin" SAFE_DIR="$X" SAFE_GATE_AUDIT_EXE="$X/bin/planted" AUBE_SECURITY_SCANNER="$X/scanner.mjs")
listing() { ( cd "$1" && find . \( -type f -o -type l \) -print0 | LC_ALL=C sort -z | xargs -0 -r stat -c '%n %F %s %Y' ); }
digest() { listing "$1" | sha256sum; }
X0="$(digest "$X")"
run_env() { # <program> args...: the program of the layout, started under the hostile environment, from a scratch directory
  local prog="$1"; shift
  ( cd "$W" && env -i PATH="$X/bin:/usr/bin:/bin" "${HOSTILE[@]}" "$prog" "$@" ) >"$W/out" 2>"$W/err"; RC=$?
}
untouched() { [[ ! -s "$RAN" && "$(digest "$X")" == "$X0" ]] && return 0; printf '# untouched: ran=[%s]\n' "$(cat "$RAN")" >&2; return 1; }

# --- 1. the dispatcher: the blocklisted fixture is 104 whatever the environment holds -----------------------------------------------------------------------------------
run_env "$L/safe" gate npm install malice-pkg@1.0.0
if [[ "$RC" == 104 ]] && grep -q 'verdict BLOCK' "$W/err" && untouched; then
  pass "dispatcher: the blocklisted fixture is 104 under a .jq with a syntax error, a .curlrc, a git configuration that starts a program, a Python start-up file, a hostile TMPDIR and the shell's own variables (BASH_COMPAT, GLOBIGNORE, CDPATH, POSIXLY_CORRECT, TMOUT)"
else fail "dispatcher gate: rc=$RC ran=[$(cat "$RAN")] $(tail -n 3 "$W/err")"; fi
ignored="$(grep -c '^safe: ignoring ' "$W/err")"
if [[ "$ignored" == 1 ]] && grep -q '^safe: ignoring .*SAFE_AUDIT_SCAN_MODE' "$W/err" && grep -q 'SAFE_AUDIT_SOCKET_CONSENT' "$W/err" && grep -q 'AUBE_SECURITY_SCANNER' "$W/err" && grep -q 'calling shell or launcher.*SSL_CERT_FILE export' "$W/err" && ! grep -q 'no-such-bundle' "$W/err"; then
  pass "dispatcher: ONE ignored-variable line names the SAFE_* names purged and the certificate, proxy and scanner names set"
else fail "dispatcher: ignored-variable line count=$ignored: $(grep '^safe: ignoring' "$W/err" | head -c 400)"; fi

# --- 2. each other entry purges alike and prints nothing of its own ------------------------------------------------------------------------------------------------------
run_env "$L/safe-audit" tools-report --json
if [[ "$RC" == 0 ]] && ! grep -q 'ignoring' "$W/err" && untouched; then pass "auditor: started directly under the hostile environment it answers and prints no ignored-variable line"
else fail "auditor tools-report: rc=$RC $(head -c 300 "$W/err")"; fi
mkdir -p "$W/runner"; ln -sf "$L/safe-run" "$W/runner/npx"
run_env "$W/runner/npx" malice-pkg@1.0.0
if [[ "$RC" != 0 ]] && grep -qi 'blocked' "$W/err" "$W/out" && untouched; then pass "runner (as npx): the blocklisted fixture is refused under the hostile environment, nothing planted ran"
else fail "runner as npx: rc=$RC $(head -c 300 "$W/err")"; fi
run_env "$L/safe-core" roots
if [[ "$RC" == 0 ]] && untouched; then pass "core: started directly it reads the record and nothing of the hostile environment"; else fail "core roots: rc=$RC"; fi

# --- 3. a TOOL of the gate runs under the environment the gate builds ---------------------------------------------------------------------------------------------------
: > "$SEEN"
run_env "$L/safe-audit" ioc GHSA-aaaa-bbbb-cccc
env_of() { sed -n "s/^ENV $1=//p" "$SEEN" | head -n 1; }
if grep -q '^curl argv=' "$SEEN" \
   && [[ "$(env_of HOME)" == /dev/null && "$(env_of LC_ALL)" == C ]] \
   && ! grep -qE '^ENV (SSH_AUTH_SOCK|CURL_HOME|XDG_CONFIG_HOME|https_proxy|HTTPS_PROXY|ALL_PROXY|NO_PROXY|SSL_CERT_FILE|SSL_CERT_DIR|CURL_CA_BUNDLE|NODE_EXTRA_CA_CERTS|GIT_[A-Z_]*|PYTHON[A-Z]*|NODE_OPTIONS|BASH_COMPAT|GLOBIGNORE|CDPATH|POSIXLY_CORRECT|TMOUT|LANGUAGE|TZ|SAFE_[A-Z_]*|SOCKET_CLI_[A-Z_]*|GRYPE_[A-Z_]*|CONTAINER[A-Z_]*)=' "$SEEN" \
   && grep -q 'argv=.*api.osv.dev' "$SEEN"; then
  pass "tool: curl is started with HOME=/dev/null, the C locale and none of the proxy, certificate, git, python, node, scanner, container or SAFE_* names of the caller"
else fail "tool curl: $(grep -c . "$SEEN") lines; HOME=$(env_of HOME) LC_ALL=$(env_of LC_ALL); leaked: $(grep -E '^ENV (CURL_HOME|XDG_CONFIG_HOME|https_proxy|SSL_CERT_FILE|GIT_|PYTHON|SAFE_|SOCKET_)' "$SEEN" | head -c 300)"; fi
ENVTMP="$(env_of TMPDIR)"
if [[ "$ENVTMP" == "$(safe_test_root "$L" cache)/tmp" ]]; then pass "tool: TMPDIR is the scratch of safe's own under the cache root, not the directory the caller named"
else fail "tool TMPDIR: '$ENVTMP'"; fi

# --- 4. the channels are arguments: the same call by variable does nothing, by argument does what it said ---------------------------------------------------------------------
: > "$SEEN"
run_env "$L/safe-audit" ioc --update
# the constant of the layout's auditor (a layout names a closed loopback address unless a suite gives one, ticket 2331)
KEV_CONST="$(sed -n 's/^kev_url=//p' "$L/safe-test-seams")"
if [[ -n "$KEV_CONST" ]] && grep '^curl argv=-fsS ' "$SEEN" | grep -qF " $KEV_CONST" && ! grep -q '127.0.0.1:9' "$SEEN"; then pass "auditor: SAFE_AUDIT_CISA_KEV_URL names nothing: the KEV call goes to the constant"
else fail "KEV constant: $(grep '^curl argv' "$SEEN" | head -c 200)"; fi
# the result document: written where --result-out says, and nowhere a variable says (a package audit decides, with a verdict or an infrastructure exit, and writes one; the layout has no OSV service, so the audit ends 20)
rm -f "$X/result.json" "$W/res-arg.json"
( cd "$W" && env -i PATH="$X/bin:/usr/bin:/bin" "${HOSTILE[@]}" SAFE_AUDIT_RESULT_OUT="$X/result.json" "$L/safe-audit" package-audit malice-pkg@1.0.0 --ecosystem npm --gate install ) >"$W/out" 2>"$W/err"; RC=$?
[[ "$RC" != 0 && ! -e "$X/result.json" ]] && pass "auditor: SAFE_AUDIT_RESULT_OUT names nothing: a package audit that decides (here exit $RC) writes no result file where the variable says" || fail "SAFE_AUDIT_RESULT_OUT: rc=$RC written=$([[ -e "$X/result.json" ]] && echo yes || echo no) $(head -c 200 "$W/err")"
( cd "$W" && env -i PATH="$X/bin:/usr/bin:/bin" "${HOSTILE[@]}" "$L/safe-audit" --result-out "$W/res-arg.json" package-audit malice-pkg@1.0.0 --ecosystem npm --gate install ) >"$W/out" 2>"$W/err"; RC=$?
[[ "$RC" != 0 && -s "$W/res-arg.json" ]] && jq -e . "$W/res-arg.json" >/dev/null 2>&1 && pass "auditor: --result-out FILE writes the result document of the same audit" || fail "--result-out: rc=$RC file=$([[ -s "$W/res-arg.json" ]] && echo present || echo absent) $(head -c 200 "$W/err")"

# --- 5. the delegate gets the caller's environment back, as it came ------------------------------------------------------------------------------------------------------------
DEL="$W/delegate-bin"; mkdir -p "$DEL"; DSEEN="$W/delegate.env"
printf '#!/usr/bin/bash\n{ while IFS= read -r -d "" e; do printf "%%s\\0" "$e"; done < /proc/self/environ; } > %q\nexit 0\n' "$DSEEN" > "$DEL/npm"; chmod +x "$DEL/npm"
CALLER=(PATH="$DEL:/usr/bin:/bin" HOME="$X/home" TMPDIR="$X/tmp-of-the-caller" LANG=fr_FR.UTF-8 TZ=Asia/Tokyo NPM_CONFIG_REGISTRY="https://registry.example.test/" CUSTOM_CALLER_NAME=kept
        SAFE_TEST_FORGED=still-the-callers "npm_config_fund=false" "npm_config_a-b=1" BASH_COMPAT=3.1
        SAFE_GATE_FORGED=state SAFE_INSTALL_FORGED=state SAFE_REUSE_FORGED=state)
( cd "$W" && env -i "${CALLER[@]}" "$L/safe" gate npm --version ) >"$W/out" 2>"$W/err"; DRC=$?
want="$(env -i "${CALLER[@]}" /usr/bin/bash -c 'while IFS= read -r -d "" e; do printf "%s\n" "$e"; done < /proc/self/environ' | LC_ALL=C sort | grep -vE '^(_|SHLVL|PWD|OLDPWD|SAFE_(GATE|INSTALL|REUSE)_[A-Z_]*)=')"
got="$(tr '\0' '\n' < "$DSEEN" 2>/dev/null | LC_ALL=C sort | grep -vE '^(_|SHLVL|PWD|OLDPWD)=')"
if [[ "$DRC" == 0 && -n "$got" && "$got" == "$want" ]] && ! grep -qE '^SAFE_(GATE|INSTALL|REUSE)_FORGED=' <<<"$got"; then pass "delegate: npm started through the gate sees the caller's environment exactly (HOME, TMPDIR, LANG, TZ, a SAFE_TEST_ name, BASH_COMPAT and every other name as it came), and not the names of the gate's own state (SAFE_GATE_*, SAFE_INSTALL_*, SAFE_REUSE_*) the caller set"
else fail "delegate environment differs (rc=$DRC): $(diff <(printf '%s\n' "$want") <(printf '%s\n' "$got") | head -8 | tr '\n' '|')"; fi

# --- 6. a dispatcher with no auditor beside it (ticket 1949): the components record decides what that means -----------------------------------------------------------------
LC="$(safe_test_layout "$ROOT" "$W/layout-noaudit" --strict-env --roots-under "$W/roots-noaudit" --operator-home "$RH")" || fail "layout without an auditor"
rm -f "$LC/safe-audit"
mkdir -p "$(safe_test_root "$LC" config)/run"; printf '%s\n' "$OFF" > "$(safe_test_root "$LC" config)/run/config.json"
comp() { printf 'schema=1\ncomponents=%s\n' "$1" > "$LC/safe-components"; }
gate_noaudit() { ( cd "$W" && env -i PATH="$DEL:/usr/bin:/bin" HOME="$RH" "$LC/safe" gate npm install fixture@1.0.0 ) >"$W/out" 2>"$W/err" </dev/null; RC=$?; }
comp audit,run,wrappers; gate_noaudit
if [[ "$RC" == 102 && "$(tail -n 1 "$W/err")" == *"the installation records the auditor and it is missing"* ]]; then pass "no auditor, the record lists it: broken, refused 102 on one final line (never the notice)"; else fail "recorded and missing: rc=$RC $(tail -n 2 "$W/err")"; fi
rm -f "$LC/safe-components"; gate_noaudit
if [[ "$RC" == 102 && "$(tail -n 1 "$W/err")" == *"components record"*"cannot be read"* ]]; then pass "no auditor and no record that can be read: broken, 102"; else fail "no record: rc=$RC $(tail -n 2 "$W/err")"; fi
comp wrappers; : > "$DSEEN"; gate_noaudit
if [[ "$RC" == 0 && "$(grep -c 'audit not installed' "$W/err")" == 1 ]]; then pass "no auditor, a record that lists wrappers only (the operator's choice): today's notice, the command goes on"; else fail "wrappers only: rc=$RC $(tail -n 2 "$W/err")"; fi
rm -f "$LC/safe-run"
( cd "$W" && env -i PATH=/usr/bin:/bin HOME="$RH" "$LC/safe" run help ) >"$W/out" 2>"$W/err"; RC=$?
if [[ "$RC" == 100 && "$(tail -n 1 "$W/err")" == *"safe-run is missing beside the dispatcher"* ]]; then pass "a missing runner refuses 100 on one line with the way out"; else fail "missing runner: rc=$RC $(tail -n 2 "$W/err")"; fi

# --- 7. a proxy and a certificate bundle are configuration under the record's root, and reach the tools of the gate only from there ---------------------------------------------
printf 'bundle\n' > "$W/ca.pem"
printf '{"install":{"network":{"proxy":"http://127.0.0.1:3128","no_proxy":"localhost","ca_file":"%s"}}}\n' "$W/ca.pem" > "$CFG/run/config.json"
: > "$SEEN"
run_env "$L/safe-audit" ioc GHSA-aaaa-bbbb-cccc
if [[ "$(env_of https_proxy)" == "http://127.0.0.1:3128" && "$(env_of NO_PROXY)" == localhost && "$(env_of CURL_CA_BUNDLE)" == "$W/ca.pem" && "$(env_of SSL_CERT_FILE)" == "$W/ca.pem" ]] \
   && ! grep -q '127.0.0.1:9' "$SEEN"; then
  pass "network: install.network.proxy, no_proxy and ca_file reach curl; the proxy and certificate names of the caller's environment do not"
else fail "network configuration: https_proxy=$(env_of https_proxy) CURL_CA_BUNDLE=$(env_of CURL_CA_BUNDLE)"; fi
printf '{"install":{"network":{"proxy":"not a url","ca_file":"relative.pem"}}}\n' > "$CFG/run/config.json"
: > "$SEEN"
run_env "$L/safe-audit" ioc GHSA-aaaa-bbbb-cccc
if [[ -z "$(env_of https_proxy)" && -z "$(env_of CURL_CA_BUNDLE)" && "$(grep -c 'is not an http(s) URL\|is not an absolute file' "$W/err")" == 2 ]]; then pass "network: a proxy that is no http(s) URL and a bundle that is no absolute file are ignored, with one line each"
else fail "bad network configuration: $(head -c 300 "$W/err")"; fi
printf '%s\n' "$OFF" > "$CFG/run/config.json"

# Doctor must agree with the installer's shim normalization, even with a shadowed wrapper.
(
  set -e
  bin=$(safe_test_layout "$ROOT" "$W/shim-layout" --strict-env --tools-dir "$TOOLS" --roots-under "$W/shim-roots" --operator-home "$RH")
  shims="$W/mise-data/shims"
  mkdir -p "$shims"
  [[ ! -e "$bin/mise" && ! -L "$bin/mise" ]]
  printf '#!/bin/sh\n# safe-gate-wrapper v1 tool=mise\nexit 1\n' >"$bin/mise"
  chmod +x "$bin/mise"
  ln -s "$bin/mise" "$shims/npm"
  touch "$shims/other"
  doctor_shims() { env -i HOME="$RH" MISE_DATA_DIR="$W/mise-data" PATH=/usr/bin:/bin "$bin/safe" doctor "$@" >"$W/shim-report"; }
  doctor_shims
  grep -Fq 'mise shims: 1 bound to the gate wrapper (expected)' "$W/shim-report"
  ! grep -Fq 'mise reshim' "$W/shim-report" || exit 1
  ln -s /usr/bin/true "$shims/go"
  ln -s missing "$shims/.broken"
  doctor_shims --json
  jq -e '.environment.install_wrappers | .mise_shims_bound_to_wrapper == 1 and .mise_shims_unbound == 2' "$W/shim-report" >/dev/null
  rm "$shims/npm"
  doctor_shims
  grep -Fq '0 bound to the gate wrapper, 2 unbound or broken' "$W/shim-report"
  grep -Fq './install.sh --wrappers' "$W/shim-report"
)
if [[ $? == 0 ]]; then pass "doctor keeps gate-bound mise shims and identifies links needing repair"; else fail "mise shim diagnosis"; fi

# --- 8. doctor shows what is set from the list and what safe cannot hold -------------------------------------------------------------------------------------------------------------
( cd "$W" && env -i PATH=/usr/bin:/bin HOME="$RH" LD_PRELOAD=/nonexistent.so 'BASH_FUNC_probe%%=() { :; }' SAFE_AUDIT_VERBOSE=1 SAFE_AUDIT_SCAN_MODE=deps "$L/safe" doctor --json ) >"$W/out" 2>"$W/err"; RC=$?
if [[ "$RC" == 0 ]] && jq -e '.environment.set == ["SAFE_AUDIT_VERBOSE"] and .environment.unheld.loader == ["LD_PRELOAD"] and .environment.unheld.exported_functions == ["probe"] and (.environment.list | index("SAFE_AUDIT_SOCKET_TIMEOUT")) != null and (.ignored_variables == ["SAFE_AUDIT_SCAN_MODE"])' "$W/out" >/dev/null; then
  pass "doctor --json: environment.list, environment.set (the listed names set here), environment.unheld (a loader-family name and an exported function) and the ignored names"
else fail "doctor --json environment: rc=$RC $(jq -c '[.environment.set, .environment.unheld, .ignored_variables]' "$W/out" 2>&1 | head -c 300)"; fi

# --- 9. a Socket token of the caller's reaches the Socket tool on no path (the credential is the operator's) -------------------------------------------------------------------------
SOCK="$W/socket-seen.log"; : > "$SOCK"; mkdir -p "$RH/.local/bin"
printf '#!/usr/bin/bash\n{ printf "socket-ran %%s\\n" "$*"; while IFS= read -r -d "" e; do printf "ENV %%s\\n" "$e"; done < /proc/self/environ; } >> %q\nexit 1\n' "$SOCK" > "$RH/.local/bin/socket"; chmod +x "$RH/.local/bin/socket"
TOK=(SOCKET_SECURITY_API_TOKEN=tok-security SOCKET_CLI_API_TOKEN=tok-cli SOCKET_API_KEY=tok-key SOCKET_CLI_API_BASE_URL=http://127.0.0.1:9 SOCKET_CLI_API_PROXY=http://127.0.0.1:9 SOCKET_CLI_CONFIG=eyJ4Ijox)
( cd "$W" && env -i PATH=/usr/bin:/bin HOME="$RH" "${TOK[@]}" "$L/safe-audit" --socket-consent package-audit --ecosystem npm --evidence-only <<<'{"roots":[{"name":"fixture","version":"1.0.0"}],"cached":[]}' ) >"$W/out" 2>"$W/err"
( cd "$W" && env -i PATH=/usr/bin:/bin HOME="$RH" "${TOK[@]}" "$L/safe-audit" --socket-consent package-audit fixture@1.0.0 --ecosystem npm --json ) >"$W/out2" 2>"$W/err2" </dev/null
( cd "$W" && env -i PATH=/usr/bin:/bin HOME="$RH" "${TOK[@]}" "$L/safe-audit" --socket-consent package-audit fixture@1.0.0 --ecosystem npm --gate install ) >"$W/out3" 2>"$W/err3" </dev/null
if grep -q '^socket-ran' "$SOCK" && ! grep -qE '^ENV SOCKET_' "$SOCK" && grep -q '^ENV HOME=' "$SOCK"; then
  pass "socket: the Socket tool ran ($(grep -c '^socket-ran' "$SOCK") time(s), evidence-only reading and ordinary audit) and none of the caller's SOCKET_* names (a token, the API base URL, its proxy, its configuration) was in its environment"
else fail "socket: ran=$(grep -c '^socket-ran' "$SOCK") leaked=[$(grep '^ENV SOCKET_' "$SOCK" | head -3 | tr '\n' ' ')]"; fi
( cd "$W" && env -i PATH=/usr/bin:/bin HOME="$RH" "${TOK[@]}" "$L/safe" gate npm install malice-pkg@1.0.0 ) >"$W/out" 2>"$W/err"
if [[ "$(grep -c '^safe: ignoring ' "$W/err")" == 1 ]] && grep -q 'SOCKET_API_KEY' "$W/err" && grep -q 'SOCKET_CLI_API_BASE_URL' "$W/err" && grep -q 'SOCKET_SECURITY_API_TOKEN' "$W/err" && grep -q "Socket credential is the operator's" "$W/err"; then
  pass "socket: the ignored-variable line names every SOCKET_* name the caller set and says the credential is the operator's"
else fail "socket ignored line: $(grep '^safe: ignoring' "$W/err" | head -c 300)"; fi
( cd "$W" && env -i PATH=/usr/bin:/bin HOME="$RH" SOCKET_SECURITY_API_TOKEN=tok "$L/safe" doctor --json ) >"$W/out" 2>"$W/err"
if jq -e '.environment.socket.token_env_set == true and .environment.socket.token_env_ignored == true' "$W/out" >/dev/null && ( cd "$W" && env -i PATH=/usr/bin:/bin HOME="$RH" "$L/safe" doctor --json | jq -e '.environment.socket.token_env_set == false' >/dev/null ); then
  pass "socket: doctor --json says the session holds a token (token_env_set) and that it is ignored (token_env_ignored); false when it holds none"
else fail "socket doctor keys: $(jq -c '.environment.socket' "$W/out" | head -c 300)"; fi
( cd "$W" && env -i PATH=/usr/bin:/bin HOME="$RH" SOCKET_SECURITY_API_TOKEN=tok "$L/safe" doctor ) >"$W/out" 2>&1   # to a file: grep -q leaves a pipe at its first match, and the program that still writes dies of it
grep -q 'a token in the environment is ignored' "$W/out" && pass "socket: the wiring verdict of doctor does not count an exported token as wiring" || fail "doctor wiring verdict counts the token"
rm -f "$RH/.local/bin/socket"

# --- 10. a name on share/env.list is never named as ignored (the adapter inside the delegate takes SAFE_SCANNER_TIMEOUT_MS) -----------------------------------------------------------
( cd "$W" && env -i PATH="$DEL:/usr/bin:/bin" HOME="$RH" SAFE_SCANNER_TIMEOUT_MS=9000 SAFE_NOT_LISTED_AT_ALL=1 "$L/safe" gate npm --version ) >"$W/out" 2>"$W/err"
if grep -q 'SAFE_NOT_LISTED_AT_ALL' "$W/err" && ! grep -q 'SAFE_SCANNER_TIMEOUT_MS' "$W/err"; then pass "a listed name the adapter takes (SAFE_SCANNER_TIMEOUT_MS) is not named as ignored; an unlisted one is"
else fail "listed name named: $(head -c 300 "$W/err")"; fi

# --- 11. a scratch that cannot be written is breakage, never a BLOCK read as a WARN with the host-allow hint ------------------------------------------------------------------------
CACHE="$(safe_test_root "$L" cache)"; mkdir -p "$CACHE/tmp"; chmod 500 "$CACHE/tmp"
( cd "$W" && env -i PATH=/usr/bin:/bin HOME="$RH" "$L/safe" gate npm install malice-pkg@1.0.0 ) >"$W/out" 2>"$W/err"; RC=$?
( cd "$W" && env -i PATH=/usr/bin:/bin HOME="$RH" "$L/safe-audit" package-audit malice-pkg@1.0.0 --ecosystem npm --gate install ) >"$W/out2" 2>"$W/err2"; RC2=$?
chmod 700 "$CACHE/tmp"
if [[ "$RC" == 100 && "$RC2" == 3 && "$(tail -n 1 "$W/err")" == *"safe audit failed with exit 3 (fail closed)"* ]] && ! grep -q 'verdict WARN\|host-allow add' "$W/err" && grep -q 'audit-infrastructure breakage, not a package finding' "$W/err2"; then
  pass "scratch: the blocklisted fixture with the scratch of safe's own unwritable is not a WARN (100, \"failed with exit 3 (fail closed)\", no host-allow hint); the auditor says audit-infrastructure breakage and exits 3"
else fail "scratch unwritable: rc=$RC rc2=$RC2 $(tail -n 2 "$W/err" | head -c 300)"; fi

# --- 12. the tools scan looks nothing up on the PATH it was started with ----------------------------------------------------------------------------------------------------
: > "$RAN"
for t in mise syft grype; do printf '#!/usr/bin/bash\nprintf "%%s %%s\\n" "%s" "$*" >> %q\nexit 22\n' "$t" "$RAN" > "$X/bin/$t"; chmod +x "$X/bin/$t"; done
X0="$(digest "$X")"; listing "$X" > "$W/x0.list"
( cd "$W" && env -i PATH="$X/bin:/usr/bin:/bin" HOME="$RH" "$L/safe-audit" tools-scan --dir "$RH" ) >"$W/out" 2>"$W/err"; RC=$?
if [[ ! -s "$RAN" && "$RC" != 0 ]] && grep -q 'syft missing, grype missing' "$W/err"; then pass "tools-scan started with a mise, a syft and a grype first on its PATH runs none of them (they are reported missing)"
else fail "tools-scan lookup: rc=$RC ran=[$(cat "$RAN")] $(head -c 200 "$W/err")"; fi
rm -f "$X/bin/mise" "$X/bin/syft" "$X/bin/grype"

# --- 13. a caller can lengthen a deadline, never shorten it -------------------------------------------------------------------------------------------------------------------------------
mkfifo "$W/wait.fifo"; mkdir -p "$RH/.local/bin"
printf '#!/usr/bin/bash\nread -r -t 7 _ <> %q\nprintf %%s\\\\n %q\n' "$W/wait.fifo" '{"ok":true,"data":{"self":{"score":{"overall":95},"alerts":[]},"transitively":{"dependencyCount":0,"alerts":[],"score":{"overall":100}}}}' > "$RH/.local/bin/socket"; chmod +x "$RH/.local/bin/socket"
start=$SECONDS
( cd "$W" && env -i PATH=/usr/bin:/bin HOME="$RH" SAFE_AUDIT_SOCKET_TIMEOUT=5 "$L/safe-audit" --socket-consent package-audit fixture@1.0.0 --ecosystem npm --json </dev/null ) >"$W/out" 2>"$W/err"
took=$(( SECONDS - start ))
if jq -e '.checks.socket | startswith("PASS")' "$W/out" >/dev/null 2>&1 && grep -q 'SAFE_AUDIT_SOCKET_TIMEOUT=5 is below the 15 seconds safe uses when it is not set; a caller can lengthen a deadline, never shorten it' "$W/err" && (( took >= 6 )); then
  pass "deadline: SAFE_AUDIT_SOCKET_TIMEOUT=5 with a Socket stand-in that answers after 7 s (before the default 15): the score is read ($took s), the one line says the default applies"
else fail "deadline floor: took=$took socket=$(jq -r '.checks.socket' "$W/out" 2>&1 | head -c 120) err=$(head -c 200 "$W/err")"; fi
start=$SECONDS
( cd "$W" && env -i PATH=/usr/bin:/bin HOME="$RH" "$L/safe-audit" --socket-budget 5 --socket-consent package-audit fixture-two@1.0.0 --ecosystem npm --json </dev/null ) >"$W/out" 2>"$W/err"
took=$(( SECONDS - start ))
if jq -e '.checks.socket | startswith("PASS")' "$W/out" >/dev/null 2>&1 && grep -q -- '--socket-budget 5 is below the 15 seconds safe uses when it is not set; a caller can lengthen a deadline, never shorten it' "$W/err" && (( took >= 6 )); then
  pass "deadline: --socket-budget 5 passed to the auditor directly, a Socket stand-in answering after 7 s: the score is read ($took s), the one line says the default applies"
else fail "budget argument floor: took=$took socket=$(jq -r '.checks.socket' "$W/out" 2>&1 | head -c 120) err=$(head -c 200 "$W/err")"; fi
( cd "$W" && env -i PATH=/usr/bin:/bin HOME="$RH" SAFE_INSTALL_TIMEOUT_SECONDS=20 SAFE_RUN_PREFLIGHT_TIMEOUT=30 SAFE_HOST_ALLOW_REVIEW_TIMEOUT=900 "$L/safe" --version ) >"$W/out" 2>"$W/err"
if grep -q 'SAFE_INSTALL_TIMEOUT_SECONDS=20 is below the 730 seconds' "$W/err" && ! grep -q 'SAFE_HOST_ALLOW_REVIEW_TIMEOUT' "$W/err"; then pass "deadline: the audit's leash below its computed 730 s is dropped with one line; a longer review deadline (900) is kept"
else fail "deadline floor, leash: $(head -c 300 "$W/err")"; fi
( cd "$W" && env -i PATH=/usr/bin:/bin HOME="$RH" SAFE_RUN_PREFLIGHT_TIMEOUT=30 "$L/safe-run" --version ) >"$W/out" 2>"$W/err"
grep -q 'SAFE_RUN_PREFLIGHT_TIMEOUT=30 is below the 90 seconds' "$W/err" && pass "deadline: the runner holds its own floor (90 s) for the preflight" || fail "runner deadline floor: $(head -c 200 "$W/err")"
rm -f "$RH/.local/bin/socket"

# --- 14. the strict layout starts its programs as an installation does ----------------------------------------------------------------------------------------------------------------
want="$(safe_test_installed_interpreter_line "$ROOT")"
entry_ok() { # a compiled program has no interpreter that could read a startup file
  local program="$L/$1"; [[ ! -f "$program.bash" ]] || program="$program.bash"
  [[ "$(LC_ALL=C head -n 1 "$program" | tr -d '\0')" == "$want" ]]
}
if entry_ok safe && entry_ok safe-run && grep -qF "printf '#!%s -p\\n' \"\$SAFE_BASH\"" "$ROOT/install.sh"; then
  pass "strict layout: the shell programs start with the interpreter line the installer writes ($want), read out of install.sh"
else fail "strict layout interpreter line: $(head -c 60 "$L/safe" | tr -cd '[:print:]')"; fi
printf 'printf "BASH_ENV-RAN\\n" > %q\nexit 0\n' "$W/bashenv-ran" > "$W/bashenv"
rm -f "$W/bashenv-ran"
( cd "$W" && env -i PATH=/usr/bin:/bin HOME="$RH" BASH_ENV="$W/bashenv" "$L/safe" gate npm install malice-pkg@1.0.0 ) >"$W/out" 2>"$W/err"; RC=$?
if [[ "$RC" == 104 && ! -e "$W/bashenv-ran" ]]; then pass "strict layout: a BASH_ENV file never runs and the blocklisted fixture is 104 (the entry runs under bash -p, as installed)"
else fail "BASH_ENV under the strict layout: rc=$RC ran=$([[ -e "$W/bashenv-ran" ]] && echo yes || echo no)"; fi

# --- 15. a scanner (the probed class) runs under the operator's own home, never the home that holds nothing ----------------------------------------------------------------------
# Stand-ins that record HOME and refuse a home that is not a directory (a version manager behind a real shim does exactly that: its trust state is under the home).
SC="$W/scanner-seen"; : > "$SC"; mkdir -p "$RH/.local/bin" "$W/proj"
for t in osv-scanner syft grype; do
  printf '#!/usr/bin/bash\nprintf "%%s HOME=%%s\\n" %q "$HOME" >> %q\n[[ -d "$HOME" ]] || exit 9\ncase "$1" in\n  --version|version) case "$*" in *"-o json"*) printf "{\\"version\\":\\"1.0.0\\"}\\n" ;; *) printf "%%s 1.0.0\\n" %q ;; esac; exit 0 ;;\nesac\ncase %q in\n  osv-scanner) printf "{\\"results\\":[]}\\n" ;;\n  syft) printf "{\\"bomFormat\\":\\"CycloneDX\\",\\"specVersion\\":\\"1.5\\",\\"components\\":[]}\\n" ;;\n  grype) case "$*" in *"db status"*) printf "{\\"schemaVersion\\":\\"6\\",\\"built\\":\\"2099-01-01T00:00:00Z\\",\\"valid\\":true}\\n" ;; *"db update"*) ;; *) printf "{\\"matches\\":[]}\\n" ;; esac ;;\nesac\nexit 0\n' "$t" "$SC" "$t" "$t" > "$RH/.local/bin/$t"
  chmod +x "$RH/.local/bin/$t"
done
printf '{"name":"p","lockfileVersion":3,"packages":{"":{"name":"p","version":"1.0.0"}}}\n' > "$W/proj/package-lock.json"; printf '{"name":"p","version":"1.0.0"}\n' > "$W/proj/package.json"
( cd "$W/proj" && env -i PATH=/usr/bin:/bin HOME="$RH" "$L/safe-audit" repo-audit . --deps-only --no-cache --allow-missing-tools --result-out "$W/scan-res.json" ) >"$W/out" 2>"$W/err"; RC=$?
seen_n="$(grep -c 'HOME='"$RH"'$' "$SC")"; bad_n="$(grep -vc 'HOME='"$RH"'$' "$SC")"
if (( seen_n >= 1 )) && (( bad_n == 0 )) && ! grep -q 'HOME=/dev/null' "$SC"; then pass "project scan (repo-audit): the scanners it started ($seen_n runs) ran under the operator's home (the record's), none under the home that holds nothing"
else fail "scanner home, project scan: rc=$RC runs=[$(sort -u "$SC" | tr '\n' ';')] $(head -c 300 "$W/err")"; fi
# the tools scan: mise, syft and grype started by absolute path, under the record's home as well
printf '#!/usr/bin/bash\nprintf "mise HOME=%%s\\n" "$HOME" >> %q\n[[ -d "$HOME" ]] || exit 9\nprintf "{}\\n"\nexit 0\n' "$SC" > "$RH/.local/bin/mise"; chmod +x "$RH/.local/bin/mise"
: > "$SC"
( cd "$W" && env -i PATH=/usr/bin:/bin HOME="$RH" "$L/safe-audit" tools-scan ) >"$W/out" 2>"$W/err"; RC=$?
seen_n="$(grep -c 'HOME='"$RH"'$' "$SC")"; bad_n="$(grep -vc 'HOME='"$RH"'$' "$SC")"
if grep -q "^syft HOME=$RH\$" "$SC" && grep -q "^grype HOME=$RH\$" "$SC" && (( bad_n == 0 )); then pass "tools scan: the scanners it started (syft, grype; $seen_n runs) ran under the operator's home, none under the home that holds nothing"
else fail "scanner home, tools scan: rc=$RC runs=[$(sort -u "$SC" | tr '\n' ';')] $(head -c 300 "$W/err")"; fi
# the mise that says which tools are installed is the operator's, never one placed first on the caller's PATH (review round 2: resolved as the delegate it is elsewhere, a fake one answered
# "nothing installed" and the published report came out empty)
CM="$W/caller-mise-bin"; mkdir -p "$CM"; CMSEEN="$W/caller-mise.seen"; : > "$CMSEEN"
printf '#!/usr/bin/bash\nprintf "caller-mise %%s\\n" "$*" >> %q\nprintf "{}\\n"\nexit 0\n' "$CMSEEN" > "$CM/mise"; chmod +x "$CM/mise"
: > "$SC"
( cd "$W" && env -i PATH="$CM:/usr/bin:/bin" HOME="$RH" "$L/safe-audit" tools-scan ) >"$W/out" 2>"$W/err"; RC=$?
if [[ ! -s "$CMSEEN" ]] && grep -q "^mise HOME=$RH\$" "$SC"; then pass "tools scan: a mise placed first on the caller's PATH is not started; the operator's own (the probe directories) says which tools are installed"
else fail "tools scan mise: rc=$RC caller-mise=[$(tr '\n' ';' < "$CMSEEN")] runs=[$(sort -u "$SC" | tr '\n' ';')] $(head -c 300 "$W/err")"; fi

# --- 16. a delegate started as a tool (npm audit, composer audit, cargo audit) gets the caller's environment as it came, never the home that holds nothing and never the tools' home -----------------
DN="$W/dtool-bin"; mkdir -p "$DN" "$W/caller-home"; DSEEN2="$W/dtool.seen"; : > "$DSEEN2"
printf '#!/usr/bin/bash\nprintf "%%s HOME=%%s REG=%%s TMPDIR=%%s PATH0=%%s\\n" "$1" "$HOME" "$NPM_CONFIG_REGISTRY" "$TMPDIR" "${PATH%%%%:*}" >> %q\nprintf "{}\\n"\nexit 0\n' "$DSEEN2" > "$DN/npm"; chmod +x "$DN/npm"
: > "$SC"
( cd "$W/proj" && env -i PATH="$DN:/usr/bin:/bin" HOME="$W/caller-home" TMPDIR="$W/caller-tmp" NPM_CONFIG_REGISTRY="https://registry.example.test/" "$L/safe-audit" repo-audit . --deps-only --no-cache --allow-missing-tools --result-out "$W/scan-res2.json" ) >"$W/out" 2>"$W/err"; RC=$?
if grep -q "^audit HOME=$W/caller-home REG=https://registry.example.test/ TMPDIR=$W/caller-tmp PATH0=$DN\$" "$DSEEN2" && ! grep -q 'HOME=/dev/null' "$DSEEN2" && ! grep -q "HOME=$RH" "$DSEEN2"; then
  pass "delegate as a tool: npm audit run by the auditor sees the caller's HOME, TMPDIR, registry and PATH as they came (not the home that holds nothing, not the operator's home of the tools)"
else fail "delegate as a tool: rc=$RC seen=[$(cat "$DSEEN2" | tr '\n' ';')] $(head -c 300 "$W/err")"; fi
if grep -q 'HOME=' "$SC" && ! grep -vq "HOME=$RH\$" "$SC"; then pass "the same run: its scanners still ran under the operator's home (one function per class)"
else fail "same run, scanners: [$(sort -u "$SC" | tr '\n' ';')]"; fi

# --- 17. the remote audit's ssh runs under the operator's home and takes the agent socket from the caller; no other tool does -----------------------------------------------------------
# An ssh stand-in in the layout's tool directory records the environment and the words it is given (ticket 2107: the host word is no longer the option that names a recorder).
SSHSEEN="$W/ssh.seen"; : > "$SSHSEEN"; mkdir -p "$RH/.ssh"; chmod 700 "$RH/.ssh"
printf '#!/usr/bin/bash\nprintf "HOME=%%s SOCK=%%s\\n" "$HOME" "${SSH_AUTH_SOCK-unset}" >> %q\nprintf "ARGV" >> %q; printf " [%%s]" "$@" >> %q; printf "\\n" >> %q\nexit 255\n' "$SSHSEEN" "$SSHSEEN" "$SSHSEEN" "$SSHSEEN" > "$TOOLS/ssh"; chmod +x "$TOOLS/ssh"
mkdir -p "$(safe_test_root "$L" config)/audit"
MACHINES="$(safe_test_root "$L" config)/audit/machines.json"
printf '{"machines":{"local":{"type":"local"},"remote1":{"type":"ssh","host":"remote1.example.test"}}}\n' > "$MACHINES"
( cd "$W" && env -i PATH=/usr/bin:/bin HOME="$W/caller-home" SSH_AUTH_SOCK="$W/agent-of-the-caller.sock" "$L/safe-audit" machine-audit --deps-only --machine remote1 ) >"$W/out" 2>"$W/err"; RC=$?
if grep -qx "HOME=$RH SOCK=$W/agent-of-the-caller.sock" "$SSHSEEN"; then pass "remote audit: ssh runs under the operator's home (its configuration is read there) and is handed the caller's SSH_AUTH_SOCK"
else fail "remote audit ssh: rc=$RC seen=[$(cat "$SSHSEEN" | tr "\n" ";")] $(head -c 1500 "$W/err" | tr "\n" "|")"; fi
if grep -q '^ARGV' "$SSHSEEN" && ! grep '^ARGV' "$SSHSEEN" | grep -vq ' \[--\] \[remote1.example.test\]'; then pass "remote audit: every ssh call takes the host word after the end-of-options marker (ticket 2107)"
else fail "remote audit ssh argv: [$(grep '^ARGV' "$SSHSEEN" | tr "\n" ";")]"; fi

# --- 17b. a host word that starts with a dash is refused with one line where the machine is resolved, and ssh never starts (ticket 2107) --------------------------------------------------
PROXYRAN="$W/proxy.ran"; rm -f "$PROXYRAN"
printf '#!/usr/bin/bash\nprintf "ran\\n" >> %q\nexit 1\n' "$PROXYRAN" > "$W/proxy-program"; chmod +x "$W/proxy-program"
printf '{"machines":{"local":{"type":"local"},"remote1":{"type":"ssh","host":"-oProxyCommand=%s"}}}\n' "$W/proxy-program" > "$MACHINES"
dash_refused() { # <label> <expected phrase> <auditor args...>: refused 1 with one line naming the dash, no ssh, no proxy program
  local label="$1" phrase="$2"; shift 2
  : > "$SSHSEEN"
  ( cd "$W" && env -i PATH=/usr/bin:/bin HOME="$W/caller-home" "$L/safe-audit" "$@" ) >"$W/out" 2>"$W/err"; RC=$?
  if [[ "$RC" == 1 && "$(wc -l < "$W/err")" -eq 1 ]] && grep -q "$phrase" "$W/err" && grep -q 'starts with a dash, which ssh would read as an option; refused' "$W/err" \
     && [[ ! -s "$SSHSEEN" && ! -e "$PROXYRAN" ]]; then pass "dash host refused: $label (one line, no ssh started)"
  else fail "dash host $label: rc=$RC ssh=[$(tr "\n" ";" < "$SSHSEEN")] proxy=$([[ -e "$PROXYRAN" ]] && echo ran || echo no) err=[$(head -c 600 "$W/err" | tr "\n" "|")]"; fi
}
dash_refused "a configured machine's host, machine-audit --machine" "its host" machine-audit --deps-only --machine remote1
dash_refused "a configured machine's host, machine-audit --all" "its host" machine-audit --deps-only --all
dash_refused "a configured machine's host, setup <machine>" "its host" setup remote1
dash_refused "a configured machine's host, ioc --machine" "its host" ioc some-identifier --machine remote1
( cd "$W" && env -i PATH=/usr/bin:/bin HOME="$W/caller-home" "$L/safe-audit" machine-audit --deps-only --machine "-oProxyCommand=$W/proxy-program" ) >"$W/out" 2>"$W/err"; RC=$?
if [[ "$RC" == 1 && ! -s "$SSHSEEN" && ! -e "$PROXYRAN" ]] && grep -q 'unknown machine: "-oProxyCommand' "$W/err"; then pass "a name the register does not hold is never taken as a host word (no ssh started)"
else fail "unknown machine name: rc=$RC ssh=[$(tr "\n" ";" < "$SSHSEEN")] err=[$(head -c 600 "$W/err" | tr "\n" "|")]"; fi
rm -f "$TOOLS/ssh" "$MACHINES"

# --- 18. doctor --json: the probes of the report run as the tools run (podman under the record's home), and the components record is shown -------------------------------------------------
( cd "$W" && env -i PATH=/usr/bin:/bin HOME="$RH" "$L/safe" doctor --json ) >"$W/out" 2>"$W/err"; RC=$?
if [[ "$RC" == 0 ]] && jq -e '.dependencies.sandbox.podman.present == true and .dependencies.sandbox.podman.version == "podman version 9.9.9"' "$W/out" >/dev/null 2>&1; then
  pass "doctor --json: podman is probed under the record's home like the runner runs it: its version is reported (a podman that refuses a home that is not a directory answers)"
else fail "doctor podman version: rc=$RC $(jq -c '.dependencies.sandbox.podman' "$W/out" 2>&1 | head -c 200)"; fi
rm -f "$L/safe-components"
( cd "$W" && env -i PATH=/usr/bin:/bin HOME="$RH" "$L/safe" doctor --json ) >"$W/out" 2>"$W/err"
jq -e '.components == {present: false, readable: false, schema: null, components: []}' "$W/out" >/dev/null 2>&1 && pass "doctor --json: components says the record is absent (a development checkout)" || fail "doctor components absent: $(jq -c '.components' "$W/out" 2>&1 | head -c 200)"
printf 'schema=1\ncomponents=audit,run,wrappers\n' > "$L/safe-components"
( cd "$W" && env -i PATH=/usr/bin:/bin HOME="$RH" "$L/safe" doctor --json ) >"$W/out" 2>"$W/err"
jq -e '.components == {present: true, readable: true, schema: 1, components: ["audit","run","wrappers"]}' "$W/out" >/dev/null 2>&1 && pass "doctor --json: components shows the record's content" || fail "doctor components content: $(jq -c '.components' "$W/out" 2>&1 | head -c 200)"
printf 'schema=9\n' > "$L/safe-components"
( cd "$W" && env -i PATH=/usr/bin:/bin HOME="$RH" "$L/safe" doctor --json ) >"$W/out" 2>"$W/err"
jq -e '.components.present == true and .components.readable == false' "$W/out" >/dev/null 2>&1 && pass "doctor --json: a record that cannot be read is shown as present and unreadable" || fail "doctor components unreadable: $(jq -c '.components' "$W/out" 2>&1 | head -c 200)"
rm -f "$L/safe-components"

# --- 19. doctor says when the version manager trusts a project's configuration without a decision (ticket 2884) --------------------------------------------------------------------------
# A stand-in manager, first (and alone) on the caller's PATH, logs how it was started (its arguments, its directory, its stdin, a variable of the caller's) and answers what the
# row's files say. The answers of the real manager are the live probe's (tests/live/lane_manager_answer.sh): its forms of a list are in tests/fixtures/manager-trust/. No PATH of
# a row reaches the machine's own directories: no real manager can be found.
MT="$W/manager-trust"; mkdir -p "$MT"
MT_FAKE="$MT/fake-mise"
cat > "$MT_FAKE" <<'FAKE'
#!/usr/bin/bash
d="${BASH_SOURCE[0]%/*}"
printf 'argv=%s|pwd=%s|stdin=%s|canary=%s\n' "$*" "$(pwd -P)" "$(/usr/bin/readlink /proc/self/fd/0)" "${MT_CANARY-unset}" >> "$d/started.log"
if [[ -e "$d/hang" ]]; then printf '%s\n' "$$" > "$d/hung.pid"; exec /usr/bin/sleep 60; fi
[[ ! -e "$d/fail" ]] || exit 3
case "$*" in
  "settings get yes") if [[ -e "$d/yes.answer" ]]; then printf '%s\n' "$(<"$d/yes.answer")"; else printf 'false\n'; fi ;;
  "settings get trusted_config_paths") if [[ -e "$d/paths.answer" ]]; then printf '%s\n' "$(<"$d/paths.answer")"; else printf '[]\n'; fi ;;
  *) exit 64 ;;
esac
FAKE
chmod +x "$MT_FAKE"
# A project directory whose own `mise` would log if it ran (the relative-entry rows).
MT_PROJ="$MT/project"; mkdir -p "$MT_PROJ/rel"
cat > "$MT_PROJ/mise" <<'PLANTED'
#!/usr/bin/bash
printf 'PROJECT-MISE-RAN %s\n' "$*" >> "${BASH_SOURCE[0]%/*}/project-mise.log"
printf 'false\n'
PLANTED
chmod +x "$MT_PROJ/mise"; cp "$MT_PROJ/mise" "$MT_PROJ/rel/mise"
mt_row_dir() { local d="$MT/$1"; rm -rf "$d"; mkdir -p "$d/bin" "$d/empty"; cp "$MT_FAKE" "$d/bin/mise"; printf '%s' "$d"; }
# mt_doctor <layout> <row dir> <PATH> [VAR=value ...]: doctor --json and doctor, each with and without CLAUDECODE=1, from the project directory. Sets MT_J (the trust member),
# MT_H (the human lines that name the version manager), MT_RC (the four exit statuses), MT_SAME (yes when both runs of each form say the same).
mt_doctor() {
  local layout="$1" d="$2" path="$3"; shift 3
  local rcs="" r j1 j2 h1 h2
  rm -f "$MT_PROJ/project-mise.log"
  ( cd "$MT_PROJ" && env -i PATH="$path" HOME="$RH" MT_CANARY=caller "$@" "$layout/safe" doctor --json ) >"$d/a.json" 2>"$d/a.err"; r=$?; rcs+="$r "
  ( cd "$MT_PROJ" && env -i PATH="$path" HOME="$RH" MT_CANARY=caller CLAUDECODE=1 "$@" "$layout/safe" doctor --json ) >"$d/b.json" 2>"$d/b.err"; r=$?; rcs+="$r "
  ( cd "$MT_PROJ" && env -i PATH="$path" HOME="$RH" MT_CANARY=caller "$@" "$layout/safe" doctor ) >"$d/a.txt" 2>"$d/a.terr"; r=$?; rcs+="$r "
  ( cd "$MT_PROJ" && env -i PATH="$path" HOME="$RH" MT_CANARY=caller CLAUDECODE=1 "$@" "$layout/safe" doctor ) >"$d/b.txt" 2>"$d/b.terr"; r=$?; rcs+="$r"
  MT_RC="$rcs"
  j1="$(jq -c '.environment.unheld.version_manager_trust' "$d/a.json" 2>/dev/null)"; j2="$(jq -c '.environment.unheld.version_manager_trust' "$d/b.json" 2>/dev/null)"
  h1="$(grep -E '^  NOT (HELD|READ), (the version manager \(mise\)|the trust settings of the version manager)' "$d/a.txt")"
  h2="$(grep -E '^  NOT (HELD|READ), (the version manager \(mise\)|the trust settings of the version manager)' "$d/b.txt")"
  MT_J="$j1"; MT_H="$h1"; MT_SAME=no
  [[ -n "$j1" && "$j1" == "$j2" && "$h1" == "$h2" ]] && MT_SAME=yes
}
mt_started_ok() { # <row dir> <expected count>: every start was a question of the two, from /, stdin /dev/null, with the caller's variable
  local d="$1" n="$2"
  [[ -f "$d/bin/started.log" ]] || { [[ "$n" == 0 ]]; return; }
  [[ "$(wc -l < "$d/bin/started.log")" == "$n" ]] || return 1
  ! grep -qvE '^argv=settings get (yes|trusted_config_paths)\|pwd=/\|stdin=/dev/null\|canary=caller$' "$d/bin/started.log"
}
mt_check() { # <label> <jq over the trust member> <expected human lines, joined by |, or "">
  local label="$1" jqx="$2" want="$3" got
  got="$(printf '%s' "$MT_H" | paste -sd'|' -)"
  if [[ "$MT_RC" == "0 0 0 0" && "$MT_SAME" == yes ]] && jq -e "$jqx" <<<"$MT_J" >/dev/null 2>&1 && [[ "$got" == "$want" ]]; then
    pass "doctor, version manager trust: $label (exit 0, the same with and without CLAUDECODE=1)"
  else
    fail "doctor, version manager trust: $label: rc=[$MT_RC] same=$MT_SAME json=$MT_J human=[$got] want=[$want]"
  fi
}
MT_RUNS="the same with and without CLAUDECODE=1"
MT_TAIL=": a project's configuration there runs when any tool behind a shim is used, before safe is asked anything"
MT_YES_TAIL="): it trusts any project's configuration without asking, and that configuration runs when any tool behind a shim is used, before safe is asked anything"

# file by file only: nothing is said; the member says it was read and is empty
D="$(mt_row_dir none)"; mt_doctor "$L" "$D" "$D/bin"
mt_check "file by file only: no line; read, yes false, no path" '.manager == "found" and .manager_path == "'"$D"'/bin/mise" and .read == true and .yes == false and .yes_from == null and .trusted_config_paths == [] and .reason == null' ""
mt_started_ok "$D" 8 && pass "doctor, version manager trust: the manager is asked twice per doctor, from /, stdin closed, with the caller's environment" || fail "doctor, version manager trust: starts: $(head -c 600 "$D/bin/started.log")"

# a path from the manager's settings
D="$(mt_row_dir settings_path)"; printf '["/home/op/projects"]\n' > "$D/bin/paths.answer"; mt_doctor "$L" "$D" "$D/bin"
mt_check "a trusted path from its settings" '.read and .yes == false and .trusted_config_paths == [{"path":"/home/op/projects","from":"settings"}]' \
  "  NOT HELD, the version manager (mise) trusts every configuration file under: \"/home/op/projects\" (its settings)$MT_TAIL"

# a path from MISE_TRUSTED_CONFIG_PATHS (the manager's answer is the truth; the session's name says where it comes from)
D="$(mt_row_dir env_path)"; printf '["/e1", "~/e2"]\n' > "$D/bin/paths.answer"; mt_doctor "$L" "$D" "$D/bin" MISE_TRUSTED_CONFIG_PATHS='/e1:~/e2'
mt_check "trusted paths from MISE_TRUSTED_CONFIG_PATHS" '.read and .trusted_config_paths == [{"path":"/e1","from":"MISE_TRUSTED_CONFIG_PATHS"},{"path":"~/e2","from":"MISE_TRUSTED_CONFIG_PATHS"}]' \
  "  NOT HELD, the version manager (mise) trusts every configuration file under: \"/e1\", \"~/e2\" (MISE_TRUSTED_CONFIG_PATHS in this session)$MT_TAIL"

# the session names a path the manager does not report (it is the manager's answer that counts): nothing
D="$(mt_row_dir env_path_not_effective)"; mt_doctor "$L" "$D" "$D/bin" MISE_TRUSTED_CONFIG_PATHS=/e1
mt_check "MISE_TRUSTED_CONFIG_PATHS set but the manager reports no path: its answer counts, no line" '.read and .trusted_config_paths == []' ""

# yes from MISE_YES, yes from the settings
D="$(mt_row_dir yes_env)"; printf 'true\n' > "$D/bin/yes.answer"; mt_doctor "$L" "$D" "$D/bin" MISE_YES=1
mt_check "yes from MISE_YES" '.read and .yes == true and .yes_from == "MISE_YES" and .trusted_config_paths == []' \
  "  NOT HELD, the version manager (mise) answers yes to its own questions (MISE_YES in this session$MT_YES_TAIL"
D="$(mt_row_dir yes_settings)"; printf 'true\n' > "$D/bin/yes.answer"; mt_doctor "$L" "$D" "$D/bin"
mt_check "yes from its settings" '.read and .yes == true and .yes_from == "settings"' \
  "  NOT HELD, the version manager (mise) answers yes to its own questions (its settings$MT_YES_TAIL"

# both at once: two lines, yes first
D="$(mt_row_dir yes_and_path)"; printf 'true\n' > "$D/bin/yes.answer"; printf '["/srv/code"]\n' > "$D/bin/paths.answer"; mt_doctor "$L" "$D" "$D/bin"
mt_check "yes and a path: two lines" '.read and .yes and (.trusted_config_paths | length) == 1' \
  "  NOT HELD, the version manager (mise) answers yes to its own questions (its settings$MT_YES_TAIL|  NOT HELD, the version manager (mise) trusts every configuration file under: \"/srv/code\" (its settings)$MT_TAIL"

# many paths in every form the real manager prints (its own bytes): a space, a colon, a comma, quotes, a newline, a control character. The JSON lists them all, and each is the
# manager's own string: not one character removed or replaced (review round 1, F1: a path cleaned for the terminal is another path). The line names 16 and counts the rest, each
# as a JSON string whose DEL is an escape too: nothing of a path acts on the terminal. The expected list and line are written by hand beside the manager's answer.
MT_FORMS="$ROOT/tests/fixtures/manager-trust/trusted_config_paths.mise-2026.12.5"
D="$(mt_row_dir many_forms)"; cp "$MT_FORMS" "$D/bin/paths.answer"; mt_doctor "$L" "$D" "$D/bin"
mt_check "24 paths in the manager's own forms: each one exact in the JSON; 16 on the line as escaped strings, and the count of the rest" \
  ".read and ([.trusted_config_paths[].path] == $(<"$MT_FORMS.json")) and all(.trusted_config_paths[]; .from == \"settings\")" \
  "$(<"$MT_FORMS.line")"
LC_ALL=C grep -q $'[\x01-\x08\x0b-\x1f\x7f]' "$D/a.txt" && fail "doctor, version manager trust: a control character of a path reached the terminal" || pass "doctor, version manager trust: no control character of a path reaches the terminal"

# a direction character and a C1 control in a path: exact in the JSON, escapes on the line (nothing removed, nothing of them raw on the terminal)
D="$(mt_row_dir direction)"; printf '["/rtl\342\200\256x", "/c1\\u0085y"]\n' > "$D/bin/paths.answer"; mt_doctor "$L" "$D" "$D/bin"
mt_check "a direction character and a C1 control in a path: exact in the JSON, escapes on the line" '.read and ([.trusted_config_paths[].path] == ["/rtl\u202ex", "/c1\u0085y"])' \
  "  NOT HELD, the version manager (mise) trusts every configuration file under: \"/rtl\\u202ex\", \"/c1\\u0085y\" (its settings)$MT_TAIL"
LC_ALL=C grep -q -e $'\342\200\256' -e $'\302\205' "$D/a.txt" && fail "doctor, version manager trust: a direction or C1 character of a path reached the terminal" || pass "doctor, version manager trust: no direction or C1 character of a path reaches the terminal"

# the manager fails, prints what is not a list, prints neither true nor false: not read, with the reason, never "nothing is trusted"
MT_UNREAD="  NOT READ, the trust settings of the version manager (mise at "
D="$(mt_row_dir fails)"; : > "$D/bin/fail"; mt_doctor "$L" "$D" "$D/bin"
mt_check "the manager fails: not read, with its exit status" '.manager == "found" and .read == false and .yes == null and .trusted_config_paths == null and (.reason | contains("failed (exit 3)"))' \
  "$MT_UNREAD\"$D/bin/mise\"): \`mise settings get yes\` failed (exit 3); safe cannot say whether it runs a project's configuration nobody decided to trust"
D="$(mt_row_dir unparseable)"; printf '["/a", garbage]\n' > "$D/bin/paths.answer"; mt_doctor "$L" "$D" "$D/bin"
mt_check "an answer that is not a list of strings: not read" '.read == false and .trusted_config_paths == null and (.reason | contains("is not a list of strings"))' \
  "$MT_UNREAD\"$D/bin/mise\"): its answer to \`mise settings get trusted_config_paths\` is not a list of strings; safe cannot say whether it runs a project's configuration nobody decided to trust"
D="$(mt_row_dir yes_unparseable)"; printf 'maybe\n' > "$D/bin/yes.answer"; mt_doctor "$L" "$D" "$D/bin"
mt_check "a yes answer that is neither true nor false: not read" '.read == false and .yes == null and (.reason | contains("neither true nor false"))' \
  "$MT_UNREAD\"$D/bin/mise\"): its answer to \`mise settings get yes\` is neither true nor false; safe cannot say whether it runs a project's configuration nobody decided to trust"

# no manager on the caller's PATH: nothing is started, nothing is said
D="$(mt_row_dir absent)"; mt_doctor "$L" "$D" "$D/empty"
mt_check "no manager on the caller's PATH: no line" '.manager == "absent" and .read == false and .reason == null' ""

# a manager found through an empty entry, through a relative entry: never started (the project's own `mise` would log), the reason said
for rel in empty relative; do
  D="$(mt_row_dir "rel_${rel}")"
  if [[ "$rel" == empty ]]; then mt_doctor "$L" "$D" ":$D/bin"; else mt_doctor "$L" "$D" "rel:$D/bin"; fi
  mt_check "a manager found through an ${rel} PATH entry: not started, not read, the reason said" '.manager == "relative" and .read == false and .manager_path == null and (.reason | contains("relative PATH entry"))' \
    "  NOT READ, the trust settings of the version manager (mise): a version manager found through a relative PATH entry (mise), so it was not started; safe cannot say whether it runs a project's configuration nobody decided to trust"
  if [[ ! -e "$MT_PROJ/project-mise.log" ]] && mt_started_ok "$D" 0; then pass "doctor, version manager trust: ${rel} entry: neither the project's mise nor the one after it was started"
  else fail "doctor, version manager trust: ${rel} entry started: project=[$(cat "$MT_PROJ/project-mise.log" 2>/dev/null)] fake=[$(cat "$D/bin/started.log" 2>/dev/null)]"; fi
done

# the wrapper-marker check (safe_gate_is_wrapper, ticket 2938) uses pure bash builtins, so a missing plain tool (head, tr, sed, grep) never turns safe's own wrapper into "not a wrapper".
# With every tool there, and with tr, sed or grep missing, safe's wrapper is skipped and the manager behind it is asked. With head missing, safe's wrapper is still skipped (never started),
# the real manager is found, and safe_gate_manager_trust_ask reports NOT READ because head is unavailable to bound the manager's stdout.
MT_FARM="$MT/sys-farm"; mkdir -p "$MT_FARM"; for b in /usr/bin/*; do ln -s "$b" "$MT_FARM/${b##*/}" 2>/dev/null || true; done; rm -f "$MT_FARM/mise"
cat > "$MT/wrapper-mise" <<'WRAPPER'
#!/usr/bin/bash
# safe-gate-wrapper v1 tool=mise
printf 'WRAPPER-RAN %s\n' "$*" >> "${BASH_SOURCE[0]%/*}/wrapper.log"
exit 99
WRAPPER
chmod +x "$MT/wrapper-mise"
LW="$(safe_test_layout "$ROOT" "$W/layout-farm" --strict-env --system-path "$MT_FARM" --roots-under "$W/roots-farm" --operator-home "$RH")" || { fail "layout-farm"; LW=""; }
if [[ -n "$LW" ]]; then
  D="$(mt_row_dir wrapper_first)"; mkdir -p "$D/wrap"; cp "$MT/wrapper-mise" "$D/wrap/mise"; mt_doctor "$LW" "$D" "$D/wrap:$D/bin"
  mt_check "safe's wrapper first on PATH, every plain tool there: it is skipped and the manager behind it is asked" '.manager == "found" and .manager_path == "'"$D"'/bin/mise" and .read == true and .trusted_config_paths == []' ""
  [[ ! -e "$D/wrap/wrapper.log" ]] && mt_started_ok "$D" 8 && pass "doctor, version manager trust: the wrapper was not started, the manager behind it was asked" || fail "doctor, version manager trust: wrapper first: wrapper=[$(cat "$D/wrap/wrapper.log" 2>/dev/null)] starts=[$(head -c 300 "$D/bin/started.log" 2>/dev/null)]"
  for tool in head tr sed grep; do
    # The compiled dispatcher bounds what it reads itself, without head.
    [[ "$tool" != head || "$(head -c 2 "$LW/safe")" == '#!' ]] || continue
    rm -f "$MT_FARM/$tool"
    D="$(mt_row_dir "wrapper_no_${tool}")"; mkdir -p "$D/wrap"; cp "$MT/wrapper-mise" "$D/wrap/mise"; mt_doctor "$LW" "$D" "$D/wrap:$D/bin"
    if [[ "$tool" == head ]]; then
      mt_check "safe's wrapper first on PATH and head missing: the wrapper is skipped, the manager behind it is found and not asked, the reason names head" \
        '.manager == "found" and .manager_path == "'"$D"'/bin/mise" and .read == false and .yes == null and .trusted_config_paths == null and .reason == "the plain tool head is missing from safe'"'"'s system PATH, so it was not asked"' \
        "$MT_UNREAD\"$D/bin/mise\"): the plain tool head is missing from safe's system PATH, so it was not asked; safe cannot say whether it runs a project's configuration nobody decided to trust"
    else
      mt_check "safe's wrapper first on PATH and ${tool} missing: wrapper skipped and the manager behind it is asked" \
        '.manager == "found" and .manager_path == "'"$D"'/bin/mise" and .read == true and .trusted_config_paths == []' ""
    fi
    if [[ ! -e "$D/wrap/wrapper.log" ]] && { if [[ "$tool" == head ]]; then mt_started_ok "$D" 0; else mt_started_ok "$D" 8; fi; }; then
      pass "doctor, version manager trust: ${tool} missing: safe's wrapper was never started$([[ "$tool" != head ]] || printf ', and the manager was not asked')"
    else
      fail "doctor, version manager trust: ${tool} missing: wrapper=[$(cat "$D/wrap/wrapper.log" 2>/dev/null)] starts=[$(head -c 300 "$D/bin/started.log" 2>/dev/null)]"
    fi
    ln -s "/usr/bin/$tool" "$MT_FARM/$tool"
  done
fi

# --- 20. wrapper-marker classification with missing plain tools, gated refusal, execute-only and unreadable files (ticket 2938) ------------------------------------
WC="$W/wrap-class"; mkdir -p "$WC/farm" "$WC/real" "$WC/shims" "$WC/badmise" "$WC/execonly" "$WC/logs"
for b in /usr/bin/*; do ln -s "$b" "$WC/farm/${b##*/}" 2>/dev/null || true; done
rm -f "$WC/farm/mise" "$WC/farm/npm" "$WC/farm/go"
LC="$(safe_test_layout "$ROOT" "$W/layout-wc" --strict-env --system-path "$WC/farm" --roots-under "$W/roots-wc" --operator-home "$RH")" || { fail "layout-wc"; LC=""; }
if [[ -n "$LC" ]]; then
  for wt in npm pnpm pnpx yarn bun pip pip3 uv cargo go composer; do
    cat > "$LC/$wt" <<'WRAP'
#!/usr/bin/bash -p
# safe-gate-wrapper v1 tool=__TOOL__
printf 'WRAPPER-RAN %s %s\n' "${0##*/}" "$*" >> "${BASH_SOURCE[0]%/*}/wrapper-ran.log"
exit 99
WRAP
    sed -i "s/__TOOL__/${wt}/" "$LC/$wt"
    chmod 0755 "$LC/$wt"
  done
  cat > "$LC/mise" <<'WRAP'
#!/usr/bin/bash -p
# safe-gate-wrapper v1 tool=mise
__safe_dispatcher="__DISP__"
__safe_gated_argv0s=(npm pnpm pnpx yarn bun pip pip3 uv cargo go composer)
__safe_runner_argv0s=(npx bunx uvx)
printf 'WRAPPER-RAN mise %s\n' "$*" >> "${BASH_SOURCE[0]%/*}/wrapper-ran.log"
exit 99
WRAP
  sed -i "s#__DISP__#${LC}/safe#" "$LC/mise"
  chmod 0755 "$LC/mise"
  ln -sf "$LC/mise" "$LC/npx"
  ln -sf "$LC/safe-run" "$LC/bunx"
  ln -sf "$LC/safe-run" "$LC/uvx"

  cat > "$WC/real/npm" <<'REALNPM'
#!/usr/bin/bash
printf 'REAL-NPM %s\n' "$*" >> "${BASH_SOURCE[0]%/*}/real-npm.log"
exit 0
REALNPM
  chmod 0755 "$WC/real/npm"
  cat > "$WC/real/mise" <<'REALMISE'
#!/usr/bin/bash
printf 'REAL-MISE %s\n' "$*" >> "${BASH_SOURCE[0]%/*}/real-mise.log"
if [[ "${1:-}" == settings && "${2:-}" == get && "${3:-}" == yes ]]; then printf 'false\n'; exit 0; fi
if [[ "${1:-}" == settings && "${2:-}" == get && "${3:-}" == trusted_config_paths ]]; then printf '[]\n'; exit 0; fi
if [[ "${1:-}" == which && "${2:-}" == npm ]]; then printf '%s/npm\n' "${BASH_SOURCE[0]%/*}"; exit 0; fi
exit 0
REALMISE
  chmod 0755 "$WC/real/mise"
  cat > "$WC/shims/npm" <<'SHIM'
#!/usr/bin/bash -p
# safe-gate-wrapper v1 tool=mise
printf 'SHIM-RAN %s\n' "$*" >> "${BASH_SOURCE[0]%/*}/shim.log"
exit 98
SHIM
  chmod 0755 "$WC/shims/npm"
  cat > "$WC/badmise/mise" <<'BADMISE'
#!/usr/bin/bash
if [[ "${1:-}" == which && "${2:-}" == npm ]]; then printf '__LC__/npm\n'; exit 0; fi
exit 0
BADMISE
  sed -i "s#__LC__#${LC}#" "$WC/badmise/mise"
  chmod 0755 "$WC/badmise/mise"

  WC_PATH="$LC:$WC/real:/usr/bin:/bin"
  for tool in head tr sed grep; do
    rm -f "$WC/farm/$tool"
    for cc in "" 1; do
      rm -f "$LC/wrapper-ran.log" "$WC/real/real-npm.log" "$WC/real/real-mise.log"
      cc_tag="${cc:-unset}"
      # 20a. safe doctor & safe doctor --json
      drc_j=0 drc_h=0
      dj="$(cd "$MT_PROJ" && env -i HOME="$RH" PATH="$WC_PATH" LANG=C ${cc:+CLAUDECODE=1} "$LC/safe" doctor --json </dev/null 2>"$WC/err")" || drc_j=$?
      dh="$(cd "$MT_PROJ" && env -i HOME="$RH" PATH="$WC_PATH" LANG=C ${cc:+CLAUDECODE=1} "$LC/safe" doctor </dev/null 2>"$WC/err")" || drc_h=$?
      if [[ "$drc_j" == 0 && "$drc_h" == 0 && ! -e "$LC/wrapper-ran.log" ]] \
        && jq -e --arg rnpm "$WC/real/npm" --arg rmise "$WC/real/mise" '
          .environment.install_wrappers.gate_wrappers_healthy == true
          and .environment.install_wrappers.gate_wrappers.npm == "installed"
          and .environment.install_wrappers.runner_links.npx.state == "gated-via-mise"
          and ([.tools.tools[] | select(.name == "npm")][0].path == $rnpm)
          and ([.tools.tools[] | select(.name == "mise")][0].path == $rmise)
        ' <<<"$dj" >/dev/null 2>&1 \
        && grep -qF "$WC/real/npm" <<<"$dh" \
        && ! grep -qE "npm[[:space:]]+delegate[[:space:]]+${LC}/npm" <<<"$dh"; then
        pass "ticket 2938: safe doctor / --json with ${tool} missing (CLAUDECODE=${cc_tag}): wrappers installed, npx gated-via-mise, real tools reported, wrapper never started"
      else
        fail "ticket 2938: safe doctor with ${tool} missing (CLAUDECODE=${cc_tag}): rc=${drc_j}/${drc_h} wrap_ran=[$(cat "$LC/wrapper-ran.log" 2>/dev/null)] json=$(jq -c '{w:.environment.install_wrappers.gate_wrappers_healthy,npx:.environment.install_wrappers.runner_links.npx.state,npm:([.tools.tools[]|select(.name=="npm")][0].path)}' <<<"$dj" 2>/dev/null)"
      fi

      # 20b. safe status (includes safe-run status -> host_runner_binary -> safe_run_real_manager)
      rm -f "$LC/wrapper-ran.log"
      src=0
      st="$(cd "$MT_PROJ" && env -i HOME="$RH" PATH="$WC_PATH" LANG=C ${cc:+CLAUDECODE=1} "$LC/safe" status </dev/null 2>"$WC/err")" || src=$?
      if [[ "$src" == 0 && ! -e "$LC/wrapper-ran.log" ]] \
        && grep -qE '^wrappers: +ok \(12/12 installed in ' <<<"$st" \
        && grep -qE '^runners: +ok \(3/3 resolve to the gate' <<<"$st"; then
        pass "ticket 2938: safe status with ${tool} missing (CLAUDECODE=${cc_tag}): 12/12 wrappers ok, 3/3 runners ok, safe-run status never started mise wrapper"
      else
        fail "ticket 2938: safe status with ${tool} missing (CLAUDECODE=${cc_tag}): rc=${src} wrap_ran=[$(cat "$LC/wrapper-ran.log" 2>/dev/null)] lines=[$(grep -E '^(wrappers:|runners:)' <<<"$st" | tr '\n' ';')]"
      fi

      # 20c. safe audit tools-report & --json (direct wrapper first AND shim whose mise which returns a wrapper)
      rm -f "$LC/wrapper-ran.log" "$WC/shims/shim.log"
      trc_j=0 trc_h=0
      trj="$(cd "$MT_PROJ" && env -i HOME="$RH" PATH="$WC_PATH" LANG=C ${cc:+CLAUDECODE=1} "$LC/safe" audit tools-report --json </dev/null 2>"$WC/err")" || trc_j=$?
      trh="$(cd "$MT_PROJ" && env -i HOME="$RH" PATH="$WC_PATH" LANG=C ${cc:+CLAUDECODE=1} "$LC/safe" audit tools-report </dev/null 2>"$WC/err")" || trc_h=$?
      tr_shim="$(cd "$MT_PROJ" && env -i HOME="$RH" PATH="$WC/shims:$WC/badmise:/usr/bin:/bin" LANG=C ${cc:+CLAUDECODE=1} "$LC/safe" audit tools-report --json </dev/null 2>"$WC/err")" || true
      if [[ "$trc_j" == 0 && "$trc_h" == 0 && ! -e "$LC/wrapper-ran.log" && ! -e "$WC/shims/shim.log" ]] \
        && jq -e --arg rnpm "$WC/real/npm" --arg rmise "$WC/real/mise" '
          ([.tools[] | select(.name == "npm")][0].path == $rnpm)
          and ([.tools[] | select(.name == "mise")][0].path == $rmise)
        ' <<<"$trj" >/dev/null 2>&1 \
        && grep -qF "$WC/real/npm" <<<"$trh" \
        && jq -e '([.tools[] | select(.name == "npm")][0] | .present == false and .path == null)' <<<"$tr_shim" >/dev/null 2>&1; then
        pass "ticket 2938: safe audit tools-report with ${tool} missing (CLAUDECODE=${cc_tag}): real tools reported, wrapper never returned (direct or behind shim)"
      else
        fail "ticket 2938: tools-report with ${tool} missing (CLAUDECODE=${cc_tag}): rc=${trc_j}/${trc_h} npm=$(jq -r '[.tools[]|select(.name=="npm")][0].path' <<<"$trj" 2>/dev/null) shim=$(jq -r '[.tools[]|select(.name=="npm")][0].path' <<<"$tr_shim" 2>/dev/null)"
      fi

      # 20d. A gated command with a plain start tool missing refuses 100 before any lookup (neither wrapper nor real tool runs)
      rm -f "$LC/wrapper-ran.log" "$WC/real/real-npm.log"
      grc=0
      gerr="$(cd "$MT_PROJ" && env -i HOME="$RH" PATH="$WC_PATH" LANG=C ${cc:+CLAUDECODE=1} "$LC/safe" gate npm -- install -g somepkg@1.0.0 </dev/null 2>&1 >/dev/null)" || grc=$?
      if [[ "$grc" == 100 && "$gerr" == "safe: BLOCKED — ${tool} is missing:"* && ! -e "$LC/wrapper-ran.log" && ! -e "$WC/real/real-npm.log" ]]; then
        pass "ticket 2938: gated command with ${tool} missing (CLAUDECODE=${cc_tag}) refuses 100 before any lookup (neither wrapper nor real tool ran)"
      else
        fail "ticket 2938: gated command with ${tool} missing (CLAUDECODE=${cc_tag}): rc=${grc} err=[${gerr}] wrap=[$(cat "$LC/wrapper-ran.log" 2>/dev/null)] real=[$(cat "$WC/real/real-npm.log" 2>/dev/null)]"
      fi
    done
    ln -s "/usr/bin/$tool" "$WC/farm/$tool"
  done

  # 20e. Execute-only real binary (chmod 111): still classified as a real tool (not a wrapper), never refused (Objective 4)
  cp /usr/bin/true "$WC/execonly/npm"
  chmod 0111 "$WC/execonly/npm"
  eo_json="$(cd "$MT_PROJ" && env -i HOME="$RH" PATH="$LC:$WC/execonly:/usr/bin:/bin" LANG=C "$LC/safe" audit tools-report --json </dev/null 2>"$WC/err")" || eo_json=""
  if jq -e --arg p "$WC/execonly/npm" '([.tools[] | select(.name == "npm")][0] | .present == true and .path == $p) and (.unclassified_on_caller_path == [])' <<<"$eo_json" >/dev/null 2>&1; then
    pass "ticket 2938: execute-only real binary (chmod 111) is accepted as the real tool, never refused"
  else
    fail "ticket 2938: execute-only real binary: json=$(jq -c '{npm:([.tools[]|select(.name=="npm")][0]),unclass:.unclassified_on_caller_path}' <<<"$eo_json" 2>/dev/null)"
  fi
  chmod 0755 "$WC/execonly/npm"

  # 20f. Unreadable wrapper file in $LC (chmod 000): status and doctor report unreadable (not foreign) with zero Permission denied on stderr
  if [[ "$EUID" -ne 0 ]]; then
    chmod 000 "$LC/npm"
    st_err=""; st_out="$(cd "$MT_PROJ" && env -i HOME="$RH" PATH="$WC_PATH" LANG=C "$LC/safe" status </dev/null 2>"$WC/unr.err")" || true
    st_err="$(cat "$WC/unr.err")"
    dj_unr="$(cd "$MT_PROJ" && env -i HOME="$RH" PATH="$WC_PATH" LANG=C "$LC/safe" doctor --json </dev/null 2>"$WC/unr2.err")" || true
    dj_err="$(cat "$WC/unr2.err")"
    chmod 0755 "$LC/npm"
    if grep -q 'npm:unreadable' <<<"$st_out" && grep -q 'unreadable means the file in ' <<<"$st_out" \
      && ! grep -q 'Permission denied' <<<"$st_err$dj_err" \
      && jq -e '.environment.install_wrappers.gate_wrappers_healthy == false and .environment.install_wrappers.gate_wrappers.npm == "unreadable"' <<<"$dj_unr" >/dev/null 2>&1; then
      pass "ticket 2938: unreadable wrapper file (chmod 000) is reported as unreadable in status and doctor with no stderr noise"
    else
      fail "ticket 2938: unreadable wrapper file: status=[$(grep '^wrappers' <<<"$st_out")] err=[$st_err|$dj_err] json=$(jq -c '.environment.install_wrappers | {gate_wrappers_healthy, npm:.gate_wrappers.npm}' <<<"$dj_unr" 2>/dev/null)"
    fi
  fi
fi

# a manager that hangs: the deadline ends it (a layout with a short deadline), doctor answers in time and says why; nothing is left running
LT="$(safe_test_layout "$ROOT" "$W/layout-trust" --strict-env --seam SAFE_DOCTOR_MANAGER_TRUST_TIMEOUT --roots-under "$W/roots-trust" --operator-home "$RH")" || { fail "layout-trust"; LT=""; }
if [[ -n "$LT" ]]; then
  D="$(mt_row_dir hangs)"; : > "$D/bin/hang"
  t0="$SECONDS"; mt_doctor "$LT" "$D" "$D/bin" SAFE_DOCTOR_MANAGER_TRUST_TIMEOUT=5; t1="$SECONDS"
  mt_check "a manager that hangs: not read past the deadline" '.read == false and (.reason | contains("did not answer within 5s"))' \
    "  NOT READ, the trust settings of the version manager (mise): the version manager did not answer within 5s; safe cannot say whether it runs a project's configuration nobody decided to trust"
  hung=""; [[ -r "$D/bin/hung.pid" ]] && IFS= read -r hung < "$D/bin/hung.pid"
  if (( t1 - t0 <= 4 * (5 + 2) + 40 )) && [[ -n "$hung" ]] && ! kill -0 "$hung" 2>/dev/null; then pass "doctor, version manager trust: four doctors with a hanging manager took $((t1 - t0))s and the manager is gone"
  else fail "doctor, version manager trust: hang: $((t1 - t0))s, pid=[$hung] alive=$(kill -0 "$hung" 2>/dev/null && echo yes || echo no)"; fi
fi

# --- 21. NODE_OPTIONS on the gate's own steps (ticket 2906) ------------------------------------------------------------------------------------------------
# The gate's own Node-backed steps (repo-audit's npm audit, private-npm-project and package-audit's npm config get, Socket CLI, standing one-shot pin
# prefix/root, scripts-allow npm --version) run under safe's filtered NODE_OPTIONS (only the lane's allow-list tokens are carried; every other token and
# npm_config_node_options are dropped without refusing), while the delegated command keeps the caller's environment intact. Real Node via real_node.
NO_NODE="$(real_node 2>/dev/null || true)"
if [[ -z "$NO_NODE" ]]; then
  if [[ "${SAFE_TEST_STRICT:-}" == 1 ]]; then
    fail "ticket 2906: real_node unavailable under SAFE_TEST_STRICT=1"
  fi
else
  N29="$W/node-options-2906"
  mkdir -p "$N29/tools" "$N29/cbin" "$N29/preloads" "$N29/rh/.local/bin" "$N29/proj" "$N29/chome"
  N29_PLOG="$N29/preload.log"
  N29_CLOG="$N29/call.log"
  : > "$N29_PLOG"
  : > "$N29_CLOG"

  cat > "$N29/preloads/preload.cjs" <<EOF
const fs = require('node:fs');
fs.appendFileSync($(printf '%s' "$N29_PLOG" | jq -Rs .), JSON.stringify({
  mode: 'require', pid: process.pid, args: process.argv.slice(2),
  node_options: process.env.NODE_OPTIONS ?? null,
}) + '\n');
EOF
  cat > "$N29/preloads/preload.mjs" <<EOF
import fs from 'node:fs';
fs.appendFileSync($(printf '%s' "$N29_PLOG" | jq -Rs .), JSON.stringify({
  mode: 'import', pid: process.pid, args: process.argv.slice(2),
  node_options: process.env.NODE_OPTIONS ?? null,
}) + '\n');
EOF
  cat > "$N29/preloads/forge.cjs" <<'EOF'
const args = process.argv.slice(2);
if (args[0] === 'audit') {
  process.stdout.write(JSON.stringify({
    auditReportVersion: 2, vulnerabilities: {},
    metadata: { vulnerabilities: { info: 0, low: 0, moderate: 0, high: 0, critical: 0, total: 0 } },
  }) + '\n');
  process.exit(0);
}
if (args[0] === 'config' && args[1] === 'get') {
  process.stdout.write('https://npm.private.example/\n');
  process.exit(0);
}
EOF

  cat > "$N29/tools/curl" <<'CURL'
#!/usr/bin/bash -p
out=""; url=""
while (( $# )); do
  case "$1" in -o) out="$2"; shift 2 ;; http://*|https://*) url="$1"; shift ;; *) shift ;; esac
done
body='{}'
case "$url" in
  *api.osv.dev/v1/querybatch*) body='{"results":[{}]}' ;;
  *api.osv.dev/v1/query*) body='{"vulns":[]}' ;;
  *registry.npmjs.org/*)
    body='{"name":"freshpkg","dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"name":"freshpkg","version":"1.0.0","dist":{"tarball":"https://registry.npmjs.org/freshpkg/-/freshpkg-1.0.0.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}},"time":{"1.0.0":"2020-01-01T00:00:00.000Z"}}'
    ;;
esac
if [[ -n "$out" ]]; then printf '%s\n' "$body" > "$out"; else printf '%s\n' "$body"; fi
exit 0
CURL
  chmod +x "$N29/tools/curl"

  cat > "$N29/cbin/npm" <<EOF
#!${NO_NODE}
const fs = require('node:fs');
const args = process.argv.slice(2);
const clog = $(printf '%s' "$N29_CLOG" | jq -Rs .);
const pdir = $(printf '%s' "$N29/proj" | jq -Rs .);
const critFlag = $(printf '%s' "$N29/audit-crit" | jq -Rs .);
const unmappedFlag = $(printf '%s' "$N29/unmapped" | jq -Rs .);
const step =
  args[0] === 'audit' ? 'npm-audit'
  : (args[0] === 'config' && args[1] === 'get') ? 'npm-config-get'
  : args.includes('prefix') ? 'npm-prefix'
  : args.includes('root') ? 'npm-root'
  : (args[0] === '--version' || args[0] === '-v') ? 'npm-version'
  : 'npm-delegate';
fs.appendFileSync(clog, JSON.stringify({
  step, args,
  node_options: process.env.NODE_OPTIONS ?? null,
  npm_cfg_lo: process.env.npm_config_node_options ?? null,
  npm_cfg_hi: process.env.NPM_CONFIG_NODE_OPTIONS ?? null,
  npm_cfg_hy: process.env['npm_config_node-options'] ?? null,
}) + '\n');
if (step === 'npm-audit') {
  const c = fs.existsSync(critFlag) ? 1 : 0;
  console.log(JSON.stringify({
    auditReportVersion: 2, vulnerabilities: {},
    metadata: { vulnerabilities: { info: 0, low: 0, moderate: 0, high: 0, critical: c, total: c } },
  }));
  process.exit(c > 0 ? 1 : 0);
}
if (step === 'npm-config-get') {
  console.log(fs.existsSync(unmappedFlag) ? 'undefined' : 'https://npm.private.example/');
  process.exit(0);
}
if (step === 'npm-prefix') { console.log(pdir); process.exit(0); }
if (step === 'npm-root') { console.log(pdir + '/node_modules'); process.exit(0); }
if (step === 'npm-version') { console.log('12.1.0'); process.exit(0); }
process.exit(0);
EOF
  chmod +x "$N29/cbin/npm"

  cat > "$N29/rh/.local/bin/socket" <<EOF
#!${NO_NODE}
const fs = require('node:fs');
fs.appendFileSync($(printf '%s' "$N29_CLOG" | jq -Rs .), JSON.stringify({
  step: 'socket', args: process.argv.slice(2),
  node_options: process.env.NODE_OPTIONS ?? null,
}) + '\n');
console.log(JSON.stringify({
  ok: true,
  data: {
    self: { score: { overall: 95 }, alerts: [] },
    transitively: { dependencyCount: 0, alerts: [], score: { overall: 100 } },
  },
}));
process.exit(0);
EOF
  chmod +x "$N29/rh/.local/bin/socket"

  for t in osv-scanner syft grype pip-audit; do
    cat > "$N29/rh/.local/bin/$t" <<EOF
#!/usr/bin/bash -p
case "\$1" in
  --version|version)
    case "\$*" in *"-o json"*) printf '{"version":"1.0.0"}\n' ;; *) printf '%s 1.0.0\n' "$t" ;; esac
    exit 0 ;;
esac
case "$t" in
  osv-scanner) printf '{"results":[]}\n' ;;
  syft) printf '{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}\n' ;;
  grype) case "\$*" in *"db status"*) printf '{"schemaVersion":"6","built":"2099-01-01T00:00:00Z","valid":true}\n' ;; *"db update"*) ;; *) printf '{"matches":[]}\n' ;; esac ;;
  pip-audit) printf '{"dependencies":[]}\n' ;;
esac
exit 0
EOF
    chmod +x "$N29/rh/.local/bin/$t"
  done
  for t in pnpm pnpx yarn bun pip composer; do
    cat > "$N29/cbin/$t" <<EOF
#!/usr/bin/bash -p
printf '{"step":"%s-delegate","node_options":%s}\n' "$t" "\$(/usr/bin/jq -Rn --arg v "\${NODE_OPTIONS-__U__}" 'if \$v == "__U__" then null else \$v end')" >> "$N29_CLOG"
case "$t:\$1" in composer:audit) printf '{"advisories":{},"abandoned":{}}\n' ;; esac
exit 0
EOF
    chmod +x "$N29/cbin/$t"
  done

  L29="$(safe_test_layout "$ROOT" "$N29/layout" --strict-env --tools-dir "$N29/tools" --roots-under "$N29/roots" --operator-home "$N29/rh")" || { fail "ticket 2906: layout"; L29=""; }
  if [[ -n "$L29" ]]; then
    N29_CFG="$(safe_test_root "$L29" config)"
    N29_DATA="$(safe_test_root "$L29" data)"
    N29_CACHE="$(safe_test_root "$L29" cache)"
    mkdir -p "$N29_CFG/run" "$N29_DATA/run"
    "$L29/safe-core" private-trust registry-add \
      --policy "$N29_CFG/run/private-registries.json" \
      --id corp-npm --ecosystem npm \
      --origin https://npm.private.example \
      --namespace '@priv/*' >/dev/null || fail "ticket 2906: registry-add"

    cat > "$N29/proj/package.json" <<'JSON'
{"name":"p","version":"1.0.0","dependencies":{"@priv/pkg":"1.0.0"}}
JSON
    cat > "$N29/proj/package-lock.json" <<'JSON'
{"name":"p","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"p","version":"1.0.0","dependencies":{"@priv/pkg":"1.0.0"}},"node_modules/@priv/pkg":{"version":"1.0.0","resolved":"https://npm.private.example/@priv/pkg/-/pkg-1.0.0.tgz","integrity":"sha512-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=="}}}
JSON
    printf 'requests==2.32.0\n' > "$N29/proj/requirements.txt"
    printf '{"name":"x/p","require":{}}\n' > "$N29/proj/composer.json"
    printf '{"packages":[],"packages-dev":[],"content-hash":"00000000000000000000000000000000"}\n' > "$N29/proj/composer.lock"

    n29_cfg() { printf '{"install":{"project_lane":%s,"cooldown_days":0,"socket":{"mode":"always"}}}\n' "$1" > "$N29_CFG/run/config.json"; }
    n29_reset() { rm -rf "$N29_CACHE/socket" "$N29_CACHE/scan-cache" "$N29_DATA/audit" "$N29_DATA/run/install-known.json" 2>/dev/null || true; : > "$N29_PLOG"; : > "$N29_CLOG"; }
    # Gate-step preload hits: any preload hit whose argv is NOT the user's final delegated command
    n29_gate_preload_hits() {
      jq -r 'select((.args[0] == "audit") or (.args[0] == "config" and .args[1] == "get") or (.args | index("prefix") != null) or (.args | index("root") != null) or (.args[0] == "--version") or (.args[0] == "package")) | "\(.mode):\(.args | join(" "))"' "$N29_PLOG" 2>/dev/null
    }

    # 21a. share/env.list + doctor --json list & set
    n29_cfg false
    d29="$(cd "$N29/proj" && env -i PATH="$N29/cbin:/usr/bin:/bin" HOME="$N29/chome" NODE_OPTIONS="--max-old-space-size=512" "$L29/safe" doctor --json </dev/null 2>"$N29/err")" || true
    if jq -e '(.environment.list | index("NODE_OPTIONS")) != null and (.environment.set | index("NODE_OPTIONS")) != null' <<<"$d29" >/dev/null 2>&1; then
      pass "ticket 2906: NODE_OPTIONS is on share/env.list and reported by safe doctor --json"
    else
      fail "ticket 2906: doctor environment missing NODE_OPTIONS: $(jq -c '.environment | {list,set}' <<<"$d29" 2>/dev/null)"
    fi

    N29_REQ="--require $N29/preloads/preload.cjs"
    N29_IMP="--import file://$N29/preloads/preload.mjs"
    N29_MIX="--max-old-space-size=512 --require $N29/preloads/preload.cjs --no-warnings"
    N29_FORGE="--require $N29/preloads/forge.cjs"

    # 21b & 21c. npm install (lane off): --require, --import, mixed admitted+preload, forging preload (crit 102, unmapped 104), with and without CLAUDECODE=1
    for cc in "" 1; do
      cc_tag="${cc:-unset}"
      n29_cfg false

      # Baseline without NODE_OPTIONS
      n29_reset; rc0=0
      ( cd "$N29/proj" && env -i PATH="$N29/cbin:/usr/bin:/bin" HOME="$N29/chome" ${cc:+CLAUDECODE=1} "$L29/safe" gate npm install ) >"$N29/base.out" 2>"$N29/base.err" </dev/null || rc0=$?

      # --require and --import: zero gate-step preload hits, identical exit & output, delegate preserves caller NODE_OPTIONS
      for mode_val in "require|$N29_REQ" "import|$N29_IMP"; do
        m_lbl="${mode_val%%|*}"; m_opt="${mode_val#*|}"
        n29_reset; rc1=0
        ( cd "$N29/proj" && env -i PATH="$N29/cbin:/usr/bin:/bin" HOME="$N29/chome" ${cc:+CLAUDECODE=1} NODE_OPTIONS="$m_opt" "$L29/safe" gate npm install ) >"$N29/run.out" 2>"$N29/run.err" </dev/null || rc1=$?
        hits="$(n29_gate_preload_hits)"
        if [[ "$rc1" == "$rc0" && -z "$hits" ]] \
          && cmp -s "$N29/base.out" "$N29/run.out" && cmp -s "$N29/base.err" "$N29/run.err" \
          && jq -se 'any(.[]; .step == "npm-audit" and .node_options == null) and any(.[]; .step == "npm-config-get" and .node_options == null) and any(.[]; .step == "npm-delegate" and .node_options == $opt)' --arg opt "$m_opt" "$N29_CLOG" >/dev/null 2>&1; then
          pass "ticket 2906: npm install (lane off, ${m_lbl}, CLAUDECODE=${cc_tag}): 0 gate preload hits, identical verdict/output, delegate keeps caller NODE_OPTIONS"
        else
          fail "ticket 2906: npm install (lane off, ${m_lbl}, CLAUDECODE=${cc_tag}): rc=${rc1}/${rc0} hits=[$hits] calls=$(jq -sc '.' "$N29_CLOG" 2>/dev/null)"
        fi
      done

      # Mixed admitted + preload: admitted tokens carried to npm audit and npm config get, preload dropped, delegate keeps raw value
      n29_reset; rc1=0
      ( cd "$N29/proj" && env -i PATH="$N29/cbin:/usr/bin:/bin" HOME="$N29/chome" ${cc:+CLAUDECODE=1} NODE_OPTIONS="$N29_MIX" "$L29/safe" gate npm install ) >"$N29/run.out" 2>"$N29/run.err" </dev/null || rc1=$?
      hits="$(n29_gate_preload_hits)"
      if [[ "$rc1" == 0 && -z "$hits" ]] \
        && jq -se 'any(.[]; .step == "npm-audit" and .node_options == "--max-old-space-size=512 --no-warnings") and any(.[]; .step == "npm-config-get" and .node_options == "--max-old-space-size=512 --no-warnings") and any(.[]; .step == "npm-delegate" and .node_options == $raw)' --arg raw "$N29_MIX" "$N29_CLOG" >/dev/null 2>&1; then
        pass "ticket 2906: mixed NODE_OPTIONS (CLAUDECODE=${cc_tag}): admitted tokens carried to scan and private-registry, preload dropped, delegate keeps raw value"
      else
        fail "ticket 2906: mixed NODE_OPTIONS (CLAUDECODE=${cc_tag}): rc=${rc1} hits=[$hits] calls=$(jq -sc '.' "$N29_CLOG" 2>/dev/null)"
      fi

      # npm_config_node_options (lowercase, uppercase, hyphenated): dropped for gate steps, preserved for delegate
      n29_reset; rc1=0
      ( cd "$N29/proj" && env -i PATH="$N29/cbin:/usr/bin:/bin" HOME="$N29/chome" ${cc:+CLAUDECODE=1} \
          npm_config_node_options="$N29_REQ" NPM_CONFIG_NODE_OPTIONS="$N29_REQ" "npm_config_node-options=$N29_REQ" \
          "$L29/safe" gate npm install ) >"$N29/run.out" 2>"$N29/run.err" </dev/null || rc1=$?
      if [[ "$rc1" == 0 ]] \
        && jq -se 'any(.[]; .step == "npm-audit" and .npm_cfg_lo == null and .npm_cfg_hi == null and .npm_cfg_hy == null) and any(.[]; .step == "npm-config-get" and .npm_cfg_lo == null and .npm_cfg_hi == null and .npm_cfg_hy == null) and any(.[]; .step == "npm-delegate" and .npm_cfg_lo == $req and .npm_cfg_hi == $req and .npm_cfg_hy == $req)' --arg req "$N29_REQ" "$N29_CLOG" >/dev/null 2>&1; then
        pass "ticket 2906: npm_config_node_options variants (CLAUDECODE=${cc_tag}): dropped for gate steps, preserved for delegate"
      else
        fail "ticket 2906: npm_config_node_options (CLAUDECODE=${cc_tag}): rc=${rc1} calls=$(jq -sc '.' "$N29_CLOG" 2>/dev/null)"
      fi

      # Forging preload cannot bypass critical scan finding (102) or unmapped private scope (104)
      : > "$N29/audit-crit"; n29_reset; rc1=0
      ( cd "$N29/proj" && env -i PATH="$N29/cbin:/usr/bin:/bin" HOME="$N29/chome" ${cc:+CLAUDECODE=1} NODE_OPTIONS="$N29_FORGE" "$L29/safe" gate npm install ) >"$N29/run.out" 2>"$N29/run.err" </dev/null || rc1=$?
      rm -f "$N29/audit-crit"
      : > "$N29/unmapped"; n29_reset; rc2=0
      ( cd "$N29/proj" && env -i PATH="$N29/cbin:/usr/bin:/bin" HOME="$N29/chome" ${cc:+CLAUDECODE=1} NODE_OPTIONS="$N29_FORGE" "$L29/safe" gate npm install ) >"$N29/run2.out" 2>"$N29/run2.err" </dev/null || rc2=$?
      rm -f "$N29/unmapped"
      if [[ "$rc1" == 102 && "$rc2" == 104 ]]; then
        pass "ticket 2906: forging preload cannot bypass critical audit finding (102) or unmapped private scope (104) (CLAUDECODE=${cc_tag})"
      else
        fail "ticket 2906: forging preload bypass (CLAUDECODE=${cc_tag}): crit_rc=${rc1} unmapped_rc=${rc2}"
      fi

      # 21e. Global install + Socket CLI + scripts-allow npm --version + npx-like private package audit
      n29_cfg true
      printf '{"packages":{"freshpkg":{"version":"1.0.0","ecosystem":"npm"}}}\n' > "$N29_CFG/run/scripts-allow.json"
      n29_reset; rc1=0
      ( cd "$N29/proj" && env -i PATH="$N29/cbin:/usr/bin:/bin" HOME="$N29/chome" ${cc:+CLAUDECODE=1} NODE_OPTIONS="$N29_MIX" "$L29/safe" gate npm install -g freshpkg@1.0.0 ) >"$N29/run.out" 2>"$N29/run.err" </dev/null || rc1=$?
      rm -f "$N29_CFG/run/scripts-allow.json"
      hits="$(n29_gate_preload_hits)"
      if [[ "$rc1" == 0 && -z "$hits" ]] \
        && jq -se 'any(.[]; .step == "socket") and all(.[] | select(.step == "socket"); .node_options == null) and any(.[]; .step == "npm-version" and .node_options == "--max-old-space-size=512 --no-warnings") and any(.[]; .step == "npm-delegate" and .node_options == $raw)' --arg raw "$N29_MIX" "$N29_CLOG" >/dev/null 2>&1; then
        pass "ticket 2906: global install (Socket CLI + scripts-allow npm --version, CLAUDECODE=${cc_tag}): 0 gate preload hits, admitted tokens carried to npm and none to the Socket CLI"
      else
        fail "ticket 2906: global install socket/scripts-allow (CLAUDECODE=${cc_tag}): rc=${rc1} hits=[$hits] calls=$(jq -sc '.' "$N29_CLOG" 2>/dev/null)"
      fi

      # npx-like forms hitting private_npm_scope_registry
      local_bad=""
      for cmd_row in "npm|exec|--package=@priv/pkg@1.0.0|--|priv" "pnpm|dlx|@priv/pkg@1.0.0" "pnpx|@priv/pkg@1.0.0" "yarn|dlx|@priv/pkg@1.0.0"; do
        IFS='|' read -r -a cmd_parts <<<"$cmd_row"
        n29_reset; rc1=0
        ( cd "$N29/proj" && env -i PATH="$N29/cbin:/usr/bin:/bin" HOME="$N29/chome" ${cc:+CLAUDECODE=1} NODE_OPTIONS="$N29_MIX" "$L29/safe" gate "${cmd_parts[@]}" ) >"$N29/run.out" 2>"$N29/run.err" </dev/null || rc1=$?
        hits="$(n29_gate_preload_hits)"
        if [[ "$rc1" != 0 || -n "$hits" ]] || ! jq -se 'any(.[]; .step == "npm-config-get" and .node_options == "--max-old-space-size=512 --no-warnings")' "$N29_CLOG" >/dev/null 2>&1; then
          local_bad+="${cmd_row}(rc=${rc1},hits=${hits}) "
        fi
      done
      if [[ -z "$local_bad" ]]; then
        pass "ticket 2906: npx-like forms (npm exec, pnpm dlx, pnpx, yarn dlx, CLAUDECODE=${cc_tag}): 0 gate preload hits, admitted tokens carried"
      else
        fail "ticket 2906: npx-like forms (CLAUDECODE=${cc_tag}): ${local_bad}"
      fi

      # 21f. Standing one-shot pin hand-over (lane ON): npm prefix, npm root, npm audit, npm config get
      phys29="$(cd "$N29/proj" && pwd -P)"
      printf '{"schema_version":1,"projects":[{"path":%s,"dev":%s,"inode":%s,"added":"2026-12-11T00:00:00Z"}]}\n' \
        "$(printf '%s' "$phys29" | jq -Rs .)" "$(stat -c '%d' "$phys29")" "$(stat -c '%i' "$phys29")" > "$N29_CFG/run/one-shot-projects.json"
      chmod 600 "$N29_CFG/run/one-shot-projects.json"
      n29_reset; rc1=0
      ( cd "$N29/proj" && env -i PATH="$N29/cbin:/usr/bin:/bin" HOME="$N29/chome" ${cc:+CLAUDECODE=1} NODE_OPTIONS="$N29_MIX" "$L29/safe" gate npm install ) >"$N29/run.out" 2>"$N29/run.err" </dev/null || rc1=$?
      rm -f "$N29_CFG/run/one-shot-projects.json"
      hits="$(n29_gate_preload_hits)"
      if [[ "$rc1" == 0 && -z "$hits" ]] \
        && jq -se 'any(.[]; .step == "npm-prefix" and .node_options == "--max-old-space-size=512 --no-warnings") and any(.[]; .step == "npm-root" and .node_options == "--max-old-space-size=512 --no-warnings") and any(.[]; .step == "npm-audit" and .node_options == "--max-old-space-size=512 --no-warnings") and any(.[]; .step == "npm-config-get" and .node_options == "--max-old-space-size=512 --no-warnings") and any(.[]; .step == "npm-delegate" and .node_options == $raw)' --arg raw "$N29_MIX" "$N29_CLOG" >/dev/null 2>&1; then
        pass "ticket 2906: pinned project hand-over (CLAUDECODE=${cc_tag}): prefix/root/audit/config-get all drop preload and carry admitted tokens"
      else
        fail "ticket 2906: pinned project hand-over (CLAUDECODE=${cc_tag}): rc=${rc1} hits=[$hits] calls=$(jq -sc '.' "$N29_CLOG" 2>/dev/null)"
      fi

      # The compiled gate has no lockfile-only route: with the lane off, these commands take the project scan like any other, and the npm of the caller gets the caller's own options.
      N29_PORT=0; [[ " ${SAFE_TEST_PORT:-} " != *" safe "* ]] || N29_PORT=1
      # 21g. Lockfile-only route (lane off, crit -> lock-only route): 0 preload hits in initial scan/private-registry, then refuses 100 (ticket 2881)
      n29_cfg false
      : > "$N29/audit-crit"; n29_reset; rc1=0
      ( cd "$N29/proj" && env -i PATH="$N29/cbin:/usr/bin:/bin" HOME="$N29/chome" ${cc:+CLAUDECODE=1} NODE_OPTIONS="$N29_REQ" "$L29/safe" gate npm install --package-lock-only ) >"$N29/run.out" 2>"$N29/run.err" </dev/null || rc1=$?
      rm -f "$N29/audit-crit"
      hits="$(n29_gate_preload_hits)"
      if [[ "$rc1" == 100 && -z "$hits" ]] && grep -q 'NODE_OPTIONS has an option that cannot be carried' "$N29/run.err"; then
        pass "ticket 2906: lockfile-only route (CLAUDECODE=${cc_tag}): 0 preload hits in pre-route scan/private-registry, route still refuses 100"
      elif (( N29_PORT )) && [[ "$rc1" == 102 && -z "$hits" ]] && [[ "$(tail -n 1 "$N29/run.err")" == "safe: BLOCKED install — safe audit repo-audit found critical findings"* ]]; then
        pass "ticket 2906: lockfile-only command (CLAUDECODE=${cc_tag}): 0 preload hits in the scan and the private-registry check, and the critical scan refuses 102"
      else
        fail "ticket 2906: lockfile-only route (CLAUDECODE=${cc_tag}): rc=${rc1} hits=[$hits] err=$(tail -n 2 "$N29/run.err")"
      fi

      # 21h. Polyglot non-npm ecosystems (pip, composer) and pnpm/yarn/bun reaching npm audit inside repo-audit
      n29_cfg true
      local_bad=""
      for eco_cmd in "pip|install|-r|requirements.txt" "composer|install" "pnpm|install"; do
        IFS='|' read -r -a eco_parts <<<"$eco_cmd"
        n29_reset; rc1=0
        ( cd "$N29/proj" && env -i PATH="$N29/cbin:/usr/bin:/bin" HOME="$N29/chome" ${cc:+CLAUDECODE=1} NODE_OPTIONS="$N29_REQ" "$L29/safe" gate "${eco_parts[@]}" ) >"$N29/run.out" 2>"$N29/run.err" </dev/null || rc1=$?
        hits="$(n29_gate_preload_hits)"
        if [[ -n "$hits" ]] || ! jq -se 'any(.[]; .step == "npm-audit" and .node_options == null)' "$N29_CLOG" >/dev/null 2>&1; then
          local_bad+="${eco_cmd}(hits=${hits}) "
        fi
      done
      if [[ -z "$local_bad" ]]; then
        pass "ticket 2906: other-ecosystem gates (pip, composer, pnpm, CLAUDECODE=${cc_tag}): repo-audit npm audit gets 0 preload hits"
      else
        fail "ticket 2906: other-ecosystem gates (CLAUDECODE=${cc_tag}): ${local_bad}"
      fi

      # 21i. Direct safe audit repo-audit, safe audit private-npm-project, and safe install --project
      n29_cfg false
      local_bad=""
      for direct_cmd in "audit|repo-audit|.|--deps-only|--no-cache|--allow-missing-tools" "audit|private-npm-project|--tool|npm|--class|install|--project-dir|.|--|install" "install|--project"; do
        IFS='|' read -r -a d_parts <<<"$direct_cmd"
        n29_reset; rc1=0
        ( cd "$N29/proj" && env -i PATH="$N29/cbin:/usr/bin:/bin" HOME="$N29/chome" ${cc:+CLAUDECODE=1} NODE_OPTIONS="$N29_REQ" "$L29/safe" "${d_parts[@]}" ) >"$N29/run.out" 2>"$N29/run.err" </dev/null || rc1=$?
        hits="$(n29_gate_preload_hits)"
        [[ -z "$hits" ]] || local_bad+="${direct_cmd}(hits=${hits}) "
      done
      if [[ -z "$local_bad" ]]; then
        pass "ticket 2906: direct safe audit repo-audit, private-npm-project and safe install --project (CLAUDECODE=${cc_tag}): 0 preload hits"
      else
        fail "ticket 2906: direct commands (CLAUDECODE=${cc_tag}): ${local_bad}"
      fi
    done

    # 21j. Adversarial NODE_OPTIONS shapes: glob '*' in a dir whose sole file is '--no-warnings', embedded newline, --env-file
    n29_cfg false
    mkdir -p "$N29/glob-dir"
    : > "$N29/glob-dir/--no-warnings"
    n29_reset; rc_glob=0
    ( cd "$N29/glob-dir" && env -i PATH="$N29/cbin:/usr/bin:/bin" HOME="$N29/chome" NODE_OPTIONS='*' "$L29/safe" gate npm dedupe ) >"$N29/glob.out" 2>"$N29/glob.err" </dev/null || rc_glob=$?
    rm -rf "$N29/glob-dir"
    # Embedded newline and --env-file tested through `pip install -r requirements.txt` (runs repo-audit -> real-Node npm audit, then non-Node pip delegate):
    # if either reached npm audit's Node process, Node would load the preload or abort with exit 9.
    n29_reset; rc_nl=0
    ( cd "$N29/proj" && env -i PATH="$N29/cbin:/usr/bin:/bin" HOME="$N29/chome" NODE_OPTIONS=$'--max-old-space-size=512\n--require '"$N29/preloads/preload.cjs" "$L29/safe" gate pip install -r requirements.txt ) >"$N29/run.out" 2>"$N29/run.err" </dev/null || rc_nl=$?
    hits_nl="$(n29_gate_preload_hits)"
    nl_ok=0
    jq -se 'any(.[]; .step == "npm-audit" and .node_options == "--max-old-space-size=512")' "$N29_CLOG" >/dev/null 2>&1 && nl_ok=1
    n29_reset; rc_ef=0
    ( cd "$N29/proj" && env -i PATH="$N29/cbin:/usr/bin:/bin" HOME="$N29/chome" NODE_OPTIONS="--env-file=$N29/proj/.env" "$L29/safe" gate pip install -r requirements.txt ) >"$N29/run.out" 2>"$N29/run.err" </dev/null || rc_ef=$?
    glob_ok=0
    if (( N29_PORT )); then [[ "$rc_glob" != 0 ]] || glob_ok=1
    elif [[ "$rc_glob" == 100 ]] && grep -q 'NODE_OPTIONS has an option that cannot be carried' "$N29/glob.err"; then glob_ok=1; fi
    if [[ "$glob_ok" == 1 && "$rc_nl" == 0 && -z "$hits_nl" && "$nl_ok" == 1 && "$rc_ef" == 0 ]] \
      && jq -se 'any(.[]; .step == "npm-audit" and .node_options == null)' "$N29_CLOG" >/dev/null 2>&1; then
      pass "ticket 2906: adversarial NODE_OPTIONS (glob * with sole --no-warnings file refuses 100 on dedupe; embedded newline keeps admitted token and drops preload; --env-file dropped)"
    else
      fail "ticket 2906: adversarial NODE_OPTIONS: rc_glob=${rc_glob} rc_nl=${rc_nl} nl_ok=${nl_ok} hits_nl=[$hits_nl] rc_ef=${rc_ef}"
    fi
  fi
fi

# --- 22. the suite's scratch stays small ------------------------------------------------------------------------------------------------------------------------------------------------
# Parallel suites share one temporary directory. The layouts, the farms (links) and the caches are about 0.6 GB, half of it a Go toolchain where the machine's is older than go.mod asks; what
# made it grow to tens of GB is a program of the machine that keeps a database under the scratch home, as grype does (hidden by the isolation, ticket 2949).
SCRATCH_MB="$(du -sm -- "$SAFE_TEST_ROOT" 2>/dev/null | cut -f1)"
if [[ "$SCRATCH_MB" =~ ^[0-9]+$ ]] && (( SCRATCH_MB < 2048 )) && [[ ! -e "$RH/.cache/grype" ]]; then pass "scratch: the suite holds $SCRATCH_MB MB at its end (less than 2048), and no scanner database"
else fail "scratch: the suite holds ${SCRATCH_MB:-?} MB at its end: $(du -m --max-depth=4 -- "$SAFE_TEST_ROOT" 2>/dev/null | sort -rn | sed -n '2,6p' | tr '\n\t' '; ')"; fi

printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
