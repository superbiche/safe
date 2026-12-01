#!/usr/bin/env bash
# gate-lib exit-10 (adverse WARN) interactive operator override routing.
#
# The confirm helpers read /dev/tty, which no non-pty test can drive, so the
# TTY gate (safe_gate_install_is_interactive) and the confirm (safe_gate_confirm_warn)
# are stubbed and the ROUTING of safe_gate_check is asserted: which log token,
# which return code, and whether the standing-grant helper fires. The non-TTY
# refusal is also exercised end-to-end by tests/install/run.sh (the `warnme`
# case), which proves the agent path is unchanged.

set -uo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
. "$ROOT/tests/lib/safe-core.sh"
AUDIT_FRONT="$(safe_test_front "$(safe_test_default_layout "$ROOT")")"   # the real auditor of a layout of its own (never bin/ of the checkout)

pass() { printf 'ok - %s\n' "$*"; }
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }

command -v jq >/dev/null 2>&1 || fail "missing required command: jq"

bash -n "$ROOT/lib/gate-lib.sh"
pass "bash syntax"

# shellcheck source=/dev/null
source "$ROOT/tests/lib/gate-lib-under-test.sh" || fail "could not source gate-lib.sh"
pass "sourced gate-lib.sh"

tmp="$(mktemp -d)"
safe_test_compose_exit_trap "rm -rf \"\$tmp\""
LOGF="$tmp/log.txt"

# --- shared stubs: an adverse WARN (exit 10), no pre-existing host-allow -------
safe_gate_audit_available()   { return 0; }
safe_gate_run_audit()         { return 10; }
safe_gate_audit_op()          { printf 'install'; }
safe_gate_host_allow_matches(){ return 1; }
safe_gate_audit_log()         { printf '%s\n' "$3" >>"$LOGF"; }

GRANT_CALLS=0
safe_gate_warn_grant_host_allow() { GRANT_CALLS=$((GRANT_CALLS + 1)); }

last_log() { tail -n 1 "$LOGF" 2>/dev/null; }

run_gate() {  # captures rc without tripping the harness
  local rc=0
  safe_gate_check "$@" >/dev/null 2>&1 || rc=$?
  printf '%s' "$rc"
}

# --- [y] install once ---------------------------------------------------------
: >"$LOGF"; GRANT_CALLS=0
safe_gate_install_is_interactive() { return 0; }
safe_gate_confirm_warn() { printf 'once'; }
rc="$(run_gate pkg@1.0.0 npm)"
[[ "$rc" == "0" ]]                         || fail "once: expected rc 0, got $rc"
[[ "$(last_log)" == "WARN_TTY_OVERRIDE" ]] || fail "once: expected WARN_TTY_OVERRIDE, got $(last_log)"
(( GRANT_CALLS == 0 ))                     || fail "once: must not record a standing grant"
pass "[y] installs once, no standing grant"

# --- [a] install and allow future reinstalls ----------------------------------
: >"$LOGF"; GRANT_CALLS=0
safe_gate_confirm_warn() { printf 'allow'; }
rc="$(run_gate pkg@1.0.0 npm)"
# NOTE: GRANT_CALLS is bumped in the $() subshell, so re-check via a direct call.
[[ "$rc" == "0" ]]                               || fail "allow: expected rc 0, got $rc"
[[ "$(last_log)" == "WARN_TTY_OVERRIDE_ALLOW" ]] || fail "allow: expected WARN_TTY_OVERRIDE_ALLOW, got $(last_log)"
pass "[a] proceeds and logs the standing-grant intent"

# grant helper actually fires (run in THIS shell, not a subshell)
: >"$LOGF"; GRANT_CALLS=0
safe_gate_check pkg@1.0.0 npm >/dev/null 2>&1 || true
(( GRANT_CALLS == 1 )) || fail "allow: standing-grant helper must fire exactly once (got $GRANT_CALLS)"
pass "[a] fires the standing-grant helper"

# --- [N] / unreadable tty: decline -> refuse 100 ------------------------------
: >"$LOGF"; GRANT_CALLS=0
safe_gate_confirm_warn() { return 1; }
rc="$(run_gate pkg@1.0.0 npm)"
[[ "$rc" == "100" ]]                          || fail "decline: expected rc 100, got $rc"
[[ "$(last_log)" == "REFUSED_WARN_DECLINED" ]] || fail "decline: expected REFUSED_WARN_DECLINED, got $(last_log)"
(( GRANT_CALLS == 0 ))                         || fail "decline: must not record a grant"
pass "[N]/unreadable tty refuses 100, no grant"

# --- non-interactive: unchanged agent path (refuse 100 + host-allow hint) -----
: >"$LOGF"; GRANT_CALLS=0
safe_gate_install_is_interactive() { return 1; }
CONFIRM_CONSULTED=0
safe_gate_confirm_warn() { CONFIRM_CONSULTED=1; printf 'once'; }  # must be ignored
err_out="$(safe_gate_check pkg@1.0.0 npm 2>&1 >/dev/null; true)"
rc=0; safe_gate_check pkg@1.0.0 npm >/dev/null 2>&1 || rc=$?
[[ "$rc" == "100" ]]                     || fail "nontty: expected rc 100, got $rc"
[[ "$(last_log)" == "REFUSED_WARN" ]]    || fail "nontty: expected REFUSED_WARN, got $(last_log)"
(( CONFIRM_CONSULTED == 0 ))             || fail "nontty: the confirm must never run without a TTY"
grep -q "host-allow add" <<<"$err_out"   || fail "nontty: expected the host-allow hint on stderr"
pass "non-interactive refuses 100 with the host-allow hint (agent path unchanged)"

# --- a pre-existing host-allow entry is honored first, even at a TTY -----------
: >"$LOGF"; GRANT_CALLS=0
safe_gate_install_is_interactive() { return 0; }
safe_gate_host_allow_matches()     { return 0; }   # pre-existing grant
CONFIRM_CONSULTED=0
safe_gate_confirm_warn() { CONFIRM_CONSULTED=1; printf 'once'; }
rc=0; safe_gate_check pkg@1.0.0 npm >/dev/null 2>&1 || rc=$?
[[ "$rc" == "0" ]]                       || fail "preexisting: expected rc 0, got $rc"
[[ "$(last_log)" == "HOST_ALLOW_OVERRIDE" ]] || fail "preexisting: expected HOST_ALLOW_OVERRIDE, got $(last_log)"
(( CONFIRM_CONSULTED == 0 ))             || fail "preexisting: a standing grant must not re-prompt"
pass "a pre-existing host-allow entry is honored without prompting"
safe_gate_host_allow_matches() { return 1; }   # restore

# --- the [a] grant helper builds the right safe-run command -------------------
# Use the REAL safe_gate_warn_grant_host_allow with a fake safe-run that records argv.
unset -f safe_gate_warn_grant_host_allow
source "$ROOT/tests/lib/gate-lib-under-test.sh"   # restore the real grant helper (+ everything)
# re-install the routing stubs the sourced file overwrote
safe_gate_audit_available()   { return 0; }
safe_gate_run_audit()         { return 10; }
safe_gate_audit_op()          { printf 'install'; }
safe_gate_host_allow_matches(){ return 1; }
safe_gate_audit_log()         { printf '%s\n' "$3" >>"$LOGF"; }

# --- the runner is the sibling of the dispatcher and nothing else (ticket 1682, part A) -----------------------------------------------------------
# The REAL resolvers, the route that calls the runner (the standing-grant sub-call of the override), no terminal: the sibling runner is missing and a
# planted safe-run (and safe-audit) is first on PATH. The planted one never runs, and the route ends as it does with no runner: it says so and fails soft.
planted="$tmp/planted"; mkdir -p "$planted" "$tmp/disp-empty"
for name in safe-run safe-audit; do
  printf '#!/usr/bin/env bash\nprintf "%%s ran\\n" %q >> %q\nexit 0\n' "$name" "$tmp/planted-ran" > "$planted/$name"; chmod +x "$planted/$name"
done
: > "$tmp/planted-ran"
ARG_ERR="$(SAFE_DIR="$tmp/disp-empty" PATH="$planted:$PATH" safe_gate_warn_grant_host_allow "left-pad@1.3.0" npm 2>&1 >/dev/null; true)"
grep -q "safe-run was not found" <<<"$ARG_ERR" || fail "no sibling runner: the route did not end as it does without a runner: $ARG_ERR"
[[ ! -s "$tmp/planted-ran" ]] || fail "no sibling runner: a planted safe-run first on PATH ran: $(cat "$tmp/planted-ran")"
pass "no safe-run beside the dispatcher: a planted safe-run first on PATH never runs and the grant route reports the missing runner"
if SAFE_DIR="$tmp/disp-empty" PATH="$planted:$PATH" safe_gate_resolve_audit_bin >/dev/null; then fail "no sibling auditor: a safe-audit first on PATH was taken for it"; fi
[[ ! -s "$tmp/planted-ran" ]] || fail "no sibling auditor: a planted safe-audit ran"
pass "no safe-audit beside the dispatcher: a planted safe-audit first on PATH is not taken for it and never runs"

ARGV_LOG="$tmp/argv.txt"
fake_run="$tmp/fake-safe-run"
cat >"$fake_run" <<FAKE
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"$ARGV_LOG"
exit 0
FAKE
chmod +x "$fake_run"
safe_gate_resolve_run_bin() { printf '%s\n' "$fake_run"; }

: >"$ARGV_LOG"
safe_gate_warn_grant_host_allow "left-pad@1.3.0" npm >/dev/null 2>&1
grep -qx "host-allow add left-pad@1.3.0" "$ARGV_LOG" || fail "grant(npm): wrong argv: $(cat "$ARGV_LOG")"
grep -q -- "--ecosystem" "$ARGV_LOG" && fail "grant(npm): must not pass --ecosystem for npm"
pass "grant helper builds: host-allow add <pkg> (npm, no reason)"

: >"$ARGV_LOG"
safe_gate_warn_grant_host_allow "cowsay==6.1" python >/dev/null 2>&1
grep -qx "host-allow add cowsay==6.1 --ecosystem python" "$ARGV_LOG" \
  || fail "grant(python): expected --ecosystem python: $(cat "$ARGV_LOG")"
pass "grant helper appends --ecosystem python for the python family"

# --- F1: grant capability by ecosystem (gate-lib) -----------------------------
for eco in npm bun python uv pypi; do
  safe_gate_ecosystem_grant_capable "$eco" || fail "grant-capable: $eco should be capable"
done
for eco in cargo go composer rust; do
  if safe_gate_ecosystem_grant_capable "$eco"; then fail "grant-capable: $eco must NOT be capable"; fi
done
pass "F1: grant capability — npm/python families yes; cargo/go/composer no"

# --- F1: the grant helper refuses to mint a defaulted-npm entry ----------------
# host-allow supports only npm/python; a cargo/go/composer grant would default to
# npm and record a phantom entry the operator never authorized.
safe_gate_resolve_run_bin() { printf '%s\n' "$fake_run"; }  # would record if reached
: >"$ARGV_LOG"
guard_err="$(safe_gate_warn_grant_host_allow "cargo-watch@8.5.3" cargo 2>&1 >/dev/null; true)"
[[ ! -s "$ARGV_LOG" ]] || fail "F1: grant must NOT call safe-run for cargo: $(cat "$ARGV_LOG")"
grep -q "only for npm and python" <<<"$guard_err" || fail "F1: expected the non-capable grant message: $guard_err"
pass "F1: [a] grant refuses cargo/go/composer, records nothing (no phantom npm entry)"

# --- grant failure is surfaced, never fatal (install already proceeded) --------
fail_run="$tmp/fail-safe-run"
cat >"$fail_run" <<'FAKE'
#!/usr/bin/env bash
exit 3
FAKE
chmod +x "$fail_run"
safe_gate_resolve_run_bin() { printf '%s\n' "$fail_run"; }
grant_err="$(safe_gate_warn_grant_host_allow "left-pad@1.3.0" npm 2>&1 >/dev/null; true)"
grep -q "not recorded" <<<"$grant_err" || fail "grant failure must be surfaced: $grant_err"
pass "a failed grant is surfaced, not fatal"

# --- bin/safe parity: sourced WITHOUT its dispatch tail (functions only) -------
# bin/safe dispatches at the bottom, so it cannot be sourced whole; strip from
# the `argv0=` line to EOF to load just the function defs (reviewer's technique).
# Each check runs in its own `bash -c` so bin/safe's `set -euo pipefail` and any
# top-level side effects stay contained.
SAFE_BIN="$ROOT/bin/safe"
SRC="source <(sed -e '/^argv0=/,\$d' -e '/^safe_roots_load /d' '$SAFE_BIN')"

# F2: err prepends EXACTLY one 'safe:'
out="$(bash -c "$SRC; err 'demo — x'" 2>&1)"
[[ "$out" == "safe: demo — x" ]] || fail "F2: bin/safe err prefix wrong: '$out'"
pass "F2: bin/safe err prepends exactly one 'safe:'"

# bin/safe grant capability predicate matches gate-lib
bash -c "$SRC; safe_install_ecosystem_grant_capable npm && safe_install_ecosystem_grant_capable python && ! safe_install_ecosystem_grant_capable cargo && ! safe_install_ecosystem_grant_capable go" \
  || fail "bin/safe grant capability predicate wrong"
pass "bin/safe grant capability: npm/python yes; cargo/go no"

# F1(bin/safe): grant refuses cargo — no safe-run call, single-prefixed message
: >"$ARGV_LOG"
out="$(bash -c "$SRC; RUN_EXE='$fake_run'; safe_install_warn_grant_host_allow 'cargo-watch@8.5.3' cargo" 2>&1)"
[[ ! -s "$ARGV_LOG" ]] || fail "F1(bin/safe): safe-run called for cargo: $(cat "$ARGV_LOG")"
grep -q "^safe: install proceeded; host-allow records standing grants only for npm and python" <<<"$out" \
  || fail "F1/F2(bin/safe): wrong cargo message: $out"
grep -q "safe: safe:" <<<"$out" && fail "F2(bin/safe): doubled prefix on cargo message: $out"
pass "F1(bin/safe): grant refuses cargo, no safe-run call, single prefix"

# F1(bin/safe): npm grant builds host-allow add <pkg>, no --ecosystem
: >"$ARGV_LOG"
out="$(bash -c "$SRC; RUN_EXE='$fake_run'; safe_install_warn_grant_host_allow 'left-pad@1.3.0' npm" 2>&1)"
grep -qx "host-allow add left-pad@1.3.0" "$ARGV_LOG" || fail "F1(bin/safe npm): wrong argv: $(cat "$ARGV_LOG")"
grep -q -- "--ecosystem" "$ARGV_LOG" && fail "F1(bin/safe npm): must not pass --ecosystem"
grep -q "^safe: recorded a host-allow grant for left-pad@1.3.0" <<<"$out" || fail "F2(bin/safe): success msg not single-prefixed: $out"
grep -q "safe: safe:" <<<"$out" && fail "F2(bin/safe): doubled prefix on success: $out"
pass "bin/safe grant(npm): correct argv + single-prefixed success message"

# F1(bin/safe): python grant appends --ecosystem python
: >"$ARGV_LOG"
bash -c "$SRC; RUN_EXE='$fake_run'; safe_install_warn_grant_host_allow 'cowsay==6.1' python" >/dev/null 2>&1
grep -qx "host-allow add cowsay==6.1 --ecosystem python" "$ARGV_LOG" \
  || fail "F1(bin/safe python): expected --ecosystem python: $(cat "$ARGV_LOG")"
pass "bin/safe grant(python): appends --ecosystem python"

# --- followed operator-signed grant (gate exit 16, 2026-09-29 direction) ------
# The wrapper lane and the mise lane both proceed with NO terminal and no
# confirm; the same lanes still refuse 102 on a plain host-allow/tolerated pass
# (exit 15) — the Tuxedo `mise install` refusal, and its fix, side by side.
CONFIRM_LOG="$tmp/followed-confirms"
safe_gate_operator_terminal()      { return 1; }
safe_gate_install_is_interactive() { return 1; }
safe_gate_confirm_tolerated()      { printf 'asked\n' >>"$CONFIRM_LOG"; return 0; }
safe_gate_mise_apply_overlay()     { :; }

: >"$LOGF"; : >"$CONFIRM_LOG"
safe_gate_run_audit() { return 16; }
rc="$(run_gate fresh@0.84.0 npm)"
[[ "$rc" == "0" ]] || fail "followed grant: wrapper lane expected rc 0, got $rc"
[[ "$(last_log)" == "ALLOWED_VIA_FOLLOWED_GRANT" ]] || fail "followed grant: wrapper lane logged $(last_log)"
pass "followed grant: the wrapper lane proceeds unattended under its own token"

: >"$LOGF"
rc=0; safe_gate_mise_check_with_env '' fresh@0.84.0 npm >/dev/null 2>&1 || rc=$?
[[ "$rc" == "0" ]] || fail "followed grant: mise lane expected rc 0, got $rc"
[[ "$(last_log)" == "ALLOWED_VIA_FOLLOWED_GRANT" ]] || fail "followed grant: mise lane logged $(last_log)"
[[ ! -s "$CONFIRM_LOG" ]] || fail "followed grant: a confirm was consulted"
pass "followed grant: mise install proceeds without a terminal or a confirm"

: >"$LOGF"
safe_gate_run_audit() { return 15; }
rc=0; safe_gate_mise_check_with_env '' fresh@0.84.1 npm >/dev/null 2>&1 || rc=$?
[[ "$rc" == "102" ]] || fail "plain host-allow pass: mise lane expected rc 102, got $rc"
[[ "$(last_log)" == "REFUSED_TOLERATED_NONTTY" ]] || fail "plain host-allow pass: mise lane logged $(last_log)"
rc="$(run_gate fresh@0.84.1 npm)"
[[ "$rc" == "102" ]] || fail "plain host-allow pass: wrapper lane expected rc 102, got $rc"
pass "a host-allow pass that is not a followed grant still refuses 102 in both lanes"

# --- followed install allowance (gate exit 21, 2026-10-13 ruling) -------------
# The exact failure fast-moving mise tools produced fleet-wide: the origin
# installed, the signed statement says so, and the follower proceeds with no
# terminal and no confirm in both lanes, under its own token.
: >"$LOGF"; : >"$CONFIRM_LOG"
safe_gate_run_audit() { return 21; }
rc="$(run_gate fresh@0.84.0 npm)"
[[ "$rc" == "0" ]] || fail "followed install: wrapper lane expected rc 0, got $rc"
[[ "$(last_log)" == "ALLOWED_VIA_FOLLOWED_INSTALL" ]] || fail "followed install: wrapper lane logged $(last_log)"
rc=0; safe_gate_mise_check_with_env '' fresh@0.84.0 npm >/dev/null 2>&1 || rc=$?
[[ "$rc" == "0" ]] || fail "followed install: mise lane expected rc 0, got $rc"
[[ "$(last_log)" == "ALLOWED_VIA_FOLLOWED_INSTALL" ]] || fail "followed install: mise lane logged $(last_log)"
[[ ! -s "$CONFIRM_LOG" ]] || fail "followed install: a confirm was consulted"
pass "followed install: wrapper and mise lanes proceed unattended under their own token"

# An operator-confirmed [y] override is recorded for fleet follow through
# the audit plumbing (token bound to the result document); a decline
# records nothing. The stub audit plays both plumbing roles and records
# the record-installed argv.
cat > "$tmp/audit-stub" <<STUB
#!/usr/bin/env bash
case "\$1" in
  effective-sources) printf 'implicit-default\n' ;;
  record-installed) printf '%s\n' "\$*" >> "$tmp/mark.argv" ;;
  *) exit 99 ;;
esac
STUB
chmod +x "$tmp/audit-stub"
SAFE_GATE_AUDIT_EXE="$tmp/audit-stub"
safe_gate_run_audit() {
  printf '{"gate_exit":10,"ecosystem":"npm","package":"pkg","resolved_versions":["1.0.0"],"warn_causes":["socket_low_score"]}\n' > "${SAFE_GATE_AUDIT_RESULT_OUT:-/dev/null}"
  return 10
}
safe_gate_install_is_interactive() { return 0; }
safe_gate_confirm_warn() { printf 'once'; }
: >"$LOGF"; : >"$tmp/mark.argv"
rc="$(run_gate pkg@1.0.0 npm)"
[[ "$rc" == "0" ]] || fail "mark: expected rc 0, got $rc"
grep -q "record-installed --result .* --verdict WARN_TTY_OVERRIDE --source-id implicit-default" "$tmp/mark.argv" \
  || fail "mark: confirmed override was not recorded: $(cat "$tmp/mark.argv")"
safe_gate_confirm_warn() { return 1; }
: >"$LOGF"; : >"$tmp/mark.argv"
rc="$(run_gate pkg@1.0.0 npm)"
[[ "$rc" == "100" && ! -s "$tmp/mark.argv" ]] || fail "mark: a decline recorded an install"
pass "a confirmed override is recorded for fleet follow; a decline records nothing"

# The record-installed plumbing itself (real bin/safe-audit): the token must
# match the document's gate_exit transition, GO can never be minted here,
# and the recorded source identity is the caller's.
PLUMB_DIR="$tmp/plumb"
mkdir -p "$PLUMB_DIR/run"
printf '{"gate_exit":13,"ecosystem":"npm","package":"fresh","resolved_versions":["0.9.0"],"warn_causes":[]}\n' > "$PLUMB_DIR/result13.json"
SAFE_RUN_TRUST_OVERRIDE=1 SAFE_RUN_CONFIG_DIR="$PLUMB_DIR/run" SAFE_AUDIT_DATA_DIR="$PLUMB_DIR/audit" \
  safe_test_operator_receipt_fixture "$AUDIT_FRONT/safe-audit" record-installed --result "$PLUMB_DIR/result13.json" \
    --verdict GO_SOCKET_DECLINED --source-id implicit-default >/dev/null 2>&1 \
  || fail "plumbing: a consent-declined install was not recorded"
jq -e '.packages["npm:fresh"] | .version == "0.9.0" and .verdict == "GO_SOCKET_DECLINED" and .source == "implicit-default"' \
  "$PLUMB_DIR/run/install-known.json" >/dev/null || fail "plumbing: recorded entry differs"
for bad in "GO" "WARN_TTY_OVERRIDE"; do
  SAFE_RUN_TRUST_OVERRIDE=1 SAFE_RUN_CONFIG_DIR="$PLUMB_DIR/run" SAFE_AUDIT_DATA_DIR="$PLUMB_DIR/audit" \
    safe_test_operator_receipt_fixture "$AUDIT_FRONT/safe-audit" record-installed --result "$PLUMB_DIR/result13.json" \
      --verdict "$bad" --source-id implicit-default >/dev/null 2>&1 \
    && fail "plumbing: verdict $bad accepted for a gate_exit-13 document"
done
printf '{"gate_exit":10,"ecosystem":"npm","package":"multi","resolved_versions":["1.0.0","1.0.1"]}\n' > "$PLUMB_DIR/result-multi.json"
SAFE_RUN_TRUST_OVERRIDE=1 SAFE_RUN_CONFIG_DIR="$PLUMB_DIR/run" SAFE_AUDIT_DATA_DIR="$PLUMB_DIR/audit" \
  safe_test_operator_receipt_fixture "$AUDIT_FRONT/safe-audit" record-installed --result "$PLUMB_DIR/result-multi.json" \
    --verdict WARN_TTY_OVERRIDE --source-id implicit-default >/dev/null 2>&1 \
  && fail "plumbing: a multi-version document was recorded"
jq -e '.packages | has("npm:multi") | not' "$PLUMB_DIR/run/install-known.json" >/dev/null \
  || fail "plumbing: rejected documents still wrote install-known"
pass "record-installed accepts only gate-confirmed tokens bound to their result document"

printf 'all gate adverse-warn override checks passed\n'
