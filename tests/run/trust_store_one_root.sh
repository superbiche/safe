#!/usr/bin/env bash
# The trust stores have ONE root (ticket 1682, B2). Until B2 a constrained agent could point safe at a store it controlled (SAFE_RUN_CONFIG_DIR / SAFE_CONFIG_DIR) and the programs
# defended against it with a canonical-versus-redirected comparison, a blessing token (SAFE_RUN_TRUST_OVERRIDE) and a union of the canonical blocklist into every redirect. With one root,
# named by the record beside the programs, there is nothing to compare and nothing to bless: this suite holds the rule that replaced it. The stores of the record are read and written
# by safe-run, the install gate and the auditor alike; a grant is honoured from the record's store only; a block in the record's store is always consulted;
# nothing is refused for being "redirected"; and a store that is absent, malformed or unreadable keeps the breakage framing the old suite pinned (N1-N3).
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation status || exit 1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=tests/lib/safe-core.sh
. "$ROOT/tests/lib/safe-core.sh"

pass() { printf 'ok - %s\n' "$*"; }
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }
command -v jq >/dev/null 2>&1 || fail "missing required command: jq"

# The roots are the layout's record and nothing else: no selector of the old kind is in this suite's environment.
unset SAFE_CONFIG_DIR SAFE_DATA_DIR SAFE_RUN_CONFIG_DIR SAFE_RUN_DATA_DIR SAFE_AUDIT_CONFIG_DIR SAFE_AUDIT_DATA_DIR SAFE_RUN_SEED_DIR SAFE_AUDIT_BIN_DIR \
  SAFE_AUDIT_SOCKET_CACHE_DIR SAFE_BIN_DIR SAFE_ZSH_COMPLETION_DIR SAFE_ZSHRC SAFE_RUN_TRUST_OVERRIDE

tmp="$(mktemp -d)"
safe_test_compose_exit_trap "rm -rf \"\$tmp\""
safe_core_test_prepare "$ROOT" "$tmp/safe-core" || { [[ "${SAFE_TEST_STRICT:-}" != 1 ]] || fail "safe-core cannot be built"; exit 0; }
L="$(safe_test_layout "$ROOT" "$tmp/layout" --roots-under "$tmp/roots" --seam SAFE_RUN_NO_INIT --seam SAFE_AUDIT_NO_INIT)" || fail "layout"
CFG="$(safe_test_root "$L" config)"; DATA="$(safe_test_root "$L" data)"
STORE="$CFG/run"
mkdir -p "$STORE" "$DATA"
SAFE_RUN="$L/safe-run"; SAFE_AUDIT="$L/safe-audit"; 
printf '{"packages":{}}\n' > "$STORE/host-allow.json"
printf '{"packages":{}}\n' > "$STORE/scripts-allow.json"
printf '{"packages":{}}\n' > "$STORE/blocked.json"

# --- 1. the commands that write a trust store reach their terminal gate: nothing is refused for being "redirected" -----------------------------------
for cmd in "host-allow add evil-pkg@1.0.0" "scripts-allow add evil-pkg@1.0.0"; do
  set +e
  # shellcheck disable=SC2086
  out=$(SAFE_RUN_NO_INIT=1 "$SAFE_RUN" $cmd </dev/null 2>&1); rc=$?
  set -e
  [[ "$rc" -eq 102 ]] || fail "$cmd must reach the operator-terminal gate (102), got $rc: $out"
  ! grep -qi 'redirect\|non-canonical\|SAFE_RUN_TRUST_OVERRIDE' <<<"$out" || fail "$cmd talks of a redirect that no longer exists: $out"
done
pass "host-allow and scripts-allow writers on the record's store reach the operator-terminal gate (102): nothing is refused as redirected"

# --- 2. a grant in the record's store is honoured (run lane), and no variable changes that ------------------------------------------------------
printf '{"packages":{"trust-pkg":{"version":"1.0.0","sha":"a","ecosystem":"npm","added":"2026-08-27"}}}\n' > "$STORE/host-allow.json"
read_fixture='
  set -- version
  source "$SAFE_TEST_RUN" >/dev/null
  PKG_VERSION_USER_SPECIFIED=1
  if in_host_allow trust-pkg 1.0.0; then echo GRANTED; else echo DECLINED; fi
'
read_probe() { SAFE_RUN_NO_INIT=1 SAFE_TEST_RUN="$SAFE_RUN" "$@" bash -c "$read_fixture" safe-run 2>"$tmp/read.err"; }
[[ "$(read_probe env)" == "GRANTED" ]] || fail "a host-allow grant in the record's store must be honoured"
[[ ! -s "$tmp/read.err" ]] || fail "an honoured grant says nothing on stderr (got: $(cat "$tmp/read.err"))"
[[ "$(read_probe env SAFE_RUN_TRUST_OVERRIDE=1)" == "GRANTED" ]] || fail "SAFE_RUN_TRUST_OVERRIDE changes nothing"
pass "a host-allow grant in the record's store is honoured, silently, and the old blessing token changes nothing"

# --- 3. the blocklist: a block in the record's store is always consulted ----------------------------------------------------------------------------
printf '{"packages":{"malice-pkg":{"reason":"known-bad","added":"2026-08-27"},"@evil/*":{"reason":"scope-bad","added":"2026-08-27"}}}\n' > "$STORE/blocked.json"
blocked_fixture='
  set -- version
  source "$SAFE_TEST_RUN" >/dev/null
  for p in malice-pkg @evil/somepkg fine-pkg; do if in_blocked "$p"; then echo "$p BLOCKED"; else echo "$p CLEAR"; fi; done
'
out=$(SAFE_RUN_NO_INIT=1 SAFE_TEST_RUN="$SAFE_RUN" bash -c "$blocked_fixture" safe-run 2>/dev/null | tr '\n' ';')
[[ "$out" == "malice-pkg BLOCKED;@evil/somepkg BLOCKED;fine-pkg CLEAR;" ]] || fail "the record's blocklist (a name and an @scope/* wildcard) must be consulted: $out"
pass "run lane: a block in the record's store (a package and an @scope/* wildcard) is always consulted"

# --- 4. the install gate and the auditor read the same store ------------------------------------------------------------------------
printf '{"packages":{"gpkg":{"version":"1.0.0","ecosystem":"npm","added":"2026-08-27"}}}\n' > "$STORE/host-allow.json"
printf '{"packages":{"gpkg":{"version":"1.0.0","ecosystem":"npm","added":"2026-08-27"}}}\n' > "$STORE/scripts-allow.json"
mkdir -p "$tmp/manager"
printf '#!/usr/bin/env bash\ncase "$1" in --version) echo 12.2.3 ;; install) printf "%%s scripts=%%s\\n" "$*" "${npm_config_allow_scripts:-none}" ;; esac\n' > "$tmp/manager/npm"
printf '#!/usr/bin/env bash\ncase " $* " in *" effective-sources "*) echo implicit-default ;; *) exit 10 ;; esac\n' > "$tmp/warning-audit"; chmod +x "$tmp/manager/npm" "$tmp/warning-audit"
# the gate of a layout whose auditor warns about every package: only the grant lets the exact version through, and its scripts run
G="$(safe_test_layout "$ROOT" "$tmp/gate" --root "config=$CFG" --root "data=$DATA")" || fail "layout of the gate"
cp "$tmp/warning-audit" "$G/safe-audit"
gate_probe() { ( cd "$tmp" && PATH="$tmp/manager:/usr/bin:/bin" "$G/safe" gate npm -- install -g "$1" </dev/null ) 2>"$tmp/gate.err"; }
out=$(gate_probe gpkg@1.0.0) || fail "the gate must honour the record's host-allow store: $(cat "$tmp/gate.err")"
[[ "$out" == 'install -g gpkg@1.0.0 scripts=gpkg@1.0.0' ]] || fail "the gate must honour the record's scripts-allow store (got: $out; $(cat "$tmp/gate.err"))"
! gate_probe gpkg@1.0.1 >/dev/null || fail "a grant of one version let another through"
printf '{"packages":{}}\n' > "$STORE/scripts-allow.json"
[[ "$(gate_probe gpkg@1.0.0)" == 'install -g gpkg@1.0.0 scripts=none' ]] || fail "without a grant the scripts of a global install are not allowed"
audit_probe() { SAFE_AUDIT_NO_INIT=1 bash -c "source '$SAFE_AUDIT' >/dev/null 2>&1; $1" 2>"$tmp/audit.err"; }
[[ "$(audit_probe 'host_allow_matches_resolved npm gpkg 1.0.0 && echo HA_MATCH || echo HA_NOMATCH')" == HA_MATCH ]] || fail "the auditor must honour the record's host-allow store"
printf '{"packages":{"malice-pkg":{"reason":"known-bad"}}}\n' > "$STORE/blocked.json"
[[ "$(audit_probe 'blocked_entry_reason malice-pkg >/dev/null && echo BLOCKED || echo CLEAR')" == BLOCKED ]] || fail "the auditor must consult the record's blocklist"
[[ ! -s "$tmp/audit.err" ]] || fail "blocklist lookups must not leak to stderr (got: $(cat "$tmp/audit.err"))"
pass "the install gate, safe-run and the auditor all read the record's stores: grants honoured, blocks consulted, no stderr noise"

# --- 5. N1: a store that is absent is "empty", never a jq abort -------------------------------------------------------------------------------------
n1="$tmp/n1"; L1="$(safe_test_layout "$ROOT" "$n1/layout" --roots-under "$n1/roots" --seam SAFE_RUN_NO_INIT)" || fail "layout n1"
for cmd in "host-allow list" "scripts-allow list" "host-allow remove somepkg" "scripts-allow remove somepkg"; do
  set +e
  # shellcheck disable=SC2086
  o=$(SAFE_RUN_NO_INIT=1 "$L1/safe-run" $cmd </dev/null 2>&1); r=$?
  set -e
  [[ "$r" -eq 0 ]] || fail "safe run $cmd on a store that does not exist must tolerate it (rc=$r): $o"
done
[[ ! -f "$(safe_test_root "$L1" config)/run/host-allow.json" ]] || fail "management readers must not create a store as a side effect"
shimdir="$tmp/shims"; mkdir -p "$shimdir"
for r in uvx bunx pipx; do
  ln -sf "$L1/safe-run" "$shimdir/$r"
  set +e; o=$("$shimdir/$r" n1-unknown-pkg </dev/null 2>&1); rc=$?; set -e
  [[ "$rc" -eq 102 ]] || fail "$r: a fresh store must reach the non-interactive policy exit 102, not a jq abort (got $rc): $o"
done
pass "an absent store reads as empty (list/remove, the runners): no abort, nothing created by a read"

# --- 6. N2: a present-but-malformed, non-regular or unreadable blocklist is breakage, never "not blocked" ------------------------------------------
printf 'this is not valid json\n' > "$STORE/blocked.json"
n2_fixture='
  set -- version
  source "$SAFE_TEST_RUN" >/dev/null
  in_blocked anything-pkg; echo "RET=$?"
'
set +e
SAFE_RUN_NO_INIT=1 SAFE_TEST_RUN="$SAFE_RUN" bash -c "$n2_fixture" safe-run >/dev/null 2>"$tmp/n2.err"; n2_rc=$?
set -e
[[ "$n2_rc" -eq 100 ]] || fail "a malformed blocklist must refuse (exit 100), not pass as readable (rc=$n2_rc)"
grep -q "cannot read the blocklist" "$tmp/n2.err" && grep -q "not a package verdict" "$tmp/n2.err" || fail "blocklist breakage must be legible and framed as breakage-to-fix (got: $(cat "$tmp/n2.err"))"
[[ "$(audit_probe 'blocklist_authority_readable && echo READABLE || echo UNREADABLE')" == UNREADABLE ]] || fail "the auditor's validity gate must flag a malformed blocklist"
printf '{"packages":{}}\n' > "$STORE/blocked.json"
[[ "$(audit_probe 'blocklist_authority_readable && echo READABLE || echo UNREADABLE')" == READABLE ]] || fail "the auditor must read a valid blocklist as readable"
# A member named twice: jq keeps the last one, so the auditor read an empty list where the runner's core refuses the file (ticket 3599).
printf '{"packages":{"malice-pkg":{"reason":"known-bad"}},"packages":{}}\n' > "$STORE/blocked.json"
[[ "$(audit_probe 'blocklist_authority_readable && echo READABLE || echo UNREADABLE; rc=0; blocked_entry_reason malice-pkg || rc=$?; echo "$rc"' | tr '\n' ' ')" == "UNREADABLE 2 " ]] \
  || fail "the auditor must refuse a blocklist that names \"packages\" twice"
rm -f "$STORE/blocked.json"; mkdir -p "$STORE/blocked.json"
[[ "$(audit_probe 'blocklist_authority_readable && echo READABLE || echo UNREADABLE')" == UNREADABLE ]] || fail "a non-regular blocklist member must fail closed (lane parity)"
rmdir "$STORE/blocked.json"
if [[ "$EUID" -ne 0 ]]; then
  printf '{"packages":{}}\n' > "$STORE/blocked.json"; chmod 000 "$STORE/blocked.json"
  set +e; SAFE_RUN_NO_INIT=1 SAFE_TEST_RUN="$SAFE_RUN" bash -c "$n2_fixture" safe-run >/dev/null 2>"$tmp/n2u.err"; u_rc=$?; set -e
  chmod 644 "$STORE/blocked.json"
  [[ "$u_rc" -eq 100 ]] && grep -q "cannot read the blocklist" "$tmp/n2u.err" || fail "an unreadable blocklist must refuse, not be silently skipped (rc=$u_rc)"
fi
printf '{"packages":{}}\n' > "$STORE/blocked.json"
pass "a malformed, non-regular or unreadable blocklist is breakage (exit 100, framed as breakage-to-fix), in both lanes"

# One read validates and answers, in both lanes (ticket 1885): a file torn right after it was validated still blocks, and a lookup that fails is
# breakage (100 in the runner, status 2 in the auditor), never "not blocked".
# The tear comes after the jq that is given the file (the runner), or that validates what was read of it (the auditor, since ticket 3599).
torn_jq='jq() { local rc=0 a; command jq "$@" || rc=$?; for a in "$@"; do [[ "$a" != */blocked.json && "$a" != *"not a blocklist"* ]] || printf "{ torn" > "'"$STORE"'/blocked.json"; done; return "$rc"; }'
fail_jq='jq() { [[ " $* " != *" --arg p malice-pkg "* ]] || return 5; command jq "$@"; }'
printf '{"packages":{"malice-pkg":{"reason":"known-bad"}}}\n' > "$STORE/blocked.json"
once_fixture='set -- version; source "$SAFE_TEST_RUN" >/dev/null; eval "$JQ_STANDIN"; if in_blocked malice-pkg; then echo BLOCKED; else echo CLEAR; fi'
set +e
o=$(SAFE_RUN_NO_INIT=1 SAFE_TEST_RUN="$SAFE_RUN" JQ_STANDIN="$torn_jq" bash -c "$once_fixture" safe-run 2>/dev/null)
printf '{"packages":{"malice-pkg":{"reason":"known-bad"}}}\n' > "$STORE/blocked.json"
o2=$(SAFE_RUN_NO_INIT=1 SAFE_TEST_RUN="$SAFE_RUN" JQ_STANDIN="$fail_jq" bash -c "$once_fixture" safe-run 2>"$tmp/once.err"); once_rc=$?
set -e
[[ "$o" == BLOCKED ]] || fail "run lane: a blocklist torn after its validation must still block what it named (got: $o)"
[[ -z "$o2" && "$once_rc" -eq 100 ]] && grep -q "cannot read the blocklist" "$tmp/once.err" || fail "run lane: a failed blocklist lookup must refuse (rc=$once_rc, got: $o2)"
[[ "$(audit_probe "$torn_jq; blocklist_authority_readable; blocked_entry_reason malice-pkg")" == known-bad ]] || fail "the auditor must search the blocklist it validated"
[[ "$(<"$STORE/blocked.json")" == "{ torn" ]] || fail "the stand-in did not tear the blocklist: the check above proves nothing"
printf '{"packages":{"malice-pkg":{"reason":"known-bad"}}}\n' > "$STORE/blocked.json"
[[ "$(audit_probe "$fail_jq; rc=0; blocked_entry_reason malice-pkg || rc=\$?; blocked_entry_reason fine-pkg || echo \"\$rc \$?\"")" == "2 1" ]] || fail "the auditor's lookup must tell a failure (2) from a miss (1)"
printf '{"packages":{}}\n' > "$STORE/blocked.json"
pass "the blocklist is read once per question in both lanes: torn after validation it still blocks, and a failed lookup is breakage"

# --- 7. N3: status marks a malformed store, never a silent 0 ----------------------------------------------------------------------------------------
n3="$tmp/n3"; L3="$(safe_test_layout "$ROOT" "$n3/layout" --roots-under "$n3/roots" --seam SAFE_RUN_NO_INIT)" || fail "layout n3"
mkdir -p "$(safe_test_root "$L3" config)/run"
printf 'garbage, not json\n' > "$(safe_test_root "$L3" config)/run/host-allow.json"
set +e; o=$("$L3/safe-run" status </dev/null 2>&1); rc=$?; set -e
[[ "$rc" -eq 0 ]] && grep -Eq 'host-allow: +\?\(unreadable/malformed\)' <<<"$o" || fail "status must mark a malformed host-allow store, not print 0 (rc=$rc): $(grep -i host-allow <<<"$o")"
printf '{"packages":[]}\n' > "$(safe_test_root "$L3" config)/run/host-allow.json"
set +e; o=$("$L3/safe-run" status </dev/null 2>&1); rc=$?; set -e
[[ "$rc" -eq 0 ]] && grep -Eq 'host-allow: +\?\(unreadable/malformed\)' <<<"$o" || fail "status must mark a schema-wrong store as malformed"
pass "status marks a malformed or schema-wrong store, never a silent 0"

printf '\nall one-root trust store tests passed\n'
