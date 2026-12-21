#!/usr/bin/env bash
# Fleet propagation of private-registry trust through the signed channel the
# host-allow follow already uses. Keys, registries and clients are fixtures.
set -uo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1
export SAFE_TEST_FRONT_HOME=1   # the cases set HOME per case (or per command) and stage the operator's scanners, exports and Sync directory under it: the front takes it as the home of the record (a test parameter: no program reads HOME for a root)
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
pass() { printf 'ok - %s\n' "$*"; }
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }
for tool in gpg gpgconf python3 jq; do
  command -v "$tool" >/dev/null || fail "missing required command: $tool"
done
tmp=$(mktemp -d)
cleanup() {
  gpgconf --homedir "$tmp/gnupg" --kill gpg-agent >/dev/null 2>&1 || true
  rm -rf -- "$tmp"
}
safe_test_compose_exit_trap cleanup
export tmp

# shellcheck source=tests/lib/safe-core.sh
source "$ROOT/tests/lib/safe-core.sh"
if ! safe_core_test_prepare "$ROOT" "$tmp/safe-core"; then
  [[ "${SAFE_TEST_STRICT:-}" == "1" ]] && fail "safe-core could not be built under SAFE_TEST_STRICT=1"
  printf 'SKIP: safe-core unavailable\n'
  exit 0
fi

# the runner and the auditor are copies laid out beside the built core: each finds its siblings from its own resolved location (ticket 1682)
LAYOUT="$(safe_test_layout "$ROOT" "$tmp/layout" --tools-dir "$tmp/bin")"
FRONT="$(safe_test_front "$LAYOUT")"   # the case names its own roots per command (test parameters): the front binds them into the layout's record
RUN="$FRONT/safe-run"
AUDIT="$LAYOUT/safe-audit"

export HOME="$tmp/home" GNUPGHOME="$tmp/gnupg"
export SAFE_RUN_CONFIG_DIR="$HOME/.config/safe/run" SAFE_RUN_DATA_DIR="$tmp/data"
export SAFE_AUDIT_DATA_DIR="$tmp/audit" SAFE_RUN_TRUST_OVERRIDE=0 SAFE_RUN_NO_INIT=0
export SAFE_AUDIT_AUDIT_LOG="$tmp/audit/audit-log.jsonl"
mkdir -p "$GNUPGHOME" "$SAFE_RUN_CONFIG_DIR" "$tmp/bin"
chmod 700 "$GNUPGHOME"
ln -s "$GNUPGHOME" "$HOME/.gnupg" || exit 1
export PATH="$tmp/bin:$PATH"
SYNC="$HOME/Sync/state/safe"
NPM_ORIGIN="https://git.example.test:8443/api/packages/owner/npm"
export NPM_ORIGIN

set_host() { printf '#!/usr/bin/env bash\nprintf "%s\\n"\n' "$1" > "$tmp/bin/hostname"; chmod +x "$tmp/bin/hostname"; }
# npm answers `config get <scope>:registry` (the lane's only question).
cat > "$tmp/bin/npm" <<'NPM'
#!/usr/bin/env bash
[[ "$1 $2" == "config get" ]] && printf '%s\n' "${FAKE_NPM_SCOPE_REG-$NPM_ORIGIN/}"
exit 0
NPM
chmod +x "$tmp/bin/npm"
printf '@p:registry=%s/\n' "$NPM_ORIGIN" > "$HOME/.npmrc"
pty_run() { env -u CODEX_THREAD_ID -u CODEX_CI -u CLAUDECODE -u OPENCODE python3 -c 'import pty,sys,os; sys.exit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[1:])))' "$@"; }

keygen() {
  gpg --no-options --batch --pinentry-mode loopback --passphrase '' \
    --quick-generate-key "$1" ed25519 sign 0 > "$tmp/keygen.log" 2>&1 || { cat "$tmp/keygen.log" >&2; fail "key generation"; }
  gpg --no-options --batch --with-colons --list-keys "$1" 2>/dev/null | awk -F: '$1 == "fpr" {print $10; exit}'
}
fpr=$(keygen 'Safe fixture origin <origin@example.invalid>')
other=$(keygen 'Unrelated <other@example.invalid>')
config="$SAFE_RUN_CONFIG_DIR/config.json"
signers() { # signing key + pinned signers
  jq -n --arg k "$fpr" --args '{follow: {signing_key: $k, signers: $ARGS.positional}}' "$@" > "$config"
}
policy="$SAFE_RUN_CONFIG_DIR/private-registries.json"
ledger="$SAFE_RUN_CONFIG_DIR/private-follow-state.json"
gate() { # spec -> rc
  local rc=0
  "$AUDIT" --result-out "$tmp/result.json" package-audit "$1" --ecosystem npm --gate install > "$tmp/out" 2>&1 || rc=$?
  printf '%s' "$rc"
}

# --- origin: rainbow -----------------------------------------------------------
set_host rainbow
safe_test_signed_runner "$tmp/signed" "$RUN" "$tmp/bin" || exit 1
RUN="$tmp/signed"
signers "$fpr"
mkdir -p "$SYNC"
printf '{"packages":{}}\n' > "$SAFE_RUN_CONFIG_DIR/host-allow.json"
pty_run "$RUN" host-allow export --sign > "$tmp/out" 2>&1 || fail "host-allow export: $(cat "$tmp/out")"
# Existing operator fixture, with each agent marker restored explicitly.
for marker in CODEX_THREAD_ID CODEX_CI CLAUDECODE OPENCODE; do
  for verb in add remove forget-origin; do
    rc=0
    pty_run env "$marker=fixture" "$RUN" private-registry "$verb" p-npm >"$tmp/out" 2>&1 || rc=$?
    [[ $rc == 102 && ! -e $policy ]] || fail "$marker allowed $verb: $rc"
    rc=0
    pty_run env "$marker=fixture" "$LAYOUT/safe-core" run private-registry "$verb" p-npm >"$tmp/out" 2>&1 || rc=$?
    [[ $rc == 102 && ! -e $policy ]] || fail "$marker allowed native $verb: $rc"
  done
done
pass "all agent markers prevent local registry edits on both entry points"

# Keep stdin on the fixture terminal while its parent captures stdout.
pty_run /usr/bin/bash -c 'exec "$@" >"$tmp/captured"' _ "$RUN" private-registry add p-npm --ecosystem npm --origin "$NPM_ORIGIN" --namespace '@p/*' > "$tmp/out" 2>&1 \
  || fail "origin add: $(cat "$tmp/out")"
statement="$SYNC/private-registries.rainbow.json"
[[ -s "$statement" && -s "$statement.asc" ]] || fail "an origin add did not publish the signed statement: $(cat "$tmp/out")"
gpg --no-options --batch --verify "$statement.asc" "$statement" > /dev/null 2>&1 || fail "statement signature"
jq -e '.schema == "safe-private-registries-export/2" and .host == "rainbow" and (.registries["p-npm"].namespace == ["@p/*"]) and (has("pins") | not)' "$statement" >/dev/null \
  || fail "statement shape: $(cat "$statement")"
[[ $(stat -c %a "$statement") == 600 && $(stat -c %a "$statement.asc") == 600 ]] || fail "statement modes"
[[ $(grep -Fc " | private-registry | export | TRUST | interactive | PRIVATE_STATEMENT_PUBLISHED | dest=$statement" "$SAFE_RUN_DATA_DIR/audit.log") == 1 ]] || fail "missing or repeated publication audit"
"$RUN" private-registry export > "$tmp/unsigned" 2>"$tmp/diag" || fail "unsigned export"
jq -se 'length == 2 and (.[0] | del(.exported_at)) == (.[1] | del(.exported_at))' "$statement" "$tmp/unsigned" >/dev/null ||
  fail "public export does not match the automatic signed statement"
rc=0; "$RUN" private-registry export --sign > "$tmp/out" 2>&1 </dev/null || rc=$?
[[ "$rc" == 102 ]] || fail "signed export without a terminal: rc=$rc"
! grep -q '_authToken\|password\|token' "$statement" || fail "statement carries credential-shaped fields"
pass "an origin publishes its private-registry statement with every TTY change; export --sign needs a terminal"
cp "$statement" "$tmp/statement-gen1.json"; cp "$statement.asc" "$tmp/statement-gen1.json.asc"

# --- follower: agent-dev ---------------------------------------------------------
set_host agent-dev
mv "$SAFE_RUN_CONFIG_DIR" "$tmp/origin-config"
mkdir -p "$SAFE_RUN_CONFIG_DIR"
signers "$fpr"
# Both signed statements are present. A registry-only command must not
# visit the host statement, seed other stores or take a preview lock.
(
  set -eu
  for mode in public native; do
    if [[ $mode == public ]]; then runner=("$RUN"); else
      native=$(safe_test_layout "$ROOT" "$tmp/native" --roots-under "$tmp/native-roots" --strict-env)
      safe_test_signed_runner "$tmp/native-signed" "$native/safe-core" "$tmp/bin"
      runner=("$tmp/native-signed" run)
      safe_test_set_roots "$native" "home=$HOME" "config=$HOME/.config/safe" "data=$tmp/native-data" "cache=$tmp/native-cache"
    fi
    { "${runner[@]}" private-registry follow --from "$SYNC" --dry-run >"$tmp/body" 2>"$tmp/diag"; read -r line; } <<<caller
    [[ $line == caller && ! -s "$tmp/body" && ! -e "$ledger" && ! -e "$ledger.lock" ]]
    grep -q 'would follow private registries from rainbow' "$tmp/diag"
    "${runner[@]}" private-registry follow --from "$SYNC" >"$tmp/body" 2>"$tmp/diag"
    [[ ! -s "$tmp/body" && ! -e "$policy" && ! -e "$SAFE_RUN_CONFIG_DIR/host-allow.json" && ! -e "$SAFE_RUN_CONFIG_DIR/follow-state.json" ]]
    jq -e --arg key "$fpr" '.origins.rainbow | .signer == $key and .registries["p-npm"] != null' "$ledger" >/dev/null
    if [[ $mode == public ]]; then cp "$ledger" "$tmp/public.ledger"; else cmp "$ledger" "$tmp/public.ledger"; fi
    rm "$ledger" "$ledger.lock"
  done
  pass "private-only preview and apply ignore the signed host statement and agree across both runners"
)
[[ $? == 0 ]] || fail "private-only follow: $(cat "$tmp/diag")"
"$RUN" host-allow follow --dry-run > "$tmp/out" 2>&1 || fail "dry run: $(cat "$tmp/out")"
grep -q 'would follow private registries from rainbow' "$tmp/out" || fail "dry run did not report: $(cat "$tmp/out")"
[[ ! -e "$ledger" ]] || fail "dry run wrote the ledger"
"$RUN" host-allow follow > "$tmp/out" 2>&1 || fail "follow: $(cat "$tmp/out")"
jq -e '.origins.rainbow.registries["p-npm"] and (.origins.rainbow | has("pins") | not)' "$ledger" >/dev/null || fail "ledger: $(cat "$ledger" 2>/dev/null)"
[[ ! -e "$policy" ]] || fail "follow wrote into the local stores"
r=$(gate @p/x@1.0.0)
[[ "$r" == 18 ]] && jq -e '.private_registry.sources == ["followed:rainbow"] and (.private_registry.audit_extra | contains("name=@p/x version=1.0.0"))' "$tmp/result.json" >/dev/null \
  || fail "followed gate: rc=$r $(cat "$tmp/out")"
r=$(FAKE_NPM_SCOPE_REG=https://registry.npmjs.org/ gate @p/x@1.0.0)
[[ "$r" == 20 ]] || fail "followed registry with the scope mapped elsewhere: $r"
"$RUN" host-allow follow > "$tmp/out" 2>&1 || fail "second follow"
grep -q 'already at the current generation' "$tmp/out" || fail "equal generation not a no-op: $(cat "$tmp/out")"
pass "a follower takes the statement through host-allow follow into its ledger only; the followed registry decides by origin (18 / 20)"

# signer removal withdraws at once, without a follow
signers
r=$(gate @p/x@1.0.0)
[[ "$r" != 18 ]] && ! grep -q 'ALLOWED_VIA_PRIVATE_REGISTRY' "$tmp/out" || fail "an unpinned signer's statement still trusted"
signers "$fpr"
pass "removing the signer withdraws its private registries at the next gate decision"

# tampered, wrong-key and mismatched pairs are skipped; ledger unchanged
cp "$ledger" "$tmp/ledger.before"
jq '.registries["p-npm"].origin = "https://evil.example.test/npm"' "$statement" > "$tmp/t.json" && cp "$tmp/t.json" "$statement"
rc=0; "$RUN" host-allow follow > "$tmp/out" 2>&1 || rc=$?
[[ "$rc" == 1 ]] && grep -q 'skipped' "$tmp/out" && cmp -s "$ledger" "$tmp/ledger.before" || fail "tampered statement: rc=$rc"
gpg --no-options --batch --yes --local-user "$other" --armor --detach-sign --output "$statement.asc" "$statement" 2>/dev/null
rc=0; "$RUN" host-allow follow > "$tmp/out" 2>&1 || rc=$?
[[ "$rc" == 1 ]] && cmp -s "$ledger" "$tmp/ledger.before" || fail "wrong key: rc=$rc"
rm -f "$statement.asc"
rc=0; "$RUN" host-allow follow > "$tmp/out" 2>&1 || rc=$?
[[ "$rc" == 1 ]] && cmp -s "$ledger" "$tmp/ledger.before" || fail "unsigned statement: rc=$rc"
# equal generation, different bytes, validly signed: a collision changes nothing
jq '.registries["p-npm"].reason = "replayed"' "$tmp/statement-gen1.json" > "$statement"
gpg --no-options --batch --yes --local-user "$fpr" --armor --detach-sign --output "$statement.asc" "$statement" 2>/dev/null
rc=0; "$RUN" host-allow follow > "$tmp/out" 2>&1 || rc=$?
[[ "$rc" == 1 ]] && grep -q 'collision' "$tmp/out" && cmp -s "$ledger" "$tmp/ledger.before" || fail "collision: rc=$rc $(cat "$tmp/out")"
pass "tampered, foreign-signed, unsigned and same-generation-collision statements are refused (exit 1) and change nothing"

# a newer generation replaces: changes at the origin propagate
set_host rainbow
mv "$SAFE_RUN_CONFIG_DIR" "$tmp/follower-config"; mv "$tmp/origin-config" "$SAFE_RUN_CONFIG_DIR"
cp "$tmp/statement-gen1.json" "$statement"; cp "$tmp/statement-gen1.json.asc" "$statement.asc"
sleep 1
pty_run "$RUN" private-registry add q-npm --ecosystem npm --origin "$NPM_ORIGIN" --namespace '@q/*' > "$tmp/out" 2>&1 || fail "origin second add: $(cat "$tmp/out")"
cp "$statement" "$tmp/statement-gen2.json"; cp "$statement.asc" "$tmp/statement-gen2.json.asc"
set_host agent-dev
mv "$SAFE_RUN_CONFIG_DIR" "$tmp/origin-config"; mv "$tmp/follower-config" "$SAFE_RUN_CONFIG_DIR"
"$RUN" host-allow follow > "$tmp/out" 2>&1 || fail "follow gen2: $(cat "$tmp/out")"
r=$(gate @q/y@2.0.0)
[[ "$r" == 18 ]] || fail "a registry added at the origin did not propagate: rc=$r $(cat "$tmp/out")"
pass "a registry added at the origin propagates to followers with the next statement"

cp "$tmp/statement-gen1.json" "$statement"; cp "$tmp/statement-gen1.json.asc" "$statement.asc"
rc=0; "$RUN" host-allow follow > "$tmp/out" 2>&1 || rc=$?
[[ "$rc" == 1 ]] && grep -q 'older statement' "$tmp/out" || fail "older generation replay: rc=$rc $(cat "$tmp/out")"
pass "replaying an older signed statement is refused"

set_host rainbow
mv "$SAFE_RUN_CONFIG_DIR" "$tmp/follower-config"; mv "$tmp/origin-config" "$SAFE_RUN_CONFIG_DIR"
cp "$tmp/statement-gen2.json" "$statement"; cp "$tmp/statement-gen2.json.asc" "$statement.asc"
sleep 1
# Lose the receipt after real publication. The local change still succeeds,
# and the diagnostic must leave open which generation the follower will see.
mv "$LAYOUT/safe-core" "$LAYOUT/real-core" || fail "stage transfer fixture"
cat > "$LAYOUT/safe-core" <<'STUB'
#!/usr/bin/bash
dir=${0%/*}
if [[ $1 == run-refresh && $2 == private-registry ]]; then
  echo called >>"$dir/sign-calls"
  "$dir/real-core" "$@" || exit 1
  exit 1
fi
exec "$dir/real-core" "$@"
STUB
chmod +x "$LAYOUT/safe-core" || fail "prepare transfer fixture"
pty_run "$RUN" private-registry remove p-npm > "$tmp/out" 2>&1 || fail "origin remove"
mv "$LAYOUT/real-core" "$LAYOUT/safe-core" || fail "restore core"
[[ $(<"$LAYOUT/sign-calls") == called ]] && grep -q 'unconfirmed' "$tmp/out" &&
  grep -q 'inspect the statement' "$tmp/out" && ! grep -q 'was not refreshed' "$tmp/out" ||
  fail "uncertain publication after removal: $(cat "$tmp/out")"
pass "a lost signature receipt after publication neither retries nor claims the old statement remains"
set_host agent-dev
mv "$SAFE_RUN_CONFIG_DIR" "$tmp/origin-config"; mv "$tmp/follower-config" "$SAFE_RUN_CONFIG_DIR"
"$RUN" host-allow follow > "$tmp/out" 2>&1 || fail "follow gen3: $(cat "$tmp/out")"
lane=$("$tmp/safe-core" private-trust match --policy "$policy" --follow-state "$ledger" --config "$config" --ecosystem npm --name @p/x | jq -r .lane)
[[ "$lane" == none ]] || fail "registry removed at the origin still private on the follower: $lane"
pass "a registry removed at the origin is withdrawn from followers by the newer statement"

# a local registry for the same namespace on another origin conflicts
cp "$tmp/statement-gen2.json" "$tmp/s2.json"
"$tmp/safe-core" private-trust forget-origin --follow-state "$ledger" --host rainbow || fail "forget-origin"
jq -n '{schema: "safe-private-registries/2", registries: {"local": {ecosystem: "npm", origin: "https://other.example.test/npm", namespace: ["@p/*"]}}}' > "$policy"
cp "$tmp/statement-gen2.json" "$statement"; cp "$tmp/statement-gen2.json.asc" "$statement.asc"
"$RUN" host-allow follow > /dev/null 2>&1 || fail "re-follow gen2"
r=$(gate @p/x@1.0.0)
[[ "$r" == 19 ]] && jq -e '.private_registry.decision == "private_registry_conflict"' "$tmp/result.json" >/dev/null || fail "conflict: rc=$r"
rc=0; "$RUN" private-registry list > "$tmp/out" 2>&1 || rc=$?
[[ "$rc" == 1 ]] && grep -q 'CONFLICT' "$tmp/out" || fail "list did not name the conflict"
pass "a namespace claimed by two origins fails closed (19) and is named by list"

rc=0; "$RUN" private-registry forget-origin rainbow > "$tmp/out" 2>&1 </dev/null || rc=$?
[[ "$rc" == 102 ]] || fail "forget-origin without a terminal: rc=$rc"
pass "forget-origin needs an operator terminal"
cp "$policy" "$tmp/before-forget"
pty_run "$RUN" private-registry forget-origin rainbow >"$tmp/out" 2>&1 || fail "forget-origin"
cmp "$policy" "$tmp/before-forget" && jq -e '.origins | has("rainbow") | not' "$ledger" >/dev/null &&
  grep -q 'PRIVATE_ORIGIN_FORGOTTEN' "$SAFE_RUN_DATA_DIR/audit.log" || fail "forget-origin changed local trust or was not logged"
pass "forget-origin changes only the ledger and logs the withdrawal"

printf 'all private-registry follow tests passed\n'
