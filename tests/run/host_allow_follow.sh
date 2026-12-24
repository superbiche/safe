#!/usr/bin/env bash
# Signed fleet replication. All state, keys and registry responses are fixtures.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1
export SAFE_TEST_FRONT_HOME=1   # the cases set HOME per case (or per command) and stage the operator's scanners, exports and Sync directory under it: the front takes it as the home of the record (a test parameter: no program reads HOME for a root)
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SAFE_RUN="$ROOT/bin/safe-run"
. "$ROOT/tests/lib/safe-core.sh"
pass() { printf 'ok - %s\n' "$*"; }
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }
for tool in gpg gpgconf python3 jq flock timeout; do
  command -v "$tool" >/dev/null || fail "missing required command: $tool"
done
tmp=$(mktemp -d)
locker_pid="" remove_pid="" follow_pid=""
cleanup() {
  [[ ! -d "$tmp/registry-control" ]] || touch "$tmp/registry-control/release"
  [[ -z "$follow_pid" ]] || kill "$follow_pid" 2>/dev/null || true
  [[ -z "$locker_pid" ]] || kill "$locker_pid" 2>/dev/null || true
  [[ -z "$remove_pid" ]] || kill "$remove_pid" 2>/dev/null || true
  gpgconf --homedir "$tmp/gnupg" --kill all >/dev/null 2>&1 || true
  rm -rf -- "$tmp"
}
safe_test_compose_exit_trap cleanup
export HOME="$tmp/home" GNUPGHOME="$tmp/gnupg"
export SAFE_RUN_CONFIG_DIR="$HOME/.config/safe/run" SAFE_RUN_DATA_DIR="$tmp/data"
export TEST_STORE="$SAFE_RUN_CONFIG_DIR"   # the stub curl below names the store by this (the front removes the old selectors from what a program starts)
export SAFE_AUDIT_DATA_DIR="$tmp/audit" SAFE_RUN_TRUST_OVERRIDE=0 SAFE_RUN_NO_INIT=0
mkdir -p "$GNUPGHOME" "$SAFE_RUN_CONFIG_DIR" "$tmp/bin"
chmod 700 "$GNUPGHOME"
ln -s "$GNUPGHOME" "$HOME/.gnupg" || exit 1
export PATH="$tmp/bin:$PATH"
# the core is built once for the layout: a statement that carries closure_allowances is read through its repeated-key checker (ticket 1711)
safe_core_test_prepare "$ROOT" "$tmp/safe-core" || fail 'the core could not be built'
# a copy of safe-run that looks for its plain tools (the stub hostname and curl) in $tmp/bin first: the programs read no PATH of the caller's
SAFE_RUN="$(safe_test_front "$(safe_test_layout "$ROOT" "$tmp/layout" --tools-dir "$tmp/bin" --seam SAFE_RUN_NO_INIT)")/safe-run"
cat > "$tmp/bin/hostname" <<'STUB'
#!/usr/bin/env bash
printf 'rainbow\n'
STUB
chmod +x "$tmp/bin/hostname"
safe_test_signed_runner "$tmp/signed" "$SAFE_RUN" "$tmp/bin" || exit 1
SAFE_RUN="$tmp/signed"
gpg --no-options --batch --pinentry-mode loopback --passphrase '' \
  --quick-generate-key 'Safe fixture origin <origin@example.invalid>' ed25519 sign 0 > "$tmp/keygen.log" 2>&1 || { cat "$tmp/keygen.log" >&2; fail "fixture key generation failed"; }
fingerprint=$(gpg --no-options --batch --with-colons --list-keys 2>/dev/null | awk -F: '$1 == "fpr" {print $10; exit}')
# The native follower uses only the recorded home and the configured signer.
# No registry request is possible with this empty set of pins.
native_follow() (
  local native home cfg inbox file rc word
  native=$(safe_test_layout "$ROOT" "$tmp/native" --strict-env --roots-under "$tmp/nativeroots")
  home=$(safe_test_root "$native" home)
  cfg=$(safe_test_root "$native" config)/run
  inbox="$tmp/signed files"
  mkdir -p "$home" "$inbox" "$cfg"
  ln -s "$GNUPGHOME" "$home/.gnupg"
  file="$inbox/host-allow.fixture-peer.json"
  printf '%s\n' '{"schema":"safe-host-allow-export/2","host":"fixture-peer","exported_at":"2026-12-11T00:00:00Z","packages":{},"install_allowances":[{"ecosystem":"npm","name":"tool","version":"1.0.0","verdict":"GO"}]}' >"$file"
  gpg --no-options --batch --yes --armor --local-user "$fingerprint" --detach-sign --output "$file.asc" -- "$file"
  follow() { PATH=/missing "$native/safe-core" run host-allow follow --from "$inbox" "$@" >"$tmp/body" 2>"$tmp/diag"; }
  rc=0
  follow || rc=$?
  [[ $rc == 1 && ! -s $tmp/body && ! -e $cfg/follow-state.json ]]
  printf '{"follow":{"signers":["%s"]}}\n' "$fingerprint" >"$cfg/config.json"
  { follow --dry-run; read -r word; } <<<caller
  [[ $word == caller && ! -e $cfg/follow-state.json && ! -e $cfg/host-allow.json.lock ]]
  grep -q 'would-follow-installs' "$tmp/diag"
  follow
  jq -e --arg fp "$fingerprint" '.origins["fixture-peer"] | .signer == $fp and .installed == ["npm:tool@1.0.0"] and .granted == []' "$cfg/follow-state.json" >/dev/null
  cp "$cfg/follow-state.json" "$tmp/accepted"
  follow
  grep -q 'already at the current generation' "$tmp/diag"
  printf ' ' >>"$file"
  rc=0
  follow || rc=$?
  [[ $rc == 1 && ! -s $tmp/body && ! -e $cfg/host-allow.json ]]
  cmp "$tmp/accepted" "$cfg/follow-state.json"
  pass 'native follow checks the signer and exact bytes, previews without locks and preserves accepted generations'
)
native_follow
printf '{"follow":{"signing_key":"%s"}}\n' "$fingerprint" > "$SAFE_RUN_CONFIG_DIR/config.json"
cat > "$SAFE_RUN_CONFIG_DIR/host-allow.json" <<'JSON'
{"packages":{"fresh-pkg":{"version":"1.2.3","sha":"sha512-FRESH","ecosystem":"npm","added":"2026-07-01","reason":"origin grant","private_field":"must not export"}}}
JSON
# Origin install record (2026-10-13 ruling): exactly the locally-decided,
# default-source, exact-version entries become signed install allowances.
cat > "$SAFE_RUN_CONFIG_DIR/install-known.json" <<'JSON'
{"packages":{
 "npm:fresh-tool":{"version":"2.0.0","verdict":"GO","reasons":["socket_ok"],"evidence":"x","source":"implicit-default","first_allowed":"2026-10-01T00:00:00+00:00","last_used":"2026-10-01","times_used":1},
 "npm:pending-tool":{"version":"1.0.0","verdict":"GO_PENDING_SOCKET","reasons":[],"evidence":"x","source":"implicit-default","first_allowed":"2026-10-01T00:00:00+00:00","last_used":"2026-10-01","times_used":1},
 "npm:custom-tool":{"version":"1.0.0","verdict":"GO","reasons":[],"evidence":"x","source":"explicit:https://example.invalid","first_allowed":"2026-10-01T00:00:00+00:00","last_used":"2026-10-01","times_used":1},
 "npm:borrowed-tool":{"version":"1.0.0","verdict":"ALLOWED_VIA_FOLLOWED_GRANT","reasons":[],"evidence":"x","source":"implicit-default","first_allowed":"2026-10-01T00:00:00+00:00","last_used":"2026-10-01","times_used":1},
 "go:example.invalid/tool":{"version":"v1.2.3","verdict":"WARN_TOLERATED","reasons":["socket_not_found"],"evidence":"x","source":"implicit-default","first_allowed":"2026-10-01T00:00:00+00:00","last_used":"2026-10-01","times_used":1},
 "npm:range-tool":{"version":"1.x","verdict":"GO","reasons":[],"evidence":"x","source":"implicit-default","first_allowed":"2026-10-01T00:00:00+00:00","last_used":"2026-10-01","times_used":1},
 "python:py-tool":{"version":"1!2.0","verdict":"WARN_TTY_OVERRIDE","reasons":[],"evidence":"x","source":"implicit-default","first_allowed":"2026-10-01T00:00:00+00:00","last_used":"2026-10-01","times_used":1},
 "npm:list-verdict-tool":{"version":"1.0.0","verdict":["WARN_TTY_OVERRIDE"],"reasons":[],"evidence":"x","source":"implicit-default","first_allowed":"2026-10-01T00:00:00+00:00","last_used":"2026-10-01","times_used":1},
 "npm:empty-list-verdict-tool":{"version":"1.0.0","verdict":[],"reasons":[],"evidence":"x","source":"implicit-default","first_allowed":"2026-10-01T00:00:00+00:00","last_used":"2026-10-01","times_used":1}
}}
JSON
pty_run() {
  env -u CODEX_THREAD_ID -u CODEX_CI -u CLAUDECODE -u OPENCODE python3 -c 'import pty,sys,os; sys.exit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[1:])))' "$@"
}
expect_rc() {
  local expected="$1"; shift
  local rc=0
  "$@" > "$tmp/output" 2>&1 </dev/null || rc=$?
  [[ "$rc" == "$expected" ]] || fail "expected exit $expected, got $rc: $(cat "$tmp/output")"
}
expect_rc 102 "$SAFE_RUN" host-allow export --sign --out "$tmp/refused"
[[ ! -e "$tmp/refused" ]] || fail 'refused export wrote output'
pass 'signed export refuses non-TTY before writing'
pty_run "$SAFE_RUN" host-allow export --sign > "$tmp/output" 2>&1 || fail 'signed export failed'
export_file="$HOME/Sync/state/safe/host-allow.rainbow.json"
[[ -s "$export_file" && -s "$export_file.asc" ]] || fail 'missing signed export pair'
gpg --no-options --batch --verify "$export_file.asc" "$export_file" > "$tmp/verify.log" 2>&1 || fail 'signature does not verify'
jq -e '.schema == "safe-host-allow-export/2" and .host == "rainbow" and (.exported_at | type == "string") and (.packages["fresh-pkg"] | keys == ["added","ecosystem","sha","version"])' "$export_file" >/dev/null || fail 'wrong signed document'
pass 'signed export produces verifiable v2 document, metadata and portable fields'
jq -e '.install_allowances == [
  {"ecosystem":"go","name":"example.invalid/tool","version":"v1.2.3","verdict":"WARN_TOLERATED","allowed":"2026-10-01T00:00:00+00:00"},
  {"ecosystem":"npm","name":"fresh-tool","version":"2.0.0","verdict":"GO","allowed":"2026-10-01T00:00:00+00:00"},
  {"ecosystem":"python","name":"py-tool","version":"1!2.0","verdict":"WARN_TTY_OVERRIDE","allowed":"2026-10-01T00:00:00+00:00"}
]' "$export_file" >/dev/null || fail 'signed export install allowances differ (pending/custom-source/borrowed/range entries and verdicts that are lists (ticket 2130) must not ride)'
pass 'signed export carries exactly the origin-allowed exact versions as install allowances'
pty_run "$SAFE_RUN" host-allow export --sign --out "$tmp/custom output" > "$tmp/output" 2>&1 || fail 'custom directory failed'
[[ -s "$tmp/custom output/host-allow.rainbow.json.asc" ]] || fail 'custom directory ignored'
pass 'signed export supports explicit output directory'
"$SAFE_RUN" host-allow export | jq -e '.schema == "safe-host-allow-export/1" and (has("host") | not)' >/dev/null || fail 'unsigned compatibility'
expect_rc 1 "$SAFE_RUN" host-allow export --out "$tmp/unused"
expect_rc 1 "$SAFE_RUN" host-allow export --sign --yes
expect_rc 102 "$SAFE_RUN" host-allow import "$export_file"
pass 'unsigned export unchanged; v2 import retains TTY gate; unknown flags rejected'

# The origin signature has been made; now this fixture acts as agent-dev.
cat > "$tmp/bin/hostname" <<'STUB'
#!/usr/bin/env bash
printf 'agent-dev\n'
STUB
cat > "$tmp/bin/curl" <<'STUB'
#!/usr/bin/env bash
[[ " $* " == *" --max-time 10 "* ]] || exit 99
[[ "${TEST_REGISTRY_OUTAGE:-0}" != 1 ]] || exit 22
if [[ ${TEST_WRONG_PACKAGE:-0} == 1 ]]; then
  printf '%s' '{"name":"different","version":"1.2.3","dist":{"integrity":"sha512-FRESH"}}'
  exit 0
fi
if [[ -n "${TEST_REGISTRY_CONTROL:-}" ]]; then
  touch "$TEST_REGISTRY_CONTROL/started"
  while [[ ! -e "$TEST_REGISTRY_CONTROL/release" ]]; do sleep 0.02; done
fi
if [[ "${TEST_CONCURRENT_PIN:-0}" == "1" ]]; then
  jq '.packages["fresh-pkg"] = {version:"9.9.9", reason:"concurrent local grant", ecosystem:"npm"}' \
    "$TEST_STORE/host-allow.json" > "$TEST_STORE/concurrent.json"
  mv "$TEST_STORE/concurrent.json" "$TEST_STORE/host-allow.json"
fi
case "${!#}" in
  *registry.npmjs.org/fresh-pkg/1.2.3) printf '{"name":"fresh-pkg","version":"1.2.3","dist":{"integrity":"sha512-FRESH"}}' ;;
  *registry.npmjs.org/fresh-pkg/2.0.0) printf '{"name":"fresh-pkg","version":"2.0.0","dist":{"integrity":"sha512-FRESH"}}' ;;
  *registry.npmjs.org/range-pkg/1.x) printf '{"name":"range-pkg","version":"1.2.3","dist":{"integrity":"sha512-FRESH"}}' ;;
  *pypi.org/pypi/epoch-pkg/1!2.0/json) printf '{"info":{"name":"epoch-pkg","version":"1!2.0"},"urls":[{"digests":{"sha256":"EPOCH"}}]}' ;;
  *) exit 22 ;;
esac
STUB
chmod +x "$tmp/bin/curl"
safe_test_host_update_runner "$tmp"
safe_test_signed_runner "$tmp/signed-update" "$tmp/update" "$tmp/bin" || exit 1
rm -f "$SAFE_RUN_CONFIG_DIR/host-allow.json"
expect_rc 102 "$SAFE_RUN" host-allow follow-signer add "$fingerprint"
jq -e '.follow | has("signers") | not' "$SAFE_RUN_CONFIG_DIR/config.json" >/dev/null || fail 'non-TTY added a signer'
expect_rc 1 "$SAFE_RUN" host-allow follow-signer add DEADBEEF
pty_run "$SAFE_RUN" host-allow follow-signer add "$fingerprint" > "$tmp/output" 2>&1 || fail 'signer add failed'
pty_run "$SAFE_RUN" host-allow follow-signer add "${fingerprint,,}" > "$tmp/output" 2>&1 || fail 'signer idempotence failed'
jq -e --arg f "$fingerprint" '.follow.signers == [$f]' "$SAFE_RUN_CONFIG_DIR/config.json" >/dev/null || fail 'signer not pinned exactly once'
pass 'follow-signer requires TTY and full fingerprint; stores one normalized pin'
expect_rc 0 "$SAFE_RUN" host-allow follow --dry-run
grep -q 'would-add fresh-pkg@1.2.3' "$tmp/output" || fail 'missing dry-run plan'
[[ ! -e "$SAFE_RUN_CONFIG_DIR/host-allow.json" ]] || fail 'dry-run created trust store'
[[ ! -e "$SAFE_RUN_CONFIG_DIR/blocked.json" ]] || fail 'dry-run initialized run state'
expect_rc 0 "$SAFE_RUN" host-allow follow
jq -e '.packages["fresh-pkg"] | .version == "1.2.3" and .added == "2026-07-01" and .followed_from == "rainbow" and .sha == "sha512-FRESH"' "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null || fail 'follow grant differs'
cp "$SAFE_RUN_CONFIG_DIR/host-allow.json" "$tmp/local-before.json"
expect_rc 0 "$SAFE_RUN" host-allow follow
grep -q 'already at the current generation' "$tmp/output" || fail 'repeat generation is not a quiet no-op'
[[ $(wc -l < "$tmp/output") == 1 ]] || fail 'steady state should print one info line'
cmp "$tmp/local-before.json" "$SAFE_RUN_CONFIG_DIR/host-allow.json" || fail 'repeat follow changed store'
pass 'non-TTY follow applies signed grant with original date and provenance; repeat generation is a quiet successful no-op'

# The accepted generation names its verified signer, and the install gate's
# reader (bin/safe-audit) accepts exactly what this writer produced
# (2026-09-29 direction: a followed grant installs unattended while its signer
# stays pinned). The reader is sourced, not re-implemented.
jq -e --arg f "$fingerprint" '.origins.rainbow.signer == $f and .origins.rainbow.applied == ["fresh-pkg@1.2.3"]' \
  "$SAFE_RUN_CONFIG_DIR/follow-state.json" >/dev/null || fail 'ledger does not name the verified signer'
gate_followed_grant() (
  trust_store_file() { printf '%s/%s' "$SAFE_RUN_CONFIG_DIR" "$1"; }
  # shellcheck disable=SC1090
  source <(sed -n '/^host_allow_canonical_eco() {$/,/^}$/p' "$ROOT/bin/safe-audit")
  # shellcheck disable=SC1090
  source <(sed -n '/^followed_grant_ledger_file() {$/,/^# Receipt, verdict-log event/p' "$ROOT/bin/safe-audit")
  followed_grant_lookup "${3:-npm}" "$1" "$2" || exit 1
  printf '%s %s %s\n' "$FOLLOWED_GRANT_ORIGIN" "$FOLLOWED_GRANT_SIGNER" "$FOLLOWED_GRANT_GENERATION"
)
followed_generation=$(jq -r '.exported_at' "$export_file")
[[ "$(gate_followed_grant fresh-pkg 1.2.3)" == "rainbow $fingerprint $followed_generation" ]] ||
  fail 'gate does not recognize the grant follow just wrote'
! gate_followed_grant fresh-pkg 1.2.4 >/dev/null || fail 'gate recognized a followed grant for another version'
pty_run "$SAFE_RUN" host-allow follow-signer remove "$fingerprint" > "$tmp/output" 2>&1 || fail 'signer remove failed'
! gate_followed_grant fresh-pkg 1.2.3 >/dev/null || fail 'an unpinned signer still authorizes the unattended pass'
pty_run "$SAFE_RUN" host-allow follow-signer add "$fingerprint" > "$tmp/output" 2>&1 || fail 'signer re-add failed'
gate_followed_grant fresh-pkg 1.2.3 >/dev/null || fail 're-pinning the signer did not restore the followed grant'
pass 'ledger names the verified signer; the gate reader accepts it and signer removal withdraws it'

# A ledger written before signers were recorded gains one on the next verified
# run of the same generation, without touching the grant.
jq 'del(.origins.rainbow.signer)' "$SAFE_RUN_CONFIG_DIR/follow-state.json" > "$tmp/legacy-state.json"
cp "$tmp/legacy-state.json" "$SAFE_RUN_CONFIG_DIR/follow-state.json"
! gate_followed_grant fresh-pkg 1.2.3 >/dev/null || fail 'a ledger without a signer authorized the unattended pass'
expect_rc 0 "$SAFE_RUN" host-allow follow --dry-run
cmp "$tmp/legacy-state.json" "$SAFE_RUN_CONFIG_DIR/follow-state.json" || fail 'dry-run recorded a signer'
expect_rc 0 "$SAFE_RUN" host-allow follow
jq -e --arg f "$fingerprint" '.origins.rainbow.signer == $f and .origins.rainbow.applied == ["fresh-pkg@1.2.3"]' \
  "$SAFE_RUN_CONFIG_DIR/follow-state.json" >/dev/null || fail 'legacy ledger did not gain the signer'
cmp "$tmp/local-before.json" "$SAFE_RUN_CONFIG_DIR/host-allow.json" || fail 'signer backfill changed the store'
gate_followed_grant fresh-pkg 1.2.3 >/dev/null || fail 'backfilled ledger is not recognized by the gate'
expect_rc 0 "$SAFE_RUN" host-allow follow
grep -q 'already at the current generation' "$tmp/output" || fail 'steady state after backfill is not a quiet no-op'
pass 'a pre-signer ledger gains the signer on the next verified run; dry-run writes nothing'

# Review r1 regressions: unattended authority is bound to the ecosystem the
# signed statement named (F1) and to the key that signed the statement that
# carries the identity (F2). Each case restores store, ledger and config.
cp "$SAFE_RUN_CONFIG_DIR/host-allow.json" "$tmp/r1-store.json"
cp "$SAFE_RUN_CONFIG_DIR/follow-state.json" "$tmp/r1-state.json"
cp "$SAFE_RUN_CONFIG_DIR/config.json" "$tmp/r1-config.json"
r1_restore() {
  cp "$tmp/r1-store.json" "$SAFE_RUN_CONFIG_DIR/host-allow.json"
  cp "$tmp/r1-state.json" "$SAFE_RUN_CONFIG_DIR/follow-state.json"
  cp "$tmp/r1-config.json" "$SAFE_RUN_CONFIG_DIR/config.json"
  rm -rf "$tmp/r1-in"; mkdir "$tmp/r1-in"
}
r1_sign() { # <key> <jq filter over the original export>
  jq "$2" "$export_file" > "$tmp/r1-in/host-allow.rainbow.json"
  gpg --no-options --batch --yes --armor --local-user "$1" --detach-sign \
    --output "$tmp/r1-in/host-allow.rainbow.json.asc" -- "$tmp/r1-in/host-allow.rainbow.json" > "$tmp/sign.log" 2>&1 || fail 'fixture signing failed'
}
r1_later=$(date -u -d "$(jq -r '.exported_at' "$export_file") + 30 seconds" +%Y-%m-%dT%H:%M:%SZ)
jq -e '.origins.rainbow.granted == ["npm:fresh-pkg@1.2.3"]' "$SAFE_RUN_CONFIG_DIR/follow-state.json" >/dev/null ||
  fail 'the ledger does not bind the grant to its ecosystem'

# F1: a Python grant never vouches for the npm pin of the same name@version.
r1_restore
r1_sign "$fingerprint" ".exported_at = \"$r1_later\" | .packages[\"fresh-pkg\"].ecosystem = \"python\""
expect_rc 1 "$SAFE_RUN" host-allow follow --from "$tmp/r1-in"
grep -q 'CONFLICT fresh-pkg: local pin is npm' "$tmp/output" || fail 'cross-ecosystem present was not a conflict'
! gate_followed_grant fresh-pkg 1.2.3 npm >/dev/null || fail 'a Python grant authorized the npm pin'
! gate_followed_grant fresh-pkg 1.2.3 python >/dev/null || fail 'a conflicting Python grant was recorded as authority'
# F1 variant: a pin re-added locally in another ecosystem borrows nothing.
r1_restore
jq '.packages["fresh-pkg"].ecosystem = "python"' "$tmp/r1-store.json" > "$SAFE_RUN_CONFIG_DIR/host-allow.json"
! gate_followed_grant fresh-pkg 1.2.3 python >/dev/null || fail 'a local re-add in another ecosystem borrowed the npm grant'
# Aliases canonicalize: a bun statement is an npm grant.
r1_restore
r1_sign "$fingerprint" ".exported_at = \"$r1_later\" | .packages[\"fresh-pkg\"].ecosystem = \"bun\""
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$tmp/r1-in"
gate_followed_grant fresh-pkg 1.2.3 npm >/dev/null || fail 'a bun statement did not grant the npm identity'
pass 'followed authority is bound to the canonical ecosystem of the signed statement'

# Followed install allowances (2026-10-13 ruling): the statement's
# install_allowances land in the ledger bound to the verifying signer, the
# gate reader accepts exactly those identities, a malformed entry alarms
# without granting, and a newer statement's snapshot replaces the set.
gate_followed_install() (
  trust_store_file() { printf '%s/%s' "$SAFE_RUN_CONFIG_DIR" "$1"; }
  # shellcheck disable=SC1090
  source <(sed -n '/^host_allow_canonical_eco() {$/,/^}$/p' "$ROOT/bin/safe-audit")
  # shellcheck disable=SC1090
  source <(sed -n '/^followed_grant_ledger_file() {$/,/^# Followed install allowance/p' "$ROOT/bin/safe-audit")
  # shellcheck disable=SC1090
  source <(sed -n '/^followed_install_lookup() {$/,/^# Receipt, verdict-log event and the stderr line for one followed-install/p' "$ROOT/bin/safe-audit")
  followed_install_lookup "${3:-npm}" "$1" "$2" || exit 1
  printf '%s %s\n' "$FOLLOWED_INSTALL_ORIGIN" "$FOLLOWED_INSTALL_SIGNER"
)
r1_restore
jq -e '.origins.rainbow.installed == ["go:example.invalid/tool@v1.2.3","npm:fresh-tool@2.0.0","python:py-tool@1!2.0"]' \
  "$SAFE_RUN_CONFIG_DIR/follow-state.json" >/dev/null || fail 'ledger does not hold the followed install allowances'
[[ "$(gate_followed_install fresh-tool 2.0.0)" == "rainbow $fingerprint" ]] || fail 'gate does not recognize a followed install allowance'
gate_followed_install example.invalid/tool v1.2.3 go >/dev/null || fail 'go allowance not recognized'
! gate_followed_install fresh-tool 2.0.1 >/dev/null || fail 'allowance recognized for another version'
! gate_followed_install fresh-tool 2.0.0 python >/dev/null || fail 'npm allowance vouched for python'
r1_restore
r1_sign "$fingerprint" ".exported_at = \"$r1_later\" | .install_allowances = [
  {\"ecosystem\":\"npm\",\"name\":\"fresh-tool\",\"version\":\"2.0.0\",\"verdict\":\"GO\",\"allowed\":\"2026-10-01T00:00:00+00:00\"},
  {\"ecosystem\":\"npm\",\"name\":\"range-tool\",\"version\":\"1.x\",\"verdict\":\"GO\",\"allowed\":\"\"},
  {\"ecosystem\":\"npm\",\"name\":\"pending-tool\",\"version\":\"1.0.0\",\"verdict\":\"GO_PENDING_SOCKET\",\"allowed\":\"\"},
  {\"ecosystem\":\"npm\",\"name\":\"list-verdict-tool\",\"version\":\"1.0.0\",\"verdict\":[\"GO\"],\"allowed\":\"2026-10-01T00:00:00+00:00\"}
]"
# A statement whose allowances include malformed ones (a verdict outside the set, a range, a verdict that is a list: ticket 2130): the follower takes the good entries of the same
# statement, names the malformed ones and exits 1; a malformed entry grants nothing.
expect_rc 1 "$SAFE_RUN" host-allow follow --from "$tmp/r1-in"
grep -q 'skipped malformed install allowance' "$tmp/output" || fail 'malformed allowance was silent'
[[ "$(grep -c 'skipped malformed install allowance' "$tmp/output")" -ge 3 ]] || fail "each malformed allowance is not named: $(cat "$tmp/output")"
jq -e '.origins.rainbow.installed == ["npm:fresh-tool@2.0.0"]' \
  "$SAFE_RUN_CONFIG_DIR/follow-state.json" >/dev/null || fail 'malformed allowances reached the ledger'
gate_followed_install fresh-tool 2.0.0 >/dev/null || fail 'valid allowance did not survive malformed siblings'
! gate_followed_install range-tool 1.x >/dev/null || fail 'range allowance grants authority'
! gate_followed_install list-verdict-tool 1.0.0 >/dev/null || fail 'an allowance whose verdict is a list grants authority'
r1_restore
r1_sign "$fingerprint" ".exported_at = \"$r1_later\" | del(.install_allowances)"
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$tmp/r1-in"
jq -e '.origins.rainbow.installed == []' "$SAFE_RUN_CONFIG_DIR/follow-state.json" >/dev/null || fail 'allowance snapshot was not replaced'
! gate_followed_install fresh-tool 2.0.0 >/dev/null || fail 'withdrawn allowance still authorizes'
r1_restore
pass 'followed install allowances bind to the verifying signer; malformed entries alarm and grant nothing; the snapshot replaces'

# F2: another pinned key signing an equal-generation statement WITHOUT the
# identity does not inherit it.
r1_restore
gpg --no-options --batch --pinentry-mode loopback --passphrase '' \
  --quick-generate-key 'Safe fixture rotation <rotation@example.invalid>' ed25519 sign 0 > "$tmp/keygen.log" 2>&1 || fail 'rotation key generation failed'
rotation_fingerprint=$(gpg --no-options --batch --with-colons --list-keys 'rotation@example.invalid' 2>/dev/null | awk -F: '$1 == "fpr" {print $10; exit}')
pty_run "$SAFE_RUN" host-allow follow-signer add "$rotation_fingerprint" > "$tmp/output" 2>&1 || fail 'rotation signer add failed'
pty_run "$SAFE_RUN" host-allow follow-signer remove "$fingerprint" > "$tmp/output" 2>&1 || fail 'original signer remove failed'
! gate_followed_grant fresh-pkg 1.2.3 >/dev/null || fail 'an unpinned signer still authorized the grant'
r1_sign "$rotation_fingerprint" '.packages = {}'
# A different statement for an already-accepted generation is a collision
# (#173 review r2): refused, the ledger keeps the original signer, which is
# no longer pinned — so nothing is inherited either way.
expect_rc 1 "$SAFE_RUN" host-allow follow --from "$tmp/r1-in"
grep -q 'different signed statement for the already-accepted generation' "$tmp/output" || fail 'the rotation collision was not reported'
jq -e --arg f "$fingerprint" '.origins.rainbow | .signer == $f and .applied == ["fresh-pkg@1.2.3"]' \
  "$SAFE_RUN_CONFIG_DIR/follow-state.json" >/dev/null || fail 'the rotation collision changed the ledger'
! gate_followed_grant fresh-pkg 1.2.3 >/dev/null || fail 'an equal-generation statement without the identity inherited it'
# Legacy backfill: a pre-signer ledger gains authority only for identities the
# verified statement actually carries.
r1_restore
jq 'del(.origins.rainbow.signer, .origins.rainbow.granted, .origins.rainbow.statement_sha256)' "$tmp/r1-state.json" > "$SAFE_RUN_CONFIG_DIR/follow-state.json"
r1_sign "$fingerprint" '.packages = {}'
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$tmp/r1-in"
! gate_followed_grant fresh-pkg 1.2.3 >/dev/null || fail 'a legacy backfill from a statement without the identity granted it'
r1_restore
rm -rf "$tmp/r1-in"
gate_followed_grant fresh-pkg 1.2.3 >/dev/null || fail 'restoring the ledger did not restore the grant'
pass 'a signer or legacy backfill grants only identities its own verified statement carries'
sign_document() {
  gpg --no-options --batch --yes --armor --local-user "$1" --detach-sign --output "$2.asc" -- "$2" > "$tmp/sign.log" 2>&1 || fail 'fixture signing failed'
}
# BLOCK override carry-over (operator rulings 2026-09-30): an origin-side
# override rides the signed export as an optional per-entry field; a follower
# pinned at the same version from the same origin takes changes to it (added,
# widened, dropped), a local operator pin is never touched, and a malformed
# override fails the entry loudly.
cp "$SAFE_RUN_CONFIG_DIR/host-allow.json" "$tmp/bo-store-before.json"
cp "$SAFE_RUN_CONFIG_DIR/follow-state.json" "$tmp/bo-state-before.json"
mkdir "$tmp/bo-incoming"
bo_stamp_base=$(date -d "$(jq -r '.exported_at' "$export_file")" +%s)
bo_export() { # <seconds-after-base> <override-json|null>
  jq --arg stamp "$(date -u -d "@$((bo_stamp_base + $1))" +%Y-%m-%dT%H:%M:%SZ)" --argjson o "$2" '
    .exported_at = $stamp
    | if $o == null then del(.packages["fresh-pkg"].block_override)
      else .packages["fresh-pkg"].block_override = $o end' "$export_file" > "$tmp/bo-incoming/host-allow.rainbow.json"
  sign_document "$fingerprint" "$tmp/bo-incoming/host-allow.rainbow.json"
}
bo_export 120 '{"advisories":["GHSA-aaaa"],"accepted":"2026-09-30"}'
cp "$SAFE_RUN_CONFIG_DIR/host-allow.json" "$tmp/bo-pre-store.json"
cp "$SAFE_RUN_CONFIG_DIR/follow-state.json" "$tmp/bo-pre-state.json"
expect_rc 0 "$SAFE_RUN" host-allow follow --dry-run --from "$tmp/bo-incoming"
grep -q 'would-set-block-override npm:fresh-pkg@1.2.3 from rainbow: GHSA-aaaa' "$tmp/output" ||
  fail "the preview does not show the override it would grant: $(cat "$tmp/output")"
cmp "$tmp/bo-pre-store.json" "$SAFE_RUN_CONFIG_DIR/host-allow.json" && cmp "$tmp/bo-pre-state.json" "$SAFE_RUN_CONFIG_DIR/follow-state.json" ||
  fail 'the override preview wrote trust state'
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$tmp/bo-incoming"
grep -q 'BLOCK override updated' "$tmp/output" || fail 'the override refresh is not reported'
jq -e '.origins.rainbow.block_overrides == {"npm:fresh-pkg@1.2.3": ["GHSA-aaaa"]}' "$SAFE_RUN_CONFIG_DIR/follow-state.json" >/dev/null ||
  fail 'the ledger does not bind the accepted advisories to the verified statement'
# Review r2 F1: one generation, one statement. A different signed statement
# with the same exported_at is a collision: refused, authority unchanged; the
# byte-identical original is an ordinary replay.
cp "$tmp/bo-incoming/host-allow.rainbow.json" "$tmp/bo-orig.json"
cp "$tmp/bo-incoming/host-allow.rainbow.json.asc" "$tmp/bo-orig.json.asc"
cp "$SAFE_RUN_CONFIG_DIR/follow-state.json" "$tmp/bo-state-granted.json"
jq 'del(.packages["fresh-pkg"].block_override)' "$tmp/bo-orig.json" > "$tmp/bo-incoming/host-allow.rainbow.json"
sign_document "$fingerprint" "$tmp/bo-incoming/host-allow.rainbow.json"
expect_rc 1 "$SAFE_RUN" host-allow follow --from "$tmp/bo-incoming"
grep -q 'different signed statement for the already-accepted generation' "$tmp/output" || fail 'a same-generation collision was not reported'
cmp "$tmp/bo-state-granted.json" "$SAFE_RUN_CONFIG_DIR/follow-state.json" || fail 'a same-generation collision changed the ledger'
cp "$tmp/bo-orig.json" "$tmp/bo-incoming/host-allow.rainbow.json"
cp "$tmp/bo-orig.json.asc" "$tmp/bo-incoming/host-allow.rainbow.json.asc"
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$tmp/bo-incoming"
cmp "$tmp/bo-state-granted.json" "$SAFE_RUN_CONFIG_DIR/follow-state.json" || fail 'replaying the accepted statement changed the ledger'
bo_export 120 '{"advisories":["GHSA-aaaa"],"accepted":"2026-09-30"}'
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$tmp/bo-incoming"
jq -e '.packages["fresh-pkg"] | .version == "1.2.3" and .followed_from == "rainbow" and .sha == "sha512-FRESH"
  and .block_override == {"advisories":["GHSA-aaaa"],"accepted":"2026-09-30"}' "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null \
  || fail 'a same-version pin did not take the origin override'
jq -e '.origins.rainbow.block_overrides == {"npm:fresh-pkg@1.2.3": ["GHSA-aaaa"]}' "$SAFE_RUN_CONFIG_DIR/follow-state.json" >/dev/null \
  || fail 'the ledger did not take the override back from the newer statement'
bo_export 180 '{"advisories":["GHSA-aaaa","GHSA-bbbb"],"accepted":"2026-09-30"}'
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$tmp/bo-incoming"
jq -e '.packages["fresh-pkg"].block_override.advisories == ["GHSA-aaaa","GHSA-bbbb"]' "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null \
  || fail 'a widened origin override did not reach the follower'
jq -e '.origins.rainbow.block_overrides["npm:fresh-pkg@1.2.3"] == ["GHSA-aaaa","GHSA-bbbb"]' "$SAFE_RUN_CONFIG_DIR/follow-state.json" >/dev/null \
  || fail 'the ledger binding did not widen'
bo_export 240 null
cp "$SAFE_RUN_CONFIG_DIR/follow-state.json" "$tmp/bo-pre-drop.json"
expect_rc 0 "$SAFE_RUN" host-allow follow --dry-run --from "$tmp/bo-incoming"
grep -q 'would-drop-block-override npm:fresh-pkg@1.2.3 from rainbow' "$tmp/output" || fail 'the preview hides a newer-generation withdrawal'
cmp "$tmp/bo-pre-drop.json" "$SAFE_RUN_CONFIG_DIR/follow-state.json" || fail 'the withdrawal preview wrote the ledger'
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$tmp/bo-incoming"
jq -e '.packages["fresh-pkg"] | has("block_override") | not' "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null \
  || fail 'an override the origin dropped survived on the follower'
cp "$SAFE_RUN_CONFIG_DIR/host-allow.json" "$tmp/bo-store-mid.json"
bo_export 300 '{"advisories":[],"accepted":"2026-09-30"}'
expect_rc 1 "$SAFE_RUN" host-allow follow --from "$tmp/bo-incoming"
grep -q 'invalid entry field types' "$tmp/output" || fail 'a malformed override was not reported'
cmp "$tmp/bo-store-mid.json" "$SAFE_RUN_CONFIG_DIR/host-allow.json" || fail 'a malformed override changed the store'
jq 'del(.packages["fresh-pkg"].followed_from, .packages["fresh-pkg"].followed_generation)' \
  "$tmp/bo-store-mid.json" > "$SAFE_RUN_CONFIG_DIR/host-allow.json"
cp "$SAFE_RUN_CONFIG_DIR/host-allow.json" "$tmp/bo-local.json"
bo_export 360 '{"advisories":["GHSA-aaaa"],"accepted":"2026-09-30"}'
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$tmp/bo-incoming"
cmp "$tmp/bo-local.json" "$SAFE_RUN_CONFIG_DIR/host-allow.json" || fail 'an origin override rewrote a local operator pin'
# Origin side: the export projection carries the override and nothing else new.
jq '.packages["fresh-pkg"].block_override = {"advisories":["GHSA-aaaa"],"accepted":"2026-09-30"}' \
  "$tmp/bo-local.json" > "$SAFE_RUN_CONFIG_DIR/host-allow.json"
expect_rc 0 "$SAFE_RUN" host-allow export
jq -e '.packages["fresh-pkg"] | keys == ["added","block_override","ecosystem","sha","version"]
  and .block_override.advisories == ["GHSA-aaaa"]' "$tmp/output" >/dev/null || fail 'export does not carry the override'
cp "$tmp/bo-store-before.json" "$SAFE_RUN_CONFIG_DIR/host-allow.json"
cp "$tmp/bo-state-before.json" "$SAFE_RUN_CONFIG_DIR/follow-state.json"
pass 'a signed export carries the BLOCK override; same-origin pins take changes, local pins and malformed overrides do not'

# Review r2 F3: the dry-run plan keeps each planned entry's ecosystem, so two
# origins granting the same Python package preview exactly as they apply, and
# a planned Python entry still conflicts with an npm statement.
r1_restore
r2_sign() { # <origin> <ecosystem>
  jq --arg h "$1" --arg e "$2" --arg s "$r1_later" '.host = $h | .exported_at = $s | .packages = {"epoch-pkg":{"version":"1!2.0","ecosystem":$e,"sha":"sha256-EPOCH","reason":"union","added":"2026-06-03"}}' \
    "$export_file" > "$tmp/r1-in/host-allow.$1.json"
  gpg --no-options --batch --yes --armor --local-user "$fingerprint" --detach-sign \
    --output "$tmp/r1-in/host-allow.$1.json.asc" -- "$tmp/r1-in/host-allow.$1.json" > "$tmp/sign.log" 2>&1 || fail 'fixture signing failed'
}
r2_sign rainbow python; r2_sign tuxedo python
expect_rc 0 "$SAFE_RUN" host-allow follow --dry-run --from "$tmp/r1-in"
! grep -q CONFLICT "$tmp/output" || fail 'a duplicate Python grant previewed as a conflict'
cmp "$tmp/r1-store.json" "$SAFE_RUN_CONFIG_DIR/host-allow.json" || fail 'the preview changed the store'
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$tmp/r1-in"
jq -e '.packages["epoch-pkg"].ecosystem == "python"' "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null || fail 'the duplicate Python grant did not apply'
r1_restore
r2_sign rainbow python; r2_sign tuxedo npm
expect_rc 1 "$SAFE_RUN" host-allow follow --dry-run --from "$tmp/r1-in"
grep -q 'CONFLICT epoch-pkg: local pin is python' "$tmp/output" || fail 'a planned Python entry did not conflict with an npm statement'
r1_restore
rm -rf "$tmp/r1-in"
pass 'dry-run previews a cross-origin Python union as it applies; planned entries keep their ecosystem'

# Per-case directory keeps invalid siblings from contaminating other tests.
mkdir "$tmp/incoming"
cp "$export_file" "$tmp/original.json"
reset_incoming() { rm -f "$tmp/incoming/"* "$SAFE_RUN_CONFIG_DIR/follow-state.json"; }
expect_follow_failure() {
  expect_rc 1 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
  grep -q 'operator override:.*host-allow import' "$tmp/output" || fail 'missing operator import hint'
  cmp "$tmp/local-before.json" "$SAFE_RUN_CONFIG_DIR/host-allow.json" || fail 'failure altered local grant'
}
cp "$export_file" "$tmp/incoming/host-allow.rainbow.json"
expect_follow_failure
grep -q '1 signature skips' "$tmp/output" || fail 'unsigned skip not counted'
[[ $(grep -c 'WARN follow: skipped' "$tmp/output") == 1 ]] || fail 'expected one WARN line for unsigned file'
pass 'unsigned export skipped, counted, non-zero, with TTY import override'
cp "$export_file.asc" "$tmp/incoming/host-allow.rainbow.json.asc"
printf ' ' >> "$tmp/incoming/host-allow.rainbow.json"
expect_follow_failure
pass 'tampered signed document is rejected'
gpg --no-options --batch --pinentry-mode loopback --passphrase '' \
  --quick-generate-key 'Safe fixture other <other@example.invalid>' ed25519 sign 0 > "$tmp/keygen.log" 2>&1 || fail 'second fixture key generation failed'
other_fingerprint=$(gpg --no-options --batch --with-colons --list-keys 'other@example.invalid' 2>/dev/null | awk -F: '$1 == "fpr" {print $10; exit}')
sign_document "$other_fingerprint" "$tmp/incoming/host-allow.rainbow.json"
expect_follow_failure
pass 'untrusted signer rejected even when its public key exists in the ambient keyring'
reset_incoming
jq 'del(.packages["fresh-pkg"].followed_from, .packages["fresh-pkg"].followed_generation) | .packages["fresh-pkg"].reason = "local operator pin"' "$SAFE_RUN_CONFIG_DIR/host-allow.json" > "$tmp/local-repin.json"
cp "$tmp/local-repin.json" "$SAFE_RUN_CONFIG_DIR/host-allow.json"
cp "$SAFE_RUN_CONFIG_DIR/host-allow.json" "$tmp/local-before.json"
jq '.packages["fresh-pkg"].version = "2.0.0"' "$export_file" > "$tmp/incoming/host-allow.rainbow.json"
sign_document "$fingerprint" "$tmp/incoming/host-allow.rainbow.json"
rm -f "$tmp/data/audit.log"
expect_rc 0 "$SAFE_RUN" host-allow follow --dry-run --from "$tmp/incoming"
grep -q 'would-replace fresh-pkg@1.2.3 -> @2.0.0' "$tmp/output" || fail 'dry-run missed signed replacement'
cmp "$tmp/local-before.json" "$SAFE_RUN_CONFIG_DIR/host-allow.json" || fail 'replacement preview altered local grant'
[[ ! -e "$SAFE_RUN_CONFIG_DIR/follow-state.json" ]] || fail 'replacement preview advanced ledger'
[[ ! -e "$tmp/data/audit.log" ]] || fail 'replacement preview wrote audit log'
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
jq -e '.packages["fresh-pkg"] | .version == "2.0.0" and .added == "2026-07-01" and .followed_from == "rainbow" and .sha == "sha512-FRESH"' "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null || fail 'signed replacement differs'
jq -e '.origins.rainbow.applied == ["fresh-pkg@2.0.0"] and .origins.rainbow.replaced == ["fresh-pkg@1.2.3->2.0.0"]' "$SAFE_RUN_CONFIG_DIR/follow-state.json" >/dev/null || fail 'replacement ledger record differs'
grep -q 'host-allow-follow | fresh-pkg@2.0.0 | TRUST | non-tty | REPLACED | old_pin=@1.2.3 new_pin=@2.0.0 origin_host=rainbow generation=' "$tmp/data/audit.log" || fail 'replacement audit event missing'
grep -q 'followed fresh-pkg@2.0.0 from rainbow (replaced local pin @1.2.3)' "$tmp/output" || fail 'replacement info line missing'
pass 'signed follow replaces a different local pin, records the replacement, and previews without writes'

# An operator re-pin survives an equal generation, then a newer signed
# generation re-aligns it to the publishing host's pin.
printf '{"packages":{"fresh-pkg":{"version":"9.9.9","reason":"local re-pin","ecosystem":"npm"}}}\n' > "$SAFE_RUN_CONFIG_DIR/host-allow.json"
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
jq -e '.packages["fresh-pkg"].version == "9.9.9"' "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null || fail 'equal generation changed a local re-pin'
repin_stamp=$(date -u -d "$(jq -r '.exported_at' "$export_file") + 60 seconds" +%Y-%m-%dT%H:%M:%SZ)
jq --arg stamp "$repin_stamp" '.exported_at = $stamp' "$export_file" > "$tmp/incoming/host-allow.rainbow.json"
sign_document "$fingerprint" "$tmp/incoming/host-allow.rainbow.json"
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
jq -e '.packages["fresh-pkg"].version == "1.2.3"' "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null || fail 'newer generation did not re-align local re-pin'
grep -q 'followed fresh-pkg@1.2.3 from rainbow (replaced local pin @9.9.9)' "$tmp/output" || fail 'newer re-alignment info line missing'
pass 'local re-pin survives an equal generation and is replaced by a newer signed generation'

# A newer signed generation wins across origins regardless of glob order.
cross_base=$(date -d "$(jq -r '.exported_at' "$export_file")" +%s)
cross_newer=$(date -u -d "@$((cross_base + 7200))" +%Y-%m-%dT%H:%M:%SZ)
cross_older=$(date -u -d "@$((cross_base + 3600))" +%Y-%m-%dT%H:%M:%SZ)
reset_incoming
printf '{"packages":{}}\n' > "$SAFE_RUN_CONFIG_DIR/host-allow.json"
jq --arg stamp "$cross_newer" '.host = "rainbow" | .exported_at = $stamp | .packages["fresh-pkg"].version = "2.0.0"' "$export_file" > "$tmp/incoming/host-allow.rainbow.json"
jq --arg stamp "$cross_older" '.host = "tuxedo" | .exported_at = $stamp | .packages["fresh-pkg"].version = "1.2.3"' "$export_file" > "$tmp/incoming/host-allow.tuxedo.json"
sign_document "$fingerprint" "$tmp/incoming/host-allow.rainbow.json"
sign_document "$fingerprint" "$tmp/incoming/host-allow.tuxedo.json"
expect_rc 1 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
jq -e '.packages["fresh-pkg"].version == "2.0.0" and .packages["fresh-pkg"].followed_from == "rainbow" and .packages["fresh-pkg"].followed_generation == $stamp' --arg stamp "$cross_newer" "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null || fail 'older cross-origin statement downgraded the newer pin'
jq -e '.origins.rainbow.applied == ["fresh-pkg@2.0.0"] and .origins.tuxedo.applied == []' "$SAFE_RUN_CONFIG_DIR/follow-state.json" >/dev/null || fail 'older cross-origin identity was consumed'
grep -q 'refusing fresh-pkg@1.2.3 from tuxedo: local pin @2.0.0 from rainbow' "$tmp/output" || fail 'cross-origin warning did not name both origins'
expect_rc 1 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
jq -e '.origins.tuxedo.applied == []' "$SAFE_RUN_CONFIG_DIR/follow-state.json" >/dev/null || fail 'lagging origin stopped retrying after its first refusal'
cp "$tmp/incoming/host-allow.tuxedo.json" "$tmp/tuxedo-cross.json"
cp "$tmp/incoming/host-allow.tuxedo.json.asc" "$tmp/tuxedo-cross.json.asc"
cp "$tmp/incoming/host-allow.rainbow.json" "$tmp/rainbow-cross.json"
cp "$tmp/incoming/host-allow.rainbow.json.asc" "$tmp/rainbow-cross.json.asc"
cp "$SAFE_RUN_CONFIG_DIR/follow-state.json" "$tmp/state-with-refusal.json"

reset_incoming
mkdir "$tmp/older-first" "$tmp/newer-second"
cp "$tmp/tuxedo-cross.json" "$tmp/older-first/host-allow.tuxedo.json"
cp "$tmp/tuxedo-cross.json.asc" "$tmp/older-first/host-allow.tuxedo.json.asc"
cp "$tmp/rainbow-cross.json" "$tmp/newer-second/host-allow.rainbow.json"
cp "$tmp/rainbow-cross.json.asc" "$tmp/newer-second/host-allow.rainbow.json.asc"
printf '{"packages":{}}\n' > "$SAFE_RUN_CONFIG_DIR/host-allow.json"
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$tmp/older-first"
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$tmp/newer-second"
jq -e '.packages["fresh-pkg"].version == "2.0.0" and .packages["fresh-pkg"].followed_from == "rainbow" and .packages["fresh-pkg"].followed_generation == $stamp' --arg stamp "$cross_newer" "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null || fail 'newer cross-origin statement did not re-align the older pin'
jq -e '.origins.tuxedo.applied == ["fresh-pkg@1.2.3"] and .origins.rainbow.applied == ["fresh-pkg@2.0.0"]' "$SAFE_RUN_CONFIG_DIR/follow-state.json" >/dev/null || fail 'reversed cross-origin order did not apply both generations'
cp "$tmp/local-before.json" "$SAFE_RUN_CONFIG_DIR/host-allow.json"
rm -rf -- "$tmp/older-first" "$tmp/newer-second"
pass 'newest signed statement wins across origins; an older statement stays retryable'

# A refusal survives an operator TTY re-pin, including a dry-run. The
# lagging origin remains red until it publishes a newer generation.
cp "$tmp/tuxedo-cross.json" "$tmp/incoming/host-allow.tuxedo.json"
cp "$tmp/tuxedo-cross.json.asc" "$tmp/incoming/host-allow.tuxedo.json.asc"
cp "$tmp/rainbow-cross.json" "$tmp/incoming/host-allow.rainbow.json"
cp "$tmp/rainbow-cross.json.asc" "$tmp/incoming/host-allow.rainbow.json.asc"
cp "$tmp/state-with-refusal.json" "$SAFE_RUN_CONFIG_DIR/follow-state.json"
cp "$SAFE_RUN_CONFIG_DIR/host-allow.json" "$tmp/local-before-refused-repin.json"
cp "$SAFE_RUN_CONFIG_DIR/follow-state.json" "$tmp/state-before-refused-repin.json"
printf '{"packages":{"fresh-pkg":{"version":"3.0.0","reason":"local TTY re-pin","ecosystem":"npm"}}}\n' > "$SAFE_RUN_CONFIG_DIR/host-allow.json"
expect_rc 1 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
jq -e '.packages["fresh-pkg"].version == "3.0.0" and (.packages["fresh-pkg"] | has("followed_from") | not)' "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null || fail 'refused origin replaced a TTY re-pin'
grep -q 'follow: skipped fresh-pkg@1.2.3 from tuxedo' "$tmp/output" || fail 'repeated refusal did not print the quiet skip'
cmp "$tmp/state-before-refused-repin.json" "$SAFE_RUN_CONFIG_DIR/follow-state.json" || fail 'repeated refusal changed the ledger'
cp "$SAFE_RUN_CONFIG_DIR/host-allow.json" "$tmp/local-after-refused-repin.json"
expect_rc 1 "$SAFE_RUN" host-allow follow --dry-run --from "$tmp/incoming"
grep -q 'follow: skipped fresh-pkg@1.2.3 from tuxedo' "$tmp/output" || fail 'dry-run did not print the refused skip'
cmp "$tmp/local-after-refused-repin.json" "$SAFE_RUN_CONFIG_DIR/host-allow.json" || fail 'refused dry-run changed the store'
cmp "$tmp/state-before-refused-repin.json" "$SAFE_RUN_CONFIG_DIR/follow-state.json" || fail 'refused dry-run changed the ledger'
pass 'same-generation refusals survive a TTY re-pin and dry-run'

# The refusal's update hint can be followed exactly: updating to the refused
# version creates a generation-less local entry, which must be re-derived and
# clear the refusal without rewriting the already-matching store entry.
printf '{"packages":{"fresh-pkg":{"version":"2.0.0","sha":"sha512-FRESH","ecosystem":"npm","added":"2026-07-01","reason":"followed origin grant","followed_from":"rainbow","followed_generation":"%s"}}}\n' "$cross_newer" > "$SAFE_RUN_CONFIG_DIR/host-allow.json"
printf '{"origins":{"rainbow":{"accepted":"%s","applied":["fresh-pkg@2.0.0"],"replaced":[]},"tuxedo":{"accepted":"%s","applied":[],"replaced":[]}}}\n' "$cross_newer" "$cross_older" > "$SAFE_RUN_CONFIG_DIR/follow-state.json"
expect_rc 1 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
jq -e '.origins.tuxedo.refused == ["fresh-pkg@1.2.3"]' "$SAFE_RUN_CONFIG_DIR/follow-state.json" >/dev/null || fail 'refusal was not recorded before the hinted update'
printf 'y\n' | pty_run "$tmp/signed-update" host-allow update fresh-pkg@1.2.3 > "$tmp/output" 2>&1 || fail 'TTY update to refused version failed'
jq -e '.packages["fresh-pkg"] | .version=="1.2.3" and .sha=="sha512-FRESH" and (has("reason") or has("followed_from") or has("followed_generation") | not)' "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null || fail "update did not replace the followed row with a local pin"
cp "$SAFE_RUN_CONFIG_DIR/host-allow.json" "$tmp/local-before-refused-version-follow.json"
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
cmp "$tmp/local-before-refused-version-follow.json" "$SAFE_RUN_CONFIG_DIR/host-allow.json" || fail 'equal-version retry rewrote the host-allow store'
jq -e '.origins.tuxedo.refused == [] and .origins.tuxedo.applied == ["fresh-pkg@1.2.3"]' "$SAFE_RUN_CONFIG_DIR/follow-state.json" >/dev/null || fail 'equal-version retry did not clear refusal and apply identity'
pass 'refusal followed by TTY update to the refused version clears memory without rewriting the store'

# A repaired followed-generation must be compared again even when the
# identity remains in refusal memory. The memory-only path is for entries with
# no generation, where there is no safe comparison to make.
reset_incoming
printf '{"packages":{"fresh-pkg":{"version":"1.2.3","sha":"sha512-FRESH","ecosystem":"npm","added":"2026-07-01","reason":"repaired followed grant","followed_from":"rainbow","followed_generation":"%s"}}}\n' "$cross_older" > "$SAFE_RUN_CONFIG_DIR/host-allow.json"
printf '{"origins":{"rainbow":{"accepted":"%s","applied":[],"replaced":[],"refused":["fresh-pkg@2.0.0"]}}}\n' "$cross_newer" > "$SAFE_RUN_CONFIG_DIR/follow-state.json"
jq --arg stamp "$cross_newer" '.host = "rainbow" | .exported_at = $stamp | .packages["fresh-pkg"].version = "2.0.0"' "$export_file" > "$tmp/incoming/host-allow.rainbow.json"
sign_document "$fingerprint" "$tmp/incoming/host-allow.rainbow.json"
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
jq -e '.packages["fresh-pkg"].version == "2.0.0" and .packages["fresh-pkg"].followed_generation == $stamp' --arg stamp "$cross_newer" "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null || fail 'repaired generation did not re-derive the refusal decision'
jq -e '.origins.rainbow.refused == [] and .origins.rainbow.applied == ["fresh-pkg@2.0.0"]' "$SAFE_RUN_CONFIG_DIR/follow-state.json" >/dev/null || fail 'repaired generation refusal was not cleared after apply'
pass 'generation-bearing refused identities are re-derived before comparison'

# A 1.63.0-shaped followed entry has no stamp, but its applied identity and
# origin ledger still recover the accepted generation before comparison.
reset_incoming
mkdir "$tmp/legacy"
printf '{"packages":{"fresh-pkg":{"version":"2.0.0","sha":"sha512-FRESH","ecosystem":"npm","added":"2026-07-01","reason":"legacy followed grant","followed_from":"rainbow"}}}\n' > "$SAFE_RUN_CONFIG_DIR/host-allow.json"
printf '{"origins":{"rainbow":{"accepted":"%s","applied":["fresh-pkg@2.0.0"],"replaced":[]}}}\n' "$cross_newer" > "$SAFE_RUN_CONFIG_DIR/follow-state.json"
cp "$SAFE_RUN_CONFIG_DIR/host-allow.json" "$tmp/legacy-before.json"
cp "$tmp/tuxedo-cross.json" "$tmp/legacy/host-allow.tuxedo.json"
cp "$tmp/tuxedo-cross.json.asc" "$tmp/legacy/host-allow.tuxedo.json.asc"
expect_rc 1 "$SAFE_RUN" host-allow follow --from "$tmp/legacy"
cmp "$tmp/legacy-before.json" "$SAFE_RUN_CONFIG_DIR/host-allow.json" || fail 'legacy followed entry was replaced by an older statement'
grep -q 'refusing fresh-pkg@1.2.3 from tuxedo: local pin @2.0.0 from rainbow' "$tmp/output" || fail 'legacy generation backfill did not refuse the lagging origin'
rm -rf -- "$tmp/legacy"
cp "$tmp/local-before.json" "$SAFE_RUN_CONFIG_DIR/host-allow.json"
pass 'legacy followed entries derive their accepted generation on first follow'

reset_incoming
printf 'invalid unsigned own-host file\n' > "$tmp/incoming/host-allow.agent-dev.json"
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
pass 'own-host export ignored without signature checks'
reset_incoming
jq '.host = "tuxedo" | .packages = {"epoch-pkg":{"version":"1!2.0","ecosystem":"python","sha":"sha256-EPOCH","reason":"second origin","added":"2026-06-03"}}' "$export_file" > "$tmp/incoming/host-allow.tuxedo.json"
sign_document "$other_fingerprint" "$tmp/incoming/host-allow.tuxedo.json"
pty_run "$SAFE_RUN" host-allow follow-signer add "$other_fingerprint" > "$tmp/output" 2>&1 || fail 'second signer add failed'
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$tmp/incoming" --dry-run
cmp "$tmp/local-before.json" "$SAFE_RUN_CONFIG_DIR/host-allow.json" || fail 'populated dry-run altered store'
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
jq -e '.packages | length == 2 and (. ["epoch-pkg"] | .version == "1!2.0" and .followed_from == "tuxedo" and .added == "2026-06-03")' "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null || fail 'union failed'
cp "$SAFE_RUN_CONFIG_DIR/host-allow.json" "$tmp/local-before.json"
pass 'second signed host adds Python epoch pin without removing local grants'
expect_rc 102 "$SAFE_RUN" host-allow follow-signer remove "$other_fingerprint"
pty_run "$SAFE_RUN" host-allow follow-signer remove "$other_fingerprint" > "$tmp/output" 2>&1 || fail 'signer removal failed'
expect_follow_failure
pass 'removing signer revokes future acceptance without deleting existing grants'

# Fresh missing entries must pass every import validation check.
reset_incoming
jq '.packages = {
 "unknown-eco":{"version":"1.2.3","reason":"x","ecosystem":"cobol"},
 "tag-pkg":{"version":"latest","reason":"x"},
 "range-pkg":{"version":"1.x","reason":"x"},
 "source-pkg":{"version":"file:/tmp/x","reason":"x"},
 "bad-field":{"version":"1.2.3","reason":{}},
 "unresolved":{"version":"1.2.3","reason":"x"},
 "fresh-pkg":{"version":"1.2.3","reason":"x","sha":"sha512-WRONG"}
}' "$export_file" > "$tmp/incoming/host-allow.rainbow.json"
# Remove fresh-pkg locally to exercise the integrity check, preserving epoch-pkg.
jq 'del(.packages["fresh-pkg"])' "$tmp/local-before.json" > "$SAFE_RUN_CONFIG_DIR/host-allow.json"
cp "$SAFE_RUN_CONFIG_DIR/host-allow.json" "$tmp/local-before.json"
sign_document "$fingerprint" "$tmp/incoming/host-allow.rainbow.json"
expect_follow_failure
for cause in 'unknown ecosystem' 'not an exact pinned' 'invalid entry field types' 'could not verify' 'integrity mismatch'; do
  grep -q "$cause" "$tmp/output" || fail "missing rejection: $cause"
done
pass 'same import validator rejects bad types, unknown ecosystems, non-exact pins, unresolved versions and changed integrity'

# A malformed local entry is a named conflict, while a valid sibling in the
# same signed file still applies. Exercise both null and versionless shapes.
reset_incoming
jq '.host = "rainbow" | .packages = {
 "fresh-pkg":{"version":"1.2.3","ecosystem":"npm","sha":"sha512-FRESH","reason":"fresh grant","added":"2026-07-01"},
 "epoch-pkg":{"version":"1!2.0","ecosystem":"python","sha":"sha256-EPOCH","reason":"sibling grant","added":"2026-06-03"}
}' "$export_file" > "$tmp/incoming/host-allow.rainbow.json"
sign_document "$fingerprint" "$tmp/incoming/host-allow.rainbow.json"
printf '{"packages":{"fresh-pkg":null}}\n' > "$SAFE_RUN_CONFIG_DIR/host-allow.json"
expect_rc 1 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
grep -q 'CONFLICT fresh-pkg: local pins @invalid, follow has @1.2.3' "$tmp/output" || fail 'null local entry was not named as a conflict'
jq -e '.packages["epoch-pkg"].version == "1!2.0"' "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null || fail 'null entry blocked the valid sibling'
jq -e '.origins.rainbow.applied | index("epoch-pkg@1!2.0") != null' "$SAFE_RUN_CONFIG_DIR/follow-state.json" >/dev/null || fail 'null entry sibling was not recorded'
reset_incoming
jq '.host = "rainbow" | .packages = {
 "fresh-pkg":{"version":"1.2.3","ecosystem":"npm","sha":"sha512-FRESH","reason":"fresh grant","added":"2026-07-01"},
 "epoch-pkg":{"version":"1!2.0","ecosystem":"python","sha":"sha256-EPOCH","reason":"sibling grant","added":"2026-06-03"}
}' "$export_file" > "$tmp/incoming/host-allow.rainbow.json"
sign_document "$fingerprint" "$tmp/incoming/host-allow.rainbow.json"
printf '{"packages":{"fresh-pkg":{"reason":"missing version"}}}\n' > "$SAFE_RUN_CONFIG_DIR/host-allow.json"
expect_rc 1 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
grep -q 'CONFLICT fresh-pkg: local pins @invalid, follow has @1.2.3' "$tmp/output" || fail 'versionless local entry was not named as a conflict'
jq -e '.packages["epoch-pkg"].version == "1!2.0"' "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null || fail 'versionless entry blocked the valid sibling'
jq -e '.origins.rainbow.applied | index("epoch-pkg@1!2.0") != null' "$SAFE_RUN_CONFIG_DIR/follow-state.json" >/dev/null || fail 'versionless entry sibling was not recorded'
cp "$tmp/local-before.json" "$SAFE_RUN_CONFIG_DIR/host-allow.json"
reset_incoming
jq '.host = "rainbow" | .packages = {
 "fresh-pkg":{"version":"1.2.3","ecosystem":"npm","sha":"sha512-FRESH","reason":"fresh grant","added":"2026-07-01"},
 "epoch-pkg":{"version":"1!2.0","ecosystem":"python","sha":"sha256-EPOCH","reason":"sibling grant","added":"2026-06-03"}
}' "$export_file" > "$tmp/incoming/host-allow.rainbow.json"
sign_document "$fingerprint" "$tmp/incoming/host-allow.rainbow.json"
printf '{"packages":{"fresh-pkg":{"version":"","reason":"empty version"}}}\n' > "$SAFE_RUN_CONFIG_DIR/host-allow.json"
expect_rc 1 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
grep -q 'CONFLICT fresh-pkg: local pins @invalid, follow has @1.2.3' "$tmp/output" || fail 'empty local version was not named as a conflict'
jq -e '.packages["epoch-pkg"].version == "1!2.0"' "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null || fail 'empty version blocked the valid sibling'
jq -e '.origins.rainbow.applied | index("epoch-pkg@1!2.0") != null' "$SAFE_RUN_CONFIG_DIR/follow-state.json" >/dev/null || fail 'empty version sibling was not recorded'
cp "$tmp/local-before.json" "$SAFE_RUN_CONFIG_DIR/host-allow.json"
pass 'null, versionless, and empty-string local entries report named conflicts while valid siblings apply'

# Preview must model the whole UNION, including conflicts between source files.
reset_incoming
cp "$export_file" "$tmp/incoming/host-allow.rainbow.json"
cp "$export_file.asc" "$tmp/incoming/host-allow.rainbow.json.asc"
preview_stamp=$(date -u -d "$(jq -r '.exported_at' "$export_file") + 60 seconds" +%Y-%m-%dT%H:%M:%SZ)
jq --arg stamp "$preview_stamp" '.host="tuxedo" | .exported_at=$stamp | .packages["fresh-pkg"].version="2.0.0"' "$export_file" > "$tmp/incoming/host-allow.tuxedo.json"
sign_document "$fingerprint" "$tmp/incoming/host-allow.tuxedo.json"
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$tmp/incoming" --dry-run
grep -q 'would-add fresh-pkg' "$tmp/output" || fail 'preview missing first addition'
grep -q 'would-replace fresh-pkg@1.2.3 -> @2.0.0' "$tmp/output" || fail 'preview missed cross-source replacement'
cmp "$tmp/local-before.json" "$SAFE_RUN_CONFIG_DIR/host-allow.json" || fail 'cross-source replacement preview altered local grant'
pass 'dry-run models signed replacement across source files without mutating the local store'

# An invalid signature in one file must not suppress another valid file.
rm -f "$tmp/incoming/host-allow.tuxedo.json.asc"
expect_rc 1 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
jq -e '.packages | has("fresh-pkg") and has("epoch-pkg")' "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null || fail 'invalid sibling prevented valid union'
pass 'bad sibling is counted while a valid signed file still applies'

expect_rc 1 "$SAFE_RUN" host-allow follow --yes
expect_rc 1 "$SAFE_RUN" host-allow follow -y
expect_rc 1 "$SAFE_RUN" host-allow follow --from
pass 'no yes-style override; malformed flags refuse'
reset_incoming
cp "$export_file" "$tmp/incoming/host-allow.rainbow.json"
sign_document "$fingerprint" "$tmp/incoming/host-allow.rainbow.json"
jq 'del(.packages["fresh-pkg"])' "$SAFE_RUN_CONFIG_DIR/host-allow.json" > "$tmp/no-fresh.json"
cp "$tmp/no-fresh.json" "$SAFE_RUN_CONFIG_DIR/host-allow.json"
expect_rc 1 env TEST_CONCURRENT_PIN=1 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
jq -e '.packages["fresh-pkg"].version == "9.9.9"' "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null || fail 'concurrent local pin overwritten'
grep -q 'CONFLICT fresh-pkg' "$tmp/output" || fail 'missing concurrent conflict'
pass 'UNION writer rechecks local pin after registry fetch under a grant-writer lock'

cp "$tmp/no-fresh.json" "$SAFE_RUN_CONFIG_DIR/host-allow.json"
cp "$tmp/no-fresh.json" "$tmp/local-before.json"
jq '.host = "forged-host"' "$export_file" > "$tmp/incoming/host-allow.rainbow.json"
sign_document "$fingerprint" "$tmp/incoming/host-allow.rainbow.json"
expect_follow_failure
grep -q 'host metadata' "$tmp/output" || fail 'host metadata mismatch not identified'
jq '.packages = false' "$export_file" > "$tmp/incoming/host-allow.rainbow.json"
sign_document "$fingerprint" "$tmp/incoming/host-allow.rainbow.json"
expect_follow_failure
grep -q 'malformed' "$tmp/output" || fail 'malformed signed envelope accepted'
pass 'signed envelope and host identity are validated before any grant'

# A pinned primary also authorizes its signing subkey; never pin short IDs.
rm -f "$SAFE_RUN_CONFIG_DIR/follow-state.json"
gpg --no-options --batch --pinentry-mode loopback --passphrase '' --quick-add-key "$fingerprint" ed25519 sign 0 > "$tmp/keygen.log" 2>&1 || fail 'signing subkey generation failed'
subkey=$(gpg --no-options --batch --with-colons --list-keys "$fingerprint" 2>/dev/null | awk -F: '$1 == "sub" {want=1; next} want && $1 == "fpr" {print $10; exit}')
cp "$export_file" "$tmp/incoming/host-allow.rainbow.json"
sign_document "$subkey!" "$tmp/incoming/host-allow.rainbow.json"
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
pass 'signing subkey verifies through its pinned primary fingerprint'
cp "$SAFE_RUN_CONFIG_DIR/config.json" "$tmp/config-before-subkey-add.json"
if pty_run "$SAFE_RUN" host-allow follow-signer add "$subkey" > "$tmp/output" 2>&1; then
  fail 'subkey fingerprint was accepted as a follow signer'
fi
grep -q 'subkey' "$tmp/output" || fail 'subkey refusal did not identify the supplied fingerprint as a subkey'
grep -q "$fingerprint" "$tmp/output" || fail 'subkey refusal did not print the primary fingerprint'
cmp "$tmp/config-before-subkey-add.json" "$SAFE_RUN_CONFIG_DIR/config.json" || fail 'subkey signer refusal changed config'
pass 'follow-signer add identifies a subkey and names its primary fingerprint'

# With no safe-specific selector, respect GPG's configured default key.
jq 'del(.follow.signing_key)' "$SAFE_RUN_CONFIG_DIR/config.json" > "$tmp/config-next.json"
cp "$tmp/config-next.json" "$SAFE_RUN_CONFIG_DIR/config.json"
printf 'default-key %s\n' "$other_fingerprint" > "$GNUPGHOME/gpg.conf"
pty_run "$SAFE_RUN" host-allow export --sign --out "$tmp/default-key" > "$tmp/output" 2>&1 || fail 'default-key export failed'
gpg --no-options --batch --status-fd 1 --verify "$tmp/default-key/host-allow.agent-dev.json.asc" "$tmp/default-key/host-allow.agent-dev.json" > "$tmp/default-status" 2>/dev/null || fail 'default-key signature failed'
grep -q "VALIDSIG $other_fingerprint " "$tmp/default-status" || fail 'GPG configured default key ignored'
pass 'signing key selection honors GPG default-key when follow.signing_key is absent'

# A failed signing operation must leave the published pair untouched.
cp "$export_file" "$tmp/export-before.json"
cp "$export_file.asc" "$tmp/export-before.asc"
jq '.follow.signing_key = "0000000000000000000000000000000000000000"' "$SAFE_RUN_CONFIG_DIR/config.json" > "$tmp/config-next.json"
cp "$tmp/config-next.json" "$SAFE_RUN_CONFIG_DIR/config.json"
cat > "$tmp/bin/hostname" <<'STUB'
#!/usr/bin/env bash
printf 'rainbow\n'
STUB
if pty_run "$SAFE_RUN" host-allow export --sign > "$tmp/output" 2>&1; then fail 'unavailable signing key succeeded'; fi
cmp "$tmp/export-before.json" "$export_file" || fail 'failed signing changed document'
cmp "$tmp/export-before.asc" "$export_file.asc" || fail 'failed signing changed signature'
pass 'signing failure preserves both previously published files'

# Review regressions use the same isolated follower, never the real keyring.
cat > "$tmp/bin/hostname" <<'STUB'
#!/usr/bin/env bash
printf 'agent-dev\n'
STUB
reset_incoming
cp "$export_file" "$tmp/incoming/host-allow.rainbow.json"
sign_document "$fingerprint" "$tmp/incoming/host-allow.rainbow.json"
state_file="$SAFE_RUN_CONFIG_DIR/follow-state.json"
original_stamp=$(jq -r '.exported_at' "$export_file")
original_epoch=$(date -d "$original_stamp" +%s)
newer_stamp=$(date -u -d "@$((original_epoch + 60))" +%Y-%m-%dT%H:%M:%SZ)
older_stamp=$(date -u -d "@$((original_epoch - 60))" +%Y-%m-%dT%H:%M:%SZ)
rm -f "$SAFE_RUN_CONFIG_DIR/host-allow.json.lock"
expect_rc 0 "$SAFE_RUN" host-allow follow --dry-run --from "$tmp/incoming"
[[ ! -e "$state_file" && ! -e "$SAFE_RUN_CONFIG_DIR/host-allow.json.lock" ]] || fail 'dry-run created generation or lock state'
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
jq -e --arg stamp "$original_stamp" '.origins.rainbow.accepted == $stamp' "$state_file" >/dev/null || fail 'generation not recorded'
cp "$state_file" "$tmp/state-before.json"
"$SAFE_RUN" host-allow remove fresh-pkg > "$tmp/output" 2>&1
cmp "$tmp/state-before.json" "$state_file" || fail 'local revocation changed the signed generation ledger'
cp "$SAFE_RUN_CONFIG_DIR/host-allow.json" "$tmp/local-before.json"
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
cmp "$tmp/local-before.json" "$SAFE_RUN_CONFIG_DIR/host-allow.json" || fail 'equal generation re-added a removed grant'
[[ $(wc -l < "$tmp/output") == 1 ]] || fail 'equal generation should print one info line'
jq --arg stamp "$older_stamp" '.exported_at = $stamp' "$export_file" > "$tmp/incoming/host-allow.rainbow.json"
sign_document "$fingerprint" "$tmp/incoming/host-allow.rainbow.json"
expect_follow_failure
cmp "$tmp/state-before.json" "$state_file" || fail 'older replay changed high-water mark'
pass 'equal and older signed generations cannot re-add a removed grant via --from'

# Equivalent timestamp spellings must share the applied-identity ledger.
equivalent_stamp=$(date -u -d "@$original_epoch" +%Y-%m-%dT%H:%M:%SZ)
# The same instant spelled differently is the same generation; its bytes
# differ from the accepted statement, so it is a collision (#173 review r2).
jq --arg stamp "$equivalent_stamp" '.exported_at = $stamp' "$export_file" > "$tmp/incoming/host-allow.rainbow.json"
sign_document "$fingerprint" "$tmp/incoming/host-allow.rainbow.json"
expect_rc 1 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
grep -q 'different signed statement for the already-accepted generation' "$tmp/output" || fail 'the equivalent-instant statement was not treated as the same generation'
cmp "$tmp/local-before.json" "$SAFE_RUN_CONFIG_DIR/host-allow.json" || fail 'timezone-equivalent generation re-added removed grant'
pass 'freshness compares timestamp instants rather than timezone strings'

jq --arg stamp "$newer_stamp" '.exported_at = $stamp' "$export_file" > "$tmp/incoming/host-allow.rainbow.json"
sign_document "$fingerprint" "$tmp/incoming/host-allow.rainbow.json"
expect_rc 0 "$SAFE_RUN" host-allow follow --dry-run --from "$tmp/incoming"
grep -q 'would-add fresh-pkg' "$tmp/output" || fail 'newer preview did not plan addition'
cmp "$tmp/state-before.json" "$state_file" || fail 'dry-run advanced high-water mark'
cmp "$tmp/local-before.json" "$SAFE_RUN_CONFIG_DIR/host-allow.json" || fail 'newer dry-run changed trust store'
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
jq -e --arg stamp "$newer_stamp" '.origins.rainbow.accepted == $stamp' "$state_file" >/dev/null || fail 'newer generation did not advance state'
jq -e '.packages | has("fresh-pkg")' "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null || fail 'newer signed statement did not apply'
pass 'newer generation applies and advances state; dry-run leaves existing state byte-identical'

# Keep another origin's mark when updating this one, and fail closed on bad state.
jq '.origins.tuxedo = {accepted:"2026-01-01T00:00:00Z",applied:[]}' "$state_file" > "$tmp/state-next.json"
cp "$tmp/state-next.json" "$state_file"
next_stamp=$(date -u -d "@$((original_epoch + 120))" +%Y-%m-%dT%H:%M:%SZ)
jq --arg stamp "$next_stamp" '.exported_at = $stamp' "$export_file" > "$tmp/incoming/host-allow.rainbow.json"
sign_document "$fingerprint" "$tmp/incoming/host-allow.rainbow.json"
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
jq -e --arg stamp "$next_stamp" '.origins.rainbow.accepted == $stamp and .origins.tuxedo.accepted == "2026-01-01T00:00:00Z"' "$state_file" >/dev/null || fail 'state lost another origin'
cp "$state_file" "$tmp/state-before.json"
cp "$SAFE_RUN_CONFIG_DIR/host-allow.json" "$tmp/local-before.json"
printf '{"origins":{"rainbow":{"accepted":"tomorrow","applied":[]}}}\n' > "$state_file"
expect_follow_failure
grep -q 'malformed timestamp' "$tmp/output" || fail 'invalid state timestamp not surfaced'
printf '{"origins":false}\n' > "$state_file"
expect_follow_failure
grep -q 'malformed follow-state' "$tmp/output" || fail 'invalid state envelope not surfaced'
cp "$tmp/state-before.json" "$state_file"
jq '.exported_at="2026-02-30T00:00:00Z"' "$export_file" > "$tmp/incoming/host-allow.rainbow.json"
sign_document "$fingerprint" "$tmp/incoming/host-allow.rainbow.json"
expect_follow_failure
cmp "$tmp/state-before.json" "$state_file" || fail 'invalid export timestamp changed state'
pass 'per-origin state is preserved and malformed state/export timestamps fail closed'

# Partial validation failures leave only the successful identities consumed;
# later retries must not replay those additions after operator removal.
reset_incoming
jq --arg stamp "$next_stamp" '.exported_at=$stamp | .packages["bad-pkg"]={version:"latest",reason:"bad sibling"}' "$export_file" > "$tmp/incoming/host-allow.rainbow.json"
sign_document "$fingerprint" "$tmp/incoming/host-allow.rainbow.json"
expect_rc 1 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
[[ -s "$state_file" ]] || fail 'partially accepted generation not consumed'
"$SAFE_RUN" host-allow remove fresh-pkg > "$tmp/output" 2>&1
cp "$SAFE_RUN_CONFIG_DIR/host-allow.json" "$tmp/local-before.json"
expect_follow_failure
grep -q 'not an exact pinned' "$tmp/output" || fail 'unapplied invalid entry was not retried'
jq -e '.origins.rainbow.applied == ["fresh-pkg@1.2.3"]' "$state_file" >/dev/null || fail 'ledger did not isolate successful entry'
pass 'partial entry failures cannot leave successful grants replayable after removal'

# Removal must wait for the shared writer lock, not race its read/modify/write.
# Lock readiness and process completion are explicit markers, not elapsed-time claims.
cp "$tmp/export-before.json" "$SAFE_RUN_CONFIG_DIR/host-allow.json"
(
  flock -x 9
  touch "$tmp/lock-ready"
  while [[ ! -e "$tmp/release-lock" ]]; do sleep 0.02; done
) 9>"$SAFE_RUN_CONFIG_DIR/host-allow.json.lock" &
locker_pid=$!
for ((attempt=0; attempt<100; attempt++)); do
  [[ -e "$tmp/lock-ready" ]] && break
  sleep 0.02
done
[[ -e "$tmp/lock-ready" ]] || fail 'lock holder did not become ready'
(
  "$SAFE_RUN" host-allow remove fresh-pkg > "$tmp/remove-output" 2>&1
  touch "$tmp/remove-completed"
) &
remove_pid=$!
sleep 0.2
blocked=1
[[ ! -e "$tmp/remove-completed" ]] || blocked=0
jq -e '.packages | has("fresh-pkg")' "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null || blocked=0
touch "$tmp/release-lock"
wait "$locker_pid"
locker_pid=""
wait "$remove_pid"
remove_pid=""
[[ "$blocked" == 1 ]] || fail 'remove completed while the host-allow writer lock was held'
jq -e '.packages | has("fresh-pkg") | not' "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null || fail 'remove failed after lock release'
pass 'remove blocks under the shared writer lock and succeeds after release'

# A registry outage must leave identities retryable in the same generation.
reset_incoming
cp "$export_file" "$tmp/incoming/host-allow.rainbow.json"
sign_document "$fingerprint" "$tmp/incoming/host-allow.rainbow.json"
expect_rc 1 env TEST_REGISTRY_OUTAGE=1 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
jq -e '.origins.rainbow.applied == []' "$state_file" >/dev/null || fail 'outage consumed unapplied grants'
expect_rc 1 env TEST_WRONG_PACKAGE=1 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
jq -e '.origins.rainbow.applied == []' "$state_file" >/dev/null || fail 'wrong registry identity consumed the grant'
jq -e '.packages | has("fresh-pkg") | not' "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null || fail 'wrong registry identity wrote the grant'
pass 'a matching version and hash under the wrong package name leave the signed grant retryable'
cp "$state_file" "$tmp/outage-state.json"
expect_rc 0 "$SAFE_RUN" host-allow follow --dry-run --from "$tmp/incoming"
cmp "$tmp/outage-state.json" "$state_file" || fail 'retry preview mutated ledger'
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
jq -e '.packages["fresh-pkg"].version == "1.2.3"' "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null || fail 'outage retry did not apply grant'
jq -e '.origins.rainbow.applied == ["fresh-pkg@1.2.3"]' "$state_file" >/dev/null || fail 'successful retry not recorded'
pass 'outage then recovery applies the unchanged signed generation on retry'
for ((repeat=0; repeat<3; repeat++)); do
  expect_rc 0 env TEST_REGISTRY_OUTAGE=1 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
  [[ $(wc -l < "$tmp/output") == 1 ]] || fail 'steady state prints more than one info line'
  grep -q 'already at the current generation' "$tmp/output" || fail 'missing quiet steady-state info'
  if grep -qE 'WARN|operator override|host-allow import' "$tmp/output"; then fail 'steady state suggests an override'; fi
done
pass 'three unchanged runs return zero with one quiet info line and no registry dependency'

# A reported trust-store publication failure must also leave that identity
# retryable. Mount the store over itself so only its rename fails.
reset_incoming
jq '.packages["fresh-pkg"].version = "2.0.0"' "$export_file" > "$tmp/incoming/host-allow.rainbow.json"
sign_document "$fingerprint" "$tmp/incoming/host-allow.rainbow.json"
printf '{"packages":{"fresh-pkg":{"version":"1.2.3","sha":"sha512-FRESH","ecosystem":"npm","added":"2026-06-01","reason":"local operator pin"}}}\n' > "$SAFE_RUN_CONFIG_DIR/host-allow.json"
cp "$SAFE_RUN_CONFIG_DIR/host-allow.json" "$tmp/local-before.json"
rm -f "$tmp/data/audit.log"
expect_rc 1 env TEST_FAIL_HOST_STORE=1 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
jq -e '.origins.rainbow.applied == []' "$state_file" >/dev/null || fail 'failed store publication consumed identity'
cmp "$tmp/local-before.json" "$SAFE_RUN_CONFIG_DIR/host-allow.json" || fail 'failed store publication changed local grant'
if [[ -e "$tmp/data/audit.log" ]] && grep -q 'REPLACED' "$tmp/data/audit.log"; then fail 'failed store publication wrote replacement audit'; fi
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
jq -e '.packages["fresh-pkg"].version == "2.0.0"' "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null || fail 'store-failure retry did not replace local pin'
jq -e '.origins.rainbow.applied == ["fresh-pkg@2.0.0"]' "$state_file" >/dev/null || fail 'store-failure retry did not complete'
pass 'explicit local publication failure rolls back only the failed identity for retry'

# Registry validation must not hold the store lock. Explicit readiness markers
# keep the proof independent of the registry stub's sleep duration.
reset_incoming
jq '.packages["a-kept"]={version:"5.0.0",reason:"local grant",ecosystem:"npm"}' "$export_file" > "$tmp/incoming/host-allow.rainbow.json"
sign_document "$fingerprint" "$tmp/incoming/host-allow.rainbow.json"
printf '{"packages":{"a-kept":{"version":"5.0.0","reason":"local grant","ecosystem":"npm"}}}\n' > "$SAFE_RUN_CONFIG_DIR/host-allow.json"
mkdir "$tmp/registry-control"
env TEST_REGISTRY_CONTROL="$tmp/registry-control" "$SAFE_RUN" host-allow follow --from "$tmp/incoming" > "$tmp/slow-follow.log" 2>&1 &
follow_pid=$!
for ((attempt=0; attempt<250; attempt++)); do
  [[ -e "$tmp/registry-control/started" ]] && break
  sleep 0.02
done
[[ -e "$tmp/registry-control/started" ]] || fail 'registry stub did not start'
remove_rc=0
timeout 2 "$SAFE_RUN" host-allow remove a-kept > "$tmp/remove-output" 2>&1 || remove_rc=$?
[[ "$remove_rc" == 0 ]] || fail 'remove blocked behind registry I/O'
[[ ! -e "$tmp/registry-control/release" ]] || fail 'registry released before remove proof'
jq -e '.packages | has("a-kept") | not' "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null || fail 'remove failed during registry I/O'
touch "$tmp/registry-control/release"
wait "$follow_pid"
follow_pid=""
jq -e '.packages | has("fresh-pkg") and (has("a-kept") | not)' "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null || fail 'follow lost concurrent removal'
pass 'remove completes while registry is stalled; follow preserves its removal on commit'

# Bound actual contention too: use the production timeout, not a test bypass.
exec {held_lock}>"$SAFE_RUN_CONFIG_DIR/host-allow.json.lock"
flock -x "$held_lock"
expect_rc 1 timeout 13 "$SAFE_RUN" host-allow remove fresh-pkg
grep -q 'another writer is running (lock timeout after 10s)' "$tmp/output" || fail 'lock timeout lacks clear recovery message'
flock -u "$held_lock"
exec {held_lock}>&-
pass 'store-lock contention times out with a writer-busy recovery hint'

# Sign with the healthy primary, then let an unrelated subkey expire. GPG
# emits KEYEXPIRED even though this signature remains GOODSIG/VALIDSIG.
reset_incoming
gpg --no-options --batch --pinentry-mode loopback --passphrase '' \
  --quick-add-key "$fingerprint" ed25519 sign seconds=3 > "$tmp/keygen.log" 2>&1 || fail 'rotating subkey generation failed'
rotating_subkey=$(gpg --no-options --batch --with-colons --list-keys "$fingerprint" 2>/dev/null | awk -F: '$1 == "sub" {want=1; next} want && $1 == "fpr" {last=$10; want=0} END {print last}')
cp "$export_file" "$tmp/incoming/host-allow.rainbow.json"
sign_document "$fingerprint!" "$tmp/incoming/host-allow.rainbow.json"
cp "$export_file" "$tmp/expired-subkey.json"
sign_document "$rotating_subkey!" "$tmp/expired-subkey.json"
for ((attempt=0; attempt<100; attempt++)); do
  validity=$(gpg --no-options --batch --with-colons --list-keys "$fingerprint" 2>/dev/null | awk -F: -v f="$rotating_subkey" '$1 == "sub" {v=$2} $1 == "fpr" && $10 == f {print v}')
  [[ "$validity" == e ]] && break
  sleep 0.1
done
[[ "$validity" == e ]] || fail 'unrelated subkey did not expire'
gpg --no-options --batch --status-fd 1 --verify "$tmp/incoming/host-allow.rainbow.json.asc" "$tmp/incoming/host-allow.rainbow.json" > "$tmp/unrelated-status" 2>/dev/null || fail 'healthy primary signature no longer verifies'
grep -q '^\[GNUPG:\] KEYEXPIRED ' "$tmp/unrelated-status" || fail 'fixture did not exercise KEYEXPIRED'
grep -q '^\[GNUPG:\] GOODSIG ' "$tmp/unrelated-status" || fail 'fixture lacks GOODSIG'
"$SAFE_RUN" host-allow remove fresh-pkg > "$tmp/output" 2>&1
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$tmp/incoming"
jq -e '.packages | has("fresh-pkg")' "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null || fail 'unrelated expired subkey blocked primary signature'
pass 'healthy primary signature applies despite an unrelated expired subkey'

# The unrelated key-level warning is harmless; a signature actually made by
# that expired subkey must still be refused with unchanged store and ledger.
cp "$SAFE_RUN_CONFIG_DIR/host-allow.json" "$tmp/local-before.json"
cp "$state_file" "$tmp/subkey-state.json"
cp "$tmp/expired-subkey.json.asc" "$tmp/incoming/host-allow.rainbow.json.asc"
expect_follow_failure
cmp "$tmp/subkey-state.json" "$state_file" || fail 'expired signing subkey changed ledger'
pass 'expired signing subkey is still refused although its primary remains healthy'

# Expire a real short-lived key after signing and pinning it while still live.
reset_incoming
gpg --no-options --batch --pinentry-mode loopback --passphrase '' \
  --quick-generate-key 'Safe fixture expiring <expiring@example.invalid>' ed25519 sign seconds=8 > "$tmp/keygen.log" 2>&1 || fail 'expiring fixture key generation failed'
expiring_fingerprint=$(gpg --no-options --batch --with-colons --list-keys 'expiring@example.invalid' 2>/dev/null | awk -F: '$1 == "fpr" {print $10; exit}')
cp "$export_file" "$tmp/incoming/host-allow.rainbow.json"
sign_document "$expiring_fingerprint" "$tmp/incoming/host-allow.rainbow.json"
pty_run "$SAFE_RUN" host-allow follow-signer add "$expiring_fingerprint" > "$tmp/output" 2>&1 || fail 'live expiring signer pin failed'
for ((attempt=0; attempt<100; attempt++)); do
  validity=$(gpg --no-options --batch --with-colons --list-keys "$expiring_fingerprint" 2>/dev/null | awk -F: '$1 == "pub" {print $2; exit}')
  [[ "$validity" == e ]] && break
  sleep 0.1
done
[[ "$validity" == e ]] || fail 'fixture key did not expire within bounded wait'
cp "$SAFE_RUN_CONFIG_DIR/host-allow.json" "$tmp/local-before.json"
expect_follow_failure
grep -q '1 signature skips' "$tmp/output" || fail 'expired key not counted as signature failure'
[[ ! -e "$state_file" ]] || fail 'expired signature advanced generation state'
pass 'expired pinned primary cannot authorize a previously signed grant'

# Import the key's real revocation certificate into the ambient follower ring.
reset_incoming
cp "$export_file" "$tmp/incoming/host-allow.rainbow.json"
sign_document "$fingerprint" "$tmp/incoming/host-allow.rainbow.json"
sed 's/^://' "$GNUPGHOME/openpgp-revocs.d/$fingerprint.rev" > "$tmp/revoke.asc"
gpg --no-options --batch --import "$tmp/revoke.asc" > "$tmp/revoke.log" 2>&1 || fail 'fixture revocation import failed'
validity=$(gpg --no-options --batch --with-colons --list-keys "$fingerprint" 2>/dev/null | awk -F: '$1 == "pub" {print $2; exit}')
[[ "$validity" == r ]] || fail 'fixture key not revoked'
expect_follow_failure
grep -q '1 signature skips' "$tmp/output" || fail 'revoked key not counted as signature failure'
[[ ! -e "$state_file" ]] || fail 'revoked signature advanced generation state'
pass 'revoked pinned primary cannot authorize a previously signed grant'
cp "$SAFE_RUN_CONFIG_DIR/config.json" "$tmp/config-before.json"
if pty_run "$SAFE_RUN" host-allow follow-signer add "$fingerprint" > "$tmp/output" 2>&1; then fail 'revoked signer admitted'; fi
grep -q 'revoked or expired' "$tmp/output" || fail 'dead-key admission refusal not legible'
cmp "$tmp/config-before.json" "$SAFE_RUN_CONFIG_DIR/config.json" || fail 'revoked signer admission changed config'
if pty_run "$SAFE_RUN" host-allow follow-signer add "$expiring_fingerprint" > "$tmp/output" 2>&1; then fail 'expired signer admitted'; fi
cmp "$tmp/config-before.json" "$SAFE_RUN_CONFIG_DIR/config.json" || fail 'expired signer admission changed config'
pass 'follow-signer add refuses revoked and expired primary keys at a real TTY'

# Independently exercise the verification-status belt, including expired
# signatures and adverse subkeys even when a primary itself is still usable.
SAFE_TEST_RUN="$tmp/layout.front/safe-run" STATUS_FIXTURE_DIR="$tmp" SAFE_RUN_NO_INIT=1 bash -c '
  set -euo pipefail
  set -- version
  source "$SAFE_TEST_RUN" >/dev/null
  printf -v fp "%040X" 10
  pins="[\"$fp\"]"
  printf "[GNUPG:] VALIDSIG %s\n" "$fp" > "$STATUS_FIXTURE_DIR/status"
  if follow_verified_primary "$STATUS_FIXTURE_DIR" "$pins" result; then exit 1; fi
  for adverse in REVKEYSIG EXPKEYSIG EXPSIG; do
    printf "[GNUPG:] GOODSIG fixture\n[GNUPG:] %s fixture\n[GNUPG:] VALIDSIG %s\n" "$adverse" "$fp" > "$STATUS_FIXTURE_DIR/status"
    if follow_verified_primary "$STATUS_FIXTURE_DIR" "$pins" result; then exit 1; fi
  done
  for harmless in KEYEXPIRED KEYREVOKED; do
    printf "[GNUPG:] GOODSIG fixture\n[GNUPG:] %s fixture\n[GNUPG:] VALIDSIG %s\n" "$harmless" "$fp" > "$STATUS_FIXTURE_DIR/status"
    follow_verified_primary "$STATUS_FIXTURE_DIR" "$pins" result || exit 1
    [[ $result == "$fp" ]] || exit 1
  done
' safe-run || fail 'verification-status belt accepted adverse status or rejected good-only status'
pass 'verification status rejects adverse signature tokens but accepts key-level tokens with GOODSIG'

# A trust change on an origin republishes its signed export in the same
# gesture (operator ruling 2026-10-05). The host is an origin when its own
# signed export already exists; follow.auto_export=false opts out.
rm -f -- "$GNUPGHOME/gpg.conf"
printf '#!/usr/bin/env bash\nprintf "rainbow\\n"\n' > "$tmp/bin/hostname"
chmod +x "$tmp/bin/hostname"
gpg --no-options --batch --pinentry-mode loopback --passphrase '' \
  --quick-generate-key 'Safe auto-export origin <auto@example.invalid>' ed25519 sign 0 > "$tmp/keygen.log" 2>&1 || fail 'auto-export key generation failed'
auto_fingerprint=$(gpg --no-options --batch --with-colons --list-keys 'auto@example.invalid' 2>/dev/null | awk -F: '$1 == "fpr" {print $10; exit}')
seed_auto_export() {
  printf '%s\n' "$1" > "$SAFE_RUN_CONFIG_DIR/config.json"
  printf '{"packages":{"fresh-pkg":{"version":"1.2.3","sha":"sha512-FRESH","ecosystem":"npm","added":"2026-07-01","reason":"origin grant"},"gone-pkg":{"version":"9.9.9","sha":"sha512-GONE","ecosystem":"npm","added":"2026-07-01","reason":"to remove"}}}\n' > "$SAFE_RUN_CONFIG_DIR/host-allow.json"
  rm -f -- "$export_file" "$export_file.asc"
  pty_run "$SAFE_RUN" host-allow export --sign > "$tmp/output" 2>&1 || { cat "$tmp/output" >&2; fail "auto-export seed export failed"; }
  jq -e '.packages | has("gone-pkg")' "$export_file" >/dev/null || fail 'auto-export seed lacks gone-pkg'
  cp "$export_file" "$tmp/export-before-auto.json"
}
signing_config=$(printf '{"follow":{"signing_key":"%s"}}' "$auto_fingerprint")

seed_auto_export "$signing_config"
# The existing operator fixture keeps terminal stdin while stdout is captured.
pty_run /usr/bin/bash -c 'exec "$@" >"$0"' "$tmp/captured" "$SAFE_RUN" host-allow remove gone-pkg > "$tmp/output" 2>&1 || fail 'TTY remove on origin failed'
[[ -f "$tmp/captured" && ! -s "$tmp/captured" ]] || fail 'refresh leaked output into captured stdout'
grep -q 'republishing the signed export' "$tmp/output" || fail 'origin trust change did not announce the re-export'
jq -e '(.packages | has("gone-pkg") | not) and .packages["fresh-pkg"].version == "1.2.3"' "$export_file" >/dev/null || fail 'origin export not refreshed after the trust change'
gpg --no-options --batch --verify "$export_file.asc" "$export_file" > "$tmp/verify.log" 2>&1 || fail 'auto-export signature does not verify'
pass 'a trust change on an origin republishes the signed export in the same gesture'

seed_auto_export "$signing_config"
expect_rc 0 "$SAFE_RUN" host-allow remove gone-pkg
grep -q 'signed export .* was not refreshed (no operator terminal)' "$tmp/output" || fail 'non-TTY trust change did not warn about the stale export'
grep -q 'safe run host-allow export --sign' "$tmp/output" || fail 'non-TTY warning lacks the recovery command'
cmp "$tmp/export-before-auto.json" "$export_file" || fail 'non-TTY trust change rewrote the export'
jq -e '.packages | has("gone-pkg") | not' "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null || fail 'non-TTY remove did not apply locally'
pass 'without a terminal the trust change applies and warns that the export is stale'

seed_auto_export "$(jq -c '.follow.auto_export = false' <<<"$signing_config")"
pty_run "$SAFE_RUN" host-allow remove gone-pkg > "$tmp/output" 2>&1 || fail 'opt-out remove failed'
cmp "$tmp/export-before-auto.json" "$export_file" || fail 'follow.auto_export=false still re-exported'
if grep -q 'republishing the signed export' "$tmp/output"; then fail 'opt-out still announced a re-export'; fi
pass 'follow.auto_export=false keeps the export manual'

seed_auto_export "$signing_config"
printf '%s\n' "$(jq -c '.follow.signing_key = "0000000000000000000000000000000000000000"' <<<"$signing_config")" > "$SAFE_RUN_CONFIG_DIR/config.json"
pty_run "$SAFE_RUN" host-allow remove gone-pkg > "$tmp/output" 2>&1 || fail 'a failed re-export failed the trust change'
grep -q 'signed export was not refreshed' "$tmp/output" || fail 'failed re-export did not warn'
cmp "$tmp/export-before-auto.json" "$export_file" || fail 'failed re-export replaced the published export'
jq -e '.packages | has("gone-pkg") | not' "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null || fail 'failed re-export rolled back the trust change'
pass 'a failed re-export warns and keeps both the trust change and the previous export'

seed_auto_export "$signing_config"
rm -f -- "$export_file" "$export_file.asc"
pty_run "$SAFE_RUN" host-allow remove gone-pkg > "$tmp/output" 2>&1 || fail 'non-origin remove failed'
[[ ! -e "$export_file" ]] || fail 'a non-origin host started publishing an export'
pass 'a host without its own signed export never starts publishing one'

seed_auto_export "$signing_config"
export_gen_before=$(jq -r '.exported_at' "$export_file")
sleep 1
printf 'y\n' | pty_run "$tmp/signed-update" host-allow update fresh-pkg@1.2.3 > "$tmp/output" 2>&1 || { cat "$tmp/output" >&2; fail 'TTY update on origin failed'; }
grep -q 'republishing the signed export' "$tmp/output" || fail 'update on an origin did not republish'
[[ "$(jq -r '.exported_at' "$export_file")" != "$export_gen_before" ]] || fail 'update did not reach the republished export'
jq -e '.packages["fresh-pkg"] | has("reason") | not' "$export_file" >/dev/null || fail 'republished export still carries a reason'
gpg --no-options --batch --verify "$export_file.asc" "$export_file" > "$tmp/verify.log" 2>&1 || fail 'update re-export signature does not verify'
pass 'host-allow update on an origin republishes the signed export'

# A publication failure after signing must reach the wrapper's warning, never
# a "signed export" success line (review R1, 2026-10-05).
seed_auto_export "$signing_config"
# Both publishers must reject a directory at the detached signature path.
rm -- "$export_file.asc"
mkdir -- "$export_file.asc"
pty_run "$SAFE_RUN" host-allow remove gone-pkg > "$tmp/output" 2>&1 || fail 'a failed publication failed the trust change'
grep -q 'could not publish' "$tmp/output" || fail 'failure did not reach publication'
cmp "$export_file" "$tmp/export-before-auto.json" || fail 'previous document replaced'
rmdir -- "$export_file.asc" || fail 'signature was moved inside the directory'
grep -q 'signed export was not refreshed' "$tmp/output" || fail 'publication failure did not reach the recovery warning'
if grep -q 'signed export: ' "$tmp/output"; then fail 'publication failure still reported a signed export'; fi
jq -e '.packages | has("gone-pkg") | not' "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null || fail 'publication failure rolled back the trust change'
pass 'a publication failure after signing warns instead of reporting success'
# ---- Ticket 1711: closure confirmations ride the signed statement as their own member -------------------------------------------------------------
# An origin that answered the project lane's prompt for an unnamed dependency holds a record in install-known.json (.closure_confirmed). The
# signed statement carries it as `closure_allowances`, and only that: never as an install allowance. A follower on this release keeps the entries
# per origin in its ledger, bound to the signer, rewritten at each verified statement, and never re-exports them.
printf '#!/usr/bin/env bash\nprintf "rainbow\\n"\n' > "$tmp/bin/hostname"
chmod +x "$tmp/bin/hostname"
cl_fp="$auto_fingerprint"   # a signing key the earlier cases left usable
cl_origin_dir="$tmp/cl-origin"; cl_in="$tmp/cl-in"; mkdir -p "$cl_origin_dir" "$cl_in"
cl_entry() { # <name> <version> <advisories json> <wait json> [<jq filter>]: one record as record-installed writes it
  jq -cn --arg n "$1" --arg v "$2" --argjson a "$3" --argjson w "$4" '{ecosystem: "npm", name: $n, version: $v, source: "implicit-default", advisories: $a, wait: $w, first_allowed: "2026-12-01T00:00:00+00:00", last_used: "2026-12-01"}' | jq -c "${5:-.}"
}
cl_store() { # <closure_confirmed json>: the origin's install-known.json
  jq -n --argjson c "$1" '{packages: {}, closure_confirmed: $c}' > "$SAFE_RUN_CONFIG_DIR/install-known.json"
}
cl_config() { # <project_lane json>: the origin's configuration
  printf '{"install":{"project_lane":%s},"follow":{"signing_key":"%s"}}\n' "$1" "$cl_fp" > "$SAFE_RUN_CONFIG_DIR/config.json"
}
printf '{"packages":{}}\n' > "$SAFE_RUN_CONFIG_DIR/host-allow.json"
rm -f -- "$export_file" "$export_file.asc" "$SAFE_RUN_CONFIG_DIR/follow-state.json"
cl_valid="$(jq -cn --argjson a "$(cl_entry dep 1.2.3 '["GHSA-aaaa-0001"]' false)" --argjson b "$(cl_entry young 1.0.0 '[]' true)" --argjson c "$(cl_entry @scope/pkg 2.0.0 '["GHSA-bbbb-0001","GHSA-bbbb-0002"]' true)" \
  '{"npm:dep@1.2.3": $a, "npm:young@1.0.0": $b, "npm:@scope/pkg@2.0.0": $c}')"
# entries the follower would refuse: each is skipped on the origin with a line that names its key, and the rest is exported
cl_bad="$(jq -cn \
  --argjson mismatch "$(cl_entry other 1.0.0 '["GHSA-cccc-0001"]' false)" \
  --argjson custom "$(cl_entry custom 1.0.0 '["GHSA-cccc-0001"]' false '.source = "explicit:https://example.invalid"')" \
  --argjson range "$(cl_entry ranged 1.x '["GHSA-cccc-0001"]' false)" \
  --argjson mal "$(cl_entry mal 1.0.0 '["MAL-2026-1"]' false)" \
  --argjson wstr "$(cl_entry wstr 1.0.0 '["GHSA-cccc-0001"]' false '.wait = "true"')" \
  --argjson empty "$(cl_entry empty 1.0.0 '[]' false)" \
  --argjson py "$(cl_entry pyp 1.0.0 '["GHSA-cccc-0001"]' false '.ecosystem = "python"')" \
  --argjson many "$(cl_entry many 1.0.0 "$(jq -cn '[range(65) | "GHSA-\(.)"]')" false)" \
  --argjson dupid "$(cl_entry dupid 1.0.0 '["GHSA-cccc-0001","GHSA-cccc-0001"]' false)" \
  --argjson nl "$(cl_entry nlid 1.0.0 '["GHSA-cccc-0001\n"]' false)" \
  --argjson notobj '"text"' \
  --argjson loose "$(cl_entry loose 1.0.0 '["GHSA-cccc-0001"]' false 'del(.source, .first_allowed, .last_used)')" \
  --argjson extra "$(cl_entry extra 1.0.0 '["GHSA-cccc-0001"]' false '. + {reason: "x"}')" \
  --argjson nolast "$(cl_entry nolast 1.0.0 '["GHSA-cccc-0001"]' false 'del(.last_used)')" \
  --argjson redact "$(cl_entry 'a?token=Zq7fakeSECRET0value9' 1.0.0 '["GHSA-cccc-0001"]' false '.advisories = "x"')" \
  --argjson secret "$(cl_entry other 1.0.0 '["GHSA-cccc-0001"]' false)" \
  --argjson nodate "$(cl_entry nodate 1.0.0 '["GHSA-cccc-0001"]' false '.first_allowed = "9999-99-99T99:99:99+99:99" | .last_used = "9999-99-99"')" \
  --argjson noday "$(cl_entry noday 1.0.0 '["GHSA-cccc-0001"]' false '.first_allowed = "2027-02-29T10:00:00+01:00"')" \
  --argjson nolastday "$(cl_entry nolastday 1.0.0 '["GHSA-cccc-0001"]' false '.last_used = "2026-11-31"')" \
  --argjson unsorted "$(cl_entry unsorted 1.0.0 '["GHSA-cccc-0002","GHSA-cccc-0001"]' false)" \
  '{"Authorization: Bearer DEMO123456789": $secret, "npm:loose@1.0.0": $loose, "npm:extra@1.0.0": $extra, "npm:nolast@1.0.0": $nolast, "npm:a?token=Zq7fakeSECRET0value9@1.0.0": $redact,
    "npm:nodate@1.0.0": $nodate, "npm:noday@1.0.0": $noday, "npm:nolastday@1.0.0": $nolastday, "npm:unsorted@1.0.0": $unsorted,
    "npm:mismatch@9.9.9": $mismatch, "npm:custom@1.0.0": $custom, "npm:ranged@1.x": $range, "npm:mal@1.0.0": $mal, "npm:wstr@1.0.0": $wstr, "npm:empty@1.0.0": $empty, "npm:pyp@1.0.0": $py, "npm:many@1.0.0": $many, "npm:dupid@1.0.0": $dupid, "npm:nlid@1.0.0": $nl, "npm:notobj@1.0.0": $notobj}')"
cl_store "$(jq -cn --argjson v "$cl_valid" --argjson b "$cl_bad" '$v + $b')"
cl_config true
pty_run "$SAFE_RUN" host-allow export --sign > "$tmp/output" 2>&1 || { cat "$tmp/output" >&2; fail 'closure export failed'; }
jq -e '.schema == "safe-host-allow-export/2" and .closure_allowances == [
  {"ecosystem":"npm","name":"@scope/pkg","version":"2.0.0","advisories":["GHSA-bbbb-0001","GHSA-bbbb-0002"],"wait":true,"allowed":"2026-12-01T00:00:00+00:00"},
  {"ecosystem":"npm","name":"dep","version":"1.2.3","advisories":["GHSA-aaaa-0001"],"wait":false,"allowed":"2026-12-01T00:00:00+00:00"},
  {"ecosystem":"npm","name":"young","version":"1.0.0","advisories":[],"wait":true,"allowed":"2026-12-01T00:00:00+00:00"}
] and .install_allowances == []' "$export_file" >/dev/null || fail "closure export: the member differs: $(jq -c '.closure_allowances' "$export_file")"
grep -q '3 closure confirmation(s) (a follower.s project lane uses each for the advisories or the wait answered, nothing else)' "$tmp/output" || fail 'closure export: the sentence lacks the closure confirmations'
[[ "$(grep -c 'WARN export: skipped closure confirmation' "$tmp/output")" == 18 ]] || fail "closure export: expected one line per refused entry with a printable key: $(grep 'WARN export' "$tmp/output")"
for k in 'npm:mismatch@9.9.9' 'npm:custom@1.0.0' 'npm:mal@1.0.0' 'npm:wstr@1.0.0' 'npm:empty@1.0.0' 'npm:pyp@1.0.0' 'npm:many@1.0.0' 'npm:dupid@1.0.0' 'npm:nlid@1.0.0' 'npm:notobj@1.0.0' 'npm:loose@1.0.0' 'npm:extra@1.0.0' 'npm:nolast@1.0.0' 'npm:nodate@1.0.0' 'npm:noday@1.0.0' 'npm:nolastday@1.0.0' 'npm:unsorted@1.0.0'; do
  grep -qF "skipped closure confirmation '$k'" "$tmp/output" || fail "closure export: no line names $k"
done
# F5 (round 2): a record whose dates name no day or no time that exists, or whose advisories are not as `unique` leaves them, is not what
# record-installed writes either (nodate, noday, nolastday, unsorted above): skipped, never signed
# F2: an entry that is not what record-installed writes (no source, no timestamps, a member more, a member fewer) is skipped, whatever a default would make of it
# F4: a key inside the grammar that the redactor cuts prints its redacted form; a key outside the grammar is counted and never printed
grep -qF "skipped closure confirmation 'npm:a?token=***'" "$tmp/output" || fail "closure export: the redacted form of a store key is not what the line holds: $(grep 'a?token' "$tmp/output")"
! grep -q 'Zq7fakeSECRET0value9\|DEMO123456789\|Authorization' "$tmp/output" || fail "closure export: a byte of a secret-shaped store key reached the terminal"
grep -qF 'skipped 2 closure confirmation(s) whose store key is not an npm:<name>@<version> key (not printed;' "$tmp/output" || fail "closure export: the count of the keys not printed: $(grep 'WARN export' "$tmp/output" | tail -n 2)"
gpg --no-options --batch --verify "$export_file.asc" "$export_file" > "$tmp/verify.log" 2>&1 || fail 'closure export: the signature does not verify'
pass 'the signed statement carries the closure confirmations as closure_allowances, one entry per exact artifact, and says so; an entry a follower would refuse is skipped with a line that names its key'
"$SAFE_RUN" host-allow export 2>/dev/null | jq -e '.schema == "safe-host-allow-export/1" and (.closure_allowances | length == 3) and (.install_allowances == [])' >/dev/null || fail 'closure export: the unsigned document'
# the member is the project lane's: with the switch off nothing reads it
cl_config false
pty_run "$SAFE_RUN" host-allow export --sign --out "$tmp/cl-off" > "$tmp/output" 2>&1 || fail 'closure export (switch off) failed'
jq -e '.closure_allowances == []' "$tmp/cl-off/host-allow.rainbow.json" >/dev/null && grep -q ' 0 closure confirmation(s)' "$tmp/output" && ! grep -q 'WARN export' "$tmp/output" || fail 'closure export: with install.project_lane off the member is not empty and silent'
# the lane is the DEFAULT (ticket 1641): the switch off is exactly one object with the boolean false, and nothing else turns the member off. No key, no file, a
# string, a number, null, a file that does not parse and two documents all leave the lane on, so the statement carries the three confirmations; each of the
# gate's readings is held to this one by tests/contract/drift.sh.
for cl_variant in nokey '"false"' 0 null nofile twodocs unparsable; do
  case "$cl_variant" in
    nokey) printf '{"follow":{"signing_key":"%s"}}\n' "$cl_fp" > "$SAFE_RUN_CONFIG_DIR/config.json" ;;
    nofile) rm -f -- "$SAFE_RUN_CONFIG_DIR/config.json" ;;
    twodocs) printf '{"install":{"project_lane":false},"follow":{"signing_key":"%s"}}\n{}\n' "$cl_fp" > "$SAFE_RUN_CONFIG_DIR/config.json" ;;
    unparsable) printf '{"install":{"project_lane":false}' > "$SAFE_RUN_CONFIG_DIR/config.json" ;;
    *) cl_config "$cl_variant" ;;
  esac
  rm -rf -- "$tmp/cl-unset"
  # (a configuration without the signing key has none to sign with: the unsigned document is read instead)
  if [[ "$cl_variant" == nokey || "$cl_variant" == nofile || "$cl_variant" == twodocs || "$cl_variant" == unparsable ]]; then
    "$SAFE_RUN" host-allow export 2>/dev/null | jq -e '.closure_allowances | length == 3' >/dev/null || fail "closure export: with the switch '$cl_variant' (the default) the member does not carry the three confirmations"
  else
    pty_run "$SAFE_RUN" host-allow export --sign --out "$tmp/cl-unset" > "$tmp/output" 2>&1 || fail "closure export (switch '$cl_variant') failed"
    jq -e '.closure_allowances | length == 3' "$tmp/cl-unset/host-allow.rainbow.json" >/dev/null || fail "closure export: with the switch '$cl_variant' (the default) the member does not carry the three confirmations"
  fi
done
pass 'the closure confirmations travel by default: only exactly one object with install.project_lane false turns the member off'
# a member that is not an object stops the export: never an empty set
cl_config true
jq -n '{packages: {}, closure_confirmed: []}' > "$SAFE_RUN_CONFIG_DIR/install-known.json"
rc=0; pty_run "$SAFE_RUN" host-allow export --sign --out "$tmp/cl-malformed" > "$tmp/output" 2>&1 || rc=$?
[[ "$rc" != 0 && ! -e "$tmp/cl-malformed/host-allow.rainbow.json" ]] && grep -q 'closure_confirmed is not an object' "$tmp/output" || fail "closure export: a malformed member did not stop the export: $(cat "$tmp/output")"
pass 'with the lane switch off the member is empty; a malformed .closure_confirmed stops the export'
cp "$export_file" "$cl_in/host-allow.rainbow.json"; cp "$export_file.asc" "$cl_in/host-allow.rainbow.json.asc"
cp "$export_file" "$tmp/cl-base.json"

# the follower: this release keeps the entries per origin, bound to the signer, and says what it did
printf '#!/usr/bin/env bash\nprintf "agent-dev\\n"\n' > "$tmp/bin/hostname"
printf '{"follow":{"signers":["%s"]}}\n' "$cl_fp" > "$SAFE_RUN_CONFIG_DIR/config.json"
printf '{"packages":{},"closure_confirmed":{"npm:local@1.0.0":{"ecosystem":"npm","name":"local","version":"1.0.0","source":"implicit-default","advisories":["GHSA-zzzz-0001"],"wait":false,"first_allowed":"2026-12-01T00:00:00+00:00","last_used":"2026-12-01"}}}\n' > "$SAFE_RUN_CONFIG_DIR/install-known.json"
printf '{"packages":{}}\n' > "$SAFE_RUN_CONFIG_DIR/host-allow.json"
rm -f -- "$SAFE_RUN_CONFIG_DIR/follow-state.json"
cl_want='{"npm:dep@1.2.3":{"advisories":["GHSA-aaaa-0001"],"wait":false},"npm:young@1.0.0":{"advisories":[],"wait":true},"npm:@scope/pkg@2.0.0":{"advisories":["GHSA-bbbb-0001","GHSA-bbbb-0002"],"wait":true}}'
expect_rc 0 "$SAFE_RUN" host-allow follow --dry-run --from "$cl_in"
grep -q 'would-follow-closure-confirmations from rainbow: 3 closure confirmation(s) (0 before; used by the project lane only)' "$tmp/output" || fail "closure follow: the dry-run does not preview the confirmations: $(cat "$tmp/output")"
[[ ! -e "$SAFE_RUN_CONFIG_DIR/follow-state.json" ]] || fail 'closure follow: the dry-run wrote the ledger'
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$cl_in"
grep -q 'followed 3 closure confirmation(s) from rainbow (0 before; used by the project lane only)' "$tmp/output" || fail "closure follow: the line is missing: $(cat "$tmp/output")"
! grep -q 'WARN' "$tmp/output" || fail 'closure follow: a clean statement warned'
jq -e --argjson want "$cl_want" --arg fp "$cl_fp" '.origins.rainbow | (.closure_allowances == $want) and .signer == $fp and .granted == [] and .installed == [] and .applied == []' "$SAFE_RUN_CONFIG_DIR/follow-state.json" >/dev/null || fail "closure follow: the ledger differs: $(jq -c .origins.rainbow "$SAFE_RUN_CONFIG_DIR/follow-state.json")"
jq -e '.packages == {}' "$SAFE_RUN_CONFIG_DIR/host-allow.json" >/dev/null || fail 'closure follow: a closure confirmation became a host-allow pin'
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$cl_in"
grep -q 'already at the current generation' "$tmp/output" && [[ $(wc -l < "$tmp/output") == 1 ]] || fail 'closure follow: the repeat is not a quiet no-op'
pass 'a follower keeps the closure confirmations per origin, bound to the signer, as entries of the ledger and nothing else (no pin, no grant, no install allowance); the dry-run writes nothing'
# the follower's own export never carries what it followed, nor the origin's records as its own
cl_config true
pty_run "$SAFE_RUN" host-allow export --sign --out "$tmp/cl-follower-export" > "$tmp/output" 2>&1 || { cat "$tmp/output" >&2; fail 'follower export failed'; }
jq -e '.closure_allowances == [{"ecosystem":"npm","name":"local","version":"1.0.0","advisories":["GHSA-zzzz-0001"],"wait":false,"allowed":"2026-12-01T00:00:00+00:00"}]' "$tmp/cl-follower-export/host-allow.agent-dev.json" >/dev/null || fail "closure export: a follower's statement carries more than its own records: $(jq -c .closure_allowances "$tmp/cl-follower-export/host-allow.agent-dev.json")"
! grep -q 'dep\|young\|scope' "$tmp/cl-follower-export/host-allow.agent-dev.json" || fail 'closure export: a followed confirmation was re-exported'
printf '{"follow":{"signers":["%s"]}}\n' "$cl_fp" > "$SAFE_RUN_CONFIG_DIR/config.json"
pass 'a follower never re-exports a followed closure confirmation (its statement holds only its own records)'
# a later statement rewrites the origin's entries (an entry absent from it is gone), another origin's are left, a statement without the member withdraws them
cl_n=0
cl_sign() { # <jq filter over the base statement> [<host>]: a newer generation, signed, in $cl_in
  local host="${2:-rainbow}" stamp
  cl_n=$((cl_n + 60))
  stamp="$(date -u -d "$(jq -r '.exported_at' "$tmp/cl-base.json") + $cl_n seconds" +%Y-%m-%dT%H:%M:%SZ)"
  jq --arg stamp "$stamp" --arg host "$host" ".exported_at = \$stamp | .host = \$host | $1" "$tmp/cl-base.json" > "$cl_in/host-allow.$host.json"
  sign_document "$cl_fp" "$cl_in/host-allow.$host.json"
}
cl_sign 'del(.closure_allowances[] | select(.name == "young"))'
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$cl_in"
grep -q 'followed 2 closure confirmation(s) from rainbow (3 before; used by the project lane only)' "$tmp/output" || fail "closure follow: the rewrite line: $(cat "$tmp/output")"
jq -e '.origins.rainbow.closure_allowances | keys == ["npm:@scope/pkg@2.0.0","npm:dep@1.2.3"]' "$SAFE_RUN_CONFIG_DIR/follow-state.json" >/dev/null || fail 'closure follow: an entry absent from the next statement is still in the ledger'
cl_sign '.closure_allowances = [.closure_allowances[] | select(.name == "dep")] | .host = "tuxedo"' tuxedo
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$cl_in"
jq -e '(.origins.rainbow.closure_allowances | length == 2) and (.origins.tuxedo.closure_allowances | keys == ["npm:dep@1.2.3"])' "$SAFE_RUN_CONFIG_DIR/follow-state.json" >/dev/null || fail 'closure follow: another origin changed the first origin entries'
rm -f "$cl_in/host-allow.tuxedo.json" "$cl_in/host-allow.tuxedo.json.asc"
cl_sign 'del(.closure_allowances)'
expect_rc 0 "$SAFE_RUN" host-allow follow --from "$cl_in"
grep -q 'followed 0 closure confirmation(s) from rainbow (2 before; used by the project lane only)' "$tmp/output" || fail "closure follow: a statement without the member did not withdraw: $(cat "$tmp/output")"
jq -e '.origins.rainbow.closure_allowances == {}' "$SAFE_RUN_CONFIG_DIR/follow-state.json" >/dev/null || fail 'closure follow: an older origin left entries'
pass 'each verified statement rewrites its origin entries (an absent entry is withdrawn, an absent member too) and leaves another origin alone'

# an entry the follower refuses grants nothing, warns, and fails the follow; the valid entries of the same statement are kept
cl_refused() { # <label> <jq filter making the statement> <the gid that must be absent> <the line the follow prints>
  cl_sign "$2"
  rc=0; "$SAFE_RUN" host-allow follow --from "$cl_in" > "$tmp/output" 2>&1 </dev/null || rc=$?
  [[ "$rc" == 1 ]] || fail "closure follow ($1): exit $rc, want 1: $(cat "$tmp/output")"
  grep -F -- "$4" "$tmp/output" | grep -q 'WARN follow: ' || fail "closure follow ($1): the line '$4' is missing: $(grep WARN "$tmp/output")"
  grep -q 'operator override:' "$tmp/output" || fail "closure follow ($1): no operator override hint"
  # F4: an entry that failed a check is named by its position, never by its content
  grep 'WARN follow: skipped' "$tmp/output" | grep -Eq 'entr(y|ies) [0-9]+( of [0-9]+|, )' || fail "closure follow ($1): the line does not name the entry by its position: $(grep WARN "$tmp/output")"
  ! grep -Eq 'name=|ecosystem=|version=' "$tmp/output" || fail "closure follow ($1): a member of the entry is printed: $(grep WARN "$tmp/output")"
  jq -e --arg gid "$3" '(.origins.rainbow.closure_allowances | has($gid) | not)' "$SAFE_RUN_CONFIG_DIR/follow-state.json" >/dev/null || fail "closure follow ($1): $3 is in the ledger"
}
bad_entry='{"ecosystem":"npm","name":"bad","version":"1.0.0","advisories":["GHSA-cccc-0001"],"wait":false,"allowed":"2026-12-01T00:00:00+00:00"}'
cl_refused 'extra member' ".closure_allowances += [$bad_entry + {reason: \"x\"}]" 'npm:bad@1.0.0' ': the members are not exactly advisories, allowed, ecosystem, name, version, wait)'
jq -e '.origins.rainbow.closure_allowances | has("npm:dep@1.2.3") and has("npm:young@1.0.0")' "$SAFE_RUN_CONFIG_DIR/follow-state.json" >/dev/null || fail 'closure follow: the valid entries of a statement with a refused one were not kept'
cl_refused 'missing member' ".closure_allowances += [$bad_entry | del(.allowed)]" 'npm:bad@1.0.0' ': the members are not exactly'
cl_refused 'wait as a string' ".closure_allowances += [$bad_entry | .wait = \"true\"]" 'npm:bad@1.0.0' ': wait is not a boolean)'
cl_refused 'a range' ".closure_allowances += [$bad_entry | .version = \"^1.0.0\"]" 'npm:bad@^1.0.0' ': the version is not an exact version)'
cl_refused 'a wildcard' ".closure_allowances += [$bad_entry | .version = \"1.x\"]" 'npm:bad@1.x' ': the version is not an exact version)'
cl_refused 'a newline in the version' ".closure_allowances += [$bad_entry | .version = \"1.0.0\\n\"]" 'npm:bad@1.0.0' 'the version is not an exact version)'
cl_refused 'another ecosystem' ".closure_allowances += [$bad_entry | .ecosystem = \"python\"]" 'npm:bad@1.0.0' ': the ecosystem is not npm)'
cl_refused 'a name with a space' ".closure_allowances += [$bad_entry | .name = \"b ad\"]" 'npm:b ad@1.0.0' 'the name is not a package name)'
cl_refused 'a malware identifier' ".closure_allowances += [$bad_entry | .advisories = [\"MAL-2026-1\"]]" 'npm:bad@1.0.0' 'an advisory identifier is outside the record grammar)'
cl_refused 'a malformed identifier' ".closure_allowances += [$bad_entry | .advisories = [\"GHSA cccc\"]]" 'npm:bad@1.0.0' 'an advisory identifier is outside the record grammar)'
cl_refused 'a newline in an identifier' ".closure_allowances += [$bad_entry | .advisories = [\"GHSA-cccc-0001\\n\"]]" 'npm:bad@1.0.0' 'an advisory identifier is outside the record grammar)'
cl_refused '65 identifiers' ".closure_allowances += [$bad_entry | .advisories = [range(65) | \"GHSA-\\(.)\"]]" 'npm:bad@1.0.0' 'more than 64 advisories)'
cl_refused 'a repeated identifier' ".closure_allowances += [$bad_entry | .advisories = [\"GHSA-cccc-0001\",\"GHSA-cccc-0001\"]]" 'npm:bad@1.0.0' 'an advisory identifier is repeated)'
cl_refused 'an entry that answers nothing' ".closure_allowances += [$bad_entry | .advisories = []]" 'npm:bad@1.0.0' 'the entry answers nothing)'
cl_refused 'advisories not a list' ".closure_allowances += [$bad_entry | .advisories = \"GHSA-cccc-0001\"]" 'npm:bad@1.0.0' 'advisories is not a list)'
cl_refused 'an entry that is not an object' '.closure_allowances += ["npm:bad@1.0.0"]' 'npm:bad@1.0.0' 'the entry is not an object)'
cl_refused 'a timestamp with a space' ".closure_allowances += [$bad_entry | .allowed = \"2026 12\"]" 'npm:bad@1.0.0' 'allowed is not a plain timestamp string)'
# two entries for one artifact: neither grants (an origin writes one record per exact artifact)
cl_refused 'two entries for one artifact' ".closure_allowances += [$bad_entry, $bad_entry | .advisories = [\"GHSA-cccc-0002\"]]" 'npm:bad@1.0.0' 'two or more entries for one artifact; granting nothing)'
cl_refused 'two entries for a stored artifact' '.closure_allowances += [.closure_allowances[] | select(.name == "dep")]' 'npm:dep@1.2.3' 'skipped closure confirmations for one artifact (entries'
# F3 (round 1): the duplicates are read before anything else: a valid entry and a second one for the same artifact that fails another check grant nothing
cl_refused 'a valid entry and a second one with a wait that is a string' ".closure_allowances += [$bad_entry, ($bad_entry | .wait = \"true\")]" 'npm:bad@1.0.0' 'two or more entries for one artifact; granting nothing)'
jq -e '.origins.rainbow.closure_allowances | has("npm:dep@1.2.3")' "$SAFE_RUN_CONFIG_DIR/follow-state.json" >/dev/null || fail 'closure follow (valid+invalid duplicate): the other artifacts of the statement were not kept'
cl_refused 'a valid entry and a second one with a member more' ".closure_allowances += [$bad_entry, ($bad_entry + {reason: \"x\"})]" 'npm:bad@1.0.0' 'two or more entries for one artifact; granting nothing)'
cl_refused 'two entries that differ only by an invalid duplicate of a stored artifact' '.closure_allowances += [(.closure_allowances[] | select(.name == "dep") | .advisories = "GHSA-x")]' 'npm:dep@1.2.3' 'skipped closure confirmations for one artifact (entries'
# F4 (round 1): no byte of a malformed entry reaches the terminal, whatever its members hold (made-up values, not credentials)
cl_refused 'a secret-shaped name' ".closure_allowances += [$bad_entry | .name = \"Authorization: Bearer DEMO123456789\"]" 'npm:bad@1.0.0' ': the name is not a package name)'
! grep -q 'DEMO123456789\|Authorization' "$tmp/output" || fail "closure follow: a byte of a malformed entry reached the terminal: $(grep WARN "$tmp/output")"
cl_refused 'a secret-shaped version and ecosystem' ".closure_allowances += [$bad_entry | .version = \"Zq7fakeSECRET0value9\" | .ecosystem = \"Bearer DEMO123456789\"]" 'npm:bad@1.0.0' ': the ecosystem is not npm)'
! grep -q 'Zq7fakeSECRET0value9\|DEMO123456789' "$tmp/output" || fail "closure follow: a byte of a malformed entry reached the terminal: $(grep WARN "$tmp/output")"
# a member that is not an array grants nothing
cl_sign '.closure_allowances = {"npm:bad@1.0.0": {"advisories": ["GHSA-cccc-0001"], "wait": false}}'
rc=0; "$SAFE_RUN" host-allow follow --from "$cl_in" > "$tmp/output" 2>&1 </dev/null || rc=$?
[[ "$rc" == 1 ]] && grep -qF 'WARN follow: closure_allowances is not an array; ignoring the field' "$tmp/output" && jq -e '.origins.rainbow.closure_allowances == {}' "$SAFE_RUN_CONFIG_DIR/follow-state.json" >/dev/null || fail "closure follow: a member that is not an array: $rc $(cat "$tmp/output")"
# a repeated JSON key (in an entry, and the member itself) is never read as one of its values
cl_repeat() { # <label> <sed expression over the compact statement>
  cl_sign '.'
  jq -c . "$cl_in/host-allow.rainbow.json" | sed "$2" > "$cl_in/host-allow.rainbow.json.new"
  cmp -s "$cl_in/host-allow.rainbow.json" "$cl_in/host-allow.rainbow.json.new" && fail "closure follow ($1): the fixture did not change"
  mv "$cl_in/host-allow.rainbow.json.new" "$cl_in/host-allow.rainbow.json"
  sign_document "$cl_fp" "$cl_in/host-allow.rainbow.json"
  rc=0; "$SAFE_RUN" host-allow follow --from "$cl_in" > "$tmp/output" 2>&1 </dev/null || rc=$?
  [[ "$rc" == 1 ]] && grep -qF 'WARN follow: closure_allowances contains repeated JSON keys; ignoring the field' "$tmp/output" && jq -e '.origins.rainbow.closure_allowances == {}' "$SAFE_RUN_CONFIG_DIR/follow-state.json" >/dev/null || fail "closure follow ($1): $rc $(cat "$tmp/output")"
}
cl_repeat 'a repeated key in an entry' 's/"wait":true,/"wait":true,"wait":false,/'
cl_repeat 'a repeated member' 's/}$/,"closure_allowances":[]}/'
# no checker, no confirmations: the member grants nothing and one line says why (the runner finds the core beside itself)
cl_sign '.'
cl_core="$tmp/layout"   # the suite's own copy of the programs (safe_test_layout above)
[[ -x "$cl_core/safe-core" ]] || fail "closure follow: the layout's core is not where the case looks ($cl_core)"
mv "$cl_core/safe-core" "$cl_core/safe-core.off"
rc=0; "$SAFE_RUN" host-allow follow --from "$cl_in" > "$tmp/output" 2>&1 </dev/null || rc=$?
mv "$cl_core/safe-core.off" "$cl_core/safe-core"
[[ "$rc" == 1 ]] && [[ "$(grep -c 'safe-core is not beside the runner' "$tmp/output")" == 1 ]] && jq -e '.origins.rainbow.closure_allowances == {}' "$SAFE_RUN_CONFIG_DIR/follow-state.json" >/dev/null || fail "closure follow: without the core: $rc $(cat "$tmp/output")"
pass 'a refused closure confirmation grants nothing, warns with its reason, and fails the follow while the valid entries commit; two entries for one artifact grant nothing; a member that is not a list, a repeated key and a missing checker grant nothing'

# ---- Ticket 1711: the followers in the field ignore the member cleanly -----------------------------------------------------------------------------
# A statement of this tree, with a closure_allowances member and an install allowance, is followed by the releases in the field (1.76.0, 1.77.0) as it
# is today: exit 0, no warning, the install allowance kept, nothing granted from the new member. Their programs run only as release_follow.sh plays
# an old one: extracted by `git archive` under this case's scratch, installed by their own installer, every command under `env -i` with HOME a
# directory of the case. 1.76.0 takes its roots from HOME and the environment (the case asserts first that the stores it reads are under the case's
# home and that it writes no roots record); 1.77.0 asks the system for the user's home, so its installer is a COPY whose lookup answers the case's
# home (checked by safe_test_installer_copy) and every root is an argument, and the case reads the record it wrote and fails unless every path in it
# is under the case.
printf '#!/usr/bin/env bash\nprintf "cl-oldfix\\n"\n' > "$tmp/bin/hostname"
printf '{"packages":{}}\n' > "$SAFE_RUN_CONFIG_DIR/host-allow.json"
jq -n --argjson c "$cl_valid" '{packages: {"npm:fresh-tool": {version: "2.0.0", verdict: "GO", reasons: [], evidence: "x", source: "implicit-default", first_allowed: "2026-10-01T00:00:00+00:00", last_used: "2026-10-01", times_used: 1}}, closure_confirmed: $c}' > "$SAFE_RUN_CONFIG_DIR/install-known.json"
cl_config true
rm -rf "$tmp/cl-old-in" && mkdir -p "$tmp/cl-old-in"
pty_run "$SAFE_RUN" host-allow export --sign --out "$tmp/cl-old-in" > "$tmp/output" 2>&1 || { cat "$tmp/output" >&2; fail 'the statement for the released followers was not exported'; }
cl_old_statement="$tmp/cl-old-in/host-allow.cl-oldfix.json"
jq -e '(.closure_allowances | length == 3) and (.install_allowances | length == 1) and .schema == "safe-host-allow-export/2" and .host == "cl-oldfix"' "$cl_old_statement" >/dev/null || fail 'the statement for the released followers lacks its members'
printf '#!/usr/bin/env bash\nprintf "agent-dev\\n"\n' > "$tmp/bin/hostname"
[[ "$(hostname -s)" != cl-oldfix ]] || fail 'the machine is named like the fixture origin'
. "$ROOT/tests/lib/safe-core.sh"
old_follower_case() { # <commit> <version>
  local pin="$1" version="$2" t="$tmp/cl-old-$2" H rc=0 out key path
  if ! git -C "$ROOT" cat-file -e "$pin^{commit}" 2>/dev/null; then
    [[ "${SAFE_TEST_STRICT:-0}" != 1 ]] || fail "$version: the release commit $pin is not in this clone (SAFE_TEST_STRICT=1)"
    pass "$version: skipped, the release commit $pin is not in this clone"; return 0
  fi
  H="$t/home"; rm -rf "$t"; mkdir -p "$H" "$t/tree" "$t/tmp" "$t/in"
  git -C "$ROOT" archive "$pin" | tar -x -C "$t/tree" || fail "$version: git archive failed"
  [[ "$(tr -d '[:space:]' < "$t/tree/VERSION")" == "$version" ]] || fail "$version: $pin is not that release"
  local installer="$t/tree"
  local -a rootargs=()
  if grep -q '^safe_installer_passwd_home()' "$t/tree/install.sh"; then
    safe_test_installer_copy "$t/tree" "$t/installer" "$H" || fail "$version: the passwd-home lookup of the installer copy was not replaced"
    installer="$t/installer"
    rootargs=(--home-dir "$H" --bin-dir "$H/.local/bin" --config-dir "$H/.config/safe" --data-dir "$H/.local/share/safe")
  fi
  # GOFLAGS and the empty .git: as in old_updater_case of release_follow.sh (ticket 2564), v1.76.0 builds with Go's VCS stamp, which asks git about a directory above the scratch tree
  mkdir "$t/.git"
  env -i HOME="$H" PATH=/usr/bin:/bin TMPDIR="$t/tmp" GOCACHE="$t/gocache" GOFLAGS=-buildvcs=false bash "$installer/install.sh" "${rootargs[@]}" --run > "$t/install.log" 2>&1 || fail "$version: the release's own installation failed: $(tail -n 3 "$t/install.log")"
  # first, where it reads and writes: nothing outside the case
  if [[ -e "$H/.local/bin/safe-roots" ]]; then
    while IFS='=' read -r key path; do
      [[ -z "$path" || "$key" == schema ]] && continue
      [[ "$path" == "$t"/* ]] || fail "$version: the roots record names $key=$path, outside the case"
    done < "$H/.local/bin/safe-roots"
  else
    [[ "$version" == 1.76.0 ]] || fail "$version: the installer wrote no roots record"
  fi
  mkdir -p "$H/.config/safe/run"
  [[ "$(cd "$H/.config/safe/run" && pwd -P)" == "$(cd "$t" && pwd -P)"/home/.config/safe/run ]] || fail "$version: the stores it will read are not under the case's home"
  printf '{"follow":{"signers":["%s"]}}\n' "$cl_fp" > "$H/.config/safe/run/config.json"
  ln -sfn "$GNUPGHOME" "$H/.gnupg"
  cp "$cl_old_statement" "$cl_old_statement.asc" "$t/in/"
  [[ "$(env -i HOME="$H" PATH=/usr/bin:/bin "$H/.local/bin/safe" --version | sed -n '1s/^safe //p')" == "$version" ]] || fail "$version: the installed dispatcher is not that release"
  out="$(cd "$t" && env -i HOME="$H" PATH=/usr/bin:/bin TMPDIR="$t/tmp" "$H/.local/bin/safe-run" host-allow follow --from "$t/in" 2>&1)" || rc=$?
  printf '%s\n' "$out" > "$t/follow.out"
  [[ "$rc" == 0 ]] || fail "$version: the released follower exited $rc on a statement with closure_allowances: $out"
  ! grep -q 'WARN' "$t/follow.out" || fail "$version: the released follower warned: $out"
  grep -q 'follow complete: 1 verified, 0 signature skips, 0 freshness skips, 0 files with validation errors or conflicts' "$t/follow.out" || fail "$version: the released follower did not end as before: $out"
  jq -e '.origins["cl-oldfix"] | .installed == ["npm:fresh-tool@2.0.0"] and .granted == [] and .applied == [] and ((tojson | contains("closure")) | not)' "$H/.config/safe/run/follow-state.json" >/dev/null || fail "$version: the ledger: $(cat "$H/.config/safe/run/follow-state.json")"
  [[ ! -e "$H/.config/safe/run/host-allow.json" ]] || jq -e '.packages == {}' "$H/.config/safe/run/host-allow.json" >/dev/null || fail "$version: the released follower granted a pin"
  out="$(grep -rIl closure "$H/.config/safe/run" "$H/.local/share/safe/run" 2>/dev/null || true)"
  [[ -z "$out" ]] || fail "$version: something under the case's stores names the closure member: $out"
  pass "$version: a follower of the release in the field follows a statement with closure_allowances as before (exit 0, no warning, the install allowance kept) and grants nothing from the new member"
}
old_follower_case 1ac02fe 1.76.0
old_follower_case 00b3a47 1.77.0

printf 'all host-allow signed export/follow tests passed\n'
