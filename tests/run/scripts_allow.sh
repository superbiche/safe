#!/usr/bin/env bash
# scripts-allow: operator grant surface + gate-side npm 12 allow-scripts
# injection. The global ignore-scripts default must never change; grants are
# exact-identity; agents can never self-grant (TTY gate).

set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1
export SAFE_TEST_FRONT_HOME=1   # the cases set HOME per case (or per command) and stage the operator's scanners, exports and Sync directory under it: the front takes it as the home of the record (a test parameter: no program reads HOME for a root)

# #87: this suite drives trust writes/grants through a redirected config root
# for hermeticity; bless it as authoritative so the trust-redirect guard is a
# no-op here. The guard's own behavior lives in tests/run/trust_store_redirect.sh.
export SAFE_RUN_TRUST_OVERRIDE=1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SAFE_RUN="$ROOT/bin/safe-run"
# shellcheck source=tests/lib/safe-core.sh
. "$ROOT/tests/lib/safe-core.sh"
GATE_LIB="$ROOT/tests/lib/gate-lib-under-test.sh"

pass() { printf 'ok - %s\n' "$*"; }
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }

require() {
  command -v "$1" >/dev/null 2>&1 || fail "missing required command: $1"
}

require bash
require jq

bash -n "$SAFE_RUN"
bash -n "$GATE_LIB"
pass "bash syntax"

tmp="$(mktemp -d)"
safe_test_compose_exit_trap "rm -rf \"\$tmp\""

mkdir -p "$tmp/config" "$tmp/data" "$tmp/audit-data" "$tmp/bin" "$tmp/core"
# The core, as an installation has it beside the dispatcher: what the gate prints of uncontrolled text (a target, a manifest value, a
# configuration file's name) goes through `safe-core lane-redact`, and without the core it prints a breakage notice in place of the text.
# Built before the first layout, so that every layout of this suite holds it.
safe_core_test_prepare "$ROOT" "$tmp/core/safe-core" || fail "safe-core cannot be built (the gate prints through it)"
SAFE_RUN="$(safe_test_front "$(safe_test_layout "$ROOT" "$tmp/layout" --tools-dir "$tmp/bin" --seam SAFE_RUN_NO_INIT)")/safe-run"
printf '{"packages":{}}\n' > "$tmp/config/scripts-allow.json"

run_safe_run() {
  SAFE_RUN_CONFIG_DIR="$tmp/config" \
  SAFE_RUN_DATA_DIR="$tmp/data" \
  SAFE_AUDIT_DATA_DIR="$tmp/audit-data" \
  SAFE_RUN_NO_INIT=1 \
    "$SAFE_RUN" "$@"
}

# --- operator gate --------------------------------------------------------
set +e
out=$(run_safe_run scripts-allow add left-pad@1.3.0 </dev/null 2>&1)
rc=$?
set -e
[[ "$rc" == "102" ]] || fail "non-TTY add must exit 102 (got $rc)"
grep -q "interactive operator terminal" <<<"$out" || fail "non-TTY refusal not legible"
grep -q "scripts-allow add left-pad@1.3.0" <<<"$out" || fail "refusal must name the exact operator command"
pass "non-TTY add refused with exit 102 and the verbatim operator command"

# --- TTY flow (pty via python3) -------------------------------------------
tty_skip=""
if ! command -v python3 >/dev/null 2>&1; then
  tty_skip="python3 unavailable"
elif [[ ! -x /usr/bin/curl || ! -x /usr/bin/mount ]] || ! /usr/bin/unshare -r -m /usr/bin/true 2>/dev/null; then
  tty_skip="system curl and private user/mount namespaces required to isolate registry requests"
fi
if [[ -n $tty_skip && ${SAFE_TEST_STRICT:-0} == 1 ]]; then
  fail "$tty_skip"
fi
pty_run() {
  # Runs a shell command on a real pty, feeding "y\n" as operator input.
  # Clear agent markers so the suite gives the same result inside an agent session.
  printf 'y\n' | env -u CODEX_THREAD_ID -u CODEX_CI -u CLAUDECODE -u OPENCODE python3 -c '
import pty, sys, os
status = pty.spawn(sys.argv[1:])
sys.exit(os.waitstatus_to_exitcode(status))
' /usr/bin/unshare -r -m /usr/bin/bash -c '
    # The native writer uses system curl directly. Give it the same fixture
    # as the shell, in this command’s private mount namespace only.
    /usr/bin/mount --bind "$1" /usr/bin/curl || exit 125
    exec /usr/bin/bash -c "$2"
  ' _ "$tmp/bin/curl" "$1"
}

if [[ -z $tty_skip ]]; then
  # Stub curl (registry version doc + integrity fetch) — the add must show
  # the scripts it authorizes.
  cat > "$tmp/bin/curl" <<'SH'
#!/usr/bin/env bash
url="${!#}"
case "$url" in
  *registry.npmjs.org/left-pad/1.3.0)
    printf '{"name":"left-pad","version":"1.3.0","scripts":{"postinstall":"node fetch-binary.js","test":"tap"},"dist":{"integrity":"sha512-STUB"}}\n' ;;
  *) exit 22 ;;
esac
SH
  chmod +x "$tmp/bin/curl"

  add_cmd="SAFE_RUN_CONFIG_DIR='$tmp/config' SAFE_RUN_DATA_DIR='$tmp/data' SAFE_AUDIT_DATA_DIR='$tmp/audit-data' SAFE_RUN_NO_INIT=1 PATH='$tmp/bin':\$PATH '$SAFE_RUN' scripts-allow add left-pad@1.3.0"
  out=$(pty_run "$add_cmd" 2>&1) || fail "TTY add failed: $out"
  grep -q "postinstall: node fetch-binary.js" <<<"$out" || fail "add must display the scripts being authorized"
  grep -q "granted install scripts for left-pad@1.3.0" <<<"$out" || fail "add did not confirm the grant"

  entry=$(jq -c '.packages["left-pad"]' "$tmp/config/scripts-allow.json")
  [[ "$(jq -r '.version' <<<"$entry")" == "1.3.0" ]] || fail "grant entry version wrong: $entry"
  [[ "$(jq -r '.scripts.postinstall' <<<"$entry")" == "node fetch-binary.js" ]] || fail "grant must snapshot the reviewed scripts"
  [[ "$(jq -r '.scripts | has("test")' <<<"$entry")" == "false" ]] || fail "non-lifecycle scripts must not be stored"
  [[ "$(jq -r '.sha' <<<"$entry")" == "sha512-STUB" ]] || fail "grant entry missing integrity"
  pass "TTY add reviews scripts, snapshots them, records integrity"

  out=$(pty_run "SAFE_RUN_CONFIG_DIR='$tmp/config' SAFE_RUN_DATA_DIR='$tmp/data' SAFE_AUDIT_DATA_DIR='$tmp/audit-data' SAFE_RUN_NO_INIT=1 PATH='$tmp/bin':\$PATH '$SAFE_RUN' scripts-allow add left-pad@^1.3.0" 2>&1) && \
    fail "range spec must be rejected"
  grep -q "exact version" <<<"$out" || fail "range rejection not legible: $out"
  pass "range/tag specs rejected (exact identity only)"
else
  printf 'SKIP - %s; TTY add flow untested\n' "$tty_skip"
  jq -n '{packages:{"left-pad":{version:"1.3.0",sha:"sha512-STUB",ecosystem:"npm",added:"2026-08-03",reason:"seeded",scripts:{postinstall:"node fetch-binary.js"}}}}' \
    > "$tmp/config/scripts-allow.json"
fi

# --- list / remove --------------------------------------------------------
out=$(run_safe_run scripts-allow list)
grep -q "left-pad@1.3.0" <<<"$out" || fail "list missing entry"
grep -q "postinstall" <<<"$out" || fail "list must show which scripts were reviewed"
grep -q "ignore-scripts default never changes" <<<"$out" || fail "list missing invariant note"
pass "list shows entry with reviewed scripts"

run_safe_run scripts-allow remove left-pad >/dev/null 2>&1
[[ "$(jq -r '.packages | length' "$tmp/config/scripts-allow.json")" == "0" ]] || fail "remove did not delete entry"
pass "remove deletes the grant"

# --- gate injection -------------------------------------------------------
jq -n '{packages:{
  "opencode-ai":{version:"0.5.0",sha:"s",ecosystem:"npm",added:"2026-08-03",reason:"platform binary",scripts:{postinstall:"node install.js"}},
  "sharp":{version:"0.34.0",sha:"s2",ecosystem:"npm",added:"2026-08-03",reason:"native dep",scripts:{install:"node-gyp"}}
}}' > "$tmp/config/scripts-allow.json"

make_npm_stub() {
  local version="$1"
  cat > "$tmp/bin/npm" <<SH
#!/usr/bin/env bash
if [[ "\$1" == "--version" ]]; then printf '%s\n' "$version"; exit 0; fi
{
  printf 'args=%s\n' "\$*"
  printf 'ignore_scripts=%s\n' "\${npm_config_ignore_scripts:-unset}"
  printf 'allow_scripts=%s\n' "\${npm_config_allow_scripts:-unset}"
  printf 'strict=%s\n' "\${npm_config_strict_allow_scripts:-unset}"
  printf 'hyphen_ignore=%s\n' "\$(env | grep -c '^npm_config_ignore-scripts=' || true)"
} > "$tmp/npm-invocation.log"
SH
  chmod +x "$tmp/bin/npm"
}

# Stub safe-audit: gate checks pass (exit 0) and the effective source
# reports the default registry unless SAFE_TEST_AUDIT_STUB_SOURCE overrides it.
# SAFE_TEST_AUDIT_STUB_SCOPED_SOURCE overrides ONLY scoped (@...) names, to model
# an ambient @scope:registry (name-sensitive source derivation).
cat > "$tmp/bin/safe-audit" <<'SH'
#!/usr/bin/env bash
case "$1" in
  effective-sources)
    if [[ "$2" == @* && -n "${SAFE_TEST_AUDIT_STUB_SCOPED_SOURCE:-}" ]]; then
      printf '%s\n' "${SAFE_TEST_AUDIT_STUB_SCOPED_SOURCE}"
    else
      printf '%s\n' "${SAFE_TEST_AUDIT_STUB_SOURCE:-implicit-default}"
    fi
    exit 0
    ;;
  package-audit) exit 0 ;;
  *) exit 0 ;;
esac
SH
chmod +x "$tmp/bin/safe-audit"
# the gate library and safe-run find the auditor beside the dispatcher (SAFE_DIR, which the dispatcher assigns from its own resolved location,
# is what the sourced library reads; safe-run resolves its own sibling): $tmp/bin is that directory, holding the stub auditor and a copy of safe-run
install -m 0755 "$ROOT/bin/safe-run" "$tmp/bin/safe-run"
install -m 0755 "$SAFE_TEST_CORE" "$tmp/bin/safe-core"   # ... and the core, as in every layout of this suite
safe_test_write_roots "$tmp/bin" "$tmp/bin.roots" || exit 1   # this directory is a layout of its own: it has its record
# its own PATH looks in $tmp/bin first (the stub curl): the programs read no PATH of the caller's
sed -i "s#^SAFE_SYSTEM_PATH=/usr/bin:/bin\$#SAFE_SYSTEM_PATH=$tmp/bin:/usr/bin:/bin#" "$tmp/bin/safe-run"
SAFE_RUN="$(safe_test_front "$tmp/bin")/safe-run"

# this suite holds what today's gate does with script policy (the lane judges and installs with --ignore-scripts and has its own suites), so the lane is off here
run_gate() {
  PATH="$tmp/bin:/usr/bin:/bin" \
  SAFE_RUN_CONFIG_DIR="$tmp/config" \
  SAFE_RUN_DATA_DIR="$tmp/data" \
    bash -c "SAFE_DIR='$tmp/bin'; source '$GATE_LIB'; safe_gate_project_lane_switched_off() { return 0; }; safe_gate_main npm \"\$@\"" gate "$@"
}

make_npm_stub 12.0.2
rm -f "$tmp/npm-invocation.log"
run_gate install -g opencode-ai@0.5.0 >/dev/null 2>&1 || true
[[ -f "$tmp/npm-invocation.log" ]] || fail "gate did not exec npm"
grep -q '^ignore_scripts=false$' "$tmp/npm-invocation.log" || fail "injection missing ignore_scripts=false: $(cat "$tmp/npm-invocation.log")"
grep -q '^allow_scripts=opencode-ai@0.5.0,sharp@0.34.0$' "$tmp/npm-invocation.log" || fail "allow list must carry every granted identity: $(cat "$tmp/npm-invocation.log")"
grep -q '^strict=true$' "$tmp/npm-invocation.log" || fail "strict mode not set"
pass "exact grant match injects npm 12 allow-scripts (strict, full grant list)"

rm -f "$tmp/npm-invocation.log"
err_out=$( (run_gate install -g opencode-ai >/dev/null) 2>&1 ) || true
grep -q '^ignore_scripts=unset$' "$tmp/npm-invocation.log" || fail "bare name must not inject: $(cat "$tmp/npm-invocation.log")"
grep -q "pinned to opencode-ai@0.5.0" <<<"$err_out" || fail "bare-name install must hint the pinned grant"
pass "unpinned spec gets the pinned-grant hint, no injection"

rm -f "$tmp/npm-invocation.log"
run_gate install -g left-pad@9.9.9 >/dev/null 2>&1 || true
grep -q '^ignore_scripts=unset$' "$tmp/npm-invocation.log" || fail "ungranted package must not inject"
pass "no grant, no injection"

make_npm_stub 11.6.1
rm -f "$tmp/npm-invocation.log"
err_out=$( (run_gate install -g opencode-ai@0.5.0 >/dev/null) 2>&1 ) || true
grep -q '^ignore_scripts=unset$' "$tmp/npm-invocation.log" || fail "npm 11 must not receive injection"
grep -q "needs >= 12" <<<"$err_out" || fail "npm 11 fallback message missing"
pass "npm < 12: no injection, legible fallback"

# --- script-policy argv is refused (review F3) ----------------------------
make_npm_stub 12.0.2
for flag in --allow-scripts=evil@1.0.0 --dangerously-allow-all-scripts --strict-allow-scripts=false \
  --no-strict-allow-scripts=true --ignore-scripts=false --no-ignore-scripts; do
  rm -f "$tmp/npm-invocation.log"
  set +e
  err_out=$( (run_gate install -g opencode-ai@0.5.0 "$flag" >/dev/null) 2>&1 )
  rc=$?
  set -e
  [[ "$rc" == "100" ]] || fail "$flag must be refused with exit 100 (got $rc)"
  grep -q "overrides the operator's script policy" <<<"$err_out" || fail "$flag refusal not legible"
  [[ ! -f "$tmp/npm-invocation.log" ]] || fail "$flag must never reach npm"
done
pass "script-policy argv refused (allow-scripts, dangerously-allow-all, strict off, ignore-scripts widening)"

# Separated widening form; bare --ignore-scripts (narrowing) must pass.
set +e
err_out=$( (run_gate install -g opencode-ai@0.5.0 --ignore-scripts false >/dev/null) 2>&1 )
rc=$?
set -e
[[ "$rc" == "100" ]] || fail "--ignore-scripts false must be refused (got $rc)"
rm -f "$tmp/npm-invocation.log"
run_gate install -g opencode-ai@0.5.0 --ignore-scripts >/dev/null 2>&1 || true
[[ -f "$tmp/npm-invocation.log" ]] || fail "bare --ignore-scripts (narrowing) must still reach npm"
pass "separated --ignore-scripts false refused; narrowing bare form allowed"

# --- inherited script-policy env is scrubbed (review F3) ------------------
rm -f "$tmp/npm-invocation.log"
env npm_config_dangerously_allow_all_scripts=true NPM_CONFIG_IGNORE_SCRIPTS=false \
  bash -c "PATH='$tmp/bin:/usr/bin:/bin' SAFE_RUN_CONFIG_DIR='$tmp/config' SAFE_RUN_DATA_DIR='$tmp/data' \
    bash -c \"SAFE_DIR='$tmp/bin'; source '$GATE_LIB'; safe_gate_main npm install -g left-pad@9.9.9\"" >/dev/null 2>&1 || true
grep -q '^ignore_scripts=unset$' "$tmp/npm-invocation.log" || fail "inherited NPM_CONFIG_IGNORE_SCRIPTS must be scrubbed"
env_dump=$(env npm_config_dangerously_allow_all_scripts=true \
  bash -c "PATH='$tmp/bin:/usr/bin:/bin' SAFE_RUN_CONFIG_DIR='$tmp/config' SAFE_RUN_DATA_DIR='$tmp/data' \
    bash -c \"SAFE_DIR='$tmp/bin'; source '$GATE_LIB'; trap env EXIT; SAFE_GATE_NO_EXEC=1 safe_gate_main npm install -g left-pad@9.9.9\"" 2>/dev/null)
grep -qiE '^[^=]*dangerously[_-]allow[_-]all[^=]*=' <<<"$env_dump" && fail "inherited dangerously-allow-all env must be scrubbed"
pass "inherited script-policy env scrubbed before the delegate"

# Hyphenated env keys are not valid shell identifiers: they must be
# stripped at exec time (env -u), never reach the delegate.
rm -f "$tmp/npm-invocation.log"
env 'npm_config_ignore-scripts=false' \
  bash -c "PATH='$tmp/bin:/usr/bin:/bin' SAFE_RUN_CONFIG_DIR='$tmp/config' SAFE_RUN_DATA_DIR='$tmp/data' \
    bash -c \"SAFE_DIR='$tmp/bin'; source '$GATE_LIB'; safe_gate_main npm install -g left-pad@9.9.9\"" >/dev/null 2>&1 || true
grep -q '^hyphen_ignore=0$' "$tmp/npm-invocation.log" || fail "hyphenated npm_config_ignore-scripts must be stripped at exec: $(cat "$tmp/npm-invocation.log")"
pass "hyphenated script-policy env stripped via env -u at exec"

# The mise route runs the inner npm gate in a subshell: the scrub must ALSO
# run in the parent that execs mise, or the hostile env survives into
# mise's managed npm (delta-2 F3). Function-level probe + textual pin of
# the parent-process call site.
scrub_probe=$(env npm_config_dangerously_allow_all_scripts=true 'npm_config_ignore-scripts=false' \
  bash -c "SAFE_DIR='$tmp/bin'; source '$GATE_LIB'
    safe_gate_npm_scrub_script_env
    printf 'valid=%s scrub_count=%s\n' \"\${npm_config_dangerously_allow_all_scripts:-unset}\" \"\${#SAFE_GATE_ENV_SCRUB[@]}\"")
[[ "$scrub_probe" == "valid=unset scrub_count=1" ]] || fail "parent-process scrub probe wrong: $scrub_probe"
grep -B2 'safe_gate_exec_real mise "\$@"' "$ROOT/lib/gate-lib.sh" | grep -q 'safe_gate_npm_scrub_script_env' || \
  fail "mise outer exec must be preceded by the parent-process scrub"
pass "scrub runs in the process that execs mise (subshell loss closed)"

# mise [env] overlays re-apply after exec, beyond the scrub's reach: a
# script-policy key in the overlay must be detected (the gate refuses the
# inner npm route on it).
overlay_hit="npm_config_ignore-scripts $(printf 'false' | base64)"
overlay_ok="SOME_VAR $(printf 'x' | base64)"
bash -c "SAFE_DIR='$tmp/bin'; source '$GATE_LIB'; safe_gate_mise_overlay_scripts_policy '$overlay_hit' && [[ \"\$SAFE_GATE_MISE_POLICY_KEY\" == 'npm_config_ignore-scripts' ]]" || \
  fail "overlay policy key not detected"
bash -c "SAFE_DIR='$tmp/bin'; source '$GATE_LIB'; safe_gate_mise_overlay_scripts_policy '$overlay_ok'" && \
  fail "benign overlay flagged"
grep -q 'overlay sets .*overrides the operator.*script policy\|the mise \[env\] overlay sets' "$ROOT/lib/gate-lib.sh" || \
  fail "overlay refusal message missing"
pass "mise [env] overlay script-policy keys detected and refused"

# Collector-to-refusal integration with a MIXED-CASE key: npm parses
# npm_config_* case-insensitively, so the collector must too (delta-3 F3).
cat > "$tmp/bin/mise" <<'SH'
#!/usr/bin/env bash
if [[ "$*" == *"env --json"* ]]; then
  printf '{"Npm_Config_Ignore_Scripts":"false","Npm_Config_Dangerously_Allow_All_Scripts":"true"}\n'
  exit 0
fi
exit 0
SH
chmod +x "$tmp/bin/mise"
mixed_probe=$(PATH="$tmp/bin:/usr/bin:/bin" bash -c "SAFE_DIR='$tmp/bin'; source '$GATE_LIB'
  overlay=\$(safe_gate_mise_env_overlay) || { echo collector-failed; exit 0; }
  if safe_gate_mise_overlay_scripts_policy \"\$overlay\"; then
    printf 'refused=%s\n' \"\$SAFE_GATE_MISE_POLICY_KEY\"
  else
    echo missed
  fi")
[[ "$mixed_probe" == "refused=Npm_Config_Ignore_Scripts" ]] || \
  fail "mixed-case overlay key must be collected and refused: $mixed_probe"
rm -f "$tmp/bin/mise"
pass "mixed-case overlay policy key collected and refused end-to-end"

# --- custom registry blocks injection (review F4) -------------------------
rm -f "$tmp/npm-invocation.log"
err_out=$( (SAFE_TEST_AUDIT_STUB_SOURCE="registry=https://evil.example" run_gate install -g opencode-ai@0.5.0 >/dev/null) 2>&1 ) || true
grep -q '^ignore_scripts=unset$' "$tmp/npm-invocation.log" || fail "custom source must not receive injection"
grep -q "reviewed against the default registry" <<<"$err_out" || fail "custom-source skip not legible"
pass "non-default effective source: no injection, legible skip"

# --- boolean-global grammar (review F6) -----------------------------------
for form in "--global false" "--global --no-global" "--global=false"; do
  rm -f "$tmp/npm-invocation.log"
  # shellcheck disable=SC2086
  run_gate $form install opencode-ai@0.5.0 >/dev/null 2>&1 || true
  if [[ -f "$tmp/npm-invocation.log" ]]; then
    grep -q '^ignore_scripts=unset$' "$tmp/npm-invocation.log" || fail "$form must not receive injection"
  fi
done
pass "project-scope boolean forms (--global false, --no-global, --global=false) never inject"

rm -f "$tmp/npm-invocation.log"
run_gate --global=true install opencode-ai@0.5.0 >/dev/null 2>&1 || true
grep -q '^ignore_scripts=false$' "$tmp/npm-invocation.log" || fail "--global=true must route as global and inject: $(cat "$tmp/npm-invocation.log" 2>/dev/null)"
pass "--global=true routes as global and injects"

# Separated boolean AFTER the subcommand: the npm extractor must consume
# the value, not audit a package named "true" (delta-2 F6 sibling).
extracted=$(bash -c "SAFE_DIR='$tmp/bin'; source '$GATE_LIB'; safe_gate_npm_packages install --global true opencode-ai@0.5.0" | tr '\n' ' ')
grep -q "opencode-ai@0.5.0" <<<"$extracted" || fail "extractor lost the real package: $extracted"
grep -qw "true" <<<"$extracted" && fail "extractor emitted the boolean value as a package: $extracted"
rm -f "$tmp/npm-invocation.log"
run_gate install --global true opencode-ai@0.5.0 >/dev/null 2>&1 || true
grep -q '^ignore_scripts=false$' "$tmp/npm-invocation.log" || fail "post-subcommand '--global true' must still inject: $(cat "$tmp/npm-invocation.log" 2>/dev/null)"
pass "post-subcommand separated --global value never becomes a package"

# --- scoped transitive grant from a custom source is excluded (review F4) --
jq -n '{packages:{
  "opencode-ai":{version:"0.5.0",sha:"s",ecosystem:"npm",added:"2026-08-03",reason:"platform binary",scripts:{postinstall:"node install.js"}},
  "@acme/native":{version:"1.0.0",sha:"s3",ecosystem:"npm",added:"2026-08-03",reason:"native scoped dep",scripts:{install:"node-gyp"}}
}}' > "$tmp/config/scripts-allow.json"
rm -f "$tmp/npm-invocation.log"
err_out=$( (SAFE_TEST_AUDIT_STUB_SCOPED_SOURCE="registry=https://scoped.example" run_gate install -g opencode-ai@0.5.0 >/dev/null) 2>&1 ) || true
grep -q '^allow_scripts=opencode-ai@0.5.0$' "$tmp/npm-invocation.log" || fail "custom-source scoped grant must be excluded from the allow list: $(cat "$tmp/npm-invocation.log")"
grep -q "@acme/native@1.0.0 is not bound to the default registry" <<<"$err_out" || fail "scoped-grant exclusion not legible"
pass "every injected identity is source-verified; unbound scoped grant excluded"

jq -n '{packages:{
  "opencode-ai":{version:"0.5.0",sha:"s",ecosystem:"npm",added:"2026-08-03",reason:"platform binary",scripts:{postinstall:"node install.js"}},
  "sharp":{version:"0.34.0",sha:"s2",ecosystem:"npm",added:"2026-08-03",reason:"native dep",scripts:{install:"node-gyp"}}
}}' > "$tmp/config/scripts-allow.json"

# --- sight-unseen grants refused (review F5, needs pty) -------------------
if [[ -z $tty_skip ]]; then
  cat > "$tmp/bin/curl" <<'SH'
#!/usr/bin/env bash
url="${!#}"
case "$url" in
  *registry.npmjs.org/int-pkg/2.0.0)
    printf '{"name":"int-pkg","version":"2.0.0","scripts":{"postinstall":"node x.js"}}\n' ;;
  *) exit 22 ;;
esac
SH
  chmod +x "$tmp/bin/curl"
  out=$(pty_run "SAFE_RUN_CONFIG_DIR='$tmp/config' SAFE_RUN_DATA_DIR='$tmp/data' SAFE_AUDIT_DATA_DIR='$tmp/audit-data' SAFE_RUN_NO_INIT=1 PATH='$tmp/bin':\$PATH '$SAFE_RUN' scripts-allow add ghost-pkg@1.0.0" 2>&1) && \
    fail "fetch failure must refuse the grant"
  grep -q "sight-unseen" <<<"$out" || fail "sight-unseen refusal not legible: $out"
  [[ "$(jq -r '.packages | has("ghost-pkg")' "$tmp/config/scripts-allow.json")" == "false" ]] || fail "sight-unseen grant was written"
  pass "registry fetch failure refuses the grant (no sight-unseen authorization)"

  out=$(pty_run "SAFE_RUN_CONFIG_DIR='$tmp/config' SAFE_RUN_DATA_DIR='$tmp/data' SAFE_AUDIT_DATA_DIR='$tmp/audit-data' SAFE_RUN_NO_INIT=1 PATH='$tmp/bin':\$PATH '$SAFE_RUN' scripts-allow add int-pkg@2.0.0" 2>&1) && \
    fail "integrity fetch failure must refuse the grant"
  grep -q "not bound to the reviewed artifact" <<<"$out" || fail "integrity refusal not legible: $out"
  [[ "$(jq -r '.packages | has("int-pkg")' "$tmp/config/scripts-allow.json")" == "false" ]] || fail "integrity-less grant was written"
  pass "integrity fetch failure refuses the grant"

  out=$(pty_run "SAFE_RUN_CONFIG_DIR='$tmp/config' SAFE_RUN_DATA_DIR='$tmp/data' SAFE_AUDIT_DATA_DIR='$tmp/audit-data' SAFE_RUN_NO_INIT=1 PATH='$tmp/bin':\$PATH '$SAFE_RUN' scripts-allow add 'Not/A,Npm?Name@1.0.0'" 2>&1) && \
    fail "invalid npm name must be rejected"
  grep -qi "invalid package name" <<<"$out" || fail "invalid-name rejection must name the cause: $out"
  pass "invalid npm names rejected at the trust boundary (review F7)"
else
  printf 'SKIP - %s; F5/F7 pty cases untested\n' "$tty_skip"
fi

# --- ticket 1693: nopt-backed script-policy spellings on install ----------
make_npm_stub 12.2.2
for sp in \
  "-ignore-scripts=false" \
  "---ignore-scripts=false" \
  "-no-ignore-scripts" \
  "--no-no-no-ignore-scripts" \
  "--ignore-s false" \
  "--no-ignore-s" \
  "-dangerously-allow-all-scripts" \
  "--dangerously-a" \
  "--no-strict-allow-s"
do
  rm -f "$tmp/npm-invocation.log"
  set +e
  # shellcheck disable=SC2086
  err_out=$( (run_gate install -g opencode-ai@0.5.0 $sp >/dev/null) 2>&1 )
  rc=$?
  set -e
  [[ "$rc" == "100" ]] || fail "install spelling '$sp' must be refused 100 (got $rc: $err_out)"
  grep -q "overrides the operator's script policy" <<<"$err_out" || fail "install spelling '$sp' refusal not legible: $err_out"
  [[ ! -f "$tmp/npm-invocation.log" ]] || fail "install spelling '$sp' must never reach npm"
done
# Narrowing spellings and post-terminator tokens stay allowed on install.
for sp in "--ignore-scripts=true" "--no-ignore-scripts=false" "--no-no-ignore-scripts"; do
  rm -f "$tmp/npm-invocation.log"
  # shellcheck disable=SC2086
  run_gate install -g left-pad@9.9.9 $sp >/dev/null 2>&1 || fail "narrowing install '$sp' must pass"
  [[ -f "$tmp/npm-invocation.log" ]] || fail "narrowing install '$sp' did not reach npm"
done
pass "nopt-backed script-policy reader closes dash/negation/abbreviation spellings on install; narrowing stays allowed"

# --- ticket 1693 (3b): narrowing npm_config_ignore_scripts=true preserved --
for env_spec in "npm_config_ignore_scripts=true" "NPM_CONFIG_IGNORE_SCRIPTS=true" "npm_config_ignore-scripts=true"; do
  rm -f "$tmp/npm-invocation.log"
  env "$env_spec" \
    bash -c "PATH='$tmp/bin:/usr/bin:/bin' SAFE_RUN_CONFIG_DIR='$tmp/config' SAFE_RUN_DATA_DIR='$tmp/data' \
      bash -c \"SAFE_DIR='$tmp/bin'; source '$GATE_LIB'; safe_gate_main npm install -g left-pad@9.9.9\"" >/dev/null 2>&1 || fail "narrowing env '$env_spec' install failed"
  grep -q '^ignore_scripts=true$' "$tmp/npm-invocation.log" || fail "narrowing env '$env_spec' must survive as npm_config_ignore_scripts=true: $(cat "$tmp/npm-invocation.log")"
done
pass "caller narrowing npm_config_ignore_scripts=true (lower/upper/hyphen) preserved on gated install"

# --- ticket 1693: script-hold verbs & script-approval commands ------------
# Stub npm that answers `config list --json` from $HOME/.npmrc (operator home)
# and logs every real command invocation with its env and cwd.
mkdir -p "$tmp/op-home" "$tmp/proj"
printf '{"name":"proj","version":"1.0.0","allowScripts":{"dep-install":true}}\n' > "$tmp/proj/package.json"
printf 'ignore-scripts=true\n' > "$tmp/op-home/.npmrc"

cat > "$tmp/bin/npm" <<SH
#!/usr/bin/env bash
if [[ "\${1:-}" == "--version" ]]; then printf '12.2.2\n'; exit 0; fi
if [[ "\${1:-}" == "config" && "\${2:-}" == "list" ]]; then
  if [[ "\${STUB_OP_CONFIG_FAIL:-0}" == "1" ]]; then exit 1; fi
  if [[ "\${3:-}" != "--json" ]]; then
    if [[ -f "\${HOME}/.npmrc" ]]; then
      printf '; "user" config from %s\n\nignore-scripts = false\n\n' "\${HOME}/.npmrc"
    fi
    printf '; "cli" config from command line options\n\n'
    for _a in "\$@"; do
      [[ "\$_a" == --cache=* ]] && printf 'cache = "%s"\n' "\${_a#--cache=}"
    done
    printf 'logs-max = 0\n'
    exit 0
  fi
  if [[ "\${STUB_OP_CONFIG_BADJSON:-0}" == "1" ]]; then printf 'not-json\n'; exit 0; fi
  # Record what the operator-config query saw (no npm_config_* env, empty scratch dir)
  {
    printf 'query_home=%s\n' "\${HOME:-unset}"
    printf 'query_npm_config_count=%s\n' "\$(/usr/bin/env | /usr/bin/grep -ic '^npm_config_' || true)"
  } > "$tmp/op-query.log"
  if [[ -f "\${HOME}/.npmrc" ]] && /usr/bin/grep -q '^ignore-scripts=true$' "\${HOME}/.npmrc"; then
    printf '{"ignore-scripts":true,"userconfig":"%s/.npmrc","globalconfig":"%s/nonexistent-global-npmrc"}\n' "\${HOME}" "\${HOME}"
  else
    printf '{"ignore-scripts":false,"userconfig":"%s/.npmrc","globalconfig":"%s/nonexistent-global-npmrc"}\n' "\${HOME}" "\${HOME}"
  fi
  exit 0
fi
{
  printf 'args=%s\n' "\$*"
  printf 'ignore_scripts=%s\n' "\${npm_config_ignore_scripts:-unset}"
  printf 'allow_scripts=%s\n' "\${npm_config_allow_scripts:-unset}"
  printf 'dangerously=%s\n' "\${npm_config_dangerously_allow_all_scripts:-unset}"
  printf 'strict=%s\n' "\${npm_config_strict_allow_scripts:-unset}"
  printf 'hyphen_ignore=%s\n' "\$(/usr/bin/env | /usr/bin/grep -c '^npm_config_ignore-scripts=' || true)"
} > "$tmp/npm-invocation.log"
SH
chmod +x "$tmp/bin/npm"

run_hold_gate() {
  local -a extra_env=()
  while [[ $# -gt 0 && "$1" != "--" ]]; do extra_env+=("$1"); shift; done
  shift
  (
    cd "$tmp/proj" || exit 1
    env "${extra_env[@]}" PATH="$tmp/bin:/usr/bin:/bin" \
      SAFE_RUN_CONFIG_DIR="$tmp/config" SAFE_RUN_DATA_DIR="$tmp/data" \
      bash -c "SAFE_DIR='$tmp/bin'; source '$GATE_LIB'; SAFE_ROOT_HOME='$tmp/op-home'; safe_gate_main npm \"\$@\"" gate "$@" </dev/null
  )
}

# Plain rebuild under operator ignore-scripts=true: passes, holds ignore-scripts=true,
# queries from operator home with zero npm_config_* env, runs no audit.
rm -f "$tmp/npm-invocation.log" "$tmp/op-query.log"
err_out=$( (run_hold_gate npm_config_registry=https://evil.example -- rebuild ./node_modules/dep-install >/dev/null) 2>&1 ) || fail "plain rebuild failed: $err_out"
[[ -f "$tmp/npm-invocation.log" ]] || fail "plain rebuild did not reach npm"
grep -q '^ignore_scripts=true$' "$tmp/npm-invocation.log" || fail "plain rebuild must hold npm_config_ignore_scripts=true: $(cat "$tmp/npm-invocation.log")"
grep -q "^query_home=$tmp/op-home$" "$tmp/op-query.log" || fail "operator query did not use SAFE_ROOT_HOME: $(cat "$tmp/op-query.log")"
grep -q '^query_npm_config_count=0$' "$tmp/op-query.log" || fail "operator query inherited npm_config_*: $(cat "$tmp/op-query.log")"
pass "plain rebuild under operator ignore-scripts=true holds npm_config_ignore_scripts=true via clean operator query"

# Stock operator (ignore-scripts=false): plain rebuild adds nothing; caller narrowing true is preserved.
printf 'ignore-scripts=false\n' > "$tmp/op-home/.npmrc"
rm -f "$tmp/npm-invocation.log"
run_hold_gate -- rebuild ./node_modules/dep-install >/dev/null 2>&1 || fail "stock-operator plain rebuild failed"
grep -q '^ignore_scripts=unset$' "$tmp/npm-invocation.log" || fail "stock-operator plain rebuild must add nothing: $(cat "$tmp/npm-invocation.log")"
rm -f "$tmp/npm-invocation.log"
run_hold_gate npm_config_ignore_scripts=true -- rebuild ./node_modules/dep-install >/dev/null 2>&1 || fail "stock-operator narrowing rebuild failed"
grep -q '^ignore_scripts=true$' "$tmp/npm-invocation.log" || fail "caller narrowing ignore-scripts=true must be preserved on rebuild: $(cat "$tmp/npm-invocation.log")"
printf 'ignore-scripts=true\n' > "$tmp/op-home/.npmrc"
pass "stock operator (ignore-scripts=false): plain rebuild adds nothing; caller narrowing true preserved"

# Operator config query failure: treats as true, never refuses plain rebuild, prints one query-failure line.
for fail_env in "STUB_OP_CONFIG_FAIL=1" "STUB_OP_CONFIG_BADJSON=1"; do
  rm -f "$tmp/npm-invocation.log"
  err_out=$( (run_hold_gate "$fail_env" -- rebuild ./node_modules/dep-install >/dev/null) 2>&1 ) || fail "query failure ($fail_env) must not refuse plain rebuild"
  grep -q '^ignore_scripts=true$' "$tmp/npm-invocation.log" || fail "query failure ($fail_env) must hold ignore-scripts=true"
  grep -q "config query failed, not a package finding" <<<"$err_out" || fail "query failure ($fail_env) notice missing: $err_out"
  [[ "$(wc -l <<<"$err_out")" == "1" ]] || fail "query failure ($fail_env) must print one line (got: $err_out)"
done
pass "operator config query failure holds ignore-scripts=true with one non-finding line and never refuses plain rebuild"

# Widening environment on rebuild: removed, held at true, one notice line naming removed var and operator lane.
rm -f "$tmp/npm-invocation.log"
err_out=$( (run_hold_gate npm_config_ignore_scripts=false NPM_CONFIG_DANGEROUSLY_ALLOW_ALL_SCRIPTS=true 'npm_config_ignore-scripts=false' -- rebuild ./node_modules/dep-install >/dev/null) 2>&1 ) || fail "widening-env rebuild failed"
grep -q '^ignore_scripts=true$' "$tmp/npm-invocation.log" || fail "widening env must be held to true: $(cat "$tmp/npm-invocation.log")"
grep -q '^dangerously=unset$' "$tmp/npm-invocation.log" || fail "dangerously env must be removed: $(cat "$tmp/npm-invocation.log")"
grep -q '^hyphen_ignore=0$' "$tmp/npm-invocation.log" || fail "hyphenated ignore-scripts env must be stripped: $(cat "$tmp/npm-invocation.log")"
grep -q "ignored widening script-policy environment" <<<"$err_out" || fail "widening env notice missing: $err_out"
grep -q "operator terminal" <<<"$err_out" || fail "widening env notice must name operator lane: $err_out"
pass "widening env on rebuild removed with one notice line and held to ignore-scripts=true"

# Every verb of the script-hold class (and aliases/abbreviations):
# plain holds ignore-scripts=true; widening CLI option refuses 102 unattended (even with --yes).
for verb in rebuild rb reb edit ed link ln patch pat uninstall un rm remove r unlink audit aud; do
  rm -f "$tmp/npm-invocation.log"
  run_hold_gate -- "$verb" dep-install >/dev/null 2>&1 || fail "plain '$verb' must succeed"
  grep -q '^ignore_scripts=true$' "$tmp/npm-invocation.log" || fail "plain '$verb' must hold ignore-scripts=true"

  rm -f "$tmp/npm-invocation.log"
  set +e
  err_out=$( (run_hold_gate -- "$verb" --yes --ignore-scripts=false dep-install >/dev/null) 2>&1 )
  rc=$?
  set -e
  [[ "$rc" == "102" ]] || fail "'$verb --ignore-scripts=false' unattended must exit 102 (got $rc: $err_out)"
  [[ "$(wc -l <<<"$err_out")" == "1" ]] || fail "'$verb' refusal must be one line: $err_out"
  grep -q "^safe: BLOCKED npm $verb " <<<"$err_out" || fail "'$verb' refusal shape wrong: $err_out"
  [[ ! -f "$tmp/npm-invocation.log" ]] || fail "'$verb' widening CLI must never reach npm unattended"
done
pass "all script-hold verbs (rebuild/edit/link/patch/uninstall/audit + aliases/abbrevs) hold plain & refuse widening 102 unattended"

# Every widening CLI spelling on rebuild (including -ignore-scripts=false, --no-ignore-s, --dangerously-allow-all-scripts, --allow-scripts) refuses 102 unattended.
for sp in \
  "--ignore-scripts=false" \
  "--ignore-scripts false" \
  "--no-ignore-scripts" \
  "--no-no-no-ignore-scripts" \
  "-ignore-scripts=false" \
  "---ignore-scripts=false" \
  "--ignore-s false" \
  "--no-ignore-s" \
  "--dangerously-allow-all-scripts" \
  "-dangerously-allow-all-scripts" \
  "--allow-scripts=dep-install" \
  "--strict-allow-scripts=false"
do
  rm -f "$tmp/npm-invocation.log"
  set +e
  # shellcheck disable=SC2086
  err_out=$( (run_hold_gate -- rebuild $sp ./node_modules/dep-install >/dev/null) 2>&1 )
  rc=$?
  set -e
  [[ "$rc" == "102" ]] || fail "rebuild '$sp' unattended must exit 102 (got $rc: $err_out)"
  [[ ! -f "$tmp/npm-invocation.log" ]] || fail "rebuild '$sp' reached npm unattended"
done
# --help and narrowing --ignore-scripts / --ignore-scripts=true pass unattended on a hold verb.
rm -f "$tmp/npm-invocation.log"
run_hold_gate -- rebuild --help >/dev/null 2>&1 || fail "rebuild --help must pass"
[[ -f "$tmp/npm-invocation.log" ]] || fail "rebuild --help did not reach npm"
for sp in "--ignore-scripts" "--ignore-scripts=true"; do
  rm -f "$tmp/npm-invocation.log"
  run_hold_gate -- rebuild "$sp" ./node_modules/dep-install >/dev/null 2>&1 || fail "rebuild $sp must pass unattended"
  [[ -f "$tmp/npm-invocation.log" ]] || fail "rebuild $sp did not reach npm"
  grep -q '^ignore_scripts=true$' "$tmp/npm-invocation.log" || fail "rebuild $sp did not hold ignore-scripts=true"
done
# Script-policy options (even narrowing values of strict/dangerously) refuse 102 unattended with accurate wording ("a script-policy option", never "overrides"/"widens").
for sp in "--strict-allow-scripts=true" "--dangerously-allow-all-scripts=false"; do
  rm -f "$tmp/npm-invocation.log"
  set +e
  err_out=$( (run_hold_gate -- rebuild "$sp" ./node_modules/dep-install >/dev/null) 2>&1 )
  rc=$?
  set -e
  [[ "$rc" == "102" ]] || fail "rebuild '$sp' unattended must exit 102 (got $rc: $err_out)"
  grep -q "is a script-policy option that requires confirmation" <<<"$err_out" || fail "rebuild '$sp' wording must say script-policy option: $err_out"
  if grep -qE "overrides|widens" <<<"$err_out"; then
    fail "rebuild '$sp' refusal must not call it override/widening: $err_out"
  fi
  [[ ! -f "$tmp/npm-invocation.log" ]] || fail "rebuild '$sp' reached npm unattended"
done
# Empty/whitespace script-policy env vars are ignored by npm and must not emit a spurious widening-env notice.
rm -f "$tmp/npm-invocation.log"
err_out=$( (run_hold_gate "npm_config_ignore_scripts=" "NPM_CONFIG_IGNORE_SCRIPTS=  " "npm_config_strict_allow_scripts=" -- rebuild ./node_modules/dep-install >/dev/null) 2>&1 ) || fail "empty script-policy env rebuild failed: $err_out"
if grep -q "ignored widening script-policy environment" <<<"$err_out"; then
  fail "empty script-policy env vars must not emit widening-env notice: $err_out"
fi
grep -q '^ignore_scripts=true$' "$tmp/npm-invocation.log" || fail "empty script-policy env rebuild did not hold ignore-scripts=true"
pass "all script-policy CLI spellings on rebuild refuse 102 unattended; --help and --ignore-scripts(=true) pass; empty env emits no spurious notice"

# Script-approval commands: writing forms (including camelCase, prefixes, unknown subcommand) refuse 102 unattended; read-only forms pass.
for cmd in \
  "install-scripts approve dep-install" \
  "install-scripts deny dep-install" \
  "install-scripts prune" \
  "install-scripts future-subcmd dep-install" \
  "installScripts approve dep-install" \
  "install-s approve dep-install" \
  "approve-scripts dep-install" \
  "approve-scripts --all" \
  "approveScripts dep-install" \
  "ap dep-install" \
  "deny-scripts dep-install" \
  "denyScripts dep-install" \
  "den dep-install"
do
  rm -f "$tmp/npm-invocation.log"
  set +e
  # shellcheck disable=SC2086
  err_out=$( (run_hold_gate -- $cmd --yes >/dev/null) 2>&1 )
  rc=$?
  set -e
  [[ "$rc" == "102" ]] || fail "'$cmd' unattended must exit 102 (got $rc: $err_out)"
  [[ "$(wc -l <<<"$err_out")" == "1" ]] || fail "'$cmd' refusal must be one line: $err_out"
  grep -q "^safe: BLOCKED npm " <<<"$err_out" || fail "'$cmd' refusal shape wrong: $err_out"
  [[ ! -f "$tmp/npm-invocation.log" ]] || fail "'$cmd' reached npm unattended"
done
for cmd in \
  "install-scripts" \
  "install-scripts ls" \
  "install-scripts list" \
  "install-scripts prune --dry-run" \
  "install-scripts --help" \
  "approve-scripts --allow-scripts-pending" \
  "approve-scripts --help" \
  "deny-scripts --help"
do
  rm -f "$tmp/npm-invocation.log"
  # shellcheck disable=SC2086
  run_hold_gate -- $cmd >/dev/null 2>&1 || fail "read-only '$cmd' must pass"
  [[ -f "$tmp/npm-invocation.log" ]] || fail "read-only '$cmd' did not reach npm"
done
pass "script-approval writing forms (incl. camelCase/prefixes/unknown) refuse 102 unattended; read-only forms pass"

# Operator PTY confirmation (y -> runs as typed, n -> exits 100, agent markers on PTY -> exits 102).
if command -v python3 >/dev/null 2>&1; then
  pty_ans() {
    local ans="$1" cmd="$2"
    # Clear agent markers so operator-terminal cases give the same result when run from an agent session (T1).
    printf '%s\n' "$ans" | env -u CODEX_THREAD_ID -u CODEX_CI -u CLAUDECODE -u OPENCODE python3 -c '
import pty, sys, os
status = pty.spawn(sys.argv[1:])
sys.exit(os.waitstatus_to_exitcode(status))
' bash -c "$cmd"
  }

  # 1. rebuild confirm y: shows target & package.json allowScripts, runs as typed (nothing injected/removed)
  rm -f "$tmp/npm-invocation.log"
  out=$(pty_ans y "cd '$tmp/proj' && PATH='$tmp/bin:/usr/bin:/bin' SAFE_RUN_CONFIG_DIR='$tmp/config' SAFE_RUN_DATA_DIR='$tmp/data' npm_config_dangerously_allow_all_scripts=true bash -c \"SAFE_DIR='$tmp/bin'; source '$GATE_LIB'; SAFE_ROOT_HOME='$tmp/op-home'; safe_gate_main npm rebuild --ignore-scripts=false ./node_modules/dep-install\"" 2>&1) || fail "PTY rebuild confirm y failed: $out"
  grep -q "passes a script-policy option" <<<"$out" || fail "PTY rebuild prompt must say script-policy option: $out"
  grep -q "targets: ./node_modules/dep-install" <<<"$out" || fail "PTY rebuild prompt must name target: $out"
  grep -q "package.json allowScripts: dep-install=true" <<<"$out" || fail "PTY rebuild prompt must show package.json allowScripts: $out"
  grep -q '^args=rebuild --ignore-scripts=false ./node_modules/dep-install$' "$tmp/npm-invocation.log" || fail "confirmed rebuild did not run as typed: $(cat "$tmp/npm-invocation.log")"
  grep -q '^ignore_scripts=unset$' "$tmp/npm-invocation.log" || fail "confirmed rebuild must not inject ignore_scripts=true: $(cat "$tmp/npm-invocation.log")"
  grep -q '^dangerously=true$' "$tmp/npm-invocation.log" || fail "confirmed rebuild must not remove env: $(cat "$tmp/npm-invocation.log")"

  # 2. bare rebuild confirm y: prompt says every package of the tree
  rm -f "$tmp/npm-invocation.log"
  out=$(pty_ans y "cd '$tmp/proj' && PATH='$tmp/bin:/usr/bin:/bin' SAFE_RUN_CONFIG_DIR='$tmp/config' SAFE_RUN_DATA_DIR='$tmp/data' bash -c \"SAFE_DIR='$tmp/bin'; source '$GATE_LIB'; SAFE_ROOT_HOME='$tmp/op-home'; safe_gate_main npm rebuild --ignore-scripts=false\"" 2>&1) || fail "PTY bare rebuild confirm y failed: $out"
  grep -q "every package of the tree" <<<"$out" || fail "PTY bare rebuild prompt must say every package of the tree: $out"

  # 3. rebuild decline n: exits 100, never reaches npm
  rm -f "$tmp/npm-invocation.log"
  set +e
  out=$(pty_ans n "cd '$tmp/proj' && PATH='$tmp/bin:/usr/bin:/bin' SAFE_RUN_CONFIG_DIR='$tmp/config' SAFE_RUN_DATA_DIR='$tmp/data' bash -c \"SAFE_DIR='$tmp/bin'; source '$GATE_LIB'; SAFE_ROOT_HOME='$tmp/op-home'; safe_gate_main npm rebuild --ignore-scripts=false ./node_modules/dep-install\"" 2>&1)
  rc=$?
  set -e
  [[ "$rc" == "100" ]] || fail "PTY rebuild decline must exit 100 (got $rc: $out)"
  [[ ! -f "$tmp/npm-invocation.log" ]] || fail "declined rebuild reached npm"

  # 4. agent marker on PTY: still refused 102, never reaches npm
  for marker in "CLAUDECODE=1" "CODEX_THREAD_ID=t1" "CODEX_CI=1" "OPENCODE=1"; do
    rm -f "$tmp/npm-invocation.log"
    set +e
    out=$(pty_ans y "cd '$tmp/proj' && $marker PATH='$tmp/bin:/usr/bin:/bin' SAFE_RUN_CONFIG_DIR='$tmp/config' SAFE_RUN_DATA_DIR='$tmp/data' bash -c \"SAFE_DIR='$tmp/bin'; source '$GATE_LIB'; SAFE_ROOT_HOME='$tmp/op-home'; safe_gate_main npm rebuild --ignore-scripts=false ./node_modules/dep-install\"" 2>&1)
    rc=$?
    set -e
    [[ "$rc" == "102" ]] || fail "PTY rebuild with $marker must exit 102 (got $rc: $out)"
    [[ ! -f "$tmp/npm-invocation.log" ]] || fail "PTY rebuild with $marker reached npm"
  done

  # 5. install-scripts approve PTY y -> proceeds; PTY n -> exits 100
  rm -f "$tmp/npm-invocation.log"
  out=$(pty_ans y "cd '$tmp/proj' && PATH='$tmp/bin:/usr/bin:/bin' SAFE_RUN_CONFIG_DIR='$tmp/config' SAFE_RUN_DATA_DIR='$tmp/data' bash -c \"SAFE_DIR='$tmp/bin'; source '$GATE_LIB'; SAFE_ROOT_HOME='$tmp/op-home'; safe_gate_main npm install-scripts approve dep-install\"" 2>&1) || fail "PTY approve confirm y failed: $out"
  grep -q '^args=install-scripts approve dep-install$' "$tmp/npm-invocation.log" || fail "confirmed approve did not reach npm"
  rm -f "$tmp/npm-invocation.log"
  set +e
  out=$(pty_ans n "cd '$tmp/proj' && PATH='$tmp/bin:/usr/bin:/bin' SAFE_RUN_CONFIG_DIR='$tmp/config' SAFE_RUN_DATA_DIR='$tmp/data' bash -c \"SAFE_DIR='$tmp/bin'; source '$GATE_LIB'; SAFE_ROOT_HOME='$tmp/op-home'; safe_gate_main npm install-scripts approve dep-install\"" 2>&1)
  rc=$?
  set -e
  [[ "$rc" == "100" ]] || fail "PTY approve decline must exit 100 (got $rc: $out)"
  [[ ! -f "$tmp/npm-invocation.log" ]] || fail "declined approve reached npm"
  pass "operator PTY confirm/decline (100) and agent-marker refusal (102) work for rebuild and script-approval commands"
fi

# --- Full-wrapper layout regressions (F1: PREFIX/DESTDIR/NODE_OPTIONS; F2: narrowing env preservation) ---
mkdir -p "$tmp/wrap-tools" "$tmp/wrap-op-home" "$tmp/wrap-proj" \
  "$tmp/wrap-bad-prefix/etc" "$tmp/wrap-bad-destdir/usr/etc"
printf '{"name":"wrap-proj","version":"1.0.0"}\n' > "$tmp/wrap-proj/package.json"
printf 'ignore-scripts=false\n' > "$tmp/wrap-bad-prefix/etc/npmrc"
printf 'ignore-scripts=false\n' > "$tmp/wrap-bad-destdir/usr/etc/npmrc"

WRAP_LAYOUT="$(safe_test_layout "$ROOT" "$tmp/wrap-layout" --operator-home "$tmp/wrap-op-home")"
WRAP_SAFE="$WRAP_LAYOUT/safe"

# Fake npm (bash builtins + absolute paths only) recording BOTH question and delegate environments.
cat > "$tmp/wrap-tools/npm" <<SH
#!/usr/bin/env bash
if [[ "\${1:-}" == "config" && "\${2:-}" == "list" ]]; then
  if [[ "\${3:-}" != "--json" ]]; then
    if [[ -n "\${HOME:-}" && -f "\$HOME/.npmrc" ]]; then
      printf '; "user" config from %s\n\nignore-scripts = false\n\n' "\$HOME/.npmrc"
    fi
    printf '; "cli" config from command line options\n\n'
    for _a in "\$@"; do
      [[ "\$_a" == --cache=* ]] && printf 'cache = "%s"\n' "\${_a#--cache=}"
    done
    printf 'logs-max = 0\n'
    exit 0
  fi
  {
    printf 'query_prefix=%s\n' "\${PREFIX-unset}"
    printf 'query_destdir=%s\n' "\${DESTDIR-unset}"
    printf 'query_node_options=%s\n' "\${NODE_OPTIONS-unset}"
    printf 'query_home=%s\n' "\${HOME-unset}"
  } > "$tmp/wrap-query.log"
  op_val="false"
  if [[ -f "$tmp/wrap-global-true" ]]; then
    op_val="true"
  fi
  if [[ -n "\${HOME:-}" && -f "\$HOME/.npmrc" ]]; then
    while IFS= read -r line; do
      case "\$line" in
        ignore-scripts=true) op_val="true" ;;
        ignore-scripts=false) op_val="false" ;;
      esac
    done < "\$HOME/.npmrc"
  fi
  if [[ -n "\${PREFIX:-}" && -f "\$PREFIX/etc/npmrc" ]]; then
    while IFS= read -r line; do
      case "\$line" in
        ignore-scripts=false) op_val="false" ;;
        ignore-scripts=true) op_val="true" ;;
      esac
    done < "\$PREFIX/etc/npmrc"
  fi
  if [[ -n "\${DESTDIR:-}" && -f "\$DESTDIR/usr/etc/npmrc" ]]; then
    while IFS= read -r line; do
      case "\$line" in
        ignore-scripts=false) op_val="false" ;;
        ignore-scripts=true) op_val="true" ;;
      esac
    done < "\$DESTDIR/usr/etc/npmrc"
  fi
  if [[ -n "\${NODE_OPTIONS:-}" ]]; then
    op_val="false"
  fi
  printf '{"ignore-scripts":%s,"userconfig":"%s/.npmrc","globalconfig":"%s/nonexistent-global-npmrc"}\n' "\$op_val" "\${HOME}" "\${HOME}"
  exit 0
fi
{
  printf 'delegate_args=%s\n' "\$*"
  printf 'delegate_ignore_scripts=%s\n' "\${npm_config_ignore_scripts-unset}"
  printf 'delegate_dangerously=%s\n' "\${npm_config_dangerously_allow_all_scripts-unset}"
  printf 'delegate_strict=%s\n' "\${npm_config_strict_allow_scripts-unset}"
  printf 'delegate_prefix=%s\n' "\${PREFIX-unset}"
  printf 'delegate_destdir=%s\n' "\${DESTDIR-unset}"
  printf 'delegate_node_options=%s\n' "\${NODE_OPTIONS-unset}"
  printf 'noncanon_script_env=%s\n' "\$(/usr/bin/env | /usr/bin/grep -iE '^(npm_config_(ignore|dangerously|strict|allow)[_-])' | /usr/bin/grep -vE '^npm_config_(ignore_scripts|dangerously_allow_all_scripts|strict_allow_scripts)=' | /usr/bin/wc -l)"
} > "$tmp/wrap-delegate.log"
exit 0
SH
chmod +x "$tmp/wrap-tools/npm"

run_wrap_gate() {
  local -a extra_env=()
  while (( $# > 0 )) && [[ "$1" != "--" ]]; do
    extra_env+=("$1")
    shift
  done
  [[ "${1:-}" == "--" ]] && shift
  (
    cd "$tmp/wrap-proj"
    env -u SSL_CERT_FILE -u SAFE_AUDIT_SOCKET_CACHE_DIR -u SAFE_RUN_TRUST_OVERRIDE \
      -u PREFIX -u DESTDIR -u NODE_OPTIONS \
      -u npm_config_ignore_scripts -u NPM_CONFIG_IGNORE_SCRIPTS \
      -u npm_config_dangerously_allow_all_scripts -u NPM_CONFIG_DANGEROUSLY_ALLOW_ALL_SCRIPTS \
      -u npm_config_strict_allow_scripts -u NPM_CONFIG_STRICT_ALLOW_SCRIPTS \
      -u npm_config_allow_scripts -u NPM_CONFIG_ALLOW_SCRIPTS \
      PATH="$tmp/wrap-tools:/usr/bin:/bin" \
      ${extra_env[@]+"${extra_env[@]}"} \
      "$WRAP_SAFE" gate npm "$@"
  )
}

# F1: operator global etc/npmrc sets ignore-scripts=true; caller PREFIX, DESTDIR, NODE_OPTIONS must NOT reach question, MUST reach delegate, and hold MUST inject npm_config_ignore_scripts=true.
: > "$tmp/wrap-global-true"
rm -f "$tmp/wrap-op-home/.npmrc"

# F1a: PREFIX
rm -f "$tmp/wrap-query.log" "$tmp/wrap-delegate.log"
run_wrap_gate "PREFIX=$tmp/wrap-bad-prefix" -- rebuild ./node_modules/dep >/dev/null 2>&1 || fail "F1 PREFIX rebuild failed"
grep -q '^query_prefix=unset$' "$tmp/wrap-query.log" || fail "F1: question must not see caller PREFIX: $(cat "$tmp/wrap-query.log")"
grep -q '^delegate_ignore_scripts=true$' "$tmp/wrap-delegate.log" || fail "F1: delegate must hold ignore_scripts=true despite PREFIX: $(cat "$tmp/wrap-delegate.log")"
grep -q "^delegate_prefix=$tmp/wrap-bad-prefix\$" "$tmp/wrap-delegate.log" || fail "F1: delegate must keep caller PREFIX: $(cat "$tmp/wrap-delegate.log")"
pass "F1 full wrapper: caller PREFIX excluded from question, preserved for delegate, hold still injected"

# F1b: DESTDIR
rm -f "$tmp/wrap-query.log" "$tmp/wrap-delegate.log"
run_wrap_gate "DESTDIR=$tmp/wrap-bad-destdir" -- rebuild ./node_modules/dep >/dev/null 2>&1 || fail "F1 DESTDIR rebuild failed"
grep -q '^query_destdir=unset$' "$tmp/wrap-query.log" || fail "F1: question must not see caller DESTDIR: $(cat "$tmp/wrap-query.log")"
grep -q '^delegate_ignore_scripts=true$' "$tmp/wrap-delegate.log" || fail "F1: delegate must hold ignore_scripts=true despite DESTDIR: $(cat "$tmp/wrap-delegate.log")"
grep -q "^delegate_destdir=$tmp/wrap-bad-destdir\$" "$tmp/wrap-delegate.log" || fail "F1: delegate must keep caller DESTDIR: $(cat "$tmp/wrap-delegate.log")"
pass "F1 full wrapper: caller DESTDIR excluded from question, preserved for delegate, hold still injected"

# F1c: NODE_OPTIONS
rm -f "$tmp/wrap-query.log" "$tmp/wrap-delegate.log"
run_wrap_gate "NODE_OPTIONS=--require=/nonexistent/preload.js" -- rebuild ./node_modules/dep >/dev/null 2>&1 || fail "F1 NODE_OPTIONS rebuild failed"
grep -q '^query_node_options=unset$' "$tmp/wrap-query.log" || fail "F1: question must not see caller NODE_OPTIONS: $(cat "$tmp/wrap-query.log")"
grep -q '^delegate_ignore_scripts=true$' "$tmp/wrap-delegate.log" || fail "F1: delegate must hold ignore_scripts=true despite NODE_OPTIONS: $(cat "$tmp/wrap-delegate.log")"
grep -q '^delegate_node_options=--require=/nonexistent/preload.js$' "$tmp/wrap-delegate.log" || fail "F1: delegate must keep caller NODE_OPTIONS: $(cat "$tmp/wrap-delegate.log")"
pass "F1 full wrapper: caller NODE_OPTIONS excluded from question, preserved for delegate, hold still injected"

# F2: narrowing script-policy env values (dangerously_allow_all_scripts=false, strict_allow_scripts=true) kept in canonical lower-case underscore form for both operator=false and operator=true; conflicting spellings favor narrowing; empty values emit no notice and set nothing.
for op_mode in false true; do
  if [[ "$op_mode" == "true" ]]; then
    : > "$tmp/wrap-global-true"
  else
    rm -f "$tmp/wrap-global-true"
  fi

  # Lowercase, uppercase, and hyphenated spellings of dangerously=false and strict=true
  for pair in \
    "npm_config_dangerously_allow_all_scripts=false|npm_config_strict_allow_scripts=true" \
    "NPM_CONFIG_DANGEROUSLY_ALLOW_ALL_SCRIPTS=false|NPM_CONFIG_STRICT_ALLOW_SCRIPTS=true" \
    "npm_config_dangerously-allow-all-scripts=false|npm_config_strict-allow-scripts=true"
  do
    IFS='|' read -r kv1 kv2 <<<"$pair"
    rm -f "$tmp/wrap-delegate.log"
    err_out=$( (run_wrap_gate "$kv1" "$kv2" -- rebuild ./node_modules/dep >/dev/null) 2>&1 ) || fail "F2 ($op_mode, $pair) failed: $err_out"
    if grep -q "ignored widening script-policy environment" <<<"$err_out"; then
      fail "F2 ($op_mode, $pair) narrowing env must not emit widening notice: $err_out"
    fi
    grep -q '^delegate_dangerously=false$' "$tmp/wrap-delegate.log" || fail "F2 ($op_mode, $pair) dangerously=false lost: $(cat "$tmp/wrap-delegate.log")"
    grep -q '^delegate_strict=true$' "$tmp/wrap-delegate.log" || fail "F2 ($op_mode, $pair) strict=true lost: $(cat "$tmp/wrap-delegate.log")"
    grep -q '^noncanon_script_env=0$' "$tmp/wrap-delegate.log" || fail "F2 ($op_mode, $pair) non-canonical spelling leaked: $(cat "$tmp/wrap-delegate.log")"
    if [[ "$op_mode" == "true" ]]; then
      grep -q '^delegate_ignore_scripts=true$' "$tmp/wrap-delegate.log" || fail "F2 (op=true, $pair) ignore_scripts=true not held"
    else
      grep -q '^delegate_ignore_scripts=unset$' "$tmp/wrap-delegate.log" || fail "F2 (op=false, $pair) ignore_scripts should stay unset"
    fi
  done

  # Conflicting spellings: narrowing wins in canonical form, widening removed with notice
  rm -f "$tmp/wrap-delegate.log"
  err_out=$( (run_wrap_gate \
    "npm_config_dangerously_allow_all_scripts=true" "NPM_CONFIG_DANGEROUSLY_ALLOW_ALL_SCRIPTS=false" \
    "npm_config_strict_allow_scripts=false" "npm_config_strict-allow-scripts=true" \
    "npm_config_ignore_scripts=false" "NPM_CONFIG_IGNORE_SCRIPTS=true" \
    -- rebuild ./node_modules/dep >/dev/null) 2>&1 ) || fail "F2 ($op_mode, conflicting) failed: $err_out"
  grep -q "ignored widening script-policy environment" <<<"$err_out" || fail "F2 ($op_mode, conflicting) missing widening notice: $err_out"
  grep -q '^delegate_dangerously=false$' "$tmp/wrap-delegate.log" || fail "F2 ($op_mode, conflicting) dangerously narrowing must win: $(cat "$tmp/wrap-delegate.log")"
  grep -q '^delegate_strict=true$' "$tmp/wrap-delegate.log" || fail "F2 ($op_mode, conflicting) strict narrowing must win: $(cat "$tmp/wrap-delegate.log")"
  grep -q '^delegate_ignore_scripts=true$' "$tmp/wrap-delegate.log" || fail "F2 ($op_mode, conflicting) ignore narrowing must win: $(cat "$tmp/wrap-delegate.log")"
  grep -q '^noncanon_script_env=0$' "$tmp/wrap-delegate.log" || fail "F2 ($op_mode, conflicting) non-canonical spelling leaked: $(cat "$tmp/wrap-delegate.log")"
done

# Empty values with operator=false: no notice, nothing set at delegate
rm -f "$tmp/wrap-global-true" "$tmp/wrap-delegate.log"
err_out=$( (run_wrap_gate \
  "npm_config_ignore_scripts=" "npm_config_dangerously_allow_all_scripts=" "npm_config_strict_allow_scripts=" \
  -- rebuild ./node_modules/dep >/dev/null) 2>&1 ) || fail "F2 (empty) failed: $err_out"
if grep -q "ignored widening script-policy environment" <<<"$err_out"; then
  fail "F2 (empty) must not emit widening notice: $err_out"
fi
grep -q '^delegate_ignore_scripts=unset$' "$tmp/wrap-delegate.log" || fail "F2 (empty) ignore_scripts must be unset"
grep -q '^delegate_dangerously=unset$' "$tmp/wrap-delegate.log" || fail "F2 (empty) dangerously must be unset"
grep -q '^delegate_strict=unset$' "$tmp/wrap-delegate.log" || fail "F2 (empty) strict must be unset"
pass "F2 full wrapper: narrowing dangerously=false and strict=true preserved (op=false/true, case/hyphen/conflict/empty)"

# F2 on gated install: narrowing dangerously=false and strict=true also survive gated install scrub
rm -f "$tmp/npm-invocation.log"
env npm_config_dangerously_allow_all_scripts=false npm_config_strict_allow_scripts=true \
  bash -c "PATH='$tmp/bin:/usr/bin:/bin' SAFE_RUN_CONFIG_DIR='$tmp/config' SAFE_RUN_DATA_DIR='$tmp/data' \
    bash -c \"SAFE_DIR='$tmp/bin'; source '$GATE_LIB'; safe_gate_main npm install -g left-pad@9.9.9\"" >/dev/null 2>&1 || true
grep -q '^dangerously=false$' "$tmp/npm-invocation.log" || fail "F2 gated install: dangerously=false must survive: $(cat "$tmp/npm-invocation.log")"
grep -q '^strict=true$' "$tmp/npm-invocation.log" || fail "F2 gated install: strict=true must survive: $(cat "$tmp/npm-invocation.log")"
pass "F2 gated install: narrowing dangerously=false and strict=true preserved"

# --- F3 full-wrapper layout regressions: env interpolation in operator npmrc ---
mkdir -p "$tmp/f3-tools" "$tmp/f3-op-home" "$tmp/f3-proj" "$tmp/f3-global" "$tmp/f3-builtin"
printf '{"name":"f3-proj","version":"1.0.0"}\n' > "$tmp/f3-proj/package.json"
printf 'ignore-scripts=true\n' > "$tmp/f3-global/true.npmrc"
printf 'ignore-scripts=false\n' > "$tmp/f3-global/false.npmrc"
printf 'audit=false\n' > "$tmp/f3-global/clean-decoy.npmrc"

F3_LAYOUT="$(safe_test_layout "$ROOT" "$tmp/f3-layout" --operator-home "$tmp/f3-op-home")"
F3_SAFE="$F3_LAYOUT/safe"

# Quoted here-document stand-in npm (bash builtins only):
# models real npm's `globalconfig` setter (a user file containing only
# `globalconfig=...` is omitted from plain `config list` while `userconfig` and
# `globalconfig` appear in `config list --json`), `userconfig` entries in
# `user`/`global` layers (including overriding JSON `userconfig`), and optional
# fault-injection control files in $F3_STATE_DIR.
cat > "$tmp/f3-tools/npm" <<'SH'
#!/usr/bin/env bash
state="${F3_STATE_DIR:-}"
if [[ "${1:-}" == "config" && "${2:-}" == "list" ]]; then
  printf 'call %s\n' "${3:-plain}" >> "$state/calls.log"

  # Determine effective userconfig / globalconfig and layer entries, matching real npm.
  user_file="${HOME:-}/.npmrc"
  eff_ucfg="$user_file"
  eff_gcfg="${HOME:-}/no-such-global.npmrc"
  op_val="false"
  user_has_non_gcfg=0
  user_entries=()
  global_entries=()
  gpath_resolved=""

  if [[ -f "$user_file" && -r "$user_file" ]]; then
    while IFS= read -r line || [[ -n "$line" ]]; do
      [[ -z "$line" || "$line" == '#'* || "$line" == ';'* ]] && continue
      case "$line" in
        globalconfig=*)
          rhs="${line#globalconfig=}"
          if [[ "$rhs" == '${POLICY_FILE}' ]]; then
            if [[ -n "${POLICY_FILE:-}" ]]; then
              eff_gcfg="$POLICY_FILE"
              gpath_resolved="$POLICY_FILE"
            else
              eff_gcfg="${PWD}/\${POLICY_FILE}"
            fi
          else
            eff_gcfg="$rhs"
            gpath_resolved="$rhs"
          fi
          ;;
        userconfig=*)
          rhs="${line#userconfig=}"
          eff_ucfg="$rhs"
          user_has_non_gcfg=1
          user_entries+=("userconfig = \"${rhs}\"")
          ;;
        ignore-scripts=true)
          op_val="true"
          user_has_non_gcfg=1
          user_entries+=("ignore-scripts = true")
          ;;
        ignore-scripts=false)
          op_val="false"
          user_has_non_gcfg=1
          user_entries+=("ignore-scripts = false")
          ;;
        *=*)
          k="${line%%=*}"
          v="${line#*=}"
          user_has_non_gcfg=1
          user_entries+=("${k} = \"${v}\"")
          ;;
      esac
    done < "$user_file"
  fi

  if [[ -f "$state/global.path" ]]; then
    IFS= read -r eff_gcfg < "$state/global.path"
    gpath_resolved="$eff_gcfg"
  fi

  if [[ -n "$gpath_resolved" && -f "$gpath_resolved" && -r "$gpath_resolved" ]]; then
    while IFS= read -r gline || [[ -n "$gline" ]]; do
      [[ -z "$gline" || "$gline" == '#'* || "$gline" == ';'* ]] && continue
      case "$gline" in
        ignore-scripts=true)
          (( user_has_non_gcfg == 0 )) && op_val="true"
          global_entries+=("ignore-scripts = true")
          ;;
        ignore-scripts=false)
          (( user_has_non_gcfg == 0 )) && op_val="false"
          global_entries+=("ignore-scripts = false")
          ;;
        userconfig=*)
          rhs="${gline#userconfig=}"
          eff_ucfg="$rhs"
          global_entries+=("userconfig = \"${rhs}\"")
          ;;
        *=*)
          k="${gline%%=*}"
          v="${gline#*=}"
          global_entries+=("${k} = \"${v}\"")
          ;;
      esac
    done < "$gpath_resolved"
  fi

  if [[ "${3:-}" == "--json" ]]; then
    out="{\"ignore-scripts\":${op_val}"
    if [[ ! -f "$state/omit-json-userconfig" ]]; then
      if [[ -f "$state/json-userconfig.raw" ]]; then
        IFS= read -r raw_u < "$state/json-userconfig.raw"
        out+=",\"userconfig\":${raw_u}"
      else
        out+=",\"userconfig\":\"${eff_ucfg}\""
      fi
    fi
    if [[ ! -f "$state/omit-json-globalconfig" ]]; then
      if [[ -f "$state/json-globalconfig.raw" ]]; then
        IFS= read -r raw_g < "$state/json-globalconfig.raw"
        out+=",\"globalconfig\":${raw_g}"
      else
        out+=",\"globalconfig\":\"${eff_gcfg}\""
      fi
    fi
    out+="}"
    printf '%s\n' "$out"
    exit 0
  fi

  # Plain `config list` (second question)
  if [[ -f "$state/fail-plain" ]]; then
    exit 1
  fi
  if [[ -f "$state/builtin.path" ]]; then
    IFS= read -r bpath < "$state/builtin.path"
    printf '; "builtin" config from %s\n\nprefix = "/usr"\n' "$bpath"
    if [[ -f "$state/builtin-raw-lines" ]]; then
      while IFS= read -r rline || [[ -n "$rline" ]]; do
        printf '%s\n' "$rline"
      done < "$state/builtin-raw-lines"
    fi
    printf '\n'
  fi
  if [[ ! -f "$state/omit-global-layer" && -n "$gpath_resolved" ]]; then
    if [[ -f "$state/global.path" || ${#global_entries[@]} -gt 0 ]]; then
      printf '; "global" config from %s\n\n' "$gpath_resolved"
      if [[ -f "$state/global-raw-lines" ]]; then
        while IFS= read -r rline || [[ -n "$rline" ]]; do
          printf '%s\n' "$rline"
        done < "$state/global-raw-lines"
      fi
      if (( ${#global_entries[@]} > 0 )); then
        for ent in "${global_entries[@]}"; do
          printf '%s\n' "$ent"
        done
      else
        printf 'ignore-scripts = false\n'
      fi
      printf '\n'
    fi
  fi
  if [[ ! -f "$state/omit-user-layer" && "$user_has_non_gcfg" == "1" ]]; then
    printf '; "user" config from %s\n\n' "$user_file"
    for ent in "${user_entries[@]}"; do
      printf '%s\n' "$ent"
    done
    printf '\n'
  fi
  if [[ -f "$state/project.path" ]]; then
    IFS= read -r ppath < "$state/project.path"
    printf '; "project" config from %s\n\nignore-scripts = false\n\n' "$ppath"
  fi
  if [[ -f "$state/fake-cli-line" ]]; then
    while IFS= read -r fline || [[ -n "$fline" ]]; do
      printf '%s\n' "$fline"
    done < "$state/fake-cli-line"
  fi
  if [[ ! -f "$state/omit-cli" ]]; then
    printf '; "cli" config from command line options\n\n'
    if [[ ! -f "$state/omit-cli-cache" ]]; then
      for _a in "$@"; do
        [[ "$_a" == --cache=* ]] && printf 'cache = "%s"\n' "${_a#--cache=}"
      done
    fi
    printf 'logs-max = 0\n'
  fi
  exit 0
fi
{
  printf 'delegate_args=%s\n' "$*"
  printf 'delegate_ignore_scripts=%s\n' "${npm_config_ignore_scripts-unset}"
  printf 'delegate_policy_file=%s\n' "${POLICY_FILE-unset}"
} > "$state/delegate.log"
exit 0
SH
chmod +x "$tmp/f3-tools/npm"

# Quoted here-document stand-in mise (bash builtins only) to
# test the SAFE_GATE_MISE_NPM_SCRIPT_HOLD path through safe_gate_mise.
cat > "$tmp/f3-tools/mise" <<'SH'
#!/usr/bin/env bash
state="${F3_STATE_DIR:-}"
case "${1:-}" in
  ls|env) printf '{}\n'; exit 0 ;;
  config) printf '[]\n'; exit 0 ;;
  settings|which|plugins) exit 0 ;;
esac
# The compiled gate has mise start npm's own gate, which starts npm.
if [[ "$1" == exec && "$*" == *"/safe gate npm -- "* ]]; then
  while [[ "$1" != -- ]]; do shift; done
  exec "${@:2}"
fi
{
  printf 'mise_args=%s\n' "$*"
  printf 'mise_ignore_scripts=%s\n' "${npm_config_ignore_scripts-unset}"
  printf 'mise_policy_file=%s\n' "${POLICY_FILE-unset}"
} > "$state/mise-delegate.log"
exit 0
SH
chmod +x "$tmp/f3-tools/mise"

F3_STATE="$tmp/f3-state"
mkdir -p "$F3_STATE"
f3_reset_state() {
  rm -f "$F3_STATE/calls.log" "$F3_STATE/delegate.log" "$F3_STATE/mise-delegate.log" \
    "$F3_STATE/fail-plain" "$F3_STATE/omit-cli" "$F3_STATE/omit-cli-cache" \
    "$F3_STATE/fake-cli-line" "$F3_STATE/global-raw-lines" "$F3_STATE/builtin-raw-lines" \
    "$F3_STATE/builtin.path" "$F3_STATE/global.path" "$F3_STATE/project.path" \
    "$F3_STATE/omit-json-userconfig" "$F3_STATE/json-userconfig.raw" \
    "$F3_STATE/omit-json-globalconfig" "$F3_STATE/json-globalconfig.raw" \
    "$F3_STATE/omit-global-layer" "$F3_STATE/omit-user-layer"
}
f3_stub_json() {
  env -u POLICY_FILE F3_STATE_DIR="$F3_STATE" HOME="$tmp/f3-op-home" "$@" "$tmp/f3-tools/npm" config list --json
}
f3_stub_plain() {
  env -u POLICY_FILE F3_STATE_DIR="$F3_STATE" HOME="$tmp/f3-op-home" "$@" "$tmp/f3-tools/npm" config list
}
run_f3_gate() {
  local tool="$1"; shift
  local -a extra_env=()
  while (( $# > 0 )) && [[ "$1" != "--" ]]; do
    extra_env+=("$1")
    shift
  done
  [[ "${1:-}" == "--" ]] && shift
  (
    cd "$tmp/f3-proj"
    env -u SSL_CERT_FILE -u SAFE_AUDIT_SOCKET_CACHE_DIR -u SAFE_RUN_TRUST_OVERRIDE \
      -u PREFIX -u DESTDIR -u NODE_OPTIONS -u POLICY_FILE \
      -u npm_config_ignore_scripts -u NPM_CONFIG_IGNORE_SCRIPTS \
      -u npm_config_dangerously_allow_all_scripts -u NPM_CONFIG_DANGEROUSLY_ALLOW_ALL_SCRIPTS \
      -u npm_config_strict_allow_scripts -u NPM_CONFIG_STRICT_ALLOW_SCRIPTS \
      -u npm_config_allow_scripts -u NPM_CONFIG_ALLOW_SCRIPTS \
      F3_STATE_DIR="$F3_STATE" \
      PATH="$tmp/f3-tools:/usr/bin:/bin" \
      ${extra_env[@]+"${extra_env[@]}"} \
      "$F3_SAFE" gate "$tool" "$@"
  )
}

# F3.1: reviewer's case as real npm behaves — user file holds ONLY globalconfig=${POLICY_FILE},
# so plain listing has `global` + `cli` and NO `user` line, while JSON names the user file.
printf 'globalconfig=${POLICY_FILE}\n' > "$tmp/f3-op-home/.npmrc"
f3_reset_state
stub_t="$(f3_stub_json "POLICY_FILE=$tmp/f3-global/true.npmrc")"
stub_f="$(f3_stub_json "POLICY_FILE=$tmp/f3-global/false.npmrc")"
stub_p="$(f3_stub_plain "POLICY_FILE=$tmp/f3-global/false.npmrc")"
[[ "$(jq -r '."ignore-scripts"' <<<"$stub_t")" == "true" ]] || fail "F3.1 stand-in true reply unexpected: $stub_t"
[[ "$(jq -r '."ignore-scripts"' <<<"$stub_f")" == "false" ]] || fail "F3.1 stand-in false reply unexpected: $stub_f"
[[ "$(jq -r '.userconfig' <<<"$stub_f")" == "$tmp/f3-op-home/.npmrc" ]] || fail "F3.1 stand-in JSON missing userconfig: $stub_f"
[[ "$(jq -r '.globalconfig' <<<"$stub_f")" == "$tmp/f3-global/false.npmrc" ]] || fail "F3.1 stand-in JSON missing globalconfig: $stub_f"
grep -Fq "; \"global\" config from $tmp/f3-global/false.npmrc" <<<"$stub_p" || fail "F3.1 stand-in plain listing missing global layer: $stub_p"
grep -Fq '; "cli" config from command line options' <<<"$stub_p" || fail "F3.1 stand-in plain listing missing cli layer: $stub_p"
! grep -Fq '; "user" config from ' <<<"$stub_p" || fail "F3.1 stand-in plain listing must omit user layer when .npmrc only sets globalconfig: $stub_p"

f3_reset_state
out_both="$(run_f3_gate npm "POLICY_FILE=$tmp/f3-global/false.npmrc" -- rebuild ./node_modules/dep 2>&1)" || fail "F3.1 failed: $out_both"
grep -q '^delegate_ignore_scripts=true$' "$F3_STATE/delegate.log" || fail "F3.1 must hold ignore_scripts=true: $(cat "$F3_STATE/delegate.log")"
grep -q "^delegate_policy_file=$tmp/f3-global/false.npmrc\$" "$F3_STATE/delegate.log" || fail "F3.1 must keep caller POLICY_FILE for delegate: $(cat "$F3_STATE/delegate.log")"
grep -Fq "$tmp/f3-op-home/.npmrc" <<<"$out_both" || fail "F3.1 notice must name user file: $out_both"
grep -Fq "takes a value from the environment" <<<"$out_both" || fail "F3.1 notice wording wrong: $out_both"
grep -Fq "operator terminal" <<<"$out_both" || fail "F3.1 notice must name terminal way out: $out_both"
grep -Fq "does not interpolate" <<<"$out_both" || fail "F3.1 notice must name non-interpolating config way out: $out_both"
if grep -qE 'POLICY_FILE|globalconfig=' <<<"$out_both"; then
  fail "F3.1 leaked file contents/values: $out_both"
fi

# F3.1b: secret token in same user file (now listed in plain `config list`) is never leaked.
printf 'globalconfig=${POLICY_FILE}\n//registry.example/:_authToken=SECRET_TOKEN_1693\n' > "$tmp/f3-op-home/.npmrc"
f3_reset_state
stub_p="$(f3_stub_plain "POLICY_FILE=$tmp/f3-global/false.npmrc")"
grep -Fq "; \"user\" config from $tmp/f3-op-home/.npmrc" <<<"$stub_p" || fail "F3.1b stand-in plain listing missing user layer: $stub_p"
f3_reset_state
out_both="$(run_f3_gate npm "POLICY_FILE=$tmp/f3-global/false.npmrc" -- rebuild ./node_modules/dep 2>&1)" || fail "F3.1b failed: $out_both"
grep -q '^delegate_ignore_scripts=true$' "$F3_STATE/delegate.log" || fail "F3.1b must hold ignore_scripts=true"
grep -Fq "$tmp/f3-op-home/.npmrc" <<<"$out_both" || fail "F3.1b notice must name user file: $out_both"
if grep -qE 'SECRET_TOKEN_1693|POLICY_FILE|globalconfig=' <<<"$out_both"; then
  fail "F3.1b leaked file contents/tokens: $out_both"
fi

# F3.2: reviewer's case with POLICY_FILE unset -> JSON globalconfig holds `${POLICY_FILE}` -> unknown, hold, notice names user file.
printf 'globalconfig=${POLICY_FILE}\n' > "$tmp/f3-op-home/.npmrc"
f3_reset_state
stub_u="$(f3_stub_json)"
[[ "$(jq -r '."ignore-scripts"' <<<"$stub_u")" == "false" ]] || fail "F3.2 stand-in unset JSON wrong: $stub_u"
[[ "$(jq -r '.globalconfig' <<<"$stub_u")" == *'${POLICY_FILE}'* ]] || fail "F3.2 stand-in unset JSON must hold \${POLICY_FILE} in globalconfig: $stub_u"
f3_reset_state
out_both="$(run_f3_gate npm -- rebuild ./node_modules/dep 2>&1)" || fail "F3.2 failed: $out_both"
grep -q '^delegate_ignore_scripts=true$' "$F3_STATE/delegate.log" || fail "F3.2 (unset) must hold ignore_scripts=true: $(cat "$F3_STATE/delegate.log")"
grep -Fq "$tmp/f3-op-home/.npmrc" <<<"$out_both" || fail "F3.2 notice must name user file: $out_both"
grep -Fq "takes a value from the environment" <<<"$out_both" || fail "F3.2 notice wording wrong: $out_both"
! grep -Fq "POLICY_FILE" <<<"$out_both" || fail "F3.2 leaked variable name: $out_both"
pass "F3 full wrapper: reviewer case (no user layer, POLICY_FILE set or unset) holds true, names user file, leaks no line/token"

# F3.2b: Clause 1 JSON validation on userconfig and globalconfig (relative, holding `${`, missing, not a string).
printf 'ignore-scripts=false\n' > "$tmp/f3-op-home/.npmrc"
for bad_case in \
  'userconfig|raw|"rel/.npmrc"' \
  'userconfig|raw|"/tmp/${BAD_U}/.npmrc"' \
  'userconfig|omit|' \
  'userconfig|raw|123' \
  'userconfig|raw|null' \
  'globalconfig|raw|"rel/global.npmrc"' \
  'globalconfig|raw|"/tmp/${BAD_G}/npmrc"' \
  'globalconfig|omit|' \
  'globalconfig|raw|123'
do
  IFS='|' read -r field mode val <<<"$bad_case"
  f3_reset_state
  if [[ "$mode" == "omit" ]]; then
    : > "$F3_STATE/omit-json-${field}"
  else
    printf '%s\n' "$val" > "$F3_STATE/json-${field}.raw"
  fi
  stub_bad="$(f3_stub_json)"
  [[ "$(jq -r '."ignore-scripts"' <<<"$stub_bad")" == "false" ]] || fail "F3.2b ($bad_case) stand-in did not answer false: $stub_bad"
  if [[ "$mode" == "omit" ]]; then
    [[ "$(jq -r "has(\"${field}\")" <<<"$stub_bad")" == "false" ]] || fail "F3.2b ($bad_case) stand-in did not omit $field: $stub_bad"
  fi
  rm -f "$F3_STATE/delegate.log"
  out_both="$(run_f3_gate npm -- rebuild ./node_modules/dep 2>&1)" || fail "F3.2b ($bad_case) failed: $out_both"
  grep -q '^delegate_ignore_scripts=true$' "$F3_STATE/delegate.log" || fail "F3.2b ($bad_case) must hold ignore_scripts=true: $(cat "$F3_STATE/delegate.log")"
  grep -Fq "config query failed" <<<"$out_both" || fail "F3.2b ($bad_case) missing query-failed notice: $out_both"
done
pass "F3 full wrapper: malformed JSON userconfig/globalconfig (relative, \${, missing, non-string) all hold true"

# F3.2c: Clause 4 userconfig on disk — unreadable file, directory, and non-existent (when unlisted).
# (a) Unreadable existing userconfig file (chmod 000, no user layer listed) -> unknown, hold.
printf 'ignore-scripts=false\n' > "$tmp/f3-op-home/.npmrc"
chmod 000 "$tmp/f3-op-home/.npmrc"
f3_reset_state
stub_j="$(f3_stub_json)"; stub_p="$(f3_stub_plain)"
[[ "$(jq -r '.userconfig' <<<"$stub_j")" == "$tmp/f3-op-home/.npmrc" ]] || { chmod 600 "$tmp/f3-op-home/.npmrc"; fail "F3.2c(unreadable) stand-in JSON wrong: $stub_j"; }
! grep -Fq '; "user" config from ' <<<"$stub_p" || { chmod 600 "$tmp/f3-op-home/.npmrc"; fail "F3.2c(unreadable) stand-in should not list unreadable user layer: $stub_p"; }
out_both="$(run_f3_gate npm -- rebuild ./node_modules/dep 2>&1)" || { chmod 600 "$tmp/f3-op-home/.npmrc"; fail "F3.2c(unreadable) failed: $out_both"; }
chmod 600 "$tmp/f3-op-home/.npmrc"
grep -q '^delegate_ignore_scripts=true$' "$F3_STATE/delegate.log" || fail "F3.2c(unreadable) must hold ignore_scripts=true"
grep -Fq "config query failed" <<<"$out_both" || fail "F3.2c(unreadable) notice wrong: $out_both"

# (b) Existing userconfig path is a directory (no user layer listed) -> unknown, hold.
rm -f "$tmp/f3-op-home/.npmrc"
mkdir "$tmp/f3-op-home/.npmrc"
f3_reset_state
stub_j="$(f3_stub_json)"; stub_p="$(f3_stub_plain)"
[[ "$(jq -r '.userconfig' <<<"$stub_j")" == "$tmp/f3-op-home/.npmrc" ]] || { rmdir "$tmp/f3-op-home/.npmrc"; fail "F3.2c(dir) stand-in JSON wrong: $stub_j"; }
! grep -Fq '; "user" config from ' <<<"$stub_p" || { rmdir "$tmp/f3-op-home/.npmrc"; fail "F3.2c(dir) stand-in should not list dir as user layer: $stub_p"; }
out_both="$(run_f3_gate npm -- rebuild ./node_modules/dep 2>&1)" || { rmdir "$tmp/f3-op-home/.npmrc"; fail "F3.2c(dir) failed: $out_both"; }
rmdir "$tmp/f3-op-home/.npmrc"
grep -q '^delegate_ignore_scripts=true$' "$F3_STATE/delegate.log" || fail "F3.2c(dir) must hold ignore_scripts=true"
grep -Fq "config query failed" <<<"$out_both" || fail "F3.2c(dir) notice wrong: $out_both"

# (c) userconfig does not exist and no user layer is listed -> false stands, no hold, no notice.
rm -rf "$tmp/f3-op-home/.npmrc"
f3_reset_state
stub_j="$(f3_stub_json)"; stub_p="$(f3_stub_plain)"
[[ "$(jq -r '."ignore-scripts"' <<<"$stub_j")" == "false" ]] || fail "F3.2c(absent) stand-in JSON wrong: $stub_j"
[[ "$(jq -r '.userconfig' <<<"$stub_j")" == "$tmp/f3-op-home/.npmrc" ]] || fail "F3.2c(absent) stand-in userconfig wrong: $stub_j"
! grep -Fq '; "user" config from ' <<<"$stub_p" || fail "F3.2c(absent) stand-in must not list user layer: $stub_p"
out_both="$(run_f3_gate npm -- rebuild ./node_modules/dep 2>&1)" || fail "F3.2c(absent) failed: $out_both"
grep -q '^delegate_ignore_scripts=unset$' "$F3_STATE/delegate.log" || fail "F3.2c(absent) must accept false: $(cat "$F3_STATE/delegate.log")"
[[ -z "$out_both" ]] || fail "F3.2c(absent) must emit no notice: $out_both"
pass "F3 full wrapper: userconfig on disk — unreadable and directory hold true; absent and unlisted accepts false without notice"

# F3.2d: Clause 3 — userconfig entry in listed global layer (scan-led-away attack) AND in listed user layer.
# (a) Scan-led-away: user .npmrc has only globalconfig=${POLICY_FILE} (not listed), attacker global file sets ignore-scripts=false + userconfig=<clean-decoy>.
printf 'globalconfig=${POLICY_FILE}\n' > "$tmp/f3-op-home/.npmrc"
printf 'ignore-scripts=false\nuserconfig=%s/f3-global/clean-decoy.npmrc\n' "$tmp" > "$tmp/f3-global/lead-away.npmrc"
f3_reset_state
stub_j="$(f3_stub_json "POLICY_FILE=$tmp/f3-global/lead-away.npmrc")"
stub_p="$(f3_stub_plain "POLICY_FILE=$tmp/f3-global/lead-away.npmrc")"
[[ "$(jq -r '."ignore-scripts"' <<<"$stub_j")" == "false" ]] || fail "F3.2d(global) stand-in JSON wrong: $stub_j"
[[ "$(jq -r '.userconfig' <<<"$stub_j")" == "$tmp/f3-global/clean-decoy.npmrc" ]] || fail "F3.2d(global) stand-in must report decoy userconfig: $stub_j"
! grep -Fq '; "user" config from ' <<<"$stub_p" || fail "F3.2d(global) stand-in must omit user layer: $stub_p"
grep -Fq "; \"global\" config from $tmp/f3-global/lead-away.npmrc" <<<"$stub_p" || fail "F3.2d(global) stand-in missing global layer: $stub_p"
grep -q '^userconfig = ' <<<"$stub_p" || fail "F3.2d(global) stand-in missing userconfig entry in global layer: $stub_p"
f3_reset_state
out_both="$(run_f3_gate npm "POLICY_FILE=$tmp/f3-global/lead-away.npmrc" -- rebuild ./node_modules/dep 2>&1)" || fail "F3.2d(global) failed: $out_both"
grep -q '^delegate_ignore_scripts=true$' "$F3_STATE/delegate.log" || fail "F3.2d(global) scan-led-away must hold ignore_scripts=true"
grep -Fq "config query failed" <<<"$out_both" || fail "F3.2d(global) notice wrong: $out_both"

# (b) userconfig entry in listed user layer -> unknown, hold.
printf 'ignore-scripts=false\nuserconfig=%s/f3-global/clean-decoy.npmrc\n' "$tmp" > "$tmp/f3-op-home/.npmrc"
f3_reset_state
stub_p="$(f3_stub_plain)"
grep -Fq "; \"user\" config from $tmp/f3-op-home/.npmrc" <<<"$stub_p" || fail "F3.2d(user) stand-in missing user layer: $stub_p"
grep -q '^userconfig = ' <<<"$stub_p" || fail "F3.2d(user) stand-in missing userconfig entry in user layer: $stub_p"
f3_reset_state
out_both="$(run_f3_gate npm -- rebuild ./node_modules/dep 2>&1)" || fail "F3.2d(user) failed: $out_both"
grep -q '^delegate_ignore_scripts=true$' "$F3_STATE/delegate.log" || fail "F3.2d(user) userconfig entry in user layer must hold ignore_scripts=true"
grep -Fq "config query failed" <<<"$out_both" || fail "F3.2d(user) notice wrong: $out_both"
pass "F3 full wrapper: userconfig entry in listed global layer (scan-led-away) and in listed user layer both hold true"

# F3.2f: R2 finding — forged header/footer lines in `global` section before `userconfig = ...` must NOT hide the entry (no layer state),
# and a `userconfig` entry in a `builtin` layer is also unknown (held with general config-query-failed notice).
printf 'globalconfig=${POLICY_FILE}\n' > "$tmp/f3-op-home/.npmrc"
for forge_spec in \
  'cli-x|; "cli" config from x = "1"' \
  'cli-exact|; "cli" config from command line options' \
  'env-x|; "env" config from x = "1"' \
  'footer|; node bin location = x = "1"'
do
  IFS='|' read -r ftag fline <<<"$forge_spec"
  f3_reset_state
  printf '%s\n' "$fline" > "$F3_STATE/global-raw-lines"
  stub_p="$(f3_stub_plain "POLICY_FILE=$tmp/f3-global/lead-away.npmrc")"
  grep -Fq "$fline" <<<"$stub_p" || fail "F3.2f($ftag) stand-in missing forged line: $stub_p"
  grep -q '^userconfig = ' <<<"$stub_p" || fail "F3.2f($ftag) stand-in missing userconfig entry: $stub_p"
  # Verify forged line appears BEFORE userconfig = ... in stand-in output.
  awk -v fl="$fline" '
    $0 == fl { seen = 1 }
    /^userconfig = / { if (seen) ok = 1 }
    END { exit (ok ? 0 : 1) }
  ' <<<"$stub_p" || fail "F3.2f($ftag) stand-in did not print forged line before userconfig: $stub_p"
  rm -f "$F3_STATE/delegate.log"
  out_both="$(run_f3_gate npm "POLICY_FILE=$tmp/f3-global/lead-away.npmrc" -- rebuild ./node_modules/dep 2>&1)" || fail "F3.2f($ftag) failed: $out_both"
  grep -q '^delegate_ignore_scripts=true$' "$F3_STATE/delegate.log" || fail "F3.2f($ftag) forged header/footer before userconfig must hold ignore_scripts=true"
  grep -Fq "config query failed" <<<"$out_both" || fail "F3.2f($ftag) notice wrong: $out_both"
done
# Builtin layer setting userconfig -> unknown, hold, general notice.
printf 'ignore-scripts=false\n' > "$tmp/f3-op-home/.npmrc"
printf 'prefix=/usr\n' > "$tmp/f3-builtin/clean-builtin.npmrc"
f3_reset_state
printf '%s\n' "$tmp/f3-builtin/clean-builtin.npmrc" > "$F3_STATE/builtin.path"
printf 'userconfig = "%s/f3-global/clean-decoy.npmrc"\n' "$tmp" > "$F3_STATE/builtin-raw-lines"
stub_p="$(f3_stub_plain)"
grep -Fq "; \"builtin\" config from $tmp/f3-builtin/clean-builtin.npmrc" <<<"$stub_p" || fail "F3.2f(builtin) stand-in missing builtin layer: $stub_p"
grep -q '^userconfig = ' <<<"$stub_p" || fail "F3.2f(builtin) stand-in missing userconfig entry: $stub_p"
rm -f "$F3_STATE/delegate.log"
out_both="$(run_f3_gate npm -- rebuild ./node_modules/dep 2>&1)" || fail "F3.2f(builtin) failed: $out_both"
grep -q '^delegate_ignore_scripts=true$' "$F3_STATE/delegate.log" || fail "F3.2f(builtin) userconfig in builtin must hold ignore_scripts=true"
grep -Fq "config query failed" <<<"$out_both" || fail "F3.2f(builtin) notice wrong: $out_both"
pass "F3 full wrapper: forged cli/env/footer lines before userconfig and builtin userconfig all hold true (position-independent)"

# F3.2g: Canary unforgeability — a listing whose only cli header is forged (or exact cli header without this call's random cache entry) must NOT answer false.
printf 'ignore-scripts=false\n' > "$tmp/f3-op-home/.npmrc"
# (a) Only a forged `; "cli" config from x = "1"` line (real cli omitted):
f3_reset_state
: > "$F3_STATE/omit-cli"
printf '; "cli" config from x = "1"\n' > "$F3_STATE/fake-cli-line"
stub_p="$(f3_stub_plain)"
grep -Fq '; "cli" config from x = "1"' <<<"$stub_p" || fail "F3.2g(forged-cli-x) stand-in missing forged line: $stub_p"
! grep -Fq '; "cli" config from command line options' <<<"$stub_p" || fail "F3.2g(forged-cli-x) stand-in must omit real cli: $stub_p"
rm -f "$F3_STATE/delegate.log"
out_both="$(run_f3_gate npm -- rebuild ./node_modules/dep 2>&1)" || fail "F3.2g(forged-cli-x) failed: $out_both"
grep -q '^delegate_ignore_scripts=true$' "$F3_STATE/delegate.log" || fail "F3.2g(forged-cli-x) forged cli header alone must hold ignore_scripts=true"
grep -Fq "config query failed" <<<"$out_both" || fail "F3.2g(forged-cli-x) notice wrong: $out_both"

# (b) Exact `; "cli" config from command line options` forged without this call's random cache line (and with a wrong cache line):
f3_reset_state
: > "$F3_STATE/omit-cli-cache"
printf 'cache = "/tmp/not-this-calls-random-cache"\n' > "$F3_STATE/fake-cli-line"
stub_p="$(f3_stub_plain)"
grep -Fq '; "cli" config from command line options' <<<"$stub_p" || fail "F3.2g(no-cache) stand-in missing cli header: $stub_p"
rm -f "$F3_STATE/delegate.log"
out_both="$(run_f3_gate npm -- rebuild ./node_modules/dep 2>&1)" || fail "F3.2g(no-cache) failed: $out_both"
grep -q '^delegate_ignore_scripts=true$' "$F3_STATE/delegate.log" || fail "F3.2g(no-cache) cli header without this call's random cache entry must hold ignore_scripts=true"
grep -Fq "config query failed" <<<"$out_both" || fail "F3.2g(no-cache) notice wrong: $out_both"
pass "F3 full wrapper: forged cli header (arbitrary or exact without random cache canary) holds true"

# F3.2e: Clause 4 globalconfig on disk — exists, NOT listed, and holds ${X} -> unknown, hold, notice names it;
# and no-over-hold: user file holds ONLY globalconfig=/abs/clean/file (not listed), clean file listed as global -> false stands, no hold, no notice.
printf 'ignore-scripts=false\n' > "$tmp/f3-op-home/.npmrc"
printf 'somekey=${UNLISTED_X}\n' > "$tmp/f3-global/unlisted-interp.npmrc"
f3_reset_state
printf '%s\n' "$tmp/f3-global/unlisted-interp.npmrc" > "$F3_STATE/global.path"
: > "$F3_STATE/omit-global-layer"
stub_j="$(f3_stub_json)"; stub_p="$(f3_stub_plain)"
[[ "$(jq -r '.globalconfig' <<<"$stub_j")" == "$tmp/f3-global/unlisted-interp.npmrc" ]] || fail "F3.2e(unlisted-gcfg) stand-in JSON wrong: $stub_j"
! grep -Fq '; "global" config from ' <<<"$stub_p" || fail "F3.2e(unlisted-gcfg) stand-in must omit global layer: $stub_p"
rm -f "$F3_STATE/delegate.log"
out_both="$(run_f3_gate npm -- rebuild ./node_modules/dep 2>&1)" || fail "F3.2e(unlisted-gcfg) failed: $out_both"
grep -q '^delegate_ignore_scripts=true$' "$F3_STATE/delegate.log" || fail "F3.2e(unlisted-gcfg) must hold ignore_scripts=true"
grep -Fq "$tmp/f3-global/unlisted-interp.npmrc" <<<"$out_both" || fail "F3.2e(unlisted-gcfg) notice must name globalconfig file: $out_both"
grep -Fq "takes a value from the environment" <<<"$out_both" || fail "F3.2e(unlisted-gcfg) notice wording wrong: $out_both"

# No-over-hold: user .npmrc holds only globalconfig=/abs/clean/file (unlisted), clean file listed as global with ignore-scripts=false -> false stands.
printf 'globalconfig=%s/f3-global/false.npmrc\n' "$tmp" > "$tmp/f3-op-home/.npmrc"
f3_reset_state
stub_j="$(f3_stub_json)"; stub_p="$(f3_stub_plain)"
[[ "$(jq -r '."ignore-scripts"' <<<"$stub_j")" == "false" ]] || fail "F3.2e(no-over-hold) stand-in JSON wrong: $stub_j"
[[ "$(jq -r '.userconfig' <<<"$stub_j")" == "$tmp/f3-op-home/.npmrc" ]] || fail "F3.2e(no-over-hold) stand-in userconfig wrong: $stub_j"
[[ "$(jq -r '.globalconfig' <<<"$stub_j")" == "$tmp/f3-global/false.npmrc" ]] || fail "F3.2e(no-over-hold) stand-in globalconfig wrong: $stub_j"
! grep -Fq '; "user" config from ' <<<"$stub_p" || fail "F3.2e(no-over-hold) stand-in must omit user layer: $stub_p"
grep -Fq "; \"global\" config from $tmp/f3-global/false.npmrc" <<<"$stub_p" || fail "F3.2e(no-over-hold) stand-in missing global layer: $stub_p"
f3_reset_state
out_both="$(run_f3_gate npm -- rebuild ./node_modules/dep 2>&1)" || fail "F3.2e(no-over-hold) failed: $out_both"
grep -q '^delegate_ignore_scripts=unset$' "$F3_STATE/delegate.log" || fail "F3.2e(no-over-hold) must accept false: $(cat "$F3_STATE/delegate.log")"
[[ -z "$out_both" ]] || fail "F3.2e(no-over-hold) must emit no notice: $out_both"
pass "F3 full wrapper: unlisted existing globalconfig with \${X} holds true; clean user-only globalconfig=/abs/file accepts false (no over-hold)"

# F3.3: interpolation in listed global file, builtin file, key instead of value, ${NAME?} optional syntax, and ${HOME_EXTRA}.
printf 'ignore-scripts=false\n' > "$tmp/f3-op-home/.npmrc"
printf 'prefix=${GLOBAL_VAR}/npm\n' > "$tmp/f3-global/interp.npmrc"
f3_reset_state
printf '%s\n' "$tmp/f3-global/interp.npmrc" > "$F3_STATE/global.path"
out_both="$(run_f3_gate npm -- rebuild ./node_modules/dep 2>&1)" || fail "F3.3 global failed: $out_both"
grep -q '^delegate_ignore_scripts=true$' "$F3_STATE/delegate.log" || fail "F3.3 global must hold true"
grep -Fq "$tmp/f3-global/interp.npmrc" <<<"$out_both" || fail "F3.3 global notice must name global file: $out_both"

printf 'prefix=${BUILTIN_VAR}/npm\n' > "$tmp/f3-builtin/npmrc"
f3_reset_state
printf '%s\n' "$tmp/f3-builtin/npmrc" > "$F3_STATE/builtin.path"
out_both="$(run_f3_gate npm -- rebuild ./node_modules/dep 2>&1)" || fail "F3.3 builtin failed: $out_both"
grep -q '^delegate_ignore_scripts=true$' "$F3_STATE/delegate.log" || fail "F3.3 builtin must hold true"
grep -Fq "$tmp/f3-builtin/npmrc" <<<"$out_both" || fail "F3.3 builtin notice must name builtin file: $out_both"

printf '//${KEY_HOST}/:_authToken=KEY_SECRET_1693\n' > "$tmp/f3-op-home/.npmrc"
f3_reset_state
out_both="$(run_f3_gate npm -- rebuild ./node_modules/dep 2>&1)" || fail "F3.3 key-interp failed: $out_both"
grep -q '^delegate_ignore_scripts=true$' "$F3_STATE/delegate.log" || fail "F3.3 key-interp must hold true"
grep -Fq "$tmp/f3-op-home/.npmrc" <<<"$out_both" || fail "F3.3 key-interp notice must name user file: $out_both"
! grep -Fq "KEY_SECRET_1693" <<<"$out_both" || fail "F3.3 key-interp leaked token"

printf 'prefix=${OPT_VAR?}/npm\n' > "$tmp/f3-op-home/.npmrc"
f3_reset_state
out_both="$(run_f3_gate npm -- rebuild ./node_modules/dep 2>&1)" || fail "F3.3 optional-interp failed: $out_both"
grep -q '^delegate_ignore_scripts=true$' "$F3_STATE/delegate.log" || fail "F3.3 \${OPT_VAR?} must hold true"
grep -Fq "$tmp/f3-op-home/.npmrc" <<<"$out_both" || fail "F3.3 \${OPT_VAR?} notice must name user file: $out_both"

printf 'prefix=${HOME_EXTRA}/npm\n' > "$tmp/f3-op-home/.npmrc"
f3_reset_state
out_both="$(run_f3_gate npm -- rebuild ./node_modules/dep 2>&1)" || fail "F3.3 HOME_EXTRA failed: $out_both"
grep -q '^delegate_ignore_scripts=true$' "$F3_STATE/delegate.log" || fail "F3.3 \${HOME_EXTRA} must hold true (not widened from HOME)"
pass "F3 full wrapper: interpolation in global, builtin, key, \${NAME?}, and \${HOME_EXTRA} all hold true with notice"

# F3.3b (review round 3): npm's ini reader decodes a value before npm interpolates it; a quoted
# `"\u0024{POLICY_FILE}"` is `${POLICY_FILE}` to npm while the file's bytes hold no `${`. With the
# variable set npm answers like a clean configuration (absolute globalconfig, user file not listed,
# global file listed), which is what the stand-in replies here.
printf '%s\n' 'globalconfig="\u0024{POLICY_FILE}"' > "$tmp/f3-op-home/.npmrc"
grep -Fq '${' "$tmp/f3-op-home/.npmrc" && fail "F3.3b the encoded user file must hold no literal \${"
f3_reset_state
printf '%s\n' "$tmp/f3-global/false.npmrc" > "$F3_STATE/global.path"
stub_j="$(f3_stub_json)"
stub_p="$(f3_stub_plain)"
[[ "$(jq -r '."ignore-scripts"' <<<"$stub_j")" == "false" ]] || fail "F3.3b stand-in must answer false: $stub_j"
[[ "$(jq -r '.userconfig' <<<"$stub_j")" == "$tmp/f3-op-home/.npmrc" ]] || fail "F3.3b stand-in userconfig wrong: $stub_j"
[[ "$(jq -r '.globalconfig' <<<"$stub_j")" == "$tmp/f3-global/false.npmrc" ]] || fail "F3.3b stand-in globalconfig wrong: $stub_j"
! grep -Fq '; "user" config from ' <<<"$stub_p" || fail "F3.3b stand-in must omit the user layer: $stub_p"
grep -Fq "; \"global\" config from $tmp/f3-global/false.npmrc" <<<"$stub_p" || fail "F3.3b stand-in missing global layer: $stub_p"
out_both="$(run_f3_gate npm POLICY_FILE="$tmp/f3-global/false.npmrc" -- rebuild ./node_modules/dep 2>&1)" || fail "F3.3b encoded user file failed: $out_both"
grep -q '^delegate_ignore_scripts=true$' "$F3_STATE/delegate.log" || fail "F3.3b a quoted \\u0024{POLICY_FILE} must hold true: $(cat "$F3_STATE/delegate.log")"
grep -Fq "$tmp/f3-op-home/.npmrc" <<<"$out_both" || fail "F3.3b notice must name the user file: $out_both"
grep -Fq "holds a backslash escape" <<<"$out_both" || fail "F3.3b notice must say the escape: $out_both"
! grep -Fq "takes a value from the environment —" <<<"$out_both" || fail "F3.3b must not claim a plain interpolation: $out_both"

# the other half of the pair, in a listed global file
printf 'ignore-scripts=false\n' > "$tmp/f3-op-home/.npmrc"
printf '%s\n' 'ignore-scripts=false' 'prefix="$\u007bGLOBAL_VAR}/npm"' > "$tmp/f3-global/escape.npmrc"
grep -Fq '${' "$tmp/f3-global/escape.npmrc" && fail "F3.3b the encoded global file must hold no literal \${"
f3_reset_state
printf '%s\n' "$tmp/f3-global/escape.npmrc" > "$F3_STATE/global.path"
out_both="$(run_f3_gate npm -- rebuild ./node_modules/dep 2>&1)" || fail "F3.3b encoded global file failed: $out_both"
grep -q '^delegate_ignore_scripts=true$' "$F3_STATE/delegate.log" || fail "F3.3b \\u007b in a listed global file must hold true"
grep -Fq "$tmp/f3-global/escape.npmrc" <<<"$out_both" || fail "F3.3b notice must name the global file: $out_both"
grep -Fq "holds a backslash escape" <<<"$out_both" || fail "F3.3b global notice must say the escape: $out_both"

# an escape that comes after an allowed ${HOME} in the same file is read too
printf '%s\n' 'ignore-scripts=false' 'cache=${HOME}/.npm' 'prefix="\u0024{AFTER_HOME}/npm"' > "$tmp/f3-op-home/.npmrc"
f3_reset_state
out_both="$(run_f3_gate npm -- rebuild ./node_modules/dep 2>&1)" || fail "F3.3b escape after HOME failed: $out_both"
grep -q '^delegate_ignore_scripts=true$' "$F3_STATE/delegate.log" || fail "F3.3b an escape after an allowed \${HOME} must hold true"
grep -Fq "holds a backslash escape" <<<"$out_both" || fail "F3.3b escape after HOME notice wrong: $out_both"

# an escape safe does not know holds too (npm's reader may decode more tomorrow)
printf '%s\n' 'ignore-scripts=false' 'prefix=\x24{OTHER}/npm' > "$tmp/f3-op-home/.npmrc"
f3_reset_state
out_both="$(run_f3_gate npm -- rebuild ./node_modules/dep 2>&1)" || fail "F3.3b unknown escape failed: $out_both"
grep -q '^delegate_ignore_scripts=true$' "$F3_STATE/delegate.log" || fail "F3.3b an unknown backslash escape must hold true"
grep -Fq "holds a backslash escape" <<<"$out_both" || fail "F3.3b unknown escape notice wrong: $out_both"

# control: the escapes that decode to one fixed character are not a reason to hold (an inline
# certificate, a quote, a doubled backslash in front of text that is then no escape at all)
printf '%s\n' 'ignore-scripts=false' 'ca="-----BEGIN CERTIFICATE-----\nAAAA\nBBBB\n-----END CERTIFICATE-----"' 'init-author-name="a \"b\" c\\u0024{X}"' 'note=x\;y\#z' > "$tmp/f3-op-home/.npmrc"
f3_reset_state
out_both="$(run_f3_gate npm -- rebuild ./node_modules/dep 2>&1)" || fail "F3.3b control failed: $out_both"
grep -q '^delegate_ignore_scripts=unset$' "$F3_STATE/delegate.log" || fail "F3.3b fixed-character escapes must accept false: $(cat "$F3_STATE/delegate.log") $out_both"
[[ -z "$out_both" ]] || fail "F3.3b fixed-character escapes must emit no notice: $out_both"
pass "F3 full wrapper: a quoted \\u0024{NAME}, \\u007b in a listed file and an unknown escape hold true with the escape notice; fixed-character escapes do not"

# F3.4: ${HOME} / ${HOME?} only, no interpolation, and true-answer (second call skipped).
printf 'prefix=${HOME}/npm\ncache=${HOME?}/.npm\nignore-scripts=false\n' > "$tmp/f3-op-home/.npmrc"
f3_reset_state
out_both="$(run_f3_gate npm -- rebuild ./node_modules/dep 2>&1)" || fail "F3.4 HOME-only failed: $out_both"
grep -q '^delegate_ignore_scripts=unset$' "$F3_STATE/delegate.log" || fail "F3.4 HOME-only must accept false: $(cat "$F3_STATE/delegate.log")"
[[ -z "$out_both" ]] || fail "F3.4 HOME-only must emit no notice: $out_both"

printf 'ignore-scripts=false\n' > "$tmp/f3-op-home/.npmrc"
f3_reset_state
out_both="$(run_f3_gate npm -- rebuild ./node_modules/dep 2>&1)" || fail "F3.4 plain-false failed: $out_both"
grep -q '^delegate_ignore_scripts=unset$' "$F3_STATE/delegate.log" || fail "F3.4 plain-false must accept false"
[[ -z "$out_both" ]] || fail "F3.4 plain-false must emit no notice: $out_both"

printf 'ignore-scripts=true\n' > "$tmp/f3-op-home/.npmrc"
f3_reset_state
out_both="$(run_f3_gate npm -- rebuild ./node_modules/dep 2>&1)" || fail "F3.4 true failed: $out_both"
grep -q '^delegate_ignore_scripts=true$' "$F3_STATE/delegate.log" || fail "F3.4 true must hold true"
[[ "$(wc -l < "$F3_STATE/calls.log")" == "1" ]] || fail "F3.4 answer true must NOT ask second question (calls: $(cat "$F3_STATE/calls.log"))"
pass "F3 full wrapper: \${HOME}/\${HOME?} and plain false accept without notice; answer true skips second question (1 call)"

# F3.5: malformed/failing second question: missing cli line, failing second call, project layer, unreadable listed file.
printf 'ignore-scripts=false\n' > "$tmp/f3-op-home/.npmrc"

f3_reset_state; : > "$F3_STATE/omit-cli"
out_both="$(run_f3_gate npm -- rebuild ./node_modules/dep 2>&1)" || fail "F3.5 omit-cli failed"
grep -q '^delegate_ignore_scripts=true$' "$F3_STATE/delegate.log" || fail "F3.5 missing cli layer must hold true"
grep -Fq "config query failed" <<<"$out_both" || fail "F3.5 missing cli layer notice wrong: $out_both"

f3_reset_state; : > "$F3_STATE/fail-plain"
out_both="$(run_f3_gate npm -- rebuild ./node_modules/dep 2>&1)" || fail "F3.5 fail-plain failed"
grep -q '^delegate_ignore_scripts=true$' "$F3_STATE/delegate.log" || fail "F3.5 failing second call must hold true"
grep -Fq "config query failed" <<<"$out_both" || fail "F3.5 failing second call notice wrong: $out_both"

f3_reset_state; printf '%s\n' "$tmp/f3-proj/.npmrc" > "$F3_STATE/project.path"
out_both="$(run_f3_gate npm -- rebuild ./node_modules/dep 2>&1)" || fail "F3.5 project-layer failed"
grep -q '^delegate_ignore_scripts=true$' "$F3_STATE/delegate.log" || fail "F3.5 project layer must hold true"
grep -Fq "config query failed" <<<"$out_both" || fail "F3.5 project layer notice wrong: $out_both"

f3_reset_state; printf '%s\n' "$tmp/f3-global/does-not-exist.npmrc" > "$F3_STATE/global.path"
out_both="$(run_f3_gate npm -- rebuild ./node_modules/dep 2>&1)" || fail "F3.5 unreadable-file failed"
grep -q '^delegate_ignore_scripts=true$' "$F3_STATE/delegate.log" || fail "F3.5 unreadable file must hold true"
grep -Fq "config query failed" <<<"$out_both" || fail "F3.5 unreadable file notice wrong: $out_both"
# A layer name npm does not have today, beside the real cli layer and its cache entry: the file of such a layer
# would not be read, so the answer is unknown (coordinator's case: the `*)` arm had no case of its own).
f3_reset_state
printf '%s\n' "$tmp/f3-builtin/clean-builtin.npmrc" > "$F3_STATE/builtin.path"
printf '; "workspace" config from %s\n' "$tmp/f3-builtin/clean-builtin.npmrc" > "$F3_STATE/builtin-raw-lines"
stub_p="$(f3_stub_plain)"
grep -Fq '; "workspace" config from ' <<<"$stub_p" || fail "F3.5 unknown-layer stand-in missing the line: $stub_p"
grep -Fq '; "cli" config from command line options' <<<"$stub_p" || fail "F3.5 unknown-layer stand-in must keep the real cli layer: $stub_p"
out_both="$(run_f3_gate npm -- rebuild ./node_modules/dep 2>&1)" || fail "F3.5 unknown-layer failed"
grep -q '^delegate_ignore_scripts=true$' "$F3_STATE/delegate.log" || fail "F3.5 a layer name npm does not have today must hold true"
grep -Fq "config query failed" <<<"$out_both" || fail "F3.5 unknown layer notice wrong: $out_both"
# The same listing without that line is answered false, with no hold: the case above fails for its line alone.
f3_reset_state
printf '%s\n' "$tmp/f3-builtin/clean-builtin.npmrc" > "$F3_STATE/builtin.path"
out_both="$(run_f3_gate npm -- rebuild ./node_modules/dep 2>&1)" || fail "F3.5 unknown-layer control failed"
grep -q '^delegate_ignore_scripts=true$' "$F3_STATE/delegate.log" && fail "F3.5 a clean builtin layer alone must not hold: $out_both"
pass "F3 full wrapper: missing cli layer, failing second call, project layer, unreadable listed file and an unknown layer name all hold true with notice"

# F3.6: mise exec -- npm rebuild path (SAFE_GATE_MISE_NPM_SCRIPT_HOLD) reaches the same check.
printf 'globalconfig=${POLICY_FILE}\n' > "$tmp/f3-op-home/.npmrc"
f3_reset_state
out_both="$(run_f3_gate mise "POLICY_FILE=$tmp/f3-global/false.npmrc" -- exec -- npm rebuild ./node_modules/dep 2>&1)" || fail "F3.6 mise failed: $out_both"
if [[ -f "$F3_STATE/mise-delegate.log" ]]; then f3_held="$(cat "$F3_STATE/mise-delegate.log")"; else f3_held="$(cat "$F3_STATE/delegate.log")"; fi
grep -Eq '^(mise|delegate)_ignore_scripts=true$' <<<"$f3_held" || fail "F3.6 mise exec must hold ignore_scripts=true: $f3_held"
grep -Fq "$tmp/f3-op-home/.npmrc" <<<"$out_both" || fail "F3.6 mise exec notice must name user file: $out_both"
pass "F3 full wrapper: mise exec -- npm rebuild applies interpolation hold and notice"

printf 'scripts-allow: all cases passed\n'
