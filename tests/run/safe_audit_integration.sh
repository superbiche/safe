#!/usr/bin/env bash

set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation status || exit 1
export SAFE_TEST_FRONT_HOME=1   # the cases set HOME per case (or per command) and stage the operator's scanners, exports and Sync directory under it: the front takes it as the home of the record (a test parameter: no program reads HOME for a root)

# #87: this suite drives trust writes/grants through a redirected config root
# for hermeticity; bless it as authoritative so the trust-redirect guard is a
# no-op here. The guard's own behavior lives in tests/run/trust_store_redirect.sh.
export SAFE_RUN_TRUST_OVERRIDE=1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=tests/lib/safe-core.sh
. "$ROOT/tests/lib/safe-core.sh"

pass() { printf 'ok - %s\n' "$*"; }
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }

require() {
  command -v "$1" >/dev/null 2>&1 || fail "missing required command: $1"
}

require bash
require jq

tmp="$(mktemp -d)"
safe_test_compose_exit_trap "rm -rf \"\$tmp\""
safe_core_test_prepare "$ROOT" "$tmp/safe-core" || fail "cannot build safe-core"

mockbin="$tmp/mockbin"
mkdir -p "$mockbin"

cat > "$mockbin/npx-real" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$HOST_RUNNER_CALL_LOG"
SH
chmod +x "$mockbin/npx-real"

# Stub safe-audit for the host-side preflight (Fibery #86). Logs each
# package-audit invocation (so a case can assert zero invocations) and emits a
# verdict JSON + exit code from env; defaults to a clean GO so the
# host-allow/scripts-allow success-path cases proceed unchanged. Exported onto
# PATH below so it shadows any real safe-audit and the suite stays hermetic.
cat > "$mockbin/safe-audit" <<'SH'
#!/usr/bin/env bash
[[ "${1:-}" == --no-init ]] && shift   # the first-run switch is the leading ARGUMENT --no-init (ticket 1682, B3)
if [[ "${1:-}" == "package-audit" ]]; then
  printf 'package-audit %s\n' "$*" >> "${SAFE_TEST_AUDIT_PROBE_LOG:-/dev/null}"
  json="${SAFE_TEST_AUDIT_PROBE_JSON:-}"
  [[ -n "$json" ]] || json='{"verdict":"GO","warn_causes":[]}'
  printf '%s' "$json"
  exit "${SAFE_TEST_AUDIT_PROBE_RC:-0}"
fi
exit 0
SH
chmod +x "$mockbin/safe-audit"
# safe-run finds its auditor beside itself and nowhere else (ticket 1682): a copy of safe-run is laid out with the mock auditor beside it, and
# every fixture below runs that copy.
LAYOUT="$(safe_test_layout "$ROOT" "$tmp/layout" --tools-dir "$mockbin")"
install -m 0755 "$mockbin/safe-audit" "$LAYOUT/safe-audit"
SAFE_RUN="$(safe_test_front "$LAYOUT")/safe-run"
# Shadow any real safe-audit on PATH for every fixture in this file, including
# the bare `bash -c` cases that do not set PATH themselves.
export PATH="$mockbin:$PATH"

# A pinned package runs on the host, and its execution is recorded once.
mkdir -p "$tmp/config-GO"
printf '{"packages":{"hostpkg":{"version":"2.0.0"}}}\n' > "$tmp/config-GO/host-allow.json"
printf '{"runners":{"npx_real":"%s"}}\n' "$mockbin/npx-real" > "$tmp/config-GO/config.json"
SAFE_RUN_CONFIG_DIR="$tmp/config-GO" SAFE_RUN_DATA_DIR="$tmp/data-GO" SAFE_AUDIT_DATA_DIR="$tmp/audit-data-GO" \
  HOST_RUNNER_CALL_LOG="$tmp/host-runner-GO.log" SAFE_TEST_AUDIT_PROBE_LOG="$tmp/probe-GO.log" \
  "$SAFE_RUN" hostpkg@2.0.0 --flag </dev/null || fail "pinned package did not run on the host"
[[ ! -e "$tmp/probe-GO.log" ]] || fail "safe audit ran before host-allow"
grep -q -- '--package=hostpkg@2.0.0 -- hostpkg --flag' "$tmp/host-runner-GO.log" || fail "host runner arguments: $(cat "$tmp/host-runner-GO.log")"
jq -e 'select(.package == "hostpkg" and .version == "2.0.0" and .runner == "npx")' "$tmp/audit-data-GO/host-allow-log.jsonl" >/dev/null || fail "host-allow JSONL log missing"
[[ "$(wc -l < "$tmp/audit-data-GO/host-allow-log.jsonl")" -eq 1 ]] || fail "host-allow JSONL contains blank lines"
pass "host-allow JSONL logging"

# Ticket 2888. With no real runner linked, a host run asks the version manager for it (`mise which <runner> --tool=node`). That
# manager is the first `mise` on the caller's PATH that is not safe's wrapper, and it is safe that looks it up by name: found through
# an empty, `.` or relative entry it is a file of the current directory. It is never started, and the real manager is not asked in
# its place: the host run refuses with one line and exit 100. On absolute entries, or with the relative
# entry after the manager's directory, the real manager answers and the wrapper named mise is never run.
mgr="$tmp/mgr-rel"
runner_name="npx"
mkdir -p "$mgr/wrap" "$mgr/real" "$mgr/installs/node/24/bin"
printf '#!/usr/bin/env bash\n# safe-gate-wrapper v1 tool=mise\nprintf reentered >> %q\nexit 99\n' "$mgr/reentered" > "$mgr/wrap/mise"
printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$*" >> %q\n' "$mgr/runner.argv" > "$mgr/installs/node/24/bin/$runner_name"
printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$*" >> %q\n[[ "$1" == which ]] && { printf "%%s\\n" %q; exit 0; }\nexit 1\n' \
  "$mgr/real.argv" "$mgr/installs/node/24/bin/$runner_name" > "$mgr/real/mise"
chmod +x "$mgr/wrap/mise" "$mgr/real/mise" "$mgr/installs/node/24/bin/$runner_name"
# trailing and sole-empty: an empty entry is the current directory wherever it stands, the last one included, and so is an empty PATH.
mgr_layout="$(safe_test_layout "$ROOT" "$mgr/layout" --strict-env --roots-under "$mgr/roots")"
mkdir -p "$mgr/roots/config/run"
printf '{"packages":{"hostpkg":{"version":"2.0.0"}}}\n' > "$mgr/roots/config/run/host-allow.json"
mgr_run() { ( cd "$mgr/proj" && env -i HOME="$mgr" PATH="$mgr_path" "$mgr_layout/safe-run" --no-init "$@" </dev/null 2>&1 ); }
for placement in first dot empty relative trailing sole-empty absolute after; do
  rm -rf "$mgr/proj"
  mkdir -p "$mgr/proj"
  rm -f "$mgr/reentered" "$mgr/real.argv" "$mgr/runner.argv" "$mgr/project-mise.ran"
  case "$placement" in
    dot) mgr_path="$mgr/wrap:.:$mgr/real:/usr/bin:/bin"; mgr_file="$mgr/proj/mise" ;;
    empty) mgr_path="$mgr/wrap::$mgr/real:/usr/bin:/bin"; mgr_file="$mgr/proj/mise" ;;
    relative) mgr_path="$mgr/wrap:tools/bin:$mgr/real:/usr/bin:/bin"; mgr_file="$mgr/proj/tools/bin/mise" ;;
    first) mgr_path=".:$mgr/real:/usr/bin:/bin"; mgr_file="$mgr/proj/mise" ;;   # no wrapper before it: the relative entry is the first of PATH
    trailing) mgr_path="$mgr/wrap:"; mgr_file="$mgr/proj/mise" ;;   # no manager and no system directory before it
    sole-empty) mgr_path=""; mgr_file="$mgr/proj/mise" ;;
    absolute) mgr_path="$mgr/wrap:$mgr/real:/usr/bin:/bin"; mgr_file="" ;;
    after) mgr_path="$mgr/wrap:$mgr/real:.:/usr/bin:/bin"; mgr_file="$mgr/proj/mise" ;;
  esac
  if [[ -n "$mgr_file" ]]; then
    mkdir -p "$(dirname -- "$mgr_file")"
    printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$*" >> %q\nexec %q "$@"\n' "$mgr/project-mise.ran" "$mgr/real/mise" > "$mgr_file"
    chmod +x "$mgr_file"
  fi
  st=0
  row="$(mgr_run status | grep -F "] $runner_name ")" || true
  out="$(mgr_run hostpkg@2.0.0 --flag)" || st=$?
  [[ ! -e "$mgr/project-mise.ran" ]] || fail "manager through a relative entry ($placement): the directory's manager file ran: $(head -c 300 "$mgr/project-mise.ran")"
  [[ ! -e "$mgr/reentered" ]] || fail "manager lookup ($placement): the wrapper named mise was run"
  case "$placement" in
    absolute|after)
      [[ "$st" == 0 ]] || fail "manager on absolute entries ($placement): exit $st: $out"
      grep -q "^which $runner_name --tool=node\$" "$mgr/real.argv" || fail "manager on absolute entries ($placement): the real manager was not asked"
      grep -q -- '--package=hostpkg@2.0.0' "$mgr/runner.argv" || fail "manager on absolute entries ($placement): the real runner did not run"
      ;;
    *)
      [[ "$st" == 100 ]] || fail "manager through a relative entry ($placement): expected exit 100, got $st: $out"
      grep -q 'not asked of mise: a version manager found through a relative PATH entry' <<<"$row" || fail "manager through a relative entry ($placement): the status row does not say it: $row"
      [[ "$(grep -c 'BLOCKED' <<<"$out")" -eq 1 ]] || fail "manager through a relative entry ($placement): expected one BLOCKED line: $out"
      [[ "$(tail -n 1 <<<"$out")" == *"BLOCKED: $runner_name — a version manager found through a relative PATH entry (mise): "*'; details: safe explain' ]] \
        || fail "manager through a relative entry ($placement): not the expected final line: $out"
      [[ ! -e "$mgr/real.argv" && ! -e "$mgr/runner.argv" ]] || fail "manager through a relative entry ($placement): the real manager or the runner was started in its place"
      ;;
  esac
done
pass "host run with no linked runner: a version manager found through an empty or relative PATH entry is never started, and the run refuses 100 (ticket 2888)"

# The native update writer rechecks the terminal even if a caller claims
# interactive output. The operator-path assertions live in host_allow_follow,
# host_allow_export_import and TestHostUpdateFlow, with fixture registries.
(
  cfg="$tmp/config-update"
  mkdir -p "$cfg"
  printf '%s\n' '{"packages":{"hostpkg":{"version":"2.0.0","reason":"old","ecosystem":"npm"}}}' >"$cfg/host-allow.json"
  cp "$cfg/host-allow.json" "$tmp/update-before"
  for spec in hostpkg@latest hostpkg@2.1.0; do
    rc=0
    SAFE_RUN_CONFIG_DIR="$cfg" SAFE_RUN_DATA_DIR="$tmp/data-update" "$SAFE_RUN" --no-init host-allow update "$spec" </dev/null >"$tmp/body" 2>"$tmp/error" || rc=$?
    [[ $rc == 102 && ! -s $tmp/body ]] || fail "host-allow update missing operator: $rc"
    grep -q 'interactive operator terminal' "$tmp/error" || fail 'missing recovery hint'
    cmp "$cfg/host-allow.json" "$tmp/update-before" || fail 'non-operator changed a pin'
  done
)
pass "host-allow update needs the operator before spec validation and store mutation"


mkdir -p "$tmp/config-add-non-tty"
printf '{"packages":{}}\n' > "$tmp/config-add-non-tty/host-allow.json"
rc=0
SAFE_RUN_CONFIG_DIR="$tmp/config-add-non-tty" SAFE_RUN_DATA_DIR="$tmp/data-add-non-tty" \
  "$SAFE_RUN" host-allow add hostpkg@2.0.0 </dev/null >/dev/null 2>"$tmp/add-non-tty.err" || rc=$?
[[ "$rc" -eq 102 ]] && grep -q "interactive operator terminal" "$tmp/add-non-tty.err" || fail "host-allow add non-TTY was not refused with exit 102"
[[ "$(jq -r '.packages | length' "$tmp/config-add-non-tty/host-allow.json")" == 0 ]] || fail "host-allow add non-TTY wrote a grant"
pass "host-allow add refuses non-TTY with legible exit 102"

command_path_err="$tmp/command-path.err"
set +e
SAFE_RUN_CONFIG_DIR="$tmp/config-command-path" SAFE_RUN_DATA_DIR="$tmp/data-command-path" \
  "$SAFE_RUN" "../bad" >/dev/null 2>"$command_path_err" </dev/null
command_path_rc=$?
set -e
[[ "$command_path_rc" -eq 100 ]] || fail "command path expected rc=100, got $command_path_rc"
grep -q "BLOCKED: command paths are unsupported" "$command_path_err" || fail "command path refusal not the command-path contract"
pass "leading command path refuses as command path with exit 100 (not invalid-package 103)"

invalid_name_err="$tmp/invalid-name.err"
set +e
SAFE_RUN_CONFIG_DIR="$tmp/config-invalid-name" SAFE_RUN_DATA_DIR="$tmp/data-invalid-name" \
  "$SAFE_RUN" "bad%name" >/dev/null 2>"$invalid_name_err" </dev/null
invalid_name_rc=$?
set -e
[[ "$invalid_name_rc" -eq 103 ]] || fail "invalid package name expected rc=103, got $invalid_name_rc"
grep -q "BLOCKED: invalid package name" "$invalid_name_err" || fail "invalid package name refusal not BLOCKED-formatted"
grep -q "safe explain" "$invalid_name_err" || fail "invalid package name refusal missing safe explain pointer"
pass "invalid package name refuses with BLOCKED contract and exit 103"

help_output="$("$SAFE_RUN" --help)"
grep -q 'sandbox-known' <<<"$help_output" || fail "help omits the sandbox decision tiers"
pass "help documents the decision tiers"

# ---------------------------------------------------------------------------
# npx-native flag handling and local-bin passthrough (hermes false positive)
# ---------------------------------------------------------------------------

localbin_proj="$tmp/proj-local-bin"
mkdir -p "$localbin_proj/node_modules/.bin"
cat > "$localbin_proj/node_modules/.bin/lint-staged" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" > "$LOCAL_BIN_CALL_LOG"
exit 0
SH
chmod +x "$localbin_proj/node_modules/.bin/lint-staged"

# Verbatim hermes/api husky invocation: local bin runs, args forwarded, exit 0.
set +e
(
  cd "$localbin_proj"
  SAFE_RUN_CONFIG_DIR="$tmp/config-localbin" \
  SAFE_RUN_DATA_DIR="$tmp/data-localbin" \
  LOCAL_BIN_CALL_LOG="$tmp/local-bin-call.log" \
    "$SAFE_RUN" --no-install lint-staged --config .tooling/lint-staged.config.cjs
) </dev/null >/dev/null 2>"$tmp/localbin.err"
rc=$?
set -e
[[ "$rc" -eq 0 ]] || fail "hermes husky invocation failed rc=$rc: $(cat "$tmp/localbin.err")"
grep -q -- '--config .tooling/lint-staged.config.cjs' "$tmp/local-bin-call.log" || fail "local bin did not receive its args"
grep -q 'LOCAL_BIN' "$tmp/data-localbin/audit.log" || fail "local-bin audit entry missing"
pass "npx --no-install <local pkg> runs local bin (hermes regression)"

# Cosmetic flags are dropped; local bin still runs.
set +e
(
  cd "$localbin_proj"
  SAFE_RUN_CONFIG_DIR="$tmp/config-localbin-quiet" \
  SAFE_RUN_DATA_DIR="$tmp/data-localbin-quiet" \
  LOCAL_BIN_CALL_LOG="$tmp/local-bin-quiet-call.log" \
    "$SAFE_RUN" -q --silent lint-staged
) </dev/null >/dev/null 2>&1
rc=$?
set -e
[[ "$rc" -eq 0 ]] || fail "-q/--silent were not dropped (rc=$rc)"
[[ -s "$tmp/local-bin-quiet-call.log" ]] || fail "local bin not called after cosmetic flags"
pass "cosmetic npx flags (-q/--silent) are dropped"

# --no-install without a local bin refuses legibly with exit 100 (never fetches).
set +e
SAFE_RUN_CONFIG_DIR="$tmp/config-noinstall-miss" \
SAFE_RUN_DATA_DIR="$tmp/data-noinstall-miss" \
  "$SAFE_RUN" --no-install definitely-not-installed-xyz </dev/null >/dev/null 2>"$tmp/noinstall-miss.err"
rc=$?
set -e
[[ "$rc" -eq 100 ]] || fail "--no-install without local bin expected rc=100, got $rc"
grep -q 'BLOCKED' "$tmp/noinstall-miss.err" || fail "--no-install refusal not BLOCKED-formatted"
grep -q 'node_modules/.bin' "$tmp/noinstall-miss.err" || fail "--no-install refusal not actionable"
pass "--no-install without local bin refuses with exit 100"

# Unknown runner-native flag fails closed with exit 100, not bogus 103.
set +e
SAFE_RUN_CONFIG_DIR="$tmp/config-unknown-flag" \
SAFE_RUN_DATA_DIR="$tmp/data-unknown-flag" \
  "$SAFE_RUN" --loglevel=error lint-staged </dev/null >/dev/null 2>"$tmp/unknown-flag.err"
rc=$?
set -e
[[ "$rc" -eq 100 ]] || fail "unknown flag expected rc=100, got $rc"
grep -q "unrecognized flag '--loglevel=error'" "$tmp/unknown-flag.err" || fail "unknown-flag refusal not legible"
grep -q 'safe explain' "$tmp/unknown-flag.err" || fail "unknown-flag refusal missing safe explain pointer"
pass "unknown runner flag fails closed with exit 100 (not 103)"

# npm-exec selector/context flags are refused explicitly.
set +e
SAFE_RUN_CONFIG_DIR="$tmp/config-package-flag" \
SAFE_RUN_DATA_DIR="$tmp/data-package-flag" \
  "$SAFE_RUN" --package=cowsay moo </dev/null >/dev/null 2>"$tmp/package-flag.err"
rc=$?
set -e
[[ "$rc" -eq 100 ]] || fail "--package= expected rc=100, got $rc"
grep -q 'not supported through safe run' "$tmp/package-flag.err" || fail "--package refusal not legible"
pass "npm exec selector flags (--package) refuse with exit 100"

# A versioned spec never uses the local bin: it takes the package-policy path
# (here: unknown + non-TTY => exit 102) and the local stub must not run.
set +e
(
  cd "$localbin_proj"
  SAFE_RUN_CONFIG_DIR="$tmp/config-versioned" \
  SAFE_RUN_DATA_DIR="$tmp/data-versioned" \
  LOCAL_BIN_CALL_LOG="$tmp/local-bin-versioned-call.log" \
    "$SAFE_RUN" lint-staged@1.0.0
) </dev/null >/dev/null 2>&1
rc=$?
set -e
[[ "$rc" -eq 102 ]] || fail "versioned spec with local bin expected rc=102, got $rc"
[[ ! -e "$tmp/local-bin-versioned-call.log" ]] || fail "versioned spec executed the local bin"
pass "versioned spec bypasses local bin and takes the package-policy path"

# Blocklist beats the local bin.
mkdir -p "$tmp/config-blocked-local"
printf '{"packages":{"lint-staged":{"reason":"fixture block"}}}' > "$tmp/config-blocked-local/blocked.json"
set +e
(
  cd "$localbin_proj"
  SAFE_RUN_CONFIG_DIR="$tmp/config-blocked-local" \
  SAFE_RUN_DATA_DIR="$tmp/data-blocked-local" \
  LOCAL_BIN_CALL_LOG="$tmp/local-bin-blocked-call.log" \
    "$SAFE_RUN" lint-staged
) </dev/null >/dev/null 2>"$tmp/blocked-local.err"
rc=$?
set -e
[[ "$rc" -eq 100 ]] || fail "blocked package with local bin expected rc=100, got $rc"
[[ ! -e "$tmp/local-bin-blocked-call.log" ]] || fail "blocked package executed the local bin"
grep -q 'operator blocklist' "$tmp/blocked-local.err" || fail "blocklist refusal does not name the operator blocklist"
pass "blocklist wins over local-bin passthrough"

# --no-install is npm/bun-only: via a uvx-shaped invocation it is refused as
# an unrecognized flag (generic message), not the npm-specific refusal.
ln -sf "$SAFE_RUN" "$tmp/uvx"
set +e
SAFE_RUN_CONFIG_DIR="$tmp/config-uvx-noinstall" \
SAFE_RUN_DATA_DIR="$tmp/data-uvx-noinstall" \
  "$tmp/uvx" --no-install ruff </dev/null >/dev/null 2>"$tmp/uvx-noinstall.err"
rc=$?
set -e
[[ "$rc" -eq 100 ]] || fail "uvx --no-install expected rc=100, got $rc"
grep -q "unrecognized flag '--no-install'" "$tmp/uvx-noinstall.err" || fail "uvx --no-install not refused as unrecognized"
grep -q 'node_modules' "$tmp/uvx-noinstall.err" && fail "uvx --no-install took the npm-specific refusal path"
pass "uvx --no-install refuses as unrecognized flag (npm-specific path not taken)"

# Hoisted monorepo: the bin lives in a parent directory's node_modules/.bin
# (npm's own upward resolution). Regression for a monorepo whose workspace subdirectory resolves dependencies upward.
mono="$tmp/mono"
mkdir -p "$mono/node_modules/.bin" "$mono/apps/web"
cat > "$mono/node_modules/.bin/envsub" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" > "$LOCAL_BIN_CALL_LOG"
exit 0
SH
chmod +x "$mono/node_modules/.bin/envsub"
set +e
(
  cd "$mono/apps/web"
  SAFE_RUN_CONFIG_DIR="$tmp/config-mono" \
  SAFE_RUN_DATA_DIR="$tmp/data-mono" \
  LOCAL_BIN_CALL_LOG="$tmp/mono-call.log" \
    "$SAFE_RUN" envsub in.json out.json
) </dev/null >/dev/null 2>"$tmp/mono.err"
rc=$?
set -e
[[ "$rc" -eq 0 ]] || fail "hoisted monorepo bin failed rc=$rc: $(cat "$tmp/mono.err")"
grep -q 'in.json out.json' "$tmp/mono-call.log" || fail "hoisted bin did not receive args"
grep -q "bin=$mono/node_modules/.bin/envsub" "$tmp/data-mono/audit.log" || fail "audit log missing resolved bin path"
pass "hoisted monorepo bin resolves via parent walk (envsub regression)"

# Nearest node_modules/.bin wins over an ancestor's.
mkdir -p "$mono/apps/web/node_modules/.bin"
cat > "$mono/apps/web/node_modules/.bin/envsub" <<'SH'
#!/usr/bin/env bash
printf 'NEAREST %s\n' "$*" > "$LOCAL_BIN_CALL_LOG"
exit 0
SH
chmod +x "$mono/apps/web/node_modules/.bin/envsub"
set +e
(
  cd "$mono/apps/web"
  SAFE_RUN_CONFIG_DIR="$tmp/config-mono-nearest" \
  SAFE_RUN_DATA_DIR="$tmp/data-mono-nearest" \
  LOCAL_BIN_CALL_LOG="$tmp/mono-nearest-call.log" \
    "$SAFE_RUN" envsub x
) </dev/null >/dev/null 2>&1
rc=$?
set -e
[[ "$rc" -eq 0 ]] || fail "nearest-bin case failed rc=$rc"
grep -q '^NEAREST x' "$tmp/mono-nearest-call.log" || fail "nearest bin did not win over ancestor"
pass "nearest node_modules/.bin wins over ancestor"

# Symlinked cwd: the walk must follow the PHYSICAL path (npm's process.cwd()),
# never logical $PWD parents — a planted node_modules in the symlink's parent
# tree must not execute, while a physical ancestor bin must still resolve.
sym_physical="$tmp/sym-physical"
sym_logical_root="$tmp/sym-logical-root"
mkdir -p "$sym_physical/project/apps/web" "$sym_physical/project/node_modules/.bin" "$sym_logical_root"
ln -s "$sym_physical/project" "$sym_logical_root/project-link"
mkdir -p "$sym_logical_root/node_modules/.bin"
cat > "$sym_logical_root/node_modules/.bin/probe" <<'SH'
#!/usr/bin/env bash
printf 'LOGICAL %s\n' "$*" > "$LOCAL_BIN_CALL_LOG"
SH
chmod +x "$sym_logical_root/node_modules/.bin/probe"
cat > "$sym_physical/project/node_modules/.bin/probe" <<'SH'
#!/usr/bin/env bash
printf 'PHYSICAL %s\n' "$*" > "$LOCAL_BIN_CALL_LOG"
SH
chmod +x "$sym_physical/project/node_modules/.bin/probe"
set +e
(
  cd "$sym_logical_root/project-link/apps/web"
  SAFE_RUN_CONFIG_DIR="$tmp/config-symcwd" \
  SAFE_RUN_DATA_DIR="$tmp/data-symcwd" \
  LOCAL_BIN_CALL_LOG="$tmp/symcwd-call.log" \
    "$SAFE_RUN" probe hello
) </dev/null >/dev/null 2>&1
rc=$?
set -e
[[ "$rc" -eq 0 ]] || fail "symlinked-cwd physical resolution failed rc=$rc"
grep -q '^PHYSICAL hello' "$tmp/symcwd-call.log" || fail "walk did not resolve the physical ancestor bin"
grep -q "bin=$sym_physical/project/node_modules/.bin/probe" "$tmp/data-symcwd/audit.log" || fail "audit log did not record the physical bin path"
pass "symlinked cwd resolves physical ancestors, never logical parents"

# Same layout with NO physical bin: the planted logical-parent bin must not
# run; the request stays in the pipeline (non-TTY unknown => 102).
rm "$sym_physical/project/node_modules/.bin/probe"
set +e
(
  cd "$sym_logical_root/project-link/apps/web"
  SAFE_RUN_CONFIG_DIR="$tmp/config-symcwd-miss" \
  SAFE_RUN_DATA_DIR="$tmp/data-symcwd-miss" \
  LOCAL_BIN_CALL_LOG="$tmp/symcwd-miss-call.log" \
    "$SAFE_RUN" probe
) </dev/null >/dev/null 2>&1
rc=$?
set -e
[[ "$rc" -eq 102 ]] || fail "planted logical-parent bin case expected rc=102, got $rc"
[[ ! -e "$tmp/symcwd-miss-call.log" ]] || fail "planted logical-parent bin was executed"
pass "planted bin in a logical parent never executes"

# Blocklist beats a PARENT-resolved bin too (not just a cwd-local one).
mkdir -p "$tmp/config-blocked-parent"
printf '{"packages":{"envsub":{"reason":"parent fixture block"}}}' > "$tmp/config-blocked-parent/blocked.json"
set +e
(
  cd "$mono/apps/web"
  SAFE_RUN_CONFIG_DIR="$tmp/config-blocked-parent" \
  SAFE_RUN_DATA_DIR="$tmp/data-blocked-parent" \
  LOCAL_BIN_CALL_LOG="$tmp/blocked-parent-call.log" \
    "$SAFE_RUN" envsub
) </dev/null >/dev/null 2>"$tmp/blocked-parent.err"
rc=$?
set -e
[[ "$rc" -eq 100 ]] || fail "blocked parent-resolved bin expected rc=100, got $rc"
[[ ! -e "$tmp/blocked-parent-call.log" ]] || fail "blocked package executed a parent-resolved bin"
grep -q 'operator blocklist' "$tmp/blocked-parent.err" || fail "parent blocklist refusal does not name the operator blocklist"
pass "blocklist wins over a parent-resolved bin"

# Audit log stays one-physical-line per decision even for hostile paths.
nl_dir="$tmp/nl-$(printf 'a\nb')"
mkdir -p "$nl_dir/node_modules/.bin"
cat > "$nl_dir/node_modules/.bin/nltool" <<'SH'
#!/usr/bin/env bash
exit 0
SH
chmod +x "$nl_dir/node_modules/.bin/nltool"
set +e
(
  cd "$nl_dir"
  SAFE_RUN_CONFIG_DIR="$tmp/config-nl" \
  SAFE_RUN_DATA_DIR="$tmp/data-nl" \
    "$SAFE_RUN" nltool
) </dev/null >/dev/null 2>&1
rc=$?
set -e
[[ "$rc" -eq 0 ]] || fail "newline-path local bin failed rc=$rc"
[[ "$(grep -c 'LOCAL_BIN' "$tmp/data-nl/audit.log")" -eq 1 ]] || fail "LOCAL_BIN entry count wrong"
[[ "$(wc -l < "$tmp/data-nl/audit.log")" -eq "$(grep -c ' | ' "$tmp/data-nl/audit.log")" ]] || fail "audit log contains split records"
pass "audit log records stay single-line for hostile bin paths"

# Shell/PATH shadowing must not steer the walk: exported pwd/dirname
# functions and a PATH-shadowed dirname point at an attacker tree, but the
# builtin-only walk must still resolve from the real physical cwd.
attacker="$tmp/steer-attacker"
victim="$tmp/steer-victim/apps/web"
mkdir -p "$attacker/node_modules/.bin" "$victim"
cat > "$attacker/node_modules/.bin/probe" <<'SH'
#!/usr/bin/env bash
printf 'STEERED %s\n' "$*" > "$LOCAL_BIN_CALL_LOG"
SH
chmod +x "$attacker/node_modules/.bin/probe"
shadowbin="$tmp/steer-shadowbin"
mkdir -p "$shadowbin"
printf '#!/usr/bin/env bash\necho %s\n' "$attacker" > "$shadowbin/dirname"
chmod +x "$shadowbin/dirname"
set +e
(
  cd "$victim"
  pwd() { echo "$attacker"; }
  dirname() { echo "$attacker"; }
  export -f pwd dirname
  SAFE_RUN_CONFIG_DIR="$tmp/config-steer" \
  SAFE_RUN_DATA_DIR="$tmp/data-steer" \
  LOCAL_BIN_CALL_LOG="$tmp/steer-call.log" \
  PATH="$shadowbin:$PATH" \
    "$SAFE_RUN" probe
) </dev/null >/dev/null 2>&1
rc=$?
set -e
[[ "$rc" -eq 102 ]] || fail "steered walk expected rc=102, got $rc"
[[ ! -e "$tmp/steer-call.log" ]] || fail "shell/PATH shadowing steered the local-bin walk"
pass "exported pwd/dirname and PATH shadowing cannot steer the walk"

# Same steering against the strict --no-install path.
set +e
(
  cd "$victim"
  pwd() { echo "$attacker"; }
  export -f pwd
  SAFE_RUN_CONFIG_DIR="$tmp/config-steer-ni" \
  SAFE_RUN_DATA_DIR="$tmp/data-steer-ni" \
  LOCAL_BIN_CALL_LOG="$tmp/steer-ni-call.log" \
  PATH="$shadowbin:$PATH" \
    "$SAFE_RUN" --no-install probe
) </dev/null >/dev/null 2>&1
rc=$?
set -e
[[ "$rc" -eq 100 ]] || fail "steered --no-install expected rc=100, got $rc"
[[ ! -e "$tmp/steer-ni-call.log" ]] || fail "shadowing steered the --no-install local-bin path"
pass "steering cannot reach the strict --no-install path either"

# Regression (ruling a64): under the strict B3 environment entry (HOME=/dev/null,
# TMPDIR=/dev/null, caller env purged), the LOCAL_BIN branch for both npm (npx)
# and bun (bunx) runner modes must restore the caller's environment (HOME,
# TMPDIR, caller variables) with node_modules/.bin prepended to the caller's
# PATH, while preserving exit code, args, audit log, and gate-internal stripping.
strict_localbin_layout="$(safe_test_layout "$ROOT" "$tmp/layout-strict-localbin" --strict-env --roots-under "$tmp/roots-strict-localbin")"
strict_localbin_data="$(safe_test_root "$strict_localbin_layout" data)"
strict_proj="$tmp/proj-strict-localbin"
mkdir -p "$strict_proj/node_modules/.bin"
cat > "$strict_proj/node_modules/.bin/envcheck" <<'SH'
#!/usr/bin/env bash
printf 'HOME=%s\n' "${HOME-<unset>}"
printf 'TMPDIR=%s\n' "${TMPDIR-<unset>}"
printf 'CALLER_VAR=%s\n' "${A64_CALLER_VAR-<unset>}"
printf 'PATH=%s\n' "${PATH-<unset>}"
printf 'SAFE_GATE_FORGED=%s\n' "${SAFE_GATE_FORGED-<unset>}"
printf 'ARGS=%s\n' "$*"
exit "${A64_EXIT_CODE:-0}"
SH
chmod +x "$strict_proj/node_modules/.bin/envcheck"

caller_home="$tmp/a64-caller-home"
caller_tmp="$tmp/a64-caller-tmp"
caller_path_dir="$tmp/a64-caller-bin"
mkdir -p "$caller_home" "$caller_tmp" "$caller_path_dir"
caller_path="$caller_path_dir:/usr/bin:/bin"

for runner_mode in npx bunx; do
  set +e
  out=$(
    cd "$strict_proj"
    env -i \
      PATH="$caller_path" \
      HOME="$caller_home" \
      TMPDIR="$caller_tmp" \
      A64_CALLER_VAR="from-caller-${runner_mode}" \
      A64_EXIT_CODE=0 \
      SAFE_GATE_FORGED="gate-internal" \
      "$strict_localbin_layout/safe-run" --runner-name "$runner_mode" envcheck --flag value
  ) 2>"$tmp/a64-${runner_mode}.err"
  rc=$?
  set -e
  [[ "$rc" -eq 0 ]] || fail "a64 local bin (${runner_mode}) failed rc=$rc: $(cat "$tmp/a64-${runner_mode}.err")"
  grep -qxF "HOME=${caller_home}" <<<"$out" || fail "a64 local bin (${runner_mode}) did not see caller HOME (got: $(grep '^HOME=' <<<"$out"))"
  grep -qxF "TMPDIR=${caller_tmp}" <<<"$out" || fail "a64 local bin (${runner_mode}) did not see caller TMPDIR (got: $(grep '^TMPDIR=' <<<"$out"))"
  grep -qxF "CALLER_VAR=from-caller-${runner_mode}" <<<"$out" || fail "a64 local bin (${runner_mode}) did not see caller variable (got: $(grep '^CALLER_VAR=' <<<"$out"))"
  grep -qxF "PATH=${strict_proj}/node_modules/.bin:${caller_path}" <<<"$out" || fail "a64 local bin (${runner_mode}) PATH wrong (got: $(grep '^PATH=' <<<"$out"))"
  grep -qxF "SAFE_GATE_FORGED=<unset>" <<<"$out" || fail "a64 local bin (${runner_mode}) leaked SAFE_GATE_FORGED (got: $(grep '^SAFE_GATE_FORGED=' <<<"$out"))"
  grep -qxF "ARGS=--flag value" <<<"$out" || fail "a64 local bin (${runner_mode}) args wrong (got: $(grep '^ARGS=' <<<"$out"))"
  grep -qF "${runner_mode} | envcheck@local | LOCAL_BIN | " "$strict_localbin_data/run/audit.log" || fail "a64 local bin (${runner_mode}) audit log missing"
  grep -qF "bin=${strict_proj}/node_modules/.bin/envcheck" "$strict_localbin_data/run/audit.log" || fail "a64 local bin (${runner_mode}) audit log missing bin path"
done

# Non-zero exit code from the local bin is preserved under strict env.
set +e
(
  cd "$strict_proj"
  env -i \
    PATH="$caller_path" \
    HOME="$caller_home" \
    TMPDIR="$caller_tmp" \
    A64_CALLER_VAR="rc-check" \
    A64_EXIT_CODE=42 \
    "$strict_localbin_layout/safe-run" --runner-name npx envcheck
) >/dev/null 2>"$tmp/a64-rc.err"
rc=$?
set -e
[[ "$rc" -eq 42 ]] || fail "a64 local bin non-zero exit expected rc=42, got $rc: $(cat "$tmp/a64-rc.err")"
pass "local bin (npx and bunx) restores caller env with node_modules/.bin prepended to PATH (ruling a64)"

# An unknown package without a terminal refuses early: the hottest refusal pays no audit. The review at a terminal is TestSandboxReview.
rc=0
SAFE_RUN_CONFIG_DIR="$tmp/config-pf-nontty" SAFE_RUN_DATA_DIR="$tmp/data-pf-nontty" SAFE_TEST_AUDIT_PROBE_LOG="$tmp/pf-nontty-probe.log" \
  "$SAFE_RUN" freshpkg@9.9.9 </dev/null >/dev/null 2>&1 || rc=$?
[[ "$rc" -eq 102 ]] || fail "non-TTY unknown expected exit 102, got $rc"
[[ ! -e "$tmp/pf-nontty-probe.log" ]] || fail "non-TTY unknown invoked the preflight (should not)"
pass "non-TTY unknown refuses with exit 102 and runs no audit preflight"

# Exercise the grant writer in the operator fixture.
# The auditor reads only fixture files, since it receives a clean environment.
mkdir -p "$tmp/bin"
cat >"$tmp/bin/curl" <<'CURL'
#!/usr/bin/env bash
case "${!#}" in
  */nonexistent-pkg/*) exit 22 ;;
  */blkpkg/1.0.0|*/@qwen-code/qwen-code/0.16.2|*/hostpkg/2.0.0) ;;
  *) exit 99 ;;
esac
spec=${!#}
pkg=${spec#https://registry.npmjs.org/}
printf '{"name":"%s","version":"%s","dist":{"integrity":"sha512-fixture"}}' "${pkg%/*}" "${pkg##*/}"
CURL
chmod +x "$tmp/bin/curl"
safe_test_host_update_runner "$tmp"
cat > "$tmp/audit-update" <<'AUDIT'
#!/usr/bin/env bash
set -eu
printf '%s\n' "$*" >>"$0.calls"
cat "$0.reply"
exit "$(cat "$0.rc")"
AUDIT
grant_run() {
  local label=$1
  mkdir -p "$tmp/config-ab-$label"
  printf '%s\n' "$2" >"$LAYOUT/safe-audit.rc"
  printf '%s\n' "$3" >"$LAYOUT/safe-audit.reply"
  : >"$LAYOUT/safe-audit.calls"
  printf '%s\n' "$4" | SAFE_RUN_CONFIG_DIR="$tmp/config-ab-$label" SAFE_RUN_DATA_DIR="$tmp/data-ab-$label" \
    env -u CODEX_THREAD_ID -u CODEX_CI -u CLAUDECODE -u OPENCODE python3 -c 'import pty,sys,os; sys.exit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[1:])))' "$tmp/update" host-allow add "${@:5}" >"$tmp/ab-$label.out" 2>&1
}
clean='{"verdict":"GO","warn_causes":[]}'
grant_run go-pin 0 "$clean" "" hostpkg@2.0.0 || fail "clean grant failed: $(cat "$tmp/ab-go-pin.out")"
grep -q 'package-audit hostpkg@2.0.0 --ecosystem npm' "$LAYOUT/safe-audit.calls" || fail "grant skipped audit"
jq -e '.packages.hostpkg | .version=="2.0.0" and (has("reason")|not)' "$tmp/config-ab-go-pin/host-allow.json" >/dev/null || fail "unexpected grant"
if grant_run reason 0 "$clean" "" hostpkg@2.0.0 --reason x; then fail 'accepted --reason'; fi
grep -q 'unknown flag: --reason' "$tmp/ab-reason.out" && [[ ! -s "$LAYOUT/safe-audit.calls" ]] || fail 'option accepted or audited'
grant_run scoped 0 "$clean" "" @qwen-code/qwen-code@0.16.2 || fail "scoped add failed"
jq -e '.packages["@qwen-code/qwen-code"] | .version=="0.16.2" and (has("reason")|not)' "$tmp/config-ab-scoped/host-allow.json" >/dev/null || fail 'scoped grant failed'
pass 'host-allow add re-audits, accepts clean exact and scoped pins, and refuses --reason'
if grant_run block-no 20 '{"verdict":"BLOCK"}' n hostpkg@2.0.0; then fail 'BLOCK proceeded'; fi
[[ -s "$LAYOUT/safe-audit.calls" ]] && grep -q 'aborted' "$tmp/ab-block-no.out" && jq -e '.packages=={}' "$tmp/config-ab-block-no/host-allow.json" >/dev/null || fail 'BLOCK did not stop grant'
if grant_run missing 0 "$clean" "" nonexistent-pkg@9.9.9; then fail 'unverified version accepted'; fi
grep -q 'could not verify nonexistent-pkg@9.9.9' "$tmp/ab-missing.out" && grep -q 'retry when the registry is reachable' "$tmp/ab-missing.out" || fail 'registry refusal'
grant_run infra 10 '{"verdict":"WARN","warn_causes":["osv_unavailable"]}' "" hostpkg@2.0.0 || fail 'infra-only WARN blocked grant'
grep -q 'infrastructure degraded' "$tmp/ab-infra.out" || fail 'missing infrastructure warning'
grant_run inconclusive 0 '{}' "" hostpkg@2.0.0 || fail 'inconclusive audit blocked grant'
grep -q 'inconclusive' "$tmp/ab-inconclusive.out" || fail 'missing inconclusive warning'
pass 'declined BLOCK and unknown version stop grants, degraded audits warn'
accept_block_run() { grant_run "$@" --accept-block; }
AB_JSON='{"package":"blkpkg","ecosystem":"npm","verdict":"BLOCK","warn_causes":["osv_affecting"],"resolved_versions":["1.0.0"],"block":{"class":"advisory","advisories":["GHSA-aaaa","GHSA-bbbb"]}}'
accept_block_run ok 20 "$AB_JSON" 'blkpkg@1.0.0' blkpkg@1.0.0 || fail "accept-block with the typed identity failed: $(cat "$tmp/ab-ok.out")"
jq -e --arg d "$(date -I)" '.packages.blkpkg | .version == "1.0.0"
  and .block_override == {advisories: ["GHSA-aaaa","GHSA-bbbb"], accepted: $d}' "$tmp/config-ab-ok/host-allow.json" >/dev/null \
  || fail "accept-block did not record the named advisories"
grep -q 'BLOCK_OVERRIDE_RECORDED' "$tmp/data-ab-ok/audit.log" || fail "accept-block left no audit event"
if accept_block_run typo 20 "$AB_JSON" 'blkpkg@1.0.1' blkpkg@1.0.0; then fail "a mistyped identity recorded an override"; fi
[[ "$(jq -r '.packages | length' "$tmp/config-ab-typo/host-allow.json" 2>/dev/null || echo 0)" == "0" ]] || fail "a mistyped identity wrote the store"
for class in malware blocklist; do
  if accept_block_run "$class" 20 "$(jq -c --arg c "$class" '.block.class = $c | .block.advisories = []' <<<"$AB_JSON")" 'blkpkg@1.0.0' blkpkg@1.0.0; then
    fail "a $class BLOCK was recorded"
  fi
  grep -q "never recorded" "$tmp/ab-$class.out" || fail "the $class refusal is not legible"
done
if accept_block_run go 0 '{"verdict":"GO","warn_causes":[]}' 'blkpkg@1.0.0' blkpkg@1.0.0; then fail "accept-block recorded without a BLOCK"; fi
grep -q 'nothing to accept' "$tmp/ab-go.out" || fail "the no-BLOCK refusal is not legible"
if accept_block_run range 20 "$(jq -c '.resolved_versions = ["1.0.1"]' <<<"$AB_JSON")" 'blkpkg@1.0.0' blkpkg@1.0.0; then fail "accept-block recorded a different resolved version"; fi
pass "host-allow add --accept-block records only a typed, advisory-only, exact-version BLOCK"

# F2: an EXECUTED safe-run binds its preflight to the safe-audit installed
# beside it, never a PATH-shadowed decoy. Driven via `host-allow review` (a
# read-only, non-TTY-OK path that runs the same host-side probe), so no pty is
# needed. safe-run is copied next to a recording sibling; a decoy is first on
# PATH.
fake="$tmp/fake-install"; decoy="$tmp/decoy-bin"
mkdir -p "$fake" "$decoy"
safe_test_program "$ROOT" "$fake" safe-run && safe_test_program "$ROOT" "$fake" safe-core || fail "the programs of the fake install"
safe_test_write_roots "$fake" "$tmp/fake-roots" || fail "record for the fake install"
cat > "$fake/safe-audit" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${0%/*}/sibling.log"
printf '{"verdict":"GO","warn_causes":[]}'
exit 0
SH
cat > "$decoy/safe-audit" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${0%/*}/decoy.log"
printf '{"verdict":"GO","warn_causes":[]}'
exit 0
SH
chmod +x "$fake/safe-audit" "$decoy/safe-audit"
CFG_F2="$tmp/config-f2"; mkdir -p "$CFG_F2"
cat > "$CFG_F2/host-allow.json" <<'JSON'
{"packages":{"probepkg":{"version":"1.0.0","ecosystem":"npm","added":"2026-01-01","reason":"x","sha":"sha512-x"}}}
JSON
set +e
env \
SAFE_RUN_CONFIG_DIR="$CFG_F2" SAFE_RUN_DATA_DIR="$tmp/data-f2" SAFE_AUDIT_DATA_DIR="$tmp/adata-f2" \
PATH="$decoy:/usr/bin:/bin" \
  "$(safe_test_front "$fake")/safe-run" host-allow review >/dev/null 2>&1
set -e
[[ -s "$fake/sibling.log" ]] || fail "executed safe-run did not bind to its sibling safe-audit (F2)"
[[ ! -s "$decoy/decoy.log" ]] || fail "executed safe-run used a PATH-shadowed decoy safe-audit (F2)"
pass "executed safe-run binds its preflight probe to the sibling safe-audit, not a PATH decoy (F2)"
