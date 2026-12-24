#!/usr/bin/env bash

set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1
# No case reads the suite's own stdin, and no case may ask the operator: safe-audit prompts when its stdin and stdout are a terminal, and reads the answer from /dev/tty. Started from a
# terminal the suite waited for an answer in the "missing tools" case; started there as a background job it was stopped by SIGTTIN (ticket 2949).
exec </dev/null
export SAFE_TEST_FRONT_HOME=1   # the cases set HOME per case (or per command) and stage the operator's scanners, exports and Sync directory under it: the front takes it as the home of the record (a test parameter: no program reads HOME for a root)

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/report-core" || exit 1
LAYOUT_OF_THE_SUITE="$(safe_test_default_layout "$ROOT")"   # the programs this suite runs: a layout of its own (never bin/ of the checkout: that would use the checkout's shared dev roots)
SAFE_AUDIT="$(safe_test_front "$LAYOUT_OF_THE_SUITE")/safe-audit"
INSTALL="$ROOT/install.sh"

pass() { printf 'ok - %s\n' "$*"; }
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }

require() {
  command -v "$1" >/dev/null 2>&1 || fail "missing required command: $1"
}

require bash
require jq
require curl
require tar

bash -n "$SAFE_AUDIT"
bash -n "$INSTALL"
pass "bash syntax"

SAFE_TEST_AUDIT="$SAFE_AUDIT" \
  bash -c '
    set -- --version
    source "$SAFE_TEST_AUDIT" >/dev/null
    sleep 30 &
    child=$!
    terminate_descendants
    ! kill -0 "$child" 2>/dev/null
  ' || fail "process cleanup did not stop child process"
pass "process cleanup stops child processes"

help_output="$("$SAFE_AUDIT" --help)"
grep -q 'safe audit capabilities \[--json\]' <<<"$help_output" || fail "help omits capabilities"
grep -q 'safe audit machine-audit \[--verbose\]' <<<"$help_output" || fail "help omits machine-audit --verbose"
grep -q '\[--deps-only | --full\]' <<<"$help_output" || fail "help omits scan mode options"
grep -q '\[--no-cache\]' <<<"$help_output" || fail "help omits scan --no-cache"
grep -q 'safe audit ioc --update' <<<"$help_output" || fail "help omits ioc --update"
grep -q 'safe audit setup --create-bundle' <<<"$help_output" || fail "help omits setup --create-bundle"
grep -q 'safe audit tools-scan \[--publish' <<<"$help_output" || fail "help omits tools-scan"
! grep -q 'binary-audit' <<<"$help_output" || fail "help still advertises the removed binary-audit"
pass "help output"

grep -q 'capabilities' "$ROOT/lib/completions/_safe" || fail "completion omits capabilities"
grep -q 'capabilities_opts=(--json)' "$ROOT/lib/completions/_safe" || fail "completion omits capabilities --json"
grep -q 'machine_audit_opts=(--all --machine --project --verbose --deps-only --full --no-cache --result-out --allow-missing-tools --pip-requirement)' "$ROOT/lib/completions/_safe" || fail "completion omits machine-audit mode options"
# Every option safe audit machine-audit advertises in --help must be completable: the
# old assertion pinned an exact list, so it passed precisely BECAUSE new flags
# were missing.
for scan_flag in $("$SAFE_AUDIT" --no-init help 2>/dev/null | grep -oE '^\s+safe audit machine-audit .*' | grep -oE -- '--[a-z-]+' | sort -u); do
  grep -q -- "$scan_flag" <<<"$(grep -E '^\s+machine_audit_opts=' "$ROOT/lib/completions/_safe")" || fail "completion omits scan flag: $scan_flag"
done
! grep -q 'binary-audit\|release-review' "$ROOT/lib/completions/_safe" || fail "completion still offers the removed binary-audit"
for scan_flag in $("$SAFE_AUDIT" --no-init help 2>/dev/null | grep -oE '^\s+safe audit tools-scan .*' | grep -oE -- '--[a-z-]+' | sort -u); do
  grep -q -- "$scan_flag" <<<"$(grep -E '^\s+tools_scan_opts=' "$ROOT/lib/completions/_safe")" || fail "completion omits tools-scan flag: $scan_flag"
done
for action in setup diff; do
  for flag in $(grep -E "^ +safe audit $action " <<<"$help_output" | grep -oE -- '--[a-z-]+' | sort -u); do
    grep -E "($action option|^[[:space:]]*${action}_opts=)" "$ROOT/lib/completions/_safe" | grep -qFw -- "$flag" ||
      fail "completion omits $action $flag"
  done
done
grep -Fq -- '--validate-path <path>' <<<"$help_output" || fail "setup help omits --validate-path"
grep -Eq 'safe audit diff .*--project' <<<"$help_output" || fail "diff help omits --project"
pass "completion output"

tmp="$(mktemp -d)"
safe_test_compose_exit_trap "rm -rf \"\$tmp\""

# Exercise the actual dispatch protocol before any mutable startup. Use
# inert handlers so a wrong plan cannot invoke a scanner or contact a host.
dispatch_root="$tmp/dispatch-roots"
dispatch_bin=$(safe_test_layout "$ROOT" "$tmp/dispatch" --roots-under "$dispatch_root")
dispatch_audit="$dispatch_bin/safe-audit"
# The shell's side of the dispatch protocol: these cases read its functions and break its compiled sibling. They go away with the shell.
dispatch_shell="$(safe_test_shell "$dispatch_bin" safe-audit)"
printf '%s\0' scanner-batch end >"$tmp/request"
rc=0
{
  "$dispatch_bin/safe-core" audit-dispatch >"$tmp/out" 2>"$tmp/err" || rc=$?
  cmp "$tmp/request" - || fail "retired dispatch consumed input"
} <"$tmp/request"
[[ $rc == 2 && ! -s "$tmp/out" && ! -s "$tmp/err" ]] || fail "retired dispatch returned a plan"
pass "retired audit dispatch refuses before reading the request"

for word in help -h --help ""; do
  "$dispatch_audit" "$word" >"$tmp/usage"
  cmp "$tmp/usage" "$ROOT/internal/auditcli/help.txt" || fail "audit help via $word"
done
"$dispatch_audit" >"$tmp/usage"
cmp "$tmp/usage" "$ROOT/internal/auditcli/help.txt" || fail "audit help without a command"
check_dispatch_error() {
  local error=$1 rc=0
  shift
  "$dispatch_audit" "$@" >"$tmp/out" 2>"$tmp/err" || rc=$?
  [[ $rc == 1 && ! -s "$tmp/out" && $(wc -l <"$tmp/err") == 1 ]] &&
    grep -Fq -- "$error" "$tmp/err" || fail "wrong audit refusal for $* (exit $rc)"
}
check_dispatch_error 'unknown command: private-unlisted' private-unlisted
check_dispatch_error 'usage: safe audit status' status --json
check_dispatch_error 'usage: safe audit tools-report' tools-report --json extra
check_dispatch_error 'unknown capabilities flag: --bad' capabilities --json --bad
check_dispatch_error 'unexpected argument for capabilities: extra' capabilities extra
check_dispatch_error 'unknown lockfile-support flag: extra' lockfile-support extra
check_dispatch_error '--result-out needs a file' --result-out
check_dispatch_error '--scratch needs a directory' --scratch "$tmp/not-here" help
check_dispatch_error '--socket-budget needs 1..99999 seconds' --socket-budget 0 help
check_dispatch_error '--fresh-budget needs 1..99999 seconds' --fresh-budget 01 status
"$dispatch_audit" capabilities >"$tmp/cap-human"
"$dispatch_audit" capabilities --json >"$tmp/cap-json"
"$dispatch_audit" --no-init --version >/dev/null
[[ ! -e "$dispatch_root/config/audit/machines.json" && ! -e "$dispatch_root/data/audit/checks" ]] ||
  fail "help or invalid command created audit state"
pass "dispatch help, aliases and subcommand errors precede state initialization"

(
  set -- --no-init --version
  source "$dispatch_shell" >/dev/null
  ensure_dirs() { printf 'init\n'; if [[ "$1" == all ]]; then printf 'cache\n'; fi; }
  safe_scratch_ensure() { printf 'scratch\n'; }
  scanner_batch_command() { local row; read -r row; printf '%s/%s\n' "$1" "$row"; }
  package_audit_command() { printf '%s/%s/%s/%s\n' "$SAFE_AUDIT_RESULT_OUT" "$SAFE_AUDIT_ARTIFACT_LOCKFILE" "$EVIDENCE_ONLY_RUN" "$*"; }
  run_dispatch() ( SAFE_AUDIT_NO_INIT=0; main "$@"; )
  [[ $(run_dispatch scanner-batch --evidence <<<"request") == $'scratch\ninit\n--evidence/request' ]] || exit 1
  [[ $(run_dispatch --result-out a --artifact-lockfile b check --installer --evidence-only) == $'scratch\ninit\ncache\na/b/0/--installer --evidence-only' ]] || exit 1
  [[ $(run_dispatch package-audit --evidence-only) == $'scratch\n//1/--evidence-only' ]] || exit 1
  [[ $(run_dispatch --no-init check x) == $'scratch\n//0/x' ]] || exit 1
  mkdir "$tmp/"$'scratch\n'
  package_audit_command() {
    [[ "$TMPDIR" == "$tmp/"$'scratch\n' && "$SAFE_AUDIT_RESULT_OUT" == "--no-init" &&
       "$SAFE_AUDIT_ARTIFACT_LOCKFILE" == "--socket-consent" && -z "$SAFE_AUDIT_SOCKET_CONSENT" &&
       "$SAFE_AUDIT_SOCKET_TIMEOUT" == 99999 && "$SAFE_AUDIT_SOCKET_FRESH_SCAN_TIMEOUT" == 99998 ]] || exit 1
    printf 'bound\n'
  }
  [[ $(run_dispatch --scratch "$tmp/"$'scratch\n' --result-out first --result-out --no-init \
    --artifact-lockfile --socket-consent --socket-budget 99999 --fresh-budget 99998 check) == $'scratch\ninit\ncache\nbound' ]]
) || fail "dispatch alias, stdin, initialization or package evidence"
pass "dispatch preserves batch stdin, gate channels, evidence options and scratch"

# Only an absent core gets standalone help. A damaged installed core must
# never redirect a command or silently fall back after sending a partial plan.
mv "$dispatch_bin/safe-core" "$dispatch_bin/original-core"
"$dispatch_shell" help >"$tmp/usage"
cmp "$tmp/usage" "$ROOT/internal/auditcli/help.txt" || fail "standalone help"
"$dispatch_shell" capabilities --json | jq -e '.capabilities.diff' >/dev/null || fail "standalone capabilities"
"$dispatch_shell" capabilities | cmp - "$tmp/cap-human" || fail "standalone capabilities text differs"
"$dispatch_shell" capabilities --json | cmp - "$tmp/cap-json" || fail "standalone capabilities JSON differs"
for reply in silent truncated legacy wrong mismatched extra failed consent skipped; do
  cat >"$dispatch_bin/safe-core" <<STUB
#!/usr/bin/env bash
cat >/dev/null
case "$reply" in
  silent) exit 0 ;;
  truncated) printf 'status\\0normal\\0\\0' ;;
  legacy) printf 'status\\0normal\\0\\0end\\0' ;;
  wrong) printf 'setup\\0normal\\0\\0all\\0end\\0' ;;
  mismatched) printf 'status\\0scratch\\0\\0all\\0end\\0' ;;
  extra) printf 'status\\0normal\\0\\0all\\0end\\0extra\\0' ;;
  failed) printf 'status\\0normal\\0\\0all\\0end\\0'; exit 3 ;;
  consent) printf 'status\\0normal\\0\\0all\\0--socket-consent\\0end\\0' ;;
  skipped) printf 'status\\0normal\\0\\0skip\\0end\\0' ;;
esac
STUB
  chmod +x "$dispatch_bin/safe-core"
  rc=0
  "$dispatch_shell" status >"$tmp/out" 2>"$tmp/err" || rc=$?
  [[ $rc == 3 && ! -s "$tmp/out" && ! -e "$dispatch_root/data/audit/checks" ]] &&
    grep -Fq 'dispatcher unusable' "$tmp/err" || fail "dispatcher accepted $reply"
done
pass "dispatch keeps standalone help and refuses incomplete or redirected replies"

cat >"$dispatch_bin/safe-core" <<'STUB'
#!/usr/bin/env bash
if [[ "$1" == audit-stores ]]; then exit 0; fi
exec "$(dirname "$0")/original-core" "$@"
STUB
rc=0
"$dispatch_shell" --version >"$tmp/out" 2>"$tmp/err" || rc=$?
[[ $rc == 1 && ! -s "$tmp/out" ]] && grep -Fq 'cannot initialize audit stores' "$tmp/err" || fail "silent store writer accepted"
mv -f "$dispatch_bin/original-core" "$dispatch_bin/safe-core"
"$dispatch_shell" --version >/dev/null
history="$dispatch_root/data/audit/host-allow-log.jsonl"
machines="$dispatch_root/config/audit/machines.json"
[[ -f "$history" && ! -s "$history" && -f "$dispatch_root/config/audit/tools.json" ]] || fail "first-run audit files"
jq -e '.machines.local.type == "local"' "$machines" >/dev/null || fail "first-run machine seed"
printf 'operator\n' >"$machines"
touch -d @123456 "$history"
"$dispatch_shell" -v >/dev/null
[[ $(stat -c %Y "$history") == 123456 && $(cat "$machines") == operator ]] || fail "startup touched history or replaced config"
pass "startup requires a store receipt and preserves existing configuration and history"

audit_version="$("$SAFE_AUDIT" --version | awk '{print $NF}')"
capabilities_json="$(
  SAFE_AUDIT_CONFIG_DIR="$tmp/cap-config" \
  SAFE_AUDIT_DATA_DIR="$tmp/cap-data" \
    "$SAFE_AUDIT" capabilities --json
)"
jq -e --arg version "$audit_version" '
  .command == "safe audit capabilities"
  and .version == $version
  and .capabilities == {
    "package-audit": true,
    "repo-audit": true,
    "machine-audit": true,
    "tools-scan": true,
    "ioc.lookup": true,
    "ioc.list": true,
    "ioc.update": true,
    "setup.machine": true,
    "setup.create-bundle": true,
    "diff": true,
    "status": true
  }
  and .versions == {}
  and .groups == {
    "top_level": {
      "package-audit": true,
      "repo-audit": true,
      "machine-audit": true,
      "tools-scan": true,
      "diff": true,
      "status": true
    },
    "ioc": {
      "lookup": true,
      "list": true,
      "update": true
    },
    "setup": {
      "machine": true,
      "create-bundle": true
    }
  }
' <<<"$capabilities_json" >/dev/null || fail "capabilities json contract changed"
[[ ! -e "$tmp/cap-data/checks" ]] || fail "capabilities wrote audit checks"
pass "capabilities json contract"

# binary-audit left with its only consumer; a stale caller gets the reason,
# not "unknown command".
set +e
removed_err="$(SAFE_AUDIT_CONFIG_DIR="$tmp/cap-config" SAFE_AUDIT_DATA_DIR="$tmp/cap-data" \
  "$SAFE_AUDIT" binary-audit release-review --versions 2>&1 >/dev/null)"
removed_rc=$?
set -e
[[ "$removed_rc" -eq 1 ]] || fail "removed binary-audit exited $removed_rc, expected 1"
grep -q 'binary-audit was removed after safe 1.66.1' <<<"$removed_err" || fail "removed binary-audit does not explain its removal: $removed_err"
[[ ! -e "$tmp/cap-data/checks" ]] || fail "removed binary-audit created audit state"
pass "removed binary-audit explains itself"

fixture="$tmp/cisa-kev.json"
fixture_url="file://$fixture"
today="$(date +%F)"
cat > "$fixture" <<JSON
{
  "title": "CISA Known Exploited Vulnerabilities Catalog",
  "catalogVersion": "test",
  "dateReleased": "${today}T00:00:00Z",
  "count": 2,
  "vulnerabilities": [
    {
      "cveID": "CVE-2026-0001",
      "vendorProject": "Example",
      "product": "Example Product",
      "vulnerabilityName": "Recent test vulnerability",
      "dateAdded": "$today",
      "shortDescription": "Test",
      "requiredAction": "Patch",
      "dueDate": "2026-06-01",
      "knownRansomwareCampaignUse": "Unknown",
      "notes": "",
      "cwes": ["CWE-79"]
    },
    {
      "cveID": "CVE-2020-0001",
      "vendorProject": "Example",
      "product": "Old Product",
      "vulnerabilityName": "Old test vulnerability",
      "dateAdded": "2020-01-01",
      "shortDescription": "Test",
      "requiredAction": "Patch",
      "dueDate": "2020-02-01",
      "knownRansomwareCampaignUse": "Unknown",
      "notes": "",
      "cwes": []
    }
  ]
}
JSON

# the KEV address is a constant of the auditor (ticket 1682, B3): this case lays out a copy whose constant is the fixture's
KEV_AUDIT="$(safe_test_front "$(safe_test_layout "$ROOT" "$tmp/kev-layout" --kev-url "$fixture_url")")/safe-audit"
SAFE_AUDIT_CONFIG_DIR="$tmp/config" \
SAFE_AUDIT_DATA_DIR="$tmp/data" \
  "$KEV_AUDIT" ioc --update --since 7d >/dev/null

jq -e '.strings == ["CVE-2026-0001"]' "$tmp/data/ioc/cisa-kev-ioc.json" >/dev/null || fail "ioc --update did not filter fixture"
pass "ioc update fixture"

scanroot="$tmp/scanroot"
mkdir -p "$scanroot"
printf 'marker CVE-2026-0001\n' > "$scanroot/marker.txt"

SAFE_AUDIT_CONFIG_DIR="$tmp/config-scan" \
SAFE_AUDIT_DATA_DIR="$tmp/data-scan" \
  "$KEV_AUDIT" ioc --update --since 7d --root "$scanroot" --machine local >/dev/null

result="$(find "$tmp/data-scan/ioc" -maxdepth 1 -type f -name '*cisa-kev.json' | sort | tail -n 1)"
[[ -n "$result" ]] || fail "ioc scan result not written"
jq -e '.scans[0].string_hits | length == 1' "$result" >/dev/null || fail "ioc scan did not find fixture marker"
pass "ioc update scan"

project="$tmp/project"
mkdir -p "$project/app" "$project/vendor" "$project/node_modules/pkg"
cat > "$project/.safe-audit" <<'YAML'
ignore:
  - vendor
YAML
printf '{}\n' > "$project/app/package-lock.json"
printf 'console.log("app")\n' > "$project/app/index.js"
printf '{}\n' > "$project/vendor/package-lock.json"
printf 'console.log("dependency")\n' > "$project/node_modules/pkg/index.js"

lockfiles="$(
  SAFE_AUDIT_CONFIG_DIR="$tmp/config-ignore" \
  SAFE_AUDIT_DATA_DIR="$tmp/data-ignore" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
  PROJECT_PATH="$project" \
    bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; gather_projects_from_source "$PROJECT_PATH"; printf "%s\n" "${CURRENT_LOCKFILES[@]}"'
)"
grep -q '/app/package-lock.json$' <<<"$lockfiles" || fail "ignore test missed app lockfile"
if grep -q '/vendor/package-lock.json$' <<<"$lockfiles"; then
  fail "ignore test included vendor lockfile"
fi
pass ".safe-audit ignore"

groups="$tmp/ignore-groups"
mkdir -p "$groups"/{keep,skip,drop}
printf 'ignore:\n  - @(skip|drop)\n' > "$groups/.safe-audit"
touch "$groups"/{keep,skip,drop}/yarn.lock
SAFE_TEST_AUDIT="$SAFE_AUDIT" FIXTURE="$groups" \
  bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null
    gather_projects_from_source "$FIXTURE" 0 source
    [[ "${#CURRENT_LOCKFILES[@]}" == 1 && "${CURRENT_LOCKFILES[0]}" == "$FIXTURE/keep/yarn.lock" ]]' || fail "extended ignore group"
pass "nearest configuration accepts Bash extended ignore groups"

pruned_files="$(
  SAFE_AUDIT_CONFIG_DIR="$tmp/config-prune" \
  SAFE_AUDIT_DATA_DIR="$tmp/data-prune" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
  PROJECT_PATH="$project" \
    bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; gather_projects_from_source "$PROJECT_PATH" 1 source; printf "%s\n" "${CURRENT_SOURCE_FILES[@]}"'
)"
grep -q '/app/package-lock.json$' <<<"$pruned_files" || fail "pruned find missed app lockfile"
if grep -q '/vendor/package-lock.json$' <<<"$pruned_files"; then
  fail "pruned find traversed ignored vendor directory"
fi
pass "ignored root directories are pruned"

stage="$tmp/stage"
SAFE_AUDIT_CONFIG_DIR="$tmp/config-stage" \
SAFE_AUDIT_DATA_DIR="$tmp/data-stage" \
SAFE_TEST_AUDIT="$SAFE_AUDIT" \
PROJECT_PATH="$project" \
STAGE_PATH="$stage" \
  bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; gather_stage_locally "$PROJECT_PATH" "$STAGE_PATH"'
[[ -f "$stage/app/package-lock.json" ]] || fail "staging missed app lockfile"
[[ -f "$stage/app/index.js" ]] || fail "source staging missed first-party source file"
[[ ! -e "$stage/vendor/package-lock.json" ]] || fail "staging copied ignored vendor lockfile"
[[ ! -e "$stage/node_modules/pkg/index.js" ]] || fail "source staging copied default-excluded node_modules"
pass "source staging honors project and default excludes"

exclude_args="$(
  SAFE_AUDIT_CONFIG_DIR="$tmp/config-excludes" \
  SAFE_AUDIT_DATA_DIR="$tmp/data-excludes" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
  PROJECT_PATH="$project" \
    bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; gather_projects_from_source "$PROJECT_PATH"; syft_exclude_args_for_current_scan' | tr '\0' '\n'
)"
grep -q '^\*\*/vendor$' <<<"$exclude_args" || fail "syft excludes omitted vendor pattern"
grep -q '^\*\*/vendor/\*\*$' <<<"$exclude_args" || fail "syft excludes omitted vendor subtree pattern"
# Syft rejects any pattern not beginning with './', '*/', or '**/' — and the
# rejection kills the whole scan. Every emitted pattern must be grammar-valid,
# whatever produced it.
if grep -Ev '^(--exclude|\./|\*\*/|\*/)' <<<"$exclude_args" | grep -q .; then
  fail "syft emitted a pattern syft's grammar rejects"
fi
pass "syft exclude args"

discovery_verbose="$(
  SAFE_AUDIT_CONFIG_DIR="$tmp/config-discovery-verbose" \
  SAFE_AUDIT_DATA_DIR="$tmp/data-discovery-verbose" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
  PROJECT_PATH="$project" \
    bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; SAFE_AUDIT_VERBOSE=1 gather_projects_from_source "$PROJECT_PATH"' 2>&1
)"
project_quoted="$(printf '%q' "$project")"
grep -Fq "verbose: project discovery: source=$project_quoted" <<<"$discovery_verbose" || fail "verbose discovery omitted source"
grep -Fq 'verbose: project discovery: manifests=2 lockfiles=1 project_roots=1 syft_excludes=2' <<<"$discovery_verbose" || fail "verbose discovery omitted counts"
grep -Fq "verbose: project root: $project_quoted" <<<"$discovery_verbose" || fail "verbose discovery omitted project root"
grep -Fq "verbose: lockfile: $project/app/package-lock.json" <<<"$discovery_verbose" || fail "verbose discovery omitted lockfile"
if grep -Fq "$project/vendor/package-lock.json" <<<"$discovery_verbose"; then
  fail "verbose discovery included ignored vendor lockfile"
fi
pass "verbose project discovery scope"

# The exclusion for a nested clone is literal in the walk as well as in
# Syft. The old find -path expression interpreted brackets in the clone's
# name as a pattern and pruned its real sibling instead.
literal="$tmp/literal"
mkdir -p "$literal/.git" "$literal/clone[1]/.git" "$literal/clone1" "$literal/dir"$'\n'
printf '{}\n' > "$literal/clone[1]/package-lock.json"
printf '{}\n' > "$literal/clone1/package-lock.json"
printf '{}\n' > "$literal/dir"$'\n/package.json'
SAFE_TEST_AUDIT="$SAFE_AUDIT" FIXTURE="$literal" DEST="$tmp/literal-stage" \
  bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null
    gather_stage_locally "$FIXTURE" "$DEST" source 0
    [[ "${#CURRENT_LOCKFILES[@]}" == 1 && "${CURRENT_LOCKFILES[0]}" == "$FIXTURE/clone1/package-lock.json" ]]' || fail "nested clone discovery treated the path as a glob"
[[ -f "$tmp/literal-stage/clone1/package-lock.json" && ! -e "$tmp/literal-stage/clone[1]" && -f "$tmp/literal-stage/dir"$'\n/package.json' ]] || fail "staging changed a literal directory name"
pass "literal clone names and newlines survive discovery and staging"

# Exercise the real collector with an incomplete core response even when
# the caller captures statuses and disables errexit.
for fault in silent partial failed trailing; do
  if SAFE_TEST_AUDIT="$SAFE_AUDIT" FIXTURE="$literal" FAULT="$fault" \
    bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null
      broken_core() {
        case "$FAULT" in
          silent) return 0 ;;
          partial) printf "lock\0unfinished" ;;
          failed) printf "end\0"; return 3 ;;
          trailing) printf "end\0trailing" ;;
        esac
      }
      # Start the real scratch owner before substituting the discovery reader.
      new_scratch_dir work || exit 1
      CORE_EXE=broken_core
      set +e
      gather_projects_from_source "$FIXTURE"
    ' 2>"$tmp/discovery.err"; then
    fail "accepted $fault discovery"
  fi
  grep -q 'project discovery failed' "$tmp/discovery.err" || fail "missing discovery failure diagnostic for $fault"
done
pass "an incomplete discovery cannot report an empty project"


home_scan="$tmp/home-scan"
mkdir -p "$home_scan/project/src" "$home_scan/project/node_modules/pkg" "$home_scan/random"
printf '{"name":"demo"}\n' > "$home_scan/project/package.json"
printf 'console.log("source")\n' > "$home_scan/project/src/index.js"
printf 'console.log("dependency")\n' > "$home_scan/project/node_modules/pkg/index.js"
printf 'console.log("not a project")\n' > "$home_scan/random/outside.js"
home_stage="$tmp/home-stage"
SAFE_AUDIT_CONFIG_DIR="$tmp/config-home-stage" \
SAFE_AUDIT_DATA_DIR="$tmp/data-home-stage" \
SAFE_TEST_AUDIT="$SAFE_AUDIT" \
HOME_SCAN="$home_scan" \
HOME_STAGE="$home_stage" \
  bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; gather_stage_locally "$HOME_SCAN" "$HOME_STAGE" source 0'
[[ -f "$home_stage/project/package.json" ]] || fail "default home staging missed project manifest"
[[ -f "$home_stage/project/src/index.js" ]] || fail "default home staging missed project source"
[[ ! -e "$home_stage/project/node_modules/pkg/index.js" ]] || fail "default home staging copied node_modules"
[[ ! -e "$home_stage/random/outside.js" ]] || fail "default home staging copied non-project source"
pass "default scan stages discovered projects only"

remote_stage_fixture="$tmp/remote-stage-fixture"
mkdir -p "$remote_stage_fixture/src" "$remote_stage_fixture/node_modules/pkg"
printf '{"name":"remote-demo"}\n' > "$remote_stage_fixture/package.json"
printf 'console.log("remote source")\n' > "$remote_stage_fixture/src/index.js"
printf 'console.log("remote dependency")\n' > "$remote_stage_fixture/node_modules/pkg/index.js"
remote_source_stage="$tmp/remote-source-stage"
remote_full_stage="$tmp/remote-full-stage"
mkdir -p "$remote_source_stage" "$remote_full_stage"
SAFE_AUDIT_CONFIG_DIR="$tmp/config-remote-source-stage" \
SAFE_AUDIT_DATA_DIR="$tmp/data-remote-source-stage" \
SAFE_TEST_AUDIT="$SAFE_AUDIT" \
REMOTE_STAGE_FIXTURE="$remote_stage_fixture" \
REMOTE_SOURCE_STAGE="$remote_source_stage" \
  bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; remote_stage_helper_script | bash -s -- "$REMOTE_STAGE_FIXTURE" source 1 | tar -xzf - -C "$REMOTE_SOURCE_STAGE"'
SAFE_AUDIT_CONFIG_DIR="$tmp/config-remote-full-stage" \
SAFE_AUDIT_DATA_DIR="$tmp/data-remote-full-stage" \
SAFE_TEST_AUDIT="$SAFE_AUDIT" \
REMOTE_STAGE_FIXTURE="$remote_stage_fixture" \
REMOTE_FULL_STAGE="$remote_full_stage" \
  bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; remote_stage_helper_script | bash -s -- "$REMOTE_STAGE_FIXTURE" full 1 | tar -xzf - -C "$REMOTE_FULL_STAGE"'
[[ -f "$remote_source_stage/src/index.js" ]] || fail "remote source staging missed first-party source"
[[ ! -e "$remote_source_stage/node_modules/pkg/index.js" ]] || fail "remote source staging copied node_modules"
[[ -f "$remote_full_stage/node_modules/pkg/index.js" ]] || fail "remote full staging missed node_modules"
pass "remote staging honors source vs full mode"

# Run the standalone sender and Go transport together. Only the test
# OpenSSH stand-ins are on the transport path, even on a broken fixture.
transport="$tmp/transport"
mkdir -p "$transport"
cat > "$transport/ssh" <<'STUB'
#!/usr/bin/bash
set -eu
export PATH=/usr/bin:/bin
case "${TEST_REPLY:-}" in
  transport)
    case "${!#}" in
      true) exit "${TEST_REACH_RC:-0}" ;;
      base=*) echo /tmp/safe-audit.123456abcdef ;;
      "rm -rf -- "*) echo cleaned >> "$WORK/cleanups" ;;
      "mkdir -p "*) echo installed >> "$WORK/results" ;;
      "bash -s -- "*" full 1") bash -c "${!#}" ;;
      "bash -s -- "*" 1") cat "$WORK/single.tgz" ;;
      "bash -s -- "*) cat "$WORK/direct.tgz" ;;
      *) exit 91 ;;
    esac
    ;;
  fault)
    echo called >>"$DEST.calls"
    case "$FAULT" in
      partial) printf incomplete ;;
      failed) tar -C "$FIXTURE" -czf - ./package.json; exit 1 ;;
      interrupt) exit 130 ;;
    esac
    ;;
  walk)
    find() {
      command find "$@" || return 1
      echo "find: ./missing: $WALK_ERROR" >&2
      return 1
    }
    { declare -f find; cat; } | bash -c "${!#}"
    ;;
  interrupt) exit 130 ;;
  *) bash -c "${!#}" ;;
esac
STUB
chmod +x "$transport/ssh"
export TEST_TRANSPORT="$transport"
SAFE_TEST_AUDIT="$SAFE_AUDIT" FIXTURE="$remote_stage_fixture" DEST="$tmp/received" \
  bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null
    machine_host() { echo fixture; }
    SAFE_SYSTEM_PATH="$TEST_TRANSPORT"
    for mode in deps source full; do
      gather_stage_remotely remote "$FIXTURE" "$DEST-$mode" "$mode" 1 || exit 1
      cmp "$FIXTURE/package.json" "$DEST-$mode/package.json" || exit 1
    done'
[[ ! -e "$tmp/received-deps/src" ]] || fail "remote dependency stage included source"
diff -qr "$remote_source_stage" "$tmp/received-source" || fail "remote source tree changed in transit"
diff -qr "$remote_full_stage" "$tmp/received-full" || fail "remote full tree changed in transit"
pass "Go receives the same project files as tar in all three modes"

# As in local discovery, an inaccessible sibling does not invalidate
# readable projects. Exercise a real denial where permissions apply, and
# simulate transient walk errors even when the suite runs as root.
mkdir "$remote_stage_fixture/locked"
chmod 000 "$remote_stage_fixture/locked"
SAFE_TEST_AUDIT="$SAFE_AUDIT" FIXTURE="$remote_stage_fixture" DEST="$tmp/limited" \
  bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null
    machine_host() { echo fixture; }
    SAFE_SYSTEM_PATH="$TEST_TRANSPORT"
    for mode in source deps; do
      gather_stage_remotely remote "$FIXTURE" "$DEST-$mode" "$mode" 1 || exit 1
      cmp "$FIXTURE/package.json" "$DEST-$mode/package.json" || exit 1
    done'
chmod 700 "$remote_stage_fixture/locked"
rmdir "$remote_stage_fixture/locked"
SAFE_TEST_AUDIT="$SAFE_AUDIT" FIXTURE="$remote_stage_fixture" DEST="$tmp/walk" \
  bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null
    machine_host() { echo fixture; }
    SAFE_SYSTEM_PATH="$TEST_TRANSPORT"
    export TEST_REPLY=walk
    export WALK_ERROR="No such file or directory"
    gather_stage_remotely remote "$FIXTURE" "$DEST" source 1 || exit 1
    cmp "$FIXTURE/src/index.js" "$DEST/src/index.js" || exit 1
    WALK_ERROR="Input/output error"
    if gather_stage_remotely remote "$FIXTURE" "$DEST-error" source 1; then exit 1; fi
    [[ ! -e "$DEST-error" ]]' 2>"$tmp/walk.err" || fail "remote discovery error handling"
pass "remote discovery skips unreadable or vanished subtrees and stops on I/O failure"

for fault in partial failed interrupt; do
  SAFE_TEST_AUDIT="$SAFE_AUDIT" FIXTURE="$remote_stage_fixture" DEST="$tmp/remote-$fault" FAULT="$fault" \
    bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null
      machine_host() { echo fixture; }
      machine_type() { echo ssh; }
      machine_reachable() { :; }
      detect_machine_tools() { :; }
      confirm_scan_with_missing_tools() { :; }
      scan_source_into_result() { touch "$DEST.published"; }
      SAFE_SYSTEM_PATH="$TEST_TRANSPORT"
      export TEST_REPLY=fault
      rc=0
      scan_machine remote "$FIXTURE" source || rc=$?
      (( rc != 0 )) || exit 1
      [[ "$FAULT" != interrupt || "$rc" == 130 ]]' 2>"$tmp/remote-$fault.err" || fail "staging ignored $fault"
  [[ ! -e "$tmp/remote-$fault.published" && "$(cat "$tmp/remote-$fault.calls")" == called ]] || fail "partial stage or retry after $fault"
done
pass "an incomplete transfer or failed sender cannot reach the consumer"

for fault in vanished obstruction silent false-success failed; do
  dest="$tmp/local-$fault"
  if SAFE_TEST_AUDIT="$SAFE_AUDIT" FIXTURE="$remote_stage_fixture" DEST="$dest" FAULT="$fault" \
    bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null
      CURRENT_SOURCE_FILES=("$FIXTURE/package.json")
      fake_stage() {
        cat >/dev/null
        [[ "$FAULT" == silent ]] || echo staged
        [[ "$FAULT" != failed ]]
      }
      case "$FAULT" in
        vanished) CURRENT_SOURCE_FILES+=("$FIXTURE/gone.js") ;;
        obstruction) mkdir "$DEST"; echo keep >"$DEST/sentinel" ;;
        *) CORE_EXE=fake_stage ;;
      esac
      if gather_scan_stage_from_current_files "$FIXTURE" "$DEST" source; then exit 0; else exit 1; fi' 2>"$dest.err"; then
    fail "local staging accepted $fault"
  fi
  grep -q "local staging failed" "$dest.err" || fail "missing staging error for $fault"
  if [[ "$fault" == obstruction ]]; then
    [[ "$(cat "$dest/sentinel")" == keep && ! -e "$dest/package.json" ]] || fail "changed existing tree"
  else
    [[ ! -e "$dest" ]] || fail "published partial tree after $fault"
  fi
done
pass "local staging requires a complete copy in a fresh directory"

# Run the three orchestration paths without executing remote tools.
# Transfer fixtures have the exact member sets emitted by the two helpers.
mkdir "$tmp/transport-results"
for name in osv.json grype.json sbom.json ecosystem-audits.json; do
  echo '{}' > "$tmp/transport-results/$name"
done
tar -C "$tmp/transport-results" -czf "$tmp/direct.tgz" osv.json grype.json sbom.json ecosystem-audits.json
tar -C "$tmp/transport-results" -czf "$tmp/single.tgz" sbom.json
mkdir "$tmp/transport-results/bin"
for name in osv-scanner syft grype; do echo "$name" > "$tmp/transport-results/bin/$name"; done
tar -C "$tmp/transport-results" -czf "$tmp/tools.tgz" bin
cat > "$transport/scp" <<'STUB'
#!/usr/bin/bash
set -eu
printf "%s\n" "${!#}" >> "$WORK/copies"
exit "${TEST_COPY_RC:-0}"
STUB
chmod +x "$transport/scp"
SAFE_TEST_AUDIT="$SAFE_AUDIT" WORK="$tmp" FIXTURE="$remote_stage_fixture" TEST_REPLY=transport \
  bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null
    SAFE_SYSTEM_PATH="$TEST_TRANSPORT"
    machine_host() { echo fixture; }
    machine_type() { echo ssh; }
    local_scanner_path() { echo "$WORK/tool"; }
    build_scan_result_from_artifacts() {
      [[ "$3" == ssh-remote-direct && -f "$4" && -f "$5" && -f "$6" && -f "$7" ]] || exit 1
      echo direct >>"$WORK/results"
    }
    scan_source_with_external_sbom_into_result() {
      [[ "$4" == ssh-remote-tunneled && -f "$5" && -f "$2/package.json" ]] || exit 1
      echo tunnel >>"$WORK/results"
    }
    verify_installed_scanners_remote() { echo verified >> "$WORK/results"; }
    scan_remote_direct_into_result fixture "$FIXTURE" full || exit 1
    scan_remote_with_local_bundles_into_result fixture "$FIXTURE" full 1 || exit 1
    if install_scanner_bundle_remote fixture "$WORK/direct.tgz"; then exit 1; fi
    install_scanner_bundle_remote fixture "$WORK/tools.tgz" || exit 1
    export TEST_COPY_RC=130
    rc=0
    scan_remote_with_local_bundles_into_result fixture "$FIXTURE" full 1 || rc=$?
    [[ "$rc" == 130 ]] || exit 1
    if install_scanner_bundle_remote fixture "$WORK/tools.tgz"; then exit 1; fi
    export TEST_REACH_RC=130
    rc=0
    scan_machine fixture "$FIXTURE" source || rc=$?
    [[ "$rc" == 130 ]]' || fail "remote command and transfer orchestration"
[[ "$(cat "$tmp/results")" == $'direct\ntunnel\ninstalled\nverified' ]] || fail "used incomplete remote results"
[[ "$(wc -l < "$tmp/cleanups")" == 4 && "$(wc -l < "$tmp/copies")" == 4 ]] || fail "one cleanup per upload"
pass "direct results, tunneled artifacts and bundle uploads check status and clean up"

# Nested repositories: a linked worktree or a nested clone under the target is
# a second copy of the same codebase. Auditing them as part of the target
# multiplied every finding by the number of copies (12x on the Laravel + pnpm
# project with 11 worktrees under .task/ that motivated this). Submodules are
# NOT copies — they are the parent's own dependencies — and stay discovered.
nested_fixture="$tmp/nested-repos/app"
mkdir -p "$nested_fixture/.git" \
  "$nested_fixture/.task/wt" \
  "$nested_fixture/nested-clone/.git" \
  "$nested_fixture/sub" \
  "$nested_fixture/packages/lib"
printf '{"name":"app"}\n' > "$nested_fixture/package.json"
printf '{"lockfileVersion":3}\n' > "$nested_fixture/package-lock.json"
# A linked worktree: .git is a FILE pointing into the parent's worktrees dir.
printf 'gitdir: %s/.git/worktrees/wt\n' "$nested_fixture" > "$nested_fixture/.task/wt/.git"
printf '{"name":"wt"}\n' > "$nested_fixture/.task/wt/package.json"
printf '{"lockfileVersion":3}\n' > "$nested_fixture/.task/wt/package-lock.json"
# A nested independent clone: .git is a DIRECTORY.
printf '{"name":"clone"}\n' > "$nested_fixture/nested-clone/package.json"
printf '{"lockfileVersion":3}\n' > "$nested_fixture/nested-clone/package-lock.json"
# A submodule: .git is a file pointing into the parent's .git/modules.
printf 'gitdir: ../.git/modules/sub\n' > "$nested_fixture/sub/.git"
mkdir -p "$nested_fixture/.git/modules/sub"
printf '[core]\n\tworktree = ../../../sub\n' > "$nested_fixture/.git/modules/sub/config"
printf '{"name":"sub"}\n' > "$nested_fixture/sub/package.json"
printf '{"lockfileVersion":3}\n' > "$nested_fixture/sub/package-lock.json"
# An ordinary monorepo package carries no .git and is never a nested repo.
printf '{"name":"lib"}\n' > "$nested_fixture/packages/lib/package.json"
printf '{"lockfileVersion":3}\n' > "$nested_fixture/packages/lib/package-lock.json"

nested_report="$tmp/nested-discovery.txt"
SAFE_AUDIT_CONFIG_DIR="$tmp/config-nested" \
SAFE_AUDIT_DATA_DIR="$tmp/data-nested" \
SAFE_TEST_AUDIT="$SAFE_AUDIT" \
NESTED_FIXTURE="$nested_fixture" \
  bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null
    gather_projects_from_source "$NESTED_FIXTURE" 1 2>/dev/null
    for lf in "${CURRENT_LOCKFILES[@]}"; do printf "lockfile %s\n" "${lf#$NESTED_FIXTURE/}"; done
    for r in "${CURRENT_PROJECT_ROOTS[@]}"; do printf "root %s\n" "${r#$NESTED_FIXTURE/}"; done
    for x in "${CURRENT_SYFT_EXCLUDES[@]}"; do printf "exclude %s\n" "$x"; done' > "$nested_report"

grep -qx 'lockfile package-lock.json' "$nested_report" || fail "nested-repo prune dropped the target's own lockfile"
grep -qx 'lockfile packages/lib/package-lock.json' "$nested_report" || fail "nested-repo prune dropped a monorepo package"
grep -qx 'lockfile sub/package-lock.json' "$nested_report" || fail "nested-repo prune dropped a submodule"
grep -q 'lockfile .task/wt/' "$nested_report" && fail "linked worktree was discovered as part of its parent"
grep -q 'lockfile nested-clone/' "$nested_report" && fail "nested clone was discovered as part of its parent"
grep -qx 'root sub' "$nested_report" || fail "submodule lost its project root"
grep -q 'root .task/wt' "$nested_report" && fail "linked worktree kept a project root"
grep -qx 'exclude ./.task/wt' "$nested_report" || fail "syft excludes missed the linked worktree"
grep -qx 'exclude ./.task/wt/**' "$nested_report" || fail "syft excludes missed the linked worktree subtree"
grep -qx 'exclude ./nested-clone' "$nested_report" || fail "syft excludes missed the nested clone"
grep -qx 'exclude ./nested-clone/**' "$nested_report" || fail "syft excludes missed the nested clone subtree"
pass "nested repositories are pruned, submodules kept"

# Derived directories are a deliberate boundary. A source-installed dependency
# (composer --prefer-source, a CMake build/_deps fetch) is a repository under
# vendor/ or build/, but it is one of the project's DEPENDENCIES, not a second
# copy of the project. Detection must not report it, so `--full` — which exists
# to catalog installed trees — still catalogs it.
mkdir -p "$nested_fixture/vendor/source-copy/.git"
printf '{"name":"source-copy"}\n' > "$nested_fixture/vendor/source-copy/package.json"
printf '{"lockfileVersion":3}\n' > "$nested_fixture/vendor/source-copy/package-lock.json"
derived_report="$tmp/nested-derived-discovery.txt"
SAFE_AUDIT_CONFIG_DIR="$tmp/config-nested-derived" \
SAFE_AUDIT_DATA_DIR="$tmp/data-nested-derived" \
SAFE_TEST_AUDIT="$SAFE_AUDIT" \
NESTED_FIXTURE="$nested_fixture" \
  bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null
    gather_projects_from_source "$NESTED_FIXTURE" 1 2>/dev/null
    for n in "${CURRENT_NESTED_ROOTS[@]}"; do printf "nested %s\n" "${n#$NESTED_FIXTURE/}"; done
    for x in "${CURRENT_SYFT_EXCLUDES[@]}"; do printf "exclude %s\n" "$x"; done' > "$derived_report"
grep -q 'nested vendor/' "$derived_report" && fail "a source-installed dependency under vendor/ was reported as a nested repository"
grep -Fqx 'exclude ./vendor/source-copy' "$derived_report" && fail "a dependency under vendor/ became a syft exclude"
grep -qx 'nested .task/wt' "$derived_report" || fail "derived-directory boundary lost the linked worktree"
pass "repositories under derived directories are dependencies, not nested repos"

# Glob metacharacters in a nested repo's NAME are literal directory
# characters, not patterns: unescaped, `clone[1]` is a character class
# matching `clone1`, and `brace{a,b}` is alternation matching `bracea` — a
# clone discovery pruned would re-enter the SBOM under a name syft never
# excluded, and its lookalike sibling would vanish instead. Filesystem-derived
# fragments are escaped; operator ignore patterns are globs and are not.
mkdir -p "$nested_fixture/clone[1]/.git" "$nested_fixture/brace{a,b}/.git" \
  "$nested_fixture/bracea" "$nested_fixture/apps/web/build"
mkdir -p "$nested_fixture/clone1"
printf '{}\n' > "$nested_fixture/clone1/package-lock.json"
printf '{"name":"cl1"}\n' > "$nested_fixture/clone[1]/package.json"
printf '{"lockfileVersion":3}\n' > "$nested_fixture/clone[1]/package-lock.json"
printf '{"name":"cl2"}\n' > "$nested_fixture/brace{a,b}/package.json"
printf '{"lockfileVersion":3}\n' > "$nested_fixture/brace{a,b}/package-lock.json"
printf '{"name":"sibling"}\n' > "$nested_fixture/bracea/package.json"
printf '{"lockfileVersion":3}\n' > "$nested_fixture/bracea/package-lock.json"
cat > "$nested_fixture/apps/web/.safe-audit" <<'YAML'
ignore:
  - build
YAML
printf '{"name":"built"}\n' > "$nested_fixture/apps/web/build/package-lock.json"

escape_report="$tmp/nested-escape.txt"
SAFE_AUDIT_CONFIG_DIR="$tmp/config-nested-escape" \
SAFE_AUDIT_DATA_DIR="$tmp/data-nested-escape" \
SAFE_TEST_AUDIT="$SAFE_AUDIT" \
NESTED_FIXTURE="$nested_fixture" \
  bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null
    gather_projects_from_source "$NESTED_FIXTURE" 1 2>/dev/null
    for x in "${CURRENT_SYFT_EXCLUDES[@]}"; do printf "exclude %s\n" "$x"; done' > "$escape_report"
grep -Fqx 'exclude ./clone\[1\]' "$escape_report" || fail "a glob-metacharacter clone name was not escaped in the syft excludes"
grep -Fqx 'exclude ./clone\[1\]/**' "$escape_report" || fail "the escaped clone subtree pattern is missing"
grep -Fqx 'exclude ./brace\{a,b\}' "$escape_report" || fail "a brace clone name was not escaped in the syft excludes"
grep -Fqx 'exclude ./brace\{a,b\}/**' "$escape_report" || fail "the brace-escaped clone subtree pattern is missing"
if grep -q 'bracea' "$escape_report"; then
  fail "a lookalike sibling of a brace-named clone was excluded by brace alternation"
fi
# A nested config's bare ignore is scoped INSIDE that config's directory:
# any-depth below it, anchored to it — not any-depth before it.
grep -Fqx 'exclude ./apps/web/**/build' "$escape_report" || fail "a nested config ignore lost its config-scoped any-depth shape"
grep -Fqx 'exclude ./apps/web/**/build/**' "$escape_report" || fail "a nested config ignore lost its subtree pattern"
if grep -Eq 'exclude \*\*/apps/web' "$escape_report"; then
  fail "a nested config ignore was shifted under any same-named directory"
fi
if grep -Ev '^exclude (\./|\*\*/|\*/)' "$escape_report" | grep -q .; then
  fail "syft excludes carried a pattern outside syft's grammar"
fi
pass "syft excludes escape glob chars and stay grammar-valid"

# Authored prefixes keep their shape and their scope. `./x` and `*/x` were
# patterns Syft accepted before this emission existed; composing them must not
# broaden them (root-only becoming any-depth, one level becoming arbitrary
# depth would hide packages from the SBOM). A nested config's patterns stay
# inside that config's directory: `**/` before the prefix would exclude
# lookalikes outside its scope and miss deeper names inside it.
prefix_fixture="$tmp/prefix-fixture"
mkdir -p "$prefix_fixture/.git" \
  "$prefix_fixture/rootonly" \
  "$prefix_fixture/deep/rootonly" \
  "$prefix_fixture/onelevel" \
  "$prefix_fixture/deep/onelevel" \
  "$prefix_fixture/cfg/cfgonly" \
  "$prefix_fixture/cfg/ignored" \
  "$prefix_fixture/cfg/deep/ignored" \
  "$prefix_fixture/cfg/keep" \
  "$prefix_fixture/other/cfg/ignored"
cat > "$prefix_fixture/.safe-audit" <<'YAML'
ignore:
  - ./rootonly
  - */onelevel
YAML
cat > "$prefix_fixture/cfg/.safe-audit" <<'YAML'
ignore:
  - ignored
  - ./cfgonly
YAML

prefix_report="$tmp/prefix-excludes.txt"
SAFE_AUDIT_CONFIG_DIR="$tmp/config-prefix" \
SAFE_AUDIT_DATA_DIR="$tmp/data-prefix" \
SAFE_TEST_AUDIT="$SAFE_AUDIT" \
PREFIX_FIXTURE="$prefix_fixture" \
  bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null
    gather_projects_from_source "$PREFIX_FIXTURE" 1 2>/dev/null
    for x in "${CURRENT_SYFT_EXCLUDES[@]}"; do printf "exclude %s\n" "$x"; done' > "$prefix_report"
grep -Fqx 'exclude ./rootonly' "$prefix_report" || fail "a root config ./ pattern was not kept root-anchored"
grep -Fqx 'exclude ./rootonly/**' "$prefix_report" || fail "the root-anchored ./ subtree pattern is missing"
grep -Fqx 'exclude */onelevel' "$prefix_report" || fail "a root config */ pattern was not kept one-level"
grep -Fqx 'exclude */onelevel/**' "$prefix_report" || fail "the one-level subtree pattern is missing"
if grep -Eq 'exclude (\*\*/rootonly|\*\*/onelevel|\*\*/\*/onelevel)' "$prefix_report"; then
  fail "an explicitly prefixed pattern was broadened beyond its authored shape"
fi
grep -Fqx 'exclude ./cfg/**/ignored' "$prefix_report" || fail "a nested config's bare ignore lost its config-scoped any-depth shape"
grep -Fqx 'exclude ./cfg/**/ignored/**' "$prefix_report" || fail "the nested config's subtree pattern is missing"
grep -Fqx 'exclude ./cfg/cfgonly' "$prefix_report" || fail "a nested config's ./ pattern lost its config-local anchoring"
if grep -Eq 'exclude \*\*/cfg' "$prefix_report"; then
  fail "a nested config's ignore was shifted under any same-named directory"
fi
if grep -Ev '^exclude (\./|\*\*/|\*/)' "$prefix_report" | grep -q .; then
  fail "syft excludes carried a pattern outside syft's grammar"
fi
pass "authored ignore prefixes keep their shape and their config scope"

# Local and generated-remote exclude production must AGREE. The remote helper
# is a standalone heredoc that cannot call the orchestrator's functions, so it
# carries its own copies of the emission logic — a syft shim captures what
# each side would hand the scanner over the same tree.
parity_shim="$tmp/parity-shim"
mkdir -p "$parity_shim"
cat > "$parity_shim/syft" <<'STUB'
#!/usr/bin/env bash
prev=""
for a in "$@"; do
  [[ "$prev" == "--exclude" ]] && printf '%s\0' "$a" >> "${SYFT_ARGS_LOG:?}"
  prev="$a"
done
printf '{"components":[],"metadata":{"tools":[{"name":"syft"}]}}\n'
STUB
chmod +x "$parity_shim/syft"

local_args="$tmp/parity-local.txt"
remote_args="$tmp/parity-remote.txt"
SAFE_AUDIT_CONFIG_DIR="$tmp/config-parity-local" \
SAFE_AUDIT_DATA_DIR="$tmp/data-parity-local" \
SAFE_TEST_AUDIT="$SAFE_AUDIT" \
NESTED_FIXTURE="$nested_fixture" \
LOCAL_ARGS="$local_args" \
  bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null
    gather_projects_from_source "$NESTED_FIXTURE" 1 2>/dev/null
    syft_exclude_args_for_current_scan | while IFS= read -r -d "" t; do
      [[ "$t" == "--exclude" ]] && continue
      printf "%s\0" "$t"
    done > "$LOCAL_ARGS"'
: > "$remote_args"
# The SBOM_ONLY branch exits the helper mid-pipeline, so the heredoc writer
# dies of SIGPIPE (141); the captured args and the comparison below are the
# verdict, not the pipeline's status.
SYFT_ARGS_LOG="$remote_args" \
SAFE_TEST_AUDIT="$SAFE_AUDIT" \
NESTED_FIXTURE="$nested_fixture" \
PARITY_SHIM="$parity_shim" \
  bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null
    remote_scan_helper_script | \
      PATH="/usr/bin:/bin" \
        bash -s -- "$NESTED_FIXTURE" "$PARITY_SHIM" 1 >/dev/null' || true
[[ -s "$local_args" ]] || fail "local syft exclude capture is empty; parity check is vacuous"
if ! cmp -s <(sort -z "$local_args") <(sort -z "$remote_args"); then
  printf 'local and remote syft exclude args diverge:\nlocal:  %s\nremote: %s\n' \
    "$(tr '\0' '\n' <"$local_args")" "$(tr '\0' '\n' <"$remote_args")" >&2
  fail "local and remote syft exclude args disagree"
fi
pass "local and remote syft exclude args agree"

# A trailing slash is an ordinary operator spelling (`machine-audit --project
# /srv/app/`). Every ancestry test matches on the target or target/*, so an
# unnormalized `//` prefix silently reported zero nested repositories.
slash_a="$tmp/nested-slash-a.txt"
slash_b="$tmp/nested-slash-b.txt"
for spelling_var in NESTED_SLASH_PLAIN NESTED_SLASH_TRAILING; do
  case "$spelling_var" in
    NESTED_SLASH_PLAIN)    spelling="$nested_fixture";  slash_out="$slash_a" ;;
    NESTED_SLASH_TRAILING) spelling="$nested_fixture/"; slash_out="$slash_b" ;;
  esac
  SAFE_AUDIT_CONFIG_DIR="$tmp/config-nested-slash" \
  SAFE_AUDIT_DATA_DIR="$tmp/data-nested-slash" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
  NESTED_FIXTURE="$nested_fixture" \
  SPELLING="$spelling" \
    bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null
      gather_projects_from_source "$SPELLING" 1 2>/dev/null
    for n in "${CURRENT_NESTED_ROOTS[@]}"; do printf "local %s\n" "${n#$NESTED_FIXTURE/}"; done
      { remote_scan_helper_script | sed -n "1,/^done < <(find_pruned_lockfiles)/p"
        printf "%s\n" "for n in \"\${nested_repos[@]}\"; do printf \"remote %s\n\" \"\${n#\$target/}\"; done"
        printf "%s\n" "for r in \"\${roots[@]}\"; do if [[ \"\$r\" == \"\$target\" ]]; then printf \"label .\n\"; else printf \"label %s\n\" \"\$(relative_to \"\$target\" \"\$r\")\"; fi; done"
      } | bash -s -- "$SPELLING"' > "$slash_out" 2>/dev/null
done
[[ -s "$slash_a" ]] || fail "nested-repo detection produced nothing for a plain target"
if ! command diff -q "$slash_a" "$slash_b" >/dev/null; then
  printf 'trailing slash changed the result:\n%s\n' "$(command diff "$slash_a" "$slash_b")" >&2
  fail "a trailing slash changed nested-repo detection"
fi
grep -qx 'remote .task/wt' "$slash_a" || fail "remote detection missed the linked worktree"
grep -qx 'label .' "$slash_a" || fail "remote label for the target itself is not '.'"
grep -qx 'label packages/lib' "$slash_a" || fail "remote relative label for a package root is wrong"
pass "a trailing slash on the target changes nothing"

# The same rule must NOT empty a machine-audit scan: a scan root is a plain
# directory holding independent repositories side by side, and none of them has
# a .git-carrying ancestor under the root.
machine_scan_root="$tmp/nested-repos/scanroot"
mkdir -p "$machine_scan_root/repo-a/.git" "$machine_scan_root/repo-b/.git" "$machine_scan_root/repo-a/.task/wt"
printf '{"name":"a"}\n' > "$machine_scan_root/repo-a/package.json"
printf '{"lockfileVersion":3}\n' > "$machine_scan_root/repo-a/package-lock.json"
printf '{"name":"b"}\n' > "$machine_scan_root/repo-b/package.json"
printf '{"lockfileVersion":3}\n' > "$machine_scan_root/repo-b/package-lock.json"
printf 'gitdir: %s/repo-a/.git/worktrees/wt\n' "$machine_scan_root" > "$machine_scan_root/repo-a/.task/wt/.git"
printf '{"lockfileVersion":3}\n' > "$machine_scan_root/repo-a/.task/wt/package-lock.json"

machine_report="$tmp/nested-machine-discovery.txt"
SAFE_AUDIT_CONFIG_DIR="$tmp/config-nested-machine" \
SAFE_AUDIT_DATA_DIR="$tmp/data-nested-machine" \
SAFE_TEST_AUDIT="$SAFE_AUDIT" \
MACHINE_SCAN_ROOT="$machine_scan_root" \
  bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null
    gather_projects_from_source "$MACHINE_SCAN_ROOT" 1 2>/dev/null
    for lf in "${CURRENT_LOCKFILES[@]}"; do printf "lockfile %s\n" "${lf#$MACHINE_SCAN_ROOT/}"; done' > "$machine_report"

grep -qx 'lockfile repo-a/package-lock.json' "$machine_report" || fail "scan root lost an independent repository"
grep -qx 'lockfile repo-b/package-lock.json' "$machine_report" || fail "scan root lost an independent repository"
grep -q 'lockfile repo-a/.task/wt/' "$machine_report" && fail "worktree inside a scan-root repository was discovered"
pass "independent repositories under a scan root stay discovered"

# Remote staging applies the same rule server-side: the .git entries it needs
# to see it never stages, so a stage built without the rule hands the local
# scan a tree where the duplication is already invisible.
nested_remote_stage="$tmp/nested-remote-stage"
mkdir -p "$nested_remote_stage"
SAFE_AUDIT_CONFIG_DIR="$tmp/config-nested-remote" \
SAFE_AUDIT_DATA_DIR="$tmp/data-nested-remote" \
SAFE_TEST_AUDIT="$SAFE_AUDIT" \
NESTED_FIXTURE="$nested_fixture" \
NESTED_REMOTE_STAGE="$nested_remote_stage" \
  bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; remote_stage_helper_script | bash -s -- "$NESTED_FIXTURE" source 1 | tar -xzf - -C "$NESTED_REMOTE_STAGE"'
[[ -f "$nested_remote_stage/package-lock.json" ]] || fail "remote staging dropped the target's own lockfile"
[[ -f "$nested_remote_stage/sub/package-lock.json" ]] || fail "remote staging dropped a submodule lockfile"
[[ ! -e "$nested_remote_stage/.task/wt/package-lock.json" ]] || fail "remote staging copied a linked worktree"
[[ ! -e "$nested_remote_stage/nested-clone/package-lock.json" ]] || fail "remote staging copied a nested clone"
[[ -f "$nested_remote_stage/clone1/package-lock.json" && ! -e "$nested_remote_stage/clone[1]" ]] || fail "remote staging treated a clone path as a glob"
pass "remote staging prunes nested repositories"

# The same rule on repositories Git made. The submodules of a linked worktree
# have their gitdir below .git/worktrees/<name>/modules, those of a worktree of
# a bare repository below no .git at all. Local discovery and the two SSH
# helpers must keep them, nested ones included, and still skip real copies and
# a repository whose own .git file claims to be a submodule.
modules_root="$(cd -P "$tmp" && pwd)/real-submodules"
modules_git() {
  GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid \
    GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid \
    git -c protocol.file.allow=always -c init.defaultBranch=main -C "$modules_root/$1" "${@:2}" >/dev/null 2>"$modules_root/git.err" ||
    fail "submodule fixture: git ${*:2}: $(cat "$modules_root/git.err")"
}
for repo in b mid main; do
  mkdir -p "$modules_root/$repo"
  printf 'x\n' > "$modules_root/$repo/go.sum"
  modules_git "$repo" init -q
  modules_git "$repo" add .
  modules_git "$repo" commit -qm files
done
modules_git mid submodule add "$modules_root/b" libs/b
modules_git mid commit -qm submodule
modules_git main submodule add "$modules_root/mid" sub
modules_git main submodule add "$modules_root/mid" 'deps/we ird"x'
modules_git main commit -qm submodules
modules_git . clone -q --bare main bare.git
modules_git main worktree add -q "$modules_root/review"
modules_git bare.git worktree add -q "$modules_root/bare-review" main
modules_kept=(. sub sub/libs/b 'deps/we ird"x' 'deps/we ird"x/libs/b')
modules_nested=(clone .task/copy .task/sub-copy rogue/elsewhere rogue/missing rogue/sibling)
for target in main review bare-review; do
  modules_git "$target" submodule update --init --recursive
  modules_git "$target" clone -q "$modules_root/b" clone
  modules_git "$target" worktree add -q -b "$target-copy" "$modules_root/$target/.task/copy"
  modules_git "$target/sub" worktree add -q -b "$target-sub" "$modules_root/$target/.task/sub-copy"
  # core.worktree moves to config.worktree.
  modules_git "$target/sub" sparse-checkout init --cone
  module="$(cd "$modules_root/$target/sub" && git rev-parse --absolute-git-dir)"
  mkdir -p "$modules_root/$target/rogue/"{elsewhere,missing,sibling}
  printf 'gitdir: /nowhere/.git/modules/x\n' > "$modules_root/$target/rogue/elsewhere/.git"
  printf 'gitdir: %s/missing\n' "${module%/*}" > "$modules_root/$target/rogue/missing/.git"
  printf 'gitdir: %s\n' "$module" > "$modules_root/$target/rogue/sibling/.git"
  for dir in "${modules_nested[@]}"; do printf 'x\n' > "$modules_root/$target/$dir/go.sum"; done
done
# A copy whose .git files still name the original, which is present here. Only
# the two .git files can be compared there, so it leaves out the two forgeries
# that name the gitdir of the target itself.
modules_copy="$modules_root/elsewhere/deeper/copy"
mkdir -p "$modules_copy"
tar -C "$modules_root/review" --exclude=./rogue/sibling --exclude=./rogue/missing -cf - . | tar -C "$modules_copy" -xf -
for target in "$modules_root/"{main,review,bare-review} "$modules_copy"; do
  modules_expected="$(for dir in "${modules_nested[@]}"; do [[ ! -e "$target/$dir" ]] || printf '%s\n' "$dir"; done | sort)"
  modules_report="$(SAFE_TEST_AUDIT="$SAFE_AUDIT" TARGET="$target" bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null
    gather_projects_from_source "$TARGET" 1 2>/dev/null
    for n in "${CURRENT_NESTED_ROOTS[@]}"; do printf "%s\n" "${n#"$TARGET"/}"; done')"
  [[ "$(sort <<<"$modules_report")" == "$modules_expected" ]] || fail "local discovery of ${target##*/} skipped: $modules_report"
  modules_report="$(SAFE_TEST_AUDIT="$SAFE_AUDIT" TARGET="$target" bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null
    { remote_scan_helper_script | sed -n "1,/^mapfile -d .* nested_repos/p"
      printf "%s\n" "for n in \"\${nested_repos[@]}\"; do printf \"%s\n\" \"\${n#\"\$target\"/}\"; done"
    } | bash -s -- "$TARGET"')"
  [[ "$(sort <<<"$modules_report")" == "$modules_expected" ]] || fail "remote discovery of ${target##*/} skipped: $modules_report"
  rm -rf "$modules_root/stage"
  mkdir "$modules_root/stage"
  SAFE_TEST_AUDIT="$SAFE_AUDIT" TARGET="$target" STAGE="$modules_root/stage" bash -c 'set -o pipefail; set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null
    remote_stage_helper_script | bash -s -- "$TARGET" deps 1 | tar -xzf - -C "$STAGE"' || fail "remote staging of ${target##*/}"
  modules_expected="$(printf './%s/go.sum\n' "${modules_kept[@]}" | sed 's|/\./|/|' | sort)"
  modules_report="$(cd "$modules_root/stage" && find . -type f | sort)"
  [[ "$modules_report" == "$modules_expected" ]] || fail "remote staging of ${target##*/} sent: $modules_report"
done
pass "submodules of linked worktrees are kept by local discovery and both SSH helpers"

# A full stage carries installed trees and submodules, and none of the nested
# repositories: they used to cross the wire for the local scan to skip. The
# names below are find globs, tar options or line breaks unless taken literally;
# each has a sibling that a glob reading would drop with it.
full_fixture="$tmp/nested-full/app"
full_stage="$tmp/nested-full/stage"
mkdir -p "$full_stage" "$full_fixture/.git/modules/sub" "$full_fixture/.task/wt" "$full_fixture/sub" \
  "$full_fixture/vendor/source-dep/.git" "$full_fixture/node_modules/dep"
printf 'gitdir: %s/.git/worktrees/wt\n' "$full_fixture" > "$full_fixture/.task/wt/.git"
printf 'gitdir: ../.git/modules/sub\n' > "$full_fixture/sub/.git"
printf '[core]\n\tworktree = ../../../sub\n' > "$full_fixture/.git/modules/sub/config"
printf 'ref: refs/heads/main\n' > "$full_fixture/.git/HEAD"
full_kept=(. sub vendor/source-dep node_modules/dep 'clone1' 'star-any' 'markX' 'backslash' 'brace' 'space')
full_nested=('nested-clone' 'clone[1]' 'star-*' 'mark?' 'back\slash' 'br{ac,}e' 'space d' $'line\nbreak' '-czf' 'deep/er/clone')
for dir in "${full_nested[@]}"; do mkdir -p "$full_fixture/$dir/.git"; done
full_nested+=(.task/wt sub/inner)
mkdir -p "$full_fixture/sub/inner/.git"
for dir in "${full_kept[@]}" "${full_nested[@]}"; do
  mkdir -p "$full_fixture/$dir"
  printf 'x\n' > "$full_fixture/$dir/payload"
done
SAFE_TEST_AUDIT="$SAFE_AUDIT" FULL_FIXTURE="$full_fixture" FULL_STAGE="$full_stage" \
  bash -c 'set -o pipefail; set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; remote_stage_helper_script | bash -s -- "$FULL_FIXTURE/" full 1 | tar -xzf - -C "$FULL_STAGE"' ||
  fail "remote full staging failed on nested repositories"
for dir in "${full_kept[@]}"; do
  [[ -f "$full_stage/$dir/payload" ]] || fail "remote full staging dropped $dir"
done
for dir in "${full_nested[@]}"; do
  [[ ! -e "$full_stage/$dir" ]] || fail "remote full staging transferred nested repository $(printf '%q' "$dir")"
done
[[ -f "$full_stage/sub/.git" && -f "$full_stage/.git/HEAD" ]] || fail "remote full staging dropped the target's or a submodule's .git"
[[ "$(find "$full_stage" -type f | wc -l)" == $(( ${#full_kept[@]} + 3 )) ]] || fail "remote full staging sent unexpected files"

# Independent repositories under a scan root have no carrier above them.
rm -rf "$full_stage"
mkdir -p "$full_stage" "$tmp/nested-full/root/a/.git" "$tmp/nested-full/root/b/.git" "$tmp/nested-full/root/a/copy/.git"
for dir in a b a/copy; do printf 'x\n' > "$tmp/nested-full/root/$dir/payload"; done
SAFE_TEST_AUDIT="$SAFE_AUDIT" FULL_FIXTURE="$tmp/nested-full/root" FULL_STAGE="$full_stage" \
  bash -c 'set -o pipefail; set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; remote_stage_helper_script | bash -s -- "$FULL_FIXTURE" full 0 | tar -xzf - -C "$FULL_STAGE"' ||
  fail "remote full staging failed on a scan root"
[[ -f "$full_stage/a/payload" && -f "$full_stage/b/payload" && ! -e "$full_stage/a/copy" ]] || fail "remote full staging of a scan root"
pass "remote full staging leaves nested repositories behind and keeps submodules"

# The repositories Git made above: a full stage sends the submodules of a linked
# worktree and no copy, and local discovery of what arrived skips nothing more.
for target in "$modules_root/"{main,review,bare-review} "$modules_copy"; do
  full_stage="$modules_root/full-${target##*/}"
  mkdir "$full_stage"
  SAFE_TEST_AUDIT="$SAFE_AUDIT" TARGET="$target" STAGE="$full_stage" bash -c 'set -o pipefail; set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null
    remote_stage_helper_script | bash -s -- "$TARGET" full 1 | tar -xzf - -C "$STAGE"' || fail "remote full staging of ${target##*/}"
  modules_expected="$(printf './%s/go.sum\n' "${modules_kept[@]}" | sed 's|/\./|/|' | sort)"
  modules_report="$(cd "$full_stage" && find . -name go.sum | sort)"
  [[ "$modules_report" == "$modules_expected" ]] || fail "remote full staging of ${target##*/} sent: $modules_report"
  for dir in "${modules_nested[@]}"; do
    [[ ! -e "$full_stage/$dir" ]] || fail "remote full staging of ${target##*/} transferred $dir"
  done
  modules_report="$(SAFE_TEST_AUDIT="$SAFE_AUDIT" STAGE="$full_stage" bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null
    gather_projects_from_source "$STAGE" 1 first-party 2>/dev/null
    for n in "${CURRENT_NESTED_ROOTS[@]}"; do printf "skipped %s\n" "$n"; done
    for f in "${CURRENT_SOURCE_FILES[@]}"; do [[ "${f##*/}" != go.sum ]] || printf "./%s\n" "${f#"$STAGE"/}"; done')"
  [[ "$(sort <<<"$modules_report")" == "$modules_expected" ]] || fail "discovery of the full stage of ${target##*/}: $modules_report"
done
pass "remote full staging keeps the submodules of linked worktrees"

# The remote SCAN helper discovers lockfiles with its own walk. Before this it
# had no prunes at all, so it also read every lockfile under vendor/.
mkdir -p "$nested_fixture/vendor/dep"
printf '{"lockfileVersion":3}\n' > "$nested_fixture/vendor/dep/package-lock.json"
nested_remote_lockfiles="$tmp/nested-remote-lockfiles.txt"
SAFE_AUDIT_CONFIG_DIR="$tmp/config-nested-remote-scan" \
SAFE_AUDIT_DATA_DIR="$tmp/data-nested-remote-scan" \
SAFE_TEST_AUDIT="$SAFE_AUDIT" \
NESTED_FIXTURE="$nested_fixture" \
  bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null
    { remote_scan_helper_script | sed -n "1,/^done < <(find_pruned_lockfiles)/p"
      printf "%s\n" "for lf in \"\${lockfiles[@]}\"; do printf \"lockfile %s\\n\" \"\${lf#\$target/}\"; done"
    } | bash -s -- "$NESTED_FIXTURE"' > "$nested_remote_lockfiles" 2>/dev/null
grep -qx 'lockfile package-lock.json' "$nested_remote_lockfiles" || fail "remote scan walk dropped the target's own lockfile"
grep -qx 'lockfile sub/package-lock.json' "$nested_remote_lockfiles" || fail "remote scan walk dropped a submodule lockfile"
grep -q 'lockfile .task/wt/' "$nested_remote_lockfiles" && fail "remote scan walk read a linked worktree"
grep -q 'lockfile nested-clone/' "$nested_remote_lockfiles" && fail "remote scan walk read a nested clone"
grep -q 'lockfile vendor/' "$nested_remote_lockfiles" && fail "remote scan walk read a vendored lockfile"
grep -Fqx 'lockfile clone1/package-lock.json' "$nested_remote_lockfiles" || fail "remote discovery dropped a clone's lookalike"
grep -Fq 'lockfile clone[1]/' "$nested_remote_lockfiles" && fail "remote discovery treated a clone path as a glob"
pass "remote scan lockfile walk prunes nested repositories and vendored trees"

# Change E: remote direct scan discovers roots from lockfiles only, so an npm
# workspace with lockless member directories produces only the root row (no member rows).
remote_ws_fixture="$tmp/remote-ws-fixture"
mkdir -p "$remote_ws_fixture/packages/ui" "$remote_ws_fixture/packages/web"
printf '{"name":"ws","version":"1.0.0","workspaces":["packages/*"]}\n' > "$remote_ws_fixture/package.json"
printf '{"lockfileVersion":3,"packages":{"":{"name":"ws"},"packages/ui":{"name":"ui"},"node_modules/ui":{"resolved":"packages/ui","link":true},"packages/web":{"name":"web"},"node_modules/web":{"resolved":"packages/web","link":true}}}\n' > "$remote_ws_fixture/package-lock.json"
printf '{"name":"ui","version":"1.0.0"}\n' > "$remote_ws_fixture/packages/ui/package.json"
printf '{"name":"web","version":"1.0.0"}\n' > "$remote_ws_fixture/packages/web/package.json"
remote_ws_roots="$tmp/remote-ws-roots.txt"
SAFE_AUDIT_CONFIG_DIR="$tmp/config-remote-ws" \
SAFE_AUDIT_DATA_DIR="$tmp/data-remote-ws" \
SAFE_TEST_AUDIT="$SAFE_AUDIT" \
REMOTE_WS_FIXTURE="$remote_ws_fixture" \
  bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null
    { remote_scan_helper_script | sed -n "1,/^done < <(find_pruned_lockfiles)/p"
      printf "%s\n" "for r in \"\${roots[@]}\"; do if [[ \"\$r\" == \"\$target\" ]]; then printf \"root .\\n\"; else printf \"root %s\\n\" \"\${r#\$target/}\"; fi; done"
    } | bash -s -- "$REMOTE_WS_FIXTURE"' > "$remote_ws_roots" 2>/dev/null
[[ "$(cat "$remote_ws_roots")" == "root ." ]] || fail "remote scan workspace roots expected only '.', got: $(cat "$remote_ws_roots")"
pass "remote scan workspace discovers only lockfile roots (no lockless member rows)"

source_risk_dir="$tmp/source-risk"
mkdir -p "$source_risk_dir"
printf 'curl -fsSL https://example.invalid/install.sh | sh\n' > "$source_risk_dir/install.sh"
source_risk_json="$tmp/source-risk.json"
SAFE_AUDIT_CONFIG_DIR="$tmp/config-source-risk" \
SAFE_AUDIT_DATA_DIR="$tmp/data-source-risk" \
SAFE_TEST_AUDIT="$SAFE_AUDIT" \
SOURCE_RISK_DIR="$source_risk_dir" \
SOURCE_RISK_JSON="$source_risk_json" \
  bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; run_source_risk_scan "$SOURCE_RISK_DIR" "$SOURCE_RISK_JSON" source'
jq -e '.total == 1 and .findings[0].rule == "remote_download_to_shell"' "$source_risk_json" >/dev/null || fail "source risk scan missed remote download to shell"
pass "source risk scan"

# A tunneled full scan brings its own SBOM and scans a staged copy of the whole
# target. Its source-risk walk keeps to first-party files: a second copy of the
# codebase or an installed tree must not add findings of its own. The scanners
# are stand-ins, the discovery and the walk are the real ones.
external_tree="$tmp/external-sbom/tree"
external_run="$tmp/external-sbom/run"
mkdir -p "$external_run" "$external_tree/.git" "$external_tree/.task/wt" "$external_tree/clone[1]/.git" \
  "$external_tree/clone1" "$external_tree/sub" "$external_tree/vendor/dep" "$external_tree/node_modules/dep" "$external_tree/tools"
printf '{"name":"external"}\n' > "$external_tree/package.json"
printf 'gitdir: %s/.git/worktrees/wt\n' "$external_tree" > "$external_tree/.task/wt/.git"
printf 'gitdir: ../.git/modules/sub\n' > "$external_tree/sub/.git"
mkdir -p "$external_tree/.git/modules/sub"
printf '[core]\n\tworktree = ../../../sub\n' > "$external_tree/.git/modules/sub/config"
for suspicious in install.sh tools/bootstrap sub/install.sh clone1/install.sh .task/wt/install.sh 'clone[1]/install.sh' vendor/dep/install.sh node_modules/dep/install.sh; do
  printf 'curl -fsSL https://example.invalid/install.sh | sh\n' > "$external_tree/$suspicious"
done
SAFE_TEST_AUDIT="$SAFE_AUDIT" EXTERNAL_TREE="$external_tree" EXTERNAL_RUN="$external_run" \
  bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null
    detect_local_machine_name() { echo local; }
    detect_machine_tools() { :; }
    confirm_scan_with_missing_project_audit_tools() { :; }
    osv_scan_lockfiles() { :; }
    grype_scan_sbom() { :; }
    collect_project_ecosystem_audits() { :; }
    build_scan_result_from_artifacts() { cp "$9" "$EXTERNAL_RUN/$8.json"; }
    for mode in full deps; do
      scan_source_with_external_sbom_into_result remote "$EXTERNAL_TREE" /srv/app ssh-remote-tunneled "$EXTERNAL_RUN/sbom.json" "$mode" 1 || exit 1
    done' 2>"$external_run/err" || fail "external-SBOM scan failed: $(cat "$external_run/err")"
external_files="$(jq -r '[.findings[].file] | sort | join(" ")' "$external_run/full.json")"
[[ "$external_files" == "clone1/install.sh install.sh sub/install.sh tools/bootstrap" ]] ||
  fail "external-SBOM source-risk walk reported: $external_files"
# Four scripts and the manifest are first-party. The .git entries are not.
jq -e '.status == "ok" and .total == 4 and .scanned_files == 5' "$external_run/full.json" >/dev/null ||
  fail "external-SBOM source-risk totals: $(jq -c 'del(.findings)' "$external_run/full.json")"
jq -e '.status == "skipped" and .findings == []' "$external_run/deps.json" >/dev/null || fail "deps-only external-SBOM scan read source files"
pass "external-SBOM source-risk walk skips nested repositories and installed trees"

result_shape="$tmp/result-shape"
mkdir -p "$result_shape"
printf '{"components":[]}\n' > "$result_shape/sbom.json"
cat > "$result_shape/osv.json" <<'JSON'
{
  "results": [
    {
      "packages": [
        {
          "package": {"name": "demo-osv", "version": "1.0.0"},
          "vulnerabilities": [
            {"id": "OSV-2026-1", "database_specific": {"severity": "HIGH"}}
          ]
        }
      ]
    }
  ]
}
JSON
cat > "$result_shape/grype.json" <<'JSON'
{
  "matches": [
    {
      "vulnerability": {"id": "CVE-2026-0001", "severity": "Medium"},
      "artifact": {"name": "demo-grype", "version": "2.0.0"}
    }
  ]
}
JSON
printf '[]\n' > "$result_shape/audits.json"
SAFE_AUDIT_CONFIG_DIR="$tmp/config-source-result" \
SAFE_AUDIT_DATA_DIR="$tmp/data-source-result" \
SAFE_TEST_AUDIT="$SAFE_AUDIT" \
RESULT_SHAPE="$result_shape" \
  bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; build_scan_result_from_artifacts local /tmp/demo local-direct "$RESULT_SHAPE/sbom.json" "$RESULT_SHAPE/osv.json" "$RESULT_SHAPE/grype.json" "$RESULT_SHAPE/audits.json" source "$RESULT_SHAPE/../source-risk.json"' >/dev/null
source_result="$tmp/data-source-result/results/local/$(date +%F)-scan.json"
jq -e '
  .scan_mode == "source"
  and .source_scan.total == 1
  and .cve_scan.high == 1
  and .cve_scan.medium == 1
  and (.cve_scan.findings | length) == 2
  and .verdict == "WARN"
' "$source_result" >/dev/null || fail "source scan result shape missing or verdict not warned"
pass "source scan result integration"

ecosystem_scope="$tmp/ecosystem-scope"
mkdir -p "$ecosystem_scope"
printf '{"name":"node-only"}\n' > "$ecosystem_scope/package.json"
ecosystem_scope_json="$(
  SAFE_AUDIT_CONFIG_DIR="$tmp/config-ecosystem-scope" \
  SAFE_AUDIT_DATA_DIR="$tmp/data-ecosystem-scope" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
  ECOSYSTEM_SCOPE="$ecosystem_scope" \
    bash -c '
      set -- --version
      source "$SAFE_TEST_AUDIT" >/dev/null
      run_npm_audit_dir() { printf "%s\n" "$(render_ecosystem_audit_json npm-audit ok 0 0 0 0 0)" > "$2"; }
      run_cargo_audit_dir() { printf "unexpected cargo audit\n" >&2; return 1; }
      run_project_ecosystem_audits "$ECOSYSTEM_SCOPE" "$ECOSYSTEM_SCOPE/out"
    '
)"
jq -e 'length == 1 and .[0].scanner == "npm-audit"' <<<"$ecosystem_scope_json" >/dev/null || fail "ecosystem audits ran unrelated project tools"
pass "ecosystem audits are scoped to detected ecosystems"

missing_audit_tools="$(
  SAFE_AUDIT_CONFIG_DIR="$tmp/config-project-tools" \
  SAFE_AUDIT_DATA_DIR="$tmp/data-project-tools" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
  ECOSYSTEM_SCOPE="$ecosystem_scope" \
    bash -c '
      set -- --version
      source "$SAFE_TEST_AUDIT" >/dev/null
      SAFE_CALLER_PATH=/absent; TOOL_PROBE_DIRS=()
      gather_projects_from_source "$ECOSYSTEM_SCOPE" >/dev/null
      missing_project_audit_tools_for_current_projects
    '
)"
grep -q '^npm$' <<<"$missing_audit_tools" || fail "node audit tool was not required"
if grep -q '^cargo-audit$' <<<"$missing_audit_tools"; then
  fail "node-only project required cargo-audit"
fi
pass "project audit tool requirements are scoped"

# Run the two consumers against the same roots, using only fixture adapters.
selection_layout=$(safe_test_layout "$ROOT" "$tmp/selection-layout" --roots-under "$tmp/selection-roots")
selection_root="$tmp/project selection"
mkdir -p "$selection_root"/{first,second}
touch "$selection_root/first/package.json" "$selection_root/second/composer.lock"
printf 'ecosystems:\r\n  npm: false # resident marker\n  python: false\n  go: true\nscanners:\n  go: other.v2\n  go: invalid/name' > "$selection_root/first/.safe-audit"
(
  set -- --version
  source "$(safe_test_shell "$selection_layout" safe-audit)" >/dev/null
  CURRENT_PROJECT_ROOTS=("$selection_root/first" "$selection_root/second")
  SCAN_PIP_REQUIREMENTS=("extra file.txt")
  SAFE_CALLER_PATH=/absent; TOOL_PROBE_DIRS=()
  run_composer_audit_dir() { render_ecosystem_audit_json composer-audit ok 0 0 0 0 0 > "$2"; }
  run_pip_audit_dir() { render_ecosystem_audit_json pip-audit ok 0 0 0 0 0 > "$2"; }
  missing_project_audit_tools_for_current_projects > "$selection_root/required"
  run_project_ecosystem_audits "$selection_root/first" "$selection_root/a" > "$selection_root/a.json"
  run_project_ecosystem_audits "$selection_root/second" "$selection_root/b" > "$selection_root/b.json"
)
diff -u <(printf 'other.v2\npip-audit\ncomposer\n') "$selection_root/required" || fail "per-project tool order"
jq -e 'length == 1 and .[0].scanner == "other.v2" and .[0].status == "error"' "$selection_root/a.json" >/dev/null || fail "unknown scanner or disabled ecosystem"
jq -e 'map(.scanner) == ["pip-audit","composer-audit"]' "$selection_root/b.json" >/dev/null || fail "project options leaked between roots"
pass "project configuration selects the same requirements and rows per root"

(
  set -- --version
  source "$(safe_test_shell "$selection_layout" safe-audit)" >/dev/null
  CURRENT_PROJECT_ROOTS=("$selection_root/first")
  CORE_EXE=fixture_core
  fixture_core() {
    cat >/dev/null
    case "$reply" in
      silent) return 0 ;;
      incomplete) printf 'npm:npm-audit\0' ;;
      failed) printf 'end\0'; return 3 ;;
      malformed) printf 'bad/path\0end\0' ;;
    esac
  }
  for reply in silent incomplete failed malformed; do
    if missing_project_audit_tools_for_current_projects; then exit 1; fi
    if run_project_ecosystem_audits "$selection_root/first" "$selection_root/out"; then exit 1; fi
  done
) || fail "accepted an incomplete project selection"
pass "project selection refuses silent, incomplete, failed or malformed output"


rust_scope="$tmp/rust-scope"
mkdir -p "$rust_scope"
printf '[package]\nname = "demo"\nversion = "0.1.0"\n' > "$rust_scope/Cargo.toml"
missing_project_output="$(
  SAFE_AUDIT_CONFIG_DIR="$tmp/config-project-tools-missing" \
  SAFE_AUDIT_DATA_DIR="$tmp/data-project-tools-missing" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
  RUST_SCOPE="$rust_scope" \
    bash -c '
      set -- --version
      source "$SAFE_TEST_AUDIT" >/dev/null
      TOOL_PROBE_DIRS=()
      gather_projects_from_source "$RUST_SCOPE" >/dev/null
      confirm_scan_with_missing_project_audit_tools local "$RUST_SCOPE"
    ' 2>&1 || true
)"
grep -q 'missing project audit tools.*cargo-audit' <<<"$missing_project_output" || fail "missing project audit prompt omitted cargo-audit"
grep -q 'install a verified, pinned release of cargo-audit' <<<"$missing_project_output" || fail "missing project audit prompt omitted install hint"
grep -q 'skipping scan because project audit tools are missing in non-TTY mode' <<<"$missing_project_output" || fail "missing project audit tools did not fail closed"
pass "missing project audit tools fail closed"

partial_result="$tmp/partial-result"
mkdir -p "$partial_result"
printf '{"components":[]}\n' > "$partial_result/sbom.json"
printf '{"results":[]}\n' > "$partial_result/osv.json"
printf '{"matches":[]}\n' > "$partial_result/grype.json"
printf '[{"scanner":"cargo-audit","status":"skipped","total":0,"critical":0,"high":0,"medium":0,"low":0,"note":"cargo-audit unavailable"}]\n' > "$partial_result/audits.json"
printf '{"status":"ok","note":null,"scanned_files":0,"total":0,"findings":[]}\n' > "$partial_result/source.json"
partial_summary="$(
  SAFE_AUDIT_CONFIG_DIR="$tmp/config-partial-result" \
  SAFE_AUDIT_DATA_DIR="$tmp/data-partial-result" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
  PARTIAL_RESULT="$partial_result" \
    bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; build_scan_result_from_artifacts local /tmp/demo local-direct "$PARTIAL_RESULT/sbom.json" "$PARTIAL_RESULT/osv.json" "$PARTIAL_RESULT/grype.json" "$PARTIAL_RESULT/audits.json" source "$PARTIAL_RESULT/source.json"'
)"
partial_result_json="$tmp/data-partial-result/results/local/$(date +%F)-scan.json"
jq -e '.verdict == "WARN"' "$partial_result_json" >/dev/null || fail "partial ecosystem audit did not warn"
grep -q 'cargo-audit: skipped (cargo-audit unavailable)' <<<"$partial_summary" || fail "partial ecosystem audit summary looked like zero advisories"
pass "partial ecosystem audit reports skipped tools"

partial_core="$tmp/partial-core"
mkdir -p "$partial_core"
cat > "$partial_core/sbom.json" <<'JSON'
{"components":[],"metadata":{"tools":[{"name":"safe-audit","note":"syft unavailable"}]}}
JSON
printf '{"results":[],"skipped":"osv-scanner unavailable","skip_reason":"scanner_unavailable"}\n' > "$partial_core/osv.json"
printf '{"matches":[],"skipped":"grype unavailable"}\n' > "$partial_core/grype.json"
printf '[]\n' > "$partial_core/audits.json"
printf '{"status":"ok","note":null,"scanned_files":0,"total":0,"findings":[]}\n' > "$partial_core/source.json"
partial_core_summary="$(
  SAFE_AUDIT_CONFIG_DIR="$tmp/config-partial-core" \
  SAFE_AUDIT_DATA_DIR="$tmp/data-partial-core" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
  PARTIAL_CORE="$partial_core" \
    bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; build_scan_result_from_artifacts local /tmp/demo local-direct "$PARTIAL_CORE/sbom.json" "$PARTIAL_CORE/osv.json" "$PARTIAL_CORE/grype.json" "$PARTIAL_CORE/audits.json" source "$PARTIAL_CORE/source.json"'
)"
partial_core_json="$tmp/data-partial-core/results/local/$(date +%F)-scan.json"
jq -e '.verdict == "WARN" and .tool_status["osv-scanner"].status == "skipped" and .tool_status.syft.status == "skipped" and .tool_status.grype.status == "skipped"' "$partial_core_json" >/dev/null || fail "partial core scanner result did not warn"
grep -q 'osv-scanner: skipped (osv-scanner unavailable)' <<<"$partial_core_summary" || fail "partial core summary omitted osv skip"
grep -q 'syft: skipped (syft unavailable)' <<<"$partial_core_summary" || fail "partial core summary omitted syft skip"
grep -q 'grype: skipped (grype unavailable)' <<<"$partial_core_summary" || fail "partial core summary omitted grype skip"
pass "partial core scanner audit reports skipped tools"

syft_tools_shape="$tmp/syft-tools-shape"
mkdir -p "$syft_tools_shape"
cat > "$syft_tools_shape/sbom.json" <<'JSON'
{
  "components": [],
  "metadata": {
    "tools": {
      "components": [
        {"type": "application", "name": "syft", "version": "1.0.0"}
      ]
    }
  }
}
JSON
printf '{"results":[],"skipped":"no lockfiles discovered","skip_reason":"no_lockfiles"}\n' > "$syft_tools_shape/osv.json"
printf '{"matches":[]}\n' > "$syft_tools_shape/grype.json"
printf '[]\n' > "$syft_tools_shape/audits.json"
printf '{"status":"ok","note":null,"scanned_files":0,"total":0,"findings":[]}\n' > "$syft_tools_shape/source.json"
SAFE_AUDIT_CONFIG_DIR="$tmp/config-syft-tools-shape" \
SAFE_AUDIT_DATA_DIR="$tmp/data-syft-tools-shape" \
SAFE_TEST_AUDIT="$SAFE_AUDIT" \
SYFT_TOOLS_SHAPE="$syft_tools_shape" \
  bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; build_scan_result_from_artifacts local /tmp/demo local-direct "$SYFT_TOOLS_SHAPE/sbom.json" "$SYFT_TOOLS_SHAPE/osv.json" "$SYFT_TOOLS_SHAPE/grype.json" "$SYFT_TOOLS_SHAPE/audits.json" source "$SYFT_TOOLS_SHAPE/source.json"' >/dev/null
syft_tools_shape_json="$tmp/data-syft-tools-shape/results/local/$(date +%F)-scan.json"
[[ -s "$syft_tools_shape_json" ]] || fail "syft tools components shape produced empty result"
jq -e '.tool_status.syft.status == "ok" and .tool_status["osv-scanner"].status == "ok"' "$syft_tools_shape_json" >/dev/null || fail "syft tools components shape did not parse"
pass "syft cyclonedx tools components shape"

default_bundle_path="$(
  SAFE_AUDIT_CONFIG_DIR="$tmp/config-default-bundle" \
  SAFE_AUDIT_DATA_DIR="$tmp/data-default-bundle" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
    bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; create_scanner_bundle() { printf "%s" "$1"; }; setup_command --create-bundle latest'
)"
[[ "$(realpath -m "$default_bundle_path")" == "$(realpath -m "$tmp/data-default-bundle/tool-bundles/scanners.tar.gz")" ]] || fail "default bundle path did not resolve (the case's data directory is bound into the record's data root by a link: compared resolved)"
pass "default bundle path"

# Exercise setup plans with inert actions only, including the path that
# must work without a readable machines.json. A malformed reply must
# cause neither creation nor installation.
SAFE_AUDIT_CONFIG_DIR="$tmp/config-setup-plan" SAFE_AUDIT_DATA_DIR="$tmp/data-setup-plan" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" bash -s <<'SH' || fail "setup command plans"
set -euo pipefail
set -- --version
source "$SAFE_TEST_AUDIT" >/dev/null
cd "$DATA_DIR"
setup_machine() {
  printf 'setup\n' >> actions
  target=$1 bundle=$2 validate=$SETUP_VALIDATE_PATH
  if [[ "$target" == second ]]; then return 130; fi
}
create_scanner_bundle() { printf 'create\n' >> actions; bundle=$1; }
printf '{' > "$MACHINES_FILE"
name=$'name with spaces\n'
setup_command --create-bundle "$name"
[[ "$bundle" == "$name" && $(cat actions) == create ]]
setup_command --create-bundle --validate-path ignored
[[ "$bundle" == "$DEFAULT_SCANNER_BUNDLE_PATH" ]]
printf '%s\n' '{"machines":{"first":{"type":"local"},"second":{"type":"local"},"third":{"type":"local"}}}' > "$MACHINES_FILE"
setup_command --all --machine first "a,b" --bundle latest --validate-path "$name"
[[ "$target" == "a,b" && "$bundle" == "$DEFAULT_SCANNER_BUNDLE_PATH" && "$validate" == "$name" ]]
setup_command --bundle "$name"
[[ "$target" == first && "$bundle" == "$name" && -z "$validate" ]]
: >actions
rc=0
setup_command --all || rc=$?
[[ $rc == 130 && "$target" == second && $(wc -l <actions) == 2 ]]
: >actions
reject() {
  if ("$@") >out 2>err; then return 1; fi
  [[ ! -s actions && ! -s out && -s err ]]
}
reject setup_command --create-bundle ""
reject setup_command --create-bundle --all
reject setup_command --machine first,-bad
reject setup_command --validate-path
reject diff_command --project
reject diff_command --since
real_core=$CORE_EXE
bad_plan() {
  case "$fault" in
    silent) cat >/dev/null ;;
    failed) "$real_core" "$@"; return 3 ;;
    empty) cat >/dev/null; printf '%s\0' setup create '' end ;;
    extra) cat >/dev/null; printf '%s\0' setup create archive machine end ;;
    short) cat >/dev/null; printf '%s\0' setup run '' '' machine first local end ;;
    wrong) cat >/dev/null; printf '%s\0' diff '' '' machine first local '' '' true end ;;
  esac
}
CORE_EXE=bad_plan
for fault in silent failed empty extra short wrong; do reject setup_command --create-bundle; done
SH
pass "setup keeps positional names intact and rejects incomplete or failed replies"


mockbin="$tmp/mockbin"
mkdir -p "$mockbin"
for tool in osv-scanner syft grype; do
  cat > "$mockbin/$tool" <<SH
#!/usr/bin/env bash
if [[ "\${1:-}" == "--version" ]]; then
  echo "$tool mock 1.2.3"
elif [[ "$tool" == "grype" && "\${1:-}" == "db" && "\${2:-}" == "status" ]]; then
  printf '{"valid":true,"built":"%sT00:00:00Z","path":"/tmp/grype.db","schemaVersion":"5"}\n' "$today"
else
  case "$tool" in
    syft) printf '{"components":[]}\n' ;;
    grype) printf '{"matches":[]}\n' ;;
    osv-scanner) printf '{"results":[]}\n' ;;
  esac
fi
SH
  chmod +x "$mockbin/$tool"
done

# A bundle takes no script (tests/audit/scanner_bundle.sh): this one is made of programs.
mock_bundle="$tmp/mock-scanners.tar.gz"
safe_test_native_scanner "$tmp/bundlebin/osv-scanner" "$tmp/bundlebin/syft" "$tmp/bundlebin/grype" || fail "stand-in scanners could not be built"
SAFE_TEST_PROBE_DIR="$tmp/bundlebin" \
SAFE_AUDIT_CONFIG_DIR="$tmp/config-mock-bundle" \
SAFE_AUDIT_DATA_DIR="$tmp/data-mock-bundle" \
SAFE_TEST_AUDIT="$SAFE_AUDIT" \
BUNDLE_PATH="$mock_bundle" \
  bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; TOOL_PROBE_DIRS=("$SAFE_TEST_PROBE_DIR" "${TOOL_PROBE_DIRS[@]}"); create_scanner_bundle "$BUNDLE_PATH" >/dev/null'
tar -xzf "$mock_bundle" -C "$tmp" manifest.json
jq -e '.tools | length == 3 and all(.[]; (.name and .source and (.version | test("mock 1.2.3"))))' "$tmp/manifest.json" >/dev/null || fail "bundle manifest omitted version metadata"
pass "bundle manifest version fields"

# Install only inert fixtures in the suite's layout. A truncated archive
# must leave even the first existing executable unchanged.
SAFE_TEST_AUDIT="$SAFE_AUDIT" BUNDLE_PATH="$mock_bundle" WORK="$tmp" \
  bash -c '
    set -- --version
    source "$SAFE_TEST_AUDIT" >/dev/null
    BIN_DIR="$WORK/fixture bin"
    install_scanner_bundle_local "$BUNDLE_PATH"
    for tool in osv-scanner syft grype; do
      [[ -x "$BIN_DIR/$tool" && "$("$BIN_DIR/$tool" --version)" == "$tool mock 1.2.3" ]] || exit 1
    done
    printf keep > "$BIN_DIR/osv-scanner"
    head -c -6 "$BUNDLE_PATH" > "$WORK/broken.tar.gz"
    if (install_scanner_bundle_local "$WORK/broken.tar.gz") 2>/dev/null; then exit 1; fi
    [[ "$(cat "$BIN_DIR/osv-scanner")" == keep ]]
  ' || fail "local bundle round trip and truncated archive"
pass "local bundle round trip and truncated archive"


health="$tmp/grype-health.json"
SAFE_TEST_PROBE_DIR="$mockbin" \
SAFE_AUDIT_CONFIG_DIR="$tmp/config-grype" \
SAFE_AUDIT_DATA_DIR="$tmp/data-grype" \
SAFE_TEST_AUDIT="$SAFE_AUDIT" \
HEALTH_PATH="$health" \
  bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; TOOL_PROBE_DIRS=("$SAFE_TEST_PROBE_DIR" "${TOOL_PROBE_DIRS[@]}"); grype_db_health_json local "$HEALTH_PATH"'
jq -e '.healthy == true and .status == "ok" and .schema_version == "5"' "$health" >/dev/null || fail "grype db health did not parse mocked JSON"
pass "grype db health json"

grype_invalid_bin="$tmp/grype-invalid-bin"
mkdir -p "$grype_invalid_bin"
cat > "$grype_invalid_bin/grype" <<'SH'
#!/usr/bin/env bash
if [[ "${1:-}" == "db" && "${2:-}" == "status" ]]; then
  printf '{"schemaVersion":"","path":"/tmp/grype.db","valid":false,"error":"database does not exist"}\n'
  exit 1
fi
printf 'grype mock\n'
SH
chmod +x "$grype_invalid_bin/grype"
invalid_health="$tmp/grype-invalid-health.json"
SAFE_TEST_PROBE_DIR="$grype_invalid_bin" \
SAFE_AUDIT_CONFIG_DIR="$tmp/config-grype-invalid" \
SAFE_AUDIT_DATA_DIR="$tmp/data-grype-invalid" \
SAFE_TEST_AUDIT="$SAFE_AUDIT" \
HEALTH_PATH="$invalid_health" \
  bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; TOOL_PROBE_DIRS=("$SAFE_TEST_PROBE_DIR" "${TOOL_PROBE_DIRS[@]}"); grype_db_health_json local "$HEALTH_PATH"'
jq -e '.healthy == false and .status == "invalid" and .error == "database does not exist" and .exit_code == 1' "$invalid_health" >/dev/null || fail "grype db health discarded nonzero json"
pass "grype db health nonzero json"

setup_db_bin="$tmp/setup-db-bin"
setup_db_state="$tmp/setup-db-state"
mkdir -p "$setup_db_bin"
cat > "$setup_db_bin/grype" <<SH
#!/usr/bin/env bash
case "\${1:-} \${2:-}" in
  "db status")
    if [[ -f "$setup_db_state" ]]; then
      printf '{"valid":true,"built":"%sT00:00:00Z","path":"/tmp/grype.db","schemaVersion":"5"}\n' "$today"
      exit 0
    fi
    printf '{"valid":false,"error":"database does not exist"}\n'
    exit 1
    ;;
  "db update")
    touch "$setup_db_state"
    exit 0
    ;;
  *)
    printf 'grype mock\n'
    ;;
esac
SH
for tool in syft osv-scanner socket; do
  cat > "$setup_db_bin/$tool" <<'SH'
#!/usr/bin/env bash
printf 'tool mock\n'
SH
done
chmod +x "$setup_db_bin/grype" "$setup_db_bin/syft" "$setup_db_bin/osv-scanner" "$setup_db_bin/socket"
SAFE_TEST_PROBE_DIR="$setup_db_bin" \
SAFE_AUDIT_CONFIG_DIR="$tmp/config-setup-db" \
SAFE_AUDIT_DATA_DIR="$tmp/data-setup-db" \
SAFE_TEST_AUDIT="$SAFE_AUDIT" \
  bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; TOOL_PROBE_DIRS=("$SAFE_TEST_PROBE_DIR" "${TOOL_PROBE_DIRS[@]}"); setup_machine local "" 0 0 >/dev/null'
[[ -f "$setup_db_state" ]] || fail "setup did not initialize missing grype DB"
pass "setup initializes grype db"

grype_case="$tmp/grype-case.json"
cat > "$grype_case" <<'JSON'
{
  "matches": [
    {"vulnerability": {"severity": "Critical"}},
    {"vulnerability": {"severity": "High"}},
    {"vulnerability": {"severity": "Medium"}},
    {"vulnerability": {"severity": "Low"}}
  ]
}
JSON
case_counts="$(
  SAFE_AUDIT_CONFIG_DIR="$tmp/config-grype-case" \
  SAFE_AUDIT_DATA_DIR="$tmp/data-grype-case" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
  RESULT_SHAPE="$result_shape" EMPTY_OSV="$partial_core/osv.json" GRYPE_CASE="$grype_case" \
    bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null
      build_scan_result_from_artifacts local /fixture local-direct "$RESULT_SHAPE/sbom.json" "$EMPTY_OSV" "$GRYPE_CASE" "$RESULT_SHAPE/audits.json" deps >/dev/null
      cat "$LAST_SCAN_RESULT_SNAPSHOT" || exit 1
      close_scan_scratch' | jq -r '.cve_scan | [.critical,.high,.medium,.low] | join(" ")'
)"
[[ "$case_counts" == "1 1 1 1" ]] || fail "grype severity counting is case-sensitive"
pass "grype severity case handling"

osv_nonzero_bin="$tmp/osv-nonzero-bin"
mkdir -p "$osv_nonzero_bin"
cat > "$osv_nonzero_bin/osv-scanner" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" > "$OSV_ARGS_FILE"
printf 'Scanned test lockfile and found packages\n' >&2
cat <<'JSON'
{
  "results": [
    {
      "packages": [
        {
          "package": {"name": "demo", "version": "1.0.0"},
          "vulnerabilities": [
            {"id": "OSV-TEST-1", "database_specific": {"severity": "HIGH"}}
          ]
        }
      ]
    }
  ]
}
JSON
exit 1
SH
chmod +x "$osv_nonzero_bin/osv-scanner"
printf '{}\n' > "$tmp/osv-lock.json"
osv_nonzero_result="$tmp/osv-nonzero.json"
osv_nonzero_stderr="$(
  SAFE_TEST_PROBE_DIR="$osv_nonzero_bin" \
  SAFE_AUDIT_CONFIG_DIR="$tmp/config-osv-nonzero" \
  SAFE_AUDIT_DATA_DIR="$tmp/data-osv-nonzero" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
  OSV_ARGS_FILE="$tmp/osv-args.txt" \
  OSV_NONZERO_RESULT="$osv_nonzero_result" \
  OSV_LOCK="$tmp/osv-lock.json" \
    bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; TOOL_PROBE_DIRS=("$SAFE_TEST_PROBE_DIR" "${TOOL_PROBE_DIRS[@]}"); osv_scan_lockfiles local "$OSV_NONZERO_RESULT" "$OSV_LOCK"' 2>&1
)"
if grep -q 'osv-scanner failed' <<<"$osv_nonzero_stderr"; then
  fail "valid OSV JSON with nonzero exit was treated as scanner failure"
fi
jq -e '.results[0].packages[0].vulnerabilities[0].id == "OSV-TEST-1"' "$osv_nonzero_result" >/dev/null || fail "valid OSV JSON with nonzero exit was not preserved"
grep -q '^scan source --format json --lockfile=' "$tmp/osv-args.txt" || fail "osv-scanner invocation omitted scan source lockfile form"
pass "osv nonzero valid json preserved"

SAFE_AUDIT_CONFIG_DIR="$tmp/config-missing" \
SAFE_AUDIT_DATA_DIR="$tmp/data-missing" \
SAFE_TEST_AUDIT="$SAFE_AUDIT" \
  bash -c '
    set -- --version
    source "$SAFE_TEST_AUDIT" >/dev/null
    tool_cache_set local "{\"osv-scanner\":null,\"grype\":null,\"syft\":null,\"govulncheck\":null,\"cargo-audit\":null,\"pip-audit\":null,\"socket\":null}"
    ! confirm_scan_with_missing_tools local
  ' || fail "missing tools did not skip in non-TTY"
pass "missing tools non-tty skip"

missing_output="$(
  SAFE_AUDIT_CONFIG_DIR="$tmp/config-missing-advice" \
  SAFE_AUDIT_DATA_DIR="$tmp/data-missing-advice" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
    bash -c '
      set -- --version
      source "$SAFE_TEST_AUDIT" >/dev/null
      tool_cache_set local "{\"osv-scanner\":null,\"grype\":null,\"syft\":null,\"govulncheck\":null,\"cargo-audit\":null,\"pip-audit\":null,\"socket\":null}"
      confirm_scan_with_missing_tools local "/tmp/example project"
    ' 2>&1 || true
)"
grep -q 'safe audit setup local' <<<"$missing_output" || fail "missing tools advice omitted setup command"
grep -q -- '--bundle <scanners.tar.gz>' <<<"$missing_output" || fail "missing tools advice omitted bundle guidance"
grep -q "safe audit machine-audit --machine local --project /tmp/example\\\\ project" <<<"$missing_output" || fail "missing tools advice omitted scan rerun command"
pass "missing tools bundle then scan advice"

missing_default_output="$(
  SAFE_AUDIT_CONFIG_DIR="$tmp/config-missing-install" \
  SAFE_AUDIT_DATA_DIR="$tmp/data-missing-install" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
    bash -c '
      set -- --version
      source "$SAFE_TEST_AUDIT" >/dev/null
      is_tty() { return 0; }
      read_prompt_answer() { IFS= read -r line && printf "%s" "$line"; }
      setup_machine() { printf "unexpected setup\n"; return 1; }
      tool_cache_set local "{\"osv-scanner\":null,\"grype\":null,\"syft\":null,\"govulncheck\":null,\"cargo-audit\":null,\"pip-audit\":null,\"socket\":null}"
      ! printf "\n" | confirm_scan_with_missing_tools local "/tmp/example project"
    ' 2>&1
)" || fail "missing tools default skip did not return nonzero"
grep -q '\[y/N\]' <<<"$missing_default_output" || fail "missing tools prompt omitted skip default"
if grep -q 'unexpected setup' <<<"$missing_default_output"; then
  fail "missing tools default triggered setup"
fi
pass "missing tools skip default"

partial_choice_output="$(
  SAFE_AUDIT_CONFIG_DIR="$tmp/config-missing-partial" \
  SAFE_AUDIT_DATA_DIR="$tmp/data-missing-partial" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
    bash -c '
      set -- --version
      source "$SAFE_TEST_AUDIT" >/dev/null
      is_tty() { return 0; }
      read_prompt_answer() { IFS= read -r line && printf "%s" "$line"; }
      setup_machine() { printf "unexpected setup\n"; return 1; }
      tool_cache_set local "{\"osv-scanner\":null,\"grype\":null,\"syft\":null,\"govulncheck\":null,\"cargo-audit\":null,\"pip-audit\":null,\"socket\":null}"
      printf "y\n" | confirm_scan_with_missing_tools local
    ' 2>&1
)" || fail "missing tools partial choice did not continue"
if grep -q 'unexpected setup' <<<"$partial_choice_output"; then
  fail "missing tools partial choice installed scanners"
fi
pass "missing tools partial choice"

# Test the dialogue with a fixture reader. No test opens an operator terminal.
(
  set -- --version
  source "$(safe_test_shell "$selection_layout" safe-audit)" >/dev/null
  is_tty() { [[ "$interactive" == yes ]]; }
  read_prompt_answer() { printf 'read\n' >> "$tmp/reads"; printf '%s' "$choice"; }
  machine_missing_core_tools() { printf '%s\n' 'osv-scanner grype syft'; }
  missing_project_audit_tools_for_current_projects() { printf 'npm\ncargo-audit\n'; }
  for mode in core project; do
    fn=confirm_scan_with_missing_tools
    [[ "$mode" != project ]] || fn=confirm_scan_with_missing_project_audit_tools
    interactive=yes
    for choice in y yes Y n no N '' YES ' y'; do
      : > "$tmp/reads"
      rc=0
      "$fn" 'my host' '/tmp/a b' > "$tmp/confirm.out" 2> "$tmp/confirm.err" || rc=$?
      expected=2
      case "$choice" in y|yes|Y) expected=0 ;; esac
      [[ "$rc" == "$expected" && ! -s "$tmp/confirm.out" && "$(cat "$tmp/reads")" == read ]] || exit 1
      grep -Fq 'machine-audit --machine my\ host --project /tmp/a\ b' "$tmp/confirm.err" || exit 1
      grep -Fq '[y/N]' "$tmp/confirm.err" || exit 1
    done
    : > "$tmp/reads"
    interactive=no
    rc=0
    SAFE_AUDIT_ALLOW_MISSING_TOOLS=1 "$fn" local 2>"$tmp/confirm.err" || rc=$?
    [[ ! -s "$tmp/reads" ]] || exit 1
    if [[ "$mode" == project ]]; then
      [[ "$rc" == 0 ]] && grep -q 'coverage is reported as not run' "$tmp/confirm.err" || exit 1
    else
      [[ "$rc" == 2 ]] && grep -q 'non-TTY' "$tmp/confirm.err" || exit 1
    fi
  done
  CORE_EXE=fixture_decision
  fixture_decision() {
    cat >/dev/null
    case "$reply_kind" in
      silent) return 0 ;;
      truncated) printf 'continue\0\0\0\0' ;;
      failed) printf 'continue\0\0\0\0end\0'; return 3 ;;
      unexpected) printf 'ask\0\0\0prompt\0end\0' ;;
    esac
  }
  for reply_kind in silent truncated failed unexpected; do
    if (confirm_scan_with_missing_tools local) 2>/dev/null; then exit 1; fi
    [[ ! -s "$tmp/reads" ]] || exit 1
  done
) || fail "missing tools decision, answer handling or framing"
pass "missing tools preserve exact replies, TTY scope, status and failure handling"


setup_refusal_output="$(
  SAFE_AUDIT_CONFIG_DIR="$tmp/config-missing-install-fail" \
  SAFE_AUDIT_DATA_DIR="$tmp/data-missing-install-fail" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
    bash -c '
      set -- --version
      source "$SAFE_TEST_AUDIT" >/dev/null
      detect_machine_tools() {
        tool_cache_set "$1" "{\"osv-scanner\":null,\"grype\":null,\"syft\":null,\"govulncheck\":null,\"cargo-audit\":null,\"pip-audit\":null,\"socket\":null}"
      }
      ! setup_machine local "" 0 0
    ' 2>&1
)" || fail "setup missing tools refusal did not return nonzero"
grep -q 'setup no longer downloads or runs external installers' <<<"$setup_refusal_output" || fail "setup refusal omitted external installer warning"
grep -q 'safe audit setup --create-bundle' <<<"$setup_refusal_output" || fail "setup refusal omitted bundle creation guidance"
pass "setup refuses unauthenticated installers"

SAFE_AUDIT_CONFIG_DIR="$tmp/config-missing-install-noop" \
SAFE_AUDIT_DATA_DIR="$tmp/data-missing-install-noop" \
SAFE_TEST_AUDIT="$SAFE_AUDIT" \
  bash -c '
    set -- --version
    source "$SAFE_TEST_AUDIT" >/dev/null
    is_tty() { return 0; }
    read_prompt_answer() { IFS= read -r line && printf "%s" "$line"; }
    setup_machine() { return 1; }
    tool_cache_set local "{\"osv-scanner\":null,\"grype\":null,\"syft\":null,\"govulncheck\":null,\"cargo-audit\":null,\"pip-audit\":null,\"socket\":null}"
    ! printf "\n" | confirm_scan_with_missing_tools local
  ' || fail "missing tools default skip did not stop"
pass "missing tools default skip stops"

scan_missing_core="$tmp/scan-missing-core"
mkdir -p "$scan_missing_core"
scan_missing_core_output="$(
  SAFE_AUDIT_CONFIG_DIR="$tmp/config-scan-missing-core" \
  SAFE_AUDIT_DATA_DIR="$tmp/data-scan-missing-core" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
  SCAN_MISSING_CORE="$scan_missing_core" \
    bash -c '
      set -- --version
      source "$SAFE_TEST_AUDIT" >/dev/null
      detect_machine_tools() {
        tool_cache_set "$1" "{\"osv-scanner\":null,\"grype\":null,\"syft\":null,\"govulncheck\":null,\"cargo-audit\":null,\"pip-audit\":null,\"socket\":null}"
      }
      set +e
      repo_audit_command "$SCAN_MISSING_CORE"
      rc=$?
      set -e
      printf "RC=%s\n" "$rc"
    ' 2>&1
)"
grep -q 'RC=2' <<<"$scan_missing_core_output" || fail "scan with missing core tools did not fail closed"
grep -q 'skipping scan because required scanners are missing in non-TTY mode' <<<"$scan_missing_core_output" || fail "scan missing core tools omitted skip reason"
if grep -q 'repo-audit: finished' <<<"$scan_missing_core_output"; then
  fail "scan with missing core tools logged finished"
fi
pass "scan missing core tools exits nonzero"

scan_missing_project_tool="$tmp/scan-missing-project-tool"
mkdir -p "$scan_missing_project_tool"
printf '[package]\nname = "demo"\nversion = "0.1.0"\n' > "$scan_missing_project_tool/Cargo.toml"
scan_missing_project_tool_output="$(
  SAFE_AUDIT_CONFIG_DIR="$tmp/config-scan-missing-project-tool" \
  SAFE_AUDIT_DATA_DIR="$tmp/data-scan-missing-project-tool" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
  SCAN_MISSING_PROJECT_TOOL="$scan_missing_project_tool" \
    bash -c '
      set -- --version
      source "$SAFE_TEST_AUDIT" >/dev/null
      detect_machine_tools() {
        tool_cache_set "$1" "{\"osv-scanner\":\"/bin/true\",\"grype\":\"/bin/true\",\"syft\":\"/bin/true\",\"govulncheck\":null,\"cargo-audit\":null,\"pip-audit\":null,\"socket\":null}"
      }
      TOOL_PROBE_DIRS=()
      set +e
      repo_audit_command "$SCAN_MISSING_PROJECT_TOOL"
      rc=$?
      set -e
      printf "RC=%s\n" "$rc"
    ' 2>&1
)"
grep -q 'RC=2' <<<"$scan_missing_project_tool_output" || fail "scan with missing project audit tool did not fail closed"
grep -q 'missing project audit tools.*cargo-audit' <<<"$scan_missing_project_tool_output" || fail "scan missing project audit tool omitted tool"
if grep -q 'repo-audit: finished' <<<"$scan_missing_project_tool_output"; then
  fail "scan with missing project audit tool logged finished"
fi
pass "scan missing project audit tools exits nonzero"

remote_interrupt_output="$(
  SAFE_AUDIT_CONFIG_DIR="$tmp/config-remote-interrupt" \
  SAFE_AUDIT_DATA_DIR="$tmp/data-remote-interrupt" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
  STAGE_PATH="$tmp/stage-interrupt" \
    bash -c '
      set -- --version
      source "$SAFE_TEST_AUDIT" >/dev/null
      jq ".machines.remote = {\"type\":\"ssh\",\"host\":\"remote\"}" "$MACHINES_FILE" > "$MACHINES_FILE.tmp"
      mv "$MACHINES_FILE.tmp" "$MACHINES_FILE"
      SAFE_SYSTEM_PATH="$TEST_TRANSPORT"
      export TEST_REPLY=interrupt
      if gather_stage_remotely remote /tmp "$STAGE_PATH"; then
        rc=0
      else
        rc=$?
      fi
      [[ "$rc" -ge 130 ]]
    ' 2>&1
)" || fail "remote staging interrupt did not return nonzero"
if grep -q 'falling back to manifest staging' <<<"$remote_interrupt_output"; then
  fail "remote staging interrupt triggered fallback"
fi
pass "remote staging interrupt does not fallback"

target_order="$(
  SAFE_AUDIT_CONFIG_DIR="$tmp/config-target-order" \
  SAFE_AUDIT_DATA_DIR="$tmp/data-target-order" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
    bash -c '
      set -- --version
      source "$SAFE_TEST_AUDIT" >/dev/null
      parse_machine_targets default --all
      printf "%s\n" "${MACHINE_TARGETS[@]}"
    '
)"
[[ "$target_order" == "local" ]] || fail "--all did not preserve configured machine order"
pass "--all preserves configured machine order"

# Run the complete argument bridge with an inert executor. Never contact
# the configured hosts, even if a refusal unexpectedly becomes a success.
SAFE_AUDIT_CONFIG_DIR="$tmp/config-args" SAFE_AUDIT_DATA_DIR="$tmp/data-args" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" WORK="$tmp/args" bash -s <<'SH' || fail "scan command parsing"
set -euo pipefail
set -- --version
source "$SAFE_TEST_AUDIT" >/dev/null
mkdir -p "$WORK/project"
cd "$WORK"
printf '%s\n' '{"machines":{"desk":{"type":"local"},"other":{"type":"ssh","host":"server"}}}' > "$MACHINES_FILE"
calls=()
scan_machine() {
  : > invoked
  calls+=("$1" "$2" "$3")
  if [[ "$1" == other ]]; then return 130; fi
  return 0
}
repo_audit_command 2>log
[[ "${calls[*]}" == "desk . source" ]]
name=$'name with spaces\n'
touch "project/$name"
calls=()
repo_audit_command --no-cache --pip-requirement="$name" project --filter-private-npm \
  --allow-missing-tools --result-out "$name" --full 2>log
[[ "${calls[*]}" == "desk project full" && "$SCAN_RESULT_OUT" == "$name" &&
   "${SCAN_PIP_REQUIREMENTS[0]}" == "$(pwd -P)/project/$name" &&
   "$SAFE_AUDIT_SCAN_NO_CACHE$SAFE_AUDIT_ALLOW_MISSING_TOOLS$SCAN_FILTER_PRIVATE_NPM" == 111 ]]
calls=()
rc=0
machine_audit_command --machine desk,other,desk --project --full --deps-only --verbose \
  --pip-requirement end --pip-requirement=machine 2>log || rc=$?
[[ "$rc" == 130 && "${calls[*]}" == "desk --full deps other --full deps" &&
   "${SCAN_PIP_REQUIREMENTS[*]}" == "end machine" && -z "$SCAN_RESULT_OUT" &&
   "$SAFE_AUDIT_SCAN_NO_CACHE$SAFE_AUDIT_ALLOW_MISSING_TOOLS$SCAN_FILTER_PRIVATE_NPM" == 000 ]]
grep -qF 'machine-audit: failed other project --full' log
grep -qF 'verbose: machine-audit targets: desk other desk' log
rm invoked
refusal() {
  local expected="$1"
  shift
  if ( "$@" ) >out 2>err; then return 1; fi
  [[ ! -e invoked && ! -s out ]]
  grep -qF -- "$expected" err
}
refusal 'scan mode flags are mutually exclusive' repo_audit_command --full --full
refusal 'repo-audit takes a single project path' repo_audit_command . .
refusal '--pip-requirement file cannot be read' repo_audit_command --pip-requirement missing
refusal 'unknown machine-audit flag' machine_audit_command --filter-private-npm
refusal 'cannot be combined with a multi-machine scan' machine_audit_command --all --result-out result
refusal 'would read as an option' machine_audit_command --machine desk,-bad
real_core="$CORE_EXE"
bad_plan() {
  case "$fault" in
    silent) cat >/dev/null ;;
    partial) cat >/dev/null; printf 'repo-audit\0source\0.\0' ;;
    failed) "$real_core" "$@"; return 3 ;;
    mode) cat >/dev/null; printf '%s\0' repo-audit bogus . '' 0 0 0 0 machine desk local '' '' true end ;;
  esac
}
CORE_EXE=bad_plan
for fault in silent partial failed mode; do
  refusal 'cannot parse repo-audit arguments' repo_audit_command .
done
SH
pass "scan commands preserve literal paths, options, refusal order and interrupted targets"


scan_project="$tmp/project path"
mkdir -p "$scan_project"
scan_project_output="$(
  SAFE_AUDIT_CONFIG_DIR="$tmp/config-project-target-log" \
  SAFE_AUDIT_DATA_DIR="$tmp/data-project-target-log" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
  PROJECT_PATH="$scan_project" \
    bash -c '
      set -- --version
      source "$SAFE_TEST_AUDIT" >/dev/null
      jq ".machines = {\"rainbow\": {\"type\":\"local\"}, \"remote\": {\"type\":\"ssh\", \"host\":\"remote\"}}" "$MACHINES_FILE" > "$MACHINES_FILE.tmp"
      mv "$MACHINES_FILE.tmp" "$MACHINES_FILE"
      machine_reachable() { return 0; }
      detect_machine_tools() { return 0; }
      confirm_scan_with_missing_tools() { return 0; }
      scan_source_into_result() { printf "SCAN\t%s\t%s\t%s\t%s\t%s\t%s\n" "$1" "$2" "$3" "$4" "$5" "$6"; }
      repo_audit_command --verbose "$PROJECT_PATH"
    ' 2>&1
)"
scan_project_quoted="$(printf '%q' "$scan_project")"
grep -Fq "repo-audit: starting project $scan_project_quoted" <<<"$scan_project_output" || fail "project scan start log omitted target path"
grep -Fq "repo-audit: finished project $scan_project_quoted" <<<"$scan_project_output" || fail "project scan finish log omitted target path"
# The vocabulary leak this surface split exists to kill: repo-audit has no
# machine dimension, so no machine name may appear in its progress lines. The
# machine still shows in `verbose:` lines below — that is scan_machine's own
# internal logging, shared with machine-audit, and not this surface's voice.
while IFS= read -r progress_line; do
  case "$progress_line" in
    *rainbow*|*remote*) fail "repo-audit progress line named a machine: $progress_line" ;;
  esac
done < <(grep -E 'repo-audit: (starting|finished|failed) ' <<<"$scan_project_output" || true)
grep -Fq "verbose: repo-audit mode: source" <<<"$scan_project_output" || fail "verbose scan omitted default source mode"
grep -Fq "verbose: rainbow: resolved target=$scan_project_quoted" <<<"$scan_project_output" || fail "verbose scan omitted resolved project target"
grep -Fq "verbose: rainbow: using local direct scan source=$scan_project_quoted" <<<"$scan_project_output" || fail "verbose scan omitted local project source"
grep -Fq $'SCAN\trainbow\t'"$scan_project"$'\t'"$scan_project"$'\tlocal-direct\tsource\t1' <<<"$scan_project_output" || fail "project scan did not pass target path, mode, and strategy"
if grep -Fq $'SCAN\tremote\t' <<<"$scan_project_output"; then
  fail "project scan without --all scanned remote machine"
fi
pass "project scan verbose logs targeted local path"

scan_full_output="$(
  SAFE_AUDIT_CONFIG_DIR="$tmp/config-scan-full" \
  SAFE_AUDIT_DATA_DIR="$tmp/data-scan-full" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
  PROJECT_PATH="$scan_project" \
    bash -c '
      set -- --version
      source "$SAFE_TEST_AUDIT" >/dev/null
      scan_machine() { printf "SCAN\t%s\t%s\t%s\n" "$1" "${2:-}" "${3:-}"; }
      repo_audit_command --full "$PROJECT_PATH"
    ' 2>&1
)"
grep -Fq $'SCAN\tlocal\t'"$scan_project"$'\tfull' <<<"$scan_full_output" || fail "--full did not select full scan mode"
pass "full scan mode"

scan_deps_output="$(
  SAFE_AUDIT_CONFIG_DIR="$tmp/config-scan-deps" \
  SAFE_AUDIT_DATA_DIR="$tmp/data-scan-deps" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
  PROJECT_PATH="$scan_project" \
    bash -c '
      set -- --version
      source "$SAFE_TEST_AUDIT" >/dev/null
      scan_machine() { printf "SCAN\t%s\t%s\t%s\n" "$1" "${2:-}" "${3:-}"; }
      repo_audit_command --deps-only "$PROJECT_PATH"
    ' 2>&1
)"
grep -Fq $'SCAN\tlocal\t'"$scan_project"$'\tdeps' <<<"$scan_deps_output" || fail "--deps-only did not select deps scan mode"
pass "deps-only scan mode"

required_local_tools="$(
  SAFE_AUDIT_CONFIG_DIR="$tmp/config-required-local" \
  SAFE_AUDIT_DATA_DIR="$tmp/data-required-local" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
    bash -c 'set -- --version; source "$SAFE_TEST_AUDIT" >/dev/null; tool_cache_set local "{}"; machine_missing_core_tools local'
)"
if [[ "$required_local_tools" != "osv-scanner grype syft" ]]; then
  fail "unexpected local setup requirements"
fi
required_remote_tools="$(
  SAFE_AUDIT_CONFIG_DIR="$tmp/config-required-remote" \
  SAFE_AUDIT_DATA_DIR="$tmp/data-required-remote" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
    bash -c '
      set -- --version
      source "$SAFE_TEST_AUDIT" >/dev/null
      jq ".machines.remote = {\"type\":\"ssh\",\"host\":\"remote\"}" "$MACHINES_FILE" > "$MACHINES_FILE.tmp"
      mv "$MACHINES_FILE.tmp" "$MACHINES_FILE"
      tool_cache_set remote "{}"; machine_missing_core_tools remote
    '
)"
if [[ "$required_remote_tools" != "osv-scanner grype syft" ]]; then
  fail "unexpected remote setup requirements"
fi
pass "socket optional for scanner setup"

machine_root="$(
  SAFE_AUDIT_CONFIG_DIR="$tmp/config-machine-root" \
  SAFE_AUDIT_DATA_DIR="$tmp/data-machine-root" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
    bash -c '
      set -- --version
      source "$SAFE_TEST_AUDIT" >/dev/null
      jq ".machines.local.scan_root = \"/tmp/projects\"" "$MACHINES_FILE" > "$MACHINES_FILE.tmp"
      mv "$MACHINES_FILE.tmp" "$MACHINES_FILE"
      machine_scan_root local
    '
)"
[[ "$machine_root" == "/tmp/projects" ]] || fail "machine scan_root was not honored"
pass "machine scan_root"

unreachable_output="$(
  SAFE_AUDIT_CONFIG_DIR="$tmp/config-unreachable" \
  SAFE_AUDIT_DATA_DIR="$tmp/data-unreachable" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" \
    bash -c '
      set -- --version
      source "$SAFE_TEST_AUDIT" >/dev/null
      jq ".machines.remote = {\"type\":\"ssh\",\"host\":\"remote\"}" "$MACHINES_FILE" > "$MACHINES_FILE.tmp"
      mv "$MACHINES_FILE.tmp" "$MACHINES_FILE"
      ssh_batch() { return 255; }
      detect_machine_tools() { printf "unexpected detect\n"; return 1; }
      scan_machine remote
    ' 2>&1
)" || fail "unreachable machine scan failed"
grep -q 'remote: host unreachable; skipping scan' <<<"$unreachable_output" || fail "unreachable machine warning missing"
if grep -q 'unexpected detect' <<<"$unreachable_output"; then
  fail "unreachable machine still attempted tool detection"
fi
pass "unreachable machine warning"

SAFE_AUDIT_CONFIG_DIR="$tmp/config-machine-arg" \
SAFE_AUDIT_DATA_DIR="$tmp/data-machine-arg" \
  "$SAFE_AUDIT" machine-audit --machine >/dev/null 2>"$tmp/machine-arg.err" && fail "--machine without value succeeded"
grep -q -- '--machine requires a comma-separated list' "$tmp/machine-arg.err" || fail "--machine missing value did not report usage error"
pass "--machine missing value handling"

SAFE_AUDIT_CONFIG_DIR="$tmp/config-strategy" \
SAFE_AUDIT_DATA_DIR="$tmp/data-strategy" \
SAFE_TEST_AUDIT="$SAFE_AUDIT" \
SAFE_TEST_PROBE_DIR="$mockbin" \
  bash -c '
    set -- --version
    source "$SAFE_TEST_AUDIT" >/dev/null; TOOL_PROBE_DIRS=("$SAFE_TEST_PROBE_DIR" "${TOOL_PROBE_DIRS[@]}")
    jq ".machines.remote = {\"type\":\"ssh\",\"host\":\"remote\"}" "$MACHINES_FILE" > "$MACHINES_FILE.tmp"
    mv "$MACHINES_FILE.tmp" "$MACHINES_FILE"
    tool_cache_set remote "{\"osv-scanner\":null,\"grype\":null,\"syft\":null,\"govulncheck\":null,\"cargo-audit\":null,\"pip-audit\":null,\"socket\":null}"
    machine_supports_remote_direct_scan remote && exit 1
    machine_supports_remote_tunneled_scan remote
  ' || fail "scan strategy fallback decisions failed"
pass "scan strategy fallback decisions"

SAFE_AUDIT_CONFIG_DIR="$tmp/config-steps" \
SAFE_AUDIT_DATA_DIR="$tmp/data-steps" \
SAFE_TEST_AUDIT="$SAFE_AUDIT" \
  bash -c '
    set -- --version
    source "$SAFE_TEST_AUDIT" >/dev/null
    printf "%s\n" "{\"machines\":{\"z\":{\"type\":\"ssh\",\"host\":\"first\",\"scan_root\":\"/dir name\"},\"a\":{\"type\":\"local\"}}}" > "$MACHINES_FILE"
    parse_machine_targets default --all
    [[ "${MACHINE_TARGETS[*]}" == "z a" ]]
    printf "{}" > "$MACHINES_FILE"
    [[ "$(machine_host z)" == first && "$(machine_scan_root z)" == "/dir name" && "$(machine_type a)" == local ]]
    machine_reachable() { :; }
    detect_machine_tools() { :; }
    confirm_scan_with_missing_tools() { :; }
    machine_supports_remote_direct_scan() { trace+=R; return "$ready"; }
    machine_supports_remote_tunneled_scan() { trace+=L; return "$available"; }
    scan_remote_direct_into_result() { trace+=D; return "$direct"; }
    scan_remote_with_local_bundles_into_result() { trace+=T; return "$tunnel"; }
    gather_stage_remotely() { trace+=S; }
    scan_source_into_result() { trace+=":$4"; }
    check_route() {
      local trace="" ready="$2" direct="$3" available="$4" tunnel="$5" status=0
      scan_machine z "/dir name" "$1" || status=$?
      [[ "$trace/$status" == "$6" ]] || { echo "expected $6, got $trace/$status" >&2; exit 1; }
    }
    check_route source 0 0 0 0 S:ssh-stage-local/0
    check_route deps 0 0 0 0 S:ssh-stage-local/0
    check_route full 0 0 0 0 RD/0
    check_route full 0 1 0 0 RDLT/0
    check_route full 1 0 1 0 RLS:ssh-stage-local/0
    check_route full 0 1 0 1 RDLTS:ssh-stage-local/0
    check_route full 130 0 0 0 R/130
    check_route full 0 143 0 0 RD/143
    check_route full 1 0 130 0 RL/130
    check_route full 0 1 0 130 RDLT/130
    CORE_EXE=/bin/true
    if (parse_machine_targets default) 2>/dev/null; then exit 1; fi
    if (scan_machine z /target full) 2>/dev/null; then exit 1; fi
  ' || fail "target snapshot or lazy strategy transitions"
pass "target snapshot, lazy strategy transitions and interruptions"


sbom_root="$tmp/data-diff/sbom/local"
mkdir -p "$sbom_root"
old="$sbom_root/2026-01-01-sbom.cdx.json"
mid="$sbom_root/2026-02-01-sbom.cdx.json"
new="$sbom_root/2026-03-01-sbom.cdx.json"
printf '{"components":[]}\n' > "$old"
printf '{"components":[]}\n' > "$mid"
printf '{"components":[]}\n' > "$new"
touch -d '2026-01-01 00:00:00' "$old"
touch -d '2026-02-01 00:00:00' "$mid"
touch -d '2026-03-01 00:00:00' "$new"
history_command() {
  SAFE_AUDIT_CONFIG_DIR="$tmp/config-diff" SAFE_AUDIT_DATA_DIR="$tmp/data-diff" "$SAFE_AUDIT" "$@"
}
history_command diff --machine local --since 2026-02-15 > "$tmp/mid"
selected=$(sed -n 's/^Previous: //p' "$tmp/mid")
[[ "$(realpath -m -- "$selected")" == "$(realpath -m -- "$mid")" ]] || fail "diff --since selected wrong previous snapshot"
history_command diff --since 2026-01-15 > "$tmp/old"
grep -qF '/2026-01-01-sbom.cdx.json' "$tmp/old" || fail "diff did not look past the newer file"
history_command diff --since 2025-01-01 > "$tmp/no-history" 2> "$tmp/no-history.err"
[[ ! -s "$tmp/no-history" ]] && grep -qF 'no previous SBOM at or before --since 2025-01-01' "$tmp/no-history.err" || fail "missing history not reported"
if history_command diff --since not-a-date > "$tmp/invalid" 2>&1; then fail "invalid date accepted"; fi
grep -qF 'unsupported --since value' "$tmp/invalid" || fail "missing --since diagnostic"
pass "diff since previous snapshot"

printf '{"components":[{"name":"a","version":"1"}]}\n' > "$mid"
printf '{"components":[{"name":"a","version":"2"},{"name":"a","version":"2"}]}\n' > "$new"
touch -d '2026-02-01 00:00:00 UTC' "$mid"
results="$tmp/data-diff/results/local"
mkdir -p "$results"
printf '{}\n' > "$results/2026-02-01-scan.json"
printf '{"cve_scan":{"findings":[{"id":"id-1"},{"id":"id-1"}]}}\n' > "$results/2026-03-01-scan.json"
touch -d '2026-02-01' "$results/2026-02-01-scan.json"
cat > "$tmp/data-diff/host-allow-log.jsonl" <<'JSON'
{"timestamp":"2026-02-01T00:59:59+01:00","runner":"npx","package":"before","version":"1"}
{"timestamp":"2026-01-31T19:00:00-05:00","runner":"npx","package":"boundary","version":"1"}
{"timestamp":"2026-03-01T10:00:00+00:00","runner":"npx","package":"pkg","version":"1"}
JSON
history_command diff --machine local,local > "$tmp/pair"
! grep -q 'before@1' "$tmp/pair" || fail "included an earlier install east of UTC"
grep -Fxq '  - 2026-01-31T19:00:00-05:00 npx boundary@1' "$tmp/pair" || fail "omitted the exact cutoff west of UTC"
[[ "$(grep -cF '=== SAFE-AUDIT DIFF - local ===' "$tmp/pair")" == 2 ]] || fail "diff dropped a repeated machine"
for line in 'Added:    2' 'Removed:  1' 'Changed:  1' '  - a: 1 -> 2' 'New CVEs: 1' '  - id-1' '  - 2026-03-01T10:00:00+00:00 npx pkg@1'; do
  grep -Fxq -- "$line" "$tmp/pair" || fail "missing diff line: $line"
done
history_command status > "$tmp/history-status"
grep -Fxq 'last scan:      2026-03-01 (local)' "$tmp/history-status" || fail "status missed latest report"
printf '{' > "$new"
if history_command diff > "$tmp/broken" 2> "$tmp/broken.err"; then fail "broken SBOM accepted"; fi
[[ ! -s "$tmp/broken" ]] && grep -qF 'cannot compare audit history' "$tmp/broken.err" || fail "partial diff on malformed input"
pass "status and diff use daily history and preserve occurrence counts"

SAFE_AUDIT_CONFIG_DIR="$tmp/config-first" SAFE_AUDIT_DATA_DIR="$tmp/data-first" SAFE_TEST_AUDIT="$SAFE_AUDIT" \
  bash -euc '
    set -- --version
    source "$SAFE_TEST_AUDIT" >/dev/null
    mkdir -p "$DATA_DIR"
    attempts=0
    scan_machine() {
      [[ "$#" == 2 && "$1" == local && "$2" == "/first project" ]] || return 1
      (( ++attempts == 1 )) || return 1
    }
    diff_command --project "/first project" 2>"$DATA_DIR/first.err"
    [[ $attempts == 1 ]] && grep -qF "no previous SBOM to diff" "$DATA_DIR/first.err" || exit 1
    scan_machine() { return 130; }
    rc=0
    diff_command || rc=$?
    [[ $rc == 130 ]] || exit 1
    real_core=$CORE_EXE
    silent_history() {
      if [[ "$1" == audit-command ]]; then "$real_core" "$@"; fi
    }
    CORE_EXE=silent_history
    if (diff_command) 2>"$DATA_DIR/silent.err"; then exit 1; fi
    grep -qF "invalid history comparison" "$DATA_DIR/silent.err"
    if (cmd_status) 2>/dev/null; then exit 1; fi
  ' || fail "first diff, interrupted scan or silent history reader"
pass "diff requests at most one first scan and propagates interruption"

# Keep GNU calendar evaluation and resolve the relative cutoff again after
# the first inventory is requested, even when both reads report empty.
SAFE_AUDIT_CONFIG_DIR="$tmp/config-since" SAFE_AUDIT_DATA_DIR="$tmp/data-since" \
  SAFE_TEST_AUDIT="$SAFE_AUDIT" bash -s <<'SH' || fail "diff since grammar or retry"
set -euo pipefail
set -- --version
source "$SAFE_TEST_AUDIT" >/dev/null
cd "$DATA_DIR"
[[ $(epoch_from_since_spec '2026-03-01T02:00:00+02:00') == 1772323200 ]]
[[ $(epoch_from_since_spec '@0') == 0 ]]
if epoch_from_since_spec 2-1w >/dev/null 2>&1; then exit 1; fi
date() {
  [[ $# == 3 && "$1" == -d && "$3" == +%s ]] || return 1
  printf '%s\n' "$2" >> dates
  wc -l <dates
}
real_core=$CORE_EXE
history_core() {
  if [[ "$1 $2" == 'audit-history diff' ]]; then
    printf '%s\n' "$5" >> cutoffs
    printf 'empty'
  else
    "$real_core" "$@"
  fi
}
CORE_EXE=history_core
scan_machine() { printf '%s\n' "$2" >> attempts; }
diff_command --since 7d --project 'path with spaces' --since 010w 2>err
[[ $(cat dates) == $'10 weeks ago\n10 weeks ago' && $(cat cutoffs) == $'1\n2' &&
   $(cat attempts) == 'path with spaces' ]]
grep -qF 'no previous SBOM at or before --since 010w' err
CORE_EXE=/bin/true
if epoch_from_since_spec 7d >/dev/null 2>&1; then exit 1; fi
SH
pass "diff keeps GNU date syntax and recalculates decimal weeks at each read"


if command -v osv-scanner >/dev/null 2>&1 && command -v syft >/dev/null 2>&1 && command -v grype >/dev/null 2>&1; then
  bundle="$tmp/scanners.tar.gz"
  SAFE_AUDIT_CONFIG_DIR="$tmp/config-bundle" \
  SAFE_AUDIT_DATA_DIR="$tmp/data-bundle" \
    "$SAFE_AUDIT" setup --create-bundle "$bundle" >/dev/null
  bundle_listing="$(tar -tzf "$bundle")"
  grep -q '^manifest.json$' <<<"$bundle_listing" || fail "bundle missing manifest"
  grep -q '^bin/osv-scanner$' <<<"$bundle_listing" || fail "bundle missing osv-scanner"
  grep -q '^bin/syft$' <<<"$bundle_listing" || fail "bundle missing syft"
  grep -q '^bin/grype$' <<<"$bundle_listing" || fail "bundle missing grype"
  pass "scanner bundle"
else
  pass "scanner bundle skipped because scanners are not all installed"
fi
