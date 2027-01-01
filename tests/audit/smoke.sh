#!/usr/bin/env bash

set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1
# No case reads the suite's own stdin, and no case may ask the operator: safe-audit prompts when its stdin and stdout are a terminal, and reads the answer from /dev/tty. A
# background job of a terminal would be stopped by SIGTTIN (ticket 2949).
exec </dev/null
export SAFE_TEST_FRONT_HOME=1   # the cases set HOME per case (or per command) and stage the operator's scanners, exports and Sync directory under it: the front takes it as the home of the record (a test parameter: no program reads HOME for a root)

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/report-core" || exit 1
LAYOUT_OF_THE_SUITE="$(safe_test_default_layout "$ROOT")"   # the programs this suite runs: a layout of its own (never bin/ of the checkout: that would use the checkout's shared dev roots)
SAFE_AUDIT="$(safe_test_front "$LAYOUT_OF_THE_SUITE")/safe-audit"

pass() { printf 'ok - %s\n' "$*"; }
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }

require() {
  command -v "$1" >/dev/null 2>&1 || fail "missing required command: $1"
}

require bash
require jq
require curl
require tar

bash -n "$ROOT/install.sh" && bash -n "$ROOT/uninstall.sh"
pass "the installer and the uninstaller are valid Bash"

help_output="$("$SAFE_AUDIT" --help)"
grep -q 'safe audit capabilities \[--json\]' <<<"$help_output" || fail "help omits capabilities"
grep -Fq 'safe audit relais <inventory|watch|select|compare|campaign|plan> --help' <<<"$help_output" || fail "help omits a Relais subcommand"
grep -q 'safe audit machine-audit \[--verbose\]' <<<"$help_output" || fail "help omits machine-audit --verbose"
grep -q '\[--deps-only | --full\]' <<<"$help_output" || fail "help omits scan mode options"
grep -q '\[--no-cache\]' <<<"$help_output" || fail "help omits scan --no-cache"
grep -q 'safe audit ioc --update' <<<"$help_output" || fail "help omits ioc --update"
grep -q 'safe audit setup --create-bundle' <<<"$help_output" || fail "help omits setup --create-bundle"
grep -q 'safe audit tools-scan \[--publish' <<<"$help_output" || fail "help omits tools-scan"
! grep -q 'binary-audit' <<<"$help_output" || fail "help still advertises the removed binary-audit"
pass "help output"

completed() { # <words...>: what the completion of safe offers for the last word
  /usr/bin/bash -c 'source "$1"; shift; COMP_WORDS=(safe "$@"); COMP_CWORD=$#; _safe; printf "%s\n" "${COMPREPLY[@]}"' _ "$ROOT/share/completions/safe.bash" "$@"
}
completes() { grep -qxF -- "${!#}" <<<"$(completed "${@:1:$#-1}" --)"; }   # <words...> <option> (no pipe: grep -q leaves before the writer ends)
grep -qx capabilities <<<"$(completed audit "")" || fail "completion omits capabilities"
completes audit capabilities --json || fail "completion omits capabilities --json"
completes audit sas sign --watch || fail "completion omits sas sign --watch"
completes audit sas sign --out-dir || fail "completion omits sas sign --out-dir"
completes audit relais watch --head || fail "completion omits relais watch --head"
completes audit sas collect --archives || fail "completion omits sas collect --archives"
completes audit sas collect --packagist || fail "completion omits sas collect --packagist"
grep -qx advisories <<<"$(completed audit sas collect --packagist "")" || fail "completion omits Packagist advisories"
completes audit sas probe --watch || fail "completion omits sas probe --watch"
completes audit sas unavailable --watch || fail "completion omits sas unavailable --watch"
completes audit sas installed --tool || fail "completion omits sas installed --tool"
completes audit sas installed --node-modules || fail "completion omits sas installed --node-modules"
completes audit sas collect --socket || fail "completion omits sas collect --socket"
grep -qx prefetch <<<"$(completed audit sas collect --socket "")" || fail "completion omits sas collect --socket prefetch"
completes audit relais select --policy || fail "completion omits relais select --policy"
completes audit relais compare --archives || fail "completion omits relais compare --archives"
completes audit relais campaign --candidate || fail "completion omits relais campaign --candidate"
completes audit relais plan --mitigation || fail "completion omits relais plan --mitigation"
grep -qx in-place <<<"$(completed audit relais plan --deployment "")" || fail "completion omits in-place deployments"
completes audit relais plan --baseline || fail "completion omits relais plan --baseline"
# Every option the help advertises must be offered: the help is the list, so a new flag that is not offered is seen.
for scan_flag in $("$SAFE_AUDIT" --no-init help 2>/dev/null | grep -oE '^\s+safe audit machine-audit .*' | grep -oE -- '--[a-z-]+' | sort -u); do
  completes audit machine-audit "$scan_flag" || fail "completion omits scan flag: $scan_flag"
done
! completed audit "" | grep -q 'binary-audit\|release-review' || fail "completion still offers the removed binary-audit"
for scan_flag in $("$SAFE_AUDIT" --no-init help 2>/dev/null | grep -oE '^\s+safe audit tools-scan .*' | grep -oE -- '--[a-z-]+' | sort -u); do
  completes audit tools-scan "$scan_flag" || fail "completion omits tools-scan flag: $scan_flag"
done
for action in setup diff; do
  for flag in $(grep -E "^ +safe audit $action " <<<"$help_output" | grep -oE -- '--[a-z-]+' | sort -u); do
    completes audit "$action" "$flag" ||
      fail "completion omits $action $flag"
  done
done
grep -Fq -- '--validate-path <path>' <<<"$help_output" || fail "setup help omits --validate-path"
grep -Eq 'safe audit diff .*--project' <<<"$help_output" || fail "diff help omits --project"
pass "completion output"

tmp="$(mktemp -d)"
safe_test_compose_exit_trap "rm -rf \"\$tmp\""

dispatch_root="$tmp/dispatch-roots"
dispatch_audit="$(safe_test_layout "$ROOT" "$tmp/dispatch" --roots-under "$dispatch_root")/safe-audit"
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
"$dispatch_audit" capabilities >/dev/null
"$dispatch_audit" --no-init --version >/dev/null
[[ ! -e "$dispatch_root/config/audit/machines.json" && ! -e "$dispatch_root/data/audit/checks" ]] ||
  fail "help or invalid command created audit state"
pass "dispatch help, aliases and subcommand errors precede state initialization"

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
    "status": true,
    "sas": true,
    "relais": true,
    "sas.supplement": true,
    "sas.npm-optionals": true,
    "sas.pack": true,
    "sas.installed": true,
    "sas.probe": true,
    "sas.unavailable": true,
    "sas.packagist": true,
    "relais.compare": true,
    "relais.campaign": true
  }
  and .versions == {}
  and .groups == {
    "top_level": {
      "package-audit": true,
      "repo-audit": true,
      "machine-audit": true,
      "tools-scan": true,
      "diff": true,
      "status": true,
      "sas": true,
      "relais": true
    },
    "ioc": {
      "lookup": true,
      "list": true,
      "update": true
    },
    "setup": {
      "machine": true,
      "create-bundle": true
    },
    "relais": {"compare": true, "campaign": true},
    "sas": {
      "supplement": true,
      "npm-optionals": true,
      "pack": true,
      "installed": true,
      "probe": true,
      "unavailable": true,
      "packagist": true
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

SAFE_AUDIT_CONFIG_DIR="$tmp/config-machine-arg" \
SAFE_AUDIT_DATA_DIR="$tmp/data-machine-arg" \
  "$SAFE_AUDIT" machine-audit --machine >/dev/null 2>"$tmp/machine-arg.err" && fail "--machine without value succeeded"
grep -q -- '--machine requires a comma-separated list' "$tmp/machine-arg.err" || fail "--machine missing value did not report usage error"
pass "--machine missing value handling"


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

