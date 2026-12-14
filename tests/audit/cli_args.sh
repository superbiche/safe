#!/usr/bin/env bash
# CLI-only fixtures. All work after the argument handoff is inert.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: use only the suite's layout.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/core"
layout=$(safe_test_default_layout "$ROOT")
set -- --no-init --version
source "$layout/safe-audit" >/dev/null

fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }
safe_scratch_ensure() { TMPDIR="$SAFE_TEST_ROOT/tmp"; }
new_aux_scratch_dir() { printf -v "$1" '%s' "$SAFE_TEST_ROOT/tmp"; }
parse_machine_targets() { printf 'targets'; printf ' <%s>' "$@"; printf '\n'; }
ioc_update_command() { printf 'update <%s> <%s> <%s>\n' "$1" "$2" "$IOC_SEARCH_ROOT"; }
fetch_osv_vuln() { :; }
build_ioc_from_osv() { :; }
ioc_run_scan() { printf 'lookup <%s> <%s>\n' "$1" "$IOC_SEARCH_ROOT"; }
osv_lockfile_support_json() { printf -v "$1" '%s' '{"ok":true,"formats":[]}'; }
tools_scan_mise() { printf /mock/mise; }
resolve_local_tool() { printf '/mock/%s' "$1"; }
tool_probe_path() { printf /mock; }

run_cli() ( main --no-init "$@" )
refuses() {
  local msg="$1" rc=0
  shift
  run_cli "$@" >"$SAFE_TEST_ROOT/out" 2>"$SAFE_TEST_ROOT/err" || rc=$?
  [[ $rc == 1 && ! -s "$SAFE_TEST_ROOT/out" ]] &&
    grep -Fq -- "$msg" "$SAFE_TEST_ROOT/err" || fail "expected refusal $msg"
}
mkdir -p "$SAFE_TEST_ROOT/tmp"
printf '{"id":"fixture"}\n' >"$SAFE_TEST_ROOT/list"
for mode in built standalone; do
  (
    if [[ "$mode" == standalone ]]; then CORE_EXE="$layout/no-core"; fi
    [[ $(run_cli ioc --update --since first --since --all) == 'update <--all> <0> <>' ]] || fail "$mode update"
    [[ $(run_cli ioc --update --root first --root "" --machine --all --all --machine end) == \
      $'targets <default> <--machine> <--all> <--all> <--machine> <end>\nupdate <> <1> <>' ]] || fail "$mode selectors"
    [[ $(run_cli ioc first --root $'a\n' end --since --update) == \
      $'targets <default>\nlookup <end> <a\n>' ]] || fail "$mode identifier"
    [[ $(run_cli ioc ignored --list "$SAFE_TEST_ROOT/list") == \
      $'targets <default>\nlookup <fixture> <>' ]] || fail "$mode list"
    refuses 'ioc --update cannot be combined' ioc id --update
    refuses '--machine requires a comma-separated list' ioc --machine
    refuses 'unknown ioc flag: --' ioc --
    refuses 'unknown lockfile-support flag: extra' lockfile-support --json extra
    [[ $(run_cli lockfile-support --json --json) == '{"ok":true,"formats":[]}' ]] || fail "$mode JSON"
    [[ $(run_cli lockfile-support) == *"all 0 lockfile formats readable"* ]] || fail "$mode human"
    echo "ok - $mode argument handling"
  )
done

# Intercept only execution and injected plan faults. Use the actual dispatcher.
wrapper="$SAFE_TEST_ROOT/cli-core"
cat >"$wrapper" <<'STUB'
#!/usr/bin/env bash
case "$1" in
  tools-scan) printf '%s\0' "$@"; exit 0 ;;
  audit-command)
    cat >/dev/null
    case "$FAULT" in
      silent) exit 0 ;;
      truncated) printf 'ioc\0identifier\0' ;;
      extra) printf 'ioc\0identifier\0--all\0end\0' ;;
      redirected) printf 'ioc\0--update\0end\0' ;;
      failed) printf 'ioc\0identifier\0end\0'; exit 3 ;;
    esac
    exit 0 ;;
esac
exec "$REAL_CORE" "$@"
STUB
chmod +x "$wrapper"
export REAL_CORE="$CORE_EXE"
CORE_EXE="$wrapper"
for fault in silent truncated extra redirected failed; do
  FAULT="$fault" refuses 'cannot parse ioc arguments' ioc id
done
echo 'ok - incomplete or redirected IOC bindings stop before target selection'
run_cli tools-scan --host --publish --out $'x\n' >"$SAFE_TEST_ROOT/args"
printf '%s\0' tools-scan --cache-dir "$DATA_DIR/tools-scan/sbom" --mise /mock/mise \
  --syft /mock/syft --grype /mock/grype --tool-path "/mock:$SAFE_SYSTEM_PATH" \
  --host --publish --out $'x\n' | cmp - "$SAFE_TEST_ROOT/args" || fail "tools-scan argv"
echo 'ok - tools-scan appends caller arguments unchanged after its defaults'
