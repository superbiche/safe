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
# Stop at the first consumer of the parsed fields. Check both startup
# and handler classification when a value looks like an option.
parse_pkg_spec() {
  printf '%s\n' "$1" "$ecosystem" "$CHECK_INSTALLER" "$CHECK_REGISTRY" "$CHECK_PROJECT_DIR" \
    "$CHECK_NPM_USERCONFIG" "$CHECK_NPM_GLOBALCONFIG" "$CHECK_DIST_TAG" \
    "${json_mode:-0}/${op:-}/${gate:-}/${evidence_only:-0}/$EVIDENCE_ONLY_RUN" \
    "${CHECK_FIND_LINKS_SELECTED:-0}/${CHECK_PYTHON_ISOLATED:-0}/${CHECK_UV_CONFIG_FILE:-0}"
  exit 0
}
package_audit_evidence_batch() {
  local row
  IFS= read -r row || exit 1
  printf 'batch <%s> <%s> <%s>\n' "$1" "$EVIDENCE_PROGRESS_FILE" "$row"
}

check_package_options() {
  local mode="$1" out
  out=$(run_cli check first --ecosystem npm --installer npm --registry --evidence-only \
    --project-dir -work --npm-userconfig -user --npm-globalconfig -global --dist-tag end \
    --json --op update --find-links-selected --python-isolated --uv-config-file-selected --gate install last)
  [[ "$out" == $'last\nnpm\nnpm\n--evidence-only\n./-work\n./-user\n./-global\nend\n1/update/install/0/0\n1/1/1' ]] ||
    fail "$mode package option binding"
  out=$(run_cli effective-sources pkg --registry first --registry last --project-dir $'a\n' \
    --ecosystem npm --installer npm --npm-userconfig -x --npm-globalconfig --gate)
  [[ "$out" == $'pkg\nnpm\nnpm\nlast\na\n\n./-x\n./--gate\n\n0///0/0\n0/0/0' ]] || fail "$mode source options"
  [[ $(run_cli check --evidence-progress end --evidence-only <<<'batch payload') == \
    'batch <npm> <end> <batch payload>' ]] || fail "$mode batch stdin"
  refuses 'unknown effective-sources flag: --gate' effective-sources pkg --gate install
  refuses '--evidence-progress needs a file' check pkg --evidence-progress
  refuses '--evidence-progress needs --evidence-only' check pkg --evidence-progress file
  refuses '--evidence-only takes no --gate' check --evidence-only --gate install
  refuses '--op must be install or update' check pkg --op bad
  refuses '--installer requires a value' check pkg --installer
  refuses 'unknown package-audit flag: --bad' check --bad
}

# Record the original operand bytes and tail before any store lookup.
private_stores_present() {
  printf '%s\0' "$gate"
  case "${FUNCNAME[1]}" in
    private_npm_project_command)
      printf '%s\0' "$tool" "$class" "$project_dir" "$CHECK_NPM_USERCONFIG" "$CHECK_NPM_GLOBALCONFIG" "${#manager_argv[@]}" "${manager_argv[@]}" ;;
    private_go_command) printf '%s\0' "$project_dir" "${#go_argv[@]}" "${go_argv[@]}" ;;
    private_python_project_command) printf '%s\0' "${#requirement_argv[@]}" "${requirement_argv[@]}" ;;
    *) fail "unexpected store reader" ;;
  esac
  return 1
}

check_private_options() {
  local mode="$1" verb out="$SAFE_TEST_ROOT/private"
  run_cli private-npm-project --tool npm --tool yarn --class -- --gate install --project-dir -work \
    --npm-userconfig -user --npm-globalconfig '' -- end --gate '' $'x\xff\n' >"$out"
  printf '%s\0' install yarn -- -work -user '' 4 end --gate '' $'x\xff\n' | cmp - "$out" || fail "$mode npm tail"
  run_cli private-go --project-dir first --project-dir $'a\n' --gate -- -- -C end -- --tool >"$out"
  printf '%s\0' -- $'a\n' 4 -C end -- --tool | cmp - "$out" || fail "$mode Go tail"
  run_cli private-python-project --gate end --gate '' -- '' -- $'file\n' --gate >"$out"
  printf '%s\0' '' 4 '' -- $'file\n' --gate | cmp - "$out" || fail "$mode Python tail"
  run_cli private-go >"$out"
  printf '%s\0' '' . 0 | cmp - "$out" || fail "$mode Go defaults"
  for verb in private-npm-project private-go private-python-project; do
    refuses '--gate requires a value' "$verb" --gate
    refuses "unknown $verb flag: end" "$verb" end
    refuses "unknown $verb flag: x:--" "$verb" x:--
  done
  refuses '--npm-globalconfig requires a value' private-npm-project --npm-globalconfig
  refuses 'unknown private-go flag: --class' private-go --class x
  refuses 'unknown private-python-project flag: --project-dir' private-python-project --project-dir work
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
    check_package_options "$mode"
    check_private_options "$mode"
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
    case "$2" in
      private-*) role=--gate; switch=-- ;;
      ioc) role=identifier; switch=--update ;;
      package-audit|effective-sources) role=spec; switch=--evidence-only ;;
      *) exit 99 ;;
    esac
    case "$FAULT" in
      silent) exit 0 ;;
      truncated) printf '%s\0%s\0' "$2" "$role" ;;
      short) printf '%s\0end\0' "$2" ;;
      header) printf 'diff\0%s\0end\0' "$role" ;;
      extra) printf '%s\0%s\0%s\0end\0' "$2" "$role" "$switch" ;;
      redirected) printf '%s\0%s\0end\0' "$2" "$switch" ;;
      positional) printf '%s\0%s\0end\0' "$2" "$role" ;;
      failed) printf '%s\0%s\0end\0' "$2" "$role"; exit 3 ;;
    esac
    exit 0 ;;
esac
exec "$REAL_CORE" "$@"
STUB
chmod +x "$wrapper"
export REAL_CORE="$CORE_EXE"
CORE_EXE="$wrapper"
for fault in silent truncated short header extra redirected positional failed; do
  ioc_arg=id
  package_args=(pkg)
  if [[ "$fault" == positional ]]; then
    ioc_arg=--update
    package_args=(--registry value)
  fi
  FAULT="$fault" refuses 'cannot parse ioc arguments' ioc "$ioc_arg"
  for verb in package-audit effective-sources private-npm-project private-python-project private-go; do
    args=("${package_args[@]}")
    if [[ "$verb" == private-* ]]; then
      args=(--gate install)
      if [[ "$fault" == positional ]]; then args=(-- value); fi
    fi
    rc=0
    FAULT="$fault" run_cli "$verb" "${args[@]}" >"$SAFE_TEST_ROOT/out" 2>"$SAFE_TEST_ROOT/err" || rc=$?
    expected=3
    if [[ "$verb" == package-audit ]]; then expected=30; fi
    [[ "$rc" == "$expected" && ! -s "$SAFE_TEST_ROOT/out" ]] &&
      grep -Fq 'dispatcher unusable' "$SAFE_TEST_ROOT/err" || fail "$verb accepted $fault"
  done
done
echo 'ok - incomplete or redirected bindings stop before the command consumes them'
run_cli tools-scan --host --publish --out $'x\n' >"$SAFE_TEST_ROOT/args"
printf '%s\0' tools-scan --cache-dir "$DATA_DIR/tools-scan/sbom" --mise /mock/mise \
  --syft /mock/syft --grype /mock/grype --tool-path "/mock:$SAFE_SYSTEM_PATH" \
  --host --publish --out $'x\n' | cmp - "$SAFE_TEST_ROOT/args" || fail "tools-scan argv"
echo 'ok - tools-scan appends caller arguments unchanged after its defaults'
