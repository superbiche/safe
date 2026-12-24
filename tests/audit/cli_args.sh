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
source "$(safe_test_shell "$layout" safe-audit)" >/dev/null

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


check_lane_options() {
  local mode="$1" result_file verdict source_id rc=0
  local good='{"name":"example","version":"1","host":"registry.npmjs.org"}'
  local receipt='{"packages":{"npm:example":{"version":"1","source":"implicit-default","verdict":"GO"}}}'
  local INSTALL_KNOWN_FILE="$SAFE_TEST_ROOT/fixture.json"
  local -a rows=()

  # Exercise only the binder. The real command must refuse even a syntax
  # error before touching an input document or calling the argument parser.
  bind_record_args --result first --verdict -- --source-id end --result $'x\xff\n'
  [[ "$result_file" == $'x\xff\n' && "$verdict" == -- && "$source_id" == end ]] || fail "$mode record binding"
  run_cli record-installed --bad </dev/null >"$SAFE_TEST_ROOT/out" 2>"$SAFE_TEST_ROOT/err" || rc=$?
  [[ $rc == 102 && ! -s "$SAFE_TEST_ROOT/out" ]] &&
    grep -q 'BLOCKED record-installed' "$SAFE_TEST_ROOT/err" || fail "$mode record precedence"
  rc=0
  ( bind_record_args --source-id ) 2>"$SAFE_TEST_ROOT/err" || rc=$?
  [[ $rc == 1 ]] && grep -q -- '--source-id requires a value' "$SAFE_TEST_ROOT/err" || fail "$mode record syntax"

  [[ $(run_cli lane-acceptances <<<'{"candidates":[]}') == '{"schema_version":1,"acceptances":[]}' ]] || fail "$mode empty batch"
  [[ $(run_cli lane-revoke <<<'{"identities":[]}') == '{"revoked":[]}' ]] || fail "$mode empty revoke"
  read_lane_request lane-acceptances rows <<<'{"candidates":[{"name":"end","version":"v","host":"h","blocking_advisories":["a","a"]}]}'
  [[ ${#rows[@]} == 4 && ${rows[0]} == end && ${rows[3]} == '["a","a"]' ]] || fail "$mode advisory order"
  read_lane_request lane-revoke rows <<<"{\"identities\":[$good,${good%\}},\"own_cleared\":true}]}"
  [[ ${#rows[@]} == 8 && ${rows[3]} == false && ${rows[7]} == true ]] || fail "$mode own_cleared"
  refuses 'lane-acceptances: expected' lane-acceptances <<<'{"candidates":[{"name":"x","host":"h","version":"v","blocking_advisories":[null]}]}'
  printf '%s\n' "$receipt" >"$INSTALL_KNOWN_FILE"
  refuses 'lane-revoke: expected' lane-revoke <<<"{\"identities\":[$good,${good%\}},\"own_cleared\":null}]}"
  refuses 'lane-revoke: expected' lane-revoke <<<"{\"identities\":[$good]} {}"
  refuses 'lane-revoke: expected' lane-revoke <<<'{"identities":[{"name":"example\n","version":"1","host":"registry.npmjs.org"}]}'
  refuses 'lane-revoke: expected' lane-revoke <<<'{"identities":[{"name":"ex\u0000ample","version":"1","host":"registry.npmjs.org"}]}'
  [[ $(cat "$INSTALL_KNOWN_FILE") == "$receipt" ]] || fail "$mode partial revocation"
}


# Stop at the CLI handoff. No request in these cases reaches a scanner.
check_batch_options() (
  local mode="$1" rc=0 batch_mode dir input
  new_aux_scratch_dir() { local path; path=$(mktemp -d "$SAFE_TEST_ROOT/tmp/batch.XXXXXXXX"); printf -v "$1" '%s' "$path"; }
  scanner_batch_evidence_command() { printf '%s\0' "$2"; cat "$1/pkgs.json"; }
  input='{"packages":[{"name":"b","version":"2"},{"name":"a","version":"1"},{"name":"b","version":"2","extra":1}]}'
  run_cli scanner-batch --evidence --state-dir $'/x\xff\n' ignored <<<"$input" >"$SAFE_TEST_ROOT/batch"
  { printf '/x\xff\n\0'; printf '%s\n' '[{"name":"a","version":"1"},{"name":"b","version":"2"}]'; } |
    cmp - "$SAFE_TEST_ROOT/batch" || fail "$mode batch state or projection"
  run_cli scanner-batch --evidence --state-dir relative --state-dir /ignored <<<'{"packages":[]}' >"$SAFE_TEST_ROOT/batch"
  printf '\0[]\n' | cmp - "$SAFE_TEST_ROOT/batch" || fail "$mode relative state"
  dir=$(mktemp -d "$SAFE_TEST_ROOT/tmp/batch.XXXXXXXX")
  scanner_batch_parse "$dir" ignored --evidence <<<"$input"
  [[ "$batch_mode" == verdict ]] && jq -e 'map(.name) == ["a","b"]' "$dir/pkgs.json" >/dev/null || fail "$mode verdict"
  for input in 'not json' '{"packages":[]}' '{"packages":[null]}' '{"packages":[{"name":"a b","version":"1"}]}'; do
    rc=0
    run_cli scanner-batch <<<"$input" >"$SAFE_TEST_ROOT/out" 2>"$SAFE_TEST_ROOT/err" || rc=$?
    [[ $rc == 2 && ! -s "$SAFE_TEST_ROOT/out" ]] &&
      grep -Fq 'malformed input' "$SAFE_TEST_ROOT/err" || fail "$mode invalid input"
  done
  for input in '{"packages":[]} {}' '{"packages":[],"blocklist_names":[null]}' '{"packages":[{"name":"x","version":"a\tb"}]}'; do
    rc=0
    run_cli scanner-batch --evidence <<<"$input" >"$SAFE_TEST_ROOT/out" 2>"$SAFE_TEST_ROOT/err" || rc=$?
    [[ $rc == 2 && ! -s "$SAFE_TEST_ROOT/out" ]] &&
      grep -Fq 'malformed input' "$SAFE_TEST_ROOT/err" || fail "$mode invalid evidence"
  done
  rc=0
  jq -nc '{packages:[],blocklist_names:["é"*215]}' | run_cli scanner-batch --evidence >"$SAFE_TEST_ROOT/out" 2>"$SAFE_TEST_ROOT/err" || rc=$?
  [[ $rc == 2 && ! -s "$SAFE_TEST_ROOT/out" ]] &&
    grep -Fq 'longer than 214' "$SAFE_TEST_ROOT/err" || fail "$mode evidence limit"
)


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
    check_lane_options "$mode"
    check_batch_options "$mode"
    echo "ok - $mode argument handling"
  )
done

# Intercept only execution and injected plan faults. Use the actual dispatcher.
wrapper="$SAFE_TEST_ROOT/cli-core"
cat >"$wrapper" <<'STUB'
#!/usr/bin/env bash
case "$1" in
  tools-scan) printf '%s\0' "$@"; exit 0 ;;
  audit-lane-request)
    cat >/dev/null
    case "$FAULT" in
      silent) exit 0 ;;
      truncated) printf '%s\0' "$2" 1 example 1 registry.npmjs.org false; exit 0 ;;
      header) printf '%s\0' lane-acceptances 0 end; exit 0 ;;
      count) printf '%s\0' "$2" 0 example 1 registry.npmjs.org false end; exit 0 ;;
      invalid) printf '%s\0' "$2" 2 example 1 registry.npmjs.org false other 2 h null end; exit 0 ;;
      bad-list) printf '%s\0' "$2" 1 example 1 h '[null]' end; exit 0 ;;
      failed) printf '%s\0' "$2" 1 example 1 registry.npmjs.org false end; exit 3 ;;
    esac
    exit 99 ;;
  audit-command)
    cat >/dev/null
    case "$2" in
      scanner-batch)
        case "$FAULT" in
          silent) exit 0 ;;
          truncated) printf '%s\0' "$2" evidence ok; exit 0 ;;
          failed) printf '%s\0' "$2" evidence ok end; exit 3 ;;
          missing) printf '%s\0' "$2" evidence ok end; exit 0 ;;
          redirected) printf '%s\0' "$2" evidence-state invalid end; exit 0 ;;
          wrong) printf '%s\0' private-go evidence invalid end; exit 0 ;;
          extra) printf '%s\0' "$2" evidence invalid extra end; exit 0 ;;
          status) printf '%s\0' "$2" evidence other end; exit 0 ;;
        esac
        exit 99 ;;
      record-installed) role=--result; switch=--verdict ;;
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
for fault in silent truncated header count invalid failed bad-list; do
  verb=lane-revoke
  if [[ "$fault" == bad-list ]]; then verb=lane-acceptances; fi
  rc=0
  FAULT="$fault" run_cli "$verb" </dev/null >"$SAFE_TEST_ROOT/out" 2>"$SAFE_TEST_ROOT/err" || rc=$?
  [[ $rc == 3 && ! -s "$SAFE_TEST_ROOT/out" ]] &&
    grep -Fq 'dispatcher unusable' "$SAFE_TEST_ROOT/err" || fail "$verb accepted $fault"
done
rc=0
( FAULT=redirected bind_record_args --result file ) >"$SAFE_TEST_ROOT/out" 2>"$SAFE_TEST_ROOT/err" || rc=$?
[[ $rc == 3 && ! -s "$SAFE_TEST_ROOT/out" ]] || fail "record binder accepted redirection"
echo 'ok - broken lane and record responses stop before store operations'
for fault in silent truncated failed missing redirected wrong extra status; do
  rc=0
  FAULT="$fault" run_cli scanner-batch --evidence <<<'{"packages":[]}' >"$SAFE_TEST_ROOT/out" 2>"$SAFE_TEST_ROOT/err" || rc=$?
  [[ $rc == 4 && ! -s "$SAFE_TEST_ROOT/out" ]] &&
    grep -Fq 'dispatcher unusable' "$SAFE_TEST_ROOT/err" || fail "batch accepted $fault"
done
echo 'ok - broken batch plans stop before either handler'
run_cli tools-scan --host --publish --out $'x\n' >"$SAFE_TEST_ROOT/args"
printf '%s\0' tools-scan --cache-dir "$DATA_DIR/tools-scan/sbom" --mise /mock/mise \
  --syft /mock/syft --grype /mock/grype --tool-path "/mock:$SAFE_SYSTEM_PATH" \
  --host --publish --out $'x\n' | cmp - "$SAFE_TEST_ROOT/args" || fail "tools-scan argv"
echo 'ok - tools-scan appends caller arguments unchanged after its defaults'
