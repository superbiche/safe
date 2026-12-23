#!/usr/bin/env bash
# Exercise the entry point with inert handlers and no real package execution.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: use only the suite's layout.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/core"
layout=$(safe_test_default_layout "$ROOT")
set -- --no-init --version
source "$layout/safe-run" >/dev/null
SAFE_RUN_NO_INIT=0
work="$SAFE_TEST_ROOT/tmp"

fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }
# These development-only requests used to return a plan or stage an edit.
# Use valid inputs so a broken fixture cannot masquerade as retirement.
(
  cd "$work"
  mkdir retired
  printf '%s\n' '{"packages":{"pkg":{}}}' >retired/store
  rejected() {
    local rc=0 first
    {
      "$CORE_EXE" "$@" >out 2>err || rc=$?
      IFS= read -r -d '' first
    } <request
    [[ $rc == 2 && $first == pkg && ! -s out && ! -e retired/candidate ]] || fail "retired $*"
  }
  printf '%s\0' pkg end >request
  rejected run-dispatch safe-run
  rejected run-dispatch --commands safe-run
  rejected run-dispatch --invocation safe-run
  rejected run-dispatch --package npm
  rejected run-scripts-allow remove "$PWD/retired"
  printf '%s\0' pkg 2026-03-01 end >request
  rejected run-block remove "$PWD/retired"
)
echo 'ok - retired runner requests stop before reading operands or staging edits'

ensure_dirs() { echo init >"$work/init"; }
audit_log() { :; }
delegate_gated_tool() { printf '%s\0' gate "$@"; cat; }
dispatch_run() {
  printf '%s\0' "$RUNNER_KIND" "$1"
  shift
  printf '%s\0' "$STRICT_MODE$ALLOW_WRITE$ALLOW_NETWORK$ALLOW_SECRETS" \
    "$NODE_VERSION_FLAG/$PY_VERSION_FLAG" "$NPX_NO_INSTALL$SKIP_PROMPT$PROXY_PASSTHROUGH$FORCE_AUDIT_OVERRIDE$SANDBOX_FLAGS_EXPLICIT"
  if (( $# )); then printf '%s\0' "$@"; fi
  cat
}
cmd_host_allow_list() { printf '%s\0' host "$SAFE_RUN_NO_INIT" list; }
cmd_host_allow_remove() { printf '%s\0' remove "$1"; }
cmd_scripts_allow_remove() { printf '%s\0' remove-script "$1"; }
cmd_scripts_allow_list() { printf '%s\0' scripts; }
cmd_one_shot_project_list() { printf '%s\0' projects; }
cmd_one_shot_project_change() { printf '%s\0' project "$@"; }
cmd_private_registry_list() { printf '%s\0' private "$1"; }
cmd_host_allow_follow() (
  local dry_run=0 from=default
  bind_trust_options host-allow:follow "$@"
  printf '%s\0' host "$dry_run" "$from"
  return "${host_rc:-0}"
)
cmd_private_registry_follow() (
  local dry_run=0 from=default
  bind_trust_options private-registry:follow "$@"
  printf '%s\0' private "$dry_run" "$from"
  return "${private_rc:-0}"
)

# Syntax only. No terminal, grant, export or store operation.
options() (
  local ecosystem=npm origin='' owner='' accept_block=0 json_mode=0 digest_mode=0 no_audit=0
  local sign=0 out_set=0 out_dir=default file='' dry_run=0 from=default
  local -a ns_args=()
  bind_trust_options "$@"
  case "$1" in
    host-allow:add) printf '%s\0' "$ecosystem" "$accept_block" ;;
    private-registry:add) printf '%s\0' "$ecosystem" "$origin" "$owner" "${ns_args[@]}" ;;
    host-allow:review) printf '%s\0' "$json_mode" "$digest_mode" "$no_audit" ;;
    *:export) printf '%s\0' "$sign" "$out_dir" ;;
    host-allow:import) printf '%s\0' "$file" "$dry_run" ;;
    *:follow) printf '%s\0' "$from" "$dry_run" ;;
  esac
)
cmd_status() { printf '%s\0' status "$@"; }
cmd_block_add() { printf '%s\0' add "$@"; }
cmd_block_remove() { printf '%s\0' remove "$@"; }
cmd_block_import() { printf '%s\0' import "$@"; }
cmd_block_list() { printf '%s\0' list "$@"; }
cmd_audit() { printf '%s\0' audit "$@"; }
cmd_link() { printf '%s\0' link "$FORCE_LINK" "$@"; }
cmd_unlink() { printf '%s\0' unlink "$@"; }
cmd_install() { echo install; }

invoke() {
  local want=$1 init=$2 rc=0
  shift 2
  rm -f "$work/init"
  ( run_entry "$@" ) <"$work/stdin" >"$work/out" 2>"$work/err" || rc=$?
  [[ $rc == "$want" ]] || fail "$mode $*: expected $want got $rc"
  if [[ "$init" == yes ]]; then
    [[ -s "$work/init" ]] || fail "missing initialization for $*"
  else
    [[ ! -e "$work/init" ]] || fail "unexpected initialization for $*"
  fi
}
expect() {
  printf '%s\0' "$@" >"$work/expected"
  cmp "$work/expected" "$work/out" || fail "$mode output mismatch"
}

missing_report() {
  invoke 100 no safe-run "$@"
  [[ ! -s $work/out && $(wc -l <"$work/err") == 1 ]] && grep -Fq 'runner reports require safe-core' "$work/err" ||
    fail "missing core accepted a report or printed partial output: $*"
}

printf 'stdin\0' >"$work/stdin"
for mode in built standalone; do
  if [[ "$mode" == built ]]; then CORE_EXE="$layout/safe-core"; else CORE_EXE="$layout/absent"; fi
  invoke 0 yes safe-run
  cmp "$ROOT/internal/runcli/help.txt" "$work/out"
  for alias in help -h --help; do
    invoke 0 no safe-run --no-init "$alias" ignored
    cmp "$ROOT/internal/runcli/help.txt" "$work/out"
  done
  invoke 1 yes npx -q --
  cmp "$ROOT/internal/runcli/help.txt" "$work/out"
  invoke 0 yes safe-run -- npm --no-install -- ''
  expect gate npm --no-install -- '' stdin
  invoke 0 no safe-run --no-init --no-install npm
  expect npm npm 1000 / 10000 stdin
  invoke 0 yes safe-run npm@1.2.3
  expect npm npm@1.2.3 1000 / 00000 stdin
  invoke 0 yes safe-run @org/npm
  expect npm @org/npm 1000 / 00000 stdin
  invoke 100 yes safe-run --no-install ./npm
  grep -Fq 'command paths are unsupported' "$work/err"
  if [[ $mode == built ]]; then
    invoke 0 yes safe-run --runner-name --no-init status '' end
    expect status
    invoke 0 yes safe-run block
    expect list
    invoke 0 no safe-run --no-init block ls ignored
    expect list
    invoke 0 yes safe-run block '' add
    expect list
  else
    missing_report --runner-name --no-init status '' end
    missing_report block
    missing_report --no-init block ls ignored
    missing_report block '' add
  fi
  if [[ $mode == built ]]; then
    invoke 0 yes safe-run block add end
    expect add end
    invoke 0 yes safe-run block rm --force ignored
    expect remove --force
    invoke 0 yes safe-run block import $'a b\xff\n' ignored
    expect import $'a b\xff\n'
  else
    for op in add rm import; do
      invoke 100 no safe-run block "$op" example
      grep -Fq 'block changes require safe-core' "$work/err"
    done
  fi
  if [[ $mode == built ]]; then
    invoke 0 yes safe-run audit --since --blocked
    expect audit 0 --blocked
    invoke 0 no safe-run --no-init audit --blocked --since 1d --blocked --since ''
    expect audit 1 ''
    invoke 0 yes safe-run audit --since 1d --since $'2 hours\n'
    expect audit 0 $'2 hours\n'
  else
    missing_report audit --since --blocked
    missing_report --no-init audit --blocked --since 1d --blocked --since ''
    missing_report audit --since 1d --since $'2 hours\n'
  fi
  invoke 0 yes safe-run link
  expect link 0
  invoke 0 yes safe-run link --force --force
  expect link 1
  invoke 0 yes safe-run unlink --force
  expect unlink
  invoke 0 yes safe-run --runner-name npx block add --force
  expect npm block 1000 / 00000 add --force stdin
  for sub in add remove rm import; do
    invoke 1 yes safe-run block "$sub"
    grep -Fq 'usage: safe run block' "$work/err"
  done
  invoke 1 yes safe-run block nonsense
  grep -Fq 'unknown block subcommand: nonsense' "$work/err"
  invoke 1 yes safe-run block add pkg extra
  grep -Fq 'unknown flag: extra' "$work/err"
  invoke 1 yes safe-run audit --since
  grep -Fq -- '--since requires a value' "$work/err"
  invoke 1 no safe-run --no-init audit --since=2d
  grep -Fq 'unknown flag: --since=2d' "$work/err"
  invoke 1 yes safe-run link --force --bad
  grep -Fq 'unknown flag: --bad' "$work/err"
  echo "ok - $mode management aliases, flags, literal operands and syntax errors"
  invoke 0 no safe-run --no-init --runner-name bunx --runner-name uvx --no -v
  [[ $(<"$work/out") == "safe run $SAFE_RUN_VERSION" ]] || fail version
  for sub in review export import follow-signer; do
    invoke 1 no safe-run host-allow "$sub" --bad
  done
  if [[ -x $CORE_EXE ]]; then
    run_host_transfer() { printf '%s\0' "$@"; }
    invoke 0 no safe-run host-allow import --dry-run 'file name' --dry-run
    expect import-preview --dry-run 'file name' --dry-run
    invoke 0 no safe-run host-allow import 'file name'
    expect import 'file name'
    invoke 0 no safe-run host-allow follow --dry-run --from end
    expect preview end
    invoke 0 no safe-run host-allow follow --from --dry-run
    expect follow --dry-run
    invoke 0 no safe-run private-registry follow --from old --from $'dir\xff\n'
    expect private-follow $'dir\xff\n'
    invoke 0 no safe-run private-registry follow --dry-run --from --dry-run
    expect private-preview --dry-run
    invoke 0 no safe-run private-registry export
    expect private-export
    unset -f run_host_transfer
  else
  invoke 0 no safe-run host-allow follow --dry-run --from end
  expect host 1 end private 1 end
  host_rc=3 private_rc=4 invoke 3 no safe-run host-allow follow --from --dry-run
  expect host 0 --dry-run private 0 --dry-run
  private_rc=4 invoke 4 no safe-run host-allow follow
  expect host 0 default private 0 default
  invoke 0 no safe-run private-registry follow --from old --from $'dir\xff\n'
  expect private 0 $'dir\xff\n'
  fi
  invoke 0 no safe-run private-registry ls --json ignored
  expect private 1
  invoke 0 no safe-run private-registry list ignored --json
  expect private 0
  if [[ $mode == built ]]; then
    invoke 0 yes safe-run scripts-allow
    expect scripts
  else
    missing_report scripts-allow
  fi
  invoke 0 yes safe-run scripts-allow rm end ignored
  expect remove-script end
  invoke 0 yes safe-run host-allow rm pkg
  expect remove pkg
  invoke 0 no safe-run one-shot-project rm -- '' $'dir\xff\n'
  expect project remove -- '' $'dir\xff\n'
  invoke 0 no safe-run one-shot-project add
  expect project add
  invoke 1 no safe-run one-shot-project --unknown
  invoke 1 no safe-run private-registry list-json
  invoke 1 no safe-run private-registry add --bad
  invoke 1 yes safe-run host-allow add ''
  invoke 1 yes safe-run scripts-allow rm
  invoke 1 no safe-run host-allow follow-signer rm key
  invoke 1 no safe-run host-allow export --out dir
  grep -Fq -- '--out requires --sign' "$work/err"
  invoke 1 no safe-run private-registry export --json
  invoke 1 no safe-run host-allow import --dry-run
  invoke 102 yes safe-run host-allow add example@1.2.3 --ecosystem
  invoke 102 yes safe-run host-allow update example@1.2.3 --bad
  invoke 102 yes safe-run scripts-allow add example@1.2.3 --bad
  invoke 102 no safe-run private-registry add id --bad
  invoke 102 no safe-run private-registry rm id
  invoke 102 no safe-run private-registry forget-origin example
  invoke 102 no safe-run host-allow export --sign --out --json
  invoke 102 no safe-run private-registry export --sign
  options host-allow:add --ecosystem=go --ecosystem --accept-block >"$work/out"
  expect --accept-block 0
  options host-allow:add --accept-block --ecosystem=python >"$work/out"
  expect python 1
  options private-registry:add --namespace one --owner old --namespace --owner \
    --ecosystem go --owner new --origin $'origin\xff\n' >"$work/out"
  expect go $'origin\xff\n' new --namespace one --namespace --owner
  options host-allow:review --json --digest --no-audit --json >"$work/out"
  expect 1 1 1
  options host-allow:export --out dir --sign --json --out end >"$work/out"
  expect 1 end
  options host-allow:import '' --dry-run $'file\xff\n' >"$work/out"
  expect $'file\xff\n' 1
  for key in host-allow:add private-registry:add; do
    rc=0
    options "$key" --ecosystem >"$work/out" 2>"$work/err" || rc=$?
    [[ $rc == 1 && ! -s "$work/out" ]] && grep -Fq -- '--ecosystem requires a value' "$work/err" || fail "$key missing value"
  done
  echo "ok - $mode trust command routing, operator precedence and option binding"
  if [[ $mode == built ]]; then
    invoke 0 yes safe-run host-allow list
    expect host 0 list
    invoke 0 no safe-run --no-init host-allow list
    expect host 1 list
  else
    missing_report host-allow list
    missing_report --no-init host-allow list
  fi
  invoke 0 no safe-run private-registry list
  invoke 0 no safe-run one-shot-project list
  invoke 0 yes safe-run --runner-name npx host-allow review
  expect npm host-allow 1000 / 00000 review stdin
  invoke 0 yes safe-uvx --runner-name npx help
  expect uv help 1000 / 00000 stdin
  invoke 0 yes safe-run --runner-name bogus --runner-name bunx --runner-name npx \
    -w -s --strict -n --node22 --node24 --py314 --py312 --proxy --yes --force --no --quiet \
    '@scope/pkg@1.2.3' -w -- '' -- --no-init $'arg\xff\n'
  expect bun '@scope/pkg@1.2.3' 0011 24/312 11111 -w '' -- --no-init $'arg\xff\n' stdin
  invoke 0 yes safe-pipx-run -- --help -- --force
  expect pipx --help 1000 / 00000 -- --force stdin
  invoke 0 yes npx --silent --no-install -q end '' --force -- --write --
  expect npm end 1000 / 10000 '' --force --write -- stdin
  invoke 0 yes safe-run --network --write --strict --allow-secrets pkg --
  expect npm pkg 1001 / 00001 stdin
  invoke 0 yes safe-run --strict -w --node24 --node22 --py312 --py314 -y pkg -- '' --
  expect npm pkg 0100 22/314 01001 '' -- stdin
  invoke 0 yes safe-run -- pkg -- -- --force
  expect npm pkg 1000 / 00000 -- -- --force stdin
  invoke 100 yes uvx --no-install pkg
  grep -Fq 'unrecognized flag' "$work/err"
  invoke 100 yes npx --package=x
  grep -Fq 'not supported' "$work/err"
  invoke 100 yes safe-run -- ./file
  grep -Fq 'command paths' "$work/err"
  echo "ok - $mode aliases, startup, flags, separators, stdin and help"
done

# The info plan is checked before startup. Compiled output is delivered
# once after startup, on a separate descriptor from the receipt.
CORE_EXE="$work/info-core"
export REAL_CORE="$layout/safe-core" CALLS="$work/calls" INIT="$work/init" FAULT
cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/env bash
echo "$1" >>"$CALLS"
case $1 in
  run-dispatch)
    [[ $# == 3 && $2 == --info && $3 == safe-run ]] || exit 3
    case $FAULT in
      stale|altered|redirect)
        cat >/dev/null
        action=version body=
        if [[ $FAULT == altered ]]; then body=info/1:stale; fi
        if [[ $FAULT == redirect ]]; then action=help; fi
        printf '%s\0' npm init 0 "$action" 0 "$body" end
        exit 0 ;;
    esac
    exec "$REAL_CORE" "$@" ;;
  run-present)
    [[ -s $INIT && $# == 3 && $3 == --static && /proc/$$/fd/0 -ef /dev/null ]] || exit 3
    case $FAULT in
      silent) exit 0 ;;
      short) printf '%s\0' run-present/1 "$2" 0 ;;
      extra) printf '%s\0' run-present/1 "$2" 0 end extra ;;
      wrong) printf '%s\0' run-present/1 help 0 end ;;
      code) printf '%s\0' run-present/1 "$2" 100 end ;;
      success) printf '%s\0' run-present/1 "$2" 0 end ;;
      late) "$REAL_CORE" "$@"; exit 3 ;;
      good) exec "$REAL_CORE" "$@" ;;
    esac ;;
  *) exit 3 ;;
esac
STUB
chmod +x "$CORE_EXE"
for FAULT in stale altered redirect; do
  : >"$CALLS"
  invoke 100 no safe-run --version
  [[ ! -s $work/out && $(<"$CALLS") == run-dispatch ]] || fail "$FAULT info plan"
done
printf 'safe run %s\n' "$SAFE_RUN_VERSION" >"$work/version"
for FAULT in silent short extra wrong code success late good; do
  : >"$CALLS"
  case $FAULT in
    success) invoke 100 yes safe-run -q -- ;;
    good) invoke 0 yes safe-run version ;;
    *) invoke 100 yes safe-run --version private-marker ;;
  esac
  [[ $(<"$CALLS") == $'run-dispatch\nrun-present' ]] || fail "$FAULT repeated info"
  if [[ $FAULT == late || $FAULT == good ]]; then
    cmp "$work/version" "$work/out"
  else
    [[ ! -s $work/out ]] || fail "$FAULT unexpected info"
  fi
  if [[ $FAULT != good ]]; then grep -Fq 'dispatcher unusable' "$work/err"; fi
  if grep -Fq private-marker "$work/err"; then fail 'info operand leaked'; fi
done
echo 'ok - broken info plans stop before startup and lost receipts never repeat output'

# Syntax errors and operator refusals reach the reporter after normal startup. The
# command and its operands stay on the private pipe even on a lost reply.
CORE_EXE="$work/reporter"
export REAL_CORE="$layout/safe-core" CALLS="$work/calls" INIT="$work/init" FAULT EXPECTED
cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/env bash
if [[ $EXPECTED == operator:* && $1 != run-refuse && $1 != run-dispatch ]]; then
  echo unexpected >>"$CALLS"
  exit 3
fi
if [[ $1 != run-refuse ]]; then exec "$REAL_CORE" "$@"; fi
echo called >>"$CALLS"
[[ $# == 3 && $2 == npm && $3 == "$EXPECTED" ]] || exit 3
case $EXPECTED in
  syntax-block|syntax-scripts-allow|operator:host-allow:add|operator:scripts-allow:add) [[ -s $INIT ]] || exit 3 ;;
  *) [[ ! -e $INIT ]] || exit 3 ;;
esac
status=1
if [[ $EXPECTED == operator:* ]]; then
  status=102
  cat >"$CALLS.input"
  exec <"$CALLS.input"
fi
case $FAULT in
  good) exec "$REAL_CORE" "$@" ;;
  silent) exit 0 ;;
  short) printf '%s\0' run-refusal/1 npm "$EXPECTED" "$status" ;;
  wrong) printf '%s\0' run-refusal/1 npm syntax-link "$status" end ;;
  kind) printf '%s\0' run-refusal/1 bun "$EXPECTED" "$status" end ;;
  code) printf '%s\0' run-refusal/1 npm "$EXPECTED" 0 end ;;
  extra) printf '%s\0' run-refusal/1 npm "$EXPECTED" "$status" end junk ;;
  late) "$REAL_CORE" "$@"; exit 3 ;;
esac
STUB
chmod +x "$CORE_EXE"
broken_syntax() {
  local init=$2 diagnostic=$3
  EXPECTED=$1
  shift 3
  for FAULT in silent short wrong kind code extra late; do
    : >"$CALLS"
    invoke 100 "$init" safe-run "$@"
    [[ ! -s $work/out && $(wc -l <"$CALLS") == 1 ]]
    grep -Fq 'runner syntax error unconfirmed' "$work/err"
    if grep -Fq private-marker "$work/err"; then fail 'unexpected argument disclosure'; fi
    if [[ $FAULT == late ]]; then
      [[ $(grep -cF -- "$diagnostic" "$work/err") == 1 ]]
    elif grep -Fq -- "$diagnostic" "$work/err"; then fail 'replayed syntax error'; fi
  done
}
broken_syntax syntax-block yes 'unknown flag: --bad' block add private-marker --bad
broken_syntax syntax-scripts-allow yes 'usage: safe run scripts-allow remove' scripts-allow rm
broken_syntax syntax-private-registry no 'unknown private-registry subcommand' private-registry bad private-marker
broken_syntax syntax-options:host-allow:export no '--out requires --sign' host-allow export --out private-marker
echo 'ok - broken syntax replies stop without replay'

broken_operator() {
  local init=$2 operand=$3 rc
  EXPECTED="operator:$1"
  shift 3
  printf '%s\0' non-tty "$operand" end >"$work/expected"
  for FAULT in silent short wrong kind code extra late good; do
    : >"$CALLS"
    rm -f "$CALLS.input"
    rc=100
    if [[ $FAULT == good ]]; then rc=102; fi
    invoke "$rc" "$init" safe-run "$@"
    [[ ! -s $work/out && $(wc -l <"$CALLS") == 1 ]]
    cmp "$work/expected" "$CALLS.input" || fail 'unexpected refusal operands'
    if grep -Fq private-marker "$work/err"; then fail 'operator hint leaked options'; fi
    if [[ $FAULT != good ]]; then grep -Fq 'operator refusal unconfirmed' "$work/err"; fi
    if [[ $FAULT == late || $FAULT == good ]]; then
      [[ $(grep -cF 'requires an interactive operator terminal' "$work/err") == 1 ]]
    elif grep -Fq 'ask the operator' "$work/err"; then fail 'replayed operator refusal'; fi
  done
}
broken_operator host-allow:add yes fixture@1.2.3 host-allow add fixture@1.2.3 --ecosystem
broken_operator scripts-allow:add yes fixture@1.2.3 scripts-allow add fixture@1.2.3 --ecosystem
broken_operator private-registry:add no fixture private-registry add fixture --owner private-marker --origin
broken_operator 'host-allow:export --sign' no '' host-allow export --sign --out private-marker
echo 'ok - operator checks precede protected options and broken replies never replay a refusal'

CORE_EXE="$work/skew"
cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/env bash
cat >/dev/null
case "$FAULT" in
  trust) printf '%s\0' npm init 0 host-allow 0 remove end ;;
  redirect-json) printf '%s\0' npm defer 0 private-registry 0 list-json end ;;
  accept) printf '%s\0' host-allow:add ok --accept-block end ;;
  sign) printf '%s\0' host-allow:export ok --sign end ;;
  apply) printf '%s\0' host-allow:import ok file end ;;
  extra-role) printf '%s\0' host-allow:import ok file --dry-run --dry-run end ;;
  wrong-key) printf '%s\0' private-registry:follow ok --dry-run end ;;
  bad-error) printf '%s\0' host-allow:import invalid file end ;;
  late) printf '%s\0' host-allow:import ok file --dry-run end; exit 3 ;;
  legacy) printf '%s\0' npm init 0 status 0 '' end ;;
  redirect) printf '%s\0' npm init 0 block 0 block-remove end ;;
  accepted) printf '%s\0' npm init 0 block 0 block-add end ;;
  force) printf '%s\0' npm init 0 link 0 link-force end ;;
  filter) printf '%s\0' npm init 0 audit 0 audit:blocked:2 end ;;
  operand) printf '%s\0' npm init 0 audit 0 audit:all:2 end ;;
  unlink) printf '%s\0' npm init 0 unlink 0 link end ;;
  silent) exit 0 ;;
  short) printf 'npm\0init\0end\0' ;;
  old) printf '%s\0' npm init 0 package 1 '' end ;;
  *)
    frame=(npm init 0 package 1 runner/2 1 0 0 0 0 0 0 1 '' '' 2 package)
    case "$FAULT" in
      kind) frame[0]=uv ;;
      init) frame[1]=skip ;;
      prefix) frame[2]=1 ;;
      action) frame[3]=install ;;
      flags) frame[4]=2 ;;
      body) frame[5]=altered ;;
      bit-*) i=${FAULT#bit-}; frame[i]=$((1 - frame[i])) ;;
      node) frame[14]=24 ;;
      python) frame[15]=314 ;;
      swallow) frame[16]=1 ;;
      offset) frame[16]='1+1' ;;
      gate|path) frame[17]=$FAULT ;;
      local-only) frame[6]=0; frame[9]=1; frame[13]=0; frame[17]=gate ;;
      prior) frame[5]=runner/1; unset 'frame[17]' ;;
      missing-target) unset 'frame[17]' ;;
      extra) frame+=(extra) ;;
      truncated) unset 'frame[16]' ;;
      failed) printf '%s\0' "${frame[@]}" end; exit 3 ;;
    esac
    printf '%s\0' "${frame[@]}" end ;;
esac
STUB
chmod +x "$CORE_EXE"
export FAULT
for mode in silent short old prior kind init prefix action flags body bit-{6..13} node python swallow offset gate path missing-target extra truncated failed; do
  FAULT=$mode
  invoke 100 no safe-run --write pkg child -- --force
  [[ ! -s "$work/out" ]] && grep -Fq 'dispatcher unusable' "$work/err" || fail "$mode refusal"
done
for word in npm ./npm; do
  FAULT=package
  invoke 100 no safe-run --write "$word" child -- --force
  grep -Fq 'dispatcher unusable' "$work/err"
done
FAULT=local-only
invoke 100 no safe-run --no-install npm child -- --force
grep -Fq 'dispatcher unusable' "$work/err"
echo 'ok - broken dispatcher stops before initialization and execution'

for mode in legacy redirect accepted force filter operand unlink; do
  FAULT=$mode
  case "$mode" in
    legacy) invoke 100 no safe-run status ;;
    redirect) invoke 100 no safe-run block add name ;;
    accepted) invoke 100 no safe-run block add name extra ;;
    force) invoke 100 no safe-run link ;;
    filter) invoke 100 no safe-run audit --since --blocked ;;
    operand) invoke 100 no safe-run audit --since 1d --since 2d ;;
    unlink) invoke 100 no safe-run unlink ;;
  esac
  [[ ! -s "$work/out" ]] && grep -Fq 'dispatcher unusable' "$work/err" || fail "$mode refusal"
done
echo 'ok - broken management plans cannot redirect a command or change options'

FAULT=trust invoke 100 no safe-run host-allow add example@1.2.3
FAULT=redirect-json invoke 100 no safe-run private-registry list
for mode in silent accept sign apply extra-role wrong-key bad-error late; do
  FAULT=$mode
  case "$mode" in
    accept) set -- host-allow:add --ecosystem=npm ;;
    sign) set -- host-allow:export --json ;;
    *) set -- host-allow:import file --dry-run ;;
  esac
  rc=0
  options "$@" >"$work/out" 2>"$work/err" || rc=$?
  [[ $rc == 100 && ! -s "$work/out" ]] && grep -Fq 'dispatcher unusable' "$work/err" || fail "$mode options"
done
echo 'ok - broken trust plans cannot change a command or its options'
