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
ensure_dirs() { echo init >"$work/init"; }
audit_log() { :; }
delegate_gated_tool_if_applicable() { :; }
parse_package() { printf '%s\0' "$RUNNER_KIND" "$1"; }
dispatch_run() {
  printf '%s\0' "$STRICT_MODE$ALLOW_WRITE$ALLOW_NETWORK$ALLOW_SECRETS" \
    "$NODE_VERSION_FLAG/$PY_VERSION_FLAG" "$NPX_NO_INSTALL$SKIP_PROMPT$PROXY_PASSTHROUGH$FORCE_AUDIT_OVERRIDE$SANDBOX_FLAGS_EXPLICIT"
  if (( $# )); then printf '%s\0' "$@"; fi
  cat
}
cmd_host_allow() { printf '%s\0' host "$SAFE_RUN_NO_INIT" "$@"; }
cmd_one_shot_project() { printf 'one-shot'; }
cmd_private_registry() { printf 'private'; }
cmd_status() { printf '%s\0' status "$@"; }
cmd_scripts_allow() { echo scripts; }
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
  invoke 0 yes safe-run --runner-name --no-init status '' end
  expect status
  invoke 0 yes safe-run block
  expect list
  invoke 0 no safe-run --no-init block ls ignored
  expect list
  invoke 0 yes safe-run block '' add
  expect list
  invoke 0 yes safe-run block add end
  expect add end
  invoke 0 yes safe-run block rm --force ignored
  expect remove --force
  invoke 0 yes safe-run block import $'a b\xff\n' ignored
  expect import $'a b\xff\n'
  invoke 0 yes safe-run audit --since --blocked
  expect audit 0 --blocked
  invoke 0 no safe-run --no-init audit --blocked --since 1d --blocked --since ''
  expect audit 1 ''
  invoke 0 yes safe-run audit --since 1d --since $'2 hours\n'
  expect audit 0 $'2 hours\n'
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
  for sub in review export import follow follow-signer; do
    invoke 0 no safe-run host-allow "$sub" --dry-run
    expect host 0 "$sub" --dry-run
  done
  invoke 0 yes safe-run host-allow list
  expect host 0 list
  invoke 0 no safe-run --no-init host-allow list
  expect host 1 list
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
  invoke 100 yes uvx --no-install pkg
  grep -Fq 'unrecognized flag' "$work/err"
  invoke 100 yes npx --package=x
  grep -Fq 'not supported' "$work/err"
  invoke 100 yes safe-run -- ./file
  grep -Fq 'command paths' "$work/err"
  echo "ok - $mode aliases, startup, flags, separators, stdin and help"
done

CORE_EXE="$work/skew"
cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/env bash
cat >/dev/null
case "$FAULT" in
  legacy) printf '%s\0' npm init 0 status 0 '' end ;;
  redirect) printf '%s\0' npm init 0 block 0 block-remove end ;;
  accepted) printf '%s\0' npm init 0 block 0 block-add end ;;
  force) printf '%s\0' npm init 0 link 0 link-force end ;;
  filter) printf '%s\0' npm init 0 audit 0 audit:blocked:2 end ;;
  operand) printf '%s\0' npm init 0 audit 0 audit:all:2 end ;;
  unlink) printf '%s\0' npm init 0 unlink 0 link end ;;
  silent) exit 0 ;;
  short) printf 'npm\0init\0end\0' ;;
  kind) printf '%s\0' uv init 0 package 1 '' end ;;
  init) printf '%s\0' npm skip 0 package 1 '' end ;;
  prefix) printf '%s\0' npm init 1 package 1 '' end ;;
  action) printf '%s\0' npm init 0 install 1 '' end ;;
  flags) printf '%s\0' npm init 0 package 2 '' end ;;
  body) printf '%s\0' npm init 0 package 1 altered end ;;
  extra) printf '%s\0' npm init 0 package 1 '' extra end ;;
  failed) printf '%s\0' npm init 0 package 1 '' end; exit 3 ;;
esac
STUB
chmod +x "$CORE_EXE"
export FAULT
for mode in silent short kind init prefix action flags body extra failed; do
  FAULT=$mode
  invoke 100 no safe-run --write pkg
  [[ ! -s "$work/out" ]] && grep -Fq 'dispatcher unusable' "$work/err" || fail "$mode refusal"
done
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
