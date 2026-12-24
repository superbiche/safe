#!/usr/bin/env bash
# LIVE suite — compares the shipped npm command/alias snapshot with the npm
# command source that safe's real delegate executes. This is read-only: npm
# only reports its global prefix and Node only imports cmd-list.js.
set -uo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
export SAFE_TEST_ISOLATION_KEEP_TOOLS=1
safe_test_setup_isolation || exit 1

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
PASS=0
FAIL=0

pass() { printf 'ok - %s\n' "$1"; PASS=$((PASS + 1)); }
fail() { printf 'FAIL - %s\n' "$1"; FAIL=$((FAIL + 1)); }

# shellcheck source=/dev/null
source "$ROOT/lib/gate-lib.sh" >/dev/null 2>&1 || {
  printf 'FAIL - cannot source lib/gate-lib.sh\n'
  exit 1
}

real_npm="$(safe_gate_resolve_real npm 2>/dev/null || true)"
if [[ -z "$real_npm" ]]; then
  printf 'SKIP: no real (non-wrapper) npm available; live abbreviation oracle skipped\n'
  exit 0
fi
if ! command -v node >/dev/null 2>&1; then
  printf 'SKIP: node is unavailable; live abbreviation oracle skipped\n'
  exit 0
fi

# The npm to read: SAFE_LIVE_NPM_DIR (the directory holding npm's package.json), else the one the delegate is a link
# into (the scratch HOME hides the global prefix npm would report), else that prefix.
npm_dir="${SAFE_LIVE_NPM_DIR:-}"
if [[ -z "$npm_dir" ]]; then
  resolved="$(readlink -f -- "$real_npm")"
  [[ "$resolved" == */npm/bin/npm-cli.js ]] && npm_dir="${resolved%/bin/npm-cli.js}"
fi
if [[ -z "$npm_dir" ]]; then
  if ! prefix="$(safe_test_npm_global_prefix "$real_npm")"; then
    printf '%s\n' "$prefix"
    exit 0
  fi
  npm_dir="${prefix%/}/lib/node_modules/npm"
fi
cmd_list="${npm_dir%/}/lib/utils/cmd-list.js"
if [[ ! -r "$cmd_list" ]]; then
  fail "npm command map is unavailable at the delegate's global prefix"
  printf '%s passed, %s failed\n' "$PASS" "$FAIL"
  exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/safe-live-npm-abbrev.XXXXXX") || exit 1
safe_test_compose_exit_trap "rm -rf -- \"\$WORK\""

safe_gate_npm_dispatch_snapshot | LC_ALL=C sort > "$WORK/shipped"
if ! node - "$cmd_list" > "$WORK/installed" <<'NODE'
const { commands, aliases } = require(process.argv[2])
for (const command of commands) process.stdout.write(`command\t${command}\n`)
for (const [alias, target] of Object.entries(aliases)) {
  process.stdout.write(`alias\t${alias}\t${target}\n`)
}
NODE
then
  fail "installed npm cmd-list.js could not be read by Node"
elif diff -u "$WORK/shipped" <(LC_ALL=C sort "$WORK/installed"); then
  pass "shipped command and alias snapshot matches the real npm delegate"
else
  fail "npm command or alias map drifted; update the snapshot and classifier deliberately"
fi

# The Go classifier (internal/gate/npmgate), through safe-core's hidden `npm-reading`: the same snapshot and the
# same dereferences below.
# shellcheck source=tests/lib/safe-core.sh
source "$ROOT/tests/lib/safe-core.sh"
core=""
if safe_core_test_prepare "$ROOT" "$WORK/safe-core"; then
  core="$WORK/safe-core"
  if diff -u <("$core" npm-reading dispatch | LC_ALL=C sort) <(LC_ALL=C sort "$WORK/installed"); then
    pass "the Go command and alias snapshot matches the real npm delegate"
  else
    fail "the Go npm command or alias map drifted; update internal/gate/npmgate/commands.go deliberately"
  fi
else
  fail "safe-core could not be built for the Go classifier"
fi
# go_classes <class|target> < words: one class per line, "passthrough" for none
go_classes() { "$core" npm-reading "$1" | sed 's/^$/passthrough/'; }

# npm first turns camelCase into kebab-case, then runs the same alias and
# abbreviation dereference. Generate every hyphenated command/alias spelling
# from the gated families and compare npm's live target with the shipped
# classifier. This is read-only: Node imports cmd-list.js only.
if ! node - "$cmd_list" > "$WORK/camel" <<'NODE'
const { commands, aliases, deref } = require(process.argv[2])
const gated = new Set([
  'install', 'install-test', 'ci', 'install-ci-test', 'update', 'exec', 'dedupe', 'prune',
  'rebuild', 'edit', 'link', 'patch', 'uninstall', 'audit',
  'install-scripts', 'approve-scripts', 'deny-scripts',
])
const camelize = token => token.replace(/-([a-z])/g, (_, letter) => letter.toUpperCase())
for (const token of [...commands, ...Object.keys(aliases)]) {
  const variant = camelize(token)
  if (variant === token) continue
  const target = deref(variant)
  if (gated.has(target)) process.stdout.write(`${variant}\t${target}\n`)
}
NODE
then
  fail "installed npm cmd-list.js could not generate camel-case dereferences"
else
  camel_bad=""
  while IFS=$'\t' read -r token target; do
    expected="$(safe_gate_npm_target_class "$target" 2>/dev/null || true)"
    actual="$(safe_gate_npm_subcommand_class "$token" 2>/dev/null || true)"
    [[ "$actual" == "$expected" ]] || camel_bad="${camel_bad} ${token}=${actual:-passthrough}/${expected:-passthrough}"
  done < "$WORK/camel"
  if [[ -z "$camel_bad" ]]; then
    pass "camel-case gated dispatch matches the real npm dereference"
  else
    fail "npm camel-case classifier drift:${camel_bad}"
  fi
  if [[ -n "$core" ]]; then
    go_bad="$(paste <(cut -f1 "$WORK/camel" | go_classes class) <(cut -f2 "$WORK/camel" | go_classes target) <(cut -f1 "$WORK/camel") \
      | awk -F'\t' '$1 != $2 { printf " %s=%s/%s", $3, $1, $2 }')"
    if [[ -z "$go_bad" ]]; then
      pass "the Go camel-case gated dispatch matches the real npm dereference"
    else
      fail "Go npm camel-case classifier drift:${go_bad}"
    fi
  fi
fi

# Ticket 1693: every npm command whose source reifies, rebuilds, or runs
# audit-fix/dedupe/prune must be classified in safe_gate_npm_target_class
# (either a gated install route or the script-hold class), so a new npm
# command that can run dependency install scripts cannot slip past unrouted.
cmd_dir="${npm_dir%/}/lib/commands"
if [[ ! -d "$cmd_dir" ]]; then
  fail "npm commands directory is unavailable at $cmd_dir"
elif ! node - "$cmd_dir" > "$WORK/reify_cmds" <<'NODE'
const fs = require('fs')
const path = require('path')
const cmdDir = process.argv[2]
for (const file of fs.readdirSync(cmdDir).filter(f => f.endsWith('.js')).sort()) {
  const name = file.slice(0, -3)
  const src = fs.readFileSync(path.join(cmdDir, file), 'utf8')
  if (/\.reify\s*\(|\.rebuild\s*\(|\.exec\s*\(\s*['"]rebuild['"]|\.audit\s*\(\s*\{\s*fix\b|\.dedupe\s*\(|\.prune\s*\(/.test(src)) {
    process.stdout.write(`${name}\n`)
  }
}
NODE
then
  fail "installed npm command sources could not be scanned by Node"
else
  reify_missing=""
  reify_count=0
  while IFS= read -r cmd_name; do
    [[ -n "$cmd_name" ]] || continue
    reify_count=$((reify_count + 1))
    if ! safe_gate_npm_target_class "$cmd_name" >/dev/null 2>&1; then
      reify_missing="${reify_missing} ${cmd_name}"
    fi
  done < "$WORK/reify_cmds"
  if (( reify_count == 0 )); then
    fail "reify/rebuild command scan found zero commands in $cmd_dir"
  elif [[ -z "$reify_missing" ]]; then
    pass "every npm command that reifies or rebuilds (${reify_count}) is routed by safe_gate_npm_target_class"
  else
    fail "unrouted npm command(s) that reify or rebuild:${reify_missing}"
  fi
  if [[ -n "$core" ]]; then
    go_missing="$(grep -v '^$' "$WORK/reify_cmds" | paste - <(grep -v '^$' "$WORK/reify_cmds" | go_classes target) | awk -F'\t' '$2 == "passthrough" { printf " %s", $1 }')"
    if [[ -z "$go_missing" ]]; then
      pass "every npm command that reifies or rebuilds is routed by the Go classifier"
    else
      fail "npm command(s) that reify or rebuild and the Go classifier does not route:${go_missing}"
    fi
  fi
fi

printf '%s passed, %s failed\n' "$PASS" "$FAIL"
(( FAIL == 0 ))
