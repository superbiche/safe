#!/usr/bin/env bash
# Offline integration test with real mise. Run on Linux with 2026.12.10+
# for AT_EXECFN coverage, or with an older release for compatibility.
set -euo pipefail

SAFE_TEST_REAL_MANAGER=1
# SAFE_TEST_ISOLATION_MARKER: only the manager executable comes from the machine.
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$ROOT/tests/lib/test-isolation.sh"
safe_test_setup_isolation
. "$ROOT/tests/lib/real-tool.sh"
manager="${MISE_BIN:-$(real_tool mise || real_tool_from_caller mise || true)}"
if [[ -z "$manager" ]]; then echo 'SKIP: no real mise found'; exit 0; fi
[[ "$manager" == /* && -x "$manager" && -f "$manager" ]]
rc=0
real_tool_is_wrapper "$manager" || rc=$?
[[ $rc == 1 ]]

work="$SAFE_TEST_ROOT/tmp/real-mise"
bin="$HOME/.local/bin"
shims="$MISE_DATA_DIR/shims"
tools="$MISE_DATA_DIR/installs/node/22.0.0/bin"
mkdir -p "$work/manager" "$tools" "$shims"
ln -s "$manager" "$work/manager/mise"
export MISE_OFFLINE=1 MISE_NOT_FOUND_AUTO_INSTALL=0 MISE_CEILING_PATHS="$work"
export MISE_GLOBAL_CONFIG_FILE="$MISE_CONFIG_DIR/config.toml" MISE_SYSTEM_CONFIG_FILE="$work/system.toml"
export MISE_STATE_DIR="$work/state"
printf '[tools]\nnode = "22.0.0"\n' > "$MISE_GLOBAL_CONFIG_FILE"
for tool in node npm; do
  printf '#!/bin/sh\nprintf "%%s %%s\\n" "${0##*/}" "$*"\n' > "$tools/$tool"
  chmod +x "$tools/$tool"
  ln -s "$manager" "$shims/$tool"
done
cd "$work"
"$manager" --version
bash "$ROOT/install.sh" --home-dir "$HOME" --wrappers >"$work/install.log" 2>&1 ||
  { tail -20 "$work/install.log" >&2; exit 1; }
for tool in node npm; do
  [[ "$shims/$tool" -ef "$bin/mise" ]]
  answer="$(PATH="$shims:$bin:$work/manager:/usr/bin:/bin" "$shims/$tool" --version)"
  if [[ "$answer" != "$tool --version" ]]; then
    echo "not ok - $tool shim returned $answer" >&2
    exit 1
  fi
  echo "ok - $tool shim reaches $tools/$tool"
done

# Both npm queries must reach the same manager under npm's name.
cat > "$tools/npm" <<'STUB'
#!/bin/sh
[ "$1 $2 $3" = "config list --json" ] || exit 1
echo '{"ignore-scripts":true}'
STUB
. "$ROOT/tests/lib/gate-lib-under-test.sh"
export SAFE_CALLER_PATH="$shims:$bin:$work/manager:/usr/bin:/bin"
safe_gate_npm_operator_ignore_scripts
[[ "$SAFE_GATE_NPM_OP_IGNORE_SCRIPTS" == true ]]
[[ "$(safe_gate_npm_delegate_run config list --json)" == '{"ignore-scripts":true}' ]]
echo 'ok - both gate queries reach npm through mise'
