#!/usr/bin/env bash
# The roots a suite hands the gate library it sources by itself (ticket 1682, B2). lib/gate-lib.sh is sourced by the dispatcher, which reads the record beside itself and assigns SAFE_ROOT_*;
# a suite that sources the library WITHOUT a dispatcher plays that role here, from the same per-case test parameters the layouts' fronts take (SAFE_RUN_CONFIG_DIR, SAFE_RUN_DATA_DIR,
# SAFE_CONFIG_DIR, SAFE_DATA_DIR) or, absent them, the suite's own roots (tests/lib/test-isolation.sh) or the directories of the home it is given. The library reads nothing of the environment itself.
SAFE_ROOT_HOME="${HOME:?lib-roots.sh needs a HOME, the scratch home of the suite}"
SAFE_ROOT_CONFIG="${SAFE_CONFIG_DIR:-${SAFE_TEST_CONFIG:-$SAFE_ROOT_HOME/.config/safe}}"
SAFE_ROOT_DATA="${SAFE_DATA_DIR:-${SAFE_TEST_DATA:-$SAFE_ROOT_HOME/.local/share/safe}}"
SAFE_ROOT_RUN_CONFIG="${SAFE_RUN_CONFIG_DIR:-$SAFE_ROOT_CONFIG/run}"
SAFE_ROOT_RUN_DATA="${SAFE_RUN_DATA_DIR:-$SAFE_ROOT_DATA/run}"
SAFE_ROOT_AUDIT_CONFIG="${SAFE_AUDIT_CONFIG_DIR:-$SAFE_ROOT_CONFIG/audit}"
SAFE_ROOT_AUDIT_DATA="${SAFE_AUDIT_DATA_DIR:-$SAFE_ROOT_DATA/audit}"
SAFE_ROOT_CACHE="${SAFE_TEST_CACHE:-$SAFE_ROOT_HOME/.cache/safe}"
SAFE_ROOT_BIN="${SAFE_BIN_DIR:-$SAFE_ROOT_HOME/.local/bin}"
SAFE_ROOT_COMPLETIONS="${SAFE_TEST_COMPLETIONS:-$SAFE_ROOT_HOME/.local/share/zsh/site-functions}"
SAFE_ROOT_ZSHRC="$SAFE_ROOT_HOME/.zshrc"

# The environment entry's accessors (ticket 1682, B3), taken from the text of safe-run, which has the same block as the dispatcher had. The entry itself does not run here (it runs only when the program is executed, and the dispatcher
# text a suite sources has already run its own assignments): SAFE_ENTRY is 0, so safe_caller_var reads the suite's environment, and safe_start / safe_as_caller / safe_exec start a
# program with that environment as it is.
: "${SAFE_ENTRY:=0}"
: "${SAFE_GATE_START_ERRFD:=}"
declare -p SAFE_CALLER_ENV >/dev/null 2>&1 || declare -A SAFE_CALLER_ENV=()
declare -p SAFE_DELEGATE_OVERRIDES >/dev/null 2>&1 || SAFE_DELEGATE_OVERRIDES=()
: "${SAFE_SYSTEM_PATH:=/usr/bin:/bin}"
__lib_roots_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
eval "$(sed -n '/^# One variable of the caller.s: its value/,/^# --- end of the environment entry ---$/p' "$__lib_roots_dir/bin/safe-audit")"
unset __lib_roots_dir
