#!/usr/bin/env bash
# Shared helper: resolve the REAL toolchain binary for a tool, skipping safe's
# own gate wrapper.
#
# On a safe-gated machine `~/.local/bin/<tool>` is a generated gate wrapper
# (`exec safe gate <tool> -- "$@"`) that precedes the real toolchain on PATH.
# A test that BUILDS or RUNS the toolchain (the Go parity belt: `go build`,
# `go vet`, `go test`) must call the toolchain DIRECTLY — routing the belt's
# own build through the live gate is non-hermetic (audit + host-allow-log
# side effects, and a hard failure when $HOME is read-only), and the belt is
# harness, not a package install to audit. (PR #141 review F1.)
#
# Detection mirrors gate-lib.sh `safe_gate_is_wrapper` EXACTLY: a generated
# wrapper carries `# safe-gate-wrapper` within the first TWO lines of its
# leading 4096 bytes. The two-line scope is load-bearing — scanning the whole
# probe would treat a real toolchain whose LATER content happens to contain the
# marker bytes as a wrapper, so the belt would refuse a `go` the live gate
# accepts as real (PR #142 review F1). Kept as a small self-contained copy so
# the belt does not source — and so cannot be broken by — the gate library it
# exists to test; `tests/contract/wrapper_detect_parity.sh` guards the two
# detectors against drifting apart.

# real_tool_is_wrapper <path> — 0 when <path> is a safe gate wrapper, 1 when
# definitively not, 2 when it could not be opened or read.
# Pure bash builtins: mirrors lib/gate-lib.sh `safe_gate_is_wrapper` EXACTLY
# (ticket 2938, guarded by tests/contract/wrapper_detect_parity.sh).
real_tool_is_wrapper() {
  local path="$1" LC_ALL=C buf="" l1="" l2="" rest="" fd="" read_rc=0
  [[ -n "$path" ]] || return 1
  if [[ -f "$path" && -x "$path" && ! -r "$path" ]]; then
    return 1
  fi
  if [[ -d "$path" || ! -e "$path" ]]; then
    return 1
  fi
  if ! { exec {fd}< "$path"; } 2>/dev/null; then
    return 2
  fi
  IFS= read -r -d '' -n 4096 -u "$fd" buf 2>/dev/null || read_rc=$?
  exec {fd}<&-
  (( read_rc <= 1 )) || return 2
  # bash gives a failed read the status it gives the end of the file (1) and no bytes (pinned on a directory in
  # tests/contract/wrapper_detect_parity.sh): a file that holds bytes and gave none was not read. That is "could not
  # classify", never "not a wrapper" (ticket 2938).
  if (( read_rc == 1 )) && [[ -z "$buf" && -s "$path" ]]; then return 2; fi
  if [[ "$buf" == *$'\n'* ]]; then
    l1="${buf%%$'\n'*}"
    rest="${buf#*$'\n'}"
    l2="${rest%%$'\n'*}"
  else
    l1="$buf"
  fi
  case "$l1" in
    *'# safe-gate-wrapper'*) return 0 ;;
  esac
  case "$l2" in
    *'# safe-gate-wrapper'*) return 0 ;;
  esac
  return 1
}

# real_tool <name> — print the absolute path of the first <name> on PATH that
# is NOT a safe gate wrapper, and return 0. Return non-zero (printing nothing)
# when <name> is absent, present ONLY as the gate wrapper with no real
# toolchain behind it, or when a candidate could not be classified. Callers use
# `command -v <name>` to tell the two apart for an accurate skip/fail message.
real_tool() {
  local tool="$1" dir cand IFS=: wrc=0
  for dir in $PATH; do
    # An empty PATH element means cwd; never resolve a toolchain from there.
    cand="$dir/$tool"
    [[ -n "$dir" && -x "$cand" && ! -d "$cand" ]] || continue
    wrc=0
    real_tool_is_wrapper "$cand" || wrc=$?
    if (( wrc == 0 )); then
      continue
    elif (( wrc != 1 )); then
      return 1
    fi
    printf '%s\n' "$cand"
    return 0
  done
  return 1
}

# real_tool_from_caller <name> — like real_tool, but searches the PATH the suite was STARTED with (SAFE_TEST_ORIGINAL_PATH, kept by the isolation
# setup before it narrows PATH), for a tool the hermetic PATH does not hold (node: the adapter's host). Never a gate wrapper.
real_tool_from_caller() {
  local saved="$PATH" rc=0
  PATH="${SAFE_TEST_ORIGINAL_PATH:-$PATH}"
  real_tool "$1" || rc=$?
  PATH="$saved"
  return "$rc"
}

# real_node — the real node for the suites that need one as a host (the scanner adapter's driver). The first real `node` on PATH, then on the PATH the
# suite was started with; then, on a machine where node exists only behind a version manager's shim (the shim resolves to safe's own mise wrapper,
# which real_tool rightly refuses, so neither search finds it), the newest node under the invoking user's mise installs, as the live suites find
# their npm builds. Never a gate wrapper and never a shim.
real_node() {
  local found home dir best=""
  found="$(real_tool node 2>/dev/null)" || found="$(real_tool_from_caller node 2>/dev/null)" || found=""
  if [[ -n "$found" ]]; then
    printf '%s\n' "$found"
    return 0
  fi
  home="${SAFE_TEST_INVOKING_HOME:-}"
  [[ -n "$home" ]] || home="$(getent passwd "$(id -u)" 2>/dev/null | cut -d: -f6)"
  [[ -n "$home" ]] || return 1
  while IFS= read -r dir; do
    [[ -f "$dir/bin/node" && -x "$dir/bin/node" ]] || continue
    best="$dir/bin/node"
  done < <(printf '%s\n' "$home"/.local/share/mise/installs/node/*.*.* | LC_ALL=C sort -V)
  [[ -n "$best" ]] || return 1
  printf '%s\n' "$best"
}

# real_npm — the real npm for the live oracles: SAFE_LIVE_NPM, or the newest npm the invoking user's mise installs hold beside a node, or the first real
# one on PATH. The installs come first so that the order of the session's PATH decides neither whether an oracle runs nor which npm it reads: the gate's
# tables follow the newest npm.
real_npm() {
  local home dir got best="" best_dir=""
  if [[ -n "${SAFE_LIVE_NPM:-}" ]]; then printf '%s\n' "$SAFE_LIVE_NPM"; return 0; fi
  home="${SAFE_TEST_INVOKING_HOME:-}"
  [[ -n "$home" ]] || home="$(getent passwd "$(id -u)" 2>/dev/null | cut -d: -f6)"
  for dir in "$home"/.local/share/mise/installs/node/*.*.*; do
    [[ -f "$dir/bin/node" && -x "$dir/bin/node" && -x "$dir/bin/npm" ]] || continue
    got="$(sed -n 's/^  "version": "\([0-9]*\.[0-9]*\.[0-9]*\)",$/\1/p' "$dir/lib/node_modules/npm/package.json" 2>/dev/null | head -n 1)"
    [[ -n "$got" ]] || continue
    if [[ -z "$best" || "$(printf '%s\n%s\n' "$best" "$got" | LC_ALL=C sort -V | tail -n 1)" != "$best" ]]; then best="$got"; best_dir="$dir"; fi
  done
  if [[ -n "$best_dir" ]]; then printf '%s\n' "$best_dir/bin/npm"; return 0; fi
  dir="$(real_tool npm 2>/dev/null)" || dir="$(real_tool_from_caller npm 2>/dev/null)" || return 1
  [[ "$dir" == /* ]] || dir="$PWD/$dir"
  printf '%s\n' "$dir"
}

# npm_package_dir <npm> — the directory that holds that npm's package.json: where its link leads, or, when a version manager put a script of its own
# in its place, the npm of the same installation.
npm_package_dir() {
  local dir
  dir="$(readlink -f -- "$1")" || return 1
  dir="${dir%/bin/npm-cli.js}"
  [[ -f "$dir/package.json" ]] || dir="$(cd -- "$(dirname -- "$1")/.." 2>/dev/null && pwd -P)/lib/node_modules/npm"
  [[ -f "$dir/package.json" && -f "$dir/bin/npm-cli.js" ]] || return 1
  printf '%s\n' "$dir"
}

# live_tool_missing <message> — ends a live suite that lacks what it runs: red under SAFE_TEST_STRICT=1 (the aggregate), a said skip elsewhere.
live_tool_missing() {
  if [[ "${SAFE_TEST_STRICT:-}" == 1 ]]; then
    printf 'FAIL - %s (SAFE_TEST_STRICT=1)\n' "$1" >&2
    exit 1
  fi
  printf 'SKIP: %s\n' "$1"
  exit 0
}

# Use the Node bundled with the selected npm for its /usr/bin/env node
# shebang. A manager shim earlier on PATH cannot read the operator's trust
# state from a suite's scratch HOME. Expose just node in the suite's bin,
# leaving all other tool lookups (including the wrappers) unchanged.
safe_test_bind_npm_node() {
  local sibling="${1%/*}/node" bin="${SAFE_TEST_ROOT:?}/bin" rc=0
  [[ -x "$sibling" && -f "$sibling" ]] || return 0
  real_tool_is_wrapper "$sibling" || rc=$?
  (( rc == 1 )) || return 1
  ln -s -- "$sibling" "$bin/node"
}
