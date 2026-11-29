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

# real_tool_is_wrapper <path> — true when <path> is a safe gate wrapper.
real_tool_is_wrapper() {
  local line i=0
  while (( i < 2 )) && IFS= read -r line; do
    i=$((i + 1))
    case "$line" in
      *'# safe-gate-wrapper'*) return 0 ;;
    esac
  done < <(LC_ALL=C head -c 4096 -- "$1" 2>/dev/null | tr -d '\0')
  return 1
}

# real_tool <name> — print the absolute path of the first <name> on PATH that
# is NOT a safe gate wrapper, and return 0. Return non-zero (printing nothing)
# when <name> is absent, or present ONLY as the gate wrapper with no real
# toolchain behind it. Callers use `command -v <name>` to tell the two apart
# for an accurate skip/fail message.
real_tool() {
  local tool="$1" dir cand IFS=:
  for dir in $PATH; do
    # An empty PATH element means cwd; never resolve a toolchain from there.
    cand="$dir/$tool"
    [[ -n "$dir" && -x "$cand" && ! -d "$cand" ]] || continue
    real_tool_is_wrapper "$cand" && continue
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
