#!/usr/bin/env bash
# The premise of a lane scenario that says "no Socket tool": it is established, not assumed (ticket 1884, review rounds 1 and 2).
#
# The auditor finds a `socket` program the first time it scans a project and writes it into the home's tool cache, and the Socket reader then
# runs what the cache names; when the cache names none, the reader looks in the directories under the home (`TOOL_PROBE_DIRS` of bin/safe-audit),
# and the scan finds the program on the PATH a login shell gives it. A scenario that keeps the machine's PATH therefore runs the machine's Socket
# tool, with the machine's credentials. The machine's own `socket` tool is NEVER run by any suite.
#
# lane_no_socket_check <PATH value> <home> [<auditor file>]: returns 1, and says what it found, when
#   - a program named `socket` is reachable by the PATH given, or by the PATH a login shell of the home gives the scan;
#   - a program named `socket` is in a directory under the home the reader falls back to (the list is READ from the auditor's code, not written
#     a second time here);
#   - the home's tool cache (<home>/.config/safe/audit/tools.json) names a Socket tool;
#   - the tool cache exists and cannot be read as a cache (a premise that cannot be checked is not a premise that holds).
# A scenario calls it before and after each case, whether the case passed or not.
lane_no_socket_check() {
  local path_value="$1" home="$2" auditor="${3:-${LANE_NO_SOCKET_AUDITOR:-}}" dir tools="$2/.config/safe/audit/tools.json" found=0 login_path decl
  local -a probe_dirs=()
  [[ -n "$auditor" && -r "$auditor" ]] || { printf 'the auditor whose fallback directories are checked cannot be read: %s\n' "${auditor:-(none given)}" >&2; return 1; }
  local IFS=:
  for dir in $path_value; do
    [[ -n "$dir" && -d "$dir" ]] || continue
    if [[ -e "$dir/socket" || -L "$dir/socket" ]]; then
      printf 'a socket program is reachable: %s/socket\n' "$dir" >&2
      found=1
    fi
  done
  # the PATH a login shell gives the scan (`bash -lc`, as run_machine_capture runs it), with the home's own profile
  login_path="$(env -i HOME="$home" PATH="$path_value" LANG=C bash -lc 'printf %s "$PATH"' 2>/dev/null)" || login_path=""
  [[ -n "$login_path" ]] || { printf 'the PATH of a login shell could not be read\n' >&2; found=1; }
  for dir in $login_path; do
    [[ -n "$dir" && -d "$dir" ]] || continue
    if [[ -e "$dir/socket" || -L "$dir/socket" ]]; then
      printf 'a socket program is reachable by a login shell: %s/socket\n' "$dir" >&2
      found=1
    fi
  done
  unset IFS
  # the directories the reader falls back to, as the auditor's code defines them (evaluated with the home as HOME)
  decl="$(sed -n '/^TOOL_PROBE_DIRS=(/,/^)/p' "$auditor")"
  if [[ "$(head -c 2 "$auditor")" != '#!' ]]; then
    # a compiled auditor: the list is the one of its source, after the directory its layout gives it
    decl="$(sed -n '/^func ProbeDirs/,/^}/p' "$(dirname "${BASH_SOURCE[0]}")/../../internal/audittool/tools.go" | grep -o 'home + "[^"]*"' | sed -e 's#^home + "#"${HOME}#')"
    [[ -z "$decl" ]] || decl="TOOL_PROBE_DIRS=($(sed -n 's/^probe_dir=\(.*\)$/"\1"/p' "$(dirname "$auditor")/safe-test-seams") $decl)"
  fi
  if [[ -z "$decl" ]]; then
    printf 'the fallback directories could not be read from %s\n' "$auditor" >&2
    found=1
  else
    # shellcheck disable=SC2034
    probe_dirs=(); HOME="$home" eval "$decl" 2>/dev/null && probe_dirs=("${TOOL_PROBE_DIRS[@]}")
    [[ "${#probe_dirs[@]}" -gt 0 ]] || { printf 'the fallback directories of %s read as none\n' "$auditor" >&2; found=1; }
    for dir in "${probe_dirs[@]}"; do
      if [[ -e "$dir/socket" || -L "$dir/socket" ]]; then
        printf 'a socket program is in a directory the reader falls back to: %s/socket\n' "$dir" >&2
        found=1
      fi
    done
  fi
  if [[ -e "$tools" || -L "$tools" ]]; then
    if [[ ! -r "$tools" ]]; then
      printf 'the tool cache %s cannot be read\n' "$tools" >&2
      found=1
    elif [[ -s "$tools" ]]; then
      if ! jq -e 'type == "object"' "$tools" >/dev/null 2>&1; then
        printf 'the tool cache %s is not a readable cache\n' "$tools" >&2
        found=1
      elif jq -e '[.[]? | objects | .socket? // empty | select(. != "")] | length > 0' "$tools" >/dev/null 2>&1; then
        printf 'the tool cache %s names a Socket tool: %s\n' "$tools" "$(jq -c '[.[]? | objects | .socket? // empty]' "$tools")" >&2
        found=1
      fi
    fi
  fi
  return "$found"
}
