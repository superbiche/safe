#!/usr/bin/env bash
# Shared helper for live npm suites (ticket 1654, plan answer #12):
# locate a mise-managed Node installation by the exact npm version it ships,
# never by a hardcoded Node->npm table that drifts when Node releases update npm.
#
# Usage (sourced):
#   source "${ROOT}/tests/lib/node-by-npm-version.sh"
#   node_dir="$(safe_test_find_node_by_npm_version 11.20.0)" || ...
#
# Under SAFE_TEST_STRICT=1, callers that expect a version to exist MUST treat a
# lookup miss as a failure rather than a silent SKIP (see safe_test_require_node_by_npm_version).

safe_test_mise_node_root() {
  if [[ -n "${HOME_MISE_ROOT:-}" ]]; then
    printf '%s' "${HOME_MISE_ROOT}"
    return 0
  fi
  local pw_home=""
  pw_home="$(getent passwd "$(id -u)" 2>/dev/null | cut -d: -f6)" || pw_home=""
  [[ -n "${pw_home}" ]] || return 1
  printf '%s/.local/share/mise/installs/node' "${pw_home}"
}

# Prints the directory of a concrete (non-symlink) Node installation whose
# bundled npm reports exactly $1. Optional $2 overrides the mise node root.
safe_test_find_node_by_npm_version() {
  local want="$1" root="${2:-}" d got
  [[ -n "${want}" ]] || return 1
  if [[ -z "${root}" ]]; then
    root="$(safe_test_mise_node_root)" || return 1
  fi
  [[ -d "${root}" ]] || return 1
  local -a dirs=()
  while IFS= read -r d; do
    [[ -n "${d}" ]] && dirs+=("${d}")
  done < <(LC_ALL=C find "${root}" -mindepth 1 -maxdepth 1 -type d ! -type l 2>/dev/null | LC_ALL=C sort)
  for d in ${dirs[@]+"${dirs[@]}"}; do
    [[ -x "${d}/bin/node" && -x "${d}/bin/npm" ]] || continue
    got="$(env -i PATH="${d}/bin:/usr/bin:/bin" "${d}/bin/npm" --version 2>/dev/null)" || got=""
    if [[ "${got}" == "${want}" ]]; then
      printf '%s' "${d}"
      return 0
    fi
  done
  return 1
}
