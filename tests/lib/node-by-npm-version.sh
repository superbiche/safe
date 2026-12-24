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
# lookup miss as a failure rather than a silent SKIP.
#
# Two kinds of version (ticket 2155). A measured version that lives in a Node installation nobody
# upgrades is named exactly (safe_test_find_node_by_npm_version). The newest npm of a machine is the
# one its owner upgrades in place (`npm install --global npm@<next>` under the newest Node): a suite
# that names it exactly turns red on the day of the upgrade, with nothing wrong in the tree. That
# slot is looked up (safe_test_newest_npm_of_major) and the caller prints which npm it ran.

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

# Prints "<npm version><TAB><directory>" for the newest npm of major $1 among the concrete
# (non-symlink) Node installations, compared as versions. Optional $2 overrides the mise node root.
# A prerelease is never chosen. Fails when no installation holds an npm of that major.
safe_test_newest_npm_of_major() {
  local major="$1" root="${2:-}" d got best="" best_dir=""
  [[ "${major}" =~ ^[0-9]+$ ]] || return 1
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
    [[ "${got}" =~ ^${major}\.[0-9]+\.[0-9]+$ ]] || continue
    if [[ -z "${best}" ]] || safe_test_npm_version_newer "${got}" "${best}"; then
      best="${got}"
      best_dir="${d}"
    fi
  done
  [[ -n "${best}" ]] || return 1
  printf '%s\t%s' "${best}" "${best_dir}"
}

# Prints "<npm version><TAB><directory>" of every npm of major $1, the newest first, for a suite that needs one with a behaviour and tries them in turn.
safe_test_npms_of_major() {
  local major="$1" root d got
  root="$(safe_test_mise_node_root)" && [[ -d "${root}" ]] || return 1
  while IFS= read -r d; do
    [[ -x "${d}/bin/node" && -x "${d}/bin/npm" ]] || continue
    got="$(env -i PATH="${d}/bin:/usr/bin:/bin" "${d}/bin/npm" --version 2>/dev/null)" || got=""
    [[ "${got}" =~ ^${major}\.[0-9]+\.[0-9]+$ ]] && printf '%s\t%s\n' "${got}" "${d}"
  done < <(LC_ALL=C find "${root}" -mindepth 1 -maxdepth 1 -type d ! -type l 2>/dev/null) | LC_ALL=C sort -t $'\t' -k1,1Vr
}

# True when version $1 (X.Y.Z) is strictly newer than version $2 (X.Y.Z).
safe_test_npm_version_newer() {
  local a="$1" b="$2" a1 a2 a3 b1 b2 b3
  [[ "${a}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "${b}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
  IFS=. read -r a1 a2 a3 <<<"${a}"
  IFS=. read -r b1 b2 b3 <<<"${b}"
  (( 10#${a1} != 10#${b1} )) && { (( 10#${a1} > 10#${b1} )); return $?; }
  (( 10#${a2} != 10#${b2} )) && { (( 10#${a2} > 10#${b2} )); return $?; }
  (( 10#${a3} > 10#${b3} ))
}
