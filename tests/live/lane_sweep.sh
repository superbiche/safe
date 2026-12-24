#!/usr/bin/env bash
# LIVE sweep (opt-in, network): the npm project lane on real dependency graphs of the public registry (ticket 2332).
#
# The hermetic suites use small graphs made by hand, and the other live suites use fixture packages. What only a real graph holds (the optional
# packages npm leaves out, aliases, bundled dependencies, peers that nest) is met here, through the gate itself, with the lane on.
#
#     SAFE_LIVE_NETWORK=1 bash tests/live/lane_sweep.sh                 every set, lockfiles only: no package is unpacked
#     SAFE_LIVE_NETWORK=1 bash tests/live/lane_sweep.sh vite cli        two sets
#     SAFE_LIVE_NETWORK=1 bash tests/live/lane_sweep.sh --full vite     the installation too: `npm ci`, then one more dependency on that tree
#     bash tests/live/lane_sweep.sh --plan                              the sets, no network
#
# SAFE_TEST_PORT=safe runs the compiled gate. --days <n>: the age of the pins (10). --npm <version>: that npm (the newest npm 12 of the machine).
#
# The sets are in tests/live/fixtures/lane-sweep.sets, names only. Each run pins a name to its highest stable version that is older than --days and not
# deprecated, and prints the pins, so that a failure can be run again.
#
# For each set, in a scratch project under a scratch home:
#   npm        real npm alone writes the lockfile, with the lane's own release-age window, and does the same for `add`. A set npm refuses itself (a peer
#              conflict) is said, and skipped.
#   resolve    `npm install --package-lock-only <pins>` through the gate, on a manifest with no lockfile
#   add        `npm install --package-lock-only ms@2.1.3` through the gate, on npm's lockfile, committed
#   ci, tree   with --full: `npm ci`, then `npm install ms@2.1.3`, through the gate, in a clone of that project
# npm's lockfile is what `add`, `ci` and `tree` start from, so that an advisory the set carries is one that was already there and hides none of them.
#
# How a step ends:
#   ok        it passed; `resolve` and `add` also wrote the lockfile npm wrote
#   ruled     refused by a rule about the packages (malice, an introduced advisory, the cooldown): the report document names the class, the line the artifact
#   evidence  a public service gave no answer: the step proves nothing, and the run does not count as a pass
#   FAIL      anything else: an admission refusal, a failed projection, a tree that does not verify, a lockfile npm would not have written
# Exit: 0 when every step is ok or ruled, 1 otherwise.
#
# No install-time script runs: every command carries --ignore-scripts. No Socket program is reachable, which is checked and not assumed.
# Excluded from tests/run-all.sh because it makes real network calls.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SETS="${ROOT}/tests/live/fixtures/lane-sweep.sets"
full=0 plan=0 days=10 want_npm="" selected=()
while (( $# )); do
  case "$1" in
    --full) full=1 ;;
    --plan) plan=1 ;;
    --days) shift; days="${1:-}" ;;
    --npm) shift; want_npm="${1:-}" ;;
    -h|--help) sed -n '2,/^set -uo/p' "$0" | sed '$d' | cut -c3-; exit 0 ;;
    -*) printf 'lane_sweep: unknown option %s\n' "$1" >&2; exit 2 ;;
    *) selected+=("$1") ;;
  esac
  shift
done
[[ "${days}" =~ ^[1-9][0-9]{0,3}$ ]] || { printf 'lane_sweep: --days takes a whole number of days\n' >&2; exit 2; }
(( ${#selected[@]} )) || mapfile -t selected < <(sed -n 's/^\([a-z][a-z0-9-]*\):.*/\1/p' "${SETS}")
names_of() { sed -n "s/^$1: *//p" "${SETS}" | tr -s ' ' '\n'; }
for set_name in "${selected[@]}"; do
  [[ "${set_name}" =~ ^[a-z][a-z0-9-]*$ && -n "$(names_of "${set_name}")" ]] || { printf 'lane_sweep: no set %s in %s\n' "${set_name}" "${SETS}" >&2; exit 2; }
done
if (( plan )); then
  for set_name in "${selected[@]}"; do printf '%s: %s\n' "${set_name}" "$(names_of "${set_name}" | paste -sd' ')"; done
  exit 0
fi
if [[ "${SAFE_LIVE_NETWORK:-}" != "1" ]]; then
  printf 'SKIP: lane_sweep makes real registry and advisory calls; set SAFE_LIVE_NETWORK=1 to run it\n'
  exit 0
fi

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "${ROOT}/tests/lib/test-isolation.sh"
safe_test_setup_isolation || exit 1
# shellcheck source=tests/lib/safe-core.sh
. "${ROOT}/tests/lib/safe-core.sh"
# shellcheck source=tests/lib/node-by-npm-version.sh
. "${ROOT}/tests/lib/node-by-npm-version.sh"
# shellcheck source=tests/lib/lane_no_socket.sh
. "${ROOT}/tests/lib/lane_no_socket.sh"
for tool in jq git curl timeout cmp; do
  command -v "${tool}" >/dev/null 2>&1 || { printf 'SKIP: %s is unavailable\n' "${tool}"; exit 0; }
done

if [[ -n "${want_npm}" ]]; then
  node="$(safe_test_find_node_by_npm_version "${want_npm}")" || { printf 'lane_sweep: npm %s is not on this machine\n' "${want_npm}" >&2; exit 2; }
else
  found="$(safe_test_newest_npm_of_major 12)" || { printf 'SKIP: no npm 12 on this machine\n'; exit 0; }
  want_npm="${found%%$'\t'*}" node="${found#*$'\t'}"
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/safe-live-sweep.XXXXXX")" || exit 1
safe_test_compose_exit_trap "rm -rf -- \"${WORK}\""
safe_core_test_prepare "${ROOT}" "${WORK}/safe-core" || { printf 'lane_sweep: safe-core cannot be built\n' >&2; exit 1; }
LAYOUT="${WORK}/layout" ROOTS="${WORK}/roots"
HOME_DIR="${ROOTS}/home"
safe_test_layout "${ROOT}" "${LAYOUT}" --roots-under "${ROOTS}" >/dev/null || { printf 'lane_sweep: the layout cannot be laid out\n' >&2; exit 1; }
mkdir -p "${ROOTS}/config/run" "${WORK}/bin" "${WORK}/packuments" "${WORK}/tmp"
printf '{"install":{"project_lane":true}}\n' > "${ROOTS}/config/run/config.json"
ln -s "${node}/bin/node" "${WORK}/bin/node"
ln -s "${node}/lib/node_modules/npm/bin/npm-cli.js" "${WORK}/bin/npm"
RUN_PATH="${WORK}/bin:/usr/bin:/bin"
no_socket() { lane_no_socket_check "${RUN_PATH}" "${HOME_DIR}" "${ROOT}/bin/safe-audit"; }
no_socket || { printf 'lane_sweep: a Socket program is reachable; nothing was run\n' >&2; exit 2; }
# the argument the lane gives its projection for this npm's remote sources
. "${ROOT}/tests/lib/lane-npm-args.sh"
mapfile -t remote < <(lane_args_for "${node}" install --package-lock-only)
WINDOW=3   # install.cooldown_days when nothing configures it
quiet=(--ignore-scripts --no-audit --no-fund)
clean() { env -i HOME="${HOME_DIR}" PATH="${RUN_PATH}" LANG=C.UTF-8 TMPDIR="${WORK}/tmp" GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null "$@" </dev/null; }

# --- pins ---------------------------------------------------------------------------------------------------------------------------------------
pin_of() { # <name>: name@version on stdout
  local name="$1" file="${WORK}/packuments/${1//\//%2f}"
  [[ -s "${file}" ]] || env -u CURL_HOME curl -q --proto '=https' --connect-timeout 10 --max-time 90 --retry 2 -A safe-live-check -fsS \
    -o "${file}" "https://registry.npmjs.org/${1/\//%2f}" || return 1
  jq -er --arg name "${name}" --argjson days "${days}" '
    (now - $days * 86400) as $limit | .time as $time
    | [.versions | to_entries[] | select(.key | test("^[0-9]+\\.[0-9]+\\.[0-9]+$")) | select((.value.deprecated // "") | . == "" or . == false)
       | select(($time[.key] // "") != "" and ($time[.key] | sub("\\.[0-9]+Z$"; "Z") | fromdate) < $limit) | .key]
    | if length == 0 then empty else max_by(split(".") | map(tonumber)) end | "\($name)@\(.)"' "${file}"
}

# --- one step -----------------------------------------------------------------------------------------------------------------------------------
bad=0 rows=()
row() { rows+=("| $1 | $2 | $3 | $4 |"); printf '%s: %s: %s: %s\n' "$1" "$2" "$3" "$4"; case "$3" in FAIL|evidence) bad=$((bad + 1)) ;; esac; }
entries() { jq '[.packages | keys[] | select(. != "")] | length' "$1"; }
# through <set> <step> <directory> <npm arguments…>: one command through the gate, classed. Returns 0 when it passed.
through() {
  local name="$1" step="$2" dir="$3" rc=0 err="${WORK}/$1-$2.err" doc last class=""
  shift 3
  rm -rf -- "${ROOTS}/data/project-lane/reports"
  SECONDS=0
  ( cd "${dir}" && clean timeout --kill-after=30 1800 "${LAYOUT}/safe" gate npm -- "$@" "${quiet[@]}" ) > "${WORK}/$name-$step.out" 2> "${err}" || rc=$?
  last="$(grep -v '^[[:space:]]*$' "${err}" | tail -n 1 | tr '|' '/' | cut -c1-600)"
  doc="$(find "${ROOTS}/data/project-lane/reports" -name '*.json' -print -quit 2>/dev/null)"
  if (( rc == 0 )); then
    grep -q '^safe: project lane: evidence: ' "${err}" || { row "${name}" "${step}" FAIL "the command passed and the lane did not judge it: ${last}"; return 1; }
    row "${name}" "${step}" ok "$(entries "${dir}/package-lock.json") entries, ${SECONDS} s"
    return 0
  fi
  [[ -z "${doc}" ]] || class="$(jq -r 'if .end == "refused" then .decision.outcome.class else "" end' "${doc}")"
  case "${class}" in
    malice|blocking_advisory|adverse_advisory|wait) row "${name}" "${step}" ruled "${class}: ${last}" ;;
    missing_evidence|socket_root) row "${name}" "${step}" evidence "exit ${rc}: ${last}" ;;
    *) row "${name}" "${step}" FAIL "exit ${rc}: ${last}"
       grep -vE '^safe: project lane: (advisories|evidence|cooldown|socket|baseline|project scan)' "${err}" | tail -n 25 | cut -c1-300 | sed 's/^/    /' ;;
  esac
  return 1
}
# alone <directory> <npm arguments…>: real npm by itself, the lockfile only, with what the lane's projection gives it
alone() {
  local dir="$1"
  shift
  ( cd "${dir}" && clean timeout --kill-after=30 900 "${WORK}/bin/npm" install --package-lock-only "${quiet[@]}" "--min-release-age=${WINDOW}" ${remote[@]+"${remote[@]}"} "$@" ) > "${dir}.out" 2>&1
}
# same_as_npm <set> <step> <directory of npm alone> <directory of the lane>
same_as_npm() {
  cmp -s "$3/package-lock.json" "$4/package-lock.json" && cmp -s "$3/package.json" "$4/package.json" \
    || row "$1" "$2" FAIL "the lane's lockfile is not npm's: $(diff <(jq -S . "$3/package-lock.json") <(jq -S . "$4/package-lock.json") | sed -n 2,4p | paste -sd' ' | cut -c1-300)"
}
commit() { git -C "$1" add -A && git -C "$1" -c user.name=t -c user.email=t@example.invalid commit -q -m "$2"; }
project() { mkdir -p "$1" && printf '{"name":"sweep","version":"1.0.0","private":true}\n' > "$1/package.json" && printf 'node_modules\n' > "$1/.gitignore" && git -C "$1" init -q -b main && commit "$1" base; }

sweep() { # <set>
  local name="$1" pin pins=() dir="${WORK}/$1" n
  while IFS= read -r n; do
    pin="$(pin_of "${n}")" || { row "${name}" pins evidence "the registry's document of ${n} could not be read, or no version of it is older than ${days} days"; return; }
    pins+=("${pin}")
  done < <(names_of "${name}")
  printf '# %s: %s\n' "${name}" "${pins[*]}"
  project "${dir}-npm" && project "${dir}-lane" || { row "${name}" project FAIL "the scratch project cannot be written"; return; }
  if ! alone "${dir}-npm" "${pins[@]}"; then
    row "${name}" npm skipped "npm alone refuses the set: $(grep -m1 -E '^npm error code' "${dir}-npm.out" || tail -n 1 "${dir}-npm.out" | cut -c1-200)"
    return
  fi
  row "${name}" npm ok "$(entries "${dir}-npm/package-lock.json") entries"
  if through "${name}" resolve "${dir}-lane" install --package-lock-only "${pins[@]}"; then same_as_npm "${name}" resolve "${dir}-npm" "${dir}-lane"; fi
  commit "${dir}-npm" lock || { row "${name}" project FAIL "npm's lockfile cannot be committed"; return; }
  if (( full )); then
    git clone -q "${dir}-npm" "${dir}-clone" || { row "${name}" project FAIL "the project cannot be cloned"; return; }
    if through "${name}" ci "${dir}-clone" ci; then through "${name}" tree "${dir}-clone" install ms@2.1.3; fi
    rm -rf -- "${dir}-clone"
  fi
  cp -R -- "${dir}-npm" "${dir}-alone"
  alone "${dir}-alone" ms@2.1.3 || { row "${name}" add FAIL "npm alone does not add ms@2.1.3: $(tail -n 1 "${dir}-alone.out" | cut -c1-200)"; return; }
  if through "${name}" add "${dir}-npm" install --package-lock-only ms@2.1.3; then same_as_npm "${name}" add "${dir}-alone" "${dir}-npm"; fi
}

printf '# npm %s, pins older than %s days, %s\n' "${want_npm}" "${days}" "$( (( full )) && printf 'with the installation' || printf 'lockfiles only')"
for set_name in "${selected[@]}"; do sweep "${set_name}"; done
no_socket || { row all premise FAIL "a Socket program became reachable during the run"; }
printf '\n| set | step | result | what |\n|---|---|---|---|\n'
printf '%s\n' "${rows[@]}"
printf '\n%d step(s), %d to look at\n' "${#rows[@]}" "${bad}"
(( bad == 0 ))
