#!/usr/bin/env bash
# LIVE measurement (opt-in, network) — ticket 1641: what the npm project lane costs against today's gate, with the gate's time and npm's time kept apart.
#
# For each fixture (tests/live/fixtures/lane-timings/{small,medium,large}.roots, one exact `name@version` per line), through the checkout's gate, with the
# project lane ON and OFF (the switch is written explicitly in both states: `{"install":{"project_lane":true}}` / `false`), in a scratch project that is a git work tree:
#
#   1. `npm install --ignore-scripts <roots>` on a manifest with no lockfile (a full resolution), COLD (npm's cache holds nothing) and WARM (a second fresh
#      project, the cache as the first run left it);
#   2. `npm ci --ignore-scripts` on the lockfile the cold run produced, committed, in a fresh clone (warm);
#   3. `npm install --ignore-scripts ms@2.1.3` in that clone, after the ci: the common case, one dependency added to a project that has a lockfile and a tree
#      (warm). When the committed lockfile already holds a top-level ms@2.1.3 the script takes is-number@7.0.0 and says so in the row.
#
# What is measured, for each run: the wall clock of the whole gated command; NPM'S TIME, the sum of the wall clock of every npm process the gate started for
# it, and how many there were; THE GATE'S TIME, the difference; the exit status; the number of lockfile entries.
#
# How npm's time is taken (from outside npm): the Node that runs npm is a recording launcher (a bash script, builtins only, written below). The directory of
# the scenario's PATH is `rnode/bin`: `node` is the launcher, `npm` is a link to the real npm-cli.js (the form (b) the lane follows, as scenario R of
# tests/live/project_lane_binding.sh lays it out: the lane runs `<node beside the link> <npm-cli.js>`, and today's gate runs the link, whose `#!/usr/bin/env node`
# reaches the same launcher on that PATH). A call whose first argument is npm's CLI file (or the link) is npm: the launcher takes the time from
# $EPOCHREALTIME (a builtin: no process), runs the real Node on the same arguments, takes the time again, appends ONE line (start end exit lockfile-only verb) to
# a log and exits with the real status. Every other call (a probe of the Node itself) is exec'd unrecorded. It changes no argument, no environment and no stdin;
# what it adds is one bash start-up (and the exec of the real node) per call, which the script MEASURES at the start (the same `npm --version` direct and through
# the launcher, N times) and prints under the table, so the cost is a number in the output, not a claim.
#
# Where the lane reads npm from: `safe_gate_lane_resolve_npm` (lib/gate-lib.sh) takes the first non-wrapper `npm` of the PATH; a link to npm-cli.js with an
# executable `node` beside it is run as `node npm-cli.js` (the form (b)); a version manager's marked shim is asked `mise which npm` instead (scenarios A and B of the
# binding suite). This script uses the form (b), the one scenario R already runs the REAL auditor through, so both gates reach the same recording Node.
#
# Isolation, as scenario R: an environment built from nothing (`env -i`), a PATH of the Node/npm directory above and a directory linking /usr/bin and /bin without any
# `socket`, stdin closed, one home per (fixture, lane state) so that the first run of a block finds NO npm cache and no store of safe's own, and the
# premise "no Socket program is reachable" checked before and after each block (tests/lib/lane_no_socket.sh). THE MACHINE'S OWN `socket` TOOL IS NEVER RUN.
# The advisory reading is the real one (OSV, over the network); Socket is not set up in the home. The npm cache of a block is under its home: `<home>/.npm`
# with the lane off (npm's default under that HOME), and the lane's own cache under safe's data root with the lane on
# (`<home>/.local/share/safe/project-lane/npm-cache`); the script asserts that both hold nothing before a cold run and that the block's one exists after it.
# Today's gate scans the project with the machine's scanners (osv-scanner, syft, grype): the layout names the machine's real programs, found through the
# version manager as npm is, in a probe directory of its own; they run under the block's scratch home. Without them a lane-off run is a refusal, not a time.
#
# NO INSTALL-TIME SCRIPT MAY RUN. Every command carries --ignore-scripts, and every project's own package.json defines preinstall/postinstall/prepare scripts that
# append a line to a marker file under the scratch (the marker path is shell-quoted with jq's @sh when each command is built, and the script refuses to start when the
# scratch path holds a character outside [A-Za-z0-9._/-]): a script that ran (npm would run the root project's own on `install` and `ci` when scripts are not ignored)
# leaves a line, the script stops at once and says so. WHAT THE CANARY SEES: the root project's own scripts. IT DOES NOT SEE a dependency's script: what keeps one from
# running is --ignore-scripts on the command and the gate (the loopback suite tests/live/project_lane_no_scripts.sh holds that scripts do run when they are on, and that the lane runs none).
#
# npm's own requests: every npm command carries --no-audit and --no-fund on BOTH sides, so that npm posts no audit request (the lane accepts both as command forms:
# lib/gate-lib.sh, the lane's option loop; it already passes both to every npm it runs). The rows of the table are therefore comparable, and today's gate is
# measured with npm's audit off, not as an operator who did not pass the flag would see it.
#
# The script's own requests are the registry check (https://registry.npmjs.org/express) and nothing else: curl is started with -q (no curl configuration is read; CURL_HOME is
# unset), --proto =https, no redirect followed, no netrc, a generic client name, --connect-timeout and --max-time. The environment's proxy variables are honoured, as curl does.
#
# What it touches outside its scratch: TOOL DISCOVERY reads the version manager's state (`mise which npm|node`) and nothing else of the operator's; the three mise
# directories (config, data, cache) must EXIST before it starts (the shared isolation helper, in its keep-tools mode, would create a missing one under the operator's
# home: the script checks first, and stops with one line instead; --plan and the SKIP path create nothing and source nothing that does); the Go build of the
# checkout's safe-core uses the machine's own Go caches, as every suite of this repository does, with GOTOOLCHAIN=local (nothing is fetched: a resident toolchain
# that is too old stops the script with one line). Everything else (HOME, the npm cache, safe's roots, the layout) is under the scratch.
#
# Bounds: LANE_TIMINGS_RUN_TIMEOUT is a positive integer of at most 3600 (anything else stops the script before it starts); every gated command runs under
# `timeout --kill-after=30`; every other step that can hang (`mise which`, the version probes, the calibration, the Go build, each curl) has a deadline of its own.
#
# Output: one Markdown table, one line per fixture on what each gate judged, the versions and the date; the same is written to a file under the scratch (kept
# with SAFE_LIVE_KEEP=1, removed with the scratch otherwise) and its path printed. A run that fails is a row with its exit status and the last line of its stderr;
# the script goes on; it exits non-zero at the end if any run failed, never retries.
#
# Run it explicitly, the small fixture first:
#     SAFE_LIVE_NETWORK=1 bash tests/live/lane_timings.sh small
#     SAFE_LIVE_NETWORK=1 bash tests/live/lane_timings.sh            # all three
#     bash tests/live/lane_timings.sh --plan [small|medium|large]     # the runs it would make, none started, no network
# Variables: SAFE_LIVE_NETWORK=1 (required), SAFE_LIVE_KEEP=1 (keep the scratch), SAFE_LIVE_NPM (a real npm when none is found on PATH),
# LANE_TIMINGS_RUN_TIMEOUT (seconds per gated command, an integer from 1 to 3600, default 1800).
# Excluded from tests/run-all.sh because it makes real network calls.
set -uo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state (set up below, after --plan and the SKIP path: sourcing the helper only defines functions).
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
FIXTURES_DIR="${ROOT}/tests/live/fixtures/lane-timings"
ADD_ROOT="ms@2.1.3"
ADD_ROOT_FALLBACK="is-number@7.0.0"
RUN_TIMEOUT="${LANE_TIMINGS_RUN_TIMEOUT:-1800}"
if [[ ! "${RUN_TIMEOUT}" =~ ^[1-9][0-9]{0,3}$ ]] || (( RUN_TIMEOUT > 3600 )); then
  printf 'lane_timings: LANE_TIMINGS_RUN_TIMEOUT must be a positive integer of at most 3600 (got "%s")\n' "${RUN_TIMEOUT}" >&2
  exit 2
fi
bounded() { # <seconds> <command...>: a deadline, then a kill
  local seconds="$1"
  shift
  timeout --kill-after=5 "${seconds}" "$@"
}
# every direct curl of this script: no curl configuration, https only, no redirect, no netrc, a generic name, finite times
safe_curl() {
  env -u CURL_HOME curl -q --proto '=https' --connect-timeout 10 --max-time 15 -A 'safe-live-check' "$@"
}

plan_only=0
selected=()
while (( $# )); do
  case "$1" in
    --plan) plan_only=1 ;;
    --fixture) shift; selected+=("${1:-}") ;;
    small|medium|large) selected+=("$1") ;;
    all) ;;
    -h|--help) sed -n '2,/^set -uo/p' "$0" | sed '$d' | cut -c3-; exit 0 ;;
    *) printf 'lane_timings: unknown argument %s (small, medium, large, --fixture <name>, --plan)\n' "$1" >&2; exit 2 ;;
  esac
  shift
done
(( ${#selected[@]} )) || selected=(small medium large)
for f in "${selected[@]}"; do
  [[ -f "${FIXTURES_DIR}/${f}.roots" ]] || { printf 'lane_timings: no fixture %s (%s)\n' "${f}" "${FIXTURES_DIR}/${f}.roots" >&2; exit 2; }
done

read_roots() { grep -v '^[[:space:]]*\(#\|$\)' "${FIXTURES_DIR}/$1.roots"; }

if (( plan_only )); then
  printf 'plan: %s fixture(s); for each, a fresh home per lane state (cold = npm cache and safe stores empty)\n' "${#selected[@]}"
  printf '| fixture | roots | lane | step | command (through `safe gate`) | cache |\n|---|---|---|---|---|---|\n'
  for f in "${selected[@]}"; do
    n="$(read_roots "${f}" | wc -l)"
    for lane in off on; do
      printf '| %s | %s | %s | 1 | npm install --ignore-scripts --no-audit --no-fund <%s roots>, no lockfile | cold |\n' "${f}" "${n}" "${lane}" "${n}"
      printf '| %s | %s | %s | 2 | npm install --ignore-scripts --no-audit --no-fund <%s roots>, no lockfile, a second fresh project | warm |\n' "${f}" "${n}" "${lane}" "${n}"
      printf '| %s | %s | %s | 3 | npm ci --ignore-scripts --no-audit --no-fund, fresh clone of step 1 with its lockfile committed | warm |\n' "${f}" "${n}" "${lane}"
      printf '| %s | %s | %s | 4 | npm install --ignore-scripts --no-audit --no-fund %s (or %s), in the clone of step 3 | warm |\n' "${f}" "${n}" "${lane}" "${ADD_ROOT}" "${ADD_ROOT_FALLBACK}"
    done
  done
  printf 'runs: %s (none started)\n' "$(( ${#selected[@]} * 8 ))"
  exit 0
fi

if [[ "${SAFE_LIVE_NETWORK:-}" != "1" ]]; then
  printf 'SKIP: lane_timings makes real registry and advisory calls; set SAFE_LIVE_NETWORK=1 to run it\n'
  exit 0
fi
for tool in jq git curl flock timeout; do
  command -v "${tool}" >/dev/null 2>&1 || { printf 'SKIP: %s is unavailable\n' "${tool}"; exit 0; }
done
if (( BASH_VERSINFO[0] < 5 )); then printf 'SKIP: bash 5 is needed ($EPOCHREALTIME)\n'; exit 0; fi

# nothing is created before these checks. The scratch path must be one the canary's marker can be written to whatever the shell: no character outside [A-Za-z0-9._/-]
scratch_parent="${TMPDIR:-/tmp}"
if [[ ! "${scratch_parent}" =~ ^[A-Za-z0-9._/-]+$ ]]; then
  printf 'lane_timings: TMPDIR (%s) holds a character outside [A-Za-z0-9._/-]: set TMPDIR to a plain path; not run\n' "${scratch_parent}" >&2
  exit 2
fi
# the isolation helper, in keep-tools mode, mkdir -p's the version manager's three directories (MISE_CONFIG_DIR, MISE_DATA_DIR, MISE_CACHE_DIR, or their defaults under the
# passwd home): it creates nothing when they exist. Say so BEFORE it runs, and run it only when it has nothing to create.
tool_home="$(safe_test_real_home)"
tool_home="${tool_home:-${HOME:-}}"
for mise_dir in "${SAFE_TEST_ORIGINAL_MISE_CONFIG_DIR:-${MISE_CONFIG_DIR:-${tool_home}/.config/mise}}" \
    "${SAFE_TEST_ORIGINAL_MISE_DATA_DIR:-${MISE_DATA_DIR:-${tool_home}/.local/share/mise}}" \
    "${SAFE_TEST_ORIGINAL_MISE_CACHE_DIR:-${MISE_CACHE_DIR:-${tool_home}/.cache/mise}}"; do
  if [[ -z "${mise_dir}" || ! -d "${mise_dir}" ]]; then
    printf 'lane_timings: this machine has no %s: the isolation helper would create it under the operator'"'"'s home; not run (create it yourself if you accept that)\n' "${mise_dir:-version manager directory}" >&2
    exit 2
  fi
done
export SAFE_TEST_ISOLATION_KEEP_TOOLS=1
safe_test_setup_isolation || exit 1

# The genuine node and npm, found the way the gate finds them (as tests/live/project_lane_binding.sh): a real npm on PATH, or the real version manager's answer
# (`mise which`) behind a shim, or SAFE_LIVE_NPM.
real_npm_bin=""
real_node_bin=""
real_mise_bin=""
while IFS= read -r candidate; do
  [[ -x "${candidate}" ]] || continue
  head=$(LC_ALL=C head -n 2 -- "${candidate}" 2>/dev/null)
  if grep -q '^# safe-gate-wrapper' <<<"${head}"; then
    if grep -q 'tool=mise' <<<"${head}" && [[ -z "${real_npm_bin}" ]]; then
      while IFS= read -r m; do
        [[ -x "${m}" ]] || continue
        LC_ALL=C head -n 2 -- "${m}" 2>/dev/null | grep -q '^# safe-gate-wrapper' && continue
        real_npm_bin="$(bounded 20 "${m}" which npm 2>/dev/null)" && real_node_bin="$(bounded 20 "${m}" which node 2>/dev/null)" && { real_mise_bin="${m}"; break; }
        real_npm_bin=""
      done < <(type -a -p mise 2>/dev/null)
    fi
    [[ -n "${real_npm_bin}" ]] && break
    continue
  fi
  real_npm_bin="${candidate}"
  break
done < <(type -a -p npm 2>/dev/null)
if [[ -z "${real_npm_bin}" && -n "${SAFE_LIVE_NPM:-}" && -x "${SAFE_LIVE_NPM}" ]]; then
  real_npm_bin="${SAFE_LIVE_NPM}"
fi
[[ -n "${real_node_bin}" ]] || real_node_bin="$(dirname -- "${real_npm_bin}")/node"
if [[ -z "${real_npm_bin}" || ! -x "${real_node_bin}" ]]; then
  printf 'SKIP: no real npm and node available (set SAFE_LIVE_NPM to name an npm)\n'
  exit 0
fi
npm_dir="$(cd -- "$(dirname -- "${real_npm_bin}")/../lib/node_modules/npm" 2>/dev/null && pwd -P)" \
  || npm_dir="$(cd -- "$(dirname -- "$(realpath -- "${real_npm_bin}")")/.." && pwd -P)"
npm_cli="${npm_dir}/bin/npm-cli.js"
[[ -f "${npm_cli}" ]] || { printf 'SKIP: npm-cli.js not found for %s\n' "${real_npm_bin}"; exit 0; }
if ! safe_curl -fsS -o /dev/null https://registry.npmjs.org/express; then
  printf 'SKIP: the npm registry is not reachable\n'
  exit 0
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/safe-live-timings.XXXXXX")" || exit 1
# The scratch's own end, composed with the isolation's (safe_test_compose_exit_trap: the isolation's cleanup always runs after it and checks that no
# development roots directory appeared). SAFE_LIVE_KEEP=1 keeps the scratch, which lives under the isolation's root: the root is then taken out of
# that cleanup's hands, and nothing else of it is skipped.
lane_timings_exit() {
  if [[ "${SAFE_LIVE_KEEP:-}" == "1" ]]; then
    printf '# SAFE_LIVE_KEEP=1: the scratch is kept: %s\n' "${WORK}" >&2
    SAFE_TEST_ROOT=""
    return 0
  fi
  rm -rf -- "${WORK}"
}
safe_test_compose_exit_trap lane_timings_exit
mkdir -p "${WORK}/runs" "${WORK}/rbin" "${WORK}/rnode/bin" "${WORK}/probe"
# Today's gate scans the project with the machine's scanners, and safe never takes a scanner from the caller's PATH: it reads its tool cache, then its probe
# directories, which in a layout with a scratch home hold nothing. So the layout gets a probe directory of its own that names the machine's real programs,
# found through the version manager as npm is. Without it every lane-off run ends in "repo-audit failed" (seen on the first live run), which is a refusal
# for a missing scanner and not today's gate. The layout runs them under the block's scratch home, as it runs every scanner. No Socket program goes there.
SCANNERS_FOUND=()
for scanner in osv-scanner syft grype; do
  scanner_path=""
  if [[ -n "${real_mise_bin}" ]]; then scanner_path="$(bounded 20 "${real_mise_bin}" which "${scanner}" 2>/dev/null)" || scanner_path=""; fi
  [[ -n "${scanner_path}" && -x "${scanner_path}" ]] || continue
  ln -s -- "${scanner_path}" "${WORK}/probe/${scanner}" && SCANNERS_FOUND+=("${scanner}")
done
# A scanner's vulnerability database is a machine's, not a project's: a machine that installs has one, refreshed now and then. In a fresh home every first scan
# would download it (grype's is several gigabytes and took about a minute on the first live run, in BOTH lane states), and "cold" would measure that download
# instead of npm's cache and safe's stores. So it is downloaded ONCE, here, under a scratch home of its own, timed and reported apart; each block's home then
# gets it by hard links before its cold run. This is the machine's own grype, run by this script with a scratch HOME and nothing of the operator's.
SCANNER_HOME="${WORK}/scanner-home"
SCANNER_DB_NOTE="no grype among the scanners: no database to prepare"
mkdir -p "${SCANNER_HOME}"
if [[ -e "${WORK}/probe/grype" ]]; then
  db_t0="${EPOCHREALTIME//[.,]/}"
  if bounded 1200 env -i HOME="${SCANNER_HOME}" PATH=/usr/bin:/bin LANG=C.UTF-8 LC_ALL=C "${WORK}/probe/grype" db update >"${WORK}/grype-db.out" 2>&1 </dev/null \
      && [[ -d "${SCANNER_HOME}/.cache/grype" ]]; then
    db_t1="${EPOCHREALTIME//[.,]/}"
    SCANNER_DB_NOTE="grype's database downloaded once in $(awk -v us="$(( db_t1 - db_t0 ))" 'BEGIN{printf "%.0f", us/1000000}') s ($(du -sh "${SCANNER_HOME}/.cache/grype" 2>/dev/null | cut -f1)), outside every row: a machine pays it at each refresh of the database, not at each install"
  else
    SCANNER_DB_NOTE="grype's database could NOT be prepared (see grype-db.out in the scratch): each block's first scan downloads it, and the cold rows include that"
    rm -rf -- "${SCANNER_HOME}/.cache/grype"
  fi
  printf '# %s\n' "${SCANNER_DB_NOTE}" >&2
fi
# shellcheck source=tests/lib/safe-core.sh
. "${ROOT}/tests/lib/safe-core.sh"
# shellcheck source=tests/lib/lane_no_socket.sh
. "${ROOT}/tests/lib/lane_no_socket.sh"
# the Go build of the checkout's safe-core: the resident toolchain only (GOTOOLCHAIN=local: nothing is fetched), under a deadline, with the machine's own Go caches
if ! GO_BIN="$(real_tool go)"; then
  printf 'SKIP: Go is unavailable; safe-core cannot be built\n'
  exit 0
fi
if ! ( cd "${ROOT}" && GOTOOLCHAIN=local bounded 900 "${GO_BIN}" build -trimpath -ldflags "-X main.version=$(tr -d '[:space:]' < VERSION)" \
    -o "${WORK}/safe-core" ./cmd/safe-core ) 2>"${WORK}/go-build.err"; then
  printf 'lane_timings: the resident Go toolchain cannot build this checkout (GOTOOLCHAIN=local, nothing is fetched): %s\n' "$(grep -v '^[[:space:]]*$' "${WORK}/go-build.err" | tail -n 1 | cut -c1-200)" >&2
  exit 1
fi
SAFE_TEST_CORE="${WORK}/safe-core"
export SAFE_TEST_CORE
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null

# --- the recording launcher: the Node of the scenario's PATH ---------------------------------------------------------------------------------
CALL_LOG="${WORK}/npm-calls.log"
NPM_LINK="${WORK}/rnode/bin/npm"
cat > "${WORK}/rnode/bin/node" <<'LAUNCHER'
#!/bin/bash
# the recording launcher: builtins and absolute paths only
NODE=@@NODE@@
LOG=@@LOG@@
case "${1:-}" in
  */npm-cli.js|@@LINK@@) ;;
  *) exec "${NODE}" "$@" ;;
esac
start="${EPOCHREALTIME//[.,]/}"
"${NODE}" "$@"
rc=$?
end="${EPOCHREALTIME//[.,]/}"
lockonly=0
verb=-
for a in "${@:2}"; do
  [[ "${a}" == --package-lock-only ]] && lockonly=1
  [[ "${verb}" == - && "${a}" != -* ]] && verb="${a}"
done
printf '%s %s %s %s %s\n' "${start}" "${end}" "${rc}" "${lockonly}" "${verb}" >> "${LOG}"
exit "${rc}"
LAUNCHER
sed -i -e "s|@@NODE@@|${real_node_bin}|" -e "s|@@LOG@@|${CALL_LOG}|" -e "s|@@LINK@@|${NPM_LINK}|" "${WORK}/rnode/bin/node"
chmod +x "${WORK}/rnode/bin/node"
ln -s "${npm_cli}" "${NPM_LINK}"
for r_dir in /usr/bin /bin; do
  [[ -d "${r_dir}" ]] || continue
  for r_tool in "${r_dir}"/*; do
    [[ -f "${r_tool}" && -x "${r_tool}" && "${r_tool##*/}" != socket ]] || continue
    [[ -e "${WORK}/rbin/${r_tool##*/}" ]] || ln -s "${r_tool}" "${WORK}/rbin/${r_tool##*/}"
  done
done
R_PATH="${WORK}/rnode/bin:${WORK}/rbin"

# the cost of the launcher, measured: the same `npm --version` N times direct and through it (no network, no project)
calibrate() {
  local n=10 i t0 t1 direct wrapped lines cal_home="${WORK}/calibration-home"
  mkdir -p "${cal_home}"
  : > "${CALL_LOG}"
  t0="${EPOCHREALTIME//[.,]/}"
  for (( i = 0; i < n; i++ )); do bounded 60 env -i HOME="${cal_home}" PATH="${R_PATH}" LANG=C LC_ALL=C "${real_node_bin}" "${npm_cli}" --version >/dev/null 2>&1; done
  t1="${EPOCHREALTIME//[.,]/}"; direct=$(( t1 - t0 ))
  t0="${EPOCHREALTIME//[.,]/}"
  for (( i = 0; i < n; i++ )); do bounded 60 env -i HOME="${cal_home}" PATH="${R_PATH}" LANG=C LC_ALL=C "${WORK}/rnode/bin/node" "${npm_cli}" --version >/dev/null 2>&1; done
  t1="${EPOCHREALTIME//[.,]/}"; wrapped=$(( t1 - t0 ))
  lines="$(wc -l < "${CALL_LOG}")"
  : > "${CALL_LOG}"
  (( lines == n )) || { printf 'lane_timings: the recording launcher logged %s lines for %s npm calls: the harness is broken, nothing was measured\n' "${lines}" "${n}" >&2; return 1; }
  # microseconds per call, as milliseconds with two decimals
  LAUNCHER_OVERHEAD_MS="$(awk -v a="${wrapped}" -v b="${direct}" -v n="${n}" 'BEGIN{printf "%.2f", (a-b)/n/1000}')"
  NPM_VERSION_MS="$(awk -v b="${direct}" -v n="${n}" 'BEGIN{printf "%.0f", b/n/1000}')"
}
calibrate || exit 1
NPM_VERSION="$(bounded 60 "${real_node_bin}" "${npm_cli}" --version 2>/dev/null || printf '?')"
NODE_VERSION="$(bounded 30 "${real_node_bin}" --version 2>/dev/null || printf '?')"
printf '# npm %s (%s), node %s (%s); launcher overhead %s ms per npm call (an `npm --version` costs %s ms, the deadline wrapper of the probe included)\n' \
  "${NPM_VERSION}" "${npm_cli}" "${NODE_VERSION}" "${real_node_bin}" "${LAUNCHER_OVERHEAD_MS}" "${NPM_VERSION_MS}"

# --- the layout of one block (a fixture, a lane state): programs from a layout with scratch roots, a home of its own ---------------------------------
H="" ; L="" ; NPM_CACHE="" ; MARKS="${WORK}/script-markers.log"
: > "${MARKS}"
setup_block() { # <name> <true|false>
  local name="$1" lane="$2"
  H="${WORK}/${name}-home"; L="${WORK}/${name}-bin"
  mkdir -p "${H}/.config/safe/run" "${H}/tmp"
  safe_test_layout "${ROOT}" "${L}" --probe-dir "${WORK}/probe" --root "home=${H}" --root "config=${H}/.config/safe" --root "data=${H}/.local/share/safe" --root "cache=${H}/.cache/safe" \
    --root "completions=${H}/.local/share/zsh/site-functions" >/dev/null || { printf 'lane_timings: the layout of %s cannot be laid out\n' "${name}" >&2; return 1; }
  printf '{"install":{"project_lane":%s}}\n' "${lane}" > "${H}/.config/safe/run/config.json"
  # the machine's scanner database, as a machine that installs has it (see where it is downloaded)
  if [[ -d "${SCANNER_HOME}/.cache/grype" ]]; then
    if ! { mkdir -p "${H}/.cache" && cp -al -- "${SCANNER_HOME}/.cache/grype" "${H}/.cache/grype"; }; then
      printf 'lane_timings: the scanner database cannot be given to %s\n' "${name}" >&2
      return 1
    fi
  fi
  lane_no_socket_check "${R_PATH}" "${H}" "${L}/safe-audit" || { printf 'lane_timings: a Socket program is reachable before %s (the premise does not hold)\n' "${name}" >&2; return 1; }
  # cold means cold: the npm cache of the block is under its home, and holds nothing. Today's gate leaves npm its default cache; the lane gives npm one
  # of its own under safe's data root (seen on the first live run).
  if [[ "${lane}" == true ]]; then NPM_CACHE="${H}/.local/share/safe/project-lane/npm-cache"; else NPM_CACHE="${H}/.npm"; fi
  local cache_dir
  for cache_dir in "${H}/.npm" "${H}/.local/share/safe/project-lane/npm-cache"; do
    if [[ -e "${cache_dir}" ]] && [[ -n "$(find "${cache_dir}" -mindepth 1 -print -quit 2>/dev/null)" ]]; then
      printf 'lane_timings: the npm cache %s is not empty before the cold run\n' "${cache_dir}" >&2
      return 1
    fi
  done
}

# --- projects --------------------------------------------------------------------------------------------------------------------------------
# a fresh project that is a git work tree: a manifest with no lockfile, and install-time scripts of its own that would leave a mark if npm ran them
new_project() { # <dir>
  mkdir -p "$1"
  ( cd "$1" || exit 1
    jq -n --arg m "${MARKS}" '($m | @sh) as $q | {name:"lane-timings",version:"1.0.0",private:true,
      scripts:{preinstall:("printf \"preinstall\\n\" >> " + $q), postinstall:("printf \"postinstall\\n\" >> " + $q), prepare:("printf \"prepare\\n\" >> " + $q)}}' > package.json
    printf 'node_modules\n' > .gitignore
    git init -q -b main && git add package.json .gitignore && git -c user.name=lane -c user.email=lane@example.invalid commit -q -m base ) || return 1
}
lock_entries() { # <dir>
  [[ -f "$1/package-lock.json" ]] && jq '[.packages | keys[] | select(test("node_modules/"))] | length' "$1/package-lock.json" 2>/dev/null || printf -- '-'
}

# --- one measured run ---------------------------------------------------------------------------------------------------------------------------
ROWS=()
FAILED=0
fmt_s() { awk -v us="$1" 'BEGIN{printf "%.2f", us/1000000}'; }
# run_one <fixture> <lane on|off> <step label> <cache label> <project dir> <npm args...>: runs `safe gate npm <args>` in the project, records the row
run_one() {
  local fixture="$1" lane="$2" label="$3" cache="$4" dir="$5" id out err t0 t1 status wall_us npm_us calls gate_us entries note="" lastline
  shift 5
  id="${fixture}-${lane}-${label// /_}-${cache}"
  out="${WORK}/runs/${id}.out"; err="${WORK}/runs/${id}.err"
  : > "${CALL_LOG}"
  t0="${EPOCHREALTIME//[.,]/}"
  ( cd "${dir}" && timeout --kill-after=30 "${RUN_TIMEOUT}" env -i HOME="${H}" PATH="${R_PATH}" LANG=C.UTF-8 LC_ALL=C TMPDIR="${H}/tmp" GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null \
      "${L}/safe" gate npm "$@" </dev/null >"${out}" 2>"${err}" )
  status=$?
  t1="${EPOCHREALTIME//[.,]/}"
  wall_us=$(( t1 - t0 ))
  read -r npm_us calls overlap < <(sort -n "${CALL_LOG}" | awk 'BEGIN{s=0;n=0;o=0;prev=0} {s+=$2-$1; n++; if (NR>1 && $1<prev) o=1; prev=$2} END{print s+0, n+0, o+0}')
  gate_us=$(( wall_us - npm_us ))
  (( overlap == 0 )) || note="${note} npm calls overlapped: their sum is not wall time;"
  (( gate_us >= 0 )) || note="${note} npm time exceeds wall;"
  entries="$(lock_entries "${dir}")"
  lastline="$(grep -v '^[[:space:]]*$' "${err}" | tail -n 1 | cut -c1-160 | tr '|' '/')"
  if (( status != 0 )); then
    FAILED=$(( FAILED + 1 ))
    note="${note} FAILED: ${lastline:-no stderr};"
  fi
  ROWS+=("| ${fixture} | ${label} | ${cache} | ${lane} | $(fmt_s "${wall_us}") | $(fmt_s "${npm_us}") | ${calls} | $(fmt_s "${gate_us}") | ${entries} | ${status}${note:+ ${note}} |")
  printf '# %s %s %s (%s): exit %s, wall %s s, npm %s s in %s call(s)\n' "${fixture}" "lane-${lane}" "${label}" "${cache}" "${status}" "$(fmt_s "${wall_us}")" "$(fmt_s "${npm_us}")" "${calls}" >&2
  if [[ -s "${MARKS}" ]]; then
    printf 'lane_timings: ABORT: an install-time script ran (%s) in %s: the run is not what was meant to be measured\n' "$(tr '\n' ' ' < "${MARKS}")" "${id}" >&2
    SCRIPT_RAN=1
  fi
  return "${status}"
}

SCRIPT_RAN=0
JUDGED=()   # one line per fixture
judged_lane_on() { # <err file>: what the lane's output says it judged
  local err="$1" ev co
  ev="$(sed -n 's/.*evidence: \([0-9]*\) of \([0-9]*\) identities read completely.*/\2 identities (\1 read completely)/p' "${err}" | tail -n 1)"
  co="$(sed -n 's/.*cooldown: \([0-9]*\) introduced version(s) judged.*/\1 introduced versions judged for the cooldown/p' "${err}" | tail -n 1)"
  printf '%s' "${ev:-no identity count in its output}${co:+; ${co}}"
}
judged_lane_off() { # <err file>: what today's gate says it audited (one `name@version: clear`-style verdict per named root; the project scan is a separate pass)
  local err="$1" n
  n="$(grep -cE '[A-Za-z0-9@/._-]+@[0-9][^ :]*: (clear|GO|WARN|BLOCK)' "${err}" 2>/dev/null)"
  if [[ "${n}" =~ ^[0-9]+$ ]] && (( n > 0 )); then printf '%s per-root verdict lines in its stderr (the named roots, one by one) plus the project scan' "${n}"
  else printf 'no per-root verdict line in its stderr (the named roots are audited one by one, then the project is scanned)'; fi
}

run_block() { # <fixture> <on|off>
  local fixture="$1" lane="$2" cfg roots=() add proj_a proj_b clone block="${1}-${2}" status=0 hold
  mapfile -t roots < <(read_roots "${fixture}")
  [[ "${lane}" == on ]] && cfg=true || cfg=false
  printf '# block %s: %s roots, lane %s\n' "${block}" "${#roots[@]}" "${lane}" >&2
  if ! setup_block "${block}" "${cfg}"; then
    FAILED=$(( FAILED + 1 )); ROWS+=("| ${fixture} | (block) | - | ${lane} | - | - | - | - | - | FAILED: the block's premise (a home with no npm cache, no Socket program) does not hold |")
    return 0
  fi
  proj_a="${WORK}/${block}-a"; proj_b="${WORK}/${block}-b"; clone="${WORK}/${block}-clone"
  if ! { new_project "${proj_a}" && new_project "${proj_b}"; }; then
    FAILED=$(( FAILED + 1 )); ROWS+=("| ${fixture} | (block) | - | ${lane} | - | - | - | - | - | FAILED: the projects cannot be written |"); return 0
  fi
  # 1. cold
  run_one "${fixture}" "${lane}" "install roots, no lockfile" cold "${proj_a}" install --ignore-scripts --no-audit --no-fund "${roots[@]}"
  [[ "${SCRIPT_RAN}" == 0 ]] || return 0
  if [[ ! -d "${NPM_CACHE}/_cacache" ]]; then
    ROWS+=("| ${fixture} | (note) | - | ${lane} | - | - | - | - | - | the npm cache is not at ${NPM_CACHE#"${WORK}"/}/_cacache after the cold run: cold and warm labels of this block are NOT trusted |")
    FAILED=$(( FAILED + 1 ))
  fi
  if [[ "${lane}" == on ]]; then hold="$(judged_lane_on "${WORK}/runs/${fixture}-${lane}-install_roots,_no_lockfile-cold.err")"
  else hold="$(judged_lane_off "${WORK}/runs/${fixture}-${lane}-install_roots,_no_lockfile-cold.err")"; fi
  JUDGED+=("- ${fixture}, lane ${lane}: ${hold}")
  # 2. warm: a second fresh project, the cache as the first run left it
  run_one "${fixture}" "${lane}" "install roots, no lockfile" warm "${proj_b}" install --ignore-scripts --no-audit --no-fund "${roots[@]}"
  [[ "${SCRIPT_RAN}" == 0 ]] || return 0
  # 3. ci in a fresh clone of the cold run's project, its lockfile committed
  if [[ ! -s "${proj_a}/package-lock.json" ]]; then
    FAILED=$(( FAILED + 2 ))
    ROWS+=("| ${fixture} | ci | warm | ${lane} | - | - | - | - | - | SKIPPED: the cold run left no lockfile |" "| ${fixture} | add ${ADD_ROOT} | warm | ${lane} | - | - | - | - | - | SKIPPED: the cold run left no lockfile |")
    return 0
  fi
  # the manifest too: the install wrote the roots into it, and a clone whose manifest lacks them is not the project the lockfile describes
  if ! { ( cd "${proj_a}" && git add package.json package-lock.json && git -c user.name=lane -c user.email=lane@example.invalid commit -q -m lock ) && git clone -q "${proj_a}" "${clone}"; }; then
    FAILED=$(( FAILED + 2 )); ROWS+=("| ${fixture} | ci | warm | ${lane} | - | - | - | - | - | FAILED: the lockfile cannot be committed and cloned |"); return 0
  fi
  run_one "${fixture}" "${lane}" "ci" warm "${clone}" ci --ignore-scripts --no-audit --no-fund
  [[ "${SCRIPT_RAN}" == 0 ]] || return 0
  # 4. one more exact root on that committed project (with its tree, after the ci)
  add="${ADD_ROOT}"
  if jq -e --arg v "${ADD_ROOT#ms@}" '.packages["node_modules/ms"].version == $v' "${clone}/package-lock.json" >/dev/null 2>&1; then
    add="${ADD_ROOT_FALLBACK}"
    ROWS+=("| ${fixture} | (note) | - | ${lane} | - | - | - | - | - | the fixture's lockfile already holds ${ADD_ROOT} at top level: the added root is ${ADD_ROOT_FALLBACK} |")
  fi
  run_one "${fixture}" "${lane}" "add ${add}" warm "${clone}" install --ignore-scripts --no-audit --no-fund "${add}"
  lane_no_socket_check "${R_PATH}" "${H}" "${L}/safe-audit" || { FAILED=$(( FAILED + 1 )); ROWS+=("| ${fixture} | (block) | - | ${lane} | - | - | - | - | - | FAILED: a Socket program was reachable or discovered during the block |"); }
  # the trees are large: nothing keeps them but SAFE_LIVE_KEEP
  [[ "${SAFE_LIVE_KEEP:-}" == "1" ]] || rm -rf -- "${proj_a}" "${proj_b}" "${clone}" "${H}"
  return 0
}

for f in "${selected[@]}"; do
  for lane in off on; do
    run_block "${f}" "${lane}"
    [[ "${SCRIPT_RAN}" == 0 ]] || break 2
  done
done

# --- the report --------------------------------------------------------------------------------------------------------------------------------
REPORT="${WORK}/lane-timings.md"
{
  printf '| fixture | command | cache | lane | wall (s) | npm (s) | npm calls | gate (s) | lockfile entries | exit |\n'
  printf '|---|---|---|---|---:|---:|---:|---:|---:|---|\n'
  printf '%s\n' "${ROWS[@]}"
  printf '\nwall = the whole gated command; npm = the sum of the wall clock of every npm process the gate started (recorded by the launcher in front of the real Node); gate = wall - npm. Cold = a home with no npm cache and no store of safe'"'"'s own; warm = the same home after the cold run. `ci` and `add` run in a fresh clone of the cold run'"'"'s project (the add after the ci, on the tree the ci built). Order: the lane off, then the lane on. --ignore-scripts, --no-audit and --no-fund are passed on both sides: npm posts no audit request, on either gate.\n'
  printf '\nWhat each gate judged (the work is not the same: today'"'"'s gate audits the named roots one by one and scans the project; the lane judges the whole introduced closure and installs frozen):\n'
  printf '%s\n' "${JUDGED[@]}"
  printf '\n- npm %s (%s), node %s (%s)\n' "${NPM_VERSION}" "${npm_cli}" "${NODE_VERSION}" "${real_node_bin}"
  printf -- '- safe %s (%s), git %s\n' "$(tr -d '[:space:]' < "${ROOT}/VERSION")" "$(git -C "${ROOT}" rev-parse --short HEAD 2>/dev/null || printf '?')" "$(git --version | cut -d' ' -f3)"
  printf -- '- scanners of the project scan, the machine'"'"'s own, under the scratch home: %s\n' "${SCANNERS_FOUND[*]:-none found (the lane-off runs then refuse)}"
  printf -- '- %s\n' "${SCANNER_DB_NOTE}"
  printf -- '- launcher overhead: %s ms per npm call (measured: 10 x `npm --version` direct vs through the launcher; one costs %s ms)\n' "${LAUNCHER_OVERHEAD_MS}" "${NPM_VERSION_MS}"
  printf -- '- date: %s (UTC)\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf -- '- failed runs: %s\n' "${FAILED}"
} > "${REPORT}"
cat "${REPORT}"
printf '\n# the same, written to %s (removed with the scratch unless SAFE_LIVE_KEEP=1)\n' "${REPORT}"
(( SCRIPT_RAN == 0 )) || exit 3
(( FAILED == 0 ))
