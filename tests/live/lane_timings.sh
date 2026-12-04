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
# The advisory reading is the real one (OSV, over the network); Socket is not set up in the home. The npm cache is `<home>/.npm` (npm's default under that
# HOME); the script asserts it is empty before a cold run and that it exists after it.
#
# NO INSTALL-TIME SCRIPT MAY RUN. Every command carries --ignore-scripts, and every project's own package.json defines preinstall/postinstall/prepare scripts that
# append a line to a marker file under the scratch: a script that ran (npm would run the root project's own on `install` and `ci` when scripts are not ignored)
# leaves a line, the script stops at once and says so. That canary covers the flag; it does not read what a registry package's own scripts would have done
# (the loopback suite tests/live/project_lane_no_scripts.sh holds that scripts do run when they are on, and that the lane runs none).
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
# LANE_TIMINGS_RUN_TIMEOUT (seconds per gated command, default 1800).
# Excluded from tests/run-all.sh because it makes real network calls.
set -uo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
export SAFE_TEST_ISOLATION_KEEP_TOOLS=1
safe_test_setup_isolation || exit 1

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
FIXTURES_DIR="${ROOT}/tests/live/fixtures/lane-timings"
ADD_ROOT="ms@2.1.3"
ADD_ROOT_FALLBACK="is-number@7.0.0"
RUN_TIMEOUT="${LANE_TIMINGS_RUN_TIMEOUT:-1800}"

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
      printf '| %s | %s | %s | 1 | npm install --ignore-scripts <%s roots>, no lockfile | cold |\n' "${f}" "${n}" "${lane}" "${n}"
      printf '| %s | %s | %s | 2 | npm install --ignore-scripts <%s roots>, no lockfile, a second fresh project | warm |\n' "${f}" "${n}" "${lane}" "${n}"
      printf '| %s | %s | %s | 3 | npm ci --ignore-scripts, fresh clone of step 1 with its lockfile committed | warm |\n' "${f}" "${n}" "${lane}"
      printf '| %s | %s | %s | 4 | npm install --ignore-scripts %s (or %s), in the clone of step 3 | warm |\n' "${f}" "${n}" "${lane}" "${ADD_ROOT}" "${ADD_ROOT_FALLBACK}"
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

# The genuine node and npm, found the way the gate finds them (as tests/live/project_lane_binding.sh): a real npm on PATH, or the real version manager's answer
# (`mise which`) behind a shim, or SAFE_LIVE_NPM.
real_npm_bin=""
real_node_bin=""
while IFS= read -r candidate; do
  [[ -x "${candidate}" ]] || continue
  head=$(LC_ALL=C head -n 2 -- "${candidate}" 2>/dev/null)
  if grep -q '^# safe-gate-wrapper' <<<"${head}"; then
    if grep -q 'tool=mise' <<<"${head}" && [[ -z "${real_npm_bin}" ]]; then
      while IFS= read -r m; do
        [[ -x "${m}" ]] || continue
        LC_ALL=C head -n 2 -- "${m}" 2>/dev/null | grep -q '^# safe-gate-wrapper' && continue
        real_npm_bin="$("${m}" which npm 2>/dev/null)" && real_node_bin="$("${m}" which node 2>/dev/null)" && break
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
if ! curl -fsS --max-time 15 -o /dev/null https://registry.npmjs.org/express; then
  printf 'SKIP: the npm registry is not reachable\n'
  exit 0
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/safe-live-timings.XXXXXX")" || exit 1
lane_timings_exit() {
  if [[ "${SAFE_LIVE_KEEP:-}" == "1" ]]; then
    printf '# SAFE_LIVE_KEEP=1: the scratch is kept: %s\n' "${WORK}" >&2
    return 0
  fi
  rm -rf -- "${WORK}"
  safe_test_cleanup || exit 1
}
trap lane_timings_exit EXIT
mkdir -p "${WORK}/runs" "${WORK}/rbin" "${WORK}/rnode/bin"
# shellcheck source=tests/lib/safe-core.sh
. "${ROOT}/tests/lib/safe-core.sh"
# shellcheck source=tests/lib/lane_no_socket.sh
. "${ROOT}/tests/lib/lane_no_socket.sh"
if ! safe_core_test_prepare "${ROOT}" "${WORK}/safe-core"; then
  printf 'lane_timings: safe-core does not build\n' >&2
  exit 1
fi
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
  for (( i = 0; i < n; i++ )); do env -i HOME="${cal_home}" PATH="${R_PATH}" LANG=C LC_ALL=C "${real_node_bin}" "${npm_cli}" --version >/dev/null 2>&1; done
  t1="${EPOCHREALTIME//[.,]/}"; direct=$(( t1 - t0 ))
  t0="${EPOCHREALTIME//[.,]/}"
  for (( i = 0; i < n; i++ )); do env -i HOME="${cal_home}" PATH="${R_PATH}" LANG=C LC_ALL=C "${WORK}/rnode/bin/node" "${npm_cli}" --version >/dev/null 2>&1; done
  t1="${EPOCHREALTIME//[.,]/}"; wrapped=$(( t1 - t0 ))
  lines="$(wc -l < "${CALL_LOG}")"
  : > "${CALL_LOG}"
  (( lines == n )) || { printf 'lane_timings: the recording launcher logged %s lines for %s npm calls: the harness is broken, nothing was measured\n' "${lines}" "${n}" >&2; return 1; }
  # microseconds per call, as milliseconds with two decimals
  LAUNCHER_OVERHEAD_MS="$(awk -v a="${wrapped}" -v b="${direct}" -v n="${n}" 'BEGIN{printf "%.2f", (a-b)/n/1000}')"
  NPM_VERSION_MS="$(awk -v b="${direct}" -v n="${n}" 'BEGIN{printf "%.0f", b/n/1000}')"
}
calibrate || exit 1
NPM_VERSION="$("${real_node_bin}" "${npm_cli}" --version 2>/dev/null || printf '?')"
NODE_VERSION="$("${real_node_bin}" --version 2>/dev/null || printf '?')"
printf '# npm %s (%s), node %s (%s); launcher overhead %s ms per npm call (an `npm --version` costs %s ms)\n' \
  "${NPM_VERSION}" "${npm_cli}" "${NODE_VERSION}" "${real_node_bin}" "${LAUNCHER_OVERHEAD_MS}" "${NPM_VERSION_MS}"

# --- the layout of one block (a fixture, a lane state): programs from a layout with scratch roots, a home of its own ---------------------------------
H="" ; L="" ; MARKS="${WORK}/script-markers.log"
: > "${MARKS}"
setup_block() { # <name> <true|false>
  local name="$1" lane="$2"
  H="${WORK}/${name}-home"; L="${WORK}/${name}-bin"
  mkdir -p "${H}/.config/safe/run" "${H}/tmp"
  safe_test_layout "${ROOT}" "${L}" --root "home=${H}" --root "config=${H}/.config/safe" --root "data=${H}/.local/share/safe" --root "cache=${H}/.cache/safe" \
    --root "completions=${H}/.local/share/zsh/site-functions" >/dev/null || { printf 'lane_timings: the layout of %s cannot be laid out\n' "${name}" >&2; return 1; }
  printf '{"install":{"project_lane":%s}}\n' "${lane}" > "${H}/.config/safe/run/config.json"
  lane_no_socket_check "${R_PATH}" "${H}" "${L}/safe-audit" || { printf 'lane_timings: a Socket program is reachable before %s (the premise does not hold)\n' "${name}" >&2; return 1; }
  # cold means cold: the npm cache of the block is under its home, and holds nothing
  if [[ -e "${H}/.npm" ]] && [[ -n "$(find "${H}/.npm" -mindepth 1 -print -quit 2>/dev/null)" ]]; then
    printf 'lane_timings: the npm cache %s is not empty before the cold run\n' "${H}/.npm" >&2
    return 1
  fi
}

# --- projects --------------------------------------------------------------------------------------------------------------------------------
# a fresh project that is a git work tree: a manifest with no lockfile, and install-time scripts of its own that would leave a mark if npm ran them
new_project() { # <dir>
  mkdir -p "$1"
  ( cd "$1" || exit 1
    jq -n --arg m "${MARKS}" '{name:"lane-timings",version:"1.0.0",private:true,
      scripts:{preinstall:("printf \"preinstall\\n\" >> " + $m), postinstall:("printf \"postinstall\\n\" >> " + $m), prepare:("printf \"prepare\\n\" >> " + $m)}}' > package.json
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
  ( cd "${dir}" && timeout "${RUN_TIMEOUT}" env -i HOME="${H}" PATH="${R_PATH}" LANG=C.UTF-8 LC_ALL=C TMPDIR="${H}/tmp" GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null \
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
  run_one "${fixture}" "${lane}" "install roots, no lockfile" cold "${proj_a}" install --ignore-scripts "${roots[@]}"
  [[ "${SCRIPT_RAN}" == 0 ]] || return 0
  if [[ ! -d "${H}/.npm/_cacache" ]]; then
    ROWS+=("| ${fixture} | (note) | - | ${lane} | - | - | - | - | - | the npm cache is not at ${H##*/}/.npm/_cacache after the cold run: cold and warm labels of this block are NOT trusted |")
    FAILED=$(( FAILED + 1 ))
  fi
  if [[ "${lane}" == on ]]; then hold="$(judged_lane_on "${WORK}/runs/${fixture}-${lane}-install_roots,_no_lockfile-cold.err")"
  else hold="$(judged_lane_off "${WORK}/runs/${fixture}-${lane}-install_roots,_no_lockfile-cold.err")"; fi
  JUDGED+=("- ${fixture}, lane ${lane}: ${hold}")
  # 2. warm: a second fresh project, the cache as the first run left it
  run_one "${fixture}" "${lane}" "install roots, no lockfile" warm "${proj_b}" install --ignore-scripts "${roots[@]}"
  [[ "${SCRIPT_RAN}" == 0 ]] || return 0
  # 3. ci in a fresh clone of the cold run's project, its lockfile committed
  if [[ ! -s "${proj_a}/package-lock.json" ]]; then
    FAILED=$(( FAILED + 2 ))
    ROWS+=("| ${fixture} | ci | warm | ${lane} | - | - | - | - | - | SKIPPED: the cold run left no lockfile |" "| ${fixture} | add ${ADD_ROOT} | warm | ${lane} | - | - | - | - | - | SKIPPED: the cold run left no lockfile |")
    return 0
  fi
  if ! { ( cd "${proj_a}" && git add package-lock.json && git -c user.name=lane -c user.email=lane@example.invalid commit -q -m lock ) && git clone -q "${proj_a}" "${clone}"; }; then
    FAILED=$(( FAILED + 2 )); ROWS+=("| ${fixture} | ci | warm | ${lane} | - | - | - | - | - | FAILED: the lockfile cannot be committed and cloned |"); return 0
  fi
  run_one "${fixture}" "${lane}" "ci" warm "${clone}" ci --ignore-scripts
  [[ "${SCRIPT_RAN}" == 0 ]] || return 0
  # 4. one more exact root on that committed project (with its tree, after the ci)
  add="${ADD_ROOT}"
  if jq -e --arg v "${ADD_ROOT#ms@}" '.packages["node_modules/ms"].version == $v' "${clone}/package-lock.json" >/dev/null 2>&1; then
    add="${ADD_ROOT_FALLBACK}"
    ROWS+=("| ${fixture} | (note) | - | ${lane} | - | - | - | - | - | the fixture's lockfile already holds ${ADD_ROOT} at top level: the added root is ${ADD_ROOT_FALLBACK} |")
  fi
  run_one "${fixture}" "${lane}" "add ${add}" warm "${clone}" install --ignore-scripts "${add}"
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
  printf '\nwall = the whole gated command; npm = the sum of the wall clock of every npm process the gate started (recorded by the launcher in front of the real Node); gate = wall - npm. Cold = a home with no npm cache and no store of safe'"'"'s own; warm = the same home after the cold run. `ci` and `add` run in a fresh clone of the cold run'"'"'s project (the add after the ci, on the tree the ci built). Order: the lane off, then the lane on.\n'
  printf '\nWhat each gate judged (the work is not the same: today'"'"'s gate audits the named roots one by one and scans the project; the lane judges the whole introduced closure and installs frozen):\n'
  printf '%s\n' "${JUDGED[@]}"
  printf '\n- npm %s (%s), node %s (%s)\n' "${NPM_VERSION}" "${npm_cli}" "${NODE_VERSION}" "${real_node_bin}"
  printf -- '- safe %s (%s), git %s\n' "$(tr -d '[:space:]' < "${ROOT}/VERSION")" "$(git -C "${ROOT}" rev-parse --short HEAD 2>/dev/null || printf '?')" "$(git --version | cut -d' ' -f3)"
  printf -- '- launcher overhead: %s ms per npm call (measured: 10 x `npm --version` direct vs through the launcher; one costs %s ms)\n' "${LAUNCHER_OVERHEAD_MS}" "${NPM_VERSION_MS}"
  printf -- '- date: %s (UTC)\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf -- '- failed runs: %s\n' "${FAILED}"
} > "${REPORT}"
cat "${REPORT}"
printf '\n# the same, written to %s (removed with the scratch unless SAFE_LIVE_KEEP=1)\n' "${REPORT}"
(( SCRIPT_RAN == 0 )) || exit 3
(( FAILED == 0 ))
