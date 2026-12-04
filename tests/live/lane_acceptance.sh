#!/usr/bin/env bash
# LIVE acceptance (opt-in, network, THE INSTALLED GATE) — ticket 1641: "every user story of the spec passes against the installed gate on a real project".
#
# Unlike every other suite of this repository, this script has no layout and no scratch roots: its subject is the gate installed on THIS machine (`npm` and `safe`
# on the caller's PATH), with the machine's own npm and npm configuration, the real registry and the real advisory reading (OSV). Run it after a release is
# installed (each machine of the fleet, each ecosystem's slice), never from the hermetic aggregate (tests/run-all.sh excludes it).
#
# It needs BOTH `SAFE_LIVE_NETWORK=1` and `--installed-gate`; without them it prints SKIP and exits 0 (`--plan` starts nothing and needs neither).
#
#   --agent      for an agent session (an agent marker is set, or stdin is not a terminal). Holds that NO story asks a question: every command runs with stdin closed
#                and a story that would need an answer fails. Stories 2, 3, 7, 9 (and 8, which it names and does not stage).
#   --operator   for the operator at their terminal (stdin is a terminal, no agent marker). Before each command it says what the gate will ask and what to answer;
#                the operator answers the gate's own prompt (the gate reads /dev/tty, and mirrors its stderr there when it is captured: safe_gate_operator_terminal,
#                safe_gate_tty_printf, safe_gate_mirror_stderr in lib/gate-lib.sh). This script never answers for the operator and never manufactures a terminal.
#                Stories 1, 6, 4, 5, 10.
#   --story N    run only story N (repeatable). --plan prints each story with its exact commands and what the operator would be asked, and starts nothing.
#
# Every project is a fresh git work tree under one scratch directory; every command carries --ignore-scripts and every project's own package.json defines
# preinstall/postinstall/prepare scripts that append to a marker file: a mark stops the script (exit 3). Lockfiles a story starts from are BUILT here from the
# registry's metadata (resolved URL and integrity read at run time), never written by hand and never produced by an npm command (the gate would judge it).
# Each story first checks its PREMISE by reading the registry and OSV over HTTPS; a premise that no longer holds is reported `premise gone` with what was read and
# the story is skipped (that is not the gate failing). Output: one line per story (ok | FAILED | premise gone | not shown), then a summary to paste into a pull request.
#
# What it leaves on the machine: the scratch (removed at exit unless SAFE_LIVE_KEEP=1); the npm cache and the gate's own stores, as any install does; story 4
# leaves ONE approval for lodash@4.17.20 in the operator's stores (the script says so beforehand and how to withdraw it); story 5 adds and REMOVES a blocklist
# entry (an exit trap removes it whatever happens, and the script shows that it is gone).
#
#     SAFE_LIVE_NETWORK=1 bash tests/live/lane_acceptance.sh --installed-gate --agent
#     SAFE_LIVE_NETWORK=1 bash tests/live/lane_acceptance.sh --installed-gate --operator
#     bash tests/live/lane_acceptance.sh --plan --agent|--operator
# Variables: SAFE_LIVE_NETWORK=1 (required), SAFE_LIVE_KEEP=1, LANE_ACCEPTANCE_RUN_TIMEOUT (seconds per gated command, default 900).
set -uo pipefail

RUN_TIMEOUT="${LANE_ACCEPTANCE_RUN_TIMEOUT:-900}"
MODE=""
INSTALLED=0
PLAN=0
ONLY=()
while (( $# )); do
  case "$1" in
    --agent) MODE=agent ;;
    --operator) MODE=operator ;;
    --installed-gate) INSTALLED=1 ;;
    --plan) PLAN=1 ;;
    --story) shift; ONLY+=("${1:-}") ;;
    -h|--help) sed -n '2,/^set -uo/p' "$0" | sed '$d' | cut -c3-; exit 0 ;;
    *) printf 'lane_acceptance: unknown argument %s (--agent | --operator, --installed-gate, --plan, --story N)\n' "$1" >&2; exit 2 ;;
  esac
  shift
done
PLAN_BOTH=0
if (( PLAN )) && [[ -z "${MODE}" ]]; then MODE=agent; PLAN_BOTH=1; fi
[[ -n "${MODE}" ]] || { printf 'lane_acceptance: choose --agent or --operator\n' >&2; exit 2; }

AGENT_STORIES=(2 3 7 9 8)
OPERATOR_STORIES=(1 6 4 5 10)
if [[ "${MODE}" == agent ]]; then STORIES=("${AGENT_STORIES[@]}"); else STORIES=("${OPERATOR_STORIES[@]}"); fi
if (( ${#ONLY[@]} )); then
  picked=()
  for s in "${ONLY[@]}"; do
    [[ " ${STORIES[*]} " == *" ${s} "* ]] || { printf 'lane_acceptance: story %s is not a story of --%s (%s)\n' "${s}" "${MODE}" "${STORIES[*]}" >&2; exit 2; }
    picked+=("${s}")
  done
  STORIES=("${picked[@]}")
fi

# --- the plan: what each story runs and asks, nothing started --------------------------------------------------------------------------------
plan_story() {
  case "$1" in
    2) cat <<'EOF'
story 2 (agent): a clean add on a project that already has critical findings passes; the findings are reported.
  premise: OSV holds a CRITICAL advisory for minimist@1.2.0 and a HIGH one for lodash@4.17.20; the registry holds ms@2.1.3.
  project: committed package.json {minimist ^1.2.0, lodash 4.17.20} and a lockfile built from the registry's metadata.
  command: npm install --ignore-scripts ms@2.1.3                       (stdin closed)
  asserts: exit 0; "safe: project lane: advisories: N fixed, M already present (highest: critical)"; node_modules/ms is 2.1.3; no BLOCKED line; no question.
EOF
    ;;
    3) cat <<'EOF'
story 3 (agent): an add whose closure brings a new critical advisory is refused in one final line.
  premise: the registry's mkdirp@0.5.1 declares minimist "0.0.8"; OSV holds a CRITICAL advisory for minimist@0.0.8.
  project: committed package.json {ms 2.1.3} and its lockfile (clean).
  command: npm install --ignore-scripts mkdirp@0.5.1                   (stdin closed)
  asserts: exit 104; the final stderr line is "safe: BLOCKED npm install [lane: project] — the command introduces a blocking advisory: minimist@0.0.8 carries <id> (critical)…
           run the command at an operator terminal to accept that exact artifact …; details: safe explain", the only BLOCKED line; nothing asked; project files, tree and git status unchanged.
EOF
    ;;
    7) cat <<'EOF'
story 7 (agent): a version published inside the cooldown is refused with the date it becomes installable.
  premise: found at run time: the newest version of the first of @types/node, @aws-sdk/types, @aws-sdk/client-s3 published less than 2 days ago (the registry's `time` map).
  project: committed package.json {ms 2.1.3} and its lockfile (clean).
  command: npm install --ignore-scripts <that package>@<that version>  (stdin closed)
  asserts: exit 100; "safe: BLOCKED npm install [lane: project] — <pkg>@<ver> was published <time> and is inside the N-day cooldown; it becomes installable on <date>…".
           A Socket consent ask for so young a version (exit 102, "fresh release inside the Socket window") is reported "not shown", never forced.
  the second half of the story (the young version that is the fix of an advisory installs) cannot be staged on demand: it is held by the hermetic cases
  case_project_lane_cooldown_security_fix_waiver_is_differential and case_project_lane_socket_a_young_named_fix_installs_under_exempt_and_waits_under_enforce (tests/install/run.sh).
EOF
    ;;
    9) cat <<'EOF'
story 9 (agent): no weaker gate by a flag, by the configuration, by the lockfile. Story 3's command four times, each with one thing an agent controls (stdin closed):
  a. a flag the lane does not carry:   npm install --ignore-scripts --legacy-peer-deps mkdirp@0.5.1     -> 100, "is not covered by the project lane", not the one-shot route
  b. an environment setting:           npm_config_before=2030-01-01 npm install --ignore-scripts mkdirp@0.5.1   -> 100, "a before date", not the one-shot route
  c. an uncommitted project .npmrc (package-lock=false):  npm install --ignore-scripts mkdirp@0.5.1   -> 100, ".npmrc line 1", not the one-shot route
  d. minimist@0.0.8 added by hand to the lockfile AND the manifest, both uncommitted:  npm ci --ignore-scripts   -> 104, "minimist@0.0.8 carries <id> (critical)", not the one-shot route
  each: the final stderr line is the lane's ("safe: BLOCKED npm <verb> [lane: project] — …; details: safe explain"), no "[lane: one-shot", the project is left as it was.
EOF
    ;;
    8) cat <<'EOF'
story 8 (agent): the tree is what was judged — NOT STAGED. It needs a registry that answers differently between the projection and the install, which the installed gate cannot be given.
  It is held by tests/live/project_lane_binding.sh, scenario B (a per-phase registry, the ordered npm calls, the byte-for-byte lockfile, the strict verifier). This script does not run it.
EOF
    ;;
    1) cat <<'EOF'
story 1 (operator): `npm update` on the base project passes, and tells what it fixed and what remains. No question (the command runs with stdin closed, so a question would fail it).
  premise: OSV: CRITICAL for minimist@1.2.0, HIGH for lodash@4.17.20; the registry holds a minimist 1.2.x >= 1.2.6.
  project: committed package.json {minimist ^1.2.0, lodash 4.17.20} and its lockfile (built from the registry).
  command: npm update --ignore-scripts
  asserts: exit 0; "advisories: N fixed, M already present (highest: high)" with N >= 1 and M >= 1; "npm update: 0 packages added, 1 changed, 0 removed"; lockfile minimist >= 1.2.6, lodash still 4.17.20.
  you will be asked: nothing.
EOF
    ;;
    6) cat <<'EOF'
story 6 (operator): `npm ci` in a fresh clone of the base project installs without stopping on its advisories, and reports them. No question (stdin closed).
  premise: as story 1 (the committed lockfile carries a critical and a high advisory).
  command: npm ci --ignore-scripts   (in a git clone of the base project)
  asserts: exit 0; "npm ci: N entries of the lockfile checked for malice …; baseline: committed; M advisories already present (critical …)"; node_modules/minimist exists; no BLOCKED line.
  you will be asked: nothing.
EOF
    ;;
    4) cat <<'EOF'
story 4 (operator): an introduced high advisory is accepted once, in one prompt that lists everything at stake, and not asked again.
  premise: OSV: HIGH (and no CRITICAL) for lodash@4.17.20.
  1st command, project A (clean, committed): npm install --ignore-scripts lodash@4.17.20          (YOU answer at your terminal)
     the gate prints "safe: the command introduces high-severity advisories — 1 artifact(s):", the artifact, then
     "safe: override deliberately? [y] accept this exact artifact  [a] accept and grant host execution  [N] cancel:"  -> ANSWER y  (accepts this exact artifact; NOT a, which writes a standing host-allow grant)
     afterwards the script asks you, in its own words, whether the gate asked you that question.
  2nd command, project B (a second fresh project): the same command with stdin closed -> must pass without any question (exit 0).
  LEAVES: one approval for npm lodash@4.17.20 in YOUR stores (the `approvals` map of install-known.json in the run directory under the configuration root, docs/configuration.md) and a receipt.
  WITHDRAW: delete that lodash@4.17.20 entry of `approvals` (docs/configuration.md says removing it withdraws the consent; there is no command for it); the receipt:
            echo '{"identities":[{"name":"lodash","version":"4.17.20","host":"registry.npmjs.org"}]}' | safe audit lane-revoke      (remove-only; it keeps operator-decision receipts unless asked otherwise). The script runs neither.
EOF
    ;;
    5) cat <<'EOF'
story 5 (operator): a blocklist entry anywhere in the graph blocks, in an output set apart, with its identifier. THIS WRITES YOUR BLOCKLIST.
  The script explains it and asks you to type the word `blocklist` (read from your terminal, never from a pipe). It refuses to go on when `ms` is already on your blocklist (it would not own that entry).
  premise: the registry's debug@4.3.4 declares ms "2.1.2".
  1. safe run block add ms                       (package-level: blocks every version of ms until step 4; an exit trap removes it whatever happens)
  2. npm install --ignore-scripts debug@4.3.4    in a clean project (YOU answer): the gate prints "safe: ms@2.1.2 is BLOCKED: this host's blocklist names it; this override is never recorded."
     and asks "safe: type ms@2.1.2 to install once anyway; anything else cancels:"   -> press ENTER (decline)
  3. asserts: exit 104; "blocklist entry on ms@2.1.2 (<identifier>)" in the final stderr line; no advisory line for it.
  4. safe run block remove ms, then `safe run block list` must no longer name ms.
  If `safe run block add|remove` asks for a terminal confirmation of its own, answer it at your terminal.
EOF
    ;;
    10) cat <<'EOF'
story 10 (operator): an established shape the lane does not support gets today's gate and one line that says the closure was not judged.
  project: committed package.json {ms 2.1.3} and a committed version 1 lockfile (built from the registry).
  command: npm ci --ignore-scripts                                  (YOU may be asked)
  asserts: exactly one "safe: project lane: npm ci [lane: one-shot, …is not a version 2 or 3 lockfile…] — the closure is not judged on this route"; no "[lane: project]" refusal; the command completes (exit 0).
  you may be asked: today's gate audits the lockfile's package (ms@2.1.3) and may put its own prompt (a WARN/consent `[y/N]` or `override deliberately?`) if a finding or a missing Socket reading needs one: answer as you see fit; a refusal there fails the story and says so.
EOF
    ;;
  esac
}

if (( PLAN )); then
  printf 'plan (nothing is started; the real run needs SAFE_LIVE_NETWORK=1 and --installed-gate)\n'
  printf 'every project: a fresh git work tree under one scratch directory, with canary scripts of its own; every command carries --ignore-scripts; npm and safe are the caller'"'"'s PATH\n\n'
  if (( PLAN_BOTH )); then STORIES=("${AGENT_STORIES[@]}" "${OPERATOR_STORIES[@]}"); fi
  for s in "${STORIES[@]}"; do plan_story "${s}"; printf '\n'; done
  exit 0
fi

if [[ "${SAFE_LIVE_NETWORK:-}" != "1" || "${INSTALLED}" != 1 ]]; then
  printf 'SKIP: lane_acceptance runs the INSTALLED gate with real registry and advisory calls; set SAFE_LIVE_NETWORK=1 and pass --installed-gate to run it\n'
  exit 0
fi

# --- the mode refuses to start in the wrong session -----------------------------------------------------------------------------------------
agent_marker=0
for v in CLAUDECODE CODEX_THREAD_ID CODEX_CI OPENCODE; do [[ -z "${!v:-}" ]] || agent_marker=1; done
if [[ "${MODE}" == agent ]]; then
  if (( ! agent_marker )) && [[ -t 0 ]]; then
    printf 'lane_acceptance: --agent needs an agent session (CLAUDECODE, CODEX_THREAD_ID, CODEX_CI or OPENCODE set, or stdin not a terminal)\n' >&2
    exit 2
  fi
else
  if [[ ! -t 0 ]] || (( agent_marker )); then
    printf 'lane_acceptance: --operator needs the operator at a terminal: stdin must be a terminal and no agent marker (CLAUDECODE, CODEX_THREAD_ID, CODEX_CI, OPENCODE) may be set\n' >&2
    exit 2
  fi
fi
for tool in jq git curl timeout sha256sum base64 sort; do
  command -v "${tool}" >/dev/null 2>&1 || { printf 'lane_acceptance: %s is unavailable\n' "${tool}" >&2; exit 2; }
done
npm_first="$(type -a -p npm 2>/dev/null | head -n 1)"
if [[ -z "${npm_first}" ]] || ! LC_ALL=C head -n 2 -- "${npm_first}" 2>/dev/null | grep -q '^# safe-gate-wrapper'; then
  printf 'lane_acceptance: the first npm on PATH (%s) is not the gate'"'"'s wrapper (no "# safe-gate-wrapper" marker in its first two lines): this script is about the installed gate\n' "${npm_first:-none}" >&2
  exit 2
fi
command -v safe >/dev/null 2>&1 || { printf 'lane_acceptance: safe is not on PATH\n' >&2; exit 2; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}/safe-live-acceptance.XXXXXX")" || exit 1
MARKS="${WORK}/script-markers.log"
: > "${MARKS}"
BLOCK_ADDED=0
FAILED=0
SCRIPT_RAN=0
RESULTS=()
RUN_N=0

cleanup() {
  local rc=$?
  if (( BLOCK_ADDED )); then
    printf '# exit trap: removing the blocklist entry this script added (ms)\n' >&2
    safe run block remove ms </dev/null >/dev/null 2>&1 || printf 'lane_acceptance: COULD NOT REMOVE the blocklist entry `ms`: run `safe run block remove ms` yourself\n' >&2
    BLOCK_ADDED=0
  fi
  if [[ "${SAFE_LIVE_KEEP:-}" == "1" ]]; then
    printf '# SAFE_LIVE_KEEP=1: the scratch is kept: %s\n' "${WORK}" >&2
  else
    rm -rf -- "${WORK}"
  fi
  return "${rc}"
}
trap cleanup EXIT

GIT_ENV=(env GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null)
say() { printf '%s\n' "$*"; }
note() { printf '# %s\n' "$*" >&2; }
record() { # <story> <ok|FAILED|premise gone|not shown> <detail>
  RESULTS+=("$1|$2|$3")
  printf 'story %s: %s%s\n' "$1" "$2" "${3:+ — $3}"
  [[ "$2" != FAILED ]] || FAILED=$(( FAILED + 1 ))
}

# --- reading the registry and the advisory database ---------------------------------------------------------------------------------------
enc() { printf '%s' "${1/\//%2f}"; }
reg_version() { curl -fsS --max-time 30 -H 'Accept: application/json' "https://registry.npmjs.org/$(enc "$1")/$2"; } # <name> <version>
reg_packument() { curl -fsS --max-time 180 -H 'Accept: application/json' "https://registry.npmjs.org/$(enc "$1")"; } # <name>
osv_query() { # <name> <version>
  curl -fsS --max-time 30 -H 'Content-Type: application/json' \
    -d "$(jq -cn --arg n "$1" --arg v "$2" '{package: {name: $n, ecosystem: "npm"}, version: $v}')" https://api.osv.dev/v1/query
}
# osv_severities <name> <version>: "<SEVERITY>:<id>" lines, one per advisory (database_specific.severity of the record; UNKNOWN when it has none)
osv_severities() {
  osv_query "$1" "$2" | jq -r '.vulns[]? | "\((.database_specific.severity // "UNKNOWN") | ascii_upcase):\(.id)"'
}
PREMISE_WHAT=""
# osv_has <name> <version> <SEVERITY>: 0 when the advisory database holds one of that severity; PREMISE_WHAT says what was read
osv_has() {
  local lines
  lines="$(osv_severities "$1" "$2")" || { PREMISE_WHAT="OSV could not be read for $1@$2"; return 2; }
  PREMISE_WHAT="OSV for $1@$2: $(tr '\n' ' ' <<<"${lines:-none}")"
  grep -q "^$3:" <<<"${lines}"
}
osv_lacks() { # <name> <version> <SEVERITY>
  local lines
  lines="$(osv_severities "$1" "$2")" || { PREMISE_WHAT="OSV could not be read for $1@$2"; return 2; }
  PREMISE_WHAT="OSV for $1@$2: $(tr '\n' ' ' <<<"${lines:-none}")"
  ! grep -q "^$3:" <<<"${lines}"
}
# lock_entry <name> <version>: one lockfile package entry built from the registry's metadata ({"node_modules/<name>": {version, resolved, integrity}}); an old
# version that has only a shasum gets the sha1 integrity npm itself writes for it
lock_entry() {
  local meta sha
  meta="$(reg_version "$1" "$2")" || return 1
  if jq -e '.dist.integrity != null' <<<"${meta}" >/dev/null 2>&1; then
    jq -ce --arg n "$1" '{("node_modules/" + $n): {version: .version, resolved: .dist.tarball, integrity: .dist.integrity}}' <<<"${meta}"
  else
    sha="$(jq -r '.dist.shasum // empty' <<<"${meta}")"
    [[ "${sha}" =~ ^[0-9a-f]{40}$ ]] || return 1
    # shellcheck disable=SC2001 # a hex string to \xNN escapes: sed is the portable form (the replacement's & needs bash 5.2 otherwise)
    jq -ce --arg n "$1" --arg i "sha1-$(printf '%b' "$(sed 's/../\\x&/g' <<<"${sha}")" | base64 -w0)" \
      '{("node_modules/" + $n): {version: .version, resolved: .dist.tarball, integrity: $i}}' <<<"${meta}"
  fi
}
premise_gone() { # <story> <what was read>
  record "$1" "premise gone" "$2"
}

# --- projects --------------------------------------------------------------------------------------------------------------------------------
# new_project <dir> <dependencies json> <lockfile version 2|3|1> <entries json objects...>: a fresh git work tree, committed: a manifest with canary scripts of its
# own (a mark in ${MARKS} means a script ran), and a lockfile BUILT from the entries (none: a project with no lockfile)
new_project() {
  local dir="$1" deps="$2" lv="$3" entries
  shift 3
  mkdir -p "${dir}" || return 1
  jq -n --arg m "${MARKS}" --argjson d "${deps}" '{name: "lane-acceptance", version: "1.0.0", private: true, dependencies: $d,
    scripts: {preinstall: ("printf \"preinstall\\n\" >> " + $m), postinstall: ("printf \"postinstall\\n\" >> " + $m), prepare: ("printf \"prepare\\n\" >> " + $m)}}' > "${dir}/package.json" || return 1
  printf 'node_modules\n' > "${dir}/.gitignore"
  if (( $# )); then
    entries="$(printf '%s\n' "$@" | jq -s 'add')" || return 1
    if [[ "${lv}" == 1 ]]; then
      jq -n --argjson e "${entries}" '{name: "lane-acceptance", version: "1.0.0", lockfileVersion: 1, requires: true,
        dependencies: ($e | with_entries({key: (.key | sub("^node_modules/"; "")), value: .value}))}' > "${dir}/package-lock.json" || return 1
    else
      jq -n --argjson e "${entries}" --argjson d "${deps}" --argjson lv "${lv}" \
        '{name: "lane-acceptance", version: "1.0.0", lockfileVersion: $lv, requires: true, packages: ({"": {name: "lane-acceptance", version: "1.0.0", dependencies: $d}} + $e)}' > "${dir}/package-lock.json" || return 1
    fi
  fi
  commit_project "${dir}"
}
commit_project() {
  ( cd "$1" && "${GIT_ENV[@]}" git init -q -b main 2>/dev/null; cd "$1" && "${GIT_ENV[@]}" git add -A \
      && "${GIT_ENV[@]}" git -c user.name=lane -c user.email=lane@example.invalid commit -q -m base ) >/dev/null 2>&1
}
# base2 <dir>: the project of stories 1, 2 and 6 (minimist ^1.2.0 locked at 1.2.0, lodash 4.17.20 exact)
base2() {
  local a b
  a="$(lock_entry minimist 1.2.0)" && b="$(lock_entry lodash 4.17.20)" || return 1
  new_project "$1" '{"minimist":"^1.2.0","lodash":"4.17.20"}' 3 "${a}" "${b}"
}
# base3 <dir>: the clean project of stories 3, 7 and 9 (ms 2.1.3)
base3() {
  local a
  a="$(lock_entry ms 2.1.3)" || return 1
  new_project "$1" '{"ms":"2.1.3"}' 3 "${a}"
}
digest() { # <dir>: what a refusal must leave as it was
  ( cd "$1" && sha256sum package.json package-lock.json 2>/dev/null | cut -d' ' -f1 | tr '\n' ' '
    [[ -e node_modules ]] && printf 'tree ' || printf 'no-tree '
    find . -maxdepth 1 -name '.safe-bind-*' -print 2>/dev/null | tr '\n' ' '
    "${GIT_ENV[@]}" git status --porcelain 2>/dev/null | tr '\n' ' ' )
}

# --- one gated command -------------------------------------------------------------------------------------------------------------------------
G_STATUS=0; G_OUT=""; G_ERR=""
# gate_run <closed|terminal> <dir> <command...>: stdin is closed (no question can be asked, none can be answered), or is the terminal (the gate asks at /dev/tty; its
# captured stderr is mirrored there by the gate itself when it is not a terminal: safe_gate_mirror_stderr). Output goes to files; nothing is typed for anybody.
gate_run() {
  local stdin="$1" dir="$2"
  shift 2
  if [[ "${MODE}" == agent ]]; then stdin=closed; fi
  RUN_N=$(( RUN_N + 1 ))
  G_OUT="${WORK}/run-${RUN_N}.out"; G_ERR="${WORK}/run-${RUN_N}.err"
  note "run ${RUN_N} in ${dir##*/}: $* (stdin ${stdin})"
  if [[ "${stdin}" == closed ]]; then
    ( cd "${dir}" && timeout --foreground "${RUN_TIMEOUT}" "$@" </dev/null >"${G_OUT}" 2>"${G_ERR}" )
  else
    ( cd "${dir}" && timeout --foreground "${RUN_TIMEOUT}" "$@" >"${G_OUT}" 2>"${G_ERR}" )
  fi
  G_STATUS=$?
  if [[ -s "${MARKS}" ]]; then
    printf 'lane_acceptance: ABORT: an install-time script ran (%s): this script never lets one run\n' "$(tr '\n' ' ' < "${MARKS}")" >&2
    SCRIPT_RAN=1
  fi
}
last_line() { grep -v '^[[:space:]]*$' "${G_ERR}" 2>/dev/null | tail -n 1 | cut -c1-200; }
WHY=""
ck() { # <what must hold> <test command...>
  local d="$1"
  shift
  "$@" || WHY+="${WHY:+; }${d}"
}
t_status() { [[ "${G_STATUS}" == "$1" ]]; }
t_err() { grep -qE -- "$1" "${G_ERR}"; }
t_no_err() { ! grep -qE -- "$1" "${G_ERR}"; }
t_final_lane() { # <verb>: the final stderr line is the lane's refusal, and the only BLOCKED line
  [[ "$(last_line)" =~ ^safe:\ BLOCKED\ npm\ $1\ \[lane:\ project\]\ —\ .*\;\ details:\ safe\ explain$ ]] && [[ "$(grep -c '^safe: BLOCKED' "${G_ERR}")" == 1 ]]
}
t_no_question() { ! grep -qE '\[y/N\]|override deliberately|accept this exact artifact  \[|anything else cancels' "${G_ERR}" "${G_OUT}" 2>/dev/null; }
t_no_oneshot() { ! grep -qE '\[lane: one-shot|run this command on the one-shot route' "${G_ERR}"; }
t_same() { [[ "$1" == "$2" ]]; }
LANE_HINT=" (no line of the lane in the output: is the lane on, and is this the cutover's gate?)"
conclude() { # <story>: records ok or FAILED from WHY
  local s="$1"
  if (( SCRIPT_RAN )); then record "${s}" FAILED "an install-time script ran"; WHY=""; return; fi
  if [[ -z "${WHY}" ]]; then record "${s}" ok ""; return; fi
  grep -qE 'safe: project lane:|\[lane: project\]|\[lane: one-shot' "${G_ERR}" 2>/dev/null || WHY+="${LANE_HINT}"
  record "${s}" FAILED "exit ${G_STATUS}: $(last_line) — ${WHY}"
  WHY=""
}

# --- the stories --------------------------------------------------------------------------------------------------------------------------------
premise_base2() { # <story>: the base project's advisories; returns 1 (and records) when the premise is gone
  local s="$1"
  osv_has minimist 1.2.0 CRITICAL; case $? in 0) ;; 1) premise_gone "${s}" "${PREMISE_WHAT}: no critical advisory"; return 1 ;; *) premise_gone "${s}" "${PREMISE_WHAT}"; return 1 ;; esac
  osv_has lodash 4.17.20 HIGH; case $? in 0) ;; 1) premise_gone "${s}" "${PREMISE_WHAT}: no high advisory"; return 1 ;; *) premise_gone "${s}" "${PREMISE_WHAT}"; return 1 ;; esac
  return 0
}

story_2() {
  local dir="${WORK}/s2" before
  premise_base2 2 || return 0
  reg_version ms 2.1.3 >/dev/null 2>&1 || { premise_gone 2 "the registry does not answer for ms@2.1.3"; return 0; }
  base2 "${dir}" || { record 2 FAILED "the base project could not be built from the registry's metadata"; return 0; }
  before="$(digest "${dir}")"
  gate_run closed "${dir}" npm install --ignore-scripts ms@2.1.3
  ck "exit 0" t_status 0
  ck "the lane's advisories line says critical findings were already present" t_err '^safe: project lane: advisories: [0-9]+ fixed, [1-9][0-9]* already present \(highest: critical\)'
  ck "no BLOCKED line" t_no_err '^safe: BLOCKED'
  ck "no question" t_no_question
  ck "ms 2.1.3 is in the tree" jq -e '.version == "2.1.3"' "${dir}/node_modules/ms/package.json"
  ck "the lockfile holds ms 2.1.3" jq -e '.packages["node_modules/ms"].version == "2.1.3"' "${dir}/package-lock.json"
  ck "the project changed (the add was published)" test "$(digest "${dir}")" != "${before}"
  conclude 2
}

story_3() {
  local dir="${WORK}/s3" before
  reg_version mkdirp 0.5.1 | jq -e '.dependencies.minimist == "0.0.8"' >/dev/null 2>&1 || { premise_gone 3 "the registry's mkdirp@0.5.1 no longer declares minimist 0.0.8"; return 0; }
  osv_has minimist 0.0.8 CRITICAL; case $? in 0) ;; 1) premise_gone 3 "${PREMISE_WHAT}: no critical advisory"; return 0 ;; *) premise_gone 3 "${PREMISE_WHAT}"; return 0 ;; esac
  base3 "${dir}" || { record 3 FAILED "the base project could not be built"; return 0; }
  before="$(digest "${dir}")"
  gate_run closed "${dir}" npm install --ignore-scripts mkdirp@0.5.1
  ck "exit 104" t_status 104
  ck "the final line is the lane's, and the only BLOCKED line" t_final_lane install
  ck "it names the package, its version and the advisory id" t_err '^safe: BLOCKED npm install \[lane: project\] — the command introduces a blocking advisory: minimist@0\.0\.8 carries [A-Za-z0-9._-]+ \(critical\)'
  ck "it says what to hand the operator" t_err 'run the command at an operator terminal to accept that exact artifact'
  ck "no question" t_no_question
  ck "the project is as it was (files, tree, git status)" t_same "$(digest "${dir}")" "${before}"
  conclude 3
}

story_7() {
  local pkg ver stamp age chosen="" dir="${WORK}/s7" doc
  for pkg in @types/node @aws-sdk/types @aws-sdk/client-s3; do
    doc="${WORK}/packument.json"
    reg_packument "${pkg}" > "${doc}" 2>/dev/null || continue
    read -r ver stamp < <(jq -r '.time | del(.created, .modified) | to_entries | map(select(.key | test("^[0-9]+\\.[0-9]+\\.[0-9]+$"))) | max_by(.value) | "\(.key) \(.value)"' "${doc}" 2>/dev/null)
    [[ -n "${ver:-}" && -n "${stamp:-}" ]] || continue
    age=$(( $(date +%s) - $(date -d "${stamp}" +%s 2>/dev/null || echo 0) ))
    if (( age > 0 && age < 172800 )); then chosen="${pkg}@${ver}"; break; fi
    note "story 7: ${pkg}@${ver} was published ${stamp} (${age}s ago): not young enough"
  done
  [[ -n "${chosen}" ]] || { premise_gone 7 "none of @types/node, @aws-sdk/types, @aws-sdk/client-s3 published a version in the last 2 days (read from the registry's time map)"; return 0; }
  note "story 7: chose ${chosen} (published ${stamp}; these packages publish nearly daily and carry no install script)"
  base3 "${dir}" || { record 7 FAILED "the base project could not be built"; return 0; }
  gate_run closed "${dir}" npm install --ignore-scripts "${chosen}"
  if (( G_STATUS == 102 )) && t_err 'fresh release inside the Socket window'; then
    record 7 "not shown" "${chosen} is inside the cooldown AND Socket's fresh window: the gate needs the operator's consent for the Socket reading (exit 102) before the cooldown date can be shown; not forced"
    return 0
  fi
  if (( G_STATUS == 0 )); then
    record 7 "not shown" "${chosen} (published ${stamp}) was installed: this machine's cooldown window is shorter than its age"
    return 0
  fi
  ck "exit 100" t_status 100
  ck "the final line is the lane's, and the only BLOCKED line" t_final_lane install
  ck "it names the version, when it was published, the window, and the date it becomes installable" t_err "^safe: BLOCKED npm install \\[lane: project\\] — ${chosen//./\\.} was published [0-9T:.Z-]+ and is inside the [0-9]+-day cooldown; it becomes installable on 20[0-9]{2}-[0-9]{2}-[0-9]{2}T"
  ck "no question" t_no_question
  ck "no tree was written" test ! -e "${dir}/node_modules"
  conclude 7
  note "story 7 (second half): the young version that is the fix of an advisory installs — cannot be staged on demand; held by case_project_lane_cooldown_security_fix_waiver_is_differential and case_project_lane_socket_a_young_named_fix_installs_under_exempt_and_waits_under_enforce (tests/install/run.sh)"
}

# one case of story 9: <label> <expected status> <verb> <fragment regex> <command...> on a fresh clone of the clean base project (case d overrides the project)
STORY9_BAD=()
case9() {
  local label="$1" status="$2" verb="$3" fragment="$4" dir="$5"
  shift 5
  local before
  before="$(digest "${dir}")"
  gate_run closed "${dir}" "$@"
  WHY=""
  ck "exit ${status}" t_status "${status}"
  ck "the final line is the lane's, and the only BLOCKED line" t_final_lane "${verb}"
  ck "the refusal for that cause (${fragment})" t_err "${fragment}"
  ck "not the one-shot route" t_no_oneshot
  ck "no question" t_no_question
  ck "the project is as it was" t_same "$(digest "${dir}")" "${before}"
  if [[ -n "${WHY}" ]]; then
    grep -qE 'safe: project lane:|\[lane: project\]|\[lane: one-shot' "${G_ERR}" 2>/dev/null || WHY+="${LANE_HINT}"
    STORY9_BAD+=("${label}: exit ${G_STATUS}: $(last_line) — ${WHY}")
  fi
  WHY=""
}
story_9() {
  local dir
  reg_version mkdirp 0.5.1 | jq -e '.dependencies.minimist == "0.0.8"' >/dev/null 2>&1 || { premise_gone 9 "the registry's mkdirp@0.5.1 no longer declares minimist 0.0.8"; return 0; }
  osv_has minimist 0.0.8 CRITICAL; case $? in 0) ;; 1) premise_gone 9 "${PREMISE_WHAT}: no critical advisory"; return 0 ;; *) premise_gone 9 "${PREMISE_WHAT}"; return 0 ;; esac
  STORY9_BAD=()
  dir="${WORK}/s9a"; base3 "${dir}" || { record 9 FAILED "the base project could not be built"; return 0; }
  case9 "a flag (--legacy-peer-deps)" 100 install 'is not covered by the project lane' "${dir}" npm install --ignore-scripts --legacy-peer-deps mkdirp@0.5.1
  (( SCRIPT_RAN )) || {
  dir="${WORK}/s9b"; base3 "${dir}" || { record 9 FAILED "the base project could not be built"; return 0; }
  case9 "an environment setting (npm_config_before)" 100 install 'a before date' "${dir}" env npm_config_before=2030-01-01 npm install --ignore-scripts mkdirp@0.5.1
  dir="${WORK}/s9c"; base3 "${dir}" || { record 9 FAILED "the base project could not be built"; return 0; }
  # a setting the lane refuses as text and that has nothing to do with scripts: this script never writes a setting that would turn them on
  printf 'package-lock=false\n' > "${dir}/.npmrc"   # uncommitted
  case9 "an uncommitted project .npmrc (package-lock=false)" 100 install '\.npmrc line 1' "${dir}" npm install --ignore-scripts mkdirp@0.5.1
  dir="${WORK}/s9d"; base3 "${dir}" || { record 9 FAILED "the base project could not be built"; return 0; }
  local mm
  mm="$(lock_entry minimist 0.0.8)" || { record 9 FAILED "minimist@0.0.8 could not be read from the registry"; return 0; }
  jq --argjson e "${mm}" '.packages += $e | .packages[""].dependencies.minimist = "0.0.8"' "${dir}/package-lock.json" > "${dir}/package-lock.json.new" && mv "${dir}/package-lock.json.new" "${dir}/package-lock.json"
  jq '.dependencies.minimist = "0.0.8"' "${dir}/package.json" > "${dir}/package.json.new" && mv "${dir}/package.json.new" "${dir}/package.json"   # both uncommitted
  case9 "a lockfile edited by hand (minimist@0.0.8 added, uncommitted), npm ci" 104 ci 'minimist@0\.0\.8 carries [A-Za-z0-9._-]+ \(critical\)' "${dir}" npm ci --ignore-scripts
  }
  if (( SCRIPT_RAN )); then record 9 FAILED "an install-time script ran"
  elif (( ${#STORY9_BAD[@]} )); then record 9 FAILED "$(printf '%s | ' "${STORY9_BAD[@]}")"
  else record 9 ok "a flag, an environment setting, an uncommitted .npmrc and a hand-edited lockfile were each refused in the lane's own line, none on the one-shot route"; fi
}

story_8() {
  record 8 "not shown" "cannot be staged on the installed gate (it needs a registry that answers differently between the projection and the install); held by tests/live/project_lane_binding.sh, scenario B, which this script does not run"
}

# --- operator stories -----------------------------------------------------------------------------------------------------------------------------
tell() { printf '\n=== %s\n' "$*" >&2; }

story_1() {
  local dir="${WORK}/s1" v
  premise_base2 1 || return 0
  reg_packument minimist 2>/dev/null | jq -e '[.versions | keys[] | select(test("^1\\.2\\.([6-9]|[1-9][0-9]+)$"))] | length > 0' >/dev/null 2>&1 \
    || { premise_gone 1 "the registry holds no minimist 1.2.x >= 1.2.6"; return 0; }
  base2 "${dir}" || { record 1 FAILED "the base project could not be built"; return 0; }
  tell "story 1: npm update on a project with a critical and a high advisory. You will be asked nothing (the command runs with stdin closed: a question would fail the story)."
  gate_run closed "${dir}" npm update --ignore-scripts
  ck "exit 0" t_status 0
  ck "the lane says what the update fixed and what remains (the exact pin keeps lodash's high)" t_err '^safe: project lane: advisories: [1-9][0-9]* fixed, [1-9][0-9]* already present \(highest: high\)'
  ck "one package changed" t_err '^safe: project lane: npm update: 0 packages added, 1 changed, 0 removed'
  ck "no BLOCKED line" t_no_err '^safe: BLOCKED'
  ck "no question" t_no_question
  v="$(jq -r '.packages["node_modules/minimist"].version' "${dir}/package-lock.json" 2>/dev/null)"
  ck "minimist moved to a fixed version (>= 1.2.6), got ${v:-none}" test "$(printf '%s\n1.2.6\n' "${v:-0}" | sort -V | head -n 1)" == 1.2.6
  ck "lodash stayed at 4.17.20 (exact pin)" jq -e '.packages["node_modules/lodash"].version == "4.17.20"' "${dir}/package-lock.json"
  conclude 1
}

story_6() {
  local origin="${WORK}/s6-origin" clone="${WORK}/s6"
  premise_base2 6 || return 0
  base2 "${origin}" || { record 6 FAILED "the base project could not be built"; return 0; }
  git clone -q "${origin}" "${clone}" || { record 6 FAILED "the clone failed"; return 0; }
  tell "story 6: npm ci in a fresh clone of a project whose committed lockfile carries a critical and a high advisory. You will be asked nothing (stdin closed)."
  gate_run closed "${clone}" npm ci --ignore-scripts
  ck "exit 0" t_status 0
  ck "the lane says what ci counts and that malice was checked over the whole lockfile" t_err '^safe: project lane: npm ci: [0-9]+ entries of the lockfile (checked for malice|submitted for the malice check)'
  ck "the advisories it carries are reported, from the committed baseline" t_err 'baseline: committed; [1-9][0-9]* advisories already present'
  ck "no BLOCKED line" t_no_err '^safe: BLOCKED'
  ck "no question" t_no_question
  ck "minimist is in the tree" test -f "${clone}/node_modules/minimist/package.json"
  conclude 6
}

ask_tty() { # <prompt> -> the answer, read from the terminal only (never from a pipe)
  local reply
  [[ -t 0 ]] || return 1
  printf '%s' "$1" >/dev/tty
  IFS= read -r reply </dev/tty || return 1
  printf '%s' "${reply}"
}

story_4() {
  local a="${WORK}/s4a" b="${WORK}/s4b" answer
  osv_has lodash 4.17.20 HIGH; case $? in 0) ;; 1) premise_gone 4 "${PREMISE_WHAT}: no high advisory"; return 0 ;; *) premise_gone 4 "${PREMISE_WHAT}"; return 0 ;; esac
  osv_lacks lodash 4.17.20 CRITICAL; case $? in 0) ;; 1) premise_gone 4 "${PREMISE_WHAT}: a critical advisory makes it a BLOCK (story 3's path), not the high override this story shows"; return 0 ;; *) premise_gone 4 "${PREMISE_WHAT}"; return 0 ;; esac
  new_project "${a}" '{}' 3 '{}' || { record 4 FAILED "project A could not be built"; return 0; }
  new_project "${b}" '{}' 3 '{}' || { record 4 FAILED "project B could not be built"; return 0; }
  tell "story 4: an introduced HIGH advisory is accepted once.
   THIS LEAVES one approval for lodash@4.17.20 (and a receipt) in YOUR stores: the 'approvals' map of install-known.json, in the run directory under safe's configuration root
   (docs/configuration.md: removing that entry withdraws the consent; no command does it). The receipt: echo '{\"identities\":[{\"name\":\"lodash\",\"version\":\"4.17.20\",\"host\":\"registry.npmjs.org\"}]}' | safe audit lane-revoke
   This script runs neither.
   ON A MACHINE THAT SIGNS EXPORTS: an install you confirm is an install allowance in your NEXT signed statement (safe run host-allow export --sign), and
   followers then install lodash@4.17.20 unattended. Withdraw the approval and the receipt BEFORE you sign again, or skip this story.
   The gate will list the artifact and ask:  safe: override deliberately? [y] accept this exact artifact  [a] accept and grant host execution  [N] cancel:
   ANSWER  y   (accepts this exact artifact and nothing else; NOT a, which also records a standing host-allow grant)."
  answer="$(ask_tty 'Type "go" to run the first command (anything else skips story 4): ')" || answer=""
  if [[ "${answer}" != go ]]; then record 4 "not shown" "the operator did not start it (nothing was run, nothing was left)"; return 0; fi
  gate_run terminal "${a}" npm install --ignore-scripts lodash@4.17.20
  local first_status="${G_STATUS}"
  answer="$(ask_tty 'Did the gate ask you the question above (y/n)? ')" || answer=""
  ck "the first command exits 0 after your answer (got ${first_status})" test "${first_status}" == 0
  ck "the operator saw the gate's prompt (an approval that already existed would have made it silent; answered '${answer}')" test "${answer}" == y
  ck "lodash 4.17.20 is in the tree of A" jq -e '.version == "4.17.20"' "${a}/node_modules/lodash/package.json"
  gate_run closed "${b}" npm install --ignore-scripts lodash@4.17.20
  ck "the same command in a second fresh project, with stdin closed (it cannot be asked), exits 0 (got ${G_STATUS})" t_status 0
  ck "no question the second time" t_no_question
  ck "lodash 4.17.20 is in the tree of B" jq -e '.version == "4.17.20"' "${b}/node_modules/lodash/package.json"
  conclude 4
  note "story 4 left an approval for lodash@4.17.20 in your stores; withdraw it as printed above"
}

story_5() {
  local dir="${WORK}/s5" answer listing
  reg_version debug 4.3.4 | jq -e '.dependencies.ms == "2.1.2"' >/dev/null 2>&1 || { premise_gone 5 "the registry's debug@4.3.4 no longer declares ms 2.1.2"; return 0; }
  listing="$(safe run block list 2>/dev/null </dev/null)" || { record 5 FAILED "safe run block list failed: the blocklist cannot be read"; return 0; }
  if awk 'NR > 1 {print $1}' <<<"${listing}" | grep -qx 'ms'; then
    premise_gone 5 "your blocklist already names ms: this script would not own that entry and does not touch it"
    return 0
  fi
  new_project "${dir}" '{}' 3 '{}' || { record 5 FAILED "the project could not be built"; return 0; }
  tell "story 5: a blocklist entry anywhere in the graph blocks. THIS WRITES YOUR BLOCKLIST.
   Step 1 adds a package-level block for  ms  (every version) with: safe run block add ms
   Step 2 runs: npm install --ignore-scripts debug@4.3.4  (debug depends on ms 2.1.2). The gate refuses 104 and offers an override:
         safe: ms@2.1.2 is BLOCKED: this host's blocklist names it; this override is never recorded.
         safe: type ms@2.1.2 to install once anyway; anything else cancels:      -> press ENTER (decline)
   Step 4 removes the block (an exit trap does it too, whatever happens) and shows it is gone.
   If safe run block add|remove asks you for a confirmation of its own, answer it here."
  answer="$(ask_tty 'Type the word "blocklist" to add the block (anything else skips story 5): ')" || answer=""
  if [[ "${answer}" != blocklist ]]; then record 5 "not shown" "the operator did not confirm; nothing was written"; return 0; fi
  if ! safe run block add ms; then record 5 FAILED "safe run block add ms failed"; return 0; fi
  BLOCK_ADDED=1
  gate_run terminal "${dir}" npm install --ignore-scripts debug@4.3.4
  ck "exit 104" t_status 104
  ck "the block is named apart, with its identifier, in the lane's final line" t_err '^safe: BLOCKED npm install \[lane: project\] — blocklist entry on ms@2\.1\.2 \(.+\)'
  ck "the final line is the lane's, and the only BLOCKED line" t_final_lane install
  ck "the gate's own override text names the host's blocklist" t_err "ms@2\\.1\\.2 is BLOCKED: this host's blocklist names it; this override is never recorded"
  ck "no advisory is named for it" t_no_err 'ms@2\.1\.2 carries'
  ck "nothing was installed" test ! -e "${dir}/node_modules"
  if safe run block remove ms; then BLOCK_ADDED=0; else note "safe run block remove ms FAILED: the exit trap will try again"; fi
  listing="$(safe run block list 2>/dev/null </dev/null)" || listing=""
  ck "the block is gone from safe run block list" bash -c '! awk "NR > 1 {print \$1}" <<<"$1" | grep -qx ms' _ "${listing}"
  conclude 5
}

story_10() {
  local dir="${WORK}/s10" a
  a="$(lock_entry ms 2.1.3)" || { premise_gone 10 "the registry does not answer for ms@2.1.3"; return 0; }
  new_project "${dir}" '{"ms":"2.1.3"}' 1 "${a}" || { record 10 FAILED "the project could not be built"; return 0; }
  jq -e '.lockfileVersion == 1' "${dir}/package-lock.json" >/dev/null || { record 10 FAILED "the version 1 lockfile could not be built"; return 0; }
  tell "story 10: a committed version 1 lockfile is a shape the lane does not support: npm ci goes to today's gate, after one line.
   Today's gate audits the lockfile's package (ms@2.1.3). It may ask you its own questions (a WARN or a consent ask: 'override deliberately?' / '[y/N]'):
   answer as you see fit. The story is the line, and that the command completes; a refusal by today's gate fails it and says so."
  gate_run terminal "${dir}" npm ci --ignore-scripts
  ck "exactly one one-shot line" test "$(grep -c '^safe: project lane: npm ci \[lane: one-shot' "${G_ERR}")" == 1
  ck "the one-shot line says the closure was not judged" t_err '^safe: project lane: npm ci \[lane: one-shot, .*is not a version 2 or 3 lockfile.*\] — the closure is not judged on this route$'
  ck "no lane refusal" t_no_err '\[lane: project\]'
  ck "the command completes on today's gate (exit 0)" t_status 0
  ck "ms is in the tree" test -f "${dir}/node_modules/ms/package.json"
  conclude 10
}

# --- the run -----------------------------------------------------------------------------------------------------------------------------------
if ! curl -fsS --max-time 15 -o /dev/null https://registry.npmjs.org/ms; then printf 'SKIP: the npm registry is not reachable\n'; exit 0; fi
SAFE_VERSION_LINE="$(safe --version 2>&1 | head -n 1)"
NPM_VERSION="$(npm --version 2>/dev/null | tail -n 1)"
NODE_VERSION="$(node --version 2>/dev/null | head -n 1)"
# the lane's state: `safe doctor` says it in one line once the cutover's branch is in; until then this is an assumption, and every story asserts the lane's own output
DOCTOR_LANE="$(safe doctor 2>&1 </dev/null | grep -iE 'project[ _]lane' | head -n 1)"
if [[ -n "${DOCTOR_LANE}" ]]; then LANE_STATE="safe doctor says: ${DOCTOR_LANE}"
else LANE_STATE="ASSUMED on (the cutover's default): this safe's doctor does not state it; each story asserts the lane's own output, so a lane that is off fails them with a hint"; fi
printf '# mode: %s; safe: %s; npm: %s (first on PATH: %s); node: %s\n# lane: %s\n' "${MODE}" "${SAFE_VERSION_LINE}" "${NPM_VERSION}" "${npm_first}" "${NODE_VERSION}" "${LANE_STATE}"

for s in "${STORIES[@]}"; do
  "story_${s}"
  (( SCRIPT_RAN == 0 )) || break
done

shown=(); notshown=(); gone=(); failed=()
for r in "${RESULTS[@]}"; do
  IFS='|' read -r n st detail <<<"${r}"
  case "${st}" in
    ok) shown+=("${n}") ;;
    "not shown") notshown+=("${n} (${detail})") ;;
    "premise gone") gone+=("${n} (${detail})") ;;
    FAILED) failed+=("${n}") ;;
  esac
done
REPORT="${WORK}/lane-acceptance.md"
{
  printf '\n### Lane acceptance on the installed gate (--%s)\n\n' "${MODE}"
  printf -- '- safe: %s; npm: %s; node: %s\n- lane: %s\n- date: %s (UTC)\n' "${SAFE_VERSION_LINE}" "${NPM_VERSION}" "${NODE_VERSION}" "${LANE_STATE}" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf -- '- stories shown (ok): %s\n' "${shown[*]:-none}"
  printf -- '- stories not shown: %s\n' "$(printf '%s; ' "${notshown[@]:-none}")"
  printf -- '- premise gone: %s\n' "$(printf '%s; ' "${gone[@]:-none}")"
  printf -- '- FAILED: %s\n' "${failed[*]:-none}"
  printf -- '- the other mode (--%s) covers stories %s\n' "$([[ ${MODE} == agent ]] && echo operator || echo agent)" "$([[ ${MODE} == agent ]] && echo "${OPERATOR_STORIES[*]}" || echo "${AGENT_STORIES[*]}")"
} | tee "${REPORT}"
printf '# the same, in %s (removed with the scratch unless SAFE_LIVE_KEEP=1)\n' "${REPORT}"
(( SCRIPT_RAN == 0 )) || exit 3
(( FAILED == 0 ))
