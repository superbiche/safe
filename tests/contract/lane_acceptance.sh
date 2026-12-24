#!/usr/bin/env bash
# The report of tests/live/lane_acceptance.sh (ticket 2768): what that script says when the gate refuses. It is run by hand against the gate installed on a machine, never by the
# aggregate, so nothing else sees a report that misleads. Here the script itself runs, whole, over stand-ins: an `npm` that answers as the gate does (and is marked as its wrapper, which
# the script asks), a `safe`, a `node`, and a `curl` that serves the registry's and OSV's documents. PATH holds them and the system directories, the home is the suite's: no installed gate,
# no registry and no store of the machine is in reach. Its operator half needs a terminal: python's pty gives it one, and no question is answered there.
#
#   1. the gate's final line is whole in a story's line and in the summary;
#   2. a gate that cannot run the lane on the machine is said once, before the stories;
#   3. the summary and the plan name what the stories of the run can leave, not another story's.

set -uo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1
exec </dev/null

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT="$ROOT/tests/live/lane_acceptance.sh"
PASS_COUNT=0
FAIL_COUNT=0
pass() { printf 'ok - %s\n' "$*"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { printf 'not ok - %s\n' "$*" >&2; FAIL_COUNT=$((FAIL_COUNT + 1)); }

TEST_ROOT="$(mktemp -d "$SAFE_TEST_ROOT/lane-acceptance.XXXXXX")"
STUBS="$TEST_ROOT/stubs"
mkdir -p "$STUBS"

# Two refusals of the lane, with what to do at the end: the gate's own line for an npmrc it does not carry, and one as long for a story. Both pass the 200 characters a report was cut to.
MACHINE_REFUSAL='npm setting foo expands ${NOT_SET_HERE}, which can only be carried to credential and transport settings is not covered by the project lane; change the command, or the project, to a form the lane covers (npm install or npm update on registry packages), then retry; at their terminal the operator can confirm running this one command on the one-shot route; details: safe explain'
STORY_REFUSAL='some other cause that is not the one the story shows, told at the length the lane tells its causes, with the name of the setting or of the artifact, the place it was read from and why the lane does not go on with it, so that the way out comes well after two hundred characters; use a literal value and retry; details: safe explain'

# npm, as the gate's wrapper: LANE_STUB says how the gate behaves (machine: every command refused; stories: a command that installs nothing passes and an add is refused; accept: an
# add passes, with the line of an answer given at the terminal; hang), and each gated command goes to LANE_STUB_LOG.
cat > "$STUBS/npm" <<'SH'
#!/bin/bash
# safe-gate-wrapper v1 tool=npm
case "$1 ${2:-} ${3:-}" in
  'config get registry') echo https://registry.npmjs.org/; exit 0 ;;
  'config get '*) echo undefined; exit 0 ;;
  '--version '*) echo 12.2.0; exit 0 ;;
esac
printf '%s: %s\n' "${PWD##*/}" "$*" >> "$LANE_STUB_LOG"
refuse() { printf 'npm notice before the end\nsafe: BLOCKED npm %s [lane: project] — %s\n\n' "$1" "$2" >&2; exit 100; }
case "$LANE_STUB" in
  machine) refuse "$1" "$LANE_STUB_LINE" ;;
  hang) sleep 30; exit 0 ;;
  silent) exit 7 ;;
esac
if [[ "${!#}" != *@* && "${PWD##*/}" != s9* ]]; then echo 'up to date'; exit 0; fi
[[ "$LANE_STUB" == accept ]] || refuse "$1" "$LANE_STUB_LINE"
spec="${!#}"
mkdir -p "node_modules/${spec%@*}"
printf '{"name":"%s","version":"%s"}\n' "${spec%@*}" "${spec##*@}" > "node_modules/${spec%@*}/package.json"
[[ ! -t 0 ]] || echo 'safe: project lane: every class left was resolved at your terminal; the decision is clear' >&2
SH
cat > "$STUBS/safe" <<'SH'
#!/bin/bash
case "$1" in
  --version) echo 'safe 0.0.0-stand-in' ;;
  doctor) printf 'install.socket.mode: never\nproject lane: on\n' ;;
  *) printf 'unexpected: safe %s\n' "$*" >> "$LANE_STUB_LOG"; exit 9 ;;
esac
SH
printf '#!/bin/bash\necho v0.0.0-stand-in\n' > "$STUBS/node"
cat > "$STUBS/curl" <<'SH'
#!/bin/bash
url="${!#}" data=""
while (( $# )); do [[ "$1" != -d ]] || data="$2"; shift; done
entry() { printf '{"name":"%s","version":"%s","dependencies":%s,"dist":{"tarball":"https://registry.npmjs.org/%s/-/%s-%s.tgz","integrity":"sha512-stand-in"}}\n' "$1" "$2" "$3" "$1" "$1" "$2"; }
case "$url" in
  https://registry.npmjs.org/ms) ;;
  https://registry.npmjs.org/ms/2.1.3) entry ms 2.1.3 '{}' ;;
  https://registry.npmjs.org/mkdirp/0.5.1) entry mkdirp 0.5.1 '{"minimist":"0.0.8"}' ;;
  https://registry.npmjs.org/minimist/0.0.8) entry minimist 0.0.8 '{}' ;;
  https://api.osv.dev/v1/query)
    case "$data" in
      *'"lodash"'*'"4.17.20"'*) echo '{"vulns":[{"id":"GHSA-high","database_specific":{"severity":"HIGH"}}]}' ;;
      *'"minimist"'*'"0.0.8"'*) echo '{"vulns":[{"id":"GHSA-critical","database_specific":{"severity":"CRITICAL"}}]}' ;;
      *) echo '{}' ;;
    esac ;;
  *) printf 'unexpected: curl %s\n' "$url" >> "$LANE_STUB_LOG"; exit 22 ;;
esac
SH
chmod +x "$STUBS"/*

# run_agent|run_operator <case> <stand-in> <refusal> <script arguments>: OUT holds what the script printed (both streams, no carriage returns), LOG the gated commands, KEPT the scratch it left.
# The terminal has a deadline: nothing types there, so a script that asks a word of its own would wait for ever.
prepare() { C="$TEST_ROOT/$1"; OUT="$C/out"; LOG="$C/log"; mkdir -p "$C/tmp" "$C/runtime"; : > "$LOG"; }
run_agent() {
  prepare "$1"; RC=0
  env PATH="$STUBS:/usr/bin:/bin" TMPDIR="$C/tmp" XDG_RUNTIME_DIR="$C/runtime" CLAUDECODE=1 SAFE_LIVE_NETWORK=1 LANE_ACCEPTANCE_RUN_TIMEOUT="${DEADLINE:-60}" \
    LANE_STUB="$2" LANE_STUB_LINE="$3" LANE_STUB_LOG="$LOG" bash "$SCRIPT" --installed-gate --agent "${@:4}" > "$OUT" 2>&1 || RC=$?
  KEPT="$(ls -A "$C/tmp")"
}
run_operator() {
  prepare "$1"; RC=0
  env -u CLAUDECODE -u CODEX_THREAD_ID -u CODEX_CI -u OPENCODE PATH="$STUBS:/usr/bin:/bin" TMPDIR="$C/tmp" XDG_RUNTIME_DIR="$C/runtime" SAFE_LIVE_NETWORK=1 LANE_ACCEPTANCE_RUN_TIMEOUT=60 \
    LANE_STUB="$2" LANE_STUB_LINE="$3" LANE_STUB_LOG="$LOG" \
    timeout --kill-after=5 60 python3 -c 'import os,pty,sys; sys.exit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[1:])))' bash "$SCRIPT" --installed-gate --operator "${@:4}" > "$OUT.raw" 2>&1 || RC=$?
  tr -d '\r' < "$OUT.raw" > "$OUT"
  KEPT="$(ls -A "$C/tmp")"
}
show() { printf 'exit %s, scratch left: %s\n' "$RC" "${KEPT:-none}" >&2; cat "$OUT" "$LOG" >&2; }
line_of() { grep -F -- "$1" "$OUT"; }
clean_log() { ! grep -q '^unexpected' "$LOG"; }

# --- 1. the gate's line, whole ------------------------------------------------------------------------------------------------------------------------
case_the_final_line_of_a_failed_story_is_whole_in_its_line_and_in_the_summary() {
  local line="exit 100: safe: BLOCKED npm install [lane: project] — $STORY_REFUSAL — "
  run_agent whole stories "$STORY_REFUSAL" --story 3
  [[ "$RC" == 1 && -z "$KEPT" ]] && clean_log && [[ "$(line_of 'story 3: FAILED')" == "story 3: FAILED — ${line}"* && "$(line_of '- FAILED:')" == "- FAILED: 3 (${line}"* ]] \
    || { show; fail "$FUNCNAME"; return; }
  pass "$FUNCNAME"
}

# story 9 runs four commands and reports each on its own way
case_story_9_carries_the_whole_line_of_each_command() {
  local where n
  run_agent whole9 stories "$STORY_REFUSAL" --story 9
  for where in 'story 9: FAILED' '- FAILED:'; do
    n="$(line_of "$where" | grep -oF -- "$STORY_REFUSAL" | wc -l)"
    [[ "$n" == 4 ]] || { show; fail "$FUNCNAME: ${n} whole lines in '${where}', 4 commands ran"; return; }
  done
  pass "$FUNCNAME"
}

# --- 2. the machine, said once ------------------------------------------------------------------------------------------------------------------------
# said_once <case name> <what follows "cannot run on this machine: ">: one line, no story, no summary, no complaint of a tool about a file that was never built
said_once() {
  [[ "$(grep -cF 'the lane cannot run on this machine' "$OUT")" == 1 && "$(line_of 'the lane cannot run on this machine')" == "lane_acceptance: the lane cannot run on this machine: $2" ]] \
    && ! grep -qE '^story [0-9]|^### |^- FAILED|jq: error' "$OUT" && [[ "$(grep -c . "$LOG")" == 1 ]] && clean_log && return 0
  show; fail "$1"; return 1
}
case_a_refusal_of_the_machine_stops_the_run_before_the_stories() {
  local mode
  for mode in agent operator; do
    "run_$mode" "machine-$mode" machine "$MACHINE_REFUSAL"
    said_once "$FUNCNAME ($mode)" "safe: BLOCKED npm ci [lane: project] — $MACHINE_REFUSAL" || return
    [[ "$RC" == 2 && -z "$KEPT" && "$(cat "$LOG")" == 'precheck: ci --ignore-scripts --no-audit --no-fund' ]] || { show; fail "$FUNCNAME ($mode): exit, scratch or command"; return; }
  done
  pass "$FUNCNAME"
}

case_a_gate_that_says_nothing_or_does_not_end_is_said_once_too() {
  run_agent silent silent ''
  said_once "$FUNCNAME (silent)" 'exit 7, with nothing on stderr' || return
  [[ "$RC" == 2 && -z "$KEPT" ]] || { fail "$FUNCNAME (silent): exit $RC"; return; }
  DEADLINE=1 run_agent hang hang ''
  # a gated command that ran past its deadline may still be writing: the scratch stays, as after a story
  said_once "$FUNCNAME (hang)" 'a command that installs nothing ran past 1s and was ended' || return
  [[ "$RC" == 1 && -n "$KEPT" ]] || { fail "$FUNCNAME (hang): exit $RC"; return; }
  pass "$FUNCNAME"
}

case_a_gate_that_runs_the_lane_goes_on_to_the_stories() {
  run_agent goes-on stories "$STORY_REFUSAL" --story 8 --story 3
  [[ "$(head -n 1 "$LOG")" == 'precheck: ci --ignore-scripts --no-audit --no-fund' && "$(sed -n 2p "$LOG")" == 's3: install '*'mkdirp@0.5.1' ]] \
    && ! grep -qF 'cannot run on this machine' "$OUT" && [[ -n "$(line_of 'story 8: not shown')" && -n "$(line_of 'story 3: FAILED')" ]] || { show; fail "$FUNCNAME"; return; }
  pass "$FUNCNAME"
}

# --- 3. what the run can have left ---------------------------------------------------------------------------------------------------------------------
LEFT='- what this run can have left: the npm cache; audit receipts, lockfile baseline records, Socket cache entries and lines of the append-only logs of the installed gate (not removed)'
case_the_summary_names_what_the_stories_of_the_run_leave() {
  run_agent left-agent stories "$STORY_REFUSAL" --story 8
  [[ "$RC" == 0 && "$(line_of 'can have left')" == "$LEFT" && "$(line_of '- FAILED:')" == '- FAILED: none; ' ]] || { show; fail "$FUNCNAME (agent)"; return; }
  run_operator left-operator accept '' --story 4
  [[ "$RC" == 0 && -n "$(line_of 'story 4: ok')" && "$(line_of 'can have left')" == "$LEFT; story 4: one approval for lodash@4.17.20 and its receipt "* && "$(line_of 'can have left')" != *'story 5'* ]] \
    && clean_log || { show; fail "$FUNCNAME (operator)"; return; }
  pass "$FUNCNAME"
}

case_the_plan_names_what_the_stories_of_the_run_leave() {
  local args want got bad=""
  while IFS='|' read -r args want; do
    # shellcheck disable=SC2086 # the arguments of the row
    got="$(PATH="$STUBS:/usr/bin:/bin" LANE_STUB_LOG="$TEST_ROOT/plan.log" bash "$SCRIPT" --plan $args | grep '^what the run can leave' | grep -oE '; story [0-9]+' | tr -d ';\n')"
    [[ "$got" == "$want" ]] || bad+="${bad:+; }--plan ${args}:${got:- none}"
  done <<'ROWS'
--agent|
--operator --story 1|
--operator --story 5| story 5
--operator| story 4 story 5
| story 4 story 5
ROWS
  [[ -z "$bad" && ! -e "$TEST_ROOT/plan.log" ]] || { fail "$FUNCNAME: $bad"; return; }
  pass "$FUNCNAME"
}

case_the_final_line_of_a_failed_story_is_whole_in_its_line_and_in_the_summary
case_story_9_carries_the_whole_line_of_each_command
case_a_refusal_of_the_machine_stops_the_run_before_the_stories
case_a_gate_that_says_nothing_or_does_not_end_is_said_once_too
case_a_gate_that_runs_the_lane_goes_on_to_the_stories
case_the_summary_names_what_the_stories_of_the_run_leave
case_the_plan_names_what_the_stories_of_the_run_leave

printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
