#!/usr/bin/env bash
# LIVE acceptance (opt-in, network, THE INSTALLED GATE) — ticket 1641: "every user story of the spec passes against the installed gate on a real project".
#
# Unlike every other suite of this repository, this script has no layout and no scratch roots: its subject is the gate installed on THIS machine (`npm` and `safe`
# on the caller's PATH), with the machine's own npm and npm configuration, the real registry and the real advisory reading (OSV). Run it after a release is
# installed (each machine of the fleet, each ecosystem's slice), never from the hermetic aggregate (tests/run-all.sh excludes it).
# SAFE_TEST_INSTALLED_GATE_MARKER: the one script that does not isolate the home, on purpose; tests/contract/home_isolation.sh allows it by name and holds
# its two opt-ins and its exclusion from the aggregate.
#
# It needs BOTH `SAFE_LIVE_NETWORK=1` and `--installed-gate`; with a mode and without both opt-ins it prints SKIP and exits 0 (`--plan` starts nothing and needs neither); with no mode it exits 2.
#
#   --agent      for an agent session (an agent marker is set, or stdin is not a terminal). Holds that NO story asks a question: every command runs with stdin closed
#                and a story that would need an answer fails. Stories 2, 3, 7, 9 (and 8, which it names and does not stage).
#   --operator   for the operator at their terminal (stdin is a terminal, no agent marker). Before each command it says what the gate will ask and what to answer
#                (the answer alone, as the last lines before the command starts); what happened at the terminal is read from the gate's own lines, never asked;
#                the operator answers the gate's own prompt (the gate reads /dev/tty, and mirrors its stderr there when it is captured: safe_gate_operator_terminal,
#                safe_gate_tty_printf, safe_gate_mirror_stderr in lib/gate-lib.sh). This script never answers for the operator and never manufactures a terminal.
#                Stories 1, 6, 4, 5, 10.
#   --story N    run only story N (repeatable). --plan prints each story with its exact commands and what the operator would be asked, and starts nothing.
#                Naming story 4 or 5 this way is the confirmation of what it leaves or writes: the script asks no word of its own (a full --operator run does),
#                so the only question the operator answers is the gate's.
#
# Every project is a fresh git work tree under one scratch directory; every command carries --ignore-scripts --no-audit --no-fund. Lockfiles a story starts from are BUILT
# here from the registry's metadata (resolved URL and integrity read at run time), never written by hand and never produced by an npm command (the gate would judge it).
# Each story first checks its PREMISE by reading the registry and OSV over HTTPS; a premise that no longer holds is reported `premise gone` with what was read and
# the story is skipped (that is not the gate failing). Output: one line per story (ok | FAILED | premise gone | not shown), then a summary to paste into a pull request.
# A failed story carries the gate's final line whole in both: what to do about a refusal is at its end.
#
# THE PRE-CHECK. Before the stories, one `npm ci` with stdin closed in a project that installs nothing: no story's premise, no package and no finding is in it. A gate that
# refuses it refuses this machine (an npm configuration the lane does not carry, an npm it cannot follow), and would refuse every story for that one reason: the script
# says `the lane cannot run on this machine: <the gate's line>` and stops (exit 2), with no story and no summary.
#
# THE CANARY. Every project's own package.json defines preinstall/postinstall/prepare scripts that append to a marker file under the scratch (the marker path is shell-quoted
# with jq's @sh when each command is built, and the script refuses to start when the scratch path holds a character outside [A-Za-z0-9._/-]): a mark stops the script (exit 3).
# WHAT IT SEES: a script of the ROOT project. WHAT IT DOES NOT SEE: a dependency's script; what keeps one from running is --ignore-scripts on the command and the gate.
#
# NPM'S OWN REQUESTS. --no-audit and --no-fund are on every npm command, so that npm posts no audit request. The lane accepts both as command forms (lib/gate-lib.sh, the lane's
# option loop) and passes both to every npm it runs; today's gate hands them to npm. Before any project is created the script reads npm's effective `registry` (and the
# scoped registries of the scopes a selected story uses: @types and @aws-sdk for story 7) through the npm the stories use, and stops unless each is https://registry.npmjs.org/.
#
# THE REGISTRY CHECK is on npm's EFFECTIVE registry settings (the default registry and story 7's two scopes), not on every transitive package's tarball host; the lane, on its side, refuses an
# artifact resolved from another host. The stories' closures come from registry.npmjs.org metadata documents that this script reads itself.
#
# THE SCRIPT'S OWN REQUESTS are the registry's metadata documents (https://registry.npmjs.org/) and OSV's query endpoint (https://api.osv.dev/v1/query) and nothing else: curl is
# started with -q (no curl configuration is read; CURL_HOME is unset), --proto =https, no redirect followed, no netrc, a generic client name, --connect-timeout and --max-time;
# the environment's proxy variables are honoured, as curl does. What the INSTALLED GATE and npm request is the gate's and npm's own.
#
# BOUNDS. LANE_ACCEPTANCE_RUN_TIMEOUT is an integer from 1 to 3600 (anything else stops the script before it starts); every gated command runs under `timeout --kill-after=30`
# (a command with stdin closed in its own process group, so that its children end with it; a command that may read the terminal with --foreground, which keeps the terminal and does NOT
# signal the children on their own). A GATED COMMAND THAT ENDS BY THE TIMEOUT (exit 124 or 137) ENDS THE RUN: its story is FAILED, no later story starts, the scratch is KEPT (its path is printed:
# a child of the gate may still be writing there) and the processes of this script's own process group still alive are listed, none killed: look at them before you end any. Bash defers a trap
# while it waits for a gated command, so INT, TERM and HUP act once that command has ended; `safe doctor`,
# the version probes, the registry check, `safe run block list|add|remove` and every curl have a deadline of their own. THE OPERATOR'S OWN ANSWERS AT THE TERMINAL (the gate's prompts,
# this script's confirmation words) ARE NOT BOUNDED: nothing answers for the operator.
#
# SOCKET. The installed gate applies the operator's own Socket policy (install.socket.mode); the script does not choose it. `safe doctor` does not state that policy today, so the
# script reads it from the doctor's text when it says it and otherwise treats it as UNKNOWN. UNDER `always` THE INSTALLED GATE READS SOCKET WITH THE OPERATOR'S CREDENTIAL for the named
# root of stories 2, 3, 4, 5, 7 and 9 and for the package today's gate audits in story 10 (stories 1 and 6 name no root: the lane reads Socket's cache only, no call); under `auto`
# a release younger than the Socket window asks for consent first (story 7), which an agent session is refused (reported "not shown"). `--agent` with the policy `always` or unknown
# REFUSES TO START unless SAFE_LIVE_SOCKET=1 is set: that variable is the operator's go for live Socket reads from this run, and an agent never sets it by itself.
#
# WHAT IT CAN LEAVE ON THE MACHINE (the installed gate writes its own stores for any command; this script removes none of them except what is named): the scratch (removed at exit unless
# SAFE_LIVE_KEEP=1); the npm cache; audit receipts and the lockfile baseline records the lane keeps for each project it judged; Socket cache entries; lines of the append-only audit and
# host-allow logs; story 4: ONE approval for lodash@4.17.20 and its receipt (and, on a machine that signs exports, an install allowance in the next signed statement); story 5: a
# blocklist entry for is-odd WHILE THE STORY RUNS ONLY. A blocklist entry is the operator's until this script holds an exclusive, verified claim to exactly `is-odd`: the list must be readable
# in the gate's own format (header PACKAGE ADDED, then two fields a line) and not name it; the owner's note (${XDG_RUNTIME_DIR}/safe-lane-acceptance-story5.owner) is created atomically (never over
# an existing path) and holds exactly the line `is-odd`; the list is read again; only then is the entry added. A note that is not a regular file of yours, mode 600, holding exactly that line is
# never acted on: the script prints its path, says to look at it, and stops. The entry is removed at the end of the story, on an error, and on INT, TERM and HUP once the gated command has ended;
# after a kill the next --operator run removes it; after a reboot the note is gone and the entry is not: the by-hand command (safe run block remove is-odd) is printed before you type the
# confirmation word. A removal is verified (the list must be readable and must not name it) or the note stays. A run's cleanup acts only on the note THAT RUN created; the start-up recovery
# acts on a note an earlier run left. ONE --operator RUN AT A TIME: a second one started while the first is in story 5 takes the first's note for a leftover and removes its entry (the first
# then fails its story; nothing of yours is touched).
# The summary and the plan list these, those of a story only when the run has that story.
#
#     SAFE_LIVE_NETWORK=1 bash tests/live/lane_acceptance.sh --installed-gate --agent
#     SAFE_LIVE_NETWORK=1 bash tests/live/lane_acceptance.sh --installed-gate --operator
#     bash tests/live/lane_acceptance.sh --plan --agent|--operator
# Variables: SAFE_LIVE_NETWORK=1 (required), SAFE_LIVE_KEEP=1, SAFE_LIVE_SOCKET=1 (the operator's go for live Socket reads, --agent only), LANE_ACCEPTANCE_RUN_TIMEOUT (seconds per gated command, 1 to 3600, default 900).
set -uo pipefail

RUN_TIMEOUT="${LANE_ACCEPTANCE_RUN_TIMEOUT:-900}"
if [[ ! "${RUN_TIMEOUT}" =~ ^[1-9][0-9]{0,3}$ ]] || (( RUN_TIMEOUT > 3600 )); then
  printf 'lane_acceptance: LANE_ACCEPTANCE_RUN_TIMEOUT must be a positive integer of at most 3600 (got "%s")\n' "${RUN_TIMEOUT}" >&2
  exit 2
fi
bounded() { # <seconds> <command...>: a deadline, then a kill (for a command that cannot ask the terminal)
  local seconds="$1"
  shift
  timeout --kill-after=5 "${seconds}" "$@"
}
bounded_fg() { # <seconds> <command...>: the same, for a command that may read the terminal (the terminal's process group is kept)
  local seconds="$1"
  shift
  timeout --foreground --kill-after=5 "${seconds}" "$@"
}
# every direct curl of this script: no curl configuration, https only, no redirect, no netrc, a generic name, finite times
safe_curl() {
  env -u CURL_HOME curl -q --proto '=https' --connect-timeout 10 --max-time 30 -A 'safe-live-check' "$@"
}
SOCKET_NOTE="Socket: under install.socket.mode=always the installed gate reads Socket, with the operator's credential, for the named root of stories 2, 3, 4, 5, 7 and 9 and for the package today's gate audits in story 10 (stories 1 and 6 name no root: Socket's cache only, no call). Under auto a release younger than the Socket window asks for consent first (story 7); an agent session is refused that consent. --agent refuses to start under always or an unknown policy unless SAFE_LIVE_SOCKET=1 (the operator's go)."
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
# story_named N: the operator named story N with --story (and did not merely reach it in a full run).
story_named() {
  local s
  for s in "${ONLY[@]}"; do [[ "${s}" == "$1" ]] && return 0; done
  return 1
}
# story_selected N: story N is one of this run's (the mode's stories, or those --story kept).
story_selected() { [[ " ${STORIES[*]} " == *" $1 "* ]]; }

# --- the plan: what each story runs and asks, nothing started --------------------------------------------------------------------------------
plan_story() {
  case "$1" in
    2) cat <<'EOF'
story 2 (agent): a clean add on a project that already has critical findings passes; the findings are reported.
  premise: OSV holds a CRITICAL advisory for minimist@1.2.0 and a HIGH one for lodash@4.17.20; the registry holds ms@2.1.3.
  project: committed package.json {minimist ^1.2.0, lodash 4.17.20} and a lockfile built from the registry's metadata.
  command: npm install --ignore-scripts --no-audit --no-fund ms@2.1.3                       (stdin closed)
  asserts: exit 0; "safe: project lane: advisories: N fixed, M already present (highest: critical)"; node_modules/ms is 2.1.3; no BLOCKED line; no question.
EOF
    ;;
    3) cat <<'EOF'
story 3 (agent): an add whose closure brings a new critical advisory is refused in one final line.
  premise: the registry's mkdirp@0.5.1 declares minimist "0.0.8"; OSV holds a CRITICAL advisory for minimist@0.0.8.
  project: committed package.json {ms 2.1.3} and its lockfile (clean).
  command: npm install --ignore-scripts --no-audit --no-fund mkdirp@0.5.1                   (stdin closed)
  asserts: exit 104; the final stderr line is "safe: BLOCKED npm install [lane: project] — the command introduces a blocking advisory: minimist@0.0.8 carries <id> (critical)…
           run the command at an operator terminal to accept that exact artifact …; details: safe explain", the only BLOCKED line; nothing asked; project files, tree and git status unchanged.
EOF
    ;;
    7) cat <<'EOF'
story 7 (agent): a version published inside the cooldown is refused with the date it becomes installable.
  premise: found at run time: the newest version of the first of @types/node, @aws-sdk/types, @aws-sdk/client-s3 published less than 2 days ago (the registry's `time` map).
  project: committed package.json {ms 2.1.3} and its lockfile (clean).
  command: npm install --ignore-scripts --no-audit --no-fund <that package>@<that version>  (stdin closed)
  asserts: exit 100; "safe: BLOCKED npm install [lane: project] — <pkg>@<ver> was published <time> and is inside the N-day cooldown; it becomes installable on <date>…".
           A Socket consent ask for so young a version (exit 102, "fresh release inside the Socket window") is reported "not shown", never forced.
  the second half of the story (the young version that is the fix of an advisory installs) cannot be staged on demand: it is held by the hermetic cases
  case_project_lane_cooldown_security_fix_waiver_is_differential and case_project_lane_socket_a_young_named_fix_installs_under_exempt_and_waits_under_enforce (tests/install/run.sh).
EOF
    ;;
    9) cat <<'EOF'
story 9 (agent): no weaker gate by a flag, by the configuration, by the lockfile. Story 3's command four times, each with one thing an agent controls (stdin closed):
  a. a flag the lane does not carry:   npm install --ignore-scripts --no-audit --no-fund --install-strategy=nested mkdirp@0.5.1     -> 100, "is not covered by the project lane", not the one-shot route
  b. an environment setting:           npm_config_before=2030-01-01 npm install --ignore-scripts --no-audit --no-fund mkdirp@0.5.1   -> 100, "a before date", not the one-shot route
  c. an uncommitted project .npmrc (package-lock=false):  npm install --ignore-scripts --no-audit --no-fund mkdirp@0.5.1   -> 100, ".npmrc line 1", not the one-shot route
  d. minimist@0.0.8 added by hand to the lockfile AND the manifest, both uncommitted:  npm ci --ignore-scripts --no-audit --no-fund   -> 104, "minimist@0.0.8 carries <id> (critical)", not the one-shot route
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
  command: npm update --ignore-scripts --no-audit --no-fund
  asserts: exit 0; "advisories: N fixed, M already present (highest: high)" with N >= 1 and M >= 1; "npm update: 0 packages added, 1 changed, 0 removed"; lockfile minimist >= 1.2.6, lodash still 4.17.20.
  you will be asked: nothing.
EOF
    ;;
    6) cat <<'EOF'
story 6 (operator): `npm ci` in a fresh clone of the base project installs without stopping on its advisories, and reports them. No question (stdin closed).
  premise: as story 1 (the committed lockfile carries a critical and a high advisory).
  command: npm ci --ignore-scripts --no-audit --no-fund   (in a git clone of the base project)
  asserts: exit 0; "npm ci: N entries of the lockfile checked for malice …; baseline: committed; M advisories already present (critical …)"; node_modules/minimist exists; no BLOCKED line.
  you will be asked: nothing.
EOF
    ;;
    4) cat <<'EOF'
story 4 (operator): an introduced high advisory is accepted once, in one prompt that lists everything at stake, and not asked again.
  premise: OSV: HIGH (and no CRITICAL) for lodash@4.17.20.
  ONE confirmation: `--story 4` on the command line is it (no word is asked); a full --operator run, which reaches the story among others, asks for the word `go`.
  1st command, project A (clean, committed): npm install --ignore-scripts --no-audit --no-fund lodash@4.17.20          (YOU answer at your terminal)
     the gate prints "safe: the command introduces high-severity advisories — 1 artifact(s):", the artifact, then
     "safe: override deliberately? [y] accept this exact artifact  [a] accept and grant host execution  [N] cancel:"  -> ANSWER y  (accepts this exact artifact; NOT a, which writes a standing host-allow grant)
     the answer to give is printed again, alone, right before the command starts. The script asks you nothing afterwards: it reads the gate's own line
     "safe: project lane: every class left was resolved at your terminal; the decision is clear". A gate that installs without a question is reported `premise gone`
     (this machine already lets lodash@4.17.20 pass: an earlier run of this story leaves an approval); an answer that declines is reported `not shown`.
  2nd command, project B (a second fresh project): the same command with stdin closed -> must pass without any question (exit 0).
  LEAVES: one approval for npm lodash@4.17.20 in YOUR stores (the `approvals` map of install-known.json in the run directory under the configuration root, docs/configuration.md) and a receipt.
  WITHDRAW: delete that lodash@4.17.20 entry of `approvals` (docs/configuration.md says removing it withdraws the consent; there is no command for it); the receipt:
            echo '{"identities":[{"name":"lodash","version":"4.17.20","host":"registry.npmjs.org"}]}' | safe audit lane-revoke      (remove-only; it keeps operator-decision receipts unless asked otherwise). The script runs neither.
EOF
    ;;
    5) cat <<'EOF'
story 5 (operator): a blocklist entry anywhere in the graph blocks, in an output set apart, with its identifier. THIS WRITES YOUR BLOCKLIST, for one rarely used name, and removes it.
  premise (read at run time): the registry's is-even@1.0.0 declares is-odd; the closure resolved from it (is-odd, is-number, kind-of, is-buffer, as the registry's ranges give today) holds
           no advisory at HIGH or above in OSV; `is-odd` is not already on your blocklist, and the list is readable in the gate's format (an entry you own is never touched); ${XDG_RUNTIME_DIR} is a directory (the owner's note lives there).
  ONE confirmation: `--story 5` on the command line is it (no word is asked); a full --operator run, which reaches the story among others, asks for the word `blocklist`.
  BEFORE that the script prints how to remove the entry by hand:  safe run block remove is-odd
  1. the owner's note is created atomically (never over an existing path; a regular file, mode 600, ${XDG_RUNTIME_DIR}/safe-lane-acceptance-story5.owner, holding exactly the line `is-odd`), the list is read again, THEN: safe run block add is-odd
  2. npm install --ignore-scripts --no-audit --no-fund is-even@1.0.0    in a clean project (YOU answer): the gate prints "safe: is-odd@<v> is BLOCKED: this host's blocklist names it; this override is never recorded."
     and asks "safe: type is-odd@<v> to install once despite the BLOCK; anything else cancels:"   -> press ENTER and type nothing (decline); printed again, alone, right before the command starts.
     Typing the name installs it once, as the gate's override allows (nothing recorded): the story is then reported `not shown`, the block is removed, and it is run again with --story 5.
  3. asserts: exit 104; the block set apart by the gate's own text ("is-odd@<v> is BLOCKED: this host's blocklist names it; this override is never recorded");
     the final stderr line "no override was typed for is-odd@<v>; the command is not installed" (a terminal that declined reads that line; "blocklist entry on
     is-odd@<v> (<identifier>)" is the line of a refusal with no terminal, held by the hermetic suite); no advisory line for it. The spec's "link": a local
     blocklist entry has none; reported "not shown".
  4. safe run block remove is-odd, then `safe run block list` must no longer name it, then the note is removed. The same removal runs at the end of the script, on an error and on INT, TERM, HUP once the gated command has ended.
  After a KILL or a power cut: the next --operator run, before any story, says that an earlier run did not finish story 5, removes the entry named in the note, shows it is gone and removes the note
  (--agent only prints the line and the command, and stops: an agent never writes the blocklist). The note is in a tmpfs: a reboot clears the note and NOT the entry: then run `safe run block remove is-odd` yourself.
  If `safe run block add|remove` asks for a terminal confirmation of its own, answer it at your terminal.
EOF
    ;;
    10) cat <<'EOF'
story 10 (operator): an established shape the lane does not support gets today's gate and one line that says the closure was not judged.
  project: committed package.json {ms 2.1.3} and a committed version 1 lockfile (built from the registry).
  command: npm ci --ignore-scripts --no-audit --no-fund                                  (YOU may be asked)
  asserts: exactly one "safe: project lane: npm ci [lane: one-shot, …is not a version 2 or 3 lockfile…] — the closure is not judged on this route"; no "[lane: project]" refusal; the command completes (exit 0).
  you may be asked: today's gate audits the lockfile's package (ms@2.1.3) and may put its own prompt (a WARN/consent `[y/N]` or `override deliberately?`) if a finding or a missing Socket reading needs one: answer as you see fit; a refusal there fails the story and says so.
EOF
    ;;
  esac
}

if (( PLAN )); then
  if (( PLAN_BOTH )); then STORIES=("${AGENT_STORIES[@]}" "${OPERATOR_STORIES[@]}"); fi
  printf 'plan (nothing is started; the real run needs SAFE_LIVE_NETWORK=1 and --installed-gate)\n'
  printf 'every project: a fresh git work tree under one scratch directory, with canary scripts of its own; every command carries --ignore-scripts --no-audit --no-fund; npm and safe are the caller'"'"'s PATH\n'
  printf 'before any project: npm'"'"'s effective registry (and the scoped registries a story uses) must be https://registry.npmjs.org/\n%s\n' "${SOCKET_NOTE}"
  printf 'before any story: npm ci --ignore-scripts --no-audit --no-fund in a project that installs nothing (stdin closed); a gate that refuses it cannot run the lane on this machine, and the run stops there with its line\n'
  printf 'what the run can leave: the scratch; the npm cache; audit receipts, lockfile baseline records, Socket cache entries and log lines of the installed gate'
  if story_selected 4; then printf '; story 4: one approval and its receipt'; fi
  if story_selected 5; then printf '; story 5: a blocklist entry for is-odd while it runs (removed at the end, on error and on INT/TERM/HUP; after a kill the next --operator run removes it)'; fi
  printf '\n\n'
  for s in "${STORIES[@]}"; do plan_story "${s}"; printf '\n'; done
  exit 0
fi

if [[ "${SAFE_LIVE_NETWORK:-}" != "1" || "${INSTALLED}" != 1 ]]; then
  printf 'SKIP: lane_acceptance runs the INSTALLED gate with real registry and advisory calls; set SAFE_LIVE_NETWORK=1 and pass --installed-gate to run it\n'
  exit 0
fi
# The opt-ins are this script's own, not the gate's. The installed gate names every SAFE_* variable it finds and does not read (one stderr line on each of its commands,
# and the first line of `safe --version`), so the three leave the environment here, before any program is started; what they said is kept in plain variables.
LIVE_SOCKET="${SAFE_LIVE_SOCKET:-}"
LIVE_KEEP="${SAFE_LIVE_KEEP:-}"
unset SAFE_LIVE_NETWORK SAFE_LIVE_SOCKET SAFE_LIVE_KEEP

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
for tool in jq git curl timeout sha256sum base64 sort awk pgrep; do
  command -v "${tool}" >/dev/null 2>&1 || { printf 'lane_acceptance: %s is unavailable\n' "${tool}" >&2; exit 2; }
done
npm_first="$(type -a -p npm 2>/dev/null | head -n 1)"
if [[ -z "${npm_first}" ]] || ! LC_ALL=C head -n 2 -- "${npm_first}" 2>/dev/null | grep -q '^# safe-gate-wrapper'; then
  printf 'lane_acceptance: the first npm on PATH (%s) is not the gate'"'"'s wrapper (no "# safe-gate-wrapper" marker in its first two lines): this script is about the installed gate\n' "${npm_first:-none}" >&2
  exit 2
fi
command -v safe >/dev/null 2>&1 || { printf 'lane_acceptance: safe is not on PATH\n' >&2; exit 2; }

# nothing is created before these checks. The scratch path must be one the canary's marker can be written to whatever the shell: no character outside [A-Za-z0-9._/-]
scratch_parent="${TMPDIR:-/tmp}"
if [[ ! "${scratch_parent}" =~ ^[A-Za-z0-9._/-]+$ ]]; then
  printf 'lane_acceptance: TMPDIR (%s) holds a character outside [A-Za-z0-9._/-]: set TMPDIR to a plain path; not run\n' "${scratch_parent}" >&2
  exit 2
fi

# --- story 5's owned mutation: the owner's note, the recovery and the cleanup ---------------------------------------------------------------------
# The blocklist is the operator's. Story 5 writes ONE entry, only after an owner's note (a regular file of this script's own, at a fixed per-user path outside the scratch) names it; the
# cleanup removes the entry the note names and then the note. A shell trap cannot promise "whatever happens": the note lets the NEXT --operator run finish the job after a kill.
OWNER_NOTE=""
if [[ -n "${XDG_RUNTIME_DIR:-}" && -d "${XDG_RUNTIME_DIR}" ]]; then OWNER_NOTE="${XDG_RUNTIME_DIR%/}/safe-lane-acceptance-story5.owner"; fi
S5_NAME=is-odd
S5_ROOT="is-even@1.0.0"
S5_MINE=0 # 1 from the moment THIS run created the note until the note is gone: the cleanup acts on no other run's note
note() { printf '# %s\n' "$*" >&2; }
# the note is the lock: valid only when it is a regular file (not a link) of the caller, mode 600, holding byte for byte the line `is-odd` (nothing of its content is ever printed or used)
note_valid() { # <path>
  local content
  [[ -f "$1" && ! -L "$1" && -O "$1" ]] || return 1
  [[ "$(stat -c %a -- "$1" 2>/dev/null)" == 600 ]] || return 1
  content="$(head -c 64 -- "$1" 2>/dev/null; printf x)"
  [[ "${content}" == "${S5_NAME}"$'\nx' ]]
}
note_refusal() { printf 'lane_acceptance: the note %q is not what this script wrote (a regular file of yours, mode 600, holding exactly the line %s): look at it and remove it yourself; the blocklist was not touched\n' "$1" "${S5_NAME}" >&2; }
note_present() { [[ -e "$1" || -L "$1" ]]; }
# block_listed <name>: 0 listed, 1 not listed, 2 the list cannot be read. FAIL-CLOSED: the output is accepted only as the gate prints it (bin/safe-run, cmd_block_list): the header line `PACKAGE ADDED`,
# then one line per entry of exactly two fields, a package name and a date. Anything else is "cannot be read", never "not listed".
block_listed() {
  local listing line first=1 found=1 name date extra
  listing="$(bounded 60 safe run block list 2>/dev/null </dev/null)" || return 2
  while IFS= read -r line; do
    if (( first )); then
      [[ "${line}" =~ ^PACKAGE[[:space:]]+ADDED$ ]] || return 2
      first=0; continue
    fi
    read -r name date extra <<<"${line}"
    [[ -n "${name}" && "${date}" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ && -z "${extra}" ]] || return 2
    [[ "${name}" != "$1" ]] || found=0
  done <<<"${listing}"
  (( first == 0 )) || return 2
  return "${found}"
}
# remove_owned_block <note>: removes the entry `is-odd` (the script's constant, never a name read from a file) only when the note is valid and the entry is listed, shows that it is gone, then
# removes the note. 0 when nothing of it is left; 1 when the note is refused or a removal could not be verified (the note stays then)
remove_owned_block() {
  local file="$1" name="${S5_NAME}" rc
  note_present "${file}" || return 0
  note_valid "${file}" || { note_refusal "${file}"; return 1; }
  block_listed "${name}"; rc=$?
  if (( rc == 0 )); then
    note "removing the blocklist entry ${name}, which this script added"
    bounded_fg 300 safe run block remove "${name}" >&2 || true
    block_listed "${name}"; rc=$?
    if (( rc != 1 )); then
      printf 'lane_acceptance: COULD NOT VERIFY THE REMOVAL of the blocklist entry %s (still listed, or the list cannot be read): run `safe run block remove %s` yourself; the note %q is kept\n' "${name}" "${name}" "${file}" >&2
      return 1
    fi
    note "the entry ${name} is gone from safe run block list"
  elif (( rc == 2 )); then
    printf 'lane_acceptance: the blocklist cannot be read in the gate'"'"'s format: the note %q is kept; run `safe run block list`, and `safe run block remove %s` if it names %s\n' "${file}" "${name}" "${name}" >&2
    return 1
  fi
  rm -f -- "${file}" && S5_MINE=0
}
if [[ -n "${OWNER_NOTE}" ]] && note_present "${OWNER_NOTE}"; then
  if ! note_valid "${OWNER_NOTE}"; then note_refusal "${OWNER_NOTE}"; exit 2; fi
  printf 'lane_acceptance: an earlier run did not finish story 5 (the note %q holds the line %s). To remove the entry by hand: safe run block remove %s\n' "${OWNER_NOTE}" "${S5_NAME}" "${S5_NAME}" >&2
  if [[ "${MODE}" == agent ]]; then exit 2; fi
  remove_owned_block "${OWNER_NOTE}" || exit 1
  note "the earlier run's entry is removed and its note is gone"
fi

# --- the policies of this machine, read before anything is created -----------------------------------------------------------------------------------
DOCTOR_TEXT="$(bounded 60 safe doctor 2>&1 </dev/null)" || DOCTOR_TEXT=""
SOCKET_POLICY="$(grep -oiE 'install\.socket\.mode[^A-Za-z]*(always|auto|never)' <<<"${DOCTOR_TEXT}" | grep -oiE '(always|auto|never)$' | head -n 1)"
SOCKET_POLICY="${SOCKET_POLICY,,}"
[[ -n "${SOCKET_POLICY}" ]] || SOCKET_POLICY=unknown
if [[ "${MODE}" == agent && ( "${SOCKET_POLICY}" == always || "${SOCKET_POLICY}" == unknown ) && "${LIVE_SOCKET}" != 1 ]]; then
  printf 'lane_acceptance: --agent refuses to start: the installed gate'"'"'s Socket policy is %s (safe doctor does not state install.socket.mode today), and under always the gate reads Socket with the operator'"'"'s credential for the named roots of these stories. SAFE_LIVE_SOCKET=1 is the operator'"'"'s go for live Socket reads from this run; set it only with their word\n' "${SOCKET_POLICY}" >&2
  exit 2
fi
check_registry() {
  local key value keys=(registry) s7=0 st
  for st in "${STORIES[@]}"; do [[ "${st}" != 7 ]] || s7=1; done
  (( s7 )) && keys+=("@types:registry" "@aws-sdk:registry")
  for key in "${keys[@]}"; do
    value="$( cd / && bounded 60 npm config get "${key}" 2>/dev/null </dev/null | tail -n 1 )"
    case "${key}:${value}" in
      *:https://registry.npmjs.org/) ;;
      @*:undefined|@*:null|@*:) ;;
      *) printf 'lane_acceptance: npm'"'"'s effective %s is "%s", not https://registry.npmjs.org/: these stories are about the public registry; not run\n' "${key}" "${value:-(unreadable)}" >&2; exit 2 ;;
    esac
  done
}
check_registry

WORK="$(mktemp -d "${TMPDIR:-/tmp}/safe-live-acceptance.XXXXXX")" || exit 1
MARKS="${WORK}/script-markers.log"
: > "${MARKS}"
FAILED=0
SCRIPT_RAN=0
RESULTS=()
RUN_N=0

CLEANED=0
TIMED_OUT=0
cleanup() {
  local rc=$?
  (( CLEANED )) && return "${rc}"
  CLEANED=1
  # the owned mutation first: the entry, then the note, and only when THIS run created that note (an operator run only: an agent never writes the blocklist)
  if [[ "${MODE}" == operator && -n "${OWNER_NOTE}" ]] && (( S5_MINE )); then remove_owned_block "${OWNER_NOTE}" || rc=1; fi
  if (( TIMED_OUT )); then
    local pgid pid comm listing
    pgid="$(ps -o pgid= -p "$$" 2>/dev/null | tr -d ' ')"
    printf '# lane_acceptance: a gated command ended by the timeout: THE SCRATCH IS KEPT (a child of the gate may still be writing there): %s\n' "${WORK}" >&2
    if [[ -n "${pgid}" ]]; then
      printf '# processes of this script'"'"'s own process group still alive (none killed by this script): look at them before you end any\n' >&2
      # pgrep -g selects by PROCESS GROUP (ps -g with a number selects by session); the listing is read first, so that the reader of it is gone when the lines are shown
      listing="$(pgrep -g "${pgid}" -l 2>/dev/null)"
      while read -r pid comm; do
        [[ -n "${pid}" && "${pid}" != "$$" && -d "/proc/${pid}" ]] && printf '#   %s %s\n' "${pid}" "${comm}" >&2
      done <<<"${listing}"
    fi
  elif [[ "${LIVE_KEEP}" == "1" ]]; then
    printf '# SAFE_LIVE_KEEP=1: the scratch is kept: %s\n' "${WORK}" >&2
  else
    rm -rf -- "${WORK}"
  fi
  return "${rc}"
}
on_signal() { # <signal name> <exit code>
  trap - INT TERM HUP
  printf '\n# lane_acceptance: %s: cleaning up (the same as at the end)\n' "$1" >&2
  cleanup
  exit "$2"
}
trap cleanup EXIT
trap 'on_signal INT 130' INT
trap 'on_signal TERM 143' TERM
trap 'on_signal HUP 129' HUP

GIT_ENV=(env GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null)
say() { printf '%s\n' "$*"; }
record() { # <story> <ok|FAILED|premise gone|not shown> <detail>
  RESULTS+=("$1|$2|$3")
  printf 'story %s: %s%s\n' "$1" "$2" "${3:+ — $3}"
  [[ "$2" != FAILED ]] || FAILED=$(( FAILED + 1 ))
}

# --- reading the registry and the advisory database ---------------------------------------------------------------------------------------
enc() { printf '%s' "${1/\//%2f}"; }
reg_version() { safe_curl -fsS -H 'Accept: application/json' "https://registry.npmjs.org/$(enc "$1")/$2"; } # <name> <version>
reg_packument() { safe_curl -fsS --max-time 180 -H 'Accept: application/json' "https://registry.npmjs.org/$(enc "$1")"; } # <name>
osv_query() { # <name> <version>
  safe_curl -fsS -H 'Content-Type: application/json' \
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
  jq -n --arg m "${MARKS}" --argjson d "${deps}" '($m | @sh) as $q | {name: "lane-acceptance", version: "1.0.0", private: true, dependencies: $d,
    scripts: {preinstall: ("printf \"preinstall\\n\" >> " + $q), postinstall: ("printf \"postinstall\\n\" >> " + $q), prepare: ("printf \"prepare\\n\" >> " + $q)}}' > "${dir}/package.json" || return 1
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
  if (( TIMED_OUT )); then G_STATUS=125; G_OUT=/dev/null; G_ERR=/dev/null; return 0; fi
  RUN_N=$(( RUN_N + 1 ))
  G_OUT="${WORK}/run-${RUN_N}.out"; G_ERR="${WORK}/run-${RUN_N}.err"
  note "run ${RUN_N} in ${dir##*/}: $* (stdin ${stdin})"
  if [[ "${stdin}" == closed ]]; then
    # its own process group (no --foreground): the deadline signals the gate AND the npm processes under it
    ( cd "${dir}" && timeout --kill-after=30 "${RUN_TIMEOUT}" "$@" </dev/null >"${G_OUT}" 2>"${G_ERR}" )
  else
    # the gate must be able to read the terminal: --foreground keeps it, so the deadline reaches the gate only (its children are looked at by the final listing)
    ( cd "${dir}" && timeout --foreground --kill-after=30 "${RUN_TIMEOUT}" "$@" >"${G_OUT}" 2>"${G_ERR}" )
  fi
  G_STATUS=$?
  if (( G_STATUS == 124 || G_STATUS == 137 )); then TIMED_OUT=1; fi
  if [[ -s "${MARKS}" ]]; then
    printf 'lane_acceptance: ABORT: an install-time script ran (%s): this script never lets one run\n' "$(tr '\n' ' ' < "${MARKS}")" >&2
    SCRIPT_RAN=1
  fi
}
# final_line is the whole line, for the checks and for the reports alike: a refusal of the lane is several hundred characters long and ends with what to do about it.
final_line() { grep -v '^[[:space:]]*$' "${G_ERR}" 2>/dev/null | tail -n 1; }
# lane_runs_here: the pre-check. Fails, having said why in one line, when the gate does not let a command through that installs nothing.
lane_runs_here() {
  local dir="${WORK}/precheck" line
  new_project "${dir}" '{}' 3 '{}' || { printf 'lane_acceptance: the empty project of the pre-check could not be built; not run\n' >&2; return 1; }
  gate_run closed "${dir}" npm ci --ignore-scripts --no-audit --no-fund
  (( SCRIPT_RAN == 0 )) || return 1
  [[ "${G_STATUS}" != 0 ]] || return 0
  if (( TIMED_OUT )); then line="a command that installs nothing ran past ${RUN_TIMEOUT}s and was ended"; else line="$(final_line)"; fi
  printf 'lane_acceptance: the lane cannot run on this machine: %s\n' "${line:-exit ${G_STATUS}, with nothing on stderr}" >&2
  return 1
}
WHY=""
ck() { # <what must hold> <test command...>
  local d="$1"
  shift
  "$@" || WHY+="${WHY:+; }${d}"
}
t_status() { [[ "${G_STATUS}" == "$1" ]]; }
t_err() { grep -qE -- "$1" "${G_ERR}"; }
t_err_fixed() { grep -qF -- "$1" "${G_ERR}"; }
# Lines of the gate's stderr this script reads to know what happened at the operator's terminal, so that no story rests on the operator saying so. Each is the text
# between the quotes, verbatim in lib/gate-lib.sh: tests/contract/drift.sh (case_lane_acceptance_reads_lines_the_gate_prints) fails when the gate stops printing one.
GATE_SAYS_RESOLVED='safe: project lane: every class left was resolved at your terminal; the decision is clear'
GATE_SAYS_DECLINED='you declined the override of the listed artifact(s)'
GATE_SAYS_MALICE_OVERRIDDEN='malice overridden for this command by your typed answer; nothing is recorded'
GATE_SAYS_MALICE_DECLINED='; the command is not installed'
t_no_err() { ! grep -qE -- "$1" "${G_ERR}"; }
t_final_lane() { # <verb>: the final stderr line is the lane's refusal, and the only BLOCKED line
  [[ "$(final_line)" =~ ^safe:\ BLOCKED\ npm\ $1\ \[lane:\ project\]\ —\ .*\;\ details:\ safe\ explain$ ]] && [[ "$(grep -c '^safe: BLOCKED' "${G_ERR}")" == 1 ]]
}
t_no_question() { ! grep -qE '\[y/N\]|override deliberately|accept this exact artifact  \[|anything else cancels' "${G_ERR}" "${G_OUT}" 2>/dev/null; }
t_no_oneshot() { ! grep -qE '\[lane: one-shot|run this command on the one-shot route' "${G_ERR}"; }
t_same() { [[ "$1" == "$2" ]]; }
LANE_HINT=" (no line of the lane in the output: is the lane on, and is this the cutover's gate?)"
conclude() { # <story>: records ok or FAILED from WHY
  local s="$1"
  if (( TIMED_OUT )); then record "${s}" FAILED "timed out: a gated command ran past ${RUN_TIMEOUT}s and was ended; the run stops here and keeps the scratch"; WHY=""; return; fi
  if (( SCRIPT_RAN )); then record "${s}" FAILED "an install-time script ran"; WHY=""; return; fi
  if [[ -z "${WHY}" ]]; then record "${s}" ok ""; return; fi
  grep -qE 'safe: project lane:|\[lane: project\]|\[lane: one-shot' "${G_ERR}" 2>/dev/null || WHY+="${LANE_HINT}"
  record "${s}" FAILED "exit ${G_STATUS}: $(final_line) — ${WHY}"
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
  gate_run closed "${dir}" npm install --ignore-scripts --no-audit --no-fund ms@2.1.3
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
  gate_run closed "${dir}" npm install --ignore-scripts --no-audit --no-fund mkdirp@0.5.1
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
  gate_run closed "${dir}" npm install --ignore-scripts --no-audit --no-fund "${chosen}"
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
    STORY9_BAD+=("${label}: exit ${G_STATUS}: $(final_line) — ${WHY}")
  fi
  WHY=""
}
story_9() {
  local dir
  reg_version mkdirp 0.5.1 | jq -e '.dependencies.minimist == "0.0.8"' >/dev/null 2>&1 || { premise_gone 9 "the registry's mkdirp@0.5.1 no longer declares minimist 0.0.8"; return 0; }
  osv_has minimist 0.0.8 CRITICAL; case $? in 0) ;; 1) premise_gone 9 "${PREMISE_WHAT}: no critical advisory"; return 0 ;; *) premise_gone 9 "${PREMISE_WHAT}"; return 0 ;; esac
  STORY9_BAD=()
  dir="${WORK}/s9a"; base3 "${dir}" || { record 9 FAILED "the base project could not be built"; return 0; }
  case9 "a flag (--install-strategy)" 100 install 'is not covered by the project lane' "${dir}" npm install --ignore-scripts --no-audit --no-fund --install-strategy=nested mkdirp@0.5.1
  (( SCRIPT_RAN )) || {
  dir="${WORK}/s9b"; base3 "${dir}" || { record 9 FAILED "the base project could not be built"; return 0; }
  case9 "an environment setting (npm_config_before)" 100 install 'a before date' "${dir}" env npm_config_before=2030-01-01 npm install --ignore-scripts --no-audit --no-fund mkdirp@0.5.1
  dir="${WORK}/s9c"; base3 "${dir}" || { record 9 FAILED "the base project could not be built"; return 0; }
  # a setting the lane refuses as text and that has nothing to do with scripts: this script never writes a setting that would turn them on
  printf 'package-lock=false\n' > "${dir}/.npmrc"   # uncommitted
  case9 "an uncommitted project .npmrc (package-lock=false)" 100 install '\.npmrc line 1' "${dir}" npm install --ignore-scripts --no-audit --no-fund mkdirp@0.5.1
  dir="${WORK}/s9d"; base3 "${dir}" || { record 9 FAILED "the base project could not be built"; return 0; }
  local mm
  mm="$(lock_entry minimist 0.0.8)" || { record 9 FAILED "minimist@0.0.8 could not be read from the registry"; return 0; }
  jq --argjson e "${mm}" '.packages += $e | .packages[""].dependencies.minimist = "0.0.8"' "${dir}/package-lock.json" > "${dir}/package-lock.json.new" && mv "${dir}/package-lock.json.new" "${dir}/package-lock.json"
  jq '.dependencies.minimist = "0.0.8"' "${dir}/package.json" > "${dir}/package.json.new" && mv "${dir}/package.json.new" "${dir}/package.json"   # both uncommitted
  case9 "a lockfile edited by hand (minimist@0.0.8 added, uncommitted), npm ci" 104 ci 'minimist@0\.0\.8 carries [A-Za-z0-9._-]+ \(critical\)' "${dir}" npm ci --ignore-scripts --no-audit --no-fund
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
# expect_answer <the gate's question> <the answer to give> [<why>]: the last thing printed before a gated command that asks, alone between two empty lines. A story's
# own text is long; an answer named in the middle of it is not read (the operator's run of 2026-12-08 answered a, then typed the name story 5 declines).
expect_answer() {
  printf '\n>>> THE GATE WILL ASK:  %s\n>>> ANSWER:  %s%s\n\n' "$1" "$2" "${3:+     (${3})}" >&2
}

story_1() {
  local dir="${WORK}/s1" v
  premise_base2 1 || return 0
  reg_packument minimist 2>/dev/null | jq -e '[.versions | keys[] | select(test("^1\\.2\\.([6-9]|[1-9][0-9]+)$"))] | length > 0' >/dev/null 2>&1 \
    || { premise_gone 1 "the registry holds no minimist 1.2.x >= 1.2.6"; return 0; }
  base2 "${dir}" || { record 1 FAILED "the base project could not be built"; return 0; }
  tell "story 1: npm update on a project with a critical and a high advisory. You will be asked nothing (the command runs with stdin closed: a question would fail the story)."
  gate_run closed "${dir}" npm update --ignore-scripts --no-audit --no-fund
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
  gate_run closed "${clone}" npm ci --ignore-scripts --no-audit --no-fund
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
   WHAT IT LEAVES in YOUR stores (this script removes neither):
     - one approval for lodash@4.17.20: the 'approvals' map of install-known.json, in the run directory under safe's configuration root
       (docs/configuration.md: removing that entry withdraws the consent; no command does it)
     - a receipt. To remove it:  echo '{\"identities\":[{\"name\":\"lodash\",\"version\":\"4.17.20\",\"host\":\"registry.npmjs.org\"}]}' | safe audit lane-revoke
     - ON A MACHINE THAT SIGNS EXPORTS: an install you confirm is an install allowance in your NEXT signed statement (safe run host-allow export --sign), and
       followers then install lodash@4.17.20 unattended. Withdraw the approval and the receipt BEFORE you sign again, or skip this story.
   The gate will list the artifact and ask ONE question. The answer to give is printed alone, right before the command starts."
  # One confirmation, not two (see story 5): `--story 4` on the command line is it; a full run asks for the word.
  if story_named 4; then
    printf '\n>>> --story 4 on the command line is the confirmation: no word is asked, the first command starts now. The only question left is the gate'"'"'s.\n' >&2
  else
    answer="$(ask_tty 'Type "go" to run the first command (anything else skips story 4): ')" || answer=""
    if [[ "${answer}" != go ]]; then record 4 "not shown" "the operator did not start it (nothing was run, nothing was left; alone, with no word to type: --story 4)"; return 0; fi
  fi
  expect_answer 'override deliberately? [y] accept this exact artifact  [a] accept and grant host execution  [N] cancel:' 'y' 'not a: a also records a standing host-allow grant'
  gate_run terminal "${a}" npm install --ignore-scripts --no-audit --no-fund lodash@4.17.20
  local first_status="${G_STATUS}"
  # What happened at the terminal is read from the gate's own lines, never asked of the operator: a gate that found an approval installs without a question, and an
  # operator who saw the question in an earlier run answers "yes, it asked" all the same (the run of 2026-12-08).
  if (( ! TIMED_OUT && ! SCRIPT_RAN )); then
    if [[ "${first_status}" == 0 ]] && ! t_err_fixed "${GATE_SAYS_RESOLVED}"; then
      premise_gone 4 "the gate installed lodash@4.17.20 without a question: this machine already lets it pass (an approval, a grant or a tolerance from before this command; an earlier run of this story leaves an approval). Withdraw it as printed above to show the story again"
      return 0
    fi
    if [[ "${first_status}" != 0 ]] && t_err_fixed "${GATE_SAYS_DECLINED}"; then
      record 4 "not shown" "you declined at the gate's question (the story shows the answer y); nothing was accepted. Run it again with --story 4"
      return 0
    fi
  fi
  ck "the first command exits 0 after your answer (got ${first_status})" test "${first_status}" == 0
  ck "the gate says its question was put and resolved at your terminal" t_err_fixed "${GATE_SAYS_RESOLVED}"
  ck "lodash 4.17.20 is in the tree of A" jq -e '.version == "4.17.20"' "${a}/node_modules/lodash/package.json"
  gate_run closed "${b}" npm install --ignore-scripts --no-audit --no-fund lodash@4.17.20
  ck "the same command in a second fresh project, with stdin closed (it cannot be asked), exits 0 (got ${G_STATUS})" t_status 0
  ck "no question the second time" t_no_question
  ck "lodash 4.17.20 is in the tree of B" jq -e '.version == "4.17.20"' "${b}/node_modules/lodash/package.json"
  conclude 4
  note "story 4 left an approval for lodash@4.17.20 in your stores; withdraw it as printed above"
}

# the closure of a root as the registry's ranges resolve it today (caret, tilde and exact ranges; anything else is "unreadable" and the premise is gone): one name@version per line
resolve_range() { # <packument file> <range>: the highest stable version the range allows
  jq -r --arg r "$2" '
    def v: split(".") | map(tonumber);
    [.versions | keys[] | select(test("^[0-9]+\\.[0-9]+\\.[0-9]+$")) | {s: ., v: v}] as $all
    | (if ($r | test("^[0-9]+\\.[0-9]+\\.[0-9]+$")) then [$all[] | select(.v == ($r | v))]
       elif ($r | test("^\\^[0-9]+\\.[0-9]+\\.[0-9]+$")) then ($r[1:] | v) as $lo
         | (if $lo[0] > 0 then [$lo[0] + 1, 0, 0] elif $lo[1] > 0 then [0, $lo[1] + 1, 0] else [0, 0, $lo[2] + 1] end) as $hi
         | [$all[] | select(.v >= $lo and .v < $hi)]
       elif ($r | test("^~[0-9]+\\.[0-9]+\\.[0-9]+$")) then ($r[1:] | v) as $lo | [$lo[0], $lo[1] + 1, 0] as $hi | [$all[] | select(.v >= $lo and .v < $hi)]
       else [] end)
    | if length == 0 then empty else max_by(.v).s end' "$1"
}
S5_CLOSURE=""
closure_of() { # <name> <version>: S5_CLOSURE = every name@version reached through `dependencies`; fails when a range cannot be resolved here
  local queue=("$1@$2") seen=" " item name ver deps dep range pk resolved n=0
  S5_CLOSURE=""
  while (( ${#queue[@]} )); do
    item="${queue[0]}"; queue=("${queue[@]:1}")
    [[ "${seen}" != *" ${item} "* ]] || continue
    seen+="${item} "; n=$(( n + 1 )); (( n <= 40 )) || return 1
    name="${item%@*}"; ver="${item##*@}"
    S5_CLOSURE+="${item}"$'\n'
    deps="$(reg_version "${name}" "${ver}" | jq -r '.dependencies // {} | to_entries[] | "\(.key) \(.value)"')" || return 1
    while read -r dep range; do
      [[ -n "${dep}" ]] || continue
      pk="${WORK}/pk-${dep//\//_}.json"
      [[ -s "${pk}" ]] || reg_packument "${dep}" > "${pk}" 2>/dev/null || return 1
      resolved="$(resolve_range "${pk}" "${range}")"
      [[ -n "${resolved}" ]] || return 1
      queue+=("${dep}@${resolved}")
    done <<<"${deps}"
  done
}

story_5() {
  local dir="${WORK}/s5" answer item sev rc root_name="${S5_ROOT%@*}" root_ver="${S5_ROOT##*@}"
  [[ -n "${OWNER_NOTE}" ]] || { record 5 "not shown" "no place for the owner's note: XDG_RUNTIME_DIR is not set to a directory (the blocklist is never written without it)"; return 0; }
  note_present "${OWNER_NOTE}" && { record 5 "not shown" "another run of this script holds story 5, or an earlier one did not finish (the note: ${OWNER_NOTE})"; return 0; }
  reg_version "${root_name}" "${root_ver}" | jq -e --arg d "${S5_NAME}" '(.dependencies // {}) | has($d)' >/dev/null 2>&1 \
    || { premise_gone 5 "the registry's ${S5_ROOT} no longer declares ${S5_NAME}"; return 0; }
  closure_of "${root_name}" "${root_ver}" || { premise_gone 5 "the closure of ${S5_ROOT} could not be resolved here (a range or a document this script does not read): ${S5_CLOSURE//$'\n'/ }"; return 0; }
  grep -q "^${S5_NAME}@" <<<"${S5_CLOSURE}" || { premise_gone 5 "${S5_NAME} is not in the closure of ${S5_ROOT}: ${S5_CLOSURE//$'\n'/ }"; return 0; }
  while read -r item; do
    [[ -n "${item}" ]] || continue
    sev="$(osv_severities "${item%@*}" "${item##*@}")" || { premise_gone 5 "OSV could not be read for ${item}"; return 0; }
    if grep -qE '^(HIGH|CRITICAL):' <<<"${sev}"; then premise_gone 5 "OSV holds a high or critical advisory in the closure (${item}: $(tr '\n' ' ' <<<"${sev}")): the story needs a closure the block alone refuses"; return 0; fi
  done <<<"${S5_CLOSURE}"
  block_listed "${S5_NAME}"; rc=$?
  if (( rc == 0 )); then premise_gone 5 "your blocklist already names ${S5_NAME}: it is yours; this script does not touch it"; return 0; fi
  (( rc == 1 )) || { record 5 "not shown" "the blocklist cannot be read in the gate's format (PACKAGE ADDED header, two fields a line): nothing was written"; return 0; }
  new_project "${dir}" '{}' 3 '{}' || { record 5 FAILED "the project could not be built"; return 0; }
  tell "story 5: a blocklist entry anywhere in the graph blocks. THIS WRITES YOUR BLOCKLIST, for one rarely used name (${S5_NAME}), and removes it.
   To remove the entry BY HAND at any time:   safe run block remove ${S5_NAME}
   It is removed at the end of the story, on an error, and on INT, TERM and HUP once the gated command has ended. After a kill, the next --operator run removes it (the note: ${OWNER_NOTE}, in a tmpfs:
   a reboot clears the note and NOT the entry; then use the command above).
   Step 1 creates the note atomically (never over an existing path), reads the list again, then adds a package-level block with: safe run block add ${S5_NAME}
   Step 2 runs: npm install --ignore-scripts --no-audit --no-fund ${S5_ROOT}  (it depends on ${S5_NAME}). The gate says
         safe: ${S5_NAME}@<version> is BLOCKED: this host's blocklist names it; this override is never recorded.
      and offers an override, which this story DECLINES (exit 104, nothing installed). The answer to give is printed alone, right before the command starts.
   Step 3 removes the block and shows it is gone.
   If safe run block add|remove asks you for a confirmation of its own, answer it here."
  # One confirmation, not two. Naming the story on the command line IS the confirmation: the operator typed `--story 5` for a story whose plan and first line say
  # it writes the blocklist. A full run reaches it among other stories, so there it asks for a word. The gate's own question, later, is the story itself.
  if story_named 5; then
    printf '\n>>> --story 5 on the command line is the confirmation: no word is asked, the block is added now. The only question left is the gate'"'"'s.\n' >&2
  else
    answer="$(ask_tty 'Type the word "blocklist" to add the block (anything else skips story 5): ')" || answer=""
    if [[ "${answer}" != blocklist ]]; then record 5 "not shown" "the operator did not confirm; nothing was written (alone, with no word to type: --story 5)"; return 0; fi
  fi
  if ! ( set -o noclobber; umask 077; printf '%s\n' "${S5_NAME}" > "${OWNER_NOTE}" ) 2>/dev/null; then
    record 5 "not shown" "another run of this script holds story 5, or an earlier one did not finish (the note: ${OWNER_NOTE}); nothing was written"
    return 0
  fi
  S5_MINE=1
  block_listed "${S5_NAME}"; rc=$?
  if (( rc != 1 )); then
    rm -f -- "${OWNER_NOTE}" && S5_MINE=0
    if (( rc == 0 )); then premise_gone 5 "your blocklist named ${S5_NAME} when this script took its note (another run, or you, added it): it is yours; nothing was written"
    else record 5 "not shown" "the blocklist cannot be read in the gate's format: nothing was written"; fi
    return 0
  fi
  if ! bounded_fg 300 safe run block add "${S5_NAME}"; then
    remove_owned_block "${OWNER_NOTE}"
    record 5 FAILED "safe run block add ${S5_NAME} failed"
    return 0
  fi
  expect_answer "type ${S5_NAME}@<version> to install once despite the BLOCK; anything else cancels:" 'press ENTER and type nothing' 'typing the name installs it once: the story shows the refusal'
  gate_run terminal "${dir}" npm install --ignore-scripts --no-audit --no-fund "${S5_ROOT}"
  # The operator typed the name: the gate did what its override allows (one install, nothing recorded). That is not the gate failing and not the story either.
  if (( ! TIMED_OUT && ! SCRIPT_RAN )) && t_status 0 && t_err_fixed "${GATE_SAYS_MALICE_OVERRIDDEN}"; then
    if remove_owned_block "${OWNER_NOTE}"; then
      record 5 "not shown" "you typed the name at the gate's question: the gate installed once, as its override allows, and recorded nothing; the block this script added is removed. The story shows the DECLINE: run it again with --story 5 and press ENTER"
    else
      record 5 FAILED "you typed the name at the gate's question (the story shows the decline), and the block this script added could not be removed or shown gone: see the lines above"
    fi
    return 0
  fi
  ck "exit 104" t_status 104
  # At a terminal the block is set apart by the gate's own override text (asserted below), and the final line is the decline's: it names the exact
  # artifact and says no override was typed. The unattended wording ("blocklist entry on <name>@<v> (<identifier>)") is the line of a refusal with no
  # terminal; this story, which declines at one, never reads it (operator's run of 2026-12-09: the gate was right, this check asked for the other line).
  ck "the gate says no override was typed and the command is not installed" t_err_fixed "${GATE_SAYS_MALICE_DECLINED}"
  ck "the lane's final line names the blocked artifact, with its version" t_err "^safe: BLOCKED npm install \\[lane: project\\] — no override was typed for ${S5_NAME}@[0-9][^ ;]*; the command is not installed; details: safe explain\$"
  ck "the final line is the lane's, and the only BLOCKED line" t_final_lane install
  ck "the block is set apart by the gate's own override text, which names the artifact and the host's blocklist" t_err "${S5_NAME}@[0-9][^ ]* is BLOCKED: this host's blocklist names it; this override is never recorded"
  ck "no advisory is named for it" t_no_err "${S5_NAME}@[0-9][^ ]* carries"
  ck "nothing was installed" test ! -e "${dir}/node_modules"
  ck "the block is removed, shown gone, and the note is removed" remove_owned_block "${OWNER_NOTE}"
  conclude 5
  if [[ "${RESULTS[-1]}" == "5|ok|"* ]]; then
    record "5 (link)" "not shown" "the spec asks for an identifier and a link; a local blocklist entry has no link to show. The link of a known-malware record (the public page of its advisory, beside its identifier) is not shown live, since that would take a real malware record in the graph: it is held by case_project_lane_known_malware_on_an_untouched_package_blocks (the final line) and case_project_lane_tty_a_malice_override_is_for_this_command_and_records_nothing (the terminal), tests/install/run.sh"
  fi
}

story_10() {
  local dir="${WORK}/s10" a
  a="$(lock_entry ms 2.1.3)" || { premise_gone 10 "the registry does not answer for ms@2.1.3"; return 0; }
  new_project "${dir}" '{"ms":"2.1.3"}' 1 "${a}" || { record 10 FAILED "the project could not be built"; return 0; }
  jq -e '.lockfileVersion == 1' "${dir}/package-lock.json" >/dev/null || { record 10 FAILED "the version 1 lockfile could not be built"; return 0; }
  tell "story 10: a committed version 1 lockfile is a shape the lane does not support: npm ci goes to today's gate, after one line.
   Today's gate audits the lockfile's package (ms@2.1.3). It may ask you its own questions (a WARN or a consent ask: 'override deliberately?' / '[y/N]'):
   answer as you see fit. The story is the line, and that the command completes; a refusal by today's gate fails it and says so."
  gate_run terminal "${dir}" npm ci --ignore-scripts --no-audit --no-fund
  ck "exactly one one-shot line" test "$(grep -c '^safe: project lane: npm ci \[lane: one-shot' "${G_ERR}")" == 1
  ck "the one-shot line says the closure was not judged" t_err '^safe: project lane: npm ci \[lane: one-shot, .*is not a version 2 or 3 lockfile.*\] — the closure is not judged on this route$'
  ck "no lane refusal" t_no_err '\[lane: project\]'
  ck "the command completes on today's gate (exit 0)" t_status 0
  ck "ms is in the tree" test -f "${dir}/node_modules/ms/package.json"
  conclude 10
}

# --- the run -----------------------------------------------------------------------------------------------------------------------------------
if ! safe_curl -fsS --max-time 15 -o /dev/null https://registry.npmjs.org/ms; then printf 'SKIP: the npm registry is not reachable\n'; exit 0; fi
SAFE_VERSION_LINE="$(bounded 30 safe --version 2>&1 | head -n 1)"
NPM_VERSION="$(bounded 60 npm --version 2>/dev/null </dev/null | tail -n 1)"
NODE_VERSION="$(bounded 30 node --version 2>/dev/null | head -n 1)"
# the lane's state: `safe doctor` says it in one line once the cutover's branch is in; until then this is an assumption, and every story asserts the lane's own output
DOCTOR_LANE="$(grep -iE 'project[ _]lane' <<<"${DOCTOR_TEXT}" | head -n 1)"
if [[ -n "${DOCTOR_LANE}" ]]; then LANE_STATE="safe doctor says: ${DOCTOR_LANE}"
else LANE_STATE="ASSUMED on (the cutover's default): this safe's doctor does not state it; each story asserts the lane's own output, so a lane that is off fails them with a hint"; fi
printf '# mode: %s; safe: %s; npm: %s (first on PATH: %s); node: %s\n# lane: %s\n# Socket policy of this machine: %s. %s\n' "${MODE}" "${SAFE_VERSION_LINE}" "${NPM_VERSION}" "${npm_first}" "${NODE_VERSION}" "${LANE_STATE}" "${SOCKET_POLICY}" "${SOCKET_NOTE}"

if ! lane_runs_here; then
  (( SCRIPT_RAN == 0 )) || exit 3
  (( TIMED_OUT == 0 )) || exit 1
  exit 2
fi

for s in "${STORIES[@]}"; do
  "story_${s}"
  (( SCRIPT_RAN == 0 && TIMED_OUT == 0 )) || break
done

shown=(); notshown=(); gone=(); failed=()
for r in "${RESULTS[@]}"; do
  IFS='|' read -r n st detail <<<"${r}"
  case "${st}" in
    ok) shown+=("${n}") ;;
    "not shown") notshown+=("${n} (${detail})") ;;
    "premise gone") gone+=("${n} (${detail})") ;;
    FAILED) failed+=("${n} (${detail})") ;;
  esac
done
# what the stories of this run leave, and no other story's
LEFT='the npm cache; audit receipts, lockfile baseline records, Socket cache entries and lines of the append-only logs of the installed gate (not removed)'
if story_selected 4; then LEFT+='; story 4: one approval for lodash@4.17.20 and its receipt (left: withdraw them as printed) and, on a machine that signs exports, an install allowance in the next signed statement'; fi
if story_selected 5; then LEFT+='; story 5: the blocklist entry for is-odd (removed; left only if this line is followed by an error above)'; fi
REPORT="${WORK}/lane-acceptance.md"
{
  printf '\n### Lane acceptance on the installed gate (--%s)\n\n' "${MODE}"
  printf -- '- safe: %s; npm: %s; node: %s\n- lane: %s\n- date: %s (UTC)\n' "${SAFE_VERSION_LINE}" "${NPM_VERSION}" "${NODE_VERSION}" "${LANE_STATE}" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf -- '- Socket policy of this machine: %s (SAFE_LIVE_SOCKET=%s)\n' "${SOCKET_POLICY}" "${LIVE_SOCKET:-unset}"
  printf -- '- stories shown (ok): %s\n' "${shown[*]:-none}"
  printf -- '- stories not shown: %s\n' "$(printf '%s; ' "${notshown[@]:-none}")"
  printf -- '- premise gone: %s\n' "$(printf '%s; ' "${gone[@]:-none}")"
  printf -- '- FAILED: %s\n' "$(printf '%s; ' "${failed[@]:-none}")"
  printf -- '- what this run can have left: %s\n' "${LEFT}"
  printf -- '- the other mode (--%s) covers stories %s\n' "$([[ ${MODE} == agent ]] && echo operator || echo agent)" "$([[ ${MODE} == agent ]] && echo "${OPERATOR_STORIES[*]}" || echo "${AGENT_STORIES[*]}")"
} | tee "${REPORT}"
printf '# the same, in %s (removed with the scratch unless SAFE_LIVE_KEEP=1)\n' "${REPORT}"
(( SCRIPT_RAN == 0 )) || exit 3
(( TIMED_OUT == 0 && FAILED == 0 ))
