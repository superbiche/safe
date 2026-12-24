#!/usr/bin/env python3
"""Structural lint of the npm project lane's refusals and hand-overs (ticket 1686).

Usage: python3 -I lane_lint.py <gate-lib.sh> [<configuration.md>]. Prints one line per violation ("line:function:rule: text") and exits 1 when
there is any. It reads SHELL COMMANDS and where they sit: a logical line is a command line with its continuations joined,
quoted text is blanked before a command is looked for (so a diagnostic that contains the word `return` is not a `return`), and the
function a line belongs to is tracked.

Rules
  R1  every call of a refusal or hand-over function is followed, on the same logical line or the next one, by a `return`
      command: nothing of the lane runs between a refusal and its top level.
  R2  the one-shot question has ONE entry point: safe_gate_project_lane_one_shot_question, called only from
      safe_gate_project_lane_conclude, and its wording appears nowhere else; the confirmation prompt helper
      (safe_gate_confirm_infra) is called in the lane only from the functions allowed to ask; conclude is called only from the
      lane's entry.
  R3  the hand-over status is raised only by the functions that own it, by assignment and by calling its helpers.
  R4  a refusal that carries a kind passes a kind of the closed list (safe_gate_project_lane_kinds), as a bare word.
  R15 the refusal table of docs/configuration.md ("The npm project lane: where each refusal leaves the operator", ticket 1641) is held to the
      code: every kind of the closed list (safe_gate_project_lane_kinds) is a bold row of the table and every bold kind of the table is in
      the list, and every literal exit given at a refusal site is 100, 102, 104 or 130, the four the table says. The table is by class, not by
      site (about 170 sites, most with their own prose): it cannot be tied to each site, only to the kinds, the exits and the way-out
      column; the sites themselves are held by R1, R4 and R9. Skipped when no document is given (the mutation runs of drift.sh).
  R10 no step of the standing route runs under timeout(1): the command would sit in a process group of its own and outlive the
      route's one deadline, which stops the route's group.
  R11 the lane runs no lifecycle script (ticket 1638): every npm the lane starts carries --ignore-scripts on its own command line (the
      projections, the probe, the frozen check and the frozen installation the binder runs), npm is started by the lane's few owners
      only, no word that runs or enables scripts (rebuild, run-script, install-scripts, --allow-scripts, ...) appears as a command word or
      an option of the lane, and the binder is given the frozen command and nothing else. npm is never a bare command word of the lane
      (it is started through the owners' resolved command only), and what an owner starts is one of the lane's three commands (config,
      a --package-lock-only projection, ci): `npm run`, `npm exec` and the like run code whatever --ignore-scripts says. A fourth, pack,
      is started by one function, which starts nothing else: it fetches the tarball of a registry artifact the lockfile says bundles
      others (ticket 2601), and npm runs no script of a registry artifact it packs. The generic
      launcher the lane shares with the lockfile-only route (safe_gate_npm_delegate_run) is started in the lane by the pinned project's
      npm question only. The words
      that run scripts are written in one function, the text of the report (safe_gate_project_lane_scripts_lines), which is one jq
      program (`jq -rs`) from its first line to its last, holding exactly one jq: it names no variable, function or substitution of the shell.
  R12 the scan after the lane is a report (ticket 1639): its report function returns 0 and never exits, it is called once, from the
      lane's entry, as `|| true`, after the lock is released and before the scratch is freed; the facts it rests on (what was
      published, which project) have owners.
  R13 the report document has one writer (ticket 1639): `safe-core project-report` is started only by safe_gate_project_lane_report_write,
      which returns 0 only and is called once, from the lane's entry, as `|| true`, between the scan and the scratch's removal; a path
      into `reports` (the lane's reports directory) appears only on the line that makes it private: nothing of the gate reads, lists, copies
      or removes a report. The facts the document rests on have owners.
  R14 the advisory reading's cache is the reader's alone (ticket 1671): the gate hands the reader its state directory as an argument and names
      neither the cache's directory nor the core commands that read and write it, anywhere in the file.
  R9  the standing decision is read in one place: the route is called once, from the runner; the data question and the question to
      npm are called from the route only; the core's store is named by those two functions only.
  R5  a refusal or hand-over is never inside a pipeline, a command substitution or a subshell: what it records would be lost
      with the child shell while its owner went on (a `return` in the child does not end the owner).
  R6  the state a confirmation rests on has owners, in the whole file: the mark of a confirmable refusal is raised only by
      safe_gate_project_lane_refuse_kind, the phase is `routing` only at the lane's entry and `judging` only in the runner, the
      start-up-input flag is cleared only at the entry and raised only where a configuration document is read; none of these
      names is written, unset or declared anywhere else.
  R7  a question has askers: the lane's outcome handler (query, ask, answer) is called only from the prompt functions and the
      one-shot question, and the prompt functions only from the loop that owns them.
  R8  the reserved statuses are never written as literals: they are raised through their helpers only.
  R16 structural wiring of the project-lane readiness reading (safe_gate_lane_readiness, ticket 2831):
      - What this lint holds: both safe_gate_project_lane_run and safe_gate_lane_readiness call every shared early helper
        (every safe_gate_lane_env_* function in the file, runtime resolution, allow-listed env builder, private storage check,
        cooldown policy, capability probe, factored config-discover/config-audit helpers, and platform selection); neither calls
        config-discover or config-audit directly through safe_gate_lane_probe_node*; safe_gate_lane_readiness never writes
        under safe's data root (no SAFE_ROOT_DATA, no safe_gate_lane_private_dir, no safe_gate_lane_storage_check create); and
        configuration causes are worded in one function (safe_gate_lane_config_cause_detail) whose detail the lane caller passes
        only as a whole argument.
      - What this lint does NOT prove: runtime/semantic agreement (extra independent checks, dead branches, or differing exit
        decisions). Semantic agreement is held behaviourally by the hermetic agreement table in tests/install/run.sh
        (case_doctor_project_lane_agrees_with_lane) and the real-loader live agreement table in
        tests/live/project_lane_private_origins.sh (L8).
"""
import re
import sys

REFUSALS = ("safe_gate_project_lane_refuse_kind", "safe_gate_project_lane_refuse", "safe_gate_project_lane_unsupported_kind",
            "safe_gate_project_lane_unsupported", "safe_gate_project_lane_baseline_refuse", "safe_gate_project_lane_verb_refusal",
            "safe_gate_project_lane_window_refuse", "safe_gate_project_lane_oneshot", "safe_gate_project_lane_hand_over_silent",
            "safe_gate_project_lane_unresolved_silent")
KINDED = ("safe_gate_project_lane_refuse_kind", "safe_gate_project_lane_unsupported_kind")
HAND_OVERS = ("safe_gate_project_lane_hand_over_silent", "safe_gate_project_lane_unresolved_silent")
HAND_OVER_CALLERS = {"safe_gate_project_lane_oneshot", "safe_gate_project_lane_conclude", "safe_gate_project_lane_run"}
EXEMPT_BODIES = set(REFUSALS) | {"safe_gate_project_lane_decide"}  # the wrappers' own last statement is the call
ASKERS = {"safe_gate_project_lane_one_shot_question", "safe_gate_project_lane_prompt_gap", "safe_gate_project_lane_prompt_socket",
          "safe_gate_project_lane_prompt_private_review"}
PASS_OWNERS = {"safe_gate_project_lane_hand_over_silent", "safe_gate_project_lane_unresolved_silent", "safe_gate_project_lane_in_subshell"}
QUESTION_WORDING = "run this command on the one-shot route"
# R6: name -> {value pattern -> the functions that may assign it}; any other mention of the bare name is a violation
STATE = {
    "SAFE_GATE_LANE_REFUSAL_MARK": {"1": {"safe_gate_project_lane_refuse_kind"},
                                    "0": {"safe_gate_project_lane_refuse", "safe_gate_project_lane_conclude",
                                          "safe_gate_project_lane_in_subshell"}},
    "SAFE_GATE_LANE_REFUSAL_KIND": {"*": {"safe_gate_project_lane_refuse", "safe_gate_project_lane_refuse_kind"}},
    "SAFE_GATE_LANE_PHASE": {"routing": {"safe_gate_project_lane_in_subshell"}, "judging": {"safe_gate_project_lane_run"}},
    "SAFE_GATE_LANE_CONFIG_NEVER": {"0": {"safe_gate_project_lane_in_subshell"}, "1": {"safe_gate_lane_config_issue"}},
    # R12: what the scan after the lane rests on (what the lane published, which project) is written by the runner, and cleared at the entry
    "SAFE_GATE_LANE_FACT_PUBLISHED": {"": {"safe_gate_project_lane_in_subshell"}, "tree": {"safe_gate_project_lane_run"},
                                      "lockfile": {"safe_gate_project_lane_run"}},
    "SAFE_GATE_LANE_FACT_PROJECT": {"*": {"safe_gate_project_lane_run", "safe_gate_project_lane_in_subshell"}},
    # R13: what the report document rests on has owners: the decision's moment (the runner) and the prompts' loop
    "SAFE_GATE_LANE_FACT_VERB": {"*": {"safe_gate_project_lane_run", "safe_gate_project_lane_in_subshell"}},
    "SAFE_GATE_LANE_FACT_DRYRUN": {"*": {"safe_gate_project_lane_run", "safe_gate_project_lane_in_subshell"}},
    "SAFE_GATE_LANE_FACT_LOCKONLY": {"*": {"safe_gate_project_lane_run", "safe_gate_project_lane_in_subshell"}},
    "SAFE_GATE_LANE_FACT_DATA": {"*": {"safe_gate_project_lane_run", "safe_gate_project_lane_in_subshell"}},
    "SAFE_GATE_LANE_FINISHING": {"0": {"safe_gate_project_lane_in_subshell"}, "1": {"safe_gate_project_lane_finish"}},
    "SAFE_GATE_LANE_FINISH_SIGNAL": {"": {"safe_gate_project_lane_in_subshell", "safe_gate_lane_signal"}},
    # R12: the command's status is settled once, by the finishing path, before the document's writing; the scan's process and the last
    # signal's status have owners
    "SAFE_GATE_LANE_SETTLED": {"0": {"safe_gate_project_lane_in_subshell"}, "1": {"safe_gate_project_lane_finish"}},
    "SAFE_GATE_LANE_SIGNAL_STATUS": {"": {"safe_gate_project_lane_in_subshell", "safe_gate_lane_signal"}},
    "SAFE_GATE_LANE_SCAN_PID": {"": {"safe_gate_project_lane_in_subshell", "safe_gate_project_lane_scan_report"}},
}
# R13: the report document has ONE writer (the core's `project-report write`, started by the one function below, called once from the
# entry as `|| true` after the scan and before the scratch is freed, and returning 0 only); the lane's reports directory is named where it
# is made private and nowhere else: nothing of the gate reads, lists, copies or removes a report
REPORT_WRITER = "safe_gate_project_lane_report_write"
REPORTS_DIR = re.compile(r"/reports(?![A-Za-z0-9_-])|(?<![A-Za-z0-9_-])reports/|\"reports\"|'reports'")
# R14: the advisory reading's cache (ticket 1671) belongs to the reader (the auditor's evidence mode, through two commands of the core): the
# gate gives the reader its state directory and names neither the directory the readings are kept in nor the commands that read and write it
ADVISORY_CACHE = re.compile(r"advisory-records|project-advisory")
# R12: the scan after the lane is a report: it ends the lane's own business never (its function returns 0 and nothing else, never exits),
# it is called once, from the entry, as `|| true`, after the lock is released and before the scratch is freed
SCAN_ENTRY = "safe_gate_project_lane_scan_report"
SCAN_FUNCTIONS = {"safe_gate_project_lane_scan_report", "safe_gate_project_lane_scan_lines", "safe_gate_project_lane_scan_digest",
                  "safe_gate_project_lane_scan_deadline"}
ENTRY = "safe_gate_project_lane_in_subshell"
FINISH = "safe_gate_project_lane_finish"
FINISH_CALLERS = {"safe_gate_project_lane_in_subshell", "safe_gate_lane_signal"}
# R7
HANDLER = ("safe_gate_project_lane_query", "safe_gate_project_lane_ask", "safe_gate_project_lane_answer")
HANDLER_CALLERS = {"safe_gate_project_lane_query", "safe_gate_project_lane_one_shot_question", "safe_gate_project_lane_grant",
                   "safe_gate_project_lane_prompt_malice", "safe_gate_project_lane_prompt_blocking",
                   "safe_gate_project_lane_prompt_adverse", "safe_gate_project_lane_prompt_socket",
                   "safe_gate_project_lane_prompt_gap", "safe_gate_project_lane_prompt_private_review"}
PROMPTS = ("safe_gate_project_lane_prompt_malice", "safe_gate_project_lane_prompt_blocking",
           "safe_gate_project_lane_prompt_adverse", "safe_gate_project_lane_prompt_socket", "safe_gate_project_lane_prompt_gap",
           "safe_gate_project_lane_prompt_private_review")
PROMPT_CALLERS = {"safe_gate_project_lane_prompts"}
GRANT_CALLERS = {"safe_gate_project_lane_prompt_blocking", "safe_gate_project_lane_prompt_adverse",
                 "safe_gate_project_lane_prompt_socket"}
PROMPTS_LOOP_CALLERS = {"safe_gate_project_lane_run"}
# R9: the standing decision is read in ONE place, with two questions asked from ONE place each
PIN_CALLERS = {"safe_gate_project_lane_pin_route": {"safe_gate_project_lane_run"},
               "safe_gate_project_lane_pin_bounded": {"safe_gate_project_lane_pin_route"},
               "safe_gate_project_lane_pin_lookup": {"safe_gate_project_lane_pin_bounded"},
               "safe_gate_project_lane_pin_here": {"safe_gate_project_lane_pin_lookup"},
               "safe_gate_project_lane_pin_ask_npm": {"safe_gate_project_lane_pin_lookup"},
               "safe_gate_project_lane_pin_npm_line": {"safe_gate_project_lane_pin_ask_npm"}}
RUNNER = "safe_gate_project_lane_run"
# a call that ends the run (a refusal or a hand-over): none may come before the pin lookup but the two that capture the directory
RUN_ENDERS = REFUSALS
PIN_CORE_USERS = {"safe_gate_project_lane_pin_here", "safe_gate_project_lane_pin_ask_npm"}
# Functions the lane runs that are named outside its prefixes, because another route shares them: every rule holds them as lane code.
LANE_SHARED = {"safe_gate_npm_delegate_run"}
# R11: the generic npm launcher takes any arguments; in the lane, only the pinned project's npm question starts it
DELEGATE_RUN, DELEGATE_RUN_LANE_CALLER = "safe_gate_npm_delegate_run", "safe_gate_project_lane_pin_npm_line"

# R10: the functions the route's one deadline bounds; none of them may run a command under timeout(1)
PIN_BOUNDED = {"safe_gate_project_lane_pin_core", "safe_gate_project_lane_pin_here", "safe_gate_project_lane_pin_npm_line",
               "safe_gate_project_lane_pin_ask_npm", "safe_gate_project_lane_pin_lookup", "safe_gate_npm_delegate_run"}

# R11
NPM_OWNERS = {"safe_gate_lane_npm_in", "safe_gate_project_lane_run", "safe_gate_project_lane_frozen_check"}
NPM_FIRST_WORDS = {"config", "--package-lock-only", "ci"}
# the one function that fetches the tarballs of the packages that bundle others, and the one command it starts
BUNDLE_OWNER, BUNDLE_FIRST_WORDS = "safe_gate_project_lane_bundles_npm", {"pack"}
SCRIPT_TEXT = "safe_gate_project_lane_scripts_lines"
SCRIPT_WORDS = re.compile(r"(?<![A-Za-z0-9_\-])(rebuild|run-script|install-scripts|approve-scripts|--allow-scripts|--strict-allow-scripts|"
                          r"--dangerously-allow-all-scripts|--no-ignore-scripts|--ignore-scripts=false)(?![A-Za-z0-9_])")

FN = re.compile(r"^(safe_gate_[A-Za-z0-9_]+)\(\)\s*\{")


def strip(line):
    """Blank quoted text and drop a trailing comment: what is left is shell syntax and bare words."""
    out, i, quote = [], 0, ""
    while i < len(line):
        c = line[i]
        if quote:
            if c == "\\" and quote == '"' and i + 1 < len(line):
                i += 2
                continue
            if c == quote:
                quote = ""
                out.append(c)
            i += 1
            continue
        if c in "\"'":
            quote = c
            out.append(c)
        elif c == "#" and (i == 0 or line[i - 1] in " \t;"):
            break
        else:
            out.append(c)
        i += 1
    return "".join(out)


def in_child_shell(bare, name):
    """True when the call of `name` sits in a pipeline, a command substitution or a subshell of its logical line."""
    at = re.search(r"(?<![A-Za-z0-9_])" + re.escape(name) + r"(?![A-Za-z0-9_])", bare)
    if not at:
        return False
    before, after = bare[: at.start()], bare[at.end():]
    # unclosed `$(` or a bare `(` (a subshell) before the call; `${...}` and `((...))` are not
    depth = 0
    i = 0
    while i < len(before):
        two = before[i:i + 2]
        if two == "$(" or (before[i] == "(" and before[i:i + 2] != "((") :
            depth += 1
        elif before[i] == ")":
            depth -= 1
        i += 1
    if depth > 0:
        return True
    if re.search(r"\|(?!\|)\s*$", before) and not before.rstrip().endswith("||"):
        return True
    inner = after
    while True:  # an argument's own substitution is the argument's business, not the call's
        reduced = re.sub(r"\$\([^()]*\)", "", inner)
        if reduced == inner:
            break
        inner = reduced
    if re.match(r"[^|&;]*(?<!\|)\|(?!\|)", inner):
        return True
    return False


def command_at(text, name):
    return re.search(r"(?:^|[;&|({]|\bthen\b|\bdo\b|\belse\b|\bif\b|\belif\b|\bwhile\b|\buntil\b|!)\s*" + re.escape(name) + r"(?![A-Za-z0-9_])", text) is not None


def returns(text):
    return re.search(r"(?:^|[;&|({]|\bthen\b|\bdo\b|\belse\b)\s*return(?![A-Za-z0-9_])", text) is not None


def logical_lines(path):
    lines, fn, current, start, owner = [], "", "", 0, ""
    for number, raw in enumerate(open(path, encoding="utf-8").read().split("\n"), 1):
        match = FN.match(raw)
        if match and not current:
            fn = match.group(1)
        if not current:
            start, owner = number, fn
        if raw.endswith("\\"):
            current += raw[:-1] + " "
            continue
        current += raw
        lines.append((start, owner, current))
        current = ""
        if raw == "}":
            fn = ""
    return lines


def closed_kinds(logical):
    for _, fn, text in logical:
        if fn == "safe_gate_project_lane_kinds" and "printf" in text:
            return set(re.findall(r"[a-z_]+", text.split("'%s\\n'", 1)[-1])) - {"printf"}
    return set()


TABLE_HEADING = "### The npm project lane: where each refusal leaves the operator"
EXIT_SITE = re.compile(r"safe_gate_project_lane_(?:refuse_kind\s+[a-z_]+|refuse|baseline_refuse\s+\S+)\s+(?:\"?\$\{[A-Za-z_]+\}\"?|(\d+))(?![A-Za-z0-9_])")


def refusal_table_problems(logical, kinds, doc):
    problems = []
    try:
        text = open(doc, encoding="utf-8").read()
    except OSError as exc:
        return [f"0::R15: the document {doc} cannot be read ({exc.strerror})"]
    if TABLE_HEADING not in text:
        return [f"0::R15: {doc} has no section '{TABLE_HEADING[4:]}'"]
    section = text.split(TABLE_HEADING, 1)[1].split("\n## ", 1)[0].split("\n### ", 1)[0]
    rows = [r for r in section.splitlines() if r.startswith("| **`")]
    named = set()
    for row in rows:
        named.update(re.findall(r"\*\*`([a-z_]+)`", row))
    for kind in sorted(kinds - named):
        problems.append(f"0::R15: the kind {kind} is not a bold row of the refusal table in {doc}: add its row (kind, exit, whether the operator's terminal can confirm it, the way out, a case)")
    for kind in sorted(named - kinds):
        problems.append(f"0::R15: the refusal table names the kind {kind}, which safe_gate_project_lane_kinds does not list")
    exits = set()
    for line in section.splitlines():
        if line.startswith("|") and not line.startswith("| ---") and not line.startswith("| Refusal"):
            cells = [c.strip() for c in line.strip("|").split("|")]
            if len(cells) >= 2:
                exits.update(re.findall(r"\b(1\d\d)\b", cells[1]))
    for number, fn, text_ in logical:
        if not fn.startswith("safe_gate_project_lane_"):
            continue
        for match in EXIT_SITE.finditer(strip(text_)):
            code = match.group(1)
            if code and code not in {"100", "102", "104", "130"}:
                problems.append(f"{number}:{fn}:R15: a refusal with the exit {code}, which the table does not say (100, 102, 104 and 130)")
    for code in ("100", "102", "104", "130"):
        if code not in exits:
            problems.append(f"0::R15: no row of the refusal table says the exit {code}")
    return problems


def main(path, doc=None):
    problems = []
    logical = logical_lines(path)
    kinds = closed_kinds(logical)
    if not kinds:
        return ["0::R4: the closed list of kinds is not found"]
    lane = [(n, fn, text, strip(text)) for n, fn, text in logical if fn.startswith(("safe_gate_project_lane_", "safe_gate_lane_")) or fn in LANE_SHARED]
    for index, (number, fn, text, bare) in enumerate(lane):
        if bare.lstrip().startswith("#") or FN.match(text):
            continue
        if fn in EXEMPT_BODIES and not command_at(bare, "SAFE_GATE_LANE_PASS="):
            continue
        for name in REFUSALS:
            if command_at(bare, name):
                if in_child_shell(bare, name):
                    problems.append(f"{number}:{fn}:R5: {name} is called in a pipeline, a substitution or a subshell")
                after = bare[bare.index(name):]
                nxt = ""
                for later in lane[index + 1:]:
                    if later[3].strip():
                        nxt = later[3]
                        break
                if not (returns(after) or re.match(r"\s*return(?![A-Za-z0-9_])", nxt)):
                    problems.append(f"{number}:{fn}:R1: {name} is not followed by a return")
                break
        if command_at(bare, "safe_gate_project_lane_one_shot_question") and fn != "safe_gate_project_lane_conclude":
            problems.append(f"{number}:{fn}:R2: the one-shot question is called outside conclude")
        if command_at(bare, "safe_gate_project_lane_conclude") and fn != "safe_gate_project_lane_in_subshell":
            problems.append(f"{number}:{fn}:R2: conclude is called outside the lane's entry")
        if command_at(bare, "safe_gate_confirm_infra") and fn not in ASKERS and not fn.startswith("safe_gate_confirm_"):
            problems.append(f"{number}:{fn}:R2: a confirmation prompt is asked in a function that may not ask")
        for name in KINDED:
            if command_at(bare, name):
                match = re.search(re.escape(name) + r"\s+([A-Za-z0-9_${}\"]+)", text)
                word = match.group(1) if match else ""
                if word not in kinds:
                    problems.append(f"{number}:{fn}:R4: {name} passes {word!r}, which is not a kind of the closed list")
        for name in HAND_OVERS:
            if command_at(bare, name) and fn not in HAND_OVER_CALLERS and fn != name:
                problems.append(f"{number}:{fn}:R3: {name} is called outside the functions that own the hand-over")
        if QUESTION_WORDING in text and fn != "safe_gate_project_lane_one_shot_question":
            problems.append(f"{number}:{fn}:R2: the one-shot question's wording is outside its entry point")
        if re.search(r"(?:^|[;&|({]|\bthen\b|\bdo\b|\belse\b)\s*SAFE_GATE_LANE_PASS=", bare) and fn not in PASS_OWNERS:
            problems.append(f"{number}:{fn}:R3: the hand-over status is raised outside its owners")
    # R6, over the whole file: who writes the state a confirmation rests on
    for number, fn, text in logical:
        bare = strip(text)
        if bare.lstrip().startswith("#"):
            continue
        for name, owners in STATE.items():
            for hit in re.finditer(r"(?<![A-Za-z0-9_{$])" + name + r"(?![A-Za-z0-9_])", bare):
                assignment = re.match(r"=([A-Za-z0-9_]*)", bare[hit.end():])
                if not assignment:
                    problems.append(f"{number}:{fn}:R6: {name} is written, unset or declared outside a plain assignment")
                    continue
                value = assignment.group(1)
                allowed = owners.get(value) if value in owners else owners.get("*")
                if allowed is None:
                    problems.append(f"{number}:{fn}:R6: {name} is given a value its owners never give ({value!r})")
                elif fn not in allowed:
                    problems.append(f"{number}:{fn}:R6: {name} is assigned {value!r} outside its owners")
    # R7 and R8, in the lane
    starts = {FN.match(text).group(1): number for number, _, text in logical if FN.match(text)}
    before = ""
    for number, fn, text, bare in lane:
        if bare.lstrip().startswith("#") or FN.match(text):
            continue
        for name in HANDLER:
            if command_at(bare, name) and fn not in HANDLER_CALLERS:
                problems.append(f"{number}:{fn}:R7: the outcome handler ({name}) is called by a function that may not ask")
        for name in PROMPTS:
            if command_at(bare, name) and fn not in PROMPT_CALLERS:
                problems.append(f"{number}:{fn}:R7: {name} is called outside the loop that owns the prompts")
        if command_at(bare, "safe_gate_project_lane_grant") and fn not in GRANT_CALLERS:
            problems.append(f"{number}:{fn}:R7: the host-grant prompt is called outside the prompts that own it")
        if command_at(bare, "safe_gate_project_lane_prompts") and fn not in PROMPTS_LOOP_CALLERS:
            problems.append(f"{number}:{fn}:R7: the prompt loop is called outside the runner")
        for name, callers in PIN_CALLERS.items():
            if command_at(bare, name) and fn not in callers:
                problems.append(f"{number}:{fn}:R9: {name} is called outside the one place that owns it")
        if fn in PIN_BOUNDED and re.search(r"(?<![A-Za-z0-9_\-.])timeout(?![A-Za-z0-9_])", bare):
            problems.append(f"{number}:{fn}:R10: a step of the standing route runs under timeout, out of reach of the route's deadline")
        # R11: no lifecycle script in the lane
        # (the report's text function prints the commands that run them, as a jq program that spans lines: it is held to being text)
        if fn == SCRIPT_TEXT:
            first = number == starts.get(fn, -1) + 1
            if re.search(r"\$\(|`|\$\{|(?<![A-Za-z0-9_])(?:safe|SAFE)_", text) or (first and text != "  jq -rs '") or (text == "}" and not before.endswith("'")):
                problems.append(f"{number}:{fn}:R11: the report's text function is not one jq program (it names something of the shell)")
            before = text
            continue
        # R13: one writer of the report, one place that names the reports directory, nothing that reads it
        if command_at(bare, REPORT_WRITER) and not FN.match(text):
            if fn != FINISH:
                problems.append(f"{number}:{fn}:R13: the report is written outside the one path every end goes through")
            elif not re.search(r"(?:^|[;&|({]|\bthen\b)\s*" + REPORT_WRITER + r"\s.*\|\|\s*true\s*$", bare.strip()):
                problems.append(f"{number}:{fn}:R13: the report's writer is not called as `|| true`: its status would become the command's")
        if fn == REPORT_WRITER and not FN.match(text) and re.search(r"(?:^|[;&|({]|\bthen\b|\bdo\b|\belse\b)\s*(?:exit|return\s+(?!0\s*(?:$|[;&|)}]))\S)", bare + " "):
            problems.append(f"{number}:{fn}:R13: the report's writer returns a status other than 0")
        # R12: the scan is a report
        if command_at(bare, SCAN_ENTRY) and not FN.match(text):
            if fn != FINISH:
                problems.append(f"{number}:{fn}:R12: the scan is called outside the one path every end goes through")
            elif not re.search(r"(?:^|[;&|({]|\bthen\b)\s*" + SCAN_ENTRY + r"\s*\|\|\s*true\s*$", bare.strip()):
                problems.append(f"{number}:{fn}:R12: the scan is not called as `|| true`: its status would become the command's")
        if fn in SCAN_FUNCTIONS and not FN.match(text):
            if re.search(r"(?:^|[;&|({]|\bthen\b|\bdo\b|\belse\b)\s*exit(?![A-Za-z0-9_])", bare):
                problems.append(f"{number}:{fn}:R12: the scan exits: it may only return")
            if fn in {"safe_gate_project_lane_scan_report"} and re.search(r"(?:^|[;&|({]|\bthen\b|\bdo\b|\belse\b)\s*return\s+(?!0\s*(?:$|[;&|)}]))\S", bare + " "):
                problems.append(f"{number}:{fn}:R12: the scan's report returns a status other than 0")
        if SCRIPT_WORDS.search(bare):
            problems.append(f"{number}:{fn}:R11: a word that runs or enables lifecycle scripts is a command word or an option of the lane")
        if command_at(bare, "npm") or command_at(bare, "npx") or re.search(r"(?<![A-Za-z0-9_\-])(?:command|exec|env)\s+np[mx](?![A-Za-z0-9_\-])", bare):
            problems.append(f"{number}:{fn}:R11: npm is a bare command word of the lane (the lane starts npm through its owners only)")
        started = re.search(r"(?<![A-Za-z0-9_])safe_gate_lane_npm_in\s+\S+\s+(\S+)", bare)
        first_words = BUNDLE_FIRST_WORDS if fn == BUNDLE_OWNER else NPM_FIRST_WORDS
        if command_at(bare, "safe_gate_lane_npm_in") and (not started or started.group(1) not in first_words):
            problems.append(f"{number}:{fn}:R11: an owner starts an npm command that is not one of its own (config, a projection, ci; pack for the bundles alone)")
        if bare.lstrip().startswith("frozen_args=(") and not bare.lstrip().startswith("frozen_args=(ci "):
            problems.append(f"{number}:{fn}:R11: the frozen command is not npm ci")
        launches = command_at(bare, "safe_gate_lane_npm_in") or bare.lstrip().startswith("frozen_args=(")
        if command_at(bare, DELEGATE_RUN) and not FN.match(text) and fn != DELEGATE_RUN_LANE_CALLER:
            problems.append(f"{number}:{fn}:R11: the generic npm launcher is started by the lane outside the pinned project's npm question")
        if (launches or "SAFE_GATE_LANE_NPM[@]" in text) and fn not in NPM_OWNERS | {BUNDLE_OWNER} and fn != "safe_gate_npm_probe_run":
            problems.append(f"{number}:{fn}:R11: npm is started outside the owners that carry --ignore-scripts")
        if launches and not FN.match(text) and "--ignore-scripts" not in bare.split():
            problems.append(f"{number}:{fn}:R11: an npm of the lane is started without --ignore-scripts")
        if "one-shot-store" in text and fn not in PIN_CORE_USERS:
            problems.append(f"{number}:{fn}:R9: the standing decision's store is named outside the two questions")
        if re.search(r"(?:^|[;&|({]|\bthen\b|\bdo\b|\belse\b)\s*(?:return|exit)\s+25[23](?![0-9])", bare):
            problems.append(f"{number}:{fn}:R8: a reserved status is written as a literal")
    # R11: the report's text function holds exactly one jq (a second invocation would be a second program in a function held to being one)
    jq_words = sum(len(re.findall(r"(?<![A-Za-z0-9_\-])jq(?![A-Za-z0-9_\-])", t)) for n, fn, t, b in lane if fn == SCRIPT_TEXT and not FN.match(t))
    if jq_words != 1:
        problems.append(f"0:{SCRIPT_TEXT}:R11: the report's text function holds {jq_words} jq words, not exactly one")
    # R12: order in the one path every end goes through: unlock, scan, the report, the scratch; and who may start it
    finish_calls = [(n, w) for n, fn, t, b in lane if fn == FINISH and not FN.match(t)
                    for w in ("safe_gate_project_lane_unlock", SCAN_ENTRY, REPORT_WRITER, "safe_gate_project_lane_cleanup") if command_at(b, w)]
    if [w for n, w in finish_calls] != ["safe_gate_project_lane_unlock", SCAN_ENTRY, REPORT_WRITER, "safe_gate_project_lane_cleanup"]:
        problems.append(f"0:{FINISH}:R12: the finishing path does not release the lock, scan, write the report and free the scratch exactly once each, in that order")
    # nothing in the finishing path ends it before the writer (an early return would skip the document), and the path is started exactly once
    # by each of its callers
    seen_writer = False
    for n, fn, t, b in lane:
        if fn != FINISH or FN.match(t):
            continue
        if command_at(b, REPORT_WRITER):
            seen_writer = True
        if not seen_writer and (returns(b) or re.search(r"(?:^|[;&|({]|\bthen\b|\bdo\b|\belse\b)\s*exit(?![A-Za-z0-9_])", b)):
            problems.append(f"{n}:{fn}:R12: the finishing path can end before the document is written")
    for caller in FINISH_CALLERS:
        starts = [n for n, fn, t, b in lane if fn == caller and not FN.match(t) and command_at(b, FINISH)]
        if len(starts) != 1:
            problems.append(f"0:{caller}:R12: the finishing path is started {len(starts)} times, not exactly once")
    for n, fn, t, b in lane:
        if command_at(b, FINISH) and not FN.match(t) and fn not in FINISH_CALLERS:
            problems.append(f"{n}:{fn}:R12: the finishing path is started outside the entry and the signal handler")
    # Identify the tree binding independently of the options it must carry.
    binder_commands = [(n, t, b) for n, fn, t, b in lane if fn == RUNNER and 'bind_cmd+=(' in b
                       and '${live_args[@]}' in t and '--files-only' not in b]
    if len(binder_commands) != 1:
        problems.append(f"0:{RUNNER}:R11: expected one binder command for a tree installation")
    else:
        number, text, bare = binder_commands[0]
        if (not re.search(r'(?<!\S)--env-fd\s+3(?!\S)', bare)
                or 'config-stage "${config_input}"' not in text
                or '"${SAFE_GATE_LANE_NPM[@]}" "${frozen_args[@]}"' not in text):
            problems.append(f"{number}:{RUNNER}:R11: the binder must take the environment, check staging config and run the frozen command")
    # R12/R13, over the whole file (the shared helpers included, not only the lane's own functions): the scan and the writer are called
    # only from the finishing path, the finishing path only from its callers
    for n, fn, t in logical:
        b = strip(t)
        if b.lstrip().startswith("#") or FN.match(t) or fn.startswith(("safe_gate_project_lane_", "safe_gate_lane_")):
            continue
        for name, owner in ((SCAN_ENTRY, FINISH), (REPORT_WRITER, FINISH), (FINISH, "a lane function")):
            if command_at(b, name):
                problems.append(f"{n}:{fn}:R12: {name} is called from a shared helper of the gate, outside the finishing path")
    # R13, over the whole file: the reports directory is named nowhere in the gate, and the writer is started once, by one line
    started = [(n, fn) for n, fn, t in logical if "project-report" in re.sub(r"#.*$", "", t) and not t.lstrip().startswith("#")]
    if len(started) != 1 or any(fn != REPORT_WRITER for n, fn in started):
        problems.append(f"0:{REPORT_WRITER}:R13: `project-report` is not named exactly once in the whole file, by the one writer ({len(started)} places)")
    runs = [n for n, fn, t in logical if fn == REPORT_WRITER and not FN.match(t) and re.search(r'"\$\{core\}"\s+"\$\{args\[@\]\}"', t)]
    if len(runs) != 1:
        problems.append(f"0:{REPORT_WRITER}:R13: the writer's core command is not started exactly once inside it ({len(runs)} times)")
    for n, fn, t in logical:
        if REPORTS_DIR.search(t):
            problems.append(f"{n}:{fn}:R13: the reports directory is named in the gate (the writer alone establishes it)")
    for n, fn, t in logical:
        if ADVISORY_CACHE.search(t):
            problems.append(f"{n}:{fn}:R14: the advisory reading's cache is named in the gate (the reader alone keeps it)")
    if len([1 for n, fn, t, b in lane if command_at(b, "safe_gate_project_lane_pin_route") and fn == "safe_gate_project_lane_run"]) != 1:
        problems.append("0::R9: the runner does not read the standing decision exactly once")
    # R9, each question is counted at its owner: one prefix question and one root question in the helper that asks them
    ask = [b for n, fn, t, b in lane if fn == "safe_gate_project_lane_pin_ask_npm"]
    for word in ("prefix", "root"):
        count = sum(len(re.findall(r"(?:^|[;&|({]|\bif\b|!)\s*safe_gate_project_lane_pin_npm_line\s+" + word + r"(?![A-Za-z0-9_])", b)) for b in ask)
        if count != 1:
            problems.append(f"0::R9: the {word} question is asked {count} times in its owner, not once")
    # R9, position: the lookup follows the directory capture and precedes every lane-specific refusal or hand-over
    run = [(n, t, b) for n, fn, t, b in lane if fn == RUNNER and not b.lstrip().startswith("#")]
    route = [n for n, t, b in run if command_at(b, "safe_gate_project_lane_pin_route")]
    capture = [n for n, t, b in run if "pwd -P" in t]
    if len(route) == 1:
        if not capture or capture[0] > route[0]:
            problems.append("0::R9: the pin lookup comes before the directory capture")
        # before the lookup the runner may end the run twice and no more: the capture's two refusals (the directory cannot be read, its
        # path holds a newline), both after the capture line. Counted by position, never by the words of a diagnostic.
        enders = [n for n, t, b in run if n < route[0] and not FN.match(t) and any(command_at(b, name) for name in RUN_ENDERS)]
        if len(enders) != 2 or any(n < capture[0] for n in enders):
            problems.append(f"{enders[0] if enders else 0}:{RUNNER}:R9: a refusal or hand-over comes before the pin lookup (two are the capture's own)")
    names = {fn for _, fn, _ in logical}
    if "safe_gate_project_lane_one_shot_question" not in names or "safe_gate_project_lane_conclude" not in names:
        problems.append("0::R2: the lane has no top-level question")
    elif not any(command_at(b, "safe_gate_project_lane_one_shot_question") and fn == "safe_gate_project_lane_conclude" for _, fn, _, b in lane):
        problems.append("0::R2: conclude does not ask the question")
    # R16: structural wiring of the readiness reading against the lane (semantic
    # agreement is held behaviourally by the hermetic and live agreement tables).
    readiness_fn = "safe_gate_lane_readiness"
    if readiness_fn not in names:
        problems.append(f"0:{readiness_fn}:R16: the project-lane readiness function is missing")
    else:
        env_checks = sorted(fn for fn in names if fn.startswith("safe_gate_lane_env_"))
        shared_checks = env_checks + [
            "safe_gate_lane_resolve_runtime",
            "safe_gate_lane_build_env",
            "safe_gate_lane_storage_check",
            "safe_gate_project_lane_cooldown_policy",
            "safe_gate_lane_capability",
            "safe_gate_lane_config_discover",
            "safe_gate_lane_config_audit",
            "safe_gate_lane_selection",
        ]
        run_lines = [(n, t, b) for n, fn, t, b in lane if fn == RUNNER and not FN.match(t) and not b.lstrip().startswith("#")]
        readiness_lines = [(n, t, b) for n, fn, t, b in lane if fn == readiness_fn and not FN.match(t) and not b.lstrip().startswith("#")]
        def called_in(text_line, bare_line, helper_name):
            if command_at(bare_line, helper_name):
                return True
            no_comment = re.sub(r"(?:^|[ \t;])#.*$", "", text_line)
            return re.search(r"\$\(\s*" + re.escape(helper_name) + r"(?![A-Za-z0-9_])", no_comment) is not None
        for helper in shared_checks:
            if not any(called_in(t, b, helper) for _, t, b in run_lines):
                problems.append(f"0:{RUNNER}:R16: the lane runner does not call shared early check {helper}")
            if not any(called_in(t, b, helper) for _, t, b in readiness_lines):
                problems.append(f"0:{readiness_fn}:R16: the readiness reading does not call shared early check {helper}")
        for owner, owner_lines in ((RUNNER, run_lines), (readiness_fn, readiness_lines)):
            for n, _, b in owner_lines:
                if re.search(r"(?<![A-Za-z0-9_])safe_gate_lane_probe_node(?:_in)?\b.*\bconfig-(?:discover|audit)\b", b):
                    problems.append(f"{n}:{owner}:R16: calls config-discover/config-audit directly instead of the shared helper")
        for n, t, b in readiness_lines:
            if "SAFE_ROOT_DATA" in t or command_at(b, "safe_gate_lane_private_dir") \
                    or re.search(r"(?<![A-Za-z0-9_])safe_gate_lane_storage_check\s+(?!readonly(?![A-Za-z0-9_]))", b):
                problems.append(f"{n}:{readiness_fn}:R16: the readiness reading must be read-only and never touch safe's data root")
        # R16 (wording): a configuration cause is worded in ONE place (safe_gate_lane_config_cause_detail),
        # called by both safe_gate_lane_config_issue and safe_gate_lane_readiness_config_cause; neither
        # caller may re-word or append to a cause description.
        detail_fn = "safe_gate_lane_config_cause_detail"
        if detail_fn not in names:
            problems.append(f"0:{detail_fn}:R16: the shared configuration cause wording function is missing")
        else:
            for owner in ("safe_gate_lane_config_issue", "safe_gate_lane_readiness_config_cause"):
                owner_lines = [(n, t, b) for n, fn, t, b in lane if fn == owner and not FN.match(t) and not b.lstrip().startswith("#")]
                if not any(called_in(t, b, detail_fn) for _, t, b in owner_lines):
                    problems.append(f"0:{owner}:R16: {owner} does not call {detail_fn} for cause wording")
                for n, t, b in owner_lines:
                    stripped = t.strip()
                    if re.search(r"(?<![A-Za-z0-9_])SAFE_GATE_LANE_CONFIG_DETAIL=", stripped):
                        problems.append(f"{n}:{owner}:R16: assigns SAFE_GATE_LANE_CONFIG_DETAIL outside {detail_fn}")
                    if re.search(r"(?<![A-Za-z0-9_])detail=", stripped) and stripped != 'detail="${SAFE_GATE_LANE_CONFIG_DETAIL}"':
                        problems.append(f"{n}:{owner}:R16: words a configuration cause outside {detail_fn}")
                    if owner == "safe_gate_lane_config_issue":
                        if re.match(r'^case\s+"?\$\{?cause\}?"?\s+in\b', stripped):
                            problems.append(f"{n}:{owner}:R16: dispatches cause wording in {owner} instead of {detail_fn}")
                        if "SAFE_GATE_LANE_CONFIG_DETAIL" in stripped:
                            for m in re.finditer(r"SAFE_GATE_LANE_CONFIG_DETAIL", stripped):
                                before = stripped[:m.start()]
                                after = stripped[m.end():]
                                if not (before.endswith('"${') and (len(before) == 3 or before[-4] in " \t")
                                        and after.startswith('}"') and (len(after) == 2 or after[2] in " \t;")):
                                    problems.append(f"{n}:{owner}:R16: alters SAFE_GATE_LANE_CONFIG_DETAIL instead of passing it as a whole argument")
    if doc:
        problems.extend(refusal_table_problems(logical, kinds, doc))
    return problems


if __name__ == "__main__":
    found = main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
    for line in found:
        print(line)
    sys.exit(1 if found else 0)
