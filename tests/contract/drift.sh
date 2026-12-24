#!/usr/bin/env bash
# Agent-contract single-source suite.
#
# The contract used to live in three hand-written places: the `safe explain`
# heredoc, the tables in docs/agents.md, and whatever a harness instruction
# file had copied. They drifted — an agent reading the docs and an agent
# running `safe explain` were told different things about the same gate, and
# nothing failed when they diverged.
#
# docs/contract/agent-contract.json is now the only source. This suite is what
# makes that true rather than aspirational: it fails when a rendered surface
# stops matching the source, and when a claim the contract makes stops matching
# what the code actually does.

set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1
# shellcheck source=tests/lib/safe-core.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/safe-core.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CONTRACT="$ROOT/docs/contract/agent-contract.json"

PASS_COUNT=0
FAIL_COUNT=0
pass() { printf 'ok - %s\n' "$*"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { printf 'not ok - %s\n' "$*" >&2; FAIL_COUNT=$((FAIL_COUNT + 1)); }

TEST_ROOT="$(mktemp -d)"
safe_test_compose_exit_trap "rm -rf \"\$TEST_ROOT\""
safe_core_test_prepare "$ROOT" "$TEST_ROOT/safe-core" || exit 1
SAFE="$(safe_test_layout "$ROOT" "$TEST_ROOT/layout" --roots-under "$TEST_ROOT/roots")/safe" || exit 1

# --- the source itself ------------------------------------------------------

case_contract_is_valid_json() {
  if jq -e . >/dev/null 2>&1 < "$CONTRACT"; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME"
  fi
}

case_contract_has_every_required_key() {
  # A missing key renders as an empty section rather than an error, so the
  # shape is asserted explicitly.
  if jq -e '
    .schema_version and .title and .intro and .one_rule
    and (.gated_surfaces | type == "array" and length > 0)
    and (.exit_codes | type == "array" and length > 0)
    and (.agent_rules | type == "array" and length > 0)
    and (.escalation | type == "array" and length > 0)
    and .version_resolution.rule and .version_resolution.never_latest
    and .report_fp.command and .report_fp.contract
    and (.allow_flows | type == "array" and length > 0)
    and .harness_snippet
  ' >/dev/null 2>&1 < "$CONTRACT"; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME"
  fi
}

case_every_exit_code_tells_an_agent_what_to_do() {
  # An exit code with no agent_action is a code an agent has to guess about,
  # which is how bypasses get invented.
  local bad
  bad="$(jq -r '[.exit_codes[] | select((.agent_action // "") == "") | .code] | join(", ")' < "$CONTRACT")"
  if [[ -z "$bad" ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (codes without agent_action: $bad)"
  fi
}

# --- rendered surfaces stay in sync -----------------------------------------

case_docs_are_not_stale() {
  if "$ROOT/scripts/render-contract.sh" --check >/dev/null 2>&1; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (run scripts/render-contract.sh)"
  fi
}

case_hand_editing_a_generated_block_is_caught() {
  # The guard has to actually fire, or "docs are not stale" passes forever by
  # accident. Edit a copy and prove --check rejects it.
  local sandbox="$TEST_ROOT/sandbox"
  mkdir -p "$sandbox"
  cp -rL "$ROOT/docs" "$ROOT/scripts" "$ROOT/share" "$sandbox/"
  "$sandbox/scripts/render-contract.sh" --check >/dev/null 2>&1 || {
    fail "$FUNCNAME (the unedited copy does not pass --check)"
    return
  }
  [[ -f "$sandbox/docs/agents.md" && ! -L "$sandbox/docs/agents.md" ]] || {
    fail 'generated surface copy is not a regular file'
    return
  }
  # Inside a generated block — an edit OUTSIDE the markers is legitimate
  # hand-written prose and must keep passing.
  sed -i 's/^| 100 |/| 100 | HAND EDITED |/' "$sandbox/docs/agents.md"
  # Re-anchor the copy's ROOT by running the copied script from the copy.
  if "$sandbox/scripts/render-contract.sh" --check >/dev/null 2>&1; then
    fail "$FUNCNAME (a hand-edited doc passed --check)"
    return
  fi
  # The agent skill is a rendered surface too.
  cp "$ROOT/docs/agents.md" "$sandbox/docs/agents.md"
  sed -i 's/^| 102 |/| 102 | HAND EDITED |/' "$sandbox/share/agent/skills/safe/SKILL.md"
  if "$sandbox/scripts/render-contract.sh" --check >/dev/null 2>&1; then
    fail "$FUNCNAME (a hand-edited agent skill passed --check)"
  else
    pass "$FUNCNAME"
  fi
}

case_release_follow_tree_has_no_gitattributes() {
  local tracked_files
  # The follower refuses a signed .gitattributes because reproducing Git's
  # archive attribute transformations inside the tree-hash check is unsafe.
  tracked_files=$(git -C "$ROOT" ls-files) || {
    fail 'release-follow tree could not be enumerated'
    return
  }
  if grep -Eq '(^|/)\.gitattributes$' <<<"$tracked_files"; then
    fail 'release-follow refuses .gitattributes trees'
  else
    pass 'release-follow tree has no .gitattributes'
  fi
}

case_explain_json_is_the_contract_verbatim() {
  local emitted
  emitted="$("$SAFE" explain --json)"
  if diff -q <(jq -S . < "$CONTRACT") <(jq -S . <<<"$emitted") >/dev/null 2>&1; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME"
  fi
}

case_explain_text_renders_from_the_contract() {
  # Not a golden-file comparison: those rot on every wording change. Instead,
  # assert that content only present in the JSON reaches the text.
  local out
  out="$("$SAFE" explain)"
  local code missing=""
  while read -r code; do
    grep -Fq "  ${code}  " <<<"$out" || missing="${missing} ${code}"
  done < <(jq -r '.exit_codes[].code' < "$CONTRACT")
  if [[ -n "$missing" ]]; then
    fail "$FUNCNAME (exit codes missing from text:${missing})"
    return
  fi
  grep -Fq "$(jq -r '.report_fp.command' < "$CONTRACT")" <<<"$out" || {
    fail "$FUNCNAME (report-fp command missing)"; return
  }
  grep -Fq "$(jq -r '.refusal_format' < "$CONTRACT")" <<<"$out" || {
    fail "$FUNCNAME (refusal format missing)"; return
  }
  pass "$FUNCNAME"
}

# --- the contract must not lie about the code -------------------------------

case_release_check_reads_the_versions_as_written() {
  # scripts/release check is the first step of a release and no suite ran it: when the auditor's constant stopped reading an inherited variable (ticket 1682, B3) the check kept
  # looking for the old form and refused every release. It must accept the tree as it is: the version sources in the form the programs write them.
  local out rc=0
  out="$("$ROOT/scripts/release" check 2>&1)" || rc=$?
  if [[ "$rc" == 0 && "$out" == "safe $(tr -d '[:space:]' < "$ROOT/VERSION")" ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (rc=$rc: $out)"
  fi
}

case_audit_version_constant_matches_version_file() {
  # bin/safe-audit carries its own expected version because it is installed as
  # a standalone executable and pins safe-core unconditionally: a second version
  # source, which drifted from VERSION in the past.
  local file_v const_v
  file_v="$(tr -d '[:space:]' < "$ROOT/VERSION")"
  const_v="$(sed -n 's/^SAFE_VERSION="\(.*\)"$/\1/p' "$ROOT/bin/safe-audit" | head -n 1)"
  if [[ -n "$file_v" && "$file_v" == "$const_v" ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (VERSION file '$file_v' vs bin/safe-audit SAFE_VERSION '$const_v')"
  fi
}

case_contract_never_suggests_latest() {
  # The standing operator ruling: allow entries are pinned to resolved
  # versions, and nothing safe prints may model `@latest` as acceptable.
  if grep -oE '[a-z>]+@latest' "$CONTRACT" | grep -qv 'pkg>@latest'; then
    fail "$FUNCNAME (a bare @latest suggestion is in the contract)"
    return
  fi
  # The two mentions that ARE allowed are the prohibitions themselves.
  if jq -e '(.version_resolution.never_latest | test("ALWAYS install exact pinned versions.*NEVER execute or hand the operator"))' >/dev/null 2>&1 < "$CONTRACT"; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (the never-latest rule is missing)"
  fi
}

case_gated_tool_lists_stay_in_sync() {
  # The runner keeps its own copy of the gated tools, or `safe run <tool>` would be a way around the gate. TestTheContractNamesWhatIsGated
  # (cmd/safe-core) holds the Go list to the installer's wrappers and to the contract.
  local runner native
  runner="$(sed -n 's/^SAFE_RUN_GATED_TOOLS=(\(.*\))$/\1/p' "$ROOT/bin/safe-run")"
  native="$(sed -n '/^var Tools = /{s/^[^{]*{//;s/}$//;s/[",]//g;p}' "$ROOT/internal/wrapper/wrapper.go")"
  if [[ -n "$runner" && "$runner" == "$native" ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (safe-run='$runner' native='$native')"
  fi
}

case_infra_cause_sets_match_between_gates() {
  # safe-audit routes an infra-only WARN to the TTY-override exit (11) using
  # GATE_INFRA_WARN_CAUSES; safe-run classifies the same causes for host-allow
  # review with HOST_ALLOW_REVIEW_INFRA_CAUSES. If the two sets drift, the two
  # gates disagree on what counts as an audit-infrastructure outage — one would
  # offer the honest override where the other treats the WARN as a finding.
  # They must be byte-identical.
  local audit_set run_set
  audit_set="$(sed -n "s/^GATE_INFRA_WARN_CAUSES='\(.*\)'$/\1/p" "$ROOT/bin/safe-audit" | head -n1)"
  run_set="$(sed -n "s/^HOST_ALLOW_REVIEW_INFRA_CAUSES='\(.*\)'$/\1/p" "$ROOT/bin/safe-run" | head -n1)"
  if [[ -n "$audit_set" && "$audit_set" == "$run_set" ]] && jq -e . >/dev/null 2>&1 <<<"$audit_set"; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (safe-audit '$audit_set' vs safe-run '$run_set')"
  fi
}

case_closure_record_definition_is_identical_and_agrees_with_the_name_table() {
  # ticket 1711 (F1/F2/G1): `record-installed` (bin/safe-audit) writes a closure record and `export --sign` (bin/safe-run) exports one only
  # when it is of that shape. The jq definition of the shape is ONE text in both programs; if the two drift, an entry one writes and the
  # other refuses (or the reverse) reaches a follower. The name grammar is also held to tests/lib/closure_names.jsonl, which the Go
  # test of the lane reads too, so that a name cannot pass one reading and not another.
  local audit_def run_def defs row rc=0 want got n=0 bad=""
  audit_def="$(sed -n '/^# closure-record-jq begin/,/^# closure-record-jq end/p' "$ROOT/bin/safe-audit")"
  run_def="$(sed -n '/^# closure-record-jq begin/,/^# closure-record-jq end/p' "$ROOT/bin/safe-run")"
  if [[ -z "$audit_def" || "$audit_def" != "$run_def" ]]; then
    fail "$FUNCNAME (the definition differs between bin/safe-audit and bin/safe-run, or is missing)"
    return
  fi
  defs="$(sed -n "/^CLOSURE_RECORD_JQ_DEFS='\$/,/^'\$/p" "$ROOT/bin/safe-run" | sed '1d;$d')"
  [[ -n "$defs" ]] || { fail "$FUNCNAME (no definition text)"; return; }
  while IFS= read -r row; do
    [[ -n "$row" ]] || continue
    want="$(jq -r '.ok' <<<"$row")"
    got="$(jq -n --argjson r "$row" "$defs"' $r.name | closure_name_ok' 2>/dev/null)" || got=error
    n=$((n + 1))
    [[ "$got" == "$want" ]] || bad+=" $(jq -r '.label' <<<"$row")(want $want got $got)"
  done < "$ROOT/tests/lib/closure_names.jsonl"
  if (( n >= 15 )) && [[ -z "$bad" ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME ($n rows;$bad)"
  fi
}

case_trust_changes_ask_at_the_operators_terminal() {
  local safe_def
  # Capturing stdout must never suppress a trust question. Check that the
  # handlers actually use the shared predicate and terminal I/O helpers.
  safe_def="$(sed -n '/^require_operator_tty() {$/,/^}$/p' "$ROOT/bin/safe-run")"
  if [[ $safe_def != *'safe_gate_operator_terminal && return 0'*'native_refusal "operator:$family:$action" 102 "$spec"'* ]]; then
    fail "$FUNCNAME (check the operator before reporting a refusal)"
    return
  fi
  # Script review moved to the shared native writer, including the direct CLI.
  safe_def="$(sed -n '/^cmd_scripts_allow_add() {$/,/^}$/p' "$ROOT/bin/safe-run")"
  local scripts_core
  scripts_core="$(sed -n '/^func changeScripts(/,/^}/p' "$ROOT/cmd/safe-core/run_scripts_change.go")"
  if [[ $safe_def != *'require_operator_tty add "$1" scripts-allow'* || $safe_def != *'run_grant_change scripts-allow add'* ||
        $scripts_core != *'operatorTerminal(stdin, os.Getenv)'* || $scripts_core != *'os.OpenFile("/dev/tty"'* ||
        $scripts_core != *'io.MultiWriter(tty, stderr)'* || $scripts_core != *'reviewScripts(r, args, tty, display,'* ]]; then
    fail "$FUNCNAME (scripts-allow add must verify the terminal and show the review there)"
    return
  fi
  safe_def="$(sed -n '/^cmd_host_allow_update() {$/,/^}$/p' "$ROOT/bin/safe-run")"
  local update_core add_def
  add_def="$(sed -n '/^cmd_host_allow_add() {$/,/^}$/p' "$ROOT/bin/safe-run")"
  update_core="$(sed -n '/^func changeHost(/,/^}/p' "$ROOT/cmd/safe-core/run_update.go")"
  if [[ $add_def != *'require_operator_tty add'* || $add_def != *'run_grant_change host-allow add'* ||
        $safe_def != *'require_operator_tty update'* || $safe_def != *'run_grant_change host-allow update'* ||
        $update_core != *'operatorTerminal(stdin, os.Getenv)'* || $update_core != *'os.OpenFile("/dev/tty"'* ||
        $update_core != *'io.MultiWriter(tty, stderr)'* || $update_core != *'reviewHostGrant(r, verb, args, tty, tty, display,'* ]]; then
    fail "$FUNCNAME (host-allow add and update must verify the terminal and show the review there)"
    return
  fi
  safe_def="$(sed -n '/^standalone_host_import() {$/,/^}$/p' "$ROOT/bin/safe-run")"
  local import_core
  import_core="$(sed -n '/^func nativeHostImport(/,/^}/p' "$ROOT/cmd/safe-core/run_import_local.go")"
  if [[ $safe_def != *safe_gate_operator_terminal* || $safe_def == *is_tty* ||
        $import_core != *'if !dryRun && !operatorTerminal(stdin, os.Getenv)'* ]]; then
    fail "$FUNCNAME (host-allow import must require an operator terminal for writes)"
    return
  fi
  local private_change
  safe_def="$(sed -n '/^cmd_private_registry_change() {$/,/^}$/p' "$ROOT/bin/safe-run")"
  private_change="$(sed -n '/^func changePrivate(/,/^}/p' "$ROOT/cmd/safe-core/run_private.go")"
  if [[ $safe_def != *'require_operator_tty "$verb" "$id" private-registry'*'bind_trust_options private-registry:add'* ||
        $safe_def != *'run_grant_change private-registry'* ||
        $private_change != *'if !operatorTerminal(stdin, os.Getenv)'* ]]; then
    fail "$FUNCNAME (private registry edits must require an operator terminal in both runners)"
    return
  fi
  local private_export
  safe_def="$(sed -n '/^cmd_private_registry_export() ($/,/^)$/p' "$ROOT/bin/safe-run")"
  private_export="$(sed -n '/^func nativePrivateExport(/,/^}/p' "$ROOT/cmd/safe-core/run_private_export.go")"
  if [[ $safe_def != *'require_operator_tty "export --sign" "" private-registry'* ||
        $safe_def != *'run_host_transfer private-sign'* ||
        $private_export != *'if sign && !operatorTerminal(stdin, os.Getenv)'* ]]; then
    fail "$FUNCNAME (signing a private registry export must require an operator terminal in both runners)"
    return
  fi
  local signer_core
  safe_def="$(sed -n '/^cmd_host_allow_follow_signer() ($/,/^)$/p' "$ROOT/bin/safe-run")"
  signer_core="$(sed -n '/^func nativeSigner(/,/^}/p' "$ROOT/cmd/safe-core/run_signer.go")"
  if [[ $safe_def != *'require_operator_tty "follow-signer $action"'* ||
        $safe_def != *'run_host_transfer "signer-$action"'* ||
        $signer_core != *'if !operatorTerminal(stdin, os.Getenv)'* ]]; then
    fail "$FUNCNAME (signer changes must require an operator terminal in both runners)"
    return
  fi
  local entry_core
  safe_def="$(sed -n '/^dispatch_run() {$/,/^}$/p' "$ROOT/bin/safe-run")"
  entry_core="$(sed -n '/^func runPackage(/,/^}/p' "$ROOT/cmd/safe-core/run_preflight.go")"
  if [[ $safe_def != *'if [[ $tier == unknown ]] && ! sandbox_operator'* ||
        $safe_def != *'run_container package'* ||
        $entry_core != *'!operatorTerminal(stdin, os.Getenv) || !terminalFile(out)'* ||
        $entry_core != *'os.OpenFile("/dev/tty"'* ]] ||
     ! grep -Fxq 'sandbox_operator() { is_tty && safe_gate_operator_terminal; }' "$ROOT/bin/safe-run"; then
    fail "$FUNCNAME (unknown sandbox requests require operator presence before preflight)"
    return
  fi
  # the core's writer of the standing decision (cmd/safe-core/one_shot.go) checks the same predicate itself: its marker list is the
  # shells' list, name for name, so a fifth marker cannot be added to one and not the other
  local shell_markers core_markers
  shell_markers="$(sed -n '/^safe_gate_operator_terminal() {$/,/^}$/p' "$ROOT/bin/safe-run" | grep -o '[A-Z_]*:-}' | sed 's/:-}//' | tr '\n' ' ')"
  core_markers="$(sed -n '/^var operatorMarkers = /p' "$ROOT/cmd/safe-core/one_shot.go" | grep -o '"[A-Z_]*"' | tr -d '"' | tr '\n' ' ')"
  if [[ -z "$shell_markers" || "$shell_markers" != "$core_markers" ]]; then
    fail "$FUNCNAME (the shells' agent markers [${shell_markers}] and the core's [${core_markers}] differ)"
    return
  fi
  pass "$FUNCNAME"
}

case_roots_reader_is_identical_in_the_shell_programs() {
  # The roots record is read by one function text in safe-run and safe-audit (ticket 1682, B2): a copy that drifts is a program that reads another file.
  local fn def_run def_audit
  for fn in safe_roots_refuse safe_roots_derive safe_roots_load; do
    def_run="$(sed -n "/^${fn}() {/,/^}$/p" "$ROOT/bin/safe-run")"
    def_audit="$(sed -n "/^${fn}() {/,/^}$/p" "$ROOT/bin/safe-audit")"
    if [[ -z "$def_run" || "$def_run" != "$def_audit" ]]; then
      fail "$FUNCNAME ($fn differs between bin/safe-run and bin/safe-audit)"
      return
    fi
  done
  def_run="$(grep '^SAFE_ROOT_KEYS=' "$ROOT/bin/safe-run")"
  if [[ -n "$def_run" && "$def_run" == "$(grep '^SAFE_ROOT_KEYS=' "$ROOT/bin/safe-audit")" ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (SAFE_ROOT_KEYS differs)"
  fi
}

case_environment_entry_is_identical_in_the_shell_programs() {
  # The environment entry (ticket 1682, B3) is one text in safe-run and safe-audit, from its marker to its end marker: a copy that drifts is a program that keeps another environment.
  local a b
  a="$(sed -n '/^# --- The environment entry (ticket 1682, B3)/,/^# --- end of the environment entry ---$/p' "$ROOT/bin/safe-run")"
  b="$(sed -n '/^# --- The environment entry (ticket 1682, B3)/,/^# --- end of the environment entry ---$/p' "$ROOT/bin/safe-audit")"
  if [[ -n "$a" && "$a" == "$b" ]]; then pass "$FUNCNAME"; else fail "$FUNCNAME (the entry differs between bin/safe-run and bin/safe-audit)"; fi
}

case_deadline_floors_are_the_same_in_safe_run_and_the_gate() {
  # The floor of a deadline name is the value safe uses when it is not set: the table of the entry of safe-run and the one of internal/host are one number.
  local table native name
  table="$(bash -c 'eval "$(sed -n "/^safe_deadline_default() {/,/^}/p" "$1")"; for n in SAFE_AUDIT_SOCKET_TIMEOUT SAFE_AUDIT_SOCKET_FRESH_SCAN_TIMEOUT SAFE_INSTALL_TIMEOUT_SECONDS; do printf "%s=%s " "$n" "$(safe_deadline_default "$n")"; done' _ "$ROOT/bin/safe-run")"
  native="$(for name in SAFE_AUDIT_SOCKET_TIMEOUT SAFE_AUDIT_SOCKET_FRESH_SCAN_TIMEOUT SAFE_INSTALL_TIMEOUT_SECONDS; do
    printf '%s=%s ' "$name" "$(sed -n "/^func DefaultDeadline/,/^}/{/\"$name\"/{n;s/[^0-9]*//p}}" "$ROOT/internal/host/host.go")"
  done)"
  if [[ "$table" == "$native" ]]; then pass "$FUNCNAME"; else fail "$FUNCNAME (safe-run: $table; internal/host: $native)"; fi
}


# The switch of the npm project lane: the lane is on unless the run configuration is exactly one JSON object whose install.project_lane is the boolean false. The signed export of
# bin/safe-run reads it by itself: its text is run here on every spelling. The gate's reading is held by internal/gate/npmgate, and what doctor says by the case below.
lane_switch_program() { # <file>: the jq program of the switch's reading
  sed -n "s/.*jq -\(e -s\|s -e\) '\(length == 1 and (\.\[0\] | type == \"object\") and (\.\[0\]\.install\.project_lane? == false)\)'.*/\2/p" "$1" | head -n1
}
case_the_export_reads_the_switch_of_the_project_lane() {
  local run value dir expect got bad="" n=0
  run="$(lane_switch_program "$ROOT/bin/safe-run")"
  [[ -n "$run" ]] || { fail "$FUNCNAME (the program is missing in bin/safe-run)"; return; }
  for value in NOFILE '{}' '{"install":{}}' '{"install":{"project_lane":true}}' '{"install":{"project_lane":"false"}}' '{"install":{"project_lane":0}}' '{"install":{"project_lane":null}}' \
      '{"install":"false"}' '[]' '' '{"install":{"project_lane":false}}{}' '{"install":{"project_lane":false}}{"install"' '{"install":{"project_lane":false}} trailing' '{"install":{"project_lane":false}}'; do
    dir="$TEST_ROOT/switch-$((++n))"; mkdir -p "$dir"
    [[ "$value" == NOFILE ]] || printf '%s\n' "$value" > "$dir/config.json"
    expect=on; [[ "$value" == '{"install":{"project_lane":false}}' ]] && expect=off
    got=on; ! jq -e -s "$run" "$dir/config.json" >/dev/null 2>&1 || got=off
    [[ "$got" == "$expect" ]] || bad+=" [${value:-EMPTY}: want $expect, got $got]"
  done
  if [[ -z "$bad" ]]; then pass "$FUNCNAME"; else fail "$FUNCNAME ($bad)"; fi
}

case_doctor_says_the_state_of_the_project_lane_in_one_line() {
  local w="$TEST_ROOT/doctor-lane" layout cfg value got line bad="" n=0 rh
  rh="$w/record-home"; mkdir -p "$rh"
  [[ -n "${SAFE_TEST_CORE:-}" ]] || safe_core_test_prepare "$ROOT" "$TEST_ROOT/doctor-core" || { fail "$FUNCNAME (core)"; return; }
  layout="$(safe_test_layout "$ROOT" "$w/layout" --roots-under "$w/roots" --operator-home "$rh")" || { fail "$FUNCNAME (layout)"; return; }
  cfg="$(safe_test_root "$layout" config)"; mkdir -p "$cfg/run"
  for value in NOFILE '{"install":{}}' '{"install":{"project_lane":"false"}}' '{"install":{"project_lane":false}}{}' '{"install":{"project_lane":false}}'; do
    if [[ "$value" == NOFILE ]]; then rm -f "$cfg/run/config.json"; else printf '%s\n' "$value" > "$cfg/run/config.json"; fi
    got="$(env -i PATH=/usr/bin:/bin HOME="$rh" SAFE_RUN_NO_INIT=1 "$layout/safe" doctor --json 2>/dev/null | jq -r '.features.npm_project_lane')" || got=error
    line="$(env -i PATH=/usr/bin:/bin HOME="$rh" SAFE_RUN_NO_INIT=1 "$layout/safe" doctor 2>/dev/null | grep -c '^  npm project lane: ')" || line=0
    n=$((n + 1))
    if [[ "$value" == '{"install":{"project_lane":false}}' ]]; then [[ "$got" == off && "$line" == 1 ]] || bad+=" [$value: $got/$line]"
    else [[ "$got" == on && "$line" == 1 ]] || bad+=" [${value}: $got/$line]"; fi
  done
  if [[ -z "$bad" ]]; then pass "$FUNCNAME"; else fail "$FUNCNAME ($bad)"; fi
}

# "The npm project lane: where each refusal leaves the operator" (docs/configuration.md): every kind of refusal the operator can confirm (internal/lane/stop.go) has a row, and every
# row is one of them.
case_the_refusal_table_names_the_kinds_of_the_lane() {
  local code table
  code="$(sed -n 's/^\t[A-Za-z]* *Kind = "\([a-z_]*\)".*/\1/p' "$ROOT/internal/lane/stop.go" | sort)"
  table="$(sed -n 's/^| \*\*`\([a-z_]*\)`\*\*.*/\1/p' "$ROOT/docs/configuration.md" | sort)"
  if [[ -n "$code" && "$code" == "$table" ]]; then pass "$FUNCNAME"; else fail "$FUNCNAME (code: ${code//$'\n'/ }; table: ${table//$'\n'/ })"; fi
}


case_contract_is_valid_json
case_contract_has_every_required_key
case_every_exit_code_tells_an_agent_what_to_do
case_docs_are_not_stale
case_hand_editing_a_generated_block_is_caught
case_release_follow_tree_has_no_gitattributes
case_explain_json_is_the_contract_verbatim
case_explain_text_renders_from_the_contract
case_contract_never_suggests_latest
case_audit_version_constant_matches_version_file
case_release_check_reads_the_versions_as_written
case_gated_tool_lists_stay_in_sync
case_infra_cause_sets_match_between_gates
case_closure_record_definition_is_identical_and_agrees_with_the_name_table
case_trust_changes_ask_at_the_operators_terminal
case_roots_reader_is_identical_in_the_shell_programs
case_environment_entry_is_identical_in_the_shell_programs
case_deadline_floors_are_the_same_in_safe_run_and_the_gate
# A supported host need not have the hex dumper that comes with vim, and where it is missing a suite does not say so: its fixtures come out empty and the
# cases fail on something else (tickets 2414, 3777). No suite starts it; tests/lib/hex.sh and od do that work. lint_hex_dumper <tests directory>: the lines
# that name it, comments aside; 2 when the directory cannot be read. Its name is put together here, so that this file is read like the others.
lint_hex_dumper() {
  local found status=0 name=xx
  name+=d
  found="$(grep -rnwI -e "${name}" -- "$1")" || status=$?
  (( status < 2 )) || return 2
  grep -vE '^[^:]+:[0-9]+:[[:space:]]*#' <<<"${found}" | grep . || true
}
case_suites_need_no_hex_dumper_of_vim() {
  local out status=0 dir="${TEST_ROOT}/hex-dumper" name=xx line n=0 bad=""
  name+=d
  out="$(lint_hex_dumper "${ROOT}/tests")" || status=$?
  if (( status != 0 )) || [[ -n "${out}" ]]; then
    printf '%s\n' "${out}" >&2
    fail "$FUNCNAME: a suite names ${name}, which a supported host need not have: use hex_bytes or sha512_integrity (tests/lib/hex.sh), or od"
    return 0
  fi
  # the lint sees each way back in, wherever it is, and not a comment
  for line in "digest | ${name} -r -p | base64 -w0" "x=\"\$(${name} -p file)\"" "/usr/bin/${name} -p file" "command -v ${name} || exit 0" "subprocess.run(['${name}', '-p'])"; do
    n=$(( n + 1 ))
    mkdir -p "${dir}/${n}/lib"
    printf '#!/bin/sh\n%s\n' "${line}" > "${dir}/${n}/lib/file"
    [[ -n "$(lint_hex_dumper "${dir}/${n}")" ]] || bad+="${bad:+; }${line}"
  done
  mkdir -p "${dir}/comment"; printf '  # not %s\n' "${name}" > "${dir}/comment/file"
  [[ -z "$(lint_hex_dumper "${dir}/comment")" ]] || bad+="${bad:+; }a comment is taken for a call"
  lint_hex_dumper "${dir}/absent" >/dev/null 2>&1 && bad+="${bad:+; }a directory that cannot be read passes"
  if [[ -z "${bad}" ]]; then pass "$FUNCNAME"; else fail "$FUNCNAME: the lint misses: ${bad}"; fi
}

# The lane's acceptance on the installed gate (tests/live/lane_acceptance.sh, run by the operator, never by a suite) knows what happened at the operator's terminal from
# lines of the gate's stderr, held in its GATE_SAYS_* constants. A reworded line would make a story report `premise gone` or FAILED on a gate that is right, and nothing
# hermetic runs that script: hold here that the lane still says each of them, without the words its printer puts in front ("safe: project lane: ", "; ").
case_lane_acceptance_reads_lines_the_gate_prints() {
  local script="${ROOT}/tests/live/lane_acceptance.sh" line name text said n=0 bad=""
  while IFS= read -r line; do
    name="${line%%=*}"
    text="${line#*=\'}"; text="${text%\'}"
    said="${text#safe: project lane: }"
    n=$(( n + 1 ))
    [[ -n "${text}" ]] && grep -qF -- "${said#; }" "${ROOT}"/internal/lane/*.go || bad+="${bad:+; }${name} (${text})"
    grep -qE "t_err_fixed \"\\$\\{${name}\\}\"" "${script}" || bad+="${bad:+; }${name} is read by no story"
  done < <(grep -E "^GATE_SAYS_[A-Z_]+='[^']+'\$" "${script}")
  if (( n < 3 )); then
    fail "$FUNCNAME: ${n} GATE_SAYS_* constants found in tests/live/lane_acceptance.sh, at least 3 expected (resolved, declined, malice overridden)"
  elif [[ -n "${bad}" ]]; then
    fail "$FUNCNAME: internal/lane no longer says: ${bad}"
  else
    pass "$FUNCNAME"
  fi
}

# One confirmation, not two (operator, 2026-12-08: a story he named with --story was skipped by the script's own word before the gate's question came). A word the
# acceptance script asks of its own is asked only where the operator did not name the story: every `ask_tty` call sits in the `else` of an `if story_named N`.
case_lane_acceptance_asks_no_word_for_a_named_story() {
  local script="${ROOT}/tests/live/lane_acceptance.sh" bad=""
  bad="$(awk '
    /^[[:space:]]*if story_named [0-9]+; then$/ { guard = NR }
    /"\$\(ask_tty / { if (!(guard && NR - guard <= 4)) printf "%s ", NR }
  ' "${script}")"
  if [[ -n "${bad}" ]]; then
    fail "$FUNCNAME: tests/live/lane_acceptance.sh asks a word of its own outside the else of an \`if story_named N\` (line ${bad% })"
  elif ! grep -q '^story_named() {$' "${script}"; then
    fail "$FUNCNAME: story_named is gone from tests/live/lane_acceptance.sh"
  else
    pass "$FUNCNAME"
  fi
}

case_lane_acceptance_reads_lines_the_gate_prints
case_suites_need_no_hex_dumper_of_vim
case_lane_acceptance_asks_no_word_for_a_named_story
case_the_export_reads_the_switch_of_the_project_lane
case_doctor_says_the_state_of_the_project_lane_in_one_line
case_the_refusal_table_names_the_kinds_of_the_lane

printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
