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
SAFE="$ROOT/bin/safe"
CONTRACT="$ROOT/docs/contract/agent-contract.json"

PASS_COUNT=0
FAIL_COUNT=0
pass() { printf 'ok - %s\n' "$*"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { printf 'not ok - %s\n' "$*" >&2; FAIL_COUNT=$((FAIL_COUNT + 1)); }

TEST_ROOT="$(mktemp -d)"
safe_test_compose_exit_trap "rm -rf \"\$TEST_ROOT\""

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

case_native_explain() (
  set -euo pipefail
  local w="$TEST_ROOT/native" layout mode
  local -a flags=()
  mkdir -p "$w"
  CGO_ENABLED=0 safe_core_test_prepare "$ROOT" "$w/core"
  layout=$(safe_test_layout "$ROOT" "$w/layout" --strict-env --roots-under "$w/roots")
  cd "$w"
  # A lone binary in a directory with no siblings, no configuration and
  # no program on PATH must still explain how to recover.
  mkdir alone
  cp core alone/safe-core
  rm "$layout/safe-core"
  cat >"$layout/safe-core" <<'FORWARD'
#!/usr/bin/env bash
if [[ $1 == explain && $2 == --match ]]; then
  printf '%s\n' "${3:-text}" >>requests
fi
exec "$PWD/core" "$@"
FORWARD
  chmod +x "$layout/safe-core"
  for mode in text json; do
    if [[ $mode == json ]]; then flags=(--json); fi
    "$layout/safe" explain "${flags[@]}" >bound
    mv "$layout/safe-core" disabled
    "$layout/safe" explain "${flags[@]}" >standalone
    mv disabled "$layout/safe-core"
    (cd alone && PATH=/missing ./safe-core explain "${flags[@]}") >native
    cmp standalone native
    cmp bound native
    cp native "$mode.ref"
  done
  printf '%s\n' text --json | cmp - requests
  # Keep the read-only diagnostics available on skew. A broken or stale
  # helper must not replace the sibling document with another revision.
  jq '.title="different revision"' "$CONTRACT" >"$layout/safe-agent-contract.json"
  "$layout/safe" explain | grep -Fx 'safe: different revision'
  "$layout/safe" explain --json | cmp - "$layout/safe-agent-contract.json"
  cp "$CONTRACT" "$layout/safe-agent-contract.json"
  rm "$layout/safe-core"
  cat >"$layout/safe-core" <<'STUB'
#!/usr/bin/env bash
printf 'explain/1\0text\0truncated\0end\0'
exit 3
STUB
  chmod +x "$layout/safe-core"
  "$layout/safe" explain | cmp - text.ref
  "$layout/safe" explain --json | cmp - json.ref
)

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

case_explain_fails_loudly_without_a_contract() {
  # Silently printing nothing would leave an agent with no contract and no
  # signal that it is missing one.
  # Run a copy from a directory with no ../docs and a HOME with no installed
  # contract, so every candidate in the resolution chain genuinely misses.
  local isolated="$TEST_ROOT/isolated/bin"
  mkdir -p "$isolated"
  cp "$SAFE" "$isolated/safe"
  safe_test_write_roots "$isolated" "$TEST_ROOT/isolated.roots" || return 1   # an installed-shaped directory has its record
  local status=0
  HOME="$TEST_ROOT/isolated" SAFE_CONFIG_DIR="$TEST_ROOT/isolated/.config/safe" \
    "$isolated/safe" explain >/dev/null 2>"$TEST_ROOT/err" || status=$?
  if (( status != 0 )) && grep -Fq 'agent contract not found' "$TEST_ROOT/err"; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (status $status)"
  fi
}

case_malformed_contract_is_refused() {
  # the contract is the one beside the dispatcher: an installed layout whose contract is truncated
  mkdir -p "$TEST_ROOT/badlayout"
  cp "$SAFE" "$TEST_ROOT/badlayout/safe"
  safe_test_write_roots "$TEST_ROOT/badlayout" "$TEST_ROOT/badlayout.roots" || return 1
  printf '{"schema_version": 1, "title": "trunc' > "$TEST_ROOT/badlayout/safe-agent-contract.json"
  local status=0
  "$TEST_ROOT/badlayout/safe" explain >/dev/null 2>"$TEST_ROOT/err2" || status=$?
  if (( status != 0 )) && grep -Fq 'not readable JSON' "$TEST_ROOT/err2"; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (status $status)"
  fi
}

# --- the contract must not lie about the code -------------------------------

case_exit_codes_match_the_dispatcher() {
  # A documented code that no refusal can emit, or a refusal code that is
  # undocumented, is worse than no table: agents branch on these.
  local documented emitted
  documented="$(jq -r '[.exit_codes[].code | tostring] | sort | join(" ")' < "$CONTRACT")"
  emitted="$(
    { grep -oE 'refuse (1[0-9]{2})' "$ROOT/bin/safe" || true; } |
      awk '{print $2}' | sort -u | tr '\n' ' '
  )"
  local code missing=""
  for code in $emitted; do
    [[ " $documented " == *" $code "* ]] || missing="${missing} ${code}"
  done
  if [[ -z "$missing" ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (emitted but undocumented:${missing})"
  fi
}

case_version_constant_matches_version_file() {
  # Two version sources drifted at the 1.2.0 cut: the VERSION file was
  # bumped and the SAFE_VERSION constant in bin/safe was not, so the
  # installed binary reported the old release.
  local file_v const_v
  file_v="$(tr -d '[:space:]' < "$ROOT/VERSION")"
  const_v="$(sed -n 's/^SAFE_VERSION="\(.*\)"$/\1/p' "$ROOT/bin/safe" | head -n 1)"
  if [[ -n "$file_v" && "$file_v" == "$const_v" ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (VERSION file '$file_v' vs bin/safe SAFE_VERSION '$const_v')"
  fi
}

case_release_check_reads_the_versions_as_written() {
  # scripts/release check is the first step of a release and no suite ran it: when the auditor's constant stopped reading an inherited variable (ticket 1682, B3) the check kept
  # looking for the old form and refused every release. It must accept the tree as it is: the three version sources in the form the programs write them.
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
  # a standalone executable and pins safe-core unconditionally. A third version
  # source is a third drift surface, so it is guarded like the first two.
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

case_gated_tools_match_the_installed_wrapper_set() {
  # docs claiming a tool is gated when install.sh writes no wrapper for it is
  # the drift that made agents trust a gate that was not there.
  local installed surface tool missing=""
  installed="$(sed -n 's/^GATE_TOOLS=(\(.*\))$/\1/p' "$ROOT/install.sh")"
  # Commas AND newlines collapse to spaces: the surfaces are separate records,
  # so a tool at the start of the second one is newline-preceded, not
  # space-preceded, and a naive match reports it missing.
  surface="$(jq -r '.gated_surfaces[].surface' < "$CONTRACT" | tr ',\n' '  ')"
  for tool in $installed; do
    [[ " $surface " == *" $tool "* ]] || missing="${missing} ${tool}"
  done
  if [[ -z "$missing" ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (wrapped but undocumented:${missing})"
  fi
}

case_gated_tool_lists_stay_in_sync() {
  # The install list is the deployable wrapper set. The dispatcher and safe-run
  # keep explicit copies so each executable can work without sourcing an
  # installer; drift would otherwise turn `safe run <tool>` into a bypass or a
  # surprising package fetch.
  local installed dispatcher runner native
  installed="$(sed -n 's/^GATE_TOOLS=(\(.*\))$/\1/p' "$ROOT/install.sh")"
  dispatcher="$(sed -n 's/^SAFE_GATE_TOOL_LIST=(\(.*\))$/\1/p' "$ROOT/bin/safe")"
  runner="$(sed -n 's/^SAFE_RUN_GATED_TOOLS=(\(.*\))$/\1/p' "$ROOT/bin/safe-run")"
  native="$(sed -n 's/^const GateTools = "\(.*\)"$/\1/p' "$ROOT/internal/runcli/dispatch.go")"
  if [[ -n "$installed" && "$installed" == "$dispatcher" && "$installed" == "$runner" && "$installed" == "$native" ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (install='$installed' dispatcher='$dispatcher' safe-run='$runner' native='$native')"
  fi
}

function_block() {
  local name="$1"
  awk -v start="${name}() {" '
    $0 == start { in_block=1; print; next }
    in_block && /^[A-Za-z_][A-Za-z0-9_]*\(\) \{$/ { exit }
    in_block { print }
  ' "$ROOT/lib/gate-lib.sh"
}

case_npm_classifier_snapshot_routes_every_alias() {
  # shellcheck source=/dev/null
  source "$ROOT/lib/gate-lib.sh"
  local kind key target expected actual bad=""
  while IFS=$'\t' read -r kind key target; do
    if [[ "$kind" == "command" ]]; then
      target="$key"
    else
      target="$(safe_gate_npm_deref_alias "$target")" || {
        bad="${bad} ${key}(broken-alias)"
        continue
      }
    fi
    expected="$(safe_gate_npm_target_class "$target")" || expected=""
    actual="$(safe_gate_npm_subcommand_class "$key")" || actual=""
    [[ "$actual" == "$expected" ]] || bad="${bad} ${key}=${actual:-passthrough}/${expected:-passthrough}"
  done < <(safe_gate_npm_dispatch_snapshot)

  if [[ -z "$bad" ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (classifier drift:${bad})"
  fi
}

case_npm_literal_sites_consult_the_classifier() {
  local audit_op lockdiff npm_like
  audit_op="$(function_block safe_gate_audit_op)"
  lockdiff="$(function_block safe_gate_npm_lockdiff_subcommand)"
  npm_like="$(function_block safe_gate_npm_like)"

  if [[ "$audit_op" == *safe_gate_npm_subcommand_class* &&
        "$lockdiff" == *safe_gate_npm_subcommand_class* &&
        "$npm_like" == *'npm_class="$(safe_gate_npm_subcommand_class'* &&
        "$npm_like" == *'case "${npm_class}" in'* &&
        "$npm_like" != *'npm:exec|npm:x'* ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (a former npm literal route bypasses the classifier)"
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

case_operator_terminal_helpers_match_between_gates() {
  # bin/safe loads lib/gate-lib.sh lazily, so it carries its own copy of the
  # operator-terminal predicate and prompt writer. Both copies must stay
  # byte-identical or the two install gates disagree on who the operator is.
  local fn lib_def safe_def
  for fn in safe_gate_operator_terminal safe_gate_tty_printf safe_gate_mirror_stderr; do
    lib_def="$(sed -n "/^${fn}() {$/,/^}$/p" "$ROOT/lib/gate-lib.sh")"
    safe_def="$(sed -n "/^${fn}() {$/,/^}$/p" "$ROOT/bin/safe")"
    if [[ -z "$lib_def" || "$lib_def" != "$safe_def" ]]; then
      fail "$FUNCNAME ($fn differs between lib/gate-lib.sh and bin/safe)"
      return
    fi
  done
  for fn in safe_gate_operator_terminal safe_gate_tty_printf safe_gate_mirror_stderr; do
    lib_def="$(sed -n "/^${fn}() {$/,/^}$/p" "$ROOT/lib/gate-lib.sh")"
    safe_def="$(sed -n "/^${fn}() {$/,/^}$/p" "$ROOT/bin/safe-run")"
    if [[ -z "$lib_def" || "$lib_def" != "$safe_def" ]]; then
      fail "$FUNCNAME ($fn differs between lib/gate-lib.sh and bin/safe-run)"
      return
    fi
  done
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
  shell_markers="$(sed -n '/^safe_gate_operator_terminal() {$/,/^}$/p' "$ROOT/lib/gate-lib.sh" | grep -o '[A-Z_]*:-}' | sed 's/:-}//' | tr '\n' ' ')"
  core_markers="$(sed -n '/^var operatorMarkers = /p' "$ROOT/cmd/safe-core/one_shot.go" | grep -o '"[A-Z_]*"' | tr -d '"' | tr '\n' ' ')"
  if [[ -z "$shell_markers" || "$shell_markers" != "$core_markers" ]]; then
    fail "$FUNCNAME (the shells' agent markers [${shell_markers}] and the core's [${core_markers}] differ)"
    return
  fi
  pass "$FUNCNAME"
}

case_roots_reader_is_identical_in_the_three_programs() {
  # The roots record is read by one function text in safe, safe-run and safe-audit (ticket 1682, B2): a copy that drifts is a program that reads another file.
  local fn def_safe def_run def_audit
  for fn in safe_roots_refuse safe_roots_derive safe_roots_load; do
    def_safe="$(sed -n "/^${fn}() {/,/^}$/p" "$ROOT/bin/safe")"
    def_run="$(sed -n "/^${fn}() {/,/^}$/p" "$ROOT/bin/safe-run")"
    def_audit="$(sed -n "/^${fn}() {/,/^}$/p" "$ROOT/bin/safe-audit")"
    if [[ -z "$def_safe" || "$def_safe" != "$def_run" || "$def_safe" != "$def_audit" ]]; then
      fail "$FUNCNAME ($fn differs between bin/safe, bin/safe-run and bin/safe-audit)"
      return
    fi
  done
  def_safe="$(grep -n '^SAFE_ROOT_KEYS=' "$ROOT/bin/safe" | cut -d: -f2-)"
  if [[ -n "$def_safe" && "$def_safe" == "$(grep '^SAFE_ROOT_KEYS=' "$ROOT/bin/safe-run")" && "$def_safe" == "$(grep '^SAFE_ROOT_KEYS=' "$ROOT/bin/safe-audit")" ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (SAFE_ROOT_KEYS differs)"
  fi
}

case_socket_cache_resolver_is_identical_in_safe_and_safe_audit() {
  # ONE reader of install.socket.cache_dir (ticket 1682, B2): the auditor and the dispatcher's report must not be able to disagree on the directory.
  local def_safe def_audit
  def_safe="$(sed -n '/^safe_socket_cache_resolve() {/,/^}$/p' "$ROOT/bin/safe")"
  def_audit="$(sed -n '/^safe_socket_cache_resolve() {/,/^}$/p' "$ROOT/bin/safe-audit")"
  if [[ -n "$def_safe" && "$def_safe" == "$def_audit" ]]; then pass "$FUNCNAME"; else fail "$FUNCNAME (safe_socket_cache_resolve differs between bin/safe and bin/safe-audit)"; fi
}
case_cooldown_reader_is_identical_in_safe_audit_and_gate_lib() {
  # ONE reading of install.cooldown_days (ticket 1681): the auditor and the project lane must not be able to disagree on the window, or on what is a configuration error.
  local def_audit def_lib
  def_audit="$(sed -n '/^safe_cooldown_policy_read() {/,/^}$/p' "$ROOT/bin/safe-audit")"
  def_lib="$(sed -n '/^safe_cooldown_policy_read() {/,/^}$/p' "$ROOT/lib/gate-lib.sh")"
  if [[ -n "$def_audit" && "$def_audit" == "$def_lib" ]]; then pass "$FUNCNAME"; else fail "$FUNCNAME (safe_cooldown_policy_read differs between bin/safe-audit and lib/gate-lib.sh)"; fi
}
case_node_options_filter_is_identical_in_safe_audit_and_gate_lib() {
  # ONE allow-list and ONE filter for NODE_OPTIONS (ticket 2906): the gate library and the auditor must not drift apart.
  local fn def_audit def_lib bad=""
  for fn in safe_node_options_token_admitted safe_node_options_filter_value safe_node_options_prepare_step_env; do
    def_audit="$(sed -n "/^${fn}() {/,/^}$/p" "$ROOT/bin/safe-audit")"
    def_lib="$(sed -n "/^${fn}() {/,/^}$/p" "$ROOT/lib/gate-lib.sh")"
    if [[ -z "$def_audit" || "$def_audit" != "$def_lib" ]]; then
      bad+="${bad:+, }${fn}"
    fi
  done
  if [[ -z "$bad" ]]; then pass "$FUNCNAME"; else fail "$FUNCNAME (differs between bin/safe-audit and lib/gate-lib.sh: $bad)"; fi
}
case_release_signer_filters_match() {
  local dispatcher runner
  dispatcher=$(sed -n '/^RELEASE_SIGNERS_JQ=/,/^$/p' "$ROOT/bin/safe" | tail -n +2)
  runner=$(sed -n '/^FOLLOW_SIGNERS_JQ=/,/^$/p' "$ROOT/bin/safe-run" | tail -n +2)
  if [[ -n $dispatcher && $dispatcher == "$runner" ]]; then pass "$FUNCNAME"
  else fail "$FUNCNAME (signer filters differ between dispatcher and runner)"; fi
}

case_gpg_primary_parsers_match() {
  local dispatcher runner
  dispatcher=$(sed -n '/^safe_gpg_primary() {$/,/^}$/p' "$ROOT/bin/safe")
  runner=$(sed -n '/^safe_gpg_primary() {$/,/^}$/p' "$ROOT/bin/safe-run")
  if [[ -n $dispatcher && $dispatcher == "$runner" ]]; then pass "$FUNCNAME"
  else fail "$FUNCNAME (GPG primary parser differs between dispatcher and runner)"; fi
}

case_environment_entry_is_identical_in_the_three_programs() {
  # The environment entry (ticket 1682, B3) is one text in safe, safe-run and safe-audit, from its marker to its end marker: a copy that drifts is a program that keeps another environment.
  local a b c
  a="$(sed -n '/^# --- The environment entry (ticket 1682, B3)/,/^# --- end of the environment entry ---$/p' "$ROOT/bin/safe")"
  b="$(sed -n '/^# --- The environment entry (ticket 1682, B3)/,/^# --- end of the environment entry ---$/p' "$ROOT/bin/safe-run")"
  c="$(sed -n '/^# --- The environment entry (ticket 1682, B3)/,/^# --- end of the environment entry ---$/p' "$ROOT/bin/safe-audit")"
  if [[ -n "$a" && "$a" == "$b" && "$a" == "$c" ]]; then pass "$FUNCNAME"; else fail "$FUNCNAME (the entry differs between bin/safe, bin/safe-run and bin/safe-audit)"; fi
}

case_deadline_floors_equal_the_defaults_the_gate_computes() {
  # The floor of a deadline name is the value safe uses when it is not set (ticket 1682, B3): the table of the entry and the values the library computes are one number.
  local table leash socket fresh
  table="$(bash -c 'eval "$(sed -n "/^safe_deadline_default() {/,/^}/p" "$1")"; for n in SAFE_AUDIT_SOCKET_TIMEOUT SAFE_AUDIT_SOCKET_FRESH_SCAN_TIMEOUT SAFE_INSTALL_TIMEOUT_SECONDS; do printf "%s=%s " "$n" "$(safe_deadline_default "$n")"; done' _ "$ROOT/bin/safe")"
  leash="$(bash -c 'cd "$1"; . tests/lib/gate-lib-under-test.sh; SAFE_ROOT_RUN_CONFIG=/nonexistent; printf "%s %s %s" "$SAFE_GATE_SOCKET_BUDGET_DEFAULT" "$SAFE_GATE_SOCKET_FRESH_SCAN_BUDGET_DEFAULT" "$(safe_gate_audit_leash_seconds)"' _ "$ROOT" 2>/dev/null)"
  read -r socket fresh leash <<<"$leash"
  if [[ "$table" == "SAFE_AUDIT_SOCKET_TIMEOUT=$socket SAFE_AUDIT_SOCKET_FRESH_SCAN_TIMEOUT=$fresh SAFE_INSTALL_TIMEOUT_SECONDS=$leash " ]]; then pass "$FUNCNAME"
  else fail "$FUNCNAME (table: $table; library: socket=$socket fresh=$fresh leash=$leash)"; fi
}

case_roots_layout_is_identical_in_installer_and_uninstaller() {
  # The installer and the uninstaller choose the roots by the same rules (ticket 1682, B2): one block of text, two copies.
  local a b
  a="$(sed -n '/^# BEGIN roots-layout/,/^# END roots-layout/p' "$ROOT/install.sh")"
  b="$(sed -n '/^# BEGIN roots-layout/,/^# END roots-layout/p' "$ROOT/uninstall.sh")"
  if [[ -n "$a" && "$a" == "$b" ]]; then pass "$FUNCNAME"; else fail "$FUNCNAME (the roots-layout block differs between install.sh and uninstall.sh)"; fi
}

case_script_dir_is_identical_in_installer_and_uninstaller() {
  # One way to find the directory of the script, for a call through a link too (tickets 2940, 2950): one block of text, two copies.
  local a b
  a="$(sed -n '/^# BEGIN script-dir/,/^# END script-dir/p' "$ROOT/install.sh")"
  b="$(sed -n '/^# BEGIN script-dir/,/^# END script-dir/p' "$ROOT/uninstall.sh")"
  if [[ -n "$a" && "$a" == "$b" ]]; then pass "$FUNCNAME"; else fail "$FUNCNAME (the script-dir block differs between install.sh and uninstall.sh)"; fi
}

# The npm option snapshot (the front door's tables) is internally consistent, and the reading built on it
# behaves as nopt does on the facts the front door exists for. The live oracle (tests/live/npm_option_oracle.sh)
# compares the snapshot and the reading with the npm the gate delegates to; this is the hermetic half.
case_npm_option_snapshot_is_consistent_and_reads_like_nopt() {
  # shellcheck source=/dev/null
  source "$ROOT/lib/gate-lib.sh"
  local pair key letters tok bad="" prev="" short exp ok
  local LC_ALL=C
  # names sorted and unique, letters from the known set
  for pair in "${SAFE_GATE_NPM_OPTIONS[@]}"; do
    key="${pair%%=*}"; letters="${pair#*=}"
    [[ "${letters}" =~ ^(-|[ABSNTY]+(:[A-Za-z0-9_.,-]*)?)$ ]] || bad="${bad} ${key}(letters:${letters})"
    [[ -z "${prev}" || "${prev}" < "${key}" ]] || bad="${bad} ${key}(order)"
    prev="${key}"
  done
  # every option a shorthand expands to is a known option (or a negation of one)
  safe_gate_nopt_load
  for pair in "${SAFE_GATE_NPM_SHORTHANDS[@]}"; do
    short="${pair%%=*}"; exp="${pair#*=}"
    for tok in ${exp}; do
      [[ "${tok}" == --* ]] || continue
      key="${tok#--}"; key="${key#no-}"
      [[ -n "${SAFE_GATE_NOPT_FLAGS[${key}]+set}" ]] || bad="${bad} ${short}->${tok}(unknown option)"
    done
  done
  # nopt's facts: (arguments => the values it leaves loose; its positional arguments; global mode)
  check() { # <expected loose count> <expected remain, space-joined> <expected global> <args...>
    local want_loose="$1" want_remain="$2" want_global="$3"; shift 3
    safe_gate_nopt_parse "$@"
    [[ "${#SAFE_GATE_NOPT_LOOSE[@]}" == "${want_loose}" && "${SAFE_GATE_NOPT_REMAIN[*]-}" == "${want_remain}" && "${SAFE_GATE_NOPT_GLOBAL}" == "${want_global}" ]] \
      || bad="${bad} [$*]=>loose:${#SAFE_GATE_NOPT_LOOSE[@]},remain:${SAFE_GATE_NOPT_REMAIN[*]-},global:${SAFE_GATE_NOPT_GLOBAL}"
  }
  check 1 'install evil' 0 --json=install evil            # Boolean: the value stays an argument
  check 1 'install evil' 0 install --json=evil
  check 0 'install evil' 0 --json=true install evil       # true/false are consumed
  check 0 'install evil' 0 --json=false install evil
  check 0 'install evil' 0 --registry=https://r/ install evil   # a url-typed option consumes it
  check 0 'install evil' 1 -g install evil
  check 1 'install evil' 1 -g=install evil                # a shorthand is the Boolean it expands to
  check 1 'x install evil' 1 -gf=x install evil           # a cluster, the value left over
  check 1 'evil install' 0 --no-json=evil install         # --no- makes any option Boolean
  check 1 'install evil' 0 install --jso=evil             # an abbreviated name
  check 1 'install evil' 1 --tag=-g install evil          # a String option re-reads a value that looks like a flag (here: -g)
  check 0 'install evil' 0 --location=global install evil   # the location never decides the gate's global mode (npm 8.1.0 does not act on it) ...
  safe_gate_nopt_parse --location=global install evil
  [[ "${SAFE_GATE_NOPT_LOCGLOBAL}" == 1 ]] || bad="${bad} (--location=global is not seen as a global location)"   # ... it is seen, and the gate refuses it
  check 0 'install evil' 0 --frobnicate=x install evil    # an unknown name consumes it
  check 0 'install --json=evil' 0 install -- --json=evil  # after the terminator nothing is an option
  # the version-dependent names: each is a known option (or shorthand), has at least two distinct readings, and every
  # reading is `@` (a version that does not define it) or the same letters the union holds; the oldest reference is 8.1.0
  local r n
  for pair in "${SAFE_GATE_NPM_VARIANT_OPTIONS[@]}"; do
    key="${pair%%=*}"
    [[ -n "${SAFE_GATE_NOPT_FLAGS[${key}]+set}" ]] || bad="${bad} ${key}(variant of no known option)"
    IFS=';' read -r -a rs <<<"${pair#*=}"
    (( ${#rs[@]} >= 2 )) || bad="${bad} ${key}(variant with one reading)"
    for r in "${rs[@]}"; do
      [[ "${r}" == @ || "${r}" =~ ^(-|[ABSNTY]+)(:[A-Za-z0-9_.,-]*)?$ ]] || bad="${bad} ${key}(reading ${r})"
    done
  done
  for pair in "${SAFE_GATE_NPM_VARIANT_SHORTHANDS[@]}"; do
    key="${pair%%=*}"
    [[ -n "${SAFE_GATE_NOPT_SHORT[${key}]+set}" ]] || bad="${bad} ${key}(variant of no known shorthand)"
  done
  [[ " ${SAFE_GATE_NPM_REFERENCE_VERSIONS} " == *" 8.1.0 "* ]] || bad="${bad} (the reference versions do not include 8.1.0)"
  n=0; for pair in "${SAFE_GATE_NPM_VARIANT_OPTIONS[@]}"; do n=$((n + 1)); done
  (( n >= 40 )) || bad="${bad} (only ${n} version-dependent options)"
  # a version-dependent option is read every way: the five lines of the review each refuse or audit the package
  safe_gate_npm_variant_check install --allow-git evilpkg >/dev/null 2>&1 && bad="${bad} (--allow-git evilpkg went through)"
  safe_gate_npm_variant_check install --allow-git=none evilpkg >/dev/null 2>&1 || bad="${bad} (--allow-git=none refused)"
  if [[ -z "${bad}" ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (${bad# })"
  fi
}

# The project lane's refusals are terminal and its one question has one place (ticket 1686): tests/contract/lane_lint.py reads shell
# COMMANDS and where they sit (quoted text blanked, continuations joined, the function tracked), not substrings of a line.
case_lane_structure_lint_is_clean() {
  local found
  if found="$(python3 -I "${ROOT}/tests/contract/lane_lint.py" "${ROOT}/lib/gate-lib.sh" "${ROOT}/docs/configuration.md")"; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (${found//$'\n'/; })"
  fi
}

# The mutations that slipped through the lints of earlier rounds are kept as fixtures the lint must reject: a diagnostic that contains
# the word `return`, a second question whose wording is on the next shell line, the hand-over status raised inside the runner or by a
# call of its helper, a second call of the question outside conclude, a plain removed return, a `return` that sits in a subshell
# while its owner goes on, a refusal in a pipeline, and a refusal that passes a kind outside the closed list. Also the state a
# confirmation rests on (the mark, the phase, the start-up-input flag) written anywhere but by its owner, a question asked through
# the outcome handler from a function that may not ask, a prompt called outside its loop, and a reserved status as a literal.
case_lane_structure_lint_rejects_the_known_mutations() {
  local dir="${TEST_ROOT}/lane-lint" bad="" name
  mkdir -p "${dir}"
  python3 -I - "${ROOT}/lib/gate-lib.sh" "${dir}" <<'PY' || { fail "$FUNCNAME (the fixtures could not be written)"; return; }
import re, sys
src = open(sys.argv[1], encoding="utf-8").read()
out = sys.argv[2]
def write(name, text):
    assert text != src, name
    open(f"{out}/{name}.sh", "w", encoding="utf-8").write(text)
def find(pattern):
    m = re.search(pattern, src)
    assert m, pattern
    return m
m = find(r'(safe_gate_project_lane_refuse 100 "\$\{verb\}" "admission returned no usable document[^\n]*\n)\s*return \$\?\n')
write("diagnostic-with-the-word-return", src[:m.start()] + m.group(1) + src[m.end():])
m = find(r'(safe_gate_project_lane_cleanup\(\) \{\n)')
write("second-question-on-the-next-line", src[:m.end()] + '  safe_gate_confirm_infra x "a" "b" \\\n    "run this command on the one-shot route? [y/N] "\n' + src[m.end():])
m = find(r'(safe_gate_project_lane_run\(\) \{\n)')
write("hand-over-in-the-runner", src[:m.end()] + "  SAFE_GATE_LANE_PASS=1\n" + src[m.end():])
c = find(r'(safe_gate_project_lane_cleanup\(\) \{\n)')
write("hand-over-helper-called-outside-its-owners", src[:c.end()] + "  safe_gate_project_lane_hand_over_silent\n  return $?\n" + src[c.end():])
write("question-outside-conclude", src[:m.end()] + "  safe_gate_project_lane_one_shot_question a b\n" + src[m.end():])
m = find(r'(safe_gate_project_lane_refuse 100 "\$\{verb\}" "the project directory cannot be read"[^\n]*\n)\s*return \$\?\n')
write("plain-return-removed", src[:m.start()] + m.group(1) + src[m.end():])
write("return-in-a-subshell", src[:m.start()] + "    ( " + m.group(1).lstrip() .rstrip("\n") + "; return $? )\n" + src[m.end():])
write("refusal-in-a-pipeline", src[:m.start()] + m.group(1).rstrip("\n").replace("safe_gate_project_lane_refuse 100", "safe_gate_project_lane_refuse 100", 1) + " | cat\n    return $?\n" + src[m.end():])
m = find(r'(safe_gate_project_lane_unsupported_kind command_form "\$\{verb\}" "an option before the verb")')
write("a-kind-outside-the-closed-list", src[:m.start()] + m.group(1).replace("command_form", "startup_input") + src[m.end():])
# the state a confirmation rests on, its askers and the reserved statuses (R6, R7, R8)
n = find(r'(safe_gate_project_lane_private_names\(\) \{\n)')
def inside(name, line):
    write(name, src[:n.end()] + line + src[n.end():])
inside("mark-raised-outside-its-owner", "  SAFE_GATE_LANE_REFUSAL_MARK=1\n")
inside("mark-from-a-variable", "  SAFE_GATE_LANE_REFUSAL_MARK=${one}\n")
inside("mark-by-arithmetic", "  (( SAFE_GATE_LANE_REFUSAL_MARK = 1 ))\n")
inside("start-up-flag-cleared", "  SAFE_GATE_LANE_CONFIG_NEVER=0\n")
inside("start-up-flag-unset", "  unset SAFE_GATE_LANE_CONFIG_NEVER\n")
inside("phase-declared-local", "  local SAFE_GATE_LANE_PHASE=routing\n")
inside("question-through-the-outcome-handler", '  safe_gate_project_lane_query "declined" safe_gate_confirm_infra "this command" "a" "b" "run it? [y/N] " && return 253\n')
inside("reserved-status-as-a-literal", "  exit 252\n")
j = find(r'(  SAFE_GATE_LANE_PHASE=judging\n)')
write("phase-set-back-to-routing", src[:j.end()] + "  SAFE_GATE_LANE_PHASE=routing\n" + src[j.end():])
k = find(r'(safe_gate_project_lane_conclude\(\) \{\n)')
write("mark-raised-where-the-question-is-asked", src[:k.end()] + "  SAFE_GATE_LANE_REFUSAL_MARK=1\n" + src[k.end():])
r = find(r'(safe_gate_project_lane_run\(\) \{\n)')
write("prompt-called-outside-its-loop", src[:r.end()] + "  safe_gate_project_lane_prompt_gap || return $?\n" + src[r.end():])
c9 = re.search(r"(safe_gate_project_lane_cleanup\(\) \{\n)", src)
write("pin-question-asked-outside-the-route", src[:c9.end()] + "  safe_gate_project_lane_pin_ask_npm \"$@\" || return 1\n" + src[c9.end():])
write("pin-data-question-asked-outside-the-route", src[:c9.end()] + "  safe_gate_project_lane_pin_here || return 1\n" + src[c9.end():])
write("pin-route-called-outside-the-runner", src[:c9.end()] + "  safe_gate_project_lane_pin_route x && return 1\n" + src[c9.end():])
write("the-store-named-outside-the-two-questions", src[:c9.end()] + "  \"${SAFE_DIR}/safe-core\" one-shot-store check --home \"${HOME}\" || return 1\n" + src[c9.end():])
r9 = re.search(r"  if \(\( ! plain_global \)\) && safe_gate_project_lane_pin_route \"\$\{verb\}\" \"\$@\"; then\n", src)
assert r9, "the route call"
write("pin-route-read-twice", src[:r9.start()] + '  if (( ! plain_global )) && safe_gate_project_lane_pin_route "${verb}" "$@"; then :; fi\n' + src[r9.start():])
write("pin-route-never-read", src[:r9.start()] + '  if false; then\n' + src[r9.end():])
blk = re.search(r"  if \(\( ! plain_global \)\) && safe_gate_project_lane_pin_route \"\$\{verb\}\" \"\$@\"; then\n[^\n]*\n[^\n]*\n  fi\n", src)
assert blk, "the route block"
tail = src.replace(blk.group(0), "", 1)
anchor = tail.index("  if (( plain_global )); then\n    safe_gate_project_lane_hand_over_silent")
write("pin-route-moved-below-the-spelled-global-guards", tail[:anchor] + blk.group(0) + tail[anchor:])
write("a-refusal-before-the-pin-lookup", src[:blk.start()] + '  safe_gate_project_lane_unsupported_kind command_form "${verb}" "x"\n  return $?\n' + src[blk.start():])
a = re.search(r"  safe_gate_project_lane_pin_npm_line prefix \"\$\{scratch\}\" \"\$@\" \|\| return 1\n", src)
assert a, "the prefix question"
write("prefix-question-asked-twice-in-its-owner", src[:a.end()] + a.group(0) + src[a.end():])
b = re.search(r"  safe_gate_project_lane_pin_npm_line root \"\$\{scratch\}\" \"\$@\" \|\| return 1\n", src)
assert b, "the root question"
write("root-question-never-asked", src[:b.start()] + src[b.end():])
write("a-question-asked-outside-its-owner", src[:c9.end()] + '  safe_gate_project_lane_pin_npm_line root "$@" || return 1\n' + src[c9.end():])
# the reviewer's two mutations (round two): two prefix questions on ONE logical line; a refusal of the lint's whole set before the lookup
write("two-prefix-questions-on-one-line", src[:a.start()] + '  safe_gate_project_lane_pin_npm_line prefix "${scratch}" "$@" || return 1; safe_gate_project_lane_pin_npm_line prefix "${scratch}" "$@" || return 1\n' + src[a.end():])
write("pin-lookup-called-outside-the-bounded-route", src[:c9.end()] + '  safe_gate_project_lane_pin_lookup x || return 1\n' + src[c9.end():])
write("pin-bounded-called-outside-the-route", src[:c9.end()] + '  safe_gate_project_lane_pin_bounded x || return 1\n' + src[c9.end():])
# R11 (ticket 1638): the lane runs no lifecycle script
fz = find(r'(safe_gate_project_lane_cleanup\(\) \{\n)')
# each fixture breaks ONE rule: a script word inside an owner of npm that carries the flag; npm started outside the owners with the flag
# and no script word; the flag missing inside an owner; the binder given another command
fo = find(r'(safe_gate_project_lane_frozen_check\(\) \{\n)')
# (the report function is where a helpful rebuild would be written: it is held like every other function of the lane, and the words
# that run scripts live in its text function only)
sr = find(r'(  local -a args=\(project-scripts --lock "\$\{lockfile\}" --limit 100000\)\n)')
write("a-rebuild-in-the-lane", src[:sr.end()] + '  node-gyp rebuild >/dev/null 2>&1\n' + src[sr.end():])
write("a-bare-npm-in-the-lane", src[:sr.end()] + '  npm ci --ignore-scripts >/dev/null 2>&1\n' + src[sr.end():])
write("an-npm-run-started-by-an-owner", src[:fo.end()] + '  safe_gate_lane_npm_in "${frozen}" run prepare --ignore-scripts || return 1\n' + src[fo.end():])
# ticket 2601: npm pack has one owner, which starts nothing else, with the flag
write("a-pack-started-by-another-owner", src[:fo.end()] + '  safe_gate_lane_npm_in "${frozen}" pack "${spec}" --ignore-scripts || return 1\n' + src[fo.end():])
bn = find(r'  safe_gate_lane_npm_in "\$\{proj\}" pack "\$\{spec\}" --ignore-scripts ')
write("the-bundle-reading-starts-something-else", src[:bn.start()] + '  safe_gate_lane_npm_in "${proj}" ci "${spec}" --ignore-scripts ' + src[bn.end():])
write("the-bundle-reading-without-ignore-scripts", src[:bn.start()] + '  safe_gate_lane_npm_in "${proj}" pack "${spec}" ' + src[bn.end():])
fc = find(r'  frozen_args=\(ci --ignore-scripts ')
write("a-frozen-command-that-is-not-ci", src[:fc.start()] + '  frozen_args=(install --ignore-scripts ' + src[fc.end():])
tx = find(r"(safe_gate_project_lane_scripts_lines\(\) \{\n)  jq -rs '\n")
write("the-report-text-names-the-shell", src[:tx.end(1)] + '  safe_gate_lane_clean x\n' + src[tx.end(1):])
te = find(r"( +else empty end\)'\n)\}\n")
write("the-report-text-does-not-slurp", src[:tx.start()] + src[tx.start():tx.end(0)].replace("jq -rs", "jq -r") + src[tx.end(0):])
write("a-second-jq-in-the-report-text", src[:tx.end(0)] + '    def note: "a second jq";\n' + src[tx.end(0):])
write("a-command-after-the-report-text", src[:te.end(1)] + '  true\n' + src[te.end(1):])
write("an-npm-started-outside-the-lane-owners", src[:fz.end()] + '  "${SAFE_GATE_LANE_ENV[@]}" "${SAFE_GATE_LANE_NPM[@]}" --ignore-scripts ci || return 1\n' + src[fz.end():])
write("an-npm-without-the-flag-in-an-owner", src[:fo.end()] + '  safe_gate_lane_npm_in "${frozen}" ci || return 1\n' + src[fo.end():])
write("scripts-enabled-by-an-option", src[:fo.end()] + '  safe_gate_lane_npm_in "${frozen}" ci --ignore-scripts --dangerously-allow-all-scripts || return 1\n' + src[fo.end():])
fr = find(r'  frozen_args=\(ci --ignore-scripts ')
write("frozen-install-without-ignore-scripts", src[:fr.start()] + '  frozen_args=(ci ' + src[fr.end():])
pj = find(r'    safe_gate_lane_npm_in "\$\{proj\}" --package-lock-only --ignore-scripts ')
write("projection-without-ignore-scripts", src[:pj.start()] + '    safe_gate_lane_npm_in "${proj}" --package-lock-only ' + src[pj.end():])
bd = find(r'"\$\{SAFE_GATE_LANE_NPM\[@\]\}" "\$\{frozen_args\[@\]\}"\)')
write("binder-given-something-else", src[:bd.start()] + '"${SAFE_GATE_LANE_NPM[@]}" "${proj_args[@]}")' + src[bd.end():])
staged = find(r' config-stage "\$\{config_input\}"')
write("binder-skips-staging-config", src[:staged.start()] + ' npm-run "${config_input}"' + src[staged.end():])
pipe = find(r'( --env-fd 3) "\$\{bind_selection\[@\]\}"')
write("binder-without-environment-pipe", src[:pipe.start(1)] + src[pipe.end(1):])
# R12 (ticket 1639): the scan after the lane is a report: it returns 0 and never exits, it is called once from the one path every end goes
# through, as `|| true`, after the lock is released and before the report and the scratch; the facts it rests on have owners
sc = find(r'(safe_gate_project_lane_scan_report\(\) \{\n)')
write("the-scan-exits", src[:sc.end()] + '  exit 3\n' + src[sc.end():])
write("the-scan-returns-a-status", src[:sc.end()] + '  [[ -n "${SAFE_GATE_LANE_SCRATCH:-}" ]] || return 1\n' + src[sc.end():])
sh = find(r'    safe_gate_project_lane_scan_report \|\| true\n')
write("the-scan-status-is-not-swallowed", src[:sh.start()] + '    safe_gate_project_lane_scan_report\n' + src[sh.end():])
write("the-scan-is-called-outside-the-finishing-path", src[:fz.end()] + '  safe_gate_project_lane_scan_report || true\n' + src[fz.end():])
fl = find(r'(safe_gate_project_lane_finish\(\) \{\n  local [^\n]*\n  SAFE_GATE_LANE_FINISHING=1\n[^\n]*\n[^\n]*\n)  safe_gate_project_lane_unlock\n')
write("the-scan-before-the-lock-is-released", src[:fl.end(1)] + '  safe_gate_project_lane_scan_report || true\n' + src[fl.end(1):])
pf = find(r'SAFE_GATE_LANE_FACT_PUBLISHED=tree; fi\n')
write("the-published-fact-written-outside-its-owner", src[:fz.end()] + '  SAFE_GATE_LANE_FACT_PUBLISHED=tree\n' + src[fz.end():])
write("the-finishing-path-started-outside-its-callers", src[:fz.end()] + '  safe_gate_project_lane_finish 0 normal\n' + src[fz.end():])
fs = find(r'  SAFE_GATE_LANE_FINISHING=1\n')
write("the-finishing-flag-raised-outside-its-owner", src[:fz.end()] + '  SAFE_GATE_LANE_FINISHING=1\n' + src[fz.end():])
# R13 (ticket 1639): the report document has one writer, started once, called once from the finishing path, and the gate never names the reports directory
wr = find(r'(safe_gate_project_lane_report_write\(\) \{\n)')
write("the-report-writer-returns-a-status", src[:wr.end()] + '  [[ -n "${SAFE_GATE_LANE_SCRATCH:-}" ]] || return 1\n' + src[wr.end():])
write("the-report-is-written-outside-the-finishing-path", src[:fz.end()] + '  safe_gate_project_lane_report_write 0 || true\n' + src[fz.end():])
rw = find(r'    safe_gate_project_lane_report_write "\$\{public\}" "\$\{bound\}" \|\| true\n')
write("the-report-status-is-not-swallowed", src[:rw.start()] + '    safe_gate_project_lane_report_write "${public}" "${bound}"\n' + src[rw.end():])
write("the-report-core-command-outside-its-writer", src[:fz.end()] + '  "${SAFE_GATE_LANE_CORE}" project-report write\n' + src[fz.end():])
write("a-reader-of-the-reports-in-the-gate", src[:fz.end()] + '  cat -- "${SAFE_DATA_DIR}/project-lane/reports/x" 2>/dev/null\n' + src[fz.end():])
write("a-listing-of-the-reports-in-the-runner", src[:fo.end()] + '  ls -- "${lane_dir}/reports"\n' + src[fo.end():])
write("the-runner-makes-the-reports-directory", src[:fo.end()] + '  safe_gate_lane_private_dir "${lane_dir}/reports" || return 1\n' + src[fo.end():])
sd = find(r'(safe_gate_project_lane_scan_digest\(\) \{\n)')
write("a-reader-of-the-reports-in-the-shared-scan-helper", src[:sd.end()] + '  ls -- "${SAFE_DATA_DIR}/project-lane/reports" >/dev/null 2>&1\n' + src[sd.end():])
# R14 (ticket 1671): the advisory reading's cache is the reader's alone
write("the-advisory-cache-directory-named-in-the-runner", src[:fo.end()] + '  ls -- "${state_dir}/advisory-records" >/dev/null 2>&1\n' + src[fo.end():])
write("the-advisory-cache-command-started-in-a-shared-helper", src[:sd.end()] + '  "${SAFE_CORE}" project-advisory-get --state-dir "${SAFE_DATA_DIR}" </dev/null\n' + src[sd.end():])
write("a-copy-of-the-reports-in-the-shared-scan-helper", src[:sd.end()] + '  cp -r -- "${SAFE_DATA_DIR}/project-lane/reports" "${TMPDIR}" 2>/dev/null\n' + src[sd.end():])
sg = find(r'(safe_gate_scan_project\(\) \{\n)')
write("a-second-scan-call-in-the-shared-project-scan-helper", src[:sg.end()] + '  safe_gate_project_lane_scan_report || true\n' + src[sg.end():])
write("a-writer-call-in-the-shared-project-scan-helper", src[:sg.end()] + '  safe_gate_project_lane_report_write 0 || true\n' + src[sg.end():])
write("the-finishing-path-started-from-the-shared-project-scan-helper", src[:sg.end()] + '  safe_gate_project_lane_finish 0 normal\n' + src[sg.end():])
fu = find(r'(safe_gate_project_lane_finish\(\) \{\n  local [^\n]*\n  SAFE_GATE_LANE_FINISHING=1\n)')
write("the-finishing-path-returns-before-the-document", src[:fu.end(1)] + '  [[ "${rc}" == 0 ]] && return 0\n' + src[fu.end(1):])
fc = find(r'  safe_gate_project_lane_finish "\$\{rc\}" normal\n')
write("the-finishing-path-started-twice-by-the-entry", src[:fc.end()] + '  safe_gate_project_lane_finish "${rc}" normal\n' + src[fc.end():])
write("the-settled-flag-raised-outside-its-owner", src[:fz.end()] + '  SAFE_GATE_LANE_SETTLED=1\n' + src[fz.end():])
write("the-scan-process-set-outside-its-owners", src[:fz.end()] + '  SAFE_GATE_LANE_SCAN_PID=1\n' + src[fz.end():])
write("a-second-invocation-inside-the-writer", src[:wr.end()] + '  "${core}" "${args[@]}" >/dev/null 2>&1\n' + src[wr.end():])
write("a-second-writer-function-names-the-core-command", src[:sd.end()] + '  printf "%s" project-report\n' + src[sd.end():])
# the writer's call (rw, above) taken out of its place and put after the scratch is freed
fn_ = find(r'  SAFE_GATE_LANE_SETTLED=1\n  safe_gate_project_lane_cleanup\n')
assert rw.end() < fn_.start()
write("the-report-is-written-after-the-scratch-is-freed", src[:rw.start()] + src[rw.end():fn_.end()] + '  safe_gate_project_lane_report_write "${public}" "${bound}" || true\n' + src[fn_.end():])
write("the-finish-signal-written-outside-its-owners", src[:fz.end()] + '  SAFE_GATE_LANE_FINISH_SIGNAL=143\n' + src[fz.end():])
write("the-generic-npm-launcher-started-by-another-lane-function", src[:fz.end()] + '  safe_gate_npm_delegate_run install x\n' + src[fz.end():])
write("an-unsupported-refusal-before-the-pin-lookup", src[:blk.start()] + '  safe_gate_project_lane_unsupported 100 "${verb}" "x" "y"\n  return $?\n' + src[blk.start():])
# R10: a step of the standing route under timeout(1) sits in a process group of its own and outlives the route's one deadline
def under_timeout(name, plain):
    assert src.count(plain) == 1, plain
    write(name, src.replace(plain, plain.replace('"${', 'timeout --kill-after=2s 10s "${', 1)))
under_timeout("the-question-under-timeout", '    safe_gate_as_delegate "${launch[@]}" "$@"')
under_timeout("the-data-question-under-timeout", '  "${core}" one-shot-store check </dev/null')
under_timeout("the-verification-under-timeout", '  "${core}" one-shot-store verify "${prefix_answer}"')
# R16: the lane and the readiness reading cannot disagree on early checks
r_body = find(r'safe_gate_lane_readiness\(\) \{\n')
sel_call = find(r'  if value="\$\(safe_gate_lane_env_selectors\)"; then\n')
write("a-lane-env-check-the-readiness-reading-does-not-call",
      src[:sel_call.start()] + '  safe_gate_lane_env_extra || true\n' + src[sel_call.start():]
      + '\nsafe_gate_lane_env_extra() {\n  return 1\n}\n')
cap_in_r = re.search(r'        safe_gate_lane_capability \|\| rc=\$\?\n', src)
assert cap_in_r is not None
write("readiness-skips-capability-check", src[:cap_in_r.start()] + '        rc=0\n' + src[cap_in_r.end():])
audit_in_r = re.search(r'            safe_gate_lane_config_audit "\$\{snap\}"[^\n]+\n[^\n]+\n[^\n]+\n', src)
assert audit_in_r is not None
write("readiness-skips-config-audit", src[:audit_in_r.start()] + '            rc=0\n' + src[audit_in_r.end():])
audit_in_lane = re.search(r'  safe_gate_lane_config_audit "\$\{snap\}"', src)
assert audit_in_lane is not None
write("lane-bypasses-shared-config-audit",
      src[:audit_in_lane.start()] + '  safe_gate_lane_probe_node config-audit "${config_input}" "${config_answer}"\n' + src[audit_in_lane.start():])
write("readiness-touches-lane-data-dir",
      src[:r_body.end()] + '  safe_gate_lane_private_dir "${SAFE_ROOT_DATA}/project-lane"\n' + src[r_body.end():])
rcause_arm = re.search(r'(?m)^    startup\)\n      remedy=', src)
assert rcause_arm is not None
write("readiness-rewords-a-config-cause",
      src[:rcause_arm.start()] + '    startup)\n      detail="a second copy of startup wording"\n      remedy=' + src[rcause_arm.end():])
issue_call = re.search(r'(?m)^  safe_gate_lane_config_cause_detail "\$\{cause\}" "\$\{key\}" "\$\{layer\}" "\$\{variable\}" \|\| rc=\$\?\n', src)
assert issue_call is not None
write("lane-config-issue-bypasses-shared-wording",
      src[:issue_call.start()] + '  rc=0\n' + src[issue_call.end():])
issue_arg = re.search(r'safe_gate_project_lane_unsupported "\$\{verb\}" "\$\{SAFE_GATE_LANE_CONFIG_DETAIL\}"', src)
assert issue_arg is not None
write("lane-config-issue-appends-to-detail",
      src[:issue_arg.start()] + 'safe_gate_project_lane_unsupported "${verb}" "${SAFE_GATE_LANE_CONFIG_DETAIL} extra"' + src[issue_arg.end():])
ro_storage = re.search(r'safe_gate_lane_storage_check readonly', src)
assert ro_storage is not None
write("readiness-creates-lane-storage",
      src[:ro_storage.start()] + 'safe_gate_lane_storage_check create' + src[ro_storage.end():])
PY
  # every fixture the program above wrote is checked: a fixture cannot be written and left out of a list
  local file count=0
  for file in "${dir}"/*.sh; do
    [[ -f "${file}" ]] || continue
    count=$((count + 1))
    name="${file##*/}"
    if python3 -I "${ROOT}/tests/contract/lane_lint.py" "${file}" >/dev/null; then
      bad="${bad} ${name%.sh}"
    fi
  done
  (( count >= 88 )) || bad="${bad} (only ${count} fixtures were written)"
  if [[ -z "${bad}" ]]; then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME (the lint accepted:${bad})"
  fi
}


# The switch of the npm project lane (ticket 1641): ONE rule, three readings (the gate, the signed export of bin/safe-run, `safe doctor`). The
# lane is on unless the run configuration is exactly one JSON object whose install.project_lane is the boolean false. The three programs do not
# call each other (the gate library is not loaded to say a state), so the text is held identical here and the gate's own function is run on every
# spelling; the behaviours of the other two are held by tests/run/host_allow_follow.sh (the export) and the case below (doctor).
lane_switch_program() { # <file>: the jq program of the switch's reading
  sed -n "s/.*jq -\(e -s\|s -e\) '\(length == 1 and (\.\[0\] | type == \"object\") and (\.\[0\]\.install\.project_lane? == false)\)'.*/\2/p" "$1" | head -n1
}
case_project_lane_switch_has_one_reading() {
  local gate run doctor value dir expect got bad="" n=0
  gate="$(lane_switch_program "$ROOT/lib/gate-lib.sh")"
  run="$(lane_switch_program "$ROOT/bin/safe-run")"
  doctor="$(lane_switch_program "$ROOT/bin/safe")"
  if [[ -z "$gate" || "$gate" != "$run" || "$gate" != "$doctor" ]]; then
    fail "$FUNCNAME (the program differs between lib/gate-lib.sh, bin/safe-run and bin/safe, or is missing)"
    return
  fi
  # the gate's own function, on every spelling of the file (no file: the roots of the suite name a directory with none)
  for value in NOFILE '{}' '{"install":{}}' '{"install":{"project_lane":true}}' '{"install":{"project_lane":"false"}}' '{"install":{"project_lane":0}}' '{"install":{"project_lane":null}}' \
      '{"install":"false"}' '[]' '' '{"install":{"project_lane":false}}{}' '{"install":{"project_lane":false}}{"install"' '{"install":{"project_lane":false}} trailing' '{"install":{"project_lane":false}}'; do
    dir="$TEST_ROOT/switch-$((++n))"; mkdir -p "$dir"
    [[ "$value" == NOFILE ]] || printf '%s\n' "$value" > "$dir/config.json"
    expect=on; [[ "$value" == '{"install":{"project_lane":false}}' ]] && expect=off
    got="$(SAFE_RUN_CONFIG_DIR="$dir" bash -c 'source "$1"; if safe_gate_project_lane_switched_off; then echo off; else echo on; fi; if safe_gate_project_lane_enabled; then echo enabled; else echo disabled; fi' _ "$ROOT/tests/lib/gate-lib-under-test.sh" 2>&1 | tr '\n' ' ')"
    if [[ "$expect" == on && "$got" != "on enabled " ]] || [[ "$expect" == off && "$got" != "off disabled " ]]; then bad+=" [${value:-EMPTY}: want $expect, got $got]"; fi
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

case_lane_lint_holds_the_refusal_table_to_the_code() {
  local dir="$TEST_ROOT/refusal-table" doc="$ROOT/docs/configuration.md" bad="" lib="$ROOT/lib/gate-lib.sh"
  mkdir -p "$dir"
  python3 -I "$ROOT/tests/contract/lane_lint.py" "$lib" "$doc" >/dev/null || bad+=" (the table is not clean)"
  # a kind that has no row
  sed '/^| \*\*`npm_setting`\*\*/d' "$doc" > "$dir/no-row.md"
  ! python3 -I "$ROOT/tests/contract/lane_lint.py" "$lib" "$dir/no-row.md" >/dev/null || bad+=" (a kind without a row was accepted)"
  # a row for a kind the code does not have
  sed 's/^| \*\*`npm_setting`\*\*/| **`made_up_kind`**/' "$doc" > "$dir/extra-row.md"
  ! python3 -I "$ROOT/tests/contract/lane_lint.py" "$lib" "$dir/extra-row.md" >/dev/null || bad+=" (a row for an unknown kind was accepted)"
  # an exit the table does not say
  sed 's/safe_gate_project_lane_refuse 100 "${verb}" "the project directory cannot be read"/safe_gate_project_lane_refuse 105 "${verb}" "the project directory cannot be read"/' "$lib" > "$dir/gate-lib.sh"
  ! python3 -I "$ROOT/tests/contract/lane_lint.py" "$dir/gate-lib.sh" "$doc" >/dev/null || bad+=" (an exit outside the table was accepted)"
  if [[ -z "$bad" ]]; then pass "$FUNCNAME"; else fail "$FUNCNAME ($bad)"; fi
}


case_contract_is_valid_json
case_contract_has_every_required_key
case_every_exit_code_tells_an_agent_what_to_do
case_docs_are_not_stale
case_hand_editing_a_generated_block_is_caught
case_release_follow_tree_has_no_gitattributes
case_native_explain
pass case_native_explain
case_explain_json_is_the_contract_verbatim
case_explain_text_renders_from_the_contract
case_explain_fails_loudly_without_a_contract
case_malformed_contract_is_refused
case_exit_codes_match_the_dispatcher
case_contract_never_suggests_latest
case_version_constant_matches_version_file
case_audit_version_constant_matches_version_file
case_release_check_reads_the_versions_as_written
case_gated_tools_match_the_installed_wrapper_set
case_gated_tool_lists_stay_in_sync
case_npm_classifier_snapshot_routes_every_alias
case_npm_literal_sites_consult_the_classifier
case_infra_cause_sets_match_between_gates
case_closure_record_definition_is_identical_and_agrees_with_the_name_table
case_operator_terminal_helpers_match_between_gates
case_roots_reader_is_identical_in_the_three_programs
case_release_signer_filters_match
case_gpg_primary_parsers_match
case_environment_entry_is_identical_in_the_three_programs
case_deadline_floors_equal_the_defaults_the_gate_computes
case_roots_layout_is_identical_in_installer_and_uninstaller
case_script_dir_is_identical_in_installer_and_uninstaller
case_socket_cache_resolver_is_identical_in_safe_and_safe_audit
case_cooldown_reader_is_identical_in_safe_audit_and_gate_lib
case_npm_option_snapshot_is_consistent_and_reads_like_nopt
case_lane_config_cause_vocabulary() {
  local stub_causes
  stub_causes="$(source "${ROOT}/tests/lib/lane-config-stub.sh"; safe_test_lane_config_causes)"
  if python3 -I - "${ROOT}/lib/gate-lib.sh" "${stub_causes}" <<'VOCAB'
from pathlib import Path
import re
import sys

source = Path(sys.argv[1]).read_text()
probe = source.split("const inspectReferences = ", 1)[1].split("} else if (mode === 'registries')", 1)[0]
emitted = set(re.findall(r"(?:cause: |reason\()'([a-z_]+)'", probe))
for left, right in re.findall(r"cause: [^\n]+? \? '([a-z_]+)' : '([a-z_]+)'", probe):
    emitted.update((left, right))
detail_fn = source.split('safe_gate_lane_config_cause_detail() {', 1)[1].split('\n}', 1)[0]
detail_handled = {cause for arm in re.findall(r'^    ([a-z_|]+)\)$', detail_fn, re.M) for cause in arm.split('|')}
issue_fn = source.split('safe_gate_lane_config_issue() {', 1)[1].split('\n}', 1)[0]
readiness_fn = source.split('safe_gate_lane_readiness_config_cause() {', 1)[1].split('\n}', 1)[0]
readiness_handled = {cause for arm in re.findall(r'^    ([a-z_|]+)\)$', readiness_fn, re.M) for cause in arm.split('|')}
stub = set(sys.argv[2].split())
if not emitted or emitted != detail_handled or emitted != readiness_handled or emitted != stub:
    sys.exit(f"config cause mismatch: probe={sorted(emitted)}, stub={sorted(stub)}, detail={sorted(detail_handled)}, readiness={sorted(readiness_handled)}")
for owner_name, owner_body in (('safe_gate_lane_config_issue', issue_fn), ('safe_gate_lane_readiness_config_cause', readiness_fn)):
    if 'safe_gate_lane_config_cause_detail ' not in owner_body:
        sys.exit(f"{owner_name} does not call safe_gate_lane_config_cause_detail")
    for line in owner_body.splitlines():
        s = line.strip()
        if s.startswith('#'):
            continue
        if re.search(r'(?<![A-Za-z0-9_])detail=', s) and s != 'detail="${SAFE_GATE_LANE_CONFIG_DETAIL}"':
            sys.exit(f"{owner_name} words a cause description outside safe_gate_lane_config_cause_detail: {s}")
        if re.search(r'(?<![A-Za-z0-9_])SAFE_GATE_LANE_CONFIG_DETAIL=', s):
            sys.exit(f"{owner_name} writes SAFE_GATE_LANE_CONFIG_DETAIL outside safe_gate_lane_config_cause_detail: {s}")
VOCAB
  then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME"
  fi
}

case_doctor_readiness_delegates_to_lane_helper() {
  if python3 -I - "${ROOT}/bin/safe" <<'DOC'
from pathlib import Path
import sys

src = Path(sys.argv[1]).read_text()
fn = src.split("doctor_project_lane_readiness_json() {", 1)[1].split("\n}", 1)[0]
if 'safe_exec "$timeout_bin" --kill-after=2s' not in fn or 'doctor --lane-readiness-probe' not in fn:
    sys.exit("doctor_project_lane_readiness_json does not run bounded doctor --lane-readiness-probe via safe_exec timeout")
cmd = src.split("cmd_doctor() {", 1)[1].split("\n}", 1)[0]
if '--lane-readiness-probe)' not in cmd or 'safe_gate_lane_readiness "."' not in cmd:
    sys.exit("cmd_doctor --lane-readiness-probe does not call safe_gate_lane_readiness")
DOC
  then
    pass "$FUNCNAME"
  else
    fail "$FUNCNAME"
  fi
}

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
# hermetic runs that script: hold here that the gate library still prints each constant verbatim.
case_lane_acceptance_reads_lines_the_gate_prints() {
  local script="${ROOT}/tests/live/lane_acceptance.sh" lib="${ROOT}/lib/gate-lib.sh" line name text n=0 bad=""
  while IFS= read -r line; do
    name="${line%%=*}"
    text="${line#*=\'}"; text="${text%\'}"
    n=$(( n + 1 ))
    [[ -n "${text}" ]] && grep -qF -- "${text}" "${lib}" || bad+="${bad:+; }${name} (${text})"
    grep -qE "t_err_fixed \"\\$\\{${name}\\}\"" "${script}" || bad+="${bad:+; }${name} is read by no story"
  done < <(grep -E "^GATE_SAYS_[A-Z_]+='[^']+'\$" "${script}")
  if (( n < 3 )); then
    fail "$FUNCNAME: ${n} GATE_SAYS_* constants found in tests/live/lane_acceptance.sh, at least 3 expected (resolved, declined, malice overridden)"
  elif [[ -n "${bad}" ]]; then
    fail "$FUNCNAME: lib/gate-lib.sh no longer prints: ${bad}"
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

case_lane_config_cause_vocabulary
case_doctor_readiness_delegates_to_lane_helper
case_lane_acceptance_reads_lines_the_gate_prints
case_suites_need_no_hex_dumper_of_vim
case_lane_acceptance_asks_no_word_for_a_named_story
case_lane_structure_lint_is_clean
case_lane_structure_lint_rejects_the_known_mutations
case_project_lane_switch_has_one_reading
case_doctor_says_the_state_of_the_project_lane_in_one_line
case_lane_lint_holds_the_refusal_table_to_the_code
case_node_options_filter_is_identical_in_safe_audit_and_gate_lib

printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
