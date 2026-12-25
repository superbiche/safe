#!/usr/bin/env bash
# What the auditor accepts as the record of an install (`safe audit record-installed`): only a confirmation of the gate that fits its result
# document, for one exact version, from the operator's terminal. What the gates do with an accepted artifact is held by internal/gate,
# internal/gate/misegate and internal/dispatch.
set -euo pipefail
# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
. "$ROOT/tests/lib/safe-core.sh"
tmp=$(mktemp -d)
safe_test_compose_exit_trap 'rm -rf "$tmp"'
pass() { printf 'ok - %s\n' "$*"; }
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }
! safe_test_ported safe-audit || safe_core_test_prepare "$ROOT" "$tmp/safe-core"
AUDIT_FRONT="$(safe_test_front "$(safe_test_default_layout "$ROOT")")"   # the auditor of a layout of its own (never bin/ of the checkout)
mkdir -p "$tmp/run"
for decision in '11 INFRA_TTY_OVERRIDE' '12 SOCKET_RATE_LIMIT_COMMAND_OVERRIDE' '13 GO_SOCKET_CONFIRMED' '14 GO_PENDING_CONFIRMED' '15 TOLERATED_WARN_TTY_OVERRIDE' '17 RECORDED_BLOCK_OVERRIDE_TTY'; do
  read -r code token <<<"$decision"
  printf '{"gate_exit":%s,"ecosystem":"python","package":"accepted","resolved_versions":["1.2.3"],"warn_causes":[]}\n' "$code" > "$tmp/result.json"
  SAFE_RUN_TRUST_OVERRIDE=1 SAFE_RUN_CONFIG_DIR="$tmp/run" safe_test_operator_receipt_fixture "$AUDIT_FRONT/safe-audit" record-installed \
    --result "$tmp/result.json" --verdict "$token" --source-id explicit:https://fixture.example >/dev/null
  jq -e '.approvals["python:accepted"] | length == 1 and .[0].source == "explicit:https://fixture.example"' "$tmp/run/install-known.json" >/dev/null
done
printf 'ok - confirmed infrastructure and pending decisions retain only exact source-bound consent\n'
rm "$tmp/run/install-known.json"
rc=0
SAFE_RUN_TRUST_OVERRIDE=1 SAFE_RUN_CONFIG_DIR="$tmp/run" "$AUDIT_FRONT/safe-audit" record-installed \
  --result "$tmp/result.json" --verdict RECORDED_BLOCK_OVERRIDE_TTY --source-id implicit-default >/dev/null 2>&1 || rc=$?
[[ "$rc" == 102 && ! -e "$tmp/run/install-known.json" ]]
rc=0
SAFE_TEST_OPERATOR_AGENT_MARKER=1 SAFE_RUN_TRUST_OVERRIDE=1 SAFE_RUN_CONFIG_DIR="$tmp/run" \
  safe_test_operator_receipt_fixture "$AUDIT_FRONT/safe-audit" record-installed \
  --result "$tmp/result.json" --verdict RECORDED_BLOCK_OVERRIDE_TTY --source-id implicit-default >/dev/null || rc=$?
[[ "$rc" == 102 && ! -e "$tmp/run/install-known.json" ]]
printf 'ok - headless and agent-marked terminal callers cannot mint approval from forged documents\n'
# The operator takes an approval back by its exact name, at a terminal. Only the Go has the command.
if [[ ! -f "$ROOT/bin/safe-audit" ]] || safe_test_ported safe-audit; then
  approvals() { SAFE_RUN_CONFIG_DIR="$tmp/run" "$@"; }
  kept() { jq -r '[.approvals[]?[]?.source] | sort | join(" ")' "$tmp/run/install-known.json"; }
  printf '{"gate_exit":13,"ecosystem":"python","package":"accepted","resolved_versions":["1.2.3"],"warn_causes":[]}\n' > "$tmp/result.json"
  for source in implicit-default explicit:https://fixture.example; do
    approvals safe_test_operator_receipt_fixture "$AUDIT_FRONT/safe-audit" record-installed --result "$tmp/result.json" --verdict GO_SOCKET_CONFIRMED --source-id "$source" >/dev/null
  done
  [[ "$(approvals "$AUDIT_FRONT/safe-audit" approvals)" == $'python:accepted@1.2.3 GO_SOCKET_CONFIRMED\npython:accepted@1.2.3 GO_SOCKET_CONFIRMED --source explicit:https://fixture.example' ]]
  rc=0; approvals "$AUDIT_FRONT/safe-audit" approvals remove python:accepted@1.2.3 >/dev/null 2>&1 || rc=$?
  [[ "$rc" == 102 && "$(kept)" == 'explicit:https://fixture.example implicit-default' ]]
  rc=0; SAFE_TEST_OPERATOR_AGENT_MARKER=1 approvals safe_test_operator_receipt_fixture "$AUDIT_FRONT/safe-audit" approvals remove python:accepted@1.2.3 >/dev/null || rc=$?
  [[ "$rc" == 102 && "$(kept)" == 'explicit:https://fixture.example implicit-default' ]]
  rc=0; approvals safe_test_operator_receipt_fixture "$AUDIT_FRONT/safe-audit" approvals remove python:accepted@1.2.4 >/dev/null || rc=$?
  [[ "$rc" == 1 && "$(kept)" == 'explicit:https://fixture.example implicit-default' ]]
  approvals safe_test_operator_receipt_fixture "$AUDIT_FRONT/safe-audit" approvals remove python:accepted@1.2.3 >/dev/null
  [[ "$(kept)" == 'explicit:https://fixture.example' ]]
  approvals safe_test_operator_receipt_fixture "$AUDIT_FRONT/safe-audit" approvals remove python:accepted@1.2.3 --source explicit:https://fixture.example >/dev/null
  [[ -z "$(kept)" ]]
  printf 'ok - the operator lists the approvals and takes back exactly the one they name; nobody else can\n'
fi

# The record-installed plumbing itself (real bin/safe-audit): the token must
# match the document's gate_exit transition, GO can never be minted here,
# and the recorded source identity is the caller's.
PLUMB_DIR="$tmp/plumb"
mkdir -p "$PLUMB_DIR/run"
printf '{"gate_exit":13,"ecosystem":"npm","package":"fresh","resolved_versions":["0.9.0"],"warn_causes":[]}\n' > "$PLUMB_DIR/result13.json"
SAFE_RUN_TRUST_OVERRIDE=1 SAFE_RUN_CONFIG_DIR="$PLUMB_DIR/run" SAFE_AUDIT_DATA_DIR="$PLUMB_DIR/audit" \
  safe_test_operator_receipt_fixture "$AUDIT_FRONT/safe-audit" record-installed --result "$PLUMB_DIR/result13.json" \
    --verdict GO_SOCKET_DECLINED --source-id implicit-default >/dev/null 2>&1 \
  || fail "plumbing: a consent-declined install was not recorded"
jq -e '.packages["npm:fresh"] | .version == "0.9.0" and .verdict == "GO_SOCKET_DECLINED" and .source == "implicit-default"' \
  "$PLUMB_DIR/run/install-known.json" >/dev/null || fail "plumbing: recorded entry differs"
for bad in "GO" "WARN_TTY_OVERRIDE"; do
  SAFE_RUN_TRUST_OVERRIDE=1 SAFE_RUN_CONFIG_DIR="$PLUMB_DIR/run" SAFE_AUDIT_DATA_DIR="$PLUMB_DIR/audit" \
    safe_test_operator_receipt_fixture "$AUDIT_FRONT/safe-audit" record-installed --result "$PLUMB_DIR/result13.json" \
      --verdict "$bad" --source-id implicit-default >/dev/null 2>&1 \
    && fail "plumbing: verdict $bad accepted for a gate_exit-13 document"
done
printf '{"gate_exit":10,"ecosystem":"npm","package":"multi","resolved_versions":["1.0.0","1.0.1"]}\n' > "$PLUMB_DIR/result-multi.json"
SAFE_RUN_TRUST_OVERRIDE=1 SAFE_RUN_CONFIG_DIR="$PLUMB_DIR/run" SAFE_AUDIT_DATA_DIR="$PLUMB_DIR/audit" \
  safe_test_operator_receipt_fixture "$AUDIT_FRONT/safe-audit" record-installed --result "$PLUMB_DIR/result-multi.json" \
    --verdict WARN_TTY_OVERRIDE --source-id implicit-default >/dev/null 2>&1 \
  && fail "plumbing: a multi-version document was recorded"
jq -e '.packages | has("npm:multi") | not' "$PLUMB_DIR/run/install-known.json" >/dev/null \
  || fail "plumbing: rejected documents still wrote install-known"
pass "record-installed accepts only gate-confirmed tokens bound to their result document"
