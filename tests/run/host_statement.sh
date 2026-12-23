#!/usr/bin/env bash
# Only statement parsing. No signature, registry, live data or grant writes.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: synthetic exports and isolated stores only.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/core"
work=$SAFE_TEST_ROOT/tmp
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }

exercise() (
  local layout variant=standalone doc="$work/statement in file" word
  layout=$(safe_test_layout "$ROOT" "$work/$variant" --roots-under "$work/$variant-roots")
  set -- --no-init --version
  source "$layout/safe-run" >/dev/null
  CORE_EXE="$layout/no-core"
  local -a statement=()
  cat >"$doc" <<'JSON'
{"schema":"safe-host-allow-export/2","host":"alpha","exported_at":"2026-03-01T01:00:00+01:00",
 "packages":{"z":{"version":"1\n"},"B":{"version":"1","sha":"sha-X"},"x":{"version":"2","sha":"s\u0000"}},
 "install_allowances":[{"ecosystem":"go","name":"example.org/a","version":"v1.0.0","verdict":"GO"},
 {"ecosystem":"uv","name":"a","version":"1!2.0","verdict":"WARN_TOLERATED"},
 {"ecosystem":"go","name":"example.org/a","version":"v1.0.0","verdict":"GO"},
 {"ecosystem":"npm","name":"bad","version":"1.X","verdict":"GO"},false]}

JSON
  { prepare_follow_statement statement "$doc" alpha; read -r word; } <<<stdin
  [[ $word == stdin && ${#statement[@]} == 26 && ${statement[0]} == 2026-03-01T01:00:00+01:00 ]]
  [[ ${statement[1]} == "$(sha256sum <"$doc" | cut -d' ' -f1)" ]]
  [[ ${statement[2]} == '["go:example.org/a@v1.0.0","python:a@1!2.0"]' && ${statement[3]} == '{}' ]]
  jq -e 'length == 2 and (.[0]|contains("version=1.X"))' <<<"${statement[4]}" >/dev/null
  [[ ${statement[5]} == ready && ${statement[6]} == b && ${statement[9]} == sha-X &&
     ${statement[12]} == fields && ${statement[19]} == fields ]]
  if prepare_follow_statement statement "$doc" other; then fail 'wrong host'; fi
  cat "$doc" "$doc" >"$doc.bad"
  if prepare_follow_statement statement "$doc.bad" alpha 2>/dev/null; then fail 'two documents'; fi
  printf '\0' >>"$doc.bad"
  if prepare_follow_statement statement "$doc.bad" alpha 2>/dev/null; then fail 'raw NUL'; fi

  jq '.closure_allowances = [
    {ecosystem:"npm",name:"z",version:"2",advisories:[],wait:true,allowed:""},
    {ecosystem:"npm",name:"z",version:"2"},
    {ecosystem:"npm",name:"x",version:"1",advisories:["Z","A"],wait:false,allowed:""}
  ]' "$doc" >"$doc.more"
  prepare_follow_statement statement "$doc.more" alpha
  [[ ${statement[3]} == '{}' && ${statement[4]} == *"not followed"* ]]
  [[ ! -e $HOST_ALLOW_FILE && ! -e $CONFIG_DIR/follow-state.json ]]
  echo "ok - $variant statement snapshots, ordered pins, allowance validation and closure exclusion"
)
exercise
