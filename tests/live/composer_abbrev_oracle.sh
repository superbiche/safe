#!/usr/bin/env bash
# LIVE suite: the names the gate refuses as abbreviations, and its list of Composer's commands, against the real Composer
# (TestComposerExpandsTheNamesTheGateRefuses, internal/gate). Read-only: `composer list` and `--help` in an empty directory, with a home of
# their own, no plugin and no registry.
set -uo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
export SAFE_TEST_ISOLATION_KEEP_TOOLS=1
safe_test_setup_isolation || exit 1

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=tests/lib/real-tool.sh
source "$ROOT/tests/lib/real-tool.sh"
composer="$(real_tool composer)" || { printf 'SKIP: no real (non-wrapper) composer available; live abbreviation oracle skipped\n'; exit 0; }
go="$(real_tool go)" || live_tool_missing 'Go is unavailable; live abbreviation oracle skipped'
cd "$ROOT" || exit 1
[[ -z "${SAFE_TEST_GO_CACHE:-}" ]] || export GOCACHE="$SAFE_TEST_GO_CACHE"
if SAFE_TEST_COMPOSER="$composer" "$go" test -count=1 -run '^TestComposerExpandsTheNamesTheGateRefuses$' ./internal/gate; then
  printf 'ok - the names the gate refuses are the abbreviations of the real composer, and none of its commands\n'
else
  printf 'FAIL - the list of commands in internal/gate/composer.go differs from the real composer\n'; exit 1
fi
