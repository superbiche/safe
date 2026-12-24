#!/usr/bin/env bash
# Development cross-check of the CVSS v4 scorer (internal/cvss) against the pinned FIRST JavaScript calculator.

set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=tests/lib/real-tool.sh
. "$ROOT/tests/lib/real-tool.sh"

if ! command -v node >/dev/null 2>&1; then
  printf 'SKIP - CVSS v4 exhaustive cross-check requires node\n'
  exit 0
fi

# The oracle is not in the tree (tmp/ is gitignored): bootstrap it, hash-pinned, so a fresh clone can run this and regenerate the fixture. Offline is a legible skip: the committed
# known answers still guard (TestScore4KnownAnswers).
if ! bash "$ROOT/tests/audit/fetch_cvss4_ref.sh" >/dev/null 2>&1; then
  printf 'SKIP - CVSS v4 reference oracle unavailable; run tests/audit/fetch_cvss4_ref.sh\n'
  exit 0
fi

node "$ROOT/tests/audit/generate_cvss4_fixture.js" --exhaustive > "$SAFE_TEST_ROOT/official.tsv"
cd "$ROOT"
CVSS4_OFFICIAL="$SAFE_TEST_ROOT/official.tsv" "$(real_tool go)" test -count=1 -run '^TestScore4Exhaustive$' -v ./internal/cvss
