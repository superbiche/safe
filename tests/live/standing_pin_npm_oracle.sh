#!/usr/bin/env bash
# LIVE suite: what the real npm answers when the lane asks it which directory a command works on, for a project the operator pinned to the
# one-shot route. The questions and the answers are those of TestNpmSaysWhichDirectoryItWorksOn (internal/lane/npm), run here on the npm builds
# of the machine. Read-only: `npm prefix` and `npm root`, in scratch directories with a home of their own.
set -uo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
export SAFE_TEST_ISOLATION_KEEP_TOOLS=1
safe_test_setup_isolation || exit 1

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=tests/lib/real-tool.sh
source "${ROOT}/tests/lib/real-tool.sh"
# shellcheck source=tests/lib/node-by-npm-version.sh
source "${ROOT}/tests/lib/node-by-npm-version.sh"
go="$(real_tool go)" || live_tool_missing 'Go is unavailable; the pin question is not asked'

# npm answers differently from 9 and from 12 on. An owner who upgrades npm in place moves a version to another Node (ticket 2122), so each is
# looked up by the npm it holds.
nodes=""
for major in 8 10 11 12; do
  if found="$(safe_test_newest_npm_of_major "${major}")"; then
    nodes="${nodes:+${nodes}:}${found/$'\t'/=}"
  elif [[ "${SAFE_TEST_STRICT:-}" == 1 ]]; then
    printf 'FAIL - no Node installation holds an npm %s\n' "${major}"; exit 1
  else
    printf 'SKIP: no Node installation holds an npm %s\n' "${major}"
  fi
done
[[ -n "${nodes}" ]] || { printf 'SKIP: no npm build to ask\n'; exit 0; }
printf '# %s\n' "${nodes//:/, }"
cd "${ROOT}" || exit 1
[[ -z "${SAFE_TEST_GO_CACHE:-}" ]] || export GOCACHE="${SAFE_TEST_GO_CACHE}"
SAFE_TEST_NPM_NODES="${nodes}" "${go}" test -count=1 -v -run '^TestNpmSaysWhichDirectoryItWorksOn$' ./internal/lane/npm | sed -n 's/^ *--- PASS: [^/]*\//ok - /p; s/^ *--- FAIL: /FAIL - /p; /_test\.go:/p; /^ok /s/^/# /p; /^FAIL/p; /panic/,$p'
exit "${PIPESTATUS[0]}"
