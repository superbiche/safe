#!/usr/bin/env bash
# Go unit/analysis coverage belongs in the aggregate suite, not only in the
# install harness that happens to compile safe-core for wrapper cases. Keep
# explicit failure propagation: the aggregate runner must never turn a failed
# Go check into a false-green final printf. Self-test with an exported failing
# go function: this script and tests/run-all.sh must both return non-zero.
# Under SAFE_TEST_STRICT=1 (exported by tests/run-all.sh) a missing Go
# toolchain is a failure, not a skip: an unrun belt must read red.
set -eu

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1

ROOT=$(cd "$(dirname "$0")/../.." && pwd)

# Resolve the real go toolchain, never safe's own gate wrapper — the belt must
# not route `go vet`/`go test` through the live gate (real-tool.sh).
# shellcheck source=tests/lib/real-tool.sh
source "${ROOT}/tests/lib/real-tool.sh"
if ! GO="$(PATH="${SAFE_TEST_ORIGINAL_PATH:-$PATH}" real_tool go)"; then
  if PATH="${SAFE_TEST_ORIGINAL_PATH:-$PATH}" command -v go >/dev/null 2>&1; then
    reason="go on PATH is only safe's gate wrapper, no real toolchain behind it"
  else
    reason="Go is unavailable"
  fi
  if [[ "${SAFE_TEST_STRICT:-}" == "1" ]]; then
    printf 'FAIL: %s and SAFE_TEST_STRICT=1; the Go parity belt must run\n' "$reason" >&2
    exit 1
  fi
  printf 'SKIP: %s; go vet ./... and go test ./... are skipped\n' "$reason"
  exit 0
fi

cd "${ROOT}" || exit 1

# Formatting is part of the belt: unformatted Go landed once (1.47.0) because
# nothing checked, and stayed on main for two weeks. gofmt -l prints offenders
# and says nothing when clean; the tracked-dir list keeps it off fixtures.
unformatted=$(gofmt -l cmd internal docs/contract share tests/go)
if [[ -n "${unformatted}" ]]; then
  printf 'FAIL: gofmt drift in:\n%s\n' "${unformatted}" >&2
  exit 1
fi

"$GO" vet ./...
"$GO" vet -tags safetest ./...
# internal/projectlane alone takes five to seven minutes, and went past Go's own limit of ten under a loaded aggregate. The limit is
# there to end a test that hangs, not to measure the machine.
"$GO" test -timeout 40m ./...

# Every platform the repository has files for must still build safe-core: the standing decision's terminal detection once used a
# Linux-only constant in an untagged file, and darwin stopped building without anything saying so.
# Check the actual Linux executables for dynamic linkage, even on a different architecture.
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
  output=/dev/null
  if [[ $target == linux/* ]]; then output="$SAFE_TEST_ROOT/core-${target#*/}"; fi
  if ! CGO_ENABLED=0 GOOS="${target%/*}" GOARCH="${target#*/}" "$GO" build -o "$output" ./cmd/safe-core; then
    printf 'FAIL: safe-core does not build for %s\n' "${target}" >&2
    exit 1
  fi
done
"$GO" run ./tests/go "$SAFE_TEST_ROOT/core-amd64" "$SAFE_TEST_ROOT/core-arm64"
printf 'go: gofmt, vet and tests passed\n'
