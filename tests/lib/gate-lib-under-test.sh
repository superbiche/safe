#!/usr/bin/env bash
# Sources lib/gate-lib.sh the way a suite does without a dispatcher: the roots first (tests/lib/lib-roots.sh), then the library itself.
. "$(dirname "${BASH_SOURCE[0]}")/lib-roots.sh"
. "$(dirname "${BASH_SOURCE[0]}")/../../lib/gate-lib.sh"
