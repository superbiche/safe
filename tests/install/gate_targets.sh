#!/usr/bin/env bash
# Go and Cargo install targets, go run program boundary and private checks.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: no manager, registry or real store is used.
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
source "$ROOT/tests/lib/test-isolation.sh"
safe_test_setup_isolation
source "$ROOT/tests/lib/safe-core.sh"
work=$SAFE_TEST_ROOT/tmp
safe_core_test_prepare "$ROOT" "$work/core"
SAFE_DIR=$(safe_test_layout "$ROOT" "$work/layout" --strict-env --roots-under "$work/roots")
source "$ROOT/tests/lib/gate-lib-under-test.sh"
cd "$work"
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }
safe_gate_private_go() { echo private; return "$private_rc"; }
safe_gate_check() { printf 'check %s %s\n' "$2" "$1"; return "$check_rc"; }
safe_gate_exec_real() { printf '%s\0' "$@" >delegated; exit 0; }
check_rc=0 private_rc=0
invoke() {
  local want=$1 events=$2 rc=0
  shift 2
  rm -f delegated
  (safe_gate_dispatch "$@") <input >events 2>err || rc=$?
  [[ $rc == "$want" && $(cat events) == "$events" ]] || fail "$* rc=$rc events=$(cat events) err=$(cat err)"
  if [[ $rc == 0 ]]; then
    printf '%s\0' "$@" | cmp - delegated
  else
    [[ ! -e delegated ]] || fail "delegated after refusal"
  fi
}
echo 'unused' >input
invoke 0 "check go example.org/tool@v1.0.0" go run -race -C /tmp -mod mod example.org/tool@v1.0.0 --flag '' $'child\narg'
invoke 0 private go run -tags x ./cmd other@v1
invoke 0 private go run
invoke 100 '' go run -unknown value example.org/tool@v1
grep -Fq 'rewrite it as' err
invoke 0 $'private\ncheck go example.org/tool@v1.0.0' go install -tags netgo example.org/tool@v1.0.0
invoke 0 private go install ./cmd
invoke 0 $'check go a@v1\ncheck go b@v2' go install -ldflags=-s a@v1 b@v2
invoke 0 $'check cargo a@2.0.0\ncheck cargo b@2.0.0' cargo install --registry crates --version=1.0.0 a --locked --bin tool b --vers 2.0.0
invoke 0 '' cargo install --path local
invoke 100 '' cargo install --config custom a
grep -Fq 'can redirect' err
private_rc=104 invoke 104 private go install -tags netgo example.org/tool@v1.0.0
check_rc=104 invoke 104 'check cargo a@2.0.0' cargo install a b --version 2.0.0
echo 'ok - target selection, private checks, original argv and refusal order'

mv "$SAFE_DIR/safe-core" "$SAFE_DIR/real-core"
invoke 100 '' go run example.org/tool@v1
grep -Fq 'install.sh' err
cat >"$SAFE_DIR/safe-core" <<'STUB'
#!/usr/bin/env bash
set -eu
[[ $# == 2 && $1 == gate-targets ]] || exit 2
mapfile -d '' -t reply < <("${0%/*}/real-core" "$@")
case $(cat fault) in
  silent) exit 0 ;;
  late) printf '%s\0' "${reply[@]}"; exit 3 ;;
  short) unset 'reply[-1]' ;;
  extra) reply+=(extra) ;;
  header) reply[0]=other ;;
  mode) reply[1]=other ;;
  unrelated) reply[3]=other ;;
  drop) reply[2]=rest ;;
  hide) reply[2]=flag ;;
  local) reply[2]=local ;;
  package) reply[2]=package ;;
  consume) reply[2]=option; reply[4]=value ;;
  unpin) reply[4]=flag ;;
  expose) reply[2]=flag; reply[4]=local; reply[6]=rest ;;
esac
printf '%s\0' "${reply[@]}"
STUB
chmod +x "$SAFE_DIR/safe-core"
for fault in silent late short extra header mode unrelated drop hide local; do
  echo "$fault" >fault
  invoke 100 '' go run example.org/tool@v1
  invoke 100 '' go install example.org/tool@v1
  invoke 100 '' cargo install crate@1.2.3
  [[ $(wc -l <err) == 1 ]] && grep -Fq 'install.sh' err || fail "$fault recovery"
done
echo package >fault
invoke 100 '' go run cmd
invoke 100 '' go run ./cmd@v1
invoke 100 '' go install ./cmd
echo consume >fault
invoke 100 '' go run -race example.org/tool@v1
invoke 100 '' go install -v example.org/tool@v1
invoke 100 '' cargo install --locked crate@1.2.3
echo expose >fault
invoke 100 '' go run -C /tmp example.org/tool@v1
echo unpin >fault
invoke 100 '' cargo install crate --version=1.2.3
echo 'ok - broken replies do not reach private checks, audits or delegation'
