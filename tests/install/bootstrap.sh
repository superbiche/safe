#!/usr/bin/env bash
# install.sh and uninstall.sh: what stands between the operator's shell and the program they build. What that program does is held by tests/install/setup.sh, and the pinned Go of a release that is
# followed by tests/run/release_follow.sh. Every run names a scratch home as an argument, so nothing here depends on the passwd home.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

PASS_COUNT=0; FAIL_COUNT=0
pass() { printf 'ok - %s\n' "$*"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { printf 'not ok - %s\n' "$*" >&2; FAIL_COUNT=$((FAIL_COUNT + 1)); }
finish() { printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"; [[ "$FAIL_COUNT" -eq 0 ]]; }

GO="$(type -P go || true)"
if [[ -z "$GO" ]] || head -n 2 "$GO" | grep -q safe-gate-wrapper; then GO=/usr/bin/go; fi
if [[ ! -x "$GO" ]]; then
  [[ "${SAFE_TEST_STRICT:-0}" != 1 ]] || fail "no Go toolchain"
  finish; exit
fi

W="$SAFE_TEST_ROOT/bootstrap"; SRC="$W/a checkout"; H="$W/home"; BIN="$H/.local/bin"
REAL="$W/real"$'\n'   # the directory of the caller's Go: every byte of their PATH counts, a line break at its end too
mkdir -p "$SRC" "$H" "$W/caller-tmp" "$W/caller-cache" "$W/gated" "$W/real" "$REAL" "$W/empty"
for f in install.sh uninstall.sh VERSION go.mod cmd internal share docs systemd; do cp -a "$ROOT/$f" "$SRC/"; done
# The Go of safe's own gate comes first on the PATH of a user, and a real one after it.
printf '#!/usr/bin/env bash\n# safe-gate-wrapper v1 tool=go\ntouch %q\nexit 100\n' "$W/gate-was-started" > "$W/gated/go"
cp "$W/gated/go" "$W/real/go"; sed -i 2d "$W/real/go"
printf '#!/usr/bin/bash\nenv > %q\nexec %q "$@"\n' "$W/build-env" "$GO" > "$REAL/go"
for tool in readlink mkdir mktemp rm stat env git gcc cc; do printf '#!/usr/bin/bash\ntouch %q\nexec /usr/bin/%s "$@"\n' "$W/caller-tool-ran" "$tool" > "$W/gated/$tool"; done
chmod 0755 "$W/gated"/* "$W/real/go" "$REAL/go"
CASE_PATH="$W/gated:$REAL"

run() { # argv...: as the operator starts it, with things of their own in the environment. The output is in $W/out and $W/err, the status in RC.
  RC=0
  ( cd "$W/empty" && env -i HOME="$H" PATH="$CASE_PATH" TMPDIR="$W/caller-tmp" GOCACHE="$W/caller-cache" GOFLAGS=-mod=vendor GOTOOLCHAIN=go1.99.0 GOPROXY=http://127.0.0.1:1 "$@" ) \
    >"$W/out" 2>"$W/err" </dev/null || RC=$?
}
args=(--home-dir "$H" --go-cache-dir "$W/go")
left() { find "$H" "$W/caller-tmp" "$W/caller-cache" "$W/empty" -mindepth 1 ! -path "$H/.cache"; }
record="schema=1"$'\n'"home=$H"$'\n'

# --- every way to start it, and what the caller's shell cannot change -----------------------------------------------------------------------------------
ln -s "$SRC/install.sh" "$W/linked"
printf 'touch %q\n' "$W/bash-env-ran" > "$W/bash-env"
# A Bash the caller starts themselves has read BASH_ENV before the script runs, so that case goes without it.
hostile=(SHELLOPTS=xtrace BASH_FUNC_readlink%%="() { touch $W/function-ran; }" BASH_FUNC_mktemp%%="() { touch $W/function-ran; }" BASH_FUNC_go%%="() { touch $W/function-ran; }")
while IFS='|' read -r how env first second; do
  run "${hostile[@]}" ${env:+"$env"} "$first" ${second:+"$second"} "${args[@]}" --print-record
  if [[ $RC == 0 && "$(cat "$W/out")" == "$record"* && ! -e "$W/function-ran" && ! -e "$W/bash-env-ran" && ! -e "$W/caller-tool-ran" && ! -e "$W/gate-was-started" && -z "$(left)" ]] && ! grep -q 'mktemp\|go build' "$W/err"; then
    pass "$how: it builds, prints the record and leaves nothing; the caller's shell options, functions, start file and tools do not reach it, and the gate's own go is passed over"
  else fail "$how: rc=$RC left=[$(left)] ran=[$(cd "$W" && echo *-ran *-started)] $(cat "$W/out" "$W/err")"; fi
  rm -f "$W/function-ran" "$W/bash-env-ran" "$W/caller-tool-ran"
done <<EOF
as a program|BASH_ENV=$W/bash-env|$SRC/install.sh|
with bash||/usr/bin/bash|$SRC/install.sh
through a link|BASH_ENV=$W/bash-env|$W/linked|
EOF
if grep -qx 'GOPROXY=off' "$W/build-env" && grep -qx 'GOTOOLCHAIN=local' "$W/build-env" && grep -qx 'GOFLAGS=-buildvcs=false' "$W/build-env" && grep -qx "GOCACHE=$W/go/go-build" "$W/build-env" \
   && ! grep -q "$W/caller\|BASH_FUNC" "$W/build-env"; then pass "the build is offline, with the toolchain that is there, and takes none of the caller's Go settings"
else fail "the build's environment: $(cat "$W/build-env")"; fi

# --- no Go to build with ----------------------------------------------------------------------------------------------------------------------------------
cp "$REAL/go" "$W/empty/go"   # an empty entry of PATH is the working directory, whose files are not the operator's tools
for path in "$W/gated:$W/none" ":$W/gated" ""; do
  CASE_PATH="$path" run "$SRC/install.sh" "${args[@]}"
  if [[ $RC == 1 && "$(cat "$W/err")" == "install: missing dependency: go; nothing was changed" && ! -e "$W/gate-was-started" && ! -e "$BIN" ]]; then pass "PATH=${path//"$W"/…}: no Go is a refusal that says so"
  else fail "PATH=$path: rc=$RC $(cat "$W/out" "$W/err")"; fi
done
rm "$W/empty/go"

# --- an installation, and builds that do not end over it ----------------------------------------------------------------------------------------------------
run "$SRC/install.sh" "${args[@]}" --no-wrappers
if [[ $RC == 0 && "$(readlink "$BIN/safe")" == safe-core && "$("$BIN/safe-core" --version)" == "$(tr -d '[:space:]' < "$SRC/VERSION")" && -z "$(find "$H/.cache" -maxdepth 1 -name 'safe-build.*')" ]] \
   && grep -q "\"checkout\":\"$SRC\"" "$H/.config/safe/release-follow.json"; then pass "it installs what it built, at the version of the checkout, and records the checkout"
else fail "the installation: rc=$RC $(cat "$W/out" "$W/err")"; fi
# No LD_PRELOAD acts on a program without an interpreter and a dynamic section, and no test parameter reaches one that has no reader for it.
if ( cd "$ROOT" && GOCACHE="${SAFE_TEST_GO_CACHE:-$W/go/go-build}" "$GO" run tests/go/checkstatic.go "$BIN/safe-core" ) >"$W/out" 2>&1; then pass "the program it installs is static, and is no test build"
else fail "the installed program: $(cat "$W/out")"; fi

installed() { ( cd "$H" && find . -type f -o -type l | LC_ALL=C sort | xargs -r -d '\n' sha256sum ); }
before="$(installed)"
mv "$SRC/cmd/safe-core/main.go" "$W/main.go"; printf 'package main\n\nfunc main() { missing() }\n' > "$SRC/cmd/safe-core/main.go"
run "$SRC/install.sh" "${args[@]}"
if [[ $RC == 1 && "$(tail -n 1 "$W/err")" == "install: the build failed."*"; nothing was changed" && "$(installed)" == "$before" && -z "$(find "$H/.cache" -maxdepth 1 -name 'safe-build.*')" ]]; then
  pass "a build that fails is a refusal; the installation that was there is whole and nothing is left"
else fail "a failed build: rc=$RC $(tail -n 5 "$W/err")"; fi
mv "$W/main.go" "$SRC/cmd/safe-core/main.go"

mkdir -p "$W/slow"
printf '#!/usr/bin/env bash\nprintf "%%s" "$$" > %q.new; mv %q.new %q; exec sleep 60\n' "$W/building" "$W/building" "$W/building" > "$W/slow/go"; chmod 0755 "$W/slow/go"
env -i HOME="$H" PATH="$W/slow:/usr/bin:/bin" setsid "$SRC/install.sh" "${args[@]}" >"$W/out" 2>"$W/err" </dev/null & group=$!
for (( i = 0; i < 300; i++ )); do [[ -e "$W/building" ]] && break; sleep 0.1; done
if [[ -e "$W/building" ]]; then
  kill -TERM -- "-$group"; RC=0; wait "$group" || RC=$?
  if [[ $RC == 143 && "$(installed)" == "$before" && -z "$(find "$H/.cache" -maxdepth 1 -name 'safe-build.*')" ]] && ! kill -0 "$(cat "$W/building")" 2>/dev/null; then
    pass "a build that is stopped changes nothing and leaves nothing"
  else fail "a stopped build: rc=$RC $(cat "$W/err")"; fi
else fail "the build never started: $(cat "$W/err")"; wait "$group" || true; fi

# --- the uninstaller --------------------------------------------------------------------------------------------------------------------------------------------
CASE_PATH="/usr/bin:/bin" run env GOTOOLCHAIN=nowhere PATH="$W/none" "$SRC/uninstall.sh" --home-dir "$H"
if [[ $RC == 0 && ! -e "$BIN/safe" && ! -e "$BIN/safe-core" && -d "$H/.config/safe" ]]; then pass "uninstall.sh starts the program that is installed, and needs no Go"
else fail "uninstall by the installed program: rc=$RC $(cat "$W/out" "$W/err")"; fi
run "$SRC/install.sh" "${args[@]}" --no-wrappers
printf '#!/usr/bin/env bash\nexit 1\n' > "$W/broken"; chmod 0755 "$W/broken"; mv -f "$W/broken" "$BIN/safe-core"
run "$SRC/uninstall.sh" "${args[@]}"
if [[ $RC == 0 && ! -e "$BIN/safe" && -z "$(find "$H/.cache" -maxdepth 1 -name 'safe-build.*')" ]]; then pass "where the installed program does not answer, uninstall.sh builds one"
else fail "uninstall by a built program: rc=$RC $(ls -l "$BIN") $(cat "$W/out" "$W/err")"; fi
mkdir -p "$W/rel"; printf '#!/bin/sh\n: > "%s/started"\n' "$W" > "$W/rel/safe-core"; chmod 0755 "$W/rel/safe-core"
(cd "$W" && run "$SRC/uninstall.sh" --home-dir "$H" --bin-dir ./rel; printf '%s\n' "$RC" > "$W/rc")
if [[ "$(cat "$W/rc")" == 100 && ! -e "$W/started" ]]; then pass "a program under a relative --bin-dir is not started"
else fail "relative --bin-dir: rc=$(cat "$W/rc") $(cat "$W/err")"; fi

finish
