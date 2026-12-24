#!/usr/bin/env bash
# The directories of Node, npm and safe's own programs whose name ENDS WITH A NEWLINE (ticket 2951). A command substitution drops every newline its
# value ends with, so a directory read through one becomes its sibling without the newline, and the sibling's programs ran. Each case lays both
# out, the real one and the sibling (a decoy that logs its start), and reads what the gate library resolves and starts. Local fakes only.
# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
source "$ROOT/tests/lib/test-isolation.sh"
safe_test_setup_isolation || exit 1
source "$ROOT/tests/lib/safe-core.sh"
W=$SAFE_TEST_ROOT/tmp
safe_core_test_prepare "$ROOT" "$W/core" || exit 1
SAFE_DIR=$(safe_test_layout "$ROOT" "$W/layout" --strict-env --roots-under "$W/roots") || exit 1
source "$ROOT/tests/lib/lib-roots.sh"
source "$SAFE_DIR/safe-gate-lib.sh"
PASS_COUNT=0 FAIL_COUNT=0
pass() { printf 'ok - %s\n' "$1"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { printf 'not ok - %s\n' "$1" >&2; FAIL_COUNT=$((FAIL_COUNT + 1)); }
# same <label> <want> <got>
same() { if [[ "$3" == "$2" ]]; then pass "$1"; else printf 'want: %q\ngot:  %q\n' "$2" "$3" >&2; fail "$1"; fi; }
NL=$'\n'
LOG=$W/started; : > "$LOG"
# program <file> <what it logs>: a program that says it was started, with the PATH it got
program() {
  mkdir -p "${1%/*}"
  printf '#!/bin/bash\nprintf "%%s %%q\\n" %q "$PATH" >> %q\n' "$2" "$LOG" > "$1"
  chmod +x "$1"
}
# cli <directory of the npm package>: npm's CLI file, as the lane follows it
cli() { mkdir -p "$1/bin"; printf '#!/usr/bin/env node\n' > "$1/bin/npm-cli.js"; chmod +x "$1/bin/npm-cli.js"; }
# resolve <caller PATH> <directory the command runs in>: the lane's Node, npm directory and first environment entry, in R_*
resolve() {
  SAFE_CALLER_PATH="$1"
  R_RC=0 SAFE_GATE_LANE_REASON="" SAFE_GATE_LANE_NODE="" SAFE_GATE_LANE_NPM_DIR="" SAFE_GATE_LANE_NPM=() SAFE_GATE_LANE_ENV=()
  cd "$2" || exit 1
  safe_gate_lane_resolve_runtime "$2" || R_RC=$?
  (( R_RC != 0 )) || safe_gate_lane_build_env || R_RC=$?
}

# 1. npm's CLI file run by the Node beside its link, in `bin<newline>`: the Node, and the first directory of the PATH every npm run gets.
A=$W/a
for tail in "$NL" "$NL$NL"; do
  n=${#tail}
  rm -rf "$A"; cli "$A/lib/node_modules/npm"
  program "$A/bin/node" sibling-node; program "$A/bin$tail/node" node
  ln -s ../lib/node_modules/npm/bin/npm-cli.js "$A/bin$tail/npm"
  resolve "$A/bin$tail" "$W"
  same "npm's CLI file in bin and $n newline(s): the lane follows it" 0 "$R_RC"
  same "npm's CLI file in bin and $n newline(s): the Node beside it" "$A/bin$tail/node" "$SAFE_GATE_LANE_NODE"
  same "npm's CLI file in bin and $n newline(s): the PATH of the lane's runs" "PATH=$A/bin$tail:/usr/local/bin:/usr/bin:/bin" "${SAFE_GATE_LANE_ENV[0]-}"
  : > "$LOG"
  safe_gate_lane_exec "$W" "${SAFE_GATE_LANE_NPM[@]}" --version >/dev/null 2>&1
  same "npm's CLI file in bin and $n newline(s): what a run of the lane starts" "node $(printf '%q' "$A/bin$tail:/usr/local/bin:/usr/bin:/bin")" "$(cat "$LOG")"
done

# 2. npm's own directory is `npm<newline>`: the modules the lane loads are read there.
B=$W/b
cli "$B/lib/node_modules/npm"; cli "$B/lib/node_modules/npm$NL"
program "$B/bin/node" node
ln -s "../lib/node_modules/npm$NL/bin/npm-cli.js" "$B/bin/npm"
resolve "$B/bin" "$W"
same "npm's CLI file: npm's directory ends with a newline" "0 $B/lib/node_modules/npm$NL" "$R_RC $SAFE_GATE_LANE_NPM_DIR"

# 3. The file npm's link names is `npm-cli.js<newline>`: that is no CLI file of npm's, and its sibling `npm-cli.js` is not what the link names.
C=$W/c
cli "$C/lib"; program "$C/bin/node" node
printf '#!/bin/bash\n' > "$C/lib/bin/npm-cli.js$NL"; chmod +x "$C/lib/bin/npm-cli.js$NL"
ln -s "../lib/bin/npm-cli.js$NL" "$C/bin/npm"
resolve "$C/bin" "$W"
same "a link to a file named npm-cli.js and a newline: its sibling is not run in its place" "2 " "$R_RC ${SAFE_GATE_LANE_NPM[*]-}"

# 4. npm found through a relative PATH entry that ends with a newline, and through one whose physical directory does.
D=$W/d
for d in "$D/tools" "$D/tools$NL"; do cli "$d/pkg"; program "$d/node" node; ln -s pkg/bin/npm-cli.js "$d/npm"; done
resolve "tools$NL" "$D"
same "a relative PATH entry that ends with a newline: the Node of that directory" "0 $D/tools$NL/node" "$R_RC $SAFE_GATE_LANE_NODE"
ln -s "tools$NL" "$D/link"
resolve "link" "$D"
same "a relative PATH entry that is a link to such a directory" "0 $D/tools$NL/node" "$R_RC $SAFE_GATE_LANE_NODE"

# 5. The version manager's shim: the directory of the launcher it names, of its Node and of its npm, and the installation directory itself.
E=$W/e
mkdir -p "$E/manager" "$E/data/shims"
printf '#!/bin/sh\n# safe-gate-wrapper v1 tool=mise\nexit 99\n' > "$E/data/shims/npm"; chmod +x "$E/data/shims/npm"
printf '#!/bin/bash\n[[ "$*" == "which npm" ]] && cat %q\n' "$E/answer" > "$E/manager/mise"; chmod +x "$E/manager/mise"
installation() { # <its directory> <its bin's name> <its npm's name>
  program "$1/$2/npm" "launcher"; program "$1/$2/node" "node"
  cli "$1/lib/node_modules/$3"
}
installation "$E/data/installs/node/1" "bin$NL" npm
program "$E/data/installs/node/1/bin/node" sibling-node; program "$E/data/installs/node/1/bin/npm" sibling-npm
printf '%s\n' "$E/data/installs/node/1/bin$NL/npm" > "$E/answer"
resolve "$E/data/shims:$E/manager" "$W"
same "a manager's launcher in bin and a newline: it and its Node" "0 $E/data/installs/node/1/bin$NL/npm $E/data/installs/node/1/bin$NL/node" "$R_RC ${SAFE_GATE_LANE_NPM[*]-} $SAFE_GATE_LANE_NODE"
installation "$E/data/installs/node/2" bin "real$NL"
cli "$E/data/installs/node/2/lib/node_modules/real"
ln -s "real$NL" "$E/data/installs/node/2/lib/node_modules/npm"
printf '%s\n' "$E/data/installs/node/2/bin/npm" > "$E/answer"
resolve "$E/data/shims:$E/manager" "$W"
same "a manager's npm whose directory ends with a newline" "0 $E/data/installs/node/2/lib/node_modules/real$NL" "$R_RC $SAFE_GATE_LANE_NPM_DIR"
F=$W/f
mkdir -p "$F/shims" "$F/store$NL"; cp "$E/data/shims/npm" "$F/shims/npm"; ln -s "store$NL" "$F/installs"
installation "$F/store$NL/node/1" bin npm
printf '%s\n' "$F/installs/node/1/bin/npm" > "$E/answer"
resolve "$F/shims:$E/manager" "$W"
same "a manager's installation directory that ends with a newline holds its own launcher" "0 $F/store$NL/node/1/bin/node" "$R_RC $SAFE_GATE_LANE_NODE"
# an answer with a `..` after a link names what the system would start, not what the spelling shows
mkdir -p "$E/data/installs/node/3" "$E/out/sub"; installation "$E/out" bin npm; ln -s "$E/out/sub" "$E/data/installs/node/3/link"
installation "$E/data/installs/node/3" bin npm
printf '%s\n' "$E/data/installs/node/3/link/../bin/npm" > "$E/answer"
resolve "$E/data/shims:$E/manager" "$W"
same "control: an answer that leaves the installation directory through a link is still refused" 2 "$R_RC"

# 6. The older routes' pin: a launcher that names `npm-cli.js<newline>` is started as it is, never as its sibling.
G=$W/g
cli "$G/lib"; program "$G/bin/node" node
program "$G/lib/bin/npm-cli.js$NL" launcher; ln -s "../lib/bin/npm-cli.js$NL" "$G/bin/npm"
pinned=$(
  safe_gate_npm_lockdiff_resolve_runtime_bounded() { printf '%s\0%s\0\0%s\0' "$G/bin/node" "$G/lib" "$G/bin/npm" > "$3"; }
  safe_gate_npm_lockdiff_pin_runtime "$W" dedupe && printf '%q ' "${SAFE_GATE_NPM_ROUTE_RUN[@]}"
  safe_gate_npm_route_unpin
)
same "the older routes start such a launcher as it is" "$(printf '%q ' "$G/bin/npm")" "$pinned"

# 7. safe-run beside the auditor, for the lane's operator-side writers and for its host-allow entry.
H=$W/h
program "$H/bin/safe-run" sibling-runner; program "$H/bin$NL/safe-run" runner; program "$H/bin$NL/safe-audit" auditor
which_runner() { safe_gate_resolve_run_bin; }
same "the lane's writers use the safe-run beside the auditor" "$H/bin$NL/safe-run" "$(safe_gate_project_lane_as_operator "$H/bin$NL/safe-audit" which_runner)"
rm "$H/bin$NL/safe-run"
got=$(safe_gate_project_lane_as_operator() { echo WRITTEN; }; safe_gate_project_lane_pinned() { :; }
  safe_gate_project_lane_host_allow "$H/bin$NL/safe-audit" grant left 1.0.0 2>/dev/null; echo "$?")
same "the lane's host-allow entry is refused when that safe-run is missing, whatever its sibling holds" 1 "$got"

# 8. The project directory the two older routes judge and start npm in.
P=$W/p
mkdir -p "$P/work/node_modules" "$P/work$NL/node_modules"
for d in "$P/work" "$P/work$NL"; do printf '{"name":"p"}\n' > "$d/package.json"; printf '{"lockfileVersion":3,"packages":{}}\n' > "$d/package-lock.json"; done
judged() { # <route function> <its arguments>: the directory the route pins its npm in, and a dot
  ( cd "$P/work$NL" || exit 1
    SAFE_VERSION=$("$SAFE_DIR/safe-core" --version) SAFE_GATE_SUBCMD_IDX=1
    safe_gate_resolve_delegate() { :; }
    safe_gate_npm_lockdiff_config_path_guard() { :; }
    safe_gate_npm_lock_only_route_admit() { :; }
    safe_gate_npm_lockdiff_pin_runtime() { printf '%s' "$1"; exit 0; }
    "$@" 2>&1 )
  printf .
}
same "npm dedupe and prune: the directory the route judges" "$P/work$NL." "$(judged safe_gate_npm_lockdiff_preflight dedupe)"
same "npm install --package-lock-only: the directory the route judges" "$P/work$NL." "$(judged safe_gate_npm_lock_only_route_in "$W/lock-only" install 1 install --package-lock-only)"

cd "$ROOT" || exit 1
printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
(( FAIL_COUNT == 0 ))
