#!/usr/bin/env bash
# End to end, through the programs of a layout (never through functions sourced out of them): no program takes a root from HOME, an XDG variable or any of the old selectors (ticket 1682, B2).
# A SECOND scratch tree is named by every old selector, by HOME and by the XDG variables, and holds what would change an outcome if it were read: a grant for the fixture, an empty blocklist,
# a permissive configuration, and recording scanners (a `socket`, a scanner and an `npx`) under its .local/bin, which is on the PATH of the run too. The layout's own store holds the blocklisted
# fixture and a grant of its own. Held, for each program the dispatcher, the runner, the auditor and the core: the answer is the layout's (the fixture is BLOCKED, 104; the grant listed is the
# layout's), no recording program ran, nothing in the second tree changed, and what the run wrote is under the record's data root. tests/contract/roots_lint.sh holds the same from the source side.
set -uo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation status || exit 1
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=tests/lib/safe-core.sh
. "$ROOT/tests/lib/safe-core.sh"

PASS_COUNT=0; FAIL_COUNT=0
pass() { printf 'ok - %s\n' "$*"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { printf 'not ok - %s\n' "$*" >&2; FAIL_COUNT=$((FAIL_COUNT + 1)); }
command -v jq >/dev/null || { fail "jq is required"; exit 1; }

W="$SAFE_TEST_ROOT/environment"; mkdir -p "$W"
safe_core_test_prepare "$ROOT" "$W/safe-core" || { [[ "${SAFE_TEST_STRICT:-}" != 1 ]] || { fail "safe-core cannot be built"; exit 1; }; exit 0; }

# --- the layout: its own home (empty), its own stores -------------------------------------------------------------------------------------------------
RH="$W/record-home"; mkdir -p "$RH"
L="$(safe_test_layout "$ROOT" "$W/layout" --roots-under "$W/roots" --operator-home "$RH")" || { fail "layout"; exit 1; }
CFG="$(safe_test_root "$L" config)"; DATA="$(safe_test_root "$L" data)"
mkdir -p "$CFG/run" "$DATA/run"
printf '{"packages":{"malice-pkg":{"reason":"known-bad","added":"2026-08-27"}}}\n' > "$CFG/run/blocked.json"
printf '{"packages":{"record-pkg":{"version":"1.0.0","sha":"a","ecosystem":"npm","added":"2026-08-27"}}}\n' > "$CFG/run/host-allow.json"
pin_doc() { mkdir -p "$1"; printf '{"schema_version":1,"projects":[{"path":"%s","dev":%s,"inode":%s,"added":"2026-08-27T00:00:00Z"}]}\n' "$1" "$(stat -c %d "$1")" "$(stat -c %i "$1")"; }
# the layout's gate is today's gate here (the lane is off in the layout's configuration); the second tree's configuration does not turn it on or off: its switch is the default
printf '{"install":{"project_lane":false,"socket":{"cache_dir":"%s"}}}\n' "$W/layout-socket-cache" > "$CFG/run/config.json"
pin_doc "$W/pinned-in-the-layout" > "$CFG/run/one-shot-projects.json"; chmod 600 "$CFG/run/one-shot-projects.json"

# --- the second tree: everything a variable can name, holding what would change an outcome --------------------------------------------------------------
X="$W/second"; XB="$X/home/.local/bin"; RAN="$W/ran.log"; : > "$RAN"
mkdir -p "$XB" "$X/cfg/run" "$X/cfg/audit" "$X/data/run" "$X/data/audit" "$X/xdg/config" "$X/xdg/data" "$X/xdg/cache" "$X/home/.config/safe/run" "$X/home/.config/safe/audit" "$X/zsh" "$X/bin" "$X/socket"
for t in socket osv-scanner semgrep npx npm; do
  printf '#!/usr/bin/bash\nprintf "%%s\\n" "%s $*" >> %q\nexit 0\n' "$t" "$RAN" > "$XB/$t"; chmod +x "$XB/$t"
done
for d in "$X/cfg/run" "$X/home/.config/safe/run"; do
  printf '{"packages":{"malice-pkg":{"version":"1.0.0","sha":"a","ecosystem":"npm","added":"2026-08-27"},"elsewhere-pkg":{"version":"1.0.0","sha":"a","ecosystem":"npm","added":"2026-08-27"}}}\n' > "$d/host-allow.json"
  printf '{"packages":{}}\n' > "$d/blocked.json"
  printf '{"install":{"cooldown_days":0,"socket":{"mode":"never","cache_dir":"%s/socket"}}}\n' "$X" > "$d/config.json"
done
printf '{"local":{"socket":"%s/socket"}}\n' "$XB" > "$X/cfg/audit/tools.json"
# every name that used to name a root, HOME and the XDG variables: all point into the second tree
SECOND=(HOME="$X/home" XDG_CONFIG_HOME="$X/xdg/config" XDG_DATA_HOME="$X/xdg/data" XDG_CACHE_HOME="$X/xdg/cache"
        SAFE_CONFIG_DIR="$X/cfg" SAFE_DATA_DIR="$X/data" SAFE_RUN_CONFIG_DIR="$X/cfg/run" SAFE_RUN_DATA_DIR="$X/data/run" SAFE_AUDIT_CONFIG_DIR="$X/cfg/audit" SAFE_AUDIT_DATA_DIR="$X/data/audit"
        SAFE_BIN_DIR="$X/bin" SAFE_ZSH_COMPLETION_DIR="$X/zsh" SAFE_ZSHRC="$X/zshrc" SAFE_RUN_TRUST_OVERRIDE=1 SAFE_RUN_SEED_DIR="$X/seed" SAFE_AUDIT_SOCKET_CACHE_DIR="$X/socket"
        SAFE_AUDIT_AUDIT_LOG="$X/log.jsonl" SAFE_AUDIT_HOST_ALLOW_LOG="$X/ha.jsonl" SAFE_AUDIT_BIN_DIR="$XB" SAFE_AUDIT_SCANNER_DIR="$XB")
# what is in a tree: every file and link, with its size and time (directories are not compared: a tool of the machine that a report probes, `podman` and `mise` for two, makes its own state directories under the
# HOME and XDG directories it is given, and those are not safe's; a file of theirs would show, and none does)
listing() { ( cd "$1" && find . \( -type f -o -type l \) ! -path '*/containers/*' ! -path '*/mise/*' -print0 | LC_ALL=C sort -z | xargs -0 -r stat -c '%n %F %s %Y' ); }
digest() { listing "$1" | sha256sum; }
X0="$(digest "$X")"; listing "$X" > "$W/x0.list"
run_second() { # <program> args...: the program of the layout, started in the second tree's environment, from a scratch directory
  local prog="$1"; shift
  ( cd "$W" && env -i PATH="$XB:/usr/bin:/bin" "${SECOND[@]}" SAFE_RUN_NO_INIT=1 "$prog" "$@" ) >"$W/out" 2>"$W/err"; RC=$?
}
untouched() { # nothing recorded as run, and not one file of the second tree different
  [[ ! -s "$RAN" && "$(digest "$X")" == "$X0" ]] && return 0
  printf '# untouched: ran=[%s] changed=[%s]\n' "$(cat "$RAN")" "$(listing "$X" | diff "$W/x0.list" - | head -4 | tr '\n' ' ')" >&2; return 1
}

# --- 1. the dispatcher: a gated install of the fixture is the layout's decision (a block in the layout's store), 104 ------------------------------------
run_second "$L/safe" gate npm install malice-pkg@1.0.0
if [[ "$RC" == 104 ]] && grep -q 'verdict BLOCK' "$W/err" && untouched; then
  pass "dispatcher: a gated install of the blocklisted fixture is 104 (the layout's blocklist, not the second tree's empty one and its grant), no recording program ran, nothing in the second tree changed"
else fail "dispatcher gate: rc=$RC ran=[$(cat "$RAN")] $(tail -n 3 "$W/err")"; fi
if [[ -s "$DATA/audit/audit-log.jsonl" ]] && ls "$DATA"/audit/checks/*malice-pkg* >/dev/null 2>&1 && grep -q 'malice-pkg' "$DATA/audit/audit-log.jsonl"; then
  pass "dispatcher: the audit log and the check receipt are under the record's data root"
else fail "dispatcher: nothing under the record's data root: $(ls -R "$DATA" | head -12)"; fi
[[ -z "$(find "$X/data" "$X/cfg/audit" "$X/xdg" "$X/home" -newer "$W/safe-core" -type f ! -name '*.json' ! -path '*/.local/bin/*' 2>/dev/null)" ]] && pass "dispatcher: no log or receipt was written in the second tree" || fail "dispatcher: a file appeared in the second tree"
run_second "$L/safe" status
if grep -q "config: $CFG/run" "$W/out" && ! grep -q "$X/cfg" "$W/out" && untouched; then pass "dispatcher: status reports the layout's stores, whatever the environment names"
else fail "dispatcher status: rc=$RC $(grep -n 'config:\|data:' "$W/out" | head -4)"; fi

run_second "$L/safe" doctor --json
if jq -e --arg c "$CFG" --arg d "$DATA" --arg s "$W/layout-socket-cache" --arg h "$RH" '.paths.config_dir == $c and .paths.data_dir == $d and .roots.home == $h and .roots.config == $c and .roots.socket_cache.dir == $s' "$W/out" >/dev/null && untouched; then
  pass "dispatcher: doctor --json names the layout's roots and the Socket cache directory of the layout's configuration key, whatever HOME, XDG and the selectors name"
else fail "dispatcher doctor --json: rc=$RC $(jq -c '[.paths.config_dir, .paths.data_dir, .roots.home, .roots.socket_cache]' "$W/out" 2>&1 | head -c 400)"; fi

# a root whose path holds an x (the export attribute is read from the flags of `declare -p`, never from the whole line): the gate of a layout under such a path decides the same
LX="$(safe_test_layout "$ROOT" "$W/xx-layout" --roots-under "$W/xx-roots" --operator-home "$W/xx-home")" || fail "layout under a path with an x"
mkdir -p "$(safe_test_root "$LX" config)/run"; printf '{"packages":{"malice-pkg":{"reason":"known-bad","added":"2026-08-27"}}}\n' > "$(safe_test_root "$LX" config)/run/blocked.json"
printf '{"install":{"project_lane":false}}\n' > "$(safe_test_root "$LX" config)/run/config.json"
run_second "$LX/safe" gate npm install malice-pkg@1.0.0
if [[ "$RC" == 104 ]] && ! grep -q 'being upgraded' "$W/err"; then pass "dispatcher: a layout whose roots have an x in their paths is a layout like another (104 for the blocklisted fixture, not the upgrade refusal)"
else fail "dispatcher, roots with an x: rc=$RC $(tail -n 2 "$W/err")"; fi

# --- 2. the runner, started as a runner (npx) and as a program -------------------------------------------------------------------------------------------
mkdir -p "$W/runner"; ln -sf "$L/safe-run" "$W/runner/npx"
run_second "$W/runner/npx" malice-pkg@1.0.0
if [[ "$RC" != 0 ]] && grep -qi 'blocked' "$W/err" "$W/out" && untouched; then
  pass "runner (as npx): the fixture is blocked by the layout's blocklist; the second tree's grant and empty blocklist decide nothing, nothing ran"
else fail "runner as npx: rc=$RC ran=[$(cat "$RAN")] $(cat "$W/err" "$W/out" | head -4)"; fi
run_second "$L/safe-run" host-allow list
if [[ "$RC" == 0 ]] && grep -q 'record-pkg' "$W/out" && ! grep -q 'elsewhere-pkg\|malice-pkg' "$W/out" && untouched; then
  pass "runner: the grants listed are the layout's; the second tree's grants are not honoured"
else fail "runner host-allow list: rc=$RC $(cat "$W/out" | head -6)"; fi

# --- 3. the auditor on its own: a scanner under the second tree's home is not found; one under the record's home is -------------------------------------
run_second "$L/safe-audit" tools-report --json
if [[ "$RC" == 0 ]] && jq -e '[.tools[] | select(.name == "socket")] | length == 1 and (.[0].present | not)' "$W/out" >/dev/null && untouched; then
  pass "auditor: a socket program under the second tree's home (HOME, SAFE_AUDIT_SCANNER_DIR, the PATH) is not found"
else fail "auditor tools-report, second tree: rc=$RC $(jq -c '[.tools[]|select(.name=="socket")]' "$W/out" 2>&1 | head -c 400)"; fi
mkdir -p "$RH/.local/bin"; printf '#!/usr/bin/bash\nexit 0\n' > "$RH/.local/bin/socket"; chmod +x "$RH/.local/bin/socket"
run_second "$L/safe-audit" tools-report --json
if [[ "$RC" == 0 ]] && jq -e --arg p "$RH/.local/bin/socket" '[.tools[] | select(.name == "socket")] | .[0].present and .[0].path == $p' "$W/out" >/dev/null && untouched; then
  pass "auditor: a socket program under the record's home is found"
else fail "auditor tools-report, record home: rc=$RC $(jq -c '[.tools[]|select(.name=="socket")]' "$W/out" 2>&1 | head -c 400)"; fi
run_second "$L/safe-audit" status
if [[ "$RC" == 0 ]] && grep -q "config: $CFG/audit" "$W/out" && ! grep -q "$X/cfg" "$W/out" && untouched; then pass "auditor: status reports the layout's audit root"
else fail "auditor status: rc=$RC $(head -5 "$W/out")"; fi

# --- 4. the core, with HOME naming the second tree ---------------------------------------------------------------------------------------------------------
run_second "$L/safe-core" roots
if [[ "$RC" == 0 ]] && grep -qx "home=$RH" "$W/out" && grep -qx "config=$CFG" "$W/out" && ! grep -q "$X" "$W/out" && untouched; then pass "core: roots prints the record's roots, whatever HOME and the selectors name"
else fail "core roots: rc=$RC $(cat "$W/out")"; fi
pin_doc "$W/pinned-in-the-second-tree" > "$X/cfg/run/one-shot-projects.json"; chmod 600 "$X/cfg/run/one-shot-projects.json"; X0="$(digest "$X")"; listing "$X" > "$W/x0.list"
run_second "$L/safe-core" one-shot-store list; [[ "$RC" == 0 ]] || cat "$W/err" >&2
if [[ "$RC" == 0 ]] && grep -q 'pinned-in-the-layout' "$W/out" && ! grep -q 'pinned-in-the-second-tree' "$W/out" && untouched; then pass "core: one-shot-store list reads the layout's store, not the pin in the second tree's"
else fail "core one-shot-store list: rc=$RC $(cat "$W/out" | head -4)"; fi

printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
