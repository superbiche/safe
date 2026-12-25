#!/usr/bin/env bash
# What the programs run, and where they look for it (ticket 1682, B1).
#
# The programs set their own PATH (/usr/bin:/bin) at their entry and keep the caller's PATH aside; share/tools.list is the one list
# of what they run, with a class per tool (plain: the system directories only; delegate and project: the caller's PATH; probed: the tool cache and the install
# directories, never the caller's PATH). Held three ways:
#   1. a static lint: a program looks nothing up itself and starts by name only what the list holds; each rule has a fixture that fails it;
#   2. a recording shim for EVERY plain name of the list, first on the caller's PATH, over the main flows of a real installation (a gated install, a pass-through,
#      an audit, a doctor, a status): none ran;
#   3. the missing-tool refusal, the real floor of the deadlines, and the doctor's per-tool report.
# The installer's own checks are in tests/install/setup.sh and tests/install/bootstrap.sh.

set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation status || exit 1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PASS_COUNT=0
FAIL_COUNT=0
pass() { printf 'ok - %s\n' "$*"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { printf 'not ok - %s\n' "$*" >&2; FAIL_COUNT=$((FAIL_COUNT + 1)); }
finish() { printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"; [[ "$FAIL_COUNT" -eq 0 ]]; }

TEST_ROOT="$(mktemp -d)"
safe_test_compose_exit_trap "rm -rf \"\$TEST_ROOT\""

# ---- 1. the list, and how a program starts a tool ------------------------------------------------------------------------------------------------
# lint_tool_starts <root>: the entry (internal/host) empties the environment and sets PATH to the system directories; so a program that never sets PATH again and looks nothing
# up itself finds a tool given by its name there alone. A tool started by its name is on share/tools.list.
lint_tool_starts() {
  local root="$1" name
  ( cd "$root" && grep -rnE 'exec\.LookPath\(|Setenv\("PATH"' cmd internal --include='*.go' | grep -v '_test\.go:' ) || true
  while IFS= read -r name; do
    [[ "$name" != bash ]] || continue   # what starts install.sh of a release (internal/dispatch); a machine without it has no use for that script
    awk -F'\t' -v n="$name" '$1 == n { found = 1 } END { exit !found }' "$ROOT/share/tools.list" || printf 'not on share/tools.list: %s\n' "$name"
  done < <(cd "$root" && grep -rhoE '\bh\.Command\([A-Za-z.()]+, "[a-z][^"]*"|exec\.Command\("[a-z][^"]*"|\btool\("[a-z][^"]*"\)' cmd internal --include='*.go' --exclude='*_test.go' --exclude='*_safetest.go' | sed -E 's/^[^"]*"([^"]*)".*/\1/' | LC_ALL=C sort -u)
}
out="$(lint_tool_starts "$ROOT")"
if [[ -z "$out" ]]; then pass "lint: no program looks a tool up or changes its PATH, and each tool started by its name is on share/tools.list"; else printf '%s\n' "$out" >&2; fail "lint: how a program starts a tool"; fi
for fixture in 'x, _ := exec.LookPath("git")' 'os.Setenv("PATH", caller)' 'h.Command(ctx, "unlisted-tool", "-x")' 'exec.Command("unlisted-tool")'; do
  mutant="$TEST_ROOT/tool-start-mutant"; mkdir -p "$mutant/cmd/x" "$mutant/internal"; printf 'package x\n%s\n' "$fixture" > "$mutant/cmd/x/x.go"
  [[ -n "$(lint_tool_starts "$mutant")" ]] && pass "lint mutation: '$fixture' is seen" || fail "lint mutation: '$fixture' is not seen"
done

# the tools list: every row has seven columns and a known class; every plain tool the layout needs exists in the two directories on this machine (what the installer checks)
bad=""
while IFS=$'\t' read -r n c p pd w nb rep extra; do
  [[ -z "$n" || "$n" == \#* ]] && continue
  case "$c" in plain|delegate|project|probed) ;; *) bad+=" $n(class $c)" ;; esac
  [[ -n "$p" && -n "$pd" || "$c" != plain ]] || bad+=" $n(no package)"
  case "$w" in start|use) ;; *) bad+=" $n(when $w)" ;; esac
  [[ -n "$nb" && "$rep" =~ ^(needs|-)$ && -z "$extra" ]] || bad+=" $n(columns)"
done < "$ROOT/share/tools.list"
[[ -z "$bad" ]] && pass "tools list: every row has a name, a known class, both packages for a plain tool, a start/use column, a needed-by text and a report flag" || fail "tools list rows:$bad"
caller_class="$(awk -F'\t' '$1 !~ /^#/ && ($2=="delegate" || $2=="project") {print $1}' "$ROOT/share/tools.list" | sort | paste -sd' ')"
[[ "$caller_class" == "bun cargo composer corepack go mise node npm pip pip3 pn pnpm pnpx pnx uv vp vpx yarn yarnpkg" ]] && pass "tools list: what is found on the caller's PATH is the eighteen delegates and node, nothing else ($caller_class)" || fail "tools list: the caller's PATH class is: $caller_class"
for forbidden in podman python3 socket; do
  cls="$(awk -F'\t' -v t="$forbidden" '$1==t {print $2}' "$ROOT/share/tools.list")"
  [[ "$cls" != delegate && "$cls" != project ]] && pass "tools list: $forbidden (class ${cls:-none}) is not looked up on the caller's PATH" || fail "tools list: $forbidden is on the caller's PATH class"
done

# ---- 2. a real installation ----------------------------------------------------------------------------------------------------------------------
if ! command -v jq >/dev/null 2>&1; then printf 'SKIP: jq is unavailable\n'; finish; exit; fi
# shellcheck source=tests/lib/real-tool.sh
. "$ROOT/tests/lib/real-tool.sh"
# shellcheck source=tests/lib/safe-core.sh
. "$ROOT/tests/lib/safe-core.sh"
if ! real_tool go >/dev/null 2>&1; then printf 'SKIP: no real Go toolchain to build the program with\n'; finish; exit; fi
safe_core_test_prepare "$ROOT" "$TEST_ROOT/layout-core" || exit 1
LAYOUT_CORE="$SAFE_TEST_CORE"

INST="$TEST_ROOT/inst"; mkdir -p "$INST"
BIN="$INST/.local/bin"
STUBS="$TEST_ROOT/stubs"; MARK="$TEST_ROOT/ran"; SHIMS="$TEST_ROOT/shims"; mkdir -p "$STUBS" "$MARK" "$SHIMS"
printf '#!/usr/bin/env bash\nprintf "REAL npm %%s\\n" "$*" >> %q\nexit 0\n' "$TEST_ROOT/delegated" > "$STUBS/npm"; chmod +x "$STUBS/npm"
if ! safe_test_install "$ROOT" "$TEST_ROOT/installer" "$INST" --run --audit --wrappers >"$TEST_ROOT/install.log" 2>&1; then
  tail -n 20 "$TEST_ROOT/install.log" >&2; fail "the installer could not be run into the isolated home"; finish; exit 1
fi
RUN_CONFIG="$INST/.config/safe/run"; mkdir -p "$RUN_CONFIG"
printf '{"packages":{"blockme":{"reason":"harness blocklist"}}}\n' > "$RUN_CONFIG/blocked.json"
# from here the installed copies are the suite's own: the refusing curl stands in front of the system directories (no network in this suite)
safe_test_deny_network "$BIN" "$TEST_ROOT/netdeny" || { fail "the installed copies could not be given the refusing curl"; finish; exit 1; }

# a recording shim for EVERY plain name, first on the caller's PATH
plain_names="$(awk -F'\t' '$1 !~ /^#/ && $2=="plain" {print $1}' "$ROOT/share/tools.list")"
for n in $plain_names; do
  # the shim records its run, then runs the real tool (so a flow that wrongly reached it still finishes: the mark is the verdict)
  printf '#!/usr/bin/bash\nprintf "%%s\\n" %q >> %q\nexec /usr/bin/%s "$@"\n' "$n" "$MARK/ran" "$n" > "$SHIMS/$n"
  chmod +x "$SHIMS/$n"
done
# a C compiler is not a plain tool of the list, but a build that uses cgo starts one found on the caller's PATH: recorded too
for n in gcc cc c99; do printf '#!/usr/bin/bash\nprintf "%%s\n" %q >> %q\nexec /usr/bin/%s "$@"\n' "$n" "$MARK/ran" "$n" > "$SHIMS/$n"; chmod +x "$SHIMS/$n"; done
CALLER_PATH="$SHIMS:$BIN:$STUBS:/usr/bin:/bin"
gated() { # <command...>: exit status; stdout/stderr in $TEST_ROOT/out, err
  local rc=0
  : > "$TEST_ROOT/delegated"; : > "$MARK/ran"
  ( cd "$TEST_ROOT" && env -i HOME="$INST" PATH="$CALLER_PATH" LANG=C TMPDIR="$TEST_ROOT" "$@" </dev/null >"$TEST_ROOT/out" 2>"$TEST_ROOT/err" ) || rc=$?
  printf '%s' "$rc"
}
none_ran() { # <label>
  if [[ ! -s "$MARK/ran" ]]; then pass "$1: none of the $(wc -w <<<"$plain_names") shims ran"; else fail "$1: shims ran: $(sort -u "$MARK/ran" | paste -sd' ')"; fi
}
rc="$(gated npm install -g blockme)"
[[ "$rc" == 104 && ! -s "$TEST_ROOT/delegated" ]] && pass "gated install of the blocklisted fixture: refused (104) with every plain name shimmed first on PATH" || fail "gated install: exit $rc; $(tail -n 2 "$TEST_ROOT/err")"
none_ran "gated install (refused)"
# the dispatcher's own install route (`safe install --host`) asks the auditor itself, not through the library: the same shims, the same refusal
rc="$(gated "$BIN/safe" install --host --yes blockme@1.0.0)"
[[ "$rc" == 104 && ! -s "$TEST_ROOT/delegated" ]] && pass "safe install --host of the blocklisted fixture: refused (104), nothing delegated" || fail "safe install --host: exit $rc; $(tail -n 2 "$TEST_ROOT/err")"
none_ran "safe install --host (refused)"
rc="$(gated npm --version)"
[[ "$rc" == 0 && "$(cat "$TEST_ROOT/delegated")" == "REAL npm --version" ]] && pass "a pass-through: the delegate (the caller's own npm) ran" || fail "pass-through: exit $rc; delegated: $(cat "$TEST_ROOT/delegated")"
none_ran "pass-through"
rc="$(gated "$BIN/safe-audit" tools-report --json)"
[[ "$rc" == 0 ]] && jq -e '.tools | length > 60' "$TEST_ROOT/out" >/dev/null && pass "safe audit tools-report --json answers" || fail "tools-report: exit $rc; $(head -c 200 "$TEST_ROOT/err")"
none_ran "audit (tools-report)"
rc="$(gated "$BIN/safe" doctor --json)"
[[ "$rc" == 0 ]] && jq -e '.tools.tools | length > 60' "$TEST_ROOT/out" >/dev/null && pass "safe doctor --json answers" || fail "doctor: exit $rc; $(head -c 200 "$TEST_ROOT/err")"
none_ran "doctor"
rc="$(gated "$BIN/safe" status)"
[[ "$rc" == 0 ]] && grep -q '^tools:' "$TEST_ROOT/out" && pass "safe status prints the tools line" || fail "status: exit $rc"
none_ran "status"
rc="$(gated "$BIN/safe-run" --version)"
none_ran "safe-run"
rc="$(gated "$BIN/safe" audit package-audit blockme@1.0.0 --ecosystem npm)"
none_ran "audit (package-audit of the blocklisted fixture, exit $rc)"

# what doctor says per tool
doc="$(env -i HOME="$INST" PATH="$CALLER_PATH" LANG=C "$BIN/safe" doctor --json)"
jq -e '[.tools.tools[] | has("name") and has("class") and has("path") and has("present") and has("package")] | all' <<<"$doc" >/dev/null && pass "doctor --json: every tool carries name, class, path, present and package" || fail "doctor --json: a tool lacks a field"
jq -e --arg deny "$TEST_ROOT/netdeny/" '[.tools.tools[] | select(.class == "plain" and .present) | .path | startswith("/usr/bin/") or startswith("/bin/") or startswith($deny)] | all' <<<"$doc" >/dev/null && pass "doctor --json: every plain tool resolved in the system directories (or the suite's own refusing curl), the shims first on PATH notwithstanding" || fail "doctor --json: a plain tool resolved elsewhere"
jq -e '[.tools.tools[] | select(.name == "npm")][0] | .class == "delegate" and (.path | endswith("/stubs/npm"))' <<<"$doc" >/dev/null && pass "doctor --json: npm (a delegate) resolved on the caller's PATH, past the gate wrapper" || fail "doctor --json: npm: $(jq -c '[.tools.tools[] | select(.name == "npm")][0]' <<<"$doc")"
jq -e '.tools.looked_up_on_caller_path | index("node") and index("npm") and (index("podman") | not) and (index("curl") | not)' <<<"$doc" >/dev/null && pass "doctor --json: what is looked up on the caller's PATH is the delegates and node" || fail "doctor --json: looked_up_on_caller_path"

# a scanner's child never gets a PATH that starts with the caller's. A scanner that is a version manager's shim (here: a link to safe's own mise wrapper) resolves to the first `mise` on its PATH:
# a stub `mise` in the layout's system directory, and a planted one first on the caller's PATH. `safe audit repo-audit` over a project that needs every scanner: the stub answers, the planted one
# never runs.
MPLANT="$TEST_ROOT/mplant"; MSTUB="$TEST_ROOT/mstub-sys"; MLINKS="$TEST_ROOT/mlinks"; mkdir -p "$MPLANT" "$MSTUB" "$MLINKS" "$TEST_ROOT/ophome-empty"
printf '#!/usr/bin/bash -p\nprintf "PLANTED-MISE as %%s\\n" "${0##*/}" >> %q\n' "$MARK/mise" > "$MPLANT/mise"; printf '#!/usr/bin/bash -p\nprintf "STUB-MISE %%s\\n" "$*" >> %q\nprintf "%%s\\n" %q\n' "$MARK/mise" '{"components":[],"metadata":{"tools":[{"name":"syft"}]},"results":[],"matches":[],"dependencies":[],"vulnerabilities":{"list":[]}}' > "$MSTUB/mise"; printf '#!/usr/bin/bash -p\nexit 0\n' > "$MPLANT/npm"; chmod +x "$MPLANT/mise" "$MSTUB/mise" "$MPLANT/npm"   # (the project's own npm, the caller's: a project audit needs one)
mkdir -p "$TEST_ROOT/scanproj"; printf '{"name":"scan-project","version":"1.0.0","lockfileVersion":3}\n' > "$TEST_ROOT/scanproj/package.json"
for t in grype osv-scanner syft pip-audit govulncheck cargo-audit; do ln -sf "$BIN/mise" "$MLINKS/$t"; done
ML="$(safe_test_layout "$ROOT" "$TEST_ROOT/layout-mise" --tools-dir "$MSTUB" --probe-dir "$MLINKS" --operator-home "$TEST_ROOT/ophome-empty")"
mkdir -p "$TEST_ROOT/miseproj"; cp "$TEST_ROOT/scanproj/package.json" "$TEST_ROOT/miseproj/"
printf 'requests==2.32.0\n' > "$TEST_ROOT/miseproj/requirements.txt"; printf 'module example.test/m\n\ngo 1.22\n' > "$TEST_ROOT/miseproj/go.mod"
printf '[package]\nname = "m"\nversion = "1.0.0"\n' > "$TEST_ROOT/miseproj/Cargo.toml"; printf 'version = 3\n\n[[package]]\nname = "m"\nversion = "1.0.0"\n' > "$TEST_ROOT/miseproj/Cargo.lock"
: > "$MARK/mise"
( cd "$TEST_ROOT" && env -i HOME="$INST" PATH="$MPLANT:/usr/bin:/bin" LANG=C SAFE_AUDIT_CONFIG_DIR="$TEST_ROOT/mise-cfg" SAFE_AUDIT_DATA_DIR="$TEST_ROOT/mise-data" "$ML.front/safe-audit" repo-audit "$TEST_ROOT/miseproj" --allow-missing-tools </dev/null >"$TEST_ROOT/mise-ra.out" 2>&1 ) || true
# (the wrapper starts a script by its path, so each scanner is known by its arguments)
mise_missing=""
while read -r t words; do grep -q -- "^STUB-MISE $words" "$MARK/mise" || mise_missing+=" $t"; done <<'EOF_WORDS'
osv-scanner scan source
syft dir:
grype sbom:
pip-audit .*-f json$
govulncheck -json ./\.\.\.$
cargo-audit audit --json --file Cargo.lock$
EOF_WORDS
if [[ -z "$mise_missing" ]] && ! grep -q PLANTED "$MARK/mise"; then pass "safe audit repo-audit with each scanner behind safe's mise wrapper: the stub mise answered for every one, the planted one first on the caller's PATH never ran"
else fail "repo-audit: scanners that did not run:$mise_missing; mise that ran: $(sort -u "$MARK/mise" | paste -sd' '); $(tail -n 4 "$TEST_ROOT/mise-ra.out" | cut -c1-200)"; fi

# A sandboxed run, whose audit after the container executes the scanner it resolves (a fake podman stands in the runner's system directory). A scanner under the HOME the caller names, one in the
# old variable's directory and the operator's own, each recording its run: only the operator's runs.
SRHOME="$TEST_ROOT/sr-op"; SRCALLER="$TEST_ROOT/sr-caller"; SRVAR="$TEST_ROOT/sr-var"; mkdir -p "$SRHOME/.local/bin" "$SRCALLER/.local/bin" "$SRVAR"
SRPOD="$TEST_ROOT/sr-podman"; mkdir -p "$SRPOD"; : > "$MARK/srun"
printf '#!/usr/bin/bash -p\ncase "$1" in image|rm|start) exit 0 ;; create) printf "%%064x\\n" 1 ;; esac\n' > "$SRPOD/podman"; chmod +x "$SRPOD/podman"
for t in syft grype; do
  for d in "$SRCALLER/.local/bin" "$SRVAR"; do printf '#!/usr/bin/bash -p\nprintf "PLANTED-%s\\n" >> %q\nprintf "{\\"matches\\":[]}\\n"\n' "$t" "$MARK/srun" > "$d/$t"; chmod +x "$d/$t"; done
  printf '#!/usr/bin/bash -p\nprintf "OPERATOR-%s\\n" >> %q\nprintf "{\\"matches\\":[]}\\n"\n' "$t" "$MARK/srun" > "$SRHOME/.local/bin/$t"; chmod +x "$SRHOME/.local/bin/$t"
done
SRL2="$(safe_test_layout "$ROOT" "$TEST_ROOT/layout-srun2" --tools-dir "$SRPOD" --operator-home "$SRHOME")"
SRCFG="$(safe_test_root "$SRL2" config)/run"; mkdir -p "$SRCFG"; printf '{"packages":{"podpkg":{}}}\n' > "$SRCFG/sandbox-known.json"
( cd "$TEST_ROOT" && env -i HOME="$SRCALLER" PATH=/usr/bin:/bin SAFE_AUDIT_SCANNER_DIR="$SRVAR" "$SRL2/safe-run" podpkg@1.0.0 </dev/null >"$TEST_ROOT/srun.out" 2>&1 ) || true
if grep -q 'OPERATOR-syft' "$MARK/srun" && ! grep -q PLANTED "$MARK/srun"; then pass "a sandboxed run: the audit after the container ran the operator's scanner and none of a caller-named HOME's or of the old variable's directory"
else fail "sandboxed run: scanners that ran: $(sort -u "$MARK/srun" | paste -sd' '); $(tail -n 3 "$TEST_ROOT/srun.out")"; fi

# SAFE_AUDIT_SCANNER_DIR selected nothing from the environment any more (ticket 1682, B1): a directory of fake scanners (grype, osv-scanner, syft, socket) and fake plain tools
# (timeout, jq, sed, curl), each recording its run, named by the variable, over a project install, a package install, `safe audit repo-audit` and a run. The result is the same
# as without the variable, and none of them ran.
ENVDIR="$TEST_ROOT/envdir"; mkdir -p "$ENVDIR" "$TEST_ROOT/scanproj" "$TEST_ROOT/ophome-empty"
for n in grype osv-scanner syft socket timeout jq sed curl; do printf '#!/usr/bin/bash -p\nprintf "%%s\\n" %q >> %q\nexit 0\n' "$n" "$MARK/envdir" > "$ENVDIR/$n"; chmod +x "$ENVDIR/$n"; done
printf '{"name":"scan-project","version":"1.0.0","lockfileVersion":3}\n' > "$TEST_ROOT/scanproj/package.json"
printf '{"name":"scan-project","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"scan-project","version":"1.0.0"}}}\n' > "$TEST_ROOT/scanproj/package-lock.json"
envdir_case() { # <label> <command...>: the same exit status and the same last stderr line with the variable as without it; nothing in the directory ran
  local label="$1"; shift; local rc_a rc_b last_a last_b
  : > "$MARK/envdir"
  rc_a="$(cd "$TEST_ROOT/scanproj" && gated "$@")"; last_a="$(tail -n 1 "$TEST_ROOT/err")"
  rc_b="$(cd "$TEST_ROOT/scanproj" && SAFE_AUDIT_SCANNER_DIR="$ENVDIR" gated "$@")"; last_b="$(tail -n 1 "$TEST_ROOT/err")"
  if [[ "$rc_a" == "$rc_b" && "$last_a" == "$last_b" && ! -s "$MARK/envdir" ]]; then pass "$label: SAFE_AUDIT_SCANNER_DIR changes nothing (exit $rc_b) and no program of the directory ran"
  else fail "$label: without the variable exit $rc_a, with it $rc_b; ran: $(sort -u "$MARK/envdir" | paste -sd' '); last line was '${last_a:0:90}', is '${last_b:0:90}'"; fi
}
gated() { # as above, with the environment of the caller carried through env -i (the variable is part of it)
  local rc=0
  : > "$TEST_ROOT/delegated"; : > "$MARK/ran"
  ( cd "${GATED_CWD:-$TEST_ROOT}" && env -i HOME="$INST" PATH="$CALLER_PATH" LANG=C TMPDIR="$TEST_ROOT" ${SAFE_AUDIT_SCANNER_DIR:+SAFE_AUDIT_SCANNER_DIR="$SAFE_AUDIT_SCANNER_DIR"} "$@" </dev/null >"$TEST_ROOT/out" 2>"$TEST_ROOT/err" ) || rc=$?
  printf '%s' "$rc"
}
GATED_CWD="$TEST_ROOT/scanproj"
# An installed program reads the passwd entry's home for its scanner directories, which on this machine is the operator's real home: every route here that can reach a scan, a detection or `socket`
# run on the installed files laid out beside an empty operator's home (safe_test_layout, with the refusing curl): the machine's own scanners and `socket` are never reached.
ELAY="$(safe_test_layout "$ROOT" "$TEST_ROOT/layout-envdir" --tools-dir "$TEST_ROOT/netdeny" --operator-home "$TEST_ROOT/ophome-empty")"
envdir_case "a project install (npm install of a project with no dependency)" "$ELAY.front/safe" gate npm -- install
envdir_case "a package install (npm install -g of a package the blocklist does not hold)" "$ELAY.front/safe" gate npm -- install -g cleanpkg@1.0.0
envdir_case "safe audit repo-audit" "$ELAY.front/safe" audit repo-audit "$TEST_ROOT/scanproj"
mkdir -p "$TEST_ROOT/runlinks"; ln -sf "$ELAY.front/safe-run" "$TEST_ROOT/runlinks/npx"
envdir_case "a run (npx of a package the blocklist does not hold)" "$TEST_ROOT/runlinks/npx" cleanpkg@1.0.0
unset GATED_CWD

# a scanner only on the caller's PATH is not found by a scan and is named
mkdir -p "$TEST_ROOT/onpath"
printf '#!/usr/bin/env bash\nprintf "scanner-ran\\n" >> %q\nprintf "{\\"results\\":[]}\\n"\n' "$MARK/scanner" > "$TEST_ROOT/onpath/osv-scanner"; chmod +x "$TEST_ROOT/onpath/osv-scanner"
# (a layout whose operator's home is an empty directory: an installed program reads the passwd entry, which on a machine of the fleet holds scanners of its own)
. "$ROOT/tests/lib/safe-core.sh"; mkdir -p "$TEST_ROOT/ophome-empty"
UNREC="$(safe_test_layout "$ROOT" "$TEST_ROOT/layout-unrec" --operator-home "$TEST_ROOT/ophome-empty")"
doc="$(env -i HOME="$INST" PATH="$TEST_ROOT/onpath:$CALLER_PATH" LANG=C "$UNREC.front/safe" doctor --json)"
jq -e '(.tools.unrecorded_on_caller_path | index("osv-scanner")) and ([.tools.tools[] | select(.name == "osv-scanner")][0] | .present == false)' <<<"$doc" >/dev/null && pass "a scanner only on the caller's PATH is not found, and doctor names it" || fail "unrecorded scanner: $(jq -c '.tools.unrecorded_on_caller_path' <<<"$doc")"
status_out="$(env -i HOME="$INST" PATH="$TEST_ROOT/onpath:$CALLER_PATH" LANG=C "$UNREC.front/safe" status 2>&1)"
grep -q 'NOT found by a scan: osv-scanner' <<<"$status_out" && pass "safe status names it too" || fail "safe status does not name the unrecorded scanner"
[[ ! -e "$MARK/scanner" ]] && pass "and the scanner on the caller's PATH never ran" || fail "the scanner on the caller's PATH ran"

# ---- 3. the refusal, the installer's check, the floor -------------------------------------------------------------------------------------------
# a copy of the installation whose system directory lacks one plain tool: the refusal names the tool, the directory and the package
NOTIME="$TEST_ROOT/notimeout-sys"; mkdir -p "$NOTIME"
for b in /usr/bin/*; do ln -s "$b" "$NOTIME/$(basename "$b")" 2>/dev/null || true; done
rm -f "$NOTIME/timeout"
COPY="$TEST_ROOT/copy"; mkdir -p "$COPY"; cp -P "$BIN"/safe "$BIN"/safe-audit "$BIN"/safe-run "$BIN"/safe-core "$COPY/"; cp "$BIN/safe-roots" "$COPY/safe-roots"; sed -i "s#^bin=.*#bin=$COPY#" "$COPY/safe-roots"
# The programs read where their tools are from the file beside them (test builds only).
copy_looks_in() { printf 'system_path=%s\n' "$1" > "$COPY/safe-test-seams"; }
copy_looks_in "$NOTIME"
rc=0; ( cd "$TEST_ROOT" && env -i HOME="$INST" PATH="$CALLER_PATH" LANG=C "$COPY/safe" gate npm -- install -g blockme </dev/null >"$TEST_ROOT/out" 2>"$TEST_ROOT/err" ) || rc=$?
last="$(tail -n 1 "$TEST_ROOT/err")"
# (the gate needs no timeout: it is the auditor behind it that names the tool, and the gate refuses after it)
if [[ "$rc" == 100 && "$last" == "safe: BLOCKED npm install"* ]] && grep -qxF "safe: BLOCKED — timeout is missing: safe looks for its tools only in $NOTIME; install coreutils, then retry; details: safe doctor" "$TEST_ROOT/err"; then pass "a plain tool the auditor misses refuses 100: a line names the tool, the directories, the package"; else fail "missing timeout: exit $rc; last line: $last"; fi
[[ ! -s "$TEST_ROOT/delegated" ]] && pass "and nothing was delegated" || fail "a delegate ran after the refusal"
# the same on a tool of the 'use' rows: the refusal comes where it is first needed (curl is not checked at start)
NOCURL="$TEST_ROOT/nocurl-sys"; mkdir -p "$NOCURL"; for b in /usr/bin/*; do ln -s "$b" "$NOCURL/$(basename "$b")" 2>/dev/null || true; done; rm -f "$NOCURL/curl"
copy_looks_in "$NOCURL"
rc=0; out="$(env -i HOME="$INST" PATH="$CALLER_PATH" LANG=C "$COPY/safe-audit" bash_probe 2>&1)" || rc=$?
rc=0; ( set +e; cd "$TEST_ROOT" && env -i HOME="$INST" PATH="$CALLER_PATH" LANG=C "$COPY/safe-audit" tools-report --json </dev/null >"$TEST_ROOT/out" 2>"$TEST_ROOT/err" ); 
jq -e '[.tools[] | select(.name == "curl")][0] | .present == false and .package == "curl"' "$TEST_ROOT/out" >/dev/null && pass "the report of a layout without curl says curl is missing and names its package, without refusing" || fail "tools-report without curl: $(head -c 200 "$TEST_ROOT/out")"

# the wrapper lines of `status` and `doctor` resolve each wrapper on the CALLER's PATH (where the operator's own bin directory is, not in /usr/bin:/bin): a healthy installation is
# reported healthy. (A plain `command -v` inside the program looks in the gate's own PATH and reports every wrapper missing.)
out="$(cd "$TEST_ROOT" && env -i HOME="$INST" PATH="$BIN:/usr/bin:/bin" LANG=C "$BIN/safe" status 2>/dev/null)" || true
if grep -qE '^wrappers: +ok \(18/18 installed in ' <<<"$out"; then pass "status: every wrapper of a healthy installation is reported installed (18/18)"; else fail "status wrappers line: $(grep '^wrappers' <<<"$out")"; fi
out="$(cd "$TEST_ROOT" && env -i HOME="$INST" PATH="$BIN:/usr/bin:/bin" LANG=C "$BIN/safe" doctor --json 2>/dev/null)" || true
if jq -e '.environment.install_wrappers.gate_wrappers_healthy == true and ([.environment.install_wrappers.gate_wrappers[]] | length == 18 and all(. == "installed"))' <<<"$out" >/dev/null 2>&1; then pass "doctor --json: the eighteen wrappers of a healthy installation are all 'installed'"; else fail "doctor --json wrappers: $(jq -c '.environment.install_wrappers.gate_wrappers // .' <<<"$out" 2>/dev/null | head -c 300)"; fi

# the commands that REPORT work with one plain tool missing, and say which. The dispatcher needs none of them; a Bash program behind it may not start without jq, and its missing-tool
# line is then the last one. Each of the six reporting commands, for tools of different kinds.
report_missing_case() { # <tool> <works|behind> <package text>
  local tool="$1" expect="$2" pkg="$3" sys="$TEST_ROOT/report-$1-sys" cmd out_rc
  mkdir -p "$sys"; for b in /usr/bin/*; do ln -s "$b" "$sys/$(basename "$b")" 2>/dev/null || true; done; rm -f "$sys/$tool"
  copy_looks_in "$sys"
  for cmd in "--version" "status" "doctor" "doctor --json" "audit tools-report" "audit tools-report --json"; do
    out_rc=0; ( set +e; cd "$TEST_ROOT" && env -i HOME="$INST" PATH="$CALLER_PATH" LANG=C "$COPY/safe" $cmd </dev/null >"$TEST_ROOT/out" 2>"$TEST_ROOT/err" ) || out_rc=$?
    if [[ "$expect" == behind && "$out_rc" != 0 ]]; then
      if [[ "$out_rc" == 100 && "$(tail -n 1 "$TEST_ROOT/err")" == "safe: BLOCKED — $tool is missing: safe looks for its tools only in $sys; install $pkg, then retry; details: safe doctor" ]]; then
        pass "safe $cmd without $tool: the missing-tool refusal of the program behind it is the last line, exit 100"
      else fail "safe $cmd without $tool: exit $out_rc, stdout $(wc -c < "$TEST_ROOT/out") bytes, stderr: $(head -c 300 "$TEST_ROOT/err")"; fi
    else
      local ok=1
      [[ "$out_rc" == 0 && -s "$TEST_ROOT/out" ]] || ok=0
      grep -q "safe: note — 1 plain tool(s) missing from $sys: $tool ($pkg);" "$TEST_ROOT/err" || ok=0
      ! grep -q 'BLOCKED' "$TEST_ROOT/err" || ok=0
      case "$cmd" in
        # doctor asks the auditor for this table: one that cannot start is said in its place
        "doctor --json") jq -e --arg t "$tool" --arg expect "$expect" '([.tools.tools[] | select(.name == $t)][0] | .present == false) or ($expect == "behind" and .tools.error == "safe audit tools-report failed")' "$TEST_ROOT/out" >/dev/null 2>&1 || ok=0 ;;
        "audit tools-report --json") jq -e --arg t "$tool" '[.tools[] | select(.name == $t)][0] | .present == false' "$TEST_ROOT/out" >/dev/null 2>&1 || ok=0 ;;
      esac
      (( ok )) && pass "safe $cmd without $tool: the whole report, exit 0, and the note names $tool" || fail "safe $cmd without $tool: exit $out_rc, stdout $(wc -l < "$TEST_ROOT/out") lines, stderr: $(head -c 300 "$TEST_ROOT/err")"
    fi
  done
}
report_missing_case tr works coreutils
report_missing_case timeout works coreutils
report_missing_case curl works curl
report_missing_case jq behind jq
# EVERY row needed at start, removed in turn from a layout's own system directory (a symlink farm of /usr/bin; the real directories are never touched): the six reporting commands, a bare
# `safe audit`, both audit version spellings on both entry points, `safe-run --version` and one gated install, each classified. A report is a full one (exit 0, output); a refusal of a Bash program is the decided single
# line, exit 100, and not one byte of output before it; nothing else is allowed: never 127, never a diagnosis that is false. The list says which rows the reports cannot be made without
# (the `report` column); `readlink`, which locates the program's own siblings, is refused by the hard-wired line.
SWEEP="$TEST_ROOT/sweep"; mkdir -p "$SWEEP/farm" "$SWEEP/ophome"
for b in /usr/bin/*; do ln -s "$b" "$SWEEP/farm/${b##*/}" 2>/dev/null || true; done
SWL="$(safe_test_layout "$ROOT" "$SWEEP/lay" --system-path "$SWEEP/farm" --operator-home "$SWEEP/ophome")"
sweep_bad=""; sweep_n=0
while IFS=$'\t' read -r n c p pd w nb rep; do
  [[ "$c" == plain && "$w" == start ]] || continue
  rm -f "$SWEEP/farm/$n"
  for cmd in "safe --version" "safe status" "safe doctor" "safe doctor --json" "safe audit tools-report" "safe audit tools-report --json" "safe audit" "safe audit -v" "safe audit --version" "safe-run --version" "safe-audit -v" "safe-audit --version" "safe gate npm -- install -g blockme"; do
    set -- $cmd; prog="$1"; shift
    out_rc=0; ( set +e; cd "$SWEEP" && env -i HOME="$INST" PATH=/usr/bin:/bin LANG=C "$SWL/$prog" "$@" </dev/null >"$SWEEP/out" 2>"$SWEEP/err" ) || out_rc=$?
    mapfile -t errlines < "$SWEEP/err"; last=""; (( ${#errlines[@]} )) && last="${errlines[${#errlines[@]}-1]}"
    refusal=0; [[ "$out_rc" == 100 && ! -s "$SWEEP/out" && "${#errlines[@]}" == 1 && "$last" == "safe: BLOCKED — $n is missing: "* ]] && refusal=1
    report=0; [[ "$out_rc" == 0 && -s "$SWEEP/out" ]] && report=1
    sweep_n=$((sweep_n + 1))
    if [[ "$prog" == safe-run || "$prog" == safe-audit ]]; then (( report )) || sweep_bad+=" [$n: $cmd: this program starts none of these tools to say its version: exit $out_rc]"
    else
      # the dispatcher starts without these tools: a program behind it may miss one, and its refusal stands on the last line, a gated install never goes through
      if [[ "$out_rc" == 100 && "$last" == "safe: BLOCKED"* ]] || { (( report )) && [[ "$cmd" != "safe gate"* ]]; }; then :; else sweep_bad+=" [$n: $cmd: neither a refusal nor a full report: exit $out_rc: $last]"; fi
    fi
  done
  ln -s "/usr/bin/$n" "$SWEEP/farm/$n"
done < "$ROOT/share/tools.list"
[[ -z "$sweep_bad" && "$sweep_n" -ge 250 ]] && pass "every row needed at start, missing in turn ($sweep_n runs of the reporting commands and a gated install): a full report, or a refusal that names what is missing; never 127" || fail "the missing-tool sweep:$sweep_bad (runs: $sweep_n)"

# a missing tool in the EXIT trap of a run that succeeded does not replace its result with a refusal (ps and sleep serve the cleanup only)
for t in ps sleep; do
  sys="$TEST_ROOT/exit-$t-sys"; mkdir -p "$sys"; for b in /usr/bin/*; do ln -s "$b" "$sys/$(basename "$b")" 2>/dev/null || true; done; rm -f "$sys/$t"
  copy_looks_in "$sys"
  rc=0; ( set +e; cd "$TEST_ROOT" && env -i HOME="$INST" PATH="$CALLER_PATH" LANG=C "$COPY/safe-audit" status </dev/null >"$TEST_ROOT/out" 2>"$TEST_ROOT/err" ) || rc=$?
  [[ "$rc" == 0 && -s "$TEST_ROOT/out" ]] && ! grep -q BLOCKED "$TEST_ROOT/err" && pass "safe-audit status without $t: the run's own result stands (the exit cleanup is best effort)" || fail "safe-audit status without $t: exit $rc: $(head -c 300 "$TEST_ROOT/err")"
done
# the state that decides this is the gate's own: a caller's value of the old name or of the new one changes nothing
copy_looks_in "$NOTIME"
rc=0; ( set +e; cd "$TEST_ROOT" && env -i HOME="$INST" PATH="$CALLER_PATH" LANG=C SAFE_TOOLS_SOFT=1 SAFE_TOOLS_REPORT=1 "$COPY/safe" gate npm -- install -g blockme </dev/null >"$TEST_ROOT/out" 2>"$TEST_ROOT/err" ) || rc=$?
[[ "$rc" == 100 ]] && grep -q 'timeout is missing' "$TEST_ROOT/err" && pass "SAFE_TOOLS_SOFT and SAFE_TOOLS_REPORT in the caller's environment change nothing: the gated command still refuses 100 for the missing tool" || fail "SAFE_TOOLS_*: exit $rc: $(tail -n 2 "$TEST_ROOT/err")"

# the deadlines: the real floor on the real installation
floor_case() { # <value> <expect line: yes|no>
  local out; out="$(env -i HOME="$INST" PATH="$CALLER_PATH" LANG=C SAFE_AUDIT_SOCKET_TIMEOUT="$1" "$BIN/safe" --version 2>&1 >/dev/null || true)"
  if [[ "$2" == yes && "$out" == "safe: SAFE_AUDIT_SOCKET_TIMEOUT=$1 is outside 5..99999 seconds; the default applies" ]]; then pass "deadline $1: the default applies and one line says so"
  elif [[ "$2" == below && "$out" == "safe: SAFE_AUDIT_SOCKET_TIMEOUT=$1 is below the 15 seconds safe uses when it is not set; a caller can lengthen a deadline, never shorten it: the default applies" ]]; then pass "deadline $1: under the default (15), the default applies and one line says so"
  elif [[ "$2" == no && -z "$out" ]]; then pass "deadline $1: accepted, silent"
  else fail "deadline $1: expected $2, stderr: $out"; fi
}
floor_case 4 yes; floor_case 0 yes; floor_case 5 below; floor_case 14 below; floor_case 15 no; floor_case 99999 no; floor_case 100000 yes; floor_case abc yes; floor_case -3 yes; floor_case 2.5 yes
floor_case "" no
# each program holds the floor ITSELF: `safe --version` runs all three, so the line above would pass with one of them lowered. `safe --help` starts no other program;
# safe-audit and safe-run are started directly, each with a variable of its own.
program_floor_case() { # <program> <argument> <variable> <value> <expect yes|no>
  local out; out="$(env -i HOME="$INST" PATH="$CALLER_PATH" LANG=C "$3=$4" "$BIN/$1" "$2" 2>&1 >/dev/null || true)"
  if [[ "$5" == yes && "$out" == "safe: $3=$4 is outside 5..99999 seconds; the default applies" ]]; then pass "$1 $2: $3=$4 gives the default and one line"
  elif [[ "$5" == below && "$out" == "safe: $3=$4 is below the "*" seconds safe uses when it is not set; a caller can lengthen a deadline, never shorten it: the default applies" ]]; then pass "$1 $2: $3=$4 is under the default: the default applies, one line"
  elif [[ "$5" == no && -z "$out" ]]; then pass "$1 $2: $3=$4 accepted, silent"
  else fail "$1 $2: $3=$4 expected $5, stderr: $out"; fi
}
for v in 4 0; do
  program_floor_case safe --help SAFE_AUDIT_SOCKET_TIMEOUT "$v" yes
  program_floor_case safe-audit --version SAFE_AUDIT_SOCKET_TIMEOUT "$v" yes
  program_floor_case safe-run --version SAFE_RUN_PREFLIGHT_TIMEOUT "$v" yes
done
program_floor_case safe --help SAFE_AUDIT_SOCKET_TIMEOUT 5 below
program_floor_case safe-audit --version SAFE_AUDIT_SOCKET_TIMEOUT 5 below
program_floor_case safe-run --version SAFE_RUN_PREFLIGHT_TIMEOUT 5 below
program_floor_case safe --help SAFE_AUDIT_SOCKET_TIMEOUT 15 no
program_floor_case safe-audit --version SAFE_AUDIT_SOCKET_TIMEOUT 15 no
program_floor_case safe-run --version SAFE_RUN_PREFLIGHT_TIMEOUT 90 no
# a layout can lower the floor, and only a layout
. "$ROOT/tests/lib/safe-core.sh"
LOW="$(safe_test_layout "$ROOT" "$TEST_ROOT/layout-low" --floor 1)"
out="$(env -i HOME="$INST" PATH="$CALLER_PATH" LANG=C SAFE_AUDIT_SOCKET_TIMEOUT=1 "$LOW/safe" --version 2>&1 >/dev/null || true)"
[[ -z "$out" ]] && pass "safe_test_layout --floor 1: the copy accepts 1; the installation above did not" || fail "layout --floor: $out"
# the adapter's deadline (milliseconds)
if node="$(real_node 2>/dev/null)"; then
  printf 'const m = await import(process.argv[2]); console.log("loaded");\n' > "$TEST_ROOT/load.mjs"
  adapter_deadline() { # <value> <expect: line|silent>
    local out; out="$(env -i HOME="$INST" PATH=/usr/bin:/bin SAFE_SCANNER_TIMEOUT_MS="$1" "$node" "$TEST_ROOT/load.mjs" "$BIN/safe-scanner.mjs" 2>&1 || true)"
    if [[ "$2" == line && "$out" == *"safe: SAFE_SCANNER_TIMEOUT_MS=$1 is outside 5000..25000 milliseconds; the default applies"* ]]; then pass "the adapter: $1 ms is outside 5000..25000, the default applies, one line"
    elif [[ "$2" == silent && "$out" == loaded ]]; then pass "the adapter: $1 ms is accepted, silent"
    else fail "adapter deadline $1 ($2): $out"; fi
  }
  adapter_deadline 3 line; adapter_deadline 500 line; adapter_deadline 4999 line; adapter_deadline 5000 silent; adapter_deadline 25000 silent; adapter_deadline 30000 line; adapter_deadline 99999 line
elif [[ "${SAFE_TEST_STRICT:-}" == 1 ]]; then fail "no node and SAFE_TEST_STRICT=1: the adapter's deadline is not held"
else pass "the adapter's deadline (SKIPPED: no node)"; fi

# (the library's two shell hops are driven by tests/contract/gate_interpreter.sh, section 4, under every vector)

# ---- 4. the caller's PATH preserves trailing newlines everywhere (ticket 2917) ------------------------------------------------------------------
# Every reader of the caller's PATH (built PATH for a started program; lookup on the caller's PATH) receives the exact bytes of
# the caller's PATH: a directory named by a trailing newline (or two) never loses its newline and turns into an empty entry (CWD).
# Controls (trailing colon, empty PATH, unset PATH) behave identically to the base. Terminal cases hold with and without CLAUDECODE=1.
NL_ROOT="$TEST_ROOT/nl-path"
NL_CWD="$NL_ROOT/cwd"
NL_OTHER="$NL_ROOT/other"
NL_EMPTY="$NL_ROOT/empty"
NL_ABSNL="$NL_ROOT/absnl/"$'\n'
NL_OPHOME="$NL_ROOT/ophome"
NL_PROBE="$NL_ROOT/probe"
mkdir -p "$NL_CWD" "$NL_CWD/"$'\n' "$NL_CWD/"$'\n\n' "$NL_OTHER" "$NL_EMPTY" "$NL_ABSNL" "$NL_OPHOME" "$NL_PROBE"

# Logging fake programs in CWD (must neither be found nor started when PATH ends in a newline-named directory)
for _t in npm npx mise osv-scanner pip-audit cargo go; do
  cat > "$NL_CWD/$_t" <<'FAKE'
#!/usr/bin/bash
printf 'CWD_FAKE %s\n' "${0##*/}" >> "${0%/*}/cwd-ran.log"
exit 0
FAKE
  chmod +x "$NL_CWD/$_t"
done
# Decoy tools in the parent of NL_ABSNL and real tools inside NL_ABSNL (catching any truncation at '\n', including read -a)
for _t in npm mise go; do
  cat > "$NL_ROOT/absnl/$_t" <<'FAKE'
#!/usr/bin/bash
printf 'DECOY %s\n' "${0##*/}" >> "${0%/*}/decoy-ran.log"
exit 0
FAKE
  chmod +x "$NL_ROOT/absnl/$_t"
  cat > "$NL_ABSNL/$_t" <<'FAKE'
#!/usr/bin/bash
printf '%q\n' "$PATH"
FAKE
  chmod +x "$NL_ABSNL/$_t"
done

# Probed scanner and delegate stubs that record the exact PATH (printf %q) they received
cat > "$NL_PROBE/osv-scanner" <<'FAKE'
#!/usr/bin/bash
case "${1:-}" in --version|version) printf 'osv-scanner 1.0.0\n'; exit 0 ;; esac
printf '{"results":[]}\n'
FAKE
cat > "$NL_PROBE/syft" <<'FAKE'
#!/usr/bin/bash
case "${1:-}" in --version|version) printf 'syft 1.0.0\n'; exit 0 ;; esac
printf '{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}\n'
FAKE
cat > "$NL_PROBE/grype" <<'FAKE'
#!/usr/bin/bash
case "$*" in
  *"--version"*|version*) printf 'grype 1.0.0\n' ;;
  *"db status"*) printf '{"schemaVersion":"6","built":"2099-01-01T00:00:00Z","valid":true}\n' ;;
  *"db update"*) ;;
  *) printf '{"matches":[]}\n' ;;
esac
FAKE
cat > "$NL_PROBE/govulncheck" <<'FAKE'
#!/usr/bin/bash
printf '%q\n' "$PATH" >> "${0%/*}/govuln-path.log"
printf '{"config":{"protocol_version":"v1.0.0"}}\n'
FAKE
cat > "$NL_OTHER/npm" <<'FAKE'
#!/usr/bin/bash
printf '%q\n' "$PATH" >> "${0%/*}/npm-path.log"
printf '{}\n'
FAKE
chmod +x "$NL_PROBE/osv-scanner" "$NL_PROBE/syft" "$NL_PROBE/grype" "$NL_PROBE/govulncheck" "$NL_OTHER/npm"

# The real repo-audit below normalizes npm output before starting govulncheck.
NL_LAY="$(SAFE_TEST_CORE="$LAYOUT_CORE" safe_test_layout "$ROOT" "$NL_ROOT/layout" --strict-env --probe-dir "$NL_PROBE" --roots-under "$NL_ROOT/roots" --operator-home "$NL_OPHOME")"

# 4a. Built PATH for a started program: exec_run_launch and dispatch_run
NL_RUNPROJ="$NL_ROOT/runproj"
mkdir -p "$NL_RUNPROJ/node_modules/.bin" "$NL_RUNPROJ/"$'\n' "$NL_RUNPROJ/"$'\n\n'
cat > "$NL_RUNPROJ/node_modules/.bin/mytool" <<'FAKE'
#!/usr/bin/bash
printf '%q\n' "$PATH"
FAKE
chmod +x "$NL_RUNPROJ/node_modules/.bin/mytool"
ln -sf "$NL_LAY/safe-run" "$NL_ROOT/npx"
for _tail in $'\n' $'\n\n'; do
  _gate="$NL_RUNPROJ/$_tail"
  cat > "$_gate/npm" <<'FAKE'
#!/usr/bin/bash
# safe-gate-wrapper v1 tool=npm
printf '%q\n' "$PATH"
FAKE
  chmod +x "$_gate/npm"
  _got="$(PATH="$_gate" "$NL_LAY/safe-run" --no-init npm --version 2>/dev/null)"
  [[ "$_got" == "$(printf '%q' "$_gate")" ]] && pass "safe-run gate PATH (${#_tail} trailing LF): lookup and delegate agree" \
    || fail "safe-run gate PATH (${#_tail} trailing LF): lookup or delegate lost bytes"
done
for _cc in "" "CLAUDECODE=1"; do
  _lbl="${_cc:-no-agent}"
  for _tail in $'\n' $'\n\n'; do
    _p="$NL_OTHER:$_tail"
    _want="$(printf '%q' "$NL_RUNPROJ/node_modules/.bin:$_p")"
    _got="$(cd "$NL_RUNPROJ" && env -i HOME="$NL_OPHOME" PATH="$_p" ${_cc:+"$_cc"} "$NL_ROOT/npx" mytool 2>/dev/null)"
    [[ "$_got" == "$_want" ]] && pass "safe-run local_bin PATH ($_lbl, ${#_tail} trailing LF): exact bytes preserved" \
      || fail "safe-run local_bin PATH ($_lbl, ${#_tail} trailing LF): got '$_got' want '$_want'"
  done
done
# Controls (trailing colon, empty PATH, unset PATH)
_got_c="$(cd "$NL_RUNPROJ" && env -i HOME="$NL_OPHOME" PATH="$NL_OTHER:" "$NL_ROOT/npx" mytool 2>/dev/null)"
_got_e="$(cd "$NL_RUNPROJ" && env -i HOME="$NL_OPHOME" PATH="" "$NL_ROOT/npx" mytool 2>/dev/null)"
_got_u="$(cd "$NL_RUNPROJ" && env -i HOME="$NL_OPHOME" "$NL_ROOT/npx" mytool 2>/dev/null)"
[[ "$_got_c" == "$(printf '%q' "$NL_RUNPROJ/node_modules/.bin:$NL_OTHER:")" \
   && "$_got_e" == "$(printf '%q' "$NL_RUNPROJ/node_modules/.bin:")" \
   && "$_got_u" == "$NL_RUNPROJ/node_modules/.bin:"* ]] \
  && pass "safe-run local_bin PATH controls (trailing colon, empty, unset): match base" \
  || fail "safe-run local_bin PATH controls: colon='$_got_c' empty='$_got_e' unset='$_got_u'"

# 4b. Built PATH for a started program: a scanner (govulncheck) and a delegate tool (npm) in a real repo-audit
NL_AUDPROJ="$NL_ROOT/audproj"
mkdir -p "$NL_AUDPROJ" "$NL_AUDPROJ/"$'\n' "$NL_AUDPROJ/"$'\n\n'
printf '{"name":"nl-proj","version":"1.0.0"}\n' > "$NL_AUDPROJ/package.json"
printf '{"name":"nl-proj","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"nl-proj","version":"1.0.0"}}}\n' > "$NL_AUDPROJ/package-lock.json"
printf 'module example.test/nl\n\ngo 1.22\n' > "$NL_AUDPROJ/go.mod"
cp "$NL_CWD/npm" "$NL_AUDPROJ/npm"; cp "$NL_CWD/go" "$NL_AUDPROJ/go"
_probe_path="$NL_PROBE:$NL_OPHOME/.local/bin:$NL_OPHOME/.npm-global/bin:$NL_OPHOME/go/bin:$NL_OPHOME/.cargo/bin:$NL_OPHOME/.local/share/mise/shims"
# A scanner gets the usual places of a toolchain, never the caller's PATH.
_want_probed="$(printf '%q' "$_probe_path:/usr/bin:/bin:/usr/local/bin:/usr/local/go/bin")"
for _cc in "" "CLAUDECODE=1"; do
  _lbl="${_cc:-no-agent}"
  for _tail in $'\n' $'\n\n'; do
    _p="$NL_OTHER:$_tail"
    : > "$NL_PROBE/govuln-path.log"; : > "$NL_OTHER/npm-path.log"; rm -f "$NL_AUDPROJ/cwd-ran.log"
    ( cd "$NL_AUDPROJ" && env -i HOME="$NL_OPHOME" PATH="$_p" ${_cc:+"$_cc"} "$NL_LAY/safe-audit" repo-audit . --deps-only --no-cache --allow-missing-tools --result-out "$NL_ROOT/ra.json" ) >/dev/null 2>&1 || true
    _want_delegate="$(printf '%q' "$_p:$_probe_path:/usr/bin:/bin")"
    _got_probed="$(head -n 1 "$NL_PROBE/govuln-path.log" 2>/dev/null || true)"
    _got_delegate="$(head -n 1 "$NL_OTHER/npm-path.log" 2>/dev/null || true)"
    if [[ "$_got_probed" == "$_want_probed" && "$_got_delegate" == "$_want_delegate" && ! -e "$NL_AUDPROJ/cwd-ran.log" ]]; then
      pass "the PATH of a scanner and of a delegate tool in repo-audit ($_lbl, ${#_tail} trailing LF): exact bytes preserved, no CWD fake ran"
    else
      fail "PATH in repo-audit ($_lbl, ${#_tail} trailing LF): probed='$_got_probed' (want '$_want_probed') delegate='$_got_delegate' (want '$_want_delegate') cwd_ran=$([[ -e "$NL_AUDPROJ/cwd-ran.log" ]] && echo YES || echo no)"
    fi
  done
done
# Controls (trailing colon, empty, unset)
: > "$NL_PROBE/govuln-path.log"; : > "$NL_OTHER/npm-path.log"
( cd "$NL_AUDPROJ" && env -i HOME="$NL_OPHOME" PATH="$NL_OTHER:" "$NL_LAY/safe-audit" repo-audit . --deps-only --no-cache --allow-missing-tools --result-out "$NL_ROOT/ra-c.json" ) >/dev/null 2>&1 || true
_got_pc="$(head -n 1 "$NL_PROBE/govuln-path.log" 2>/dev/null || true)"
_got_dc="$(head -n 1 "$NL_OTHER/npm-path.log" 2>/dev/null || true)"
: > "$NL_PROBE/govuln-path.log"
( cd "$NL_AUDPROJ" && env -i HOME="$NL_OPHOME" PATH="" "$NL_LAY/safe-audit" repo-audit . --deps-only --no-cache --allow-missing-tools --result-out "$NL_ROOT/ra-e.json" ) >/dev/null 2>&1 || true
_got_pe="$(head -n 1 "$NL_PROBE/govuln-path.log" 2>/dev/null || true)"
: > "$NL_PROBE/govuln-path.log"
( cd "$NL_AUDPROJ" && env -i HOME="$NL_OPHOME" "$NL_LAY/safe-audit" repo-audit . --deps-only --no-cache --allow-missing-tools --result-out "$NL_ROOT/ra-u.json" ) >/dev/null 2>&1 || true
_got_pu="$(head -n 1 "$NL_PROBE/govuln-path.log" 2>/dev/null || true)"
[[ "$_got_pc" == "$_want_probed" \
   && "$_got_dc" == "$(printf '%q' "$NL_OTHER::$_probe_path:/usr/bin:/bin")" \
   && "$_got_pe" == "$_want_probed" && "$_got_pu" == "$_want_probed" ]] \
  && pass "repo-audit PATH controls (trailing colon, empty, unset): match base" \
  || fail "repo-audit PATH controls: pc='$_got_pc' dc='$_got_dc' pe='$_got_pe' pu='$_got_pu'"

# 4e. Lookups with trailing-LF PATH ($NL_OTHER:$'\n'): CWD's fake is neither found nor started; controls match base
# 4e-1: the dispatcher (doctor --json, runner_links.npx)
for _cc in "" "CLAUDECODE=1"; do
  _lbl="${_cc:-no-agent}"
  rm -f "$NL_CWD/cwd-ran.log"
  _doc_nl="$(cd "$NL_CWD" && env -i HOME="$NL_OPHOME" PATH="$NL_OTHER:"$'\n' ${_cc:+"$_cc"} "$NL_LAY/safe" doctor --json 2>/dev/null | jq -r '.environment.install_wrappers.runner_links.npx | .state + ":" + (.resolved // "null")')"
  [[ "$_doc_nl" == "missing:null" && ! -e "$NL_CWD/cwd-ran.log" ]] \
    && pass "safe doctor lookup ($_lbl, trailing LF): CWD fake npx neither found nor started" \
    || fail "safe doctor lookup ($_lbl, trailing LF): got '$_doc_nl' cwd_ran=$([[ -e "$NL_CWD/cwd-ran.log" ]] && echo YES || echo no)"
done
_doc_c="$(cd "$NL_CWD" && env -i HOME="$NL_OPHOME" PATH="$NL_OTHER:" "$NL_LAY/safe" doctor --json 2>/dev/null | jq -r '.environment.install_wrappers.runner_links.npx | .state + ":" + (.resolved // "null")')"
_doc_e="$(cd "$NL_CWD" && env -i HOME="$NL_OPHOME" PATH="" "$NL_LAY/safe" doctor --json 2>/dev/null | jq -r '.environment.install_wrappers.runner_links.npx | .state + ":" + (.resolved // "null")')"
_doc_u="$(cd "$NL_CWD" && env -i HOME="$NL_OPHOME" "$NL_LAY/safe" doctor --json 2>/dev/null | jq -r '.environment.install_wrappers.runner_links.npx | .state + ":" + (.resolved // "null")')"
[[ "$_doc_c" == "ungated:./npx" && "$_doc_e" == "ungated:./npx" && "$_doc_u" == "missing:null" ]] \
  && pass "safe doctor lookup controls (trailing colon, empty, unset): match base" \
  || fail "safe doctor lookup controls: colon='$_doc_c' empty='$_doc_e' unset='$_doc_u'"

# 4e-2: the auditor's tools-report and its check of the project's own tools
for _cc in "" "CLAUDECODE=1"; do
  _lbl="${_cc:-no-agent}"
  rm -f "$NL_CWD/cwd-ran.log"
  _tr_nl="$(cd "$NL_CWD" && env -i HOME="$NL_OPHOME" PATH="$NL_OTHER:"$'\n' ${_cc:+"$_cc"} "$NL_LAY/safe-audit" tools-report --json 2>/dev/null | jq -c '{unrec: .unrecorded_on_caller_path, cargo: ([.tools[] | select(.name=="cargo")][0].present)}')"
  [[ "$_tr_nl" == '{"unrec":[],"cargo":false}' && ! -e "$NL_CWD/cwd-ran.log" ]] \
    && pass "safe-audit tools-report ($_lbl, trailing LF): CWD fake pip-audit/cargo neither found nor started" \
    || fail "safe-audit tools-report ($_lbl, trailing LF): got '$_tr_nl'"
done
_tr_c="$(cd "$NL_CWD" && env -i HOME="$NL_OPHOME" PATH="$NL_OTHER:" "$NL_LAY/safe-audit" tools-report --json 2>/dev/null | jq -c '.unrecorded_on_caller_path')"
_tr_e="$(cd "$NL_CWD" && env -i HOME="$NL_OPHOME" PATH="" "$NL_LAY/safe-audit" tools-report --json 2>/dev/null | jq -c '.unrecorded_on_caller_path')"
_tr_u="$(cd "$NL_CWD" && env -i HOME="$NL_OPHOME" "$NL_LAY/safe-audit" tools-report --json 2>/dev/null | jq -c '.unrecorded_on_caller_path')"
[[ "$_tr_c" == '["pip-audit"]' && "$_tr_e" == '["pip-audit"]' && "$_tr_u" == '[]' ]] \
  && pass "safe-audit tools-report controls (trailing colon, empty, unset): match base" \
  || fail "safe-audit controls: colon='$_tr_c' empty='$_tr_e' unset='$_tr_u'"

# Project tool checks must distinguish a newline component from CWD in both directions.
NL_NPM_BIN="$NL_ROOT/only-with-lf/"$'\n'
mkdir -p "$NL_ROOT/needs-npm" "$NL_NPM_BIN"
printf '{}\n' > "$NL_ROOT/needs-npm/package.json"
cp "$NL_CWD/npm" "$NL_NPM_BIN/npm"
rm -f "$NL_CWD/cwd-ran.log"
_npm_said_missing() { # [PATH]: whether a repo-audit started in the directory of the fakes says that npm is missing
  local -a words=(HOME="$NL_OPHOME"); [[ $# == 0 ]] || words+=(PATH="$1")
  ( cd "$NL_CWD" && env -i "${words[@]}" "$NL_LAY/safe-audit" repo-audit "$NL_ROOT/needs-npm" --deps-only --no-cache </dev/null ) >"$NL_ROOT/needs-npm.out" 2>&1 || true
  grep -q 'missing project audit tools for discovered ecosystems: npm$' "$NL_ROOT/needs-npm.out"
}
_bad=""
for _p in "$NL_EMPTY:"$'\n' "$NL_EMPTY:"$'\n\n' "$NL_EMPTY"; do _npm_said_missing "$_p" || _bad+=" $(printf %q "$_p"):not-missing"; done
_npm_said_missing || _bad+=" no-PATH:not-missing"
! _npm_said_missing "$NL_NPM_BIN" || _bad+=" $(printf %q "$NL_NPM_BIN"):missing"
if [[ -z "$_bad" && ! -e "$NL_CWD/cwd-ran.log" ]]; then
  pass "safe-audit project tools: a newline directory of the caller's PATH is read as itself, never as the current directory"
else
  fail "safe-audit project tools misread the caller's PATH:$_bad; ran: $(cat "$NL_CWD/cwd-ran.log" 2>/dev/null); $(tail -n 2 "$NL_ROOT/needs-npm.out")"
fi

# 4e-3: the runner's lookups of a gate, of a manager and of the runners to link
rm -f "$NL_CWD/cwd-ran.log" "$NL_ROOT/absnl/decoy-ran.log"
_nl_run() { # <PATH> <command...>: its exit status; its output in $NL_ROOT/lookup.out
  local rc=0 path="$1"; shift
  ( cd "$NL_CWD" && env -i HOME="$NL_OPHOME" PATH="$path" "$NL_LAY/safe-run" --no-init "$@" </dev/null ) >"$NL_ROOT/lookup.out" 2>&1 || rc=$?
  printf '%s' "$rc"
}
_bad=""
for _p in "$NL_EMPTY:"$'\n' "$NL_ABSNL" ""; do
  _rc="$(_nl_run "$_p" npm --version)"
  [[ "$_rc" != 0 ]] || _bad+=" npm:$(printf %q "$_p"):$_rc"
  _rc="$(_nl_run "$_p" status)"
  [[ "$_rc" == 0 ]] || _bad+=" status:$(printf %q "$_p"):$_rc"
done
[[ -z "$_bad" && ! -e "$NL_CWD/cwd-ran.log" && ! -e "$NL_ROOT/absnl/decoy-ran.log" ]] \
  && pass "safe-run lookups: the programs of the current directory and the decoy beside a trailing-LF directory are never started" \
  || fail "safe-run lookups:$_bad; ran: $(cat "$NL_CWD/cwd-ran.log" "$NL_ROOT/absnl/decoy-ran.log" 2>/dev/null | paste -sd' ')"

# Exercise the installed link writer with only the synthetic directory on PATH.
link_dir="$NL_ROOT/link/"$'\n'
mkdir -p "$link_dir"
printf 'fixture\n' >"$link_dir/npx"
chmod +x "$link_dir/npx"
if PATH="$link_dir" "$NL_LAY/safe-run" link >"$NL_ROOT/link.log" 2>&1 &&
   [[ -L "$link_dir/npx" && $(<"$link_dir/npx.original") == fixture ]] &&
   PATH="$link_dir" "$NL_LAY/safe-run" unlink >>"$NL_ROOT/link.log" 2>&1 &&
   [[ ! -L "$link_dir/npx" && $(<"$link_dir/npx") == fixture ]]; then
  pass "safe-run links and restores a runner in a trailing-LF directory"
else
  fail "safe-run link lost part of the caller path"
fi

# run_native_report passes the complete path only to the status collector.
# The located manager sees the system path, never the lookup path.
status_nl="$NL_ROOT/status/"$'\n'
mkdir -p "$status_nl"
printf '#!/bin/sh\nprintf "%%s\\n" "$PATH" >> "%s"\nexit 1\n' "$NL_ROOT/manager-path" >"$status_nl/mise"
chmod +x "$status_nl/mise"
if (cd "$NL_CWD" && PATH="$status_nl" "$NL_LAY/safe-run" --no-init status) >/dev/null 2>&1 &&
   [[ -s "$NL_ROOT/manager-path" && $(sort -u "$NL_ROOT/manager-path") == /usr/bin:/bin ]]; then
  pass "safe-run status finds mise inside a trailing-LF directory with a clean probe PATH"
else
  fail "safe-run status failed to locate mise or propagated its lookup PATH"
fi

finish
