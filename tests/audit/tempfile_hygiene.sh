#!/usr/bin/env bash
# Subprocess scratch must be reclaimed, not left in $TMPDIR after a clean run.
#
# safe-audit requests scan directories from a private Go process. Closing
# the request pipe reclaims the trees even without an exit trap. This exists
# because 1382 orphaned scratch trees once filled a workstation's /tmp. A bare
# `tmp=$(mktemp)` bypasses that owner. The file lands directly in $TMPDIR
# and no trap knows about it, so it survives every exit path including rc 0.
#
# setup-new-machines observed exactly that leak live (grype db health scratch,
# among others, left behind after `safe audit` runs exited 0). This test drives
# each formerly-leaking function under an isolated $TMPDIR and asserts that:
#   1. nothing is left directly in $TMPDIR (a bare mktemp would sit there), and
#   2. remove_scratch_dirs reclaims whatever registered scratch it did create.
#
# Hermetic: no network, no real scanners; grype is a stub, and the machine
# helpers are stubbed so the health path runs without a configured target.

set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation status || exit 1
export SAFE_TEST_FRONT_HOME=1   # the cases set HOME per case (or per command) and stage the operator's scanners, exports and Sync directory under it: the front takes it as the home of the record (a test parameter: no program reads HOME for a root)

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/report-core" || exit 1
LAYOUT_OF_THE_SUITE="$(safe_test_default_layout "$ROOT")"   # the programs this suite runs: a layout of its own (never bin/ of the checkout: that would use the checkout's shared dev roots)
SAFE_AUDIT="$(safe_test_front "$LAYOUT_OF_THE_SUITE")/safe-audit"
SAFE="$(safe_test_front "$LAYOUT_OF_THE_SUITE")/safe"

PASS_COUNT=0
FAIL_COUNT=0
pass() { printf 'ok - %s\n' "$*"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { printf 'not ok - %s\n' "$*" >&2; FAIL_COUNT=$((FAIL_COUNT + 1)); }

bash -n "$SAFE_AUDIT"

# Each case runs in its own subshell with a private $TMPDIR, sources safe-audit
# (guarded: sourcing does not run main), exercises one function, then runs the
# same cleanup the exit trap would, and finally prints how many entries remain
# directly in $TMPDIR. A leak shows up as a nonzero count.
run_case() {
  local label="$1" body="$2"
  local scratch outdir count
  scratch="$(mktemp -d)"
  outdir="$(mktemp -d)"   # caller-owned output lives here, never under $TMPDIR
  count="$(
    SAFE_TEST_AUDIT="$SAFE_AUDIT" CASE_TMP="$scratch" CASE_OUT="$outdir" CASE_BODY="$body" \
      bash -c '
        set -euo pipefail
        set -- --version
        export TMPDIR="$CASE_TMP"
        # Isolate config/data roots OUTSIDE $TMPDIR so the test never touches
        # the real audit state and any stray write cannot perturb the $TMPDIR
        # leftover count. (Sourcing is guarded and does not run main, so nothing
        # here is actually created — this is belt-and-suspenders hermeticity.)
        export HOME="$CASE_OUT/home"
        export XDG_CONFIG_HOME="$CASE_OUT/home/.config"
        export XDG_DATA_HOME="$CASE_OUT/home/.local/share"
        mkdir -p "$HOME"
        source "$SAFE_TEST_AUDIT" >/dev/null 2>&1

        # Stub the machine + scanner surface so the grype-health path runs
        # without a configured target or a real grype. grype "present" so the
        # raw-status branch (raw + captured stderr) executes.
        machine_type() { printf "local"; }
        scanner_path_for_machine() { printf "%s/grype" "$CASE_TMP"; }
        tool_cache_path() { printf "%s/grype" "$CASE_TMP"; }
        cat > "$CASE_TMP/grype" <<"STUB"
#!/usr/bin/env bash
printf "{\"valid\":true,\"built\":\"2999-01-01T00:00:00Z\",\"schemaVersion\":6}\n"
STUB
        chmod +x "$CASE_TMP/grype"

        eval "$CASE_BODY"

        # What the process-exit trap would do on a clean exit.
        remove_scratch_dirs

        # Count entries left directly in $TMPDIR (the grype stub we planted
        # lives there too, so discount it).
        left=0
        for e in "$TMPDIR"/* "$TMPDIR"/.[!.]*; do
          [ -e "$e" ] || continue
          [ "$e" = "$TMPDIR/grype" ] && continue
          left=$((left + 1))
        done
        # A `<output>.stderr` sibling beside the caller-owned output file is the
        # specific leak grype_db_health_json used to leave; it must not exist.
        for s in "$CASE_OUT"/*.stderr; do
          [ -e "$s" ] && left=$((left + 1))
        done
        printf "%s" "$left"
      '
  )"
  rm -rf "$scratch" "$outdir"
  if [[ "$count" == "0" ]]; then
    pass "$label leaves no scratch in \$TMPDIR after cleanup"
  else
    fail "$label left $count scratch ent\(ies\) in \$TMPDIR"
  fi
}

# machine_grype_db_healthy: created a bare `health` temp before delegating, and
# grype_db_health_json created a bare `raw` plus a `<output>.stderr` sibling.
run_case "machine_grype_db_healthy" 'machine_grype_db_healthy local >/dev/null 2>&1 || true'

# grype_db_health_json directly (raw + stderr), writing health JSON to a file
# inside the case scratch dir so only its own working files are under test.
run_case "grype_db_health_json" 'grype_db_health_json local "$CASE_OUT/health.out" >/dev/null 2>&1 || true'

run_release_follow_refusal_case() {
  local scratch outdir count
  scratch="$(mktemp -d)"
  outdir="$(mktemp -d)"
  count="$(
    SAFE="$SAFE" CASE_TMP="$scratch" CASE_OUT="$outdir" bash -c '
      set -euo pipefail
      export TMPDIR="$CASE_TMP" HOME="$CASE_OUT/home"
      repo="$CASE_OUT/repo"
      origin="$CASE_OUT/origin.git"
      config="$CASE_OUT/config"
      data="$CASE_OUT/data"
      bin="$CASE_OUT/bin"
      mkdir -p "$HOME" "$config" "$data" "$bin"
      git init --quiet "$repo"
      git init --bare --quiet "$origin"
      git -C "$repo" config user.name "tempfile hygiene"
      git -C "$repo" config user.email hygiene@example.invalid
      printf "1.64.1\n" > "$repo/VERSION"
      git -C "$repo" add VERSION
      git -C "$repo" commit --quiet -m base
      git -C "$repo" tag -a -m v1.64.1 v1.64.1
      git -C "$repo" remote add origin "$origin"
      git -C "$repo" push --quiet origin HEAD refs/tags/v1.64.1
      printf "1.64.2\n" > "$repo/VERSION"
      git -C "$repo" add VERSION
      git -C "$repo" commit --quiet -m candidate
      git -C "$repo" tag -a -m v1.64.2 v1.64.2
      git -C "$repo" push --quiet origin HEAD refs/tags/v1.64.2
      printf "{\"schema\":\"safe-release-follow/1\",\"checkout\":\"%s\",\"install_flags\":[\"--run\"]}\n" "$repo" > "$config/release-follow.json"
      set +e
      SAFE_CONFIG_DIR="$config" SAFE_DATA_DIR="$data" SAFE_BIN_DIR="$bin" \
        SAFE_RUN_CONFIG_DIR="$HOME/.config/safe/run" SAFE_RUN_DATA_DIR="$data/run" \
        PATH=/usr/bin:/bin "$SAFE" release follow > "$CASE_OUT/follow.out" 2>&1
      rc=$?
      set -e
      [ "$rc" -ne 0 ]
      left=0
      for entry in "$TMPDIR"/safe-release-follow.* "$TMPDIR"/safe-release-archive.*; do
        [ -e "$entry" ] || continue
        left=$((left + 1))
      done
      printf "%s" "$left"
    '
  )"
  rm -rf "$scratch" "$outdir"
  if [[ "$count" == 0 ]]; then
    pass "release follow refusal leaves no staging directories in \$TMPDIR"
  else
    fail "release follow refusal left $count staging directories in \$TMPDIR"
  fi
}

run_release_follow_refusal_case

# The runner's post-sandbox scan (ticket 2106): the SBOM syft writes and grype reads back is made by mktemp under safe's own scratch (the cache root's tmp), never a fixed name
# in the system's temporary directory that another process could know from the container id; and it is gone after the run. Driven through the real entry of a layout: a podman
# stand-in in the layout's tool directory makes the container, and the operator's syft and grype stand-ins record where the SBOM was written and read.
run_sandbox_sbom_case() {
  local d L pod oph seen cid cache out rc syft_out grype_in leftover
  d="$SAFE_TEST_ROOT/sbom"; pod="$d/tools"; oph="$d/ophome"; seen="$d/seen"
  mkdir -p "$pod" "$oph/.local/bin" "$d/proj" "$d/caller-home"; : > "$seen"
  printf -v cid '%064x' "$$"
  printf '#!/usr/bin/bash -p\ncase "$1" in image|rm|start) exit 0 ;; create) printf "%%s\\n" %q ;; esac\n' "$cid" > "$pod/podman"
  printf '#!/usr/bin/bash -p\nprintf "syft-out=%%s\\n" "$(readlink /proc/$$/fd/1)" >> %q\nprintf "{}\\n"\n' "$seen" > "$oph/.local/bin/syft"
  printf '#!/usr/bin/bash -p\nprintf "grype-in=%%s\\n" "${1#sbom:}" >> %q\nprintf "{\\"matches\\":[]}\\n"\n' "$seen" > "$oph/.local/bin/grype"
  chmod +x "$pod/podman" "$oph/.local/bin/syft" "$oph/.local/bin/grype"
  L="$(safe_test_layout "$ROOT" "$d/layout" --tools-dir "$pod" --operator-home "$oph" --roots-under "$d/roots")" || { fail "sandbox SBOM: layout"; return; }
  if [[ -f /usr/bin/podman || -f /bin/podman ]]; then
    local engine=${SAFE_TEST_MANAGER_MASKED:?}/podman exe
    for exe in /usr/bin/podman /bin/podman; do
      [[ ! -f $exe || $exe -ef $engine ]] || { fail "unmasked engine"; return; }
    done
    cat "$pod/podman" >"$engine" || return 1
  else
    # Keep exercising the standalone scratch trap on hosts without Podman.
    rm -f "$L/safe-core"
  fi
  mkdir -p "$(safe_test_root "$L" config)/run"
  printf '{"packages":{"knownpkg":{"last_version":"1.0.0","last_used":"2026-12-04","times_used":1}}}\n' > "$(safe_test_root "$L" config)/run/sandbox-known.json"
  cache="$(realpath -m -- "$(safe_test_root "$L" cache)/tmp")"
  out="$( cd "$d/proj" && env -i PATH=/usr/bin:/bin HOME="$d/caller-home" "$L/safe-run" --runner-name npx knownpkg@1.0.0 </dev/null 2>&1 )"; rc=$?
  syft_out="$(sed -n 's/^syft-out=//p' "$seen")"; grype_in="$(sed -n 's/^grype-in=//p' "$seen" | head -n1)"
  syft_out="$(realpath -m -- "$syft_out")"; grype_in="$(realpath -m -- "$grype_in")"
  leftover="$(find "$cache" -mindepth 1 2>/dev/null | wc -l)"
  if [[ "$rc" == 0 && "$syft_out" == "$cache"/* && "$grype_in" == "$syft_out" && ! -e "$syft_out" && "$leftover" == 0 && ! -e "/tmp/safe-run-sbom-${cid:0:12}.json" ]]; then
    pass "sandboxed run: the SBOM is written and read under safe's scratch (mktemp), not a fixed name in the system's temporary directory, and removed after the run (ticket 2106)"
  else
    fail "sandboxed run SBOM: rc=$rc syft-out=$syft_out grype-in=$grype_in scratch=$cache left=$leftover out=[$(printf '%s' "$out" | tail -n 3 | tr '\n' '|')]"
  fi
}
run_sandbox_sbom_case

# Lint (ticket 2106): no program of safe names a file directly in a directory every user and process shares (/tmp, /var/tmp, /dev/shm); its scratch goes through mktemp under
# safe's own scratch. A comment may name such a path; code may not. The rule has a fixture that fails it.
lint_shared_tmp_names() { grep -nE '(/tmp|/var/tmp|/dev/shm)/[^[:space:]"'"'"')]' "$@" | grep -vE '^([^:]+:)?[0-9]+:[[:space:]]*#' || true; }
shell_programs=(); for f in "$ROOT/install.sh" "$ROOT/uninstall.sh" "$ROOT/bin/safe-audit" "$ROOT/bin/safe-run" "$ROOT/lib/gate-lib.sh"; do [[ ! -f "$f" ]] || shell_programs+=("$f"); done
shared_hits="$(lint_shared_tmp_names "${shell_programs[@]}")"
if [[ -z "$shared_hits" ]]; then pass "lint: no program names a fixed file in a shared temporary directory"
else printf '%s\n' "$shared_hits" >&2; fail "lint: a program names a fixed file in a shared temporary directory"; fi
printf '    sbom_tmp="/tmp/safe-run-sbom-${container_id:0:12}.json"\n' > "$SAFE_TEST_ROOT/shared-tmp-mutant"
[[ -n "$(lint_shared_tmp_names "$SAFE_TEST_ROOT/shared-tmp-mutant")" ]] && pass "lint mutation: the old fixed SBOM name is seen" || fail "lint mutation: the old fixed SBOM name is not seen"

# Hold the actual Bash owner open until both directories exist, then end it
# with and without a chance to run its EXIT trap.
if python3 - "$SAFE_AUDIT" "$SAFE_TEST_ROOT" "${SAFE_TEST_DEFAULT_SIGNALS[@]}" <<'PY'
import os, pathlib, select, signal, subprocess, sys, tempfile, time

script = r'''
set -euo pipefail
set -- --version
source "$TEST_AUDIT" >/dev/null
install_process_cleanup_traps
new_scratch_dir a
new_scratch_dir b
printf 'scratch\n' > "$a/.hidden"
printf '%s\n' ready
IFS= read -r status
exit "$status"
'''
for action, expected in [(0, 0), (7, 7), (signal.SIGTERM, 130), (signal.SIGKILL, -9)]:
    with tempfile.TemporaryDirectory(dir=sys.argv[2]) as d:
        parent = pathlib.Path(d)
        home, scratch = parent/'home', parent/'scratch'
        home.mkdir()
        scratch.mkdir()
        sibling = scratch/'tmp.OTHER'
        sibling.mkdir()
        env = dict(os.environ, HOME=str(home), TMPDIR=str(scratch), TEST_AUDIT=sys.argv[1])
        with subprocess.Popen([*sys.argv[3:], 'bash', '-c', script], env=env, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, text=True) as p:
            try:
                assert select.select([p.stdout], [], [], 15)[0] and p.stdout.readline() == 'ready\n'
                assert len(list(scratch.iterdir())) == 3
                if isinstance(action, signal.Signals):
                    p.send_signal(action)
                else:
                    p.stdin.write(f'{action}\n')
                    p.stdin.flush()
                assert p.wait(timeout=10) == expected, (action, p.returncode)
                until = time.monotonic() + 5
                while list(scratch.iterdir()) != [sibling] and time.monotonic() < until:
                    time.sleep(.02)
                assert list(scratch.iterdir()) == [sibling], action
            finally:
                if p.poll() is None:
                    p.kill()
PY
then pass 'scan scratch follows its owner on exit, error, TERM and KILL'
else fail 'scan scratch lifetime'
fi


printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
