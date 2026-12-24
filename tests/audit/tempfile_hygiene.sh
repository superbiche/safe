#!/usr/bin/env bash
# Scratch must be reclaimed, not left in $TMPDIR: 1382 orphaned scratch trees once filled a workstation's /tmp. What a scan leaves is held by internal/treescan
# (TestAScanLeavesNothingInItsScratch, TestAnInterruptionEndsTheScan) and tests/audit/tool_resolution.sh; here are the programs that are still Bash.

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
SAFE="$(safe_test_front "$LAYOUT_OF_THE_SUITE")/safe"

PASS_COUNT=0
FAIL_COUNT=0
pass() { printf 'ok - %s\n' "$*"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { printf 'not ok - %s\n' "$*" >&2; FAIL_COUNT=$((FAIL_COUNT + 1)); }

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
shared_hits="$(lint_shared_tmp_names "$ROOT/bin/safe" "$ROOT/bin/safe-run" "$ROOT/lib/gate-lib.sh")"
if [[ -z "$shared_hits" ]]; then pass "lint: no program names a fixed file in a shared temporary directory"
else printf '%s\n' "$shared_hits" >&2; fail "lint: a program names a fixed file in a shared temporary directory"; fi
printf '    sbom_tmp="/tmp/safe-run-sbom-${container_id:0:12}.json"\n' > "$SAFE_TEST_ROOT/shared-tmp-mutant"
[[ -n "$(lint_shared_tmp_names "$SAFE_TEST_ROOT/shared-tmp-mutant")" ]] && pass "lint mutation: the old fixed SBOM name is seen" || fail "lint mutation: the old fixed SBOM name is not seen"

printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
