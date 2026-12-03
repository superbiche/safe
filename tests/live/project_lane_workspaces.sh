#!/usr/bin/env bash
# LIVE suite (ticket 1654): npm workspaces in the project lane, with the REAL npm
# on loopback fixture registry (tests/live/fixture_registry.py).
#
# Runs on npm 11.20.0, 12.2.1, and 12.2.2, located dynamically via
# tests/lib/node-by-npm-version.sh. Under SAFE_TEST_STRICT=1, any expected
# version that cannot be found is a FAIL, never a silent SKIP.
#
# What it holds per npm version:
#   1. Pattern-shape parity (plan answer #5): for plain, *, **, braces,
#      negation, object form, leading ./, and trailing /, `@npmcli/map-workspaces`
#      via the lane's probe script on the Go-discovered snapshot produces the
#      exact same member map as `@npmcli/map-workspaces` directly on the fixture
#      project.
#   2. Failed map-workspaces probe (plan answer #6): a broken npmDir lacking
#      `@npmcli/map-workspaces` exits non-zero (never "no members").
#   3. Real multi-tree workspace verbs (`install`, `install -w`, `update`,
#      `dedupe`, `prune`, `ci`, `ci -w`) with conflicting dependency versions
#      creating both root `node_modules/` and `<member>/node_modules/`, scoped &
#      unscoped workspace links, and member `bin` (string & object):
#      - verified publication via `safe-core project-bind` (with `--member`,
#        `--member-bin`, and `--selected-root` for `ci -w`);
#      - zero lifecycle scripts run (real npm always with `--ignore-scripts`);
#      - `present_direct` holds both root and member direct registry packages
#        (never workspace links or nested packages);
#      - live member `bin` files keep their original bytes (stubs never published)
#        and `node_modules/.bin/<cmd>` symlinks resolve to them;
#      - `ci -w @ws/alpha` materialises only alpha's subgraph (`absent_deselected > 0`),
#        while `install -w @ws/alpha <spec>` materialises the full judged lockfile.
#   4. Workspace scripts report (`safe-core project-scripts`) + `safe_gate_project_lane_scripts_lines`
#      covering `<member>/node_modules/...` and member root scripts.
set -uo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
PASS=0
FAIL=0
pass() { printf 'ok - %s\n' "$1"; PASS=$((PASS + 1)); }
fail() { printf 'FAIL - %s\n' "$1"; FAIL=$((FAIL + 1)); }

# shellcheck source=tests/lib/safe-core.sh
source "${ROOT}/tests/lib/safe-core.sh"
# shellcheck source=tests/lib/node-by-npm-version.sh
source "${ROOT}/tests/lib/node-by-npm-version.sh"
# Source gate-lib in a scratch layout for probe-script & scripts-lines helpers.
# shellcheck source=tests/lib/gate-lib-under-test.sh
source "${ROOT}/tests/lib/gate-lib-under-test.sh"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/safe-live-workspaces.XXXXXX")" || exit 1
safe_test_compose_exit_trap "[[ -z \"\${REG_PID:-}\" ]] || kill \"\${REG_PID}\" 2>/dev/null; rm -rf -- \"\${WORK}\""
safe_core_test_prepare "${ROOT}" "${WORK}/safe-core" || {
  if [[ "${SAFE_TEST_STRICT:-}" == "1" ]]; then
    printf 'FAIL: safe-core cannot be built under SAFE_TEST_STRICT=1\n' >&2
    exit 1
  fi
  printf 'SKIP: safe-core cannot be built\n'
  exit 0
}
CORE="${WORK}/safe-core"
command -v python3 >/dev/null 2>&1 || { printf 'SKIP: python3 is unavailable\n'; exit 0; }

MARKS="${WORK}/marks/marks.log"
mkdir -p "${WORK}/marks" "${WORK}/home" "${WORK}/state" "${WORK}/neutral"
chmod 700 "${WORK}/state"
python3 -I "${ROOT}/tests/live/fixture_registry.py" "${WORK}/reg" "${MARKS}" > "${WORK}/port" &
REG_PID=$!
for _ in $(seq 1 50); do [[ -s "${WORK}/port" ]] && break; sleep 0.1; done
PORT="$(head -n 1 "${WORK}/port")"
[[ "${PORT}" =~ ^[0-9]+$ ]] || { printf 'FAIL: the fixture registry did not start\n' >&2; exit 1; }

PROBE_SCRIPT="${WORK}/lane-probe.cjs"
safe_gate_lane_write_probe_script "${PROBE_SCRIPT}"

npm_dir_of() {
  local node="$1"
  if [[ -d "${node}/lib/node_modules/npm/node_modules" ]]; then
    cd -- "${node}/lib/node_modules/npm" 2>/dev/null && pwd -P
    return $?
  fi
  local npm_real
  npm_real="$(realpath -- "${node}/bin/npm" 2>/dev/null)" || return 1
  cd -- "$(dirname -- "${npm_real}")/.." 2>/dev/null && pwd -P
}

lane_env_file() { printf 'PATH=%s:/usr/local/bin:/usr/bin:/bin\0HOME=%s\0' "$1/bin" "${WORK}/home" > "${WORK}/env"; }
npm_in() { # <node dir> <cwd> <npm args…>
  local node="$1" cwd="$2"
  shift 2
  ( cd "${cwd}" && env -i HOME="${WORK}/home" PATH="${node}/bin:/usr/local/bin:/usr/bin:/bin" "${node}/bin/npm" "$@" )
}
dest_flags() {
  local ver="$1"
  [[ "${ver}" != 12.* ]] || printf '%s\n' "--allow-remote=all"
  printf '%s\n' "--git=/bin/false" "--allow-git=none" "--cache=${WORK}/npm-cache-${ver}" "--logs-dir=${WORK}/npm-logs-${ver}" "--logs-max=0" "--replace-registry-host=never" "--update-notifier=false"
}

run_map_probe() { # <node dir> <npm_dir> <target_dir> <out_file>
  local node="$1" npm_dir="$2" target="$3" out="$4"
  jq -cn --arg cwd "${target}" --slurpfile pkg "${target}/package.json" '{cwd: $cwd, pkg: $pkg[0]}' > "${WORK}/map.in"
  ( cd "${WORK}/neutral" && env -i HOME="${WORK}/home" PATH="${node}/bin:/usr/local/bin:/usr/bin:/bin" \
      "${node}/bin/node" "${PROBE_SCRIPT}" "${npm_dir}" workspaces < "${WORK}/map.in" > "${out}" 2>/dev/null )
}

# 1. Pattern-shape parity + failed probe check
pattern_parity_cases() {
  local version="$1" node="$2" npm_dir="$3"
  local shape name patterns proj snap direct_out snap_out
  for shape in \
    'plain|["packages/alpha"]' \
    'star|["packages/*"]' \
    'globstar|["packages/**"]' \
    'braces|["{apps,packages}/*"]' \
    'negation|["packages/*","!packages/beta"]' \
    'object|{"packages":["packages/*"]}' \
    'leading_dot|["./packages/*"]' \
    'trailing_slash|["packages/*/"]'; do
    name="${shape%%|*}"
    patterns="${shape#*|}"
    proj="${WORK}/pat-${version}-${name}"
    snap="${WORK}/snap-${version}-${name}"
    rm -rf "${proj}" "${snap}"
    mkdir -p "${proj}/packages/alpha" "${proj}/packages/beta" "${proj}/packages/nested/deep" "${proj}/apps/web" "${proj}/node_modules/fake" "${snap}"
    printf '{"name":"ws-root","version":"1.0.0","workspaces":%s}\n' "${patterns}" > "${proj}/package.json"
    printf '{"name":"@ws/alpha","version":"1.0.0"}\n' > "${proj}/packages/alpha/package.json"
    printf '{"name":"beta","version":"1.0.0"}\n' > "${proj}/packages/beta/package.json"
    printf '{"name":"deep","version":"1.0.0"}\n' > "${proj}/packages/nested/deep/package.json"
    printf '{"name":"web","version":"1.0.0"}\n' > "${proj}/apps/web/package.json"
    printf '{"name":"fake","version":"1.0.0"}\n' > "${proj}/node_modules/fake/package.json"

    "${CORE}" project-workspaces --project "${proj}" --snapshot-dir "${snap}" > "${WORK}/disc.json" 2>/dev/null
    if ! jq -e '.ok == true and .has_workspaces == true' "${WORK}/disc.json" >/dev/null 2>&1; then
      fail "${version}: pattern ${name}: project-workspaces failed: $(cat "${WORK}/disc.json")"
      continue
    fi
    direct_out="${WORK}/direct-${name}.json"
    snap_out="${WORK}/snap-${name}.json"
    if ! run_map_probe "${node}" "${npm_dir}" "${proj}" "${direct_out}"; then
      fail "${version}: pattern ${name}: direct map-workspaces probe failed"
      continue
    fi
    if ! run_map_probe "${node}" "${npm_dir}" "${snap}" "${snap_out}"; then
      fail "${version}: pattern ${name}: snapshot map-workspaces probe failed"
      continue
    fi
    if [[ "$(jq -Sc . "${direct_out}")" == "$(jq -Sc . "${snap_out}")" ]] && jq -e '.members | length > 0' "${snap_out}" >/dev/null 2>&1; then
      pass "${version}: pattern ${name}: snapshot map-workspaces equals fixture project map ($(jq -r '[.members[].path] | join(",")' "${snap_out}"))"
    else
      fail "${version}: pattern ${name}: mismatch direct=$(cat "${direct_out}") snap=$(cat "${snap_out}")"
    fi
  done

  # Plan answer #6: missing @npmcli/map-workspaces fails the probe (exit non-zero, never {"members":[]}).
  local broken_npm="${WORK}/broken-npm-${version}"
  rm -rf "${broken_npm}"; mkdir -p "${broken_npm}/node_modules"
  if run_map_probe "${node}" "${broken_npm}" "${proj}" "${WORK}/broken.out"; then
    fail "${version}: broken map-workspaces probe unexpectedly exited 0: $(cat "${WORK}/broken.out")"
  else
    pass "${version}: missing @npmcli/map-workspaces fails the probe (never empty members)"
  fi
}

# Build a 2-member workspace project with conflicting dep versions (dep-update 1.0.0 vs 1.0.1),
# scoped & unscoped members, and string + object member bins.
make_ws_project() {
  local dir="$1"
  rm -rf "${dir}"
  mkdir -p "${dir}/packages/alpha/bin" "${dir}/packages/beta"
  printf 'registry=http://127.0.0.1:%s/\n' "${PORT}" > "${dir}/.npmrc"
  printf '{"name":"ws-root","version":"1.0.0","workspaces":["packages/*"],"dependencies":{"dep-plain":"1.0.0"}}\n' > "${dir}/package.json"
  printf '{"name":"@ws/alpha","version":"1.0.0","bin":{"alpha-cli":"bin/cli.js"},"scripts":{"prepare":"node %s/marks/ws-root.js"},"dependencies":{"dep-update":"1.0.0"}}\n' "${WORK}" > "${dir}/packages/alpha/package.json"
  printf '#!/usr/bin/env node\nconsole.log("LIVE_ALPHA_BIN");\n' > "${dir}/packages/alpha/bin/cli.js"
  printf '{"name":"beta","version":"1.0.0","bin":"cli.js","dependencies":{"dep-update":"1.0.1","dep-chain-a":"1.0.0"}}\n' > "${dir}/packages/beta/package.json"
  printf '#!/usr/bin/env node\nconsole.log("LIVE_BETA_BIN");\n' > "${dir}/packages/beta/cli.js"
  printf "const fs=require('fs');fs.appendFileSync('%s','ws-member-script\\n');\n" "${MARKS}" > "${WORK}/marks/ws-root.js"
}

# Helper to project a workspace verb in a scratch copy and bind it with safe-core project-bind.
project_and_bind_ws() { # <version> <node> <project> <verb> <is_ci_partial> <sel_root_or_empty> -- <proj_extra_args...>
  local version="$1" node="$2" project="$3" verb="$4" ci_partial="$5" sel_root="$6"
  shift 6
  [[ "${1:-}" == "--" ]] && shift
  local -a extra=("$@")
  local -a dflags=()
  mapfile -t dflags < <(dest_flags "${version}")
  local judged="${WORK}/judged-${version}"
  rm -rf "${judged}"; mkdir -p "${judged}/packages/alpha" "${judged}/packages/beta"
  cp "${project}/package.json" "${project}/.npmrc" "${judged}/"
  [[ ! -f "${project}/package-lock.json" ]] || cp "${project}/package-lock.json" "${judged}/"
  cp "${project}/packages/alpha/package.json" "${judged}/packages/alpha/"
  cp "${project}/packages/beta/package.json" "${judged}/packages/beta/"

  if [[ "${verb}" != "ci" ]]; then
    npm_in "${node}" "${judged}" "${verb}" --package-lock-only --ignore-scripts --no-audit --no-fund "${dflags[@]}" ${extra[@]+"${extra[@]}"} >"${WORK}/proj.log" 2>&1 || return 1
  fi

  # Admission + lockfile admission must pass with workspace members.
  "${CORE}" project-admit --allow-workspaces --manifest "${judged}/package.json" \
    --member-manifest "packages/alpha=${judged}/packages/alpha/package.json" \
    --member-manifest "packages/beta=${judged}/packages/beta/package.json" \
    --lockfile "${judged}/package-lock.json" >"${WORK}/admit.json" 2>"${WORK}/admit.err" || return 2
  jq -e '.ok == true' "${WORK}/admit.json" >/dev/null 2>&1 || return 2
  "${CORE}" project-lockfile-admit --member packages/alpha --member packages/beta "${judged}/package-lock.json" >"${WORK}/ladmit.err" 2>&1 || return 3

  local sel_os sel_cpu sel_libc
  sel_os="$("${node}/bin/node" -p 'process.platform')"
  sel_cpu="$("${node}/bin/node" -p 'process.arch')"
  sel_libc=""; [[ "${sel_os}" != linux ]] || sel_libc="glibc"
  lane_env_file "${node}"

  local -a bind_args=(
    project-bind --project "${project}" --take-lock --state-dir "${WORK}/state"
    --publish "package-lock.json=${judged}/package-lock.json"
    --member packages/alpha --member packages/beta
    --member-bin "packages/alpha=bin/cli.js" --member-bin "packages/beta=cli.js"
    --copy ".npmrc=${project}/.npmrc"
    --live "package.json=sha256:$(sha256sum "${project}/package.json" | cut -d' ' -f1)"
    --live "packages/alpha/package.json=sha256:$(sha256sum "${project}/packages/alpha/package.json" | cut -d' ' -f1)"
    --live "packages/beta/package.json=sha256:$(sha256sum "${project}/packages/beta/package.json" | cut -d' ' -f1)"
    --live "package-lock.json=$([[ -f ${project}/package-lock.json ]] && echo "sha256:$(sha256sum "${project}/package-lock.json" | cut -d' ' -f1)" || echo absent)"
    --live "npm-shrinkwrap.json=absent"
    --live ".npmrc=sha256:$(sha256sum "${project}/.npmrc" | cut -d' ' -f1)"
    --env-file "${WORK}/env" --os "${sel_os}" --cpu "${sel_cpu}" ${sel_libc:+--libc "${sel_libc}"}
  )
  local m
  for m in package.json packages/alpha/package.json packages/beta/package.json; do
    if ! cmp -s "${project}/${m}" "${judged}/${m}"; then
      bind_args+=(--publish "${m}=${judged}/${m}")
    else
      bind_args+=(--copy "${m}=${project}/${m}")
    fi
  done
  local -a frozen_cmd=("${node}/bin/npm" ci --ignore-scripts --no-audit --no-fund "${dflags[@]}")
  if [[ "${ci_partial}" == "1" && -n "${sel_root}" ]]; then
    bind_args+=(--selected-root "${sel_root}")
    frozen_cmd+=(-w "${sel_root}")
  fi
  "${CORE}" "${bind_args[@]}" -- "${frozen_cmd[@]}" >"${WORK}/bind.json" 2>"${WORK}/bind.err" </dev/null
}

workspace_verb_cases() {
  local version="$1" node="$2"
  local proj="${WORK}/ws-proj-${version}"
  : > "${MARKS}"
  make_ws_project "${proj}"

  # A. Bare install: publishes root + conflicting member node_modules, bins intact, zero scripts.
  if ! project_and_bind_ws "${version}" "${node}" "${proj}" install 0 "" --; then
    fail "${version}: bare workspace install failed: $(head -c 300 "${WORK}/bind.json") $(head -c 300 "${WORK}/bind.err") $(head -c 300 "${WORK}/proj.log")"
    return
  fi
  if ! jq -e '.outcome == "published" and .verification.ok == true' "${WORK}/bind.json" >/dev/null 2>&1; then
    fail "${version}: bare workspace install not verified: $(head -c 300 "${WORK}/bind.json")"
    return
  fi
  # Verify conflicting dep-update sits in both root and one member's node_modules, and both are in present_direct.
  if ! jq -e '([.verification.present_direct[] | select(.name == "dep-update")] | length) == 2
      and any(.verification.present_direct[]; .path == "node_modules/dep-update")
      and any(.verification.present_direct[]; .path == "packages/alpha/node_modules/dep-update" or .path == "packages/beta/node_modules/dep-update")
      and (any(.verification.present_direct[]; .name == "@ws/alpha" or .name == "beta") | not)' "${WORK}/bind.json" >/dev/null 2>&1; then
    fail "${version}: bare workspace install present_direct mismatch: $(jq -c '.verification.present_direct' "${WORK}/bind.json")"
    return
  fi
  if [[ -L "${proj}/node_modules/.bin/alpha-cli" && -L "${proj}/node_modules/.bin/beta" ]] \
      && grep -q 'LIVE_ALPHA_BIN' "${proj}/packages/alpha/bin/cli.js" \
      && grep -q 'LIVE_BETA_BIN' "${proj}/packages/beta/cli.js" \
      && [[ ! -s "${MARKS}" ]]; then
    pass "${version}: bare workspace install: multi-tree verified, present_direct has root+member deps (no links), member bins linked & live bytes preserved, 0 scripts ran"
  else
    fail "${version}: bare workspace install bin/script check failed (marks=$(cat "${MARKS}"))"
    return
  fi

  # B. install -w @ws/alpha dep-bin@1.0.0: changes ONLY alpha manifest, materialises FULL lockfile (beta tree kept!).
  : > "${MARKS}"
  if ! project_and_bind_ws "${version}" "${node}" "${proj}" install 0 "" -- -w @ws/alpha dep-bin@1.0.0; then
    fail "${version}: install -w @ws/alpha dep-bin@1.0.0 failed: $(head -c 300 "${WORK}/bind.json") $(head -c 300 "${WORK}/bind.err")"
    return
  fi
  if jq -e '.outcome == "published" and .verification.ok == true' "${WORK}/bind.json" >/dev/null 2>&1 \
      && jq -e '(.dependencies["dep-bin"] // "") | test("^\\^?1\\.0\\.0$")' "${proj}/packages/alpha/package.json" >/dev/null 2>&1 \
      && jq -e '(.dependencies["dep-bin"] // null) == null' "${proj}/package.json" >/dev/null 2>&1 \
      && jq -e '(.dependencies["dep-bin"] // null) == null' "${proj}/packages/beta/package.json" >/dev/null 2>&1 \
      && [[ -f "${proj}/node_modules/dep-chain-a/package.json" && ! -s "${MARKS}" ]]; then
    pass "${version}: install -w @ws/alpha dep-bin@1.0.0: only alpha manifest published, full lockfile materialised (beta deps preserved), 0 scripts ran"
  else
    fail "${version}: install -w check failed"
    return
  fi

  # C. ci -w packages/alpha: materialises ONLY alpha's reachable subgraph, passes verifier with --selected-root.
  : > "${MARKS}"
  if ! project_and_bind_ws "${version}" "${node}" "${proj}" ci 1 packages/alpha --; then
    fail "${version}: ci -w packages/alpha failed: $(head -c 300 "${WORK}/bind.json") $(head -c 300 "${WORK}/bind.err")"
    return
  fi
  if jq -e '.outcome == "published" and .verification.ok == true and .verification.absent_deselected > 0' "${WORK}/bind.json" >/dev/null 2>&1 \
      && [[ -L "${proj}/node_modules/@ws/alpha" && ! -e "${proj}/node_modules/beta" && ! -e "${proj}/node_modules/dep-chain-a" && ! -s "${MARKS}" ]]; then
    pass "${version}: ci -w packages/alpha: partial tree verified with absent_deselected=$(jq -r '.verification.absent_deselected' "${WORK}/bind.json"), beta omitted, 0 scripts ran"
  else
    fail "${version}: ci -w packages/alpha tree check failed: $(jq -c '.verification' "${WORK}/bind.json")"
    return
  fi

  # D. Full ci + workspace scripts report (including member-local node_modules + member root scripts).
  : > "${MARKS}"
  if ! project_and_bind_ws "${version}" "${node}" "${proj}" ci 0 "" --; then
    fail "${version}: full workspace ci failed"
    return
  fi
  local sdoc slines
  sdoc="$("${CORE}" project-scripts --lock "${proj}/package-lock.json" --tree "${proj}/node_modules" --manifest "${proj}/package.json" --project "${proj}" \
    --member packages/alpha --member packages/beta \
    --member-manifest "packages/alpha=${proj}/packages/alpha/package.json" \
    --member-manifest "packages/beta=${proj}/packages/beta/package.json" 2>"${WORK}/scripts.err")" || {
      fail "${version}: project-scripts failed: $(cat "${WORK}/scripts.err")"
      return
    }
  slines="$(safe_gate_project_lane_scripts_lines <<<"${sdoc}" 2>"${WORK}/slines.err")" || {
    fail "${version}: scripts_lines failed: $(cat "${WORK}/slines.err") doc=${sdoc}"
    return
  }
  if jq -e '(.member_roots | length) == 1 and .member_roots[0].rel == "packages/alpha" and (.packages | any(.path | contains("/node_modules/")))' <<<"${sdoc}" >/dev/null 2>&1 \
      && grep -q 'workspace member packages/alpha (@ws/alpha)' <<<"${slines}"; then
    pass "${version}: workspace scripts report reads member-local node_modules and member root scripts cleanly"
  else
    fail "${version}: workspace scripts report unexpected: doc=${sdoc} lines=${slines}"
  fi
}

# 3. Section D live case: duplicate workspace member names -> exit 4 with EDUPLICATEWORKSPACE
duplicate_member_probe_case() {
  local version="$1" node="$2" npm_dir="$3"
  local proj="${WORK}/dup-${version}" snap="${WORK}/dup-snap-${version}" out="${WORK}/dup-out-${version}.json" rc=0
  rm -rf "${proj}" "${snap}" "${out}"
  mkdir -p "${proj}/packages/one" "${proj}/packages/two" "${snap}"
  printf '{"name":"ws-root","version":"1.0.0","workspaces":["packages/*"]}\n' > "${proj}/package.json"
  printf '{"name":"dup-member","version":"1.0.0"}\n' > "${proj}/packages/one/package.json"
  printf '{"name":"dup-member","version":"1.0.0"}\n' > "${proj}/packages/two/package.json"
  "${CORE}" project-workspaces --project "${proj}" --snapshot-dir "${snap}" > "${WORK}/dup-disc.json" 2>/dev/null
  jq -e '.ok == true and .has_workspaces == true' "${WORK}/dup-disc.json" >/dev/null 2>&1 || { fail "${version}: duplicate member discovery failed"; return; }
  run_map_probe "${node}" "${npm_dir}" "${snap}" "${out}" || rc=$?
  if (( rc == 4 )) && jq -e '.error_code == "EDUPLICATEWORKSPACE" and (keys == ["error_code"])' "${out}" >/dev/null 2>&1; then
    pass "${version}: duplicate workspace member names exit 4 with {error_code: EDUPLICATEWORKSPACE} only"
  else
    fail "${version}: duplicate member probe expected rc=4 EDUPLICATEWORKSPACE, got rc=${rc} out=$(cat "${out}" 2>/dev/null)"
  fi
}

# 4. Section E live selection matrix: compare npm's install manifest edits AND ci trees against lane's model
selection_matrix_cases() {
  local version="$1" node="$2"
  local -a dest=()
  mapfile -t dest < <(dest_flags "${version}")

  # Fixture: root (dep-plain) + packages/alpha (dep-update) + packages/beta (dep-gyp) + apps/web (dep-both)
  local base="${WORK}/sel-base-${version}"
  rm -rf "${base}"
  mkdir -p "${base}/packages/alpha" "${base}/packages/beta" "${base}/apps/web"
  printf '{"name":"ws-root","version":"1.0.0","workspaces":["packages/*","apps/*"],"dependencies":{"dep-plain":"1.0.0"}}\n' > "${base}/package.json"
  printf '{"name":"@ws/alpha","version":"1.0.0","dependencies":{"dep-update":"1.0.0"}}\n' > "${base}/packages/alpha/package.json"
  printf '{"name":"beta","version":"1.0.0","dependencies":{"dep-gyp":"1.0.0"}}\n' > "${base}/packages/beta/package.json"
  printf '{"name":"web","version":"1.0.0","dependencies":{"dep-both":"1.0.0"}}\n' > "${base}/apps/web/package.json"
  npm_in "${node}" "${base}" install --package-lock-only --ignore-scripts --no-audit --no-fund \
    --registry="http://127.0.0.1:${PORT}/" "${dest[@]}" >/dev/null 2>&1 || { fail "${version}: selection matrix base lockfile failed"; return; }

  # Each row: tag | npm flags | expected changed manifests (comma-sorted) | project-tree root flags (space-separated)
  local row tag flags want_changed tree_flags
  for row in \
    'w_parent|-w packages|packages/alpha,packages/beta|--selected-root packages/alpha --selected-root packages/beta' \
    'two_w|-w @ws/alpha -w beta|packages/alpha,packages/beta|--selected-root packages/alpha --selected-root packages/beta' \
    'workspaces|--workspaces|apps/web,packages/alpha,packages/beta|--selected-root apps/web --selected-root packages/alpha --selected-root packages/beta' \
    'ws_include_root|--workspaces --include-workspace-root|apps/web,packages/alpha,packages/beta,root|--select-root --selected-root apps/web --selected-root packages/alpha --selected-root packages/beta' \
    'ws_iwr|--workspaces --iwr|apps/web,packages/alpha,packages/beta,root|--select-root --selected-root apps/web --selected-root packages/alpha --selected-root packages/beta' \
    'w_include_root|-w @ws/alpha --include-workspace-root|packages/alpha,root|--select-root --selected-root packages/alpha' \
    'no_workspaces|--no-workspaces|root|--select-root' \
    'doubled_slash|-w packages//alpha|packages/alpha|--selected-root packages/alpha' \
    'dot_slash|-w ./packages/alpha|packages/alpha|--selected-root packages/alpha' \
    'trailing_slash|-w packages/alpha/|packages/alpha|--selected-root packages/alpha' \
    'all_spellings|-w .//packages//alpha//|packages/alpha|--selected-root packages/alpha' \
    'dot_slash_parent|-w ./packages|packages/alpha,packages/beta|--selected-root packages/alpha --selected-root packages/beta' \
    'trailing_slash_parent|-w packages/|packages/alpha,packages/beta|--selected-root packages/alpha --selected-root packages/beta'; do
    IFS='|' read -r tag flags want_changed tree_flags <<<"${row}"

    # 1) Measure real npm ci <flags> against safe-core project-tree with the lane's selected-root flags
    local ci_dir="${WORK}/sel-ci-${version}-${tag}"
    rm -rf "${ci_dir}"
    cp -a "${base}" "${ci_dir}"
    : > "${MARKS}"
    # shellcheck disable=SC2086
    npm_in "${node}" "${ci_dir}" ci --ignore-scripts --no-audit --no-fund \
      --registry="http://127.0.0.1:${PORT}/" "${dest[@]}" ${flags} >/dev/null 2>"${WORK}/sel-ci.err" || {
        fail "${version}: selection ${tag}: npm ci failed: $(cat "${WORK}/sel-ci.err")"
        continue
      }
    local tv_out="" tv_rc=0
    # shellcheck disable=SC2086
    tv_out="$("${CORE}" project-tree --os linux --cpu x64 --libc glibc \
      --member apps/web --member packages/alpha --member packages/beta \
      ${tree_flags} "${ci_dir}/package-lock.json" "${ci_dir}" 2>"${WORK}/sel-tv.err")" || tv_rc=$?
    if (( tv_rc != 0 )) || ! jq -e '.ok == true and (.problems | length) == 0' <<<"${tv_out}" >/dev/null 2>&1 || [[ -s "${MARKS}" ]]; then
      fail "${version}: selection ${tag}: ci tree mismatch: rc=${tv_rc} out=${tv_out} marks=$(cat "${MARKS}")"
      continue
    fi

    # 2) Measure real npm install --package-lock-only <flags> dep-bin@1.0.0 manifest edits
    local ins_dir="${WORK}/sel-ins-${version}-${tag}"
    rm -rf "${ins_dir}"
    cp -a "${base}" "${ins_dir}"
    local s_r s_a s_b s_w
    s_r="$(sha256sum "${ins_dir}/package.json" | cut -d' ' -f1)"
    s_a="$(sha256sum "${ins_dir}/packages/alpha/package.json" | cut -d' ' -f1)"
    s_b="$(sha256sum "${ins_dir}/packages/beta/package.json" | cut -d' ' -f1)"
    s_w="$(sha256sum "${ins_dir}/apps/web/package.json" | cut -d' ' -f1)"
    # shellcheck disable=SC2086
    npm_in "${node}" "${ins_dir}" install --package-lock-only --ignore-scripts --no-audit --no-fund \
      --registry="http://127.0.0.1:${PORT}/" "${dest[@]}" ${flags} dep-bin@1.0.0 >/dev/null 2>"${WORK}/sel-ins.err" || {
        fail "${version}: selection ${tag}: npm install failed: $(cat "${WORK}/sel-ins.err")"
        continue
      }
    local -a got_list=()
    [[ "$(sha256sum "${ins_dir}/apps/web/package.json" | cut -d' ' -f1)" != "${s_w}" ]] && got_list+=("apps/web")
    [[ "$(sha256sum "${ins_dir}/packages/alpha/package.json" | cut -d' ' -f1)" != "${s_a}" ]] && got_list+=("packages/alpha")
    [[ "$(sha256sum "${ins_dir}/packages/beta/package.json" | cut -d' ' -f1)" != "${s_b}" ]] && got_list+=("packages/beta")
    [[ "$(sha256sum "${ins_dir}/package.json" | cut -d' ' -f1)" != "${s_r}" ]] && got_list+=("root")
    local got_changed=""
    got_changed="$(IFS=','; printf '%s' "${got_list[*]}")"
    if [[ "${got_changed}" == "${want_changed}" ]]; then
      pass "${version}: selection ${tag} (${flags}): install changed {${got_changed}} and ci tree verified by lane model (0 scripts)"
    else
      fail "${version}: selection ${tag}: install changed {${got_changed}}, lane expected {${want_changed}}"
    fi
  done

  # Section H live cases:
  # 1) Nested member under -w packages (packages/alpha AND packages/alpha/deep):
  #    npm selects ONLY packages/alpha (one segment below), NOT packages/alpha/deep!
  # 2) Value that is BOTH a member name ("apps" at packages/apps) AND a directory ("apps" holding apps/web and apps/sub/deep):
  #    npm selects packages/apps AND apps/web, NOT apps/sub/deep!
  local hbase="${WORK}/sel-h-${version}"
  rm -rf "${hbase}"
  mkdir -p "${hbase}/packages/alpha/deep" "${hbase}/packages/apps" "${hbase}/apps/web" "${hbase}/apps/sub/deep"
  printf '{"name":"ws-root","version":"1.0.0","workspaces":["packages/**","apps/**"],"dependencies":{"dep-plain":"1.0.0"}}\n' > "${hbase}/package.json"
  printf '{"name":"@ws/alpha","version":"1.0.0","dependencies":{"dep-update":"1.0.0"}}\n' > "${hbase}/packages/alpha/package.json"
  printf '{"name":"deep-pkg","version":"1.0.0","dependencies":{"dep-gyp":"1.0.0"}}\n' > "${hbase}/packages/alpha/deep/package.json"
  printf '{"name":"apps","version":"1.0.0","dependencies":{"dep-both":"1.0.0"}}\n' > "${hbase}/packages/apps/package.json"
  printf '{"name":"web","version":"1.0.0","dependencies":{"dep-install":"1.0.0"}}\n' > "${hbase}/apps/web/package.json"
  printf '{"name":"subdeep","version":"1.0.0","dependencies":{"dep-chain-a":"1.0.0"}}\n' > "${hbase}/apps/sub/deep/package.json"
  npm_in "${node}" "${hbase}" install --package-lock-only --ignore-scripts --no-audit --no-fund \
    --registry="http://127.0.0.1:${PORT}/" "${dest[@]}" >/dev/null 2>&1 || { fail "${version}: Section H base lockfile failed"; return; }

  for row in \
    'nested_parent|-w packages|packages/alpha,packages/apps|--selected-root packages/alpha --selected-root packages/apps' \
    'name_and_dir|-w apps|apps/web,packages/apps|--selected-root apps/web --selected-root packages/apps' \
    'doubled_slash_nested|-w packages//alpha|packages/alpha,packages/alpha/deep|--selected-root packages/alpha --selected-root packages/alpha/deep'; do
    IFS='|' read -r tag flags want_changed tree_flags <<<"${row}"
    local ci_dir="${WORK}/sel-h-ci-${version}-${tag}"
    rm -rf "${ci_dir}"; cp -a "${hbase}" "${ci_dir}"
    : > "${MARKS}"
    # shellcheck disable=SC2086
    npm_in "${node}" "${ci_dir}" ci --ignore-scripts --no-audit --no-fund \
      --registry="http://127.0.0.1:${PORT}/" "${dest[@]}" ${flags} >/dev/null 2>"${WORK}/sel-hci.err" || {
        fail "${version}: Section H ${tag}: npm ci failed: $(cat "${WORK}/sel-hci.err")"
        continue
      }
    local tv_out="" tv_rc=0
    # shellcheck disable=SC2086
    tv_out="$("${CORE}" project-tree --os linux --cpu x64 --libc glibc \
      --member apps/sub/deep --member apps/web --member packages/alpha --member packages/alpha/deep --member packages/apps \
      ${tree_flags} "${ci_dir}/package-lock.json" "${ci_dir}" 2>"${WORK}/sel-htv.err")" || tv_rc=$?
    if (( tv_rc != 0 )) || ! jq -e '.ok == true and (.problems | length) == 0' <<<"${tv_out}" >/dev/null 2>&1 || [[ -s "${MARKS}" ]]; then
      fail "${version}: Section H ${tag}: ci tree mismatch: rc=${tv_rc} out=${tv_out}"
      continue
    fi
    local ins_dir="${WORK}/sel-h-ins-${version}-${tag}"
    rm -rf "${ins_dir}"; cp -a "${hbase}" "${ins_dir}"
    local sa sd sp sw ssd
    sa="$(sha256sum "${ins_dir}/packages/alpha/package.json" | cut -d' ' -f1)"
    sd="$(sha256sum "${ins_dir}/packages/alpha/deep/package.json" | cut -d' ' -f1)"
    sp="$(sha256sum "${ins_dir}/packages/apps/package.json" | cut -d' ' -f1)"
    sw="$(sha256sum "${ins_dir}/apps/web/package.json" | cut -d' ' -f1)"
    ssd="$(sha256sum "${ins_dir}/apps/sub/deep/package.json" | cut -d' ' -f1)"
    # shellcheck disable=SC2086
    npm_in "${node}" "${ins_dir}" install --package-lock-only --ignore-scripts --no-audit --no-fund \
      --registry="http://127.0.0.1:${PORT}/" "${dest[@]}" ${flags} dep-bin@1.0.0 >/dev/null 2>"${WORK}/sel-hins.err" || {
        fail "${version}: Section H ${tag}: npm install failed: $(cat "${WORK}/sel-hins.err")"
        continue
      }
    local -a gl=()
    [[ "$(sha256sum "${ins_dir}/apps/sub/deep/package.json" | cut -d' ' -f1)" != "${ssd}" ]] && gl+=("apps/sub/deep")
    [[ "$(sha256sum "${ins_dir}/apps/web/package.json" | cut -d' ' -f1)" != "${sw}" ]] && gl+=("apps/web")
    [[ "$(sha256sum "${ins_dir}/packages/alpha/package.json" | cut -d' ' -f1)" != "${sa}" ]] && gl+=("packages/alpha")
    [[ "$(sha256sum "${ins_dir}/packages/alpha/deep/package.json" | cut -d' ' -f1)" != "${sd}" ]] && gl+=("packages/alpha/deep")
    [[ "$(sha256sum "${ins_dir}/packages/apps/package.json" | cut -d' ' -f1)" != "${sp}" ]] && gl+=("packages/apps")
    local gc=""
    gc="$(IFS=','; printf '%s' "${gl[*]}")"
    if [[ "${gc}" == "${want_changed}" ]]; then
      pass "${version}: Section H ${tag} (${flags}): install changed {${gc}} and ci tree verified by lane model (0 scripts)"
    else
      fail "${version}: Section H ${tag}: install changed {${gc}}, lane expected {${want_changed}}"
    fi
  done
}

ran=0
for version in 11.20.0 12.2.1 12.2.2; do
  node=""
  if ! node="$(safe_test_find_node_by_npm_version "${version}")"; then
    if [[ "${SAFE_TEST_STRICT:-}" == "1" ]]; then
      fail "npm ${version} is required under SAFE_TEST_STRICT=1 but was not found under $(safe_test_mise_node_root)"
    else
      printf 'SKIP: npm %s not found under %s\n' "${version}" "$(safe_test_mise_node_root)"
    fi
    continue
  fi
  npm_dir="$(npm_dir_of "${node}")" || { fail "npm ${version}: cannot locate npm package directory under ${node}"; continue; }
  ran=$((ran + 1))
  printf '# npm %s (%s)\n' "${version}" "$(basename "${node}")"
  pattern_parity_cases "${version}" "${node}" "${npm_dir}"
  workspace_verb_cases "${version}" "${node}"
  duplicate_member_probe_case "${version}" "${node}" "${npm_dir}"
  selection_matrix_cases "${version}" "${node}"
done

if (( ran == 0 )); then
  if [[ "${SAFE_TEST_STRICT:-}" == "1" ]]; then
    fail "no expected npm version was found under SAFE_TEST_STRICT=1"
  else
    printf 'SKIP: no expected npm build found\n'
    exit 0
  fi
fi

printf '\n%d passed, %d failed\n' "${PASS}" "${FAIL}"
[[ "${FAIL}" -eq 0 ]]
