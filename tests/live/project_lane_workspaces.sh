#!/usr/bin/env bash
# LIVE suite (ticket 1654): npm workspaces in the project lane, with the REAL npm
# on loopback fixture registry (tests/live/fixture_registry.py).
#
# Runs on npm 11.20.0 and 12.2.1, located by their exact version, and on the newest
# npm 12 of the machine, looked up and printed (12.2.2 when the suite was written,
# 12.2.3 since the machine's npm was upgraded: ticket 2155), via
# tests/lib/node-by-npm-version.sh. Under SAFE_TEST_STRICT=1, a version that cannot be
# found, or no npm 12 newer than the measured one, is a FAIL, never a silent SKIP.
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
# The end-to-end rows run the whole lane, which judges the public registry's packages by its name: the fixtures are served as https://registry.npmjs.org through a proxy of the suite's own, under
# a certificate the operator's npm configuration of the layout trusts.
mkdir -p "${WORK}/tls"
{ openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=safe fixture CA" -keyout "${WORK}/tls/ca.key" -out "${WORK}/tls/ca.pem" &&
  openssl req -newkey rsa:2048 -nodes -subj "/CN=registry.npmjs.org" -keyout "${WORK}/tls/key.pem" -out "${WORK}/tls/req.pem" &&
  openssl x509 -req -days 2 -in "${WORK}/tls/req.pem" -CA "${WORK}/tls/ca.pem" -CAkey "${WORK}/tls/ca.key" -CAcreateserial \
    -extfile <(printf 'subjectAltName=DNS:registry.npmjs.org\n') -out "${WORK}/tls/cert.pem"; } >"${WORK}/tls/log" 2>&1 || { printf 'FAIL: the fixture certificate was not made: %s\n' "$(cat "${WORK}/tls/log")" >&2; exit 1; }
python3 -I "${ROOT}/tests/live/fixture_registry.py" "${WORK}/reg" "${MARKS}" --tls-host registry.npmjs.org --tls-cert "${WORK}/tls/cert.pem" --tls-key "${WORK}/tls/key.pem" > "${WORK}/port" &
REG_PID=$!
for _ in $(seq 1 50); do [[ -s "${WORK}/port" ]] && break; sleep 0.1; done
PORT="$(head -n 1 "${WORK}/port")"
[[ "${PORT}" =~ ^[0-9]+$ ]] || { printf 'FAIL: the fixture registry did not start\n' >&2; exit 1; }
TLS_PROXY="http://127.0.0.1:$(cat "${WORK}/reg/tls-proxy-port")/"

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
# the remote-source argument of a call is the gate's own (safe_gate_lane_remote_args): a projection carries it, no other call does
# shellcheck source=tests/lib/lane-npm-args.sh
source "${ROOT}/tests/lib/lane-npm-args.sh"
npm_in() { # <node dir> <cwd> <npm args…>
  local node="$1" cwd="$2" gate_extra=()
  shift 2
  mapfile -t gate_extra < <(lane_args_for "${node}" "$@")
  ( cd "${cwd}" && env -i HOME="${WORK}/home" PATH="${node}/bin:/usr/local/bin:/usr/bin:/bin" "${node}/bin/npm" "$@" ${gate_extra[@]+"${gate_extra[@]}"} )
}
dest_flags() {
  local ver="$1"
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

# 5. Ticket 2123 live parity cases: npm's loadLocalPrefix rule, standalone vs member,
#    negation, nested roots, unreadable ancestors, CLI/env forms, Layer (b) proof alone,
#    pin invariance across 6 verbs, and {"workspaces":{}} observation.
ticket_2123_live_cases() {
  local version="$1" node="$2" npm_dir="$3"
  local -a dest=()
  mapfile -t dest < <(dest_flags "${version}")
  local sel_os sel_cpu sel_libc
  sel_os="$("${node}/bin/node" -p 'process.platform')"
  sel_cpu="$("${node}/bin/node" -p 'process.arch')"
  sel_libc=""; [[ "${sel_os}" != linux ]] || sel_libc="glibc"

  # Helper: run Layer (a) decision (Go DiscoverWorkspaceAncestor + real @npmcli/map-workspaces)
  # Prints: "member:<root>" or "standalone" or "refuse:<reason>"
  lane_layer_a_decide() {
    local target="$1" dir anc anc_snap anc_doc anc_map rc mrc rel
    local idx=0
    dir="${target}"
    while [[ "${dir}" != "/" ]]; do
      dir="$(dirname -- "${dir}")"
      [[ -e "${dir}/package.json" || -L "${dir}/package.json" ]] || continue
      idx=$((idx + 1))
      anc_snap="${WORK}/t2123-anc-snap-${version}-${idx}"
      anc_doc="${WORK}/t2123-anc-doc-${version}-${idx}.json"
      anc_map="${WORK}/t2123-anc-map-${version}-${idx}.json"
      rm -rf "${anc_snap}"; mkdir -p "${anc_snap}"
      rc=0
      "${CORE}" project-workspaces --ancestor --project "${dir}" --snapshot-dir "${anc_snap}" >"${anc_doc}" 2>/dev/null || rc=$?
      if (( rc != 0 )); then printf 'refuse:core_exit_%d' "${rc}"; return 0; fi
      if jq -e '.ok == false' "${anc_doc}" >/dev/null 2>&1; then
        printf 'refuse:%s' "$(jq -r '.reason' "${anc_doc}")"
        return 0
      fi
      jq -e '.has_workspaces == true' "${anc_doc}" >/dev/null 2>&1 || continue
      mrc=0
      run_map_probe "${node}" "${npm_dir}" "${anc_snap}" "${anc_map}" || mrc=$?
      if (( mrc == 4 )); then
        printf 'refuse:%s' "$(jq -r '.error_code' "${anc_map}")"
        return 0
      elif (( mrc != 0 )); then
        printf 'refuse:probe_%d' "${mrc}"
        return 0
      fi
      if [[ "${dir}" == "/" ]]; then rel="${target#/}"; else rel="${target#"${dir}/"}"; fi
      if jq -e --arg r "${rel}" 'any(.members[]; .path == $r)' "${anc_map}" >/dev/null 2>&1; then
        printf 'member:%s' "${dir}"
        return 0
      fi
    done
    printf 'standalone'
  }

  # Helper: sha256 fingerprint of a directory tree (paths + file contents)
  tree_digest() {
    ( cd "$1" && find . -type f -o -type l | LC_ALL=C sort | while IFS= read -r p; do
        if [[ -L "$p" ]]; then printf 'L %s -> %s\n' "$p" "$(readlink "$p")"
        else printf 'F %s %s\n' "$p" "$(sha256sum "$p" | cut -d' ' -f1)"; fi
      done | sha256sum | cut -d' ' -f1 )
  }

  # --- L1 + L3 + L4: Standalone vs member + negation + re-inclusion parity + real standalone bind ---
  local ws="${WORK}/t2123-ws-${version}"
  rm -rf "${ws}"
  mkdir -p "${ws}/packages/alpha" "${ws}/packages/excluded" "${ws}/packages/b/a" "${ws}/packages/b/other" "${ws}/examples/app"
  printf 'registry=http://127.0.0.1:%s/\n' "${PORT}" > "${ws}/.npmrc"
  printf '{"name":"ws-root","version":"1.0.0","workspaces":["packages/*","!packages/excluded","packages/b/**","!packages/b/**","packages/b/a"],"dependencies":{"dep-plain":"1.0.0"}}\n' > "${ws}/package.json"
  printf '{"name":"@ws/alpha","version":"1.0.0"}\n' > "${ws}/packages/alpha/package.json"
  printf '{"name":"excluded","version":"1.0.0"}\n' > "${ws}/packages/excluded/package.json"
  printf '{"name":"ba","version":"1.0.0"}\n' > "${ws}/packages/b/a/package.json"
  printf '{"name":"bother","version":"1.0.0"}\n' > "${ws}/packages/b/other/package.json"
  printf 'registry=http://127.0.0.1:%s/\n' "${PORT}" > "${ws}/examples/app/.npmrc"
  printf '{"name":"example-app","version":"1.0.0"}\n' > "${ws}/examples/app/package.json"
  # Populate root lockfile and node_modules so we can assert root bytes stay untouched!
  npm_in "${node}" "${ws}" install --ignore-scripts --no-audit --no-fund "${dest[@]}" >/dev/null 2>"${WORK}/t2123-init.err" || {
    fail "${version}: L1 setup root install failed: $(cat "${WORK}/t2123-init.err")"
    return
  }

  local sub want_npm want_lane got_pfx got_lane
  # Note on packages/b/other: @npmcli/map-workspaces drops '!packages/b/**' from
  # negatedPatterns once 'packages/b/a' matches it (appendNegatedPatterns), so
  # both npm AND the lane classify packages/b/other as a member of ws.
  for row in \
    "packages/alpha|${ws}|member:${ws}" \
    "packages/b/a|${ws}|member:${ws}" \
    "packages/b/other|${ws}|member:${ws}" \
    "packages/excluded|${ws}/packages/excluded|standalone" \
    "examples/app|${ws}/examples/app|standalone"; do
    IFS='|' read -r sub want_npm want_lane <<<"${row}"
    got_pfx="$(npm_in "${node}" "${ws}/${sub}" prefix --ignore-scripts "${dest[@]}" 2>/dev/null)"
    got_lane="$(lane_layer_a_decide "${ws}/${sub}")"
    if [[ "${got_pfx}" == "${want_npm}" && "${got_lane}" == "${want_lane}" ]]; then
      pass "${version}: L1/L3/L4 parity (${sub}): npm prefix=${got_pfx##*/}, lane=${got_lane%%:*}"
    else
      fail "${version}: L1/L3/L4 parity (${sub}): npm=${got_pfx} (want ${want_npm}), lane=${got_lane} (want ${want_lane})"
    fi
  done

  # Real standalone install & project-bind in ws/examples/app with --no-workspaces; assert root untouched!
  local root_pkg_b root_lock_b root_nm_b
  root_pkg_b="$(sha256sum "${ws}/package.json")"
  root_lock_b="$(sha256sum "${ws}/package-lock.json")"
  root_nm_b="$(tree_digest "${ws}/node_modules")"
  local app="${ws}/examples/app" judged="${WORK}/t2123-judged-${version}"
  rm -rf "${judged}"; mkdir -p "${judged}"
  cp "${app}/package.json" "${app}/.npmrc" "${judged}/"
  : > "${MARKS}"
  npm_in "${node}" "${judged}" install --package-lock-only --ignore-scripts --no-audit --no-fund "${dest[@]}" --no-workspaces dep-plain@1.0.0 >/dev/null 2>"${WORK}/t2123-proj.err" || {
    fail "${version}: L1 standalone projection failed: $(cat "${WORK}/t2123-proj.err")"
    return
  }
  lane_env_file "${node}"
  "${CORE}" project-bind --project "${app}" --take-lock --state-dir "${WORK}/state" \
    --publish "package.json=${judged}/package.json" \
    --publish "package-lock.json=${judged}/package-lock.json" \
    --copy ".npmrc=${app}/.npmrc" \
    --live "package.json=sha256:$(sha256sum "${app}/package.json" | cut -d' ' -f1)" \
    --live "package-lock.json=absent" \
    --live "npm-shrinkwrap.json=absent" \
    --live ".npmrc=sha256:$(sha256sum "${app}/.npmrc" | cut -d' ' -f1)" \
    --env-file "${WORK}/env" --os "${sel_os}" --cpu "${sel_cpu}" ${sel_libc:+--libc "${sel_libc}"} \
    -- "${node}/bin/npm" ci --ignore-scripts --no-audit --no-fund "${dest[@]}" --no-workspaces \
    >"${WORK}/bind.json" 2>"${WORK}/bind.err" </dev/null || {
      fail "${version}: L1 standalone project-bind failed: $(cat "${WORK}/bind.json") $(cat "${WORK}/bind.err")"
      return
    }
  if jq -e '.outcome == "published" and .verification.ok == true' "${WORK}/bind.json" >/dev/null 2>&1 \
      && [[ "$(sha256sum "${ws}/package.json")" == "${root_pkg_b}" ]] \
      && [[ "$(sha256sum "${ws}/package-lock.json")" == "${root_lock_b}" ]] \
      && [[ "$(tree_digest "${ws}/node_modules")" == "${root_nm_b}" ]] \
      && [[ -f "${app}/node_modules/dep-plain/package.json" && ! -s "${MARKS}" ]]; then
    pass "${version}: L1 real standalone bind under workspace root: published & verified, root manifest/lockfile/node_modules byte-identical, 0 scripts"
  else
    fail "${version}: L1 real standalone bind mismatch: $(cat "${WORK}/bind.json")"
  fi

  # --- L5: Two nested roots (outer-only, neither, both) ---
  local nroot="${WORK}/t2123-nested-${version}"
  rm -rf "${nroot}"
  mkdir -p "${nroot}/inner/packages/alpha" "${nroot}/inner/apps/web" "${nroot}/inner/examples/solo"
  printf '{"name":"outer","version":"1.0.0","workspaces":["inner/apps/*","inner/packages/*"]}\n' > "${nroot}/package.json"
  printf '{"name":"inner","version":"1.0.0","workspaces":["packages/*"]}\n' > "${nroot}/inner/package.json"
  printf '{"name":"alpha","version":"1.0.0"}\n' > "${nroot}/inner/packages/alpha/package.json"
  printf '{"name":"web","version":"1.0.0"}\n' > "${nroot}/inner/apps/web/package.json"
  printf '{"name":"solo","version":"1.0.0"}\n' > "${nroot}/inner/examples/solo/package.json"
  for row in \
    "inner/apps/web|${nroot}|member:${nroot}" \
    "inner/examples/solo|${nroot}/inner/examples/solo|standalone" \
    "inner/packages/alpha|${nroot}/inner|member:${nroot}/inner"; do
    IFS='|' read -r sub want_npm want_lane <<<"${row}"
    got_pfx="$(npm_in "${node}" "${nroot}/${sub}" prefix --ignore-scripts "${dest[@]}" 2>/dev/null)"
    got_lane="$(lane_layer_a_decide "${nroot}/${sub}")"
    if [[ "${got_pfx}" == "${want_npm}" && "${got_lane}" == "${want_lane}" ]]; then
      pass "${version}: L5 nested roots (${sub}): exact parity (npm=${got_pfx##*/}, lane=${got_lane%%:*})"
    else
      fail "${version}: L5 nested roots (${sub}): npm=${got_pfx} (want ${want_npm}), lane=${got_lane} (want ${want_lane})"
    fi
  done

  # --- L6: Unreadable ancestor manifests in every shape ---
  local shape udir got_u_rc
  for shape in dangling_link directory chmod000 not_json symlink_to_file malformed_ws inner_bad_outer_real; do
    udir="${WORK}/t2123-unreadable-${version}-${shape}"
    rm -rf "${udir}"
    mkdir -p "${udir}/proj"
    printf '{"name":"proj","version":"1.0.0"}\n' > "${udir}/proj/package.json"
    case "${shape}" in
      dangling_link) ln -s "${udir}/nowhere.json" "${udir}/package.json" ;;
      directory) mkdir "${udir}/package.json" ;;
      chmod000) printf '{"name":"locked","workspaces":["*"]}\n' > "${udir}/package.json"; chmod 000 "${udir}/package.json" ;;
      not_json) printf 'not valid json {{{' > "${udir}/package.json" ;;
      symlink_to_file)
        printf '{"name":"real-ws","workspaces":["proj"]}\n' > "${udir}/real.json"
        ln -s "${udir}/real.json" "${udir}/package.json"
        ;;
      malformed_ws) printf '{"name":"bad","workspaces":true}\n' > "${udir}/package.json" ;;
      inner_bad_outer_real)
        mkdir -p "${udir}/mid/proj"
        printf '{"name":"outer","workspaces":["mid/proj"]}\n' > "${udir}/package.json"
        printf 'not json' > "${udir}/mid/package.json"
        printf '{"name":"proj","version":"1.0.0"}\n' > "${udir}/mid/proj/package.json"
        ;;
    esac
    local target_dir="${udir}/proj"
    [[ "${shape}" != "inner_bad_outer_real" ]] || target_dir="${udir}/mid/proj"
    got_u_rc=0
    got_pfx="$(npm_in "${node}" "${target_dir}" prefix --ignore-scripts "${dest[@]}" 2>/dev/null)" || got_u_rc=$?
    got_lane="$(lane_layer_a_decide "${target_dir}")"
    [[ "${shape}" != "chmod000" ]] || chmod 600 "${udir}/package.json"
    case "${shape}" in
      dangling_link|directory|chmod000|not_json)
        if (( got_u_rc == 0 )) && [[ "${got_pfx}" == "${target_dir}" && "${got_lane}" == "standalone" ]]; then
          pass "${version}: L6 unreadable ancestor (${shape}): both npm and lane serve standalone"
        else
          fail "${version}: L6 (${shape}): npm_rc=${got_u_rc} npm_pfx=${got_pfx} lane=${got_lane}"
        fi
        ;;
      symlink_to_file)
        if (( got_u_rc == 0 )) && [[ "${got_pfx}" == "${udir}" && "${got_lane}" == "refuse:workspace_symlink" ]]; then
          pass "${version}: L6 (${shape}): npm follows link to root; lane refuses workspace_symlink (cannot tell)"
        else
          fail "${version}: L6 (${shape}): npm_rc=${got_u_rc} npm_pfx=${got_pfx} lane=${got_lane}"
        fi
        ;;
      malformed_ws)
        if (( got_u_rc != 0 )) && [[ "${got_lane}" == "refuse:workspace_malformed" ]]; then
          pass "${version}: L6 (${shape}): npm fails EWORKSPACESCONFIG (rc=${got_u_rc}); lane refuses workspace_malformed"
        else
          fail "${version}: L6 (${shape}): npm_rc=${got_u_rc} npm_pfx=${got_pfx} lane=${got_lane}"
        fi
        ;;
      inner_bad_outer_real)
        if (( got_u_rc == 0 )) && [[ "${got_pfx}" == "${udir}" && "${got_lane}" == "member:${udir}" ]]; then
          pass "${version}: L6 (${shape}): both npm and lane skip non-JSON inner and match outer root"
        else
          fail "${version}: L6 (${shape}): npm_rc=${got_u_rc} npm_pfx=${got_pfx} lane=${got_lane}"
        fi
        ;;
    esac
  done

  # --- L7: Measure CLI & env forms from member directory on real npm ---
  local mem="${ws}/packages/alpha"
  local p_nows p_wsf p_pfx c_pfx c_nows env_ws_rc=0 env_ws_err p_env_pfx
  p_nows="$(npm_in "${node}" "${mem}" prefix --no-workspaces --ignore-scripts "${dest[@]}" 2>/dev/null)"
  p_wsf="$(npm_in "${node}" "${mem}" prefix --workspaces=false --ignore-scripts "${dest[@]}" 2>/dev/null)"
  p_pfx="$(npm_in "${node}" "${mem}" prefix --prefix=. --ignore-scripts "${dest[@]}" 2>/dev/null)"
  c_pfx="$(npm_in "${node}" "${mem}" config list --prefix=. --ignore-scripts "${dest[@]}" --json 2>/dev/null)"
  c_nows="$(npm_in "${node}" "${mem}" config list --no-workspaces --ignore-scripts "${dest[@]}" --json 2>/dev/null)"
  env_ws_err="$( ( cd "${mem}" && env -i HOME="${WORK}/home" PATH="${node}/bin:/usr/local/bin:/usr/bin:/bin" npm_config_workspaces=false "${node}/bin/npm" prefix --ignore-scripts "${dest[@]}" ) 2>&1 )" || env_ws_rc=$?
  p_env_pfx="$( ( cd "${mem}" && env -i HOME="${WORK}/home" PATH="${node}/bin:/usr/local/bin:/usr/bin:/bin" npm_config_prefix="${WORK}/other-pfx" "${node}/bin/npm" prefix --ignore-scripts "${dest[@]}" ) 2>/dev/null )"
  if [[ "${p_nows}" == "${mem}" && "${p_wsf}" == "${mem}" && "${p_pfx}" == "${mem}" ]] \
      && jq -e --arg gc "${mem}/etc/npmrc" '.globalconfig == $gc' <<<"${c_pfx}" >/dev/null 2>&1 \
      && jq -e '.workspaces == false' <<<"${c_nows}" >/dev/null 2>&1 \
      && (( env_ws_rc != 0 )) && grep -q 'Cannot use --no-workspaces and --workspace at the same time' <<<"${env_ws_err}" \
      && [[ "${p_env_pfx}" == "${ws}" ]]; then
    pass "${version}: L7 CLI/env rule verified: --no-workspaces/--workspaces=false/--prefix=. pin localPrefix; --prefix shifts globalconfig; config list --no-workspaces succeeds with workspaces=false; npm_config_workspaces=false errors in member; npm_config_prefix keeps root"
  else
    fail "${version}: L7 rule mismatch: nows=${p_nows} wsf=${p_wsf} pfx=${p_pfx} env_ws_rc=${env_ws_rc} env_pfx=${p_env_pfx}"
  fi

  # --- L8 (Requirement #3): Layer (b) ALONE proven live from a REAL MEMBER directory! ---
  # Even inside ws/packages/alpha (a genuine member of ws!), npm with --no-workspaces writes NOTHING above alpha.
  local l8_root="${WORK}/t2123-l8-${version}"
  rm -rf "${l8_root}"
  mkdir -p "${l8_root}/packages/alpha"
  printf 'registry=http://127.0.0.1:%s/\n' "${PORT}" > "${l8_root}/.npmrc"
  printf '{"name":"l8-root","version":"1.0.0","workspaces":["packages/*"],"dependencies":{"dep-plain":"1.0.0"}}\n' > "${l8_root}/package.json"
  printf 'registry=http://127.0.0.1:%s/\n' "${PORT}" > "${l8_root}/packages/alpha/.npmrc"
  printf '{"name":"@l8/alpha","version":"1.0.0","dependencies":{"dep-update":"1.0.0"}}\n' > "${l8_root}/packages/alpha/package.json"
  npm_in "${node}" "${l8_root}" install --ignore-scripts --no-audit --no-fund "${dest[@]}" >/dev/null 2>&1 || {
    fail "${version}: L8 setup failed"; return
  }
  # Prove fixture really IS a member without the pin:
  local l8_unpinned_pfx
  l8_unpinned_pfx="$(npm_in "${node}" "${l8_root}/packages/alpha" prefix --ignore-scripts "${dest[@]}" 2>/dev/null)"
  local l8_pkg_b l8_lock_b l8_nm_b
  l8_pkg_b="$(sha256sum "${l8_root}/package.json")"
  l8_lock_b="$(sha256sum "${l8_root}/package-lock.json")"
  l8_nm_b="$(tree_digest "${l8_root}/node_modules")"
  : > "${MARKS}"
  npm_in "${node}" "${l8_root}/packages/alpha" install --ignore-scripts --no-audit --no-fund "${dest[@]}" --no-workspaces >/dev/null 2>"${WORK}/l8.err" || {
    fail "${version}: L8 pinned install in member failed: $(cat "${WORK}/l8.err")"; return
  }
  if [[ "${l8_unpinned_pfx}" == "${l8_root}" ]] \
      && [[ "$(sha256sum "${l8_root}/package.json")" == "${l8_pkg_b}" ]] \
      && [[ "$(sha256sum "${l8_root}/package-lock.json")" == "${l8_lock_b}" ]] \
      && [[ "$(tree_digest "${l8_root}/node_modules")" == "${l8_nm_b}" ]] \
      && [[ -f "${l8_root}/packages/alpha/package-lock.json" && -f "${l8_root}/packages/alpha/node_modules/dep-update/package.json" && ! -s "${MARKS}" ]]; then
    pass "${version}: L8 Layer (b) alone proven live: from real member dir, --no-workspaces installs in member and leaves root manifest/lockfile/node_modules byte-identical"
  else
    fail "${version}: L8 failed: unpinned_pfx=${l8_unpinned_pfx}"
  fi

  # --- L10 (Prune-answer Requirements #1 & #2): End-to-end lane vs bare npm + per-invocation pin checks ---
  # Setup a real safe_test_layout for end-to-end gate invocations on this npm version.
  local live_layout="${SAFE_TEST_ROOT}/live-layout-${version}"
  local live_roots="${SAFE_TEST_ROOT}/live-roots-${version}"
  local live_home="${live_roots}/home"
  rm -rf "${live_layout}" "${live_roots}"
  safe_test_layout "${ROOT}" "${live_layout}" --roots-under "${live_roots}" >/dev/null || {
    fail "${version}: L10 safe_test_layout failed"; return
  }
  printf 'https-proxy=%s\ncafile=%s\n' "${TLS_PROXY}" "${WORK}/tls/ca.pem" > "${live_home}/.npmrc"
  # Configure project_lane=true, cooldown_days=0 in the layout's recorded config root.
  local live_cfg_dir="${live_roots}/config"
  local live_data_dir="${live_roots}/data"
  mkdir -p "${live_cfg_dir}/run" "${live_data_dir}"
  printf '{"install":{"project_lane":true,"cooldown_days":0}}\n' > "${live_cfg_dir}/run/config.json"
  # Offline safe-audit stand-in (quoted heredoc, absolute paths & builtins only).
  cat > "${live_layout}/safe-audit" <<'STUB'
#!/usr/bin/env bash
set -eu
for a in "$@"; do
  if [[ "${a}" == "scanner-batch" ]]; then
    req="$(/usr/bin/cat)"
    /usr/bin/jq -c '{schema_version: 1, policy: {block_severities: ["critical"]}, identities: [.packages[] | {name, version, coverage: "complete", gap: "", advisories: []}], blocklist: []}' <<<"${req}"
    exit 0
  fi
  if [[ "${a}" == "--evidence-only" ]]; then
    req="$(/usr/bin/cat)"
    /usr/bin/jq -c '{schema_version: 1, roots: [.roots[] | {name, version, outcome: "clear", gate_exit: 0, line: "ok", causes: [], cached: false}], cached_blocks: [], cache_gap: ""}' <<<"${req}"
    exit 0
  fi
  if [[ "${a}" == "lane-acceptances" ]]; then
    /usr/bin/printf '{"schema_version":1,"acceptances":[]}\n'
    exit 0
  fi
  if [[ "${a}" == "lane-revoke" ]]; then
    /usr/bin/printf '{"schema_version":1,"revoked":[]}\n'
    exit 0
  fi
  if [[ "${a}" == "repo-audit" ]]; then
    out=""; prev=""
    for x in "$@"; do
      if [[ "${prev}" == "--result-out" ]]; then out="${x}"; fi
      prev="${x}"
    done
    if [[ -n "${out}" ]]; then
      /usr/bin/printf '{"schema_version":1,"audit_totals":{"critical":0,"by_ecosystem":{}},"scanners":{}}\n' > "${out}"
    fi
    exit 0
  fi
done
exit 0
STUB
  chmod +x "${live_layout}/safe-audit"
  # Direct symlinks to the real node + real npm-cli.js for this version (avoids
  # mise's reshim shell wrapper on node 26.13.0 so safe's launcher check sees npm directly).
  local real_bin="${WORK}/real-bin-${version}"
  rm -rf "${real_bin}"; mkdir -p "${real_bin}"
  ln -s "${node}/bin/node" "${real_bin}/node"
  ln -s "${node}/lib/node_modules/npm/bin/npm-cli.js" "${real_bin}/npm"

  # Helper: list installed package directories and their versions under node_modules.
  pkg_tree_list() {
    ( cd "$1" && [[ -d node_modules ]] && find node_modules -name package.json -print 2>/dev/null | LC_ALL=C sort | while IFS= read -r pf; do
        printf '%s=%s\n' "${pf%/package.json}" "$(jq -r '.name + "@" + .version' "$pf" 2>/dev/null)"
      done )
  }
  run_live_gate() { # <cwd> <npm args...>
    local gcwd="$1"; shift
    ( cd "${gcwd}" && env -i HOME="${live_home}" TMPDIR="${TMPDIR:-/tmp}" PATH="${real_bin}:/usr/bin:/bin" "${live_layout}/safe" gate npm -- "$@" </dev/null )
  }
  bare_npm_live() { # <cwd> <npm args...>
    local bcwd="$1"; shift
    local gate_extra=()
    mapfile -t gate_extra < <(lane_args_for "${node}" "$@")
    ( cd "${bcwd}" && env -i HOME="${live_home}" TMPDIR="${TMPDIR:-/tmp}" PATH="${real_bin}:/usr/bin:/bin" "${real_bin}/npm" "$@" ${gate_extra[@]+"${gate_extra[@]}"} </dev/null )
  }

  # Rich standalone fixture: plain dep + depth-4 transitive chain + optional dep + peer dep!
  local inv_base="${WORK}/t2123-inv-base-${version}"
  rm -rf "${inv_base}"; mkdir -p "${inv_base}"
  printf '{"name":"inv-solo","version":"1.0.0","dependencies":{"dep-update":"^1.0.0","dep-deep-1":"1.0.0","dep-peer-host":"1.0.0"},"optionalDependencies":{"dep-opt":"1.0.0"}}\n' > "${inv_base}/package.json"
  bare_npm_live "${inv_base}" install --ignore-scripts --no-audit --no-fund "${dest[@]}" >/dev/null 2>"${WORK}/inv-seed.err" || {
    fail "${version}: L10 seed failed: $(cat "${WORK}/inv-seed.err")"; return
  }
  # Also generate a valid lockfile entry for dep-gyp (used as an extraneous lockfile entry in prune).
  local gyp_tmp="${WORK}/t2123-gyp-tmp-${version}"
  rm -rf "${gyp_tmp}"; mkdir -p "${gyp_tmp}"
  printf '{"name":"gyp-seed","version":"1.0.0","dependencies":{"dep-gyp":"1.0.0"}}\n' > "${gyp_tmp}/package.json"
  bare_npm_live "${gyp_tmp}" install --package-lock-only --ignore-scripts --no-audit --no-fund "${dest[@]}" >/dev/null 2>&1 || {
    fail "${version}: L10 gyp-seed failed"; return
  }
  local gyp_entry_json
  gyp_entry_json="$(jq -c '.packages["node_modules/dep-gyp"]' "${gyp_tmp}/package-lock.json")"

  # --- Check 1 (End-to-end): Real lane (with --no-workspaces pin under plain ancestor) vs bare npm across 6 verbs ---
  local verb_row vtag vcmd
  for verb_row in \
    'install_spec|install dep-bin@1.0.0' \
    'install_bare|install' \
    'ci|ci' \
    'update|update' \
    'dedupe|dedupe' \
    'prune|prune'; do
    IFS='|' read -r vtag vcmd <<<"${verb_row}"
    local wrap_bare="${WORK}/t2123-e2e-${version}-${vtag}-bare"
    local wrap_lane="${WORK}/t2123-e2e-${version}-${vtag}-lane"
    rm -rf "${wrap_bare}" "${wrap_lane}"
    mkdir -p "${wrap_bare}" "${wrap_lane}"
    # Both copies sit under a plain ancestor manifest (triggers Layer b pin in the lane!).
    printf '{"name":"home-stray","version":"1.0.0"}\n' > "${wrap_bare}/package.json"
    printf '{"name":"home-stray","version":"1.0.0"}\n' > "${wrap_lane}/package.json"
    local d_bare="${wrap_bare}/app" d_lane="${wrap_lane}/app"
    cp -a "${inv_base}" "${d_bare}"
    cp -a "${inv_base}" "${d_lane}"
    if [[ "${vtag}" == "install_bare" ]]; then
      rm -rf "${d_bare}/package-lock.json" "${d_bare}/node_modules" "${d_lane}/package-lock.json" "${d_lane}/node_modules"
    elif [[ "${vtag}" == "prune" ]]; then
      # Add BOTH: (a) an extraneous entry in package-lock.json + its dir on disk (dep-gyp),
      # AND (b) an extraneous directory on disk that the lockfile does NOT name (orphan-disk)!
      jq --argjson g "${gyp_entry_json}" '.packages["node_modules/dep-gyp"] = ($g + {"extraneous": true})' \
        "${d_bare}/package-lock.json" > "${d_bare}/package-lock.json.new" && mv "${d_bare}/package-lock.json.new" "${d_bare}/package-lock.json"
      cp "${d_bare}/package-lock.json" "${d_lane}/package-lock.json"
      for dd in "${d_bare}" "${d_lane}"; do
        mkdir -p "${dd}/node_modules/dep-gyp" "${dd}/node_modules/orphan-disk"
        printf '{"name":"dep-gyp","version":"1.0.0"}\n' > "${dd}/node_modules/dep-gyp/package.json"
        printf '{"name":"orphan-disk","version":"1.0.0"}\n' > "${dd}/node_modules/orphan-disk/package.json"
      done
    fi
    : > "${MARKS}"
    # shellcheck disable=SC2086
    bare_npm_live "${d_bare}" ${vcmd} --ignore-scripts --no-audit --no-fund "${dest[@]}" >/dev/null 2>"${WORK}/e2e-b.err" || {
      fail "${version}: E2E ${vtag} bare npm failed: $(cat "${WORK}/e2e-b.err")"; continue
    }
    # shellcheck disable=SC2086
    run_live_gate "${d_lane}" ${vcmd} >"${WORK}/e2e-l.out" 2>"${WORK}/e2e-l.err" || {
      fail "${version}: E2E ${vtag} real lane failed: $(cat "${WORK}/e2e-l.err")"; continue
    }
    local tv_b tv_l list_b list_l
    tv_b="$("${CORE}" project-tree --os "${sel_os}" --cpu "${sel_cpu}" ${sel_libc:+--libc "${sel_libc}"} "${d_bare}/package-lock.json" "${d_bare}" 2>/dev/null)" || tv_b=""
    tv_l="$("${CORE}" project-tree --os "${sel_os}" --cpu "${sel_cpu}" ${sel_libc:+--libc "${sel_libc}"} "${d_lane}/package-lock.json" "${d_lane}" 2>/dev/null)" || tv_l=""
    list_b="$(pkg_tree_list "${d_bare}")"
    list_l="$(pkg_tree_list "${d_lane}")"
    local prune_ok=1
    if [[ "${vtag}" == "prune" ]]; then
      [[ ! -e "${d_lane}/node_modules/dep-gyp" && ! -e "${d_lane}/node_modules/orphan-disk" ]] || prune_ok=0
      ! jq -e '.packages["node_modules/dep-gyp"]' "${d_lane}/package-lock.json" >/dev/null 2>&1 || prune_ok=0
    fi
    if (( prune_ok )) \
        && cmp -s "${d_bare}/package.json" "${d_lane}/package.json" \
        && cmp -s "${d_bare}/package-lock.json" "${d_lane}/package-lock.json" \
        && jq -e '.ok == true and (.problems | length) == 0' <<<"${tv_b}" >/dev/null 2>&1 \
        && jq -e '.ok == true and (.problems | length) == 0' <<<"${tv_l}" >/dev/null 2>&1 \
        && [[ "${list_b}" == "${list_l}" ]] \
        && grep -q '^node_modules/dep-deep-4=dep-deep-4@1.0.0$' <<<"${list_l}" \
        && grep -q '^node_modules/dep-opt=dep-opt@1.0.0$' <<<"${list_l}" \
        && grep -q '^node_modules/dep-plain=dep-plain@1.0.0$' <<<"${list_l}" \
        && [[ ! -s "${MARKS}" ]]; then
      pass "${version}: E2E lane vs bare npm (${vtag}): package.json & lockfile byte-identical, trees & versions identical (depth-4, optional, peer; 0 scripts)"
    else
      fail "${version}: E2E (${vtag}) mismatch: prune_ok=${prune_ok} pkg=$(cmp -s "${d_bare}/package.json" "${d_lane}/package.json" && echo same || echo diff) lock=$(cmp -s "${d_bare}/package-lock.json" "${d_lane}/package-lock.json" && echo same || echo diff) list_eq=$([[ "${list_b}" == "${list_l}" ]] && echo same || echo diff) tv_b=${tv_b} tv_l=${tv_l}"
    fi
  done

  # --- Check 1b: a workspace root that appears above the project after the lane has looked there, and selects the binder's staging directory ---
  # A project without workspaces is pinned and never sees it. A workspace root cannot take the pin: the configuration read in the
  # process that becomes npm refuses it.
  if [[ -n "${SAFE_TEST_PORT:-}" ]]; then
    local late late_rc late_above
    cp "${live_layout}/safe-test-seams" "${WORK}/seams.keep" 2>/dev/null || : > "${WORK}/seams.keep"
    for late in solo root; do
      local d_late="${WORK}/t2134-${version}-${late}"
      rm -rf "${d_late}"; mkdir -p "${d_late}"
      cp -a "${inv_base}" "${d_late}/app"
      if [[ "${late}" == root ]]; then
        mkdir -p "${d_late}/app/packages/alpha"
        printf '{"name":"alpha","version":"1.0.0"}\n' > "${d_late}/app/packages/alpha/package.json"
        jq '. + {workspaces: ["packages/*"]}' "${inv_base}/package.json" > "${d_late}/app/package.json"
      fi
      printf '#!/bin/bash\nprintf "%%s" %q > %q\n' '{"name":"outer","version":"1.0.0","workspaces":["app/.safe-bind-*"]}' "${d_late}/package.json" > "${WORK}/late-root-${version}-${late}"
      chmod +x "${WORK}/late-root-${version}-${late}"
      { cat "${WORK}/seams.keep"; printf 'lane_at.bind=run:%s\n' "${WORK}/late-root-${version}-${late}"; } > "${live_layout}/safe-test-seams"
      late_rc=0
      run_live_gate "${d_late}/app" install dep-bin@1.0.0 >"${WORK}/late.out" 2>"${WORK}/late.err" || late_rc=$?
      late_above="$(find "${d_late}" -mindepth 1 -maxdepth 1 -printf '%f\n' | LC_ALL=C sort | tr '\n' ' ')"
      if [[ "${late_above}" != "app package.json " ]]; then
        fail "${version}: a workspace root that appears late (${late}): npm wrote above the project: ${late_above}rc=${late_rc} $(tail -n 3 "${WORK}/late.err")"
      elif [[ "${late}" == solo ]] && (( late_rc == 0 )) && [[ -d "${d_late}/app/node_modules/dep-bin" ]]; then
        pass "${version}: a workspace root that appears above a project without workspaces after the reading changes nothing"
      elif [[ "${late}" == root ]] && (( late_rc == 100 )) && [[ ! -e "${d_late}/app/node_modules/dep-bin" ]] && ! grep -q dep-bin "${d_late}/app/package.json"; then
        pass "${version}: a workspace root that appears above a workspace root after the reading is refused before npm runs, and nothing is written above ($(tail -n1 "${WORK}/late.err" | cut -c1-160))"
      else
        fail "${version}: a workspace root that appears late (${late}): rc=${late_rc} $(tail -n 5 "${WORK}/late.err")"
      fi
    done
    cp "${WORK}/seams.keep" "${live_layout}/safe-test-seams"
  fi

  # --- Check 2 (Per-invocation): every pinned invocation with vs without --no-workspaces in its lane directory kind (no node_modules) ---
  # 2a) frozen config probe (`config list --ignore-scripts ... --json`): differs ONLY in `workspaces` (null vs false)
  local cfg_bare cfg_pin cfg_diff
  cfg_bare="$(bare_npm_live "${inv_base}" config list --ignore-scripts --no-audit --no-fund "${dest[@]}" --json 2>/dev/null)"
  cfg_pin="$(bare_npm_live "${inv_base}" config list --ignore-scripts --no-audit --no-fund "${dest[@]}" --no-workspaces --json 2>/dev/null)"
  cfg_diff="$(jq -rn --argjson a "${cfg_bare}" --argjson b "${cfg_pin}" '[ (($a|keys)+($b|keys))|unique|.[] | select($a[.] != $b[.]) ] | join(",")')"
  if [[ "${cfg_diff}" == "workspaces" ]] && jq -e '.workspaces == null' <<<"${cfg_bare}" >/dev/null && jq -e '.workspaces == false' <<<"${cfg_pin}" >/dev/null; then
    pass "${version}: per-invocation (frozen config probe): --no-workspaces changes ONLY key 'workspaces' (null -> false)"
  else
    fail "${version}: per-invocation (frozen config probe): unexpected diff=${cfg_diff}"
  fi

  # 2b) frozen check (`ci --dry-run`) in a directory without node_modules
  local fc_dir="${WORK}/t2123-perinv-fc-${version}"
  rm -rf "${fc_dir}"; mkdir -p "${fc_dir}"
  cp "${inv_base}/package.json" "${inv_base}/package-lock.json" "${fc_dir}/"
  if bare_npm_live "${fc_dir}" ci --dry-run --ignore-scripts --no-audit --no-fund "${dest[@]}" >/dev/null 2>&1 \
      && bare_npm_live "${fc_dir}" ci --dry-run --ignore-scripts --no-audit --no-fund "${dest[@]}" --no-workspaces >/dev/null 2>&1; then
    pass "${version}: per-invocation (frozen check ci --dry-run): identical exit 0 with and without --no-workspaces"
  else
    fail "${version}: per-invocation (frozen check ci --dry-run) failed"
  fi

  # 2c) projection (`--package-lock-only`) in a scratch dir WITHOUT node_modules across install <spec>, bare install, update, dedupe, prune (depth-4 + optional + peer + extraneous lockfile entry)
  for verb_row in \
    'install_spec|install dep-bin@1.0.0' \
    'install_bare|install' \
    'update|update' \
    'dedupe|dedupe' \
    'prune|prune'; do
    IFS='|' read -r vtag vcmd <<<"${verb_row}"
    local pb="${WORK}/t2123-perinv-proj-${version}-${vtag}-b"
    local pp="${WORK}/t2123-perinv-proj-${version}-${vtag}-p"
    rm -rf "${pb}" "${pp}"; mkdir -p "${pb}" "${pp}"
    cp "${inv_base}/package.json" "${pb}/"
    cp "${inv_base}/package.json" "${pp}/"
    if [[ "${vtag}" != "install_bare" ]]; then
      cp "${inv_base}/package-lock.json" "${pb}/"
      cp "${inv_base}/package-lock.json" "${pp}/"
    fi
    if [[ "${vtag}" == "prune" ]]; then
      jq --argjson g "${gyp_entry_json}" '.packages["node_modules/dep-gyp"] = ($g + {"extraneous": true})' \
        "${pb}/package-lock.json" > "${pb}/package-lock.json.new" && mv "${pb}/package-lock.json.new" "${pb}/package-lock.json"
      cp "${pb}/package-lock.json" "${pp}/package-lock.json"
    fi
    # shellcheck disable=SC2086
    bare_npm_live "${pb}" --package-lock-only --ignore-scripts --no-audit --no-fund "${dest[@]}" ${vcmd} >/dev/null 2>&1 || { fail "${version}: per-invocation proj ${vtag} bare failed"; continue; }
    # shellcheck disable=SC2086
    bare_npm_live "${pp}" --package-lock-only --ignore-scripts --no-audit --no-fund "${dest[@]}" --no-workspaces ${vcmd} >/dev/null 2>&1 || { fail "${version}: per-invocation proj ${vtag} pin failed"; continue; }
    if cmp -s "${pb}/package.json" "${pp}/package.json" && cmp -s "${pb}/package-lock.json" "${pp}/package-lock.json" \
        && jq -e '.packages["node_modules/dep-deep-4"] != null' "${pp}/package-lock.json" >/dev/null 2>&1; then
      pass "${version}: per-invocation (projection ${vtag}, no node_modules): bare vs --no-workspaces lockfile & manifest byte-identical (depth-4 kept)"
    else
      fail "${version}: per-invocation (projection ${vtag}) DIFF between bare and --no-workspaces!"
    fi
  done

  # 2d) binder materialisation (`npm ci` in empty staging dir WITHOUT node_modules, depth-4 + optional + peer)
  local cb="${WORK}/t2123-perinv-ci-${version}-b" cp_d="${WORK}/t2123-perinv-ci-${version}-p"
  rm -rf "${cb}" "${cp_d}"; mkdir -p "${cb}" "${cp_d}"
  cp "${inv_base}/package.json" "${inv_base}/package-lock.json" "${cb}/"
  cp "${inv_base}/package.json" "${inv_base}/package-lock.json" "${cp_d}/"
  bare_npm_live "${cb}" ci --ignore-scripts --no-audit --no-fund "${dest[@]}" >/dev/null 2>&1
  bare_npm_live "${cp_d}" ci --ignore-scripts --no-audit --no-fund "${dest[@]}" --no-workspaces >/dev/null 2>&1
  local c_tv_b c_tv_p
  c_tv_b="$("${CORE}" project-tree --os "${sel_os}" --cpu "${sel_cpu}" ${sel_libc:+--libc "${sel_libc}"} "${cb}/package-lock.json" "${cb}" 2>/dev/null)"
  c_tv_p="$("${CORE}" project-tree --os "${sel_os}" --cpu "${sel_cpu}" ${sel_libc:+--libc "${sel_libc}"} "${cp_d}/package-lock.json" "${cp_d}" 2>/dev/null)"
  if [[ "$(pkg_tree_list "${cb}")" == "$(pkg_tree_list "${cp_d}")" ]] \
      && [[ "$(tree_digest "${cb}/node_modules")" == "$(tree_digest "${cp_d}/node_modules")" ]] \
      && jq -e '.ok == true and (.problems | length) == 0' <<<"${c_tv_b}" >/dev/null \
      && jq -e '.ok == true and (.problems | length) == 0' <<<"${c_tv_p}" >/dev/null \
      && grep -q '^node_modules/dep-deep-4=dep-deep-4@1.0.0$' <<<"$(pkg_tree_list "${cp_d}")"; then
    pass "${version}: per-invocation (binder ci in empty staging dir): bare vs --no-workspaces identical verified tree (depth-4, optional, peer)"
  else
    fail "${version}: per-invocation (binder ci) DIFF!"
  fi

  # --- Unreachable lockfile entry NOT marked extraneous ---
  # package.json depends ONLY on dep-deep-1; package-lock.json also contains node_modules/dep-gyp
  # WITHOUT "extraneous": true. Measure bare `npm ci`, `npm ci --no-workspaces`, and real lane `ci`!
  local unr_seed="${WORK}/t2123-unr-seed-${version}"
  rm -rf "${unr_seed}"; mkdir -p "${unr_seed}"
  printf '{"name":"unr-app","version":"1.0.0","dependencies":{"dep-deep-1":"1.0.0"}}\n' > "${unr_seed}/package.json"
  bare_npm_live "${unr_seed}" install --package-lock-only --ignore-scripts --no-audit --no-fund "${dest[@]}" >/dev/null 2>&1 || { fail "${version}: unr seed failed"; return; }
  # Inject unreachable dep-gyp WITHOUT extraneous:true
  jq --argjson g "${gyp_entry_json}" '.packages["node_modules/dep-gyp"] = ($g | del(.extraneous))' \
    "${unr_seed}/package-lock.json" > "${unr_seed}/package-lock.json.new" && mv "${unr_seed}/package-lock.json.new" "${unr_seed}/package-lock.json"

  local u_bare="${WORK}/t2123-unr-${version}-bare" u_pin="${WORK}/t2123-unr-${version}-pin" u_wrap="${WORK}/t2123-unr-${version}-lane"
  rm -rf "${u_bare}" "${u_pin}" "${u_wrap}"
  cp -a "${unr_seed}" "${u_bare}"
  cp -a "${unr_seed}" "${u_pin}"
  mkdir -p "${u_wrap}"
  printf '{"name":"home-stray","version":"1.0.0"}\n' > "${u_wrap}/package.json"
  cp -a "${unr_seed}" "${u_wrap}/app"

  local u_b_rc=0 u_p_rc=0 u_l_rc=0
  bare_npm_live "${u_bare}" ci --ignore-scripts --no-audit --no-fund "${dest[@]}" >/dev/null 2>"${WORK}/unr-b.err" || u_b_rc=$?
  bare_npm_live "${u_pin}" ci --ignore-scripts --no-audit --no-fund "${dest[@]}" --no-workspaces >/dev/null 2>"${WORK}/unr-p.err" || u_p_rc=$?
  run_live_gate "${u_wrap}/app" ci >"${WORK}/unr-l.out" 2>"${WORK}/unr-l.err" || u_l_rc=$?
  local u_b_has=no u_p_has=no u_l_has=no
  [[ ! -e "${u_bare}/node_modules/dep-gyp" ]] || u_b_has=yes
  [[ ! -e "${u_pin}/node_modules/dep-gyp" ]] || u_p_has=yes
  [[ ! -e "${u_wrap}/app/node_modules/dep-gyp" ]] || u_l_has=yes
  if (( u_b_rc == 0 && u_p_rc == 0 )); then
    if [[ "${u_b_has}" == "${u_p_has}" ]]; then
      if (( u_l_rc == 0 )) && [[ "$(pkg_tree_list "${u_bare}")" == "$(pkg_tree_list "${u_wrap}/app")" ]]; then
        pass "${version}: unreachable non-extraneous lockfile entry: bare_ci(rc=0,gyp=${u_b_has}) == pin_ci(rc=0,gyp=${u_p_has}) == lane(rc=0,gyp=${u_l_has})"
      elif (( u_l_rc != 0 )) && ! grep -qE 'npm launcher|kind_not_admitted|origin_not_canonical' "${WORK}/unr-l.err"; then
        pass "${version}: unreachable non-extraneous lockfile entry: bare_ci(rc=0,gyp=${u_b_has}) pin_ci(rc=0,gyp=${u_p_has}) lane refused(rc=${u_l_rc}: $(tail -n1 "${WORK}/unr-l.err"))"
      else
        fail "${version}: unreachable non-extraneous lockfile entry: lane rc=${u_l_rc} bare_gyp=${u_b_has} pin_gyp=${u_p_has} lane_gyp=${u_l_has} err=$(tail -n1 "${WORK}/unr-l.err")"
      fi
    else
      # Bare npm ci and pinned npm ci DIFFER on unreachable entry -> lane MUST refuse (never silently publish a different tree)!
      if (( u_l_rc != 0 )) && [[ ! -e "${u_wrap}/app/node_modules" ]]; then
        pass "${version}: unreachable non-extraneous lockfile entry: bare_ci(gyp=${u_b_has}) != pin_ci(gyp=${u_p_has}), and lane REFUSED cleanly (rc=${u_l_rc}, nothing published: $(tail -n1 "${WORK}/unr-l.err"))"
      else
        fail "${version}: STOP! unreachable non-extraneous lockfile entry: bare_ci(gyp=${u_b_has}) != pin_ci(gyp=${u_p_has}), and lane published (rc=${u_l_rc}, gyp=${u_l_has})!"
      fi
    fi
  else
    pass "${version}: unreachable non-extraneous lockfile entry: bare_ci(rc=${u_b_rc},gyp=${u_b_has}) pin_ci(rc=${u_p_rc},gyp=${u_p_has}) lane(rc=${u_l_rc},gyp=${u_l_has})"
  fi

  # --- Requirement #7 observation: {"workspaces": {}} on real @npmcli/map-workspaces ---
  local empty_obj="${WORK}/t2123-empty-obj-${version}" eo_out="${WORK}/t2123-empty-obj-${version}.out" eo_rc=0
  rm -rf "${empty_obj}" "${eo_out}"; mkdir -p "${empty_obj}"
  printf '{"name":"empty-obj","version":"1.0.0","workspaces":{}}\n' > "${empty_obj}/package.json"
  run_map_probe "${node}" "${npm_dir}" "${empty_obj}" "${eo_out}" || eo_rc=$?
  if (( eo_rc == 4 )) && jq -e '.error_code == "EWORKSPACESCONFIG"' "${eo_out}" >/dev/null 2>&1; then
    pass "${version}: observation {\"workspaces\":{}} exits 4 with EWORKSPACESCONFIG in real @npmcli/map-workspaces"
  else
    fail "${version}: observation {\"workspaces\":{}} unexpected: rc=${eo_rc} out=$(cat "${eo_out}" 2>/dev/null)"
  fi
}

# 6. Requirement #5: Measured bounds on ancestor discovery (513 members, 20,001 dirs, 1 plain ancestor)
ticket_2123_bounds_measurement() {
  local b_plain="${WORK}/t2123-bounds-plain" b_mem="${WORK}/t2123-bounds-513" b_dirs="${WORK}/t2123-bounds-20001" b_snap="${WORK}/t2123-bounds-snap"
  rm -rf "${b_plain}" "${b_mem}" "${b_dirs}" "${b_snap}"
  mkdir -p "${b_plain}" "${b_mem}/packages" "${b_dirs}" "${b_snap}"
  printf '{"name":"home-stray","version":"1.0.0"}\n' > "${b_plain}/package.json"
  printf '{"name":"cap-513","version":"1.0.0","workspaces":["packages/*"]}\n' > "${b_mem}/package.json"
  printf '{"name":"cap-20001","version":"1.0.0","workspaces":["*"]}\n' > "${b_dirs}/package.json"

  python3 -I -c '
import os, sys
mem_root, dirs_root = sys.argv[1], sys.argv[2]
for i in range(1, 514):
    d = os.path.join(mem_root, "packages", "m%d" % i)
    os.mkdir(d)
    with open(os.path.join(d, "package.json"), "w") as f:
        f.write("{\"name\":\"m%d\",\"version\":\"1.0.0\"}\n" % i)
for i in range(1, 20002):
    os.mkdir(os.path.join(dirs_root, "d%05d" % i))
' "${b_mem}" "${b_dirs}"

  local t0 t1 ms_plain ms_513 ms_20001 out_p out_513 out_20001
  t0="$(date +%s%3N)"
  out_p="$("${CORE}" project-workspaces --ancestor --project "${b_plain}" --snapshot-dir "${b_snap}" 2>/dev/null)"
  t1="$(date +%s%3N)"; ms_plain=$((t1 - t0))

  rm -rf "${b_snap}"; mkdir -p "${b_snap}"
  t0="$(date +%s%3N)"
  out_513="$("${CORE}" project-workspaces --ancestor --project "${b_mem}" --snapshot-dir "${b_snap}" 2>/dev/null)"
  t1="$(date +%s%3N)"; ms_513=$((t1 - t0))

  rm -rf "${b_snap}"; mkdir -p "${b_snap}"
  t0="$(date +%s%3N)"
  out_20001="$("${CORE}" project-workspaces --ancestor --project "${b_dirs}" --snapshot-dir "${b_snap}" 2>/dev/null)"
  t1="$(date +%s%3N)"; ms_20001=$((t1 - t0))

  if jq -e '.ok == true and .has_workspaces == false' <<<"${out_p}" >/dev/null 2>&1 \
      && jq -e '.ok == false and .reason == "workspace_cap_exceeded" and (.detail | contains("max_members"))' <<<"${out_513}" >/dev/null 2>&1 \
      && jq -e '.ok == false and .reason == "workspace_cap_exceeded" and (.detail | contains("max_dirs"))' <<<"${out_20001}" >/dev/null 2>&1; then
    pass "L9 bounds measured: plain-ancestor=${ms_plain}ms, max_members(513)=${ms_513}ms, max_dirs(20001, workspaces:[*])=${ms_20001}ms"
  else
    fail "L9 bounds failed: plain=${out_p} 513=${out_513} 20001=${out_20001}"
  fi
}

# The versions. Two are measured ones that live in Node installations nobody upgrades. The third is the newest npm 12 of the
# machine: the npm an install on this machine really runs, which moves when its owner upgrades it. Named exactly, it turned
# this suite red on the day of the upgrade (ticket 2155); looked up, the upgrade is measured by the next run instead.
versions=(11.20.0 12.2.1)
newest_npm=""
if newest_npm="$(safe_test_newest_npm_of_major 12)"; then newest_npm="${newest_npm%%$'\t'*}"; else newest_npm=""; fi
if [[ -n "${newest_npm}" ]] && safe_test_npm_version_newer "${newest_npm}" 12.2.1; then
  printf '# newest npm 12 on this machine: %s\n' "${newest_npm}"
  versions+=("${newest_npm}")
elif [[ "${SAFE_TEST_STRICT:-}" == "1" ]]; then
  fail "an npm 12 newer than 12.2.1 is required under SAFE_TEST_STRICT=1 but none was found under $(safe_test_mise_node_root) (newest: ${newest_npm:-none})"
else
  printf 'SKIP: no npm 12 newer than 12.2.1 under %s (newest: %s)\n' "$(safe_test_mise_node_root)" "${newest_npm:-none}"
fi

ran=0
for version in "${versions[@]}"; do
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
  ticket_2123_live_cases "${version}" "${node}" "${npm_dir}"
done
ticket_2123_bounds_measurement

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
