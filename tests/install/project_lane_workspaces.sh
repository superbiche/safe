#!/usr/bin/env bash
# Hermetic gate suite (ticket 1654): workspaces in the npm project lane.
#
# Exercises the real `npm` gate wrapper from a scratch `safe_test_layout` with
# `--operator-home <empty scratch dir>`, `install.project_lane = true`, and
# quoted-heredoc stand-ins for node, npm-cli.js, and safe-audit (every stand-in's
# replies are asserted before any case relies on them).
#
# Terminal cases clear all four agent markers on an explicit PTY, and a dedicated
# case verifies each marker (CODEX_THREAD_ID, CODEX_CI, CLAUDECODE, OPENCODE)
# still refuses. Must produce identical pass counts with CLAUDECODE=1 and unset.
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
# compiled [<row> <where it is held>]: the dispatcher under test is the compiled one. A row that comes between two programs of the Bash lane has no place in it: the note says which Go test holds it.
compiled() { [[ " ${SAFE_TEST_PORT:-} " == *" safe "* ]] || return 1; [[ -z "${1:-}" ]] || printf '# %s: held by %s\n' "$1" "$2"; }

# shellcheck source=tests/lib/safe-core.sh
source "${ROOT}/tests/lib/safe-core.sh"
# shellcheck source=tests/lib/gate-lib-under-test.sh
source "${ROOT}/tests/lib/gate-lib-under-test.sh"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/safe-hermetic-ws.XXXXXX")" || exit 1
safe_test_compose_exit_trap "rm -rf -- \"\${WORK}\""

safe_core_test_prepare "${ROOT}" "${WORK}/safe-core" || {
  if [[ "${SAFE_TEST_STRICT:-}" == "1" ]]; then
    printf 'FAIL: safe-core cannot be built under SAFE_TEST_STRICT=1\n' >&2
    exit 1
  fi
  printf 'SKIP: safe-core cannot be built\n'
  exit 0
}

LAYOUT="${WORK}/layout"
OP_HOME="${WORK}/op-home"
ROOTS_DIR="${WORK}/roots"
FAKE_PREFIX="${WORK}/fake"
FAKEBIN="${FAKE_PREFIX}/bin"
FAKE_NPM_DIR="${FAKE_PREFIX}/lib/node_modules/npm"
STUB_STATE="${WORK}/stub-state"
mkdir -p "${OP_HOME}" "${ROOTS_DIR}" "${FAKEBIN}" "${FAKE_NPM_DIR}/bin" "${STUB_STATE}"

safe_test_layout "${ROOT}" "${LAYOUT}" --operator-home "${OP_HOME}" --roots-under "${ROOTS_DIR}" >/dev/null || {
  printf 'FAIL: safe_test_layout failed\n' >&2
  exit 1
}

# A fixture commit names its own identity (ws_commit_all). Without this setting git makes one up on a host whose
# name has a domain and refuses on any other, so a fixture that forgot it passed or failed by the machine (ticket 2415).
git config --global user.useConfigOnly true || exit 1

# Enable the project lane (with cooldown_days=0 for offline hermetic judging) in the layout's run config root.
RUN_CFG_DIR="$(safe_test_root "${LAYOUT}" config)/run"
mkdir -p "${RUN_CFG_DIR}"
printf '{"install":{"cooldown_days":0}}\n' > "${RUN_CFG_DIR}/config.json"

# --- Stand-in node + npm-cli.js (quoted heredocs, absolute paths & builtins only) ---
# Driven via files in STUB_STATE because the lane supplies a restricted environment.
cat > "${FAKEBIN}/node" <<'STUB'
#!/usr/bin/env bash
set -eu
STATE_DIR="__STUB_STATE__"
# Case A: lane-probe.cjs <npmDir> <mode>
if [[ "${1:-}" == */lane-probe.cjs ]]; then
  mode="${3:-}"
  if [[ "${mode}" == config-stage || "${mode}" == npm-run ]]; then shift 4; exec "$@"; fi
  body="$(/usr/bin/cat)"
  if [[ "${mode}" == config-discover || "${mode}" == config-audit ]]; then
    source "${0%/*}/lane-config-stub.sh"
    safe_test_lane_config_reply "$1" "$2" "${mode}" "${body}"
    exit $?
  fi
  case "${mode}" in
    deref)
      tok="$(/usr/bin/jq -r '.token // ""' <<<"${body}")"
      case "${tok}" in
        i|install) /usr/bin/printf '{"command":"install"}' ;;
        ci) /usr/bin/printf '{"command":"ci"}' ;;
        up|update) /usr/bin/printf '{"command":"update"}' ;;
        ddp|dedupe) /usr/bin/printf '{"command":"dedupe"}' ;;
        prune) /usr/bin/printf '{"command":"prune"}' ;;
        *) /usr/bin/printf '{"command":null}' ;;
      esac
      exit 0
      ;;
    capability)
      /usr/bin/printf '{"version":"12.2.1","atFloor":true,"missing":[]}'
      exit 0
      ;;
    agreement)
      /usr/bin/printf '{"disagreements":[]}'
      exit 0
      ;;
    selection)
      /usr/bin/printf '{"os":"linux","cpu":"x64","libc":"glibc","omit":[]}'
      exit 0
      ;;
    registries)
      # npm's registry configuration as the lane's probe reports it: the document a case wrote,
      # else the public registry with no scope mapped.
      if [[ -f "${STATE_DIR}/registries.json" ]]; then
        /usr/bin/cat "${STATE_DIR}/registries.json"
        exit 0
      fi
      /usr/bin/printf '{"schema_version":1,"registry":"https://registry.npmjs.org/","scope":"","scoped":{}}'
      exit 0
      ;;
    workspaces)
      if [[ -f "${STATE_DIR}/fail-map-workspaces" ]]; then
        exit 3
      fi
      if [[ -f "${STATE_DIR}/project-error-code" ]]; then
        code="$(/usr/bin/cat "${STATE_DIR}/project-error-code")"
        /usr/bin/jq -cn --arg c "${code}" '{error_code: $c}'
        exit 4
      fi
      if [[ -f "${STATE_DIR}/bad-shape-map-workspaces" ]]; then
        /usr/bin/printf '{"members":"not-an-array"}'
        exit 0
      fi
      if [[ -f "${STATE_DIR}/map-workspaces-by-name.json" ]]; then
        pkg_name="$(/usr/bin/jq -r '.pkg.name // ""' <<<"${body}")"
        /usr/bin/jq -c --arg n "${pkg_name}" '.[$n] // {"members":[]}' "${STATE_DIR}/map-workspaces-by-name.json"
        exit 0
      fi
      if [[ -f "${STATE_DIR}/map-workspaces.json" ]]; then
        /usr/bin/cat "${STATE_DIR}/map-workspaces.json"
        exit 0
      fi
      /usr/bin/printf '{"members":[]}'
      exit 0
      ;;
    *)
      exit 2
      ;;
  esac
fi

# Case B: node <path>/npm-cli.js <args...>
if [[ "${1:-}" == */npm-cli.js ]]; then
  shift
  printf 'NPM_CALL:' >> "${STATE_DIR}/npm.log"
  printf ' %q' "$@" >> "${STATE_DIR}/npm.log"
  printf '\n' >> "${STATE_DIR}/npm.log"

  # Determine subcommand (first non-flag word, or config/ci/install)
  sub=""
  has_ws_flag=0
  has_no_ws=0
  is_lock_only=0
  is_dry_run=0
  for a in "$@"; do
    case "${a}" in
      -w|--workspace|--workspace=*|-ws|--ws|--workspaces|--workspaces=true|--include-workspace-root|--include-workspace-root=true|--iwr|--iwr=true)
        has_ws_flag=1 ;;
      --no-workspaces|--workspaces=false)
        has_no_ws=1 ;;
      --package-lock-only|--package-lock-only=true) is_lock_only=1 ;;
      --dry-run|--dry-run=true) is_dry_run=1 ;;
    esac
    if [[ -z "${sub}" && "${a}" != -* ]]; then
      sub="${a}"
    fi
  done

  if [[ "${sub}" == "config" ]]; then
    # Mirror real npm 11/12: `npm config list` fails with ENOWORKSPACES for active workspace flags
    # (-w/--workspace/--workspaces/--ws), while `--no-workspaces` / `--workspaces=false` succeeds and
    # sets workspaces=false (npm/lib/npm.js: hasWsConfig = get('workspaces') || get('workspace').length).
    if (( has_ws_flag )); then
      /usr/bin/printf 'npm error code ENOWORKSPACES\n' >&2
      exit 1
    fi
    if [[ -f "${STATE_DIR}/config-extra.json" ]]; then
      /usr/bin/cat "${STATE_DIR}/config-extra.json"
      exit 0
    fi
    # Echo effective cooldown flags from argv so safe_gate_project_lane_cooldown_reason passes,
    # and mirror real npm reading workspace= from userconfig ($HOME/.npmrc) if present.
    ex_json="[]"
    for a in "$@"; do
      if [[ "${a}" == --min-release-age-exclude=* && "${a#*=}" != "" ]]; then
        ex_json="$(/usr/bin/jq -cn --argjson cur "${ex_json}" --arg v "${a#*=}" '$cur + [$v]')"
      fi
    done
    ws_json="[]"
    if [[ -n "${HOME:-}" && -r "${HOME}/.npmrc" ]]; then
      while IFS= read -r rc_line || [[ -n "${rc_line}" ]]; do
        if [[ "${rc_line}" == workspace=* ]]; then
          ws_json="$(/usr/bin/jq -cn --argjson cur "${ws_json}" --arg v "${rc_line#workspace=}" '$cur + [$v]')"
        fi
      done < "${HOME}/.npmrc"
    fi
    ws_enabled_json="null"
    if (( has_no_ws )) && [[ ! -f "${STATE_DIR}/ignore-no-workspaces" ]]; then
      ws_enabled_json="false"
    fi
    /usr/bin/jq -cn --argjson ex "${ex_json}" --argjson ws "${ws_json}" --argjson wse "${ws_enabled_json}" \
      '{"registry":"https://registry.npmjs.org/","package-lock":true,"os":null,"cpu":null,"min-release-age":0,"min-release-age-exclude":$ex,"omit":[],"include":[],"ignore-scripts":true,"install-strategy":"hoisted","workspaces":$wse} + (if ($ws | length) > 0 then {workspace: $ws} else {} end)'
    exit 0
  fi

  if [[ "${sub}" == "ci" && "${is_dry_run}" == "1" ]]; then
    exit 0
  fi

  if (( is_lock_only )); then
    # Projection step: apply scripted mutations from STATE_DIR.
    if [[ -f "${STATE_DIR}/proj-lock.json" ]]; then
      /usr/bin/cp -- "${STATE_DIR}/proj-lock.json" "./package-lock.json"
    fi
    if [[ -d "${STATE_DIR}/proj-files" ]]; then
      ( cd "${STATE_DIR}/proj-files" && /usr/bin/cp -a . "${OLDPWD}/" )
    fi
    exit 0
  fi

  if [[ "${sub}" == "ci" ]]; then
    # Frozen materialisation inside staging: record whether node_modules already
    # exists in cwd (invariant: no pinned reifying call ever runs on a populated tree).
    if (( has_no_ws && ! is_lock_only && ! is_dry_run )); then
      nm_present=0
      [[ ! -e ./node_modules && ! -L ./node_modules ]] || nm_present=1
      /usr/bin/printf 'PINNED_REIFY_NM=%d\n' "${nm_present}" >> "${STATE_DIR}/pinned-reify.log"
    fi
    # Copy fixture tree prepared in STATE_DIR.
    printf 'FROZEN_CI_CALL:' >> "${STATE_DIR}/frozen.log"
    printf ' %q' "$@" >> "${STATE_DIR}/frozen.log"
    printf '\n' >> "${STATE_DIR}/frozen.log"
    if [[ -d "${STATE_DIR}/ci-tree" ]]; then
      ( cd "${STATE_DIR}/ci-tree" && /usr/bin/cp -a . "${OLDPWD}/" )
    fi
    exit 0
  fi
  if (( has_no_ws && ! is_lock_only && ! is_dry_run )) && [[ "${sub}" != "config" ]]; then
    nm_present=0
    [[ ! -e ./node_modules && ! -L ./node_modules ]] || nm_present=1
    /usr/bin/printf 'PINNED_REIFY_NM=%d\n' "${nm_present}" >> "${STATE_DIR}/pinned-reify.log"
  fi
  exit 0
fi

exit 2
STUB
sed -i "s|__STUB_STATE__|${STUB_STATE}|g" "${FAKEBIN}/node"
cp -- "${ROOT}/tests/lib/lane-config-stub.sh" "${FAKEBIN}"
chmod +x "${FAKEBIN}/node"

cat > "${FAKE_NPM_DIR}/bin/npm-cli.js" <<'STUB'
#!/usr/bin/env bash
set -eu
STATE_DIR="__STUB_STATE__"
sub=""
for a in "$@"; do
  if [[ "${a}" != -* ]]; then sub="${a}"; break; fi
done
if [[ "${sub}" == "prefix" ]]; then
  pwd -P
  exit 0
fi
if [[ "${sub}" == "root" ]]; then
  printf '%s/node_modules\n' "$(pwd -P)"
  exit 0
fi
printf 'DELEGATE_NPM:' >> "${STATE_DIR}/delegate.log"
printf ' %q' "$@" >> "${STATE_DIR}/delegate.log"
printf '\n' >> "${STATE_DIR}/delegate.log"
exit 0
STUB
sed -i "s|__STUB_STATE__|${STUB_STATE}|g" "${FAKE_NPM_DIR}/bin/npm-cli.js"
chmod +x "${FAKE_NPM_DIR}/bin/npm-cli.js"
ln -s "../lib/node_modules/npm/bin/npm-cli.js" "${FAKEBIN}/npm"
printf '{"name":"npm","version":"12.2.1"}\n' > "${FAKE_NPM_DIR}/package.json"

# --- Stand-in safe-core wrapper (quoted heredoc, builtins & absolute paths only) ---
# Delegates every call to the real safe-core binary, rewriting ONLY when a case
# explicitly arms rewrite-bind-published or admit-override.json in STUB_STATE.
# vanish-ancestor-manifest changes no reply. Its first line is an ancestor directory:
# for the ancestor read of that one directory, and only while the real program runs,
# one file is taken away and then put back as it was, which is the window ticket
# 2123's reviews found (an entry listed in one shape and read in another). The file
# is the directory's package.json, or the path on the second line (a link's target);
# it is moved aside, or made unreadable when the third line says `unreadable`.
mv -- "${LAYOUT}/safe-core" "${LAYOUT}/safe-core.real"
cat > "${LAYOUT}/safe-core" <<'STUB'
#!/usr/bin/env bash
set -eu
REAL_CORE="__REAL_CORE__"
STATE_DIR="__STUB_STATE__"
if [[ "${1:-}" == "project-admit" && -f "${STATE_DIR}/admit-override.json" ]]; then
  /usr/bin/cat "${STATE_DIR}/admit-override.json"
  exit 0
fi
if [[ "${1:-}" == "project-bind" && -f "${STATE_DIR}/rewrite-bind-published" ]]; then
  out="$("${REAL_CORE}" "$@")"
  rc=$?
  if (( rc == 0 )); then
    /usr/bin/jq -c '.publication.published = ["package-lock.json", "unexpected/package.json"]' <<<"${out}"
    exit 0
  fi
  /usr/bin/printf '%s\n' "${out}"
  exit "${rc}"
fi
if [[ "${1:-}" == "project-workspaces" && -f "${STATE_DIR}/vanish-ancestor-manifest" ]]; then
  vanish_dir=""
  vanish_file=""
  vanish_how=""
  { IFS= read -r vanish_dir || true; IFS= read -r vanish_file || true; IFS= read -r vanish_how || true; } < "${STATE_DIR}/vanish-ancestor-manifest"
  [[ -n "${vanish_file}" ]] || vanish_file="${vanish_dir}/package.json"
  vanish_mode=""
  vanish_project=""
  vanish_prev=""
  for vanish_arg in "$@"; do
    case "${vanish_arg}" in
      --ancestor | --strict-ancestor) vanish_mode="${vanish_arg}" ;;
    esac
    [[ "${vanish_prev}" != "--project" ]] || vanish_project="${vanish_arg}"
    vanish_prev="${vanish_arg}"
  done
  if [[ -n "${vanish_dir}" && -n "${vanish_mode}" && "${vanish_project}" == "${vanish_dir}" && -f "${vanish_file}" && ! -L "${vanish_file}" ]]; then
    rc=0
    if [[ "${vanish_how}" == "unreadable" ]]; then
      vanish_perm="$(/usr/bin/stat -c '%a' -- "${vanish_file}")"
      /usr/bin/chmod 000 -- "${vanish_file}"
      "${REAL_CORE}" "$@" || rc=$?
      /usr/bin/chmod "${vanish_perm}" -- "${vanish_file}"
      /usr/bin/printf 'UNREADABLE: %s\n' "${vanish_mode}" >> "${STATE_DIR}/vanish.log"
    else
      /usr/bin/mv -- "${vanish_file}" "${vanish_file}.aside"
      "${REAL_CORE}" "$@" || rc=$?
      /usr/bin/mv -- "${vanish_file}.aside" "${vanish_file}"
      /usr/bin/printf 'VANISHED: %s\n' "${vanish_mode}" >> "${STATE_DIR}/vanish.log"
    fi
    exit "${rc}"
  fi
fi
exec "${REAL_CORE}" "$@"
STUB
sed -i "s|__REAL_CORE__|${LAYOUT}/safe-core.real|g; s|__STUB_STATE__|${STUB_STATE}|g" "${LAYOUT}/safe-core"
chmod +x "${LAYOUT}/safe-core"

# --- Stand-in safe-audit (quoted heredoc, absolute paths & builtins only) ---
cat > "${LAYOUT}/safe-audit" <<'STUB'
#!/usr/bin/env bash
set -eu
STATE_DIR="__STUB_STATE__"
for a in "$@"; do
  if [[ "${a}" == "scanner-batch" ]]; then
    req="$(/usr/bin/cat)"
    /usr/bin/printf 'EVIDENCE_INPUT\t%s\n' "${req}" >> "${STATE_DIR}/audit-requests.log"
    /usr/bin/jq -c '{schema_version: 1, policy: {block_severities: ["critical"]}, identities: [.packages[] | {name, version, coverage: "complete", gap: "", advisories: []}], blocklist: []}' <<<"${req}"
    exit 0
  fi
  if [[ "${a}" == "--evidence-only" ]]; then
    req="$(/usr/bin/cat)"
    /usr/bin/printf 'SOCKET_INPUT\t%s\n' "${req}" >> "${STATE_DIR}/audit-requests.log"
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
    /usr/bin/printf 'REPO_AUDIT\t%s\n' "$*" >> "${STATE_DIR}/audit-requests.log"
    # Find --result-out
    out=""
    prev=""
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
sed -i "s|__STUB_STATE__|${STUB_STATE}|g" "${LAYOUT}/safe-audit"
chmod +x "${LAYOUT}/safe-audit"

# --- Assert stand-in behaviour BEFORE relying on any stand-in ---
verify_standins() {
  local probe_out cfg_out audit_out
  [[ -x "${FAKEBIN}/npm" && -x "${FAKEBIN}/node" ]] || { fail "stand-in npm/node not executable at ${FAKEBIN}"; return 1; }
  probe_out="$(printf '{"token":"ci"}' | "${FAKEBIN}/node" "/tmp/lane-probe.cjs" "${FAKE_NPM_DIR}" deref)"
  [[ "${probe_out}" == '{"command":"ci"}' ]] || { fail "stand-in node deref mismatch: ${probe_out}"; return 1; }
  cfg_out="$("${FAKEBIN}/node" "${FAKE_NPM_DIR}/bin/npm-cli.js" config list --json --min-release-age=0 --min-release-age-exclude=)"
  jq -e '.registry == "https://registry.npmjs.org/" and ."package-lock" == true and ."min-release-age" == 0 and .workspaces == null' <<<"${cfg_out}" >/dev/null 2>&1 || { fail "stand-in npm config mismatch: ${cfg_out}"; return 1; }
  cfg_out="$("${FAKEBIN}/node" "${FAKE_NPM_DIR}/bin/npm-cli.js" config list --no-workspaces --json --min-release-age=0 --min-release-age-exclude=)"
  jq -e '.workspaces == false' <<<"${cfg_out}" >/dev/null 2>&1 || { fail "stand-in npm config --no-workspaces mismatch: ${cfg_out}"; return 1; }
  if "${FAKEBIN}/node" "${FAKE_NPM_DIR}/bin/npm-cli.js" config list -w alpha --json >/dev/null 2>&1; then
    fail "stand-in npm config list did not reject -w with ENOWORKSPACES"
    return 1
  fi
  local pfx_out root_out
  pfx_out="$(cd "${WORK}" && "${FAKEBIN}/npm" prefix)"
  root_out="$(cd "${WORK}" && "${FAKEBIN}/npm" root)"
  [[ "${pfx_out}" == "$(cd "${WORK}" && pwd -P)" && "${root_out}" == "${pfx_out}/node_modules" ]] || { fail "stand-in npm prefix/root mismatch: pfx=${pfx_out} root=${root_out}"; return 1; }
  audit_out="$(printf '{"packages":[{"name":"x","version":"1.0.0"}],"blocklist_names":["x"]}' | "${LAYOUT}/safe-audit" scanner-batch --evidence)"
  jq -e '.schema_version == 1 and .identities[0].coverage == "complete"' <<<"${audit_out}" >/dev/null 2>&1 || { fail "stand-in safe-audit mismatch: ${audit_out}"; return 1; }
  local sock_out core_ver ws_err_out ws_err_rc=0
  sock_out="$(printf '{"roots":[{"name":"x","version":"1.0.0"}]}' | "${LAYOUT}/safe-audit" --evidence-only)"
  jq -e '.schema_version == 1 and .roots[0].outcome == "clear" and .roots[0].gate_exit == 0 and .roots[0].line == "ok"' <<<"${sock_out}" >/dev/null 2>&1 || { fail "stand-in safe-audit --evidence-only mismatch: ${sock_out}"; return 1; }
  printf 'EDUPLICATEWORKSPACE' > "${STUB_STATE}/project-error-code"
  ws_err_out="$(printf '{}' | "${FAKEBIN}/node" "/tmp/lane-probe.cjs" "${FAKE_NPM_DIR}" workspaces)" || ws_err_rc=$?
  rm -f "${STUB_STATE}/project-error-code"
  if (( ws_err_rc != 4 )) || ! jq -e '.error_code == "EDUPLICATEWORKSPACE"' <<<"${ws_err_out}" >/dev/null 2>&1; then
    fail "stand-in node workspaces exit-4 mismatch: rc=${ws_err_rc} out=${ws_err_out}"
    return 1
  fi
  core_ver="$("${LAYOUT}/safe-core" --version 2>/dev/null || true)"
  [[ -n "${core_ver}" ]] || { fail "stand-in safe-core wrapper failed to delegate --version"; return 1; }
  printf '{"schema_version":1,"ok":false,"refusals":[{"where":"x","reason":"y"}],"names":[],"checked":[]}\n' > "${STUB_STATE}/admit-override.json"
  local admit_ovr
  admit_ovr="$("${LAYOUT}/safe-core" project-admit)"
  rm -f "${STUB_STATE}/admit-override.json"
  jq -e '.refusals[0].where == "x"' <<<"${admit_ovr}" >/dev/null 2>&1 || { fail "stand-in safe-core admit override mismatch: ${admit_ovr}"; return 1; }
  # The vanish arm: only the ancestor read of the armed directory loses the manifest, and only while the
  # real program runs; the file is back afterwards with its bytes, and any other call is untouched.
  local vanish_probe="${WORK}/standin-vanish" vanish_before vanish_doc vanish_other
  mkdir -p "${vanish_probe}/armed" "${vanish_probe}/other" "${vanish_probe}/snap-a" "${vanish_probe}/snap-b" "${vanish_probe}/snap-c"
  printf '{"name":"armed","workspaces":["packages/*"]}\n' > "${vanish_probe}/armed/package.json"
  printf '{"name":"other","workspaces":["packages/*"]}\n' > "${vanish_probe}/other/package.json"
  vanish_before="$(sha256sum < "${vanish_probe}/armed/package.json")"
  printf '%s\n' "${vanish_probe}/armed" > "${STUB_STATE}/vanish-ancestor-manifest"
  vanish_other="$("${LAYOUT}/safe-core" project-workspaces --strict-ancestor --project "${vanish_probe}/other" --snapshot-dir "${vanish_probe}/snap-a")"
  if [[ -e "${STUB_STATE}/vanish.log" ]] || ! jq -e '.ok == true and .has_workspaces == true' <<<"${vanish_other}" >/dev/null 2>&1; then
    fail "stand-in safe-core vanish arm touched a directory it was not armed for: ${vanish_other}"
    return 1
  fi
  vanish_other="$("${LAYOUT}/safe-core" project-workspaces --check-only --project "${vanish_probe}/armed")"
  if [[ -e "${STUB_STATE}/vanish.log" ]] || ! jq -e '.has_workspaces == true' <<<"${vanish_other}" >/dev/null 2>&1; then
    fail "stand-in safe-core vanish arm touched a call that is not an ancestor read: ${vanish_other}"
    return 1
  fi
  vanish_doc="$("${LAYOUT}/safe-core" project-workspaces --strict-ancestor --project "${vanish_probe}/armed" --snapshot-dir "${vanish_probe}/snap-b")"
  vanish_other="$("${LAYOUT}/safe-core" project-workspaces --ancestor --project "${vanish_probe}/armed" --snapshot-dir "${vanish_probe}/snap-c")"
  rm -f "${STUB_STATE}/vanish-ancestor-manifest"
  if [[ "$(cat "${STUB_STATE}/vanish.log" 2>/dev/null)" != $'VANISHED: --strict-ancestor\nVANISHED: --ancestor' ]] \
      || [[ "$(sha256sum < "${vanish_probe}/armed/package.json" 2>/dev/null)" != "${vanish_before}" ]] \
      || [[ -e "${vanish_probe}/armed/package.json.aside" ]] \
      || ! jq -e '.has_workspaces == false' <<<"${vanish_doc}" >/dev/null 2>&1 \
      || ! jq -e '.has_workspaces == false' <<<"${vanish_other}" >/dev/null 2>&1; then
    fail "stand-in safe-core vanish arm mismatch: log=$(cat "${STUB_STATE}/vanish.log" 2>/dev/null) strict=${vanish_doc} plain=${vanish_other}"
    return 1
  fi
  rm -f "${STUB_STATE}/vanish.log"
  # The two other forms of the arm: a named file (a link's target) moved aside, and the manifest made unreadable.
  # Each puts the file back as it was (bytes and mode), and the real program saw the shape for the time of its read.
  local vanish_mode_before
  mkdir -p "${vanish_probe}/linked" "${vanish_probe}/snap-d" "${vanish_probe}/snap-e"
  printf '{"name":"linked","workspaces":["packages/*"]}\n' > "${vanish_probe}/linked/target.json"
  ln -s target.json "${vanish_probe}/linked/package.json"
  vanish_before="$(sha256sum < "${vanish_probe}/linked/target.json")"
  printf '%s\n%s\n' "${vanish_probe}/linked" "${vanish_probe}/linked/target.json" > "${STUB_STATE}/vanish-ancestor-manifest"
  vanish_doc="$("${LAYOUT}/safe-core" project-workspaces --ancestor --project "${vanish_probe}/linked" --snapshot-dir "${vanish_probe}/snap-d")"
  if [[ "$(cat "${STUB_STATE}/vanish.log" 2>/dev/null)" != 'VANISHED: --ancestor' ]] \
      || [[ ! -L "${vanish_probe}/linked/package.json" || "$(sha256sum < "${vanish_probe}/linked/target.json" 2>/dev/null)" != "${vanish_before}" ]] \
      || ! jq -e '.ok == true and .has_workspaces == false and .skipped == "dangling_symlink"' <<<"${vanish_doc}" >/dev/null 2>&1; then
    fail "stand-in safe-core vanish arm (link target) mismatch: log=$(cat "${STUB_STATE}/vanish.log" 2>/dev/null) doc=${vanish_doc}"
    return 1
  fi
  rm -f "${STUB_STATE}/vanish.log" "${STUB_STATE}/vanish-ancestor-manifest"
  if (( EUID != 0 )); then
    vanish_before="$(sha256sum < "${vanish_probe}/armed/package.json")"
    vanish_mode_before="$(stat -c '%a' -- "${vanish_probe}/armed/package.json")"
    printf '%s\n%s\nunreadable\n' "${vanish_probe}/armed" "${vanish_probe}/armed/package.json" > "${STUB_STATE}/vanish-ancestor-manifest"
    vanish_doc="$("${LAYOUT}/safe-core" project-workspaces --ancestor --project "${vanish_probe}/armed" --snapshot-dir "${vanish_probe}/snap-e")"
    if [[ "$(cat "${STUB_STATE}/vanish.log" 2>/dev/null)" != 'UNREADABLE: --ancestor' ]] \
        || [[ "$(stat -c '%a' -- "${vanish_probe}/armed/package.json")" != "${vanish_mode_before}" ]] \
        || [[ "$(sha256sum < "${vanish_probe}/armed/package.json" 2>/dev/null)" != "${vanish_before}" ]] \
        || ! jq -e '.ok == true and .has_workspaces == false and .skipped == "manifest_permission"' <<<"${vanish_doc}" >/dev/null 2>&1; then
      fail "stand-in safe-core vanish arm (unreadable) mismatch: log=$(cat "${STUB_STATE}/vanish.log" 2>/dev/null) doc=${vanish_doc}"
      return 1
    fi
    rm -f "${STUB_STATE}/vanish.log" "${STUB_STATE}/vanish-ancestor-manifest"
  fi
  "${FAKEBIN}/npm" --version >/dev/null 2>&1
  grep -q 'DELEGATE_NPM:' "${STUB_STATE}/delegate.log" 2>/dev/null || { fail "stand-in npm-cli.js did not log delegate call"; return 1; }
  rm -f "${STUB_STATE}/delegate.log"
  pass "stand-ins verified (node probe & exit-4, npm-cli.js ENOWORKSPACES & delegate log, safe-audit, safe-core wrapper)"
}
verify_standins || { printf '\n%d passed, %d failed\n' "${PASS}" "${FAIL}"; exit 1; }

reset_stub_state() {
  rm -rf "${STUB_STATE:?}"/*
}

# Build a deterministic SRI sha512 string for fixture entries.
fake_sri() {
  printf 'sha512-%s' "$(printf '%s' "$1" | openssl dgst -sha512 -binary | base64 -w0)"
}

# at_root <label> <member>: the compiled lane goes where npm goes, to the workspace root, for the member the command was typed in.
# With the Bash lane, which refuses and names the root, it is false and the case goes on.
at_root() {
  compiled || return 1
  if grep -qE "^NPM_CALL:.* (-w |--workspace=)$2( |$)" "${STUB_STATE}/npm.log" 2>/dev/null && ! grep -q "a project inside the workspace root" "${WORK}/err"; then
    pass "$1: the lane works at the workspace root, for the member $2"
  else
    fail "$1 failed: rc=${GATE_RC} err=$(cat "${WORK}/err") npm=$(cat "${STUB_STATE}/npm.log" 2>/dev/null)"
  fi
}

# Commit everything in $1 as the fixture's committed state. A case that says "differs from the committed one" means
# nothing over a commit that did not happen, so a failed one ends the suite here instead of blaming the product.
ws_commit_all() {
  local dir="$1" message="$2" left
  if ! ( cd "${dir}" && export GIT_CONFIG_SYSTEM=/dev/null && git add -A \
        && git -c user.name=t -c user.email=t@example.invalid commit -q -m "${message}" ) \
      || ! left="$(git -C "${dir}" status --porcelain)" || [[ -n "${left}" ]]; then
    printf 'FAIL - fixture commit in %s did not happen (%s)\n' "${dir}" "${message}" >&2
    exit 1
  fi
}

# Helper to run the layout's `safe gate npm --` dispatcher in $1 with args $2...
# Captures exit code in GATE_RC, stdout in WORK/out, stderr in WORK/err.
run_gate_npm() {
  local cwd="$1"
  shift
  : > "${WORK}/out"
  : > "${WORK}/err"
  GATE_RC=0
  ( cd "${cwd}" && PATH="${FAKEBIN}:/usr/bin:/bin" "${LAYOUT}/safe" gate npm -- "$@" ) >"${WORK}/out" 2>"${WORK}/err" </dev/null || GATE_RC=$?
  safe_test_scans_done "${ROOTS_DIR}/data"
}

# Helper to build a 2-member workspace project on disk and commit it in git.
make_ws_repo() {
  local dir="$1"
  rm -rf "${dir}"
  mkdir -p "${dir}/packages/alpha/bin" "${dir}/packages/beta" "${dir}/tools/unrelated" "${dir}/subproj"
  printf '{"name":"ws-root","version":"1.0.0","workspaces":["packages/*"]}\n' > "${dir}/package.json"
  printf '{"name":"@ws/alpha","version":"1.0.0","bin":{"alpha-cli":"bin/cli.js"}}\n' > "${dir}/packages/alpha/package.json"
  printf '#!/usr/bin/env node\nconsole.log("alpha");\n' > "${dir}/packages/alpha/bin/cli.js"
  printf '{"name":"beta","version":"1.0.0"}\n' > "${dir}/packages/beta/package.json"
  printf '{"name":"subproj","version":"1.0.0"}\n' > "${dir}/subproj/package.json"
  local kept_sri
  kept_sri="$(fake_sri "kept@1.0.0")"
  cat > "${dir}/package-lock.json" <<JSON
{
  "name": "ws-root",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "ws-root", "version": "1.0.0", "workspaces": ["packages/*"]},
    "packages/alpha": {"name": "@ws/alpha", "version": "1.0.0", "bin": {"alpha-cli": "bin/cli.js"}},
    "node_modules/@ws/alpha": {"resolved": "packages/alpha", "link": true},
    "packages/beta": {"name": "beta", "version": "1.0.0", "dependencies": {"kept": "1.0.0"}},
    "node_modules/beta": {"resolved": "packages/beta", "link": true},
    "node_modules/kept": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/kept/-/kept-1.0.0.tgz", "integrity": "${kept_sri}"}
  }
}
JSON
  GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null git init -q -b main "${dir}" || exit 1
  ws_commit_all "${dir}" init
}

set_default_ws_map() {
  printf '{"members":[{"name":"@ws/alpha","path":"packages/alpha"},{"name":"beta","path":"packages/beta"}]}\n' > "${STUB_STATE}/map-workspaces.json"
}

# --- Case 1: Cwd inside workspace root (a member, a subdirectory without package.json; standalone served in ticket 2123) ---
# The Bash lane refuses both. The compiled one works on the project npm works on.
case_cwd_inside_workspace_root() {
  local ws="${WORK}/ws-cwd"
  make_ws_repo "${ws}"
  reset_stub_state; set_default_ws_map

  if compiled; then
    local clean_sri kept_sri from want
    clean_sri="$(fake_sri "clean@2.0.0")"; kept_sri="$(fake_sri "kept@1.0.0")"
    # typed in a member: the root's lockfile, the member's manifest, the whole tree at the root; in a directory of no package: the root itself
    for from in packages/alpha packages/alpha/bin tools/unrelated; do
      make_ws_repo "${ws}"; reset_stub_state; set_default_ws_map
      want=packages/alpha/package.json; [[ "${from}" == packages/* ]] || want=package.json
      mkdir -p "${STUB_STATE}/proj-files/packages/alpha" "${STUB_STATE}/ci-tree/node_modules/@ws" "${STUB_STATE}/ci-tree/node_modules/.bin" \
        "${STUB_STATE}/ci-tree/node_modules/clean" "${STUB_STATE}/ci-tree/node_modules/kept"
      jq -c --arg sri "${clean_sri}" --arg at "$([[ "${want}" == package.json ]] || printf packages/alpha)" \
        '.packages["node_modules/clean"] = {version:"2.0.0",resolved:"https://registry.npmjs.org/clean/-/clean-2.0.0.tgz",integrity:$sri} | .packages[$at].dependencies = {clean:"2.0.0"}' \
        "${ws}/package-lock.json" > "${STUB_STATE}/proj-lock.json"
      jq -c '.dependencies = {clean:"2.0.0"}' "${ws}/${want}" > "${STUB_STATE}/proj-files/${want}"
      ln -s "../../packages/alpha" "${STUB_STATE}/ci-tree/node_modules/@ws/alpha"
      ln -s "../packages/beta" "${STUB_STATE}/ci-tree/node_modules/beta"
      ln -s "../@ws/alpha/bin/cli.js" "${STUB_STATE}/ci-tree/node_modules/.bin/alpha-cli"
      printf '{"name":"clean","version":"2.0.0"}\n' > "${STUB_STATE}/ci-tree/node_modules/clean/package.json"
      printf '{"name":"kept","version":"1.0.0"}\n' > "${STUB_STATE}/ci-tree/node_modules/kept/package.json"
      run_gate_npm "${ws}/${from}" install clean@2.0.0
      if (( GATE_RC == 0 )) && [[ ! -s "${WORK}/err" || "$(grep -c 'is not covered\|one-shot' "${WORK}/err")" == 0 ]] \
          && [[ "$(jq -r '.dependencies.clean' "${ws}/${want}")" == 2.0.0 && "$(jq -r '.packages["node_modules/clean"].version' "${ws}/package-lock.json")" == 2.0.0 ]] \
          && [[ -f "${ws}/node_modules/clean/package.json" && ! -e "${ws}/packages/alpha/node_modules" && ! -e "${ws}/${from}/package-lock.json" ]]; then
        pass "cwd ${from}: the lane works on the project npm works on, and ${want} gets the dependency"
      else
        fail "cwd ${from}: rc=${GATE_RC} err=$(cat "${WORK}/err") npm=$(cat "${STUB_STATE}/npm.log" 2>/dev/null)"
      fi
    done
    return
  fi

  run_gate_npm "${ws}/packages/alpha" install clean@2.0.0
  if (( GATE_RC == 100 )) \
      && grep -q "a project inside the workspace root ${ws}" "${WORK}/err" \
      && grep -q -- "-w <member>" "${WORK}/err" \
      && ! grep -q "this directory is a workspace member" "${WORK}/err"; then
    pass "cwd refusal (member dir): exit 100, names root ${ws} and -w remedy"
  else
    fail "cwd refusal (member dir): rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  # Non-member subdir WITHOUT package.json refuses as missing regular package.json (not misleading -w <member>).
  run_gate_npm "${ws}/tools/unrelated" install clean@2.0.0
  if (( GATE_RC == 100 )) \
      && grep -q "a project without a regular package.json" "${WORK}/err" \
      && ! grep -q -- "-w <member>" "${WORK}/err"; then
    pass "cwd refusal (non-member subdir without package.json): exit 100, missing package.json (not misleading -w)"
  else
    fail "cwd refusal (non-member subdir without package.json): rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  # Verify never confirmable even on an operator PTY (agent markers cleared).
  local pty_out
  pty_out="$(env -u CODEX_THREAD_ID -u CODEX_CI -u CLAUDECODE -u OPENCODE python3 -c '
import os, pty, select, sys
pid, master = pty.fork()
if pid == 0:
    os.chdir(sys.argv[2])
    os.environ["PATH"] = sys.argv[3]
    os.execv(sys.argv[1], [sys.argv[1], "gate", "npm", "--", "install", "clean@2.0.0"])
chunks = []
answered = False
while True:
    r, _, _ = select.select([master], [], [], 5.0)
    if not r: break
    try:
        d = os.read(master, 4096)
        if not d: break
        chunks.append(d)
        if (not answered) and b"[y/N]" in b"".join(chunks):
            os.write(master, b"n\n")
            answered = True
    except OSError:
        break
_, st = os.waitpid(pid, 0)
os.close(master)
rc = os.waitstatus_to_exitcode(st)
sys.stdout.write(f"RC={rc}\n")
sys.stdout.buffer.write(b"".join(chunks))
' "${LAYOUT}/safe" "${ws}/packages/alpha" "${FAKEBIN}:/usr/bin:/bin")"
  if grep -q '^RC=100$' <<<"${pty_out}" && ! grep -q 'run this command on the one-shot route' <<<"${pty_out}"; then
    pass "cwd inside workspace root is never confirmable even at operator PTY"
  else
    fail "cwd inside workspace root prompted or wrong exit on PTY: ${pty_out}"
  fi
}

# --- Case 2: Selection options, -ws, env var, .npmrc, non-workspace, unknown -w ---
case_selection_options_and_env() {
  local ws="${WORK}/ws-opts"
  make_ws_repo "${ws}"
  reset_stub_state; set_default_ws_map

  # -ws refused with --ws / --workspaces hint
  run_gate_npm "${ws}" install -ws
  if (( GATE_RC == 100 )) && grep -q -- '--ws or --workspaces' "${WORK}/err"; then
    pass "-ws refused with --ws / --workspaces hint"
  else
    fail "-ws refusal wrong: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  # npm_config_workspace in env refused before npm runs
  reset_stub_state; set_default_ws_map
  : > "${WORK}/err"; GATE_RC=0
  ( cd "${ws}" && npm_config_workspace=packages/alpha PATH="${FAKEBIN}:/usr/bin:/bin" "${LAYOUT}/safe" gate npm -- install ) >"${WORK}/out" 2>"${WORK}/err" </dev/null || GATE_RC=$?
  if (( GATE_RC == 100 )) && grep -q 'npm_config_workspace' "${WORK}/err" && [[ ! -s "${STUB_STATE}/npm.log" ]]; then
    pass "npm_config_workspace in environment refuses before npm runs"
  else
    fail "npm_config_workspace refusal failed: rc=${GATE_RC} err=$(cat "${WORK}/err") log=$(cat "${STUB_STATE}/npm.log" 2>/dev/null)"
  fi

  # User .npmrc workspace= refuses
  reset_stub_state; set_default_ws_map
  local user_home="${WORK}/user-npmrc-home"
  mkdir -p "${user_home}"
  printf 'workspace=packages/alpha\n' > "${user_home}/.npmrc"
  : > "${WORK}/err"; GATE_RC=0
  ( cd "${ws}" && HOME="${user_home}" PATH="${FAKEBIN}:/usr/bin:/bin" "${LAYOUT}/safe" gate npm -- install ) >"${WORK}/out" 2>"${WORK}/err" </dev/null || GATE_RC=$?
  rm -rf "${user_home}"
  if compiled; then
    if (( GATE_RC == 0 )) && grep -q 'install \[lane: one-shot, a workspace selection set by configuration' "${WORK}/err"; then
      pass "user .npmrc workspace=: the ordinary gate takes the command of an established project"
    else
      fail "user .npmrc workspace= failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
    fi
  elif (( GATE_RC == 100 )) && grep -q 'workspace selection set by configuration' "${WORK}/err"; then
    pass "user .npmrc workspace= refuses as configuration workspace selection"
  else
    fail "user .npmrc workspace= refusal failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  # Project .npmrc workspace= refuses
  reset_stub_state; set_default_ws_map
  printf 'workspace=packages/alpha\n' > "${ws}/.npmrc"
  run_gate_npm "${ws}" install
  rm -f "${ws}/.npmrc"
  if (( GATE_RC == 100 )) && grep -q '\.npmrc' "${WORK}/err"; then
    pass "project .npmrc workspace= refuses"
  else
    fail "project .npmrc workspace= refusal failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  # -w matching no member refuses
  reset_stub_state; set_default_ws_map
  run_gate_npm "${ws}" install -w nonexistent
  if (( GATE_RC == 100 )) && grep -q 'matches no workspace member' "${WORK}/err"; then
    pass "-w nonexistent refuses naming no match"
  else
    fail "-w nonexistent refusal failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  # Combining -w and --workspaces refuses
  run_gate_npm "${ws}" install -w packages/alpha --workspaces
  if (( GATE_RC == 100 )) && grep -q 'combining -w/--workspace with --workspaces' "${WORK}/err"; then
    pass "combining -w with --workspaces refuses"
  else
    fail "combining -w with --workspaces failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  # Workspace selection on a non-workspace project refuses
  local nonws="${WORK}/nonws"
  rm -rf "${nonws}"; mkdir -p "${nonws}"
  printf '{"name":"plain","version":"1.0.0"}\n' > "${nonws}/package.json"
  run_gate_npm "${nonws}" install -w alpha
  if (( GATE_RC == 100 )) && grep -q 'declares no workspaces' "${WORK}/err"; then
    pass "-w on non-workspace project refuses"
  else
    fail "-w on non-workspace failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi
}

# --- Case 3: Failed @npmcli/map-workspaces probe refuses (never "no members") ---
case_failed_map_workspaces_probe() {
  local ws="${WORK}/ws-probe-fail"
  make_ws_repo "${ws}"

  reset_stub_state
  : > "${STUB_STATE}/fail-map-workspaces"
  run_gate_npm "${ws}" install
  if (( GATE_RC == 100 )) && grep -q '@npmcli/map-workspaces probe failed' "${WORK}/err"; then
    pass "map-workspaces exit 3 refuses as probe failure (never no members)"
  else
    fail "map-workspaces exit 3 failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  reset_stub_state
  : > "${STUB_STATE}/bad-shape-map-workspaces"
  run_gate_npm "${ws}" install
  if (( GATE_RC == 100 )) && grep -q '@npmcli/map-workspaces probe failed' "${WORK}/err"; then
    pass "map-workspaces malformed shape refuses as probe failure"
  else
    fail "map-workspaces malformed shape failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi
}

# --- Case 4: Invalid member bin & directories.bin refused at admission ---
case_invalid_member_bin_refused() {
  local ws="${WORK}/ws-badbin"
  local tc label body want
  for tc in \
    'abs|{"name":"@ws/alpha","version":"1.0.0","bin":"/usr/bin/a.js"}|member.packages/alpha.bin' \
    'escape|{"name":"@ws/alpha","version":"1.0.0","bin":{"a":"../escape.js"}}|member.packages/alpha.bin.a' \
    'nm|{"name":"@ws/alpha","version":"1.0.0","bin":{"a":"node_modules/x/a.js"}}|member.packages/alpha.bin.a' \
    'array|{"name":"@ws/alpha","version":"1.0.0","bin":["a.js"]}|member.packages/alpha.bin' \
    'dirbin_only|{"name":"@ws/alpha","version":"1.0.0","directories":{"bin":"./bin"}}|member.packages/alpha.directories.bin' \
    'dirbin_with_bin|{"name":"@ws/alpha","version":"1.0.0","bin":"bin/cli.js","directories":{"bin":"./bin"}}|member.packages/alpha.directories.bin'; do
    IFS='|' read -r label body want <<<"${tc}"
    make_ws_repo "${ws}"
    reset_stub_state; set_default_ws_map
    printf '%s\n' "${body}" > "${ws}/packages/alpha/package.json"
    run_gate_npm "${ws}" install
    if (( GATE_RC == 100 )) && grep -q "${want}" "${WORK}/err" && [[ ! -s "${STUB_STATE}/npm.log" ]]; then
      pass "invalid member bin (${label}): refused at admission (${want}) before npm runs"
    else
      fail "invalid member bin (${label}): rc=${GATE_RC} err=$(cat "${WORK}/err")"
    fi
  done
}

# --- Case 5 & 6: Changed-manifest belt + install -w (full) vs ci -w (partial) ---
case_manifest_belt_and_materialisation() {
  local ws="${WORK}/ws-belt"
  local clean_sri kept_sri
  clean_sri="$(fake_sri "clean@2.0.0")"
  kept_sri="$(fake_sri "kept@1.0.0")"

  # Shared projected lockfile adding clean@2.0.0 to alpha.
  write_proj_lock() {
    cat > "${STUB_STATE}/proj-lock.json" <<JSON
{
  "name": "ws-root",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "ws-root", "version": "1.0.0", "workspaces": ["packages/*"]},
    "packages/alpha": {"name": "@ws/alpha", "version": "1.0.0", "bin": {"alpha-cli": "bin/cli.js"}, "dependencies": {"clean": "2.0.0"}},
    "node_modules/@ws/alpha": {"resolved": "packages/alpha", "link": true},
    "packages/beta": {"name": "beta", "version": "1.0.0", "dependencies": {"kept": "1.0.0"}},
    "node_modules/beta": {"resolved": "packages/beta", "link": true},
    "node_modules/clean": {"version": "2.0.0", "resolved": "https://registry.npmjs.org/clean/-/clean-2.0.0.tgz", "integrity": "${clean_sri}"},
    "node_modules/kept": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/kept/-/kept-1.0.0.tgz", "integrity": "${kept_sri}"}
  }
}
JSON
  }

  # 5a: Projection modifies unselected packages/beta/package.json on `install -w @ws/alpha clean@2.0.0` -> REFUSES!
  make_ws_repo "${ws}"
  reset_stub_state; set_default_ws_map; write_proj_lock
  mkdir -p "${STUB_STATE}/proj-files/packages/beta"
  printf '{"name":"beta","version":"1.0.0","dependencies":{"clean":"2.0.0"}}\n' > "${STUB_STATE}/proj-files/packages/beta/package.json"
  run_gate_npm "${ws}" install -w @ws/alpha clean@2.0.0
  if (( GATE_RC == 100 )) && grep -q 'modified packages/beta/package.json outside what this workspace selection may change' "${WORK}/err"; then
    pass "changed-manifest belt: refuses unexpected edit to unselected member packages/beta/package.json"
  else
    fail "changed-manifest belt (unselected member): rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  # 5b: Projection modifies root package.json on `install -w @ws/alpha clean@2.0.0` (without --include-workspace-root) -> REFUSES!
  make_ws_repo "${ws}"
  reset_stub_state; set_default_ws_map; write_proj_lock
  mkdir -p "${STUB_STATE}/proj-files"
  printf '{"name":"ws-root","version":"1.0.0","workspaces":["packages/*"],"dependencies":{"clean":"2.0.0"}}\n' > "${STUB_STATE}/proj-files/package.json"
  run_gate_npm "${ws}" install -w @ws/alpha clean@2.0.0
  if (( GATE_RC == 100 )) && grep -q 'modified root package.json outside what this workspace selection may change' "${WORK}/err"; then
    pass "changed-manifest belt: refuses unexpected edit to root package.json without --include-workspace-root"
  else
    fail "changed-manifest belt (root): rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  # 5c + 6a: Valid `install -w @ws/alpha clean@2.0.0` modifies ONLY packages/alpha/package.json;
  # config probe succeeds (no -w leaked!), and frozen `npm ci` runs WITHOUT -w (full lockfile materialised)!
  make_ws_repo "${ws}"
  reset_stub_state; set_default_ws_map; write_proj_lock
  mkdir -p "${STUB_STATE}/proj-files/packages/alpha"
  printf '{"name":"@ws/alpha","version":"1.0.0","bin":{"alpha-cli":"bin/cli.js"},"dependencies":{"clean":"2.0.0"}}\n' > "${STUB_STATE}/proj-files/packages/alpha/package.json"
  # Prepare full tree produced by frozen `npm ci`
  mkdir -p "${STUB_STATE}/ci-tree/node_modules/@ws" "${STUB_STATE}/ci-tree/node_modules/.bin" \
    "${STUB_STATE}/ci-tree/node_modules/clean" "${STUB_STATE}/ci-tree/node_modules/kept"
  ln -s "../../packages/alpha" "${STUB_STATE}/ci-tree/node_modules/@ws/alpha"
  ln -s "../packages/beta" "${STUB_STATE}/ci-tree/node_modules/beta"
  ln -s "../@ws/alpha/bin/cli.js" "${STUB_STATE}/ci-tree/node_modules/.bin/alpha-cli"
  printf '{"name":"clean","version":"2.0.0"}\n' > "${STUB_STATE}/ci-tree/node_modules/clean/package.json"
  printf '{"name":"kept","version":"1.0.0"}\n' > "${STUB_STATE}/ci-tree/node_modules/kept/package.json"

  run_gate_npm "${ws}" install -w @ws/alpha clean@2.0.0
  if (( GATE_RC == 0 )) \
      && grep -q '"clean":"2.0.0"' "${ws}/packages/alpha/package.json" \
      && [[ -f "${ws}/node_modules/kept/package.json" ]] \
      && ! grep -qE '(^|[[:space:]])(-w|--workspace|--workspaces|--ws)([[:space:]=]|$)' "${STUB_STATE}/frozen.log"; then
    pass "install -w @ws/alpha clean@2.0.0: config probes strip -w, only alpha manifest published, frozen ci materialises full lockfile (no -w)"
  else
    fail "install -w happy path failed: rc=${GATE_RC} err=$(cat "${WORK}/err") frozen=$(cat "${STUB_STATE}/frozen.log" 2>/dev/null)"
  fi

  # 6b: `ci -w @ws/alpha`: frozen `npm ci` DOES receive `-w @ws/alpha`, partial tree verified with beta absent!
  reset_stub_state; set_default_ws_map
  mkdir -p "${STUB_STATE}/ci-tree/node_modules/@ws" "${STUB_STATE}/ci-tree/node_modules/.bin" \
    "${STUB_STATE}/ci-tree/node_modules/clean"
  ln -s "../../packages/alpha" "${STUB_STATE}/ci-tree/node_modules/@ws/alpha"
  ln -s "../@ws/alpha/bin/cli.js" "${STUB_STATE}/ci-tree/node_modules/.bin/alpha-cli"
  printf '{"name":"clean","version":"2.0.0"}\n' > "${STUB_STATE}/ci-tree/node_modules/clean/package.json"

  run_gate_npm "${ws}" ci -w @ws/alpha
  if (( GATE_RC == 0 )) \
      && grep -q -- '-w @ws/alpha' "${STUB_STATE}/frozen.log" \
      && [[ -L "${ws}/node_modules/@ws/alpha" && ! -e "${ws}/node_modules/beta" && ! -e "${ws}/node_modules/kept" ]]; then
    pass "ci -w @ws/alpha: carries -w to frozen ci and verifies partial tree (beta & kept omitted)"
  else
    fail "ci -w @ws/alpha failed: rc=${GATE_RC} err=$(cat "${WORK}/err") frozen=$(cat "${STUB_STATE}/frozen.log" 2>/dev/null)"
  fi
}

# --- Case 7: Dropped member still holding node_modules/ (named on stderr, left untouched, not refused) ---
case_dropped_member_notice() {
  local ws="${WORK}/ws-dropped"
  make_ws_repo "${ws}"
  # Pre-populate packages/beta/node_modules/precious, then drop packages/beta from workspaces!
  mkdir -p "${ws}/packages/beta/node_modules/precious"
  printf 'keep-me\n' > "${ws}/packages/beta/node_modules/precious/data.txt"
  printf '{"name":"ws-root","version":"1.0.0","workspaces":["packages/alpha"]}\n' > "${ws}/package.json"

  reset_stub_state
  printf '{"members":[{"name":"@ws/alpha","path":"packages/alpha"}]}\n' > "${STUB_STATE}/map-workspaces.json"
  cat > "${STUB_STATE}/proj-lock.json" <<JSON
{
  "name": "ws-root",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "ws-root", "version": "1.0.0", "workspaces": ["packages/alpha"]},
    "packages/alpha": {"name": "@ws/alpha", "version": "1.0.0", "bin": {"alpha-cli": "bin/cli.js"}},
    "node_modules/@ws/alpha": {"resolved": "packages/alpha", "link": true}
  }
}
JSON
  mkdir -p "${STUB_STATE}/ci-tree/node_modules/@ws" "${STUB_STATE}/ci-tree/node_modules/.bin"
  ln -s "../../packages/alpha" "${STUB_STATE}/ci-tree/node_modules/@ws/alpha"
  ln -s "../@ws/alpha/bin/cli.js" "${STUB_STATE}/ci-tree/node_modules/.bin/alpha-cli"

  run_gate_npm "${ws}" install
  if (( GATE_RC == 0 )) \
      && grep -q 'packages/beta is no longer a workspace member; its packages/beta/node_modules is left as it is and is not verified' "${WORK}/err" \
      && [[ "$(cat "${ws}/packages/beta/node_modules/precious/data.txt")" == "keep-me" ]]; then
    pass "dropped member with node_modules: succeeds, prints one stderr notice, leaves packages/beta/node_modules untouched"
  else
    fail "dropped member case failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi
}

# --- Case 8: Named package Socket tie & Present tie-resolution (plan answer #10) ---
case_named_package_tie_and_present() {
  local g="${WORK}/tie-graph.json" b="${WORK}/tie-bind.json" out="${WORK}/tie-out.json"
  cat > "${g}" <<'JSON'
{
  "schema_version": 1,
  "graph": {
    "occurrences": [
      {"path":"node_modules/foo","name":"foo","version":"1.0.0","kind":"registry","public_evidence":true},
      {"path":"packages/alpha/node_modules/foo","name":"foo","version":"2.0.0","kind":"registry","public_evidence":true},
      {"path":"node_modules/bar","name":"bar","version":"1.0.0","kind":"registry","public_evidence":true},
      {"path":"packages/beta/node_modules/onlybeta","name":"onlybeta","version":"3.0.0","kind":"registry","public_evidence":true}
    ]
  }
}
JSON
  cat > "${b}" <<'JSON'
{
  "verification": {
    "present_direct": [
      {"name":"foo","version":"1.0.0","path":"node_modules/foo"},
      {"name":"foo","version":"2.0.0","path":"packages/alpha/node_modules/foo"},
      {"name":"bar","version":"1.0.0","path":"node_modules/bar"},
      {"name":"onlybeta","version":"3.0.0","path":"packages/beta/node_modules/onlybeta"}
    ]
  }
}
JSON
  # 1. -w packages/alpha resolves foo -> 2.0.0 (local shadows hoisted 1.0.0!)
  safe_gate_project_lane_socket_ties "${g}" '[{"name":"foo","version":"2.0.0"}]' "${out}" '["packages/alpha"]'
  jq -e '.roots == [{"name":"foo","version":"2.0.0"}] and .untied == []' "${out}" >/dev/null || { fail "tie alpha local foo@2.0.0: $(cat "${out}")"; return; }
  safe_gate_project_lane_socket_ties "${g}" '[{"name":"foo","version":"1.0.0"}]' "${out}" '["packages/alpha"]'
  jq -e '.roots == [] and .untied == [{"name":"foo","version":"1.0.0"}]' "${out}" >/dev/null || { fail "tie alpha must NOT match shadowed hoisted foo@1.0.0: $(cat "${out}")"; return; }
  # 2. -w packages/alpha falls back to hoisted bar@1.0.0
  safe_gate_project_lane_socket_ties "${g}" '[{"name":"bar","version":"1.0.0"}]' "${out}" '["packages/alpha"]'
  jq -e '.roots == [{"name":"bar","version":"1.0.0"}] and .untied == []' "${out}" >/dev/null || { fail "tie alpha hoisted fallback bar@1.0.0: $(cat "${out}")"; return; }
  # 3. -w packages/alpha NEVER satisfies from packages/beta/node_modules/onlybeta
  safe_gate_project_lane_socket_ties "${g}" '[{"name":"onlybeta","version":"3.0.0"}]' "${out}" '["packages/alpha"]'
  jq -e '.roots == [] and .untied == [{"name":"onlybeta","version":"3.0.0"}]' "${out}" >/dev/null || { fail "tie alpha must NOT match beta's onlybeta: $(cat "${out}")"; return; }
  # 4. Present check obeys the exact same rule
  safe_gate_project_lane_present_for_selection "${b}" foo 2.0.0 '["packages/alpha"]' || { fail "present alpha local foo@2.0.0"; return; }
  ! safe_gate_project_lane_present_for_selection "${b}" foo 1.0.0 '["packages/alpha"]' || { fail "present alpha must NOT match shadowed hoisted foo@1.0.0"; return; }
  safe_gate_project_lane_present_for_selection "${b}" bar 1.0.0 '["packages/alpha"]' || { fail "present alpha hoisted bar@1.0.0"; return; }
  ! safe_gate_project_lane_present_for_selection "${b}" onlybeta 3.0.0 '["packages/alpha"]' || { fail "present alpha must NOT match beta's onlybeta"; return; }
  pass "Socket tie & present_direct resolve <member>/node_modules/<name> first, else hoisted, never another member"
}

# --- Case 9: Operator PTY vs all 4 agent markers ---
case_terminal_and_agent_markers() {
  local ws="${WORK}/ws-tty"
  make_ws_repo "${ws}"
  reset_stub_state; set_default_ws_map

  run_pty() { # <extra env args...> -- <npm args...>
    local -a envs=()
    while [[ "${1:-}" != "--" ]]; do envs+=("$1"); shift; done
    shift
    env -u CODEX_THREAD_ID -u CODEX_CI -u CLAUDECODE -u OPENCODE "${envs[@]}" python3 -c '
import os, pty, select, sys
pid, master = pty.fork()
if pid == 0:
    os.chdir(sys.argv[2])
    os.environ["PATH"] = sys.argv[3]
    os.execv(sys.argv[1], [sys.argv[1], "gate", "npm", "--"] + sys.argv[4:])
chunks = []
answered = False
while True:
    r, _, _ = select.select([master], [], [], 3.0)
    if not r: break
    try:
        d = os.read(master, 4096)
        if not d: break
        chunks.append(d)
        if (not answered) and b"[y/N]" in b"".join(chunks):
            os.write(master, b"n\n")
            answered = True
    except OSError:
        break
_, st = os.waitpid(pid, 0)
os.close(master)
rc = os.waitstatus_to_exitcode(st)
sys.stdout.write(f"RC={rc}\n")
sys.stdout.buffer.write(b"".join(chunks))
' "${LAYOUT}/safe" "${ws}" "${FAKEBIN}:/usr/bin:/bin" "$@"
  }

  local out
  # Operator PTY (no agent markers): confirmable command_form refusal (`-ws`) prompts!
  out="$(run_pty -- install -ws)"
  if grep -q 'run this command on the one-shot route' <<<"${out}" && grep -q '^RC=100$' <<<"${out}"; then
    pass "operator PTY (markers cleared): confirmable workspace refusal prompts one-shot question"
  else
    fail "operator PTY did not prompt on -ws: ${out}"
  fi

  # Each of the 4 recognized agent markers refuses 100 WITHOUT prompting on the same PTY.
  local marker
  for marker in CODEX_THREAD_ID CODEX_CI CLAUDECODE OPENCODE; do
    out="$(run_pty "${marker}=1" -- install -ws)"
    if grep -q '^RC=100$' <<<"${out}" && ! grep -q 'run this command on the one-shot route' <<<"${out}"; then
      pass "agent marker ${marker}=1 refuses without prompting on PTY"
    else
      fail "agent marker ${marker}=1 prompted or wrong exit: ${out}"
    fi
  done
}

# --- Case 10: Section A (E0-E6, structured admit route/file, char rule, HEAD tree walk) ---
case_section_a_routing_and_member_paths() {
  local ws="${WORK}/ws-sec-a"

  # E0: COMMITTED member git dep -> takes one-shot route (exit 0, delegate runs)
  make_ws_repo "${ws}"
  printf '{"name":"@ws/alpha","version":"1.0.0","dependencies":{"evil":"github:x/y"}}\n' > "${ws}/packages/alpha/package.json"
  ( cd "${ws}" && GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null git add packages/alpha/package.json && git -c user.name=t -c user.email=t@example.invalid commit -q -m "commit git dep" )
  reset_stub_state; set_default_ws_map
  run_gate_npm "${ws}" install
  if (( GATE_RC == 0 )) && grep -q '\[lane: one-shot,' "${WORK}/err" && grep -q 'DELEGATE_NPM:' "${STUB_STATE}/delegate.log" 2>/dev/null; then
    pass "E0: committed member git dep takes one-shot route and delegates to npm"
  else
    fail "E0 failed: rc=${GATE_RC} err=$(cat "${WORK}/err") del=$(cat "${STUB_STATE}/delegate.log" 2>/dev/null)"
  fi

  # E1: UNCOMMITTED member git dep -> exit 100 naming packages/alpha/package.json, no delegate
  make_ws_repo "${ws}"
  printf '{"name":"@ws/alpha","version":"1.0.0","dependencies":{"evil":"github:x/y"}}\n' > "${ws}/packages/alpha/package.json"
  reset_stub_state; set_default_ws_map
  run_gate_npm "${ws}" install
  if (( GATE_RC == 100 )) && grep -q 'packages/alpha/package.json differs from the committed one' "${WORK}/err" && [[ ! -s "${STUB_STATE}/delegate.log" ]]; then
    pass "E1: uncommitted member git dep refuses 100 naming packages/alpha/package.json (no delegate)"
  else
    fail "E1 failed: rc=${GATE_RC} err=$(cat "${WORK}/err") del=$(cat "${STUB_STATE}/delegate.log" 2>/dev/null)"
  fi

  # E2: UNCOMMITTED member git dep named a.dependencies.b -> exact same refusal as E1 (never one-shot!)
  make_ws_repo "${ws}"
  printf '{"name":"@ws/alpha","version":"1.0.0","dependencies":{"a.dependencies.b":"github:x/y"}}\n' > "${ws}/packages/alpha/package.json"
  reset_stub_state; set_default_ws_map
  run_gate_npm "${ws}" install
  if (( GATE_RC == 100 )) && grep -q 'packages/alpha/package.json differs from the committed one' "${WORK}/err" && ! grep -q '\[lane: one-shot' "${WORK}/err" && [[ ! -s "${STUB_STATE}/delegate.log" ]]; then
    pass "E2: uncommitted member git dep named a.dependencies.b refuses 100 naming packages/alpha/package.json"
  else
    fail "E2 failed: rc=${GATE_RC} err=$(cat "${WORK}/err") del=$(cat "${STUB_STATE}/delegate.log" 2>/dev/null)"
  fi

  # E3: UNCOMMITTED new member with space ('packages/my pkg') -> refused 100 by character rule (never one-shot!)
  make_ws_repo "${ws}"
  mkdir -p "${ws}/packages/my pkg"
  printf '{"name":"mypkg","version":"1.0.0","dependencies":{"evil":"github:x/y"}}\n' > "${ws}/packages/my pkg/package.json"
  reset_stub_state
  printf '{"members":[{"name":"@ws/alpha","path":"packages/alpha"},{"name":"beta","path":"packages/beta"},{"name":"mypkg","path":"packages/my pkg"}]}\n' > "${STUB_STATE}/map-workspaces.json"
  run_gate_npm "${ws}" install
  if (( GATE_RC == 100 )) && grep -q 'workspace member path packages/my pkg' "${WORK}/err" && grep -q 'is not covered by the project lane' "${WORK}/err" && ! grep -q '\[lane: one-shot' "${WORK}/err" && [[ ! -s "${STUB_STATE}/delegate.log" ]]; then
    pass "E3: uncommitted new member 'packages/my pkg' refuses 100 naming path (never one-shot, no delegate)"
  else
    fail "E3 failed: rc=${GATE_RC} err=$(cat "${WORK}/err") del=$(cat "${STUB_STATE}/delegate.log" 2>/dev/null)"
  fi

  # E3b: UNCOMMITTED new valid member packages/gamma with git dep -> refuses 100 naming packages/gamma/package.json is not committed
  make_ws_repo "${ws}"
  mkdir -p "${ws}/packages/gamma"
  printf '{"name":"gamma","version":"1.0.0","dependencies":{"evil":"github:x/y"}}\n' > "${ws}/packages/gamma/package.json"
  reset_stub_state
  printf '{"members":[{"name":"@ws/alpha","path":"packages/alpha"},{"name":"beta","path":"packages/beta"},{"name":"gamma","path":"packages/gamma"}]}\n' > "${STUB_STATE}/map-workspaces.json"
  run_gate_npm "${ws}" install
  if (( GATE_RC == 100 )) && grep -q 'packages/gamma/package.json is not committed' "${WORK}/err" && [[ ! -s "${STUB_STATE}/delegate.log" ]]; then
    pass "E3b: uncommitted new valid member packages/gamma refuses 100 naming packages/gamma/package.json"
  else
    fail "E3b failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  # A.2 white-box check: compat_cause_files carries space-bearing paths without word-splitting
  local split_out=""
  split_out="$(
    compat_reasons=() compat_cause_start=() compat_cause_count=() compat_cause_files=()
    safe_gate_project_lane_established() { printf 'CHECK:%s\n' "$1"; return 0; }
    safe_gate_project_lane_oneshot() { printf 'ONESHOT\n'; return 0; }
    safe_gate_project_lane_collect "reason" "packages/my pkg/package.json"
    safe_gate_project_lane_decide install
  )"
  if grep -qx 'CHECK:packages/my pkg/package.json' <<<"${split_out}"; then
    pass "A.2: safe_gate_project_lane_decide iterates cause files as array without word splitting"
  else
    fail "A.2: cause file was word-split: ${split_out}"
  fi

  # E4 + tricky dependency names: bin, name, overrides, x.devDependencies.y
  local dep
  for dep in bin name overrides x.devDependencies.y; do
    make_ws_repo "${ws}"
    printf '{"name":"@ws/alpha","version":"1.0.0","dependencies":{"%s":"github:x/y"}}\n' "${dep}" > "${ws}/packages/alpha/package.json"
    # Uncommitted -> refuses naming packages/alpha/package.json (NOT fix_member)
    reset_stub_state; set_default_ws_map
    run_gate_npm "${ws}" install
    if (( GATE_RC == 100 )) && grep -q 'packages/alpha/package.json differs from the committed one' "${WORK}/err" && ! grep -q 'correct the workspace member manifest' "${WORK}/err" && [[ ! -s "${STUB_STATE}/delegate.log" ]]; then
      pass "E4 (${dep}, uncommitted): refuses naming packages/alpha/package.json (established route, not fix_member)"
    else
      fail "E4 (${dep}, uncommitted) failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
    fi
    # Committed -> takes one-shot route just like E0
    ( cd "${ws}" && GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null git add packages/alpha/package.json && git -c user.name=t -c user.email=t@example.invalid commit -q -m "commit ${dep}" )
    reset_stub_state; set_default_ws_map
    run_gate_npm "${ws}" install
    if (( GATE_RC == 0 )) && grep -q '\[lane: one-shot,' "${WORK}/err" && grep -q 'DELEGATE_NPM:' "${STUB_STATE}/delegate.log" 2>/dev/null; then
      pass "E4 (${dep}, committed): takes one-shot route just like E0"
    else
      fail "E4 (${dep}, committed) failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
    fi
  done

  # Member path holding ".dependencies." with REAL invalid bin and REAL overrides -> fixed refusal (even when committed)
  local defect_kind defect_body
  for pair in 'bin|{"name":"dotpkg","version":"1.0.0","bin":"/usr/bin/x"}' 'overrides|{"name":"dotpkg","version":"1.0.0","overrides":{"dep":"1.0.0"}}'; do
    defect_kind="${pair%%|*}"
    defect_body="${pair#*|}"
    make_ws_repo "${ws}"
    mkdir -p "${ws}/packages/a.dependencies.b"
    printf '%s\n' "${defect_body}" > "${ws}/packages/a.dependencies.b/package.json"
    ( cd "${ws}" && GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null git add -A && git -c user.name=t -c user.email=t@example.invalid commit -q -m "dot member" )
    reset_stub_state
    printf '{"members":[{"name":"@ws/alpha","path":"packages/alpha"},{"name":"beta","path":"packages/beta"},{"name":"dotpkg","path":"packages/a.dependencies.b"}]}\n' > "${STUB_STATE}/map-workspaces.json"
    run_gate_npm "${ws}" install
    if (( GATE_RC == 100 )) && grep -q 'correct the workspace member manifest and retry' "${WORK}/err" && [[ ! -s "${STUB_STATE}/delegate.log" ]]; then
      pass "member path with .dependencies. + real ${defect_kind}: fixed refusal (even when committed)"
    else
      fail "member path with .dependencies. + real ${defect_kind} failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
    fi
  done

  # Two segments deep (packages/@scope/name): committed -> one-shot; uncommitted -> refuses naming exact path
  make_ws_repo "${ws}"
  printf '{"name":"ws-root","version":"1.0.0","workspaces":["packages/*","packages/@scope/*"]}\n' > "${ws}/package.json"
  mkdir -p "${ws}/packages/@scope/name"
  printf '{"name":"@scope/name","version":"1.0.0","dependencies":{"evil":"github:x/y"}}\n' > "${ws}/packages/@scope/name/package.json"
  ( cd "${ws}" && GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null git add -A && git -c user.name=t -c user.email=t@example.invalid commit -q -m "nested member" )
  reset_stub_state
  printf '{"members":[{"name":"@ws/alpha","path":"packages/alpha"},{"name":"beta","path":"packages/beta"},{"name":"@scope/name","path":"packages/@scope/name"}]}\n' > "${STUB_STATE}/map-workspaces.json"
  run_gate_npm "${ws}" install
  if (( GATE_RC == 0 )) && grep -q '\[lane: one-shot,' "${WORK}/err" && grep -q 'DELEGATE_NPM:' "${STUB_STATE}/delegate.log" 2>/dev/null; then
    pass "two-segment member packages/@scope/name (committed): takes one-shot route"
  else
    fail "two-segment member (committed) failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi
  printf '{"name":"@scope/name","version":"1.0.0","dependencies":{"evil2":"github:x/z"}}\n' > "${ws}/packages/@scope/name/package.json"
  reset_stub_state
  printf '{"members":[{"name":"@ws/alpha","path":"packages/alpha"},{"name":"beta","path":"packages/beta"},{"name":"@scope/name","path":"packages/@scope/name"}]}\n' > "${STUB_STATE}/map-workspaces.json"
  run_gate_npm "${ws}" install
  if (( GATE_RC == 100 )) && grep -q 'packages/@scope/name/package.json differs from the committed one' "${WORK}/err" && [[ ! -s "${STUB_STATE}/delegate.log" ]]; then
    pass "two-segment member packages/@scope/name (uncommitted): refuses naming packages/@scope/name/package.json"
  else
    fail "two-segment member (uncommitted) failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  # HEAD commit with submodule (160000) and symlink parent (120000) -> "cannot be read", NEVER established
  make_ws_repo "${ws}"
  local fake_sha="1111111111111111111111111111111111111111"
  mkdir -p "${ws}/packages/submod"
  printf '{"name":"submod","version":"1.0.0","dependencies":{"evil":"github:x/y"}}\n' > "${ws}/packages/submod/package.json"
  ( cd "${ws}" && GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null git update-index --add --cacheinfo 160000 "${fake_sha}" packages/submod \
    && git -c user.name=t -c user.email=t@example.invalid commit -q -m "add gitlink" )
  reset_stub_state
  printf '{"members":[{"name":"@ws/alpha","path":"packages/alpha"},{"name":"beta","path":"packages/beta"},{"name":"submod","path":"packages/submod"}]}\n' > "${STUB_STATE}/map-workspaces.json"
  run_gate_npm "${ws}" install
  if (( GATE_RC == 100 )) && grep -q 'the committed packages/submod/package.json cannot be read' "${WORK}/err" && grep -q '160000' "${WORK}/err" && ! grep -q '\[lane: one-shot' "${WORK}/err" && [[ ! -s "${STUB_STATE}/delegate.log" ]]; then
    pass "HEAD submodule (160000) on member path: refuses as cannot be read (never established)"
  else
    fail "HEAD submodule (160000) failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  make_ws_repo "${ws}"
  printf '{"name":"ws-root","version":"1.0.0","workspaces":["packages/*","packages/linkdir/*"]}\n' > "${ws}/package.json"
  mkdir -p "${ws}/packages/linkdir/gamma"
  printf '{"name":"gamma","version":"1.0.0","dependencies":{"evil":"github:x/y"}}\n' > "${ws}/packages/linkdir/gamma/package.json"
  local link_blob
  link_blob="$(cd "${ws}" && GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null git hash-object -w --stdin <<<"other")"
  ( cd "${ws}" && GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null git add package.json \
    && git update-index --add --cacheinfo 120000 "${link_blob}" packages/linkdir \
    && git -c user.name=t -c user.email=t@example.invalid commit -q -m "add symlink parent in HEAD" )
  reset_stub_state
  printf '{"members":[{"name":"@ws/alpha","path":"packages/alpha"},{"name":"beta","path":"packages/beta"},{"name":"gamma","path":"packages/linkdir/gamma"}]}\n' > "${STUB_STATE}/map-workspaces.json"
  run_gate_npm "${ws}" install
  if (( GATE_RC == 100 )) && grep -q 'the committed packages/linkdir/gamma/package.json cannot be read' "${WORK}/err" && grep -q '120000' "${WORK}/err" && ! grep -q '\[lane: one-shot' "${WORK}/err" && [[ ! -s "${STUB_STATE}/delegate.log" ]]; then
    pass "HEAD symlink parent (120000) on member path: refuses as cannot be read (never established)"
  else
    fail "HEAD symlink parent (120000) failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  # Character rule (E5, E6, and all 8 forbidden forms): named project-shape refusal, NEVER audit-infra breakage
  local bad_name bad_label
  local -a bad_cases=(
    "space|packages/my pkg"
    "equals|packages/a=x"
    "tab|packages/a	b"
    "backslash|packages/a\\b"
    "star|packages/a*b"
    "bracket|packages/a[0]"
    "leading_dash|packages/-bad"
    "non_ascii|packages/café"
  )
  for pair in "${bad_cases[@]}"; do
    bad_label="${pair%%|*}"
    bad_name="${pair#*|}"
    make_ws_repo "${ws}"
    mkdir -p -- "${ws}/${bad_name}"
    printf '{"name":"badpkg","version":"1.0.0"}\n' > "${ws}/${bad_name}/package.json"
    ( cd "${ws}" && GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null git add -A && git -c user.name=t -c user.email=t@example.invalid commit -q -m "bad member ${bad_label}" )
    reset_stub_state
    jq -cn --arg p "${bad_name}" '{"members":[{"name":"@ws/alpha","path":"packages/alpha"},{"name":"beta","path":"packages/beta"},{"name":"badpkg","path":$p}]}' > "${STUB_STATE}/map-workspaces.json"
    run_gate_npm "${ws}" install
    if compiled; then # an established shape goes to the ordinary gate; any other is refused
      if (( GATE_RC == 0 )) && grep -q 'install \[lane: one-shot, workspace member path ' "${WORK}/err" && [[ -s "${STUB_STATE}/delegate.log" ]]; then
        pass "member path char rule (${bad_label}): a committed one goes to the ordinary gate"
      else
        fail "member path char rule (${bad_label}), committed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
      fi
      reset_stub_state
      jq -cn --arg p "${bad_name}" '{"members":[{"name":"@ws/alpha","path":"packages/alpha"},{"name":"beta","path":"packages/beta"},{"name":"badpkg","path":$p}]}' > "${STUB_STATE}/map-workspaces.json"
      printf '{"name":"badpkg","version":"1.0.1"}\n' > "${ws}/${bad_name}/package.json"
      run_gate_npm "${ws}" install
    fi
    if (( GATE_RC == 100 )) && grep -q 'workspace member path ' "${WORK}/err" && grep -q 'is not covered by the project lane' "${WORK}/err" && ! grep -q 'audit-infrastructure breakage' "${WORK}/err" && [[ ! -s "${STUB_STATE}/delegate.log" ]]; then
      pass "member path char rule (${bad_label}): refuses 100 as unsupported project shape (never safe breakage)"
    else
      fail "member path char rule (${bad_label}) failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
    fi
  done

  # Non-member directories with ALL 8 forbidden names beside valid members: command SUCCEEDS!
  make_ws_repo "${ws}"
  for pair in "${bad_cases[@]}"; do
    bad_name="${pair#*|}"
    mkdir -p -- "${ws}/tools/${bad_name#packages/}" "${ws}/${bad_name}"
  done
  reset_stub_state; set_default_ws_map
  mkdir -p "${STUB_STATE}/ci-tree/node_modules/@ws" "${STUB_STATE}/ci-tree/node_modules/.bin"
  ln -s "../../packages/alpha" "${STUB_STATE}/ci-tree/node_modules/@ws/alpha"
  ln -s "../@ws/alpha/bin/cli.js" "${STUB_STATE}/ci-tree/node_modules/.bin/alpha-cli"
  run_gate_npm "${ws}" ci -w @ws/alpha
  if (( GATE_RC == 0 )); then
    pass "non-member directories with all 8 forbidden names beside valid members: ci -w @ws/alpha succeeds"
  else
    fail "non-member weird directories blocked valid command: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  # Malformed project-admit documents (missing file/route, unverified file, unknown route) -> unreadable (exit 100)
  make_ws_repo "${ws}"
  local m_label m_json
  for pair in \
    'missing_fields|{"schema_version":1,"ok":false,"refusals":[{"where":"member.packages/alpha.dependencies.x","text":"github:x/y","reason":"bad"}],"names":[],"checked":[]}' \
    'unverified_file|{"schema_version":1,"ok":false,"refusals":[{"where":"member.packages/ghost.dependencies.x","text":"github:x/y","reason":"bad","file":"packages/ghost/package.json","route":"established"}],"names":[],"checked":[]}' \
    'unknown_route|{"schema_version":1,"ok":false,"refusals":[{"where":"member.packages/alpha.dependencies.x","text":"github:x/y","reason":"bad","file":"packages/alpha/package.json","route":"maybe"}],"names":[],"checked":[]}'; do
    m_label="${pair%%|*}"
    m_json="${pair#*|}"
    reset_stub_state; set_default_ws_map
    printf '%s\n' "${m_json}" > "${STUB_STATE}/admit-override.json"
    run_gate_npm "${ws}" install
    if compiled "malformed admit document (${m_label})" "nothing: the lane reads the manifests itself"; then :
    elif (( GATE_RC == 100 )) && grep -q 'admission returned no usable document' "${WORK}/err" && [[ ! -s "${STUB_STATE}/delegate.log" ]]; then
      pass "malformed admit document (${m_label}): refused 100 as unreadable document"
    else
      fail "malformed admit document (${m_label}) failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
    fi
  done
}

# --- Case 11: Section B (all 7 uncovered mutations from mutate.sh) ---
case_section_b_mutation_guards() {
  local ws="${WORK}/ws-sec-b"

  # B1 (map_member_outside_candidates_ok): map-workspaces returns a member outside Go's candidates
  make_ws_repo "${ws}"
  reset_stub_state
  printf '{"members":[{"name":"@ws/alpha","path":"packages/alpha"},{"name":"ghost","path":"packages/ghost"}]}\n' > "${STUB_STATE}/map-workspaces.json"
  run_gate_npm "${ws}" install
  if (( GATE_RC == 100 )) && grep -q 'workspace discovery and @npmcli/map-workspaces disagreed on the member set' "${WORK}/err"; then
    pass "B1 (map_member_outside_candidates_ok): member outside Go candidates refuses naming disagreement"
  else
    fail "B1 failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  # B2 (map_duplicate_paths_ok): map-workspaces returns duplicate member paths
  make_ws_repo "${ws}"
  reset_stub_state
  printf '{"members":[{"name":"@ws/alpha","path":"packages/alpha"},{"name":"alpha-dup","path":"packages/alpha"}]}\n' > "${STUB_STATE}/map-workspaces.json"
  run_gate_npm "${ws}" install
  if (( GATE_RC == 100 )) && grep -q 'workspace discovery and @npmcli/map-workspaces disagreed on the member set' "${WORK}/err"; then
    pass "B2 (map_duplicate_paths_ok): duplicate member paths refuse naming disagreement"
  else
    fail "B2 failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  # B3 (published_set_any): safe-core wrapper rewrites project-bind .publication.published to unexpected file
  make_ws_repo "${ws}"
  reset_stub_state; set_default_ws_map
  : > "${STUB_STATE}/rewrite-bind-published"
  mkdir -p "${STUB_STATE}/ci-tree/node_modules/@ws" "${STUB_STATE}/ci-tree/node_modules/.bin"
  ln -s "../../packages/alpha" "${STUB_STATE}/ci-tree/node_modules/@ws/alpha"
  ln -s "../@ws/alpha/bin/cli.js" "${STUB_STATE}/ci-tree/node_modules/.bin/alpha-cli"
  run_gate_npm "${ws}" ci -w @ws/alpha
  if compiled "B3" TestASuccessMustShowWhatItClaims; then :
  elif (( GATE_RC == 100 )) && grep -q 'project-bind returned no usable result' "${WORK}/err"; then
    pass "B3 (published_set_any): unexpected published manifest set rejected by bind_result"
  else
    fail "B3 failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  # B4 (projected_lockfile_admit_skipped): projection outputs lockfile with unpermitted link -> refused at projected lockfile admission
  make_ws_repo "${ws}"
  reset_stub_state; set_default_ws_map
  local kept_sri
  kept_sri="$(fake_sri "kept@1.0.0")"
  cat > "${STUB_STATE}/proj-lock.json" <<JSON
{
  "name": "ws-root",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "ws-root", "version": "1.0.0", "workspaces": ["packages/*"]},
    "packages/alpha": {"name": "@ws/alpha", "version": "1.0.0", "bin": {"alpha-cli": "bin/cli.js"}},
    "node_modules/@ws/alpha": {"resolved": "packages/alpha", "link": true},
    "packages/beta": {"name": "beta", "version": "1.0.0", "dependencies": {"kept": "1.0.0"}},
    "node_modules/beta": {"resolved": "packages/beta", "link": true},
    "node_modules/kept": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/kept/-/kept-1.0.0.tgz", "integrity": "${kept_sri}"},
    "node_modules/evil-link": {"resolved": "packages/outside", "link": true}
  }
}
JSON
  run_gate_npm "${ws}" install
  if (( GATE_RC == 100 )) && grep -q 'the projected lockfile cannot be admitted' "${WORK}/err"; then
    pass "B4 (projected_lockfile_admit_skipped): projected lockfile with foreign link refused at project-lockfile-admit"
  else
    fail "B4 failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  # B5 (member_node_modules_link_ok): member's node_modules is a symlink -> refused before npm runs
  make_ws_repo "${ws}"
  mkdir -p "${WORK}/elsewhere-nm"
  ln -s "${WORK}/elsewhere-nm" "${ws}/packages/alpha/node_modules"
  reset_stub_state; set_default_ws_map
  run_gate_npm "${ws}" install
  if (( GATE_RC == 100 )) && grep -q 'packages/alpha/node_modules is a symbolic link or not a directory' "${WORK}/err" && [[ ! -s "${STUB_STATE}/npm.log" ]]; then
    pass "B5 (member_node_modules_link_ok): symlinked member node_modules refuses before npm runs"
  else
    fail "B5 failed: rc=${GATE_RC} err=$(cat "${WORK}/err") log=$(cat "${STUB_STATE}/npm.log" 2>/dev/null)"
  fi

  # B6 (dropped_member_filter_any): malicious link resolved paths in old lockfile (including newline) are filtered out
  local bad_lock="${WORK}/dropped-filter.json" filtered=""
  cat > "${bad_lock}" <<'JSON'
{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "ws-root"},
    "/etc/passwd": {"name": "abs"},
    "node_modules/abs": {"resolved": "/etc/passwd", "link": true},
    "../escape": {"name": "esc"},
    "node_modules/esc": {"resolved": "../escape", "link": true},
    "packages/a\\b": {"name": "bs"},
    "node_modules/bs": {"resolved": "packages/a\\b", "link": true},
    "packages/node_modules/x": {"name": "nm"},
    "node_modules/nm": {"resolved": "packages/node_modules/x", "link": true},
    "packages/a=x": {"name": "eq"},
    "node_modules/eq": {"resolved": "packages/a=x", "link": true},
    "packages/my pkg": {"name": "sp"},
    "node_modules/sp": {"resolved": "packages/my pkg", "link": true},
    "packages/line1\nline2": {"name": "nl"},
    "node_modules/nl": {"resolved": "packages/line1\nline2", "link": true},
    "packages/beta": {"name": "beta"},
    "node_modules/beta": {"resolved": "packages/beta", "link": true}
  }
}
JSON
  filtered="$(safe_gate_project_lane_dropped_members "${bad_lock}" '["packages/alpha"]')"
  if [[ "${filtered}" == "packages/beta" ]]; then
    pass "B6 (dropped_member_filter_any): rejects absolute/escape/backslash/node_modules/equals/space/newline dropped targets"
  else
    fail "B6 failed: got '${filtered}', want 'packages/beta'"
  fi

  # B7 (member_scripts_not_reported): lifecycle script in <member>/node_modules/<pkg> is reported on stderr
  make_ws_repo "${ws}"
  local ms_sri
  ms_sri="$(fake_sri "mscript@1.0.0")"
  reset_stub_state; set_default_ws_map
  cat > "${STUB_STATE}/proj-lock.json" <<JSON
{
  "name": "ws-root",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "ws-root", "version": "1.0.0", "workspaces": ["packages/*"]},
    "packages/alpha": {"name": "@ws/alpha", "version": "1.0.0", "bin": {"alpha-cli": "bin/cli.js"}, "dependencies": {"mscript": "1.0.0"}},
    "node_modules/@ws/alpha": {"resolved": "packages/alpha", "link": true},
    "packages/alpha/node_modules/mscript": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/mscript/-/mscript-1.0.0.tgz", "integrity": "${ms_sri}", "hasInstallScript": true},
    "packages/beta": {"name": "beta", "version": "1.0.0", "dependencies": {"kept": "1.0.0"}},
    "node_modules/beta": {"resolved": "packages/beta", "link": true},
    "node_modules/kept": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/kept/-/kept-1.0.0.tgz", "integrity": "${kept_sri}"}
  }
}
JSON
  mkdir -p "${STUB_STATE}/proj-files/packages/alpha"
  printf '{"name":"@ws/alpha","version":"1.0.0","bin":{"alpha-cli":"bin/cli.js"},"dependencies":{"mscript":"1.0.0"}}\n' > "${STUB_STATE}/proj-files/packages/alpha/package.json"
  mkdir -p "${STUB_STATE}/ci-tree/node_modules/@ws" "${STUB_STATE}/ci-tree/node_modules/.bin" "${STUB_STATE}/ci-tree/node_modules/kept" "${STUB_STATE}/ci-tree/packages/alpha/node_modules/mscript"
  ln -s "../../packages/alpha" "${STUB_STATE}/ci-tree/node_modules/@ws/alpha"
  ln -s "../packages/beta" "${STUB_STATE}/ci-tree/node_modules/beta"
  ln -s "../@ws/alpha/bin/cli.js" "${STUB_STATE}/ci-tree/node_modules/.bin/alpha-cli"
  printf '{"name":"kept","version":"1.0.0"}\n' > "${STUB_STATE}/ci-tree/node_modules/kept/package.json"
  printf '{"name":"mscript","version":"1.0.0","scripts":{"postinstall":"echo hi"}}\n' > "${STUB_STATE}/ci-tree/packages/alpha/node_modules/mscript/package.json"
  run_gate_npm "${ws}" install -w @ws/alpha mscript@1.0.0
  if (( GATE_RC == 0 )) && grep -q 'mscript@1.0.0' "${WORK}/err" && grep -q './packages/alpha/node_modules/mscript' "${WORK}/err"; then
    pass "B7 (member_scripts_not_reported): member-local lifecycle script reported with rebuild path"
  else
    fail "B7 failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi
}

# --- Case 12: Sections C (--iwr/--workspaces-update), D (exit-4 project errors), F (update --save) ---
case_section_c_d_f() {
  local ws="${WORK}/ws-cdf"

  # C1: --iwr accepted and normalised to --include-workspace-root on ci
  make_ws_repo "${ws}"
  reset_stub_state; set_default_ws_map
  local kept_sri
  kept_sri="$(fake_sri "kept@1.0.0")"
  mkdir -p "${STUB_STATE}/ci-tree/node_modules/@ws" "${STUB_STATE}/ci-tree/node_modules/.bin" "${STUB_STATE}/ci-tree/node_modules/kept"
  ln -s "../../packages/alpha" "${STUB_STATE}/ci-tree/node_modules/@ws/alpha"
  ln -s "../packages/beta" "${STUB_STATE}/ci-tree/node_modules/beta"
  ln -s "../@ws/alpha/bin/cli.js" "${STUB_STATE}/ci-tree/node_modules/.bin/alpha-cli"
  printf '{"name":"kept","version":"1.0.0"}\n' > "${STUB_STATE}/ci-tree/node_modules/kept/package.json"
  run_gate_npm "${ws}" ci --workspaces --iwr
  if (( GATE_RC == 0 )) && grep -q -- '--include-workspace-root' "${STUB_STATE}/frozen.log"; then
    pass "C1: ci --workspaces --iwr accepted and carried as --include-workspace-root"
  else
    fail "C1 failed: rc=${GATE_RC} err=$(cat "${WORK}/err") frozen=$(cat "${STUB_STATE}/frozen.log" 2>/dev/null)"
  fi

  # C2: --iwr=maybe refused; --workspaces-update refused (not a lane verb option)
  run_gate_npm "${ws}" install --iwr=maybe
  if (( GATE_RC == 100 )) && grep -qE -- '--iwr(=<value>| with a value other than true or false)' "${WORK}/err"; then
    pass "C2a: --iwr=maybe refused"
  else
    fail "C2a failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi
  run_gate_npm "${ws}" install --workspaces-update
  if (( GATE_RC == 100 )) && grep -q 'cannot be carried faithfully' "${WORK}/err"; then
    pass "C2b: --workspaces-update refused (removed from docs)"
  else
    fail "C2b failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  # C3: remaining documented options (--workspace=<m>, --ws, --no-workspaces, --include-workspace-root, --no-include-workspace-root, --no-iwr)
  local opt_label opt_args opt_expect
  for pair in \
    'workspace_eq|--workspace=@ws/alpha|--workspace=@ws/alpha' \
    'ws_long|--ws|--ws' \
    'no_workspaces|--no-workspaces|--no-workspaces' \
    'include_root|--workspaces --include-workspace-root|--include-workspace-root' \
    'no_include_root|--workspaces --no-include-workspace-root|--no-include-workspace-root' \
    'no_iwr|--workspaces --no-iwr|--no-include-workspace-root'; do
    opt_label="${pair%%|*}"
    rest="${pair#*|}"
    opt_args="${rest%%|*}"
    opt_expect="${rest#*|}"
    make_ws_repo "${ws}"
    reset_stub_state; set_default_ws_map
    if [[ "${opt_label}" == "no_workspaces" ]]; then
      mkdir -p "${STUB_STATE}/ci-tree/node_modules"
    elif [[ "${opt_label}" == "workspace_eq" ]]; then
      mkdir -p "${STUB_STATE}/ci-tree/node_modules/@ws" "${STUB_STATE}/ci-tree/node_modules/.bin"
      ln -s "../../packages/alpha" "${STUB_STATE}/ci-tree/node_modules/@ws/alpha"
      ln -s "../@ws/alpha/bin/cli.js" "${STUB_STATE}/ci-tree/node_modules/.bin/alpha-cli"
    else
      mkdir -p "${STUB_STATE}/ci-tree/node_modules/@ws" "${STUB_STATE}/ci-tree/node_modules/.bin" "${STUB_STATE}/ci-tree/node_modules/kept"
      ln -s "../../packages/alpha" "${STUB_STATE}/ci-tree/node_modules/@ws/alpha"
      ln -s "../packages/beta" "${STUB_STATE}/ci-tree/node_modules/beta"
      ln -s "../@ws/alpha/bin/cli.js" "${STUB_STATE}/ci-tree/node_modules/.bin/alpha-cli"
      printf '{"name":"kept","version":"1.0.0"}\n' > "${STUB_STATE}/ci-tree/node_modules/kept/package.json"
    fi
    # shellcheck disable=SC2086
    run_gate_npm "${ws}" ci ${opt_args}
    if (( GATE_RC == 0 )) && grep -q -- "${opt_expect}" "${STUB_STATE}/frozen.log"; then
      pass "C3 (${opt_label}): accepted and forwarded as ${opt_expect}"
    else
      fail "C3 (${opt_label}) failed: rc=${GATE_RC} err=$(cat "${WORK}/err") frozen=$(cat "${STUB_STATE}/frozen.log" 2>/dev/null)"
    fi
  done

  # D: @npmcli/map-workspaces exit 4 project errors (EDUPLICATEWORKSPACE, EWORKSPACESCONFIG, EJSONPARSE)
  make_ws_repo "${ws}"
  local d_code d_frag
  for pair in \
    'EDUPLICATEWORKSPACE|give each workspace member a unique name' \
    'EWORKSPACESCONFIG|fix the workspaces field' \
    'EJSONPARSE|repair the malformed workspace member package.json'; do
    d_code="${pair%%|*}"
    d_frag="${pair#*|}"
    reset_stub_state
    printf '%s' "${d_code}" > "${STUB_STATE}/project-error-code"
    run_gate_npm "${ws}" install
    if (( GATE_RC == 100 )) && grep -q "${d_code}" "${WORK}/err" && grep -q "${d_frag}" "${WORK}/err" && ! grep -q 'rerun install.sh' "${WORK}/err" && ! grep -q 'audit-infrastructure breakage' "${WORK}/err"; then
      pass "D (${d_code}): reported as project error with project remedy (never rerun install.sh)"
    else
      fail "D (${d_code}) failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
    fi
  done

  # F: npm update --save in a workspace refuses with accurate explanation (never blames selection)
  make_ws_repo "${ws}"
  reset_stub_state; set_default_ws_map
  run_gate_npm "${ws}" update --save
  if (( GATE_RC == 100 )) && grep -q 'npm update with --save/-S in a workspace rewrites manifests across all workspace members' "${WORK}/err" && grep -q 'run npm update without --save' "${WORK}/err" && ! grep -q 'retry with the intended workspace selection' "${WORK}/err"; then
    pass "F1: npm update --save in workspace refuses naming cross-workspace rewrite and working way out"
  else
    fail "F1 failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  # F2: npm update where projection rewrites a manifest (e.g. save=true from config) -> belt names update --save, never blames selection
  make_ws_repo "${ws}"
  reset_stub_state; set_default_ws_map
  mkdir -p "${STUB_STATE}/proj-files/packages/alpha"
  printf '{"name":"@ws/alpha","version":"1.0.0","dependencies":{"kept":"^1.0.1"}}\n' > "${STUB_STATE}/proj-files/packages/alpha/package.json"
  run_gate_npm "${ws}" update
  if (( GATE_RC == 100 )) && grep -q 'npm update with save enabled rewrote packages/alpha/package.json' "${WORK}/err" && grep -q 'run npm update without --save' "${WORK}/err" && ! grep -q 'retry with the intended workspace selection' "${WORK}/err"; then
    pass "F2: belt refusal on update manifest rewrite explains save=true and working way out"
  else
    fail "F2 failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi
}

# --- Case 13: Sections G, H, I, J (security review round 1) ---
case_section_g_h_i_j() {
  local ws="${WORK}/ws-ghij"

  # G1: member with its own .git directory under workspace root -> exit 100, names root, npm never called
  make_ws_repo "${ws}"
  ( cd "${ws}/packages/alpha" && GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null git init -q -b main )
  reset_stub_state; set_default_ws_map
  run_gate_npm "${ws}/packages/alpha" install clean@2.0.0
  if at_root "G1" packages/alpha; then :
  elif (( GATE_RC == 100 )) && grep -q "a project inside the workspace root ${ws}" "${WORK}/err" && [[ ! -s "${STUB_STATE}/npm.log" && ! -s "${STUB_STATE}/delegate.log" ]]; then
    pass "G1: member with own .git directory refuses 100 naming workspace root (npm never called)"
  else
    fail "G1 failed: rc=${GATE_RC} err=$(cat "${WORK}/err") npm=$(cat "${STUB_STATE}/npm.log" 2>/dev/null)"
  fi

  # G2: member with its own .git file (pointing to a real gitdir, as a worktree/submodule does) -> exit 100, names root, npm never called
  make_ws_repo "${ws}"
  local sub_gitdir="${WORK}/g2-sub-gitdir"
  rm -rf "${sub_gitdir}"
  ( GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null git init --bare -q -b main "${sub_gitdir}" )
  printf 'gitdir: %s\n' "${sub_gitdir}" > "${ws}/packages/alpha/.git"
  reset_stub_state; set_default_ws_map
  run_gate_npm "${ws}/packages/alpha" install clean@2.0.0
  if at_root "G2" packages/alpha; then :
  elif (( GATE_RC == 100 )) && grep -q "a project inside the workspace root ${ws}" "${WORK}/err" && [[ ! -s "${STUB_STATE}/npm.log" && ! -s "${STUB_STATE}/delegate.log" ]]; then
    pass "G2: member with .git file refuses 100 naming workspace root (npm never called)"
  else
    fail "G2 failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  # G2b (ticket 3598): a number no float64 holds is valid JSON (JSON.parse reads Infinity), so the root that carries it is still a
  # workspace root -> exit 100, names root, npm never called. It was taken for "not JSON" and the member for a standalone project.
  local number
  for number in 1e400 -1e400; do
    make_ws_repo "${ws}"
    printf '{"name":"ws-root","version":"1.0.0","config":{"limit":%s},"workspaces":["packages/*"]}\n' "${number}" > "${ws}/package.json"
    ws_commit_all "${ws}" "${number}"
    reset_stub_state; set_default_ws_map
    run_gate_npm "${ws}/packages/alpha" install clean@2.0.0
    if at_root "G2b (${number})" packages/alpha; then :
    elif (( GATE_RC == 100 )) && grep -q "a project inside the workspace root ${ws}" "${WORK}/err" && [[ ! -s "${STUB_STATE}/npm.log" && ! -s "${STUB_STATE}/frozen.log" && ! -s "${STUB_STATE}/delegate.log" ]]; then
      pass "G2b: member under a workspace root whose manifest holds ${number} refuses 100 naming workspace root (npm never called)"
    else
      fail "G2b (${number}) failed: rc=${GATE_RC} err=$(cat "${WORK}/err") npm=$(cat "${STUB_STATE}/npm.log" 2>/dev/null)"
    fi
  done

  # G3: standalone project with its own .git directory under workspace root, outside patterns -> served (2123) with --no-workspaces
  make_ws_repo "${ws}"
  printf '{"name":"subproj","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"subproj","version":"1.0.0"}}}\n' > "${ws}/subproj/package-lock.json"
  ( cd "${ws}/subproj" && GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null git init -q -b main && git add -A && git -c user.name=t -c user.email=t@example.invalid commit -q -m init )
  reset_stub_state; set_default_ws_map
  run_gate_npm "${ws}/subproj" ci
  if (( GATE_RC == 0 )) && grep -q -- '--no-workspaces' "${STUB_STATE}/frozen.log" 2>/dev/null; then
    pass "G3: standalone project with own .git outside workspace patterns is served with --no-workspaces (2123)"
  else
    fail "G3 failed: rc=${GATE_RC} err=$(cat "${WORK}/err") frozen=$(cat "${STUB_STATE}/frozen.log" 2>/dev/null)"
  fi

  # G4: standalone project in a git repo with NO workspace ancestor -> served. The compiled lane pins it like any project without workspaces, since a manifest can appear above it after
  # the reading; the Bash pins only under an ancestor manifest.
  local solo="${WORK}/solo-git"
  rm -rf "${solo}"; mkdir -p "${solo}"
  printf '{"name":"solo","version":"1.0.0"}\n' > "${solo}/package.json"
  printf '{"name":"solo","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"solo","version":"1.0.0"}}}\n' > "${solo}/package-lock.json"
  ( cd "${solo}" && GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null git init -q -b main && git add -A && git -c user.name=t -c user.email=t@example.invalid commit -q -m init )
  reset_stub_state
  run_gate_npm "${solo}" ci
  local g4_pinned=0
  ! grep -q -- '--no-workspaces' "${STUB_STATE}/frozen.log" 2>/dev/null || g4_pinned=1
  if compiled && (( GATE_RC == 0 && g4_pinned == 1 )); then
    pass "G4: standalone project in a git repo with no workspace ancestor is served, pinned to itself"
  elif ! compiled && (( GATE_RC == 0 && g4_pinned == 0 )) && ! grep -q -- '--no-workspaces' "${STUB_STATE}/npm.log" 2>/dev/null; then
    pass "G4: standalone project in a git repo with no workspace ancestor is unchanged (no pin added)"
  else
    fail "G4 failed: rc=${GATE_RC} err=$(cat "${WORK}/err") npm=$(cat "${STUB_STATE}/npm.log" 2>/dev/null)"
  fi

  # G5 (updated for ticket 2123):
  # - For N (non-workspace project): ancestor manifest shapes npm ignores (dangling symlink, directory, chmod 0000, not JSON)
  #   are SERVED with --no-workspaces pin.
  # - For W (workspace root): dangling symlink and directory STAY REFUSED exit 100 with a true line naming <anc>/package.json
  #   (never claiming <anc> is a workspace root with -w <member>), 0 npm calls.
  local odd_shape odd
  for odd_shape in dangling_link directory chmod000 not_json; do
    odd="${WORK}/odd-ancestor-n-${odd_shape}"
    rm -rf "${odd}"; mkdir -p "${odd}/proj"
    case "${odd_shape}" in
      dangling_link) ln -s "${odd}/nowhere.json" "${odd}/package.json" ;;
      directory) mkdir "${odd}/package.json" ;;
      chmod000) printf '{"name":"locked","workspaces":["*"]}\n' > "${odd}/package.json"; chmod 000 "${odd}/package.json" ;;
      not_json) printf 'not valid json {{{' > "${odd}/package.json" ;;
    esac
    printf '{"name":"solo","version":"1.0.0"}\n' > "${odd}/proj/package.json"
    printf '{"name":"solo","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"solo","version":"1.0.0"}}}\n' > "${odd}/proj/package-lock.json"
    ( cd "${odd}/proj" && GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null git init -q -b main && git add -A && git -c user.name=t -c user.email=t@example.invalid commit -q -m init )
    reset_stub_state
    run_gate_npm "${odd}/proj" ci
    [[ "${odd_shape}" != "chmod000" ]] || chmod 600 "${odd}/package.json"
    if (( GATE_RC == 0 )) && grep -q -- '--no-workspaces' "${STUB_STATE}/frozen.log" 2>/dev/null; then
      pass "G5-N (${odd_shape}): non-workspace project under npm-ignored ancestor manifest is served with --no-workspaces"
    else
      fail "G5-N (${odd_shape}) failed: rc=${GATE_RC} err=$(cat "${WORK}/err") frozen=$(cat "${STUB_STATE}/frozen.log" 2>/dev/null)"
    fi
  done

  for odd_shape in dangling_link directory; do
    odd="${WORK}/odd-ancestor-w-${odd_shape}"
    rm -rf "${odd}"; mkdir -p "${odd}/ws/packages/alpha"
    case "${odd_shape}" in
      dangling_link) ln -s "${odd}/nowhere.json" "${odd}/package.json" ;;
      directory) mkdir "${odd}/package.json" ;;
    esac
    printf '{"name":"ws-child","version":"1.0.0","workspaces":["packages/*"]}\n' > "${odd}/ws/package.json"
    printf '{"name":"@ws/alpha","version":"1.0.0"}\n' > "${odd}/ws/packages/alpha/package.json"
    reset_stub_state
    SSL_CERT_FILE="" run_gate_npm "${odd}/ws" ci
    if (( GATE_RC == 100 )) && grep -qF "${odd}/package.json" "${WORK}/err" \
        && ! grep -q "a project inside the workspace root" "${WORK}/err" \
        && ! grep -q -- "-w <member>" "${WORK}/err" \
        && [[ "$(wc -l < "${WORK}/err" | tr -d ' ')" == 1 ]] \
        && [[ ! -s "${STUB_STATE}/npm.log" && ! -s "${STUB_STATE}/delegate.log" ]]; then
      pass "G5-W (${odd_shape}): workspace root under unreadable ancestor refuses 100 naming ${odd}/package.json (never claims workspace root, 0 npm calls)"
    else
      fail "G5-W (${odd_shape}) failed: rc=${GATE_RC} err=$(cat "${WORK}/err") npm=$(cat "${STUB_STATE}/npm.log" 2>/dev/null)"
    fi
  done

  # H1: glob/escape/absolute/.. forms in -w refuse naming why
  make_ws_repo "${ws}"
  local h_label h_val h_frag
  for pair in \
    'star|pack*|glob or escape character' \
    'globstar|**|glob or escape character' \
    'qmark|packages/?lpha|glob or escape character' \
    'bracket|packages/[a]lpha|glob or escape character' \
    'brace|{packages,apps}|glob or escape character' \
    'bang|!packages/beta|glob or escape character' \
    'backslash|packages\\alpha|glob or escape character' \
    'abs|/tmp/packages/alpha|absolute path' \
    'dotdot|packages/../packages/alpha|.. segment'; do
    IFS='|' read -r h_label h_val h_frag <<<"${pair}"
    reset_stub_state; set_default_ws_map
    run_gate_npm "${ws}" install -w "${h_val}"
    if (( GATE_RC == 100 )) && grep -q "${h_frag}" "${WORK}/err" && [[ ! -s "${STUB_STATE}/npm.log" ]]; then
      pass "H1 (${h_label}): -w '${h_val}' refused (${h_frag})"
    else
      fail "H1 (${h_label}) failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
    fi
  done

  # H2: -w <parent> selects ONLY one segment below (NOT nested deeper member packages/alpha/deep),
  # and a named-package Socket tie under -w packages ignores the deeper unselected member!
  make_ws_repo "${ws}"
  printf '{"name":"ws-root","version":"1.0.0","workspaces":["packages/**"]}\n' > "${ws}/package.json"
  mkdir -p "${ws}/packages/alpha/deep"
  printf '{"name":"deep-pkg","version":"1.0.0"}\n' > "${ws}/packages/alpha/deep/package.json"
  local kept_sri clean_sri
  kept_sri="$(fake_sri "kept@1.0.0")"
  clean_sri="$(fake_sri "clean@2.0.0")"
  cat > "${ws}/package-lock.json" <<JSON
{
  "name": "ws-root",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "ws-root", "version": "1.0.0", "workspaces": ["packages/**"]},
    "packages/alpha": {"name": "@ws/alpha", "version": "1.0.0", "bin": {"alpha-cli": "bin/cli.js"}},
    "node_modules/@ws/alpha": {"resolved": "packages/alpha", "link": true},
    "packages/alpha/deep": {"name": "deep-pkg", "version": "1.0.0"},
    "node_modules/deep-pkg": {"resolved": "packages/alpha/deep", "link": true},
    "packages/beta": {"name": "beta", "version": "1.0.0", "dependencies": {"kept": "1.0.0"}},
    "node_modules/beta": {"resolved": "packages/beta", "link": true},
    "node_modules/kept": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/kept/-/kept-1.0.0.tgz", "integrity": "${kept_sri}"}
  }
}
JSON
  ( cd "${ws}" && GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null git add -A && git -c user.name=t -c user.email=t@example.invalid commit -q -m "add deep" )
  reset_stub_state
  printf '{"members":[{"name":"@ws/alpha","path":"packages/alpha"},{"name":"deep-pkg","path":"packages/alpha/deep"},{"name":"beta","path":"packages/beta"}]}\n' > "${STUB_STATE}/map-workspaces.json"
  # Belt test: projection editing deeper unselected packages/alpha/deep/package.json on `install -w packages clean@2.0.0` MUST refuse!
  cp -- "${ws}/package-lock.json" "${STUB_STATE}/proj-lock.json"
  mkdir -p "${STUB_STATE}/proj-files/packages/alpha/deep"
  printf '{"name":"deep-pkg","version":"1.0.0","dependencies":{"clean":"2.0.0"}}\n' > "${STUB_STATE}/proj-files/packages/alpha/deep/package.json"
  run_gate_npm "${ws}" install -w packages clean@2.0.0
  if (( GATE_RC == 100 )) && grep -q 'modified packages/alpha/deep/package.json outside what this workspace selection may change' "${WORK}/err"; then
    pass "H2a: -w packages selects only one segment below (excludes packages/alpha/deep in belt)"
  else
    fail "H2a failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi
  # Socket tie check: under -w packages (targets=["packages/alpha","packages/beta"]), foo@9.0.0 in packages/alpha/deep/node_modules/foo is NOT matched;
  # hoisted node_modules/foo@1.0.0 IS matched!
  local hg="${WORK}/h2-graph.json" ho="${WORK}/h2-out.json"
  cat > "${hg}" <<'JSON'
{
  "schema_version": 1,
  "graph": {
    "occurrences": [
      {"path":"node_modules/foo","name":"foo","version":"1.0.0","kind":"registry","public_evidence":true},
      {"path":"packages/alpha/deep/node_modules/foo","name":"foo","version":"9.0.0","kind":"registry","public_evidence":true}
    ]
  }
}
JSON
  safe_gate_project_lane_socket_ties "${hg}" '[{"name":"foo","version":"9.0.0"}]' "${ho}" '["packages/alpha","packages/beta"]'
  jq -e '.roots == [] and .untied == [{"name":"foo","version":"9.0.0"}]' "${ho}" >/dev/null || { fail "H2b: tie matched unselected deep member: $(cat "${ho}")"; return; }
  safe_gate_project_lane_socket_ties "${hg}" '[{"name":"foo","version":"1.0.0"}]' "${ho}" '["packages/alpha","packages/beta"]'
  jq -e '.roots == [{"name":"foo","version":"1.0.0"}] and .untied == []' "${ho}" >/dev/null || { fail "H2b: tie missed hoisted foo@1.0.0: $(cat "${ho}")"; return; }
  pass "H2b: Socket tie under -w packages excludes deeper unselected member packages/alpha/deep"

  # I: member bin with '..' segment as written (`bin/../cli.js`) refused at admission
  make_ws_repo "${ws}"
  printf '{"name":"@ws/alpha","version":"1.0.0","bin":{"a":"bin/../cli.js"}}\n' > "${ws}/packages/alpha/package.json"
  reset_stub_state; set_default_ws_map
  run_gate_npm "${ws}" install
  if (( GATE_RC == 100 )) && grep -q 'member.packages/alpha.bin.a' "${WORK}/err" && grep -q '\.\. segment' "${WORK}/err" && [[ ! -s "${STUB_STATE}/npm.log" ]]; then
    pass "I: member bin 'bin/../cli.js' (.. segment as written) refused at admission before npm runs"
  else
    fail "I failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  # J: old lockfile holding a dropped member link target outside the character rule (newline or space)
  # is NOT silently dropped: it is withheld from old_lock_member_flags so project-lockfile-admit refuses it!
  make_ws_repo "${ws}"
  cat > "${ws}/package-lock.json" <<'JSON'
{
  "name": "ws-root",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "ws-root", "version": "1.0.0", "workspaces": ["packages/*"]},
    "packages/alpha": {"name": "@ws/alpha", "version": "1.0.0", "bin": {"alpha-cli": "bin/cli.js"}},
    "node_modules/@ws/alpha": {"resolved": "packages/alpha", "link": true},
    "packages/beta": {"name": "beta", "version": "1.0.0"},
    "node_modules/beta": {"resolved": "packages/beta", "link": true},
    "packages/old\nbad": {"name": "oldbad", "version": "1.0.0"},
    "node_modules/oldbad": {"resolved": "packages/old\nbad", "link": true}
  }
}
JSON
  reset_stub_state; set_default_ws_map
  run_gate_npm "${ws}" install
  if (( GATE_RC == 100 )) && grep -q 'names a path outside the tree.*packages/old' "${WORK}/err" && ! grep -q 'is no longer a workspace member' "${WORK}/err" && [[ ! -s "${STUB_STATE}/delegate.log" ]]; then
    pass "J: old lockfile dropped member with newline is not silently dropped or split; refused via baseline lockfile admission"
  else
    fail "J failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi
}

case_section_l_m_n_p() {
  local ws="${WORK}/ws-lmnp"

  # L1: real safe-core project-admit with NUL in root dependency spec ("file:foo\u0000decoy"),
  # committed decoy file matching the shifted text ("decoy)"), and uncommitted member git dep:
  # must NOT shift NUL-delimited pairs or take one-shot; must refuse 100 naming packages/alpha/package.json
  # as uncommitted, with no one-shot line, one final stderr line (no bash NUL warning), and 0 npm calls.
  make_ws_repo "${ws}"
  printf '{"name":"ws-root","version":"1.0.0","workspaces":["packages/*"],"dependencies":{"goodpkg":"file:foo\\u0000decoy"}}\n' > "${ws}/package.json"
  printf 'decoy\n' > "${ws}/decoy)"
  ws_commit_all "${ws}" "commit root with NUL spec and decoy"
  printf '{"name":"@ws/alpha","version":"1.0.0","dependencies":{"bad":"git+https://example.com/x.git"}}\n' > "${ws}/packages/alpha/package.json"
  reset_stub_state; set_default_ws_map
  SSL_CERT_FILE="" run_gate_npm "${ws}" install
  local err_lines
  err_lines="$(wc -l < "${WORK}/err" | tr -d ' ')"
  if (( GATE_RC == 100 )) && grep -q 'packages/alpha/package.json' "${WORK}/err" && grep -q 'differs from the committed one' "${WORK}/err" \
      && ! grep -q '\[lane: one-shot' "${WORK}/err" && ! grep -qi 'ignored null byte' "${WORK}/err" \
      && (( err_lines == 1 )) && [[ ! -s "${STUB_STATE}/delegate.log" ]]; then
    pass "L1: NUL in root dep spec + committed decoy does not shift cause framing; refuses 100 naming uncommitted packages/alpha/package.json (1 line, 0 delegate)"
  else
    fail "L1 failed: rc=${GATE_RC} lines=${err_lines} err=$(cat "${WORK}/err")"
  fi

  # L2: NUL in root dependency name ("a\u0000decoy": "file:foo") + uncommitted member git dep:
  # refuses 100 naming packages/alpha/package.json as uncommitted, no bash NUL warning, 1 stderr line, 0 delegate calls.
  make_ws_repo "${ws}"
  printf '{"name":"ws-root","version":"1.0.0","workspaces":["packages/*"],"dependencies":{"a\\u0000decoy":"file:foo"}}\n' > "${ws}/package.json"
  ws_commit_all "${ws}" "commit root with NUL dep name"
  printf '{"name":"@ws/alpha","version":"1.0.0","dependencies":{"bad":"git+https://example.com/x.git"}}\n' > "${ws}/packages/alpha/package.json"
  reset_stub_state; set_default_ws_map
  SSL_CERT_FILE="" run_gate_npm "${ws}" install
  err_lines="$(wc -l < "${WORK}/err" | tr -d ' ')"
  if (( GATE_RC == 100 )) && grep -q 'packages/alpha/package.json' "${WORK}/err" && grep -q 'differs from the committed one' "${WORK}/err" \
      && ! grep -q '\[lane: one-shot' "${WORK}/err" && ! grep -qi 'ignored null byte' "${WORK}/err" \
      && (( err_lines == 1 )) && [[ ! -s "${STUB_STATE}/delegate.log" ]]; then
    pass "L2: NUL in root dep name does not shift framing or emit bash NUL warning; refuses 100 naming packages/alpha/package.json (1 line, 0 delegate)"
  else
    fail "L2 failed: rc=${GATE_RC} lines=${err_lines} err=$(cat "${WORK}/err")"
  fi

  # L3: safe_gate_project_lane_established refuses any file outside the 4 snapshotted shapes (never falls back to live project).
  local l3_out="" l3_rc=0
  l3_out="$(bash -c '
    set -euo pipefail
    . "'"${ROOT}"'/tests/lib/gate-lib-under-test.sh"
    . "'"${ROOT}"'/lib/gate-lib.sh"
    SAFE_GATE_LANE_SCRATCH="'"${WORK}"'"
    snap="'"${WORK}"'/l3-snap"
    project_dir="'"${ws}"'"
    mkdir -p "${snap}"
    if safe_gate_project_lane_established "decoy)"; then
      echo "ESTABLISHED"
    else
      echo "REFUSED:${SAFE_GATE_LANE_REASON}"
    fi
  ' 2>&1)" || l3_rc=$?
  if (( l3_rc == 0 )) && [[ "${l3_out}" == REFUSED:*not\ a\ snapshotted\ file* ]]; then
    pass "L3: safe_gate_project_lane_established rejects non-snapshotted filename without live fallback"
  else
    fail "L3 failed: rc=${l3_rc} out=${l3_out}"
  fi

  # M1: Go and gate jq valid_ws_rel share the exact same parity table (internal/projectlane/testdata/workspace_rel_parity.json).
  local parity_file="${ROOT}/internal/projectlane/testdata/workspace_rel_parity.json"
  local m1_out="" m1_rc=0
  m1_out="$(bash -c '
    set -euo pipefail
    . "'"${ROOT}"'/tests/lib/gate-lib-under-test.sh"
    . "'"${ROOT}"'/lib/gate-lib.sh"
    def="$(safe_gate_project_lane_ws_rel_jq_def)"
    jq -r "${def}"'\''
      [ .[] | (.path | valid_ws_rel) as $got | select($got != .want) | "\(.label): got=\($got) want=\(.want)" ]
      | if length == 0 then "OK:\(length)" else join("\n") end'\'' "'"${parity_file}"'"
  ' 2>&1)" || m1_rc=$?
  if (( m1_rc == 0 )) && [[ "${m1_out}" == "OK:0" ]]; then
    pass "M1: gate jq valid_ws_rel matches every row of shared Go/jq parity table ($(jq 'length' "${parity_file}") rows)"
  else
    fail "M1 failed: rc=${m1_rc} mismatches=${m1_out}"
  fi

  # M2: member directory ending with a trailing newline refuses as unsupported project shape (never admission breakage).
  make_ws_repo "${ws}"
  local nl_dir=$'packages/a\n'
  mkdir -p "${ws}/${nl_dir}"
  printf '{"name":"@ws/nl","version":"1.0.0"}\n' > "${ws}/${nl_dir}/package.json"
  reset_stub_state
  printf '{"members":[{"name":"@ws/alpha","path":"packages/alpha"},{"name":"@ws/nl","path":"packages/a\\n"}]}\n' > "${STUB_STATE}/map-workspaces.json"
  run_gate_npm "${ws}" install
  if (( GATE_RC == 100 )) && grep -q 'unsupported characters or leading -' "${WORK}/err" \
      && ! grep -q 'admission cannot read its inputs' "${WORK}/err" \
      && [[ ! -s "${STUB_STATE}/npm.log" && ! -s "${STUB_STATE}/delegate.log" ]]; then
    pass "M2: member path ending with trailing newline refused as project_shape (never admission breakage, 0 npm)"
  else
    fail "M2 failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  # M3: safe_gate_project_lane_dropped_members withholds a link target ending with a trailing newline (never prints packages/a).
  local m3_lock="${WORK}/m3-dropped-lock.json" m3_out=""
  cat > "${m3_lock}" <<'JSON'
{
  "lockfileVersion": 3,
  "packages": {
    "": {},
    "packages/a\n": {"name": "a-nl", "version": "1.0.0"},
    "node_modules/a-nl": {"resolved": "packages/a\n", "link": true},
    "packages\n/b": {"name": "b-nl", "version": "1.0.0"},
    "node_modules/b-nl": {"resolved": "packages\n/b", "link": true}
  }
}
JSON
  m3_out="$(bash -c '
    set -euo pipefail
    . "'"${ROOT}"'/tests/lib/gate-lib-under-test.sh"
    . "'"${ROOT}"'/lib/gate-lib.sh"
    safe_gate_project_lane_dropped_members "'"${m3_lock}"'" "[]"
  ' 2>&1)"
  if [[ -z "${m3_out}" ]]; then
    pass "M3: safe_gate_project_lane_dropped_members withholds trailing-newline and pre-slash-newline link targets"
  else
    fail "M3 failed: got '${m3_out}'"
  fi

  # N: member manifest with a newline in its bin path refuses at admission (route fix_member) naming the manifest, 0 npm calls.
  make_ws_repo "${ws}"
  printf '{"name":"@ws/alpha","version":"1.0.0","bin":{"cli":"bin/a\\nb.js"}}\n' > "${ws}/packages/alpha/package.json"
  reset_stub_state; set_default_ws_map
  run_gate_npm "${ws}" install
  if (( GATE_RC == 100 )) && grep -q 'member.packages/alpha.bin.cli' "${WORK}/err" \
      && grep -q 'control character' "${WORK}/err" \
      && grep -q 'correct the workspace member manifest' "${WORK}/err" \
      && [[ ! -s "${STUB_STATE}/npm.log" && ! -s "${STUB_STATE}/delegate.log" ]]; then
    pass "N: member bin containing newline refused at admission (fix_member) naming manifest with 0 npm calls"
  else
    fail "N failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  # P: the spellings of a member path that npm resolves to the same directory select that member and no other:
  # repeated '/', a leading './', a trailing '/', and all three at once (each measured against npm in the live suite).
  local clean_sri kept_sri p_sel
  for p_sel in 'packages//alpha' './packages/alpha' 'packages/alpha/' './/packages//alpha//'; do
    make_ws_repo "${ws}"
    clean_sri="$(fake_sri "clean@2.0.0")"
    kept_sri="$(fake_sri "kept@1.0.0")"
    reset_stub_state; set_default_ws_map; write_proj_lock
    mkdir -p "${STUB_STATE}/proj-files/packages/alpha"
    printf '{"name":"@ws/alpha","version":"1.0.0","bin":{"alpha-cli":"bin/cli.js"},"dependencies":{"clean":"2.0.0"}}\n' > "${STUB_STATE}/proj-files/packages/alpha/package.json"
    mkdir -p "${STUB_STATE}/ci-tree/node_modules/@ws" "${STUB_STATE}/ci-tree/node_modules/.bin" \
      "${STUB_STATE}/ci-tree/node_modules/clean" "${STUB_STATE}/ci-tree/node_modules/kept"
    ln -s "../../packages/alpha" "${STUB_STATE}/ci-tree/node_modules/@ws/alpha"
    ln -s "../packages/beta" "${STUB_STATE}/ci-tree/node_modules/beta"
    ln -s "../@ws/alpha/bin/cli.js" "${STUB_STATE}/ci-tree/node_modules/.bin/alpha-cli"
    printf '{"name":"clean","version":"2.0.0"}\n' > "${STUB_STATE}/ci-tree/node_modules/clean/package.json"
    printf '{"name":"kept","version":"1.0.0"}\n' > "${STUB_STATE}/ci-tree/node_modules/kept/package.json"
    run_gate_npm "${ws}" install -w "${p_sel}" clean@2.0.0
    if (( GATE_RC == 0 )) && grep -q '"clean":"2.0.0"' "${ws}/packages/alpha/package.json" \
        && ! grep -q '"clean"' "${ws}/packages/beta/package.json" \
        && ! grep -q '"clean"' "${ws}/package.json"; then
      pass "P (${p_sel}): -w ${p_sel} selects packages/alpha and publishes only alpha's manifest"
    else
      fail "P (${p_sel}) failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
    fi
  done
}

# --- Case 14: a registered private origin inside a workspace (tickets 1653 and 1654 together) ---
# A member takes a package of a registered private namespace. The store is the layout's own;
# the registry mapping is the project's committed .npmrc, reported by the stand-in registries probe.
case_private_origin_in_workspace() {
  local ws="${WORK}/ws-private" store="${RUN_CFG_DIR}/private-registries.json"
  local corp_sri clean_sri kept_sri audit_log
  corp_sri="$(fake_sri "@corp/lib@1.0.0")"
  clean_sri="$(fake_sri "clean@2.0.0")"
  kept_sri="$(fake_sri "kept@1.0.0")"
  audit_log="$(safe_test_root "${LAYOUT}" data)/run/audit.log"
  if ! "${LAYOUT}/safe-core.real" private-trust registry-add --policy "${store}" \
      --id corp --ecosystem npm --origin https://npm.corp.example/api/npm --namespace '@corp/*' >/dev/null; then
    fail "X: the private namespace could not be registered in the layout's store"
    return 0
  fi

  make_private_ws() {
    make_ws_repo "${ws}"
    printf '@corp:registry=https://npm.corp.example/api/npm/\n' > "${ws}/.npmrc"
    ( cd "${ws}" && GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null git add -A \
      && GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null git -c user.name=t -c user.email=t@example.invalid commit -q -m npmrc )
  }
  # $1: the registry npm resolved @corp/lib from in the projection.
  write_private_projection() {
    local corp_resolved="$1"
    cat > "${STUB_STATE}/proj-lock.json" <<JSON
{
  "name": "ws-root",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "ws-root", "version": "1.0.0", "workspaces": ["packages/*"]},
    "packages/alpha": {"name": "@ws/alpha", "version": "1.0.0", "bin": {"alpha-cli": "bin/cli.js"}, "dependencies": {"@corp/lib": "1.0.0", "clean": "2.0.0"}},
    "node_modules/@ws/alpha": {"resolved": "packages/alpha", "link": true},
    "packages/beta": {"name": "beta", "version": "1.0.0", "dependencies": {"kept": "1.0.0"}},
    "node_modules/beta": {"resolved": "packages/beta", "link": true},
    "node_modules/@corp/lib": {"version": "1.0.0", "resolved": "${corp_resolved}/@corp/lib/-/lib-1.0.0.tgz", "integrity": "${corp_sri}"},
    "node_modules/clean": {"version": "2.0.0", "resolved": "https://registry.npmjs.org/clean/-/clean-2.0.0.tgz", "integrity": "${clean_sri}"},
    "node_modules/kept": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/kept/-/kept-1.0.0.tgz", "integrity": "${kept_sri}"}
  }
}
JSON
    mkdir -p "${STUB_STATE}/proj-files/packages/alpha"
    printf '{"name":"@ws/alpha","version":"1.0.0","bin":{"alpha-cli":"bin/cli.js"},"dependencies":{"@corp/lib":"1.0.0","clean":"2.0.0"}}\n' > "${STUB_STATE}/proj-files/packages/alpha/package.json"
    mkdir -p "${STUB_STATE}/ci-tree/node_modules/@ws" "${STUB_STATE}/ci-tree/node_modules/.bin" \
      "${STUB_STATE}/ci-tree/node_modules/@corp/lib" "${STUB_STATE}/ci-tree/node_modules/clean" "${STUB_STATE}/ci-tree/node_modules/kept"
    ln -s "../../packages/alpha" "${STUB_STATE}/ci-tree/node_modules/@ws/alpha"
    ln -s "../packages/beta" "${STUB_STATE}/ci-tree/node_modules/beta"
    ln -s "../@ws/alpha/bin/cli.js" "${STUB_STATE}/ci-tree/node_modules/.bin/alpha-cli"
    printf '{"name":"@corp/lib","version":"1.0.0"}\n' > "${STUB_STATE}/ci-tree/node_modules/@corp/lib/package.json"
    printf '{"name":"clean","version":"2.0.0"}\n' > "${STUB_STATE}/ci-tree/node_modules/clean/package.json"
    printf '{"name":"kept","version":"1.0.0"}\n' > "${STUB_STATE}/ci-tree/node_modules/kept/package.json"
  }
  write_mapped_registries() {
    printf '{"schema_version":1,"registry":"https://registry.npmjs.org/","scope":"","scoped":{"@corp:registry":"https://npm.corp.example/api/npm/"}}\n' > "${STUB_STATE}/registries.json"
  }
  # 0 when $1 is among the identities a public reader is asked about: the advisory request's packages,
  # the Socket request's roots and cached identities. (The blocklist names are checked against the
  # operator's own list, on this machine: a private name stays among them.)
  asked_of_public_evidence() {
    local wanted="$1" kind payload
    [[ -r "${STUB_STATE}/audit-requests.log" ]] || return 1
    while IFS=$'\t' read -r kind payload; do
      case "${kind}" in
        EVIDENCE_INPUT)
          jq -e --arg n "${wanted}" '[.packages[].name] | index($n) != null' <<<"${payload}" >/dev/null 2>&1 && return 0
          ;;
        SOCKET_INPUT)
          jq -e --arg n "${wanted}" '[(.roots // [])[].name, (.cached // [])[].name] | index($n) != null' <<<"${payload}" >/dev/null 2>&1 && return 0
          ;;
      esac
    done < "${STUB_STATE}/audit-requests.log"
    return 1
  }

  # X1: the scope is mapped to its registered origin and npm resolved the package from it: served.
  make_private_ws
  reset_stub_state; set_default_ws_map; write_mapped_registries
  write_private_projection "https://npm.corp.example/api/npm"
  mkdir -p "${audit_log%/*}"; : > "${audit_log}"
  run_gate_npm "${ws}" install -w @ws/alpha @corp/lib@1.0.0 clean@2.0.0
  if (( GATE_RC == 0 )) \
      && grep -q '"@corp/lib":"1.0.0"' "${ws}/packages/alpha/package.json" \
      && [[ -f "${ws}/node_modules/@corp/lib/package.json" && -f "${ws}/node_modules/clean/package.json" ]] \
      && ! grep -q '"@corp/lib"' "${ws}/packages/beta/package.json" \
      && asked_of_public_evidence clean \
      && ! asked_of_public_evidence '@corp/lib' \
      && grep -E '^REPO_AUDIT' "${STUB_STATE}/audit-requests.log" | grep -q -- '--filter-private-npm' \
      && grep -q 'ALLOWED_VIA_PRIVATE_REGISTRY.*registry=corp origin=https://npm.corp.example/api/npm name=@corp/lib version=1.0.0' "${audit_log}"; then
    pass "X1: install -w @ws/alpha @corp/lib@1.0.0 clean@2.0.0 is served: the private package is bound to its origin, only clean is asked of public evidence, the scan is asked filtered"
  else
    fail "X1 failed: rc=${GATE_RC} err=$(cat "${WORK}/err") requests=$(cat "${STUB_STATE}/audit-requests.log" 2>/dev/null) audit=$(cat "${audit_log}" 2>/dev/null)"
  fi

  # X2: the registered scope is not mapped (npm would ask the public registry for it): 104 before the projection.
  make_private_ws
  reset_stub_state; set_default_ws_map
  write_private_projection "https://npm.corp.example/api/npm"
  run_gate_npm "${ws}" install -w @ws/alpha @corp/lib@1.0.0 clean@2.0.0
  if (( GATE_RC == 104 )) && grep -q 'configuration.private_scope' "${WORK}/err" \
      && [[ "$(wc -l < "${WORK}/err" | tr -d ' ')" == 1 ]] \
      && grep -q '^NPM_CALL: config list ' "${STUB_STATE}/npm.log" \
      && ! grep -qv '^NPM_CALL: config list ' "${STUB_STATE}/npm.log" \
      && ! grep -q '"@corp/lib"' "${ws}/packages/alpha/package.json" \
      && [[ ! -e "${ws}/node_modules" ]] \
      && ! grep -qE '^(EVIDENCE_INPUT|SOCKET_INPUT)' "${STUB_STATE}/audit-requests.log" 2>/dev/null; then
    pass "X2: an unmapped registered scope in a workspace blocks 104 before the projection (one line, npm asked for its configuration only, nothing written)"
  else
    fail "X2 failed: rc=${GATE_RC} err=$(cat "${WORK}/err") npm=$(cat "${STUB_STATE}/npm.log" 2>/dev/null)"
  fi

  # X3: the scope is mapped, yet npm resolved the member's private package from the public registry: 104, nothing written.
  make_private_ws
  reset_stub_state; set_default_ws_map; write_mapped_registries
  write_private_projection "https://registry.npmjs.org"
  run_gate_npm "${ws}" install -w @ws/alpha @corp/lib@1.0.0 clean@2.0.0
  if (( GATE_RC == 104 )) \
      && grep -q 'private-origin violation on @corp/lib@1.0.0 (resolved from https://registry.npmjs.org/' "${WORK}/err" \
      && ! grep -q '"@corp/lib"' "${ws}/packages/alpha/package.json" \
      && [[ ! -e "${ws}/node_modules" ]] \
      && asked_of_public_evidence clean \
      && ! asked_of_public_evidence '@corp/lib'; then
    pass "X3: a member's private package resolved from the public registry blocks 104 (nothing written, the name asked of no public evidence)"
  else
    fail "X3 failed: rc=${GATE_RC} err=$(cat "${WORK}/err") requests=$(cat "${STUB_STATE}/audit-requests.log" 2>/dev/null)"
  fi

  # X4: the committed lockfile of the workspace already holds a member's private package from the public registry.
  # The entry is the decision's to block (104), not a lockfile "safe cannot bind": npm ci writes nothing.
  make_ws_repo "${ws}"
  printf '@corp:registry=https://npm.corp.example/api/npm/\n' > "${ws}/.npmrc"
  printf '{"name":"@ws/alpha","version":"1.0.0","bin":{"alpha-cli":"bin/cli.js"},"dependencies":{"@corp/lib":"1.0.0"}}\n' > "${ws}/packages/alpha/package.json"
  cat > "${ws}/package-lock.json" <<JSON
{
  "name": "ws-root",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "ws-root", "version": "1.0.0", "workspaces": ["packages/*"]},
    "packages/alpha": {"name": "@ws/alpha", "version": "1.0.0", "bin": {"alpha-cli": "bin/cli.js"}, "dependencies": {"@corp/lib": "1.0.0"}},
    "node_modules/@ws/alpha": {"resolved": "packages/alpha", "link": true},
    "packages/beta": {"name": "beta", "version": "1.0.0", "dependencies": {"kept": "1.0.0"}},
    "node_modules/beta": {"resolved": "packages/beta", "link": true},
    "node_modules/@corp/lib": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/@corp/lib/-/lib-1.0.0.tgz", "integrity": "${corp_sri}"},
    "node_modules/kept": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/kept/-/kept-1.0.0.tgz", "integrity": "${kept_sri}"}
  }
}
JSON
  ( cd "${ws}" && GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null git add -A \
    && GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null git -c user.name=t -c user.email=t@example.invalid commit -q -m private-from-public )
  reset_stub_state; set_default_ws_map; write_mapped_registries
  run_gate_npm "${ws}" ci
  if (( GATE_RC == 104 )) \
      && grep -q 'private-origin violation on @corp/lib@1.0.0 (resolved from https://registry.npmjs.org/' "${WORK}/err" \
      && ! grep -q 'safe cannot bind' "${WORK}/err" \
      && [[ ! -e "${ws}/node_modules" ]] \
      && ! asked_of_public_evidence '@corp/lib'; then
    pass "X4: npm ci on a workspace whose committed lockfile holds a member's private package from the public registry blocks 104 (the decision's block, nothing written)"
  else
    fail "X4 failed: rc=${GATE_RC} err=$(cat "${WORK}/err") npm=$(cat "${STUB_STATE}/npm.log" 2>/dev/null)"
  fi

  rm -f -- "${store}"
}

# --- Case 15: Ticket 2123 — standalone projects under workspace roots, nested roots, caps, unreadable ancestors, pins, ways out ---
case_ticket_2123_standalone_and_ancestors() {
  local clean_sri kept_sri
  clean_sri="$(fake_sri "clean@2.0.0")"
  kept_sri="$(fake_sri "kept@1.0.0")"

  # Helper: prepare a standalone project's stand-in projection + ci-tree for `install clean@2.0.0`.
  prep_standalone_install() {
    local proj_name="$1"
    cat > "${STUB_STATE}/proj-lock.json" <<JSON
{
  "name": "${proj_name}",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "${proj_name}", "version": "1.0.0", "dependencies": {"clean": "2.0.0"}},
    "node_modules/clean": {"version": "2.0.0", "resolved": "https://registry.npmjs.org/clean/-/clean-2.0.0.tgz", "integrity": "${clean_sri}"}
  }
}
JSON
    mkdir -p "${STUB_STATE}/proj-files" "${STUB_STATE}/ci-tree/node_modules/clean"
    printf '{"name":"%s","version":"1.0.0","dependencies":{"clean":"2.0.0"}}\n' "${proj_name}" > "${STUB_STATE}/proj-files/package.json"
    printf '{"name":"clean","version":"2.0.0"}\n' > "${STUB_STATE}/ci-tree/node_modules/clean/package.json"
  }

  # T1: Standalone project under a workspace root -> served; root manifest, lockfile, node_modules byte-identical;
  #     every lane npm invocation (projection, frozen probe, binder ci) carries --no-workspaces.
  local ws="${WORK}/t2123-standalone"
  make_ws_repo "${ws}"
  mkdir -p "${ws}/node_modules/root-sentinel" "${ws}/examples/app"
  printf '{"name":"root-sentinel","version":"1.0.0"}\n' > "${ws}/node_modules/root-sentinel/package.json"
  printf '{"name":"example-app","version":"1.0.0"}\n' > "${ws}/examples/app/package.json"
  local root_pkg_before root_lock_before root_nm_before
  root_pkg_before="$(sha256sum "${ws}/package.json")"
  root_lock_before="$(sha256sum "${ws}/package-lock.json")"
  root_nm_before="$(sha256sum "${ws}/node_modules/root-sentinel/package.json")"
  reset_stub_state; set_default_ws_map; prep_standalone_install "example-app"
  run_gate_npm "${ws}/examples/app" install clean@2.0.0
  local proj_has_pin=0 frozen_probe_has_pin=0 bind_has_pin=0
  grep -qE '^NPM_CALL:.*--package-lock-only.*--no-workspaces' "${STUB_STATE}/npm.log" 2>/dev/null && proj_has_pin=1
  grep -qE '^NPM_CALL: config list --ignore-scripts.*--no-workspaces' "${STUB_STATE}/npm.log" 2>/dev/null && frozen_probe_has_pin=1
  grep -qE '^FROZEN_CI_CALL: ci .*--no-workspaces' "${STUB_STATE}/frozen.log" 2>/dev/null && bind_has_pin=1
  if (( GATE_RC == 0 && proj_has_pin && frozen_probe_has_pin && bind_has_pin )) \
      && [[ "$(sha256sum "${ws}/package.json")" == "${root_pkg_before}" ]] \
      && [[ "$(sha256sum "${ws}/package-lock.json")" == "${root_lock_before}" ]] \
      && [[ "$(sha256sum "${ws}/node_modules/root-sentinel/package.json")" == "${root_nm_before}" ]] \
      && [[ -f "${ws}/examples/app/node_modules/clean/package.json" ]]; then
    pass "T1: standalone under workspace root served, root bytes unchanged, --no-workspaces on projection/frozen-probe/binder"
  else
    fail "T1 failed: rc=${GATE_RC} proj=${proj_has_pin} fprobe=${frozen_probe_has_pin} bind=${bind_has_pin} err=$(cat "${WORK}/err") npm=$(cat "${STUB_STATE}/npm.log" 2>/dev/null)"
  fi

  # T2: Workspace root W under another workspace root stays refused with true lines (Decision 3).
  local w_outer="${WORK}/t2123-w-nested"
  make_ws_repo "${w_outer}"
  mkdir -p "${w_outer}/examples/sub-mono/sub/a" "${w_outer}/packages/alpha/sub/b"
  printf '{"name":"sub-mono","version":"1.0.0","workspaces":["sub/*"]}\n' > "${w_outer}/examples/sub-mono/package.json"
  printf '{"name":"sub-a","version":"1.0.0"}\n' > "${w_outer}/examples/sub-mono/sub/a/package.json"
  # W outside outer's members:
  reset_stub_state; set_default_ws_map
  run_gate_npm "${w_outer}/examples/sub-mono" install clean@2.0.0
  if (( GATE_RC == 100 )) \
      && grep -q "a workspace root under the workspace root ${w_outer}, outside its members" "${WORK}/err" \
      && ! grep -q -- "-w <member>" "${WORK}/err" \
      && [[ ! -s "${STUB_STATE}/npm.log" && ! -s "${STUB_STATE}/delegate.log" ]]; then
    pass "T2a: W under outer workspace root (outside members) refuses 100 with true nested-root line (0 npm calls)"
  else
    fail "T2a failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi
  # The same shape committed is an established one: the ordinary gate takes the command, after one line (ticket 2131).
  if compiled; then
    ws_commit_all "${w_outer}" nested
    reset_stub_state; set_default_ws_map
    run_gate_npm "${w_outer}/examples/sub-mono" install clean@2.0.0
    if (( GATE_RC == 0 )) && [[ -s "${STUB_STATE}/delegate.log" ]] \
        && [[ "$(grep -c "^safe: project lane: npm install \[lane: one-shot, a workspace root under the workspace root ${w_outer}, .* the closure is not judged on this route$" "${WORK}/err")" == 1 ]]; then
      pass "T2a: the same shape committed goes to the ordinary gate, with its one line"
    else
      fail "T2a committed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
    fi
    # an uncommitted change of the outer manifest chooses nothing
    printf '\n' >> "${w_outer}/package.json"
    reset_stub_state; set_default_ws_map
    run_gate_npm "${w_outer}/examples/sub-mono" install clean@2.0.0
    if (( GATE_RC == 100 )) && [[ ! -s "${STUB_STATE}/delegate.log" ]]; then
      pass "T2a: with the outer manifest changed since, the shape is refused"
    else
      fail "T2a changed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
    fi
  fi
  # W that IS a member of outer:
  printf '{"name":"@ws/alpha","version":"1.0.0","workspaces":["sub/*"]}\n' > "${w_outer}/packages/alpha/package.json"
  printf '{"name":"sub-b","version":"1.0.0"}\n' > "${w_outer}/packages/alpha/sub/b/package.json"
  reset_stub_state; set_default_ws_map
  run_gate_npm "${w_outer}/packages/alpha" install clean@2.0.0
  if at_root "T2b" packages/alpha; then :
  elif (( GATE_RC == 100 )) \
      && grep -q "a project inside the workspace root ${w_outer}" "${WORK}/err" \
      && grep -q -- "-w <member>" "${WORK}/err" \
      && [[ ! -s "${STUB_STATE}/npm.log" ]]; then
    pass "T2b: W that IS a member of outer workspace root refuses 100 with member line and -w <member>"
  else
    fail "T2b failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi
  # W under a plain non-workspace ancestor manifest -> unchanged (still served, no --no-workspaces pin!)
  local w_plain="${WORK}/t2123-w-under-plain"
  rm -rf "${w_plain}"; mkdir -p "${w_plain}/mono"
  printf '{"name":"plain-ancestor","version":"1.0.0"}\n' > "${w_plain}/package.json"
  make_ws_repo "${w_plain}/mono"
  reset_stub_state; set_default_ws_map
  mkdir -p "${STUB_STATE}/ci-tree/node_modules/@ws" "${STUB_STATE}/ci-tree/node_modules/.bin" "${STUB_STATE}/ci-tree/node_modules/kept"
  ln -s "../../packages/alpha" "${STUB_STATE}/ci-tree/node_modules/@ws/alpha"
  ln -s "../packages/beta" "${STUB_STATE}/ci-tree/node_modules/beta"
  ln -s "../@ws/alpha/bin/cli.js" "${STUB_STATE}/ci-tree/node_modules/.bin/alpha-cli"
  printf '{"name":"kept","version":"1.0.0"}\n' > "${STUB_STATE}/ci-tree/node_modules/kept/package.json"
  run_gate_npm "${w_plain}/mono" ci
  if (( GATE_RC == 0 )) && ! grep -q -- '--no-workspaces' "${STUB_STATE}/frozen.log" 2>/dev/null; then
    pass "T2c: W under plain non-workspace ancestor is still served unchanged (no --no-workspaces pin)"
  else
    fail "T2c failed: rc=${GATE_RC} err=$(cat "${WORK}/err") frozen=$(cat "${STUB_STATE}/frozen.log" 2>/dev/null)"
  fi

  # T3: Pattern with negation (member vs excluded)
  local ws_neg="${WORK}/t2123-negation"
  rm -rf "${ws_neg}"; mkdir -p "${ws_neg}/packages/alpha" "${ws_neg}/packages/excluded"
  printf '{"name":"ws-neg","version":"1.0.0","workspaces":["packages/*","!packages/excluded"]}\n' > "${ws_neg}/package.json"
  printf '{"name":"alpha","version":"1.0.0"}\n' > "${ws_neg}/packages/alpha/package.json"
  printf '{"name":"excluded","version":"1.0.0"}\n' > "${ws_neg}/packages/excluded/package.json"
  local neg_root_before; neg_root_before="$(sha256sum "${ws_neg}/package.json")"
  reset_stub_state
  printf '{"members":[{"name":"alpha","path":"packages/alpha"}]}\n' > "${STUB_STATE}/map-workspaces.json"
  run_gate_npm "${ws_neg}/packages/alpha" install clean@2.0.0
  if at_root "T3a" packages/alpha; then :
  elif (( GATE_RC == 100 )) && grep -q "a project inside the workspace root ${ws_neg}" "${WORK}/err"; then
    pass "T3a: negated-pattern workspace still refuses included member packages/alpha"
  else
    fail "T3a failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi
  reset_stub_state
  printf '{"members":[{"name":"alpha","path":"packages/alpha"}]}\n' > "${STUB_STATE}/map-workspaces.json"
  prep_standalone_install "excluded"
  run_gate_npm "${ws_neg}/packages/excluded" install clean@2.0.0
  if (( GATE_RC == 0 )) && [[ "$(sha256sum "${ws_neg}/package.json")" == "${neg_root_before}" ]] \
      && grep -q -- '--no-workspaces' "${STUB_STATE}/frozen.log" 2>/dev/null; then
    pass "T3b: negated-pattern workspace serves excluded packages/excluded as standalone with root unchanged"
  else
    fail "T3b failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  # T4: Two nested roots (outer-only selects; neither selects; both select)
  local nested="${WORK}/t2123-nested"
  rm -rf "${nested}"
  mkdir -p "${nested}/inner/packages/alpha" "${nested}/inner/apps/web" "${nested}/inner/examples/solo"
  printf '{"name":"outer-root","version":"1.0.0","workspaces":["inner/apps/*","inner/packages/*"]}\n' > "${nested}/package.json"
  printf '{"name":"inner-root","version":"1.0.0","workspaces":["packages/*"]}\n' > "${nested}/inner/package.json"
  printf '{"name":"alpha","version":"1.0.0"}\n' > "${nested}/inner/packages/alpha/package.json"
  printf '{"name":"web","version":"1.0.0"}\n' > "${nested}/inner/apps/web/package.json"
  printf '{"name":"solo","version":"1.0.0"}\n' > "${nested}/inner/examples/solo/package.json"
  write_nested_maps() {
    cat > "${STUB_STATE}/map-workspaces-by-name.json" <<'JSON'
{
  "inner-root": {"members":[{"name":"alpha","path":"packages/alpha"}]},
  "outer-root": {"members":[{"name":"web","path":"inner/apps/web"},{"name":"alpha","path":"inner/packages/alpha"}]}
}
JSON
  }
  # T4a: only outer selects inner/apps/web -> refuses naming outer!
  reset_stub_state; write_nested_maps
  run_gate_npm "${nested}/inner/apps/web" install clean@2.0.0
  if at_root "T4a" inner/apps/web; then :
  elif (( GATE_RC == 100 )) && grep -q "a project inside the workspace root ${nested};" "${WORK}/err"; then
    pass "T4a: nested roots (only outer selects) refuses naming outer root ${nested}"
  else
    fail "T4a failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi
  # T4b: neither selects inner/examples/solo -> served standalone, neither root modified!
  local outer_b inner_b
  outer_b="$(sha256sum "${nested}/package.json")"
  inner_b="$(sha256sum "${nested}/inner/package.json")"
  reset_stub_state; write_nested_maps; prep_standalone_install "solo"
  run_gate_npm "${nested}/inner/examples/solo" install clean@2.0.0
  if (( GATE_RC == 0 )) && [[ "$(sha256sum "${nested}/package.json")" == "${outer_b}" ]] \
      && [[ "$(sha256sum "${nested}/inner/package.json")" == "${inner_b}" ]] \
      && grep -q -- '--no-workspaces' "${STUB_STATE}/frozen.log" 2>/dev/null; then
    pass "T4b: nested roots (neither selects) serves solo as standalone, both roots untouched"
  else
    fail "T4b failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi
  # T4c: both select inner/packages/alpha -> refuses naming inner (nearest) root!
  reset_stub_state; write_nested_maps
  run_gate_npm "${nested}/inner/packages/alpha" install clean@2.0.0
  # The compiled lane goes to that root, and then judges the shape it is in (T2a).
  if compiled; then
    if (( GATE_RC == 100 )) && grep -q "a workspace root under the workspace root ${nested}, outside its members" "${WORK}/err" && [[ ! -s "${STUB_STATE}/npm.log" ]]; then
      pass "T4c: nested roots (both select): the nearest one is the project, a workspace root under another"
    else
      fail "T4c failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
    fi
  elif (( GATE_RC == 100 )) && grep -q "a project inside the workspace root ${nested}/inner;" "${WORK}/err"; then
    pass "T4c: nested roots (both select) refuses naming nearest (inner) root"
  else
    fail "T4c failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  # T5: Ancestor hits discovery cap (> 512 members) + timing measurement + one-shot way out exercised
  local capped="${WORK}/t2123-capped"
  rm -rf "${capped}"; mkdir -p "${capped}/examples/app"
  printf '{"name":"capped-root","version":"1.0.0","workspaces":["packages/*"]}\n' > "${capped}/package.json"
  printf '{"name":"app","version":"1.0.0"}\n' > "${capped}/examples/app/package.json"
  local i
  for (( i=1; i<=513; i++ )); do
    mkdir -p "${capped}/packages/m${i}"
    printf '{"name":"m%d","version":"1.0.0"}\n' "${i}" > "${capped}/packages/m${i}/package.json"
  done
  reset_stub_state
  local t0 t1 cap_ms
  t0="$(date +%s%3N)"
  run_gate_npm "${capped}/examples/app" install clean@2.0.0
  t1="$(date +%s%3N)"
  cap_ms=$(( t1 - t0 ))
  if (( GATE_RC == 100 )) && grep -q 'workspace_cap_exceeded' "${WORK}/err" \
      && grep -qF "${capped}" "${WORK}/err" \
      && grep -q 'one-shot-project add' "${WORK}/err" \
      && [[ ! -s "${STUB_STATE}/npm.log" && ! -s "${STUB_STATE}/delegate.log" ]]; then
    pass "T5a: ancestor exceeding max_members (513) refuses 100 (workspace_cap_exceeded, ${cap_ms}ms, 0 npm calls)"
  else
    fail "T5a failed: rc=${GATE_RC} (${cap_ms}ms) err=$(cat "${WORK}/err")"
  fi

  # T5b: Exercise the one-shot-project way out named by T5a!
  local pty_pin_rc=0
  env -u CODEX_THREAD_ID -u CODEX_CI -u CLAUDECODE -u OPENCODE python3 -c '
import os, pty, select, sys
pid, master = pty.fork()
if pid == 0:
    os.chdir(sys.argv[2])
    os.environ["PATH"] = sys.argv[3]
    os.execv(sys.argv[1], [sys.argv[1], "run", "one-shot-project", "add"])
buf = b""
sent = False
while True:
    r, _, _ = select.select([master], [], [], 5.0)
    if not r: break
    try:
        d = os.read(master, 4096)
        if not d: break
        buf += d
        if (not sent) and (b"[y/N]" in buf or b"?" in buf):
            os.write(master, b"y\n")
            sent = True
    except OSError:
        break
_, st = os.waitpid(pid, 0)
os.close(master)
sys.exit(os.waitstatus_to_exitcode(st))
' "${LAYOUT}/safe" "${capped}/examples/app" "${FAKEBIN}:/usr/bin:/bin" || pty_pin_rc=$?
  reset_stub_state
  run_gate_npm "${capped}/examples/app" install clean@2.0.0
  if (( pty_pin_rc == 0 && GATE_RC == 0 )) && grep -q 'one-shot route' "${WORK}/err" \
      && grep -q 'DELEGATE_NPM:' "${STUB_STATE}/delegate.log" 2>/dev/null; then
    pass "T5b: way out exercised — safe run one-shot-project add under capped ancestor hands command to today's gate"
  else
    fail "T5b failed: pin_rc=${pty_pin_rc} gate_rc=${GATE_RC} err=$(cat "${WORK}/err") delegate=$(cat "${STUB_STATE}/delegate.log" 2>/dev/null)"
  fi

  # T5c: Exercise way out #2 (remove workspaces from ancestor) + measure ancestor-check overhead vs no ancestor
  mkdir -p "${capped}/examples/app2" "${WORK}/t2123-no-ancestor"
  printf '{"name":"app2","version":"1.0.0"}\n' > "${capped}/examples/app2/package.json"
  printf '{"name":"app2","version":"1.0.0"}\n' > "${WORK}/t2123-no-ancestor/package.json"
  printf '{"name":"capped-root","version":"1.0.0"}\n' > "${capped}/package.json"
  reset_stub_state; prep_standalone_install "app2"
  local t_no0 t_no1 no_anc_ms t_plain0 t_plain1 plain_ms t_core0 t_core1 core_plain_ms
  t_no0="$(date +%s%3N)"
  run_gate_npm "${WORK}/t2123-no-ancestor" install clean@2.0.0
  t_no1="$(date +%s%3N)"
  no_anc_ms=$(( t_no1 - t_no0 ))
  reset_stub_state; prep_standalone_install "app2"
  t_plain0="$(date +%s%3N)"
  run_gate_npm "${capped}/examples/app2" install clean@2.0.0
  t_plain1="$(date +%s%3N)"
  plain_ms=$(( t_plain1 - t_plain0 ))
  t_core0="$(date +%s%3N)"
  "${LAYOUT}/safe-core.real" project-workspaces --ancestor --project "${capped}" >/dev/null 2>&1
  t_core1="$(date +%s%3N)"
  core_plain_ms=$(( t_core1 - t_core0 ))
  if (( GATE_RC == 0 )); then
    pass "T5c: way out exercised — removing workspaces lets lane serve app2 (no-ancestor=${no_anc_ms}ms, 1-plain-ancestor=${plain_ms}ms, delta=$(( plain_ms - no_anc_ms ))ms, core-only=${core_plain_ms}ms)"
  else
    fail "T5c failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  # T6: Cannot-tell shapes on N (symlink-to-regular-file, malformed workspaces, BOM+workspaces, map-workspaces exit 4,
  #     and unreadable inner ancestor under a REAL outer workspace root that selects proj)
  local sym_dir="${WORK}/t2123-sym-file"
  rm -rf "${sym_dir}"; mkdir -p "${sym_dir}/proj"
  printf '{"name":"real-ws","workspaces":["*"]}\n' > "${sym_dir}/real.json"
  ln -s "${sym_dir}/real.json" "${sym_dir}/package.json"
  printf '{"name":"proj","version":"1.0.0"}\n' > "${sym_dir}/proj/package.json"
  reset_stub_state
  run_gate_npm "${sym_dir}/proj" install clean@2.0.0
  if (( GATE_RC == 100 )) && grep -qF "${sym_dir}/package.json is a symbolic link" "${WORK}/err" \
      && ! grep -q "a project inside the workspace root" "${WORK}/err" \
      && [[ ! -s "${STUB_STATE}/npm.log" ]]; then
    pass "T6a: ancestor package.json symlink to regular file refuses 100 naming symlink (never claims workspace root)"
  else
    fail "T6a failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  local bad_ws="${WORK}/t2123-bad-ws"
  rm -rf "${bad_ws}"; mkdir -p "${bad_ws}/proj"
  printf '{"name":"bad","workspaces":true}\n' > "${bad_ws}/package.json"
  printf '{"name":"proj","version":"1.0.0"}\n' > "${bad_ws}/proj/package.json"
  reset_stub_state
  run_gate_npm "${bad_ws}/proj" install clean@2.0.0
  if (( GATE_RC == 100 )) && grep -q 'workspace_malformed' "${WORK}/err" && ! grep -q 'one-shot-project add' "${WORK}/err"; then
    pass "T6b: ancestor with malformed truthy workspaces refuses 100 without offering one-shot-project add"
  else
    fail "T6b failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  local bom_ws="${WORK}/t2123-bom-ws"
  rm -rf "${bom_ws}"; mkdir -p "${bom_ws}/proj"
  printf '\xef\xbb\xbf{"name":"bom","workspaces":["proj"]}\n' > "${bom_ws}/package.json"
  printf '{"name":"proj","version":"1.0.0"}\n' > "${bom_ws}/proj/package.json"
  reset_stub_state
  run_gate_npm "${bom_ws}/proj" install clean@2.0.0
  if (( GATE_RC == 100 )) && grep -q 'workspace_malformed' "${WORK}/err"; then
    pass "T6c: ancestor with UTF-8 BOM + workspaces refuses 100 (never silently skipped as non-JSON)"
  else
    fail "T6c failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  local dup_anc="${WORK}/t2123-dup-anc"
  make_ws_repo "${dup_anc}"
  reset_stub_state
  printf 'EDUPLICATEWORKSPACE' > "${STUB_STATE}/project-error-code"
  run_gate_npm "${dup_anc}/subproj" install clean@2.0.0
  if (( GATE_RC == 100 )) && grep -q 'EDUPLICATEWORKSPACE' "${WORK}/err" && ! grep -q 'one-shot-project add' "${WORK}/err"; then
    pass "T6d: ancestor rejected by @npmcli/map-workspaces (exit 4) refuses 100 naming code without offering one-shot"
  else
    fail "T6d failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  local inner_bad="${WORK}/t2123-inner-bad-outer-real"
  rm -rf "${inner_bad}"; mkdir -p "${inner_bad}/mid/proj"
  printf '{"name":"outer","version":"1.0.0","workspaces":["mid/proj"]}\n' > "${inner_bad}/package.json"
  printf '{"name":"mid-locked"}\n' > "${inner_bad}/mid/package.json"
  chmod 000 "${inner_bad}/mid/package.json"
  printf '{"name":"proj","version":"1.0.0"}\n' > "${inner_bad}/mid/proj/package.json"
  reset_stub_state
  printf '{"members":[{"name":"proj","path":"mid/proj"}]}\n' > "${STUB_STATE}/map-workspaces.json"
  run_gate_npm "${inner_bad}/mid/proj" install clean@2.0.0
  chmod 600 "${inner_bad}/mid/package.json"
  if at_root "T6e" mid/proj; then :
  elif (( GATE_RC == 100 )) && grep -q "a project inside the workspace root ${inner_bad};" "${WORK}/err"; then
    pass "T6e: unreadable inner ancestor (chmod 000) is skipped while real outer workspace root still refuses member"
  else
    fail "T6e failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  # T7 (Decision 2): --no-workspaces and --workspaces=false typed by user
  make_ws_repo "${ws}"
  mkdir -p "${ws}/examples/app"
  printf '{"name":"example-app","version":"1.0.0"}\n' > "${ws}/examples/app/package.json"
  local uflag
  # With either, npm looks at no directory above and at no workspace: the compiled lane serves the project alone.
  if compiled; then
    printf '{"name":"@ws/alpha","version":"1.0.0"}\n' > "${ws}/packages/alpha/package.json"
    for uflag in "packages/alpha --no-workspaces" "packages/alpha --workspaces=false" "examples/app --no-workspaces" "examples/app --workspaces=false"; do
      local alone="${uflag% *}"
      rm -rf "${ws}/${alone}/node_modules"; git -C "${ws}" checkout -q -- packages/beta package.json package-lock.json
      reset_stub_state; set_default_ws_map; prep_standalone_install "$(jq -r .name "${ws}/${alone}/package.json")"
      run_gate_npm "${ws}/${alone}" install "${uflag#* }" clean@2.0.0
      if (( GATE_RC == 0 )) && grep -q -- '--no-workspaces' "${STUB_STATE}/frozen.log" 2>/dev/null \
          && [[ -f "${ws}/${alone}/node_modules/clean/package.json" && ! -e "${ws}/node_modules" && -z "$(git -C "${ws}" status --porcelain -- package.json package-lock.json packages/beta)" ]]; then
        pass "T7 (${uflag}): the project is served alone, and the root is as it was"
      else
        fail "T7 (${uflag}) failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
      fi
    done
  else for uflag in --no-workspaces --workspaces=false; do
    reset_stub_state; set_default_ws_map
    run_gate_npm "${ws}/packages/alpha" install "${uflag}" clean@2.0.0
    if (( GATE_RC == 100 )) && grep -q "a project inside the workspace root ${ws}" "${WORK}/err" && grep -q -- "-w <member>" "${WORK}/err"; then
      pass "T7a (${uflag}): from member directory, member line wins (names root and -w <member>)"
    else
      fail "T7a (${uflag}) failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
    fi
    reset_stub_state; set_default_ws_map
    run_gate_npm "${ws}/examples/app" install "${uflag}" clean@2.0.0
    if (( GATE_RC == 100 )) && grep -q "a workspace selection on a project whose package.json declares no workspaces" "${WORK}/err"; then
      pass "T7b (${uflag}): from standalone directory, 1654's non-workspace selection line wins"
    else
      fail "T7b (${uflag}) failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
    fi
  done
  fi

  # T8 (Layer b pin verification refusal): if npm ignores --no-workspaces in frozen probe, lane refuses exit 100!
  reset_stub_state; set_default_ws_map; prep_standalone_install "example-app"
  : > "${STUB_STATE}/ignore-no-workspaces"
  run_gate_npm "${ws}/examples/app" install clean@2.0.0
  if (( GATE_RC == 100 )) && grep -q 'did not honour --no-workspaces' "${WORK}/err" \
      && [[ ! -s "${STUB_STATE}/frozen.log" ]]; then
    pass "T8: Layer (b) pin verification refuses exit 100 when frozen probe reports workspaces != false (binder never started)"
  else
    fail "T8 failed: rc=${GATE_RC} err=$(cat "${WORK}/err") frozen=$(cat "${STUB_STATE}/frozen.log" 2>/dev/null)"
  fi

  # T9 (Requirement #7 observation): {"workspaces": {}} on root manifest today -> probe exit 4 EWORKSPACESCONFIG refusal
  local empty_obj="${WORK}/t2123-empty-ws-obj"
  rm -rf "${empty_obj}"; mkdir -p "${empty_obj}"
  printf '{"name":"empty-ws-obj","version":"1.0.0","workspaces":{}}\n' > "${empty_obj}/package.json"
  reset_stub_state
  printf 'EWORKSPACESCONFIG' > "${STUB_STATE}/project-error-code"
  run_gate_npm "${empty_obj}" install clean@2.0.0
  if (( GATE_RC == 100 )) && grep -q 'EWORKSPACESCONFIG' "${WORK}/err"; then
    pass "T9 (observation): {\"workspaces\":{}} on project root triggers map-workspaces EWORKSPACESCONFIG refusal (exit 100)"
  else
    fail "T9 failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  # T12 (ticket 2135): `workspaces` null, false, "" or 0 declares no workspaces, wherever the manifest stands; a
  # truthy value of the wrong shape is still refused before npm runs. Three places, one row per value and place:
  #   own:  the project's own manifest. The lane goes on to npm as for a project without the field. The stand-in npm
  #         answers; the real one (11 and 12) stops there with EWORKSPACESCONFIG, which the lane relays.
  #   root: an ancestor of a workspace root, which is served as under a plain ancestor (T2c), without a pin.
  #   solo: an ancestor of a standalone project, which is served with the pin.
  local falsy_dir="${WORK}/t2135" ws_value falsy_before
  for ws_value in null false '""' 0; do
    rm -rf "${falsy_dir}"; mkdir -p "${falsy_dir}/own" "${falsy_dir}/above/mono" "${falsy_dir}/above/solo"
    printf '{"name":"own","version":"1.0.0","workspaces":%s}\n' "${ws_value}" > "${falsy_dir}/own/package.json"
    reset_stub_state; prep_standalone_install "own"
    run_gate_npm "${falsy_dir}/own" install clean@2.0.0
    if (( GATE_RC == 0 )) && grep -q -- '^NPM_CALL:.*--package-lock-only' "${STUB_STATE}/npm.log" 2>/dev/null \
        && [[ -f "${falsy_dir}/own/node_modules/clean/package.json" ]]; then
      pass "T12 own (workspaces: ${ws_value}): the project declares no workspaces and goes to npm"
    else
      fail "T12 own (workspaces: ${ws_value}) failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
    fi

    printf '{"name":"above","version":"1.0.0","workspaces":%s}\n' "${ws_value}" > "${falsy_dir}/above/package.json"
    printf '{"name":"solo","version":"1.0.0"}\n' > "${falsy_dir}/above/solo/package.json"
    falsy_before="$(sha256sum < "${falsy_dir}/above/package.json")"
    make_ws_repo "${falsy_dir}/above/mono"
    reset_stub_state; set_default_ws_map
    mkdir -p "${STUB_STATE}/ci-tree/node_modules/@ws" "${STUB_STATE}/ci-tree/node_modules/.bin" "${STUB_STATE}/ci-tree/node_modules/kept"
    ln -s "../../packages/alpha" "${STUB_STATE}/ci-tree/node_modules/@ws/alpha"
    ln -s "../packages/beta" "${STUB_STATE}/ci-tree/node_modules/beta"
    ln -s "../@ws/alpha/bin/cli.js" "${STUB_STATE}/ci-tree/node_modules/.bin/alpha-cli"
    printf '{"name":"kept","version":"1.0.0"}\n' > "${STUB_STATE}/ci-tree/node_modules/kept/package.json"
    run_gate_npm "${falsy_dir}/above/mono" ci
    if (( GATE_RC == 0 )) && [[ -s "${STUB_STATE}/frozen.log" ]] && ! grep -q -- '--no-workspaces' "${STUB_STATE}/frozen.log" \
        && [[ "$(sha256sum < "${falsy_dir}/above/package.json")" == "${falsy_before}" ]]; then
      pass "T12 root (workspaces: ${ws_value} above): the workspace root is served as under a plain ancestor (no pin)"
    else
      fail "T12 root (workspaces: ${ws_value} above) failed: rc=${GATE_RC} err=$(cat "${WORK}/err") frozen=$(cat "${STUB_STATE}/frozen.log" 2>/dev/null)"
    fi

    reset_stub_state; prep_standalone_install "solo"
    run_gate_npm "${falsy_dir}/above/solo" install clean@2.0.0
    if (( GATE_RC == 0 )) && grep -q -- '--no-workspaces' "${STUB_STATE}/frozen.log" 2>/dev/null \
        && [[ "$(sha256sum < "${falsy_dir}/above/package.json")" == "${falsy_before}" ]]; then
      pass "T12 solo (workspaces: ${ws_value} above): the standalone project is served, pinned"
    else
      fail "T12 solo (workspaces: ${ws_value} above) failed: rc=${GATE_RC} err=$(cat "${WORK}/err") frozen=$(cat "${STUB_STATE}/frozen.log" 2>/dev/null)"
    fi
  done
  for ws_value in true 1 '"packages/*"'; do
    rm -rf "${falsy_dir}"; mkdir -p "${falsy_dir}/own" "${falsy_dir}/above/mono"
    printf '{"name":"own","version":"1.0.0","workspaces":%s}\n' "${ws_value}" > "${falsy_dir}/own/package.json"
    reset_stub_state; prep_standalone_install "own"
    run_gate_npm "${falsy_dir}/own" install clean@2.0.0
    if (( GATE_RC == 100 )) && grep -q 'workspace_malformed: ' "${WORK}/err" && [[ ! -s "${STUB_STATE}/npm.log" && ! -s "${STUB_STATE}/delegate.log" ]]; then
      pass "T12 own (workspaces: ${ws_value}): a truthy value of the wrong shape refuses 100 (0 npm calls)"
    else
      fail "T12 own (workspaces: ${ws_value}) failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
    fi
    printf '{"name":"above","version":"1.0.0","workspaces":%s}\n' "${ws_value}" > "${falsy_dir}/above/package.json"
    make_ws_repo "${falsy_dir}/above/mono"
    reset_stub_state; set_default_ws_map
    run_gate_npm "${falsy_dir}/above/mono" ci
    if (( GATE_RC == 100 )) && grep -qF -- "${falsy_dir}/above/package.json" "${WORK}/err" && [[ ! -s "${STUB_STATE}/npm.log" && ! -s "${STUB_STATE}/delegate.log" ]]; then
      pass "T12 root (workspaces: ${ws_value} above): a truthy value of the wrong shape refuses 100 naming the ancestor (0 npm calls)"
    else
      fail "T12 root (workspaces: ${ws_value} above) failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
    fi
  done

  # T10 (Prune-answer Requirement #3 invariant): across all 6 verbs (install <spec>, bare install, ci, update, dedupe, prune)
  # on a standalone project WITH an existing populated node_modules on disk under an ancestor manifest,
  # EVERY pinned reifying npm call sees PINNED_REIFY_NM=0 (no node_modules in its cwd) and carries --no-workspaces.
  local inv_ws="${WORK}/t2123-reify-inv"
  rm -rf "${inv_ws}"; mkdir -p "${inv_ws}/app/node_modules/old-pkg"
  printf '{"name":"home-stray","version":"1.0.0"}\n' > "${inv_ws}/package.json"
  printf '{"name":"app","version":"1.0.0","dependencies":{"clean":"2.0.0"}}\n' > "${inv_ws}/app/package.json"
  cat > "${inv_ws}/app/package-lock.json" <<JSON
{
  "name": "app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.0", "dependencies": {"clean": "2.0.0"}},
    "node_modules/clean": {"version": "2.0.0", "resolved": "https://registry.npmjs.org/clean/-/clean-2.0.0.tgz", "integrity": "${clean_sri}"}
  }
}
JSON
  printf '{"name":"old-pkg","version":"1.0.0"}\n' > "${inv_ws}/app/node_modules/old-pkg/package.json"
  ( cd "${inv_ws}/app" && GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null git init -q -b main && git add package.json package-lock.json && git -c user.name=t -c user.email=t@example.invalid commit -q -m init )
  local v_item v_label v_args_str
  for v_item in \
    'install_spec|install clean@2.0.0' \
    'install_bare|install' \
    'ci|ci' \
    'update|update' \
    'dedupe|dedupe' \
    'prune|prune'; do
    v_label="${v_item%%|*}"
    v_args_str="${v_item#*|}"
    mkdir -p "${inv_ws}/app/node_modules/old-pkg"
    printf '{"name":"old-pkg","version":"1.0.0"}\n' > "${inv_ws}/app/node_modules/old-pkg/package.json"
    reset_stub_state
    prep_standalone_install "app"
    # shellcheck disable=SC2086
    run_gate_npm "${inv_ws}/app" ${v_args_str}
    if (( GATE_RC == 0 )) \
        && grep -q '^PINNED_REIFY_NM=0$' "${STUB_STATE}/pinned-reify.log" 2>/dev/null \
        && ! grep -q '^PINNED_REIFY_NM=1$' "${STUB_STATE}/pinned-reify.log" 2>/dev/null \
        && grep -qE '^FROZEN_CI_CALL: ci .*--no-workspaces' "${STUB_STATE}/frozen.log" 2>/dev/null; then
      pass "T10 (${v_label}): pinned reifying npm never sees pre-existing node_modules (PINNED_REIFY_NM=0, --no-workspaces on binder)"
    else
      fail "T10 (${v_label}) failed: rc=${GATE_RC} reify=$(cat "${STUB_STATE}/pinned-reify.log" 2>/dev/null) frozen=$(cat "${STUB_STATE}/frozen.log" 2>/dev/null) err=$(cat "${WORK}/err")"
    fi
  done

  # T11 (review round 1, blocking finding): an ancestor manifest the gate listed, gone only while safe-core
  # reads it and back afterwards, is "cannot tell", never "declares no workspaces". The outer root's pattern
  # selects the directory the binder stages in (examples/mono/.safe-bind-*): skipped, the nested workspace
  # root was served WITHOUT a pin, and the real npm run from that staging directory wrote into the outer root.
  local race="${WORK}/t2123-vanish"
  rm -rf "${race}"; mkdir -p "${race}/examples"
  make_ws_repo "${race}/examples/mono"
  mkdir -p "${race}/examples/solo"
  printf '{"name":"outer","version":"1.0.0","workspaces":["examples/mono/.safe-bind-*","examples/member"]}\n' > "${race}/package.json"
  printf '{"name":"solo","version":"1.0.0"}\n' > "${race}/examples/solo/package.json"
  # The outer root's patterns select nothing that exists while the lane checks; the nested root keeps its two members.
  write_race_maps() {
    cat > "${STUB_STATE}/map-workspaces-by-name.json" <<'JSON'
{
  "ws-root": {"members":[{"name":"@ws/alpha","path":"packages/alpha"},{"name":"beta","path":"packages/beta"}]},
  "outer": {"members":[]}
}
JSON
  }
  local race_outer_before race_line
  race_outer_before="$(sha256sum < "${race}/package.json")"
  race_line="ancestor manifest ${race}/package.json changed between the lane's listing and its reading (it was there, then gone), so the lane cannot tell whether ${race} is a workspace root"
  # T11a: the nested workspace root W (strict read): refused 100 before any npm call, the outer root untouched.
  reset_stub_state; write_race_maps
  mkdir -p "${STUB_STATE}/ci-tree/node_modules/@ws" "${STUB_STATE}/ci-tree/node_modules/.bin" "${STUB_STATE}/ci-tree/node_modules/kept"
  ln -s "../../packages/alpha" "${STUB_STATE}/ci-tree/node_modules/@ws/alpha"
  ln -s "../packages/beta" "${STUB_STATE}/ci-tree/node_modules/beta"
  ln -s "../@ws/alpha/bin/cli.js" "${STUB_STATE}/ci-tree/node_modules/.bin/alpha-cli"
  printf '{"name":"kept","version":"1.0.0"}\n' > "${STUB_STATE}/ci-tree/node_modules/kept/package.json"
  printf '%s\n' "${race}" > "${STUB_STATE}/vanish-ancestor-manifest"
  run_gate_npm "${race}/examples/mono" ci
  if compiled "T11a" TestAManifestThatChangesWhileItIsReadStopsTheCommand; then :
  elif (( GATE_RC == 100 )) \
      && [[ "$(cat "${STUB_STATE}/vanish.log" 2>/dev/null)" == "VANISHED: --strict-ancestor" ]] \
      && grep -qF -- "${race_line}" "${WORK}/err" \
      && grep -qF -- "retry the command once nothing is moving or rewriting ${race} or its package.json" "${WORK}/err" \
      && [[ ! -s "${STUB_STATE}/npm.log" && ! -s "${STUB_STATE}/frozen.log" && ! -s "${STUB_STATE}/delegate.log" ]] \
      && [[ "$(sha256sum < "${race}/package.json")" == "${race_outer_before}" ]] \
      && [[ ! -e "${race}/node_modules" && ! -e "${race}/examples/mono/node_modules" ]]; then
    pass "T11a: nested workspace root whose outer manifest vanishes only during the ancestor read refuses 100 (0 npm calls, outer root untouched)"
  else
    fail "T11a failed: rc=${GATE_RC} vanish=$(cat "${STUB_STATE}/vanish.log" 2>/dev/null) err=$(cat "${WORK}/err") npm=$(cat "${STUB_STATE}/npm.log" 2>/dev/null) frozen=$(cat "${STUB_STATE}/frozen.log" 2>/dev/null)"
  fi
  # T11b: a project N under the same root (plain read): refused the same way; the pin is no reason to guess.
  reset_stub_state; write_race_maps; prep_standalone_install "solo"
  printf '%s\n' "${race}" > "${STUB_STATE}/vanish-ancestor-manifest"
  run_gate_npm "${race}/examples/solo" install clean@2.0.0
  if compiled "T11b" TestAManifestThatChangesWhileItIsReadStopsTheCommand; then :
  elif (( GATE_RC == 100 )) \
      && [[ "$(cat "${STUB_STATE}/vanish.log" 2>/dev/null)" == "VANISHED: --ancestor" ]] \
      && grep -qF -- "${race_line}" "${WORK}/err" \
      && [[ ! -s "${STUB_STATE}/npm.log" && ! -s "${STUB_STATE}/frozen.log" && ! -s "${STUB_STATE}/delegate.log" ]] \
      && [[ "$(sha256sum < "${race}/package.json")" == "${race_outer_before}" ]] \
      && [[ ! -e "${race}/examples/solo/node_modules" ]]; then
    pass "T11b: project under a root whose manifest vanishes only during the ancestor read refuses 100 (0 npm calls, nothing installed)"
  else
    fail "T11b failed: rc=${GATE_RC} vanish=$(cat "${STUB_STATE}/vanish.log" 2>/dev/null) err=$(cat "${WORK}/err") npm=$(cat "${STUB_STATE}/npm.log" 2>/dev/null)"
  fi
  # T11c: the same two commands with nothing vanishing keep their standing answers: the fixture, not the
  # refusal, would otherwise carry T11a and T11b (the nested root refuses as a nested root; the project is served).
  reset_stub_state; write_race_maps
  run_gate_npm "${race}/examples/mono" ci
  local race_w_rc="${GATE_RC}" race_w_ok=0
  grep -q "a workspace root under the workspace root ${race}, outside its members" "${WORK}/err" && race_w_ok=1
  reset_stub_state; write_race_maps; prep_standalone_install "solo"
  run_gate_npm "${race}/examples/solo" install clean@2.0.0
  if (( race_w_rc == 100 && race_w_ok == 1 && GATE_RC == 0 )) && [[ ! -e "${STUB_STATE}/vanish.log" ]] \
      && grep -qE '^FROZEN_CI_CALL: ci .*--no-workspaces' "${STUB_STATE}/frozen.log" 2>/dev/null; then
    pass "T11c: with the manifest in place the nested root keeps its nested-root line and the project is served pinned"
  else
    fail "T11c failed: w_rc=${race_w_rc} w_line=${race_w_ok} n_rc=${GATE_RC} err=$(cat "${WORK}/err")"
  fi

  # T11d (review round 2, blocking finding): the root's manifest is a link to a regular file that selects the
  # project as a member; only the link's TARGET is away while safe-core reads, and back afterwards. At the read
  # the entry is a dangling link, a shape npm ignores and the lane skips when it stands; the listing saw it
  # resolve a moment before, so it is a change, and the member is never served for it.
  local linked="${WORK}/t2123-link-race"
  rm -rf "${linked}"; mkdir -p "${linked}/examples/solo"
  printf '{"name":"outer","version":"1.0.0","workspaces":["examples/solo"]}\n' > "${linked}/outer-target.json"
  ln -s outer-target.json "${linked}/package.json"
  printf '{"name":"solo","version":"1.0.0"}\n' > "${linked}/examples/solo/package.json"
  write_member_maps() {
    cat > "${STUB_STATE}/map-workspaces-by-name.json" <<'JSON'
{
  "outer": {"members":[{"name":"solo","path":"examples/solo"}]}
}
JSON
  }
  local linked_before
  linked_before="$(sha256sum < "${linked}/outer-target.json")"
  reset_stub_state; write_member_maps; prep_standalone_install "solo"
  printf '%s\n%s\n' "${linked}" "${linked}/outer-target.json" > "${STUB_STATE}/vanish-ancestor-manifest"
  run_gate_npm "${linked}/examples/solo" install clean@2.0.0
  if compiled "T11d" TestAManifestThatChangesWhileItIsReadStopsTheCommand; then :
  elif (( GATE_RC == 100 )) \
      && [[ "$(cat "${STUB_STATE}/vanish.log" 2>/dev/null)" == "VANISHED: --ancestor" ]] \
      && grep -qF -- "ancestor manifest ${linked}/package.json changed between the lane's listing and its reading (its link's target was there, then not), so the lane cannot tell whether ${linked} is a workspace root" "${WORK}/err" \
      && grep -qF -- "retry the command once nothing is moving or rewriting ${linked} or its package.json" "${WORK}/err" \
      && [[ ! -s "${STUB_STATE}/npm.log" && ! -s "${STUB_STATE}/frozen.log" && ! -s "${STUB_STATE}/delegate.log" ]] \
      && [[ -L "${linked}/package.json" && "$(sha256sum < "${linked}/outer-target.json")" == "${linked_before}" ]] \
      && [[ ! -e "${linked}/examples/solo/node_modules" ]]; then
    pass "T11d: member under a root whose linked manifest loses its target only during the ancestor read refuses 100 (0 npm calls, nothing installed)"
  else
    fail "T11d failed: rc=${GATE_RC} vanish=$(cat "${STUB_STATE}/vanish.log" 2>/dev/null) err=$(cat "${WORK}/err") npm=$(cat "${STUB_STATE}/npm.log" 2>/dev/null)"
  fi
  # T11e: the control of T11d. A link that dangles when listed and when read is the standing shape npm ignores:
  # the project under it is served, pinned. (A link to a regular file that stays is T6a: refused.)
  local dangling="${WORK}/t2123-link-dangling"
  rm -rf "${dangling}"; mkdir -p "${dangling}/examples/solo"
  ln -s nowhere.json "${dangling}/package.json"
  printf '{"name":"solo","version":"1.0.0"}\n' > "${dangling}/examples/solo/package.json"
  reset_stub_state; write_member_maps; prep_standalone_install "solo"
  run_gate_npm "${dangling}/examples/solo" install clean@2.0.0
  if (( GATE_RC == 0 )) && [[ ! -e "${STUB_STATE}/vanish.log" ]] \
      && grep -qE '^FROZEN_CI_CALL: ci .*--no-workspaces' "${STUB_STATE}/frozen.log" 2>/dev/null \
      && [[ -L "${dangling}/package.json" && ! -e "${dangling}/package.json" ]] \
      && [[ -f "${dangling}/examples/solo/node_modules/clean/package.json" ]]; then
    pass "T11e: project under an ancestor whose package.json is a link that dangles throughout is served pinned"
  else
    fail "T11e failed: rc=${GATE_RC} err=$(cat "${WORK}/err") frozen=$(cat "${STUB_STATE}/frozen.log" 2>/dev/null)"
  fi

  if (( EUID != 0 )); then
    # T11f: the same window by permission. The root's manifest selects the project; it is readable when listed,
    # unreadable only while safe-core reads it, readable again afterwards. A manifest nobody may read is skipped
    # when it stands (T6e); read like that after the listing found it readable, it is a change.
    local locked="${WORK}/t2123-unreadable-race"
    rm -rf "${locked}"; mkdir -p "${locked}/examples/solo"
    printf '{"name":"outer","version":"1.0.0","workspaces":["examples/solo"]}\n' > "${locked}/package.json"
    printf '{"name":"solo","version":"1.0.0"}\n' > "${locked}/examples/solo/package.json"
    local locked_before locked_mode
    locked_before="$(sha256sum < "${locked}/package.json")"
    locked_mode="$(stat -c '%a' -- "${locked}/package.json")"
    reset_stub_state; write_member_maps; prep_standalone_install "solo"
    printf '%s\n%s\nunreadable\n' "${locked}" "${locked}/package.json" > "${STUB_STATE}/vanish-ancestor-manifest"
    run_gate_npm "${locked}/examples/solo" install clean@2.0.0
    if compiled "T11f" TestAManifestThatChangesWhileItIsReadStopsTheCommand; then :
    elif (( GATE_RC == 100 )) \
        && [[ "$(cat "${STUB_STATE}/vanish.log" 2>/dev/null)" == "UNREADABLE: --ancestor" ]] \
        && grep -qF -- "ancestor manifest ${locked}/package.json changed between the lane's listing and its reading (it was readable, then not), so the lane cannot tell whether ${locked} is a workspace root" "${WORK}/err" \
        && [[ ! -s "${STUB_STATE}/npm.log" && ! -s "${STUB_STATE}/frozen.log" && ! -s "${STUB_STATE}/delegate.log" ]] \
        && [[ "$(stat -c '%a' -- "${locked}/package.json")" == "${locked_mode}" && "$(sha256sum < "${locked}/package.json")" == "${locked_before}" ]] \
        && [[ ! -e "${locked}/examples/solo/node_modules" ]]; then
      pass "T11f: member under a root whose manifest is unreadable only during the ancestor read refuses 100 (0 npm calls, nothing installed)"
    else
      fail "T11f failed: rc=${GATE_RC} vanish=$(cat "${STUB_STATE}/vanish.log" 2>/dev/null) err=$(cat "${WORK}/err") npm=$(cat "${STUB_STATE}/npm.log" 2>/dev/null)"
    fi
    # The same command with nothing changing is the member refusal: the fixture selects the project.
    reset_stub_state; write_member_maps; prep_standalone_install "solo"
    run_gate_npm "${locked}/examples/solo" install clean@2.0.0
    if at_root "T11f (control)" examples/solo; then :
    elif (( GATE_RC == 100 )) && [[ ! -e "${STUB_STATE}/vanish.log" ]] \
        && grep -q "a project inside the workspace root ${locked};" "${WORK}/err" && grep -q -- "-w <member>" "${WORK}/err"; then
      pass "T11f (control): with the manifest readable throughout, the same command is the member refusal"
    else
      fail "T11f (control) failed: rc=${GATE_RC} err=$(cat "${WORK}/err")"
    fi

    # T11g: a root this user may search and not read. npm reads <root>/package.json by its path all the same,
    # and the lane's reader, which opens the directory first, cannot. It stands like that with no change at all,
    # so the line does not say "changed": the lane cannot tell, and the member is not served for it.
    local xonly="${WORK}/t2123-search-only"
    [[ ! -d "${xonly}" ]] || chmod -R u+rwx "${xonly}"
    rm -rf "${xonly}"; mkdir -p "${xonly}/root/app"
    printf '{"name":"outer","version":"1.0.0","workspaces":["app"]}\n' > "${xonly}/root/package.json"
    printf '{"name":"app","version":"1.0.0"}\n' > "${xonly}/root/app/package.json"
    reset_stub_state; prep_standalone_install "app"
    printf '{"outer": {"members":[{"name":"app","path":"app"}]}}\n' > "${STUB_STATE}/map-workspaces-by-name.json"
    chmod 111 "${xonly}/root"
    run_gate_npm "${xonly}/root/app" install clean@2.0.0
    chmod 755 "${xonly}/root"
    if (( GATE_RC == 100 )) \
        && grep -qF -- "the lane cannot open ancestor directory ${xonly}/root, whose package.json is readable by its path, so the lane cannot tell whether ${xonly}/root is a workspace root" "${WORK}/err" \
        && grep -qF -- "safe run one-shot-project add" "${WORK}/err" \
        && [[ ! -s "${STUB_STATE}/npm.log" && ! -s "${STUB_STATE}/frozen.log" && ! -s "${STUB_STATE}/delegate.log" ]] \
        && [[ ! -e "${xonly}/root/app/node_modules" ]]; then
      pass "T11g: member under a root that can be searched and not opened refuses 100 with a line that claims no change (0 npm calls)"
    else
      fail "T11g failed: rc=${GATE_RC} err=$(cat "${WORK}/err") npm=$(cat "${STUB_STATE}/npm.log" 2>/dev/null)"
    fi
  fi
}

case_cwd_inside_workspace_root
case_selection_options_and_env
case_failed_map_workspaces_probe
case_invalid_member_bin_refused
case_manifest_belt_and_materialisation
case_dropped_member_notice
case_named_package_tie_and_present
case_terminal_and_agent_markers
case_section_a_routing_and_member_paths
case_section_b_mutation_guards
case_section_c_d_f
case_section_g_h_i_j
case_section_l_m_n_p
case_private_origin_in_workspace
case_ticket_2123_standalone_and_ancestors

printf '\n%d passed, %d failed\n' "${PASS}" "${FAIL}"
[[ "${FAIL}" -eq 0 ]]
