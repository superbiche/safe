#!/usr/bin/env bash
# LIVE suite (ticket 2828): configuration audit of the older differential path
# (npm dedupe / npm prune with install.project_lane=false) and the lockfile-only
# route (npm install|update --package-lock-only with install.project_lane=false
# and a project-scan critical finding), with REAL node, REAL npm, REAL
# @npmcli/config probe, REAL safe-core and the loopback fixture registry.
#
# Everything stays on 127.0.0.1 (no real registry, no real credentials, operator
# ~/.npmrc and stores never read, safe runs only from a layout with an empty
# scratch --operator-home, no lifecycle script of any real-registry package).
set -uo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PASS=0
FAIL=0
pass() { printf 'ok - %s\n' "$1"; PASS=$((PASS + 1)); }
fail() { printf 'FAIL - %s\n' "$1" >&2; FAIL=$((FAIL + 1)); }

for bin in jq python3 sha256sum; do
  if ! command -v "${bin}" >/dev/null 2>&1; then
    [[ "${SAFE_TEST_STRICT:-}" != 1 ]] || { fail "required tool missing: ${bin}"; exit 1; }
    printf 'SKIP: missing %s\n' "${bin}"
    exit 0
  fi
done

# shellcheck source=tests/lib/node-by-npm-version.sh
source "${ROOT}/tests/lib/node-by-npm-version.sh"
# shellcheck source=tests/lib/safe-core.sh
source "${ROOT}/tests/lib/safe-core.sh"

# Discover real npm 12 (required for all three routes, since the lockfile-only
# route requires npm >= 12) and optionally npm 11 (for dedupe/prune).
NPM12_ENTRY="$(safe_test_newest_npm_of_major 12 2>/dev/null || true)"
NPM11_ENTRY="$(safe_test_newest_npm_of_major 11 2>/dev/null || true)"
if [[ -z "${NPM12_ENTRY}" ]]; then
  if [[ "${SAFE_TEST_STRICT:-}" == 1 ]]; then
    fail "no npm 12 installation found under $(safe_test_mise_node_root 2>/dev/null || printf '?') with SAFE_TEST_STRICT=1"
    exit 1
  fi
  printf 'SKIP: no npm 12 installation available\n'
  exit 0
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/safe-live-lockdiff-cfg.XXXXXX")" || exit 1
REG_PID=""
safe_test_compose_exit_trap "[[ -z \"\${REG_PID:-}\" ]] || kill \"\${REG_PID}\" 2>/dev/null; rm -rf -- \"\${WORK}\""

if ! safe_core_test_prepare "${ROOT}" "${WORK}/safe-core"; then
  [[ "${SAFE_TEST_STRICT:-}" == "1" ]] && { fail "safe-core build failed under SAFE_TEST_STRICT=1"; exit 1; }
  printf 'SKIP: safe-core unavailable\n'
  exit 0
fi

EMPTY_OP_HOME="${WORK}/empty-op-home"
mkdir -p "${EMPTY_OP_HOME}" "${WORK}/reg" "${WORK}/marks"
MARKS="${WORK}/marks/marks.log"
REQ_LOG="${WORK}/req.jsonl"
# shellcheck source=tests/lib/live-request-log.sh
source "${ROOT}/tests/lib/live-request-log.sh"
: > "${MARKS}"
: > "${REQ_LOG}"

# Made-up bearer token with characters npm would expand/parse if mishandled.
TEST_TOKEN='ticket2828_${HOME}_\${X}_${UNSET?}_#;='
TEST_AUTH_SHA="$(printf 'Bearer %s' "${TEST_TOKEN}" | sha256sum)"
TEST_AUTH_SHA="${TEST_AUTH_SHA%% *}"

# Primary server (PORT1) requires TEST_TOKEN for every route under /api/packages/org/npm.
# Secondary server (PORT2) is unauthenticated (for unset-token public project checks).
cat > "${WORK}/spec1.json" <<'JSON'
[
  {"name": "dup-a", "version": "1.0.0", "time": "2020-01-01T00:00:00.000Z", "dependencies": {"shared": "^1.0.0"}},
  {"name": "shared", "version": "1.0.0", "time": "2020-01-01T00:00:00.000Z"},
  {"name": "shared", "version": "1.1.0", "time": "2020-01-01T00:00:00.000Z"},
  {"name": "unused", "version": "1.0.0", "time": "2020-01-01T00:00:00.000Z"},
  {"name": "fixme", "version": "1.0.0", "time": "2020-01-01T00:00:00.000Z", "tarball_override": "https://registry.npmjs.org/fixme/-/fixme-1.0.0.tgz"},
  {"name": "fixme", "version": "1.0.1", "time": "2020-01-01T00:00:00.000Z", "tarball_override": "https://registry.npmjs.org/fixme/-/fixme-1.0.1.tgz"}
]
JSON
cat > "${WORK}/spec2.json" <<'JSON'
[
  {"name": "pub-pkg", "version": "1.0.0", "time": "2020-01-01T00:00:00.000Z"},
  {"name": "dup-a", "version": "1.0.0", "time": "2020-01-01T00:00:00.000Z", "dependencies": {"shared": "^1.0.0"}},
  {"name": "shared", "version": "1.0.0", "time": "2020-01-01T00:00:00.000Z"},
  {"name": "shared", "version": "1.1.0", "time": "2020-01-01T00:00:00.000Z"},
  {"name": "unused", "version": "1.0.0", "time": "2020-01-01T00:00:00.000Z"},
  {"name": "fixme", "version": "1.0.0", "time": "2020-01-01T00:00:00.000Z", "tarball_override": "https://registry.npmjs.org/fixme/-/fixme-1.0.0.tgz"},
  {"name": "fixme", "version": "1.0.1", "time": "2020-01-01T00:00:00.000Z", "tarball_override": "https://registry.npmjs.org/fixme/-/fixme-1.0.1.tgz"}
]
JSON

python3 -I "${ROOT}/tests/live/fixture_registry.py" "${WORK}/reg" "${MARKS}" \
  --auth-route /api/packages/org/npm --auth-sha256 "${TEST_AUTH_SHA}" \
  --prefix /api/packages/org/npm --log "${REQ_LOG}" --spec "${WORK}/spec1.json" \
  --second-port --second-prefix /api/packages/pub/npm --second-spec "${WORK}/spec2.json" \
  > "${WORK}/ports" 2>"${WORK}/reg.err" &
REG_PID=$!
for _ in $(seq 1 50); do
  [[ "$(wc -l < "${WORK}/ports" 2>/dev/null || echo 0)" -ge 2 ]] && break
  sleep 0.1
done
PORT1="$(sed -n '1p' "${WORK}/ports")"
PORT2="$(sed -n '2p' "${WORK}/ports")"
if [[ ! "${PORT1}" =~ ^[0-9]+$ || ! "${PORT2}" =~ ^[0-9]+$ ]]; then
  [[ "${SAFE_TEST_STRICT:-}" != 1 ]] || { fail "fixture registry did not start"; exit 1; }
  printf 'SKIP: fixture_registry.py did not start (%s)\n' "$(cat "${WORK}/reg.err" 2>/dev/null)"
  exit 0
fi

ORIGIN1="http://127.0.0.1:${PORT1}/api/packages/org/npm"
ORIGIN2="http://127.0.0.1:${PORT2}/api/packages/pub/npm"
DUP_A_SRI="$(jq -r '."dup-a@1.0.0".integrity' "${WORK}/reg/index.json")"
DUP_A_URL="$(jq -r '."dup-a@1.0.0".tarball' "${WORK}/reg/index.json")"
SHARED10_SRI="$(jq -r '."shared@1.0.0".integrity' "${WORK}/reg/index.json")"
SHARED10_URL="$(jq -r '."shared@1.0.0".tarball' "${WORK}/reg/index.json")"
UNUSED_SRI="$(jq -r '."unused@1.0.0".integrity' "${WORK}/reg/index.json")"
UNUSED_URL="$(jq -r '."unused@1.0.0".tarball' "${WORK}/reg/index.json")"
FIXME10_SRI="$(jq -r '."fixme@1.0.0".integrity' "${WORK}/reg/index.json")"
PUB_SRI="$(jq -r '."pub-pkg@1.0.0".integrity' "${WORK}/reg/index-second.json")"
PUB_URL="$(jq -r '."pub-pkg@1.0.0".tarball' "${WORK}/reg/index-second.json")"
PUB_DUP_A_SRI="$(jq -r '."dup-a@1.0.0".integrity' "${WORK}/reg/index-second.json")"
PUB_DUP_A_URL="$(jq -r '."dup-a@1.0.0".tarball' "${WORK}/reg/index-second.json")"
PUB_SHARED10_SRI="$(jq -r '."shared@1.0.0".integrity' "${WORK}/reg/index-second.json")"
PUB_SHARED10_URL="$(jq -r '."shared@1.0.0".tarball' "${WORK}/reg/index-second.json")"
PUB_UNUSED_SRI="$(jq -r '."unused@1.0.0".integrity' "${WORK}/reg/index-second.json")"
PUB_UNUSED_URL="$(jq -r '."unused@1.0.0".tarball' "${WORK}/reg/index-second.json")"

setup_case() {
  local name="$1"
  CASE="${WORK}/${name}"
  rm -rf -- "${CASE}"
  ROOTS="${CASE}/roots"
  RUN_CFG="${ROOTS}/config/run"
  RUN_DATA="${ROOTS}/data/run"
  PROJ="${CASE}/proj"
  STUB_HOME="${CASE}/home"
  NPM_CACHE="${CASE}/npm-cache"
  LOG="${CASE}/audit.log"
  mkdir -p "${RUN_CFG}" "${RUN_DATA}" "${PROJ}" "${STUB_HOME}" "${NPM_CACHE}"
  : > "${LOG}"
  # Turn the project lane OFF so dedupe/prune take the older differential path
  # and install/update --package-lock-only (with a critical finding) takes the
  # lockfile-only route.
  printf '{"install":{"project_lane":false,"cooldown_days":0}}\n' > "${RUN_CFG}/config.json"

  LAYOUT="$(safe_test_layout "${ROOT}" "${CASE}/layout" --operator-home "${EMPTY_OP_HOME}" --roots-under "${ROOTS}")" || return 1
  mv "${LAYOUT}/safe-audit" "${LAYOUT}/safe-audit.real"

  # Deterministic stand-in safe-audit:
  # - package-audit exits 0 (GO) for any artifact, or 20 (BLOCK) once the case
  #   has put a file named block-packages beside it.
  # - repo-audit reports 1 critical whenever package-lock.json holds fixme@1.0.0,
  #   else 0 criticals (with complete scanner + npm-audit coverage).
  cat > "${LAYOUT}/safe-audit" <<'STUB'
#!/usr/bin/env bash
set -u
RESULT_OUT=""
while [[ "${1:-}" == --* ]]; do
  case "$1" in
    --result-out) RESULT_OUT="$2"; shift 2 ;;
    --socket-budget|--fresh-budget|--scratch|--artifact-lockfile) shift 2 ;;
    *) shift ;;
  esac
done
cmd="${1:-}"
shift || true
while [[ $# -gt 0 ]]; do
  case "$1" in
    --result-out) RESULT_OUT="$2"; shift 2 ;;
    *) shift ;;
  esac
done
case "${cmd}" in
  package-audit)
    if [[ -e "${0%/*}/block-packages" ]]; then
      printf 'VERDICT: BLOCK\n'
      exit 20
    fi
    printf 'VERDICT: GO\n'
    exit 0
    ;;
  repo-audit)
    crit=0
    if [[ -r package-lock.json ]] && /usr/bin/grep -qF 'fixme/-/fixme-1.0.0.tgz' package-lock.json; then
      crit=1
    fi
    doc="$(/usr/bin/jq -cn --argjson c "${crit}" '{
      audit_totals: {total: $c, critical: $c, high: 0, medium: 0, low: 0, unknown: 0, by_ecosystem: {npm: $c}, unattributed: 0},
      tool_status: {"osv-scanner": {status: "ok", note: null}, syft: {status: "ok", note: null}, grype: {status: "ok", note: null}},
      ecosystem_audits: [{scanner: "npm-audit", status: "ok", total: $c, critical: $c, high: 0, medium: 0, low: 0, unknown: 0, note: null, root: "."}]
    }')"
    [[ -z "${RESULT_OUT}" ]] || printf '%s\n' "${doc}" > "${RESULT_OUT}"
    if (( crit > 0 )); then
      printf 'CRITICAL: %s\n' "${crit}"
    fi
    exit 0
    ;;
  *)
    exit 0
    ;;
esac
STUB
  chmod +x "${LAYOUT}/safe-audit"
}

write_dedupe_project() {
  local registry_url="${1:-${ORIGIN1}/}"
  local dup_a_url="${DUP_A_URL}" dup_a_sri="${DUP_A_SRI}" sh_url="${SHARED10_URL}" sh_sri="${SHARED10_SRI}"
  if [[ "${registry_url}" == "${ORIGIN2}/" ]]; then
    dup_a_url="${PUB_DUP_A_URL}"; dup_a_sri="${PUB_DUP_A_SRI}"
    sh_url="${PUB_SHARED10_URL}"; sh_sri="${PUB_SHARED10_SRI}"
  fi
  mkdir -p "${PROJ}/node_modules/dup-a/node_modules/shared" "${PROJ}/node_modules/shared"
  printf '{"name":"dedupe-app","version":"1.0.0","dependencies":{"dup-a":"1.0.0","shared":"^1.0.0"}}\n' > "${PROJ}/package.json"
  printf '{"name":"dup-a","version":"1.0.0","dependencies":{"shared":"^1.0.0"}}\n' > "${PROJ}/node_modules/dup-a/package.json"
  printf '{"name":"shared","version":"1.0.0"}\n' > "${PROJ}/node_modules/shared/package.json"
  printf '{"name":"shared","version":"1.0.0"}\n' > "${PROJ}/node_modules/dup-a/node_modules/shared/package.json"
  cat > "${PROJ}/package-lock.json" <<JSON
{
  "name": "dedupe-app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {"name": "dedupe-app", "version": "1.0.0", "dependencies": {"dup-a": "1.0.0", "shared": "^1.0.0"}},
    "node_modules/dup-a": {"version": "1.0.0", "resolved": "${dup_a_url}", "integrity": "${dup_a_sri}", "dependencies": {"shared": "^1.0.0"}},
    "node_modules/dup-a/node_modules/shared": {"version": "1.0.0", "resolved": "${sh_url}", "integrity": "${sh_sri}"},
    "node_modules/shared": {"version": "1.0.0", "resolved": "${sh_url}", "integrity": "${sh_sri}"}
  }
}
JSON
  if [[ -n "${registry_url}" ]]; then
    printf 'registry=%s\n' "${registry_url}" > "${STUB_HOME}/.npmrc"
  fi
}

write_prune_project() {
  local registry_url="${1:-${ORIGIN1}/}"
  local sh_url="${SHARED10_URL}" sh_sri="${SHARED10_SRI}" un_url="${UNUSED_URL}" un_sri="${UNUSED_SRI}"
  if [[ "${registry_url}" == "${ORIGIN2}/" ]]; then
    sh_url="${PUB_SHARED10_URL}"; sh_sri="${PUB_SHARED10_SRI}"
    un_url="${PUB_UNUSED_URL}"; un_sri="${PUB_UNUSED_SRI}"
  fi
  mkdir -p "${PROJ}/node_modules/shared" "${PROJ}/node_modules/unused"
  printf '{"name":"prune-app","version":"1.0.0","dependencies":{"shared":"1.0.0"}}\n' > "${PROJ}/package.json"
  printf '{"name":"shared","version":"1.0.0"}\n' > "${PROJ}/node_modules/shared/package.json"
  printf '{"name":"unused","version":"1.0.0"}\n' > "${PROJ}/node_modules/unused/package.json"
  cat > "${PROJ}/package-lock.json" <<JSON
{
  "name": "prune-app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {"name": "prune-app", "version": "1.0.0", "dependencies": {"shared": "1.0.0"}},
    "node_modules/shared": {"version": "1.0.0", "resolved": "${sh_url}", "integrity": "${sh_sri}"},
    "node_modules/unused": {"version": "1.0.0", "resolved": "${un_url}", "integrity": "${un_sri}", "extraneous": true}
  }
}
JSON
  if [[ -n "${registry_url}" ]]; then
    printf 'registry=%s\n' "${registry_url}" > "${STUB_HOME}/.npmrc"
  fi
}

write_lock_only_project() {
  local registry_url="${1:-${ORIGIN1}/}"
  rm -rf -- "${PROJ}/node_modules"
  printf '{"name":"lockonly-app","version":"1.0.0","dependencies":{"fixme":"1.0.1"}}\n' > "${PROJ}/package.json"
  cat > "${PROJ}/package-lock.json" <<JSON
{
  "name": "lockonly-app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {"name": "lockonly-app", "version": "1.0.0", "dependencies": {"fixme": "^1.0.0"}},
    "node_modules/fixme": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/fixme/-/fixme-1.0.0.tgz", "integrity": "${FIXME10_SRI}"}
  }
}
JSON
  if [[ -n "${registry_url}" ]]; then
    printf 'registry=%s\n' "${registry_url}" > "${STUB_HOME}/.npmrc"
  fi
}

# Run safe gate npm in ${PROJ} with optional extra env pairs (passed as K=V
# before `--` so non-identifier names like npm_config_//host/:_authToken work!).
# CI=false: npm skips its update check where it recognizes a CI service, and a
# row that expects no request must not pass for that reason (ticket 3632).
run_gate() {
  local node_bin_dir="$1"; shift
  local -a extra_env=()
  while [[ $# -gt 0 && "$1" != "--" ]]; do
    extra_env+=("$1")
    shift
  done
  [[ "${1:-}" == "--" ]] && shift
  local rc=0
  (
    cd "${PROJ}" || exit 125
    env -u CODEX_THREAD_ID -u CODEX_CI -u CLAUDECODE -u OPENCODE -u SSL_CERT_FILE \
      -u npm_config_prefix -u NPM_CONFIG_PREFIX \
      HOME="${STUB_HOME}" \
      PATH="${node_bin_dir}:/usr/local/bin:/usr/bin:/bin" \
      CI=false \
      npm_config_cache="${NPM_CACHE}" \
      ${LIVE_AGENT:+CLAUDECODE=1} \
      ${extra_env[@]+"${extra_env[@]}"} \
      "${LAYOUT}/safe" gate npm -- "$@"
  ) >"${CASE}/stdout" 2>"${CASE}/stderr" </dev/null || rc=$?
  LAST_RC="${rc}"
}

# Turn the project lane on and put ${PROJ} on the one-shot route, as the
# operator does at a terminal (a pty here, in the case's own scratch store).
pin_project() {
  printf '{"install":{"project_lane":true,"cooldown_days":0}}\n' > "${RUN_CFG}/config.json"
  printf 'y\n' > "${CASE}/pin-answer"
  (
    cd "${PROJ}" || exit 125
    env -u CODEX_THREAD_ID -u CODEX_CI -u CLAUDECODE -u OPENCODE HOME="${STUB_HOME}" PATH=/usr/bin:/bin \
      python3 -I -c 'import os, pty, sys; sys.exit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[1:])))' \
      "${LAYOUT}/safe" run one-shot-project add < "${CASE}/pin-answer"
  ) > "${CASE}/pin.out" 2>&1
  jq -e --arg p "$(cd "${PROJ}" && pwd -P)" '.projects | length == 1 and .[0].path == $p' "${RUN_CFG}/one-shot-projects.json" >/dev/null 2>&1
}

# The requests of npm's update check in the log: it asks its registry for `npm`
# (twice here: the fixture answers 404, and npm then asks for the full document).
update_checks() {
  jq -s '[.[] | select(.decoded_path | endswith("/npm"))] | length' "${REQ_LOG}" 2>/dev/null || printf 'unreadable'
}

# Watch live /proc/<pid>/cmdline and every file under ${CASE} while running safe gate npm.
run_gate_secret_watch() {
  local node_bin_dir="$1" token_name="$2"; shift 2
  local rc=0
  python3 -I - "${PROJ}" "${STUB_HOME}" "${node_bin_dir}" "${NPM_CACHE}" "${LAYOUT}/safe" "${CASE}" "${token_name}" "$@" <<'PY' || rc=$?
import os
from pathlib import Path
import subprocess
import sys
import time

proj, home, node, cache, safe, case_dir, token_name = sys.argv[1:8]
env = os.environ.copy()
for k in ("CODEX_THREAD_ID", "CODEX_CI", "CLAUDECODE", "OPENCODE", "SSL_CERT_FILE", "npm_config_prefix", "NPM_CONFIG_PREFIX"):
    env.pop(k, None)
env.update(HOME=home, PATH=f"{node}:/usr/local/bin:/usr/bin:/bin", npm_config_cache=cache)
token = os.fsencode(env[token_name])
case = Path(case_dir)
hits = set()
with (case / "stdout").open("wb") as out, (case / "stderr").open("wb") as err:
    gate = subprocess.Popen([safe, "gate", "npm", "--", *sys.argv[8:]], cwd=proj, env=env,
                            stdin=subprocess.DEVNULL, stdout=out, stderr=err)
    seen = {}
    while gate.poll() is None:
        pending = [gate.pid]
        visited = set()
        while pending:
            pid = pending.pop()
            if pid in visited:
                continue
            visited.add(pid)
            proc = Path("/proc") / str(pid)
            try:
                if token in (proc / "cmdline").read_bytes():
                    hits.add("argv")
                for task in (proc / "task").iterdir():
                    try:
                        pending.extend(map(int, (task / "children").read_text().split()))
                    except OSError:
                        pass
            except OSError:
                pass
        for parent, _, names in os.walk(case):
            if "npm-cache" in Path(parent).parts:
                continue
            for name in names:
                f = Path(parent) / name
                try:
                    st = f.lstat()
                    if not f.is_file() or f.is_symlink() or st.st_size > 16 << 20:
                        continue
                    sig = (st.st_mtime_ns, st.st_size)
                    if sig != seen.get(f):
                        seen[f] = sig
                        if token in f.read_bytes():
                            hits.add(f"file:{f.relative_to(case)}")
                except OSError:
                    pass
        time.sleep(0.01)
    rc = gate.returncode
(case / "leak-check").write_text("\n".join(sorted(hits)))
sys.exit(rc)
PY
  LAST_RC="${rc}"
}

# Filter out the one-shot lane-off notice line when checking single-line refusals.
final_err_line() {
  tail -n 1 "${CASE}/stderr" 2>/dev/null || true
}
non_notice_err_lines() {
  grep -vF '[lane: one-shot, the operator turned the project lane off in the configuration' "${CASE}/stderr" 2>/dev/null \
    | grep -vF 'installs nothing and runs no script, so it is judged on the lockfile it would write' \
    | wc -l
}

run_for_npm() {
  local ver="$1" node_dir="$2" run_lock_only="$3"
  local tag="npm-${ver}"
  local l_bin="${WORK}/bin-${ver}"
  mkdir -p "${l_bin}"
  ln -sf "${node_dir}/bin/node" "${l_bin}/node"
  ln -sf "${node_dir}/lib/node_modules/npm/bin/npm-cli.js" "${l_bin}/npm"
  printf '# target: npm %s (%s)\n' "${ver}" "${node_dir}"

  local -a routes=(dedupe prune)
  (( run_lock_only )) && routes+=(lock-only)

  # --- Input 1: JSON-escaped reference in project .npmrc ("\\u0024{PWD}" and "\\u0024{CORP_TOKEN_VAR}") ---
  local route
  for route in "${routes[@]}"; do
    setup_case "${tag}_input1_pwd_${route}" || exit 1
    case "${route}" in
      dedupe) write_dedupe_project "${ORIGIN2}/"; cmd=(dedupe) ;;
      prune) write_prune_project "${ORIGIN2}/"; cmd=(prune) ;;
      lock-only) write_lock_only_project "${ORIGIN2}/"; cmd=(install --package-lock-only) ;;
    esac
    printf '//127.0.0.1:%s/api/packages/org/npm/:_authToken="\\u0024{PWD}"\n' "${PORT1}" > "${PROJ}/.npmrc"
    reset_req_log
    CORP_TOKEN_VAR="${TEST_TOKEN}" run_gate "${l_bin}" -- "${cmd[@]}"
    if (( LAST_RC == 100 )) && [[ ! -s "${REQ_LOG}" ]] \
      && [[ "$(final_err_line)" == 'safe: BLOCKED npm '* ]] \
      && [[ "$(final_err_line)" == *':_authToken'* && "$(final_err_line)" == *'in the project configuration expands ${PWD}, which cannot be verified on this route'* ]] \
      && [[ "$(non_notice_err_lines)" -eq 1 ]] \
      && ! grep -Fq "${TEST_TOKEN}" "${CASE}/stderr"; then
      pass "${ver}: L_lockdiff_input1_json_escaped_ref (${route}, PWD)"
    else
      fail "${ver}: L_lockdiff_input1_json_escaped_ref (${route}, PWD) rc=${LAST_RC} reqs=$(wc -l < "${REQ_LOG}") err=$(cat "${CASE}/stderr")$(unexpected_reqs_detail)"
    fi

    setup_case "${tag}_input1_tok_${route}" || exit 1
    case "${route}" in
      dedupe) write_dedupe_project "${ORIGIN2}/"; cmd=(dedupe) ;;
      prune) write_prune_project "${ORIGIN2}/"; cmd=(prune) ;;
      lock-only) write_lock_only_project "${ORIGIN2}/"; cmd=(install --package-lock-only) ;;
    esac
    printf '//127.0.0.1:%s/api/packages/org/npm/:_authToken="\\u0024{CORP_TOKEN_VAR}"\n' "${PORT1}" > "${PROJ}/.npmrc"
    reset_req_log
    CORP_TOKEN_VAR="${TEST_TOKEN}" run_gate "${l_bin}" -- "${cmd[@]}"
    if (( LAST_RC == 100 )) && [[ ! -s "${REQ_LOG}" ]] \
      && [[ "$(final_err_line)" == 'safe: BLOCKED npm '* ]] \
      && [[ "$(final_err_line)" == *':_authToken'* && "$(final_err_line)" == *'in the project configuration expands ${CORP_TOKEN_VAR}, which cannot be verified on this route'* ]] \
      && ! grep -Fq "${TEST_TOKEN}" "${CASE}/stderr"; then
      pass "${ver}: L_lockdiff_input1_json_escaped_ref (${route}, CORP_TOKEN_VAR)"
    else
      fail "${ver}: L_lockdiff_input1_json_escaped_ref (${route}, CORP_TOKEN_VAR) rc=${LAST_RC} reqs=$(wc -l < "${REQ_LOG}") err=$(cat "${CASE}/stderr")$(unexpected_reqs_detail)"
    fi
  done

  # --- Input 2: Per-registry environment variable npm_config_//host/:_authToken=${PWD} ---
  for route in "${routes[@]}"; do
    setup_case "${tag}_input2_env_${route}" || exit 1
    case "${route}" in
      dedupe) write_dedupe_project "${ORIGIN2}/"; cmd=(dedupe) ;;
      prune) write_prune_project "${ORIGIN2}/"; cmd=(prune) ;;
      lock-only) write_lock_only_project "${ORIGIN2}/"; cmd=(install --package-lock-only) ;;
    esac
    reset_req_log
    run_gate "${l_bin}" "npm_config_//127.0.0.1:${PORT1}/api/packages/org/npm/:_authToken=\${PWD}" -- "${cmd[@]}"
    if (( LAST_RC == 100 )) && [[ ! -s "${REQ_LOG}" ]] \
      && [[ "$(final_err_line)" == 'safe: BLOCKED npm '* ]] \
      && [[ "$(final_err_line)" == *':_authToken'* && "$(final_err_line)" == *'in the env configuration expands ${PWD}, which cannot be verified on this route'* ]] \
      && [[ "$(non_notice_err_lines)" -eq 1 ]]; then
      pass "${ver}: L_lockdiff_input2_env_nerfdart (${route})"
    else
      fail "${ver}: L_lockdiff_input2_env_nerfdart (${route}) rc=${LAST_RC} reqs=$(wc -l < "${REQ_LOG}") err=$(cat "${CASE}/stderr")$(unexpected_reqs_detail)"
    fi
  done

  # --- Input 3: Relative certfile / keyfile (bare and per-registry) ---
  for route in "${routes[@]}"; do
    local tls_line
    for tls_line in "//127.0.0.1:${PORT1}/:certfile=./cert.pem" "keyfile=./key.pem"; do
      local tls_tag="${tls_line%%=*}"
      tls_tag="${tls_tag//[^A-Za-z0-9]/_}"
      setup_case "${tag}_input3_${tls_tag}_${route}" || exit 1
      case "${route}" in
        dedupe) write_dedupe_project "${ORIGIN2}/"; cmd=(dedupe) ;;
        prune) write_prune_project "${ORIGIN2}/"; cmd=(prune) ;;
        lock-only) write_lock_only_project "${ORIGIN2}/"; cmd=(install --package-lock-only) ;;
      esac
      printf '%s\n' "${tls_line}" > "${PROJ}/.npmrc"
      reset_req_log
      run_gate "${l_bin}" -- "${cmd[@]}"
      if (( LAST_RC == 100 )) && [[ ! -s "${REQ_LOG}" ]] \
        && [[ "$(final_err_line)" == 'safe: BLOCKED npm '* ]] \
        && [[ "$(final_err_line)" == *'relative path'* ]] \
        && [[ "$(non_notice_err_lines)" -eq 1 ]]; then
        pass "${ver}: L_lockdiff_input3_relative_tls (${route}, ${tls_line})"
      else
        fail "${ver}: L_lockdiff_input3_relative_tls (${route}, ${tls_line}) rc=${LAST_RC} reqs=$(wc -l < "${REQ_LOG}") err=$(cat "${CASE}/stderr")$(unexpected_reqs_detail)"
      fi
    done
  done

  # --- D2: Visible key in project .npmrc expanding a variable into a registry URL ---
  setup_case "${tag}_d2_visible_registry" || exit 1
  write_dedupe_project ""
  printf 'registry=http://127.0.0.1:%s/api/packages/org/npm/${CORP_TOKEN_VAR}/\n' "${PORT1}" > "${PROJ}/.npmrc"
  reset_req_log
  CORP_TOKEN_VAR="${TEST_TOKEN}" run_gate "${l_bin}" -- dedupe
  if (( LAST_RC == 100 )) && [[ ! -s "${REQ_LOG}" ]] \
    && [[ "$(final_err_line)" == 'safe: BLOCKED npm dedupe — '* ]] \
    && [[ "$(final_err_line)" == *'registry'* && "$(final_err_line)" == *'in the project configuration expands ${CORP_TOKEN_VAR}, which cannot be verified on this route'* ]] \
    && ! grep -Fq "${TEST_TOKEN}" "${CASE}/stderr"; then
    pass "${ver}: L_lockdiff_d2_visible_project_registry_expansion"
  else
    fail "${ver}: L_lockdiff_d2_visible_project_registry_expansion rc=${LAST_RC} reqs=$(wc -l < "${REQ_LOG}") err=$(cat "${CASE}/stderr")$(unexpected_reqs_detail)"
  fi

  # --- Ticket 3632: npm's check for its own update, beside the configuration probes, asks the registry of the configuration it has
  # loaded: the value of a variable in a project's registry URL left in that request before the refusal. No request at all, on every
  # route, and also when the command, the environment and the project's file each ask for the check.
  # The control asks the same npm the probes' question in the same directory without safe. npm 12 sends the check every time and it
  # must carry the value, or the rows would show nothing; npm 11 ends `config list` before its check has left (0 of 6 runs, 11.21.3),
  # so on 11 the rows hold the outcome and the control says that it could not show the leak.
  local leak_value="leak-value-3632" leak_mode
  for route in "${routes[@]}"; do
    for leak_mode in plain check-asked-for; do
      setup_case "${tag}_update_check_${route}_${leak_mode}" || exit 1
      case "${route}" in
        dedupe) write_dedupe_project ""; cmd=(dedupe) ;;
        prune) write_prune_project ""; cmd=(prune) ;;
        lock-only) write_lock_only_project ""; cmd=(install --package-lock-only) ;;
      esac
      printf 'registry=http://127.0.0.1:%s/api/packages/pub/npm/${LEAK_VALUE_VAR}/\n' "${PORT2}" > "${PROJ}/.npmrc"
      local -a leak_env=("LEAK_VALUE_VAR=${leak_value}")
      if [[ "${leak_mode}" == check-asked-for ]]; then
        printf 'update-notifier=true\n' >> "${PROJ}/.npmrc"
        leak_env+=(npm_config_update_notifier=true)
        cmd+=(--update-notifier)
      fi
      if [[ "${leak_mode}" == plain ]]; then
        reset_req_log
        ( cd "${PROJ}" && env HOME="${STUB_HOME}" PATH="${l_bin}:/usr/bin:/bin" CI=false LEAK_VALUE_VAR="${leak_value}" \
            npm_config_cache="${CASE}/control/_cache" "${l_bin}/npm" config list --json ) >/dev/null 2>&1
        if ! jq -se --arg v "${leak_value}" 'any(.[]; .decoded_path | endswith("/" + $v + "/npm"))' "${REQ_LOG}" >/dev/null 2>&1; then
          if (( ${ver%%.*} >= 12 )); then
            fail "${ver}: L_lockdiff_update_check (${route}) control: npm config list sent no update check: $(format_req_log)"
            continue
          fi
          printf '# %s: this npm ends config list before its update check leaves (%s); the rows below cannot tell a leak\n' "${ver}" "${route}"
        fi
      fi
      reset_req_log
      run_gate "${l_bin}" "${leak_env[@]}" -- "${cmd[@]}"
      if (( LAST_RC == 100 )) && [[ ! -s "${REQ_LOG}" ]] \
        && [[ "$(final_err_line)" == *'npm setting registry in the project configuration expands ${LEAK_VALUE_VAR}, which cannot be verified on this route'* ]] \
        && ! grep -Fq "${leak_value}" "${CASE}/stderr"; then
        pass "${ver}: L_lockdiff_update_check_sends_nothing_before_the_refusal (${route}, ${leak_mode})"
      else
        fail "${ver}: L_lockdiff_update_check_sends_nothing_before_the_refusal (${route}, ${leak_mode}) rc=${LAST_RC} reqs=$(wc -l < "${REQ_LOG}") err=$(cat "${CASE}/stderr")$(unexpected_reqs_detail)"
      fi
    done
  done

  # --- Ticket 3632, review 1, F1: a command that asks for the check itself (`--update-notifier=true`) wins over a setting given
  # before it, so safe's comes after. On a project the operator put on the one-shot route, `npm prefix` and `npm root` are asked with
  # the command's arguments before any configuration is audited: the refusal of the registry comes after them, and nothing was sent.
  # The control is that question without safe, in the same directory (npm 11 may end it before its check has left, as above).
  local pin_args
  for pin_args in "--update-notifier=true" "--update-notifier true" "--update-notifier=true --fetch-retries" "--update-notifier=true -- --extra" "--browser -- --update-notifier=true"; do
    setup_case "${tag}_update_check_pin" || exit 1
    write_dedupe_project ""
    if ! pin_project; then
      fail "${ver}: L_pin_question_update_check: the project was not pinned: $(cat "${CASE}/pin.out")"
      break
    fi
    printf 'registry=http://127.0.0.1:%s/api/packages/pub/npm/${LEAK_VALUE_VAR}/\n' "${PORT2}" > "${PROJ}/.npmrc"
    local -a pin_words
    read -r -a pin_words <<<"${pin_args}"
    reset_req_log
    ( cd "${PROJ}" && env HOME="${STUB_HOME}" PATH="${l_bin}:/usr/bin:/bin" CI=false LEAK_VALUE_VAR="${leak_value}" \
        npm_config_cache="${CASE}/control/_cache" "${l_bin}/npm" prefix "${pin_words[@]}" ) >/dev/null 2>&1
    if ! jq -se --arg v "${leak_value}" 'any(.[]; .decoded_path | endswith("/" + $v + "/npm"))' "${REQ_LOG}" >/dev/null 2>&1; then
      if (( ${ver%%.*} >= 12 )); then
        fail "${ver}: L_pin_question_update_check (${pin_args}) control: npm prefix sent no update check: $(format_req_log)"
        continue
      fi
      printf '# %s: this npm ends prefix before its update check leaves (%s); the row below cannot tell a leak\n' "${ver}" "${pin_args}"
    fi
    reset_req_log
    run_gate "${l_bin}" "LEAK_VALUE_VAR=${leak_value}" -- dedupe "${pin_words[@]}"
    if (( LAST_RC == 100 )) && [[ ! -s "${REQ_LOG}" ]] \
      && grep -qF '[lane: one-shot, the operator put this project on the one-shot route' "${CASE}/stderr" \
      && [[ "$(final_err_line)" == 'safe: BLOCKED npm dedupe'* ]] \
      && ! grep -Fq "${leak_value}" "${CASE}/stderr"; then
      pass "${ver}: L_pin_question_update_check_sends_nothing_before_the_refusal (${pin_args})"
    else
      fail "${ver}: L_pin_question_update_check_sends_nothing_before_the_refusal (${pin_args}) rc=${LAST_RC} err=$(cat "${CASE}/stderr")$(unexpected_reqs_detail)"
    fi
  done

  # The projections too, when they succeed. dedupe: the artifact it introduces is refused AFTER the projection resolved it (the
  # request for shared), so everything in the log is safe's own. The same command let through then sends the check, beside the
  # operator's command: that is what shows the check was on, and that the command kept its argument.
  # With `--json --update-notifier=true --fetch-retries`, a setting put at the end would be the value of --fetch-retries, and the
  # command's own --json keeps safe's configuration questions readable: nothing refuses it before the projection.
  local projection_mode projection_args="--update-notifier=true"
  for projection_mode in refused-after let-through refused-after-dangling; do
    [[ "${projection_mode}" != refused-after-dangling ]] || projection_args="--json --update-notifier=true --fetch-retries"
    local -a projection_words
    read -r -a projection_words <<<"${projection_args}"
    setup_case "${tag}_update_check_projection_${projection_mode}" || exit 1
    write_dedupe_project "${ORIGIN2}/"
    [[ "${projection_mode}" == let-through ]] || : > "${LAYOUT}/block-packages"
    reset_req_log
    run_gate "${l_bin}" -- dedupe "${projection_words[@]}"
    if [[ "${projection_mode}" == refused-after* ]]; then
      if (( LAST_RC == 104 )) && [[ "$(update_checks)" == 0 ]] \
        && jq -se 'any(.[]; .status == 200 and (.decoded_path | endswith("/shared")))' "${REQ_LOG}" >/dev/null 2>&1; then
        pass "${ver}: L_lockdiff_projection_sends_no_update_check (dedupe ${projection_args})"
      else
        fail "${ver}: L_lockdiff_projection_sends_no_update_check (dedupe ${projection_args}) rc=${LAST_RC} checks=$(update_checks) reqs=$(format_req_log) err=$(cat "${CASE}/stderr")"
      fi
    elif (( LAST_RC == 0 )) && [[ "$(update_checks)" =~ ^[1-9][0-9]*$ ]]; then
      pass "${ver}: L_lockdiff_the_operators_command_keeps_its_update_check (dedupe ${projection_args})"
    else
      fail "${ver}: L_lockdiff_the_operators_command_keeps_its_update_check (dedupe ${projection_args}) rc=${LAST_RC} checks=$(update_checks) reqs=$(format_req_log) err=$(cat "${CASE}/stderr")"
    fi
  done
  # The lockfile-only route publishes what its projection resolved and runs no other npm: no check at all.
  if (( run_lock_only )); then
    setup_case "${tag}_update_check_projection_lock_only" || exit 1
    write_lock_only_project "${ORIGIN2}/"
    reset_req_log
    run_gate "${l_bin}" -- install --package-lock-only --update-notifier=true
    if (( LAST_RC == 0 )) && [[ "$(update_checks)" == 0 ]] \
      && jq -se 'any(.[]; .status == 200 and (.decoded_path | endswith("/fixme")))' "${REQ_LOG}" >/dev/null 2>&1 \
      && jq -e '.packages["node_modules/fixme"].version == "1.0.1"' "${PROJ}/package-lock.json" >/dev/null 2>&1; then
      pass "${ver}: L_lockdiff_projection_sends_no_update_check (lock-only --update-notifier=true)"
    else
      fail "${ver}: L_lockdiff_projection_sends_no_update_check (lock-only --update-notifier=true) rc=${LAST_RC} checks=$(update_checks) reqs=$(format_req_log) err=$(cat "${CASE}/stderr")"
    fi
  fi

  # --- Positive case (R4 & R8): user ~/.npmrc takes token from env, both runs send exact Bearer header ---
  setup_case "${tag}_pos_dedupe" || exit 1
  write_dedupe_project "${ORIGIN1}/"
  printf '//127.0.0.1:%s/api/packages/org/npm/:_authToken=${CORP_TOKEN_VAR}\n' "${PORT1}" >> "${STUB_HOME}/.npmrc"
  reset_req_log
  CORP_TOKEN_VAR="${TEST_TOKEN}" run_gate_secret_watch "${l_bin}" CORP_TOKEN_VAR dedupe
  # Projection fetches packument (/shared); real dedupe fetches tarball (/packages/shared-1.1.0.tgz)
  if (( LAST_RC == 0 )) && [[ -f "${CASE}/leak-check" && ! -s "${CASE}/leak-check" ]] \
    && jq -se 'any(.[]; .status == 200 and .auth_present == true and (.decoded_path | endswith("/shared"))) and
               any(.[]; .status == 200 and .auth_present == true and (.decoded_path | endswith("/shared-1.1.0.tgz"))) and
               all(.[]; .status != 401)' "${REQ_LOG}" >/dev/null 2>&1 \
    && jq -e '.version == "1.1.0"' "${PROJ}/node_modules/shared/package.json" >/dev/null 2>&1 \
    && ! grep -ralF -f <(printf '%s\n' "${TEST_TOKEN}") "${CASE}" "${REQ_LOG}" >/dev/null 2>&1; then
    pass "${ver}: L_lockdiff_positive_user_envvar (dedupe, both projection and real run receive exact token)"
  else
    fail "${ver}: L_lockdiff_positive_user_envvar (dedupe) rc=${LAST_RC} leak=$(cat "${CASE}/leak-check" 2>/dev/null) reqs=$(cat "${REQ_LOG}") err=$(cat "${CASE}/stderr")"
  fi

  setup_case "${tag}_pos_prune" || exit 1
  write_prune_project "${ORIGIN1}/"
  printf '//127.0.0.1:%s/api/packages/org/npm/:_authToken=${CORP_TOKEN_VAR}\n' "${PORT1}" >> "${STUB_HOME}/.npmrc"
  reset_req_log
  CORP_TOKEN_VAR="${TEST_TOKEN}" run_gate_secret_watch "${l_bin}" CORP_TOKEN_VAR prune
  if (( LAST_RC == 0 )) && [[ ! -e "${PROJ}/node_modules/unused" ]] \
    && [[ -f "${CASE}/leak-check" && ! -s "${CASE}/leak-check" ]] \
    && ! grep -ralF -f <(printf '%s\n' "${TEST_TOKEN}") "${CASE}" "${REQ_LOG}" >/dev/null 2>&1; then
    pass "${ver}: L_lockdiff_positive_user_envvar (prune)"
  else
    fail "${ver}: L_lockdiff_positive_user_envvar (prune) rc=${LAST_RC} leak=$(cat "${CASE}/leak-check" 2>/dev/null) err=$(cat "${CASE}/stderr")"
  fi

  if (( run_lock_only )); then
    setup_case "${tag}_pos_lock_only" || exit 1
    write_lock_only_project "${ORIGIN1}/"
    printf '//127.0.0.1:%s/api/packages/org/npm/:_authToken=${CORP_TOKEN_VAR}\n' "${PORT1}" >> "${STUB_HOME}/.npmrc"
    reset_req_log
    CORP_TOKEN_VAR="${TEST_TOKEN}" run_gate_secret_watch "${l_bin}" CORP_TOKEN_VAR install --package-lock-only
    if (( LAST_RC == 0 )) && [[ -f "${CASE}/leak-check" && ! -s "${CASE}/leak-check" ]] \
      && jq -se 'any(.[]; .status == 200 and .auth_present == true and (.decoded_path | endswith("/fixme"))) and
                 all(.[]; .status != 401)' "${REQ_LOG}" >/dev/null 2>&1 \
      && jq -e '.packages["node_modules/fixme"].version == "1.0.1"' "${PROJ}/package-lock.json" >/dev/null 2>&1 \
      && [[ ! -e "${PROJ}/node_modules" ]] \
      && ! grep -ralF -f <(printf '%s\n' "${TEST_TOKEN}") "${CASE}" "${REQ_LOG}" >/dev/null 2>&1; then
      pass "${ver}: L_lockdiff_positive_user_envvar (lock-only, projection receives exact token and publishes lockfile)"
    else
      fail "${ver}: L_lockdiff_positive_user_envvar (lock-only) rc=${LAST_RC} leak=$(cat "${CASE}/leak-check" 2>/dev/null) reqs=$(cat "${REQ_LOG}") err=$(cat "${CASE}/stderr")"
    fi
  fi

  # --- Positive unset variable + D1 Option A (${HOME} in default user npmrc) ---
  setup_case "${tag}_pos_unset_and_home" || exit 1
  mkdir -p "${PROJ}/node_modules/pub-pkg" "${STUB_HOME}/ca"
  printf '{"name":"pub-app","version":"1.0.0","dependencies":{"pub-pkg":"1.0.0"}}\n' > "${PROJ}/package.json"
  printf '{"name":"pub-pkg","version":"1.0.0"}\n' > "${PROJ}/node_modules/pub-pkg/package.json"
  cat > "${PROJ}/package-lock.json" <<JSON
{
  "name": "pub-app", "version": "1.0.0", "lockfileVersion": 3, "requires": true,
  "packages": {
    "": {"name": "pub-app", "version": "1.0.0", "dependencies": {"pub-pkg": "1.0.0"}},
    "node_modules/pub-pkg": {"version": "1.0.0", "resolved": "${PUB_URL}", "integrity": "${PUB_SRI}"}
  }
}
JSON
  cat > "${STUB_HOME}/.npmrc" <<NPMRC
registry=${ORIGIN2}/
//127.0.0.1:${PORT1}/api/packages/org/npm/:_authToken=\${UNSET_CORP_TOKEN}
//127.0.0.1:${PORT1}/:certfile=\${HOME}/ca/client.pem
NPMRC
  ( unset UNSET_CORP_TOKEN; run_gate "${l_bin}" -- dedupe; exit "${LAST_RC}" )
  if (( $? == 0 )); then
    pass "${ver}: L_lockdiff_positive_unset_and_home_option_a"
  else
    fail "${ver}: L_lockdiff_positive_unset_and_home_option_a err=$(cat "${CASE}/stderr")"
  fi

  # --- Escaped literal in hidden project key passes (R2: observation, never regex) ---
  setup_case "${tag}_escaped_literal" || exit 1
  write_prune_project "${ORIGIN2}/"
  printf '//127.0.0.1:%s/api/packages/org/npm/:_authToken=\\${PWD}\n' "${PORT1}" > "${PROJ}/.npmrc"
  run_gate "${l_bin}" -- prune
  if (( LAST_RC == 0 )); then
    pass "${ver}: L_lockdiff_escaped_literal_passes"
  else
    fail "${ver}: L_lockdiff_escaped_literal_passes rc=${LAST_RC} err=$(cat "${CASE}/stderr")"
  fi

  # --- User .npmrc PWD & SAFE_GATE_LOCKDIFF_PROJECTION refuse via parity ---
  setup_case "${tag}_user_pwd" || exit 1
  write_dedupe_project "${ORIGIN2}/"
  printf '//127.0.0.1:%s/api/packages/org/npm/:_authToken=${PWD}\n' "${PORT1}" >> "${STUB_HOME}/.npmrc"
  run_gate "${l_bin}" -- dedupe
  if (( LAST_RC == 100 )) && [[ "$(final_err_line)" == *':_authToken'* ]] \
    && [[ "$(final_err_line)" == *'depends on PWD'* ]]; then
    pass "${ver}: L_lockdiff_user_pwd_refuses"
  else
    fail "${ver}: L_lockdiff_user_pwd_refuses rc=${LAST_RC} err=$(cat "${CASE}/stderr")"
  fi

  # --- C3: Unreadable project .npmrc (directory -> EISDIR) refuses naming the layer ---
  setup_case "${tag}_unreadable_npmrc" || exit 1
  write_dedupe_project "${ORIGIN2}/"
  rm -rf "${PROJ}/.npmrc"
  mkdir "${PROJ}/.npmrc"
  reset_req_log
  run_gate "${l_bin}" -- dedupe
  rmdir "${PROJ}/.npmrc"
  if (( LAST_RC == 100 )) && [[ ! -s "${REQ_LOG}" ]] \
    && [[ "$(final_err_line)" == "safe: BLOCKED npm dedupe — npm's project configuration file could not be read (audit-infrastructure breakage, not a package finding);"* ]] \
    && [[ "$(non_notice_err_lines)" -eq 1 ]]; then
    pass "${ver}: L_lockdiff_unreadable_npmrc_refuses"
  else
    fail "${ver}: L_lockdiff_unreadable_npmrc_refuses rc=${LAST_RC} reqs=$(wc -l < "${REQ_LOG}") err=$(cat "${CASE}/stderr")$(unexpected_reqs_detail)"
  fi

  # --- C4: Plain (non-JSON-escaped) hidden project refs (${NAME} and ${NAME?}) ---
  local plain_spec
  for plain_spec in '${PWD}' '${PWD?}' '${CORP_TOKEN_VAR}' '${CORP_TOKEN_VAR?}'; do
    local ptag="${plain_spec//[^A-Za-z0-9]/_}"
    local expected_var="${plain_spec#\$\{}"
    expected_var="${expected_var%\}}"
    expected_var="${expected_var%\?}"
    setup_case "${tag}_c4_plain_${ptag}" || exit 1
    write_dedupe_project "${ORIGIN2}/"
    printf '//127.0.0.1:%s/api/packages/org/npm/:_authToken=%s\n' "${PORT1}" "${plain_spec}" > "${PROJ}/.npmrc"
    reset_req_log
    CORP_TOKEN_VAR="${TEST_TOKEN}" run_gate "${l_bin}" -- dedupe
    if (( LAST_RC == 100 )) && [[ ! -s "${REQ_LOG}" ]] \
      && [[ "$(final_err_line)" == 'safe: BLOCKED npm dedupe — '* ]] \
      && [[ "$(final_err_line)" == *":_authToken in the project configuration expands \${${expected_var}}, which cannot be verified on this route"* ]] \
      && [[ "$(non_notice_err_lines)" -eq 1 ]] \
      && ! grep -Fq "${TEST_TOKEN}" "${CASE}/stderr"; then
      pass "${ver}: L_lockdiff_c4_plain_project_hidden_ref (${plain_spec})"
    else
      fail "${ver}: L_lockdiff_c4_plain_project_hidden_ref (${plain_spec}) rc=${LAST_RC} reqs=$(wc -l < "${REQ_LOG}") err=$(cat "${CASE}/stderr")$(unexpected_reqs_detail)"
    fi
  done

  # --- C4: Command-line hidden reference (--//host/:_authToken=${PWD}, cli layer) ---
  setup_case "${tag}_c4_cli_hidden" || exit 1
  write_dedupe_project "${ORIGIN2}/"
  reset_req_log
  run_gate "${l_bin}" -- dedupe "--//127.0.0.1:${PORT1}/api/packages/org/npm/:_authToken=\${PWD}"
  if (( LAST_RC == 100 )) && [[ ! -s "${REQ_LOG}" ]] \
    && [[ "$(final_err_line)" == 'safe: BLOCKED npm dedupe — '* ]] \
    && [[ "$(final_err_line)" == *':_authToken in the cli configuration expands ${PWD}, which cannot be verified on this route'* ]] \
    && [[ "$(non_notice_err_lines)" -eq 1 ]]; then
    pass "${ver}: L_lockdiff_c4_cli_hidden_ref"
  else
    fail "${ver}: L_lockdiff_c4_cli_hidden_ref rc=${LAST_RC} reqs=$(wc -l < "${REQ_LOG}") err=$(cat "${CASE}/stderr")$(unexpected_reqs_detail)"
  fi

  # --- C4: Identifier environment hidden credential (npm_config__authToken=${PWD}) ---
  setup_case "${tag}_c4_env_ident_hidden" || exit 1
  write_dedupe_project "${ORIGIN2}/"
  reset_req_log
  run_gate "${l_bin}" 'npm_config__authToken=${PWD}' -- dedupe
  if (( LAST_RC == 100 )) && [[ ! -s "${REQ_LOG}" ]] \
    && [[ "$(final_err_line)" == 'safe: BLOCKED npm dedupe — '* ]] \
    && [[ "$(final_err_line)" == *'_authtoken in the env configuration expands ${PWD}, which cannot be verified on this route'* ]] \
    && [[ "$(non_notice_err_lines)" -eq 1 ]]; then
    pass "${ver}: L_lockdiff_c4_env_ident_hidden_ref"
  else
    fail "${ver}: L_lockdiff_c4_env_ident_hidden_ref rc=${LAST_RC} reqs=$(wc -l < "${REQ_LOG}") err=$(cat "${CASE}/stderr")$(unexpected_reqs_detail)"
  fi

  # --- C4: Visible env key expanding ${PWD} (npm_config_globalconfig=/abs/${PWD}/npmrc) ---
  # Passed at a66ba81 (old guard only scanned hidden keys); now refused by
  # untrusted_expansion (D2) with zero registry requests.
  setup_case "${tag}_c4_env_visible_globalconfig" || exit 1
  write_dedupe_project "${ORIGIN2}/"
  reset_req_log
  run_gate "${l_bin}" 'npm_config_globalconfig=/abs/${PWD}/npmrc' -- dedupe
  if (( LAST_RC == 100 )) && [[ ! -s "${REQ_LOG}" ]] \
    && [[ "$(final_err_line)" == 'safe: BLOCKED npm dedupe — '* ]] \
    && [[ "$(final_err_line)" == *'npm setting globalconfig in the env configuration expands ${PWD}, which cannot be verified on this route'* ]] \
    && [[ "$(non_notice_err_lines)" -eq 1 ]]; then
    pass "${ver}: L_lockdiff_c4_env_visible_globalconfig_ref"
  else
    fail "${ver}: L_lockdiff_c4_env_visible_globalconfig_ref rc=${LAST_RC} reqs=$(wc -l < "${REQ_LOG}") err=$(cat "${CASE}/stderr")$(unexpected_reqs_detail)"
  fi

  # --- C4: Visible project key expanding ${PWD} (os=${PWD}) ---
  # Refused by parity at a66ba81; now refused earlier by untrusted_expansion (D2).
  setup_case "${tag}_c4_project_visible_os" || exit 1
  write_dedupe_project "${ORIGIN2}/"
  printf 'os=${PWD}\n' > "${PROJ}/.npmrc"
  reset_req_log
  run_gate "${l_bin}" -- dedupe
  if (( LAST_RC == 100 )) && [[ ! -s "${REQ_LOG}" ]] \
    && [[ "$(final_err_line)" == 'safe: BLOCKED npm dedupe — '* ]] \
    && [[ "$(final_err_line)" == *'npm setting os in the project configuration expands ${PWD}, which cannot be verified on this route'* ]] \
    && [[ "$(non_notice_err_lines)" -eq 1 ]]; then
    pass "${ver}: L_lockdiff_c4_project_visible_os_ref"
  else
    fail "${ver}: L_lockdiff_c4_project_visible_os_ref rc=${LAST_RC} reqs=$(wc -l < "${REQ_LOG}") err=$(cat "${CASE}/stderr")$(unexpected_reqs_detail)"
  fi

  # --- C4: Escaped reference in visible project key (os=\${PWD}) passes ---
  setup_case "${tag}_c4_escaped_visible" || exit 1
  write_prune_project "${ORIGIN2}/"
  printf 'os=\\${PWD}\n' > "${PROJ}/.npmrc"
  run_gate "${l_bin}" -- prune
  if (( LAST_RC == 0 )); then
    pass "${ver}: L_lockdiff_c4_escaped_visible_passes"
  else
    fail "${ver}: L_lockdiff_c4_escaped_visible_passes rc=${LAST_RC} err=$(cat "${CASE}/stderr")"
  fi

  # --- F2: Date-typed `before` reference in project .npmrc (dedupe/prune/lock-only) and env (dedupe) ---
  local f2_date="2026-01-01"
  for route in "${routes[@]}"; do
    setup_case "${tag}_f2_before_proj_${route}" || exit 1
    case "${route}" in
      dedupe) write_dedupe_project "${ORIGIN2}/"; cmd=(dedupe) ;;
      prune) write_prune_project "${ORIGIN2}/"; cmd=(prune) ;;
      lock-only) write_lock_only_project "${ORIGIN2}/"; cmd=(install --package-lock-only) ;;
    esac
    printf 'before=${REVIEW_DATE_VAR}\n' > "${PROJ}/.npmrc"
    reset_req_log
    REVIEW_DATE_VAR="${f2_date}" run_gate "${l_bin}" -- "${cmd[@]}"
    if (( LAST_RC == 100 )) && [[ ! -s "${REQ_LOG}" ]] \
      && [[ "$(final_err_line)" == 'safe: BLOCKED npm '* ]] \
      && [[ "$(final_err_line)" == *'npm setting before in the project configuration expands ${REVIEW_DATE_VAR}, which cannot be verified on this route'* ]] \
      && [[ "$(non_notice_err_lines)" -eq 1 ]] \
      && ! grep -Fq "${f2_date}" "${CASE}/stderr"; then
      pass "${ver}: L_lockdiff_f2_before_project_ref (${route})"
    else
      fail "${ver}: L_lockdiff_f2_before_project_ref (${route}) rc=${LAST_RC} reqs=$(wc -l < "${REQ_LOG}") err=$(cat "${CASE}/stderr")$(unexpected_reqs_detail)"
    fi
  done

  setup_case "${tag}_f2_before_env_dedupe" || exit 1
  write_dedupe_project "${ORIGIN2}/"
  reset_req_log
  REVIEW_DATE_VAR="${f2_date}" run_gate "${l_bin}" 'npm_config_before=${REVIEW_DATE_VAR}' -- dedupe
  if (( LAST_RC == 100 )) && [[ ! -s "${REQ_LOG}" ]] \
    && [[ "$(final_err_line)" == 'safe: BLOCKED npm dedupe — '* ]] \
    && [[ "$(final_err_line)" == *'npm setting before in the env configuration expands ${REVIEW_DATE_VAR}, which cannot be verified on this route'* ]] \
    && [[ "$(non_notice_err_lines)" -eq 1 ]] \
    && ! grep -Fq "${f2_date}" "${CASE}/stderr"; then
    pass "${ver}: L_lockdiff_f2_before_env_ref (dedupe)"
  else
    fail "${ver}: L_lockdiff_f2_before_env_ref (dedupe) rc=${LAST_RC} reqs=$(wc -l < "${REQ_LOG}") err=$(cat "${CASE}/stderr")$(unexpected_reqs_detail)"
  fi

  # Positive F2 row: literal `before` in project .npmrc still passes on npm dedupe.
  setup_case "${tag}_f2_before_literal" || exit 1
  write_dedupe_project "${ORIGIN2}/"
  printf 'before=%s\n' "${f2_date}" > "${PROJ}/.npmrc"
  run_gate "${l_bin}" -- dedupe
  if (( LAST_RC == 0 )); then
    pass "${ver}: L_lockdiff_f2_before_literal_passes (dedupe)"
  else
    fail "${ver}: L_lockdiff_f2_before_literal_passes (dedupe) rc=${LAST_RC} err=$(cat "${CASE}/stderr")"
  fi

  setup_case "${tag}_user_proj_marker" || exit 1
  write_dedupe_project "${ORIGIN2}/"
  printf '//127.0.0.1:%s/api/packages/org/npm/:_authToken=${SAFE_GATE_LOCKDIFF_PROJECTION}\n' "${PORT1}" >> "${STUB_HOME}/.npmrc"
  run_gate "${l_bin}" -- dedupe
  if (( LAST_RC == 100 )) && [[ "$(final_err_line)" == *':_authToken'* ]] \
    && [[ "$(final_err_line)" == *'differs between the project and the projection'* ]]; then
    pass "${ver}: L_lockdiff_user_projection_marker_refuses"
  else
    fail "${ver}: L_lockdiff_user_projection_marker_refuses rc=${LAST_RC} err=$(cat "${CASE}/stderr")"
  fi

  # --- D4: a script-policy variable the gate scrubs, referenced from the default user .npmrc ---
  # Since ticket 2882 the projection is launched as the delegate is: the variable is scrubbed for the projection as for the real
  # command, so the two loads agree and the reference passes as any other reference of the operator's own npmrc does. (Before, the
  # projection kept the variable and the audit refused the difference.)
  setup_case "${tag}_d4_scrubbed_var" || exit 1
  write_dedupe_project "${ORIGIN2}/"
  printf '//127.0.0.1:%s/api/packages/org/npm/:_authToken=${NPM_CONFIG_ALLOW_SCRIPTS}\n' "${PORT1}" >> "${STUB_HOME}/.npmrc"
  run_gate "${l_bin}" "NPM_CONFIG_ALLOW_SCRIPTS=madeup-scrub-val" -- dedupe
  if (( LAST_RC == 0 )) && ! grep -Fq 'differs between the project and the projection' "${CASE}/stderr" \
    && ! grep -Fq 'madeup-scrub-val' "${CASE}/stderr"; then
    pass "${ver}: L_lockdiff_d4_scrubbed_script_env_agrees_in_both_runs"
  else
    fail "${ver}: L_lockdiff_d4_scrubbed_script_env_agrees_in_both_runs rc=${LAST_RC} err=$(cat "${CASE}/stderr")"
  fi

  # The same reference on the registry that wants the token, the scrubbed variable holding the VALID token: what the audit's model
  # says of the projection must be what the projection gets. The audit lets the command through (a request arrives), and no request
  # is authenticated: neither run received the variable. A projection launched with the caller's own environment would fetch the
  # packument with the valid token (a 200) while the real command would not: the divergence the audit exists to refuse.
  setup_case "${tag}_d4_scrubbed_token" || exit 1
  write_dedupe_project "${ORIGIN1}/"
  printf '//127.0.0.1:%s/api/packages/org/npm/:_authToken=${NPM_CONFIG_IGNORE_SCRIPTS}\n' "${PORT1}" >> "${STUB_HOME}/.npmrc"
  reset_req_log
  run_gate "${l_bin}" "NPM_CONFIG_IGNORE_SCRIPTS=${TEST_TOKEN}" -- dedupe
  if (( LAST_RC == 100 )) && [[ "$(final_err_line)" == *'lock-diff projection failed'* ]] \
    && jq -se 'length > 0 and all(.[]; .status != 200)' "${REQ_LOG}" >/dev/null 2>&1 \
    && ! grep -ralF -f <(printf '%s\n' "${TEST_TOKEN}") "${CASE}" "${REQ_LOG}" >/dev/null 2>&1; then
    pass "${ver}: L_lockdiff_d4_scrubbed_token_reaches_neither_run"
  else
    fail "${ver}: L_lockdiff_d4_scrubbed_token_reaches_neither_run rc=${LAST_RC} reqs=$(cat "${REQ_LOG}") err=$(cat "${CASE}/stderr")"
  fi

  # --- Alternate config / project globalconfig redirect refuses ---
  setup_case "${tag}_alt_config" || exit 1
  write_dedupe_project "${ORIGIN2}/"
  printf 'registry=%s/\n//127.0.0.1:%s/api/packages/org/npm/:_authToken=${CORP_TOKEN_VAR}\n' "${ORIGIN2}" "${PORT1}" > "${CASE}/alt.npmrc"
  CORP_TOKEN_VAR="${TEST_TOKEN}" run_gate "${l_bin}" -- dedupe "--userconfig=${CASE}/alt.npmrc"
  if (( LAST_RC == 100 )) && [[ "$(final_err_line)" == *'alternate configuration file'* ]] \
    && ! grep -Fq "${TEST_TOKEN}" "${CASE}/stderr"; then
    pass "${ver}: L_lockdiff_alternate_userconfig_refuses"
  else
    fail "${ver}: L_lockdiff_alternate_userconfig_refuses rc=${LAST_RC} err=$(cat "${CASE}/stderr")"
  fi

  setup_case "${tag}_proj_global_redirect" || exit 1
  write_dedupe_project "${ORIGIN2}/"
  printf '//127.0.0.1:%s/api/packages/org/npm/:_authToken=${CORP_TOKEN_VAR}\n' "${PORT1}" > "${PROJ}/evil-global.npmrc"
  printf 'globalconfig=%s/evil-global.npmrc\n' "${PROJ}" > "${PROJ}/.npmrc"
  CORP_TOKEN_VAR="${TEST_TOKEN}" run_gate "${l_bin}" -- dedupe
  if (( LAST_RC == 100 )) && [[ "$(final_err_line)" == *'alternate configuration file'* ]] \
    && ! grep -Fq "${TEST_TOKEN}" "${CASE}/stderr"; then
    pass "${ver}: L_lockdiff_project_globalconfig_redirect_refuses"
  else
    fail "${ver}: L_lockdiff_project_globalconfig_redirect_refuses rc=${LAST_RC} err=$(cat "${CASE}/stderr")"
  fi

  # --- R6: Secret in key path and key userinfo redacted via safeLabel ---
  setup_case "${tag}_key_label_redact" || exit 1
  write_dedupe_project "${ORIGIN2}/"
  local path_sec="MADEUP_KEYPATH_SECRET_2828"
  local user_sec="MADEUP_KEYUSER_SECRET_2828"
  printf '//127.0.0.1:%s/%s/:_authToken="\\u0024{PWD}"\n' "${PORT1}" "${path_sec}" > "${PROJ}/.npmrc"
  run_gate "${l_bin}" -- dedupe
  local ok_path=0
  if (( LAST_RC == 100 )) && [[ "$(final_err_line)" == *"//127.0.0.1:${PORT1}/.../:_authToken"* ]] \
    && ! grep -Fq "${path_sec}" "${CASE}/stderr"; then
    ok_path=1
  fi
  printf '//svc:%s@127.0.0.1:%s/:_authToken="\\u0024{PWD}"\n' "${user_sec}" "${PORT1}" > "${PROJ}/.npmrc"
  run_gate "${l_bin}" -- dedupe
  if (( ok_path == 1 && LAST_RC == 100 )) \
    && [[ "$(final_err_line)" == *"//127.0.0.1:${PORT1}/:_authToken"* ]] \
    && ! grep -Fq "${user_sec}" "${CASE}/stderr"; then
    pass "${ver}: L_lockdiff_secret_in_key_label_redacted"
  else
    fail "${ver}: L_lockdiff_secret_in_key_label_redacted ok_path=${ok_path} rc=${LAST_RC} err=$(cat "${CASE}/stderr")"
  fi

  # --- R7: CLAUDECODE=1 vs unset gives identical refusal ---
  setup_case "${tag}_claudecode_parity" || exit 1
  write_dedupe_project "${ORIGIN2}/"
  printf '//127.0.0.1:%s/api/packages/org/npm/:_authToken="\\u0024{PWD}"\n' "${PORT1}" > "${PROJ}/.npmrc"
  LIVE_AGENT="" run_gate "${l_bin}" -- dedupe
  local rc_plain="${LAST_RC}" line_plain="$(final_err_line)"
  LIVE_AGENT=1 run_gate "${l_bin}" -- dedupe
  local rc_agent="${LAST_RC}" line_agent="$(final_err_line)"
  if (( rc_plain == 100 && rc_agent == 100 )) && [[ "${line_plain}" == "${line_agent}" ]] \
    && [[ "${line_plain}" == *':_authToken'* && "${line_plain}" == *'${PWD}'* ]]; then
    pass "${ver}: L_lockdiff_terminal_claudecode_parity"
  else
    fail "${ver}: L_lockdiff_terminal_claudecode_parity plain=${rc_plain}/${line_plain} agent=${rc_agent}/${line_agent}"
  fi
}

IFS=$'\t' read -r npm12_ver npm12_dir <<<"${NPM12_ENTRY}"
run_for_npm "${npm12_ver}" "${npm12_dir}" 1

if [[ -n "${NPM11_ENTRY}" ]]; then
  IFS=$'\t' read -r npm11_ver npm11_dir <<<"${NPM11_ENTRY}"
  run_for_npm "${npm11_ver}" "${npm11_dir}" 0

  # --- C2: Earlier `node` on PATH differs from Node beside `npm` (npm-cli.js link) ---
  # The launcher's `#!/usr/bin/env node` would pick early_bin/node (Node of npm11);
  # safe_gate_lane_resolve_runtime picks later_bin/node (beside the npm-cli.js
  # symlink, Node of npm12). Until ticket 2881 the C2 anchor refused the mismatch
  # (100). Since ticket 2881 every run of the route is started with the resolved
  # runtime (npm's CLI file under the Node beside it), so the audit and the runs
  # agree and the command goes through: no process ever starts the earlier Node.
  setup_case "c2_earlier_node_mismatch" || exit 1
  write_dedupe_project "${ORIGIN2}/"
  early_bin="${CASE}/early-bin"
  later_bin="${CASE}/later-bin"
  mkdir -p "${early_bin}" "${later_bin}"
  {
    printf '#!/bin/bash\n__used=%q\n__node=%q\n' "${CASE}/early-node-used" "${npm11_dir}/bin/node"
    cat <<'EARLY'
printf '%s\n' "$(tr '\0' ' ' < "/proc/${PPID}/cmdline" 2>/dev/null)" >> "${__used}"
exec "${__node}" "$@"
EARLY
  } > "${early_bin}/node"
  chmod +x "${early_bin}/node"
  ln -s "${npm12_dir}/bin/node" "${later_bin}/node"
  ln -s "${npm12_dir}/lib/node_modules/npm/bin/npm-cli.js" "${later_bin}/npm"
  reset_req_log
  run_gate "${early_bin}:${later_bin}" -- dedupe
  if (( LAST_RC == 0 )) && [[ ! -e "${CASE}/early-node-used" ]] \
    && ! grep -q '^safe: BLOCKED' "${CASE}/stderr"; then
    pass "cross-node: L_lockdiff_c2_earlier_node_on_path_mismatch"
  else
    fail "cross-node: L_lockdiff_c2_earlier_node_on_path_mismatch rc=${LAST_RC} early-node=$(cat "${CASE}/early-node-used" 2>/dev/null) err=$(cat "${CASE}/stderr")"
  fi

  # --- C3: a launcher that is a script of its own and asks the PATH for `node` (ticket 2881, review F1) ---
  # The npm on PATH is a version manager's launcher script (the manager vouches for it: the fixture manager below, first on
  # PATH, so that no real one is ever looked up) that starts `node` by name. An earlier `node` on PATH is the Node of npm11.
  # The launcher is started as it is; the Node beside it (npm12's) is held first on its PATH, in a directory of safe's own
  # scratch that holds nothing else and is gone when the command has ended. The earlier Node never runs.
  setup_case "c3_script_launcher_asks_path" || exit 1
  write_dedupe_project "${ORIGIN2}/"
  early_bin="${CASE}/early-bin"
  later_bin="${CASE}/inst/bin"
  mkdir -p "${early_bin}" "${later_bin}" "${CASE}/inst/lib/node_modules"
  {
    printf '#!/bin/bash\n__used=%q\n__node=%q\n' "${CASE}/early-node-used" "${npm11_dir}/bin/node"
    cat <<'EARLY'
printf '%s\n' "$(tr '\0' ' ' < "/proc/${PPID}/cmdline" 2>/dev/null)" >> "${__used}"
exec "${__node}" "$@"
EARLY
  } > "${early_bin}/node"
  {
    printf '#!/bin/bash\n__npm=%q\n' "${later_bin}/npm"
    cat <<'MANAGER'
if [[ "${1:-}" == which && "${2:-}" == npm ]]; then printf '%s\n' "${__npm}"; exit 0; fi
exit 98
MANAGER
  } > "${early_bin}/mise"
  ln -s "${npm12_dir}/bin/node" "${later_bin}/node"
  ln -s "${npm12_dir}/lib/node_modules/npm" "${CASE}/inst/lib/node_modules/npm"
  {
    printf '#!/bin/bash\n__ran=%q\n' "${CASE}/launcher-ran"
    cat <<'LAUNCHER'
: > "${__ran}"
d="${0%/*}"
exec node "${d}/../lib/node_modules/npm/bin/npm-cli.js" "$@"
LAUNCHER
  } > "${later_bin}/npm"
  chmod +x "${early_bin}/node" "${early_bin}/mise" "${later_bin}/npm"
  reset_req_log
  run_gate "${early_bin}:${later_bin}" -- dedupe
  c3_left=""
  for (( c3_i = 0; c3_i < 50; c3_i++ )); do
    c3_left="$(find "${ROOTS}" -maxdepth 4 -name 'safe-gate-node.*' 2>/dev/null)"
    [[ -n "${c3_left}" ]] || break
    sleep 0.1
  done
  if (( LAST_RC == 0 )) && [[ -e "${CASE}/launcher-ran" && ! -e "${CASE}/early-node-used" && -z "${c3_left}" ]] \
    && ! grep -q '^safe: BLOCKED' "${CASE}/stderr"; then
    pass "cross-node: L_lockdiff_c3_script_launcher_asks_path"
  else
    fail "cross-node: L_lockdiff_c3_script_launcher_asks_path rc=${LAST_RC} launcher-ran=$([[ -e "${CASE}/launcher-ran" ]] && echo yes || echo no) early-node=$(cat "${CASE}/early-node-used" 2>/dev/null) left=${c3_left} err=$(cat "${CASE}/stderr")"
  fi

  # --- C4: a shell launcher whose file is named npm-cli.js (ticket 2881, review round 3, F4) ---
  # npm's link on PATH names the CLI file of an npm directory, and that file is a shell launcher: it starts the Node beside
  # the link and npm's real CLI file. The directory is npm12's, entry by entry, but for that file. No version manager follows
  # it (the fixture manager first on PATH only stands there so that no real one is ever looked up). A real Node cannot run a
  # shell program: decided by the file's name, the route handed it to Node and refused, where the command went through
  # before. Its first line says bash: it is started as it is, its Node held, and the command goes through.
  setup_case "c4_shell_launcher_named_as_the_cli_file" || exit 1
  write_dedupe_project "${ORIGIN2}/"
  early_bin="${CASE}/early-bin"
  later_bin="${CASE}/inst/bin"
  c4_npm="${CASE}/inst/lib/node_modules/npm"
  mkdir -p "${early_bin}" "${later_bin}" "${c4_npm}/bin"
  printf '#!/bin/bash\nexit 98\n' > "${early_bin}/mise"
  ln -s "${npm12_dir}/bin/node" "${later_bin}/node"
  for c4_entry in "${npm12_dir}/lib/node_modules/npm"/* "${npm12_dir}/lib/node_modules/npm"/.[!.]*; do
    [[ -e "${c4_entry}" && "${c4_entry##*/}" != bin ]] || continue
    ln -s "${c4_entry}" "${c4_npm}/${c4_entry##*/}"
  done
  {
    printf '#!/bin/bash\n__ran=%q\n__cli=%q\n' "${CASE}/launcher-ran" "${npm12_dir}/lib/node_modules/npm/bin/npm-cli.js"
    cat <<'LAUNCHER'
: > "${__ran}"
exec "${0%/*}/node" "${__cli}" "$@"
LAUNCHER
  } > "${c4_npm}/bin/npm-cli.js"
  ln -s ../lib/node_modules/npm/bin/npm-cli.js "${later_bin}/npm"
  chmod +x "${early_bin}/mise" "${c4_npm}/bin/npm-cli.js"
  reset_req_log
  run_gate "${early_bin}:${later_bin}" -- dedupe
  c4_left=""
  for (( c4_i = 0; c4_i < 50; c4_i++ )); do
    c4_left="$(find "${ROOTS}" -maxdepth 4 -name 'safe-gate-node.*' 2>/dev/null)"
    [[ -n "${c4_left}" ]] || break
    sleep 0.1
  done
  if (( LAST_RC == 0 )) && [[ -e "${CASE}/launcher-ran" && -z "${c4_left}" ]] \
    && ! grep -q '^safe: BLOCKED' "${CASE}/stderr"; then
    pass "cross-node: L_lockdiff_c4_shell_launcher_named_as_the_cli_file"
  else
    fail "cross-node: L_lockdiff_c4_shell_launcher_named_as_the_cli_file rc=${LAST_RC} launcher-ran=$([[ -e "${CASE}/launcher-ran" ]] && echo yes || echo no) left=${c4_left} err=$(cat "${CASE}/stderr")"
  fi
fi

printf '\n%d passed, %d failed\n' "${PASS}" "${FAIL}"
(( FAIL == 0 ))
