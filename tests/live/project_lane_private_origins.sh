#!/usr/bin/env bash
# LIVE suite (ticket 1653): trusted private origins in the npm project lane
# with REAL node, REAL npm (11.20.0 and 12.2.1), REAL @npmcli/config probe,
# REAL safe-core and the extended loopback fixture registry.
#
# Everything stays on 127.0.0.1 (no real private registry, no real credentials,
# operator ~/.npmrc and stores never read, safe runs only from a layout with an
# empty scratch --operator-home, no lifecycle script of any real-registry package).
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

for bin in jq python3 git sha256sum; do
  if ! command -v "${bin}" >/dev/null 2>&1; then
    [[ "${SAFE_TEST_STRICT:-}" != 1 ]] || { fail "required tool missing: ${bin}"; exit 1; }
    printf 'SKIP: missing %s\n' "${bin}"
    exit 0
  fi
done

MISE="${HOME_MISE_ROOT:-$(getent passwd "$(id -u)" | cut -d: -f6)/.local/share/mise/installs/node}"
declare -A NODE_OF=([11.20.0]=26.13.0 [12.2.1]=24.22.1)

declare -A G_NODE_OF=([11.20.0]=26.13.0 [12.2.1]=24.22.1 [12.2.3]=26.13.1)
if [[ "${SAFE_TEST_STRICT:-}" == 1 ]]; then
  for version in "${G_NODE_OF[@]}"; do
    if [[ ! -x "${MISE}/${version}/bin/node" || ! -x "${MISE}/${version}/bin/npm" ]]; then
      fail "required Node ${version} unavailable under ${MISE} with SAFE_TEST_STRICT=1"
      exit 1
    fi
  done
fi

# shellcheck source=tests/lib/safe-core.sh
source "${ROOT}/tests/lib/safe-core.sh"
# shellcheck source=tests/lib/lane-calls.sh
source "${ROOT}/tests/lib/lane-calls.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/safe-live-lane-priv.XXXXXX")" || exit 1
REG_PID=""
safe_test_compose_exit_trap "[[ -z \"\${REG_PID:-}\" ]] || kill \"\${REG_PID}\" 2>/dev/null; [[ -z \"\${REG3_PID:-}\" ]] || kill \"\${REG3_PID}\" 2>/dev/null; rm -rf -- \"\${WORK}\""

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

# Fake bearer value with text npm would expand or parse if it were
# serialized to a new npmrc. The fixture compares the hash of the wire header.
L5_TOKEN='ticket2767_${HOME}_\${X}_${UNSET?}_#;="'"'"
L5_AUTH_SHA="$(printf 'Bearer %s' "${L5_TOKEN}" | sha256sum)"
L5_AUTH_SHA="${L5_AUTH_SHA%% *}"

TODAY_ISO="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
cat > "${WORK}/spec1.json" <<JSON
[
  {"name": "@corp/auth-only", "version": "1.0.0", "time": "2020-01-01T00:00:00.000Z"},
  {"name": "@corp/lib", "version": "1.0.0", "scripts": {"install": "node m.js"}, "time": "2020-01-01T00:00:00.000Z"},
  {"name": "@corp/fresh", "version": "1.0.0", "time": "${TODAY_ISO}"},
  {"name": "@conf/lib", "version": "1.0.0", "time": "2020-01-01T00:00:00.000Z"},
  {"name": "@corp/bundled", "version": "1.0.0", "scripts": {"install": "node m.js"}, "time": "2020-01-01T00:00:00.000Z",
   "dependencies": {"inner-member": "1.0.0"}, "bundleDependencies": ["inner-member"],
   "bundled": [{"name": "inner-member", "version": "1.0.0", "scripts": {"install": "node m.js"}}]},
  {"name": "@corp/moved-meta", "version": "1.0.0", "time": "2020-01-01T00:00:00.000Z"},
  {"name": "@corp/moved-tarball", "version": "1.0.0", "time": "2020-01-01T00:00:00.000Z",
   "dependencies": {"moved-member": "1.0.0"}, "bundleDependencies": ["moved-member"], "bundled": [{"name": "moved-member", "version": "1.0.0"}]}
]
JSON
cat > "${WORK}/spec2.json" <<JSON
[
  {"name": "@conf/lib", "version": "1.0.0", "time": "2020-01-01T00:00:00.000Z"}
]
JSON

python3 -I "${ROOT}/tests/live/fixture_registry.py" "${WORK}/reg" "${MARKS}" \
  --auth-route /api/packages/org/npm/@corp/auth-only --auth-sha256 "${L5_AUTH_SHA}" \
  --prefix /api/packages/org/npm --log "${REQ_LOG}" --spec "${WORK}/spec1.json" \
  --second-port --second-prefix /api/packages/org2/npm --second-spec "${WORK}/spec2.json" \
  --moved '/@corp/moved-meta$|/@corp/moved-tarball/-/' \
  > "${WORK}/ports" 2>"${WORK}/reg.err" &
REG_PID=$!
for _ in $(seq 1 50); do
  [[ "$(wc -l < "${WORK}/ports" 2>/dev/null || echo 0)" -ge 2 ]] && break
  sleep 0.1
done
PORT1="$(sed -n '1p' "${WORK}/ports")"
PORT2="$(sed -n '2p' "${WORK}/ports")"
if [[ ! "${PORT1}" =~ ^[0-9]+$ || ! "${PORT2}" =~ ^[0-9]+$ ]]; then
  [[ "${SAFE_TEST_STRICT:-}" != 1 ]] || { fail 'required fixture registry did not start'; exit 1; }
  printf 'SKIP: fixture_registry.py did not start (%s)\n' "$(cat "${WORK}/reg.err" 2>/dev/null)"
  exit 0
fi

ORIGIN1="http://127.0.0.1:${PORT1}/api/packages/org/npm"
ORIGIN2="http://127.0.0.1:${PORT2}/api/packages/org2/npm"
CORP_SRI="$(jq -r '."@corp/lib@1.0.0".integrity' "${WORK}/reg/index.json")"
CONF_SRI="$(jq -r '."@conf/lib@1.0.0".integrity' "${WORK}/reg/index.json")"

setup_live_case() {
  local name="$1"
  CASE="${WORK}/${name}"
  rm -rf -- "${CASE}"
  ROOTS="${CASE}/roots"
  RUN_CFG="${ROOTS}/config/run"
  RUN_DATA="${ROOTS}/data/run"
  AUDIT_DATA="${ROOTS}/data/audit"
  PROJ="${CASE}/proj"
  STUB_HOME="${CASE}/home"
  LOG="${CASE}/audit.stub.log"
  SCAN_BIN="${CASE}/scan-bin"
  mkdir -p "${RUN_CFG}" "${RUN_DATA}" "${AUDIT_DATA}" "${PROJ}" "${STUB_HOME}" "${SCAN_BIN}"
  : > "${LOG}"
  printf 'STUB_LOG=%q\nPORT2=%q\n' "${LOG}" "${PORT2}" > "${STUB_HOME}/.stub-knobs"
  printf '{"install":{"project_lane":true,"cooldown_days":3}}\n' > "${RUN_CFG}/config.json"

  LAYOUT="$(safe_test_layout "${ROOT}" "${CASE}/layout" --operator-home "${EMPTY_OP_HOME}" --roots-under "${ROOTS}" --tools-dir "${SCAN_BIN}" --probe-dir "${SCAN_BIN}")" || return 1
  safe_test_set_aside "${LAYOUT}" safe-audit

  cat > "${SCAN_BIN}/osv-scanner" <<'STUB'
#!/usr/bin/env bash
set -u
[[ ! -r "${HOME:-}/.stub-knobs" ]] || source "${HOME}/.stub-knobs"
LOG="${STUB_LOG:-/dev/null}"
if [[ "${1:-}" == "--version" ]]; then printf 'osv-scanner version: 2.7.1\n'; exit 0; fi
for a in "$@"; do
  case "$a" in
    --lockfile=*)
      lf="${a#--lockfile=}"
      if [[ -r "${lf}" ]]; then
        printf 'OSV_LOCK\t%s\t%s\n' "${lf}" "$(/usr/bin/tr '\n' ' ' < "${lf}")" >> "${LOG}"
      fi
      ;;
  esac
done
printf '{"results":[]}\n'
exit 0
STUB
  cat > "${SCAN_BIN}/syft" <<'STUB'
#!/usr/bin/env bash
set -u
[[ ! -r "${HOME:-}/.stub-knobs" ]] || source "${HOME}/.stub-knobs"
LOG="${STUB_LOG:-/dev/null}"
src=""
for a in "$@"; do
  case "$a" in dir:*) src="${a#dir:}" ;; esac
done
if [[ -n "${src}" && -d "${src}" ]]; then
  while IFS= read -r -d '' f; do
    rel="${f#"${src}/"}"
    printf 'SYFT_FILE\t%s\t%s\n' "${rel}" "$(/usr/bin/tr '\n' ' ' < "${f}")" >> "${LOG}"
  done < <(/usr/bin/find "${src}" -type f -print0 | /usr/bin/sort -z)
fi
printf '{"components":[],"metadata":{"tools":[{"name":"syft"}]}}\n'
exit 0
STUB
  cat > "${SCAN_BIN}/grype" <<'STUB'
#!/usr/bin/env bash
set -u
if [[ "${1:-}" == "db" ]]; then printf '{"status":"valid"}\n'; exit 0; fi
printf '{"matches":[]}\n'
exit 0
STUB
  chmod +x "${SCAN_BIN}/osv-scanner" "${SCAN_BIN}/syft" "${SCAN_BIN}/grype"

  # Stand-in safe-audit (records public evidence; repo-audit runs real safe-audit.real with real npm audit pointed at loopback PORT2)
  cat > "${LAYOUT}/safe-audit" <<'STUB'
#!/usr/bin/env bash
set -u
ORIG_ARGS=("$@")
[[ ! -r "${HOME:-}/.stub-knobs" ]] || source "${HOME}/.stub-knobs"
LOG="${STUB_LOG:-/dev/null}"
if [[ "${1:-}" == "--self-test" ]]; then printf 'STUB_AUDIT_OK\n'; exit 0; fi
while [[ "${1:-}" == --* ]]; do
  case "$1" in
    --result-out) RESULT_OUT="$2"; shift 2 ;;
    --socket-budget|--fresh-budget|--scratch) shift 2 ;;
    *) shift ;;
  esac
done
cmd="${1:-}"
shift || true
case "${cmd}" in
  scanner-batch)
    in="$(/bin/cat)"
    printf 'EVIDENCE_INPUT\t%s\n' "${in}" >> "${LOG}"
    /usr/bin/jq -c '{
      schema_version: 1,
      policy: {block_severities: ["critical"]},
      identities: [.packages[] | {name, version, coverage: "complete", gap: "", advisories: []}],
      blocklist: []
    }' <<<"${in}"
    exit 0
    ;;
  package-audit)
    is_ev=0
    for a in "$@"; do [[ "${a}" == "--evidence-only" ]] && is_ev=1; done
    if (( is_ev )); then
      in="$(/bin/cat)"
      printf 'SOCKET_INPUT\t%s\n' "${in}" >> "${LOG}"
      /usr/bin/jq -c '{
        schema_version: 1,
        roots: [.roots[] | {name, version, outcome: "clear", line: "score 100", gate_exit: 0, cached: true}],
        cached_blocks: [],
        cache_gap: ""
      }' <<<"${in}"
      exit 0
    fi
    exit 0
    ;;
  lane-acceptances) printf '{"schema_version":1,"acceptances":[]}\n'; exit 0 ;;
  lane-revoke) printf '{"revoked":[]}\n'; exit 0 ;;
  repo-audit)
    npm_config_registry="http://127.0.0.1:${PORT2}/" npm_config_update_notifier=false exec "${0}.real" "${ORIG_ARGS[@]}"
    ;;
  *) exit 0 ;;
esac
STUB
  chmod +x "${LAYOUT}/safe-audit"
  [[ "$("${LAYOUT}/safe-audit" --self-test)" == "STUB_AUDIT_OK" ]] || return 1

  (
    export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
    cd "${PROJ}" && git init -q && git config user.email test@example.invalid && git config user.name test
  )
}

# The configuration audit with one of its checks taken out (lane_config_oracle.py names them). It is in the gate library of the Bash lane; the compiled
# lane reads it from the file that lane_probe names (internal/seam).
mutate_audit() { # <mutation>
  local text="${LAYOUT}/safe-gate-lib.sh"
  if [[ -n "${SAFE_TEST_PORT:-}" ]]; then
    text="${CASE}/lane-probe.cjs"
    cp -- "${ROOT}/internal/lane/npm/lane-probe.cjs" "${text}"
    printf 'lane_probe=%s\n' "${text}" >> "${LAYOUT}/safe-test-seams"
  else
    cp -- "${text}" "${CASE}/original-gate-lib"
  fi
  python3 -I "${ROOT}/tests/live/lane_config_oracle.py" "$1" "${text}"
}
restore_audit() {
  if [[ -n "${SAFE_TEST_PORT:-}" ]]; then sed -i '/^lane_probe=/d' "${LAYOUT}/safe-test-seams"
  else mv -- "${CASE}/original-gate-lib" "${LAYOUT}/safe-gate-lib.sh"; fi
}

commit_live() {
  (
    export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
    cd "${PROJ}" && git add -A && git commit -q -m "snap"
  )
}

run_live_gate() {
  local node_bin_dir="$1"; shift
  local rc=0
  (
    cd "${PROJ}" || exit 125
    env -u CODEX_THREAD_ID -u CODEX_CI -u CLAUDECODE -u OPENCODE -u SSL_CERT_FILE \
      HOME="${STUB_HOME}" PATH="${node_bin_dir}:/usr/local/bin:/usr/bin:/bin" STUB_LOG="${LOG}" \
      ${LIVE_GATE_AGENT:+CLAUDECODE=1} "${LAYOUT}/safe" gate npm -- "$@"
  ) >"${CASE}/stdout" 2>"${CASE}/stderr" </dev/null || rc=$?
  LAST_RC="${rc}"
}

# Inspect the running gate's descendants and transient files before cleanup.
# The token goes into the gate via execve's environment. The watcher writes
# only the kinds of surfaces where it found a hit.
run_live_secret_watch() {
  local node_bin_dir="$1"; shift
  local rc=0
  python3 -I - "${PROJ}" "${STUB_HOME}" "${node_bin_dir}" "${LOG}" "${LAYOUT}/safe" "${CASE}" "${LIVE_TOKEN_NAME:-CORP_TOKEN_VAR}" "$@" <<'PY' || rc=$?
import os
from pathlib import Path
import subprocess
import sys
import time

proj, home, node, log, safe, case, token_name = sys.argv[1:8]
env = os.environ.copy()
for key in ("CODEX_THREAD_ID", "CODEX_CI", "CLAUDECODE", "OPENCODE", "SSL_CERT_FILE"):
    env.pop(key, None)
if env.pop("LIVE_GATE_AGENT", None) == "1":
    env["CLAUDECODE"] = "1"
env.update(HOME=home, PATH=f"{node}:/usr/local/bin:/usr/bin:/bin", STUB_LOG=log)
token = os.fsencode(env[token_name])
case = Path(case)
hits = set()
with (case / "stdout").open("wb") as out, (case / "stderr").open("wb") as err:
    gate = subprocess.Popen([safe, "gate", "npm", "--", *sys.argv[8:]], cwd=proj, env=env,
                            stdin=subprocess.DEVNULL, stdout=out, stderr=err)
    seen_files = {}
    while gate.poll() is None:
        pending = [gate.pid]
        seen_pids = set()
        while pending:
            pid = pending.pop()
            if pid in seen_pids:
                continue
            seen_pids.add(pid)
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
            for name in names:
                file = Path(parent) / name
                try:
                    stat = file.lstat()
                    if not file.is_file() or file.is_symlink() or stat.st_size > 16 << 20:
                        continue
                    signature = stat.st_mtime_ns, stat.st_size
                    if signature != seen_files.get(file):
                        seen_files[file] = signature
                        if token in file.read_bytes():
                            hits.add("file")
                except OSError:
                    pass
        time.sleep(0.005)
(case / "leak-check").write_text("\n".join(sorted(hits)))
sys.exit(gate.returncode)
PY
  LAST_RC="${rc}"
}

run_live_pty() {
  local node_bin_dir="$1" answers="$2"; shift 2
  local rc=0
  python3 -I - "${PROJ}" "${STUB_HOME}" "${node_bin_dir}" "${LOG}" "${LAYOUT}/safe" "${answers}" "${CASE}/pty.out" "$@" <<'PY' || rc=$?
import os, pty, select, signal, sys, time
proj, home, nbin, log, safe_bin, answers, out_path = sys.argv[1:8]
args = sys.argv[8:]
pid, master = pty.fork()
if pid == 0:
    os.chdir(proj)
    for k in ("CODEX_THREAD_ID", "CODEX_CI", "CLAUDECODE", "OPENCODE", "SSL_CERT_FILE"):
        os.environ.pop(k, None)
    os.environ["HOME"] = home
    os.environ["PATH"] = f"{nbin}:/usr/local/bin:/usr/bin:/bin"
    os.environ["STUB_LOG"] = log
    if os.environ.get("SAFE_TEST_PTY_AGENT") == "1":
        os.environ["CLAUDECODE"] = "1"
    os.execv(safe_bin, [safe_bin, "gate", "npm", "--"] + args)
    os._exit(127)
buf = bytearray()
lines = answers.splitlines(True)
sent_idx = 0
deadline = time.time() + 300
status = None
while True:
    r, _, _ = select.select([master], [], [], 0.05)
    if r:
        try:
            chunk = os.read(master, 4096)
            if not chunk:
                break
            buf.extend(chunk)
        except OSError:
            break
    if sent_idx < len(lines) and (b"[y/N]" in buf or b"anything else cancels:" in buf):
        time.sleep(0.05)
        os.write(master, lines[sent_idx].encode())
        sent_idx += 1
        time.sleep(0.05)
    wpid, st = os.waitpid(pid, os.WNOHANG)
    if wpid == pid:
        status = st
        while True:
            r2, _, _ = select.select([master], [], [], 0.05)
            if not r2:
                break
            try:
                chunk = os.read(master, 4096)
                if not chunk:
                    break
                buf.extend(chunk)
            except OSError:
                break
        break
    if time.time() > deadline:
        os.kill(pid, signal.SIGKILL)
        _, status = os.waitpid(pid, 0)
        break
os.close(master)
open(out_path, "wb").write(buf)
if status is None:
    _, status = os.waitpid(pid, 0)
sys.exit(os.waitstatus_to_exitcode(status))
PY
  LAST_RC="${rc}"
}

assert_no_public_name() {
  local needle="$1"
  if grep '^EVIDENCE_INPUT' "${LOG}" | cut -f2- | jq -e --arg n "${needle}" 'any(.packages[]; .name == $n)' >/dev/null 2>&1; then
    return 1
  fi
  if grep '^SOCKET_INPUT' "${LOG}" | cut -f2- | jq -e --arg n "${needle}" 'any((.roots + .cached)[]; .name == $n)' >/dev/null 2>&1; then
    return 1
  fi
  return 0
}

TESTED_VERSIONS=0
check_token_control_observation() {
  local node_dir="$1" ver="$2" npm_rc=0 node_rc=0
  grep -raFl --include='*.js' --include='*.cjs' --include='*.mjs' --include='*.json' \
    -e NPM_TOKEN -e NODE_AUTH_TOKEN -- "${node_dir}/lib/node_modules/npm" >/dev/null || npm_rc=$?
  grep -aFl -e NPM_TOKEN -e NODE_AUTH_TOKEN -- "${node_dir}/bin/node" >/dev/null || node_rc=$?
  if (( npm_rc == 1 && node_rc == 1 )); then
    pass "${ver}: L5 conventional credential names are absent from npm code and the Node binary"
  else
    fail "${ver}: L5 conventional credential names occur in the runtime or the runtime could not be inspected"
  fi
}

for ver in 11.20.0 12.2.1; do
  node_dir="${MISE}/${NODE_OF[${ver}]}"
  if [[ ! -x "${node_dir}/bin/npm" || ! -x "${node_dir}/bin/node" ]]; then
    printf '# SKIP npm %s (node %s not installed under %s)\n' "${ver}" "${NODE_OF[${ver}]}" "${MISE}"
    continue
  fi
  reported="$("${node_dir}/bin/node" -p 'require(process.argv[1]).version' "${node_dir}/lib/node_modules/npm/package.json" 2>/dev/null)"
  if [[ "${reported}" != "${ver}" ]]; then
    fail "${ver}: the selected Node ships npm ${reported:-unknown}"
    continue
  fi
  l_bin="${WORK}/l-bin-${ver}"
  mkdir -p "${l_bin}" && ln -s "${node_dir}/bin/node" "${l_bin}/node" \
    && ln -s "${node_dir}/lib/node_modules/npm/bin/npm-cli.js" "${l_bin}/npm" || exit 1
  TESTED_VERSIONS=$((TESTED_VERSIONS + 1))
  tag="npm-${ver}"
  check_token_control_observation "${node_dir}" "${ver}"

  # L1: Trusted private install + fresh-release cooldown exclusion + zero lifecycle scripts + audit log + filtered scan
  setup_live_case "${tag}_l1" || exit 1
  "${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
    --id corp --ecosystem npm --origin "${ORIGIN1}" --namespace '@corp/*' >/dev/null || exit 1
  printf '@corp:registry=%s/\n' "${ORIGIN1}" > "${PROJ}/.npmrc"
  printf '{"name":"live-app","version":"1.0.0"}\n' > "${PROJ}/package.json"
  commit_live
  : > "${MARKS}"; : > "${REQ_LOG}"
  run_live_gate "${l_bin}" install @corp/lib@1.0.0 @corp/fresh@1.0.0
  if (( LAST_RC == 0 )) \
    && [[ -f "${PROJ}/node_modules/@corp/lib/package.json" && -f "${PROJ}/node_modules/@corp/fresh/package.json" ]] \
    && [[ ! -s "${MARKS}" ]] \
    && grep -q "ALLOWED_VIA_PRIVATE_REGISTRY.*registry=corp origin=${ORIGIN1} name=@corp/lib version=1.0.0" "${RUN_DATA}/audit.log" \
    && grep -q "ALLOWED_VIA_PRIVATE_REGISTRY.*registry=corp origin=${ORIGIN1} name=@corp/fresh version=1.0.0" "${RUN_DATA}/audit.log" \
    && grep -q '"event":"private_registry"' "${AUDIT_DATA}/audit-log.jsonl" \
    && assert_no_public_name '@corp/lib' && assert_no_public_name '@corp/fresh' \
    && ! grep -E '^OSV_LOCK' "${LOG}" | grep -qE '@corp/lib|@corp/fresh|\.npmrc' \
    && grep -q '^SYFT_FILE' "${LOG}" && ! grep -E '^SYFT_FILE' "${LOG}" | grep -q '\.npmrc' \
    && grep -q '"server": "primary"' "${REQ_LOG}" \
    && ! grep '"server": "second"' "${REQ_LOG}" | grep -qE '@corp/lib|@corp/fresh' \
    && grep -q '2 private-registry lockfile entry(ies) omitted from npm scanners' "${CASE}/stderr"; then
    pass "${ver}: L1 trusted private install + fresh cooldown exclusion + zero scripts + audit log + filtered scan"
  else
    fail "${ver}: L1 rc=${LAST_RC} marks=$(cat "${MARKS}") stderr=$(cat "${CASE}/stderr") reqs=$(cat "${REQ_LOG}")"
  fi

  # L1r (ticket 2830): the project's committed .npmrc names the canonical public registry WITHOUT its trailing slash. Real npm reads it, the
  # registries probe, the graph admission and the binding all take it as the canonical registry: the command stays on the lane (no one-shot line).
  setup_live_case "${tag}_l1r_bare_registry" || exit 1
  "${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
    --id corp --ecosystem npm --origin "${ORIGIN1}" --namespace '@corp/*' >/dev/null || exit 1
  printf 'registry=https://registry.npmjs.org\n@corp:registry=%s/\n' "${ORIGIN1}" > "${PROJ}/.npmrc"
  printf '{"name":"live-app","version":"1.0.0"}\n' > "${PROJ}/package.json"
  commit_live
  : > "${MARKS}"; : > "${REQ_LOG}"
  run_live_gate "${l_bin}" install @corp/lib@1.0.0
  if (( LAST_RC == 0 )) && [[ -f "${PROJ}/node_modules/@corp/lib/package.json" ]] && [[ ! -s "${MARKS}" ]] \
    && ! grep -q 'lane: one-shot' "${CASE}/stderr" && ! grep -q 'not covered by the project lane' "${CASE}/stderr" \
    && grep -q "ALLOWED_VIA_PRIVATE_REGISTRY.*registry=corp origin=${ORIGIN1} name=@corp/lib version=1.0.0" "${RUN_DATA}/audit.log"; then
    pass "${ver}: L1r a committed .npmrc with registry=https://registry.npmjs.org (no trailing slash) stays on the lane through the whole command"
  else
    fail "${ver}: L1r rc=${LAST_RC} marks=$(cat "${MARKS}") stderr=$(tail -n 8 "${CASE}/stderr" | tr "\n" "~")"
  fi

  # L1b: Mixed lockfile (public + private) through real safe-audit repo-audit --filter-private-npm + real npm audit
  # proves on the loopback registry's request log that real npm audit sends pub and NEVER sends @corp/lib!
  setup_live_case "${tag}_l1b_scan_wire" || exit 1
  "${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
    --id corp --ecosystem npm --origin "${ORIGIN1}" --namespace '@corp/*' >/dev/null || exit 1
  printf '{"name":"wire-app","version":"1.0.0","dependencies":{"pub":"1.0.0","@corp/lib":"1.0.0"}}\n' > "${PROJ}/package.json"
  cat > "${PROJ}/package-lock.json" <<JSON
{
  "name": "wire-app", "version": "1.0.0", "lockfileVersion": 3, "requires": true,
  "packages": {
    "": {"name": "wire-app", "version": "1.0.0", "dependencies": {"pub": "1.0.0", "@corp/lib": "1.0.0"}},
    "node_modules/pub": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/pub/-/pub-1.0.0.tgz", "integrity": "${CORP_SRI}"},
    "node_modules/@corp/lib": {"version": "1.0.0", "resolved": "${ORIGIN1}/@corp/lib/-/lib-1.0.0.tgz", "integrity": "${CORP_SRI}"}
  }
}
JSON
  : > "${REQ_LOG}"; : > "${LOG}"
  scan_rc=0
  (
    cd "${PROJ}" || exit 125
    env -u SSL_CERT_FILE HOME="${STUB_HOME}" PATH="${node_dir}/bin:/usr/local/bin:/usr/bin:/bin" \
      STUB_LOG="${LOG}" npm_config_registry="http://127.0.0.1:${PORT2}/" npm_config_update_notifier=false \
      "${LAYOUT}/safe-audit.real" repo-audit . --deps-only --allow-missing-tools --filter-private-npm --result-out "${CASE}/scan-res.json"
  ) >"${CASE}/scan.out" 2>"${CASE}/scan.err" </dev/null || scan_rc=$?
  if (( scan_rc == 0 )) \
    && jq -e '.private_npm_filter.filtered == true and .private_npm_filter.omitted == 1' "${CASE}/scan-res.json" >/dev/null 2>&1 \
    && jq -se 'any(.[]; .method == "POST" and (.body // "" | contains("\"pub\"")))' "${REQ_LOG}" >/dev/null 2>&1 \
    && ! grep -q '@corp/lib' "${REQ_LOG}" \
    && grep -E '^OSV_LOCK' "${LOG}" | grep -q '"pub"' \
    && ! grep -E '^OSV_LOCK' "${LOG}" | grep -q '@corp/lib'; then
    pass "${ver}: L1b real npm audit + repo-audit --filter-private-npm sends pub to loopback registry and never sends @corp/lib"
  else
    fail "${ver}: L1b scan_rc=${scan_rc} reqs=$(cat "${REQ_LOG}") err=$(cat "${CASE}/scan.err") res=$(cat "${CASE}/scan-res.json" 2>/dev/null)"
  fi

  # L2: AC3 / Condition 5 — inline password + user _authToken -> works AND zero secret leakage anywhere!
  setup_live_case "${tag}_l2_creds" || exit 1
  "${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
    --id corp --ecosystem npm --origin "${ORIGIN1}" --namespace '@corp/*' >/dev/null || exit 1
  SECRET_PW="SUPER_SECRET_INLINE_PW_1653"
  SECRET_TOK="SUPER_SECRET_AUTH_TOKEN_1653"
  cat > "${STUB_HOME}/.npmrc" <<NPMRC
@corp:registry=http://u:${SECRET_PW}@127.0.0.1:${PORT1}/api/packages/org/npm/
//127.0.0.1:${PORT1}/api/packages/org/npm/:_authToken=${SECRET_TOK}
NPMRC
  printf '{"name":"cred-app","version":"1.0.0"}\n' > "${PROJ}/package.json"
  commit_live
  : > "${MARKS}"; : > "${REQ_LOG}"
  # Verify the registries probe output directly on real Node + @npmcli/config first (a mode of the Bash lane's probe; the compiled
  # lane reads the registries with the rest of the configuration, and the search below covers what it wrote)
  l2_probe_js="${CASE}/probe.cjs"
  lane_step write_probe_script "${l2_probe_js}"
  l2_npm_dir="$(realpath -- "${node_dir}/lib/node_modules/npm")"
  l2_probe_out="$(cd "${PROJ}" && env -i HOME="${STUB_HOME}" PATH="${node_dir}/bin:/usr/bin:/bin" \
    "${node_dir}/bin/node" "${l2_probe_js}" "${l2_npm_dir}" registries <<<'{"argv":["install","--package-lock-only"]}' 2>/dev/null)" || l2_probe_out=""
  probe_ok=0
  l2_cache=(--exclude-dir='npm-cache')
  if [[ -n "${SAFE_TEST_PORT:-}" ]]; then probe_ok=1 l2_cache=()
  elif jq -e --arg o "${ORIGIN1}/" '.schema_version == 1 and .scoped["@corp:registry"] == $o' <<<"${l2_probe_out}" >/dev/null 2>&1 \
    && ! grep -qE "${SECRET_PW}|${SECRET_TOK}" <<<"${l2_probe_out}"; then
    probe_ok=1
  fi
  run_live_gate "${l_bin}" install @corp/lib@1.0.0
  # Check every safe-owned file (state, reports, logs, scratch, streams, project, fixture log);
  # exclude input home/.npmrc. The Bash lane keeps npm's own index (npm keys its HTTP cache by raw URL); the compiled lane keeps none here.
  leaked=0
  leaked_files=""
  if leaked_files="$(grep -rnl --exclude-dir='home' ${l2_cache[@]+"${l2_cache[@]}"} -E "${SECRET_PW}|${SECRET_TOK}" "${CASE}" "${REQ_LOG}" 2>/dev/null)"; then
    leaked=1
  fi
  if (( LAST_RC == 0 && probe_ok == 1 && leaked == 0 )) \
    && [[ -f "${PROJ}/node_modules/@corp/lib/package.json" ]] \
    && grep -q '"auth_present": true' "${REQ_LOG}"; then
    pass "${ver}: L2 inline password + user _authToken authenticates to private registry with zero secret leakage in probe/state/reports/logs/streams"
  else
    fail "${ver}: L2 rc=${LAST_RC} probe_ok=${probe_ok} leaked=${leaked} leaked_files=${leaked_files} stderr=$(cat "${CASE}/stderr")"
  fi

  # L2r (ticket 2757): a registered origin that redirects an authenticated request to another port of its own host. npm keeps the
  # Authorization header there (make-fetch-happen drops it only when the host name changes), and has no option that says otherwise.
  # docs/private-registries.md states it as a limit: this row holds that statement to each npm. When it fails because the second
  # port no longer gets the header, npm has changed and the statement goes.
  setup_live_case "${tag}_l2r_redirect" || exit 1
  "${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
    --id corp --ecosystem npm --origin "${ORIGIN1}" --namespace '@corp/*' >/dev/null || exit 1
  printf '@corp:registry=%s/\n//127.0.0.1:%s/api/packages/org/npm/:_authToken=REDIRECT_TOKEN_2757\n' "${ORIGIN1}" "${PORT1}" > "${STUB_HOME}/.npmrc"
  printf '{"name":"live-app","version":"1.0.0"}\n' > "${PROJ}/package.json"
  commit_live
  : > "${MARKS}"; : > "${REQ_LOG}"
  run_live_gate "${l_bin}" install @corp/moved-meta@1.0.0 @corp/moved-tarball@1.0.0
  moved_meta="$(jq -rs '[.[] | select(.server == "second" and (.decoded_path | endswith("/@corp/moved-meta"))) | .auth_present] | unique | @json' "${REQ_LOG}")"
  moved_tarball="$(jq -rs '[.[] | select(.server == "second" and (.decoded_path | contains("/@corp/moved-tarball/-/"))) | .auth_present] | unique | @json' "${REQ_LOG}")"
  if (( LAST_RC == 0 )) && [[ "${moved_meta}" == '[true]' && "${moved_tarball}" == '[true]' ]] \
    && [[ -f "${PROJ}/node_modules/@corp/moved-tarball/node_modules/moved-member/package.json" ]]; then
    pass "${ver}: L2r npm takes the token to another port of the registered host, for a packument and for a bundled package's tarball (the documented limit)"
  else
    fail "${ver}: L2r rc=${LAST_RC} packument=${moved_meta} tarball=${moved_tarball} stderr=$(tail -n 8 "${CASE}/stderr" | tr "\n" "~")"
  fi

  # L3: AC2 — Public namesake block 104 before write on real npm ci
  setup_live_case "${tag}_l3_namesake" || exit 1
  "${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
    --id corp --ecosystem npm --origin "${ORIGIN1}" --namespace '@corp/*' >/dev/null || exit 1
  printf '@corp:registry=%s/\n' "${ORIGIN1}" > "${PROJ}/.npmrc"
  printf '{"name":"ns-app","version":"1.0.0","dependencies":{"@corp/lib":"1.0.0"}}\n' > "${PROJ}/package.json"
  cat > "${PROJ}/package-lock.json" <<JSON
{
  "name": "ns-app", "version": "1.0.0", "lockfileVersion": 3,
  "packages": {
    "": {"name": "ns-app", "version": "1.0.0", "dependencies": {"@corp/lib": "1.0.0"}},
    "node_modules/@corp/lib": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/@corp/lib/-/lib-1.0.0.tgz", "integrity": "${CORP_SRI}"}
  }
}
JSON
  commit_live
  reset_req_log
  run_live_gate "${l_bin}" ci
  if (( LAST_RC == 104 )) && [[ ! -d "${PROJ}/node_modules" ]] \
    && grep -q 'private-origin violation' "${CASE}/stderr" \
    && assert_no_public_name '@corp/lib' \
    && [[ ! -s "${REQ_LOG}" ]]; then
    pass "${ver}: L3 public namesake blocks 104 before write with zero public evidence or fetches"
  else
    fail "${ver}: L3 rc=${LAST_RC} stderr=$(cat "${CASE}/stderr")$(unexpected_reqs_detail)"
  fi

  # L4: Conflict across two trusted origins -> unattended 102, PTY [y] -> verified publication!
  setup_live_case "${tag}_l4_conflict" || exit 1
  SIGNER="FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
  "${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
    --id conf1 --ecosystem npm --origin "${ORIGIN1}" --namespace '@conf/*' >/dev/null || exit 1
  cat > "${RUN_CFG}/private-follow-state.json" <<JSON
{
  "origins": {
    "peer": {
      "accepted": "2026-10-01T00:00:00Z",
      "signer": "${SIGNER}",
      "registries": {
        "conf2": {"ecosystem": "npm", "origin": "${ORIGIN2}", "namespace": ["@conf/*"]}
      }
    }
  }
}
JSON
  printf '{"install":{"project_lane":true,"cooldown_days":3},"follow":{"signers":["%s"]}}\n' "${SIGNER}" > "${RUN_CFG}/config.json"
  printf '@conf:registry=%s/\n' "${ORIGIN1}" > "${PROJ}/.npmrc"
  printf '{"name":"conf-app","version":"1.0.0","dependencies":{"@conf/lib":"1.0.0"}}\n' > "${PROJ}/package.json"
  cat > "${PROJ}/package-lock.json" <<JSON
{
  "name": "conf-app", "version": "1.0.0", "lockfileVersion": 3,
  "packages": {
    "": {"name": "conf-app", "version": "1.0.0", "dependencies": {"@conf/lib": "1.0.0"}},
    "node_modules/@conf/lib": {"version": "1.0.0", "resolved": "${ORIGIN1}/@conf/lib/-/lib-1.0.0.tgz", "integrity": "${CONF_SRI}"}
  }
}
JSON
  commit_live
  run_live_gate "${l_bin}" ci
  if (( LAST_RC == 102 )) && [[ ! -d "${PROJ}/node_modules" ]] && assert_no_public_name '@conf/lib'; then
    pass "${ver}: L4 conflict stops 102 unattended with zero public evidence"
  else
    fail "${ver}: L4 unattended rc=${LAST_RC} stderr=$(cat "${CASE}/stderr")"
  fi
  run_live_pty "${l_bin}" $'y\n' ci
  if (( LAST_RC == 0 )) && [[ -f "${PROJ}/node_modules/@conf/lib/package.json" ]] \
    && grep -q 'PRIVATE_TTY_OVERRIDE.*cause=conflict' "${RUN_DATA}/audit.log" \
    && [[ ! -e "${RUN_CFG}/install-known.json" ]] && assert_no_public_name '@conf/lib'; then
    pass "${ver}: L4 conflict confirmed at operator terminal ends in verified publication"
  else
    fail "${ver}: L4 PTY confirm rc=${LAST_RC} out=$(cat "${CASE}/pty.out")"
  fi

  # The policy belt exercises the production audit with the real loader.
  never_keys="$(lane_step never_keys)"
  if python3 -I "${ROOT}/tests/live/lane_config_oracle.py" "${node_dir}/bin/node" "${l2_npm_dir}" "${l2_probe_js}" "${WORK}" "${never_keys}"; then
    pass "${ver}: L5 production config audit rejects each policy mutation"
  else
    fail "${ver}: L5 production config audit policy mutation survived or could not run"
  fi

  # L5: real npm must get the exact header for both packument and tarball.
  setup_live_case "${tag}_l5_envvar" || exit 1
  "${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
    --id corp --ecosystem npm --origin "${ORIGIN1}" --namespace '@corp/*' >/dev/null || exit 1
  cat > "${STUB_HOME}/.npmrc" <<NPMRC
@corp:registry=${ORIGIN1}/
//127.0.0.1:${PORT1}/api/packages/org/npm/:_authToken=\${CORP_TOKEN_VAR}
NPMRC
  printf '{"name":"env-app","version":"1.0.0"}\n' > "${PROJ}/package.json"
  commit_live
  # The Node runner must redact a value even when the child splits it
  # between writes. Use only a fake child, with the same token as above.
  printf '{"names":["CORP_TOKEN_VAR"]}\n' > "${CASE}/diagnostic.in"
  diagnostic="$(CORP_TOKEN_VAR="${L5_TOKEN}" "${node_dir}/bin/node" "${l2_probe_js}" "${l2_npm_dir}" npm-run \
    "${CASE}/diagnostic.in" /bin/bash -c 'printf "%s" "${CORP_TOKEN_VAR:0:8}"; /bin/sleep 0.05; printf "%s" "${CORP_TOKEN_VAR:8}"')"
  if [[ "${diagnostic}" == '[redacted]' ]]; then
    pass "${ver}: L5 token split between writes is redacted before capture"
  else
    fail "${ver}: L5 token split between writes was not redacted"
  fi
  : > "${REQ_LOG}"
  CORP_TOKEN_VAR="${L5_TOKEN}" run_live_secret_watch "${l_bin}" install @corp/auth-only@1.0.0
  if (( LAST_RC == 0 )) && [[ -f "${PROJ}/node_modules/@corp/auth-only/package.json" && -f "${CASE}/leak-check" && ! -s "${CASE}/leak-check" ]] \
    && jq -se 'any(.[]; .status == 200 and (.decoded_path | endswith("/@corp/auth-only")))' "${REQ_LOG}" >/dev/null 2>&1 \
    && jq -se 'any(.[]; .status == 200 and (.decoded_path | endswith("/auth-only-1.0.0.tgz")))' "${REQ_LOG}" >/dev/null \
    && ! grep -ralF -f <(printf '%s\n' "${L5_TOKEN}") "${CASE}" "${REQ_LOG}" >/dev/null; then
    pass "${ver}: L5 set variable authenticates byte for byte without leaving the token in case files or output"
  else
    fail "${ver}: L5 set rc=${LAST_RC} leak=$(cat "${CASE}/leak-check" 2>/dev/null)"
  fi

  token_trials=(NPM_TOKEN NODE_AUTH_TOKEN)
  if [[ "${ver}" == 11.20.0 ]]; then
    token_trials+=(removed widened)
  fi
  for token_trial in "${token_trials[@]}"; do
    setup_live_case "${tag}_l5_${token_trial}" || exit 1
    "${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
      --id corp --ecosystem npm --origin "${ORIGIN1}" --namespace '@corp/*' >/dev/null || exit 1
    token_name="${token_trial}"
    mutation=""
    case "${token_trial}" in
      removed) token_name=NPM_TOKEN; mutation=--remove-token-exception ;;
      widened) token_name=NPM_TOKENS; mutation=--widen-token-exception ;;
    esac
    if [[ -n "${mutation}" ]]; then
      mutate_audit "${mutation}" || exit 1
    fi
    printf '@corp:registry=%s/\n//127.0.0.1:%s/api/packages/org/npm/:_authToken=${%s}\n' \
      "${ORIGIN1}" "${PORT1}" "${token_name}" > "${STUB_HOME}/.npmrc"
    printf '{"name":"conventional-token-app","version":"1.0.0"}\n' > "${PROJ}/package.json"
    reset_req_log
    (
      export "${token_name}=${L5_TOKEN}"
      LIVE_TOKEN_NAME="${token_name}" run_live_secret_watch "${l_bin}" install @corp/auth-only@1.0.0
      exit "${LAST_RC}"
    )
    token_rc=$?
    if [[ -n "${mutation}" ]]; then
      restore_audit
    fi
    if [[ "${token_trial}" == removed ]]; then
      if (( token_rc == 100 )) && [[ ! -s "${REQ_LOG}" ]] && grep -qF 'expands ${NPM_TOKEN}' "${CASE}/stderr"; then
        pass "${ver}: L5 removing the exact exception makes NPM_TOKEN authentication fail"
      else
        fail "${ver}: L5 removing the exact exception did not cause the expected NPM_TOKEN refusal (rc=${token_rc})$(unexpected_reqs_detail)"
      fi
    elif [[ "${token_rc}" == 0 && -f "${PROJ}/node_modules/@corp/auth-only/package.json" && -f "${CASE}/leak-check" && ! -s "${CASE}/leak-check" ]] \
      && jq -se 'any(.[]; .status == 200 and (.decoded_path | endswith("/@corp/auth-only"))) and
                 any(.[]; .status == 200 and (.decoded_path | endswith("/auth-only-1.0.0.tgz")))' "${REQ_LOG}" >/dev/null \
      && ! grep -ralF -f <(printf '%s\n' "${L5_TOKEN}") "${CASE}" "${REQ_LOG}" >/dev/null; then
      if [[ "${token_trial}" == widened ]]; then
        pass "${ver}: L5 widening the exception lets the NPM_TOKENS neighbour authenticate"
      else
        pass "${ver}: L5 ${token_name} authenticates byte for byte without leaks"
      fi
    else
      fail "${ver}: L5 ${token_name} did not authenticate safely"
    fi
  done

  setup_live_case "${tag}_l5_unset" || exit 1
  printf '//127.0.0.1:%s/api/packages/org/npm/:_authToken=${CORP_TOKEN_VAR}\n' "${PORT1}" > "${STUB_HOME}/.npmrc"
  printf '{"name":"public-app","version":"1.0.0"}\n' > "${PROJ}/package.json"
  ( unset CORP_TOKEN_VAR; run_live_gate "${l_bin}" install; exit "${LAST_RC}" )
  if [[ "$?" == 0 && -f "${PROJ}/package-lock.json" ]]; then
    pass "${ver}: L5 unset credential leaves an unrelated public project installable"
  else
    fail "${ver}: L5 unset $(cat "${CASE}/stderr")"
  fi

  setup_live_case "${tag}_l5_empty" || exit 1
  "${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
    --id corp --ecosystem npm --origin "${ORIGIN1}" --namespace '@corp/*' >/dev/null || exit 1
  cat > "${STUB_HOME}/.npmrc" <<NPMRC
@corp:registry=${ORIGIN1}/
//127.0.0.1:${PORT1}/api/packages/org/npm/:_authToken=\${CORP_TOKEN_VAR}
NPMRC
  printf '{"name":"empty-token-app","version":"1.0.0"}\n' > "${PROJ}/package.json"
  : > "${REQ_LOG}"
  CORP_TOKEN_VAR='' run_live_gate "${l_bin}" install @corp/auth-only@1.0.0
  if (( LAST_RC != 0 )) && jq -se 'length > 0 and all(.[]; .status == 401 and .auth_present == false)' "${REQ_LOG}" >/dev/null; then
    pass "${ver}: L5 set-empty credential sends no header"
  else
    fail "${ver}: L5 empty rc=${LAST_RC} reqs=$(cat "${REQ_LOG}")"
  fi

  setup_live_case "${tag}_l5_config" || exit 1
  printf '{"name":"config-app","version":"1.0.0"}\n' > "${PROJ}/package.json"
  while IFS='|' read -r setting diagnostic; do
    printf '%s\n' "${setting}" > "${STUB_HOME}/.npmrc"
    reset_req_log
    CORP_TOKEN_VAR="${L5_TOKEN}" run_live_gate "${l_bin}" install
    if (( LAST_RC == 100 )) && [[ ! -s "${REQ_LOG}" ]] && grep -qF "${diagnostic}" "${CASE}/stderr" \
      && { [[ "${diagnostic}" != 'expands ${'* ]] || grep -qF 'use another variable name' "${CASE}/stderr"; } \
      && ! grep -qF -f <(printf '%s\n' "${L5_TOKEN}") "${CASE}/stderr"; then
      pass "${ver}: L5 config refuses ${diagnostic}"
    else
      fail "${ver}: L5 config rc=${LAST_RC} expected ${diagnostic} stderr=$(cat "${CASE}/stderr")$(unexpected_reqs_detail)"
    fi
  done <<'CONFIG'
//127.0.0.1/:_authToken=${PWD}|expands ${PWD}
//127.0.0.1/:_authToken="${PWD}"|expands ${PWD}
//127.0.0.1/:_authToken=${BASH_ENV}|expands ${BASH_ENV}
//127.0.0.1/:_authToken=${LD_PRELOAD}|expands ${LD_PRELOAD}
//127.0.0.1/:_authToken=${NODE_OPTIONS}|expands ${NODE_OPTIONS}
//127.0.0.1/:_authToken=${npm_token}|expands ${npm_token}
//127.0.0.1/:_authToken=${NPM_TOKENS}|expands ${NPM_TOKENS}
//127.0.0.1/:_authToken=${NPM_TOKEN_X}|expands ${NPM_TOKEN_X}
//127.0.0.1/:_authToken=${NPM_AUTH_TOKEN}|expands ${NPM_AUTH_TOKEN}
//127.0.0.1/:_authToken=${NPM_CONFIG_CACHE}|expands ${NPM_CONFIG_CACHE}
//127.0.0.1/:_authToken=${NODE_AUTH_TOKENS}|expands ${NODE_AUTH_TOKENS}
//127.0.0.1/:_authToken=${NODE_PATH}|expands ${NODE_PATH}
//127.0.0.1/:certfile=./cert.pem|certfile
//127.0.0.1/:keyfile=./key.pem|keyfile
os=${CORP_TOKEN_VAR}|can only be carried to credential and transport settings
node-options=--title=550e8400-e29b-41d4-a716-446655440000|node-options
cafile=./local.pem|cafile
before=${CORP_TOKEN_VAR}|before
CONFIG
  # Npm looks up even escaped references internally. The lane must not
  # conclude from a lookup alone that a control variable was expanded.
  printf '%s\n' '//127.0.0.1/:_authToken=\${PWD}' > "${STUB_HOME}/.npmrc"
  run_live_gate "${l_bin}" install
  if (( LAST_RC == 0 )); then
    pass "${ver}: L5 escaped control-variable reference is literal"
  else
    fail "${ver}: L5 escaped reference rc=${LAST_RC} stderr=$(cat "${CASE}/stderr")"
  fi
  printf '%s\n' '//127.0.0.1/:_authToken=${CORP_TOKEN_VAR}' > "${STUB_HOME}/alternate.npmrc"
  npm_config_userconfig="${STUB_HOME}/alternate.npmrc" CORP_TOKEN_VAR="${L5_TOKEN}" run_live_gate "${l_bin}" install
  if (( LAST_RC == 100 )) && grep -qF 'user configuration expands ${CORP_TOKEN_VAR}' "${CASE}/stderr"; then
    pass "${ver}: L5 caller-selected npmrc cannot grant variable names"
  else
    fail "${ver}: L5 caller-selected npmrc rc=${LAST_RC}"
  fi
  for selector_trial in unmarked agent unchecked; do
    setup_live_case "${tag}_l5_global_selector_${selector_trial}" || exit 1
    "${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
      --id corp --ecosystem npm --origin "${ORIGIN1}" --namespace '@corp/*' >/dev/null || exit 1
    printf '{"name":"selected-global-app","version":"1.0.0"}\n' > "${PROJ}/package.json"
    printf '@corp:registry=%s/\n//127.0.0.1:%s/api/packages/org/npm/:_authToken=${CORP_TOKEN_VAR}\n' \
      "${ORIGIN1}" "${PORT1}" > "${STUB_HOME}/selected-global.npmrc"
    if [[ "${selector_trial}" == unchecked ]]; then
      mutate_audit --disable-global-authority || exit 1
    fi
    reset_req_log
    (
      # Exercise globalconfig on its own, without the isolation helper's
      # explicit prefix overriding the authority decision.
      unset npm_config_prefix NPM_CONFIG_PREFIX
      selector_agent=""
      [[ "${selector_trial}" != agent ]] || selector_agent=1
      LIVE_GATE_AGENT="${selector_agent}" npm_config_globalconfig="${STUB_HOME}/selected-global.npmrc" \
        CORP_TOKEN_VAR="${L5_TOKEN}" run_live_secret_watch "${l_bin}" install @corp/auth-only@1.0.0
      exit "${LAST_RC}"
    )
    selector_rc=$?
    if [[ "${selector_trial}" == unchecked ]]; then
      restore_audit
      if (( selector_rc == 0 )) && [[ -f "${PROJ}/node_modules/@corp/auth-only/package.json" ]] \
        && jq -se 'any(.[]; .auth_present and .status == 200 and (.decoded_path | endswith("/auth-only-1.0.0.tgz")))' "${REQ_LOG}" >/dev/null; then
        pass "${ver}: L5 disabling global authority lets the selected file authenticate"
      else
        fail "${ver}: L5 global authority mutation did not reach authenticated publication (rc=${selector_rc})"
      fi
    elif (( selector_rc == 100 )) && [[ ! -s "${REQ_LOG}" && -f "${CASE}/leak-check" && ! -s "${CASE}/leak-check" ]] \
      && [[ "$(grep -c '^safe: BLOCKED ' "${CASE}/stderr")" == 1 ]] \
      && [[ "$(tail -n1 "${CASE}/stderr")" == 'safe: BLOCKED npm install [lane: project] — '*':_authToken '*"global configuration expands \${CORP_TOKEN_VAR}"*'; details: safe explain' ]] \
      && ! grep -ralF -f <(printf '%s\n' "${L5_TOKEN}") "${CASE}" "${REQ_LOG}" >/dev/null; then
      pass "${ver}: L5 caller-selected global npmrc cannot grant a credential (${selector_trial})"
    else
      fail "${ver}: L5 caller-selected global npmrc did not refuse safely (${selector_trial}, rc=${selector_rc})$(unexpected_reqs_detail)"
    fi
  done
  for test_marker in '' 1; do
    printf '%s\n' 'node-options=--title=550e8400-e29b-41d4-a716-446655440000' > "${STUB_HOME}/.npmrc"
    SAFE_TEST_PTY_AGENT="${test_marker}" run_live_pty "${l_bin}" '' install
    if (( LAST_RC == 100 )) && grep -q 'start-up setting node-options' "${CASE}/pty.out" && ! grep -q '\[y/N\]' "${CASE}/pty.out"; then
      pass "${ver}: L5 startup setting refuses without a prompt (CLAUDECODE=${test_marker:-unset})"
    else
      fail "${ver}: L5 startup PTY rc=${LAST_RC} (CLAUDECODE=${test_marker:-unset})"
    fi
  done
  : > "${STUB_HOME}/.npmrc"
  npm_config_https_proxy='http://u:${CORP_TOKEN_VAR}@127.0.0.1/' run_live_gate "${l_bin}" install
  if (( LAST_RC == 100 )) && grep -qF 'https-proxy in the env configuration expands ${CORP_TOKEN_VAR}' "${CASE}/stderr"; then
    pass "${ver}: L5 env layer cannot expand a credential"
  else
    fail "${ver}: L5 env layer rc=${LAST_RC} stderr=$(cat "${CASE}/stderr")"
  fi
  run_live_gate "${l_bin}" install '--os=${CORP_TOKEN_VAR}'
  if (( LAST_RC == 100 )) && grep -qF 'os in the cli configuration expands ${CORP_TOKEN_VAR}' "${CASE}/stderr"; then
    pass "${ver}: L5 CLI layer cannot expand a credential"
  else
    fail "${ver}: L5 CLI layer rc=${LAST_RC} stderr=$(cat "${CASE}/stderr")"
  fi
  printf 'save-exact=${CORP_TOKEN_VAR}\n' > "${PROJ}/.npmrc"
  run_live_gate "${l_bin}" install
  if (( LAST_RC == 100 )) && grep -qE 'interpolation|expansion' "${CASE}/stderr"; then
    pass "${ver}: L5 project npmrc cannot expand a credential"
  else
    fail "${ver}: L5 project npmrc rc=${LAST_RC} stderr=$(cat "${CASE}/stderr")"
  fi

  # Interpose only at binder entry, after the audit read the old npmrc.
  # The wrapper changes the scratch home and execs the real binder with its
  # arguments and descriptors intact.
  for stage_trial in unmarked agent unchecked; do
    setup_live_case "${tag}_l5_stage_${stage_trial}" || exit 1
    "${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
      --id corp --ecosystem npm --origin "${ORIGIN1}" --namespace '@corp/*' >/dev/null || exit 1
    printf '@corp:registry=%s/\n' "${ORIGIN1}" > "${STUB_HOME}/.npmrc"
    printf '{"name":"stage-app","version":"1.0.0"}\n' > "${PROJ}/package.json"
    cp -- "${PROJ}/package.json" "${CASE}/original-manifest"
    if [[ -n "${SAFE_TEST_PORT:-}" ]]; then
      printf '#!/bin/bash\nprintf "fetch-retries=7\\n" >> "${0%%/*}/home/.npmrc"\n' > "${CASE}/edit-npmrc"
      chmod +x "${CASE}/edit-npmrc"
      printf 'lane_at.bind=run:%s\n' "${CASE}/edit-npmrc" >> "${LAYOUT}/safe-test-seams"
    else
      mv -- "${LAYOUT}/safe-core" "${LAYOUT}/safe-core.real"
      cat > "${LAYOUT}/safe-core" <<'STUB'
#!/bin/bash
if [[ "$1" == project-bind ]]; then
  printf 'fetch-retries=7\n' >> "${0%/*}/../home/.npmrc" || exit 98
fi
exec "${0}.real" "$@"
STUB
      chmod +x "${LAYOUT}/safe-core"
    fi
    if [[ "${stage_trial}" == unchecked ]]; then
      mutate_audit --disable-stage || exit 1
    fi
    stage_agent=""
    [[ "${stage_trial}" != agent ]] || stage_agent=1
    LIVE_GATE_AGENT="${stage_agent}" run_live_gate "${l_bin}" install @corp/lib@1.0.0
    if [[ "${stage_trial}" == unchecked ]]; then
      restore_audit
      if (( LAST_RC == 0 )) && [[ -f "${PROJ}/node_modules/@corp/lib/package.json" ]]; then
        pass "${ver}: L5 disabling the staging recheck lets the changed npmrc install"
      else
        fail "${ver}: L5 staging recheck mutation did not reach publication, rc=${LAST_RC}"
      fi
    elif (( LAST_RC == 100 )) && grep -qx 'fetch-retries=7' "${STUB_HOME}/.npmrc" \
      && grep -qF 'npm staging configuration differs from the checked configuration' "${CASE}/stderr" \
      && [[ "$(grep -c '^safe: BLOCKED ' "${CASE}/stderr")" == 1 ]] \
      && [[ "$(tail -n1 "${CASE}/stderr")" == 'safe: BLOCKED npm install [lane: project] — '*'; details: safe explain' ]] \
      && [[ ! -e "${PROJ}/node_modules" && ! -e "${PROJ}/package-lock.json" ]] \
      && cmp -s "${PROJ}/package.json" "${CASE}/original-manifest"; then
      pass "${ver}: L5 staging rejects a user npmrc changed before binding (${stage_trial})"
    else
      fail "${ver}: L5 staging change (${stage_trial}) rc=${LAST_RC} stderr=$(cat "${CASE}/stderr")"
    fi
  done

  # L7 (where this lane meets workspaces, ticket 1654): a workspace one of whose members is itself named in the
  # registered namespace, and a private package added to another member, through the whole gate with the real npm.
  setup_live_case "${tag}_l7_workspace" || exit 1
  "${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
    --id corp --ecosystem npm --origin "${ORIGIN1}" --namespace '@corp/*' >/dev/null || exit 1
  printf '@corp:registry=%s/\n' "${ORIGIN1}" > "${PROJ}/.npmrc"
  mkdir -p "${PROJ}/packages/ui" "${PROJ}/packages/web"
  printf '{"name":"ws-live","version":"1.0.0","workspaces":["packages/*"]}\n' > "${PROJ}/package.json"
  printf '{"name":"@corp/ui","version":"1.0.0"}\n' > "${PROJ}/packages/ui/package.json"
  printf '{"name":"web","version":"1.0.0","dependencies":{"@corp/ui":"1.0.0"}}\n' > "${PROJ}/packages/web/package.json"
  commit_live
  : > "${MARKS}"; : > "${REQ_LOG}"; : > "${LOG}"
  run_live_gate "${l_bin}" install -w web @corp/lib@1.0.0
  if (( LAST_RC == 0 )) \
    && [[ -f "${PROJ}/node_modules/@corp/lib/package.json" ]] \
    && [[ -L "${PROJ}/node_modules/@corp/ui" && "$(realpath -- "${PROJ}/node_modules/@corp/ui")" == "$(realpath -- "${PROJ}/packages/ui")" ]] \
    && jq -e '.dependencies["@corp/lib"] != null' "${PROJ}/packages/web/package.json" >/dev/null 2>&1 \
    && [[ "$(cat "${PROJ}/packages/ui/package.json")" == '{"name":"@corp/ui","version":"1.0.0"}' ]] \
    && [[ ! -s "${MARKS}" ]] \
    && grep -q "ALLOWED_VIA_PRIVATE_REGISTRY.*registry=corp origin=${ORIGIN1} name=@corp/lib version=1.0.0" "${RUN_DATA}/audit.log" \
    && ! grep -q 'name=@corp/ui' "${RUN_DATA}/audit.log" \
    && assert_no_public_name '@corp/lib' && assert_no_public_name '@corp/ui' \
    && grep -q '^OSV_LOCK' "${LOG}" && ! grep -E '^OSV_LOCK' "${LOG}" | grep -q '@corp/' \
    && ! grep '"server": "second"' "${REQ_LOG}" | grep -q '@corp' \
    && grep -q '3 private-registry lockfile entry(ies) omitted from npm scanners' "${CASE}/stderr"; then
    pass "${ver}: L7 a private package added to a member of a workspace that has a member in the registered namespace: served, the member is no private artifact, neither name reaches public evidence or osv-scanner"
  else
    fail "${ver}: L7 rc=${LAST_RC} marks=$(cat "${MARKS}") stderr=$(cat "${CASE}/stderr") log=$(cat "${LOG}") reqs=$(cat "${REQ_LOG}") audit=$(cat "${RUN_DATA}/audit.log" 2>/dev/null)"
  fi

  # L7b: the scan of such a workspace on the wire, with the real npm audit against the loopback registry. A member's
  # public dependency is asked about; the private package and the member named in the namespace are not. The control
  # is the same project before the registry is registered: npm then names what the filter keeps in.
  setup_live_case "${tag}_l7b_workspace_scan_wire" || exit 1
  mkdir -p "${PROJ}/packages/ui" "${PROJ}/packages/web"
  printf '{"name":"ws-wire","version":"1.0.0","workspaces":["packages/*"]}\n' > "${PROJ}/package.json"
  printf '{"name":"@corp/ui","version":"1.0.0"}\n' > "${PROJ}/packages/ui/package.json"
  printf '{"name":"web","version":"1.0.0","dependencies":{"pub":"1.0.0","@corp/lib":"1.0.0","@corp/ui":"1.0.0"}}\n' > "${PROJ}/packages/web/package.json"
  cat > "${PROJ}/package-lock.json" <<JSON
{
  "name": "ws-wire", "version": "1.0.0", "lockfileVersion": 3, "requires": true,
  "packages": {
    "": {"name": "ws-wire", "version": "1.0.0", "workspaces": ["packages/*"]},
    "node_modules/@corp/lib": {"version": "1.0.0", "resolved": "${ORIGIN1}/@corp/lib/-/lib-1.0.0.tgz", "integrity": "${CORP_SRI}"},
    "node_modules/@corp/ui": {"resolved": "packages/ui", "link": true},
    "node_modules/pub": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/pub/-/pub-1.0.0.tgz", "integrity": "${CORP_SRI}"},
    "node_modules/web": {"resolved": "packages/web", "link": true},
    "packages/ui": {"name": "@corp/ui", "version": "1.0.0"},
    "packages/web": {"version": "1.0.0", "dependencies": {"pub": "1.0.0", "@corp/lib": "1.0.0", "@corp/ui": "1.0.0"}}
  }
}
JSON
  for l7b_mode in control filtered; do
    l7b_flag=()
    if [[ "${l7b_mode}" == filtered ]]; then
      l7b_flag=(--filter-private-npm)
      "${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
        --id corp --ecosystem npm --origin "${ORIGIN1}" --namespace '@corp/*' >/dev/null || exit 1
    fi
    : > "${REQ_LOG}"; : > "${LOG}"
    scan_rc=0
    (
      cd "${PROJ}" || exit 125
      env -u SSL_CERT_FILE HOME="${STUB_HOME}" PATH="${node_dir}/bin:/usr/local/bin:/usr/bin:/bin" \
        STUB_LOG="${LOG}" npm_config_registry="http://127.0.0.1:${PORT2}/" npm_config_update_notifier=false \
        "${LAYOUT}/safe-audit.real" repo-audit . --deps-only --allow-missing-tools "${l7b_flag[@]}" --result-out "${CASE}/scan-${l7b_mode}.json"
    ) >"${CASE}/scan-${l7b_mode}.out" 2>"${CASE}/scan-${l7b_mode}.err" </dev/null || scan_rc=$?
    cp -- "${REQ_LOG}" "${CASE}/reqs-${l7b_mode}.jsonl"
    cp -- "${LOG}" "${CASE}/log-${l7b_mode}"
    printf '%s\n' "${scan_rc}" > "${CASE}/rc-${l7b_mode}"
  done
  l7b_posted() { # <mode> <name>: 0 when the real npm audit named <name> in a bulk advisory request of that run
    jq -se --arg n "$2" 'any(.[]; .method == "POST" and ((.body // "{}") | fromjson? | has($n)))' "${CASE}/reqs-$1.jsonl" >/dev/null 2>&1
  }
  if [[ "$(cat "${CASE}/rc-control")" == 0 && "$(cat "${CASE}/rc-filtered")" == 0 ]] \
    && l7b_posted control '@corp/lib' && l7b_posted control pub \
    && jq -e '.private_npm_filter.filtered == true and .private_npm_filter.omitted == 3' "${CASE}/scan-filtered.json" >/dev/null 2>&1 \
    && l7b_posted filtered pub \
    && ! grep -q '@corp' "${CASE}/reqs-filtered.jsonl" \
    && grep -E '^OSV_LOCK' "${CASE}/log-filtered" | grep -q '"pub"' \
    && ! grep -E '^OSV_LOCK' "${CASE}/log-filtered" | grep -q '@corp/'; then
    pass "${ver}: L7b the scan of a workspace on the wire: the real npm audit still asks about a member's public dependency and names neither the private package nor the member of the namespace (before the registry is registered it names the private package)"
  else
    fail "${ver}: L7b rc=$(cat "${CASE}/rc-control")/$(cat "${CASE}/rc-filtered") control=$(cat "${CASE}/reqs-control.jsonl") filtered=$(cat "${CASE}/reqs-filtered.jsonl") doc=$(jq -c '.private_npm_filter' "${CASE}/scan-filtered.json" 2>/dev/null) osv=$(grep -E '^OSV_LOCK' "${CASE}/log-filtered" | cut -c1-600)"
  fi

  # L6: Condition 5 negative check — broken @npmcli/config exits non-zero (3), never empty scoped map
  broken_dir="${WORK}/${tag}_broken_npm"
  mkdir -p "${broken_dir}/node_modules/@npmcli/config/lib"
  printf 'throw new Error("boom")\n' > "${broken_dir}/node_modules/@npmcli/config/index.js"
  printf 'throw new Error("boom")\n' > "${broken_dir}/node_modules/@npmcli/config/lib/definitions.js"
  probe_js="${WORK}/${tag}_probe.cjs"
  # the compiled lane reads the scopes with the rest of the configuration, and takes any status but 0 for a reading that failed
  broken_mode=registries broken_rc=3
  ! lane_compiled || broken_mode=config-discover broken_rc=1
  lane_step write_probe_script "${probe_js}"
  probe_out=""
  probe_rc=0
  probe_out="$(printf '{"argv":["ci"]}' | "${node_dir}/bin/node" "${probe_js}" "${broken_dir}" "${broken_mode}" 2>/dev/null)" || probe_rc=$?
  if (( probe_rc == broken_rc )) && [[ -z "${probe_out}" ]]; then
    pass "${ver}: L6 broken @npmcli/config exits ${broken_rc} with empty stdout (never 'no scope mapped')"
  else
    fail "${ver}: L6 probe_rc=${probe_rc} probe_out=${probe_out}"
  fi

  # L8 (ticket 2831): safe doctor project-lane readiness + real-loader agreement table.
  # Every row runs BOTH safe doctor (text + JSON) and the lane (npm ci --dry-run on a
  # clean committed project) on the same layout and state, asserting the lane refuses
  # iff doctor says not_ready, with the exact same cause detail and key, and zero leaks.
  setup_live_case "${tag}_l8_doctor_readiness" || exit 1
  printf '{"name":"l8-agree-app","version":"1.0.0"}\n' > "${PROJ}/package.json"
  printf '{"name":"l8-agree-app","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"l8-agree-app","version":"1.0.0"}}}\n' > "${PROJ}/package-lock.json"
  commit_live
  doc_cwd="${CASE}/doc-cwd"
  mkdir -p "${doc_cwd}"
  doc_run() {
    local mode="$1"; shift
    local out_f="${CASE}/doc-${mode}.out" err_f="${CASE}/doc-${mode}.err" rc=0
    (
      cd "${doc_cwd}" || exit 125
      env -i PATH="${l_bin}:/usr/bin:/bin" HOME="${STUB_HOME}" "$@" \
        "${LAYOUT}/safe" doctor $([[ "${mode}" == json ]] && printf -- '--json')
    ) >"${out_f}" 2>"${err_f}" </dev/null || rc=$?
    DOC_RC="${rc}"
    DOC_OUT="$(cat "${out_f}")"
    DOC_ERR="$(cat "${err_f}")"
  }
  l8_lane_run() {
    local out_f="${CASE}/l8-lane.out" err_f="${CASE}/l8-lane.err" rc=0
    (
      cd "${PROJ}" || exit 125
      env -i PATH="${l_bin}:/usr/bin:/bin" HOME="${STUB_HOME}" "$@" \
        "${LAYOUT}/safe" gate npm -- ci --dry-run
    ) >"${out_f}" 2>"${err_f}" </dev/null || rc=$?
    L8_LANE_RC="${rc}"
    L8_LANE_OUT="$(cat "${out_f}")"
    L8_LANE_ERR="$(cat "${err_f}")"
  }

  # L8a: clean machine -> doctor ready AND lane serves (same with and without CLAUDECODE=1)
  : > "${STUB_HOME}/.npmrc"
  for doc_marker in "" "1"; do
    doc_env=()
    [[ -z "${doc_marker}" ]] || doc_env=(CLAUDECODE="${doc_marker}")
    doc_run json "${doc_env[@]}"
    doc_json="${DOC_OUT}"; doc_jrc="${DOC_RC}"
    doc_run text "${doc_env[@]}"
    l8_lane_run "${doc_env[@]}"
    if (( doc_jrc == 0 && DOC_RC == 0 && L8_LANE_RC == 0 )) \
      && jq -e --arg v "${ver}" '
        .features.npm_project_lane == "on"
        and .features.npm_project_lane_readiness.state == "ready"
        and .features.npm_project_lane_readiness.ready == true
        and .features.npm_project_lane_readiness.npm_version == $v
        and (.features.npm_project_lane_readiness.causes | length == 0)
      ' <<<"${doc_json}" >/dev/null 2>&1 \
      && grep -Fq "  npm project lane: on, ready (npm ${ver})" <<<"${DOC_OUT}" \
      && [[ -z "$(find "${doc_cwd}" -mindepth 1 2>/dev/null)" ]]; then
      pass "${ver}: L8a clean user npmrc reads ready and lane serves (CLAUDECODE=${doc_marker:-unset})"
    else
      fail "${ver}: L8a rc=${doc_jrc}/${DOC_RC}/lane=${L8_LANE_RC} (CLAUDECODE=${doc_marker:-unset}) readiness=$(jq -c '.features.npm_project_lane_readiness' <<<"${doc_json}" 2>/dev/null) lane_err=$(tail -n 3 <<<"${L8_LANE_ERR}" | tr '\n' '~')"
    fi
  done

  # L8j (ticket 1641): a display setting of the caller's npm configuration (colour always, log level silent), from the environment or
  # from the user npmrc -> doctor ready AND lane serves. The lane puts its own display flags on the projection and on its check of the
  # frozen installation; the settings npm derives from them (logColor, silent) then differ between the phases, and that difference is
  # the lane's own, not the caller's configuration changing under it.
  for l8j_form in env:npm_config_color=always env:npm_config_loglevel=silent npmrc:color=always npmrc:loglevel=silent; do
    : > "${STUB_HOME}/.npmrc"
    doc_env=()
    if [[ "${l8j_form}" == env:* ]]; then doc_env=("${l8j_form#env:}"); else printf '%s\n' "${l8j_form#npmrc:}" > "${STUB_HOME}/.npmrc"; fi
    doc_run json "${doc_env[@]}"
    doc_json="${DOC_OUT}"; doc_jrc="${DOC_RC}"
    l8_lane_run "${doc_env[@]}"
    if (( doc_jrc == 0 && L8_LANE_RC == 0 )) \
      && jq -e '.features.npm_project_lane_readiness.state == "ready"' <<<"${doc_json}" >/dev/null 2>&1 \
      && ! grep -q 'BLOCKED' <<<"${L8_LANE_ERR}"; then
      pass "${ver}: L8j display setting ${l8j_form} reads ready and lane serves"
    else
      fail "${ver}: L8j ${l8j_form} rc=${doc_jrc}/lane=${L8_LANE_RC} readiness=$(jq -c '.features.npm_project_lane_readiness' <<<"${doc_json}" 2>/dev/null) lane_err=$(tail -n 3 <<<"${L8_LANE_ERR}" | tr '\n' '~')"
    fi
  done
  : > "${STUB_HOME}/.npmrc"

  # L8b: start-up setting hidden by npm's redaction (node-options=--title=<uuid>) -> doctor not_ready AND lane refuses with same detail/key
  doc_uuid="7c4a9b1e-3d2f-4e8a-9b1c-5f6e7d8c9a0b"
  printf 'node-options=--title=%s\n' "${doc_uuid}" > "${STUB_HOME}/.npmrc"
  doc_run json
  doc_json="${DOC_OUT}"; doc_jerr="${DOC_ERR}"; doc_jrc="${DOC_RC}"
  doc_run text
  l8_lane_run
  l8_detail="$(jq -r '.features.npm_project_lane_readiness.causes[0].detail // ""' <<<"${doc_json}" 2>/dev/null)"
  if (( doc_jrc == 0 && DOC_RC == 0 && L8_LANE_RC == 100 )) \
    && jq -e '
      .features.npm_project_lane_readiness
      | .state == "not_ready" and .ready == false
      and any(.causes[]; .code == "startup" and .key == "node-options" and .layer == "user")
      and all(.causes[]; (.remedy | contains("install.project_lane") | not) and (.remedy | contains("one-shot-project") | not))
    ' <<<"${doc_json}" >/dev/null 2>&1 \
    && [[ -n "${l8_detail}" ]] && grep -Fq "${l8_detail}" <<<"${L8_LANE_ERR}" \
    && grep -Fq '  npm project lane: on, NOT READY for this machine' <<<"${DOC_OUT}" \
    && grep -Fq 'node-options' <<<"${DOC_OUT}" \
    && grep -Fq 'docs/configuration.md ("The npm project lane: where each refusal leaves the operator")' <<<"${DOC_OUT}" \
    && ! grep -Fq 'install.project_lane' <<<"${DOC_OUT}" \
    && ! grep -Fq "${doc_uuid}" <<<"${doc_json}${doc_jerr}${DOC_OUT}${DOC_ERR}${L8_LANE_OUT}${L8_LANE_ERR}"; then
    pass "${ver}: L8b hidden start-up setting (node-options) agrees between doctor and lane, hides value"
  else
    fail "${ver}: L8b rc=${doc_jrc}/${DOC_RC}/lane=${L8_LANE_RC} readiness=$(jq -c '.features.npm_project_lane_readiness' <<<"${doc_json}" 2>/dev/null) lane_err=$(tail -n 3 <<<"${L8_LANE_ERR}" | tr '\n' '~')"
  fi

  # L8c: reference to a control variable (${PWD}) -> doctor not_ready AND lane refuses with same detail/redacted key
  printf '//127.0.0.1:%s/api/packages/org/npm/:_authToken=${PWD}\n' "${PORT1}" > "${STUB_HOME}/.npmrc"
  doc_run json
  doc_json="${DOC_OUT}"; doc_jrc="${DOC_RC}"
  doc_run text
  l8_lane_run
  l8_detail="$(jq -r '.features.npm_project_lane_readiness.causes[0].detail // ""' <<<"${doc_json}" 2>/dev/null)"
  l8_detail_lane="$(printf '%s\n' "${l8_detail}" | "${LAYOUT}/safe-core" lane-redact 2>/dev/null)"
  l8_want_key="//127.0.0.1:${PORT1}/.../:_authToken"
  if (( doc_jrc == 0 && DOC_RC == 0 && L8_LANE_RC == 100 )) \
    && jq -e --arg k "${l8_want_key}" '
      .features.npm_project_lane_readiness
      | .state == "not_ready" and .ready == false
      and any(.causes[]; .code == "control_variable" and .key == $k and .variable == "PWD" and .layer == "user" and (.detail | contains("(use another variable name)")))
    ' <<<"${doc_json}" >/dev/null 2>&1 \
    && [[ -n "${l8_detail_lane}" ]] && grep -Fq "${l8_detail_lane}" <<<"${L8_LANE_ERR}" \
    && grep -Fq "${l8_want_key}" <<<"${L8_LANE_ERR}" \
    && grep -Fq '${PWD}' <<<"${DOC_OUT}" \
    && grep -Fq '(use another variable name)' <<<"${DOC_OUT}"; then
    pass "${ver}: L8c control variable reference (\${PWD}) agrees between doctor and lane with redacted path key"
  else
    fail "${ver}: L8c rc=${doc_jrc}/${DOC_RC}/lane=${L8_LANE_RC} readiness=$(jq -c '.features.npm_project_lane_readiness' <<<"${doc_json}" 2>/dev/null) lane_err=$(tail -n 3 <<<"${L8_LANE_ERR}" | tr '\n' '~')"
  fi

  # L8d: environment-backed credential in user npmrc, set or unset -> doctor ready AND lane serves, never leaks secret
  doc_secret="MADEUP_LIVE_DOCTOR_SECRET_84a1b2"
  printf '//127.0.0.1:%s/api/packages/org/npm/:_authToken=${CORP_TOKEN_VAR}\n' "${PORT1}" > "${STUB_HOME}/.npmrc"
  doc_run json CORP_TOKEN_VAR="${doc_secret}"
  doc_json="${DOC_OUT}"; doc_jerr="${DOC_ERR}"; doc_jrc="${DOC_RC}"
  doc_run text CORP_TOKEN_VAR="${doc_secret}"
  l8_lane_run CORP_TOKEN_VAR="${doc_secret}"
  if (( doc_jrc == 0 && DOC_RC == 0 && L8_LANE_RC == 0 )) \
    && jq -e --arg v "${ver}" '.features.npm_project_lane_readiness | .state == "ready" and .ready == true and .npm_version == $v and (.causes | length == 0)' <<<"${doc_json}" >/dev/null 2>&1 \
    && ! grep -Fq "${doc_secret}" <<<"${doc_json}${doc_jerr}${DOC_OUT}${DOC_ERR}${L8_LANE_OUT}${L8_LANE_ERR}"; then
    pass "${ver}: L8d env-referenced credential in user npmrc (set) reads ready, lane serves, hides value"
  else
    fail "${ver}: L8d (set) rc=${doc_jrc}/${DOC_RC}/lane=${L8_LANE_RC} readiness=$(jq -c '.features.npm_project_lane_readiness' <<<"${doc_json}" 2>/dev/null)"
  fi
  doc_run json
  doc_json="${DOC_OUT}"; doc_jrc="${DOC_RC}"
  doc_run text
  l8_lane_run
  if (( doc_jrc == 0 && DOC_RC == 0 && L8_LANE_RC == 0 )) \
    && jq -e --arg v "${ver}" '.features.npm_project_lane_readiness | .state == "ready" and .ready == true and .npm_version == $v and (.causes | length == 0)' <<<"${doc_json}" >/dev/null 2>&1; then
    pass "${ver}: L8d env-referenced credential in user npmrc (unset) reads ready and lane serves"
  else
    fail "${ver}: L8d (unset) rc=${doc_jrc}/${DOC_RC}/lane=${L8_LANE_RC} readiness=$(jq -c '.features.npm_project_lane_readiness' <<<"${doc_json}" 2>/dev/null)"
  fi

  # L8e: conventional ${NPM_TOKEN} reference in user npmrc -> doctor ready AND lane serves (set and unset), never leaks secret
  doc_npm_token="MADEUP_NPM_TOKEN_SECRET_62f4e1"
  printf '//127.0.0.1:%s/api/packages/org/npm/:_authToken=${NPM_TOKEN}\n' "${PORT1}" > "${STUB_HOME}/.npmrc"
  doc_run json NPM_TOKEN="${doc_npm_token}"
  doc_json="${DOC_OUT}"; doc_jerr="${DOC_ERR}"; doc_jrc="${DOC_RC}"
  doc_run text NPM_TOKEN="${doc_npm_token}"
  l8_lane_run NPM_TOKEN="${doc_npm_token}"
  if (( doc_jrc == 0 && DOC_RC == 0 && L8_LANE_RC == 0 )) \
    && jq -e --arg v "${ver}" '.features.npm_project_lane_readiness | .state == "ready" and .ready == true and .npm_version == $v and (.causes | length == 0)' <<<"${doc_json}" >/dev/null 2>&1 \
    && grep -Fq "  npm project lane: on, ready (npm ${ver})" <<<"${DOC_OUT}" \
    && ! grep -Fq "${doc_npm_token}" <<<"${doc_json}${doc_jerr}${DOC_OUT}${DOC_ERR}${L8_LANE_OUT}${L8_LANE_ERR}"; then
    pass "${ver}: L8e \${NPM_TOKEN} in user npmrc (set) reads ready, lane serves, hides value"
  else
    fail "${ver}: L8e (set) rc=${doc_jrc}/${DOC_RC}/lane=${L8_LANE_RC} readiness=$(jq -c '.features.npm_project_lane_readiness' <<<"${doc_json}" 2>/dev/null)"
  fi
  doc_run json
  doc_json="${DOC_OUT}"; doc_jrc="${DOC_RC}"
  l8_lane_run
  if (( doc_jrc == 0 && L8_LANE_RC == 0 )) \
    && jq -e --arg v "${ver}" '.features.npm_project_lane_readiness | .state == "ready" and .ready == true and .npm_version == $v and (.causes | length == 0)' <<<"${doc_json}" >/dev/null 2>&1; then
    pass "${ver}: L8e \${NPM_TOKEN} in user npmrc (unset) reads ready and lane serves"
  else
    fail "${ver}: L8e (unset) rc=${doc_jrc}/lane=${L8_LANE_RC} readiness=$(jq -c '.features.npm_project_lane_readiness' <<<"${doc_json}" 2>/dev/null)"
  fi

  # L8f: globalconfig= in user npmrc -> doctor not_ready AND lane refuses with same detail/key, hides path
  doc_gc_marker="MADEUP_GLOBALCFG_PATH_91a8d2"
  printf 'globalconfig=/madeup/%s/npmrc\n' "${doc_gc_marker}" > "${STUB_HOME}/.npmrc"
  doc_run json
  doc_json="${DOC_OUT}"; doc_jerr="${DOC_ERR}"; doc_jrc="${DOC_RC}"
  doc_run text
  l8_lane_run
  l8_detail="$(jq -r '.features.npm_project_lane_readiness.causes[0].detail // ""' <<<"${doc_json}" 2>/dev/null)"
  if (( doc_jrc == 0 && DOC_RC == 0 && L8_LANE_RC == 100 )) \
    && jq -e '
      .features.npm_project_lane_readiness
      | .state == "not_ready" and .ready == false
      and any(.causes[]; .code == "startup" and .key == "globalconfig" and .layer == "user")
    ' <<<"${doc_json}" >/dev/null 2>&1 \
    && [[ -n "${l8_detail}" ]] && grep -Fq "${l8_detail}" <<<"${L8_LANE_ERR}" \
    && grep -Fq 'globalconfig' <<<"${DOC_OUT}" \
    && ! grep -Fq "${doc_gc_marker}" <<<"${doc_json}${doc_jerr}${DOC_OUT}${DOC_ERR}${L8_LANE_OUT}${L8_LANE_ERR}"; then
    pass "${ver}: L8f globalconfig= in user npmrc agrees between doctor and lane, names globalconfig"
  else
    fail "${ver}: L8f rc=${doc_jrc}/${DOC_RC}/lane=${L8_LANE_RC} readiness=$(jq -c '.features.npm_project_lane_readiness' <<<"${doc_json}" 2>/dev/null) lane_err=$(tail -n 3 <<<"${L8_LANE_ERR}" | tr '\n' '~')"
  fi

  # L8g: absolute npm_config_globalconfig naming a scratch file holding a credential reference -> doctor not_ready AND lane refuses with same detail/redacted key
  : > "${STUB_HOME}/.npmrc"
  doc_alt_global="${CASE}/alt-global-npmrc"
  doc_alt_secret="MADEUP_ALT_GLOBAL_TOKEN_53c9b7"
  printf '//127.0.0.1:%s/api/packages/org/npm/:_authToken=${ALT_GLOBAL_TOKEN}\n' "${PORT1}" > "${doc_alt_global}"
  doc_run json npm_config_globalconfig="${doc_alt_global}" ALT_GLOBAL_TOKEN="${doc_alt_secret}"
  doc_json="${DOC_OUT}"; doc_jerr="${DOC_ERR}"; doc_jrc="${DOC_RC}"
  doc_run text npm_config_globalconfig="${doc_alt_global}" ALT_GLOBAL_TOKEN="${doc_alt_secret}"
  l8_lane_run npm_config_globalconfig="${doc_alt_global}" ALT_GLOBAL_TOKEN="${doc_alt_secret}"
  l8_detail="$(jq -r '.features.npm_project_lane_readiness.causes[0].detail // ""' <<<"${doc_json}" 2>/dev/null)"
  l8_detail_lane="$(printf '%s\n' "${l8_detail}" | "${LAYOUT}/safe-core" lane-redact 2>/dev/null)"
  l8_want_key="//127.0.0.1:${PORT1}/.../:_authToken"
  if (( doc_jrc == 0 && DOC_RC == 0 && L8_LANE_RC == 100 )) \
    && jq -e --arg k "${l8_want_key}" '
      .features.npm_project_lane_readiness
      | .state == "not_ready" and .ready == false
      and any(.causes[]; .code == "alternate_config" and .key == $k and .variable == "ALT_GLOBAL_TOKEN" and .layer == "global")
    ' <<<"${doc_json}" >/dev/null 2>&1 \
    && [[ -n "${l8_detail_lane}" ]] && grep -Fq "${l8_detail_lane}" <<<"${L8_LANE_ERR}" \
    && grep -Fq "${l8_want_key}" <<<"${L8_LANE_ERR}" \
    && grep -Fq "${l8_want_key}" <<<"${DOC_OUT}" \
    && grep -Fq '${ALT_GLOBAL_TOKEN}' <<<"${DOC_OUT}" \
    && ! grep -Fq "${doc_alt_secret}" <<<"${doc_json}${doc_jerr}${DOC_OUT}${DOC_ERR}${L8_LANE_OUT}${L8_LANE_ERR}"; then
    pass "${ver}: L8g npm_config_globalconfig credential ref agrees between doctor and lane, hides value"
  else
    fail "${ver}: L8g rc=${doc_jrc}/${DOC_RC}/lane=${L8_LANE_RC} readiness=$(jq -c '.features.npm_project_lane_readiness' <<<"${doc_json}" 2>/dev/null) lane_err=$(tail -n 3 <<<"${L8_LANE_ERR}" | tr '\n' '~')"
  fi

  # L8h (F1): secret token in the path of a registry key -> redacted to //host/.../:setting in BOTH doctor (text + JSON) and lane refusal
  doc_key_path_tok="MADEUP_KEY_PATH_SECRET_8a1b2c"
  printf '//127.0.0.1:%s/%s/:_authToken=${PWD}\n' "${PORT1}" "${doc_key_path_tok}" > "${STUB_HOME}/.npmrc"
  doc_run json
  doc_json="${DOC_OUT}"; doc_jerr="${DOC_ERR}"; doc_jrc="${DOC_RC}"
  doc_run text
  l8_lane_run
  l8_detail="$(jq -r '.features.npm_project_lane_readiness.causes[0].detail // ""' <<<"${doc_json}" 2>/dev/null)"
  l8_detail_lane="$(printf '%s\n' "${l8_detail}" | "${LAYOUT}/safe-core" lane-redact 2>/dev/null)"
  l8_want_key="//127.0.0.1:${PORT1}/.../:_authToken"
  if (( doc_jrc == 0 && DOC_RC == 0 && L8_LANE_RC == 100 )) \
    && jq -e --arg k "${l8_want_key}" '
      .features.npm_project_lane_readiness
      | .state == "not_ready" and .ready == false
      and any(.causes[]; .code == "control_variable" and .key == $k and .variable == "PWD" and .layer == "user")
    ' <<<"${doc_json}" >/dev/null 2>&1 \
    && [[ -n "${l8_detail_lane}" ]] && grep -Fq "${l8_detail_lane}" <<<"${L8_LANE_ERR}" \
    && grep -Fq "${l8_want_key}" <<<"${L8_LANE_ERR}" \
    && grep -Fq "127.0.0.1:${PORT1}" <<<"${DOC_OUT}" \
    && grep -Fq "_authToken" <<<"${DOC_OUT}" \
    && grep -Fq "127.0.0.1:${PORT1}" <<<"${L8_LANE_ERR}" \
    && grep -Fq "_authToken" <<<"${L8_LANE_ERR}" \
    && ! grep -Fq "${doc_key_path_tok}" <<<"${doc_json}${doc_jerr}${DOC_OUT}${DOC_ERR}${L8_LANE_OUT}${L8_LANE_ERR}"; then
    pass "${ver}: L8h (F1) secret in key path is redacted in doctor and lane, host and setting preserved"
  else
    fail "${ver}: L8h rc=${doc_jrc}/${DOC_RC}/lane=${L8_LANE_RC} readiness=$(jq -c '.features.npm_project_lane_readiness' <<<"${doc_json}" 2>/dev/null) lane_err=$(tail -n 3 <<<"${L8_LANE_ERR}" | tr '\n' '~')"
  fi

  # L8i (F1): secret token in the user part of a registry key -> redacted to //host/:setting in BOTH doctor (text + JSON) and lane refusal
  doc_key_user_tok="MADEUP_KEY_USER_SECRET_9d3e4f"
  printf '//svc:%s@127.0.0.1:%s/:_authToken=${PWD}\n' "${doc_key_user_tok}" "${PORT1}" > "${STUB_HOME}/.npmrc"
  doc_run json
  doc_json="${DOC_OUT}"; doc_jerr="${DOC_ERR}"; doc_jrc="${DOC_RC}"
  doc_run text
  l8_lane_run
  l8_detail="$(jq -r '.features.npm_project_lane_readiness.causes[0].detail // ""' <<<"${doc_json}" 2>/dev/null)"
  l8_detail_lane="$(printf '%s\n' "${l8_detail}" | "${LAYOUT}/safe-core" lane-redact 2>/dev/null)"
  l8_want_key="//127.0.0.1:${PORT1}/:_authToken"
  if (( doc_jrc == 0 && DOC_RC == 0 && L8_LANE_RC == 100 )) \
    && jq -e --arg k "${l8_want_key}" '
      .features.npm_project_lane_readiness
      | .state == "not_ready" and .ready == false
      and any(.causes[]; .code == "control_variable" and .key == $k and .variable == "PWD" and .layer == "user")
    ' <<<"${doc_json}" >/dev/null 2>&1 \
    && [[ -n "${l8_detail_lane}" ]] && grep -Fq "${l8_detail_lane}" <<<"${L8_LANE_ERR}" \
    && grep -Fq "${l8_want_key}" <<<"${L8_LANE_ERR}" \
    && grep -Fq "127.0.0.1:${PORT1}" <<<"${DOC_OUT}" \
    && grep -Fq "_authToken" <<<"${DOC_OUT}" \
    && grep -Fq "127.0.0.1:${PORT1}" <<<"${L8_LANE_ERR}" \
    && grep -Fq "_authToken" <<<"${L8_LANE_ERR}" \
    && ! grep -Fq "${doc_key_user_tok}" <<<"${doc_json}${doc_jerr}${DOC_OUT}${DOC_ERR}${L8_LANE_OUT}${L8_LANE_ERR}"; then
    pass "${ver}: L8i (F1) secret in key userinfo is redacted in doctor and lane, host and setting preserved"
  else
    fail "${ver}: L8i rc=${doc_jrc}/${DOC_RC}/lane=${L8_LANE_RC} readiness=$(jq -c '.features.npm_project_lane_readiness' <<<"${doc_json}" 2>/dev/null) lane_err=$(tail -n 3 <<<"${L8_LANE_ERR}" | tr '\n' '~')"
  fi
done

if [[ ! -x "${MISE}/26.13.0/bin/node" || ! -x "${MISE}/26.13.0/bin/npm" ]]; then
  printf '# SKIP L5 mise bash launcher: Node 26.13.0 unavailable under %s\n' "${MISE}"
fi
if (( TESTED_VERSIONS == 0 )); then
  if [[ "${SAFE_TEST_STRICT:-}" == 1 ]] || (( FAIL )); then
    fail "no required npm runtime was tested"
    exit 1
  fi
  printf 'SKIP: neither npm 11.20.0 nor 12.2.1 installed under %s\n' "${MISE}"
  exit 0
fi

# Exercise mise's actual bash launcher with the default global npmrc of
# a relocated Node. Copying Node gives it a scratch prefix even when it
# resolves its own executable, and staging shims beside installs matches
# the version manager's real layout (ticket 2883).
if [[ -x "${MISE}/26.13.0/bin/node" && -x "${MISE}/26.13.0/bin/npm" ]]; then
  launcher_source="${MISE}/26.13.0"
  mise_data="${WORK}/mise-data"
  launcher_install="${mise_data}/installs/node/global"
  launcher_user="${mise_data}/installs/node/user"
  shim_bin="${mise_data}/shims"
  mkdir -p "${launcher_install}/"{bin,etc,lib/node_modules} "${launcher_user}/"{bin,lib/node_modules} "${shim_bin}" || exit 1
  cp --reflink=auto "${launcher_source}/bin/"{node,npm} "${launcher_install}/bin/" || exit 1
  cp -a --reflink=auto "${launcher_source}/lib/node_modules/npm" "${launcher_install}/lib/node_modules/npm" || exit 1
  cp --reflink=auto "${launcher_source}/bin/"{node,npm} "${launcher_user}/bin/" || exit 1
  cp -a --reflink=auto "${launcher_source}/lib/node_modules/npm" "${launcher_user}/lib/node_modules/npm" || exit 1
  IFS= read -r launcher_header < "${launcher_source}/bin/npm"
  if [[ "${launcher_header}" != '#!/usr/bin/env bash' && "${launcher_header}" != '#!/bin/bash' ]]; then
    fail "L5 expected mise's bash npm launcher"
    exit 1
  fi
  cat > "${shim_bin}/npm" <<'SHIM'
#!/bin/bash
# safe-gate-wrapper v1 tool=mise
exit 98
SHIM
  cat > "${shim_bin}/mise" <<'MANAGER'
#!/bin/bash
[[ "$*" == "which npm" ]] || exit 98
IFS= read -r launcher < "${0%/*}/launcher" || exit 98
printf '%s\n' "$launcher"
MANAGER
  chmod +x "${shim_bin}/"{npm,mise}

  for rc_layer in user global pwd; do
    setup_live_case "launcher-${rc_layer}" || exit 1
    "${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
      --id corp --ecosystem npm --origin "${ORIGIN1}" --namespace '@corp/*' >/dev/null || exit 1
    printf '@corp:registry=%s/\n' "${ORIGIN1}" > "${STUB_HOME}/.npmrc"
    printf '{"name":"launcher-app","version":"1.0.0"}\n' > "${PROJ}/package.json"
    auth_rc="${STUB_HOME}/.npmrc"
    auth_variable=CORP_TOKEN_VAR
    # The user/PWD cases use an install copy with no global npmrc at its prefix.
    # The global case owns its prefix and global npmrc.
    if [[ "${rc_layer}" == global ]]; then
      printf '%s/bin/npm\n' "${launcher_install}" > "${shim_bin}/launcher"
    else
      printf '%s/bin/npm\n' "${launcher_user}" > "${shim_bin}/launcher"
    fi
    : > "${launcher_install}/etc/npmrc"
    [[ "${rc_layer}" != global ]] || auth_rc="${launcher_install}/etc/npmrc"
    [[ "${rc_layer}" != pwd ]] || auth_variable=PWD
    printf '//127.0.0.1:%s/api/packages/org/npm/:_authToken=${%s}\n' "${PORT1}" "${auth_variable}" >> "${auth_rc}"
    reset_req_log
    (
      # The isolation helper pins a scratch prefix for general npm tests.
      # This case needs npm to derive its global prefix from the actual Node.
      unset npm_config_prefix NPM_CONFIG_PREFIX
      CORP_TOKEN_VAR="${L5_TOKEN}" run_live_secret_watch "${shim_bin}" install @corp/auth-only@1.0.0
      exit "${LAST_RC}"
    )
    LAST_RC=$?
    if [[ "${rc_layer}" == pwd ]]; then
      if (( LAST_RC == 100 )) && [[ ! -s "${REQ_LOG}" ]] && grep -qF 'expands ${PWD}' "${CASE}/stderr" \
        && ! grep -ralF -f <(printf '%s\n' "${L5_TOKEN}") "${CASE}" "${REQ_LOG}" >/dev/null; then
        pass "L5 mise bash launcher refuses a hidden PWD reference"
      else
        fail "L5 mise bash launcher PWD rc=${LAST_RC}$(unexpected_reqs_detail)"
      fi
    elif (( LAST_RC == 0 )) && [[ -f "${PROJ}/node_modules/@corp/auth-only/package.json" && -f "${CASE}/leak-check" && ! -s "${CASE}/leak-check" ]] \
      && ! grep -ralF -f <(printf '%s\n' "${L5_TOKEN}") "${CASE}" "${REQ_LOG}" >/dev/null \
      && jq -se 'any(.[]; .status == 200 and (.decoded_path | endswith("/@corp/auth-only"))) and
                 any(.[]; .status == 200 and (.decoded_path | endswith("/auth-only-1.0.0.tgz")))' "${REQ_LOG}" >/dev/null; then
      pass "L5 mise bash launcher authenticates from default ${rc_layer} npmrc"
    else
      fail "L5 mise bash launcher ${rc_layer} npmrc rc=${LAST_RC}"
    fi
  done

  # Ticket 2829, the `mise activate` shape: the installation's own bin directory is on PATH with no shim in front of it, so the npm
  # found is mise's bash launcher itself (no shim marker, not npm's CLI file). The stand-in manager, after it on PATH, names that same
  # file: the lane follows it as the manager's launcher, and a credential referenced from the user npmrc authenticates byte for byte.
  manager_bin="${WORK}/launcher-manager"
  mkdir -p "${manager_bin}" || exit 1
  cp "${shim_bin}/mise" "${manager_bin}/mise" || exit 1
  printf '%s/bin/npm\n' "${launcher_install}" > "${manager_bin}/launcher"
  : > "${launcher_install}/etc/npmrc"
  setup_live_case "launcher-activate" || exit 1
  "${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
    --id corp --ecosystem npm --origin "${ORIGIN1}" --namespace '@corp/*' >/dev/null || exit 1
  printf '@corp:registry=%s/\n' "${ORIGIN1}" > "${STUB_HOME}/.npmrc"
  printf '//127.0.0.1:%s/api/packages/org/npm/:_authToken=${CORP_TOKEN_VAR}\n' "${PORT1}" >> "${STUB_HOME}/.npmrc"
  printf '{"name":"launcher-app","version":"1.0.0"}\n' > "${PROJ}/package.json"
  : > "${REQ_LOG}"
  (
    unset npm_config_prefix NPM_CONFIG_PREFIX
    CORP_TOKEN_VAR="${L5_TOKEN}" run_live_secret_watch "${launcher_install}/bin:${manager_bin}" install @corp/auth-only@1.0.0
    exit "${LAST_RC}"
  )
  LAST_RC=$?
  if (( LAST_RC == 0 )) && [[ -f "${PROJ}/node_modules/@corp/auth-only/package.json" && -f "${CASE}/leak-check" && ! -s "${CASE}/leak-check" ]] \
    && jq -se 'any(.[]; .status == 200 and (.decoded_path | endswith("/@corp/auth-only"))) and
               any(.[]; .status == 200 and (.decoded_path | endswith("/auth-only-1.0.0.tgz")))' "${REQ_LOG}" >/dev/null; then
    pass "L5 mise activate: the launcher on PATH, named by the manager, is followed and authenticates from the user npmrc"
  else
    fail "L5 mise activate rc=${LAST_RC} stderr=$(tail -n 4 "${CASE}/stderr" 2>/dev/null | tr "\n" "~")"
  fi
fi

# --- G (ticket 2330): the gate's OWN projection on a graph with bundled dependencies, under npm 12 ------------------------------------------
# With npm 12 `allow-remote` defaults to `none`, and arborist's complete ideal tree (what `--package-lock-only` asks for) opens every package that
# declares bundled dependencies with pacote on the bare tarball URL, which it reads as a remote source: the projection of such a package used to fail
# with EALLOWREMOTE. The gate itself runs here (a layout, the real node and npm of the machine, the loopback registry, the real safe-core): an install
# that names the package, with no lockfile, then `npm ci`; the bundled member is in the published tree and no script ran. G2 and G3 prove the
# residual the spec states ("a remote tarball a registry package depends on can be downloaded to npm's cache during the projection before the graph check
# refuses it; it is never unpacked into the project nor run"): a registry package that depends on a tarball URL, then on a tarball URL whose package
# declares bundled dependencies, end as the lane's own refusal, with nothing written to the project and no script run.
# The npm of each tag is the one that npm itself reports.
G_TESTED=0
# a third loopback registry for G2/G3: registry packages that depend on a tarball URL (of a package of the first registry, with and without bundled dependencies)
mkdir -p "${WORK}/reg3"
cat > "${WORK}/spec3.json" <<JSON
[
  {"name": "@urlc/dep", "version": "1.0.0", "time": "2020-01-01T00:00:00.000Z", "dependencies": {"urlpkg": "${ORIGIN1}/@corp/lib/-/lib-1.0.0.tgz"}},
  {"name": "@urlc/depb", "version": "1.0.0", "time": "2020-01-01T00:00:00.000Z", "dependencies": {"urlbundled": "${ORIGIN1}/@corp/bundled/-/bundled-1.0.0.tgz"}}
]
JSON
python3 -I "${ROOT}/tests/live/fixture_registry.py" "${WORK}/reg3" "${MARKS}" --prefix /api/packages/org3/npm --log "${WORK}/req3.jsonl" --spec "${WORK}/spec3.json" \
  > "${WORK}/port3" 2>"${WORK}/reg3.err" &
REG3_PID=$!
for _ in $(seq 1 50); do [[ -s "${WORK}/port3" ]] && break; sleep 0.1; done
PORT3="$(head -n 1 "${WORK}/port3")"
[[ "${PORT3}" =~ ^[0-9]+$ ]] || { fail "G: the third fixture registry did not start ($(cat "${WORK}/reg3.err" 2>/dev/null))"; PORT3=""; }
ORIGIN3="http://127.0.0.1:${PORT3}/api/packages/org3/npm"
for ver in 11.20.0 12.2.1 12.2.3; do
  node_dir="${MISE}/${G_NODE_OF[${ver}]}"
  if [[ ! -x "${node_dir}/bin/npm" || ! -x "${node_dir}/bin/node" ]]; then
    printf '# SKIP G npm %s (node %s not installed under %s)\n' "${ver}" "${G_NODE_OF[${ver}]}" "${MISE}"
    continue
  fi
  g_reported="$("${node_dir}/bin/node" -p "require(process.argv[1]).version" "${node_dir}/lib/node_modules/npm/package.json" 2>/dev/null)"
  if [[ "${g_reported}" != "${ver}" ]]; then
    fail "${ver}: G the Node ${G_NODE_OF[${ver}]} runs npm ${g_reported:-?}, not ${ver}"
    continue
  fi
  G_TESTED=$((G_TESTED + 1))
  if [[ "${ver}" == 12.2.3 ]]; then
    check_token_control_observation "${node_dir}" "${ver}"
  fi
  tag="npm-${ver}"
  # direct links to the Node and to npm's own CLI file, the form the lane follows (a version manager's reshim wrapper is not one)
  g_bin="${WORK}/g-bin-${ver}"
  mkdir -p "${g_bin}" && ln -sf "${node_dir}/bin/node" "${g_bin}/node" && ln -sf "${node_dir}/lib/node_modules/npm/bin/npm-cli.js" "${g_bin}/npm" || exit 1

  setup_live_case "${tag}_g1" || exit 1
  "${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
    --id corp --ecosystem npm --origin "${ORIGIN1}" --namespace '@corp/*' >/dev/null || exit 1
  printf '@corp:registry=%s/\n' "${ORIGIN1}" > "${PROJ}/.npmrc"
  printf '{"name":"bundled-app","version":"1.0.0"}\n' > "${PROJ}/package.json"
  commit_live
  : > "${MARKS}"; : > "${REQ_LOG}"
  run_live_gate "${g_bin}" install @corp/bundled@1.0.0 --ignore-scripts
  g1_rc="${LAST_RC}"
  g1_member="${PROJ}/node_modules/@corp/bundled/node_modules/inner-member/package.json"
  if (( g1_rc == 0 )) && [[ -f "${PROJ}/node_modules/@corp/bundled/package.json" && -f "${g1_member}" && -f "${PROJ}/package-lock.json" ]] \
    && jq -e '.packages["node_modules/@corp/bundled/node_modules/inner-member"].inBundle == true' "${PROJ}/package-lock.json" >/dev/null 2>&1 \
    && [[ ! -s "${MARKS}" ]] && ! grep -q 'EALLOWREMOTE' "${CASE}/stderr"; then
    pass "${ver}: G1 the gate's projection of a package with bundled dependencies, no lockfile: installed, the bundled member is in the published tree, no script ran"
  else
    fail "${ver}: G1 rc=${g1_rc} marks=$(cat "${MARKS}") stderr=$(tail -n 8 "${CASE}/stderr" | tr "\n" "~")"
  fi
  rm -rf -- "${PROJ}/node_modules"
  commit_live
  : > "${MARKS}"
  run_live_gate "${g_bin}" ci --ignore-scripts
  if (( LAST_RC == 0 )) && [[ -f "${g1_member}" ]] && [[ ! -s "${MARKS}" ]] && ! grep -q 'EALLOWREMOTE' "${CASE}/stderr"; then
    pass "${ver}: G1 then npm ci through the gate: the bundled member is in the published tree, no script ran"
  else
    fail "${ver}: G1 npm ci rc=${LAST_RC} marks=$(cat "${MARKS}") stderr=$(tail -n 8 "${CASE}/stderr" | tr "\n" "~")"
  fi
  # ticket 2601: the lockfile names another version for the bundled member than the tarball the registry serves holds
  g1_held="$(jq -r '.version' "${g1_member}" 2>/dev/null)"
  jq '.packages["node_modules/@corp/bundled/node_modules/inner-member"].version = "7.7.7"' "${PROJ}/package-lock.json" > "${CASE}/forged.json" \
    && cp -- "${CASE}/forged.json" "${PROJ}/package-lock.json" || exit 1
  rm -rf -- "${PROJ}/node_modules"
  commit_live
  : > "${MARKS}"
  run_live_gate "${g_bin}" ci --ignore-scripts
  if (( LAST_RC == 102 )) && [[ ! -e "${PROJ}/node_modules" && ! -s "${MARKS}" && -n "${g1_held}" ]] \
    && grep -qF "@corp/bundled@1.0.0 holds inner-member@${g1_held} there" "${CASE}/stderr"; then
    pass "${ver}: G1 then a lockfile that names another version for the bundled member: refused with what npm's tarball holds, nothing installed"
  else
    fail "${ver}: G1 forged rc=${LAST_RC} held=${g1_held} marks=$(cat "${MARKS}") stderr=$(tail -n 8 "${CASE}/stderr" | tr "\n" "~")"
  fi

  # G4: a caller's value does not decide: `allow-remote=none` in the environment AND in the user's configuration, and the projection still opens the bundled package
  # (the lane's command-line value outranks both), the frozen installation, which has no value of the lane's, installs it under the caller's own `none` (npm exempts a registry tarball there).
  setup_live_case "${tag}_g4" || exit 1
  "${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
    --id corp --ecosystem npm --origin "${ORIGIN1}" --namespace '@corp/*' >/dev/null || exit 1
  printf '@corp:registry=%s/\nallow-remote=none\n' "${ORIGIN1}" > "${STUB_HOME}/.npmrc"
  printf '{"name":"bundled-app","version":"1.0.0"}\n' > "${PROJ}/package.json"
  printf '@corp:registry=%s/\n' "${ORIGIN1}" > "${PROJ}/.npmrc"
  commit_live
  : > "${MARKS}"
  npm_config_allow_remote=none run_live_gate "${g_bin}" install @corp/bundled@1.0.0 --ignore-scripts
  if (( LAST_RC == 0 )) && [[ -f "${PROJ}/node_modules/@corp/bundled/node_modules/inner-member/package.json" ]] && [[ ! -s "${MARKS}" ]] && ! grep -q 'EALLOWREMOTE' "${CASE}/stderr"; then
    pass "${ver}: G4 allow-remote=none from the environment and the user configuration does not decide: the bundled package is projected and installed, no script ran"
  else
    fail "${ver}: G4 rc=${LAST_RC} marks=$(cat "${MARKS}") stderr=$(tail -n 8 "${CASE}/stderr" | tr "\n" "~")"
  fi

  # G2/G3: the residual. A registry package that depends on a tarball URL (G3: one whose package declares bundled dependencies) is resolved by the
  # projection, which may download that tarball to npm's cache; the graph check then refuses it. Nothing reaches the project and nothing runs.
  for g_case in g2:@urlc/dep g3:@urlc/depb; do
    g_name="${g_case%%:*}"; g_pkg="${g_case#*:}"
    g_name_note=""; [[ "${g_name}" != g3 ]] || g_name_note=" whose package declares bundled dependencies"
    setup_live_case "${tag}_${g_name}" || exit 1
    "${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
      --id urlc --ecosystem npm --origin "${ORIGIN3}" --namespace '@urlc/*' >/dev/null || exit 1
    printf '@urlc:registry=%s/\n' "${ORIGIN3}" > "${PROJ}/.npmrc"
    printf '{"name":"url-app","version":"1.0.0"}\n' > "${PROJ}/package.json"
    commit_live
    g_before="$(cd "${PROJ}" && find . -path ./.git -prune -o -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum)"
    : > "${MARKS}"; : > "${REQ_LOG}"; : > "${WORK}/req3.jsonl"
    run_live_gate "${g_bin}" install "${g_pkg}@1.0.0" --ignore-scripts
    g_rc="${LAST_RC}"
    g_after="$(cd "${PROJ}" && find . -path ./.git -prune -o -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum)"
    g_final="$(tail -n 1 "${CASE}/stderr")"
    if (( g_rc == 102 )) && grep -q '^safe: BLOCKED npm install \[lane: project\]' <<<"${g_final}" && grep -q 'kind_not_admitted' <<<"${g_final}" && ! grep -q 'EALLOWREMOTE' "${CASE}/stderr" \
      && [[ "${g_before}" == "${g_after}" ]] && [[ ! -e "${PROJ}/node_modules" && ! -e "${PROJ}/package-lock.json" ]] && [[ ! -s "${MARKS}" ]]; then
      pass "${ver}: ${g_name^^} a registry package that depends on a tarball URL${g_name_note}: the lane's own refusal (exit ${g_rc}), nothing written to the project, no script ran"
      printf '# %s %s: %s\n' "${ver}" "${g_name}" "${g_final}"
      printf '# %s %s: tarball requests on the first loopback registry: %s\n' "${ver}" "${g_name}" "$(jq -rs '[.[] | select(.path | endswith(".tgz")) | .path] | join(" ")' "${REQ_LOG}" 2>/dev/null)"
    else
      fail "${ver}: ${g_name^^} rc=${g_rc} unchanged=$([[ "${g_before}" == "${g_after}" ]] && echo yes || echo no) marks=$(cat "${MARKS}") stderr=$(tail -n 8 "${CASE}/stderr" | tr "\n" "~")"
    fi
  done
done
if (( G_TESTED == 0 )); then
  if [[ "${SAFE_TEST_STRICT:-}" == 1 ]] || (( FAIL )); then
    fail "no required npm runtime was tested"
    exit 1
  fi
  printf 'SKIP: none of npm 11.20.0, 12.2.1, 12.2.3 is installed under %s for G\n' "${MISE}"
fi

printf '\n%d passed, %d failed\n' "${PASS}" "${FAIL}"
(( FAIL == 0 ))
