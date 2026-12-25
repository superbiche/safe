#!/usr/bin/env bash
# Hermetic suite (ticket 1653): trusted private origins in the npm project lane.
#
# Drives `safe gate npm` from a safe_test_layout with an empty scratch
# --operator-home and per-case roots, stand-in node/npm and stand-in safe-audit
# (all written with quoted here-docs and absolute paths, asserted before use).
# Tests every gate rule offline:
#   1. Trusted private origin end-to-end (install, ci, --package-lock-only):
#      verified publication, ALLOWED_VIA_PRIVATE_REGISTRY in audit.log,
#      private_registry JSONL in audit-log.jsonl, host-only report document,
#      zero private names in EVIDENCE_INPUT/cooldown/Socket, --min-release-age-exclude=@corp/*
#   2. Ruling a43 pre-projection block (104) when registered scope is unmapped or mismapped
#   3. Public namesake violation (104) before write: refuses unattended & under all
#      four agent markers; operator terminal warns explicitly about public namesake
#      with NO public evidence, never recorded/exported; typing name@version overrides
#      for one command only, never writes install-known/host-allow, still zero public requests
#   4. Conflicting trusted origins (102, private_origin_review): refuses unattended &
#      under all four agent markers; operator terminal [y/N] confirmation ends in a
#      verified publication, logs PRIVATE_TTY_OVERRIDE, leaves unjudged=true and
#      writes no install-known receipt/approval
#   5. Post-publication scan lockfile filtering (Condition 9): filtered copy given to
#      repo-audit omits private entries, bundled children covered by private entries,
#      and .npmrc; filter failure never falls back to scanning the unfiltered project
#   6. Malformed private-registry store fails closed (100) before projection
#   7. Registry probe failure and snap/proj/frozen mismatch fail closed (100)
#   8. Followed private origin requires signer pinned in config.json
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

for bin in jq python3 git sha256sum base64 openssl; do
  command -v "${bin}" >/dev/null 2>&1 || { printf 'SKIP: missing %s\n' "${bin}"; exit 0; }
done

# shellcheck source=tests/lib/safe-core.sh
source "${ROOT}/tests/lib/safe-core.sh"
# shellcheck source=tests/lib/npm-bundles.sh
source "${ROOT}/tests/lib/npm-bundles.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/safe-lane-priv-hermetic.XXXXXX")" || exit 1
safe_test_compose_exit_trap "rm -rf -- \"${WORK}\""

if ! safe_core_test_prepare "${ROOT}" "${WORK}/safe-core"; then
  [[ "${SAFE_TEST_STRICT:-}" == "1" ]] && { fail "safe-core build failed under SAFE_TEST_STRICT=1"; exit 1; }
  printf 'SKIP: safe-core unavailable\n'
  exit 0
fi

EMPTY_OP_HOME="${WORK}/empty-op-home"
mkdir -p "${EMPTY_OP_HOME}"

sri_of() {
  printf '%s' "$1" | openssl dgst -sha512 -binary | base64 -w 0 | sed 's/^/sha512-/'
}

# Build a clean per-case layout + stand-in node/npm + stand-in safe-audit.
# Sets CASE, LAYOUT, ROOTS, RUN_CFG, RUN_DATA, AUDIT_DATA, PROJ, LOG, STUB_HOME, STUB_BIN.
setup_case() {
  local name="$1"
  CASE="${WORK}/${name}"
  rm -rf -- "${CASE}"
  ROOTS="${CASE}/roots"
  RUN_CFG="${ROOTS}/config/run"
  RUN_DATA="${ROOTS}/data/run"
  AUDIT_DATA="${ROOTS}/data/audit"
  PROJ="${CASE}/proj"
  STUB_HOME="${CASE}/home"
  STUB_BIN="${CASE}/bin"
  LOG="${CASE}/stub.log"
  SCAN_BIN="${CASE}/scan-bin"
  mkdir -p "${RUN_CFG}" "${RUN_DATA}" "${AUDIT_DATA}" "${PROJ}" "${STUB_HOME}" "${STUB_BIN}" "${SCAN_BIN}" "${CASE}/lib/node_modules/npm/bin"
  : > "${LOG}"
  printf 'STUB_LOG=%q\n' "${LOG}" > "${STUB_HOME}/.stub-knobs"
  printf '{"install":{"cooldown_days":3}}\n' > "${RUN_CFG}/config.json"

  LAYOUT="$(safe_test_layout "${ROOT}" "${CASE}/layout" --operator-home "${EMPTY_OP_HOME}" --roots-under "${ROOTS}" --tools-dir "${SCAN_BIN}" --probe-dir "${SCAN_BIN}")" || return 1
  safe_test_set_aside "${LAYOUT}" safe-audit

  # Stand-in scanners for real safe-audit repo-audit (quoted here-docs, builtins + abs paths)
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

  cat > "${STUB_BIN}/composer" <<'STUB'
#!/usr/bin/env bash
set -u
[[ ! -r "${HOME:-}/.stub-knobs" ]] || source "${HOME}/.stub-knobs"
LOG="${STUB_LOG:-/dev/null}"
if [[ "${1:-}" == "--self-test" ]]; then printf 'STUB_COMPOSER_OK\n'; exit 0; fi
printf 'COMPOSER_AUDIT\t%s\t%s\n' "${PWD}" "$*" >> "${LOG}"
if [[ -f "${PWD}/composer.lock" ]]; then
  printf '{"advisories":{"vendor/vuln":[{"advisoryId":"PKSA-crit-1","packageName":"vendor/vuln","severity":"critical","title":"critical php finding"}]}}\n'
  exit 1
fi
printf '{"advisories":{}}\n'
exit 0
STUB
  chmod +x "${STUB_BIN}/composer"
  [[ "$("${STUB_BIN}/composer" --self-test)" == "STUB_COMPOSER_OK" ]] || { fail "${name}: stub composer self-test failed"; return 1; }

  # Stand-in safe-audit (quoted here-doc, bash builtins + absolute paths; repo-audit delegates to real safe-audit.real)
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
  --self-test)
    printf 'STUB_AUDIT_OK\n'
    exit 0
    ;;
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
  lane-socket-evidence)
    in="$(/bin/cat)"
    printf 'SOCKET_INPUT\t%s\n' "${in}" >> "${LOG}"
    /usr/bin/jq -c '{
      schema_version: 1,
      roots: [.roots[] | {name, version, outcome: "clear", line: "score 100", gate_exit: 0, cached: true}],
      cached_blocks: [],
      cache_gap: ""
    }' <<<"${in}"
    exit 0
    ;;
  lane-acceptances)
    printf '{"schema_version":1,"acceptances":[]}\n'
    exit 0
    ;;
  lane-revoke)
    printf '{"revoked":[]}\n'
    exit 0
    ;;
  repo-audit)
    printf 'REPO_AUDIT_CALL\t%s\t%s\n' "${PWD}" "${ORIG_ARGS[*]}" >> "${LOG}"
    exec "${0}.real" "${ORIG_ARGS[@]}"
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
    printf 'PACKAGE_AUDIT\t%s\n' "$*" >> "${LOG}"
    exit 0
    ;;
  record-installed)
    printf 'RECORD_INSTALLED\t%s\n' "$*" >> "${LOG}"
    exit 0
    ;;
  *)
    printf 'AUDIT_OTHER\t%s\t%s\n' "${cmd}" "$*" >> "${LOG}"
    exit 0
    ;;
esac
STUB
  chmod +x "${LAYOUT}/safe-audit"
  # Assert stand-in safe-audit replies cleanly before relying on it
  [[ "$("${LAYOUT}/safe-audit" --self-test)" == "STUB_AUDIT_OK" ]] || { fail "${name}: stub safe-audit self-test failed"; return 1; }

  # Stand-in node (handles capability, deref, agreement, selection, registries)
  cat > "${STUB_BIN}/node" <<'STUB'
#!/usr/bin/env bash
set -u
[[ ! -r "${HOME:-}/.stub-knobs" ]] || source "${HOME}/.stub-knobs"
LOG="${STUB_LOG:-/dev/null}"
if [[ "${1:-}" == "--self-test" ]]; then printf 'STUB_NODE_OK\n'; exit 0; fi
if [[ "${1:-}" == "--version" ]]; then printf 'v24.0.0\n'; exit 0; fi
if [[ "${1:-}" == *npm-cli.js ]]; then cli="$1"; shift; exec "${cli}" "$@"; fi
if [[ "${1:-}" == *lane-probe.cjs ]]; then
  mode="${3:-}"
  if [[ "${mode}" == config-stage || "${mode}" == npm-run ]]; then shift 4; exec "$@"; fi
  input="$(/bin/cat)"
  if [[ "${mode}" == config-discover || "${mode}" == config-audit ]]; then
    source "${0%/*}/lane-config-stub.sh"
    safe_test_lane_config_reply "$1" "$2" "${mode}" "${input}"
    exit $?
  fi
  case "${mode}" in
    capability)
      printf '{"version":"11.20.0","atFloor":true,"missing":[]}'
      exit 0
      ;;
    deref)
      tok="$(/usr/bin/jq -r '.token' <<<"${input}")"
      case "${tok}" in
        install|i|ci|update|dedupe|prune) printf '{"command":"%s"}' "${tok}" ;;
        *) printf '{"command":null}' ;;
      esac
      exit 0
      ;;
    agreement)
      printf '{"disagreements":[]}'
      exit 0
      ;;
    selection)
      printf '{"os":"linux","cpu":"x64","libc":"glibc","omit":[]}'
      exit 0
      ;;
    registries)
      printf 'PROBE_REGISTRIES\t%s\t%s\n' "${PWD}" "${input}" >> "${LOG}"
      if [[ "${STUB_REG_PROBE_FAIL:-0}" == "1" ]]; then
        exit 3
      fi
      if [[ -n "${STUB_REG_PROBE_FROZEN_MISMATCH:-}" ]] && /usr/bin/jq -e '(.argv[0] // "") == "ci"' <<<"${input}" >/dev/null 2>&1; then
        printf '%s' "${STUB_REG_PROBE_FROZEN_MISMATCH}"
        exit 0
      fi
      if [[ -n "${STUB_REG_PROBE_PROJ_MISMATCH:-}" && "${PWD}" == */projection ]]; then
        printf '%s' "${STUB_REG_PROBE_PROJ_MISMATCH}"
        exit 0
      fi
      if [[ -n "${STUB_REG_PROBE_JSON:-}" ]]; then
        printf '%s' "${STUB_REG_PROBE_JSON}"
        exit 0
      fi
      reg="https://registry.npmjs.org/"
      scope=""
      scoped='{}'
      for rc_f in "${HOME}/.npmrc" "${PWD}/.npmrc"; do
        [[ -r "${rc_f}" ]] || continue
        while IFS= read -r line || [[ -n "${line}" ]]; do
          line="${line#"${line%%[![:space:]]*}"}"
          [[ -z "${line}" || "${line}" == \#* || "${line}" == \;* || "${line}" != *=* ]] && continue
          k="${line%%=*}"; v="${line#*=}"
          k="${k%"${k##*[![:space:]]}"}"; v="${v#"${v%%[![:space:]]*}"}"; v="${v%"${v##*[![:space:]]}"}"
          case "${k}" in
            registry) reg="${v}" ;;
            scope) scope="${v}" ;;
            @*:registry) scoped="$(/usr/bin/jq -cn --argjson s "${scoped}" --arg k "${k}" --arg v "${v}" '$s + {($k): $v}')" ;;
          esac
        done < "${rc_f}"
      done
      /usr/bin/jq -cn --arg r "${reg}" --arg sc "${scope}" --argjson m "${scoped}" '{schema_version:1,registry:$r,scope:$sc,scoped:$m}'
      exit 0
      ;;
  esac
fi
exit 0
STUB
  cp -- "${ROOT}/tests/lib/lane-config-stub.sh" "${STUB_BIN}"
chmod +x "${STUB_BIN}/node"
  [[ "$("${STUB_BIN}/node" --self-test)" == "STUB_NODE_OK" ]] || { fail "${name}: stub node self-test failed"; return 1; }

  # Stand-in npm (npm-cli.js with bin/npm -> ../lib/node_modules/npm/bin/npm-cli.js, matching real Node layout)
  cat > "${CASE}/lib/node_modules/npm/bin/npm-cli.js" <<'STUB'
#!/usr/bin/env bash
set -u
[[ ! -r "${HOME:-}/.stub-knobs" ]] || source "${HOME}/.stub-knobs"
LOG="${STUB_LOG:-/dev/null}"
if [[ "${1:-}" == "--self-test" ]]; then printf 'STUB_NPM_OK\n'; exit 0; fi
if [[ "${1:-}" == "--version" ]]; then printf '11.20.0\n'; exit 0; fi
printf 'NPM_CALL\t%s\t%s\n' "${PWD}" "$*" >> "${LOG}"
if [[ "${1:-}" == "config" && "${2:-}" == "list" ]]; then
  mra=0
  excludes='[]'
  for a in "$@"; do
    case "${a}" in
      --min-release-age=*) mra="${a#*=}" ;;
      --min-release-age-exclude=*)
        val="${a#*=}"
        [[ -z "${val}" ]] || excludes="$(/usr/bin/jq -cn --argjson e "${excludes}" --arg v "${val}" '$e + [$v]')"
        ;;
    esac
  done
  /usr/bin/jq -cn --argjson mra "${mra}" --argjson ex "${excludes}" --arg h "${HOME}" \
    '{registry:"https://registry.npmjs.org/","package-lock":true,"ignore-scripts":true,
      "min-release-age":$mra,"min-release-age-exclude":$ex,before:null,
      userconfig:($h + "/.npmrc"),globalconfig:($h + "/etc/npmrc")}'
  exit 0
fi
if [[ "${1:-}" == "prefix" ]]; then printf '%s\n' "${PWD}"; exit 0; fi
if [[ "${1:-}" == "root" ]]; then printf '%s/node_modules\n' "${PWD}"; exit 0; fi
if [[ "${1:-}" == "audit" ]]; then
  printf 'NPM_AUDIT_CWD\t%s\n' "${PWD}" >> "${LOG}"
  for f in package.json package-lock.json npm-shrinkwrap.json .npmrc; do
    if [[ -f "${PWD}/${f}" ]]; then
      printf 'NPM_AUDIT_FILE\t%s\t%s\n' "${f}" "$(/usr/bin/tr '\n' ' ' < "${PWD}/${f}")" >> "${LOG}"
    fi
  done
  printf '{"auditReportVersion":2,"vulnerabilities":{},"metadata":{"vulnerabilities":{"info":0,"low":0,"moderate":0,"high":0,"critical":0,"total":0}}}\n'
  exit 0
fi
if [[ "${1:-}" == "ci" ]]; then
  for a in "$@"; do
    if [[ "${a}" == "--dry-run" ]]; then exit 0; fi
  done
  printf 'FROZEN_CI\t%s\n' "${PWD}" >> "${LOG}"
  # Materialize every package in package-lock.json so project-bind verifies the tree!
  /bin/rm -rf "${PWD}/node_modules"
  /bin/mkdir -p "${PWD}/node_modules"
  /usr/bin/jq -r '.packages | to_entries[] | select(.key != "") | [.key, (if (.value.name // "") != "" then .value.name else "-" end), (.value.version // "1.0.0")] | @tsv' "${PWD}/package-lock.json" | \
  while IFS=$'\t' read -r p n v; do
    [[ "${n}" != "-" ]] || n="${p##*node_modules/}"
    /bin/mkdir -p "${PWD}/${p}"
    /usr/bin/jq -cn --arg n "${n}" --arg v "${v}" '{name:$n,version:$v}' > "${PWD}/${p}/package.json"
  done
  /usr/bin/jq -c 'del(.packages[""])' "${PWD}/package-lock.json" > "${PWD}/node_modules/.package-lock.json"
  exit 0
fi
# The tarball of a package that carries a bundle (ticket 2601)
if [[ "${1:-}" == "pack" ]]; then exec /usr/bin/bash "@NPM_BUNDLES@" "@NPM_TARBALLS@" "$@"; fi
# Projection (--package-lock-only)
printf 'PROJECTION\t%s\t%s\n' "${PWD}" "$*" >> "${LOG}"
if [[ -n "${STUB_PROJECTED_LOCK:-}" && -r "${STUB_PROJECTED_LOCK}" ]]; then
  /bin/cp "${STUB_PROJECTED_LOCK}" "${PWD}/package-lock.json"
fi
if [[ -n "${STUB_PROJECTED_MANIFEST:-}" && -r "${STUB_PROJECTED_MANIFEST}" ]]; then
  /bin/cp "${STUB_PROJECTED_MANIFEST}" "${PWD}/package.json"
fi
exit 0
STUB
  sed -i -e "s|@NPM_BUNDLES@|${ROOT}/tests/lib/npm-bundles.sh|" -e "s|@NPM_TARBALLS@|${CASE}/npm-tarballs|" "${CASE}/lib/node_modules/npm/bin/npm-cli.js"
  chmod +x "${CASE}/lib/node_modules/npm/bin/npm-cli.js"
  ln -s "../lib/node_modules/npm/bin/npm-cli.js" "${STUB_BIN}/npm"
  [[ "$("${STUB_BIN}/npm" --self-test)" == "STUB_NPM_OK" ]] || { fail "${name}: stub npm self-test failed"; return 1; }

  # Initialize git repo in PROJ (hermetic git config)
  (
    export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
    cd "${PROJ}" && git init -q && git config user.email test@example.invalid && git config user.name test
  )
}

commit_proj() {
  (
    export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
    cd "${PROJ}" && git add -A && git commit -q -m "snap"
  )
}

set_knobs() {
  {
    printf 'STUB_LOG=%q\n' "${LOG}"
    local kv
    for kv in "$@"; do
      printf '%s=%q\n' "${kv%%=*}" "${kv#*=}"
    done
  } > "${STUB_HOME}/.stub-knobs"
}

# scan_found: what the scan after the last command found. The Bash lane waits for it and has it in its report; the compiled one leaves it to a process of its own.
scan_found() {
  if safe_test_ported safe; then jq -c '.last // .failed' "${ROOTS}"/data/project-lane/scans/*.json
  else jq -c .scan "$(find "${ROOTS}/data" -name '*.json' -path '*/reports/*' | head -n 1)"; fi
}
bash_says() { safe_test_ported safe || grep -qE "$1" "${CASE}/stderr"; }

run_gate() {
  local rc=0
  (
    cd "${PROJ}" || exit 125
    env -u CODEX_THREAD_ID -u CODEX_CI -u CLAUDECODE -u OPENCODE -u SSL_CERT_FILE \
      HOME="${STUB_HOME}" PATH="${STUB_BIN}:/usr/bin:/bin" STUB_LOG="${LOG}" \
      "${LAYOUT}/safe" gate npm -- "$@"
  ) >"${CASE}/stdout" 2>"${CASE}/stderr" </dev/null || rc=$?
  LAST_RC="${rc}"
  safe_test_scans_done "${ROOTS}/data"
}

run_gate_with_marker() {
  local marker="$1"; shift
  local rc=0
  (
    cd "${PROJ}" || exit 125
    env -u CODEX_THREAD_ID -u CODEX_CI -u CLAUDECODE -u OPENCODE -u SSL_CERT_FILE "${marker}=1" \
      HOME="${STUB_HOME}" PATH="${STUB_BIN}:/usr/bin:/bin" STUB_LOG="${LOG}" \
      "${LAYOUT}/safe" gate npm -- "$@"
  ) >"${CASE}/stdout" 2>"${CASE}/stderr" </dev/null || rc=$?
  LAST_RC="${rc}"
  safe_test_scans_done "${ROOTS}/data"
}

# Assert that no public evidence (OSV packages or Socket roots/cached) carries a given package name.
assert_not_in_public_requests() {
  local needle="$1"
  if grep '^EVIDENCE_INPUT' "${LOG}" | cut -f2- | jq -e --arg n "${needle}" 'any(.packages[]; .name == $n)' >/dev/null 2>&1; then
    return 1
  fi
  if grep '^SOCKET_INPUT' "${LOG}" | cut -f2- | jq -e --arg n "${needle}" 'any((.roots + .cached)[]; .name == $n)' >/dev/null 2>&1; then
    return 1
  fi
  return 0
}

run_gate_pty() {
  local answers="$1"; shift
  local rc=0
  python3 -I - "${PROJ}" "${STUB_HOME}" "${STUB_BIN}" "${LOG}" "${LAYOUT}/safe" "${answers}" "${CASE}/pty.out" "$@" <<'PY' || rc=$?
import os, pty, select, signal, sys, time
proj, home, sbin, log, safe_bin, answers, out_path = sys.argv[1:8]
args = sys.argv[8:]
pid, master = pty.fork()
if pid == 0:
    os.chdir(proj)
    for k in ("CODEX_THREAD_ID", "CODEX_CI", "CLAUDECODE", "OPENCODE", "SSL_CERT_FILE"):
        os.environ.pop(k, None)
    os.environ["HOME"] = home
    os.environ["PATH"] = f"{sbin}:/usr/bin:/bin"
    os.environ["STUB_LOG"] = log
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

SRI_CORP="$(sri_of "corp-lib-1.0.0")"
SRI_PUB="$(sri_of "pub-1.0.0")"
SRI_CONF="$(sri_of "conf-lib-1.0.0")"

# The Go leaves the private names out for every caller, with or without --filter-private-npm (ticket 2117), in the lockfiles of every package manager; syft, which asks nobody, reads the
# files of the project as they are (ticket 2133).
if safe_test_ported safe-audit; then
  names_for_syft='\.npmrc'
  no_flag='.private_npm_filter.filtered == true and .private_npm_filter.omitted == 1'
  asks_public='^(OSV_LOCK|NPM_AUDIT_FILE)'
  q1_status=ok q1_omitted=3
else
  names_for_syft='@corp/lib|@corp/app|bundled-priv-helper|\.npmrc'
  no_flag='has("private_npm_filter") | not'
  asks_public='^(OSV_LOCK|NPM_AUDIT_FILE|SYFT_FILE)'
  q1_status=partial q1_omitted=1
fi

# --- Case 1: Trusted private origin end-to-end (install + ci + scan filtering + logging) ---
setup_case c1_trusted || exit 1
"${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
  --id corp --ecosystem npm --origin https://npm.corp.example/api/npm --namespace '@corp/*' >/dev/null || exit 1
printf '@corp:registry=https://npm.corp.example/api/npm/\n' > "${PROJ}/.npmrc"
printf '{"name":"@corp/app","version":"1.0.0","dependencies":{"pub":"1.0.0"}}\n' > "${PROJ}/package.json"
printf '{"name":"demo/app","require":{"vendor/vuln":"1.0.0"}}\n' > "${PROJ}/composer.json"
printf '{"_readme":[],"content-hash":"00000000000000000000000000000000","packages":[{"name":"vendor/vuln","version":"1.0.0"}],"packages-dev":[]}\n' > "${PROJ}/composer.lock"
cat > "${PROJ}/package-lock.json" <<JSON
{
  "name": "@corp/app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "@corp/app", "version": "1.0.0", "dependencies": {"pub": "1.0.0"}},
    "node_modules/pub": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/pub/-/pub-1.0.0.tgz", "integrity": "${SRI_PUB}"}
  }
}
JSON
printf '{"name":"@corp/app","version":"1.0.0","dependencies":{"@corp/lib":"1.0.0","pub":"1.0.0"}}\n' > "${CASE}/projected-manifest.json"
cat > "${CASE}/projected-lock.json" <<JSON
{
  "name": "@corp/app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "@corp/app", "version": "1.0.0", "dependencies": {"@corp/lib": "1.0.0", "pub": "1.0.0"}},
    "node_modules/@corp/lib": {"version": "1.0.0", "resolved": "https://npm.corp.example/api/npm/@corp/lib/-/lib-1.0.0.tgz", "integrity": "${SRI_CORP}"},
    "node_modules/@corp/lib/node_modules/bundled-priv-helper": {"version": "1.0.0", "inBundle": true},
    "node_modules/pub": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/pub/-/pub-1.0.0.tgz", "integrity": "${SRI_PUB}"}
  }
}
JSON
npm_bundles_lock "${CASE}/npm-tarballs" < "${CASE}/projected-lock.json" > "${CASE}/projected-lock.new" && mv -- "${CASE}/projected-lock.new" "${CASE}/projected-lock.json"
commit_proj
set_knobs "STUB_PROJECTED_LOCK=${CASE}/projected-lock.json" "STUB_PROJECTED_MANIFEST=${CASE}/projected-manifest.json"
run_gate install @corp/lib@1.0.0
set_knobs
if (( LAST_RC == 0 )) \
  && [[ -f "${PROJ}/node_modules/@corp/lib/package.json" && -f "${PROJ}/node_modules/pub/package.json" ]] \
  && grep -q 'ALLOWED_VIA_PRIVATE_REGISTRY.*registry=corp origin=https://npm.corp.example/api/npm name=@corp/lib version=1.0.0' "${RUN_DATA}/audit.log" \
  && grep -q '"event":"private_registry"' "${AUDIT_DATA}/audit-log.jsonl" \
  && grep -q -- '--min-release-age-exclude=@corp/\*' "${LOG}" \
  && assert_not_in_public_requests '@corp/lib' \
  && assert_not_in_public_requests 'bundled-priv-helper' \
  && grep -E '^OSV_LOCK' "${LOG}" | grep -q 'pub' \
  && grep -E '^OSV_LOCK' "${LOG}" | grep -q 'composer\.lock' \
  && ! grep -E '^OSV_LOCK' "${LOG}" | grep -qE '@corp/lib|@corp/app|bundled-priv-helper' \
  && grep -E '^NPM_AUDIT_FILE' "${LOG}" | grep -q 'pub' \
  && ! grep -E '^NPM_AUDIT_FILE' "${LOG}" | grep -qE '@corp/lib|@corp/app|bundled-priv-helper|\.npmrc' \
  && grep -E '^SYFT_FILE' "${LOG}" | grep -q 'composer\.lock' \
  && ! grep -E '^SYFT_FILE' "${LOG}" | grep -qE "${names_for_syft}" \
  && grep -q "^COMPOSER_AUDIT	${PROJ}	" "${LOG}" \
  && bash_says '2 private-registry lockfile entry\(ies\) omitted from npm scanners so no private identity reaches public scanners' \
  && bash_says 'critical findings: composer 1; detail: safe audit repo-audit . --filter-private-npm'; then
  pass "c1_trusted: install binds trusted private artifact, logs ALLOWED_VIA_PRIVATE_REGISTRY + JSONL, filters npm scanners while reporting composer critical"
else
  fail "c1_trusted: rc=${LAST_RC} stderr=$(cat "${CASE}/stderr") log=$(cat "${LOG}")"
fi

# Verify report document carries host only (no path /api/npm) AND filtered scan summary + composer critical
rep_file="$(find "${ROOTS}/data" -name '*.json' -path '*/reports/*' 2>/dev/null | head -n 1)"
if [[ -n "${rep_file}" ]] \
  && jq -e '.decision.private_artifacts | length == 1 and .[0].name == "@corp/lib" and .[0].host == "npm.corp.example"' "${rep_file}" >/dev/null 2>&1 \
  && jq -e '.status == "completed" and .summary.private_npm_filtered == true and .summary.private_npm_omitted == 2 and .summary.critical.composer == 1' <(scan_found) >/dev/null 2>&1 \
  && ! grep -q '/api/npm' "${rep_file}"; then
  pass "c1_trusted: report document carries host only for private_artifacts and filtered scan summary with composer critical"
else
  fail "c1_trusted: report document check failed (${rep_file:-none}): $( [[ -n "${rep_file}" ]] && cat "${rep_file}" )"
fi

# Also test npm ci on the committed mixed lockfile (ci summary must not report @corp/lib as unread)
commit_proj
: > "${LOG}"
run_gate ci
if (( LAST_RC == 0 )) && grep -q 'checked for malice' "${CASE}/stderr" && ! grep -q 'the rest unread' "${CASE}/stderr"; then
  pass "c1_trusted: npm ci counts only public_evidence entries in malice summary"
else
  fail "c1_trusted ci: rc=${LAST_RC} stderr=$(cat "${CASE}/stderr")"
fi

# --- Case 2: Ruling a43 pre-projection block (104) on unmapped scope ---
setup_case c2_ruling_a43 || exit 1
"${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
  --id corp --ecosystem npm --origin https://npm.corp.example/api/npm --namespace '@corp/*' >/dev/null || exit 1
printf '{"name":"pub-app","version":"1.0.0","dependencies":{"pub":"1.0.0"}}\n' > "${PROJ}/package.json"
commit_proj
run_gate install pub@1.0.0
if (( LAST_RC == 104 )) && grep -q 'configuration.private_scope' "${CASE}/stderr" && ! grep -q '^PROJECTION' "${LOG}"; then
  pass "c2_ruling_a43: unmapped registered scope blocks 104 before projection even on public-only project"
else
  fail "c2_ruling_a43: rc=${LAST_RC} stderr=$(cat "${CASE}/stderr") log=$(cat "${LOG}")"
fi

# --- Case 3: Public namesake violation (104) unattended + all 4 agent markers + PTY typed override ---
setup_case c3_namesake || exit 1
"${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
  --id corp --ecosystem npm --origin https://npm.corp.example/api/npm --namespace '@corp/*' >/dev/null || exit 1
printf '@corp:registry=https://npm.corp.example/api/npm/\n' > "${PROJ}/.npmrc"
printf '{"name":"app","version":"1.0.0","dependencies":{"@corp/lib":"1.0.0"}}\n' > "${PROJ}/package.json"
cat > "${PROJ}/package-lock.json" <<JSON
{
  "name": "app", "version": "1.0.0", "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.0", "dependencies": {"@corp/lib": "1.0.0"}},
    "node_modules/@corp/lib": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/@corp/lib/-/lib-1.0.0.tgz", "integrity": "${SRI_CORP}"}
  }
}
JSON
commit_proj
run_gate ci
if (( LAST_RC == 104 )) && [[ ! -d "${PROJ}/node_modules" ]] && assert_not_in_public_requests '@corp/lib'; then
  pass "c3_namesake: unattended ci blocks 104 before write with zero @corp/lib in public evidence"
else
  fail "c3_namesake unattended: rc=${LAST_RC} stderr=$(cat "${CASE}/stderr")"
fi

markers_ok=1
for m in CLAUDECODE CODEX_THREAD_ID CODEX_CI OPENCODE; do
  run_gate_with_marker "${m}" ci
  if (( LAST_RC != 104 )); then markers_ok=0; fail "c3_namesake marker ${m}: rc=${LAST_RC}"; fi
done
(( markers_ok )) && pass "c3_namesake: all 4 agent markers refuse 104 without prompting"

# PTY decline -> 104, nothing written
run_gate_pty $'nope\n' ci
if (( LAST_RC == 104 )) && [[ ! -d "${PROJ}/node_modules" ]] \
  && grep -q 'public namesake of a private name on which NO public evidence' "${CASE}/pty.out" \
  && grep -q 'never recorded and never exported' "${CASE}/pty.out"; then
  pass "c3_namesake: PTY prompt warns about public namesake with NO public evidence and decline leaves project untouched"
else
  fail "c3_namesake PTY decline: rc=${LAST_RC} out=$(cat "${CASE}/pty.out")"
fi

# PTY typed override -> 0, publishes, logs BLOCK_TTY_OVERRIDE, writes NO install-known/host-allow, still zero @corp/lib in public evidence
: > "${LOG}"
run_gate_pty $'@corp/lib@1.0.0\n' ci
if (( LAST_RC == 0 )) && [[ -f "${PROJ}/node_modules/@corp/lib/package.json" ]] \
  && grep -q 'BLOCK_TTY_OVERRIDE.*signal=private_origin' "${RUN_DATA}/audit.log" \
  && [[ ! -e "${RUN_CFG}/install-known.json" && ! -e "${RUN_CFG}/host-allow.json" ]] \
  && assert_not_in_public_requests '@corp/lib'; then
  pass "c3_namesake: PTY typed override installs once, logs BLOCK_TTY_OVERRIDE, records nothing, zero public requests"
else
  fail "c3_namesake PTY override: rc=${LAST_RC} out=$(cat "${CASE}/pty.out") log=$(cat "${LOG}")"
fi

# --- Case 4: Conflicting trusted origins (102) -> confirmed at terminal ends in publication ---
setup_case c4_conflict || exit 1
SIGNER="DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"
"${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
  --id conf-a --ecosystem npm --origin https://one.corp.example --namespace '@conf/*' >/dev/null || exit 1
cat > "${RUN_CFG}/private-follow-state.json" <<JSON
{
  "origins": {
    "peer": {
      "accepted": "2026-10-01T00:00:00Z",
      "signer": "${SIGNER}",
      "registries": {
        "conf-b": {"ecosystem": "npm", "origin": "https://two.corp.example", "namespace": ["@conf/*"]}
      }
    }
  }
}
JSON
printf '{"install":{"cooldown_days":3},"follow":{"signers":["%s"]}}\n' "${SIGNER}" > "${RUN_CFG}/config.json"
printf '@conf:registry=https://one.corp.example/\n' > "${PROJ}/.npmrc"
printf '{"name":"app","version":"1.0.0","dependencies":{"@conf/lib":"1.0.0","pub":"1.0.0"}}\n' > "${PROJ}/package.json"
cat > "${PROJ}/package-lock.json" <<JSON
{
  "name": "app", "version": "1.0.0", "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.0", "dependencies": {"@conf/lib": "1.0.0", "pub": "1.0.0"}},
    "node_modules/@conf/lib": {"version": "1.0.0", "resolved": "https://one.corp.example/@conf/lib/-/lib-1.0.0.tgz", "integrity": "${SRI_CONF}"},
    "node_modules/pub": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/pub/-/pub-1.0.0.tgz", "integrity": "${SRI_PUB}"}
  }
}
JSON
commit_proj
run_gate ci
if (( LAST_RC == 102 )) && [[ ! -d "${PROJ}/node_modules" ]] \
  && grep -q 'https://one.corp.example, https://two.corp.example' "${CASE}/stderr" \
  && assert_not_in_public_requests '@conf/lib'; then
  pass "c4_conflict: unattended ci stops 102 naming both origins, nothing written, zero @conf/lib in public evidence"
else
  fail "c4_conflict unattended: rc=${LAST_RC} stderr=$(cat "${CASE}/stderr")"
fi

markers_ok=1
for m in CLAUDECODE CODEX_THREAD_ID CODEX_CI OPENCODE; do
  run_gate_with_marker "${m}" ci
  if (( LAST_RC != 102 )); then markers_ok=0; fail "c4_conflict marker ${m}: rc=${LAST_RC}"; fi
done
(( markers_ok )) && pass "c4_conflict: all 4 agent markers refuse 102 without prompting"

# PTY decline -> 102, nothing written
run_gate_pty $'n\n' ci
if (( LAST_RC == 102 )) && [[ ! -d "${PROJ}/node_modules" ]]; then
  pass "c4_conflict: PTY decline leaves project untouched (102)"
else
  fail "c4_conflict PTY decline: rc=${LAST_RC} out=$(cat "${CASE}/pty.out")"
fi

# PTY confirm [y] -> verified publication, logs PRIVATE_TTY_OVERRIDE, unjudged, no install-known!
: > "${LOG}"
run_gate_pty $'y\n' ci
if (( LAST_RC == 0 )) && [[ -f "${PROJ}/node_modules/@conf/lib/package.json" && -f "${PROJ}/node_modules/pub/package.json" ]] \
  && grep -q 'PRIVATE_TTY_OVERRIDE.*cause=conflict' "${RUN_DATA}/audit.log" \
  && grep -q 'not recorded as judged: a private-origin review was confirmed' "${CASE}/pty.out" \
  && [[ ! -e "${RUN_CFG}/install-known.json" && ! -e "${RUN_CFG}/host-allow.json" ]] \
  && assert_not_in_public_requests '@conf/lib'; then
  pass "c4_conflict: PTY [y] confirmation ends in verified publication, logs PRIVATE_TTY_OVERRIDE, records nothing"
else
  fail "c4_conflict PTY confirm: rc=${LAST_RC} out=$(cat "${CASE}/pty.out") log=$(cat "${LOG}")"
fi

# --- Case 5: Followed private origin requires pinned signer ---
setup_case c5_followed_signer || exit 1
SIGNER="EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE"
cat > "${RUN_CFG}/private-follow-state.json" <<JSON
{
  "origins": {
    "peer": {
      "accepted": "2026-10-01T00:00:00Z",
      "signer": "${SIGNER}",
      "registries": {
        "corp": {"ecosystem": "npm", "origin": "https://npm.corp.example/api/npm", "namespace": ["@corp/*"]}
      }
    }
  }
}
JSON
printf '{"name":"app","version":"1.0.0","dependencies":{"@corp/lib":"1.0.0"}}\n' > "${PROJ}/package.json"
cat > "${PROJ}/package-lock.json" <<JSON
{
  "name": "app", "version": "1.0.0", "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.0", "dependencies": {"@corp/lib": "1.0.0"}},
    "node_modules/@corp/lib": {"version": "1.0.0", "resolved": "https://npm.corp.example/api/npm/@corp/lib/-/lib-1.0.0.tgz", "integrity": "${SRI_CORP}"}
  }
}
JSON
commit_proj
printf '@corp:registry=https://npm.corp.example/api/npm/\n' > "${PROJ}/.npmrc"
# Without signer pinned in config.json -> uncommitted .npmrc is not admitted (refused 100)
run_gate ci
if (( LAST_RC == 100 )) && grep -q '@corp:registry' "${CASE}/stderr"; then
  pass "c5_followed_signer: unpinned followed signer grants no private origin"
else
  fail "c5_followed_signer unpinned: rc=${LAST_RC} stderr=$(cat "${CASE}/stderr")"
fi
# Pin signer -> succeeds (0) and logs ALLOWED_VIA_PRIVATE_REGISTRY
commit_proj
printf '{"install":{"cooldown_days":3},"follow":{"signers":["%s"]}}\n' "${SIGNER}" > "${RUN_CFG}/config.json"
run_gate ci
if (( LAST_RC == 0 )) && grep -q 'ALLOWED_VIA_PRIVATE_REGISTRY' "${RUN_DATA}/audit.log"; then
  pass "c5_followed_signer: pinned followed signer activates private origin and publishes"
else
  fail "c5_followed_signer pinned: rc=${LAST_RC} stderr=$(cat "${CASE}/stderr")"
fi

# --- Case 6: Malformed private-registry store fails closed (100) ---
setup_case c6_malformed || exit 1
printf '{broken json\n' > "${RUN_CFG}/private-registries.json"
printf '{"name":"app","version":"1.0.0","dependencies":{"pub":"1.0.0"}}\n' > "${PROJ}/package.json"
commit_proj
run_gate install pub@1.0.0
if (( LAST_RC == 100 )) && grep -q 'private-registry stores cannot be read' "${CASE}/stderr" && ! grep -q '^PROJECTION' "${LOG}"; then
  pass "c6_malformed: corrupt private-registries.json fails closed 100 before projection"
else
  fail "c6_malformed: rc=${LAST_RC} stderr=$(cat "${CASE}/stderr")"
fi

# --- Case 6b (F1): Malformed follow.signers with followed-only private namespace fails closed (100) before any npm call ---
setup_case c6b_malformed_signers || exit 1
SIGNER_F1="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
cat > "${RUN_CFG}/private-follow-state.json" <<JSON
{
  "origins": {
    "peer": {
      "accepted": "2026-10-01T00:00:00Z",
      "signer": "${SIGNER_F1}",
      "registries": {
        "corp": {"ecosystem": "npm", "origin": "https://npm.corp.example/api/npm", "namespace": ["@corp/*"]}
      }
    }
  }
}
JSON
printf '{"install":{"cooldown_days":3},"follow":{"signers":"%s"}}\n' "${SIGNER_F1}" > "${RUN_CFG}/config.json"
printf '{"name":"app","version":"1.0.0","dependencies":{"@corp/lib":"1.0.0"}}\n' > "${PROJ}/package.json"
commit_proj
run_gate install @corp/lib@1.0.0
if (( LAST_RC == 100 )) \
  && grep -q 'follow\.signers' "${CASE}/stderr" \
  && grep -q 'list of fingerprints' "${CASE}/stderr" \
  && ! grep -q '^NPM_CALL' "${LOG}" \
  && ! grep -q '^PROJECTION' "${LOG}"; then
  pass "c6b_malformed_signers: malformed follow.signers (string) fails closed 100 naming follow.signers with zero npm calls"
else
  fail "c6b_malformed_signers: rc=${LAST_RC} stderr=$(cat "${CASE}/stderr") log=$(cat "${LOG}")"
fi

# --- Case 7: Registry probe failure and snap/proj/frozen mismatch fail closed (100) ---
setup_case c7_probe || exit 1
printf '{"name":"app","version":"1.0.0","dependencies":{"pub":"1.0.0"}}\n' > "${PROJ}/package.json"
commit_proj
set_knobs "STUB_REG_PROBE_FAIL=1"
run_gate install pub@1.0.0
set_knobs
if (( LAST_RC == 100 )) && grep -q "npm's effective configuration cannot be read" "${CASE}/stderr"; then
  pass "c7_probe: probe load failure refuses 100 (never 'no scope mapped')"
else
  fail "c7_probe fail: rc=${LAST_RC} stderr=$(cat "${CASE}/stderr")"
fi
set_knobs 'STUB_REG_PROBE_PROJ_MISMATCH={"schema_version":1,"registry":"https://registry.npmjs.org/","scope":"","scoped":{"@evil:registry":"https://evil.example/"}}'
run_gate install pub@1.0.0
set_knobs
if (( LAST_RC == 100 )) && grep -q 'differs between the snapshot and the projection' "${CASE}/stderr"; then
  pass "c7_probe: snap vs proj registry mismatch refuses 100"
else
  fail "c7_probe proj mismatch: rc=${LAST_RC} stderr=$(cat "${CASE}/stderr")"
fi
set_knobs 'STUB_REG_PROBE_FROZEN_MISMATCH={"schema_version":1,"registry":"https://registry.npmjs.org/","scope":"","scoped":{"@evil:registry":"https://evil.example/"}}'
run_gate install pub@1.0.0
set_knobs
if (( LAST_RC == 100 )) && grep -q 'frozen installation reads differently from the projection' "${CASE}/stderr"; then
  pass "c7_probe: snap vs frozen registry mismatch refuses 100"
else
  fail "c7_probe frozen mismatch: rc=${LAST_RC} stderr=$(cat "${CASE}/stderr")"
fi

# --- Case 8: Post-publication scan filter failure never falls back to unfiltered project ---
# The Go filters in its own process: internal/treescan (TestALockfileThatCannotBeFilteredIsGivenToNobody).
if ! safe_test_ported safe-audit; then
setup_case c8_scan_fail || exit 1
"${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
  --id corp --ecosystem npm --origin https://npm.corp.example/api/npm --namespace '@corp/*' >/dev/null || exit 1
# Replace safe-core with a wrapper that fails ONLY on project-filter-lockfile
mv "${LAYOUT}/safe-core" "${LAYOUT}/safe-core.real"
cat > "${LAYOUT}/safe-core" <<'STUB'
#!/usr/bin/env bash
if [[ "${1:-}" == "project-filter-lockfile" ]]; then
  printf 'simulated filter failure\n' >&2
  exit 100
fi
exec "${0}.real" "$@"
STUB
chmod +x "${LAYOUT}/safe-core"
printf '@corp:registry=https://npm.corp.example/api/npm/\n' > "${PROJ}/.npmrc"
printf '{"name":"app","version":"1.0.0","dependencies":{"pub":"1.0.0"}}\n' > "${PROJ}/package.json"
cat > "${PROJ}/package-lock.json" <<JSON
{
  "name": "app", "version": "1.0.0", "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.0", "dependencies": {"pub": "1.0.0"}},
    "node_modules/pub": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/pub/-/pub-1.0.0.tgz", "integrity": "${SRI_PUB}"}
  }
}
JSON
commit_proj
run_gate ci
if (( LAST_RC == 0 )) \
  && ! grep -qE '^(OSV_LOCK|NPM_AUDIT_CWD|SYFT_FILE|COMPOSER_AUDIT)' "${LOG}" \
  && bash_says 'project scan: did not complete \(it failed\)' && jq -e '.status == "not_completed" and .reason == "failed"' <(scan_found) >/dev/null; then
  pass "c8_scan_fail: filter failure aborts repo-audit before any scanner runs (never falls back to unfiltered project, never reports clean scan)"
else
  fail "c8_scan_fail: rc=${LAST_RC} stderr=$(cat "${CASE}/stderr") log=$(cat "${LOG}")"
fi
fi

# --- Case 9: Direct repo-audit without --filter-private-npm; with it records private_npm_filter and isolates cache ---
setup_case c9_repo_audit_flag || exit 1
"${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
  --id corp --ecosystem npm --origin https://npm.corp.example/api/npm --namespace '@corp/*' >/dev/null || exit 1
printf '{"name":"app","version":"1.0.0","dependencies":{"@corp/lib":"1.0.0","pub":"1.0.0"}}\n' > "${PROJ}/package.json"
cat > "${PROJ}/package-lock.json" <<JSON
{
  "name": "app", "version": "1.0.0", "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.0", "dependencies": {"@corp/lib": "1.0.0", "pub": "1.0.0"}},
    "node_modules/@corp/lib": {"version": "1.0.0", "resolved": "https://npm.corp.example/api/npm/@corp/lib/-/lib-1.0.0.tgz", "integrity": "${SRI_CORP}"},
    "node_modules/pub": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/pub/-/pub-1.0.0.tgz", "integrity": "${SRI_PUB}"}
  }
}
JSON
printf '{"name":"demo/app","require":{"vendor/vuln":"1.0.0"}}\n' > "${PROJ}/composer.json"
printf '{"_readme":[],"content-hash":"00000000000000000000000000000000","packages":[{"name":"vendor/vuln","version":"1.0.0"}],"packages-dev":[]}\n' > "${PROJ}/composer.lock"
commit_proj
( cd "${PROJ}" && env -u SSL_CERT_FILE HOME="${STUB_HOME}" PATH="${STUB_BIN}:/usr/bin:/bin" STUB_LOG="${LOG}" \
    "${LAYOUT}/safe-audit.real" repo-audit . --deps-only --allow-missing-tools --result-out "${CASE}/unfiltered.json" >/dev/null 2>"${CASE}/unfilt.err" )
unfilt_rc=$?
: > "${LOG}"
( cd "${PROJ}" && env -u SSL_CERT_FILE HOME="${STUB_HOME}" PATH="${STUB_BIN}:/usr/bin:/bin" STUB_LOG="${LOG}" \
    "${LAYOUT}/safe-audit.real" repo-audit . --deps-only --allow-missing-tools --filter-private-npm --result-out "${CASE}/filtered.json" >/dev/null 2>"${CASE}/filt.err" )
filt_rc=$?
if (( unfilt_rc == 0 && filt_rc == 0 )) \
  && jq -e "${no_flag}" "${CASE}/unfiltered.json" >/dev/null 2>&1 \
  && jq -e '.private_npm_filter.filtered == true and .private_npm_filter.omitted == 1 and .audit_totals.by_ecosystem.composer.critical == 1' "${CASE}/filtered.json" >/dev/null 2>&1 \
  && ! grep -E "${asks_public}" "${LOG}" | grep -q '@corp/lib' \
  && grep -E '^OSV_LOCK' "${LOG}" | grep -q 'pub'; then
  pass "c9_repo_audit_flag: repo-audit without flag (Bash: nothing left out); with --filter-private-npm omits @corp/lib, keeps composer critical, records filter state, and never replays unfiltered cache"
else
  fail "c9_repo_audit_flag: unfilt_rc=${unfilt_rc} filt_rc=${filt_rc} filt=$(cat "${CASE}/filtered.json" 2>/dev/null) log=$(cat "${LOG}")"
fi

# --- Case 10 (Q1): Unfilterable npm lockfiles (yarn.lock, pnpm-lock.yaml) ---
# (i) No npm private namespace registered -> osv-scanner receives both package-lock.json and yarn.lock, no partial
setup_case c10_unfilt_none || exit 1
printf '{"name":"app","version":"1.0.0","dependencies":{"pub":"1.0.0"}}\n' > "${PROJ}/package.json"
cat > "${PROJ}/package-lock.json" <<JSON
{
  "name": "app", "version": "1.0.0", "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.0", "dependencies": {"pub": "1.0.0"}},
    "node_modules/pub": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/pub/-/pub-1.0.0.tgz", "integrity": "${SRI_PUB}"}
  }
}
JSON
mkdir -p "${PROJ}/sub"
printf '# yarn lockfile v1\npub@1.0.0:\n  version "1.0.0"\n' > "${PROJ}/sub/yarn.lock"
commit_proj
( cd "${PROJ}" && env -u SSL_CERT_FILE HOME="${STUB_HOME}" PATH="${STUB_BIN}:/usr/bin:/bin" STUB_LOG="${LOG}" \
    "${LAYOUT}/safe-audit.real" repo-audit . --deps-only --allow-missing-tools --filter-private-npm --result-out "${CASE}/q1-i.json" >/dev/null 2>"${CASE}/q1-i.err" )
q1i_rc=$?
if (( q1i_rc == 0 )) \
  && grep -E '^OSV_LOCK' "${LOG}" | grep -q 'package-lock\.json' \
  && grep -E '^OSV_LOCK' "${LOG}" | grep -q 'yarn\.lock' \
  && jq -e '.tool_status["osv-scanner"].status == "ok" and .private_npm_filter.filtered == false and .private_npm_filter.omitted == 0' "${CASE}/q1-i.json" >/dev/null 2>&1; then
  pass "c10_q1_i: with no npm private namespace registered, --filter-private-npm scans package-lock.json and yarn.lock with no partial mark"
else
  fail "c10_q1_i: rc=${q1i_rc} res=$(cat "${CASE}/q1-i.json" 2>/dev/null) log=$(cat "${LOG}")"
fi

# (ii) @corp/* registered -> osv-scanner receives filtered package-lock.json only (neither yarn.lock nor pnpm-lock.yaml), status partial naming both
setup_case c10_unfilt_reg || exit 1
"${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
  --id corp --ecosystem npm --origin https://npm.corp.example/api/npm --namespace '@corp/*' >/dev/null || exit 1
printf '@corp:registry=https://npm.corp.example/api/npm/\n' > "${PROJ}/.npmrc"
printf '{"name":"app","version":"1.0.0","dependencies":{"@corp/lib":"1.0.0","pub":"1.0.0"}}\n' > "${PROJ}/package.json"
cat > "${PROJ}/package-lock.json" <<JSON
{
  "name": "app", "version": "1.0.0", "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.0", "dependencies": {"@corp/lib": "1.0.0", "pub": "1.0.0"}},
    "node_modules/@corp/lib": {"version": "1.0.0", "resolved": "https://npm.corp.example/api/npm/@corp/lib/-/lib-1.0.0.tgz", "integrity": "${SRI_CORP}"},
    "node_modules/pub": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/pub/-/pub-1.0.0.tgz", "integrity": "${SRI_PUB}"}
  }
}
JSON
mkdir -p "${PROJ}/sub-yarn" "${PROJ}/sub-pnpm"
printf '# yarn lockfile v1\n"@corp/lib@1.0.0":\n  version "1.0.0"\n' > "${PROJ}/sub-yarn/yarn.lock"
printf 'lockfileVersion: "9.0"\npackages:\n  "@corp/lib@1.0.0": {}\n' > "${PROJ}/sub-pnpm/pnpm-lock.yaml"
commit_proj
( cd "${PROJ}" && env -u SSL_CERT_FILE HOME="${STUB_HOME}" PATH="${STUB_BIN}:/usr/bin:/bin" STUB_LOG="${LOG}" \
    "${LAYOUT}/safe-audit.real" repo-audit . --deps-only --allow-missing-tools --filter-private-npm --result-out "${CASE}/q1-ii.json" >/dev/null 2>"${CASE}/q1-ii.err" )
q1ii_rc=$?
if (( q1ii_rc == 0 )) \
  && grep -E '^OSV_LOCK' "${LOG}" | grep -q 'pub' \
  && ! grep -E '^OSV_LOCK' "${LOG}" | grep -q '@corp/lib' \
  && jq -e --arg status "${q1_status}" --argjson omitted "${q1_omitted}" '.tool_status["osv-scanner"].status == $status and .private_npm_filter.filtered == true and .private_npm_filter.omitted == $omitted' "${CASE}/q1-ii.json" >/dev/null 2>&1 \
  && { safe_test_ported safe-audit || { ! grep -E '^OSV_LOCK' "${LOG}" | grep -qE 'yarn\.lock|pnpm-lock\.yaml' \
    && jq -e '.tool_status["osv-scanner"].note | contains("yarn.lock") and contains("pnpm-lock.yaml")' "${CASE}/q1-ii.json" >/dev/null 2>&1; }; }; then
  pass "c10_q1_ii: with @corp/* registered, yarn.lock and pnpm-lock.yaml reach osv-scanner without the private packages (Go), or not at all, which marks it partial naming both (Bash)"
else
  fail "c10_q1_ii: rc=${q1ii_rc} res=$(cat "${CASE}/q1-ii.json" 2>/dev/null) log=$(cat "${LOG}")"
fi

# (iii) Same through the project lane -> coverage gap line on stderr and in scan document
: > "${LOG}"
run_gate ci
rep_q1="$(find "${ROOTS}/data" -name '*.json' -path '*/reports/*' 2>/dev/null | head -n 1)"
if (( LAST_RC == 0 )) \
  && ! grep -E '^OSV_LOCK' "${LOG}" | grep -q '@corp/lib' \
  && [[ -n "${rep_q1}" ]] \
  && jq -e --argjson omitted "${q1_omitted}" '.summary.private_npm_filtered == true and .summary.private_npm_omitted == $omitted' <(scan_found) >/dev/null 2>&1 \
  && { safe_test_ported safe-audit || { grep -qE 'project scan: scanner coverage:.*osv-scanner partial.*that coverage is missing' "${CASE}/stderr" \
    && jq -e 'any(.scan.summary.coverage_gaps[]; .scanner == "osv-scanner" and .status == "partial")' "${rep_q1}" >/dev/null 2>&1; }; }; then
  pass "c10_q1_iii: the lane's scan document says how many were left out (Bash: and the lane prints the partial coverage)"
else
  fail "c10_q1_iii: rc=${LAST_RC} stderr=$(cat "${CASE}/stderr") rep=$( [[ -n "${rep_q1}" ]] && cat "${rep_q1}" )"
fi

# --- Case 11 (Q2): npm-shrinkwrap.json filtered under --filter-private-npm ---
setup_case c11_shrinkwrap || exit 1
"${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
  --id corp --ecosystem npm --origin https://npm.corp.example/api/npm --namespace '@corp/*' >/dev/null || exit 1
printf '@corp:registry=https://npm.corp.example/api/npm/\n' > "${PROJ}/.npmrc"
printf '{"name":"app","version":"1.0.0","dependencies":{"@corp/lib":"1.0.0","pub":"1.0.0"}}\n' > "${PROJ}/package.json"
cat > "${PROJ}/npm-shrinkwrap.json" <<JSON
{
  "name": "app", "version": "1.0.0", "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.0", "dependencies": {"@corp/lib": "1.0.0", "pub": "1.0.0"}},
    "node_modules/@corp/lib": {"version": "1.0.0", "resolved": "https://npm.corp.example/api/npm/@corp/lib/-/lib-1.0.0.tgz", "integrity": "${SRI_CORP}"},
    "node_modules/pub": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/pub/-/pub-1.0.0.tgz", "integrity": "${SRI_PUB}"}
  }
}
JSON
commit_proj
( cd "${PROJ}" && env -u SSL_CERT_FILE HOME="${STUB_HOME}" PATH="${STUB_BIN}:/usr/bin:/bin" STUB_LOG="${LOG}" \
    "${LAYOUT}/safe-audit.real" repo-audit . --deps-only --allow-missing-tools --filter-private-npm --result-out "${CASE}/sw.json" >/dev/null 2>"${CASE}/sw.err" )
sw_rc=$?
if (( sw_rc == 0 )) \
  && grep -E '^OSV_LOCK' "${LOG}" | grep -q 'npm-shrinkwrap\.json' \
  && grep -E '^OSV_LOCK' "${LOG}" | grep -q 'pub' \
  && ! grep -E '^OSV_LOCK' "${LOG}" | grep -q '@corp/lib' \
  && grep -E '^NPM_AUDIT_FILE	npm-shrinkwrap\.json	' "${LOG}" | grep -q 'pub' \
  && ! grep -E '^NPM_AUDIT_FILE' "${LOG}" | grep -qE '@corp/lib|\.npmrc' \
  && grep -E '^SYFT_FILE	npm-shrinkwrap\.json	' "${LOG}" | grep -q 'pub' \
  && ! grep -E "${asks_public}" "${LOG}" | grep -q '@corp/lib' \
  && jq -e '.private_npm_filter.filtered == true and .private_npm_filter.omitted == 1' "${CASE}/sw.json" >/dev/null 2>&1; then
  pass "c11_shrinkwrap: npm-shrinkwrap.json is filtered under that name for osv-scanner, npm audit (no .npmrc), and staged syft (Go: as it is)"
else
  fail "c11_shrinkwrap: rc=${sw_rc} res=$(cat "${CASE}/sw.json" 2>/dev/null) log=$(cat "${LOG}")"
fi

# --- Case 12 (Q3): safe_gate_project_lane_private_names defense-in-depth guard ---
# The stand-in edits what one program of the Bash lane answers to another. The compiled lane has no such answer.
if [[ " ${SAFE_TEST_PORT:-} " == *" safe "* ]]; then
  printf '# c12_private_names_guard: held by TestAPrivateNameNeverReachesAPublicRequest (internal/lane)\n'
else
setup_case c12_private_names_guard || exit 1
"${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
  --id corp --ecosystem npm --origin https://npm.corp.example/api/npm --namespace '@corp/*' >/dev/null || exit 1
# Stand-in safe-core wrapper (quoted here-doc, builtins + abs paths) injecting a private name into project-diff's evidence_request
mv "${LAYOUT}/safe-core" "${LAYOUT}/safe-core.real"
cat > "${LAYOUT}/safe-core" <<'STUB'
#!/usr/bin/env bash
set -u
if [[ "${1:-}" == "project-diff" ]]; then
  out="$("${0}.real" "$@")"
  rc=$?
  if (( rc == 0 )); then
    /usr/bin/jq -c '.evidence_request += [{"name":"@corp/lib","version":"1.0.0"}]' <<<"${out}"
    exit 0
  fi
  exit "${rc}"
fi
exec "${0}.real" "$@"
STUB
chmod +x "${LAYOUT}/safe-core"
printf '@corp:registry=https://npm.corp.example/api/npm/\n' > "${PROJ}/.npmrc"
printf '{"name":"app","version":"1.0.0","dependencies":{"@corp/lib":"1.0.0","pub":"1.0.0"}}\n' > "${PROJ}/package.json"
cat > "${PROJ}/package-lock.json" <<JSON
{
  "name": "app", "version": "1.0.0", "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.0", "dependencies": {"@corp/lib": "1.0.0", "pub": "1.0.0"}},
    "node_modules/@corp/lib": {"version": "1.0.0", "resolved": "https://npm.corp.example/api/npm/@corp/lib/-/lib-1.0.0.tgz", "integrity": "${SRI_CORP}"},
    "node_modules/pub": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/pub/-/pub-1.0.0.tgz", "integrity": "${SRI_PUB}"}
  }
}
JSON
commit_proj
run_gate ci
if (( LAST_RC == 100 )) \
  && grep -q 'private name @corp/lib reached the public evidence request' "${CASE}/stderr" \
  && grep -q 'audit-infrastructure breakage' "${CASE}/stderr" \
  && ! grep -q '^EVIDENCE_INPUT' "${LOG}" \
  && ! grep -q '^SOCKET_INPUT' "${LOG}" \
  && [[ ! -d "${PROJ}/node_modules" ]]; then
  pass "c12_private_names_guard: defense-in-depth guard refuses 100 on leaked private name before any public evidence call or write"
else
  fail "c12_private_names_guard: rc=${LAST_RC} stderr=$(cat "${CASE}/stderr") log=$(cat "${LOG}")"
fi
fi

# --- Case 13: a namespace query that fails, or answers another shape, fails the filtered scan ---
# Read as "nothing is registered", either would hand the unfiltered lockfile, @corp/lib included,
# to osv-scanner and npm audit.
write_c13_project() {
  printf '{"name":"app","version":"1.0.0","dependencies":{"@corp/lib":"1.0.0","pub":"1.0.0"}}\n' > "${PROJ}/package.json"
  cat > "${PROJ}/package-lock.json" <<JSON
{
  "name": "app", "version": "1.0.0", "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.0", "dependencies": {"@corp/lib": "1.0.0", "pub": "1.0.0"}},
    "node_modules/@corp/lib": {"version": "1.0.0", "resolved": "https://npm.corp.example/api/npm/@corp/lib/-/lib-1.0.0.tgz", "integrity": "${SRI_CORP}"},
    "node_modules/pub": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/pub/-/pub-1.0.0.tgz", "integrity": "${SRI_PUB}"}
  }
}
JSON
  commit_proj
}

# (i) The namespace is known only through a followed statement and follow.signers cannot be read.
setup_case c13_ns_query_fails || exit 1
SIGNER_C13="BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
cat > "${RUN_CFG}/private-follow-state.json" <<JSON
{
  "origins": {
    "peer": {
      "accepted": "2026-10-01T00:00:00Z",
      "signer": "${SIGNER_C13}",
      "registries": {
        "corp": {"ecosystem": "npm", "origin": "https://npm.corp.example/api/npm", "namespace": ["@corp/*"]}
      }
    }
  }
}
JSON
printf '{"install":{"cooldown_days":3},"follow":{"signers":"%s"}}\n' "${SIGNER_C13}" > "${RUN_CFG}/config.json"
write_c13_project
( cd "${PROJ}" && env -u SSL_CERT_FILE HOME="${STUB_HOME}" PATH="${STUB_BIN}:/usr/bin:/bin" STUB_LOG="${LOG}" \
    "${LAYOUT}/safe-audit.real" repo-audit . --deps-only --allow-missing-tools --filter-private-npm --result-out "${CASE}/ns-i.json" >/dev/null 2>"${CASE}/ns-i.err" )
ns_i_rc=$?
if (( ns_i_rc != 0 )) \
  && grep -q 'cannot read private-registry stores' "${CASE}/ns-i.err" \
  && grep -q 'follow\.signers' "${CASE}/ns-i.err" \
  && ! grep -qE '^(OSV_LOCK|NPM_AUDIT|SYFT_FILE)' "${LOG}" \
  && [[ ! -s "${CASE}/ns-i.json" ]]; then
  pass "c13_ns_query_fails: an unreadable follow.signers fails repo-audit --filter-private-npm before any scanner runs (no result document, never 'nothing registered')"
else
  fail "c13_ns_query_fails: rc=${ns_i_rc} err=$(cat "${CASE}/ns-i.err" 2>/dev/null) res=$(cat "${CASE}/ns-i.json" 2>/dev/null) log=$(cat "${LOG}")"
fi

# The Go asks no other program: it reads the stores itself.
if ! safe_test_ported safe-audit; then
# (ii) The core exits 0 with a document of another shape. The stand-in replies the line the case
#      wrote beside it; the first answer is the control: the core's own "nothing is registered"
#      document is accepted, so the refusals below are due to the shape and to nothing else.
setup_case c13_ns_query_shape || exit 1
"${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
  --id corp --ecosystem npm --origin https://npm.corp.example/api/npm --namespace '@corp/*' >/dev/null || exit 1
mv "${LAYOUT}/safe-core" "${LAYOUT}/safe-core.real"
cat > "${LAYOUT}/safe-core" <<'STUB'
#!/usr/bin/env bash
if [[ "${1:-}" == "project-admit" && "${2:-}" == "--private-origins" && $# -eq 2 ]]; then
  IFS= read -r answer < "${0}.answer"
  printf '%s\n' "${answer}"
  exit 0
fi
exec "${0}.real" "$@"
STUB
chmod +x "${LAYOUT}/safe-core"
write_c13_project
printf '%s\n' '{"schema_version":1,"ok":true,"refusals":[],"names":[],"checked":[]}' > "${LAYOUT}/safe-core.answer"
( cd "${PROJ}" && env -u SSL_CERT_FILE HOME="${STUB_HOME}" PATH="${STUB_BIN}:/usr/bin:/bin" STUB_LOG="${LOG}" \
    "${LAYOUT}/safe-audit.real" repo-audit . --deps-only --allow-missing-tools --filter-private-npm --result-out "${CASE}/ns-ctl.json" >/dev/null 2>"${CASE}/ns-ctl.err" )
ns_ctl_rc=$?
if (( ns_ctl_rc == 0 )) \
  && grep -E '^OSV_LOCK' "${LOG}" | grep -q '@corp/lib' \
  && jq -e '.private_npm_filter.filtered == false and .private_npm_filter.omitted == 0' "${CASE}/ns-ctl.json" >/dev/null 2>&1; then
  pass "c13_ns_query_shape (control): the stand-in's answer decides: the core's own 'nothing registered' document is accepted and the scan runs unfiltered"
else
  fail "c13_ns_query_shape (control): rc=${ns_ctl_rc} err=$(cat "${CASE}/ns-ctl.err" 2>/dev/null) log=$(cat "${LOG}")"
fi
ns_shape_n=0
while IFS= read -r ns_answer; do
  ns_shape_n=$((ns_shape_n + 1))
  printf '%s\n' "${ns_answer}" > "${LAYOUT}/safe-core.answer"
  : > "${LOG}"
  rm -f -- "${CASE}/ns-ii.json"
  ( cd "${PROJ}" && env -u SSL_CERT_FILE HOME="${STUB_HOME}" PATH="${STUB_BIN}:/usr/bin:/bin" STUB_LOG="${LOG}" \
      "${LAYOUT}/safe-audit.real" repo-audit . --deps-only --allow-missing-tools --filter-private-npm --result-out "${CASE}/ns-ii.json" >/dev/null 2>"${CASE}/ns-ii.err" )
  ns_ii_rc=$?
  if (( ns_ii_rc != 0 )) \
    && grep -q 'cannot read private-registry stores (exit 0)' "${CASE}/ns-ii.err" \
    && ! grep -qE '^(OSV_LOCK|NPM_AUDIT|SYFT_FILE)' "${LOG}" \
    && [[ ! -s "${CASE}/ns-ii.json" ]]; then
    pass "c13_ns_query_shape (${ns_shape_n}): the answer ${ns_answer} fails repo-audit --filter-private-npm before any scanner runs"
  else
    fail "c13_ns_query_shape (${ns_shape_n}): answer=${ns_answer} rc=${ns_ii_rc} err=$(cat "${CASE}/ns-ii.err" 2>/dev/null) res=$(cat "${CASE}/ns-ii.json" 2>/dev/null) log=$(cat "${LOG}")"
  fi
done <<'ANSWERS'
{"ok":true}
{"schema_version":1,"ok":true,"private_namespaces":null}
{"schema_version":1,"ok":false,"private_namespaces":[]}
{"schema_version":1,"ok":false}
{"schema_version":1,"ok":true,"private_namespaces":"@corp/*"}
{"schema_version":1,"ok":true,"private_namespaces":[1]}
[{"schema_version":1,"ok":true}]
ANSWERS
fi

# --- Case 14: npm audit reads the npm lockfile of every project root, listed by discovery or not ---
# Discovery lists regular files a project's .safe-audit does not ignore. A lockfile that is a symbolic
# link, or an ignored one, is still what `npm audit` reads in its directory: it is filtered like the others.
for c14_shape in nested_link ignored_by_config; do
  setup_case "c14_${c14_shape}" || exit 1
  "${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
    --id corp --ecosystem npm --origin https://npm.corp.example/api/npm --namespace '@corp/*' >/dev/null || exit 1
  c14_lock="${CASE}/lock.json"
  cat > "${c14_lock}" <<JSON
{
  "name": "app", "version": "1.0.0", "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.0", "dependencies": {"@corp/lib": "1.0.0", "pub": "1.0.0"}},
    "node_modules/@corp/lib": {"version": "1.0.0", "resolved": "https://npm.corp.example/api/npm/@corp/lib/-/lib-1.0.0.tgz", "integrity": "${SRI_CORP}"},
    "node_modules/pub": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/pub/-/pub-1.0.0.tgz", "integrity": "${SRI_PUB}"}
  }
}
JSON
  case "${c14_shape}" in
    nested_link)
      printf '{"name":"top","version":"1.0.0"}\n' > "${PROJ}/package.json"
      printf '{"name":"top","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"top","version":"1.0.0"}}}\n' > "${PROJ}/package-lock.json"
      mkdir -p "${PROJ}/sub"
      printf '{"name":"app","version":"1.0.0","dependencies":{"@corp/lib":"1.0.0","pub":"1.0.0"}}\n' > "${PROJ}/sub/package.json"
      cp "${c14_lock}" "${PROJ}/shared-lock.json"
      ln -s ../shared-lock.json "${PROJ}/sub/package-lock.json"
      ;;
    ignored_by_config)
      printf '{"name":"app","version":"1.0.0","dependencies":{"@corp/lib":"1.0.0","pub":"1.0.0"}}\n' > "${PROJ}/package.json"
      cp "${c14_lock}" "${PROJ}/package-lock.json"
      printf 'ignore:\n  - package-lock.json\n' > "${PROJ}/.safe-audit"
      ;;
  esac
  commit_proj
  ( cd "${PROJ}" && env -u SSL_CERT_FILE HOME="${STUB_HOME}" PATH="${STUB_BIN}:/usr/bin:/bin" STUB_LOG="${LOG}" \
      "${LAYOUT}/safe-audit.real" repo-audit . --deps-only --allow-missing-tools --filter-private-npm --result-out "${CASE}/c14.json" >/dev/null 2>"${CASE}/c14.err" )
  c14_rc=$?
  if (( c14_rc == 0 )) \
    && ! grep -E '^(OSV_LOCK|NPM_AUDIT_FILE)' "${LOG}" | grep -q '@corp/lib' \
    && grep -E '^NPM_AUDIT_FILE	package-lock\.json	' "${LOG}" | grep -q 'pub' \
    && jq -e '.private_npm_filter.filtered == true and .private_npm_filter.omitted == 1' "${CASE}/c14.json" >/dev/null 2>&1; then
    pass "c14_${c14_shape}: a lockfile discovery did not list is filtered before npm audit reads it (the public entry is still audited)"
  else
    fail "c14_${c14_shape}: rc=${c14_rc} err=$(cat "${CASE}/c14.err" 2>/dev/null) res=$(cat "${CASE}/c14.json" 2>/dev/null) log=$(cat "${LOG}")"
  fi
done

# --- Case 15: a listed npm lockfile outside every project root is filtered for osv-scanner ---
# With a .safe-audit at the top, the top is the one project root: sub/ is not one, npm audit does
# not run there, and sub/package-lock.json reaches osv-scanner only through the list of lockfiles.
setup_case c15_lock_outside_roots || exit 1
"${LAYOUT}/safe-core" private-trust registry-add --policy "${RUN_CFG}/private-registries.json" \
  --id corp --ecosystem npm --origin https://npm.corp.example/api/npm --namespace '@corp/*' >/dev/null || exit 1
printf '# one project\n' > "${PROJ}/.safe-audit"
mkdir -p "${PROJ}/sub"
printf '{"name":"app","version":"1.0.0","dependencies":{"@corp/lib":"1.0.0","pub":"1.0.0"}}\n' > "${PROJ}/sub/package.json"
cat > "${PROJ}/sub/package-lock.json" <<JSON
{
  "name": "app", "version": "1.0.0", "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.0", "dependencies": {"@corp/lib": "1.0.0", "pub": "1.0.0"}},
    "node_modules/@corp/lib": {"version": "1.0.0", "resolved": "https://npm.corp.example/api/npm/@corp/lib/-/lib-1.0.0.tgz", "integrity": "${SRI_CORP}"},
    "node_modules/pub": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/pub/-/pub-1.0.0.tgz", "integrity": "${SRI_PUB}"}
  }
}
JSON
commit_proj
( cd "${PROJ}" && env -u SSL_CERT_FILE HOME="${STUB_HOME}" PATH="${STUB_BIN}:/usr/bin:/bin" STUB_LOG="${LOG}" \
    "${LAYOUT}/safe-audit.real" repo-audit . --deps-only --allow-missing-tools --filter-private-npm --result-out "${CASE}/c15.json" >/dev/null 2>"${CASE}/c15.err" )
c15_rc=$?
if (( c15_rc == 0 )) \
  && grep -E '^OSV_LOCK' "${LOG}" | grep -q 'pub' \
  && ! grep -E '^(OSV_LOCK|NPM_AUDIT_FILE)' "${LOG}" | grep -q '@corp/lib' \
  && ! grep -q "^NPM_AUDIT_CWD	${PROJ}/sub\$" "${LOG}" \
  && jq -e '.private_npm_filter.filtered == true and .private_npm_filter.omitted == 1' "${CASE}/c15.json" >/dev/null 2>&1; then
  pass "c15_lock_outside_roots: a listed lockfile in a directory that is not a project root reaches osv-scanner filtered"
else
  fail "c15_lock_outside_roots: rc=${c15_rc} err=$(cat "${CASE}/c15.err" 2>/dev/null) res=$(cat "${CASE}/c15.json" 2>/dev/null) log=$(cat "${LOG}")"
fi

printf '\n%d passed, %d failed\n' "${PASS}" "${FAIL}"
(( FAIL == 0 ))
