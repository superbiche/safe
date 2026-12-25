#!/usr/bin/env bash
# Hermetic suite (ticket 1711): the operator's confirmation of an unnamed dependency in the npm project lane is recorded as a
# closure confirmation after a verified publication, and a follower's project lane reads exactly those findings from it.
#
# Drives `safe gate npm` from a safe_test_layout (stand-in node/npm, stand-in scanners, a stand-in auditor that hands
# `lane-acceptances`, `lane-revoke` and `record-installed` to the REAL auditor beside it, the real safe-core and safe-run):
#   1. origin: the operator answers [y] at the adverse prompt; a hoisted, a nested and a bundling-parent dependency are recorded
#      (the bundled member is not, a clean dependency is not, an inherited advisory is not); the prompt says what [y] records
#   2. nothing is recorded when the answer is N, when the command publishes no tree (--package-lock-only), or under an agent marker
#   3. follower: the ledger of a followed statement clears exactly those advisories for those exact versions, unattended; a new
#      advisory, a critical one, the same package named by the command, a changed version, an unpinned signer all keep the refusal
# The statement and the follow themselves (signing, the ledger, released followers) are in tests/run/host_allow_follow.sh.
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
WORK="$(mktemp -d "${TMPDIR:-/tmp}/safe-lane-closure-hermetic.XXXXXX")" || exit 1
closure_suite_cleanup() {
  # the chain case's throwaway key has an agent of its own, under the suite's scratch: it ends with the suite
  [[ ! -d "${WORK}/chain/gnupg" ]] || gpgconf --homedir "${WORK}/chain/gnupg" --kill all >/dev/null 2>&1 || true
  [[ -z "${REGISTRY_PID:-}" ]] || kill "${REGISTRY_PID}" 2>/dev/null || true
  rm -rf -- "${WORK}"
}
safe_test_compose_exit_trap closure_suite_cleanup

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
  printf '{"install":{"cooldown_days":0}}\n' > "${RUN_CFG}/config.json"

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
    /usr/bin/jq -c --argjson adv "${STUB_ADVISORIES:-{\}}" '{
      schema_version: 1,
      policy: {block_severities: ["critical"]},
      identities: [.packages[] | {name, version, coverage: "complete", gap: "", advisories: ($adv[.name + "@" + .version] // [])}],
      blocklist: []
    }' <<<"${in}"
    exit 0
    ;;
  lane-socket-evidence)
    in="$(/bin/cat)"
    printf 'SOCKET_INPUT\t%s\n' "${in}" >> "${LOG}"
    /usr/bin/jq -c '{
      schema_version: 1,
      roots: [.roots[] | {name, version, outcome: "clear", line: "score 100", gate_exit: 0, causes: [], cached: true}],
      cached_blocks: [],
      cache_gap: ""
    }' <<<"${in}"
    exit 0
    ;;
  lane-revoke)
    # (a knob lets a case keep an entry the lane would remove, to reach the writer with it: see c6)
    if [[ "${STUB_NO_REVOKE:-0}" == "1" ]]; then printf '{"revoked":[]}\n'; exit 0; fi
    exec "${0}.real" "${ORIG_ARGS[@]}"
    ;;
  lane-acceptances|record-installed)
    # the REAL doors: the records and the follower's reading are what this suite is about
    exec "${0}.real" "${ORIG_ARGS[@]}"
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
        roots: [.roots[] | {name, version, outcome: "clear", line: "score 100", gate_exit: 0, causes: [], cached: true}],
        cached_blocks: [],
        cache_gap: ""
      }' <<<"${in}"
      exit 0
    fi
    printf 'PACKAGE_AUDIT\t%s\n' "$*" >> "${LOG}"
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
# An install can finish well before its bounded project report returns.
# Allow for loaded workers, but bound both a silent stall and noisy loops.
hard_stop = time.monotonic() + 300
deadline = time.monotonic() + 120
status = None
while True:
    r, _, _ = select.select([master], [], [], 0.05)
    if r:
        try:
            chunk = os.read(master, 4096)
            if not chunk:
                break
            buf.extend(chunk)
            deadline = min(hard_stop, time.monotonic() + 120)
        except OSError:
            break
    if sent_idx < len(lines) and (b"[y/N]" in buf or b"anything else cancels:" in buf or b"[N] cancel: " in buf) and (len(buf) > 0) and buf.count(b"[N] cancel: ") + buf.count(b"[y/N]") + buf.count(b"anything else cancels:") > sent_idx:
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
    if time.monotonic() > deadline:
        print("project lane PTY timeout, answers sent %d/%d" % (sent_idx, len(lines)), file=sys.stderr)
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

# ---- fixtures ---------------------------------------------------------------------------------------------------------------
lock_entry() { # <key> <name> <version> [extra json object]
  local url="https://registry.npmjs.org/$2/-/${2##*/}-$3.tgz"
  jq -cn --arg k "$1" --arg v "$3" --arg r "${url}" --arg i "$(sri_of "$2@$3")" --argjson x "${4:-{\}}" '{($k): ({version: $v, resolved: $r, integrity: $i} + $x)}'
}
bundled_entry() { jq -cn --arg k "$1" --arg v "$2" '{($k): {version: $v, inBundle: true}}'; }
bundle_lock() { # <file>: each package that carries bundled entries gets the integrity of a tarball that holds them
  npm_bundles_lock "${CASE}/npm-tarballs" < "$1" > "$1.new" && mv -- "$1.new" "$1"
}
write_lock() { # <file> <root deps json> <entries...>: a v3 lockfile
  local file="$1" deps="$2" entries
  shift 2
  entries="$(printf '%s\n' "$@" | jq -cs --argjson d "${deps}" 'add + {"": {name: "demo", version: "1.0.0", dependencies: $d}}')"
  jq -n --argjson p "${entries}" '{name: "demo", version: "1.0.0", lockfileVersion: 3, packages: $p}' > "${file}"
}
HIGH='{"id":"GHSA-h1","severity":"high","malware":false}'
adv_of() { jq -cn --arg i "$1" '{id: $i, severity: "high", malware: false}'; }
BASE_ENTRIES=()
setup_project() { # <case name>: a committed baseline (kept, inherited with a standing advisory) and the projection that adds parent
  setup_case "$1" || return 1
  printf '{"name":"demo","version":"1.0.0","dependencies":{"kept":"1.0.0","inherited":"1.0.0"}}\n' > "${PROJ}/package.json"
  write_lock "${PROJ}/package-lock.json" '{"kept":"1.0.0","inherited":"1.0.0"}' \
    "$(lock_entry node_modules/kept kept 1.0.0)" "$(lock_entry node_modules/inherited inherited 1.0.0)"
  printf '{"name":"demo","version":"1.0.0","dependencies":{"kept":"1.0.0","inherited":"1.0.0","parent":"1.0.0"}}\n' > "${CASE}/projected-manifest.json"
  write_lock "${CASE}/projected-lock.json" '{"kept":"1.0.0","inherited":"1.0.0","parent":"1.0.0"}' \
    "$(lock_entry node_modules/kept kept 1.0.0)" "$(lock_entry node_modules/inherited inherited 1.0.0)" \
    "$(lock_entry node_modules/parent parent 1.0.0)" \
    "$(lock_entry node_modules/hdep hdep 1.0.0)" \
    "$(lock_entry node_modules/parent/node_modules/ndep ndep 1.0.0)" \
    "$(lock_entry node_modules/cover cover 1.0.0 '{"hasInstallScript":false}')" "$(bundled_entry node_modules/cover/node_modules/inner 0.1.0)" \
    "$(lock_entry node_modules/clean-dep clean-dep 1.0.0)"
  bundle_lock "${CASE}/projected-lock.json"
  commit_proj
}
ADVISORIES_JSON() { jq -cn --argjson a "$(adv_of GHSA-h1)" --argjson n "$(adv_of GHSA-n1)" --argjson b "$(adv_of GHSA-b1)" --argjson i "$(adv_of GHSA-i1)" \
  '{"hdep@1.0.0": [$a], "ndep@1.0.0": [$n], "inner@0.1.0": [$b], "inherited@1.0.0": [$i]}'; }
closure_store() { printf '%s/install-known.json' "${RUN_CFG}"; }
closure_keys() { jq -r '(.closure_confirmed // {}) | keys | join(",")' "$(closure_store)" 2>/dev/null; }
projected() { set_knobs "STUB_PROJECTED_LOCK=${CASE}/projected-lock.json" "STUB_PROJECTED_MANIFEST=${CASE}/projected-manifest.json" "STUB_ADVISORIES=${1:-$(ADVISORIES_JSON)}"; }

# ---- 1. the origin: [y] records the unnamed dependencies the command introduced, bound to the advisories shown --------------------
setup_project c1_origin || exit 1
projected
run_gate_pty $'y\n' install parent@1.0.0
set_knobs
if (( LAST_RC == 0 )) \
  && [[ "$(closure_keys)" == "npm:cover@1.0.0,npm:hdep@1.0.0,npm:ndep@1.0.0" ]] \
  && jq -e '.closure_confirmed | (.["npm:hdep@1.0.0"] | .advisories == ["GHSA-h1"] and .wait == false and .source == "implicit-default")
      and (.["npm:ndep@1.0.0"].advisories == ["GHSA-n1"]) and (.["npm:cover@1.0.0"].advisories == ["GHSA-b1"])' "$(closure_store)" >/dev/null \
  && jq -e '((.packages // {}) | keys | map(select(test("hdep|ndep|cover|inner|clean-dep|inherited"))) | length) == 0' "$(closure_store)" >/dev/null \
  && grep -q 'recorded your confirmation of hdep@1.0.0 (GHSA-h1' "${CASE}/pty.out" \
  && grep -q 'recorded your confirmation of ndep@1.0.0' "${CASE}/pty.out" \
  && grep -q 'recorded your confirmation of cover@1.0.0' "${CASE}/pty.out" \
  && ! grep -q 'confirmation of inner' "${CASE}/pty.out" \
  && grep -q 'an answer for a dependency this command did not name is shared with install peers when given and recorded for signed export after an eligible install' "${CASE}/pty.out"; then
  pass "c1_origin: [y] records the hoisted, the nested and the bundling dependency with the advisories shown; never the bundled member, a clean dependency or an inherited advisory; no package entry"
else
  fail "c1_origin: rc=${LAST_RC} keys=$(closure_keys) store=$(cat "$(closure_store)" 2>/dev/null) out=$(tail -c 2500 "${CASE}/pty.out")"
fi

# ---- 2. nothing is recorded: N, no published tree, agent markers ------------------------------------------------------------------
setup_project c2_declined || exit 1
projected
run_gate_pty $'N\n' install parent@1.0.0
set_knobs
if (( LAST_RC != 0 )) && [[ -z "$(closure_keys)" ]]; then
  pass "c2_declined: answering N ends the command and records nothing"
else
  fail "c2_declined: rc=${LAST_RC} keys=$(closure_keys)"
fi

setup_project c2_lock_only || exit 1
projected
run_gate_pty $'y\n' install parent@1.0.0 --package-lock-only
set_knobs
if [[ -z "$(closure_keys)" ]]; then
  pass "c2_lock_only: a command that publishes no tree records no closure confirmation"
else
  fail "c2_lock_only: rc=${LAST_RC} keys=$(closure_keys)"
fi

for marker in CODEX_THREAD_ID CODEX_CI CLAUDECODE OPENCODE; do
  setup_project "c2_agent_${marker}" || exit 1
  projected
  run_gate_with_marker "${marker}" install parent@1.0.0
  set_knobs
  if (( LAST_RC == 100 || LAST_RC == 102 )) && [[ -z "$(closure_keys)" ]]; then
    pass "c2_agent_${marker}: an agent session is refused (${LAST_RC}) and nothing is recorded"
  else
    fail "c2_agent_${marker}: rc=${LAST_RC} keys=$(closure_keys) stderr=$(tail -n 3 "${CASE}/stderr")"
  fi
done

# ---- 3. the follower: the ledger of a followed statement clears exactly what was confirmed --------------------------------------
SIGNER_FOLLOW="0123456789ABCDEF0123456789ABCDEF01234567"
seed_follower() { # <advisory json for hdep> [signer in config 1|0]
  local pinned="${2:-1}" signers='[]'
  [[ "${pinned}" != 1 ]] || signers="$(jq -cn --arg s "${SIGNER_FOLLOW}" '[$s]')"
  jq -cn --argjson s "${signers}" '{install: {cooldown_days: 0}, follow: {signers: $s}}' > "${RUN_CFG}/config.json"
  jq -cn --arg s "${SIGNER_FOLLOW}" --argjson h "$1" '{origins: {originfix: {applied: [], granted: [], installed: [], accepted: "gen1", signer: $s, block_overrides: {},
    closure_allowances: {
      "npm:hdep@1.0.0": {advisories: $h, wait: false},
      "npm:ndep@1.0.0": {advisories: ["GHSA-n1"], wait: false},
      "npm:cover@1.0.0": {advisories: ["GHSA-b1"], wait: false}}}}}' > "${RUN_CFG}/follow-state.json"
}
follower_case() { # <name> <advisories json> <expected rc>
  setup_project "$1" || exit 1
  seed_follower '["GHSA-h1"]' "${4:-1}"
  projected "$2"
  run_gate_with_marker CLAUDECODE install parent@1.0.0
  set_knobs
}
follower_case c3_follows "$(ADVISORIES_JSON)" 0
if (( LAST_RC == 0 )) && [[ -f "${PROJ}/node_modules/hdep/package.json" && -z "$(closure_keys)" ]]; then
  pass "c3_follows: a follower passes unattended on the confirmed advisories of the confirmed exact versions and records nothing of its own"
else
  fail "c3_follows: rc=${LAST_RC} stderr=$(tail -n 8 "${CASE}/stderr")"
fi
follower_case c3_new_advisory "$(ADVISORIES_JSON | jq -c '.["hdep@1.0.0"] += [{id: "GHSA-h2", severity: "high", malware: false}]')" 100
if (( LAST_RC == 100 || LAST_RC == 102 )) && [[ ! -d "${PROJ}/node_modules/hdep" ]]; then
  pass "c3_new_advisory: an advisory the operator was not shown for that version still stops the follower (${LAST_RC})"
else
  fail "c3_new_advisory: rc=${LAST_RC} stderr=$(tail -n 5 "${CASE}/stderr")"
fi
follower_case c3_critical "$(ADVISORIES_JSON | jq -c '.["hdep@1.0.0"] = [{id: "GHSA-h1", severity: "critical", malware: false}]')" 104
if (( LAST_RC == 104 )) && [[ ! -d "${PROJ}/node_modules/hdep" ]]; then
  pass "c3_critical: a critical advisory on a confirmed dependency still blocks the follower (104)"
else
  fail "c3_critical: rc=${LAST_RC} stderr=$(tail -n 5 "${CASE}/stderr")"
fi
follower_case c3_malware "$(ADVISORIES_JSON | jq -c '.["hdep@1.0.0"] += [{id: "MAL-2026-1", severity: "critical", malware: true}]')" 104
if (( LAST_RC == 104 )) && [[ ! -d "${PROJ}/node_modules/hdep" ]]; then
  pass "c3_malware: a malware record on a confirmed dependency still blocks the follower (104)"
else
  fail "c3_malware: rc=${LAST_RC} stderr=$(tail -n 5 "${CASE}/stderr")"
fi
follower_case c3_unpinned "$(ADVISORIES_JSON)" 100 0
if (( LAST_RC == 100 || LAST_RC == 102 )) && [[ ! -d "${PROJ}/node_modules/hdep" ]]; then
  pass "c3_unpinned: with the signer no longer in follow.signers the ledger clears nothing (${LAST_RC})"
else
  fail "c3_unpinned: rc=${LAST_RC} stderr=$(tail -n 5 "${CASE}/stderr")"
fi
# the same dependency named by the command is never cleared by it
setup_project c3_named || exit 1
seed_follower '["GHSA-h1"]'
printf '{"name":"demo","version":"1.0.0","dependencies":{"kept":"1.0.0","inherited":"1.0.0","hdep":"1.0.0"}}\n' > "${CASE}/projected-manifest.json"
write_lock "${CASE}/projected-lock.json" '{"kept":"1.0.0","inherited":"1.0.0","hdep":"1.0.0"}' \
  "$(lock_entry node_modules/kept kept 1.0.0)" "$(lock_entry node_modules/inherited inherited 1.0.0)" "$(lock_entry node_modules/hdep hdep 1.0.0)"
projected
run_gate_with_marker CLAUDECODE install hdep@1.0.0
set_knobs
if (( LAST_RC == 100 || LAST_RC == 102 )) && [[ ! -d "${PROJ}/node_modules/hdep" ]]; then
  pass "c3_named: a closure confirmation never clears a package the command names (${LAST_RC})"
else
  fail "c3_named: rc=${LAST_RC} stderr=$(tail -n 5 "${CASE}/stderr")"
fi
# another version of the confirmed package
setup_project c3_version || exit 1
seed_follower '["GHSA-h1"]'
jq -c '.packages["node_modules/hdep"].version = "1.0.1"' "${CASE}/projected-lock.json" > "${CASE}/projected-lock.new" && mv -f -- "${CASE}/projected-lock.new" "${CASE}/projected-lock.json"
projected "$(ADVISORIES_JSON | jq -c 'with_entries(if .key == "hdep@1.0.0" then .key = "hdep@1.0.1" else . end)')"
run_gate_with_marker CLAUDECODE install parent@1.0.0
set_knobs
if (( LAST_RC == 100 || LAST_RC == 102 )) && [[ ! -d "${PROJ}/node_modules/hdep" ]]; then
  pass "c3_version: a confirmation of hdep@1.0.0 does not clear hdep@1.0.1 (${LAST_RC})"
else
  fail "c3_version: rc=${LAST_RC} stderr=$(tail -n 5 "${CASE}/stderr")"
fi

# ---- 4. a cooldown wait on an unnamed dependency, alone and with an advisory ------------------------------------------------------
# The release times come from the registry the core reads; the stand-in answers them from a knob (a young release is 10 hours old),
# for the exact names the case lists, and every other version is old. Nothing leaves the machine.
# The compiled lane asks a registry itself: a loopback one, whose packuments say the same of the same names.
YOUNG_REGISTRY=""
young_registry() { # sets YOUNG_REGISTRY, once for the suite
  local dir="${WORK}/registry" name at="2000-01-01T00:00:00.000Z"
  [[ -z "${YOUNG_REGISTRY}" ]] || return 0
  mkdir -p "${dir}/packuments"
  for name in kept inherited parent hdep young combo; do
    case "${name}" in young | combo) at="$(date -u -d '10 hours ago' +%Y-%m-%dT%H:%M:%S.000Z)" ;; esac
    printf '{"name":"%s","time":{"modified":"%s","1.0.0":"%s"},"versions":{"1.0.0":{}}}\n' "${name}" "${at}" "${at}" > "${dir}/packuments/${name}.json"
  done
  python3 "${ROOT}/tests/lib/fake_registry.py" "${dir}" "${dir}/port" "${dir}/log" >/dev/null 2>&1 &
  REGISTRY_PID=$!
  for _ in $(seq 1 50); do [[ ! -s "${dir}/port" ]] || break; sleep 0.1; done
  [[ -s "${dir}/port" ]] || return 1
  YOUNG_REGISTRY="http://127.0.0.1:$(cat "${dir}/port")"
}
young_core() { # <layout>: safe-core with a stand-in release reader
  if [[ " ${SAFE_TEST_PORT:-} " == *" safe "* ]]; then
    young_registry && printf 'releases_base=%s\n' "${YOUNG_REGISTRY}" >> "$1/safe-test-seams"
    return
  fi
  mv "$1/safe-core" "$1/safe-core.real"
  cat > "$1/safe-core" <<'WRAP'
#!/usr/bin/env bash
[[ "${1:-}" == "project-releases" ]] || exec "${0}.real" "$@"
req=""; prev=""
for a in "$@"; do [[ "${prev}" != "--request" ]] || req="${a}"; prev="${a}"; done
[[ -r "${HOME:-}/.stub-knobs" ]] && source "${HOME}/.stub-knobs"
/usr/bin/jq -c --arg y " ${STUB_YOUNG:-} " '. as $r | {schema_version: 1, now: (now | todate), policy: $r.policy,
  identities: [$r.identities[] | . as $i | {name, version, host, root: ([$r.roots[] | select(.name == $i.name and .version == $i.version)] | length > 0), status: "read",
    published: (if ($y | contains(" " + $i.name + " ")) then ((now - 36000) | todate) else "1900-01-01T00:00:00Z" end), gap: ""}]}' "${req}"
WRAP
  chmod +x "$1/safe-core"
  [[ "$("$1/safe-core.real" --version 2>/dev/null | head -n 1)" == "$("$1/safe-core" --version 2>/dev/null | head -n 1)" ]] || return 1
}
setup_wait_project() { # <name>
  setup_project "$1" || return 1
  young_core "${LAYOUT}" || { fail "$1: the release reader stand-in did not wrap the core"; return 1; }
  printf '{"install":{"cooldown_days":3}}\n' > "${RUN_CFG}/config.json"
  write_lock "${CASE}/projected-lock.json" '{"kept":"1.0.0","inherited":"1.0.0","parent":"1.0.0"}' \
    "$(lock_entry node_modules/kept kept 1.0.0)" "$(lock_entry node_modules/inherited inherited 1.0.0)" \
    "$(lock_entry node_modules/parent parent 1.0.0)" \
    "$(lock_entry node_modules/young young 1.0.0)" "$(lock_entry node_modules/combo combo 1.0.0)"
}
WAIT_ADV='{"combo@1.0.0":[{"id":"GHSA-c1","severity":"high","malware":false}],"inherited@1.0.0":[{"id":"GHSA-i1","severity":"high","malware":false}]}'
setup_wait_project c4_wait || exit 1
projected "${WAIT_ADV}"
set_knobs "STUB_PROJECTED_LOCK=${CASE}/projected-lock.json" "STUB_PROJECTED_MANIFEST=${CASE}/projected-manifest.json" "STUB_ADVISORIES=${WAIT_ADV}" "STUB_YOUNG=young combo"
run_gate_pty $'y\ny\n' install parent@1.0.0
set_knobs
if (( LAST_RC == 0 )) && [[ "$(closure_keys)" == "npm:combo@1.0.0,npm:young@1.0.0" ]] \
  && jq -e '.closure_confirmed | (.["npm:young@1.0.0"] | .advisories == [] and .wait == true) and (.["npm:combo@1.0.0"] | .advisories == ["GHSA-c1"] and .wait == true)' "$(closure_store)" >/dev/null \
  && grep -q 'recorded your confirmation of young@1.0.0 (wait) for followers' "${CASE}/pty.out"; then
  pass "c4_wait: the answers to a cooldown wait and to an advisory are recorded together for one dependency, the wait alone for another"
else
  fail "c4_wait: rc=${LAST_RC} keys=$(closure_keys) store=$(jq -c .closure_confirmed "$(closure_store)" 2>/dev/null) out=$(tail -c 2500 "${CASE}/pty.out")"
fi
wait_follower() { # <name> <wait flag for young> <expected: pass|refuse>
  setup_wait_project "$1" || exit 1
  jq -cn --arg s "${SIGNER_FOLLOW}" --argjson w "$2" '{install: {cooldown_days: 3}, follow: {signers: [$s]}}' > "${RUN_CFG}/config.json"
  jq -cn --arg s "${SIGNER_FOLLOW}" --argjson w "$2" '{origins: {originfix: {applied: [], granted: [], installed: [], accepted: "gen1", signer: $s, block_overrides: {},
    closure_allowances: {"npm:young@1.0.0": {advisories: [], wait: $w}, "npm:combo@1.0.0": {advisories: ["GHSA-c1"], wait: true}}}}}' > "${RUN_CFG}/follow-state.json"
  set_knobs "STUB_PROJECTED_LOCK=${CASE}/projected-lock.json" "STUB_PROJECTED_MANIFEST=${CASE}/projected-manifest.json" "STUB_ADVISORIES=${WAIT_ADV}" "STUB_YOUNG=young combo"
  run_gate_with_marker CLAUDECODE install parent@1.0.0
  set_knobs
}
wait_follower c4_wait_follows true
if (( LAST_RC == 0 )) && [[ -f "${PROJ}/node_modules/young/package.json" ]]; then
  pass "c4_wait_follows: a follower passes unattended on a confirmed wait and a confirmed advisory-with-wait"
else
  fail "c4_wait_follows: rc=${LAST_RC} stderr=$(tail -n 6 "${CASE}/stderr")"
fi
wait_follower c4_wait_not_confirmed false
if (( LAST_RC == 100 || LAST_RC == 102 )) && [[ ! -d "${PROJ}/node_modules/young" ]]; then
  pass "c4_wait_not_confirmed: a confirmation that holds no wait does not clear the cooldown (${LAST_RC})"
else
  fail "c4_wait_not_confirmed: rc=${LAST_RC} stderr=$(tail -n 6 "${CASE}/stderr")"
fi

# ---- 5. a confirmation the record cannot hold is said, never silent ------------------------------------------------------------------
setup_project c5_skipped || exit 1
projected "$(jq -cn '{"hdep@1.0.0": [range(1; 66) | {id: "GHSA-m\(.)", severity: "high", malware: false}], "ndep@1.0.0": [{id: "GHSA-n1", severity: "high", malware: false}]}')"
set_knobs "STUB_PROJECTED_LOCK=${CASE}/projected-lock.json" "STUB_PROJECTED_MANIFEST=${CASE}/projected-manifest.json" "STUB_ADVISORIES=$(jq -cn '{"hdep@1.0.0": [range(1; 66) | {id: "GHSA-m\(.)", severity: "high", malware: false}], "ndep@1.0.0": [{id: "GHSA-n1", severity: "high", malware: false}]}')"
run_gate_pty $'y\n' install parent@1.0.0
set_knobs
if (( LAST_RC == 0 )) && [[ "$(closure_keys)" == "npm:ndep@1.0.0" ]] \
  && grep -q 'confirmation of hdep@1.0.0 could NOT be recorded: more than 64 advisories (65); closure confirmations record at most 64' "${CASE}/pty.out"; then
  pass "c5_skipped: a dependency with more advisories than the record holds is said after the publication, the command still succeeds and the other dependency is recorded"
else
  fail "c5_skipped: rc=${LAST_RC} keys=$(closure_keys) out=$(tail -c 1800 "${CASE}/pty.out")"
fi

# ---- 6. F1 at the lane's terminal: an earlier entry that is not what record-installed writes is replaced, and the operator is told ----------
setup_project c6_replaced || exit 1
jq -n '{packages: {}, closure_confirmed: {"npm:hdep@1.0.0": {source: "implicit-default", advisories: ["GHSA-unshown"], wait: true}}}' > "$(closure_store)"
projected
set_knobs "STUB_PROJECTED_LOCK=${CASE}/projected-lock.json" "STUB_PROJECTED_MANIFEST=${CASE}/projected-manifest.json" "STUB_ADVISORIES=$(ADVISORIES_JSON)" "STUB_NO_REVOKE=1"
run_gate_pty $'y\n' install parent@1.0.0
set_knobs
if (( LAST_RC == 0 )) && jq -e '.closure_confirmed["npm:hdep@1.0.0"] | .advisories == ["GHSA-h1"] and .wait == false and (keys | length) == 8' "$(closure_store)" >/dev/null \
  && grep -qF 'an earlier closure confirmation entry for npm:hdep@1.0.0 was not what record-installed writes and was replaced by this answer alone' "${CASE}/pty.out" \
  && ! grep -q 'GHSA-unshown' "${CASE}/pty.out"; then
  pass "c6_replaced: an earlier entry that is not what record-installed writes is not merged (the unshown advisory and the wait are dropped) and the lane's terminal says it replaced it, printing nothing of it"
else
  fail "c6_replaced: rc=${LAST_RC} hdep=$(jq -c '.closure_confirmed["npm:hdep@1.0.0"]' "$(closure_store)" 2>/dev/null) lines=$(grep -a 'closure\|earlier\|NOT' "${CASE}/pty.out" | cut -c1-200)"
fi

# the lane's own revocation removes such an entry first when the artifact has adverse evidence (G4): the answer then stands alone as well
setup_project c6_revoked || exit 1
jq -n '{packages: {}, closure_confirmed: {"npm:hdep@1.0.0": {source: "implicit-default", advisories: ["GHSA-unshown"], wait: true}}}' > "$(closure_store)"
projected
run_gate_pty $'y\n' install parent@1.0.0
set_knobs
if (( LAST_RC == 0 )) && jq -e '.closure_confirmed["npm:hdep@1.0.0"] | .advisories == ["GHSA-h1"] and .wait == false and (keys | length) == 8' "$(closure_store)" >/dev/null; then
  pass "c6_revoked: with the lane's own revocation, an entry that is not what record-installed writes is removed before the answer and never merged"
else
  fail "c6_revoked: rc=${LAST_RC} hdep=$(jq -c '.closure_confirmed["npm:hdep@1.0.0"]' "$(closure_store)" 2>/dev/null)"
fi

# ---- 7. G5: the installer's rewrite of the stores leaves the closure members as they are ------------------------------------------------
# install.sh rewrites existing stores at each installation (it strips the legacy `reason` of grants). It runs here as its copy under a
# case home (safe_test_installer_copy, every root an argument of the case, the roots record checked after), with a store of each kind:
# the installer must leave `closure_confirmed` (install-known.json) and `closure_allowances` (follow-state.json) as they were.
g5_dir="${WORK}/g5"; g5_home="${g5_dir}/home"
rm -rf -- "${g5_dir}"; mkdir -p "${g5_home}/.config/safe/run" "${g5_dir}/tmp"
if safe_test_installer_copy "${ROOT}" "${g5_dir}/installer" "${g5_home}"; then
  jq -n '{packages: {}, closure_confirmed: {"npm:hdep@1.0.0": {ecosystem: "npm", name: "hdep", version: "1.0.0", source: "implicit-default", advisories: ["GHSA-h1"], wait: false, first_allowed: "2026-12-01T00:00:00+00:00", last_used: "2026-12-01"}}}' > "${g5_home}/.config/safe/run/install-known.json"
  jq -n '{origins: {originfix: {applied: [], granted: [], installed: [], accepted: "gen1", signer: "0123456789ABCDEF0123456789ABCDEF01234567", block_overrides: {}, closure_allowances: {"npm:hdep@1.0.0": {advisories: ["GHSA-h1"], wait: false}}}}}' > "${g5_home}/.config/safe/run/follow-state.json"
  jq -n '{packages: {"legacy": {version: "1.0.0", reason: "legacy text", ecosystem: "npm"}}}' > "${g5_home}/.config/safe/run/host-allow.json"
  g5_before="$(jq -S -c '[.closure_confirmed]' "${g5_home}/.config/safe/run/install-known.json") $(jq -S -c '[.origins.originfix.closure_allowances]' "${g5_home}/.config/safe/run/follow-state.json")"
  g5_rc=0
  env -i HOME="${g5_home}" PATH=/usr/bin:/bin TMPDIR="${g5_dir}/tmp" GOCACHE="${g5_dir}/gocache" GOPROXY=off GOFLAGS=-mod=mod \
    bash "${g5_dir}/installer/install.sh" --home-dir "${g5_home}" --bin-dir "${g5_home}/.local/bin" --config-dir "${g5_home}/.config/safe" \
      --data-dir "${g5_home}/.local/share/safe" --run > "${g5_dir}/install.log" 2>&1 || g5_rc=$?
  g5_outside=""
  if [[ -r "${g5_home}/.local/bin/safe-roots" ]]; then
    while IFS='=' read -r g5_k g5_path; do
      [[ -z "${g5_path}" || "${g5_k}" == schema ]] && continue
      [[ "${g5_path}" == "${g5_dir}"/* ]] || g5_outside+=" ${g5_k}"
    done < "${g5_home}/.local/bin/safe-roots"
  else
    g5_outside=" (no roots record)"
  fi
  g5_after="$(jq -S -c '[.closure_confirmed]' "${g5_home}/.config/safe/run/install-known.json") $(jq -S -c '[.origins.originfix.closure_allowances]' "${g5_home}/.config/safe/run/follow-state.json")"
  if (( g5_rc == 0 )) && [[ -z "${g5_outside}" ]] && [[ "${g5_before}" == "${g5_after}" ]] \
    && jq -e '.packages.legacy | has("reason") | not' "${g5_home}/.config/safe/run/host-allow.json" >/dev/null; then
    pass "g5_installer: the installer ran under the case's roots and rewrote a store (the legacy reason is gone) and left closure_confirmed and closure_allowances byte-identical"
  else
    fail "g5_installer: rc=${g5_rc} outside=${g5_outside} before=${g5_before} after=${g5_after} log=$(tail -n 5 "${g5_dir}/install.log")"
  fi
else
  fail "g5_installer: the installer copy could not be made"
fi

# ---- 8. THE CHAIN, end to end: origin lane -> signed statement -> follow -> follower lane, with no hand-written store, statement or ledger -----------
# Every joint here is the real program on the real file the one before wrote: the origin's record is written by the lane at its prompt, the
# statement is signed from that origin's stores, the follower reads the statement through `follow` and the lane's door reads what `follow`
# wrote. A member renamed on one side, an entry dropped or filed under another artifact's key turns this red. The key is a throwaway one
# under the suite's own scratch (nothing of the operator's keyring, agent or device); the origin and the follower share nothing but the
# statement's directory.
command -v gpg >/dev/null 2>&1 || { fail "chain: gpg is not available (the throwaway signing key cannot be made)"; printf '%s passed, %s failed\n' "${PASS}" "${FAIL}"; exit 1; }
CHAIN="${WORK}/chain"; mkdir -p "${CHAIN}/stmt"
export GNUPGHOME="${CHAIN}/gnupg"; mkdir -p "${GNUPGHOME}"; chmod 700 "${GNUPGHOME}"
pty_exec() { # <program> <args...>: the program on a terminal (no agent marker), in the current case's home
  env -u CODEX_THREAD_ID -u CODEX_CI -u CLAUDECODE -u OPENCODE HOME="${STUB_HOME}" PATH="${STUB_BIN}:/usr/bin:/bin" GNUPGHOME="${GNUPGHOME}" \
    python3 -I -c 'import pty,sys,os; sys.exit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[1:])))' "$@"
}
gpg --no-options --batch --pinentry-mode loopback --passphrase '' --quick-generate-key 'Safe fixture chain <chain@example.invalid>' ed25519 sign 0 > "${CHAIN}/keygen.log" 2>&1 \
  || { cat "${CHAIN}/keygen.log" >&2; fail "chain: the fixture key could not be made"; }
CHAIN_FP="$(gpg --no-options --batch --with-colons --list-keys 2>/dev/null | awk -F: '$1 == "fpr" {print $10; exit}')"
[[ -n "${CHAIN_FP}" ]] || fail "chain: no fingerprint for the fixture key"
CHAIN_ADV="${WAIT_ADV}"

# 1. the origin
setup_wait_project chain_origin || exit 1
# the two machines have names of their own (a follower never follows the statement of its own host): a stand-in `hostname` in the tools directory
printf '#!/usr/bin/env bash\nprintf "chain-origin\\n"\n' > "${SCAN_BIN}/hostname"; chmod +x "${SCAN_BIN}/hostname"
ORIGIN_RUN="${RUN_CFG}"; ORIGIN_LAYOUT="${LAYOUT}"; ORIGIN_HOME="${STUB_HOME}"; ORIGIN_BIN="${STUB_BIN}"
jq -c --arg k "${CHAIN_FP}" '. + {follow: {signing_key: $k}}' "${RUN_CFG}/config.json" > "${RUN_CFG}/config.json.new" && mv -f -- "${RUN_CFG}/config.json.new" "${RUN_CFG}/config.json"
set_knobs "STUB_PROJECTED_LOCK=${CASE}/projected-lock.json" "STUB_PROJECTED_MANIFEST=${CASE}/projected-manifest.json" "STUB_ADVISORIES=${CHAIN_ADV}" "STUB_YOUNG=young combo"
run_gate_pty $'y\ny\n' install parent@1.0.0
set_knobs
if (( LAST_RC == 0 )) && [[ "$(closure_keys)" == "npm:combo@1.0.0,npm:young@1.0.0" ]]; then
  pass "chain 1: the origin's lane answered at its prompt and recorded the two unnamed dependencies"
else
  fail "chain 1: rc=${LAST_RC} keys=$(closure_keys) out=$(tail -c 800 "${CASE}/pty.out")"
fi
# 2. the statement, from that origin's stores as they are
key_home=$(safe_test_root "$LAYOUT" home)
mkdir -p "$key_home" && ln -s "$GNUPGHOME" "$key_home/.gnupg" || exit 1
safe_test_signed_runner "$CHAIN/origin" "$LAYOUT/safe-run" "$SCAN_BIN" || exit 1
pty_exec "$CHAIN/origin" host-allow export --sign --out "${CHAIN}/stmt" > "${CHAIN}/export.out" 2>&1 || fail "chain 2: the signed export failed: $(tail -n 4 "${CHAIN}/export.out")"
CHAIN_STMT="$(ls "${CHAIN}"/stmt/host-allow.*.json 2>/dev/null | head -n 1)"
if [[ -n "${CHAIN_STMT}" && -s "${CHAIN_STMT}.asc" ]] && jq -e '(.closure_allowances | length) == 2 and .host == "chain-origin"' "${CHAIN_STMT}" >/dev/null && grep -q '2 closure confirmation(s)' "${CHAIN}/export.out"; then
  pass "chain 2: the origin's signed statement carries the two records and says so"
else
  fail "chain 2: statement=${CHAIN_STMT:-none} $(tail -n 4 "${CHAIN}/export.out")"
fi
CHAIN_HOST="$(jq -r '.host' "${CHAIN_STMT}" 2>/dev/null)"
# 3. the follower: another layout, roots of its own
setup_wait_project chain_follower || exit 1
FOLLOW_RUN="${RUN_CFG}"
printf '#!/usr/bin/env bash\nprintf "chain-follower\\n"\n' > "${SCAN_BIN}/hostname"; chmod +x "${SCAN_BIN}/hostname"
[[ "${FOLLOW_RUN}" != "${ORIGIN_RUN}" && "${STUB_HOME}" != "${ORIGIN_HOME}" ]] || fail "chain 3: the follower shares a root with the origin"
key_home=$(safe_test_root "$LAYOUT" home)
mkdir -p "$key_home" && ln -s "$GNUPGHOME" "$key_home/.gnupg" || exit 1
safe_test_signed_runner "$CHAIN/follower" "$LAYOUT/safe-run" "$SCAN_BIN" || exit 1
pty_exec "${LAYOUT}/safe-run" host-allow follow-signer add "${CHAIN_FP}" > "${CHAIN}/signer.out" 2>&1 || fail "chain 3: the signer could not be pinned: $(tail -n 3 "${CHAIN}/signer.out")"
env -u CODEX_THREAD_ID -u CODEX_CI -u CLAUDECODE -u OPENCODE HOME="${STUB_HOME}" PATH="${STUB_BIN}:/usr/bin:/bin" GNUPGHOME="${GNUPGHOME}" \
  "$CHAIN/follower" host-allow follow --from "${CHAIN}/stmt" > "${CHAIN}/follow.out" 2>&1 </dev/null || fail "chain 3: the follow failed: $(tail -n 5 "${CHAIN}/follow.out")"
if grep -q "followed 2 closure confirmation(s) from ${CHAIN_HOST} (0 before; used by the project lane only)" "${CHAIN}/follow.out" \
  && ! grep -q WARN "${CHAIN}/follow.out" \
  && jq -e --slurpfile o "${ORIGIN_RUN}/install-known.json" --arg h "${CHAIN_HOST}" \
       '.origins[$h].closure_allowances == ($o[0].closure_confirmed | map_values({advisories, wait}))' "${FOLLOW_RUN}/follow-state.json" >/dev/null; then
  pass "chain 3: the follower's ledger holds, for each artifact, the advisories and the wait the origin's record holds"
else
  fail "chain 3: $(cat "${CHAIN}/follow.out") ledger=$(jq -c '.origins' "${FOLLOW_RUN}/follow-state.json" 2>/dev/null) origin=$(jq -c .closure_confirmed "${ORIGIN_RUN}/install-known.json")"
fi
# 4. the follower's lane, agent marker set, a fresh copy of the project
set_knobs "STUB_PROJECTED_LOCK=${CASE}/projected-lock.json" "STUB_PROJECTED_MANIFEST=${CASE}/projected-manifest.json" "STUB_ADVISORIES=${CHAIN_ADV}" "STUB_YOUNG=young combo"
run_gate_with_marker CLAUDECODE install parent@1.0.0
CHAIN_FOLLOW_RC="${LAST_RC}"
CHAIN_FOLLOW_ERR="$(cat "${CASE}/stderr")"
CHAIN_EXPORT="$(env -u CODEX_THREAD_ID -u CODEX_CI -u CLAUDECODE -u OPENCODE HOME="${STUB_HOME}" PATH="${STUB_BIN}:/usr/bin:/bin" GNUPGHOME="${GNUPGHOME}" "${LAYOUT}/safe-run" host-allow export 2>/dev/null </dev/null)"
if (( CHAIN_FOLLOW_RC == 0 )) && [[ -f "${PROJ}/node_modules/young/package.json" && -f "${PROJ}/node_modules/combo/package.json" ]] \
  && ! grep -q 'override deliberately' <<<"${CHAIN_FOLLOW_ERR}" \
  && [[ -z "$(closure_keys)" ]] \
  && ! jq -e '[(.approvals // {}), (.packages // {})] | any(keys[]; test("young|combo"))' "${FOLLOW_RUN}/install-known.json" >/dev/null 2>&1 \
  && jq -e '([.closure_allowances[]?, .install_allowances[]?] | map(.name) | any(. == "young" or . == "combo")) | not' <<<"${CHAIN_EXPORT}" >/dev/null; then
  pass "chain 4: the follower's lane passes unattended under an agent marker, publishes the tree, asks nothing, and records, approves and exports nothing for those dependencies"
else
  fail "chain 4: rc=${CHAIN_FOLLOW_RC} err=$(tail -n 6 <<<"${CHAIN_FOLLOW_ERR}") store=$(cat "${FOLLOW_RUN}/install-known.json" 2>/dev/null) export=${CHAIN_EXPORT:0:300}"
fi
# 5. the control, same follower and ledger: one identifier the origin's operator never saw
(
  export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
  cd "${PROJ}" && git reset -q --hard && git clean -fdq
)
set_knobs "STUB_PROJECTED_LOCK=${CASE}/projected-lock.json" "STUB_PROJECTED_MANIFEST=${CASE}/projected-manifest.json" \
  "STUB_ADVISORIES=$(jq -c '.["combo@1.0.0"] += [{id: "GHSA-new", severity: "high", malware: false}]' <<<"${CHAIN_ADV}")" "STUB_YOUNG=young combo"
run_gate_with_marker CLAUDECODE install parent@1.0.0
set_knobs
if (( LAST_RC == 100 )) && [[ ! -d "${PROJ}/node_modules/combo" && ! -d "${PROJ}/node_modules/young" ]]; then
  pass "chain 5: control: an identifier the origin's operator never saw on one dependency refuses the follower (100) and publishes nothing"
else
  fail "chain 5: rc=${LAST_RC} stderr=$(tail -n 5 "${CASE}/stderr")"
fi

printf '%s passed, %s failed\n' "${PASS}" "${FAIL}"
(( FAIL == 0 ))
