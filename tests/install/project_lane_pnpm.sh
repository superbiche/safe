#!/usr/bin/env bash
# Hermetic suite: the project lane for pnpm, with the real pnpm 11 and 12 of this machine.
#
# pnpm runs for real, against the registry of tests/lib/js_registry.py behind the HTTPS proxy of tests/lib/https_front.py: it keeps its public
# registry, and no request leaves the machine. The auditor is a stand-in that answers what a case gives it. A command starts at the lane
# alone (cmd/safe-core/pnpm_lane_safetest.go), where what the lane hands over ends in a status of the suite's own (LEFT); the case `compiled` starts
# at the gate. No case has an operator's terminal.
#
# Nothing is installed: a major version that is not on the machine is not tested, and the suite says so.
# Arguments name the cases to run; none runs them all. SAFE_TEST_PNPM names other binaries of pnpm to use, with spaces.
set -uo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
MACHINE_HOME="$(getent passwd "$(id -u)" | cut -d: -f6)"
safe_test_setup_isolation || exit 1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PASS=0
FAIL=0
LEFT=253
pass() { printf 'ok - %s\n' "${LABEL:-}$1"; PASS=$((PASS + 1)); }
fail() { printf 'FAIL - %s\n' "${LABEL:-}$1" >&2; FAIL=$((FAIL + 1)); }

for bin in jq python3 git openssl; do
  command -v "${bin}" >/dev/null 2>&1 || { printf 'SKIP: missing %s\n' "${bin}"; exit 0; }
done

# The newest pnpm of each major version that is on the machine, by its own answer.
find_pnpm() {
  local major="$1" path version best="" best_version=""
  for path in "${MACHINE_HOME}"/.local/share/pnpm/package-manager-store/v*/links/@pnpm/{exe,exe.linux-*}/"${major}".*/*/node_modules/@pnpm/{exe,exe.linux-*}/pnpm \
    "${MACHINE_HOME}"/.local/share/mise/installs/npm-pnpm/"${major}".*/node_modules/.mise/@pnpm+exe.linux-*/node_modules/@pnpm/exe.linux-*/pnpm; do
    [[ -x "${path}" ]] || continue
    version="$(cd / && env -i HOME="${SAFE_TEST_ROOT}" PATH=/usr/bin:/bin "${path}" --version 2>/dev/null)" || continue
    [[ "${version}" =~ ^${major}\.[0-9]+\.[0-9]+$ ]] || continue
    if [[ -z "${best}" || "$(printf '%s\n%s\n' "${best_version}" "${version}" | sort -V | tail -n 1)" == "${version}" ]]; then best="${path}" best_version="${version}"; fi
  done
  [[ -z "${best}" ]] || printf '%s\n' "${best}"
}
PNPMS=()
if [[ -n "${SAFE_TEST_PNPM:-}" ]]; then read -r -a PNPMS <<<"${SAFE_TEST_PNPM}"; else
  for major in 11 12; do
    found="$(find_pnpm "${major}")"
    if [[ -n "${found}" ]]; then PNPMS+=("${found}"); else printf 'not tested: no pnpm %s on this machine\n' "${major}"; fi
  done
fi
(( ${#PNPMS[@]} )) || { printf 'SKIP: no pnpm 11 or 12 on this machine\n'; exit 0; }

# shellcheck source=tests/lib/safe-core.sh
source "${ROOT}/tests/lib/safe-core.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/safe-lane-pnpm.XXXXXX")" || exit 1
TLS="${WORK}"
SERVERS=()
finish() { (( ${#SERVERS[@]} == 0 )) || kill "${SERVERS[@]}" 2>/dev/null; [[ -n "${KEEP_WORK:-}" ]] || rm -rf -- "${WORK}"; }
safe_test_compose_exit_trap finish

if ! safe_core_test_prepare "${ROOT}" "${WORK}/safe-core"; then
  [[ "${SAFE_TEST_STRICT:-}" == "1" ]] && { fail "safe-core build failed under SAFE_TEST_STRICT=1"; exit 1; }
  printf 'SKIP: safe-core unavailable\n'
  exit 0
fi

# A certificate authority of the suite, and a certificate it signs: pnpm 12 takes no authority as a server's certificate.
{
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=safe-test-ca -keyout "${WORK}/ca.key" -out "${WORK}/ca.pem" -addext "basicConstraints=critical,CA:TRUE" &&
    openssl req -newkey rsa:2048 -nodes -subj /CN=safe-test -keyout "${WORK}/key.pem" -out "${WORK}/leaf.csr" &&
    openssl x509 -req -in "${WORK}/leaf.csr" -CA "${WORK}/ca.pem" -CAkey "${WORK}/ca.key" -days 2 -out "${WORK}/cert.pem" \
      -extfile <(printf 'basicConstraints=CA:FALSE\nsubjectAltName=DNS:registry.npmjs.org,DNS:npm.acme.test\n')
} >/dev/null 2>&1 || { fail "no certificate"; exit 1; }

await() { local tries; for (( tries = 0; tries < 200; tries++ )); do [[ -s "$1" ]] && return 0; sleep 0.05; done; return 1; }

# setup <case>: a layout, a registry and an empty project. Sets CASE, LAYOUT, PROJ, USER_HOME, CONFIG, AUDIT and START.
setup() {
  CASE="${WORK}/$1" PROJ="${WORK}/$1/project" USER_HOME="${WORK}/$1/home" CONFIG="${WORK}/$1/roots/config/run/config.json" AUDIT="${WORK}/$1/audit.json"
  MORE_ENV=()
  mkdir -p "${PROJ}" "${USER_HOME}" "${CASE}/bin" "${CONFIG%/*}"
  printf '{"install":{"cooldown_days":3}}\n' > "${CONFIG}"
  ln -s "${PNPM}" "${CASE}/bin/pnpm"
  LAYOUT="$(safe_test_layout "${ROOT}" "${CASE}/layout" --operator-home "${USER_HOME}" --roots-under "${CASE}/roots")" || return 1
  safe_test_program "${ROOT}" "${LAYOUT}" safe-pnpm-lane
  START=("${LAYOUT}/safe-pnpm-lane")
  printf '{}' > "${CASE}/packages.json"
  printf '{"advisories":{},"blocklist":[],"socket":{},"gaps":[]}' > "${AUDIT}"
  # The writer of the operator's stores is the real one.
  safe_test_set_aside "${LAYOUT}" safe-audit || return 1
  {
    printf '#!/usr/bin/bash\nknown=%q\nlog=%q\ngiven=("$@")\n' "${AUDIT}" "${CASE}/audit.log"
    cat <<'STUB'
while :; do case "${1:-}" in --no-init|--socket-consent) shift ;; --result-out|--artifact-lockfile|--scratch|--socket-budget|--fresh-budget) shift 2 ;; *) break ;; esac; done
printf '%s\n' "$*" >> "${log}"
case "$1" in
  scanner-batch)
    /usr/bin/jq -c --slurpfile known "${known}" '$known[0] as $k | {schema_version: 1, policy: {block_severities: ["critical"]},
      blocklist: [.blocklist_names[]? as $n | $k.blocklist[] | select(. == $n) | {name: ., reason: "blocked by the operator"}],
      identities: [.packages[] | (.name + "@" + .version) as $id | {name, version, advisories: ($k.advisories[$id] // []),
        coverage: (if ($k.gaps | index($id)) then "missing" else "complete" end), gap: (if ($k.gaps | index($id)) then "the advisory database did not answer" else "" end)}]}' ;;
  repo-audit)
    # The scan of a project, as the ordinary gate reads it and as the lane reports it: no finding.
    out=""
    for word in "${given[@]}"; do [[ "${out}" != next ]] || out="${word}"; [[ "${word}" != --result-out ]] || out=next; done
    /usr/bin/jq -n '{machine: "local", date: "2026-11-28", timestamp: "2026-11-28T00:00:00+00:00", target: ".", strategy: "local-direct", scan_mode: "deps", sbom: "/dev/null",
      summary: {packages_total: 0, ecosystems: {npm: 0, python: 0, php: 0, rust: 0, go: 0}}, cve_scan: {critical: 0, high: 0, medium: 0, low: 0, findings: []},
      audit_totals: {critical: 0, high: 0, medium: 0, low: 0, unknown: 0, cve_scan: {critical: 0, high: 0, medium: 0, low: 0}, ecosystem: [], by_ecosystem: {}, deduplicated: false},
      tool_status: {"osv-scanner": {status: "ok", note: null}, syft: {status: "ok", note: null}, grype: {status: "ok", note: null}}, ecosystem_audits: [],
      source_scan: {status: "skipped", note: "", scanned_files: 0, total: 0, findings: []}, verdict: "GO", delta: {previous_scan: null, packages_added: 0, packages_removed: 0, new_cves: []}}' > "${out:-/dev/null}" ;;
  package-audit)
    # The ordinary gate asks for one package. A source that is no registry package resolves to no version, which is a WARN.
    if [[ "$*" == *" --gate install"* ]]; then [[ "$2" != *:* && "$2" != *//* && "$2" != [./]* ]] || exit 10; exit 0; fi
    /usr/bin/jq -c --slurpfile known "${known}" '$known[0].socket as $s | {schema_version: 1,
      roots: [.roots[] | {name, version, outcome: "clear", gate_exit: 0, line: "PASS (score=95)", causes: [], cached: false}],
      cached_blocks: [.cached[]? | select($s[.name + "@" + .version]) | {name, version, line: "BLOCK (known malware)"}], cache_gap: ""}' ;;
  record-installed | lane-acceptances | lane-revoke) exec "${0%/*}/safe-audit.real" "$@" ;;
esac
STUB
  } > "${LAYOUT}/safe-audit"
  chmod +x "${LAYOUT}/safe-audit"
  python3 -I "${ROOT}/tests/lib/js_registry.py" "${CASE}/packages.json" "${CASE}/registry.port" "${CASE}/registry.log" 2>/dev/null &
  SERVERS+=("$!")
  await "${CASE}/registry.port" || return 1
  python3 -I "${ROOT}/tests/lib/https_front.py" "${TLS}/cert.pem" "${TLS}/key.pem" "$(cat "${CASE}/registry.port")" "${CASE}/front.port" "${CASE}/front.log" 2>/dev/null &
  SERVERS+=("$!")
  await "${CASE}/front.port" || return 1
  : > "${CASE}/front.log"
  printf 'releases_base=http://127.0.0.1:%s\n' "$(cat "${CASE}/registry.port")" >> "${LAYOUT}/safe-test-seams"
  git -C "${PROJ}" init -q
}

commit_all() { git -C "${PROJ}" add -A && git -C "${PROJ}" -c user.name=t -c user.email=t@example.invalid commit -qm "${1:-state}" --allow-empty; }
packages() { printf '%s' "$1" > "${CASE}/packages.json"; }
audit() { jq -c "$1" "${AUDIT}" > "${AUDIT}.new" && mv "${AUDIT}.new" "${AUDIT}"; }
manifest() { printf '%s\n' "$1" > "${PROJ}/${2:-package.json}"; }
NODE_DIR="$(dirname "$(readlink -f "$(command -v node 2>/dev/null || printf /usr/bin/node)")")"

caller() {
  env -i PATH="${CASE}/bin:${NODE_DIR}:/usr/bin:/bin" HOME="${USER_HOME}" LC_ALL=C.UTF-8 TMPDIR="${TMPDIR:-/tmp}" \
    HTTPS_PROXY="http://127.0.0.1:$(cat "${CASE}/front.port")" NODE_EXTRA_CA_CERTS="${TLS}/ca.pem" ${MORE_ENV[@]+"${MORE_ENV[@]}"} "$@"
}
# lane <pnpm words>: through the wrapper, in the project. Sets RC and OUT.
lane() { OUT="$(cd "${PROJ}/${IN:-}" && caller "${START[@]}" "$@" 2>&1 </dev/null)"; RC=$?; [[ -z "${SHOW:-}" ]] || printf '%s\n' "--- pnpm $*: ${RC}" "${OUT}"; safe_test_scans_done "${CASE}/roots/data"; }
# at_terminal <answers> <pnpm words>: the same at an operator's terminal, a pty that is fed the answers. Its output is in OUT too.
at_terminal() {
  printf '%s' "$1" > "${CASE}/answers"
  shift
  OUT="$(cd "${PROJ}" && caller bash -c 'exec python3 -c "import os,pty,sys; sys.exit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[1:])))" "$@" <"'"${CASE}/answers"'"' bash "${START[@]}" "$@" 2>&1)"
  RC=$?
  safe_test_scans_done "${CASE}/roots/data"
}
# plain <pnpm words>: pnpm itself, to make a state a case starts from, or to see how it finds the tree afterwards.
plain() { (cd "${PROJ}/${IN:-}" && caller "${PNPM}" "$@" 2>&1 </dev/null); }

# expect <what> <status> [text ...]: the last command ended so and said each text.
expect() {
  local what="$1" status="$2" text
  shift 2
  if [[ "${RC}" != "${status}" ]]; then fail "${what}: status ${RC}, not ${status}: ${OUT}"; return 1; fi
  for text in "$@"; do
    [[ "${OUT}" == *"${text}"* ]] || { fail "${what}: it does not say '${text}': ${OUT}"; return 1; }
  done
  pass "${what}"
}
holds() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then pass "${what}"; else fail "${what}"; fi; }
fails() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then fail "${what}"; else pass "${what}"; fi; }
version_of() { jq -r .version "${PROJ}/$1/package.json" 2>/dev/null; }
same() { if [[ "$2" == "$3" ]]; then pass "$1"; else fail "$1: '$2' is not '$3'"; fi; }
state() { (cd "${PROJ}" && find . -path ./.git -prune -o -printf '%p %y %l %s\n' | sort | sha256sum; sha256sum "${PROJ}"/package.json "${PROJ}"/pnpm-lock.yaml 2>/dev/null); }

CRITICAL='[{"id":"GHSA-crit","severity":"critical","malware":false}]'
HIGH='[{"id":"GHSA-high","severity":"high","malware":false}]'
MALWARE='[{"id":"MAL-1","severity":"critical","malware":true}]'

# The project of the acceptance: two direct packages with a critical advisory each, the second inherited by every command.
repair_project() {
  packages '{"fixme":{"1.0.0":{},"1.0.1":{}},"stays":{"2.0.0":{}},"left":{"1.0.0":{"manifest":{"dependencies":{"deep":"^1.0.0"}}}},"deep":{"1.0.0":{}},"right":{"3.0.0":{}}}'
  audit '.advisories = {"fixme@1.0.0":'"${CRITICAL}"',"stays@2.0.0":'"${CRITICAL}"'}'
  manifest '{"name":"app","version":"1.0.0","dependencies":{"fixme":"1.0.0","stays":"2.0.0"}}'
  plain install --lockfile-only >/dev/null || fail "the first lockfile"
  commit_all
}

case_repair() {
  setup repair && repair_project
  lane add --save-exact fixme@1.0.1 left@1.0.0 right@3.0.0
  expect "an update that removes one critical and keeps another goes through, unattended" 0 "1 fixed, 1 already present (highest: critical), 0 introduced"
  same "the fixed version is installed" "$(version_of node_modules/fixme)" 1.0.1
  same "the inherited package stays" "$(version_of node_modules/stays)" 2.0.0
  same "a transitive package is installed" "$(version_of node_modules/.pnpm/left@1.0.0/node_modules/deep)" 1.0.0
  holds "the lockfile is the judged one" grep -q "fixme@1.0.1" "${PROJ}/pnpm-lock.yaml"
  holds "the manifest pins the exact version" grep -q '"right": *"3.0.0"' "${PROJ}/package.json"
  OUT="$(plain --config.verify-deps-before-run=error exec true)"; RC=$?
  expect "pnpm takes the tree for the lockfile's" 0
  OUT="$(plain install --frozen-lockfile)"; RC=$?
  expect "and has nothing to change in it" 0
}

case_frozen() {
  setup frozen && repair_project
  local before; before="$(sha256sum "${PROJ}/pnpm-lock.yaml")"
  lane install --frozen-lockfile
  expect "a frozen install with an inherited critical goes through" 0 "2 already present (highest: critical)" "2 of 2 identities read completely"
  same "the lockfile is unchanged" "$(sha256sum "${PROJ}/pnpm-lock.yaml")" "${before}"
  same "the tree is installed" "$(version_of node_modules/stays)" 2.0.0
  lane install
  expect "a plain install keeps a lockfile that fits" 0
  same "the lockfile is still unchanged" "$(sha256sum "${PROJ}/pnpm-lock.yaml")" "${before}"
  cp -a "${PROJ}/node_modules" "${CASE}/before"
  lane install
  expect "a second install keeps the lane tree" 0 "it was kept"
  holds "the tree was not touched" diff -r --no-dereference "${CASE}/before" "${PROJ}/node_modules"
  rm -rf "${PROJ}/node_modules"
  plain install --frozen-lockfile >/dev/null || fail "an outside install"
  lane install
  expect "a tree not written by the lane is replaced silently" 0
  fails "it is not kept" grep -q "was kept" <<<"${OUT}"
  lane install
  expect "the next install keeps the replaced tree" 0 "it was kept"
  local kept; kept="$(cat "${PROJ}/package.json")"
  jq '.dependencies |= del(.stays)' <<<"${kept}" > "${PROJ}/package.json"
  lane install --frozen-lockfile
  expect "a manifest the lockfile does not fit is refused by a frozen install" 1 "frozen"
  printf '%s\n' "${kept}" > "${PROJ}/package.json"
  mv "${PROJ}/node_modules/.pnpm/stays@2.0.0" "${CASE}/gone"
  lane install
  expect "a tree that lost a package is installed again" 0
  same "with the package" "$(version_of node_modules/stays)" 2.0.0
  lane install --prod --force
  expect "--force installs" 0
  fails "it is not skipped" grep -q "was kept" <<<"${OUT}"
  printf 'publicHoistPattern:\n  - "*"\n' > "${PROJ}/pnpm-workspace.yaml"
  lane install
  expect "another setting installs again" 0
  fails "it is not skipped either" grep -q "was kept" <<<"${OUT}"
  printf 'minimumReleaseAge: 60\n' > "${PROJ}/pnpm-workspace.yaml"
  lane install
  expect "a project with a release-age window" 0
  lane install
  expect "its tree is up to date for pnpm as well" 0 "it was kept"
  audit '.advisories["stays@2.0.0"] = '"${MALWARE}"
  lane install
  expect "malice blocks where there is nothing to install too" 104 "stays"
  audit '.advisories = {}'
  git -C "${PROJ}" clean -fdq pnpm-workspace.yaml
  lane ci
  expect "ci" 0
  MORE_ENV=(CLAUDECODE=1)
  lane install
  expect "an agent is asked nothing" 0
}

case_introduced() {
  setup introduced && repair_project
  audit '.advisories["deep@1.0.0"] = '"${HIGH}"
  local before; before="$(state)"
  lane add --save-exact fixme@1.0.1 left@1.0.0
  expect "a new transitive high is refused though the command fixes a critical" 100 "deep" "GHSA-high"
  same "the project is as it was" "$(state)" "${before}"
}

case_malware() {
  setup malware && repair_project
  audit '.advisories["stays@2.0.0"] = '"${MALWARE}"
  local before; before="$(state)"
  lane add --save-exact fixme@1.0.1
  expect "a resident malware record blocks" 104 "stays" "MAL-1"
  lane install --frozen-lockfile
  expect "a resident malware record blocks a frozen install" 104 "stays"
  audit '.advisories = {} | .blocklist = ["stays"]'
  lane install
  expect "a blocklisted resident blocks" 104 "stays"
  audit '.blocklist = [] | .socket = {"stays@2.0.0": true}'
  lane install
  expect "a cached Socket BLOCK blocks" 104 "stays"
  same "the project is as it was" "$(state)" "${before}"
}

case_gaps() {
  setup gaps && repair_project
  audit '.gaps = ["right@3.0.0"]'
  local before; before="$(state)"
  lane add --save-exact right@3.0.0
  expect "missing evidence about what is introduced is no clean delta" 102 "right"
  same "the project is as it was" "$(state)" "${before}"
}

# --- the trees ------------------------------------------------------------------

# A workspace with a catalog, a member that has a command, and one below another directory.
workspace_project() {
  packages '{"a":{"1.0.0":{},"1.1.0":{}},"b":{"1.0.0":{"manifest":{"dependencies":{"a":"^1.0.0"}}},"2.0.0":{}},"c":{"1.0.0":{}}}'
  mkdir -p "${PROJ}/packages/one/bin" "${PROJ}/packages/two" "${PROJ}/apps/x/y"
  printf 'packages:\n  - packages/*\n  - apps/**\n%s' "${1:-}" > "${PROJ}/pnpm-workspace.yaml"
  printf 'catalog:\n  b: ^1.0.0\n' >> "${PROJ}/pnpm-workspace.yaml"
  manifest '{"name":"root","version":"1.0.0","devDependencies":{"c":"1.0.0"}}'
  manifest '{"name":"one","version":"1.0.0","bin":{"one":"bin/one.sh"},"dependencies":{"a":"1.0.0"}}' packages/one/package.json
  printf '#!/bin/sh\necho one-ran\n' > "${PROJ}/packages/one/bin/one.sh"
  manifest '{"name":"two","version":"1.0.0","scripts":{"say":"one"},"dependencies":{"one":"workspace:*","b":"catalog:"}}' packages/two/package.json
  manifest '{"name":"deep","version":"1.0.0","dependencies":{"b":"catalog:"}}' apps/x/y/package.json
  plain install --lockfile-only >/dev/null || fail "the first lockfile"
  printf 'node_modules\n' > "${PROJ}/.gitignore"
  commit_all
}

case_workspace() {
  setup workspace && workspace_project
  lane install
  expect "a workspace is installed" 0
  same "a member has its package" "$(version_of packages/one/node_modules/a)" 1.0.0
  same "a member below another directory has its catalog package" "$(version_of apps/x/y/node_modules/b)" 1.0.0
  same "a member is a link to the workspace" "$(readlink -f "${PROJ}/packages/two/node_modules/one")" "$(readlink -f "${PROJ}/packages/one")"
  OUT="$(IN=packages/two plain --config.verify-deps-before-run=error run say)" RC=$?
  expect "pnpm runs a script on the tree and takes it for the lockfile's" 0 "one-ran"
  lane --filter two add --save-exact c@1.0.0
  expect "an add in a selected workspace" 0
  same "the workspace has the package" "$(version_of packages/two/node_modules/c)" 1.0.0
  lane -C packages/one add c
  expect "an add through -C" 0
  holds "the manifest of that workspace has it" grep -q '"c"' "${PROJ}/packages/one/package.json"
  IN=packages/one lane update a --latest
  expect "an update in the directory of a workspace" 0
  same "the workspace has the newer version" "$(version_of packages/one/node_modules/a)" 1.1.0
  lane --filter one install --frozen-lockfile
  expect "an install of a selection is judged, and pnpm installs the selection" 0 "pnpm itself installs" "--filter"
}

case_catalog() {
  setup catalog && workspace_project
  lane -r update --latest
  expect "a recursive update to the latest versions" 0
  holds "the catalog is rewritten with it" grep -q "b: ^2.0.0" "${PROJ}/pnpm-workspace.yaml"
  same "the members follow the catalog" "$(version_of apps/x/y/node_modules/b)" 2.0.0
  lane --filter two remove b
  expect "a remove in a workspace" 0
  fails "the package is gone" test -e "${PROJ}/packages/two/node_modules/b"
  lane add c@1.0.0
  expect "an add at the root of a workspace is pnpm's own refusal" 1 "ERR_PNPM_ADDING_TO_ROOT"
  lane add -w a@1.0.0
  expect "with -w it goes through" 0
}

case_linker() {
  setup linker && workspace_project $'nodeLinker: hoisted\n'
  lane install
  expect "a hoisted tree is installed" 0
  same "a package is in the tree itself" "$(find "${PROJ}/node_modules/a" -maxdepth 0 -type d)" "${PROJ}/node_modules/a"
  OUT="$(plain --config.verify-deps-before-run=error exec true)" RC=$?
  expect "pnpm takes the tree for the lockfile's" 0
  lane install --prod
  expect "a production install" 0
  fails "it has no development package" test -e "${PROJ}/node_modules/c"
}

case_verbs() {
  setup verbs && repair_project
  lane install --lockfile-only
  expect "a lockfile alone" 0
  fails "it installs nothing" test -e "${PROJ}/node_modules"
  lane add left@1.0.0
  expect "add" 0
  lane dedupe
  expect "dedupe" 0
  lane remove left
  expect "remove" 0
  fails "the package is gone" test -e "${PROJ}/node_modules/left"
  lane add -D right
  expect "an add without a version takes the latest" 0
  lane prune --prod
  expect "prune" 0
  fails "prune leaves the development packages out" test -e "${PROJ}/node_modules/right"
  holds "the lockfile keeps them" grep -q "right@3.0.0:" "${PROJ}/pnpm-lock.yaml"
}

case_words() {
  setup words && repair_project
  lane update
  expect "a whole update" 0
  lane i --no-frozen-lockfile
  expect "an install that may write the lockfile" 0
  lane import
  expect "import is not the lane's" "${LEFT}"
  lane run build
  expect "run is not the lane's" "${LEFT}"
  lane add -g right
  expect "a global command is not the lane's" "${LEFT}"
  lane install-test
  expect "install-test leaves the lane, and says so" "${LEFT}" "its test phase runs project code"
  jq '.install.project_lane = false' "${CONFIG}" > "${CONFIG}.new" && mv "${CONFIG}.new" "${CONFIG}"
  lane install
  expect "the operator's switch turns the lane off, and the command says so" "${LEFT}" "install.project_lane is false"
}

# What the operator accepted at their terminal stands for that artifact in the next command, an agent's too, and for nothing else.
case_answers() {
  setup answers && repair_project
  local before; before="$(state)"
  audit '.advisories["right@3.0.0"] = '"${HIGH}"' | .advisories["left@1.0.0"] = '"${HIGH}"
  at_terminal $'no\n' add right@3.0.0
  expect "an introduced high is asked about, and refused" 100 "the command introduces high-severity advisories"
  same "the project is as it was" "$(state)" "${before}"
  at_terminal $'y\n' add right@3.0.0
  expect "and accepted" 0 "the command introduces high-severity advisories"
  same "it is installed" "$(version_of node_modules/right)" 3.0.0
  git -C "${PROJ}" checkout -q . && rm -rf "${PROJ:?}/node_modules"
  MORE_ENV=(CLAUDECODE=1)
  lane add right@3.0.0
  expect "the recorded answer is reused, for an agent" 0 "1 introduced at high or above"
  git -C "${PROJ}" checkout -q . && rm -rf "${PROJ:?}/node_modules"
  lane add left@1.0.0
  expect "another artifact has no answer" 100 "left" "GHSA-high"
  audit '.advisories["right@3.0.0"] = '"${MALWARE}"
  lane add right@3.0.0
  expect "and none stands for malware" 104 "right"
  same "the project is as it was then" "$(state)" "${before}"
}

# The updates are chosen at pnpm's own prompt, in the lane's copy of the project.
case_interactive() {
  setup interactive
  packages '{"a":{"1.0.0":{},"1.1.0":{}},"c":{"1.0.0":{},"1.2.0":{}}}'
  manifest '{"name":"app","version":"1.0.0","dependencies":{"a":"1.0.0","c":"1.0.0"}}'
  plain install --lockfile-only >/dev/null || fail "the first lockfile"
  commit_all
  local before; before="$(cat "${PROJ}/package.json" "${PROJ}/pnpm-lock.yaml")"
  lane update -i --latest
  # pnpm 12 refuses to ask without a terminal; pnpm 11 takes it as nothing chosen.
  same "without a terminal nothing changes" "$(cat "${PROJ}/package.json" "${PROJ}/pnpm-lock.yaml")" "${before}"
  OUT="$(cd "${PROJ}" && caller TERM=xterm python3 -I - "${START[@]}" update -i --latest <<'PTY' 2>&1
import os, pty, select, sys, time
pid, terminal = pty.fork()
if pid == 0:
    os.execv(sys.argv[1], sys.argv[1:])
said, answered, end = b"", False, time.time() + 90
while time.time() < end:
    if select.select([terminal], [], [], 0.3)[0]:
        try:
            some = os.read(terminal, 65536)
        except OSError:
            break
        if not some:
            break
        said += some
    elif not answered and b"Choose" in said:
        answered = True
        for key in (b"a", b"\r"):
            os.write(terminal, key)
            time.sleep(0.5)
else:
    os.kill(pid, 15)
print(said.decode(errors="replace"))
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
PTY
)"
  RC=$?
  expect "at a terminal pnpm asks, and what is chosen is judged" 0 "project lane: pnpm update"
  same "it is installed" "$(version_of node_modules/a) $(version_of node_modules/c)" "1.1.0 1.2.0"
}

# The gate of pnpm has the lane in front of it.
case_compiled() {
  setup compiled && repair_project
  START=("${LAYOUT}/safe" gate pnpm --)
  lane install --frozen-lockfile
  expect "safe gate pnpm goes through the lane" 0 "project lane: pnpm install" "2 already present (highest: critical)"
  same "the tree is installed" "$(version_of node_modules/stays)" 2.0.0
  audit '.advisories["right@3.0.0"] = '"${HIGH}"
  lane add right@3.0.0
  expect "and refuses there" 100 "[lane: project]" "right"
  lane --version
  expect "a command that installs nothing is pnpm's" 0 "${VERSION}"
}

# Every form of a pnpm command that the ordinary gate takes, on one established project: once through that gate, with the lane off, and once
# through the lane. What the gate lets through goes through the lane too, with the same files and the same packages, or the form is in the
# list with the reason the lane refuses it for. {S} is a directory of the run, and @ before a form runs it in that workspace.
FORMS='install
i
install --frozen-lockfile
install --no-frozen-lockfile
install --prefer-frozen-lockfile
install --lockfile-only
install --prod
install --dev
install --no-optional
install --force
install --offline
install --prefer-offline
install --store-dir {S}
install --store-dir={S} --frozen-lockfile
install --virtual-store-dir {S}
install --modules-dir nm
install --state-dir {S}
install --cache-dir {S}
install --node-linker hoisted
install --config.node-linker=hoisted
install --config.store-dir={S}
install --config.auto-install-peers=false
install --shamefully-hoist
install --public-hoist-pattern b
install --package-import-method copy
install --cpu arm64 --os darwin
install --ignore-scripts
install --ignore-scripts=false
install --allow-build b
install --registry https://registry.npmjs.org/
install --config.registry=https://registry.npmjs.org/
install --@acme:registry=https://npm.acme.test/npm/
install --config.@acme:registry=https://npm.acme.test/npm/
install --filter one
install --filter ...one
install --filter [HEAD~1]
install --recursive
install --trust-lockfile
install --fix-lockfile
install --update-checksums
install --resolution-only
install --dry-run
install --lockfile-dir .
install -h
add --help
install --no-lockfile
install --reporter append-only --loglevel warn
install --network-concurrency 4 --child-concurrency 2 --fetch-timeout 60000
install --ignore-workspace
add --ignore-workspace a@1.1.0
install --userconfig {S}/npmrc
install --npmrc-auth-file {S}/npmrc
install --https-proxy {P}
install --dir packages/one
install-test
it
ci
ci --prod
ci --store-dir {S}
clean-install
prune
prune --prod
dedupe
dedupe --check
dedupe --store-dir {S}
fetch
add b@2.0.0 -w
add b@2.0.0 --filter one
add b@2.0.0 --filter [HEAD~1]
add b@2.0.0 -r
add b -w
add b@^1.0.0 -w
add -D b@2.0.0 -w
add --save-exact b@2.0.0 -w
add --save-types b@2.0.0 -w
add --no-save-types b@2.0.0 -w
add crate:b@2.0.0 -w
add --config.tag=latest b -w
add --save-catalog b@2.0.0 -w
add --workspace two --filter one
add --allow-build=b b@2.0.0 -w
add --store-dir {S} b@2.0.0 -w
add --offline b@2.0.0 -w
add --virtual-store-dir {S} b@2.0.0 -w
add --registry https://registry.npmjs.org/ b@2.0.0 -w
add --lockfile-only b@2.0.0 -w
add npm:b@2.0.0 -w
add x@npm:b@2.0.0 -w
add ./packages/one -w
add https://registry.npmjs.org/b/-/b-2.0.0.tgz -w
add --config b@2.0.0
add -g b@2.0.0
install b@2.0.0 -w
@packages/one add b@2.0.0
@packages/one install
@packages/one/src add b@2.0.0
@docs add b@2.0.0
update
up a
update a --latest -r
update --latest --filter two
update --latest --filter [HEAD~1]
update a@1.1.0 -r
update --prod
update --interactive
update --depth 0
update --no-save -r
update --workspace -r
remove c -w
remove a --filter one
remove a --filter [HEAD~1]
remove c -w --store-dir {S}
remove c -w --lockfile-dir .
remove c -w --config.unknown-setting=1
rm c -w
recursive install
recursive update
m add b@2.0.0
import
rebuild
run say
exec true
list
outdated'

# Why the lane refuses a form that the gate lets through.
refusal_of() {
  case "$1" in
    *--lockfile-dir*) printf 'the lockfile of another directory' ;;
    *--no-lockfile*) printf 'keeps no lockfile' ;;
    'add --config '*) printf 'code that pnpm loads' ;;
  esac
}

# What a run left: the files of the project, and each package with its version, without the records pnpm keeps of its own run.
left_by() {
  (cd "$1" && find . -path ./.git -prune -o -type f \( -name package.json -o -name pnpm-lock.yaml -o -name pnpm-workspace.yaml \) -print | sort | while IFS= read -r file; do
    printf '%s %s\n' "${file}" "$(sha256sum < "${file}")"
  done)
}

# form <number> <words>: both runs of one form. Prints the two statuses and what differs.
form() {
  local number="$1" words="$2" side dir="" word
  local -A code=() out=() left=()
  local -a line=()
  if [[ "${words}" == @* ]]; then dir="${words%% *}" dir="${dir#@}" words="${words#* }"; fi
  for side in gate lane; do
    # shellcheck source=/dev/null
    . "${WORK}/forms.${side}"
    mkdir -p "${CASE}/runs/${number}" "${CASE}/dirs/${number}"
    PROJ="${CASE}/runs/${number}/project"
    cp -a "${WORK}/forms.project" "${PROJ}"
    printf '@acme:registry=https://npm.acme.test/npm/\n' > "${CASE}/dirs/${number}/npmrc"
    line=()
    for word in ${words}; do word="${word//\{S\}/${CASE}/dirs/${number}}"; line+=("${word//\{P\}/http://127.0.0.1:$(cat "${CASE}/front.port")}"); done
    IN="${dir}" lane "${line[@]}"
    code[${side}]="${RC}" out[${side}]="${OUT}" left[${side}]="$(left_by "${PROJ}")"
  done
  local why; why="$(refusal_of "${words}")"
  # These go through the gate, or the comparison compares nothing.
  case "${words}" in
    install|ci|update|'add b@2.0.0 -w'|'remove c -w'|dedupe) [[ "${code[gate]}" == 0 ]] || { fail "form '$2': the ordinary gate itself ends with ${code[gate]}: ${out[gate]}"; return; } ;;
  esac
  if [[ "${code[gate]}" != 0 ]]; then
    if [[ "${code[lane]}" == 0 ]]; then pass "form '$2': gate ${code[gate]}, lane 0"; else pass "form '$2': gate ${code[gate]}, lane ${code[lane]}"; fi
  elif [[ -n "${why}" && "${code[lane]}" == 100 && "${out[lane]}" == *"${why}"* ]]; then pass "form '$2': gate 0, lane refuses (${why})"
  elif [[ "${code[lane]}" != 0 ]]; then fail "form '$2': gate 0, lane ${code[lane]}: ${out[lane]}"
  elif [[ "${left[gate]}" != "${left[lane]}" && -z "$(comm -23 <(sort <<<"${left[gate]}") <(sort <<<"${left[lane]}"))" ]]; then
    # pnpm put down the part the command is about, and the lane the whole workspace. The project's own files are the same.
    pass "form '$2': the same files, and the lane installs the rest of the workspace too"
  elif [[ "${left[gate]}" != "${left[lane]}" ]] && ! (cd "${WORK}/forms/gate/runs/${number}/project" && caller "${PNPM}" install --frozen-lockfile </dev/null >/dev/null 2>&1); then
    pass "form '$2': pnpm leaves a lockfile its own frozen install refuses, and the lane one that fits"
  elif [[ "${left[gate]}" != "${left[lane]}" ]]; then fail "form '$2': both go through, and leave something else: $(diff <(printf '%s\n' "${left[gate]}") <(printf '%s\n' "${left[lane]}") | head -n 12) :: ${out[lane]}"
  else pass "form '$2': the same$(sed -n 's/.*\[lane: one-shot, \([^]]*\)\].*/, one-shot: \1/p' <<<"${out[lane]}" | head -n 1)$([[ "${out[lane]}" != *"pnpm itself installs"* ]] || printf ', judged and then installed by pnpm')"; fi
}

case_forms() {
  local side number=0 words
  for side in gate lane; do
    setup "forms/${side}"
    START=("${LAYOUT}/safe" gate pnpm --)
    packages '{"a":{"1.0.0":{},"1.1.0":{}},"b":{"1.0.0":{"manifest":{"dependencies":{"a":"^1.0.0"}}},"2.0.0":{}},"c":{"1.0.0":{}}}'
    [[ "${side}" == lane ]] || printf '{"install":{"cooldown_days":3,"project_lane":false}}\n' > "${CONFIG}"
    declare -p CASE LAYOUT START USER_HOME CONFIG AUDIT > "${WORK}/forms.${side}"
  done
  workspace_project
  mkdir -p "${PROJ}/packages/one/src" "${PROJ}/docs"
  manifest '{"name":"docs","version":"1.0.0"}' docs/package.json
  manifest '{"name":"one","version":"1.0.1","bin":{"one":"bin/one.sh"},"dependencies":{"a":"1.0.0"}}' packages/one/package.json
  touch "${PROJ}/packages/one/src/x"
  commit_all
  cp -a "${PROJ}" "${WORK}/forms.project"
  # Each side has the packages in the store of its user, as for a project that is in use: --offline needs them.
  for side in gate lane; do
    # shellcheck source=/dev/null
    . "${WORK}/forms.${side}"
    PROJ="${CASE}/warm"
    cp -a "${WORK}/forms.project" "${PROJ}"
    plain install >/dev/null && plain add b@2.0.0 -w >/dev/null || fail "the store of the ${side} side"
  done
  local -a runs=()
  while IFS= read -r words; do
    number=$((number + 1))
    [[ -z "${ONLY_FORM:-}" || "${words}" == ${ONLY_FORM} ]] || continue
    # The servers of the two sides are jobs of this shell too.
    while (( $(jobs -rp | wc -l) >= ${#SERVERS[@]} + 4 )); do wait -n; done
    (form "${number}" "${words}") > "${WORK}/forms.${number}" 2>&1 &
    runs+=("$!")
  done <<<"${FORMS}"
  wait "${runs[@]}"
  for (( side = 1; side <= number; side++ )); do
    [[ -e "${WORK}/forms.${side}" ]] || continue
    cat "${WORK}/forms.${side}"
    if grep -q '^ok - ' "${WORK}/forms.${side}"; then PASS=$((PASS + 1)); else FAIL=$((FAIL + 1)); fi
  done
}

case_patch() {
  setup patch
  packages '{"a":{"1.0.0":{"files":{"index.js":"one\n"}}}}'
  mkdir "${PROJ}/patches"
  printf 'diff --git a/index.js b/index.js\nindex 1..2 100644\n--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-one\n+patched\n' > "${PROJ}/patches/a.patch"
  printf 'patchedDependencies:\n  a@1.0.0: patches/a.patch\n' > "${PROJ}/pnpm-workspace.yaml"
  manifest '{"name":"app","version":"1.0.0","dependencies":{"a":"1.0.0"}}'
  plain install --lockfile-only >/dev/null || fail "the first lockfile"
  commit_all
  lane install --frozen-lockfile
  expect "a project with a patch" 0
  same "the patch is applied" "$(cat "${PROJ}/node_modules/a/index.js")" patched
}

case_scripts() {
  setup scripts
  packages '{"native":{"1.0.0":{"manifest":{"scripts":{"postinstall":"echo ran > ran.txt"}}}},"plainone":{"1.0.0":{}}}'
  manifest '{"name":"app","version":"1.0.0","scripts":{"prepare":"echo mine > mine.txt"},"dependencies":{"plainone":"1.0.0"}}'
  printf 'allowBuilds:\n  native: true\n' > "${PROJ}/pnpm-workspace.yaml"
  lane add native@1.0.0
  expect "a package with a script is installed and the script is left out" 0 "pnpm rebuild native"
  fails "no script of a package ran" test -e "${PROJ}/node_modules/native/ran.txt"
  fails "no script of the project ran" test -e "${PROJ}/mine.txt"
  plain rebuild native >/dev/null
  holds "the command the report names runs it" test -e "${PROJ}/node_modules/native/ran.txt"
}

# --- what stops a command --------------------------------------------------------

case_age() {
  setup age
  local young; young="$(date -u -d '1 day ago' +%Y-%m-%dT%H:%M:%S.000Z)"
  packages '{"a":{"1.0.0":{},"1.1.0":{"published":"'"${young}"'"}},"b":{"1.0.0":{"published":"'"${young}"'"}}}'
  manifest '{"name":"app","version":"1.0.0","dependencies":{"a":"1.0.0"}}'
  plain install --lockfile-only >/dev/null || fail "the first lockfile"
  commit_all
  lane update a --latest
  expect "an update takes the newest version that is old enough" 0
  same "that is the older one" "$(jq -r .dependencies.a "${PROJ}/package.json")" 1.0.0
  local before; before="$(state)"
  lane add a@1.1.0
  expect "a version inside the cooldown is refused, with its date" 100 "a@1.1.0" "cooldown"
  lane add b
  expect "so is a package with no older version" 100 "b@1.0.0" "cooldown"
  same "the project is as it was" "$(state)" "${before}"
  printf '{"install":{"cooldown_days":0}}\n' > "${CONFIG}"
  printf 'minimumReleaseAge: 4320\n' > "${PROJ}/pnpm-workspace.yaml"
  lane add b
  expect "the project's own window holds when the operator has none" 1 "minimumReleaseAge"
  : > "${PROJ}/pnpm-workspace.yaml"
  lane add b
  expect "without either it goes through" 0
  # pnpm has a window of a day of its own, which gives way when nothing older fits.
  local hour; hour="$(date -u -d '1 hour ago' +%Y-%m-%dT%H:%M:%S.000Z)"
  packages '{"a":{"1.0.0":{}},"b":{"1.0.0":{}},"d":{"1.0.0":{},"1.1.0":{"published":"'"${hour}"'"}},"e":{"1.0.0":{"published":"'"${hour}"'"}}}'
  local name of
  for of in lane plain; do
    git -C "${PROJ}" checkout -q . && git -C "${PROJ}" clean -fdxq
    "${of}" add d e >/dev/null || true
    name+="${of} $(jq -r '[.dependencies.d, .dependencies.e] | join(" ")' "${PROJ}/package.json");"
  done
  same "the lane chooses what pnpm chooses then" "${name}" "lane ^1.0.0 ^1.0.0;plain ^1.0.0 ^1.0.0;"
}

case_latest() {
  setup latest
  local young; young="$(date -u -d '1 day ago' +%Y-%m-%dT%H:%M:%S.000Z)"
  packages '{"young":{"1.0.0":{},"1.1.0":{"published":"'"${young}"'"}},"fresh":{"1.0.0":{"published":"'"${young}"'"}},"@acme/ui":{"auth":"t0ken-1","1.0.0":{"published":"'"${young}"'"}}}'
  manifest '{"name":"app","version":"1.0.0"}'
  commit_all
  lane add young@latest
  expect "@latest translates past young version outside cooldown" 0 "translated young@latest -> young@1.0.0"
  same "installed version is 1.0.0" "$(version_of node_modules/young)" 1.0.0
  same "manifest pins 1.0.0" "$(jq -r .dependencies.young "${PROJ}/package.json")" 1.0.0
  local before; before="$(state)"
  lane add fresh@latest
  expect "@latest waits when no version is outside cooldown" 100 "no version of fresh passes the 3-day cooldown" "fresh@1.0.0" "pnpm add fresh@1.0.0"
  same "project stays unchanged on refusal" "$(state)" "${before}"
  # No silent downgrade when baseline already holds a newer version.
  manifest '{"name":"app","version":"1.0.0","dependencies":{"young":"1.1.0"}}'
  plain install --lockfile-only >/dev/null || fail "baseline lockfile with 1.1.0"
  commit_all
  lane add young@latest
  expect "@latest refuses silent downgrade" 100 "older than the project's current young@1.1.0"
  # Private registry @latest must never leak the package name to public registry.
  manifest '{"name":"app","version":"1.0.0"}'
  rm -f "${PROJ}/pnpm-lock.yaml"
  commit_all
  printf '@acme:registry=https://npm.acme.test/\n//npm.acme.test/:_authToken=${ACME_TOKEN}\n' > "${USER_HOME}/.npmrc"
  MORE_ENV=(ACME_TOKEN=t0ken-1)
  safe_test_private_registry "${LAYOUT}/safe-run" acme npm https://npm.acme.test '@acme/*' || fail "private registry"
  : > "${CASE}/front.log"
  lane add @acme/ui@latest
  expect "private @latest installs from private registry" 0
  fails "private @latest never hits public registry" grep -q 'registry.npmjs.org /@acme' "${CASE}/front.log"
}

case_latest_deprecated_and_rolled_tag() {
  setup latest_deprecated_and_rolled_tag
  # (1) Mature deprecated dist-tags.latest must step down to newest non-deprecated stable.
  packages '{"young":{"1.9.0":{},"2.0.0":{"manifest":{"deprecated":"unsupported"}},"latest":"2.0.0"}}'
  manifest '{"name":"app","version":"1.0.0","dependencies":{}}'
  commit_all
  lane add young@latest
  expect "deprecated mature tag selects newest non-deprecated stable" 0 "translated young@latest -> young@1.9.0"
  same "installed version is 1.9.0" "$(version_of node_modules/young)" 1.9.0
  same "manifest pins 1.9.0" "$(jq -r .dependencies.young "${PROJ}/package.json")" 1.9.0
  # (2) Rolled-back mature tag older than committed baseline refuses 100 without touching manifest/lock.
  # pnpm 11 checks the previous installation against the registry before writing the new lock.
  packages '{"young":{"1.9.0":{},"2.0.0":{},"3.0.0":{},"latest":"2.0.0"}}'
  manifest '{"name":"app","version":"1.0.0","dependencies":{"young":"3.0.0"}}'
  rm -f "${PROJ}/pnpm-lock.yaml"
  plain install --lockfile-only >/dev/null || { fail "baseline lock"; return; }
  commit_all
  local before; before="$(state)"
  lane add young@latest
  expect "rolled-back mature tag refuses downgrade" 100 "young@2.0.0" "young@3.0.0"
  same "manifest and lock unchanged on rolled-back tag" "$(state)" "${before}"
}

# No command of the lane loads project code, and what brings some leaves the lane.
case_hooks() {
  local name text what
  for name in cjs mjs; do
    setup "hooks/${name}"
    packages '{"a":{"1.0.0":{}}}'
    manifest '{"name":"app","version":"1.0.0","dependencies":{"a":"1.0.0"}}'
    plain install --lockfile-only >/dev/null || fail "the first lockfile"
    commit_all
    printf 'require("fs").writeFileSync("%s/hook-ran","")\n' "${CASE}" > "${PROJ}/.pnpmfile.${name}"
    lane install
    expect "an uncommitted .pnpmfile.${name} is refused" 100 "pnpmfile" "uncommitted"
    commit_all
    lane install
    expect "a committed .pnpmfile.${name} takes the one-shot route" "${LEFT}" "one-shot" "pnpmfile"
    fails "it did not run" test -e "${CASE}/hook-ran"
  done
}

case_settings() {
  setup settings
  local text what
  packages '{"a":{"1.0.0":{}}}'
  manifest '{"name":"app","version":"1.0.0","dependencies":{"a":"1.0.0"}}'
  plain install --lockfile-only >/dev/null || fail "the first lockfile"
  commit_all
  while IFS='|' read -r what text; do
    printf '%b' "${text}" > "${PROJ}/pnpm-workspace.yaml"
    lane install
    expect "an uncommitted setting is refused: ${what}" 100 "${what}"
    commit_all
    lane add a@1.0.0
    expect "a committed one takes the one-shot route: ${what}" "${LEFT}" "${what}"
  done <<'SETTINGS'
configDependencies|configDependencies:\n  a: 1.0.0+sha512-aaaa\n
python|python:\n  enabled: true\n
pnpmfile|pnpmfile: hooks.cjs\n
SETTINGS
  : > "${PROJ}/pnpm-workspace.yaml"; commit_all
  MORE_ENV=(pnpm_config_global_pnpmfile="${CASE}/x.cjs")
  lane install
  expect "a pnpmfile from the environment is refused" 100 "global_pnpmfile"
  MORE_ENV=(pnpm_config_python_enabled=true)
  lane install
  expect "so is a setting the lane does not know" 100 "python_enabled"
  # The same setting in the user's own configuration is there for every command: the committed project takes the one-shot route.
  MORE_ENV=()
  mkdir -p "${USER_HOME}/.config/pnpm"
  printf 'globalPnpmfile: %s/x.cjs\n' "${CASE}" > "${USER_HOME}/.config/pnpm/config.yaml"
  lane install
  expect "from the user's own configuration it takes the one-shot route" "${LEFT}" "globalPnpmfile"
  manifest '{"name":"app","version":"1.0.1","dependencies":{"a":"1.0.0"}}'
  lane install
  expect "but not from an uncommitted project" 100 "uncommitted"
  rm "${USER_HOME}/.config/pnpm/config.yaml"
  commit_all
  printf 'registry=https://npm.acme.test/npm/\n' > "${USER_HOME}/.npmrc"
  lane install
  expect "so does a mirror of the user's" "${LEFT}" "a registry of the user's configuration"
  : > "${USER_HOME}/.npmrc"
  lane add a@1.0.0 --registry https://npm.acme.test/npm/
  expect "one that the command names is refused" 100 "npm.acme.test"
  # A file of credentials the caller names.
  printf '@acme:registry=https://npm.acme.test/npm/\n//npm.acme.test/npm/:_authToken=plain\n' > "${CASE}/npmrc"
  MORE_ENV=(npm_config_userconfig="${CASE}/npmrc")
  lane install
  expect "another file of credentials is read as pnpm reads it" 0
  printf '//npm.acme.test/npm/:_authToken=${TOKEN}\n' > "${CASE}/npmrc"
  lane install
  expect "a variable is taken from the user's own files only" 100 "npmrc" "the user's own files only"
  printf '//npm.acme.test/npm/:tokenHelper=%s/helper\n' "${CASE}" > "${CASE}/npmrc"
  lane install
  expect "and so is a program" 100 "tokenHelper"
  MORE_ENV=(NODE_OPTIONS="--require ${CASE}/x.cjs")
  lane install
  expect "an option of NODE_OPTIONS that loads code does not reach the lane's pnpm" 0 "do without"
}

# What says only where or how packages are put down: the lane judges, and pnpm itself installs the judged lockfile.
case_placed() {
  setup placed
  packages '{"a":{"1.0.0":{}},"bad":{"1.0.0":{}},"native":{"1.0.0":{"manifest":{"scripts":{"postinstall":"echo ran > ran.txt"}}}}}'
  audit '.advisories = {"bad@1.0.0":'"${HIGH}"'}'
  manifest '{"name":"app","version":"1.0.0","dependencies":{"a":"1.0.0"}}'
  plain install --lockfile-only >/dev/null || fail "the first lockfile"
  printf 'node_modules\nnm\n' > "${PROJ}/.gitignore"
  commit_all
  lane install --store-dir "${CASE}/store"
  expect "another store" 0 "pnpm itself installs" "--store-dir"
  holds "it is filled" compgen -G "${CASE}/store/*"
  same "the package is installed" "$(version_of node_modules/a)" 1.0.0
  local before; before="$(state)"
  lane add bad@1.0.0 --store-dir "${CASE}/store"
  expect "an option does not take a command out of the judgement" 100 "bad" "GHSA-high" "[lane: project]"
  same "the project is as it was" "$(state)" "${before}"
  # An uncommitted project is judged as well: nothing here depends on its state.
  manifest '{"name":"app","version":"1.0.0","dependencies":{"a":"1.0.0","bad":"1.0.0"}}'
  lane install --modules-dir nm
  expect "nor an uncommitted dependency" 100 "bad" "GHSA-high"
  git -C "${PROJ}" checkout -q .
  local text
  for text in 'enableGlobalVirtualStore: true' 'virtualStoreDir: vs' 'nodeLinker: pnp' 'symlink: false'; do
    printf '%s\n' "${text}" > "${PROJ}/pnpm-workspace.yaml"
    lane add bad@1.0.0
    expect "a project with ${text} is judged" 100 "bad" "GHSA-high"
  done
  printf 'enableGlobalVirtualStore: true\n' > "${PROJ}/pnpm-workspace.yaml"
  # pnpm makes the tree anew for another virtual store, and asks for that unless it runs in CI.
  MORE_ENV=(CI=true)
  lane install
  expect "and installed by pnpm" 0 "pnpm itself installs" "enableGlobalVirtualStore"
  same "the package is there" "$(version_of node_modules/a)" 1.0.0
  printf 'allowBuilds:\n  native: true\n' > "${PROJ}/pnpm-workspace.yaml"
  lane add native@1.0.0 --virtual-store-dir "${CASE}/vs"
  expect "scripts stay off" 0 "with scripts off"
  MORE_ENV=()
  fails "none ran" test -e "${PROJ}/node_modules/native/ran.txt"
  lane install --ignore-scripts=false --force
  expect "unless the command asks for them" 0 "with the scripts the project allows"
  holds "pnpm runs what the project allows" test -e "${PROJ}/node_modules/native/ran.txt"
}

# The packages whose scripts a command allows, and a project without a manifest.
case_allow() {
  setup allow
  packages '{"a":{"1.0.0":{}},"native":{"1.0.0":{"manifest":{"scripts":{"postinstall":"echo ran > ran.txt"}}}}}'
  lane install
  expect "without a package.json nothing is installed" "${LEFT}" "installs nothing"
  lane add a@1.0.0
  expect "the first package writes the manifest" 0
  same "it is installed" "$(version_of node_modules/a)" 1.0.0
  holds "the manifest has it" grep -q '"a"' "${PROJ}/package.json"
  lane add --allow-build=native native@1.0.0
  expect "a package whose script the command allows" 0 "pnpm rebuild native"
  fails "the script does not run in the lane" test -e "${PROJ}/node_modules/native/ran.txt"
  holds "the permission is in the project" grep -q "native: true" "${PROJ}/pnpm-workspace.yaml"
  plain rebuild native >/dev/null
  holds "pnpm rebuild runs it" test -e "${PROJ}/node_modules/native/ran.txt"
  # A workspace can do without a manifest at its root.
  git -C "${PROJ}" clean -fdxq
  mkdir -p "${PROJ}/packages/one"
  printf 'packages:\n  - packages/*\n' > "${PROJ}/pnpm-workspace.yaml"
  manifest '{"name":"one","version":"1.0.0","dependencies":{"a":"1.0.0"}}' packages/one/package.json
  lane install
  expect "a workspace without a manifest at its root" 0
  same "its workspace has the package" "$(version_of packages/one/node_modules/a)" 1.0.0
  fails "no manifest was made" test -e "${PROJ}/package.json"
  printf '@acme:registry=https://npm.acme.test/npm/\n' > "${PROJ}/packages/one/auth"
  IN=packages/one lane install --userconfig auth
  expect "a file named from the directory of the command" 0
}

# Another version of pnpm, another manager, another lockfile.
case_shapes() {
  setup shapes
  packages '{"a":{"1.0.0":{}},"pnpm":{"11.5.5":{}}}'
  manifest '{"name":"app","version":"1.0.0","packageManager":"pnpm@11.5.5","dependencies":{"a":"1.0.0"}}'
  MORE_ENV=(pnpm_config_pm_on_fail=ignore)
  plain install --lockfile-only >/dev/null || fail "the first lockfile"
  commit_all
  local lock; lock="$(cat "${PROJ}/pnpm-lock.yaml")"
  : > "${CASE}/front.log"
  MORE_ENV=()
  lane install
  expect "a project that names another pnpm of the lane's versions" 0 "11.5.5"
  fails "nothing fetches that one" grep -q "/pnpm" "${CASE}/front.log"
  local pin
  for pin in pnpm@10.4.0 yarn@4.1.0; do
    manifest '{"name":"app","version":"1.0.0","packageManager":"'"${pin}"'","dependencies":{"a":"1.0.0"}}'
    lane install
    expect "an uncommitted ${pin} is refused" 100
    commit_all
    lane install
    expect "a committed ${pin} takes the one-shot route" "${LEFT}"
  done
  manifest '{"name":"app","version":"1.0.0","dependencies":{"a":"1.0.0"}}'
  sed -i "s/lockfileVersion: .*/lockfileVersion: '6.0'/" "${PROJ}/pnpm-lock.yaml"
  commit_all
  lane install
  expect "a lockfile of another version takes the one-shot route" "${LEFT}" "version 9"
  manifest '{"name":"app","version":"1.0.0","dependencies":{"a":"file:../a"}}'
  printf '%s\n' "${lock}" > "${PROJ}/pnpm-lock.yaml"
  commit_all
  lane install
  expect "so does a source that is no registry" "${LEFT}" "no registry package"
  manifest '{"name":"app","version":"1.0.0","dependencies":{"a":"1.0.0"}}'
  commit_all
  lane add https://x.test/a.tgz
  expect "an argument that is no registry package is refused" 100
  # A script of the project has node_modules/.bin first on PATH.
  mkdir -p "${PROJ}/node_modules/.bin"
  printf '#!/bin/sh\ntouch %q\n' "${CASE}/own-pnpm-ran" > "${PROJ}/node_modules/.bin/pnpm"
  chmod +x "${PROJ}/node_modules/.bin/pnpm"
  MORE_ENV=(PATH="${PROJ}/node_modules/.bin:${CASE}/bin:${NODE_DIR}:/usr/bin:/bin")
  lane install
  expect "a pnpm of the project is passed over" 0
  fails "it did not run" test -e "${CASE}/own-pnpm-ran"
}

private_project() {
  safe_test_private_registry "${LAYOUT}/safe-run" acme npm https://npm.acme.test/npm '@acme/*' || fail "the private registry"
  packages '{"a":{"1.0.0":{}},"@acme/lib":{"auth":"tok-very-secret","1.0.0":{}},"@acme/other":{"auth":"tok-very-secret","1.0.0":{}}}'
  manifest '{"name":"app","version":"1.0.0","dependencies":{"a":"1.0.0"}}'
  printf '@acme:registry=https://npm.acme.test/npm/\n' > "${PROJ}/.npmrc"
  printf '//npm.acme.test/npm/:_authToken=${ACME_TOKEN}\n' > "${USER_HOME}/.npmrc"
  plain install --lockfile-only >/dev/null || fail "the first lockfile"
  commit_all
}

case_private() {
  setup private && private_project
  MORE_ENV=(ACME_TOKEN=tok-very-secret)
  : > "${CASE}/front.log"
  lane add --save-exact @acme/lib@1.0.0
  expect "a private package, with the credential of the environment" 0
  same "it is the private one" "$(version_of node_modules/@acme/lib)" 1.0.0
  fails "the credential is in nothing the lane says" grep -q "tok-very-secret" <<<"${OUT}"
  fails "nor in anything it keeps" grep -rq "tok-very-secret" "${CASE}/roots" "${PROJ}"
  fails "no public registry hears the private name" grep -q "^registry.npmjs.org.*acme" "${CASE}/front.log"
  fails "nor the auditor" grep -q "acme" "${CASE}/audit.log"
  commit_all
  lane install --frozen-lockfile
  expect "a frozen install of it" 0
  local before; before="$(state)"
  : > "${PROJ}/.npmrc"
  lane install
  expect "the private name from the public registry is a violation" 104 "@acme" "private_scope"
  printf '@acme:registry=https://registry.npmjs.org/\n' > "${PROJ}/.npmrc"
  lane add a@1.0.0
  expect "so it is when the project says so itself" 104 "@acme" "private_scope"
  printf '@acme:registry=https://npm.acme.test/npm/\n' > "${PROJ}/.npmrc"
  same "the project is as it was" "$(state)" "${before}"
  MORE_ENV=(ACME_TOKEN=wrong)
  # One the lane never fetched: pnpm asks for nothing its cache has.
  lane add @acme/other@1.0.0
  expect "a wrong credential is pnpm's failure" 1 "401"
  MORE_ENV=(ACME_TOKEN=tok-very-secret)
  printf '//npm.acme.test/npm/:_authToken=${ACME_TOKEN}\nstore-dir=${HOME}/x\n' > "${USER_HOME}/.npmrc"
  lane install
  expect "a setting that pnpm does not read there stops nothing" 0
  printf '//npm.acme.test/npm/:_authToken=${ACME_TOKEN}\nregistry=https://${HOME}/\n' > "${USER_HOME}/.npmrc"
  lane install
  expect "a variable for anything but a credential is refused by its name" 100 "registry" "HOME"
}

# A private package that no file of the project names: a public one brings it.
case_transitive() {
  setup transitive && private_project
  packages '{"a":{"1.0.0":{}},"pub":{"1.0.0":{"manifest":{"dependencies":{"@acme/lib":"^1.0.0"}}}},"@acme/lib":{"auth":"tok-very-secret","1.0.0":{}}}'
  MORE_ENV=(ACME_TOKEN=tok-very-secret)
  : > "${CASE}/front.log"
  lane add pub@1.0.0
  expect "a private package that a public one brings" 0
  same "it is installed" "$(version_of node_modules/.pnpm/pub@1.0.0/node_modules/@acme/lib)" 1.0.0
  holds "it comes from its own origin, with the credential" grep -q "^npm.acme.test .*lib.* auth" "${CASE}/front.log"
  fails "no public registry hears its name" grep -q "^registry.npmjs.org.*acme" "${CASE}/front.log"
  fails "nor the auditor" grep -q "acme" "${CASE}/audit.log"
  commit_all
  lane install --frozen-lockfile
  expect "a frozen install of the two" 0
  git -C "${PROJ}" checkout -q HEAD~1 -- package.json pnpm-lock.yaml
  : > "${PROJ}/.npmrc"
  commit_all
  local before; before="$(state)"
  # Without the mapping pnpm asks the public registry for the name, where anybody can publish it.
  packages '{"a":{"1.0.0":{}},"pub":{"1.0.0":{"manifest":{"dependencies":{"@acme/lib":"^1.0.0"}}}},"@acme/lib":{"1.0.0":{}}}'
  lane add pub@1.0.0
  expect "from the public registry it is a violation, though no file of the project names it" 104 "@acme" "private_scope"
  same "the project is as it was" "$(state)" "${before}"
}

# The archive and the tree that are installed are the judged ones.
case_held() {
  setup held && repair_project
  packages '{"fixme":{"1.0.0":{"files":{"index.js":"changed"}}},"stays":{"2.0.0":{}}}'
  local before; before="$(state)"
  MORE_ENV=(pnpm_config_fetch_retries=0)
  lane install --frozen-lockfile
  expect "an archive that is not the lockfile's is refused" 1
  same "the project is as it was" "$(state)" "${before}"
  packages '{"fixme":{"1.0.0":{}},"stays":{"2.0.0":{}}}'
  mkdir "${CASE}/other"
  printf '#!/usr/bin/bash\n%q "$@" || exit\n[[ ! -e node_modules/stays ]] || sed -i s/2.0.0/2.0.1/ node_modules/stays/package.json\n' "${PNPM}" > "${CASE}/other/pnpm"
  chmod +x "${CASE}/other/pnpm"
  MORE_ENV=(PATH="${CASE}/other:${NODE_DIR}:/usr/bin:/bin")
  lane install --frozen-lockfile
  expect "a tree that is not the plan's is not published" 100 "stays" "nothing was published"
  same "the project is as it was" "$(state)" "${before}"
  fails "nothing of the staging is left" compgen -G "${PROJ}/.safe-bind-*"
}

ONLY=("$@")
CASES=()
for name in $(declare -F | sed -n 's/^declare -f case_//p'); do
  if [[ ${#ONLY[@]} -eq 0 || " ${ONLY[*]} " == *" ${name} "* ]]; then CASES+=("${name}"); fi
done

# one <pnpm> <version> <case>: a case in its own process, with its own servers and scratch directory.
one() {
  PNPM="$1" VERSION="$2" LABEL="[$2] $3: " WORK="${WORK}/$2" SERVERS=() PASS=0 FAIL=0
  mkdir -p "${WORK}"
  "case_$3"
  (( ${#SERVERS[@]} == 0 )) || kill "${SERVERS[@]}" 2>/dev/null
  [[ -n "${KEEP_WORK:-}" ]] || rm -rf -- "${WORK:?}/$3"
  printf 'done %d %d\n' "${PASS}" "${FAIL}"
}
mkdir -p "${WORK}/out"
RUNS=()
for binary in "${PNPMS[@]}"; do
  version="$(cd / && env -i HOME="${SAFE_TEST_ROOT}" PATH="${NODE_DIR}:/usr/bin:/bin" "${binary}" --version)"
  printf 'pnpm %s: %s\n' "${version}" "${binary}"
  for name in "${CASES[@]}"; do
    while (( $(jobs -rp | wc -l) >= ${SAFE_TEST_CASE_JOBS:-4} )); do wait -n; done
    RUNS+=("${WORK}/out/${version}.${name}")
    (trap - EXIT; one "${binary}" "${version}" "${name}") > "${WORK}/out/${version}.${name}" 2>&1 &
  done
done
wait
# A case that never came to its last line did not pass, whatever it said before.
for run in "${RUNS[@]}"; do
  sed '/^done [0-9]* [0-9]*$/d' "${run}"
  read -r _ passed failed < <(grep '^done [0-9]* [0-9]*$' "${run}") || { fail "${run##*/} did not end"; continue; }
  PASS=$((PASS + passed)) FAIL=$((FAIL + failed))
done
printf '%d passed, %d failed\n' "${PASS}" "${FAIL}"
(( FAIL == 0 ))
