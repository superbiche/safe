#!/usr/bin/env bash
# Hermetic suite: the project lane for pnpm, with the real pnpm 11 and 12 of this machine.
#
# pnpm runs for real, against the registry of tests/lib/js_registry.py behind the HTTPS proxy of tests/lib/https_front.py: it keeps its public
# registry, and no request leaves the machine. The auditor is a stand-in that answers what a case gives it. A command starts at the real
# wrapper (`safe gate pnpm`); the Bash gate of the layout hands it to the compiled lane (cmd/safe-core/pnpm_lane_safetest.go), and what the lane
# hands over ends in a status of the suite's own (LEFT). No case has an operator's terminal.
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

# setup <case>: a layout, a registry and an empty project. Sets CASE, LAYOUT, PROJ, USER_HOME, CONFIG and AUDIT.
setup() {
  CASE="${WORK}/$1" PROJ="${WORK}/$1/project" USER_HOME="${WORK}/$1/home" CONFIG="${WORK}/$1/roots/config/run/config.json" AUDIT="${WORK}/$1/audit.json"
  MORE_ENV=()
  mkdir -p "${PROJ}" "${USER_HOME}" "${CASE}/bin" "${CONFIG%/*}"
  printf '{"install":{"cooldown_days":3}}\n' > "${CONFIG}"
  ln -s "${PNPM}" "${CASE}/bin/pnpm"
  LAYOUT="$(safe_test_layout "${ROOT}" "${CASE}/layout" --operator-home "${USER_HOME}" --roots-under "${CASE}/roots")" || return 1
  install -m 0755 "${SAFE_TEST_CORE}" "${LAYOUT}/safe-pnpm-lane"
  : > "${LAYOUT}/safe-pnpm-lane.bash"
  rm -f "${LAYOUT}/safe-gate-lib.sh"
  install -m 0644 "${ROOT}/lib/gate-lib.sh" "${LAYOUT}/safe-gate-lib.sh"
  cat >> "${LAYOUT}/safe-gate-lib.sh" <<'LANE'
safe_gate_npm_like() {
  shift
  local status=0
  safe_exec_delegate "${SAFE_DIR}/safe-pnpm-lane" "$@" || status=$?
  exit "${status}"
}
LANE
  printf '{}' > "${CASE}/packages.json"
  printf '{"advisories":{},"blocklist":[],"socket":{},"gaps":[]}' > "${AUDIT}"
  {
    printf '#!/usr/bin/bash\nknown=%q\nlog=%q\n' "${AUDIT}" "${CASE}/audit.log"
    cat <<'STUB'
while :; do case "${1:-}" in --no-init|--socket-consent) shift ;; --result-out|--artifact-lockfile|--scratch|--socket-budget|--fresh-budget) shift 2 ;; *) break ;; esac; done
printf '%s\n' "$*" >> "${log}"
case "$1" in
  scanner-batch)
    /usr/bin/jq -c --slurpfile known "${known}" '$known[0] as $k | {schema_version: 1, policy: {block_severities: ["critical"]},
      blocklist: [.blocklist_names[]? as $n | $k.blocklist[] | select(. == $n) | {name: ., reason: "blocked by the operator"}],
      identities: [.packages[] | (.name + "@" + .version) as $id | {name, version, advisories: ($k.advisories[$id] // []),
        coverage: (if ($k.gaps | index($id)) then "incomplete" else "complete" end), gap: (if ($k.gaps | index($id)) then "the advisory database did not answer" else "" end)}]}' ;;
  package-audit)
    /usr/bin/jq -c --slurpfile known "${known}" '$known[0].socket as $s | {schema_version: 1,
      roots: [.roots[] | {name, version, outcome: "clear", gate_exit: 0, line: "PASS (score=95)", causes: [], cached: false}],
      cached_blocks: [.cached[]? | select($s[.name + "@" + .version]) | {name, version, line: "BLOCK (critical supply-chain-risk alert)"}], cache_gap: ""}' ;;
  lane-acceptances) printf '{"schema_version":1,"acceptances":[]}\n' ;;
  lane-revoke) printf '{"revoked":[]}\n' ;;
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
lane() { OUT="$(cd "${PROJ}/${IN:-}" && caller "${LAYOUT}/safe" gate pnpm -- "$@" 2>&1 </dev/null)"; RC=$?; [[ -z "${SHOW:-}" ]] || printf '%s\n' "--- pnpm $*: ${RC}" "${OUT}"; }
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
  expect "an install of a selection installs the workspace, and says so" 0 "whole workspace"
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

# The compiled safe, as a release will have it: the gate of pnpm has the lane in front of it.
case_compiled() {
  SAFE_TEST_PORT="safe" setup compiled && repair_project
  lane install --frozen-lockfile
  expect "safe gate pnpm goes through the lane" 0 "project lane: pnpm install" "2 already present (highest: critical)"
  same "the tree is installed" "$(version_of node_modules/stays)" 2.0.0
  audit '.advisories["right@3.0.0"] = '"${HIGH}"
  lane add right@3.0.0
  expect "and refuses there" 100 "[lane: project]" "right"
  lane --version
  expect "a command that installs nothing is pnpm's" 0 "${VERSION}"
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
enableGlobalVirtualStore|enableGlobalVirtualStore: true\n
SETTINGS
  : > "${PROJ}/pnpm-workspace.yaml"; commit_all
  MORE_ENV=(pnpm_config_global_pnpmfile="${CASE}/x.cjs")
  lane install
  expect "a pnpmfile from the environment is refused" 100 "global_pnpmfile"
  MORE_ENV=(pnpm_config_python_enabled=true)
  lane install
  expect "so is a setting the lane does not know" 100 "python_enabled"
  MORE_ENV=(npm_config_userconfig="${CASE}/npmrc")
  lane install
  expect "so is another file of credentials" 100 "npm_config_userconfig"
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
}

private_project() {
  "${LAYOUT}/safe-core" private-trust registry-add --policy "${CONFIG%/*}/private-registries.json" --id acme --ecosystem npm --origin https://npm.acme.test/npm --namespace '@acme/*' >/dev/null || fail "the private registry"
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
  expect "a variable for anything else is refused by its name" 100 "store-dir"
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
