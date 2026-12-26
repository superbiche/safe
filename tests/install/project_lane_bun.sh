#!/usr/bin/env bash
# Hermetic suite: the project lane for Bun, with the real Bun of this machine.
#
# Bun runs for real, against the registry of tests/lib/js_registry.py behind the HTTPS proxy of tests/lib/https_front.py: it keeps its public
# registry, and no request leaves the machine. The auditor is a stand-in that answers what a case gives it. A command starts at the lane
# alone (cmd/safe-core/bun_lane_safetest.go), where what the lane hands over ends in a status of the suite's own (LEFT); the case `gate` starts
# at the gate. Only the case of the operator's terminal has one.
#
# Nothing is installed: a version that is not on the machine is not tested, and the suite says so. The newest Bun runs every case, the oldest
# one the lane follows the cases of SHORT.
# Arguments name the cases to run; none runs them all. SAFE_TEST_BUN names the bun programs to use instead, with spaces.
set -uo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
MACHINE_HOME="$(getent passwd "$(id -u)" | cut -d: -f6)"
safe_test_setup_isolation || exit 1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PASS=0
FAIL=0
LEFT=253 # laneHandOver of cmd/safe-core
SHORT=" frozen repair workspaces age latest store trusted "
pass() { printf 'ok - %s\n' "${LABEL:-}$1"; PASS=$((PASS + 1)); }
fail() { printf 'FAIL - %s\n' "${LABEL:-}$1" >&2; FAIL=$((FAIL + 1)); }

for bin in jq python3 git openssl; do
  command -v "${bin}" >/dev/null 2>&1 || { printf 'SKIP: missing %s\n' "${bin}"; exit 0; }
done
# The oldest and the newest Bun the lane follows that are on the machine, by their own answer.
BUNS=()
if [[ -n "${SAFE_TEST_BUN:-}" ]]; then
  read -r -a BUNS <<<"${SAFE_TEST_BUN}"
else
  while read -r _ path; do BUNS+=("${path}"); done < <(
    for path in "${MACHINE_HOME}"/.local/share/mise/installs/bun/1.*/bin/bun; do
      [[ ! -L "${path%/bin/bun}" && -x "${path}" ]] || continue
      version="$(cd / && env -i HOME="${SAFE_TEST_ROOT}" PATH=/usr/bin:/bin "${path}" --version 2>/dev/null)" || continue
      [[ "${version}" =~ ^1\.[45]\.[0-9]+$ ]] && printf '%s %s\n' "${version}" "${path}"
    done | sort -V -u -k1,1 | sed -n '1p;$p' | uniq)
fi
(( ${#BUNS[@]} )) || { printf 'SKIP: no Bun 1.4 or 1.5 on this machine\n'; exit 0; }
FULL=" ${BUNS[-1]} "
[[ -z "${SAFE_TEST_BUN:-}" ]] || FULL=" ${BUNS[*]} "

# shellcheck source=tests/lib/safe-core.sh
source "${ROOT}/tests/lib/safe-core.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/safe-lane-bun.XXXXXX")" || exit 1
TLS="${WORK}"
SERVERS=()
finish() { (( ${#SERVERS[@]} == 0 )) || kill "${SERVERS[@]}" 2>/dev/null; [[ -n "${KEEP_WORK:-}" ]] || rm -rf -- "${WORK}"; }
safe_test_compose_exit_trap finish

if ! safe_core_test_prepare "${ROOT}" "${WORK}/safe-core"; then
  [[ "${SAFE_TEST_STRICT:-}" == "1" ]] && { fail "safe-core build failed under SAFE_TEST_STRICT=1"; exit 1; }
  printf 'SKIP: safe-core unavailable\n'
  exit 0
fi

{
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=safe-test-ca -keyout "${WORK}/ca.key" -out "${WORK}/ca.pem" -addext "basicConstraints=critical,CA:TRUE" &&
    openssl req -newkey rsa:2048 -nodes -subj /CN=safe-test -keyout "${WORK}/key.pem" -out "${WORK}/leaf.csr" &&
    openssl x509 -req -in "${WORK}/leaf.csr" -CA "${WORK}/ca.pem" -CAkey "${WORK}/ca.key" -days 2 -out "${WORK}/cert.pem" \
      -extfile <(printf 'basicConstraints=CA:FALSE\nsubjectAltName=DNS:registry.npmjs.org,DNS:npm.acme.test\n')
} >/dev/null 2>&1 || { fail "no certificate"; exit 1; }

await() { local tries; for (( tries = 0; tries < 400; tries++ )); do [[ -s "$1" ]] && return 0; sleep 0.05; done; return 1; }

# setup <case>: a layout, a registry and an empty project. Sets CASE, LAYOUT, PROJ, USER_HOME, CONFIG and AUDIT.
setup() {
  CASE="${WORK}/$1" PROJ="${WORK}/$1/project" USER_HOME="${WORK}/$1/home" CONFIG="${WORK}/$1/roots/config/run/config.json" AUDIT="${WORK}/$1/audit.json"
  MORE_ENV=()
  mkdir -p "${PROJ}" "${USER_HOME}" "${CONFIG%/*}"
  printf '{"install":{"cooldown_days":3}}\n' > "${CONFIG}"
  mkdir -p "${CASE}/bin" && cp "${BUN}" "${CASE}/bin/bun"
  LAYOUT="$(safe_test_layout "${ROOT}" "${CASE}/layout" --operator-home "${USER_HOME}" --roots-under "${CASE}/roots")" || return 1
  safe_test_program "${ROOT}" "${LAYOUT}" safe-bun-lane
  START=("${LAYOUT}/safe-bun-lane")
  printf '{}' > "${CASE}/packages.json"
  printf '{"advisories":{},"blocklist":[],"socket":{},"gaps":[]}' > "${AUDIT}"
  # The writer of the operator's stores is the real one.
  safe_test_set_aside "${LAYOUT}" safe-audit || return 1
  {
    printf '#!/usr/bin/bash\nknown=%q\nlog=%q\n' "${AUDIT}" "${CASE}/audit.log"
    cat <<'STUB'
while :; do case "${1:-}" in --no-init|--socket-consent) shift ;; --result-out|--artifact-lockfile|--scratch|--socket-budget|--fresh-budget) shift 2 ;; *) break ;; esac; done
printf '%s\n' "$*" >> "${log}"
case "$1" in
  scanner-batch)
    /usr/bin/tee -a "${log}" | /usr/bin/jq -c --slurpfile known "${known}" '$known[0] as $k | {schema_version: 1, policy: {block_severities: ["critical"]},
      blocklist: [.blocklist_names[]? as $n | $k.blocklist[] | select(. == $n) | {name: ., reason: "blocked by the operator"}],
      identities: [.packages[] | (.name + "@" + .version) as $id | {name, version, advisories: ($k.advisories[$id] // []),
        coverage: (if ($k.gaps | index($id)) then "missing" else "complete" end), gap: (if ($k.gaps | index($id)) then "the advisory database did not answer" else "" end)}]}' ;;
  package-audit)
    /usr/bin/jq -c --slurpfile known "${known}" '$known[0].socket as $s | {schema_version: 1,
      roots: [.roots[] | ($known[0].scores[.name] // ["clear", 0, "PASS (score=95)"]) as $o | {name, version, outcome: $o[0], gate_exit: $o[1], line: $o[2], causes: ($o[3] // []), cached: false}],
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
  printf 'node_modules\n' > "${PROJ}/.gitignore"
}

commit_all() { git -C "${PROJ}" add -A && git -C "${PROJ}" -c user.name=t -c user.email=t@example.invalid commit -qm "${1:-state}" --allow-empty; }
packages() { printf '%s' "$1" > "${CASE}/packages.json"; }
audit() { jq -c "$1" "${AUDIT}" > "${AUDIT}.new" && mv "${AUDIT}.new" "${AUDIT}"; }
manifest() { mkdir -p "$(dirname "${PROJ}/${2:-package.json}")"; printf '%s\n' "$1" > "${PROJ}/${2:-package.json}"; }

caller() {
  env -i PATH="${CASE}/bin:/usr/bin:/bin" HOME="${USER_HOME}" LC_ALL=C.UTF-8 TMPDIR="${TMPDIR:-/tmp}" \
    HTTPS_PROXY="http://127.0.0.1:$(cat "${CASE}/front.port")" NODE_EXTRA_CA_CERTS="${TLS}/ca.pem" ${MORE_ENV[@]+"${MORE_ENV[@]}"} "$@"
}
# lane <bun words>: through the wrapper, in the project. Sets RC and OUT.
lane() { OUT="$(cd "${PROJ}/${IN:-}" && caller "${START[@]}" "$@" 2>&1 </dev/null)"; RC=$?; [[ -z "${SHOW:-}" ]] || printf '%s\n' "--- bun $*: ${RC}" "${OUT}"; safe_test_scans_done "${CASE}/roots/data"; }
# at_terminal <answers> <bun words>: the same at an operator's terminal, a pty that is fed the answers. Its output is in OUT too.
at_terminal() {
  printf '%s' "$1" > "${CASE}/answers"
  shift
  OUT="$(cd "${PROJ}" && caller bash -c 'exec python3 -c "import os,pty,sys; sys.exit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[1:])))" "$@" <"'"${CASE}/answers"'"' bash "${START[@]}" "$@" 2>&1)"
  RC=$?
  safe_test_scans_done "${CASE}/roots/data"
  [[ -z "${SHOW:-}" ]] || printf '%s\n' "--- at a terminal: bun $*: ${RC}" "${OUT}"
}
# plain <bun words>: Bun itself, to make a state a case starts from, or to see how it finds the tree afterwards.
plain() { (cd "${PROJ}/${IN:-}" && caller "${CASE}/bin/bun" "$@" 2>&1 </dev/null); }
lockfile() { plain install --lockfile-only >/dev/null || fail "the first lockfile"; commit_all; }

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
state() { (cd "${PROJ}" && find . -path ./.git -prune -o -printf '%p %y %l %s\n' | sort | sha256sum; sha256sum "${PROJ}"/package.json "${PROJ}"/bun.lock 2>/dev/null); }
installed() { (cd "${PROJ}/node_modules" && find . -type f -print0 | sort -z | xargs -0 sha256sum); }

CRITICAL='[{"id":"GHSA-crit","severity":"critical","malware":false}]'
HIGH='[{"id":"GHSA-high","severity":"high","malware":false}]'
MALWARE='[{"id":"MAL-1","severity":"critical","malware":true}]'
NOW="$(date -u +%Y-%m-%dT%H:%M:%S.000Z)"


# The project of the acceptance: two direct packages with a critical advisory each, the second inherited by every command.
repair_project() {
  packages '{"fixme":{"1.0.0":{},"1.0.1":{}},"stays":{"2.0.0":{}},"left":{"1.0.0":{"manifest":{"dependencies":{"deep":"^1.0.0"}}}},"deep":{"1.0.0":{}},"right":{"3.0.0":{}}}'
  audit '.advisories = {"fixme@1.0.0":'"${CRITICAL}"',"stays@2.0.0":'"${CRITICAL}"'}'
  manifest '{"name":"app","version":"1.0.0","dependencies":{"fixme":"1.0.0","stays":"2.0.0"}}'
  lockfile
}

case_repair() {
  setup repair && repair_project
  lane add fixme@1.0.1 left@1.0.0 right@3.0.0 --exact
  expect "an update that removes one critical and keeps another goes through, unattended" 0 "1 fixed, 1 already present (highest: critical), 0 introduced"
  same "the fixed version is installed" "$(version_of node_modules/fixme)" 1.0.1
  same "the inherited package stays" "$(version_of node_modules/stays)" 2.0.0
  same "a transitive package is installed" "$(version_of node_modules/deep)" 1.0.0
  holds "the lockfile is the judged one" grep -q '"fixme@1.0.1"' "${PROJ}/bun.lock"
  holds "the manifest pins the exact version" grep -q '"right": *"3.0.0"' "${PROJ}/package.json"
  same "nothing of the lane is left in the project" "$(cd "${PROJ}" && ls -A | grep -c '^\.safe')" 0
  local tree lock; tree="$(installed)" lock="$(cat "${PROJ}/bun.lock")"
  OUT="$(plain install --frozen-lockfile --ignore-scripts)"; RC=$?
  expect "Bun finds the lockfile as it writes it" 0
  same "and the tree as well" "$(installed)" "${tree}"
  same "to the last byte" "$(cat "${PROJ}/bun.lock")" "${lock}"
}

case_frozen() {
  setup frozen && repair_project
  local before; before="$(sha256sum "${PROJ}/bun.lock")"
  lane install --frozen-lockfile
  expect "a frozen install with an inherited critical goes through" 0 "2 already present (highest: critical)" "2 of 2 identities read completely"
  same "the tree is installed" "$(version_of node_modules/stays)" 2.0.0
  rm -r "${PROJ}/node_modules"
  lane install
  expect "bun install keeps a lockfile that fits" 0
  MORE_ENV=(CLAUDECODE=1)
  lane ci
  expect "bun ci, by an agent that is asked nothing" 0
  lane install --production
  expect "a production install" 0
  same "no file of the project changed" "$(sha256sum "${PROJ}/bun.lock")" "${before}"
  same "git sees nothing new" "$(git -C "${PROJ}" status --porcelain)" ""
  manifest '{"name":"app","version":"1.0.0","dependencies":{"fixme":"1.0.0","stays":"2.0.0","right":"3.0.0"}}'
  lane install --frozen-lockfile
  expect "a frozen install refuses a lockfile that is behind" 1 "lockfile is frozen"
  lane install --lockfile-only
  expect "the lockfile alone is updated" 0 "no tree was installed"
  fails "and nothing is installed" test -e "${PROJ}/node_modules/right"
  lane install --dry-run
  expect "a dry run" 0
  fails "installs nothing either" test -e "${PROJ}/node_modules/right"
  rm "${PROJ}/bun.lock"
  lane install --frozen-lockfile
  expect "without a lockfile nothing is frozen" 0 "has no bun.lock"
  same "and the judged tree is installed" "$(version_of node_modules/right)" 3.0.0
}

case_introduced() {
  setup introduced && repair_project
  local before; before="$(state)"
  audit '.advisories["deep@1.0.0"] = '"${HIGH}"
  lane add fixme@1.0.1 left@1.0.0
  expect "a new transitive high is refused though the command fixes a critical" 100 "deep" "GHSA-high" "[lane: project]"
  same "the project is as it was" "$(state)" "${before}"
  audit 'del(.advisories["deep@1.0.0"]) | .advisories["stays@2.0.0"] = '"${MALWARE}"
  lane add fixme@1.0.1
  expect "a resident malware record blocks" 104 "stays" "MAL-1"
  lane install --frozen-lockfile
  expect "a frozen install as well" 104 "stays"
  audit '.advisories = {} | .blocklist = ["stays"]'
  lane install
  expect "a blocklisted resident blocks" 104 "stays"
  audit '.blocklist = [] | .socket = {"stays@2.0.0": true}'
  lane install
  expect "a cached Socket BLOCK blocks" 104 "stays"
  audit '.socket = {} | .gaps = ["right@3.0.0"]'
  lane add right@3.0.0
  expect "missing evidence about what is introduced is no clean delta" 102 "right"
  same "the project is as it was" "$(state)" "${before}"
}

case_commands() {
  setup commands
  packages '{"a-one":{"1.0.0":{},"1.1.0":{}},"dep":{"1.0.0":{},"1.5.0":{},"2.0.0":{}},"user":{"1.0.0":{"manifest":{"dependencies":{"dep":"^1.0.0"}}}}}'
  manifest '{"name":"app","dependencies":{"a-one":"^1.0.0","user":"1.0.0","dep":"1.0.0","second":"npm:a-one@1.0.0"}}'
  lockfile
  lane i
  expect "an alias is installed" 0
  same "under its own name" "$(version_of node_modules/second)" 1.0.0
  same "a range gets one version for all" "$(version_of node_modules/dep)" 1.0.0
  lane update a-one
  expect "update" 0
  same "to the newest of its range" "$(version_of node_modules/a-one)" 1.1.0
  lane add -d dep@2.0.0
  expect "add to the development dependencies" 0
  same "the version is there" "$(version_of node_modules/dep)" 2.0.0
  same "and the package that needs the older one keeps it" "$(version_of node_modules/user/node_modules/dep)" 1.0.0
  lane install --production
  expect "without the development dependencies" 0
  fails "that one is not there" test -e "${PROJ}/node_modules/dep"
  lane rm a-one second
  expect "remove" 0
  fails "the package is gone" test -e "${PROJ}/node_modules/a-one"
  IN=.. lane install --cwd "${PROJ}"
  expect "--cwd" 0
  lane rm dep user
  expect "removing the last package is left to the gate, for Bun then keeps no lockfile" "${LEFT}" "[lane: one-shot, a project without dependencies"
  lane add ./local
  expect "a folder is no package of a registry" 100 "names no registry package" "[lane: project]"
  lane add github:some/where
  expect "nor is a repository" 100 "names no registry package"
  lane install --frozen-lockfilee
  expect "an unknown option" 100 "--frozen-lockfilee"
  lane update --interactive
  expect "a command that asks questions of its own" 100 "--interactive"
  lane run nothing
  expect "a command that installs nothing is not the lane's" "${LEFT}"
  lane add -g a-one@1.0.0
  expect "nor is a global one" "${LEFT}"
}

case_workspaces() {
  setup workspaces
  packages '{"left":{"1.0.0":{},"1.1.0":{}},"mid":{"1.0.0":{"manifest":{"dependencies":{"left":"^1.0.0"},"peerDependencies":{"peer":"*"}}}},"peer":{"1.0.0":{},"2.0.0":{}},"cat":{"1.0.0":{},"1.2.0":{}},"forced":{"1.0.0":{},"2.0.0":{}},"wants":{"1.0.0":{"manifest":{"dependencies":{"forced":"^1.0.0"}}}}}'
  manifest '{"name":"root","private":true,"workspaces":{"packages":["packages/*"],"catalog":{"cat":"1.0.0"}},"dependencies":{"left":"1.0.0","mid":"1.0.0","peer":"1.0.0","wants":"1.0.0"},"overrides":{"forced":"2.0.0"}}'
  manifest '{"name":"@w/a","version":"1.0.0","bin":"./cli.js","dependencies":{"left":"1.1.0","peer":"2.0.0","mid":"1.0.0","cat":"catalog:"}}' packages/a/package.json
  printf '#!/usr/bin/env bash\necho cli ran\n' > "${PROJ}/packages/a/cli.js"
  chmod +x "${PROJ}/packages/a/cli.js"
  manifest '{"name":"@w/b","version":"1.0.0","dependencies":{"@w/a":"workspace:*"}}' packages/b/package.json
  # A package.json that no pattern reaches.
  manifest '{"name":"apart","dependencies":{"x":"file:./x"}}' packages/a/test/package.json
  printf 'node_modules\n' > "${PROJ}/.gitignore"
  lockfile
  local linker
  for linker in isolated hoisted; do
    printf '[install]\nlinker = "%s"\n' "${linker}" > "${PROJ}/bunfig.toml"
    commit_all
    rm -rf "${PROJ}/node_modules" "${PROJ}"/packages/*/node_modules
    lane install
    expect "${linker}: a project with workspaces" 0
    same "${linker}: the root gets its version" "$(version_of node_modules/left)" 1.0.0
    same "${linker}: a workspace gets its own" "$(version_of packages/a/node_modules/left)" 1.1.0
    same "${linker}: and what a catalog says" "$(jq -r .version "${PROJ}"/{packages/a/,}node_modules/cat/package.json 2>/dev/null)" 1.0.0
    same "${linker}: a workspace is linked" "$(readlink -f "${PROJ}"/{packages/b/,}node_modules/@w/a | sort -u | grep -c 'packages/a$')" 1
    same "${linker}: an override holds" "$(find "${PROJ}/node_modules/" -path '*/forced/package.json' -exec jq -r .version {} + | sort -u)" 2.0.0
    local tree; tree="$(installed)"
    OUT="$(plain install --frozen-lockfile --ignore-scripts)"; RC=$?
    expect "${linker}: Bun agrees" 0
    same "${linker}: with the tree" "$(installed)" "${tree}"
    OUT="$(IN=packages/b plain run a)"; RC=$?
    expect "${linker}: the command of a workspace runs" 0 "cli ran"
    lane install
    expect "${linker}: another install keeps the tree" 0 "it was kept"
  done
  IN=packages/b lane add left@1.1.0 --exact
  expect "add in a workspace" 0
  same "its own manifest has it" "$(jq -r .dependencies.left "${PROJ}/packages/b/package.json")" 1.1.0
  same "and the root's has not changed" "$(jq -r .dependencies.left "${PROJ}/package.json")" 1.0.0
  IN=packages/b lane remove left
  expect "remove in a workspace" 0
  same "its own manifest has it no more" "$(jq -r .dependencies.left "${PROJ}/packages/b/package.json")" null
}

case_packages() {
  setup packages
  packages '{"patched":{"1.0.0":{}},"native":{"1.0.0":{"manifest":{"optionalDependencies":{"for-mac":"1.0.0","for-here":"1.0.0"}}}},"for-mac":{"1.0.0":{"manifest":{"os":["darwin"],"dependencies":{"mac-only":"1.0.0"}}}},"mac-only":{"1.0.0":{}},"for-here":{"1.0.0":{"manifest":{"os":["linux"]}}},"built":{"1.0.0":{"manifest":{"scripts":{"postinstall":"echo ran > ran.txt"}}}},"known":{"1.0.0":{"manifest":{"scripts":{"postinstall":"echo ran > ran.txt"}}}},"early":{"1.0.0-beta.1":{},"1.0.0-beta.2":{}}}'
  mkdir -p "${PROJ}/patches"
  printf 'diff --git a/index.js b/index.js\n--- a/index.js\n+++ b/index.js\n@@ -1,1 +1,1 @@\n-module.exports = %s\n+module.exports = "changed"\n' "'patched@1.0.0'" > "${PROJ}/patches/p.patch"
  manifest '{"name":"app","scripts":{"postinstall":"echo own"},"dependencies":{"patched":"1.0.0","native":"1.0.0","built":"1.0.0","known":"1.0.0","early":"1.0.0-beta.2"},"trustedDependencies":["known"],"patchedDependencies":{"patched@1.0.0":"patches/p.patch"}}'
  lockfile
  lane install
  expect "patches, platforms and scripts" 0 "bun pm trust built;" "bun run --cwd node_modules/known postinstall" "bun run postinstall"
  holds "the patch is applied" grep -q changed "${PROJ}/node_modules/patched/index.js"
  same "the package of this platform is there" "$(version_of node_modules/for-here)" 1.0.0
  fails "the one of another is not" test -e "${PROJ}/node_modules/for-mac"
  fails "nor what only it needs" test -e "${PROJ}/node_modules/mac-only"
  same "a pre-release is installed" "$(version_of node_modules/early)" 1.0.0-beta.2
  fails "no script ran" test -e "${PROJ}/node_modules/built/ran.txt" -o -e "${PROJ}/node_modules/known/ran.txt"
  plain run --cwd node_modules/known postinstall >/dev/null
  holds "the command of the report runs that of a trusted package" test -e "${PROJ}/node_modules/known/ran.txt"
  plain pm trust built >/dev/null
  holds "and that of one that was not" test -e "${PROJ}/node_modules/built/ran.txt"
  lane install
  expect "after which the lane agrees with what Bun wrote" 0
  audit '.advisories["patched@1.0.0"] = '"${MALWARE}"
  lane install
  expect "a patched package is judged as the registry's" 104 "patched"
}

# Bun has a list of packages it trusts in a project that names none, and bun pm trust refuses those.
case_trusted() {
  setup trusted
  packages '{"esbuild":{"1.0.0":{"manifest":{"scripts":{"postinstall":"echo ran > ran.txt"}}}},"other":{"1.0.0":{"manifest":{"scripts":{"postinstall":"echo ran > ran.txt"}}}}}'
  manifest '{"name":"app","dependencies":{"esbuild":"1.0.0","other":"1.0.0"}}'
  lockfile
  lane install
  expect "the scripts of both are named" 0 "to run them: bun pm trust other; bun run --cwd node_modules/esbuild postinstall;"
  fails "and none ran" test -e "${PROJ}/node_modules/esbuild/ran.txt" -o -e "${PROJ}/node_modules/other/ran.txt"
  plain run --cwd node_modules/esbuild postinstall >/dev/null
  holds "the command for the one Bun trusts runs it" test -e "${PROJ}/node_modules/esbuild/ran.txt"
  plain pm trust other >/dev/null
  holds "and so does the other" test -e "${PROJ}/node_modules/other/ran.txt"
}

case_age() {
  setup age
  packages '{"young":{"1.0.0":{},"1.1.0":{"published":"'"${NOW}"'"}},"fresh":{"1.0.0":{"published":"'"${NOW}"'"}},"@s/fresh":{"1.0.0":{"published":"'"${NOW}"'"}}}'
  manifest '{"name":"app","dependencies":{"young":"1.0.0"}}'
  lockfile
  lane add young@1.1.0
  expect "a version inside the cooldown waits" 100 "young@1.1.0" "inside the 3-day cooldown"
  lane add 'fresh@^1.0.0'
  expect "so does the only one a range can take" 100 "fresh@1.0.0" "inside the 3-day cooldown"
  lane add @s/fresh
  expect "and one of a scope, by its tag" 100 "@s/fresh@1.0.0" "inside the 3-day cooldown"
  lane add 'young@^1.0.0'
  expect "a range takes the version outside of it" 0
  same "which is the older one" "$(version_of node_modules/young)" 1.0.0
  printf '[install]\nminimumReleaseAge = 864000\n' > "${PROJ}/bunfig.toml"
  lane add 'fresh@^1.0.0'
  expect "the project's own window stands when it is the longer one" 1 "blocked by minimum-release-age: 864000 seconds"
  printf '{"install":{"cooldown_days":0}}\n' > "${CONFIG}"
  rm "${PROJ}/bunfig.toml"
  lane add young@1.1.0
  expect "without a cooldown it goes through" 0
}

case_latest() {
  setup latest
  packages '{"young":{"1.0.0":{},"1.1.0":{"published":"'"${NOW}"'"}},"fresh":{"1.0.0":{"published":"'"${NOW}"'"}},"@acme/ui":{"auth":"t0ken-1","1.0.0":{"published":"'"${NOW}"'"}}}'
  manifest '{"name":"app","dependencies":{}}'
  commit_all
  lane add young@latest
  expect "@latest translates past young version outside cooldown" 0 "translated young@latest -> young@1.0.0"
  same "installed version is 1.0.0" "$(version_of node_modules/young)" 1.0.0
  local before; before="$(state)"
  lane add fresh@latest
  expect "@latest waits when no version is outside cooldown" 100 "no version of fresh passes the 3-day cooldown" "fresh@1.0.0" "bun add fresh@1.0.0"
  same "project stays unchanged on refusal" "$(state)" "${before}"
  # No silent downgrade when baseline already holds a newer version.
  manifest '{"name":"app","dependencies":{"young":"1.1.0"}}'
  lockfile
  lane add young@latest
  expect "@latest refuses silent downgrade" 100 "older than the project's current young@1.1.0"
  # Private registry @latest must never leak the package name to public registry.
  manifest '{"name":"app","dependencies":{}}'
  rm -f "${PROJ}/bun.lock"
  commit_all
  printf '@acme:registry=https://npm.acme.test/\n//npm.acme.test/:_authToken=${ACME_TOKEN}\n' > "${USER_HOME}/.npmrc"
  MORE_ENV=(ACME_TOKEN=t0ken-1)
  safe_test_private_registry "${LAYOUT}/safe-run" acme npm https://npm.acme.test '@acme/*' || fail "private registry"
  : > "${CASE}/front.log"
  lane add @acme/ui@latest
  expect "private @latest installs from private registry" 0
  fails "private @latest never hits public registry" grep -q 'registry.npmjs.org /@acme' "${CASE}/front.log"
}

case_private() {
  setup private
  packages '{"@acme/ui":{"auth":"t0ken-1","1.0.0":{"manifest":{"dependencies":{"@acme/core":"^1.0.0","left":"1.0.0"}}}},"@acme/core":{"auth":"t0ken-1","1.0.0":{"published":"'"${NOW}"'"}},"left":{"1.0.0":{}}}'
  manifest '{"name":"app","dependencies":{"left":"1.0.0"}}'
  printf '@acme:registry=https://npm.acme.test/\n//npm.acme.test/:_authToken=${ACME_TOKEN}\n' > "${USER_HOME}/.npmrc"
  MORE_ENV=(ACME_TOKEN=t0ken-1)
  lockfile
  safe_test_private_registry "${LAYOUT}/safe-run" acme npm https://npm.acme.test '@acme/*' || fail "the private registry"
  : > "${CASE}/front.log"
  lane add @acme/ui@1.0.0
  expect "a private package, with the token of the operator's own file" 0
  same "the private package it needs is installed" "$(version_of node_modules/@acme/core)" 1.0.0
  fails "no private name goes to the public registry" grep -q 'registry.npmjs.org /@acme' "${CASE}/front.log"
  fails "nor to the auditor" grep -q '"name":"@acme' "${CASE}/audit.log"
  same "the token is in no output" "$(grep -c t0ken-1 <<<"${OUT}")" 0
  same "nor in the project or the lane's storage" "$(grep -rl t0ken-1 "${PROJ}" "${CASE}/roots" | wc -l)" 0
  commit_all
  lane install --frozen-lockfile
  expect "an unchanged lockfile with private packages" 0
  mv "${USER_HOME}/.npmrc" "${USER_HOME}/kept"
  printf '[install.scopes]\nacme = { url = "https://npm.acme.test/", token = "$ACME_TOKEN" }\n' > "${USER_HOME}/.bunfig.toml"
  rm -rf "${PROJ}/node_modules" "${CASE}"/roots/data/project-lane/bun-*
  lane install
  expect "or with the scope in the operator's bunfig" 0
  rm "${USER_HOME}/.bunfig.toml"
  : > "${CASE}/front.log"
  lane add @acme/core@1.0.0
  expect "a private name without its registry is blocked" 104 "@acme"
  same "before anybody is asked for it" "$(grep -c acme "${CASE}/front.log")" 0
  printf '[install.scopes]\nacme = { url = "https://npm.acme.test/", token = "$ACME_TOKEN" }\n' > "${PROJ}/bunfig.toml"
  lane install
  expect "a project takes no value from the environment" 100 "ACME_TOKEN"
  mv "${USER_HOME}/kept" "${USER_HOME}/.npmrc"
  printf '[install]\nregistry = "https://npm.acme.test/"\n' > "${PROJ}/bunfig.toml"
  lane install
  expect "and does not choose where public packages come from" 100 "bunfig.toml"
}

case_routes() {
  setup routes
  packages '{"left":{"1.0.0":{}}}'
  manifest '{"name":"app","dependencies":{"left":"1.0.0"}}'
  lockfile
  printf 'export default () => { require("fs").writeFileSync("%s", "ran") }\nrequire("fs").writeFileSync("%s", "ran")\n' "${CASE}/ran" "${CASE}/ran" > "${PROJ}/scan.ts"
  printf '[install.security]\nscanner = "./scan.ts"\n' > "${PROJ}/bunfig.toml"
  lane install
  expect "a scanner nobody committed" 100 "security scanner" "uncommitted"
  commit_all
  lane install
  expect "a committed one takes the one-shot route" "${LEFT}" "security scanner" "the closure is not judged"
  fails "and the lane ran none" test -e "${CASE}/ran"
  printf 'preload = ["./scan.ts"]\n[install]\nnew-setting = 1\n' > "${PROJ}/bunfig.toml"
  lane install
  expect "a setting safe does not know" 100 "install.new-setting"
  printf 'preload = ["./scan.ts"]\n[test]\ncoverage = true\n' > "${PROJ}/bunfig.toml"
  lane install
  expect "what bunfig says of other commands does not matter" 0
  fails "and nothing of it ran" test -e "${CASE}/ran"
  printf 'BUN_CONFIG_REGISTRY=https://elsewhere.test\n' > "${PROJ}/.env"
  lane install
  expect "settings of Bun in a .env" 100 ".env" "bunfig.toml"
  printf 'OTHER=1\n' > "${PROJ}/.env"
  lane install
  expect "a .env of the project's own" 0
  MORE_ENV=("BUN_OPTIONS=--preload ${PROJ}/scan.ts")
  lane install
  expect "options that reach every Bun" 100 "BUN_OPTIONS"
  MORE_ENV=(BUN_CONFIG_REGISTRY=https://elsewhere.test)
  lane install
  expect "a registry of the environment that nobody registered" 100 "elsewhere.test"
  MORE_ENV=()
  fails "none of that ran the project's code" test -e "${CASE}/ran"
  mkdir -p "${PROJ}/sub" && printf '{"name":"sub","version":"1.0.0"}\n' > "${PROJ}/sub/package.json"
  manifest '{"name":"app","dependencies":{"left":"1.0.0","sub":"file:./sub"}}'
  lane install
  expect "a source that is no registry" 100 "file:./sub"
  commit_all
  lane install
  expect "from a committed manifest" "${LEFT}" "file:./sub"
  lane remove sub
  expect "the command that takes it away" "${LEFT}"
  manifest '{"name":"app","dependencies":{"left":"1.0.0"}}'
  rm "${PROJ}/bun.lock" && printf '\0binary' > "${PROJ}/bun.lockb"
  lane install
  expect "a binary lockfile nobody committed" 100 "bun.lockb" "--save-text-lockfile"
  commit_all
  lane install
  expect "a committed one keeps the gate, with the way to a text one" "${LEFT}" "bun install --save-text-lockfile --frozen-lockfile --lockfile-only"
  rm "${PROJ}/bun.lockb" && printf '{"lockfileVersion":3,"packages":{}}\n' > "${PROJ}/package-lock.json"
  commit_all
  lane install
  expect "the lockfile of another manager" "${LEFT}" "package-lock.json"
  printf '{"install":{"project_lane":false}}\n' > "${CONFIG}"
  lane install
  expect "the operator's switch turns the lane off" "${LEFT}" "bun install [lane: one-shot, the operator turned the project lane off"
}

# Bun checks a hash when it downloads, and installs what is in its cache as it is.
case_store() {
  setup store && repair_project
  lane install
  expect "the first install" 0
  : > "${CASE}/front.log"
  rm -r "${PROJ}/node_modules"
  lane install
  expect "the second one, without a tree" 0
  same "downloads nothing again" "$(grep -c tgz "${CASE}/front.log")" 0
  same "no file of the tree is one of the store" "$(find "${PROJ}/node_modules" -type f -links +1 | wc -l)" 0
  rm -r "${PROJ}/node_modules"
  plain install >/dev/null
  local cached
  cached="$(find "${USER_HOME}/.bun/install/cache" -maxdepth 1 -name 'stays@2.0.0*' | head -1)"
  [[ -f "${cached}/index.js" ]] || { fail "Bun's own cache holds the package"; return; }
  printf 'poisoned\n' > "${cached}/index.js"
  rm -r "${PROJ}/node_modules" "${CASE}/roots/data/project-lane/bun-packages"
  lane install
  expect "an install while the user's own cache holds something else" 0
  holds "does not take it" grep -q 'stays@2.0.0' "${PROJ}/node_modules/stays/index.js"
  cp "${PROJ}/bun.lock" "${CASE}/kept.lock"
  python3 - "${PROJ}/bun.lock" <<'PY'
import base64, re, sys
text = open(sys.argv[1]).read()
other = "sha512-" + base64.b64encode(b"x" * 64).decode()
open(sys.argv[1], "w").write(re.sub(r'("stays@2\.0\.0".*?)sha512-[^"]+', lambda m: m[1] + other, text))
PY
  rm -rf "${PROJ}/node_modules"
  lane install --frozen-lockfile
  expect "a lockfile with another hash ends as Bun ends" 1 "Integrity check failed" "nothing was published"
  fails "installs nothing" test -e "${PROJ}/node_modules"
  sed -E 's/("stays@2\.0\.0".*)sha512-[^"]+/\1/' "${CASE}/kept.lock" > "${PROJ}/bun.lock"
  lane install
  expect "nor one without a hash" 100 "no integrity hash"
  cp "${CASE}/kept.lock" "${PROJ}/bun.lock"
  find "${CASE}/roots/data/project-lane/bun-packages" -name package.json -delete
  lane install
  expect "a damaged store" 0
  same "is passed over" "$(version_of node_modules/stays)" 2.0.0
}

# An install of a project that is installed already, and a change of one package of it.
case_unchanged() {
  setup unchanged
  packages '{"built":{"1.0.0":{"manifest":{"scripts":{"install":"node run.js"}}}},"left":{"1.0.0":{"files":{"index.js":"first"}}},"right":{"3.0.0":{}},"other":{"1.0.0":{"manifest":{"scripts":{"install":"node run.js"}}}}}'
  manifest '{"name":"app","dependencies":{"built":"1.0.0","left":"1.0.0"}}'
  lockfile
  lane install
  expect "the first install" 0 "bun pm trust built"
  printf built > "${PROJ}/node_modules/built/made.txt"
  : > "${CASE}/front.log"
  local before; before="$(installed)"
  lane install
  expect "the second one keeps the tree" 0 "it was kept" "2 of 2 identities read completely"
  same "to the last file" "$(installed)" "${before}"
  same "asks no registry" "$(cat "${CASE}/front.log")" ""
  same "and says nothing of scripts it reported before" "$(grep -c 'bun pm trust' <<<"${OUT}")" 0
  audit '.blocklist = ["left"]'
  lane install
  expect "what is installed is judged each time" 104 "left"
  audit '.blocklist = []'
  lane add right@3.0.0 other@1.0.0
  expect "another package is added" 0 "bun pm trust other"
  same "to the tree that was there" "$(cat "${PROJ}/node_modules/built/made.txt")" built
  rm "${PROJ}/node_modules/built/made.txt"
  before="$(installed)"
  rm -r "${PROJ}/node_modules"
  lane install
  expect "a tree that was removed is installed" 0
  fails "and not kept" grep -q 'was kept' <<<"${OUT}"
  same "a whole installation gives the same tree" "$(installed)" "${before}"
  rm -r "${PROJ}/node_modules/left"
  lane install
  expect "a package that was removed" 0
  same "comes back" "$(cat "${PROJ}/node_modules/left/index.js")" first
  mkdir "${PROJ}/node_modules/foreign" && printf '{"name":"foreign","version":"1.0.0"}' > "${PROJ}/node_modules/foreign/package.json"
  lane install
  expect "a package nobody asked for" 0
  same "goes away" "$(installed)" "${before}"
  lane remove right other
  expect "packages are removed" 0
  fails "from the tree" test -e "${PROJ}/node_modules/other"
}

# A question of the lane, at an operator's terminal: refused first, then answered.
case_terminal() {
  setup terminal && repair_project
  local before; before="$(state)"
  audit '.advisories["right@3.0.0"] = '"${HIGH}"
  at_terminal $'no\n' add right@3.0.0
  expect "a high advisory, refused" 100 "the command introduces high-severity advisories"
  same "the project is as it was" "$(state)" "${before}"
  at_terminal $'y\n' add right@3.0.0
  expect "and accepted" 0
  same "the package is installed" "$(version_of node_modules/right)" 3.0.0
  printf '[install]\nnew-setting = 1\n' > "${PROJ}/bunfig.toml"
  at_terminal $'y\n' install
  expect "a setting safe does not know is not answered away" 100 "install.new-setting"
  rm "${PROJ}/bunfig.toml"
  at_terminal $'y\n' update --interactive
  expect "a form the lane does not cover, on the one-shot route" "${LEFT}" "run this command on the one-shot route?"
}

# The gate, with the lane in front of the ordinary gate for bun.
case_gate() {
  setup gate && repair_project
  START=("${LAYOUT}/safe" gate bun --)
  lane add fixme@1.0.1 left@1.0.0
  expect "the gate judges an update by what it introduces" 0 "safe: project lane: advisories: 1 fixed, 1 already present (highest: critical), 0 introduced"
  same "and installs it" "$(version_of node_modules/fixme)" 1.0.1
  MORE_ENV=(CLAUDECODE=1)
  lane install
  expect "an agent's install" 0 "safe: project lane: bun install"
  audit '.advisories["right@3.0.0"] = '"${HIGH}"
  lane add right@3.0.0
  expect "an introduced high is refused" 100 "right" "GHSA-high" "[lane: project]"
  MORE_ENV=()
  lane --version
  expect "what installs nothing goes to Bun" 0 "${VERSION}"
  manifest '{"name":"app","scripts":{"hello":"echo said"}}'
  lane run hello
  expect "a script of the project" 0 "said"
}

ONLY=("$@")
CASES=()
for name in $(declare -F | sed -n 's/^declare -f case_//p'); do
  if [[ ${#ONLY[@]} -eq 0 || " ${ONLY[*]} " == *" ${name} "* ]]; then CASES+=("${name}"); fi
done

# one <bun> <version> <case>: a case in its own process, with its own servers and scratch directory.
one() {
  BUN="$1" VERSION="$2" LABEL="[$2] $3: " WORK="${WORK}/$2" SERVERS=() PASS=0 FAIL=0
  mkdir -p "${WORK}"
  "case_$3"
  (( ${#SERVERS[@]} == 0 )) || kill "${SERVERS[@]}" 2>/dev/null
  [[ -n "${KEEP_WORK:-}" ]] || rm -rf -- "${WORK:?}/$3"
  printf 'done %d %d\n' "${PASS}" "${FAIL}"
}
mkdir -p "${WORK}/out"
RUNS=()
for binary in "${BUNS[@]}"; do
  version="$(cd / && env -i HOME="${SAFE_TEST_ROOT}" PATH=/usr/bin:/bin "${binary}" --version)"
  printf 'Bun %s: %s\n' "${version}" "${binary}"
  for name in "${CASES[@]}"; do
    [[ "${FULL}" == *" ${binary} "* || "${SHORT}" == *" ${name} "* ]] || continue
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
