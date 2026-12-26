#!/usr/bin/env bash
# Hermetic suite: the project lane for Yarn Berry, with the real Yarn 3 and 4 of this machine.
#
# Yarn runs for real, against the registry of tests/lib/js_registry.py behind the HTTPS proxy of tests/lib/https_front.py: it keeps its public
# registry, and no request leaves the machine. The auditor is a stand-in that answers what a case gives it. A command starts at the lane
# alone (cmd/safe-core/yarn_lane_safetest.go), where what the lane hands over ends in a status of the suite's own (LEFT); the case `gate` starts
# at the gate. Only the case of the operator's terminal has one.
#
# Nothing is installed: a version that is not on the machine is not tested, and the suite says so. The newest Yarn 3 and the newest Yarn 4 run
# every case, the oldest of each the cases of SHORT.
# Arguments name the cases to run; none runs them all. SAFE_TEST_YARN names the yarn.js files to use instead, with spaces.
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
SHORT=" frozen repair workspaces latest "
pass() { printf 'ok - %s\n' "${LABEL:-}$1"; PASS=$((PASS + 1)); }
fail() { printf 'FAIL - %s\n' "${LABEL:-}$1" >&2; FAIL=$((FAIL + 1)); }

for bin in jq python3 git openssl; do
  command -v "${bin}" >/dev/null 2>&1 || { printf 'SKIP: missing %s\n' "${bin}"; exit 0; }
done
# The suite's PATH holds the system directories only: Node is the caller's, or the newest one a version manager installed.
NODE_DIR=""
for path in "$(PATH="${SAFE_TEST_ORIGINAL_PATH:-${PATH}}" command -v node)" "${MACHINE_HOME}"/.local/share/mise/installs/node/{24,22,26}/bin/node; do
  path="$(readlink -f "${path}" 2>/dev/null)" && [[ "${path}" == */node && -x "${path}" ]] && { NODE_DIR="${path%/*}"; break; }
done
[[ -n "${NODE_DIR}" ]] || { printf 'SKIP: no Node on this machine\n'; exit 0; }

version_at() { (cd / && env -i HOME="${SAFE_TEST_ROOT}" PATH="${NODE_DIR}:/usr/bin:/bin" YARN_IGNORE_PATH=1 "${NODE_DIR}/node" "$1" --version 2>/dev/null); }
# The oldest and the newest Yarn of a major version that are on the machine, by their own answer. Yarn 3 counts from 3.3.
find_yarn() {
  local major="$1" path version
  for path in "${MACHINE_HOME}"/.local/share/mise/installs/yarn/"${major}".*/bin/yarn.js "${MACHINE_HOME}"/.cache/node/corepack/v1/yarn/"${major}".*/yarn.js; do
    [[ -f "${path}" ]] || continue
    version="$(version_at "${path}")" || continue
    [[ "${version}" =~ ^${major}\.[0-9]+\.[0-9]+$ && ! "${version}" =~ ^3\.[0-2]\. ]] && printf '%s %s\n' "${version}" "${path}"
  done | sort -V -u -k1,1 | sed -n '1p;$p' | uniq
}
YARNS=()
FULL=" "
if [[ -n "${SAFE_TEST_YARN:-}" ]]; then
  read -r -a YARNS <<<"${SAFE_TEST_YARN}"
  FULL=" ${YARNS[*]} "
else
  for major in 3 4; do
    last=""
    while read -r _ path; do YARNS+=("${path}"); last="${path}"; done < <(find_yarn "${major}")
    if [[ -n "${last}" ]]; then FULL+="${last} "; else printf 'not tested: no Yarn %s on this machine\n' "${major}"; fi
  done
fi
(( ${#YARNS[@]} )) || { printf 'SKIP: no Yarn 3 or 4 on this machine\n'; exit 0; }

# shellcheck source=tests/lib/safe-core.sh
source "${ROOT}/tests/lib/safe-core.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/safe-lane-yarn.XXXXXX")" || exit 1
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
      -extfile <(printf 'basicConstraints=CA:FALSE\nsubjectAltName=DNS:registry.npmjs.org,DNS:registry.yarnpkg.com,DNS:npm.acme.test\n')
} >/dev/null 2>&1 || { fail "no certificate"; exit 1; }

await() { local tries; for (( tries = 0; tries < 400; tries++ )); do [[ -s "$1" ]] && return 0; sleep 0.05; done; return 1; }

# launcher <folder> <yarn.js>: a yarn as a version manager installs it.
launcher() {
  mkdir -p "$1"
  cp "$2" "$1/yarn.js"
  printf '#!/bin/sh\nexec node "$(dirname "$0")/yarn.js" "$@"\n' > "$1/yarn"
  chmod +x "$1/yarn"
}

# setup <case>: a layout, a registry and an empty project. Sets CASE, LAYOUT, PROJ, USER_HOME, CONFIG and AUDIT.
setup() {
  CASE="${WORK}/$1" PROJ="${WORK}/$1/project" USER_HOME="${WORK}/$1/home" CONFIG="${WORK}/$1/roots/config/run/config.json" AUDIT="${WORK}/$1/audit.json"
  MORE_ENV=()
  mkdir -p "${PROJ}" "${USER_HOME}" "${CONFIG%/*}"
  printf '{"install":{"cooldown_days":3}}\n' > "${CONFIG}"
  launcher "${CASE}/bin" "${YARN}"
  LAYOUT="$(safe_test_layout "${ROOT}" "${CASE}/layout" --operator-home "${USER_HOME}" --roots-under "${CASE}/roots")" || return 1
  safe_test_program "${ROOT}" "${LAYOUT}" safe-yarn-lane
  START=("${LAYOUT}/safe-yarn-lane")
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
  printf 'node_modules\n.yarn/install-state.gz\n.yarn/cache\n' > "${PROJ}/.gitignore"
  printf 'nodeLinker: node-modules\n' > "${PROJ}/.yarnrc.yml"
}

commit_all() { git -C "${PROJ}" add -A && git -C "${PROJ}" -c user.name=t -c user.email=t@example.invalid commit -qm "${1:-state}" --allow-empty; }
packages() { printf '%s' "$1" > "${CASE}/packages.json"; }
audit() { jq -c "$1" "${AUDIT}" > "${AUDIT}.new" && mv "${AUDIT}.new" "${AUDIT}"; }
manifest() { mkdir -p "$(dirname "${PROJ}/${2:-package.json}")"; printf '%s\n' "$1" > "${PROJ}/${2:-package.json}"; }

caller() {
  env -i PATH="${CASE}/bin:${NODE_DIR}:/usr/bin:/bin" HOME="${USER_HOME}" LC_ALL=C.UTF-8 TMPDIR="${TMPDIR:-/tmp}" YARN_ENABLE_TELEMETRY=0 \
    YARN_HTTPS_PROXY="http://127.0.0.1:$(cat "${CASE}/front.port")" NODE_EXTRA_CA_CERTS="${TLS}/ca.pem" ${MORE_ENV[@]+"${MORE_ENV[@]}"} "$@"
}
# lane <yarn words>: a command, in the project. Sets RC and OUT.
lane() { OUT="$(cd "${PROJ}/${IN:-}" && caller "${START[@]}" "$@" 2>&1 </dev/null)"; RC=$?; [[ -z "${SHOW:-}" ]] || printf '%s\n' "--- yarn $*: ${RC}" "${OUT}"; safe_test_scans_done "${CASE}/roots/data"; }
# at_terminal <answers> <yarn words>: the same at an operator's terminal, a pty that is fed the answers. Its output is in OUT too.
at_terminal() {
  printf '%s' "$1" > "${CASE}/answers"
  shift
  OUT="$(cd "${PROJ}" && caller bash -c 'exec python3 -c "import os,pty,sys; sys.exit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[1:])))" "$@" <"'"${CASE}/answers"'"' bash "${START[@]}" "$@" 2>&1)"
  RC=$?
  safe_test_scans_done "${CASE}/roots/data"
  [[ -z "${SHOW:-}" ]] || printf '%s\n' "--- at a terminal: yarn $*: ${RC}" "${OUT}"
}
# plain <yarn words>: Yarn itself, to make a state a case starts from, or to see how it finds the tree afterwards.
plain() { (cd "${PROJ}/${IN:-}" && caller "${CASE}/bin/yarn" "$@" 2>&1 </dev/null); }
lockfile() { plain install --mode=update-lockfile >/dev/null || fail "the first lockfile"; commit_all; }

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
state() { (cd "${PROJ}" && find . -path ./.git -prune -o -printf '%p %y %l %s\n' | sort | sha256sum; sha256sum "${PROJ}"/package.json "${PROJ}"/yarn.lock 2>/dev/null); }
installed() { (cd "${PROJ}/node_modules" && find . -type f -print0 | sort -z | xargs -0 sha256sum); }
modern() { [[ "${VERSION}" == 4.* ]]; }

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
  lane add fixme@1.0.1 left@1.0.0 right@3.0.0
  expect "an update that removes one critical and keeps another goes through, unattended" 0 "1 fixed, 1 already present (highest: critical), 0 introduced"
  same "the fixed version is installed" "$(version_of node_modules/fixme)" 1.0.1
  same "the inherited package stays" "$(version_of node_modules/stays)" 2.0.0
  same "a transitive package is installed" "$(version_of node_modules/deep)" 1.0.0
  holds "the lockfile is the judged one" grep -q "fixme@npm:1.0.1" "${PROJ}/yarn.lock"
  holds "the manifest pins the exact version" grep -q '"right": *"3.0.0"' "${PROJ}/package.json"
  same "nothing of the lane is left in the project" "$(cd "${PROJ}" && ls -A | grep -c '^\.safe')" 0
  local tree; tree="$(installed)"
  OUT="$(plain install --immutable)"; RC=$?
  expect "Yarn finds the lockfile as it writes it" 0
  same "and the tree as well" "$(installed)" "${tree}"
}

case_frozen() {
  setup frozen && repair_project
  local before; before="$(sha256sum "${PROJ}/yarn.lock" "${PROJ}/.yarnrc.yml")"
  lane install --immutable
  expect "an immutable install with an inherited critical goes through" 0 "2 already present (highest: critical)" "2 of 2 identities read completely"
  same "the tree is installed" "$(version_of node_modules/stays)" 2.0.0
  lane
  expect "yarn alone keeps a lockfile that fits" 0
  MORE_ENV=(CLAUDECODE=1)
  lane install --mode=skip-build
  expect "an agent is asked nothing" 0
  MORE_ENV=(CI=1)
  lane install
  expect "in CI as well" 0
  same "no file of the project changed" "$(sha256sum "${PROJ}/yarn.lock" "${PROJ}/.yarnrc.yml")" "${before}"
  same "git sees nothing new" "$(git -C "${PROJ}" status --porcelain)" ""
  manifest '{"name":"app","version":"1.0.0","dependencies":{"fixme":"1.0.0","stays":"2.0.0","right":"3.0.0"}}'
  lane install --immutable
  expect "an immutable install refuses a lockfile that is behind" 1 "YN0028"
  lane install
  expect "and one in CI too" 1 "YN0028"
  MORE_ENV=()
  lane install --mode=update-lockfile
  expect "the lockfile alone is updated" 0 "no tree was installed"
  fails "and nothing is installed" test -e "${PROJ}/node_modules/right"
}

case_introduced() {
  setup introduced && repair_project
  audit '.advisories["deep@1.0.0"] = '"${HIGH}"
  local before; before="$(state)"
  lane add fixme@1.0.1 left@1.0.0
  expect "a new transitive high is refused though the command fixes a critical" 100 "deep" "GHSA-high" "[lane: project]"
  same "the project is as it was" "$(state)" "${before}"
}

case_malware() {
  setup malware && repair_project
  audit '.advisories["stays@2.0.0"] = '"${MALWARE}"
  local before; before="$(state)"
  lane add fixme@1.0.1
  expect "a resident malware record blocks" 104 "stays" "MAL-1"
  lane install --immutable
  expect "a resident malware record blocks an immutable install" 104 "stays"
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
  packages '{"a-one":{"1.0.0":{},"1.1.0":{}},"a-two":{"1.0.0":{},"1.2.0":{}},"dep":{"1.0.0":{},"1.5.0":{}},"user":{"1.0.0":{"manifest":{"dependencies":{"dep":"^1.0.0"}}}}}'
  manifest '{"name":"app","dependencies":{"a-one":"^1.0.0","a-two":"^1.0.0","user":"1.0.0","dep":"1.0.0","second":"npm:a-one@1.0.0"}}'
  lockfile
  lane install
  expect "an alias is installed" 0
  same "under its own name" "$(version_of node_modules/second)" 1.0.0
  same "a package gets the version its range resolves to" "$(version_of node_modules/user/node_modules/dep)" 1.5.0
  lane dedupe
  expect "dedupe" 0
  lane up 'a-*'
  expect "up by pattern" 0
  same "the manifest follows" "$(jq -r '.dependencies["a-two"]' "${PROJ}/package.json")" "^1.2.0"
  lane up -R dep
  expect "up -R" 0
  lane remove a-one second
  expect "remove" 0
  fails "the package is gone" test -e "${PROJ}/node_modules/a-one"
  lane add -D a-one@1.0.0
  expect "add to the development dependencies" 0
  same "in its group" "$(jq -r '.devDependencies["a-one"]' "${PROJ}/package.json")" 1.0.0
  lane --cwd "${PROJ}" install
  expect "--cwd" 0
  lane --cwd nowhere add dep@1.5.0
  expect "a directory that is not there holds no project" "${LEFT}"
  lane add ./local
  expect "a folder is no package of a registry" 100 "names no registry package" "[lane: project]"
  lane install --check-cachee
  expect "an unknown option" 100 "--check-cachee"
  lane run nothing
  expect "a command that installs nothing is not the lane's" "${LEFT}"
}

# focus_plugin: workspaces focus for Yarn 3, with the calls of Yarn's own plugin workspace-tools, which this machine may not have.
focus_plugin() {
  cat <<'PLUGIN'
module.exports = {
  name: "@yarnpkg/plugin-workspace-tools",
  factory(require) {
    const { BaseCommand } = require("@yarnpkg/cli");
    const { Cache, Configuration, Project, StreamReport, structUtils } = require("@yarnpkg/core");
    const { Option } = require("clipanion");
    class Focus extends BaseCommand {
      static paths = [["workspaces", "focus"]];
      production = Option.Boolean("--production", false);
      all = Option.Boolean("-A,--all", false);
      names = Option.Rest();
      async execute() {
        const configuration = await Configuration.find(this.context.cwd, this.context.plugins);
        const { project, workspace } = await Project.find(configuration, this.context.cwd);
        const cache = await Cache.find(configuration);
        await project.restoreInstallState({ restoreResolutions: false });
        const kept = new Set(this.all ? project.workspaces : this.names.length ? this.names.map(name => project.getWorkspaceByIdent(structUtils.parseIdent(name))) : [workspace]);
        for (const one of kept)
          for (const type of this.production ? ["dependencies"] : ["dependencies", "devDependencies"])
            for (const wanted of one.manifest.getForScope(type).values()) {
              const other = project.tryWorkspaceByDescriptor(wanted);
              if (other) kept.add(other);
            }
        for (const one of project.workspaces) {
          if (!kept.has(one)) for (const list of ["dependencies", "peerDependencies", "scripts"]) one.manifest[list].clear();
          if (!kept.has(one) || this.production) one.manifest.devDependencies.clear();
        }
        const report = await StreamReport.start({ configuration, stdout: this.context.stdout, includeLogs: true },
          report => project.install({ cache, report, persistProject: false }));
        return report.exitCode();
      }
    }
    return { commands: [Focus] };
  },
};
PLUGIN
}

case_workspaces() {
  setup workspaces
  packages '{"left":{"1.0.0":{},"1.1.0":{}},"mid":{"1.0.0":{"manifest":{"dependencies":{"left":"^1.0.0"},"peerDependencies":{"peer":"*"}}}},"peer":{"1.0.0":{}},"tool":{"1.0.0":{}}}'
  manifest '{"name":"root","private":true,"workspaces":["packages/*"],"dependencies":{"left":"1.0.0","mid":"1.0.0"}}'
  manifest '{"name":"@w/a","version":"1.0.0","bin":"./cli.js","dependencies":{"left":"1.1.0","peer":"1.0.0","mid":"1.0.0"},"devDependencies":{"tool":"1.0.0"}}' packages/a/package.json
  printf '#!/usr/bin/env node\nconsole.log("cli ran")\n' > "${PROJ}/packages/a/cli.js"
  manifest '{"name":"@w/b","version":"1.0.0","dependencies":{"@w/a":"workspace:*"}}' packages/b/package.json
  lockfile
  lane install
  expect "a project with workspaces" 0
  same "the root gets its version" "$(version_of node_modules/left)" 1.0.0
  same "a workspace gets its own" "$(version_of packages/a/node_modules/left)" 1.1.0
  same "a workspace is linked" "$(readlink -f "${PROJ}/node_modules/@w/a")" "$(readlink -f "${PROJ}/packages/a")"
  OUT="$(IN=packages/b plain run a)"; RC=$?
  expect "the command of a workspace runs" 0 "cli ran"
  IN=packages/b lane add left@1.1.0
  expect "add in a workspace" 0
  same "its own manifest has it" "$(jq -r .dependencies.left "${PROJ}/packages/b/package.json")" 1.1.0
  lane workspace @w/b remove left
  expect "remove by the name of a workspace" 0
  commit_all
  if ! modern; then
    lane workspaces focus --production @w/b
    expect "Yarn 3 has no focus without its plugin" 1 "workspace-tools"
    mkdir -p "${PROJ}/.yarn/plugins"
    focus_plugin > "${PROJ}/.yarn/plugins/tools.cjs"
    printf 'plugins:\n  - path: .yarn/plugins/tools.cjs\n    spec: "@yarnpkg/plugin-workspace-tools"\n' >> "${PROJ}/.yarnrc.yml"
    lane workspaces focus --production @w/b
    expect "nor with one that is not committed" 100 "tools.cjs" "not committed"
    commit_all
  fi
  lane workspaces focus --production @w/b
  expect "workspaces focus" 0
  fails "leaves the development dependencies out" test -e "${PROJ}/node_modules/tool"
  same "and installs what the workspace needs" "$(version_of node_modules/peer)" 1.0.0
  OUT="$(plain install --immutable)"; RC=$?
  expect "Yarn agrees with the lockfile" 0
}

case_packages() {
  setup packages
  packages '{"patched":{"1.0.0":{}},"native":{"1.0.0":{"manifest":{"optionalDependencies":{"for-mac":"1.0.0","for-here":"1.0.0"}}}},"for-mac":{"1.0.0":{"manifest":{"os":["darwin"],"dependencies":{"mac-only":"1.0.0"}}}},"mac-only":{"1.0.0":{}},"for-here":{"1.0.0":{"manifest":{"os":["linux"]}}},"built":{"1.0.0":{"manifest":{"scripts":{"postinstall":"echo ran > ran.txt"}}}},"forced":{"1.0.0":{},"2.0.0":{}},"wants":{"1.0.0":{"manifest":{"dependencies":{"forced":"^1.0.0"}}}}}'
  mkdir -p "${PROJ}/patches"
  printf 'diff --git a/index.js b/index.js\n--- a/index.js\n+++ b/index.js\n@@ -1,1 +1,1 @@\n-module.exports = %s\n+module.exports = "changed"\n' "'patched@1.0.0'" > "${PROJ}/patches/p.patch"
  manifest '{"name":"app","scripts":{"postinstall":"echo own"},"dependencies":{"patched":"patch:patched@npm%3A1.0.0#./patches/p.patch","native":"1.0.0","built":"1.0.0","wants":"1.0.0"},"resolutions":{"forced":"2.0.0"}}'
  lockfile
  lane install
  expect "patches, platforms and resolutions" 0 "yarn rebuild built" "yarn run postinstall"
  holds "the patch is applied" grep -q changed "${PROJ}/node_modules/patched/index.js"
  same "the package of this platform is there" "$(version_of node_modules/for-here)" 1.0.0
  fails "the one of another is not" test -e "${PROJ}/node_modules/for-mac"
  fails "nor what only it needs" test -e "${PROJ}/node_modules/mac-only"
  same "a resolution of the project holds" "$(version_of node_modules/forced)" 2.0.0
  fails "no script ran" test -e "${PROJ}/node_modules/built/ran.txt"
  MORE_ENV=(YARN_ENABLE_SCRIPTS=true)
  plain rebuild built >/dev/null
  holds "the command of the report runs it" test -e "${PROJ}/node_modules/built/ran.txt"
  MORE_ENV=()
  audit '.advisories["patched@1.0.0"] = '"${MALWARE}"
  lane install
  expect "a patched package is judged as the registry's" 104 "patched"
}

case_age() {
  setup age
  packages '{"young":{"1.0.0":{},"1.1.0":{"published":"'"${NOW}"'"}},"fresh":{"1.0.0":{"published":"'"${NOW}"'"}}}'
  manifest '{"name":"app","dependencies":{"young":"1.0.0"}}'
  lockfile
  lane add young@1.1.0
  expect "a version inside the cooldown waits" 100 "young@1.1.0" "inside the 3-day cooldown"
  lane add fresh@^1.0.0
  expect "so does the only one a range can take" 100 "fresh@1.0.0" "inside the 3-day cooldown"
  if modern; then
    lane add young@^1.0.0
    expect "a range takes the version outside of it" 0
    same "which is the older one" "$(version_of node_modules/young)" 1.0.0
  fi
  printf '{"install":{"cooldown_days":0}}\n' > "${CONFIG}"
  printf 'nodeLinker: node-modules\nnpmMinimalAgeGate: 0\n' > "${PROJ}/.yarnrc.yml"
  if modern; then lane add young@1.1.0; expect "without a cooldown it goes through" 0; fi
}

case_latest() {
  setup latest
  packages '{"young":{"1.0.0":{},"1.1.0":{"published":"'"${NOW}"'"}},"fresh":{"1.0.0":{"published":"'"${NOW}"'"}},"@acme/ui":{"auth":"t0ken-1","1.0.0":{"published":"'"${NOW}"'"}}}'
  manifest '{"name":"app","dependencies":{}}'
  lockfile
  lane add young@latest
  expect "@latest translates past young version outside cooldown" 0 "translated young@latest -> young@1.0.0"
  same "installed version is 1.0.0" "$(version_of node_modules/young)" 1.0.0
  local before; before="$(state)"
  lane add fresh@latest
  expect "@latest waits when no version is outside cooldown" 100 "no version of fresh passes the 3-day cooldown" "fresh@1.0.0" "yarn add fresh@1.0.0"
  same "project stays unchanged on refusal" "$(state)" "${before}"
  # No silent downgrade when baseline already holds a newer version.
  packages '{"young":{"1.0.0":{},"1.1.0":{}},"fresh":{"1.0.0":{"published":"'"${NOW}"'"}},"@acme/ui":{"auth":"t0ken-1","1.0.0":{"published":"'"${NOW}"'"}}}'
  manifest '{"name":"app","dependencies":{"young":"1.1.0"}}'
  lockfile
  packages '{"young":{"1.0.0":{},"1.1.0":{"published":"'"${NOW}"'"}},"fresh":{"1.0.0":{"published":"'"${NOW}"'"}},"@acme/ui":{"auth":"t0ken-1","1.0.0":{"published":"'"${NOW}"'"}}}'
  lane add young@latest
  expect "@latest refuses silent downgrade" 100 "older than the project's current young@1.1.0"
  # Private registry @latest must never leak the package name to public registry.
  manifest '{"name":"app","dependencies":{}}'
  lockfile
  printf 'npmScopes:\n  acme:\n    npmRegistryServer: "https://npm.acme.test"\n    npmAlwaysAuth: true\n    npmAuthToken: "${ACME_TOKEN}"\n' > "${USER_HOME}/.yarnrc.yml"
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
  printf 'npmScopes:\n  acme:\n    npmRegistryServer: "https://npm.acme.test"\n    npmAlwaysAuth: true\n    npmAuthToken: "${ACME_TOKEN}"\n' > "${USER_HOME}/.yarnrc.yml"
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
  same "nor in the project" "$(grep -rc t0ken-1 "${PROJ}/yarn.lock" "${PROJ}/package.json" "${PROJ}/.yarnrc.yml" | grep -vc ':0$')" 0
  commit_all
  lane install --immutable
  expect "an unchanged lockfile with private packages" 0
  mv "${USER_HOME}/.yarnrc.yml" "${USER_HOME}/kept.yml"
  : > "${CASE}/front.log"
  lane add @acme/core@1.0.0
  expect "a private name without its registry is blocked" 104 "@acme"
  same "before anybody is asked for it" "$(grep -c acme "${CASE}/front.log")" 0
  manifest '{"name":"app","dependencies":{"left":"1.0.0"}}'
  git -C "${PROJ}" show HEAD~1:yarn.lock > "${PROJ}/yarn.lock"
  commit_all
  lane install
  expect "a project without private packages needs no scope" 0
  printf 'nodeLinker: node-modules\nnpmScopes:\n  acme:\n    npmRegistryServer: "https://npm.acme.test"\n    npmAuthToken: "${ACME_TOKEN}"\n' > "${PROJ}/.yarnrc.yml"
  lane install
  expect "a project takes no value from the environment" 100 "ACME_TOKEN"
}

case_code() {
  setup code
  packages '{"left":{"1.0.0":{}}}'
  manifest '{"name":"app","dependencies":{"left":"1.0.0"}}'
  mkdir -p "${PROJ}/.yarn/releases" "${PROJ}/.yarn/plugins"
  cp "${YARN}" "${PROJ}/.yarn/releases/yarn-x.cjs"
  printf 'nodeLinker: node-modules\nyarnPath: .yarn/releases/yarn-x.cjs\n' > "${PROJ}/.yarnrc.yml"
  lockfile
  launcher "${CASE}/bin" /dev/null
  printf 'console.log("1.22.19")\n' > "${CASE}/bin/yarn.js"
  lane install
  expect "the committed release of the project runs, whatever the yarn on PATH" 0
  printf '\nrequire("fs").writeFileSync(%s, "ran");\n' "'${CASE}/ran'" >> "${PROJ}/.yarn/releases/yarn-x.cjs"
  lane install
  expect "a changed release does not" 100 "yarnPath" "differs from the committed one"
  fails "and none of it ran" test -e "${CASE}/ran"
  git -C "${PROJ}" checkout -q -- .yarn
  printf 'module.exports={name:"@yarnpkg/plugin-%s",factory(){require("fs").writeFileSync("%s","ran");return{}}}\n' version "${CASE}/ran" > "${PROJ}/.yarn/plugins/v.cjs"
  cat >> "${PROJ}/.yarnrc.yml" <<'RC'
plugins:
  - path: .yarn/plugins/v.cjs
    spec: "@yarnpkg/plugin-version"
RC
  commit_all
  lane install
  expect "a plugin that changes no plan is left out" 0
  fails "and does not run" test -e "${CASE}/ran"
  sed -i 's/plugin-version/plugin-other/' "${PROJ}/.yarnrc.yml"
  commit_all
  lane install
  expect "a committed plugin that can change the plan takes the one-shot route" "${LEFT}" "[lane: one-shot" "the closure is not judged"
  fails "and did not run in the lane" test -e "${CASE}/ran"
  printf '\n// changed\n' >> "${PROJ}/.yarn/plugins/v.cjs"
  lane install
  expect "an uncommitted plugin takes none" 100 "uncommitted" "[lane: project]"
}

case_routes() {
  setup routes
  packages '{"left":{"1.0.0":{}}}'
  manifest '{"name":"app","dependencies":{"left":"1.0.0"}}'
  lockfile
  printf 'nodeLinker: pnp\n' > "${PROJ}/.yarnrc.yml"
  lane install
  expect "a linker nobody committed" 100 "nodeLinker is pnp" "uncommitted"
  commit_all
  lane install
  expect "a committed one takes the one-shot route" "${LEFT}" "nodeLinker is pnp"
  printf 'nodeLinker: node-modules\n' > "${PROJ}/.yarnrc.yml"
  mkdir -p "${PROJ}/sub" && printf '{"name":"sub","version":"1.0.0"}\n' > "${PROJ}/sub/package.json"
  manifest '{"name":"app","dependencies":{"left":"1.0.0","sub":"portal:./sub"}}'
  lane install
  expect "a source that is no registry" 100 "portal:./sub"
  commit_all
  lane install
  expect "from a committed manifest" "${LEFT}" "portal:./sub"
  manifest '{"name":"app","dependencies":{"left":"1.0.0"}}'
  commit_all
  printf '{"install":{"project_lane":false}}\n' > "${CONFIG}"
  lane install
  expect "the operator's switch turns the lane off" "${LEFT}" "yarn install [lane: one-shot, the operator turned the project lane off"
  printf '{}\n' > "${CONFIG}"
  printf '# yarn lockfile v1\n\n\nleft@1.0.0:\n  version "1.0.0"\n' > "${PROJ}/yarn.lock"
  commit_all
  lane install
  expect "a lockfile of Yarn Classic" "${LEFT}" "Yarn Classic"
  printf 'console.log("1.22.19")\n' > "${CASE}/bin/yarn.js"
  rm "${PROJ}/.yarnrc.yml"
  lane install
  expect "Yarn Classic keeps the gate" "${LEFT}"
  same "without a word of the lane" "$(grep -c 'project lane' <<<"${OUT}")" 0
  printf 'a: [\n' > "${USER_HOME}/.yarnrc.yml"
  lane add left@1.0.0
  expect "even where a file it does not read is damaged" "${LEFT}"
}

# A project of Yarn 3 on a machine whose Yarn is 4, which moves its lockfile and its settings.
case_moved() {
  [[ -n "${OLDER}" ]] || return 0
  setup moved
  packages '{"fixme":{"1.0.0":{},"1.0.1":{}},"stays":{"2.0.0":{}},"native":{"1.0.0":{"manifest":{"optionalDependencies":{"for-mac":"1.0.0"}}}},"for-mac":{"1.0.0":{"manifest":{"os":["darwin"]}}}}'
  audit '.advisories = {"fixme@1.0.0":'"${CRITICAL}"',"stays@2.0.0":'"${CRITICAL}"'}'
  manifest '{"name":"app","dependencies":{"fixme":"1.0.0","stays":"2.0.0","native":"1.0.0"}}'
  printf '# the reason\nnodeLinker: node-modules\n' > "${PROJ}/.yarnrc.yml"
  cp "${OLDER}" "${CASE}/bin/yarn.js"
  lockfile
  cp "${YARN}" "${CASE}/bin/yarn.js"
  holds "the lockfile is of the older format" grep -q '^  version: 6$' "${PROJ}/yarn.lock"
  local before; before="$(state)"
  lane install --immutable
  expect "an immutable install does not move it" 1 "YN0028"
  same "the project is as it was" "$(state)" "${before}"
  audit '.blocklist = ["stays"]'
  lane install
  expect "malice blocks the move" 104 "stays"
  same "and leaves the project as it was" "$(state)" "${before}"
  audit '.blocklist = []'
  MORE_ENV=(CLAUDECODE=1)
  lane install
  expect "an install moves it, unattended" 0 "from format 6 to format" ".yarnrc.yml gets the settings" "0 packages added, 0 changed" "2 already present (highest: critical)"
  holds "the settings file keeps what it had" grep -q '^# the reason$' "${PROJ}/.yarnrc.yml"
  holds "and gets what Yarn adds" grep -q '^compressionLevel: mixed$' "${PROJ}/.yarnrc.yml"
  fails "no checksum of the older cache is left" grep -q 'checksum: 8/' "${PROJ}/yarn.lock"
  same "the tree is installed" "$(version_of node_modules/stays)" 2.0.0
  local moved; moved="$(cat "${PROJ}/yarn.lock" "${PROJ}/.yarnrc.yml")"
  OUT="$(plain install)"; RC=$?
  expect "Yarn has nothing to change" 0
  same "in either file" "$(cat "${PROJ}/yarn.lock" "${PROJ}/.yarnrc.yml")" "${moved}"
  lane install
  expect "the next install" 0 "0 packages added, 0 changed"
  same "says nothing more of formats" "$(grep -c 'from format' <<<"${OUT}")" 0
  git -C "${PROJ}" checkout -q -- .
  lane add fixme@1.0.1
  expect "add moves the lockfile alone, as Yarn does" 0 "from format 6 to format" "1 fixed, 1 already present"
  same "without a setting" "$(git -C "${PROJ}" status --porcelain .yarnrc.yml)" ""
  OUT="$(plain install --immutable)"; RC=$?
  expect "Yarn finds the lockfile as it writes it" 0
  git -C "${PROJ}" checkout -q -- .
  mkdir -p "${PROJ}/.yarn/cache" && printf x > "${PROJ}/.yarn/cache/a.zip"
  git -C "${PROJ}" add -f .yarn/cache && commit_all
  lane install
  expect "a committed cache keeps the gate" "${LEFT}" "a package cache that is committed"
  git -C "${PROJ}" rm -rq .yarn/cache && commit_all
  lane add fixme@1.0.1 && commit_all
  cp "${OLDER}" "${CASE}/bin/yarn.js"
  lane install
  expect "an older Yarn does not take it back without a word" "${LEFT}" "take back to format"
}

# An install of a project that is installed already, and a change of one package of it.
case_unchanged() {
  setup unchanged
  packages '{"built":{"1.0.0":{"manifest":{"scripts":{"install":"node run.js"}}}},"left":{"1.0.0":{"files":{"index.js":"first"}}},"right":{"3.0.0":{}},"other":{"1.0.0":{"manifest":{"scripts":{"install":"node run.js"}}}}}'
  manifest '{"name":"app","dependencies":{"built":"1.0.0","left":"1.0.0"}}'
  lockfile
  lane install
  expect "the first install" 0 "yarn rebuild built"
  printf built > "${PROJ}/node_modules/built/made.txt"
  mkdir -p "${PROJ}/node_modules/.cache/tool" "${PROJ}/node_modules/.tool"
  printf x > "${PROJ}/node_modules/.tool/made"
  : > "${CASE}/front.log"
  local before; before="$(installed)"
  lane install
  expect "the second one keeps the tree" 0 "it was kept" "2 of 2 identities read completely"
  same "to the last file" "$(installed)" "${before}"
  same "asks no registry" "$(cat "${CASE}/front.log")" ""
  same "and says nothing of scripts it reported before" "$(grep -c 'yarn rebuild' <<<"${OUT}")" 0
  lane install --immutable
  expect "so does an immutable one" 0 "it was kept"
  # Yarn writes a manifest with this indentation.
  manifest "$(jq . <<<'{"name":"app","scripts":{"start":"true"},"dependencies":{"built":"1.0.0","left":"1.0.0"}}')"
  lane install
  expect "and one after a change that asks for no package" 0 "it was kept"
  audit '.blocklist = ["left"]'
  lane install
  expect "what is installed is judged each time" 104 "left"
  audit '.blocklist = []'
  lane add right@3.0.0 other@1.0.0
  expect "another package is added" 0 "yarn rebuild other"
  same "to the tree that was there" "$(cat "${PROJ}/node_modules/built/made.txt" "${PROJ}/node_modules/.tool/made")" builtx
  same "with only the scripts that are new" "$(grep -c 'yarn rebuild[^;]* built' <<<"${OUT}")" 0
  rm "${PROJ}/node_modules/built/made.txt" && rm -r "${PROJ}/node_modules/.tool"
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
  mkdir "${PROJ}/node_modules/foreign"
  lane install
  expect "a folder nobody asked for" 0
  same "goes away" "$(installed)" "${before}"
  cp "${PROJ}/yarn.lock" "${CASE}/kept.lock"
  packages '{"built":{"1.0.0":{"manifest":{"scripts":{"install":"node run.js"}}}},"left":{"1.0.0":{"files":{"index.js":"second"}}},"right":{"3.0.0":{}},"other":{"1.0.0":{"manifest":{"scripts":{"install":"node run.js"}}}}}'
  rm -r "${USER_HOME}/.yarn" "${PROJ}/yarn.lock" && plain install --mode=update-lockfile >/dev/null
  fails "the lockfile names another artifact of a version" cmp -s "${PROJ}/yarn.lock" "${CASE}/kept.lock"
  lane install
  expect "which is judged as a change" 0 "1 changed"
  same "and takes the place of the first" "$(cat "${PROJ}/node_modules/left/index.js")" second
}

# A second checkout, whose tree safe install --reuse copied.
case_reuse() {
  setup reuse && repair_project
  START=("${LAYOUT}/safe" gate yarn --)
  printf '{"install":{"cooldown_days":3,"reuse":{"enabled":true}}}\n' > "${CONFIG}"
  lane install
  expect "the first checkout" 0
  local first="${PROJ}"
  git -C "${first}" worktree add -q "${CASE}/second" -b second 2>/dev/null
  PROJ="${CASE}/second"
  OUT="$(cd "${PROJ}" && caller "${LAYOUT}/safe" install --reuse 2>&1 </dev/null)"; RC=$?
  expect "its tree is copied" 0 "reused-existing-node-modules"
  : > "${CASE}/front.log"
  lane install
  expect "and kept by an install" 0 "it was kept"
  same "that asks no registry" "$(cat "${CASE}/front.log")" ""
  lane add right@3.0.0
  expect "a change in the second checkout" 0
  fails "leaves the first alone" test -e "${first}/node_modules/right"
  git -C "${first}" worktree add -q "${CASE}/third" -b third 2>/dev/null
  printf x > "${first}/node_modules/.yarn-state.yml"
  PROJ="${CASE}/third"
  (cd "${PROJ}" && caller "${LAYOUT}/safe" install --reuse >/dev/null 2>&1 </dev/null)
  lane install
  expect "a copy of a tree the lane does not know" 0
  fails "is not taken for it" grep -q 'was kept' <<<"${OUT}"
}

# Each question of the lane, at an operator's terminal: refused first, then answered. Each has a package of its own, for an answer about an
# artifact stands for the next command.
case_terminal() {
  setup terminal && repair_project
  packages "$(jq -c '. + ([range(1; 9)] | map({"q\(.)": {"1.0.0": {}}}) | add) + {"fresh":{"1.0.0":{"published":"'"${NOW}"'"}}}' "${CASE}/packages.json")"
  local before; before="$(state)"
  # asks <what> <status> <answer> <words of the question> <yarn words ...>
  asks() {
    local what="$1" status="$2" answer="$3" words="$4"
    shift 4
    at_terminal $'no\n' "$@"
    expect "${what}: refused" "${status}" "${words}"
    same "${what}: the project is as it was" "$(state)" "${before}"
    at_terminal "${answer}" "$@"
    expect "${what}: accepted" "${OK:-0}" "${words}"
    git -C "${PROJ}" checkout -q -- . && rm -rf "${PROJ}/node_modules"
  }
  audit '.advisories["q1@1.0.0"] = '"${HIGH}"
  asks "a high advisory" 100 $'y\n' "the command introduces high-severity advisories" add q1@1.0.0
  lane add q1@1.0.0
  expect "the same artifact is not asked about again, and an agent gets it" 0 "1 introduced at high or above"
  git -C "${PROJ}" checkout -q -- . && rm -rf "${PROJ}/node_modules"
  audit '.advisories["q1@1.0.0"] = '"${MALWARE}"
  lane add q1@1.0.0
  expect "until it is malware" 104 "MAL-1"
  same "until it is malware: the project is as it was" "$(state)" "${before}"
  audit '.advisories["q2@1.0.0"] = '"${CRITICAL}"
  asks "a critical one" 104 $'q2@1.0.0\n' "type q2@1.0.0" add q2@1.0.0
  audit '.advisories["q3@1.0.0"] = '"${MALWARE}"
  asks "malware" 104 $'q3@1.0.0\n' "MAL-1" add q3@1.0.0
  audit '.gaps = ["q4@1.0.0"]'
  asks "missing evidence" 102 $'y\n' "proceed with missing evidence?" add q4@1.0.0
  asks "a version inside the cooldown" 100 $'y\n' "a version inside the cooldown" add fresh@1.0.0
  audit '.scores = {"q5":["pending",14,"pending"],"q6":["rate_limited",12,"rate limited",["socket_rate_limited"]],"q7":["unavailable",11,"unreachable"],"q8":["adverse",10,"WARN (score=20)",["socket_low_score"]]}'
  lane add q5@1.0.0 q6@1.0.0 q7@1.0.0 q8@1.0.0
  expect "what Socket says or leaves out is no question" 0 "1 of the 4 package(s)" "which holds nothing back" "for information: q8@1.0.0: WARN (score=20)"
  git -C "${PROJ}" checkout -q -- . && rm -rf "${PROJ}/node_modules"
  jq -c '.dependencies.sub = "portal:./sub"' "${PROJ}/package.json" > "${CASE}/x" && mv "${CASE}/x" "${PROJ}/package.json"
  mkdir -p "${PROJ}/sub" && printf '{"name":"sub","version":"1.0.0"}\n' > "${PROJ}/sub/package.json"
  before="$(state)"
  OK="${LEFT}" asks "a project the lane cannot judge" 100 $'y\n' "run this command on the one-shot route?" install
}

# The gate, with the lane in front of the ordinary gate for yarn.
case_gate() {
  setup gate && repair_project
  START=("${LAYOUT}/safe" gate yarn --)
  lane add fixme@1.0.1 left@1.0.0
  expect "the gate judges an update by what it introduces" 0 "safe: project lane: advisories: 1 fixed, 1 already present (highest: critical), 0 introduced"
  same "and installs it" "$(version_of node_modules/fixme)" 1.0.1
  MORE_ENV=(CLAUDECODE=1)
  lane
  expect "yarn alone" 0 "safe: project lane: yarn install"
  audit '.advisories["right@3.0.0"] = '"${HIGH}"
  lane add right@3.0.0
  expect "an introduced high is refused" 100 "right" "GHSA-high" "[lane: project]"
  MORE_ENV=()
  lane --version
  expect "what installs nothing goes to Yarn" 0 "${VERSION}"
}

case_after() {
  setup after
  packages '{"tool":{"1.0.0":{"manifest":{"bin":"bin.js"},"files":{"bin.js":"#!/usr/bin/env node\nconsole.log(\"tool ran\")\n"}}},"left":{"1.0.0":{}}}'
  manifest '{"name":"app","scripts":{"prod":"yarn install --immutable && yarn tool"},"dependencies":{"left":"1.0.0"}}'
  lockfile
  plain install >/dev/null
  lane add tool@1.0.0
  expect "a lane install over a tree of Yarn's own" 0
  OUT="$(plain tool)"; RC=$?
  expect "a new command runs, with Yarn's old record of the project" 0 "tool ran"
  commit_all
  OUT="$(plain prod)"; RC=$?
  expect "a script of the project that calls Yarn again" 0 "tool ran"
  lane prod
  expect "the lane leaves a script to the gate" "${LEFT}"
}

ONLY=("$@")
CASES=()
for name in $(declare -F | sed -n 's/^declare -f case_//p'); do
  if [[ ${#ONLY[@]} -eq 0 || " ${ONLY[*]} " == *" ${name} "* ]]; then CASES+=("${name}"); fi
done

# one <yarn.js> <version> <case>: a case in its own process, with its own servers and scratch directory.
one() {
  YARN="$1" VERSION="$2" LABEL="[$2] $3: " WORK="${WORK}/$2" SERVERS=() PASS=0 FAIL=0 OLDER=""
  [[ "$2" != 4.* || "${YARNS[0]}" == "$1" ]] || OLDER="${YARNS[0]}"
  mkdir -p "${WORK}"
  "case_$3"
  (( ${#SERVERS[@]} == 0 )) || kill "${SERVERS[@]}" 2>/dev/null
  [[ -n "${KEEP_WORK:-}" ]] || rm -rf -- "${WORK:?}/$3"
  printf 'done %d %d\n' "${PASS}" "${FAIL}"
}
mkdir -p "${WORK}/out"
RUNS=()
for release in "${YARNS[@]}"; do
  version="$(version_at "${release}")"
  printf 'Yarn %s: %s\n' "${version}" "${release}"
  for name in "${CASES[@]}"; do
    [[ "${FULL}" == *" ${release} "* || "${SHORT}" == *" ${name} "* ]] || continue
    while (( $(jobs -rp | wc -l) >= ${SAFE_TEST_CASE_JOBS:-4} )); do wait -n; done
    RUNS+=("${WORK}/out/${version}.${name}")
    (trap - EXIT; one "${release}" "${version}" "${name}") > "${WORK}/out/${version}.${name}" 2>&1 &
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
