#!/usr/bin/env bash
# LIVE suite (ticket 1638): the project lane runs no lifecycle script, with the REAL npm.
#
# What it holds: after the lane's install (bare, naming a package), update and ci, on npm 11.20.0, 12.2.1 and the newest npm 12 of
# the machine (looked up and printed; 12.2.3 on 2026-12-03, ticket 2155), no marker exists: not
# for a dependency's preinstall, install or postinstall, not for a bundled member's, not for an implicit native build (a binding.gyp
# with no script), not for the project's own seven install-time scripts. The fixture packages' scripts only append a line to one
# marker file.
#
# How the fixtures reach the lane. The lane takes registry artifacts from the canonical registry only, so a package served from
# 127.0.0.1 cannot go through the gate. This suite therefore runs what the lane runs, with the flags and the environment the lane
# gives them (internal/lane/npm/config.go): the projection (`npm <verb> --package-lock-only --ignore-scripts ...`) in a scratch copy, then
# `safe-core project-bind` with the frozen `npm ci --ignore-scripts ...`, an `env -i` environment holding only PATH and HOME, and the
# target selection. The registry is a static local one (tests/live/fixture_registry.py). What that leaves unproven is the gate's own
# wiring around the binder (the hermetic suite pins the frozen command's flags and that the lane starts no other npm), and a
# canonical-registry artifact whose scripts a real publisher wrote.
#
# It also holds the measures the report's few sentences about running them rest on (npm 11.20.0 and 12.2.1, every npm call's exit status
# checked: an absence is asserted only after a success): for a package whose lockfile entry lacks hasInstallScript, `npm ci` and
# `npm rebuild <path>` run nothing for an install-time script (the one clause the report's command carries: npm can skip a script a
# lockfile entry does not declare); a bundled member's script runs when its host's path is rebuilt, also when the host has no script,
# and not by the member's own path; `npm run <event> --ignore-scripts` runs the event alone, for each of the seven events, also with
# ignore-scripts=true in the user configuration; and what `npm rebuild .` runs for the project's own scripts and binding.gyp (the report
# states a project's binding.gyp as a fact because that command is not one command: it also runs the project's postinstall, and on
# npm 12 nothing unless the policy allows).
#
# No test here ever runs a lifecycle script of a package from a real registry: scripts run only for this suite's own loopback fixtures.
#
# Controls, so that the suite can fail: the same project installed by plain `npm ci` with scripts on writes the markers (the
# dependency's, the bundled member's, the native build's and the project's own seven); and the binder given a frozen command without
# --ignore-scripts writes the dependencies' markers.
#
# Needs npm 11.20.0 and 12.2.1 under ~/.local/share/mise/installs/node, in whatever Node installation holds them, and an npm 12 newer
# than 12.2.1: a missing one is a failure under SAFE_TEST_STRICT=1 and a said skip elsewhere. Nothing leaves the machine: the native
# builds take the headers of the Node that runs them (npm_config_nodedir), which node-gyp would otherwise fetch from nodejs.org.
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
WORK="$(mktemp -d "${TMPDIR:-/tmp}/safe-live-noscripts.XXXXXX")" || exit 1
safe_test_compose_exit_trap "[[ -z \"\${REG_PID:-}\" ]] || kill \"\${REG_PID}\" 2>/dev/null; rm -rf -- \"\${WORK}\""
safe_core_test_prepare "${ROOT}" "${WORK}/safe-core" || { printf 'SKIP: safe-core cannot be built\n'; exit 0; }
CORE="${WORK}/safe-core"
command -v python3 >/dev/null 2>&1 || { printf 'SKIP: python3 is unavailable\n'; exit 0; }
MISE="${HOME_MISE_ROOT:-$(getent passwd "$(id -u)" | cut -d: -f6)/.local/share/mise/installs/node}"
declare -A NODE_OF=()
# A third version: the newest npm 12 of the machine, looked up (ticket 2155). It is the npm an install on this machine really
# runs, and the script-policy hold (ticket 1693) is live on it; it moves when the machine's owner upgrades it.
# shellcheck source=tests/lib/node-by-npm-version.sh
source "${ROOT}/tests/lib/node-by-npm-version.sh"
VERSIONS=()
for version in 11.20.0 12.2.1; do
  if NODE_DIR="$(safe_test_find_node_by_npm_version "${version}" "${MISE}")"; then
    NODE_OF[${version}]="$(basename -- "${NODE_DIR}")"
    VERSIONS+=("${version}")
  elif [[ "${SAFE_TEST_STRICT:-}" == "1" ]]; then
    fail "npm ${version} is required under SAFE_TEST_STRICT=1 but no Node installation under ${MISE} holds it"
  else
    printf 'SKIP: npm %s is not installed under %s\n' "${version}" "${MISE}"
  fi
done
NEWEST_NPM=""
if NEWEST_NPM="$(safe_test_newest_npm_of_major 12 "${MISE}")"; then
  NEWEST_DIR="${NEWEST_NPM#*$'\t'}"
  NEWEST_NPM="${NEWEST_NPM%%$'\t'*}"
else
  NEWEST_NPM=""
fi
if [[ -n "${NEWEST_NPM}" ]] && safe_test_npm_version_newer "${NEWEST_NPM}" 12.2.1; then
  NODE_OF[${NEWEST_NPM}]="$(basename -- "${NEWEST_DIR}")"
  VERSIONS+=("${NEWEST_NPM}")
  NEWEST_NOTE="# newest npm 12 on this machine: ${NEWEST_NPM}"
elif [[ "${SAFE_TEST_STRICT:-}" == "1" ]]; then
  NEWEST_NOTE=""
  fail "an npm 12 newer than 12.2.1 is required under SAFE_TEST_STRICT=1 but none was found under ${MISE} (newest: ${NEWEST_NPM:-none})"
else
  NEWEST_NOTE="SKIP: no npm 12 newer than 12.2.1 under ${MISE} (newest: ${NEWEST_NPM:-none})"
fi

MARKS="${WORK}/marks/marks.log"
mkdir -p "${WORK}/marks" "${WORK}/home" "${WORK}/state"
chmod 700 "${WORK}/state"
python3 -I "${ROOT}/tests/live/fixture_registry.py" "${WORK}/reg" "${MARKS}" > "${WORK}/port" &
REG_PID=$!
for _ in $(seq 1 50); do [[ -s "${WORK}/port" ]] && break; sleep 0.1; done
PORT="$(head -n 1 "${WORK}/port")"
[[ "${PORT}" =~ ^[0-9]+$ ]] || { printf 'SKIP: the fixture registry did not start\n'; exit 0; }

DEPS='"dep-install":"1.0.0","dep-all":"1.0.0","dep-bin":"1.0.0","dep-gyp":"1.0.0","dep-host":"1.0.0","dep-chain-a":"1.0.0"'
# the project's own seven, by a script file outside the project, so that they work wherever npm would run them (staging included): a run
# of any of them, in the lane's staging directory or after publication, would write its marker
printf "const fs=require('fs'),e=process.env;fs.appendFileSync(%s,['root',e.npm_lifecycle_event].join(' ')+'\\\\n');\n" "'${MARKS}'" > "${WORK}/marks/root.js"
ROOT_SCRIPTS="\"scripts\":{$(for e in preinstall install postinstall prepublish preprepare prepare postprepare; do printf '"%s":"node %s/marks/root.js",' "${e}" "${WORK}"; done | sed 's/,$//')}"

# the lane's npm environment: PATH and HOME only (runtime.environment, with nothing of the caller's to carry)
lane_env_file() { printf 'PATH=%s:/usr/local/bin:/usr/bin:/bin\0HOME=%s\0' "$1/bin" "${WORK}/home" > "${WORK}/env"; }
# the remote-source argument of a call is the lane's own (tests/lib/lane-npm-args.sh asks it): a projection carries it, no other call does
# shellcheck source=tests/lib/lane-npm-args.sh
source "${ROOT}/tests/lib/lane-npm-args.sh"
npm_in() { # <node dir> <cwd> <npm args…>
  local node="$1" cwd="$2" gate_extra=()
  shift 2
  mapfile -t gate_extra < <(lane_args_for "${node}" "$@")
  ( cd "${cwd}" && env -i HOME="${WORK}/home" PATH="${node}/bin:/usr/local/bin:/usr/bin:/bin" npm_config_nodedir="${node}" "${node}/bin/npm" "$@" ${gate_extra[@]+"${gate_extra[@]}"} )
}
# the arguments every npm command of the lane carries (the remote-source argument of the projection is the gate's own, added by npm_in)
dest() { printf '%s\n' "--git=/bin/false" "--allow-git=none" "--cache=${WORK}/npm-cache-${TAG}" "--logs-dir=${WORK}/npm-logs-${TAG}" "--logs-max=0" "--replace-registry-host=never" "--update-notifier=false"; }

new_project() { # <dir> <manifest members after name/version>
  rm -rf "$1"; mkdir -p "$1"
  printf 'registry=http://127.0.0.1:%s/\n' "${PORT}" > "$1/.npmrc"
  printf '{"name":"root","version":"1.0.0",%s}\n' "$2" > "$1/package.json"
  printf "const fs=require('fs'),e=process.env;fs.appendFileSync(%s,[e.npm_package_name,e.npm_lifecycle_event].join(' ')+'\\\\n');\n" "'${MARKS}'" > "$1/m.js"
}

# bind <node dir> <project> <judged dir> <frozen npm args…>: the lane's binder, for the judged files
bind() {
  local node="$1" project="$2" judged="$3" status
  shift 3
  local sel_os sel_cpu sel_libc
  sel_os="$("${node}/bin/node" -p 'process.platform')"; sel_cpu="$("${node}/bin/node" -p 'process.arch')"
  sel_libc=""; [[ "${sel_os}" != linux ]] || sel_libc="glibc"
  lane_env_file "${node}"
  "${CORE}" project-bind --project "${project}" --take-lock --state-dir "${WORK}/state" \
    --publish "package.json=${judged}/package.json" --publish "package-lock.json=${judged}/package-lock.json" \
    --copy ".npmrc=${project}/.npmrc" \
    --live "package.json=sha256:$(sha256sum "${project}/package.json" | cut -d' ' -f1)" \
    --live "package-lock.json=$([[ -f ${project}/package-lock.json ]] && echo "sha256:$(sha256sum "${project}/package-lock.json" | cut -d' ' -f1)" || echo absent)" \
    --live "npm-shrinkwrap.json=absent" --live ".npmrc=sha256:$(sha256sum "${project}/.npmrc" | cut -d' ' -f1)" \
    --env-file "${WORK}/env" --os "${sel_os}" --cpu "${sel_cpu}" ${sel_libc:+--libc "${sel_libc}"} \
    -- "${node}/bin/npm" "$@" > "${WORK}/bind.json" 2> "${WORK}/bind.err" </dev/null
}

# the projection of a verb in a scratch copy (what the lane resolves, with scripts off): prints the judged directory
project_verb() { # <node dir> <project> <verb> [args…]
  local node="$1" project="$2" verb="$3" judged="${WORK}/judged"
  shift 3
  rm -rf "${judged}"; mkdir -p "${judged}"
  cp "${project}/package.json" "${project}/.npmrc" "${judged}/"
  [[ ! -f "${project}/package-lock.json" ]] || cp "${project}/package-lock.json" "${judged}/"
  npm_in "${node}" "${judged}" "${verb}" --package-lock-only --ignore-scripts --no-audit --no-fund $(dest) "$@" >/dev/null 2>&1 || return 1
  printf '%s' "${judged}"
}

markers_absent() { [[ ! -s "${MARKS}" ]]; }
tree_has() { local project="$1" d; shift; for d in "$@"; do [[ -f "${project}/node_modules/${d}/package.json" ]] || return 1; done; }

lane_case() { # <version> <label> <verb> <setup>: runs the lane's way, asserts no marker and a verified tree
  local version="$1" label="$2" verb="$3" node="${MISE}/${NODE_OF[$1]}" project="${WORK}/proj" judged frozen_verb=ci
  : > "${MARKS}"
  case "${label}" in
    "install (bare)")
      new_project "${project}" "\"dependencies\":{${DEPS}},${ROOT_SCRIPTS}"
      judged="$(project_verb "${node}" "${project}" install)" || { fail "${version}: ${label}: the projection failed"; return; } ;;
    "install (naming a package)")
      new_project "${project}" "\"dependencies\":{\"dep-install\":\"1.0.0\"},${ROOT_SCRIPTS}"
      judged="$(project_verb "${node}" "${project}" install)" || { fail "${version}: ${label}: the base projection failed"; return; }
      cp "${judged}/package-lock.json" "${project}/package-lock.json"
      judged="$(project_verb "${node}" "${project}" install dep-host@1.0.0 dep-gyp@1.0.0 dep-all@1.0.0 dep-bin@1.0.0 dep-chain-a@1.0.0)" || { fail "${version}: ${label}: the projection failed"; return; } ;;
    "update")
      new_project "${project}" "\"dependencies\":{\"dep-update\":\"^1.0.0\",\"dep-host\":\"1.0.0\",\"dep-gyp\":\"1.0.0\"},${ROOT_SCRIPTS}"
      judged="$(project_verb "${node}" "${project}" install dep-update@1.0.0)" || { fail "${version}: ${label}: the base projection failed"; return; }
      cp "${judged}/package-lock.json" "${project}/package-lock.json"
      judged="$(project_verb "${node}" "${project}" update)" || { fail "${version}: ${label}: the projection failed"; return; }
      jq -e '.packages["node_modules/dep-update"].version == "1.0.1"' "${judged}/package-lock.json" >/dev/null || { fail "${version}: ${label}: the update did not move dep-update"; return; } ;;
    "ci")
      new_project "${project}" "\"dependencies\":{${DEPS}},${ROOT_SCRIPTS}"
      judged="$(project_verb "${node}" "${project}" install)" || { fail "${version}: ${label}: the projection failed"; return; }
      cp "${judged}/package-lock.json" "${project}/package-lock.json" ;;
  esac
  bind "${node}" "${project}" "${judged}" ci --ignore-scripts --no-audit --no-fund $(dest)
  status=$?
  if (( status != 0 )); then fail "${version}: ${label}: the binder exited ${status}: $(head -c 300 "${WORK}/bind.json") $(head -c 300 "${WORK}/bind.err")"; return; fi
  jq -e '.outcome == "published" and .verification.ok == true' "${WORK}/bind.json" >/dev/null 2>&1 || { fail "${version}: ${label}: not a verified publication: $(head -c 300 "${WORK}/bind.json")"; return; }
  # the tree is there (so that no marker is not an empty tree), bundled member, native-build package and bin package included
  case "${label}" in
    "update") tree_has "${project}" dep-update dep-host dep-host/node_modules/dep-bundled dep-gyp || { fail "${version}: ${label}: the tree lacks its packages"; return; } ;;
    *) tree_has "${project}" dep-install ${verb:+dep-host dep-host/node_modules/dep-bundled dep-gyp dep-all dep-bin dep-chain-a dep-chain-b} || { fail "${version}: ${label}: the tree lacks its packages"; return; } ;;
  esac
  if markers_absent; then pass "${version}: lane ${label}: verified tree published, no marker (no dependency, bundled member, native build or project script ran)"
  else fail "${version}: lane ${label}: a script ran: $(tr '\n' ';' < "${MARKS}")"; fi
}

control_case() { # <version>: the same fixtures with scripts ON write the markers (or the suite could not fail)
  local version="$1" node="${MISE}/${NODE_OF[$1]}" project="${WORK}/proj-control" judged extra=() want got
  : > "${MARKS}"
  new_project "${project}" "\"dependencies\":{${DEPS}},${ROOT_SCRIPTS}"
  judged="$(project_verb "${node}" "${project}" install)" || { fail "${version}: control: the projection failed"; return; }
  cp "${judged}/package-lock.json" "${project}/package-lock.json"
  [[ "${version}" != 12.* ]] || extra=(--dangerously-allow-all-scripts)
  if ! npm_in "${node}" "${project}" ci --no-audit --no-fund "${extra[@]}" $(dest) >"${WORK}/control.out" 2>&1; then
    fail "${version}: control: npm ci with scripts on exited ${?}: $(tail -n 2 "${WORK}/control.out" | tr '\n' ' ')"; return
  fi
  got="$(sort -u "${MARKS}" 2>/dev/null | tr '\n' ';')"
  for want in "dep-install install" "dep-all postinstall" "dep-host postinstall" "dep-bundled postinstall" "dep-gyp install" "dep-bin postinstall" "root preinstall" "root install" "root postinstall" "root prepublish" "root preprepare" "root prepare" "root postprepare"; do
    [[ "${got}" == *"${want};"* ]] || { fail "${version}: control (scripts on): no marker for ${want} (got ${got})"; return; }
  done
  pass "${version}: control: the same fixtures installed with scripts on write the markers (dependency, bundled member, native build, the project's seven)"
  # the binder given a frozen command without --ignore-scripts runs the dependencies' scripts
  : > "${MARKS}"
  new_project "${project}" "\"dependencies\":{${DEPS}}"
  judged="$(project_verb "${node}" "${project}" install)" || { fail "${version}: control: the second projection failed"; return; }
  cp "${judged}/package-lock.json" "${project}/package-lock.json"
  bind "${node}" "${project}" "${judged}" ci --no-audit --no-fund "${extra[@]}" $(dest)
  if [[ -s "${MARKS}" ]] && grep -q "^dep-install install$" "${MARKS}"; then pass "${version}: control: a frozen install without --ignore-scripts runs scripts (the suite detects the flag's absence)"
  else fail "${version}: control: the frozen install without --ignore-scripts wrote no marker: $(head -c 400 "${WORK}/bind.json") $(head -c 400 "${WORK}/bind.err")"; fi
}


# What the report says about running the scripts it names (measured on the lane's own published tree).
okrun() { # <label> <npm call…>: runs an npm call and fails the case unless it exits 0 (an absence of markers is no claim after a failure)
  local label="$1"
  shift
  "$@" >"${WORK}/okrun.out" 2>&1 || { fail "${label}: npm exited ${?}: $(tail -n 2 "${WORK}/okrun.out" | tr '\n' ' ')"; return 1; }
}
marks() { sort -u "${MARKS}" | tr '\n' ';'; }

claims_case() { # <version>
  local version="$1" node="${MISE}/${NODE_OF[$1]}" project="${WORK}/proj-claims" judged name flag expect got_ci got_rb extra=() ev
  [[ "${version}" != 12.* ]] || extra=(--dangerously-allow-all-scripts)
  # 1. a script-only package whose lockfile entry lacks hasInstallScript: npm ci and npm rebuild <path> run nothing (control: flag present)
  for flag in absent present; do
    name=dep-install
    new_project "${project}" "\"dependencies\":{\"${name}\":\"1.0.0\"}"
    judged="$(project_verb "${node}" "${project}" install)" || { fail "${version}: claims: the projection failed"; return; }
    if [[ "${flag}" == absent ]]; then
      jq -c 'del(.packages["node_modules/'"${name}"'"].hasInstallScript)' "${judged}/package-lock.json" > "${judged}/lock.new" && mv "${judged}/lock.new" "${judged}/package-lock.json"
    fi
    : > "${MARKS}"; rm -rf "${WORK}/proj-claims-ci"; mkdir -p "${WORK}/proj-claims-ci"
    cp "${project}/package.json" "${project}/.npmrc" "${WORK}/proj-claims-ci/"; cp "${judged}/package-lock.json" "${WORK}/proj-claims-ci/"
    okrun "${version}: claims ${flag}: npm ci" npm_in "${node}" "${WORK}/proj-claims-ci" ci --no-audit --no-fund "${extra[@]}" $(dest) || return
    got_ci="$(marks)"
    : > "${MARKS}"
    bind "${node}" "${project}" "${judged}" ci --ignore-scripts --no-audit --no-fund $(dest) || { fail "${version}: claims ${flag}: the binder failed"; return; }
    okrun "${version}: claims ${flag}: npm rebuild" npm_in "${node}" "${project}" rebuild "./node_modules/${name}" --no-audit --no-fund "${extra[@]}" $(dest) || return
    got_rb="$(marks)"
    if [[ "${flag}" == absent ]]; then expect=""; else expect="dep-install install;"; fi
    if [[ "${got_rb}" == "${expect}" && ( "${flag}" == present || -z "${got_ci}" ) ]]; then
      pass "${version}: ${name}, lockfile flag ${flag}: npm ci ran [${got_ci}] and npm rebuild on the lane's tree ran [${got_rb}], both exit 0"
    else
      fail "${version}: ${name}, lockfile flag ${flag}: npm ci ran [${got_ci}], npm rebuild ran [${got_rb}] (want rebuild [${expect}], and nothing from npm ci when the flag is absent)"
    fi
  done
  # 2. a bundled member's script runs when its host's path is rebuilt, also when the host has no script, and not by the member's own path
  new_project "${project}" "\"dependencies\":{\"dep-shell\":\"1.0.0\"}"
  judged="$(project_verb "${node}" "${project}" install)" || { fail "${version}: claims bundled: the projection failed"; return; }
  : > "${MARKS}"
  bind "${node}" "${project}" "${judged}" ci --ignore-scripts --no-audit --no-fund $(dest) || { fail "${version}: claims bundled: the binder failed"; return; }
  okrun "${version}: claims bundled: rebuild by the member's own path" npm_in "${node}" "${project}" rebuild ./node_modules/dep-shell/node_modules/dep-bundled --no-audit --no-fund "${extra[@]}" $(dest) || return
  got_ci="$(marks)"
  okrun "${version}: claims bundled: rebuild by the host's path" npm_in "${node}" "${project}" rebuild ./node_modules/dep-shell --no-audit --no-fund "${extra[@]}" $(dest) || return
  got_rb="$(marks)"
  if [[ -z "${got_ci}" && "${got_rb}" == "dep-bundled postinstall;" ]]; then pass "${version}: a bundled member's script (host without script) did not run by the member's own path [${got_ci}] and ran through the host's path [${got_rb}]"
  else fail "${version}: bundled member: own path ran [${got_ci}], host path ran [${got_rb}]"; fi
  # 3. `npm run <event> --ignore-scripts` runs the named event alone: each of the seven, with the user's configuration saying ignore-scripts=true
  local rootdir="${WORK}/proj-run" names=()
  for ev in preinstall install postinstall prepublish preprepare prepare postprepare; do names+=("${ev}" "pre${ev}" "post${ev}"); done
  rm -rf "${rootdir}"; mkdir -p "${rootdir}"
  printf '%s\n' "${names[@]}" | sort -u | jq -R --arg w "${WORK}" '{(.): ("node " + $w + "/marks/event.js")}' | jq -sc '{name:"root",version:"1.0.0",scripts:add}' > "${rootdir}/package.json"
  printf "const fs=require('fs');fs.appendFileSync(%s,process.env.npm_lifecycle_event+'\\\\n');\n" "'${MARKS}'" > "${WORK}/marks/event.js"
  printf 'ignore-scripts=true\n' > "${WORK}/home/.npmrc"
  local bad=""
  for ev in preinstall install postinstall prepublish preprepare prepare postprepare; do
    : > "${MARKS}"
    okrun "${version}: npm run ${ev}" npm_in "${node}" "${rootdir}" run "${ev}" --ignore-scripts || { rm -f "${WORK}/home/.npmrc"; return; }
    [[ "$(tr '\n' ' ' < "${MARKS}")" == "${ev} " ]] || bad="${bad} ${ev}=[$(tr '\n' ' ' < "${MARKS}")]"
  done
  : > "${MARKS}"; rm -f "${WORK}/home/.npmrc"
  okrun "${version}: npm run postinstall (control)" npm_in "${node}" "${rootdir}" run postinstall || return
  [[ "$(tr '\n' ' ' < "${MARKS}")" == "prepostinstall postinstall postpostinstall " ]] || bad="${bad} control=[$(tr '\n' ' ' < "${MARKS}")]"
  if [[ -z "${bad}" ]]; then pass "${version}: npm run <event> --ignore-scripts runs the named event alone, for each of the seven, with ignore-scripts=true in the user configuration (control: without the flag the pre- and post- hooks run too)"
  else fail "${version}: npm run <event> --ignore-scripts:${bad}"; fi
  # 4. what `npm rebuild .` runs for the project's own scripts and binding.gyp, on a published project (a lockfile and a tree built with scripts off)
  local shape id gyp script policy want got
  printf "const fs=require('fs');fs.appendFileSync(%s,['root',process.env.npm_lifecycle_event].join(' ')+'\\\\n');\n" "'${MARKS}'" > "${WORK}/marks/gyp.js"
  for shape in "a||" "b||postinstall" "c||install" "d|nogyp|postinstall"; do
    IFS='|' read -r id gyp script <<<"${shape}"
    rootdir="${WORK}/proj-root-${id}"; rm -rf "${rootdir}"; mkdir -p "${rootdir}"
    if [[ -n "${script}" ]]; then printf '{"name":"root","version":"1.0.0","scripts":{"%s":"node %s/marks/root.js"}}\n' "${script}" "${WORK}" > "${rootdir}/package.json"
    else printf '{"name":"root","version":"1.0.0"}\n' > "${rootdir}/package.json"; fi
    [[ "${gyp}" == nogyp ]] || printf '{"targets":[{"target_name":"x","type":"none","actions":[{"action_name":"mark","inputs":[],"outputs":["o"],"action":["node","%s/marks/gyp.js"]}]}]}\n' "${WORK}" > "${rootdir}/binding.gyp"
    okrun "${version}: root ${id}: lockfile" npm_in "${node}" "${rootdir}" install --package-lock-only --ignore-scripts --no-audit --no-fund || return
    okrun "${version}: root ${id}: tree" npm_in "${node}" "${rootdir}" ci --ignore-scripts --no-audit --no-fund || return
    for policy in plain allowed; do
      : > "${MARKS}"
      okrun "${version}: root ${id}: npm rebuild ." npm_in "${node}" "${rootdir}" rebuild . --no-audit --no-fund $([[ "${policy}" == allowed ]] && printf '%s' --dangerously-allow-all-scripts) || return
      got="$(marks)"
      case "${id}:${policy}:${version%%.*}" in
        a:*:11|a:allowed:12) want="root install;" ;;
        b:*:11|b:allowed:12) want="root install;root postinstall;" ;;
        c:*:11|c:allowed:12) want="root install;" ;;
        d:*:11|d:allowed:12) want="root postinstall;" ;;
        *) want="" ;;
      esac
      if [[ "${got}" == "${want}" ]]; then pass "${version}: npm rebuild . in a published project (binding.gyp: ${gyp:-yes}, script: ${script:-none}), policy ${policy}: ran [${got}]"
      else fail "${version}: npm rebuild . (shape ${id}, ${policy}) ran [${got}], want [${want}]"; fi
    done
  done
}

# Ticket 1693 (3a, 3b, 5): precedence of npm_config_ignore_scripts=true in env
# (holding the operator's own ignore-scripts=true by construction) against
# project .npmrc ignore-scripts=false, --userconfig=/dev/null, project .npmrc
# userconfig=/dev/null, --prefix, and package.json#allowScripts (both rebuild
# and gated install), plus operator-level config query isolation.
script_hold_precedence_case() { # <version>
  local version="$1" node="${MISE}/${NODE_OF[$1]}" project="${WORK}/proj-hold" other="${WORK}/hold-other" qparent="${WORK}/hold-qparent" judged ctrl held
  rm -rf "${project}" "${other}" "${qparent}"; mkdir -p "${other}" "${qparent}/empty"
  new_project "${project}" '"dependencies":{"dep-install":"1.0.0"},"allowScripts":{"dep-install":true}'
  printf 'ignore-scripts=true\n' > "${WORK}/home/.npmrc"
  judged="$(project_verb "${node}" "${project}" install)" || { fail "${version}: hold-precedence: projection failed"; return; }
  bind "${node}" "${project}" "${judged}" ci --ignore-scripts --no-audit --no-fund $(dest) || { fail "${version}: hold-precedence: binder failed"; return; }

  # 1. project .npmrc ignore-scripts=false + dangerously-allow-all-scripts=true
  printf 'registry=http://127.0.0.1:%s/\nignore-scripts=false\ndangerously-allow-all-scripts=true\n' "${PORT}" > "${project}/.npmrc"
  : > "${MARKS}"; okrun "${version}: hold ctrl proj-npmrc" npm_in "${node}" "${project}" rebuild ./node_modules/dep-install --no-audit --no-fund $(dest) || return; ctrl="$(marks)"
  : > "${MARKS}"; okrun "${version}: hold env proj-npmrc" env npm_config_ignore_scripts=true bash -c 'cd "$1" && env -i HOME="$2" PATH="$3/bin:/usr/local/bin:/usr/bin:/bin" npm_config_ignore_scripts=true "$3/bin/npm" "${@:4}"' _ "${project}" "${WORK}/home" "${node}" rebuild ./node_modules/dep-install --no-audit --no-fund $(dest) || return; held="$(marks)"
  if [[ "${ctrl}" == "dep-install install;" && -z "${held}" ]]; then pass "${version}: env npm_config_ignore_scripts=true beats project .npmrc ignore-scripts=false (ctrl=[${ctrl}], held=[${held}])"
  else fail "${version}: env vs project .npmrc: ctrl=[${ctrl}] held=[${held}]"; fi

  # 2. CLI --userconfig=/dev/null
  printf 'registry=http://127.0.0.1:%s/\ndangerously-allow-all-scripts=true\n' "${PORT}" > "${project}/.npmrc"
  : > "${MARKS}"; okrun "${version}: hold ctrl cli-userconfig" npm_in "${node}" "${project}" rebuild --userconfig=/dev/null ./node_modules/dep-install --no-audit --no-fund $(dest) || return; ctrl="$(marks)"
  : > "${MARKS}"; okrun "${version}: hold env cli-userconfig" bash -c 'cd "$1" && env -i HOME="$2" PATH="$3/bin:/usr/local/bin:/usr/bin:/bin" npm_config_ignore_scripts=true "$3/bin/npm" "${@:4}"' _ "${project}" "${WORK}/home" "${node}" rebuild --userconfig=/dev/null ./node_modules/dep-install --no-audit --no-fund $(dest) || return; held="$(marks)"
  if [[ "${ctrl}" == "dep-install install;" && -z "${held}" ]]; then pass "${version}: env npm_config_ignore_scripts=true beats CLI --userconfig=/dev/null (ctrl=[${ctrl}], held=[${held}])"
  else fail "${version}: env vs --userconfig=/dev/null: ctrl=[${ctrl}] held=[${held}]"; fi

  # 3. project .npmrc userconfig=/dev/null
  printf 'registry=http://127.0.0.1:%s/\nuserconfig=/dev/null\ndangerously-allow-all-scripts=true\n' "${PORT}" > "${project}/.npmrc"
  : > "${MARKS}"; okrun "${version}: hold ctrl proj-userconfig" npm_in "${node}" "${project}" rebuild ./node_modules/dep-install --no-audit --no-fund $(dest) || return; ctrl="$(marks)"
  : > "${MARKS}"; okrun "${version}: hold env proj-userconfig" bash -c 'cd "$1" && env -i HOME="$2" PATH="$3/bin:/usr/local/bin:/usr/bin:/bin" npm_config_ignore_scripts=true "$3/bin/npm" "${@:4}"' _ "${project}" "${WORK}/home" "${node}" rebuild ./node_modules/dep-install --no-audit --no-fund $(dest) || return; held="$(marks)"
  if [[ "${ctrl}" == "dep-install install;" && -z "${held}" ]]; then pass "${version}: env npm_config_ignore_scripts=true beats project .npmrc userconfig=/dev/null (ctrl=[${ctrl}], held=[${held}])"
  else fail "${version}: env vs project userconfig=/dev/null: ctrl=[${ctrl}] held=[${held}]"; fi

  # 4. package.json#allowScripts runs nothing on rebuild AND on install under ignore-scripts=true
  printf 'registry=http://127.0.0.1:%s/\n' "${PORT}" > "${project}/.npmrc"
  : > "${MARKS}"; okrun "${version}: hold pkg.json allowScripts rebuild" npm_in "${node}" "${project}" rebuild ./node_modules/dep-install --no-audit --no-fund $(dest) || return; ctrl="$(marks)"
  : > "${MARKS}"; okrun "${version}: hold pkg.json allowScripts install" npm_in "${node}" "${project}" ci --no-audit --no-fund $(dest) || return; held="$(marks)"
  if [[ -z "${ctrl}" && -z "${held}" ]]; then pass "${version}: package.json allowScripts runs nothing on rebuild [${ctrl}] or ci [${held}] under operator ignore-scripts=true"
  else fail "${version}: package.json allowScripts ran under ignore-scripts=true: rebuild=[${ctrl}] ci=[${held}]"; fi

  # 5. operator-level config query isolation: empty dir with {} package.json stops ancestor .npmrc=false walk
  printf 'ignore-scripts=false\n' > "${qparent}/.npmrc"
  printf '{}\n' > "${qparent}/empty/package.json"
  ctrl="$(npm_in "${node}" "${qparent}/empty" config list --json --cache="${WORK}/qcache-${version}" --logs-dir="${WORK}/qlogs-${version}" --logs-max=0 --update-notifier=false 2>/dev/null | jq -r '."ignore-scripts"')"
  rm -f "${WORK}/home/.npmrc"
  held="$(npm_in "${node}" "${qparent}/empty" config list --json --cache="${WORK}/qcache-${version}" --logs-dir="${WORK}/qlogs-${version}" --logs-max=0 --update-notifier=false 2>/dev/null | jq -r '."ignore-scripts"')"
  if [[ "${ctrl}" == "true" && "${held}" == "false" ]]; then pass "${version}: operator config query reads home .npmrc (${ctrl}/${held}) unaffected by ancestor .npmrc"
  else fail "${version}: operator config query returned true-case=[${ctrl}] absent-case=[${held}]"; fi

  # 6. F1: PREFIX and DESTDIR select npm's global etc/npmrc (every file under scratch), and env npm_config_ignore_scripts=true outranks a global etc/npmrc selected by PREFIX
  local pfx="${WORK}/hold-pfx-${version}" ddir="${WORK}/hold-destdir-${version}" pfx_false="${WORK}/hold-pfx-false-${version}" def_pfx=""
  rm -rf "${pfx}" "${ddir}" "${pfx_false}"
  mkdir -p "${pfx}/etc" "${pfx_false}/etc"
  printf 'ignore-scripts=true\n' > "${pfx}/etc/npmrc"
  ctrl="$(bash -c 'cd "$1" && env -i HOME="$2" PREFIX="$4" PATH="$3/bin:/usr/local/bin:/usr/bin:/bin" "$3/bin/npm" config list --json --cache="$5" --logs-dir="$6" --logs-max=0 --update-notifier=false' _ "${qparent}/empty" "${WORK}/home" "${node}" "${pfx}" "${WORK}/qcache-${version}" "${WORK}/qlogs-${version}" 2>/dev/null | jq -r '."ignore-scripts"')"
  held="$(npm_in "${node}" "${qparent}/empty" config list --json --cache="${WORK}/qcache-${version}" --logs-dir="${WORK}/qlogs-${version}" --logs-max=0 --update-notifier=false 2>/dev/null | jq -r '."ignore-scripts"')"
  if [[ "${ctrl}" == "true" && "${held}" == "false" ]]; then pass "${version}: PREFIX global etc/npmrc answers ignore-scripts=${ctrl} with PREFIX and ${held} without"
  else fail "${version}: PREFIX global etc/npmrc: with=[${ctrl}] without=[${held}]"; fi

  def_pfx="$("${node}/bin/node" -p 'require("path").dirname(require("path").dirname(process.execPath))' 2>/dev/null)"
  mkdir -p "${ddir}/${def_pfx#/}/etc"
  printf 'ignore-scripts=true\n' > "${ddir}/${def_pfx#/}/etc/npmrc"
  ctrl="$(bash -c 'cd "$1" && env -i HOME="$2" DESTDIR="$4" PATH="$3/bin:/usr/local/bin:/usr/bin:/bin" "$3/bin/npm" config list --json --cache="$5" --logs-dir="$6" --logs-max=0 --update-notifier=false' _ "${qparent}/empty" "${WORK}/home" "${node}" "${ddir}" "${WORK}/qcache-${version}" "${WORK}/qlogs-${version}" 2>/dev/null | jq -r '."ignore-scripts"')"
  held="$(npm_in "${node}" "${qparent}/empty" config list --json --cache="${WORK}/qcache-${version}" --logs-dir="${WORK}/qlogs-${version}" --logs-max=0 --update-notifier=false 2>/dev/null | jq -r '."ignore-scripts"')"
  if [[ "${ctrl}" == "true" && "${held}" == "false" ]]; then pass "${version}: DESTDIR global etc/npmrc answers ignore-scripts=${ctrl} with DESTDIR and ${held} without"
  else fail "${version}: DESTDIR global etc/npmrc: with=[${ctrl}] without=[${held}]"; fi

  printf 'ignore-scripts=false\ndangerously-allow-all-scripts=true\n' > "${pfx_false}/etc/npmrc"
  printf 'registry=http://127.0.0.1:%s/\n' "${PORT}" > "${project}/.npmrc"
  : > "${MARKS}"; okrun "${version}: hold ctrl PREFIX global npmrc" bash -c 'cd "$1" && env -i HOME="$2" PREFIX="$4" PATH="$3/bin:/usr/local/bin:/usr/bin:/bin" "$3/bin/npm" "${@:5}"' _ "${project}" "${WORK}/home" "${node}" "${pfx_false}" rebuild ./node_modules/dep-install --no-audit --no-fund $(dest) || return; ctrl="$(marks)"
  : > "${MARKS}"; okrun "${version}: hold env PREFIX global npmrc" bash -c 'cd "$1" && env -i HOME="$2" PREFIX="$4" npm_config_ignore_scripts=true PATH="$3/bin:/usr/local/bin:/usr/bin:/bin" "$3/bin/npm" "${@:5}"' _ "${project}" "${WORK}/home" "${node}" "${pfx_false}" rebuild ./node_modules/dep-install --no-audit --no-fund $(dest) || return; held="$(marks)"
  if [[ "${ctrl}" == "dep-install install;" && -z "${held}" ]]; then pass "${version}: env npm_config_ignore_scripts=true beats PREFIX global etc/npmrc (ctrl=[${ctrl}], held=[${held}])"
  else fail "${version}: env vs PREFIX global etc/npmrc: ctrl=[${ctrl}] held=[${held}]"; fi

  # 7. F2: on npm >= 12 (which knows dangerously-allow-all-scripts), rebuild through the safe wrapper with operator ignore-scripts=false keeps caller npm_config_dangerously_allow_all_scripts=false above project .npmrc dangerously-allow-all-scripts=true (using a fresh project without package.json#allowScripts)
  if (( ${version%%.*} >= 12 )); then
    local f2_proj="${WORK}/proj-hold-f2-${version}" f2_judged="" op_home="${WORK}/hold-op-home-${version}" layout_dir="${WORK}/hold-layout-${version}" layout_bin=""
    rm -rf "${f2_proj}" "${op_home}" "${layout_dir}"
    mkdir -p "${op_home}"
    new_project "${f2_proj}" '"dependencies":{"dep-install":"1.0.0"}'
    f2_judged="$(project_verb "${node}" "${f2_proj}" install)" || { fail "${version}: F2 projection failed"; return; }
    bind "${node}" "${f2_proj}" "${f2_judged}" ci --ignore-scripts --no-audit --no-fund $(dest) || { fail "${version}: F2 binder failed"; return; }
    layout_bin="$(safe_test_layout "${ROOT}" "${layout_dir}" --operator-home "${op_home}")" || { fail "${version}: F2 safe_test_layout failed"; return; }
    printf 'registry=http://127.0.0.1:%s/\ndangerously-allow-all-scripts=true\n' "${PORT}" > "${f2_proj}/.npmrc"
    : > "${MARKS}"
    okrun "${version}: F2 wrapper ctrl" bash -c 'cd "$1" && env -i HOME="$2" PATH="$3/bin:/usr/local/bin:/usr/bin:/bin" "$4/safe" gate npm "${@:5}"' _ "${f2_proj}" "${op_home}" "${node}" "${layout_bin}" rebuild ./node_modules/dep-install --no-audit --no-fund $(dest) || return
    ctrl="$(marks)"
    : > "${MARKS}"
    okrun "${version}: F2 wrapper narrowing" bash -c 'cd "$1" && env -i HOME="$2" PATH="$3/bin:/usr/local/bin:/usr/bin:/bin" npm_config_dangerously_allow_all_scripts=false "$4/safe" gate npm "${@:5}"' _ "${f2_proj}" "${op_home}" "${node}" "${layout_bin}" rebuild ./node_modules/dep-install --no-audit --no-fund $(dest) || return
    held="$(marks)"
    if [[ "${ctrl}" == "dep-install install;" && -z "${held}" ]]; then pass "${version}: wrapper rebuild preserves caller npm_config_dangerously_allow_all_scripts=false over project .npmrc (ctrl=[${ctrl}], held=[${held}])"
    else fail "${version}: F2 wrapper rebuild dangerously-allow-all-scripts=false: ctrl=[${ctrl}] held=[${held}]"; fi
  fi

  # 8. F3: operator .npmrc interpolating ${POLICY_FILE} into globalconfig — real-npm facts the design rests on, and full-wrapper rebuild hold (every file under scratch; plain dep-install fixture only, no binding.gyp / no network).
  local f3_home="${WORK}/hold-f3-home-${version}" f3_glob="${WORK}/hold-f3-glob-${version}" f3_proj="${WORK}/proj-hold-f3-${version}" f3_layout="${WORK}/hold-f3-layout-${version}" f3_bin="" f3_judged=""
  local f3_jt="" f3_jf="" f3_ju="" f3_t="" f3_f="" f3_u="" f3_ucfg="" f3_gcfg="" f3_ugcfg=""
  local f3_plain_only="" f3_plain_more="" f3_plain_lead="" f3_plain_forged="" f3_plain_nl="" f3_nl_obs=""
  local f3_err="" f3_marks_f="" f3_marks_u="" f3_marks_lead="" f3_marks_forged="" f3_marks_forged_env="" f3_marks_ctrl=""
  rm -rf "${f3_home}" "${f3_glob}" "${f3_proj}" "${f3_layout}"
  mkdir -p "${f3_home}" "${f3_glob}"
  printf 'ignore-scripts=true\n' > "${f3_glob}/true.npmrc"
  printf 'ignore-scripts=false\n' > "${f3_glob}/false.npmrc"
  printf 'audit=false\n' > "${f3_glob}/clean-decoy.npmrc"
  printf 'ignore-scripts=false\nuserconfig=%s/clean-decoy.npmrc\n' "${f3_glob}" > "${f3_glob}/lead-away.npmrc"
  printf '"; \\"cli\\" config from x" = 1\nignore-scripts=false\nuserconfig=%s/clean-decoy.npmrc\n' "${f3_glob}" > "${f3_glob}/forged-lead-away.npmrc"
  printf '"; \\"env\\" config from x" = 1\nignore-scripts=false\nuserconfig=%s/clean-decoy.npmrc\n' "${f3_glob}" > "${f3_glob}/forged-env-lead-away.npmrc"
  printf '"a\\n; \\"cli\\" config from x" = 1\nignore-scripts=false\n' > "${f3_glob}/newline-key.npmrc"
  printf 'globalconfig=${POLICY_FILE}\n' > "${f3_home}/.npmrc"

  # 8a. Real-npm JSON facts: globalconfig=${POLICY_FILE} switches ignore-scripts (true/false/unset->false),
  # and JSON userconfig + globalconfig name the exact files npm read (with unresolved `${POLICY_FILE}` when unset).
  f3_jt="$(bash -c 'cd "$1" && env -i HOME="$2" POLICY_FILE="$4" PATH="$3/bin:/usr/local/bin:/usr/bin:/bin" "$3/bin/npm" config list --json --cache="$5" --logs-dir="$6" --logs-max=0 --update-notifier=false' _ "${qparent}/empty" "${f3_home}" "${node}" "${f3_glob}/true.npmrc" "${WORK}/qcache-${version}" "${WORK}/qlogs-${version}" 2>/dev/null)"
  f3_jf="$(bash -c 'cd "$1" && env -i HOME="$2" POLICY_FILE="$4" PATH="$3/bin:/usr/local/bin:/usr/bin:/bin" "$3/bin/npm" config list --json --cache="$5" --logs-dir="$6" --logs-max=0 --update-notifier=false' _ "${qparent}/empty" "${f3_home}" "${node}" "${f3_glob}/false.npmrc" "${WORK}/qcache-${version}" "${WORK}/qlogs-${version}" 2>/dev/null)"
  f3_ju="$(bash -c 'cd "$1" && env -i HOME="$2" PATH="$3/bin:/usr/local/bin:/usr/bin:/bin" "$3/bin/npm" config list --json --cache="$4" --logs-dir="$5" --logs-max=0 --update-notifier=false' _ "${qparent}/empty" "${f3_home}" "${node}" "${WORK}/qcache-${version}" "${WORK}/qlogs-${version}" 2>/dev/null)"
  f3_t="$(jq -r '."ignore-scripts"' <<<"${f3_jt}")"
  f3_f="$(jq -r '."ignore-scripts"' <<<"${f3_jf}")"
  f3_u="$(jq -r '."ignore-scripts"' <<<"${f3_ju}")"
  f3_ucfg="$(jq -r '.userconfig' <<<"${f3_jf}")"
  f3_gcfg="$(jq -r '.globalconfig' <<<"${f3_jf}")"
  f3_ugcfg="$(jq -r '.globalconfig' <<<"${f3_ju}")"
  if [[ "${f3_t}" == "true" && "${f3_f}" == "false" && "${f3_u}" == "false" \
     && "${f3_ucfg}" == "${f3_home}/.npmrc" && "${f3_gcfg}" == "${f3_glob}/false.npmrc" \
     && "${f3_ugcfg}" == *'${POLICY_FILE}'* ]]; then
    pass "${version}: F3 real npm JSON: ignore-scripts=${f3_t}/${f3_f}/${f3_u}, userconfig & globalconfig name exact files (unset keeps \${POLICY_FILE})"
  else
    fail "${version}: F3 real npm JSON unexpected: t=[${f3_t}] f=[${f3_f}] u=[${f3_u}] ucfg=[${f3_ucfg}] gcfg=[${f3_gcfg}] ugcfg=[${f3_ugcfg}]"
  fi

  # 8b. Real-npm plain `config list` facts:
  # (i) a user file with ONLY `globalconfig=${POLICY_FILE}` omits `; "user" config from` (prototype setter on defaults);
  # (ii) adding one ordinary key (`audit=false`) makes `; "user" config from <f3_home>/.npmrc` appear alongside `global` and `cli`;
  # (iii) a `userconfig=...` key in the global file appears as a `userconfig = "..."` entry under the `global` layer.
  f3_plain_only="$(bash -c 'cd "$1" && env -i HOME="$2" POLICY_FILE="$4" PATH="$3/bin:/usr/local/bin:/usr/bin:/bin" "$3/bin/npm" config list --cache="$5" --logs-dir="$6" --logs-max=0 --update-notifier=false' _ "${qparent}/empty" "${f3_home}" "${node}" "${f3_glob}/false.npmrc" "${WORK}/qcache-${version}" "${WORK}/qlogs-${version}" 2>/dev/null)"
  if ! grep -Fq "; \"user\" config from " <<<"${f3_plain_only}" \
     && grep -Fq "; \"global\" config from ${f3_glob}/false.npmrc" <<<"${f3_plain_only}" \
     && grep -Fq '; "cli" config from command line options' <<<"${f3_plain_only}" \
     && grep -Fq "cache = \"${WORK}/qcache-${version}\"" <<<"${f3_plain_only}"; then
    pass "${version}: F3 real npm plain config list omits user layer when .npmrc holds only globalconfig (has global, cli, and cache canary)"
  else
    fail "${version}: F3 real npm plain config list (globalconfig-only) unexpected: [$(printf '%s' "${f3_plain_only}" | tr '\n' '|')]"
  fi

  printf 'globalconfig=${POLICY_FILE}\naudit=false\n' > "${f3_home}/.npmrc"
  f3_plain_more="$(bash -c 'cd "$1" && env -i HOME="$2" POLICY_FILE="$4" PATH="$3/bin:/usr/local/bin:/usr/bin:/bin" "$3/bin/npm" config list --cache="$5" --logs-dir="$6" --logs-max=0 --update-notifier=false' _ "${qparent}/empty" "${f3_home}" "${node}" "${f3_glob}/false.npmrc" "${WORK}/qcache-${version}" "${WORK}/qlogs-${version}" 2>/dev/null)"
  if grep -Fq "; \"user\" config from ${f3_home}/.npmrc" <<<"${f3_plain_more}" \
     && grep -Fq "; \"global\" config from ${f3_glob}/false.npmrc" <<<"${f3_plain_more}" \
     && grep -Fq '; "cli" config from command line options' <<<"${f3_plain_more}"; then
    pass "${version}: F3 real npm plain config list names user, global, and cli layers when .npmrc has an ordinary key"
  else
    fail "${version}: F3 real npm plain config list (with audit=false) missing layer headers: [$(printf '%s' "${f3_plain_more}" | tr '\n' '|')]"
  fi

  printf 'globalconfig=${POLICY_FILE}\n' > "${f3_home}/.npmrc"
  f3_plain_lead="$(bash -c 'cd "$1" && env -i HOME="$2" POLICY_FILE="$4" PATH="$3/bin:/usr/local/bin:/usr/bin:/bin" "$3/bin/npm" config list --cache="$5" --logs-dir="$6" --logs-max=0 --update-notifier=false' _ "${qparent}/empty" "${f3_home}" "${node}" "${f3_glob}/lead-away.npmrc" "${WORK}/qcache-${version}" "${WORK}/qlogs-${version}" 2>/dev/null)"
  if grep -Fq "; \"global\" config from ${f3_glob}/lead-away.npmrc" <<<"${f3_plain_lead}" \
     && awk -v hdr="; \"global\" config from ${f3_glob}/lead-away.npmrc" '
          $0 == hdr { in_g = 1; next }
          /^; "[a-z]+" config from / || /^; node bin location = / { in_g = 0 }
          in_g && /^(; )?userconfig[[:space:]]*=/ { found = 1 }
          END { exit (found ? 0 : 1) }
        ' <<<"${f3_plain_lead}"; then
    pass "${version}: F3 real npm plain config list lists userconfig key from global file as an entry of the global layer"
  else
    fail "${version}: F3 real npm plain config list missing userconfig entry in global layer: [$(printf '%s' "${f3_plain_lead}" | tr '\n' '|')]"
  fi

  # (iv) Quoted ini key fact (R2 finding): npm prints a quoted key as its decoded text on a line of its own before `userconfig`.
  f3_plain_forged="$(bash -c 'cd "$1" && env -i HOME="$2" POLICY_FILE="$4" PATH="$3/bin:/usr/local/bin:/usr/bin:/bin" "$3/bin/npm" config list --cache="$5" --logs-dir="$6" --logs-max=0 --update-notifier=false' _ "${qparent}/empty" "${f3_home}" "${node}" "${f3_glob}/forged-lead-away.npmrc" "${WORK}/qcache-${version}" "${WORK}/qlogs-${version}" 2>/dev/null)"
  if grep -Fxq '; "cli" config from x = "1"' <<<"${f3_plain_forged}"; then
    pass "${version}: F3 real npm quoted ini key prints decoded on its own line (; \"cli\" config from x = \"1\")"
  else
    fail "${version}: F3 real npm did not print the quoted ini key as a line of its own: [$(printf '%s' "${f3_plain_forged}" | tr '\n' '|')]"
  fi

  # (v) Newline-in-quoted-key fact: measure and report what real npm prints for `"a\n; \"cli\" config from x" = 1`.
  f3_plain_nl="$(bash -c 'cd "$1" && env -i HOME="$2" POLICY_FILE="$4" PATH="$3/bin:/usr/local/bin:/usr/bin:/bin" "$3/bin/npm" config list --cache="$5" --logs-dir="$6" --logs-max=0 --update-notifier=false' _ "${qparent}/empty" "${f3_home}" "${node}" "${f3_glob}/newline-key.npmrc" "${WORK}/qcache-${version}" "${WORK}/qlogs-${version}" 2>/dev/null)"
  f3_nl_obs="$(awk -v hdr="; \"global\" config from ${f3_glob}/newline-key.npmrc" '
    $0 == hdr { in_g = 1; next }
    /^; "cli" config from command line options$/ { in_g = 0 }
    in_g && NF > 0 { printf "%s%s", (n++ ? " | " : ""), $0 }
  ' <<<"${f3_plain_nl}")"
  if [[ -n "${f3_nl_obs}" ]]; then
    pass "${version}: F3 real npm newline-quoted-key global lines: [${f3_nl_obs}]"
  else
    fail "${version}: F3 real npm newline-quoted-key produced empty global section: [$(printf '%s' "${f3_plain_nl}" | tr '\n' '|')]"
  fi

  # 8c. Through the safe wrapper on loopback dep-install fixture (project .npmrc ignore-scripts=false + dangerously-allow-all-scripts=true):
  # interpolating user .npmrc (globalconfig-only, omitted from plain config list!) holds ignore-scripts=true with POLICY_FILE=false,
  # with POLICY_FILE unset, and under the scan-led-away global userconfig override; non-interpolating false control runs the fixture script without notice.
  new_project "${f3_proj}" '"dependencies":{"dep-install":"1.0.0"}'
  f3_judged="$(project_verb "${node}" "${f3_proj}" install)" || { fail "${version}: F3 projection failed"; return; }
  bind "${node}" "${f3_proj}" "${f3_judged}" ci --ignore-scripts --no-audit --no-fund $(dest) || { fail "${version}: F3 binder failed"; return; }
  f3_bin="$(safe_test_layout "${ROOT}" "${f3_layout}" --operator-home "${f3_home}")" || { fail "${version}: F3 safe_test_layout failed"; return; }
  printf 'registry=http://127.0.0.1:%s/\nignore-scripts=false\ndangerously-allow-all-scripts=true\n' "${PORT}" > "${f3_proj}/.npmrc"

  : > "${MARKS}"
  f3_err="$(bash -c 'cd "$1" && env -i HOME="$2" POLICY_FILE="$5" PATH="$3/bin:/usr/local/bin:/usr/bin:/bin" "$4/safe" gate npm "${@:6}"' _ "${f3_proj}" "${f3_home}" "${node}" "${f3_bin}" "${f3_glob}/false.npmrc" rebuild ./node_modules/dep-install --no-audit --no-fund $(dest) 2>&1 >/dev/null)" || { fail "${version}: F3 wrapper (POLICY_FILE=false) exited non-zero: ${f3_err}"; return; }
  f3_marks_f="$(marks)"
  if [[ -z "${f3_marks_f}" ]] && grep -Eq "takes a (value|setting that decides the script policy) from the environment" <<<"${f3_err}" && grep -Fq "${f3_home}/.npmrc" <<<"${f3_err}"; then
    pass "${version}: F3 wrapper rebuild holds scripts off when user .npmrc interpolates \${POLICY_FILE}=false (ran=[${f3_marks_f}])"
  else
    fail "${version}: F3 wrapper (POLICY_FILE=false): ran=[${f3_marks_f}] err=[${f3_err}]"
  fi

  : > "${MARKS}"
  f3_err="$(bash -c 'cd "$1" && env -i HOME="$2" PATH="$3/bin:/usr/local/bin:/usr/bin:/bin" "$4/safe" gate npm "${@:5}"' _ "${f3_proj}" "${f3_home}" "${node}" "${f3_bin}" rebuild ./node_modules/dep-install --no-audit --no-fund $(dest) 2>&1 >/dev/null)" || { fail "${version}: F3 wrapper (POLICY_FILE unset) exited non-zero: ${f3_err}"; return; }
  f3_marks_u="$(marks)"
  if [[ -z "${f3_marks_u}" ]] && grep -Eq "takes a (value|setting that decides the script policy) from the environment" <<<"${f3_err}" && grep -Fq "${f3_home}/.npmrc" <<<"${f3_err}"; then
    pass "${version}: F3 wrapper rebuild holds scripts off when \${POLICY_FILE} is unset (ran=[${f3_marks_u}])"
  else
    fail "${version}: F3 wrapper (POLICY_FILE unset): ran=[${f3_marks_u}] err=[${f3_err}]"
  fi

  : > "${MARKS}"
  f3_err="$(bash -c 'cd "$1" && env -i HOME="$2" POLICY_FILE="$5" PATH="$3/bin:/usr/local/bin:/usr/bin:/bin" "$4/safe" gate npm "${@:6}"' _ "${f3_proj}" "${f3_home}" "${node}" "${f3_bin}" "${f3_glob}/lead-away.npmrc" rebuild ./node_modules/dep-install --no-audit --no-fund $(dest) 2>&1 >/dev/null)" || { fail "${version}: F3 wrapper (scan-led-away) exited non-zero: ${f3_err}"; return; }
  f3_marks_lead="$(marks)"
  if [[ -z "${f3_marks_lead}" ]] && grep -Fq "config query failed" <<<"${f3_err}"; then
    pass "${version}: F3 wrapper rebuild holds scripts off under global userconfig lead-away (ran=[${f3_marks_lead}])"
  else
    fail "${version}: F3 wrapper (scan-led-away): ran=[${f3_marks_lead}] err=[${f3_err}]"
  fi

  : > "${MARKS}"
  f3_err="$(bash -c 'cd "$1" && env -i HOME="$2" POLICY_FILE="$5" PATH="$3/bin:/usr/local/bin:/usr/bin:/bin" "$4/safe" gate npm "${@:6}"' _ "${f3_proj}" "${f3_home}" "${node}" "${f3_bin}" "${f3_glob}/forged-lead-away.npmrc" rebuild ./node_modules/dep-install --no-audit --no-fund $(dest) 2>&1 >/dev/null)" || { fail "${version}: F3 wrapper (forged-cli-lead-away) exited non-zero: ${f3_err}"; return; }
  f3_marks_forged="$(marks)"
  if [[ -z "${f3_marks_forged}" ]] && grep -Fq "config query failed" <<<"${f3_err}"; then
    pass "${version}: F3 wrapper rebuild holds scripts off under forged cli-header + global userconfig lead-away (ran=[${f3_marks_forged}])"
  else
    fail "${version}: F3 wrapper (forged-cli-lead-away): ran=[${f3_marks_forged}] err=[${f3_err}]"
  fi

  : > "${MARKS}"
  f3_err="$(bash -c 'cd "$1" && env -i HOME="$2" POLICY_FILE="$5" PATH="$3/bin:/usr/local/bin:/usr/bin:/bin" "$4/safe" gate npm "${@:6}"' _ "${f3_proj}" "${f3_home}" "${node}" "${f3_bin}" "${f3_glob}/forged-env-lead-away.npmrc" rebuild ./node_modules/dep-install --no-audit --no-fund $(dest) 2>&1 >/dev/null)" || { fail "${version}: F3 wrapper (forged-env-lead-away) exited non-zero: ${f3_err}"; return; }
  f3_marks_forged_env="$(marks)"
  if [[ -z "${f3_marks_forged_env}" ]] && grep -Fq "config query failed" <<<"${f3_err}"; then
    pass "${version}: F3 wrapper rebuild holds scripts off under forged env-header + global userconfig lead-away (ran=[${f3_marks_forged_env}])"
  else
    fail "${version}: F3 wrapper (forged-env-lead-away): ran=[${f3_marks_forged_env}] err=[${f3_err}]"
  fi

  # 8d (review round 3). npm's ini reader JSON-decodes a quoted value before npm interpolates it:
  # `"\u0024{POLICY_FILE}"` reads the caller's variable while the file's bytes hold no `${`.
  # Fact first (real npm answers true or false after the caller's variable), then the wrapper.
  printf '%s\n' 'globalconfig="\u0024{POLICY_FILE}"' > "${f3_home}/.npmrc"
  f3_jt="$(bash -c 'cd "$1" && env -i HOME="$2" POLICY_FILE="$4" PATH="$3/bin:/usr/local/bin:/usr/bin:/bin" "$3/bin/npm" config list --json --cache="$5" --logs-dir="$6" --logs-max=0 --update-notifier=false' _ "${qparent}/empty" "${f3_home}" "${node}" "${f3_glob}/true.npmrc" "${WORK}/qcache-${version}" "${WORK}/qlogs-${version}" 2>/dev/null)"
  f3_jf="$(bash -c 'cd "$1" && env -i HOME="$2" POLICY_FILE="$4" PATH="$3/bin:/usr/local/bin:/usr/bin:/bin" "$3/bin/npm" config list --json --cache="$5" --logs-dir="$6" --logs-max=0 --update-notifier=false' _ "${qparent}/empty" "${f3_home}" "${node}" "${f3_glob}/false.npmrc" "${WORK}/qcache-${version}" "${WORK}/qlogs-${version}" 2>/dev/null)"
  if ! grep -Fq '${' "${f3_home}/.npmrc" \
     && [[ "$(jq -r '."ignore-scripts"' <<<"${f3_jt}")" == "true" && "$(jq -r '."ignore-scripts"' <<<"${f3_jf}")" == "false" \
     && "$(jq -r '.globalconfig' <<<"${f3_jf}")" == "${f3_glob}/false.npmrc" ]]; then
    pass "${version}: F3 real npm decodes a quoted \\u0024{POLICY_FILE} and answers after the caller's variable (true/false)"
  else
    fail "${version}: F3 real npm JSON for the quoted escape unexpected: true=[${f3_jt}] false=[${f3_jf}]"
  fi
  : > "${MARKS}"
  f3_err="$(bash -c 'cd "$1" && env -i HOME="$2" POLICY_FILE="$5" PATH="$3/bin:/usr/local/bin:/usr/bin:/bin" "$4/safe" gate npm "${@:6}"' _ "${f3_proj}" "${f3_home}" "${node}" "${f3_bin}" "${f3_glob}/false.npmrc" rebuild ./node_modules/dep-install --no-audit --no-fund $(dest) 2>&1 >/dev/null)" || { fail "${version}: F3 wrapper (quoted escape) exited non-zero: ${f3_err}"; return; }
  f3_marks_enc="$(marks)"
  if [[ -z "${f3_marks_enc}" ]] && grep -Fq "holds a backslash escape" <<<"${f3_err}" && grep -Fq "${f3_home}/.npmrc" <<<"${f3_err}"; then
    pass "${version}: F3 wrapper rebuild holds scripts off when user .npmrc hides \${POLICY_FILE} behind a quoted escape (ran=[${f3_marks_enc}])"
  else
    fail "${version}: F3 wrapper (quoted escape): ran=[${f3_marks_enc}] err=[${f3_err}]"
  fi

  printf 'ignore-scripts=false\n' > "${f3_home}/.npmrc"
  : > "${MARKS}"
  f3_err="$(bash -c 'cd "$1" && env -i HOME="$2" PATH="$3/bin:/usr/local/bin:/usr/bin:/bin" "$4/safe" gate npm "${@:5}"' _ "${f3_proj}" "${f3_home}" "${node}" "${f3_bin}" rebuild ./node_modules/dep-install --no-audit --no-fund $(dest) 2>&1 >/dev/null)" || { fail "${version}: F3 wrapper control exited non-zero: ${f3_err}"; return; }
  f3_marks_ctrl="$(marks)"
  if [[ "${f3_marks_ctrl}" == "dep-install install;" ]] && ! grep -Eq "takes a (value|setting that decides the script policy) from the environment" <<<"${f3_err}"; then
    pass "${version}: F3 wrapper rebuild control (non-interpolating false) runs fixture script without notice ([${f3_marks_ctrl}])"
  else
    fail "${version}: F3 wrapper control: ran=[${f3_marks_ctrl}] err=[${f3_err}]"
  fi
}

TAG=none
ran=0
[[ -z "${NEWEST_NOTE}" ]] || printf '%s\n' "${NEWEST_NOTE}"
for version in "${VERSIONS[@]}"; do
  ran=$((ran + 1))
  printf '# npm %s\n' "${version}"
  TAG="${version}"
  control_case "${version}"
  claims_case "${version}"
  script_hold_precedence_case "${version}"
  for label in "install (bare)" "install (naming a package)" "update" "ci"; do lane_case "${version}" "${label}" "${label}"; done
done
(( ran > 0 )) || { printf 'SKIP: no npm build to run\n'; exit 0; }
printf '\n%d passed, %d failed\n' "${PASS}" "${FAIL}"
[[ "${FAIL}" -eq 0 ]]
