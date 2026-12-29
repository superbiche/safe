#!/usr/bin/env bash
# Hermetic suite: the project lane for uv, with the machine's own uv and Python.
#
# uv runs for real. Its proxy is tests/lib/fake_pypi.py, which stands for PyPI, its file host and a private index: no request leaves the
# machine. The auditor is a stand-in that answers the advisories a case gives it. The lane is the compiled one
# (cmd/safe-core/uv_lane_safetest.go); a command that leaves it ends in a status of the suite's own (LEFT).
#
# Arguments name the cases to run; none runs them all.
set -uo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
CALLER_PATH="${PATH}"
safe_test_setup_isolation || exit 1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PASS=0
FAIL=0
LEFT=253
pass() { printf 'ok - %s\n' "$1"; PASS=$((PASS + 1)); }
fail() { printf 'FAIL - %s\n' "$1" >&2; FAIL=$((FAIL + 1)); }

for bin in jq python3 git openssl; do
  command -v "${bin}" >/dev/null 2>&1 || { printf 'SKIP: missing %s\n' "${bin}"; exit 0; }
done
# A gate of safe's on PATH is a wrapper with the real uv beside it: the lane is given the program itself.
REAL_UV=""
IFS=: read -ra PLACES <<< "${CALLER_PATH}:/usr/local/bin:/usr/bin"
for place in "${PLACES[@]}"; do
  for candidate in "${place}/uv.original" "${place}/uv"; do
    [[ -z "${REAL_UV}" && -x "${candidate}" && "$(head -c 4 "${candidate}" | tr -d '\0')" == $'\x7fELF' ]] && REAL_UV="$(readlink -f "${candidate}")"
  done
done
[[ -n "${REAL_UV}" ]] || { printf 'SKIP: no uv of the machine\n'; exit 0; }

# shellcheck source=tests/lib/safe-core.sh
source "${ROOT}/tests/lib/safe-core.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/safe-lane-uv.XXXXXX")" || exit 1
SERVERS=()
finish() { (( ${#SERVERS[@]} == 0 )) || kill "${SERVERS[@]}" 2>/dev/null; [[ -n "${KEEP_WORK:-}" ]] || rm -rf -- "${WORK}"; }
safe_test_compose_exit_trap finish

if ! safe_core_test_prepare "${ROOT}" "${WORK}/safe-core"; then
  [[ "${SAFE_TEST_STRICT:-}" == "1" ]] && { fail "safe-core build failed under SAFE_TEST_STRICT=1"; exit 1; }
  printf 'SKIP: safe-core unavailable\n'
  exit 0
fi

# uv takes no certificate that signs itself: an authority and a server's.
certificates() {
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=safe-test-ca -keyout "${WORK}/ca.key" -out "${WORK}/ca.pem" &&
  openssl req -newkey rsa:2048 -nodes -subj /CN=safe-test -keyout "${WORK}/key.pem" -out "${WORK}/leaf.csr" &&
  openssl x509 -req -in "${WORK}/leaf.csr" -CA "${WORK}/ca.pem" -CAkey "${WORK}/ca.key" -CAcreateserial -days 2 -out "${WORK}/cert.pem" \
    -extfile <(printf 'basicConstraints=CA:FALSE\nsubjectAltName=DNS:pypi.org,DNS:files.pythonhosted.org,DNS:packages.example\n')
}
certificates >/dev/null 2>&1 || { fail "no certificate"; exit 1; }

# setup <case>: a layout, a registry and an empty project. Sets CASE, LAYOUT, REG, PROJ, USER_HOME, CONFIG, BUILDS.
setup() {
  CASE="${WORK}/$1" REG="${WORK}/$1/registry" PROJ="${WORK}/$1/project" USER_HOME="${WORK}/$1/home" CONFIG="${WORK}/$1/roots/config/run/config.json"
  BUILDS="${CASE}/builds"
  mkdir -p "${REG}" "${PROJ}" "${USER_HOME}" "${CASE}/bin" "${CONFIG%/*}"
  printf '{"install":{"cooldown_days":3}}\n' > "${CONFIG}"
  ln -s "${REAL_UV}" "${CASE}/bin/uv"
  LAYOUT="$(safe_test_layout "${ROOT}" "${CASE}/layout" --operator-home "${USER_HOME}" --roots-under "${CASE}/roots")" || return 1
  safe_test_program "${ROOT}" "${LAYOUT}" safe-uv-lane
  packages '[]'
  printf '{}' > "${CASE}/advisories"
  rm -f -- "${LAYOUT}/safe-audit"
  cat > "${LAYOUT}/safe-audit" <<STUB
#!/usr/bin/bash
known='${CASE}/advisories'
log='${CASE}/audit.log'
STUB
  cat >> "${LAYOUT}/safe-audit" <<'STUB'
words="$*"
while :; do case "${1:-}" in --no-init|--socket-consent) shift ;; --result-out|--artifact-lockfile|--scratch|--socket-budget|--fresh-budget) shift 2 ;; *) break ;; esac; done
printf '%s\n' "$*" >> "${log}"
case "$1" in
  scanner-batch)
    [[ "$2 $3" == "--ecosystem python" ]] || exit 9
    /usr/bin/jq -c --slurpfile known "${known}" '{schema_version: 1, policy: {block_severities: ["critical"]}, blocklist: [],
      identities: [.packages[] | {name, version, coverage: "complete", gap: "", advisories: ($known[0][.name + "@" + .version] // [])}]}' ;;
  repo-audit) printf '{"audit_totals":{"critical":0,"by_ecosystem":{}},"tool_status":{},"ecosystem_audits":{}}' > "${words##* --result-out }" ;;
  package-audit)
    [[ " $* " != *" --gate "* ]] || exit 0
    /usr/bin/jq -c '{schema_version: 1, roots: [.roots[] | {name, version, outcome: "clear", gate_exit: 0, line: "PASS (score=95)", causes: [], cached: false}], cached_blocks: [], cache_gap: ""}' ;;
  lane-acceptances) printf '{"schema_version":1,"acceptances":[]}\n' ;;
  lane-revoke) printf '{"revoked":[]}\n' ;;
esac
STUB
  chmod +x "${LAYOUT}/safe-audit"
  python3 "${ROOT}/tests/lib/fake_pypi.py" "${REG}" "${WORK}/cert.pem" "${WORK}/key.pem" 2>"${REG}/stderr" &
  SERVERS+=("$!")
  local tries
  for (( tries = 0; tries < 200; tries++ )); do [[ -s "${REG}/port" ]] && break; sleep 0.05; done
  PORT="$(cat "${REG}/port")" || return 1
  printf 'releases_base=http://127.0.0.1:%s\n' "${PORT}" >> "${LAYOUT}/safe-test-seams"
  git -C "${PROJ}" init -q
}

commit_all() { git -C "${PROJ}" add -A && git -C "${PROJ}" -c user.name=t -c user.email=t@example.invalid commit -qm "${1:-state}" --allow-empty; }

caller() {
  env -i PATH="${CASE}/bin:/usr/bin:/bin" HOME="${USER_HOME}" LC_ALL=C.UTF-8 TMPDIR="${TMPDIR:-/tmp}" TINYBUILD_LOG="${BUILDS}" \
    HTTPS_PROXY="http://127.0.0.1:${PORT}" SSL_CERT_FILE="${WORK}/ca.pem" "$@"
}
# lane <uv words>: through the lane, in the project or in DIR. Sets RC and OUT.
lane() { OUT="$(cd "${DIR:-${PROJ}}" && caller ${MORE_ENV[@]+"${MORE_ENV[@]}"} "${LAYOUT}/safe-uv-lane" "$@" 2>&1 </dev/null)"; RC=$?; safe_test_scans_done "${CASE}/roots/data"; }
# plain <uv words>: uv itself, to make a state a case starts from.
plain() { (cd "${DIR:-${PROJ}}" && caller UV_CACHE_DIR="${CASE}/plain-cache" TINYBUILD_LOG=/dev/null "${REAL_UV}" --quiet "$@" 2>&1 </dev/null); }
MORE_ENV=()
DIR=""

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
# holds <what> <command ...>: the command succeeds.
holds() { local what="$1"; shift; if "$@"; then pass "${what}"; else fail "${what}: ${OUT}"; fi; }
not() { ! "$@"; }
installed() { compgen -G "${PROJ}/.venv/lib/python*/site-packages/$1-$2.dist-info" >/dev/null; }
absent() { ! compgen -G "${PROJ}/.venv/lib/python*/site-packages/$1-*.dist-info" >/dev/null; }
locked() { python3 -Ic 'import sys,tomllib; sys.exit(not any(p["name"]==sys.argv[2] and p.get("version")==sys.argv[3] for p in tomllib.load(open(sys.argv[1],"rb"))["package"]))' "${PROJ}/uv.lock" "$1" "$2"; }
runs() { [[ "$("${PROJ}/.venv/bin/python" -c "$1" 2>&1)" == "$2" ]]; }
clean_tree() { not compgen -G "${PROJ}/.safe*" >/dev/null; }
said_nothing_of() { [[ "${OUT}" != *"$1"* ]]; }

# packages <jq list>: what the registry has, beside a build backend that is ours under the name of one that safe knows.
# Any code of it that runs leaves a line in ${CASE}/ran, whatever environment it is started with.
packages() {
  local source='($source + "\nwith open(" + ($ran | tojson) + ", \"a\") as _ran:\n    _ran.write(\"ran in \" + os.getcwd() + \"\\n\")\n") as $code | '
  jq -n --rawfile source "${ROOT}/tests/lib/tiny_build_backend.py" --arg ran "${CASE}/ran" \
    "${source}$1"' + [{name: "flit-core", version: "3.9.0", kinds: ["wheel"], files: {"flit_core/buildapi.py": $code}}]' > "${REG}/packages.json"
}
TWO='[
  {name: "Acme.Base", version: "1.0.0", scripts: {acme: "acme_base:main"}, files: {"acme_base/__init__.py": "VERSION = \"1.0.0\"\ndef main(): print(VERSION)\n"}},
  {name: "Acme.Base", version: "1.1.0", scripts: {acme: "acme_base:main"}, files: {"acme_base/__init__.py": "VERSION = \"1.1.0\"\ndef main(): print(VERSION)\n"}},
  {name: "acme-app", version: "2.0.0", requires: ["acme-base>=1.0"]},
  {name: "acme-dev", version: "3.0.0"},
  {name: "acme-extra", version: "4.0.0"}
]'
# manifest <dependencies> [more text]: a project that is no package of its own.
manifest() { printf '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.11"\ndependencies = [%s]\n%b' "$1" "${2:-}" > "${PROJ}/pyproject.toml"; }
OWN='[build-system]\nrequires = ["flit_core>=3"]\nbuild-backend = "flit_core.buildapi"\n'
own_code() { mkdir -p "${PROJ}/src/demo"; printf 'WHO = "mine"\n' > "${PROJ}/src/demo/__init__.py"; }
# base_project <dependencies> [more]: its lock made by uv itself, and committed.
base_project() {
  manifest "$@"
  plain lock || { fail "uv made no lock for the case"; return 1; }
  printf '.venv/\n' > "${PROJ}/.gitignore"
  commit_all
}
project_hash() { (cd "${PROJ}" && find . -path ./.git -prune -o \( -type f -o -type l \) -print0 | sort -z | xargs -0 sha256sum 2>/dev/null | sha256sum); }

case_add_installs_what_was_judged() {
  setup "${FUNCNAME[0]}"; packages "${TWO}"
  manifest ''
  lane add acme-app==2.0.0
  expect "add installs a package and what it needs" 0 "2 packages added" || return
  holds "the environment has both" installed acme_base 1.1.0
  holds "the environment works in its place" runs 'import acme_base; print(acme_base.VERSION)' 1.1.0
  holds "a program of a package works in its place" test "$("${PROJ}/.venv/bin/acme")" == 1.1.0
  holds "no staging directory stays" clean_tree
  holds "the manifest has the requirement" grep -q 'acme-app==2.0.0' "${PROJ}/pyproject.toml"
  holds "uv itself finds nothing to do" plain sync --frozen --check --offline
  holds "the lock has no filter of the lane's" not grep -q exclude-newer "${PROJ}/uv.lock"
}

case_sync_from_the_lock_and_again() {
  setup "${FUNCNAME[0]}"; packages "${TWO}"
  base_project '"acme-app"' '[dependency-groups]\ndev = ["acme-dev"]\n[project.optional-dependencies]\nmore = ["acme-extra"]\n' || return
  cp "${PROJ}/uv.lock" "${CASE}/lock"
  lane sync
  expect "sync puts the committed lock in place" 0 || return
  holds "the lock keeps its bytes" cmp -s "${CASE}/lock" "${PROJ}/uv.lock"
  holds "the development group is there" installed acme_dev 3.0.0
  : > "${REG}/log"
  lane sync --frozen
  expect "sync --frozen asks nothing" 0
  holds "it fetches no file" not grep -q '\.whl' "${REG}/log"
  lane sync --locked --no-dev
  expect "sync --locked --no-dev passes" 0
  holds "the development group left" absent acme_dev
  lane sync --extra more --no-dev
  expect "sync --extra passes" 0
  holds "the extra is there" installed acme_extra 4.0.0
  manifest '"acme-app", "acme-extra"'
  lane sync --locked
  expect "sync --locked refuses a lock that does not fit" 1 "--locked"
}

case_run_costs_nothing_when_nothing_is_missing() {
  setup "${FUNCNAME[0]}"; packages "${TWO}"
  base_project '"acme-app"' || return
  lane run -q acme --word
  expect "run installs first, judged, then leaves the lane" "${LEFT}" "safe: project lane" || return
  holds "the environment is there" installed acme_base 1.1.0
  : > "${REG}/log"; : > "${CASE}/audit.log"
  lane run python -c 'print(1)'
  expect "run on an environment that fits says nothing" "${LEFT}"
  holds "not a word" test -z "${OUT}"
  holds "it asks no registry and no auditor" test ! -s "${REG}/log" -a ! -s "${CASE}/audit.log"
  lane run --with acme-extra python -c 1
  expect "run --with has the same way, and today's gate takes the rest" "${LEFT}"
  manifest '"acme-app", "acme-dev"'
  lane run python -c 1
  expect "run after an edit installs what is new, judged" "${LEFT}" "1 packages added"
  holds "the new package is there" installed acme_dev 3.0.0
  printf '{"acme-extra@4.0.0": [{"id": "MAL-2026-2", "severity": "critical", "malware": true}]}' > "${CASE}/advisories"
  manifest '"acme-app", "acme-extra"'
  lane run python -c 1
  expect "run does not start on a plan with malware" 104 "MAL-2026-2"
  lane run --no-sync python -c 1
  expect "run --no-sync installs nothing and is not the lane's" "${LEFT}"
  printf '# /// script\n# dependencies = ["acme-extra"]\n# ///\n' > "${PROJ}/alone.py"
  lane run alone.py
  expect "a script with its own dependencies is not the lane's" "${LEFT}"
  holds "and nothing was judged for it" said_nothing_of "project lane"
}

case_an_upgrade_repairs_a_critical_advisory() {
  setup "${FUNCNAME[0]}"; packages "${TWO}"
  base_project '"acme-base==1.0.0", "acme-dev"' || return
  manifest '"acme-base", "acme-dev"'
  printf '{"acme-base@1.0.0": [{"id": "CVE-2026-0001", "severity": "critical", "malware": false}],
           "acme-dev@3.0.0": [{"id": "CVE-2026-0002", "severity": "critical", "malware": false}]}' > "${CASE}/advisories"
  lane sync --upgrade-package acme-base
  expect "an upgrade repairs a critical advisory while another stays" 0 "1 fixed" "1 already present (highest: critical)" "CVE-2026-0001" "CVE-2026-0002" || return
  holds "the repaired version is there" installed acme_base 1.1.0
  lane sync
  expect "sync after it passes with the advisory that stays" 0
}

case_an_introduced_advisory_stops_the_command() {
  setup "${FUNCNAME[0]}"; packages "${TWO}"
  base_project '"acme-dev"' || return
  printf '{"acme-base@1.1.0": [{"id": "CVE-2026-0003", "severity": "critical", "malware": false}]}' > "${CASE}/advisories"
  local before; before="$(project_hash)"
  lane add acme-app==2.0.0
  expect "a critical advisory that the command introduces blocks it" 104 "CVE-2026-0003"
  holds "the project is as before" test "${before}" == "$(project_hash)"
  printf '{"acme-dev@3.0.0": [{"id": "MAL-2026-1", "severity": "critical", "malware": true}]}' > "${CASE}/advisories"
  lane sync
  expect "a malware record blocks a lock that was there" 104 "MAL-2026-1"
}

# told: the command that the last refusal says passes.
told() { sed -n 's/^safe: .*run `uv \([^`]*\)`, which passes.*/\1/p' <<< "${OUT}" | tail -n 1; }

case_a_refusal_names_the_command_that_passes() {
  setup "${FUNCNAME[0]}"; packages "${TWO}"
  base_project '"acme-dev"' || return
  printf '{"acme-base@1.1.0": [{"id": "CVE-2026-0003", "severity": "critical", "malware": false}]}' > "${CASE}/advisories"
  lane add acme-app==2.0.0
  expect "a dependency of the package is refused" 104 "CVE-2026-0003" "acme-base" "1.0.0"
  holds "the command moves that one in the lock" test "$(told)" == "add acme-app==2.0.0 --upgrade-package acme-base==1.0.0"
  # shellcheck disable=SC2046
  lane $(told)
  expect "and it passes" 0 "2 packages added"
  holds "with the version it names" installed acme_base 1.0.0
  packages "${TWO} + [{name: \"Acme.Base\", version: \"1.0.5\"}]"
  lane sync --upgrade
  expect "an upgrade to the refused version is refused" 104 "CVE-2026-0003"
  # shellcheck disable=SC2046
  lane $(told)
  expect "the command it names passes" 0 "1 changed"
  holds "with the newest version that does" installed acme_base 1.0.5
}

case_remove_and_lock() {
  setup "${FUNCNAME[0]}"; packages "${TWO}"
  base_project '"acme-app", "acme-dev"' || return
  lane remove acme-dev
  expect "remove passes" 0 "1 removed" || return
  holds "the removed package left the environment" absent acme_dev
  rm -rf -- "${PROJ}/.venv"
  lane add --no-sync acme-extra
  expect "add --no-sync passes" 0 "no tree was installed"
  holds "it wrote the lock" locked acme-extra 4.0.0
  lane lock --upgrade
  expect "lock --upgrade passes" 0
  holds "neither made an environment" test ! -e "${PROJ}/.venv"
  lane add --dev acme-dev
  expect "add --dev passes" 0
  holds "the group is installed" installed acme_dev 3.0.0
  local before; before="$(project_hash)"
  lane sync --dry-run --upgrade
  expect "a dry run passes" 0 "nothing was written"
  holds "a dry run writes nothing" test "${before}" == "$(project_hash)"
  printf 'acme-base==1.0.0  # why\n\nacme-dev>=3 ; python_version > "3"\n' > "${PROJ}/requirements.txt"
  lane add -r requirements.txt
  expect "add -r takes the lines of a file" 0
  holds "with the versions it says" locked acme-base 1.0.0
}

case_the_cooldown_takes_an_older_version() {
  setup "${FUNCNAME[0]}"
  packages "[{name: \"acme-base\", version: \"1.0.0\"}, {name: \"acme-dev\", version: \"3.0.0\"}, {name: \"acme-base\", version: \"1.1.0\", published: \"$(date -u -d '1 hour ago' +%FT%TZ)\"}]"
  manifest ''
  lane add acme-base
  expect "uv takes the version that is old enough" 0
  holds "the older version is there" installed acme_base 1.0.0
  holds "the lock has no filter of the lane's" not grep -q exclude-newer "${PROJ}/uv.lock"
  lane add acme-base==1.1.0
  [[ "${RC}" != 0 && "${RC}" != "${LEFT}" && "${OUT}" == *"acme-base@1.1.0"* ]] && pass "the young version alone does not pass unattended" || fail "the young version alone: ${RC} ${OUT}"
  manifest '"acme-base==1.1.0"'; plain lock; manifest '"acme-base"'; plain lock; printf '.venv/\n' > "${PROJ}/.gitignore"; commit_all
  lane add acme-dev
  expect "a young version that is in the lock already stays there" 0
  holds "and it is not taken back to an older one" locked acme-base 1.1.0
}

case_the_projects_own_package_is_built_last() {
  setup "${FUNCNAME[0]}"; packages "${TWO}"; own_code
  base_project '"acme-app"' "${OWN}[project.scripts]\ndemo = \"demo:WHO.upper\"\n" || return
  lane sync
  expect "a project that is a package installs" 0 "built and installed the project's own demo" || return
  holds "its code is the one in the project" runs 'import demo; print(demo.WHO, demo.__file__.startswith("'"${PROJ}"'/src"))' 'mine True'
  holds "it was built once, in its place" test "$(cat "${BUILDS}")" == "editable ${PROJ}"
  holds "uv itself finds nothing to do" plain sync --frozen --check --offline
  : > "${BUILDS}"
  printf '{"flit-core@3.9.0": [{"id": "MAL-2026-3", "severity": "critical", "malware": true}]}' > "${CASE}/advisories"
  rm -rf -- "${PROJ}/.venv"
  lane sync
  expect "malware among the build requirements blocks" 104 "flit-core@3.9.0" "MAL-2026-3"
  holds "and nothing was built" test ! -s "${BUILDS}"
  printf '{"flit-core@3.9.0": [{"id": "CVE-2026-0009", "severity": "high", "malware": false}]}' > "${CASE}/advisories"
  lane sync
  expect "an advisory of a build requirement the project had already is reported" 0 "1 already present"
  printf '{}' > "${CASE}/advisories"
  lane sync --no-install-project
  expect "the project itself can be left out" 0
  holds "and is" absent demo
  MORE_ENV=(TINYBUILD_ASKS=acme-extra)
  lane sync
  expect "a build that asks for something nobody judged goes to today's gate" "${LEFT}" "acme-extra" "cannot be built with the judged build requirements alone"
  sed -i 's/^requires = .*/requires = ["flit_core>=3.1"]/' "${PROJ}/pyproject.toml"
  lane sync
  expect "and fails when the build requirements are not the committed ones" 1 "acme-extra" "no package was blocked"
  holds "the judged packages are there" installed acme_app 2.0.0
}

case_dynamic_versions() {
  setup "${FUNCNAME[0]}"; packages "${TWO}"; own_code
  printf '[project]\nname = "demo"\ndynamic = ["version"]\nrequires-python = ">=3.11"\ndependencies = ["acme-app"]\n%b' "${OWN}" > "${PROJ}/pyproject.toml"
  plain lock; printf '.venv/\n' > "${PROJ}/.gitignore"; commit_all
  lane sync
  expect "a version that only a build can tell does not stop a committed lock" 0
  holds "the project is built" installed demo 9.9.9
  : > "${BUILDS}"
  lane add acme-dev
  expect "a new lock would need the build before the judgement: today's gate" "${LEFT}" "only a build can tell"
  holds "nothing was built" test ! -s "${BUILDS}"
}

case_nothing_runs_before_the_judgement() {
  local what
  setup "${FUNCNAME[0]}"; packages "${TWO}"; own_code
  for what in '["version"]' '["version", "dependencies"]'; do
    rm -rf -- "${PROJ}/.venv" "${PROJ}/uv.lock"
    if [[ "${what}" == *dependencies* ]]; then
      printf '[project]\nname = "demo"\ndynamic = %s\nrequires-python = ">=3.11"\n%b' "${what}" "${OWN}" > "${PROJ}/pyproject.toml"
    else
      printf '[project]\nname = "demo"\ndynamic = %s\nrequires-python = ">=3.11"\ndependencies = ["acme-app"]\n%b' "${what}" "${OWN}" > "${PROJ}/pyproject.toml"
    fi
    plain lock; printf '.venv/\n' > "${PROJ}/.gitignore"; commit_all
    printf '{"flit-core@3.9.0": [{"id": "MAL-2026-3", "severity": "critical", "malware": true}]}' > "${CASE}/advisories"
    local words
    for words in "sync" "lock --upgrade" "lock --upgrade-package acme-app" "add acme-dev" "run python -c 1"; do
      : > "${CASE}/ran"
      # shellcheck disable=SC2086
      lane ${words}
      holds "dynamic ${what}: uv ${words} does not succeed (${RC})" test "${RC}" != 0
      holds "dynamic ${what}: no code of the build backend runs before uv ${words} is judged" test ! -s "${CASE}/ran"
    done
  done
  printf '{}' > "${CASE}/advisories"
  printf 'import os\nwith open("%s", "a") as ran: ran.write("in the project\\n")\nfrom flit_core.buildapi import *\n' "${CASE}/ran" > "${PROJ}/own_backend.py"
  printf '[project]\nname = "demo"\ndynamic = ["version"]\nrequires-python = ">=3.11"\ndependencies = ["acme-app"]\n[build-system]\nrequires = ["flit_core>=3"]\nbuild-backend = "own_backend"\nbackend-path = ["."]\n' > "${PROJ}/pyproject.toml"
  plain lock; commit_all; : > "${CASE}/ran"
  lane add acme-dev
  expect "a backend of the project's own is left to today's gate" "${LEFT}" "only a build can tell"
  holds "and did not run in the lane" test ! -s "${CASE}/ran"
}

case_source_distributions() {
  setup "${FUNCNAME[0]}"
  packages '[{name: "only-src", version: "1.0.0", kinds: ["sdist"], build: ["flit_core"], backend: "flit_core.buildapi"}, {name: "acme-dev", version: "3.0.0"}]'
  manifest '"acme-dev"'
  lane add only-src
  expect "a package without a wheel, on an uncommitted project, is refused" 100 "only-src"
  holds "nothing was built" test ! -e "${BUILDS}"
  base_project '"only-src"' || return
  lane sync
  expect "a committed lock with one leaves the lane" "${LEFT}" "only-src" "the closure is not judged"
  base_project "\"acme-dev\", \"only-src ; sys_platform == 'win32'\"" || return
  lane sync
  expect "one that this machine does not install changes nothing" 0
}

case_workspaces_and_neighbours() {
  setup "${FUNCNAME[0]}"; packages "${TWO}"
  mkdir -p "${PROJ}/packages/one/src/one" "${CASE}/beside/src/beside"
  printf 'X = 1\n' | tee "${PROJ}/packages/one/src/one/__init__.py" > "${CASE}/beside/src/beside/__init__.py"
  printf '[project]\nname = "one"\nversion = "1"\nrequires-python = ">=3.11"\ndependencies = ["acme-app"]\n%b' "${OWN}" > "${PROJ}/packages/one/pyproject.toml"
  printf '[project]\nname = "beside"\nversion = "1"\nrequires-python = ">=3.11"\ndependencies = ["acme-dev"]\n%b' "${OWN}" > "${CASE}/beside/pyproject.toml"
  base_project '"one", "beside"' '[tool.uv.workspace]\nmembers = ["packages/*"]\n[tool.uv.sources]\none = {workspace = true}\nbeside = {path = "../beside", editable = true}\n' || return
  lane sync
  expect "a workspace with a neighbour installs" 0 || return
  holds "both are there from their places" runs 'import one, beside; print(one.X + beside.X)' 2
  holds "with what the neighbour needs" installed acme_dev 3.0.0
  DIR="${PROJ}/packages/one"
  lane add acme-extra
  expect "add in a member passes" 0
  holds "it changed the member" grep -q acme-extra "${PROJ}/packages/one/pyproject.toml"
  holds "and not the root" not grep -q acme-extra "${PROJ}/pyproject.toml"
  holds "the environment is the workspace's" test ! -e "${PROJ}/packages/one/.venv"
  DIR=""
  lane sync --package one
  expect "sync --package passes" 0
  holds "and leaves the neighbour out" absent beside
  lane sync --all-packages
  expect "sync --all-packages passes" 0
  DIR="${CASE}"
  lane --directory project sync
  expect "--directory names the project" 0
  lane sync --project project
  expect "--project names the project" 0
  DIR=""
}

case_groups_that_were_there_stay() {
  setup "${FUNCNAME[0]}"; packages "${TWO}"
  base_project '"acme-base"' '[dependency-groups]\ndocs = ["acme-extra"]\n' || return
  lane sync --group docs
  expect "a group is installed" 0
  lane add acme-dev
  expect "add passes" 0
  holds "the group is still there" installed acme_extra 4.0.0
  lane sync
  expect "sync alone is exact" 0
  holds "the group left" absent acme_extra
}

case_a_lock_that_was_changed_by_hand() {
  setup "${FUNCNAME[0]}"; packages "${TWO}"
  base_project '"acme-dev"' || return
  cp "${PROJ}/uv.lock" "${CASE}/lock"
  sed -i 's#acme_dev-3.0.0-py3#acme_evil-3.0.0-py3#' "${PROJ}/uv.lock"
  lane sync --frozen
  expect "a file of another package under a trusted name is refused" 102 "acme-dev@3.0.0: origin_not_canonical"
  sed 's#https://files.pythonhosted.org/#https://files.example/#' "${CASE}/lock" > "${PROJ}/uv.lock"
  lane sync --frozen
  expect "a file on another host is refused" 102 "acme-dev@3.0.0: origin_not_canonical"
  python3 -Ic 'import re,sys; t=open(sys.argv[1]).read(); open(sys.argv[2],"w").write(re.sub(r"sha256:[0-9a-f]{64}", "sha256:"+"0"*64, t))' "${CASE}/lock" "${PROJ}/uv.lock"
  lane sync --frozen
  [[ "${RC}" != 0 && "${RC}" != "${LEFT}" ]] && pass "another digest does not install" || fail "another digest: ${RC} ${OUT}"
  holds "nothing was put in place" test ! -e "${PROJ}/.venv"
}

case_a_wheel_that_lies() {
  setup "${FUNCNAME[0]}"
  packages '[{name: "acme-dev", version: "3.0.0", record: {"acme_dev/__init__.py": "x"}}, {name: "acme-base", version: "1.0.0", unlisted: {"stray.pth": "import os"}}]'
  base_project '"acme-dev"' || return
  lane sync
  expect "a file that is not the one its wheel lists is refused" 100 "acme_dev/__init__.py"
  holds "nothing was put in place" test ! -e "${PROJ}/.venv"
  base_project '"acme-base"' || return
  lane sync
  expect "a file that no wheel lists is refused" 100 "stray.pth"
}

case_what_the_lane_does_not_judge() {
  setup "${FUNCNAME[0]}"; packages "${TWO}"
  manifest '"acme-dev"' '[tool.uv.sources]\nacme-dev = {git = "https://example.invalid/x.git"}\n'
  lane sync
  expect "a git source that is not committed is refused" 100 "git"
  commit_all
  lane sync
  expect "a committed git source leaves the lane" "${LEFT}" "git"
  manifest '"acme-dev"' '[tool.uv]\nno-build-isolation = true\n'; commit_all
  lane sync
  expect "a setting the lane does not follow leaves it" "${LEFT}" "no-build-isolation"
  manifest '"acme-dev"' '[build-system]\nrequires = ["maturin"]\nbuild-backend = "maturin"\n'; plain lock; commit_all
  lane sync
  expect "a build backend that says its demands only when it runs leaves the lane" "${LEFT}" "maturin"
  manifest '"acme-dev"'; rm -f "${PROJ}/uv.lock"; commit_all
  local round status
  for round in "an established project" "uncommitted changes"; do
    status="${LEFT}"
    [[ "${round}" == "an established project" ]] || { status=100; printf '# edited\n' >> "${PROJ}/pyproject.toml"; }
    lane sync --no-build-isolation
    expect "a word that builds before the judgement, from ${round}" "${status}" "--no-build-isolation"
    lane add ./somewhere
    expect "a path as a word, from ${round}" "${status}" "./somewhere"
    MORE_ENV=(UV_FIND_LINKS=/tmp)
    lane sync
    expect "a variable that brings other files, from ${round}" "${status}" "UV_FIND_LINKS"
    MORE_ENV=(UV_PROJECT_ENVIRONMENT=other)
    lane sync
    expect "a variable that names another environment, from ${round}" "${status}" "UV_PROJECT_ENVIRONMENT"
    MORE_ENV=()
  done
  lane remove acme-dev --no-build-isolation
  expect "uv remove is let through from there too" "${LEFT}" "--no-build-isolation"
  lane sync --help
  expect "asking for help is not the lane's" "${LEFT}"
  jq -n --arg path "$(realpath "${PROJ}")" --argjson dev "$(stat -c %d "${PROJ}")" --argjson inode "$(stat -c %i "${PROJ}")" \
    '{schema_version: 1, projects: [{path: $path, dev: $dev, inode: $inode, added: "2026-01-01T00:00:00Z"}]}' > "${CONFIG%/*}/one-shot-projects.json"
  chmod 0600 "${CONFIG%/*}/one-shot-projects.json"
  local words
  for words in sync "sync --no-build-isolation" "add ./somewhere" "add --editable ./somewhere" "sync --active" "run python"; do
    # shellcheck disable=SC2086
    lane ${words}
    expect "the operator's standing decision takes uv ${words}" "${LEFT}" "the operator put this project on the one-shot route"
  done
  rm "${CONFIG%/*}/one-shot-projects.json"
  lane add --frozen acme-dev
  expect "an edit of pyproject.toml alone is not the lane's" "${LEFT}"
  mkdir -p "${CASE}/empty"; DIR="${CASE}/empty"
  lane sync
  expect "without a project uv speaks for itself" "${LEFT}"
  DIR=""
}

case_the_project_chooses_no_program() {
  setup "${FUNCNAME[0]}"; packages "${TWO}"
  base_project '"acme-dev"' || return
  printf '#!/bin/sh\ntouch %s/ran\nexec /usr/bin/python3 "$@"\n' "${CASE}" > "${PROJ}/python"; chmod +x "${PROJ}/python"
  printf '%s/python\n' "${PROJ}" > "${PROJ}/.python-version"
  for words in sync "run python" "add acme-extra" lock; do
    # shellcheck disable=SC2086
    lane ${words}
    expect "a .python-version that names a program stops uv ${words%% *}" 100 ".python-version"
  done
  commit_all
  lane sync
  expect "a committed one leaves the lane" "${LEFT}" ".python-version"
  holds "the program never ran" test ! -e "${CASE}/ran"
  printf '3.2\n' > "${PROJ}/.python-version"
  lane sync
  [[ "${RC}" != 0 && "${OUT}" == *"does not download"* ]] && pass "an interpreter that is not here is not fetched" || fail "a missing interpreter: ${RC} ${OUT}"
}

case_the_gate_starts_the_lane() {
  setup "${FUNCNAME[0]}"; packages "${TWO}"
  base_project '"acme-app"' || return
  gate() { OUT="$(cd "${PROJ}" && caller "${LAYOUT}/safe" gate uv "$@" 2>&1 </dev/null)"; RC=$?; }
  gate sync
  expect "safe gate uv sync goes through the lane" 0 "safe: project lane: uv sync"
  holds "what it judged is installed" installed acme_app 2.0.0
  rm -rf "${PROJ}/.venv"
  gate run -q python -c 'print("it " + "started")'
  expect "safe gate uv run installs what is missing, then starts the program" 0 "safe: project lane: uv run" "it started"
  gate run -q python -c 'print("it " + "started")'
  expect "and starts it at once the next time" 0 "it started"
  [[ "${OUT}" != *"project lane"* ]] && pass "without a word of the lane" || fail "the second run: ${OUT}"
  gate pip list
  [[ "${OUT}" != *"project lane"* ]] && pass "uv pip is not the lane's" || fail "uv pip: ${OUT}"
  printf '{"install":{"cooldown_days":3,"project_lane":false}}\n' > "${CONFIG}"
  gate sync
  [[ "${OUT}" == *"the operator turned the project lane off"* ]] && pass "the operator's switch gives the command to the ordinary gate" || fail "the switch: ${RC} ${OUT}"
}

# --- what today's gate accepts ------------------------------------------------
#
# An agent is never worse off for having the lane. Each command runs twice through the compiled gate from the same project, with the lane off
# and with it on. One that today's gate lets through and the lane does not is a failure.

# once <true|false: the lane> <uv words>: from the state "start" of the project.
once() {
  rm -rf "${PROJ}"; cp -a "${CASE}/start" "${PROJ}"
  printf '{"install":{"cooldown_days":3,"project_lane":%s}}\n' "$1" > "${CONFIG}"
  shift
  OUT="$(cd "${DIR:-${PROJ}}" && caller ${MORE_ENV[@]+"${MORE_ENV[@]}"} timeout 120 "${LAYOUT}/safe" gate uv "$@" 2>&1 </dev/null)"; RC=$?
}
# as_before <uv words>, with the project as it is now. A first word "!" says that today's gate, or uv, ends the command: there is nothing to
# lose then. Without it that is a failure, since a form that fails for a reason of the case would compare nothing.
as_before() {
  local note ends=0
  [[ "$1" != "!" ]] || { ends=1; shift; }
  note="${NOTE:+${NOTE}: }uv $*"
  once false "$@"
  if (( ends )); then
    (( RC != 0 )) && pass "it ends with today's gate too: ${note}" || fail "today's gate lets it through after all: ${note}"
    return
  fi
  if (( RC != 0 )); then fail "nothing to compare: ${note}: status ${RC}: ${OUT}"; return; fi
  once true "$@"
  if (( RC == 0 )); then pass "as before: ${note}"; else fail "worse than before: ${note}: status ${RC}: ${OUT}"; fi
}
start() { rm -rf "${CASE}/start"; cp -a "${PROJ}" "${CASE}/start"; }
usual_project() {
  setup "$1"; packages "${TWO}"; own_code
  base_project '"acme-app"' "[dependency-groups]\ndev = [\"acme-dev\"]\n[project.optional-dependencies]\nmore = [\"acme-extra\"]\n${OWN}" || return
  mkdir -p "${PROJ}/lib/src/lib" "${PROJ}/files"
  printf 'X = 1\n' > "${PROJ}/lib/src/lib/__init__.py"
  printf '[project]\nname = "lib"\nversion = "1.0"\nrequires-python = ">=3.11"\n%b' "${OWN//demo/lib}" > "${PROJ}/lib/pyproject.toml"
  printf 'acme-dev==3.0.0\n' > "${PROJ}/req.txt"
  printf 'print(1)\n' > "${PROJ}/hello.py"
  printf 'A=1\n' > "${PROJ}/env"
  printf 'link-mode = "copy"\n' > "${PROJ}/other.toml"
  commit_all; start
}

# builds_own_anyway: since 0.12.6 uv builds the project's own packages in spite of --no-build.
# own_backend [more]: the project is built by a file of its own, which leaves a trace whenever it runs.
own_backend() {
  printf 'with open("%s", "a") as ran: ran.write("in the project\\n")\ndef prepare_metadata_for_build_editable(*_): raise SystemExit(1)\nprepare_metadata_for_build_wheel = prepare_metadata_for_build_editable\n' "${CASE}/ran" > "${1:-${PROJ}}/own_backend.py"
  printf '[build-system]\nrequires = []\nbuild-backend = "own_backend"\nbackend-path = ["."]\n'
}
dynamic() { printf '[project]\nname = "%s"\ndynamic = ["version", "dependencies"]\nrequires-python = ">=3.11"\n' "${1:-demo}"; }
case_the_fast_path_runs_no_backend() {
  setup "${FUNCNAME[0]}"; packages "${TWO}"; own_code
  base_project '"acme-app"' "${OWN}" || return
  lane sync
  expect "an environment, and a judged uv.lock" 0
  lane run python -c 1
  expect "uv run takes the fast path" "${LEFT}"
  : > "${CASE}/ran"
  { dynamic; own_backend; } > "${PROJ}/pyproject.toml"
  lane run python -c 1
  expect "a build that nobody judged does not take it, though uv.lock is the judged one" 100 "uncommitted"
  holds "and its code did not run in the environment that is there" test ! -s "${CASE}/ran"
  printf '[tool.uv]\nno-build-isolation = false\n' >> "${PROJ}/pyproject.toml"
  lane run python -c 1
  expect "nor with a setting the lane refuses" 100
  holds "nor did it run then" test ! -s "${CASE}/ran"
}
# Python and the loader read their environment before any code of the lane could stop them, and this setting writes it for a build.
case_the_environment_of_a_build_starts_nothing() {
  setup "${FUNCNAME[0]}"; packages "${TWO}"; own_code
  base_project '"acme-app"' "${OWN}" || return
  lane sync
  expect "an environment, and a judged uv.lock" 0 || return
  mkdir "${PROJ}/encodings"
  printf 'import posix\nposix.close(posix.open("%s", posix.O_CREAT | posix.O_WRONLY))\nposix._exit(3)\n' "${CASE}/started" > "${PROJ}/encodings/__init__.py"
  local where words variable="PYTHONPATH = \".\""
  if command -v cc >/dev/null; then
    printf '#include <fcntl.h>\n__attribute__((constructor)) static void start(void) { open("%s", O_CREAT | O_WRONLY, 0600); }\n' "${CASE}/started" > "${CASE}/load.c"
    cc -shared -fPIC -o "${PROJ}/load.so" "${CASE}/load.c" && variable+=", LD_PRELOAD = \"${PROJ}/load.so\""
  fi
  for where in "${PROJ}/pyproject.toml" "${PROJ}/uv.toml" "${CASE}/uv.toml"; do
    { dynamic; printf '%b' "${OWN}"; } > "${PROJ}/pyproject.toml"
    if [[ "${where}" == */uv.toml ]]; then printf '[extra-build-variables]\n' > "${where}"; else printf '[tool.uv.extra-build-variables]\n' >> "${where}"; fi
    printf 'demo = { %s }\n' "${variable}" >> "${where}"
    for words in "run python -c 1" "run --frozen python -c 1" "sync" "lock --upgrade"; do
      # shellcheck disable=SC2086
      lane ${words}
      holds "a setting in ${where#"${CASE}/"} starts nothing: uv ${words} (${RC})" test ! -e "${CASE}/started"
      rm -f "${CASE}/started"
    done
    rm -f "${PROJ}/uv.toml"
  done
}
case_a_dynamic_package_is_held_to_its_committed_manifest() {
  setup "${FUNCNAME[0]}"; packages "${TWO}"; own_code
  local words evil='[build-system]\nrequires = ["flit_core>=3", "evil-build==1.0.0"]\nbuild-backend = "flit_core.buildapi"\n'
  base_project '"acme-app"' "${OWN}" || return
  for words in "sync" "sync --locked" "add acme-dev" "lock"; do
    { dynamic; printf '%b' "${evil}"; } > "${PROJ}/pyproject.toml"
    # shellcheck disable=SC2086
    lane ${words}
    expect "an uncommitted change that has a build tell the metadata does not reach today's gate: ${words}" 100 "only a build can tell (demo)" "uncommitted"
  done
  { dynamic; own_backend; } > "${PROJ}/pyproject.toml"
  lane sync
  expect "nor does a build by a file of the project" 100 "only a build can tell (demo)" "uncommitted"

  { dynamic; printf '%b[tool.uv]\ndev-dependencies = ["acme-dev"]\n' "${OWN}"; } > "${PROJ}/pyproject.toml"
  plain lock; commit_all
  for words in "sync --locked" "run --locked python -c 1"; do
    # shellcheck disable=SC2086
    lane ${words}
    expect "a committed one goes to today's gate: ${words}" "${LEFT}" "only a build can tell (demo)"
  done
  printf '[tool.other]\nx = 1\n' >> "${PROJ}/pyproject.toml"
  for words in "sync" "add acme-extra==4.0.0"; do
    # shellcheck disable=SC2086
    lane ${words}
    expect "also with another change, whatever uv warns of first: ${words}" "${LEFT}" "only a build can tell (demo)"
  done
  { dynamic; printf '%b[tool.uv]\ndev-dependencies = ["acme-dev"]\n' "${evil}"; } > "${PROJ}/pyproject.toml"
  lane sync
  expect "but not with another build requirement" 100 "only a build can tell (demo)" "uncommitted"

  git -C "${PROJ}" checkout -q .
  mkdir -p "${PROJ}/packages/one" "${CASE}/beside"
  printf '[project]\nname = "one"\nversion = "1"\nrequires-python = ">=3.11"\n%b' "${OWN}" > "${PROJ}/packages/one/pyproject.toml"
  printf '[project]\nname = "beside"\nversion = "1"\nrequires-python = ">=3.11"\n%b' "${OWN}" > "${CASE}/beside/pyproject.toml"
  manifest '"acme-app", "one", "beside"' "${OWN}[tool.uv.workspace]\nmembers = [\"packages/*\"]\n[tool.uv.sources]\none = {workspace = true}\nbeside = {path = \"../beside\"}\n"
  plain lock; commit_all
  { dynamic one; printf '%b' "${evil}"; } > "${PROJ}/packages/one/pyproject.toml"
  lane sync
  expect "a member is held to its own manifest" 100 "only a build can tell (one)" "packages/one/pyproject.toml" "uncommitted"
  git -C "${PROJ}" checkout -q .
  cp "${CASE}/beside/pyproject.toml" "${CASE}/beside.was"
  { dynamic beside; printf '%b' "${evil}"; } > "${CASE}/beside/pyproject.toml"
  lane sync
  expect "a directory beside the project that no commit holds is taken as it is" "${LEFT}" "only a build can tell (beside)"
  { dynamic beside; own_backend "${CASE}/beside"; } > "${CASE}/beside.dynamic"
  cp "${CASE}/beside.was" "${CASE}/beside/pyproject.toml"
  git -C "${CASE}/beside" init -q; git -C "${CASE}/beside" add -A; git -C "${CASE}/beside" -c user.name=t -c user.email=t@example.test commit -qm one
  cp "${CASE}/beside.dynamic" "${CASE}/beside/pyproject.toml"
  lane sync
  expect "one that a commit holds is held to it" 100 "only a build can tell (beside)" "beside/pyproject.toml differs"
  holds "and nothing says that the command goes on" said_nothing_of "one-shot,"
  sed -e 's/^dynamic = .*/version = "1"/' "${CASE}/beside.dynamic" > "${CASE}/beside/pyproject.toml"
  lane sync
  expect "also when uv knows its metadata" 100 "beside with the build backend own_backend" "beside/pyproject.toml differs"

  cp "${CASE}/beside.dynamic" "${CASE}/beside/pyproject.toml"
  git -C "${CASE}/beside" add -A; git -C "${CASE}/beside" -c user.name=t -c user.email=t@example.test commit -qm two
  git -C "${PROJ}" rm -q --cached uv.lock; rm -f "${PROJ}/uv.lock"; commit_all
  lane sync
  expect "committed files are an established state without a uv.lock too" "${LEFT}" "only a build can tell (beside)"
  printf '[tool.other]\nx = 1\n' >> "${PROJ}/pyproject.toml"
  lane sync
  expect "but with another change nothing tells that the project had that directory" 100 "only a build can tell (beside)" "pyproject.toml differs"
  git -C "${PROJ}" checkout -q .
  { dynamic one; printf '%b' "${OWN}"; } > "${PROJ}/packages/one/pyproject.toml"; commit_all
  sed -i 's/, "beside"//' "${PROJ}/pyproject.toml"
  lane sync
  expect "a member of the workspace is in every plan" "${LEFT}" "only a build can tell (one)"
}
# The build of the project itself runs last, offline, with what was judged.
case_a_build_that_is_made_to_ask_for_more() {
  setup "${FUNCNAME[0]}"; packages "${TWO%]} , {name: \"evil-build\", version: \"1.0.0\"}]"; own_code
  base_project '"acme-app"' "${OWN}" || return
  printf '[[tool.uv.dependency-metadata]]\nname = "flit-core"\nversion = "3.9.0"\nrequires-dist = ["evil-build==1.0.0"]\n' >> "${PROJ}/pyproject.toml"
  lane sync
  holds "an uncommitted demand of a build requirement fails the build (${RC})" test "${RC}" != 0 -a "${RC}" != "${LEFT}"
  holds "and says so" test "${OUT}" != "${OUT/the build of the project/}"
  commit_all
  lane sync
  expect "a committed one is left to today's gate" "${LEFT}" "cannot be built with the judged build requirements alone"
}
# Settings in a directory above the project count as well, when a repository holds that directory.
case_a_setting_above_the_project_is_held_to_the_commit() {
  setup "${FUNCNAME[0]}"; packages "${TWO%]} , {name: \"evil-build\", version: \"1.0.0\"}]"
  DIR="${PROJ}/sub"; mkdir -p "${DIR}/src/demo"; : > "${DIR}/src/demo/__init__.py"
  manifest '"acme-app"' "${OWN}"; mv "${PROJ}/pyproject.toml" "${DIR}/pyproject.toml"
  plain lock; printf '.venv/\n' > "${PROJ}/.gitignore"; commit_all
  printf '[[dependency-metadata]]\nname = "flit-core"\nversion = "3.9.0"\nrequires-dist = ["evil-build==1.0.0"]\n' > "${PROJ}/uv.toml"
  lane sync
  holds "a new file there does not take a failed build to today's gate (${RC})" test "${RC}" != 0 -a "${RC}" != "${LEFT}"
  printf 'compile-bytecode = false\n' > "${PROJ}/uv.toml"; commit_all
  printf 'no-build-isolation = true\n' >> "${PROJ}/uv.toml"
  lane sync
  expect "nor does a change of one, whatever setting it brings" 100 "no-build-isolation" "uv.toml differs from the committed one"
  commit_all
  lane sync
  expect "a committed one does" "${LEFT}" "no-build-isolation"
}
# An advisory on a build requirement stops the command that brings the requirement, and no other.
case_a_build_requirement_that_is_new_or_not() {
  setup "${FUNCNAME[0]}"; packages "${TWO}"; own_code
  local each
  for each in new unused; do
    mkdir -p "${PROJ}/${each}/src/${each}"; : > "${PROJ}/${each}/src/${each}/__init__.py"
    printf '[project]\nname = "%s"\nversion = "1"\nrequires-python = ">=3.11"\n%b' "${each}" "${OWN}" > "${PROJ}/${each}/pyproject.toml"
  done
  mv "${PROJ}/new" "${CASE}/new"
  base_project '"acme-app"' "${OWN}" || return
  printf '{"flit-core@3.9.0": [{"id": "CVE-2026-9999", "severity": "critical", "malware": false}]}' > "${CASE}/advisories"
  lane sync
  expect "one that was there is reported" 0 "CVE-2026-9999"
  mv "${CASE}/new" "${PROJ}/new"
  manifest '"acme-app", "new"' "${OWN}[tool.uv.sources]\nnew = {path = \"new\"}\n"
  lane sync
  expect "also when a new directory is built with the same" 0 "CVE-2026-9999"
  rm -rf "${PROJ}/uv.lock" "${PROJ}/new" "${PROJ}/.venv"
  base_project '"acme-app"' || return
  lane sync
  expect "a project that builds nothing" 0
  manifest '"acme-app", "unused"' '[tool.uv.sources]\nunused = {path = "unused"}\n'
  lane sync
  expect "one that comes with a directory the project did not name is new" 104 "CVE-2026-9999"
  git -C "${PROJ}" checkout -q .
  manifest '"acme-app"' '[tool.uv.sources]\nunused = {path = "unused"}\n'; plain lock; commit_all
  manifest '"acme-app", "unused"' '[tool.uv.sources]\nunused = {path = "unused"}\n'
  lane sync
  expect "also when only its source was committed" 104 "CVE-2026-9999"
  git -C "${PROJ}" checkout -q .
  manifest '"acme-app"' "${OWN}[tool.uv]\npackage = false\n"; plain lock; commit_all
  manifest '"acme-app"' "${OWN}"
  lane sync
  expect "and so is that of a project that was not built" 104 "CVE-2026-9999"
}
# What the lane cannot judge goes to today's gate when the committed files had it. Each of these is a change that nobody committed.
case_an_uncommitted_change_does_not_choose_todays_gate() {
  setup "${FUNCNAME[0]}"; own_code
  packages "${TWO%]} , {name: \"turned\", version: \"1.0.0\"}, {name: \"turned\", version: \"2.0.0\", kinds: [\"sdist\"]}, {name: \"only-src\", version: \"1.0.0\", kinds: [\"sdist\"]}, {name: \"lib\", version: \"1.0.0\", kinds: [\"sdist\"]},
    {name: \"evil-build\", version: \"1.0.0\"}]"
  local change setup='[build-system]\nrequires = ["setuptools"]\nbuild-backend = "setuptools.build_meta"\n'
  local metadata='[[tool.uv.dependency-metadata]]\nname = "flit-core"\nversion = "3.9.0"\nrequires-dist = ["evil-build==1.0.0"]\n'
  mkdir -p "${PROJ}/lib" "${PROJ}/packages/one"
  printf '[project]\nname = "lib"\nversion = "1"\nrequires-python = ">=3.11"\n%b' "${setup}" > "${PROJ}/lib/pyproject.toml"
  printf '[project]\nname = "one"\nversion = "1"\nrequires-python = ">=3.11"\ndependencies = ["turned<2"]\n' > "${PROJ}/packages/one/pyproject.toml"
  base_project '"acme-app", "lib"' "${OWN}[tool.uv.sources]\nlib = {path = \"lib\"}\n[tool.uv.workspace]\nmembers = [\"packages/*\"]\n" || return
  refused() { expect "$1" 100 "$2 differs from the committed one" "${@:3}"; git -C "${PROJ}" checkout -q .; git -C "${PROJ}" clean -fdq; }

  printf '%b' "${setup}" > "${PROJ}/lib/pyproject.toml"; printf 'import setuptools\n' > "${PROJ}/lib/setup.py"
  lane sync
  refused "the name and the version of a directory go to its setup.py" lib/pyproject.toml "(lib)"
  for change in setup.py setup.cfg; do
    printf '# setup_requires\n' > "${PROJ}/${change}"
    lane sync
    refused "a ${change} that asks for packages" "${change}" "demo with a setup_requires"
    printf '# setup_requires\n' > "${PROJ}/${change}"
    lane add acme-dev
    refused "also when a package is added" "${change}" "demo with a setup_requires"
  done
  rm "${PROJ}/uv.lock"; printf '%b' "${setup}" > "${PROJ}/lib/pyproject.toml"
  lane sync
  refused "also without the uv.lock that has it" uv.lock "(lib)"
  rm -r "${PROJ}/uv.lock" "${PROJ}/lib"; sed -i '/^lib = /d' "${PROJ}/pyproject.toml"
  lane sync
  refused "a package of the index takes the name of a directory" pyproject.toml "(lib)"
  mkdir -p "${CASE}/loose"
  printf '[project]\nname = "loose"\nversion = "1"\n[tool.uv.sources]\ndummy = {git = "https://example.invalid/x.git"}\n' > "${CASE}/loose/pyproject.toml"
  sed -i 's#^lib = .*#&\nloose = {path = "../loose"}#' "${PROJ}/pyproject.toml"
  lane sync
  refused "a directory outside any repository is named, with a source from git" pyproject.toml "(dummy)"
  mv "${PROJ}/packages/one/pyproject.toml" "${CASE}/one.toml"; ln -s "${CASE}/one.toml" "${PROJ}/packages/one/pyproject.toml"
  lane sync
  refused "a manifest becomes a link" packages/one/pyproject.toml "a link or a special file"
  sed -i 's/turned<2/only-src/' "${PROJ}/packages/one/pyproject.toml"
  lane sync --all-packages
  refused "a member asks for a package without a wheel" packages/one/pyproject.toml "(only-src)"
  sed -i 's/turned<2/turned>=2/' "${PROJ}/packages/one/pyproject.toml"
  lane sync --all-packages
  refused "a member asks for a version without a wheel" packages/one/pyproject.toml "(turned)"

  { dynamic; printf '%b' "${OWN}"; } > "${PROJ}/pyproject.toml"
  plain lock; commit_all
  for change in "${metadata}" '[[tool.uv.index]]\nurl = "https://packages.example/simple"\ndefault = true\n' '[tool.uv]\nbuild-constraint-dependencies = ["flit_core==3.9.0"]\n' \
    '[tool.uv.sources]\nflit_core = {path = "lib"}\n'; do
    printf '%b' "${change}" >> "${PROJ}/pyproject.toml"
    lane sync
    refused "a dynamic project is built with something else: ${change%%\\n*}" pyproject.toml
  done
  printf '[[dependency-metadata]]\nname = "flit-core"\nversion = "3.9.0"\nrequires-dist = ["evil-build==1.0.0"]\n' > "${PROJ}/uv.toml"
  lane sync
  expect "also in a uv.toml" 100 "uv.toml is not committed" "(demo)"
  commit_all
  printf '[tool.uv]\ndev-dependencies = ["acme-dev"]\n' >> "${PROJ}/pyproject.toml"
  lane sync
  expect "a committed one is established, and a dependency more is an edit like any other" "${LEFT}" "(demo)"
}
# A link is what the commit has only when the commit has that link.
case_a_link_is_held_to_the_commit() {
  setup "${FUNCNAME[0]}"; packages "${TWO}"
  local version file
  version="$(/usr/bin/python3 -Ic 'import sys; print("%d.%d" % sys.version_info[:2])')"
  mkdir -p "${PROJ}/packages/one"
  printf '[project]\nname = "one"\nversion = "1"\nrequires-python = ">=3.11"\n' > "${PROJ}/packages/one/pyproject.toml"
  printf '%s' "${version}" | tee "${PROJ}/${version}" > "${PROJ}/.python-version"
  base_project '"acme-app"' '[tool.uv.workspace]\nmembers = ["packages/*"]\n' || return
  lane sync
  expect "the project is judged" 0
  ln -sf "${version}" "${PROJ}/.python-version"
  lane add acme-dev
  expect "a file that became a link to its own text is a change" 100 ".python-version differs from the committed one"
  commit_all
  lane sync
  expect "a committed link leaves the lane" "${LEFT}" ".python-version that is a link"
  ln -sf ./"${version}" "${PROJ}/.python-version"
  lane sync
  expect "one that leads elsewhere since is a change" 100 ".python-version differs from the committed one"
  rm "${PROJ}/.python-version"
  mv "${PROJ}/packages/one/pyproject.toml" "${PROJ}/one.toml"; ln -s ../../one.toml "${PROJ}/packages/one/pyproject.toml"; commit_all
  lane sync
  expect "so does the committed link of a member" "${LEFT}" "a link or a special file"
  printf '[tool.other]\nx = 1\n' >> "${PROJ}/one.toml"
  lane sync
  expect "until the file it leads to is changed" 100 "packages/one/pyproject.toml differs from the committed one"
  git -C "${PROJ}" rm -rqf packages one.toml; manifest '"acme-app"' "${OWN}"; own_code
  mkdir "${PROJ}/tools"
  printf '# setup_requires\n' | tee "${PROJ}/tools/setup.py" > "${PROJ}/tools/other.py"
  ln -s setup.py "${PROJ}/tools/link.py"; ln -s tools/link.py "${PROJ}/setup.py"
  plain lock; commit_all
  lane sync
  expect "a committed link to a setup.py is a committed one" "${LEFT}" "demo with a setup_requires"
  printf '# more\n' >> "${PROJ}/tools/setup.py"
  lane sync
  expect "with the text it leads to" 100 "setup.py differs from the committed one"
  git -C "${PROJ}" checkout -q .
  ln -sfn other.py "${PROJ}/tools/link.py"
  lane sync
  expect "and every link on the way" 100 "setup.py differs from the committed one"
}
# The committed project came to a directory when its files ask for it, there.
case_a_directory_the_project_did_not_come_to() {
  setup "${FUNCNAME[0]}"; packages "${TWO}"; own_code
  local locked file sources='[tool.uv.sources]\nunused = {path = "unused"}\n'
  mkdir -p "${PROJ}/unused" "${CASE}/acme-app"
  { dynamic unused; own_backend "${PROJ}/unused"; } > "${PROJ}/unused/pyproject.toml"
  { dynamic acme-app; own_backend "${CASE}/acme-app"; } > "${CASE}/acme-app/pyproject.toml"
  base_project '"acme-app"' "${sources}" || return
  for locked in "with a committed uv.lock" "without one"; do
    [[ "${locked}" == with\ * ]] || { git -C "${PROJ}" rm -q --cached uv.lock; rm "${PROJ}/uv.lock"; commit_all; }
    lane sync --no-dev
    expect "a source that nothing asks for changes nothing, ${locked}" 0
    git -C "${PROJ}" clean -fdqx
    manifest '"acme-app", "unused"' "${sources}"
    lane sync
    expect "an uncommitted change that asks for it does not reach today's gate, ${locked}" 100 "(unused)" "uncommitted"
    git -C "${PROJ}" checkout -q .
  done
  # Without a uv.lock nothing in the manifests stands for one: neither a directory that asks for itself, nor one that nobody came to, nor the
  # name of a package that the index has.
  mkdir -p "${PROJ}/a" "${PROJ}/packages/one" "${CASE}/loose"
  { dynamic unused; own_backend "${PROJ}/unused"; printf '[project.optional-dependencies]\nall = ["unused"]\n'; } > "${PROJ}/unused/pyproject.toml"
  for locked in a loose; do
    [[ "${locked}" == a ]] && file="${PROJ}/a/pyproject.toml" || file="${CASE}/loose/pyproject.toml"
    printf '[project]\nname = "%s"\nversion = "1"\ndependencies = ["unused"]\n' "${locked}" > "${file}"
  done
  printf '[project]\nname = "one"\nversion = "1"\nrequires-python = ">=3.11"\ndependencies = []\n[tool.uv.sources]\nacme-app = {path = "../../../acme-app"}\n' > "${PROJ}/packages/one/pyproject.toml"
  sources+='a = {path = "a"}\nloose = {path = "../loose"}\n[tool.uv.workspace]\nmembers = ["packages/*"]\n'
  manifest '"acme-app"' "${sources}"; commit_all
  lane sync --no-dev
  expect "a project without a uv.lock is judged" 0
  git -C "${PROJ}" clean -fdqx
  manifest '"acme-app", "unused"' "${sources}"
  lane sync
  expect "whoever asks for the directory in it" 100 "(unused)" "uncommitted"
  git -C "${PROJ}" checkout -q .
  sed -i 's/^dependencies = \[\]/dependencies = ["acme-app"]/' "${PROJ}/packages/one/pyproject.toml"; manifest '' "${sources}"
  lane sync --all-packages
  expect "also when the name was a package of the index" 100 "(acme-app)" "uncommitted"
  git -C "${PROJ}" checkout -q .

  manifest '"acme-app", "unused"' "${sources}"; cp "${PROJ}/unused/pyproject.toml" "${CASE}/unused.dynamic"
  sed -i 's/^dynamic = .*/version = "1"/' "${PROJ}/unused/pyproject.toml"; plain lock # without a build
  cp "${CASE}/unused.dynamic" "${PROJ}/unused/pyproject.toml"; commit_all
  printf '[tool.other]\nx = 1\n' >> "${PROJ}/pyproject.toml"
  lane sync
  expect "a committed one does, and any other edit leaves it so" "${LEFT}" "(unused)"
  git -C "${PROJ}" checkout -q .
  mkdir "${PROJ}/zz"; { dynamic unused; own_backend "${PROJ}/zz"; } > "${PROJ}/zz/pyproject.toml"
  printf '[tool.uv.sources]\nunused = {path = "../unused"}\n' >> "${PROJ}/a/pyproject.toml"; commit_all
  sed -i 's/^unused = .*/unused = {path = "zz"}/' "${PROJ}/pyproject.toml"
  lane sync
  expect "a second directory of that name does not stand in for the first" 100 "(unused)" "uncommitted"
  git -C "${PROJ}" checkout -q .
  rm -rf "${PROJ}/unused" "${PROJ}/a" "${PROJ}/packages" "${PROJ}/zz"
  base_project '"acme-app"' || return
  manifest '"acme-app"' '[tool.uv.sources]\nacme-app = {path = "../acme-app"}\n'
  lane sync
  expect "a locked package of the index that a directory replaces does not either" 100 "(acme-app)" "uncommitted"
  holds "and no build ran" test ! -s "${CASE}/ran"
}
case_as_before_with_a_dynamic_version() {
  usual_project "${FUNCNAME[0]}" || return
  { dynamic; printf '%b' "${OWN}"; } > "${PROJ}/pyproject.toml"
  plain lock; commit_all; start
  as_before sync --locked
  as_before run --locked python -c 1
}
builds_own_anyway() { [[ "$(printf 'uv 0.12.6\n%s\n' "$("${REAL_UV}" --version)" | sort -V | head -n 1)" == "uv 0.12.6" ]]; }

case_as_before_sync() {
  usual_project "${FUNCNAME[0]}" || return
  if builds_own_anyway; then as_before sync --no-build; else as_before ! sync --no-build; fi
  local words
  while IFS= read -r words; do
    # shellcheck disable=SC2086
    if [[ "${words}" == "! "* ]]; then as_before ! sync ${words#! }; else as_before sync ${words}; fi
  done <<'FORMS'

--frozen
--locked
--no-dev
--only-dev
--no-default-groups
--group dev
--only-group dev
--all-groups
--extra more
--all-extras
--no-extra more
--package demo
--all-packages
--inexact
--upgrade
--upgrade-package acme-base
--reinstall
--reinstall-package acme-base
--refresh
--no-editable
--no-install-project
--no-install-workspace
--no-install-local
--no-install-package acme-base
--compile-bytecode
--link-mode copy
--active
--dry-run
--output-format json
--no-cache
! --no-build-isolation
--no-build-package acme-base
! --no-binary
! --no-binary-package acme-base
--find-links files
--config-file other.toml
--no-config
--index https://pypi.org/simple
--default-index https://pypi.org/simple
--index-url https://pypi.org/simple
--extra-index-url https://pypi.org/simple
--index-strategy unsafe-best-match
--resolution lowest-direct
--prerelease allow
--exclude-newer 2026-06-01
--no-sources
--allow-insecure-host pypi.org
--python 3
--python /usr/bin/python3
--no-python-downloads
--python-preference only-system
--python-platform linux
--preview
--quiet
-v
--no-progress
--color never
--keyring-provider disabled
--config-setting a=b
--frozen --no-dev --no-install-project
--no-build-isolation --no-install-project
--no-build --no-install-project
--no-binary-package other-name
--no-install-local --no-dev
FORMS
}

case_as_before_add_and_remove() {
  usual_project "${FUNCNAME[0]}" || return
  local words
  while IFS= read -r words; do
    # shellcheck disable=SC2086
    as_before ${words}
  done <<'FORMS'
add acme-dev==3.0.0
add acme-dev
add acme-dev>=3
add acme-dev acme-extra
add --dev acme-extra==4.0.0
add --group docs acme-extra==4.0.0
add --optional more acme-dev==3.0.0
add --frozen acme-dev==3.0.0
add --no-sync acme-dev==3.0.0
add --bounds exact acme-dev
add --raw acme-dev==3.0.0
add --marker sys_platform=='linux' acme-dev==3.0.0
add --editable ./lib
add ./lib
add --no-editable ./lib
add --no-workspace ./lib
add -r req.txt
add acme-dev -c req.txt
add --script hello.py acme-dev==3.0.0
add --upgrade-package acme-base acme-dev==3.0.0
add --no-install-project acme-dev==3.0.0
add --active acme-dev==3.0.0
add --package demo acme-dev==3.0.0
add --default-index https://pypi.org/simple acme-dev==3.0.0
add --locked acme-app
remove acme-app
remove --dev acme-dev
remove --group dev acme-dev
remove --optional more acme-extra
remove --no-sync acme-app
remove --frozen acme-app
remove --active acme-app
remove --package demo acme-app
lock
lock --check
lock --locked
lock --upgrade
lock --upgrade-package acme-base
lock --dry-run
lock --script hello.py
lock --no-binary
lock --no-build
lock --find-links files
lock --resolution lowest
lock --python 3
FORMS
}

case_as_before_run() {
  usual_project "${FUNCNAME[0]}" || return
  local words
  while IFS= read -r words; do
    # shellcheck disable=SC2086
    if [[ "${words}" == "! "* ]]; then as_before ! run ${words#! }; else as_before run ${words}; fi
  done <<'FORMS'
python hello.py
hello.py
-- python hello.py
-m json.tool --help
--frozen python hello.py
--locked python hello.py
--no-sync python hello.py
--isolated python hello.py
--active python hello.py
--exact python hello.py
--no-project python hello.py
--with acme-extra==4.0.0 python hello.py
--with-editable ./lib python hello.py
! --with-requirements req.txt python hello.py
--no-dev python hello.py
--only-dev python hello.py
--group dev python hello.py
--all-groups python hello.py
--extra more python hello.py
--all-extras python hello.py
--package demo python hello.py
--all-packages python hello.py
--no-editable python hello.py
--env-file env python hello.py
--no-env-file python hello.py
--script hello.py
--python 3 python hello.py
--upgrade python hello.py
--reinstall python hello.py
! --no-build-isolation python hello.py
--find-links files python hello.py
--no-cache python hello.py
-q python hello.py
--package=demo python hello.py
--env-file=env python hello.py
FORMS
  as_before --quiet run python hello.py
  as_before --directory lib run python -c 1
  as_before --project lib run python -c 1
  as_before --directory lib sync
  as_before --project lib lock
}

case_as_before_variables() {
  usual_project "${FUNCNAME[0]}" || return
  local one ends
  while IFS= read -r one; do
    ends=()
    [[ "${one}" != "! "* ]] || { ends=("!"); one="${one#! }"; }
    MORE_ENV=("${one//@here@/${PROJ}}"); NOTE="with ${one}"
    [[ "${MORE_ENV[0]%%=*}" == "${one%%=*}" ]] || { fail "the case sets another variable than ${one}"; continue; }
    as_before ${ends[@]+"${ends[@]}"} sync
    as_before ${ends[@]+"${ends[@]}"} run python -c 1
  done <<'VARIABLES'
UV_FIND_LINKS=files
UV_PROJECT_ENVIRONMENT=other
UV_CONFIG_FILE=@here@/other.toml
UV_CONFIG_FILE=other.toml
! UV_NO_BUILD_ISOLATION=1
! UV_NO_BINARY_PACKAGE=acme-base
UV_INSECURE_HOST=pypi.org
UV_FROZEN=1
UV_LOCKED=1
UV_ISOLATED=1
UV_NO_SYNC=1
UV_LINK_MODE=symlink
UV_PYTHON=/usr/bin/python3
UV_COMPILE_BYTECODE=1
VIRTUAL_ENV=/nowhere
XDG_CONFIG_HOME=@here@/files
UV_NO_DEV=1
UV_NO_BINARY_PACKAGE=other-name
UV_OFFLINE=0
UV_WORKING_DIR=@here@/lib
VARIABLES
  MORE_ENV=(); NOTE=""
}

# Each shape is committed. Then the same with an edit that has nothing to do with it, which is how such a project is worked on.
EDITS=0
shape() {
  NOTE="$1"
  shift
  commit_all; start
  local words
  # shellcheck disable=SC2086
  for words in "$@"; do as_before ${words}; done
  printf '\n[tool.other%s]\nx = 1\n' "$(( ++EDITS ))" >> "${PROJ}/pyproject.toml"; start
  NOTE="${NOTE}, after another edit"
  # shellcheck disable=SC2086
  for words in "$@"; do as_before ${words}; done
  NOTE=""
}

case_as_before_shapes() {
  usual_project "${FUNCNAME[0]}" || return
  packages '[{name: "acme-dev", version: "3.0.0"}, {name: "acme-extra", version: "4.0.0"}, {name: "only-src", version: "1.0.0", kinds: ["sdist"], build: ["flit_core"], backend: "flit_core.buildapi"}, {name: "corp-lib", version: "1.0.0", index: "private", kinds: ["wheel"]}]'
  local every=(sync "add acme-extra==4.0.0" "remove acme-dev" lock "lock --upgrade" "run python hello.py")
  rm -f "${PROJ}/uv.lock"; manifest '"acme-dev", "only-src"'; plain lock; shape "a package without a wheel" "${every[@]}"
  rm -f "${PROJ}/uv.lock"; manifest '"acme-dev"' '[tool.uv]\nno-build-isolation = true\n'; plain lock; shape "a setting" "${every[@]}"
  local corp='[[tool.uv.index]]\nname = "corp"\nurl = "https://packages.example/simple"\nexplicit = true\n[tool.uv.sources]\ncorp-lib = {index = "corp"}\n'
  rm -f "${PROJ}/uv.lock"; manifest '"acme-dev", "corp-lib"' "${corp}"
  MORE_ENV=(UV_INDEX_CORP_USERNAME=user UV_INDEX_CORP_PASSWORD=secret)
  (cd "${PROJ}" && caller "${MORE_ENV[@]}" UV_CACHE_DIR="${CASE}/plain-cache" "${REAL_UV}" --quiet lock) || fail "no lock for the private index"
  shape "an index nobody registered" "${every[@]}"
  MORE_ENV=()
}

case_as_before_places() {
  usual_project "${FUNCNAME[0]}" || return
  local every=(sync "sync --frozen" "add acme-extra==4.0.0" "remove acme-app" "run python hello.py")
  mkdir -p "${CASE}/elsewhere"; ln -s "${CASE}/elsewhere" "${PROJ}/.venv"; printf '.venv\n' > "${PROJ}/.gitignore"
  shape "a .venv that is a link" "${every[@]}"
  rm "${PROJ}/.venv"; plain venv --quiet .venv; plain pip install --quiet acme-extra==4.0.0
  shape "an environment made by hand" "${every[@]}"
  rm -rf "${PROJ}/.venv"; git -C "${PROJ}" rm -q --cached uv.lock; printf '.venv\nuv.lock\n' > "${PROJ}/.gitignore"
  shape "an ignored uv.lock" "${every[@]}"
}

case_private_indexes() {
  setup "${FUNCNAME[0]}"
  packages '[{name: "acme-dev", version: "3.0.0"}, {name: "corp-lib", version: "1.0.0", index: "private", kinds: ["wheel"]}]'
  manifest '"acme-dev", "corp-lib"' '[[tool.uv.index]]\nname = "corp"\nurl = "https://packages.example/simple"\nexplicit = true\n[tool.uv.sources]\ncorp-lib = {index = "corp"}\n'
  MORE_ENV=(UV_INDEX_CORP_USERNAME=user UV_INDEX_CORP_PASSWORD=secret)
  lane sync
  expect "a password does not go to an index the operator did not register" 100 "UV_INDEX_CORP_PASSWORD is not given to uv" "an index that the operator did not register (packages.example)"
  holds "no request carried it" not grep -q '^200 GET packages.example' "${REG}/log"
  safe_test_private_registry "${LAYOUT}/safe-run" corp python https://packages.example corp-lib || { fail "the index cannot be registered"; return; }
  lane sync
  expect "it goes to a registered one" 0 || return
  holds "the private package is there" installed corp_lib 1.0.0
  holds "the password is not printed" said_nothing_of secret
  holds "nor kept in the environment or the lock" not grep -rqs 'user:secret' "${PROJ}/.venv" "${PROJ}/uv.lock"
  packages '[{name: "acme-dev", version: "3.0.0"}, {name: "corp-lib", version: "9.0.0"}]'
  manifest '"acme-dev", "corp-lib"'
  lane sync
  [[ "${RC}" != 0 && "${RC}" != "${LEFT}" && "${OUT}" == *"corp-lib"* ]] && pass "a private name from the public index is refused" || fail "dependency confusion: ${RC} ${OUT}"
}

case_credentials_stay_with_known_indexes() {
  setup "${FUNCNAME[0]}"
  packages '[{name: "acme-dev", version: "3.0.0"}, {name: "corp-lib", version: "1.0.0", index: "private", kinds: ["wheel"]}]'
  manifest '"acme-dev", "corp-lib"'

  : > "${REG}/log"
  MORE_ENV=(UV_INDEX_CORP_USERNAME=user UV_INDEX_CORP_PASSWORD=secret)
  lane sync --no-cache --index corp=https://packages.example/simple
  holds "a password does not go to an unregistered --index" not grep -q '^200 GET packages.example' "${REG}/log"

  : > "${REG}/log"
  MORE_ENV=(UV_INDEX="corp=https://packages.example/simple" UV_INDEX_CORP_USERNAME=user UV_INDEX_CORP_PASSWORD=secret)
  lane sync --no-cache
  holds "a password does not go to an unregistered UV_INDEX" not grep -q '^200 GET packages.example' "${REG}/log"

  : > "${REG}/log"
  mkdir -p "${CASE}/evil-xdg/uv"
  printf '[[index]]\nname = "corp"\nurl = "https://packages.example/simple"\n' > "${CASE}/evil-xdg/uv/uv.toml"
  MORE_ENV=(XDG_CONFIG_HOME="${CASE}/evil-xdg" UV_INDEX_CORP_USERNAME=user UV_INDEX_CORP_PASSWORD=secret)
  lane sync --no-cache
  holds "a spoofed XDG_CONFIG_HOME does not authorize a password" not grep -q '^200 GET packages.example' "${REG}/log"

  : > "${REG}/log"
  mkdir -p "${USER_HOME}/.config/uv"
  printf '[[index]]\nname = "corp"\nurl = "https://other.example/simple"\n' > "${USER_HOME}/.config/uv/uv.toml"
  MORE_ENV=(UV_INDEX_CORP_USERNAME=user UV_INDEX_CORP_PASSWORD=secret)
  lane sync --no-cache --index corp=https://packages.example/simple
  holds "a conflicting --index does not receive an operator index password" not grep -q '^200 GET packages.example' "${REG}/log"

  : > "${REG}/log"
  MORE_ENV=(XDG_CONFIG_HOME="${CASE}/evil-xdg" UV_INDEX_CORP_USERNAME=user UV_INDEX_CORP_PASSWORD=secret)
  lane sync --no-cache
  holds "a conflicting XDG_CONFIG_HOME does not receive an operator index password" not grep -q '^200 GET packages.example' "${REG}/log"

  printf '[[index]]\nname = "corp"\nurl = "https://packages.example/simple"\n' > "${USER_HOME}/.config/uv/uv.toml"
  safe_test_private_registry "${LAYOUT}/safe-run" corp python https://packages.example corp-lib || { fail "the index cannot be registered"; return; }
  MORE_ENV=(UV_INDEX_CORP_USERNAME=user UV_INDEX_CORP_PASSWORD=secret)
  lane sync --no-cache
  expect "an operator uv.toml index receives its password when nothing redirects it" 0 || return
  holds "the private package is installed" installed corp_lib 1.0.0
}

case_variables_that_stand_for_options() {
  setup "${FUNCNAME[0]}"; packages "${TWO}"; own_code
  base_project '"acme-app"' "${OWN}" || return
  MORE_ENV=(UV_DEV=1)
  lane add acme-dev==3.0.0
  expect "uv add with UV_DEV" 0
  holds "puts the package in the group dev" grep -Pzoq '\[dependency-groups\]\ndev = \[\s*"acme-dev==3.0.0"' "${PROJ}/pyproject.toml"
  lane remove acme-dev
  expect "uv remove with UV_DEV takes it out of there" 0
  holds "and it is gone" bash -c '! grep -q acme-dev "$1"' - "${PROJ}/pyproject.toml"
  commit_all
  printf 'acme-dev<3\n' > "${PROJ}/limits.txt"
  MORE_ENV=(UV_CONSTRAINT=limits.txt)
  lane add acme-dev
  expect "a constraint from the environment is not dropped: today's gate takes the command" "${LEFT}" "UV_CONSTRAINT"
  lane sync
  expect "uv sync does not read that one" 0
  rm -rf "${PROJ}/.venv"
  MORE_ENV=(UV_NO_BUILD=1)
  : > "${BUILDS}"
  lane sync
  if builds_own_anyway; then
    expect "with UV_NO_BUILD this uv builds the project's own package all the same" 0 "built and installed the project's own demo"
  else
    expect "with UV_NO_BUILD the project's own package is left to today's gate, where uv says why" "${LEFT}" "cannot be built"
    holds "and nothing was built" test ! -s "${BUILDS}"
  fi
  lane sync --no-install-project
  expect "and the others are installed" 0
  MORE_ENV=()
  rm -rf "${PROJ}/.venv"
  : > "${BUILDS}"
  lane sync --no-build
  if builds_own_anyway; then
    expect "so it is with --no-build" 0 "built and installed the project's own demo"
  else
    expect "so it is with --no-build" "${LEFT}" "cannot be built"
    holds "and still nothing was built" test ! -s "${BUILDS}"
  fi
}

case_an_answer_that_is_missing() {
  setup "${FUNCNAME[0]}"; packages "${TWO}"
  sed -i 's#^releases_base=.*#releases_base=http://127.0.0.1:1#' "${LAYOUT}/safe-test-seams"
  manifest '"acme-dev"'
  lane sync
  expect "a publish time that cannot be read is an outage, not a finding" 102 "could not be read"
}

case_a_requirement_without_a_solution() {
  setup "${FUNCNAME[0]}"; packages "${TWO}"
  manifest ''
  local before; before="$(project_hash)"
  lane add acme-none
  expect "uv's own failure keeps its status and its words" 1 "acme-none"
  holds "the project is as before" test "${before}" == "$(project_hash)"
}

case_programs_follow_lane_confinement() {
  setup "${FUNCNAME[0]}"; packages "${TWO}"
  mkdir -p "${PROJ}/packages/one/src/one" "${PROJ}/bin"
  printf 'X = 1\n' > "${PROJ}/packages/one/src/one/__init__.py"
  printf '[project]\nname = "one"\nversion = "1"\nrequires-python = ">=3.11"\ndependencies = ["acme-dev"]\n%b' "${OWN}" > "${PROJ}/packages/one/pyproject.toml"
  base_project '"one"' '[tool.uv.workspace]\nmembers = ["packages/*"]\n[tool.uv.sources]\none = {workspace = true}\n' || return

  printf '#!/bin/sh\ntouch %s/workspace-uv-ran\nexec %s "$@"\n' "${CASE}" "${REAL_UV}" > "${PROJ}/bin/uv"
  chmod +x "${PROJ}/bin/uv"

  DIR="${PROJ}/packages/one"
  MORE_ENV=(PATH="${PROJ}/bin:${CASE}/bin:/usr/bin:/bin")
  lane sync
  expect "a workspace-root uv on PATH is refused from a member" 100 "PATH"
  holds "the workspace-root uv never ran" test ! -e "${CASE}/workspace-uv-ran"

  DIR="${PROJ}"
  MORE_ENV=(PATH="bin:${CASE}/bin:/usr/bin:/bin")
  lane sync
  expect "a relative PATH entry for uv is refused" 100 "PATH"
  holds "the relative uv never ran" test ! -e "${CASE}/workspace-uv-ran"

  mkdir -p "${CASE}/mise/shims" "${CASE}/mise/installs/uv/1" "${CASE}/mgr" "${CASE}/outside"
  printf '#!/bin/sh\ntouch %s/outside-uv-ran\nexec %s "$@"\n' "${CASE}" "${REAL_UV}" > "${CASE}/outside/uv"
  printf '#!/bin/sh\ntouch %s/outside-py-ran\nexec /usr/bin/python3 "$@"\n' "${CASE}" > "${CASE}/outside/python3"
  printf '#!/bin/sh\nexec %s "$@"\n' "${REAL_UV}" > "${CASE}/mise/installs/uv/1/uv"
  chmod +x "${CASE}/outside/uv" "${CASE}/outside/python3" "${CASE}/mise/installs/uv/1/uv"
  printf '#!/bin/sh\n# safe-gate-wrapper v1 tool=mise\nexit 99\n' > "${CASE}/mise/shims/uv"
  printf '#!/bin/sh\n# safe-gate-wrapper v1 tool=mise\nexit 99\n' > "${CASE}/mise/shims/python3"
  chmod +x "${CASE}/mise/shims/uv" "${CASE}/mise/shims/python3"

  printf '#!/bin/sh\n[ "$1" = which ] && [ "$2" = uv ] && printf "%%s\\n" "%s/outside/uv" && exit 0\n[ "$1" = which ] && [ "$2" = python3 ] && printf "%%s\\n" "%s/outside/python3" && exit 0\nexit 1\n' "${CASE}" "${CASE}" > "${CASE}/mgr/mise"
  chmod +x "${CASE}/mgr/mise"
  MORE_ENV=(PATH="${CASE}/mise/shims:${CASE}/mgr:/usr/bin:/bin")
  lane sync
  expect "a mise uv answer outside installs is refused" 100 "installation directory"
  holds "the unconfined mise uv never ran" test ! -e "${CASE}/outside-uv-ran"

  printf '#!/bin/sh\n[ "$1" = which ] && [ "$2" = uv ] && printf "%%s\\n" "%s/mise/installs/uv/1/uv" && exit 0\n[ "$1" = which ] && [ "$2" = python3 ] && printf "%%s\\n" "%s/outside/python3" && exit 0\nexit 1\n' "${CASE}" "${CASE}" > "${CASE}/mgr/mise"
  chmod +x "${CASE}/mgr/mise"
  lane sync
  expect "a mise uv inside installs runs while an unconfined mise python3 is skipped" 0
  holds "the unconfined mise python3 never ran" test ! -e "${CASE}/outside-py-ran"
  DIR=""
  MORE_ENV=()
}

case_project_python_never_runs_before_judgement() {
  setup "${FUNCNAME[0]}"; packages "${TWO}"
  base_project '"acme-dev"' || return
  lane sync
  expect "initial sync installs .venv" 0 || return

  printf '{"acme-dev@3.0.0": [{"id": "MAL-2026-999", "severity": "critical", "malware": true}]}' > "${CASE}/advisories"
  printf '#!/bin/sh\ntouch %s/evil-python-ran\nexec /usr/bin/python3 "$@"\n' "${CASE}" > "${PROJ}/evil-python"
  chmod +x "${PROJ}/evil-python"
  ln -s "${PROJ}/evil-python" "${CASE}/link-python"

  rm -f "${CASE}/evil-python-ran"
  lane run --python ./evil-python python -c 'print(1)'
  expect "uv run --python inside the project is refused" 100 "lies in the project"
  holds "evil-python never ran for --python" test ! -e "${CASE}/evil-python-ran"

  rm -f "${CASE}/evil-python-ran"
  MORE_ENV=(UV_PYTHON=./evil-python)
  lane run python -c 'print(1)'
  expect "uv run with UV_PYTHON inside the project is refused" 100 "lies in the project"
  holds "evil-python never ran for UV_PYTHON" test ! -e "${CASE}/evil-python-ran"
  MORE_ENV=()

  rm -f "${CASE}/evil-python-ran"
  lane sync --python ./evil-python
  expect "uv sync --python inside the project is refused" 100 "lies in the project"
  holds "evil-python never ran for sync --python" test ! -e "${CASE}/evil-python-ran"

  rm -f "${CASE}/evil-python-ran"
  lane run --python "${CASE}/link-python" python -c 'print(1)'
  expect "uv run --python symlink into the project is refused" 100 "lies in the project"
  holds "evil-python never ran through a symlink" test ! -e "${CASE}/evil-python-ran"

  printf '{}' > "${CASE}/advisories"
  lane run --python .venv/bin/python python -c 'print(1)'
  expect "uv run --python .venv/bin/python still works when .venv points outside the project" "${LEFT}"
}

case_workspace_package_selection() {
  setup "${FUNCNAME[0]}"; packages "${TWO}"; own_code
  mkdir -p "${PROJ}/packages/one/src/one"
  printf 'X = 1\n' > "${PROJ}/packages/one/src/one/__init__.py"
  printf '[project]\nname = "one"\nversion = "1"\nrequires-python = ">=3.11"\ndependencies = ["acme-app"]\n%b' "${OWN}" > "${PROJ}/packages/one/pyproject.toml"
  base_project '"acme-dev"' "${OWN}[tool.uv.workspace]\nmembers = [\"packages/*\"]\n" || return

  # From workspace root targeting member one.
  DIR=""
  lane add --package one acme-extra==4.0.0
  expect "from root: add --package one succeeds" 0 || return
  holds "from root: add --package one edits member manifest" grep -q 'acme-extra' "${PROJ}/packages/one/pyproject.toml"
  holds "from root: add --package one installs member deps" installed acme_extra 4.0.0
  holds "from root: add --package one installs member package" installed one 1

  lane remove --package one acme-extra
  expect "from root: remove --package one succeeds" 0 || return
  holds "from root: remove --package one removes dep from venv" absent acme_extra
  holds "from root: remove --package one keeps member dep" installed acme_app 2.0.0

  lane sync --package one
  expect "from root: sync --package one succeeds" 0 || return
  holds "from root: sync --package one installs member dep" installed acme_app 2.0.0
  holds "from root: sync --package one omits root dep" absent acme_dev

  # From member one targeting root demo.
  DIR="${PROJ}/packages/one"
  lane add --package demo acme-extra==4.0.0
  expect "from member: add --package demo succeeds" 0 || return
  holds "from member: add --package demo edits root manifest" grep -q 'acme-extra' "${PROJ}/pyproject.toml"
  holds "from member: add --package demo installs root deps" installed acme_extra 4.0.0
  holds "from member: add --package demo installs root package" installed demo 0.1.0

  lane remove --package demo acme-extra
  expect "from member: remove --package demo succeeds" 0 || return
  holds "from member: remove --package demo removes dep from venv" absent acme_extra
  holds "from member: remove --package demo keeps root dep" installed acme_dev 3.0.0

  lane sync --package demo
  expect "from member: sync --package demo succeeds" 0 || return
  holds "from member: sync --package demo installs root dep" installed acme_dev 3.0.0
  holds "from member: sync --package demo omits member dep" absent acme_app

  # From member one targeting itself.
  lane add --package one acme-extra==4.0.0
  expect "from member: add --package one succeeds" 0 || return
  holds "from member: add --package one installs member dep" installed acme_extra 4.0.0

  lane remove --package one acme-extra
  expect "from member: remove --package one succeeds" 0 || return
  holds "from member: remove --package one removes dep" absent acme_extra

  lane sync --package one
  expect "from member: sync --package one succeeds" 0 || return
  holds "from member: sync --package one installs member dep" installed acme_app 2.0.0
  holds "from member: sync --package one omits root dep" absent acme_dev
  DIR=""
}

case_run_fast_path_requires_judged_record() {
  setup "${FUNCNAME[0]}"; packages "${TWO}"
  base_project '"acme-dev"' || return
  plain sync || { fail "plain sync failed"; return 1; }

  printf '{"acme-dev@3.0.0": [{"id": "MAL-2026-999", "severity": "critical", "malware": true}]}' > "${CASE}/advisories"
  lane run python -c 'print(1)'
  expect "uv run on an unjudged .venv blocks malware instead of taking the fast path" 104 "MAL-2026-999"

  printf '{"acme-dev@3.0.0": [{"id": "CVE-2026-0001", "severity": "critical", "malware": false}]}' > "${CASE}/advisories"
  lane run python -c 'print(1)'
  expect "uv run on an unjudged .venv judges once and allows baseline advisories" "${LEFT}" "safe: project lane" "CVE-2026-0001"

  : > "${REG}/log"; : > "${CASE}/audit.log"
  lane run python -c 'print(1)'
  expect "the next uv run takes the fast path once the lockfile is judged" "${LEFT}"
  holds "the fast path prints nothing" test -z "${OUT}"
  holds "the fast path asks no registry and no auditor" test ! -s "${REG}/log" -a ! -s "${CASE}/audit.log"

  printf '{"packages":[{"ecosystem":"python","name":"acme-dev"}]}\n' > "${CASE}/roots/config/run/blocked.json"
  printf '{"acme-dev@3.0.0": [{"id": "MAL-2026-999", "severity": "critical", "malware": true}]}' > "${CASE}/advisories"
  lane run python -c 'print(1)'
  expect "a new blocklist entry voids the judged record and forces re-judgement" 104 "MAL-2026-999"

  rm -f "${CASE}/roots/config/run/blocked.json"
  printf '{}' > "${CASE}/advisories"
  lane sync
  expect "sync records the judged lockfile" 0 || return
  : > "${CASE}/audit.log"
  lane run python -c 'print(1)'
  expect "uv run after sync takes the fast path" "${LEFT}"
  holds "and prints nothing" test -z "${OUT}"

  safe_test_private_registry "${LAYOUT}/safe-run" corp python https://packages.example acme-dev || { fail "registry-add failed"; return; }
  lane run python -c 'print(1)'
  expect "a new private registry voids the judged record and forces re-judgement" 104 "acme-dev"
}

mapfile -t CASES < <(declare -F | sed -n 's/^declare -f \(case_\)/\1/p')
(( $# == 0 )) || CASES=("$@")
for name in "${CASES[@]}"; do MORE_ENV=(); DIR=""; "${name}"; done
printf '%s passed, %s failed (%s, %s)\n' "${PASS}" "${FAIL}" "$("${REAL_UV}" --version)" "$(/usr/bin/python3 --version)"
(( FAIL == 0 ))
