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
  install -m 0755 "${SAFE_TEST_CORE}" "${LAYOUT}/safe-uv-lane"
  : > "${LAYOUT}/safe-uv-lane.bash"
  packages '[]'
  printf '{}' > "${CASE}/advisories"
  cat > "${LAYOUT}/safe-audit" <<STUB
#!/usr/bin/bash
known='${CASE}/advisories'
log='${CASE}/audit.log'
STUB
  cat >> "${LAYOUT}/safe-audit" <<'STUB'
while :; do case "${1:-}" in --no-init|--socket-consent) shift ;; --result-out|--artifact-lockfile|--scratch|--socket-budget|--fresh-budget) shift 2 ;; *) break ;; esac; done
printf '%s\n' "$*" >> "${log}"
case "$1" in
  scanner-batch)
    [[ "$2 $3" == "--ecosystem python" ]] || exit 9
    /usr/bin/jq -c --slurpfile known "${known}" '{schema_version: 1, policy: {block_severities: ["critical"]}, blocklist: [],
      identities: [.packages[] | {name, version, coverage: "complete", gap: "", advisories: ($known[0][.name + "@" + .version] // [])}]}' ;;
  package-audit)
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
lane() { OUT="$(cd "${DIR:-${PROJ}}" && caller ${MORE_ENV[@]+"${MORE_ENV[@]}"} "${LAYOUT}/safe-uv-lane" "$@" 2>&1 </dev/null)"; RC=$?; }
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
packages() {
  jq -n --rawfile code "${ROOT}/tests/lib/tiny_build_backend.py" \
    "$1"' + [{name: "flit-core", version: "3.9.0", kinds: ["wheel"], files: {"flit_core/buildapi.py": $code}}]' > "${REG}/packages.json"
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
  expect "a build that asks for something nobody judged fails" 1 "acme-extra" "no package was blocked"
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

case_source_distributions() {
  setup "${FUNCNAME[0]}"
  packages '[{name: "only-src", version: "1.0.0", kinds: ["sdist"], build: ["flit_core"], backend: "flit_core.buildapi"}, {name: "acme-dev", version: "3.0.0"}]'
  manifest '"acme-dev"'
  lane add only-src
  expect "a word that brings a package without a wheel is refused" 100 "only-src has no wheel"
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
  lane sync --no-build-isolation
  expect "a word that builds before the judgement is refused" 100 "--no-build-isolation"
  lane add ./somewhere
  expect "a path as a word is refused" 100 "./somewhere"
  MORE_ENV=(UV_FIND_LINKS=/tmp)
  lane sync
  expect "a variable that brings other files is refused" 100 "UV_FIND_LINKS"
  MORE_ENV=()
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
  [[ "${RC}" != 0 && "${OUT}" == *"downloads none"* ]] && pass "an interpreter that is not here is not fetched" || fail "a missing interpreter: ${RC} ${OUT}"
}

case_the_gate_starts_the_lane() {
  setup "${FUNCNAME[0]}"; packages "${TWO}"
  base_project '"acme-app"' || return
  mv "${LAYOUT}/safe" "${LAYOUT}/safe.bash"
  install -m 0755 "${SAFE_TEST_CORE}" "${LAYOUT}/safe"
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

case_private_indexes() {
  setup "${FUNCNAME[0]}"
  packages '[{name: "acme-dev", version: "3.0.0"}, {name: "corp-lib", version: "1.0.0", index: "private", kinds: ["wheel"]}]'
  manifest '"acme-dev", "corp-lib"' '[[tool.uv.index]]\nname = "corp"\nurl = "https://packages.example/simple"\nexplicit = true\n[tool.uv.sources]\ncorp-lib = {index = "corp"}\n'
  MORE_ENV=(UV_INDEX_CORP_USERNAME=user UV_INDEX_CORP_PASSWORD=secret)
  lane sync
  expect "a password does not go to an index the operator did not register" 1 "UV_INDEX_CORP_PASSWORD is not given to uv" "packages.example"
  holds "no request carried it" not grep -q '^200 GET packages.example' "${REG}/log"
  "${LAYOUT}/safe-core" private-trust registry-add --policy "${CASE}/roots/config/run/private-registries.json" \
    --id corp --ecosystem python --origin https://packages.example --namespace corp-lib >/dev/null || { fail "the index cannot be registered"; return; }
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

mapfile -t CASES < <(declare -F | sed -n 's/^declare -f \(case_\)/\1/p')
(( $# == 0 )) || CASES=("$@")
for name in "${CASES[@]}"; do MORE_ENV=(); DIR=""; "${name}"; done
printf '%s passed, %s failed (%s, %s)\n' "${PASS}" "${FAIL}" "$("${REAL_UV}" --version)" "$(/usr/bin/python3 --version)"
(( FAIL == 0 ))
