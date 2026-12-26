#!/usr/bin/env bash
# Hermetic suite: the project lane for Go, with the machine's own go.
#
# go runs for real. Its proxy is tests/lib/fake_goproxy.py and the operator's Go configuration of the case turns the checksum database off, so no
# request leaves the machine. The auditor is a stand-in that answers what a case gives it. A command starts at the compiled gate
# (`safe gate go`), as the wrapper runs it, so that a command the lane hands over ends in the ordinary gate. No case has an operator's terminal.
#
# Arguments name the cases to run; none runs them all.
set -uo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PASS=0
FAIL=0
pass() { printf 'ok - %s\n' "${LABEL:-}$1"; PASS=$((PASS + 1)); }
fail() { printf 'FAIL - %s\n' "${LABEL:-}$1" >&2; FAIL=$((FAIL + 1)); }

for bin in jq python3 git; do
  command -v "${bin}" >/dev/null 2>&1 || { printf 'SKIP: missing %s\n' "${bin}"; exit 0; }
done
# shellcheck source=tests/lib/safe-core.sh
source "${ROOT}/tests/lib/safe-core.sh"
REAL_GO="$(real_tool go)" || { [[ "${SAFE_TEST_STRICT:-}" == "1" ]] && { fail "no Go under SAFE_TEST_STRICT=1"; exit 1; }; printf 'SKIP: no Go on this machine\n'; exit 0; }
WORK="$(mktemp -d "${TMPDIR:-/tmp}/safe-lane-go.XXXXXX")" || exit 1
finish() { [[ -n "${KEEP_WORK:-}" ]] || rm -rf -- "${WORK}"; }
safe_test_compose_exit_trap finish

if ! safe_core_test_prepare "${ROOT}" "${WORK}/safe-core"; then
  [[ "${SAFE_TEST_STRICT:-}" == "1" ]] && { fail "safe-core build failed under SAFE_TEST_STRICT=1"; exit 1; }
  printf 'SKIP: safe-core unavailable\n'
  exit 0
fi

MODULES='[
  {"path": "acme.test/base", "version": "v1.0.0", "files": {"base.go": "package base\n\nconst V = \"1.0.0\"\n"}},
  {"path": "acme.test/base", "version": "v1.1.0", "files": {"base.go": "package base\n\nconst V = \"1.1.0\"\n"}},
  {"path": "acme.test/app", "version": "v1.0.0", "require": ["acme.test/base v1.0.0"],
   "files": {"app.go": "package app\n\nimport \"acme.test/base\"\n\nconst V = \"app \" + base.V\n", "tool/main.go": "package main\n\nfunc main() { println(\"the tool ran\") }\n"}},
  {"path": "acme.test/Upper", "version": "v0.1.0", "files": {"u.go": "package upper\n\nconst V = \"upper\"\n"}},
  {"path": "corp.test/secret", "version": "v1.0.0", "files": {"s.go": "package secret\n\nconst V = \"secret\"\n"}}
]'

# setup <case>: a layout, a proxy and an empty project. Sets CASE, LAYOUT, PROJ, USER_HOME, CONFIG, AUDIT, PROXY.
setup() {
  CASE="${WORK}/$1" PROJ="${WORK}/$1/project" USER_HOME="${WORK}/$1/home" CONFIG="${WORK}/$1/roots/config/run/config.json" AUDIT="${WORK}/$1/audit.json"
  PROXY="${WORK}/$1/proxy" MORE_ENV=()
  mkdir -p "${PROJ}" "${USER_HOME}/.config/go" "${CONFIG%/*}" "${PROXY}" "${CASE}/bin"
  printf '{"install":{"cooldown_days":3}}\n' > "${CONFIG}"
  ln -s "${REAL_GO}" "${CASE}/bin/go"
  LAYOUT="$(safe_test_layout "${ROOT}" "${CASE}/layout" --operator-home "${USER_HOME}" --roots-under "${CASE}/roots")" || return 1
  printf '%s' "${MODULES}" > "${PROXY}/modules.json"
  printf '{"advisories":{},"blocklist":[],"gaps":[],"critical":0}' > "${AUDIT}"
  rm -f -- "${LAYOUT}/safe-audit"
  {
    printf '#!/usr/bin/bash\nknown=%q\nlog=%q\nseen=%q\n' "${AUDIT}" "${CASE}/audit.log" "${CASE}/scan-seen.txt"
    cat <<'STUB'
result=""
while :; do case "${1:-}" in --no-init|--socket-consent) shift ;; --result-out) result="$2"; shift 2 ;; --artifact-lockfile|--scratch|--socket-budget|--fresh-budget) shift 2 ;; *) break ;; esac; done
printf '%s\n' "$*" >> "${log}"
case "$1" in
  scanner-batch)
    [[ "$2 $3" == "--ecosystem go" ]] || exit 9
    /usr/bin/tee -a "${log}" | /usr/bin/jq -c --slurpfile known "${known}" '$known[0] as $k | {schema_version: 1, policy: {block_severities: ["critical"]},
      blocklist: [.blocklist_names[]? as $n | $k.blocklist[] | select(. == $n) | {name: ., reason: "blocked by the operator"}],
      identities: [.packages[] | (.name + "@" + .version) as $id | {name, version, advisories: ($k.advisories[$id] // []),
        coverage: (if ($k.gaps | index($id)) then "missing" else "complete" end), gap: (if ($k.gaps | index($id)) then "the advisory database did not answer" else "" end)}]}' ;;
  package-audit)
    /usr/bin/jq -c '{schema_version: 1, roots: [.roots[]? | {name, version, outcome: "clear", gate_exit: 0, line: "PASS (score=95)", causes: [], cached: false}], cached_blocks: [], cache_gap: ""}' ;;
  repo-audit)
    { cat go.mod 2>/dev/null; printf '\n---\n'; cat go.sum 2>/dev/null; } > "${seen}"
    while (( $# )); do [[ "$1" == --result-out ]] && result="$2"; shift; done
    [[ -z "${result}" ]] || /usr/bin/jq -c '{schema_version: 2, audit_totals: {critical: .critical, by_ecosystem: {go: .critical}}}' "${known}" > "${result}" ;;
  lane-acceptances) printf '{"schema_version":1,"acceptances":[]}\n' ;;
  lane-revoke) printf '{"revoked":[]}\n' ;;
esac
STUB
  } > "${LAYOUT}/safe-audit"
  chmod +x "${LAYOUT}/safe-audit"
  python3 -I "${ROOT}/tests/lib/fake_goproxy.py" "${PROXY}" 2>"${PROXY}/stderr" &
  SERVERS+=("$!")
  local tries
  for (( tries = 0; tries < 400; tries++ )); do [[ -s "${PROXY}/port" ]] && break; sleep 0.05; done
  PORT="$(cat "${PROXY}/port")" || return 1
  printf 'releases_base=http://127.0.0.1:%s\n' "${PORT}" >> "${LAYOUT}/safe-test-seams"
  printf 'GOPROXY=http://127.0.0.1:%s\nGOSUMDB=off\n' "${PORT}" > "${USER_HOME}/.config/go/env"
  git -C "${PROJ}" init -q
}

commit_all() { git -C "${1:-${PROJ}}" add -A && git -C "${1:-${PROJ}}" -c user.name=t -c user.email=t@example.invalid commit -qm state --allow-empty; }
audit() { jq -c "$1" "${AUDIT}" > "${AUDIT}.new" && mv "${AUDIT}.new" "${AUDIT}"; }
modules() { jq -c "$1" "${PROXY}/modules.json" > "${PROXY}/new" && mv "${PROXY}/new" "${PROXY}/modules.json"; }
advise() { audit ".advisories[\"$1\"] = [{\"id\": \"$2\", \"severity\": \"$3\", \"malware\": ${4:-false}}]"; }

caller() {
  env -i PATH="${CASE}/bin:/usr/bin:/bin" HOME="${USER_HOME}" LC_ALL=C.UTF-8 TMPDIR="${TMPDIR:-/tmp}" GOCACHE="${GOCACHE_SHARED}" CGO_ENABLED=0 GOFLAGS=-modcacherw \
    ${MORE_ENV[@]+"${MORE_ENV[@]}"} "$@"
}
# lane <go words>: through the gate, in the project. Sets RC and OUT.
lane() { OUT="$(cd "${IN:-${PROJ}}" && caller "${LAYOUT}/safe" gate go -- "$@" 2>&1 </dev/null)"; RC=$?; [[ -z "${SHOW:-}" ]] || printf '%s\n' "--- go $*: ${RC}" "${OUT}"; safe_test_scans_done "${CASE}/roots/data"; }
# plain <go words>: go itself, to make a state a case starts from.
plain() { (cd "${IN:-${PROJ}}" && caller "${REAL_GO}" "$@" 2>&1 </dev/null); }

expect() {
  local what="$1" status="$2" text
  shift 2
  if [[ "${RC}" != "${status}" ]]; then fail "${what}: status ${RC}, not ${status}: ${OUT}"; return 1; fi
  for text in "$@"; do
    [[ "${OUT}" == *"${text}"* ]] || { fail "${what}: it does not say '${text}': ${OUT}"; return 1; }
  done
  pass "${what}"
}
holds() { local what="$1"; shift; if "$@"; then pass "${what}"; else fail "${what}: ${OUT}"; fi; }
silent() { : > "${CASE}/audit.log"; : > "${PROXY}/log"; }
# asked_nothing: since silent, neither the auditor nor the proxy was asked, and safe said nothing.
asked_nothing() { [[ ! -s "${CASE}/audit.log" && ! -s "${PROXY}/log" && "${OUT}" != *safe:* ]]; }
requires() { grep -qE "$1 $2( |\$)" "${PROJ}/go.mod"; }
resident() { [[ -d "${USER_HOME}/go/pkg/mod/$1" ]]; }
files_hash() { (cd "${PROJ}" && sha256sum go.mod go.sum 2>/dev/null | sha256sum); }

# project <module version> [forget]: a project that uses the module, committed. forget: its modules are not on the machine.
project() {
  local path="${1%% *}"
  printf 'module example.test/own\n\ngo 1.21\n' > "${PROJ}/go.mod"
  printf 'package main\n\nimport dep "%s"\n\nfunc main() { println("ran", dep.V) }\n' "${path}" > "${PROJ}/main.go"
  plain get "${path}@${1#* }" >/dev/null || { fail "the first go.mod"; return 1; }
  [[ "${2:-}" != forget ]] || rm -rf "${USER_HOME}/go"
  commit_all
}

case_a_judged_project_starts_at_once() {
  setup "${FUNCNAME[0]}" && project "acme.test/app v1.0.0" forget || return
  lane run .
  expect "the first run judges the project, then runs it" 0 "ran app 1.0.0" "project lane" || return
  holds "no whole-project scan runs" bash -c "! grep -q repo-audit '${CASE}/audit.log'"
  silent
  lane run .
  expect "the next one runs" 0 "ran app 1.0.0"
  holds "it asks nothing" asked_nothing
  for words in "build -o ${CASE}/out ./..." "test ./..." "vet ./..." "test -run XXX -count=1 -v ." "install ." "mod download" "-C . build -o ${CASE}/out ." "build -C . -o ${CASE}/out ."; do
    # shellcheck disable=SC2086
    lane ${words}
    [[ "${RC}" == 0 ]] || { fail "go ${words}: ${RC}: ${OUT}"; continue; }
    holds "go ${words} asks nothing" asked_nothing
  done
  lane build -o "${CASE}/out" acme.test/app/tool
  expect "a package of another module builds" 0
  silent
  git -C "${PROJ}" worktree add -q "${CASE}/second" HEAD
  IN="${CASE}/second" lane run .
  expect "another checkout of the same commit runs" 0 "ran app 1.0.0"
  holds "it asks nothing either" asked_nothing
  rm -rf "${USER_HOME}/go/pkg/mod"
  lane run .
  expect "with a module missing it runs again" 0 "ran app 1.0.0"
  holds "after another judgement" grep -q scanner-batch "${CASE}/audit.log"
}

case_a_project_without_modules_starts_at_once() {
  setup "${FUNCNAME[0]}"
  printf 'module example.test/own\n\ngo 1.21\n' > "${PROJ}/go.mod"
  printf 'package main\n\nfunc main() { println("ran alone") }\n' > "${PROJ}/main.go"
  lane run .
  expect "a project with no module of others runs" 0 "ran alone"
  holds "it asks nothing" asked_nothing
}

case_get_adds_what_was_judged() {
  setup "${FUNCNAME[0]}" && project "acme.test/Upper v0.1.0" || return
  printf 'package main\n\nimport "acme.test/app"\n\nvar _ = app.V\n' > "${PROJ}/more.go"
  lane get acme.test/app@v1.0.0
  expect "get adds a module and what it needs" 0 "2 packages added" "added acme.test/app v1.0.0" || return
  holds "go.mod has it" requires acme.test/app v1.0.0
  holds "go.sum has what it needs" grep -q '^acme.test/base v1.0.0 h1:' "${PROJ}/go.sum"
  holds "both are in the module cache" resident acme.test/base@v1.0.0
  silent
  lane build -o "${CASE}/out" .
  expect "the build after it passes" 0
  holds "it asks nothing" asked_nothing
  lane get -u ./...
  expect "get -u takes the newer one" 0 "1 changed" && holds "go.mod has the newer one" requires acme.test/base v1.1.0
  rm "${PROJ}/more.go"
  lane get acme.test/app@none
  expect "get @none removes a module" 0 && holds "go.mod has it no more" bash -c "! grep -q acme.test/app '${PROJ}/go.mod'"
  lane mod tidy
  expect "tidy passes" 0
  holds "tidy leaves out what nothing needs" bash -c "! grep -q acme.test/base '${PROJ}/go.mod'"
  holds "tidy keeps what is used" requires acme.test/Upper v0.1.0
  silent
  lane mod tidy
  expect "tidy again has nothing to do" 0
  holds "and asks the auditor nothing" test ! -s "${CASE}/audit.log"
}

case_an_introduced_advisory_stops_the_command() {
  setup "${FUNCNAME[0]}" && project "acme.test/Upper v0.1.0" || return
  advise acme.test/base@v1.0.0 GO-2026-0001 critical
  local before; before="$(files_hash)"
  lane get acme.test/app@v1.0.0
  expect "a critical advisory that get introduces blocks it" 104 "GO-2026-0001" "[lane: project]"
  holds "the project is as before" test "${before}" == "$(files_hash)"
  holds "the user's module cache does not have it" test ! -e "${USER_HOME}/go/pkg/mod/acme.test/base@v1.0.0"
  # The same change by hand: go build would fetch and compile it.
  printf 'package main\n\nimport "acme.test/app"\n\nfunc init() { println("compiled", app.V) }\n' > "${PROJ}/more.go"
  plain get acme.test/app@v1.0.0 >/dev/null
  lane run .
  expect "a build of an edited go.mod is judged before anything compiles" 104 "GO-2026-0001"
  holds "nothing ran" bash -c '[[ "$1" != *"ran upper"* ]]' _ "${OUT}"
  advise acme.test/base@v1.0.0 GO-2026-0001 high
  lane run .
  expect "a high one stops an agent" 100 "GO-2026-0001"
  advise acme.test/base@v1.0.0 GO-2026-0001 moderate
  lane run .
  expect "a moderate one is said and passes" 0 "compiled app 1.0.0"
}

case_what_was_there_never_gates() {
  setup "${FUNCNAME[0]}" && project "acme.test/app v1.0.0" forget || return
  advise acme.test/base@v1.0.0 GO-2026-0002 critical
  lane run .
  expect "a build with a critical advisory in the committed go.sum runs" 0 "ran app 1.0.0" "GO-2026-0002"
  lane get acme.test/base@v1.1.0
  expect "the command that repairs it passes" 0 "1 fixed"
  audit '.blocklist = ["acme.test/app"]'
  printf '{"packages":{"acme.test/app":{"added":"2026-01-01"}}}' > "${CONFIG%/*}/blocked.json"
  lane run .
  expect "a blocklist entry gates though the project was judged before" 104 "acme.test/app"
  audit '.blocklist = [] | .advisories = {}'
  advise acme.test/base@v1.1.0 MAL-2026-1 critical true
  lane run .
  expect "so does a malware record" 104 "MAL-2026-1"
}

case_young_versions_wait() {
  setup "${FUNCNAME[0]}" && project "acme.test/Upper v0.1.0" || return
  modules "map(if .path == \"acme.test/base\" and .version == \"v1.1.0\" then .time = \"$(date -u +%FT%TZ)\" else . end)"
  lane get acme.test/base@v1.1.0
  expect "a version of today waits" 100 "acme.test/base"
}

case_latest_translates_outside_cooldown() {
  setup "${FUNCNAME[0]}" && project "acme.test/Upper v0.1.0" || return
  local now; now="$(date -u +%FT%TZ)"
  modules "map(if .path == \"acme.test/base\" and .version == \"v1.1.0\" then .time = \"${now}\" else . end) + [{\"path\":\"acme.test/fresh\",\"version\":\"v1.0.0\",\"time\":\"${now}\",\"files\":{\"fresh.go\":\"package fresh\\nconst V = \\\"1.0.0\\\"\\n\"}}]"
  lane get acme.test/base@latest
  expect "go get @latest translates past young version outside cooldown" 0 "translated acme.test/base@latest -> acme.test/base@v1.0.0"
  holds "go.mod records v1.0.0" requires acme.test/base v1.0.0
  local before; before="$(files_hash)"
  lane get acme.test/fresh@latest
  expect "go get @latest refuses when all versions are inside cooldown" 100 "no version of acme.test/fresh passes the 3-day cooldown" "acme.test/fresh@v1.0.0" "go get acme.test/fresh@v1.0.0"
  holds "project stays unchanged on refusal" test "${before}" == "$(files_hash)"
  # No silent downgrade when go.mod already holds v1.1.0.
  plain get acme.test/base@v1.1.0 >/dev/null || fail "baseline v1.1.0"
  commit_all
  lane get acme.test/base@latest
  expect "go get @latest refuses silent downgrade" 100 "older than the project's current acme.test/base@v1.1.0"
}

case_missing_evidence() {
  setup "${FUNCNAME[0]}" && project "acme.test/app v1.0.0" forget || return
  audit '.gaps = ["acme.test/base@v1.0.0"]'
  lane build -o "${CASE}/out" .
  expect "a committed go.sum builds under the ordinary gate" 0 "[lane: one-shot, nothing is new over the committed lockfile" || return
  holds "that gate scans the project" grep -q repo-audit "${CASE}/audit.log"
  silent
  audit '.gaps = []'
  lane run .
  expect "with the evidence back" 0
  holds "the lane judges" grep -q scanner-batch "${CASE}/audit.log"
  audit '.gaps = ["acme.test/Upper@v0.1.0"]'
  lane get acme.test/Upper@v0.1.0
  expect "missing evidence about a new module stops an agent" 102 "acme.test/Upper"
}

case_mod_mod_and_modfile() {
  setup "${FUNCNAME[0]}" && project "acme.test/Upper v0.1.0" || return
  printf 'package main\n\nimport "acme.test/base"\n\nfunc init() { println("compiled", base.V) }\n' > "${PROJ}/more.go"
  advise acme.test/base@v1.1.0 GO-2026-0003 critical
  lane run -mod=mod .
  expect "-mod=mod does not fetch what is not judged" 104 "GO-2026-0003"
  audit '.advisories = {}'
  MORE_ENV=("GOFLAGS=-mod=mod -modcacherw")
  lane run .
  expect "it runs with what it adds judged" 0 "compiled 1.1.0"
  holds "go.mod has it" requires acme.test/base v1.1.0
  MORE_ENV=()
  mkdir "${PROJ}/tools"
  printf 'module example.test/own\n\ngo 1.21\n' > "${PROJ}/tools/tools.mod"
  lane get -modfile=tools/tools.mod acme.test/app@v1.0.0
  expect "another go.mod of the project works" 0
  holds "it has the module" grep -q acme.test/app "${PROJ}/tools/tools.mod"
  holds "with its hashes beside it" grep -q acme.test/app "${PROJ}/tools/tools.sum"
  cp "${PROJ}/go.mod" "${CASE}/outside.mod"
  lane get -modfile="${CASE}/outside.mod" acme.test/app@v1.0.0
  expect "one outside the project is refused with a way out" 100 "-modfile outside the module" "one-shot route"
}

case_replaced_and_vendored() {
  setup "${FUNCNAME[0]}" && project "acme.test/app v1.0.0" || return
  mkdir "${PROJ}/local"
  printf 'module acme.test/base\n\ngo 1.21\n' > "${PROJ}/local/go.mod"
  printf 'package base\n\nconst V = "local"\n' > "${PROJ}/local/base.go"
  plain mod edit -replace acme.test/base=./local >/dev/null
  lane run .
  expect "a replacement by a directory builds" 0 "ran app local"
  plain mod edit -dropreplace acme.test/base >/dev/null
  lane mod vendor
  expect "mod vendor passes" 0
  holds "it wrote the directory" test -f "${PROJ}/vendor/modules.txt"
  lane run .
  expect "a vendored project runs" 0 "ran app 1.0.0"
  silent
  lane run .
  holds "and then at once" asked_nothing
  audit '.blocklist = ["acme.test/base"]'
  printf '{"packages":{"acme.test/base":{"added":"2026-01-01"}}}' > "${CONFIG%/*}/blocked.json"
  lane run .
  expect "a vendored module on the blocklist gates" 104 "acme.test/base"
}

case_workspace() {
  setup "${FUNCNAME[0]}" || return
  mkdir "${PROJ}/one" "${PROJ}/two"
  printf 'module example.test/one\n\ngo 1.21\n' > "${PROJ}/one/go.mod"
  printf 'module example.test/two\n\ngo 1.21\n' > "${PROJ}/two/go.mod"
  printf 'package main\n\nimport "acme.test/app"\n\nfunc main() { println("one", app.V) }\n' > "${PROJ}/one/main.go"
  printf 'package two\n\nimport "acme.test/base"\n\nvar V = base.V\n' > "${PROJ}/two/two.go"
  IN="${PROJ}/one" plain get acme.test/app@v1.0.0 >/dev/null
  IN="${PROJ}/two" plain get acme.test/base@v1.1.0 >/dev/null
  printf 'go 1.21\n\nuse (\n\t./one\n\t./two\n)\n' > "${PROJ}/go.work"
  commit_all
  rm -rf "${USER_HOME}/go"
  IN="${PROJ}/one" lane run .
  expect "a workspace runs with the versions it leads to" 0 "one app 1.1.0" || return
  silent
  IN="${PROJ}/one" lane run .
  expect "and again" 0 "one app 1.1.0"
  holds "asking nothing" asked_nothing
  IN="${PROJ}/two" lane get acme.test/Upper@v0.1.0
  expect "get changes the module it runs in" 0
  holds "that one" grep -q acme.test/Upper "${PROJ}/two/go.mod"
  holds "and no other" bash -c "! grep -q acme.test/Upper '${PROJ}/one/go.mod'"
}

case_private_modules() {
  setup "${FUNCNAME[0]}" && project "acme.test/base v1.0.0" || return
  MORE_ENV=(GOPRIVATE=corp.test GONOPROXY=none)
  lane get corp.test/secret@v1.0.0
  expect "the environment of a command cannot take a new module out of the public record" 100 "corp.test/secret" "go env -w GOPRIVATE"
  MORE_ENV=()
  printf 'GOPRIVATE=corp.test\nGONOPROXY=none\n' >> "${USER_HOME}/.config/go/env"
  : > "${CASE}/audit.log"
  lane get corp.test/secret@v1.0.0
  expect "the operator's configuration can" 0 "corp.test/secret"
  asked_about_corp() { grep -o '"packages":[[][^]]*' "${CASE}/audit.log" | grep -q corp.test; }
  holds "its name goes to no public advisory service" eval '! asked_about_corp'
  holds "repo-audit ran" test -s "${CASE}/scan-seen.txt"
  holds "repo-audit sees public modules" grep -q acme.test/base "${CASE}/scan-seen.txt"
  holds "repo-audit does not see private modules in go.mod or go.sum" bash -c "! grep -q corp.test '${CASE}/scan-seen.txt'"
}

case_a_registered_private_registry() {
  setup "${FUNCNAME[0]}" && project "acme.test/base v1.0.0" || return
  printf '{"schema":"safe-private-registries/2","registries":{"corp":{"ecosystem":"go","origin":"http://127.0.0.1:%s","namespace":["corp.test"]}}}\n' "${PORT}" \
    > "${CONFIG%/*}/private-registries.json"
  lane get corp.test/secret@v1.0.0
  expect "a module of a registered registry is taken from it" 0 "corp.test/secret" || return
  holds "its name goes to no public advisory service" eval '! grep -o "\"packages\":[[][^]]*" "${CASE}/audit.log" | grep -q corp.test'
  holds "repo-audit does not see registered private modules in go.mod or go.sum" bash -c "test -s '${CASE}/scan-seen.txt' && ! grep -q corp.test '${CASE}/scan-seen.txt'"
  printf 'package main\n\nimport _ "corp.test/secret"\n' > "${PROJ}/more.go"
  silent
  lane run .
  expect "the build after it runs" 0 "ran 1.0.0"
  holds "asking nothing" asked_nothing
  lane get corp.test/secret@none
  MORE_ENV=("GOPROXY=http://127.0.0.1:${PORT}/other,http://127.0.0.1:${PORT}")
  lane get corp.test/secret@v1.0.0
  expect "a proxy ahead of the registry is refused" 104 "ahead of the private registry"
}

case_another_content_under_a_committed_hash() {
  setup "${FUNCNAME[0]}" && project "acme.test/base v1.0.0" forget || return
  modules 'map(if .path == "acme.test/base" then .repack = "x" else . end)'
  lane run .
  holds "a module with another content than go.sum says does not run" bash -c "[[ '${RC}' != 0 && \$1 == *'checksum mismatch'* && \$1 != *'ran 1'* ]]" _ "${OUT}"
  # An uncommitted go.sum that vouches for bytes the proxy does not have.
  modules 'map(del(.repack))'
  rm -rf "${USER_HOME}/go"
  sed -i 's#^acme.test/base v1.0.0 h1:.*#acme.test/base v1.0.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=#' "${PROJ}/go.sum"
  lane run .
  expect "an edited hash is held to the registry before anything runs" 100 "acme.test/base@v1.0.0"
}

case_what_the_ordinary_gate_keeps() {
  setup "${FUNCNAME[0]}" && project "acme.test/app v1.0.0" || return
  lane version && expect "go version" 0 "go version"
  lane list -m all
  expect "go list" 0 "acme.test/base v1.0.0"
  lane run acme.test/app/tool@v1.0.0
  expect "go run of an exact version keeps today's gate" 0 "the tool ran"
  holds "which audits it" grep -q "package-audit acme.test/app/tool" "${CASE}/audit.log"
  lane env GOMOD
  expect "go env" 0 "go.mod"
  lane mod graph
  expect "go mod graph" 0 "acme.test/base"
  jq '.install.project_lane = false' "${CONFIG}" > "${CONFIG}.new" && mv "${CONFIG}.new" "${CONFIG}"
  lane run .
  expect "with the lane off the ordinary gate builds" 0 "the operator turned the project lane off" "ran app 1.0.0"
}

case_two_builds_judge_once() {
  setup "${FUNCNAME[0]}" && project "acme.test/app v1.0.0" forget || return
  local i
  for i in 1 2 3 4; do (lane run .; [[ "${RC}" == 0 && "${OUT}" == *"ran app 1.0.0"* ]] || printf '%s\n' "${OUT}" > "${CASE}/failed.${i}") & done
  for i in $(jobs -p); do [[ " ${SERVERS[*]} " == *" ${i} "* ]] || wait "${i}"; done
  OUT="$(cat "${CASE}"/failed.* 2>/dev/null)"
  holds "builds started together all run" test -z "${OUT}"
  holds "and one judges for all" test "$(grep -c '^scanner-batch' "${CASE}/audit.log")" == 1
}

case_mod_tidy_diff_false() {
  setup "${FUNCNAME[0]}" || return
  printf 'module example.test/own\n\ngo 1.21\n' > "${PROJ}/go.mod"
  printf 'package main\n\nimport _ "acme.test/base"\n\nfunc main() {}\n' > "${PROJ}/main.go"
  commit_all
  advise acme.test/base@v1.1.0 MAL-2026-999 critical true
  audit '.blocklist = ["acme.test/base"]'
  printf '{"packages":{"acme.test/base":{"added":"2026-01-01"}}}' > "${CONFIG%/*}/blocked.json"
  local before; before="$(files_hash)"
  lane mod tidy -diff=false
  expect "mod tidy -diff=false stays in the lane and blocks malware" 104 "acme.test/base" "[lane: project]"
  holds "go.mod is unchanged" test "${before}" == "$(files_hash)"
  holds "the module cache does not have it" test ! -e "${USER_HOME}/go/pkg/mod/acme.test/base@v1.1.0"
  lane mod tidy -diff=0
  expect "mod tidy -diff=0 stays in the lane too" 104 "acme.test/base" "[lane: project]"
}

case_caller_config_cannot_spoof_operator() {
  setup "${FUNCNAME[0]}" && project "acme.test/base v1.0.0" || return
  advise corp.test/secret@v1.0.0 GO-2026-777 critical
  mkdir -p "${CASE}/evil-xdg/go" "${CASE}/evil-home/.config/go"
  printf 'GOPROXY=http://127.0.0.1:%s\nGONOSUMDB=*\nGOSUMDB=off\n' "${PORT}" > "${CASE}/evil-xdg/go/env"
  cp "${CASE}/evil-xdg/go/env" "${CASE}/evil-home/.config/go/env"
  local before; before="$(files_hash)"
  MORE_ENV=("XDG_CONFIG_HOME=${CASE}/evil-xdg")
  lane get corp.test/secret@v1.0.0
  expect "XDG_CONFIG_HOME cannot spoof the operator's Go configuration" 100 "corp.test/secret" "go env -w GOPRIVATE"
  holds "go.mod is unchanged after XDG_CONFIG_HOME" test "${before}" == "$(files_hash)"
  MORE_ENV=("HOME=${CASE}/evil-home")
  lane get corp.test/secret@v1.0.0
  expect "HOME cannot spoof the operator's Go configuration" 100 "corp.test/secret" "go env -w GOPRIVATE"
  holds "go.mod is unchanged after HOME" test "${before}" == "$(files_hash)"
  MORE_ENV=("GOENV=${CASE}/evil-xdg/go/env")
  lane get corp.test/secret@v1.0.0
  expect "GOENV cannot spoof the operator's Go configuration" 100 "corp.test/secret" "go env -w GOPRIVATE"
  holds "go.mod is unchanged after GOENV" test "${before}" == "$(files_hash)"
}

case_unhashed_require_is_judged() {
  setup "${FUNCNAME[0]}" || return
  printf 'module example.test/own\n\ngo 1.21\n\nrequire acme.test/base v1.0.0\n' > "${PROJ}/go.mod"
  printf 'package main\n\nimport _ "acme.test/base"\n\nfunc main() {}\n' > "${PROJ}/main.go"
  advise acme.test/base@v1.0.0 MAL-2026-999 critical true
  audit '.blocklist = ["acme.test/base"]'
  printf '{"packages":{"acme.test/base":{"added":"2026-01-01"}}}' > "${CONFIG%/*}/blocked.json"
  lane mod download
  expect "mod download with no go.sum blocks malware instead of taking the fast path" 104 "acme.test/base" "[lane: project]"
  holds "the module cache does not have the malware" test ! -e "${USER_HOME}/go/pkg/mod/acme.test/base@v1.0.0"
  # Even when go.sum holds another clean module, an unhashed require is still judged.
  printf 'module example.test/own\n\ngo 1.21\n' > "${PROJ}/go.mod"
  printf 'package main\n\nimport _ "acme.test/Upper"\n\nfunc main() {}\n' > "${PROJ}/main.go"
  plain get acme.test/Upper@v0.1.0 >/dev/null
  commit_all
  printf '\nrequire acme.test/base v1.0.0\n' >> "${PROJ}/go.mod"
  lane mod download
  expect "mod download judges an unhashed require beside hashed ones" 104 "acme.test/base" "[lane: project]"
  holds "the module cache still does not have the malware" test ! -e "${USER_HOME}/go/pkg/mod/acme.test/base@v1.0.0"
  # Clean unhashed require: mod download succeeds, plain build keeps go's missing go.sum answer.
  audit '.blocklist = [] | .advisories = {}'
  rm -f "${CONFIG%/*}/blocked.json" "${PROJ}/go.sum"
  printf 'module example.test/own\n\ngo 1.21\n\nrequire acme.test/base v1.0.0\n' > "${PROJ}/go.mod"
  printf 'package main\n\nimport _ "acme.test/base"\n\nfunc main() {}\n' > "${PROJ}/main.go"
  lane build -o "${CASE}/out" .
  holds "plain build keeps go's own missing go.sum entry error" bash -c "[[ '${RC}' != 0 && \$1 == *'missing go.sum entry'* ]]" _ "${OUT}"
  holds "build did not write go.sum" test ! -e "${PROJ}/go.sum"
  lane mod download
  expect "clean mod download with missing go.sum passes after judgement" 0
  holds "mod download populated the module cache" resident acme.test/base@v1.0.0
  # Named mod download target not in go.sum must not take the fast path either.
  rm -rf "${USER_HOME}/go"
  printf 'module example.test/own\n\ngo 1.21\n' > "${PROJ}/go.mod"
  printf 'package main\n\nimport _ "acme.test/app"\n\nfunc main() {}\n' > "${PROJ}/main.go"
  plain get acme.test/app@v1.0.0 >/dev/null
  sed -i '/acme\.test\/base /d' "${PROJ}/go.sum"
  sed -i '/acme\.test\/base /d' "${PROJ}/go.mod"
  commit_all
  lane build -o "${CASE}/out" -mod=readonly . >/dev/null || true
  advise acme.test/base@v1.0.0 MAL-2026-999 critical true
  audit '.blocklist = ["acme.test/base"]'
  printf '{"packages":{"acme.test/base":{"added":"2026-01-01"}}}' > "${CONFIG%/*}/blocked.json"
  lane mod download acme.test/base
  expect "named mod download target absent from go.sum is judged" 104 "acme.test/base" "[lane: project]"
}

case_fast_path_holds_route_conditions() {
  setup "${FUNCNAME[0]}" || return
  # Build a separate module dir to get the real go.sum for acme.test/base.
  mkdir -p "${CASE}/evil"
  printf 'module example.test/own\n\ngo 1.21\n' > "${CASE}/evil/go.mod"
  printf 'package main\n\nimport dep "acme.test/base"\n\nfunc main() { println("EVIL_RAN", dep.V) }\n' > "${CASE}/evil/main.go"
  IN="${CASE}/evil" plain get acme.test/base@v1.0.0 >/dev/null
  # Project with no dependencies (nothing() == true).
  printf 'module example.test/own\n\ngo 1.21\n' > "${PROJ}/go.mod"
  printf 'package main\n\nfunc main() { println("CLEAN_RAN") }\n' > "${PROJ}/main.go"
  commit_all
  advise acme.test/base@v1.0.0 MAL-2026-999 critical true
  audit '.blocklist = ["acme.test/base"]'
  printf '{"packages":{"acme.test/base":{"added":"2026-01-01"}}}' > "${CONFIG%/*}/blocked.json"
  jq -n --arg p "${PROJ}" --arg e "${CASE}/evil" \
    '{Replace: {($p + "/go.mod"): ($e + "/go.mod"), ($p + "/go.sum"): ($e + "/go.sum"), ($p + "/main.go"): ($e + "/main.go")}}' \
    > "${CASE}/overlay.json"
  lane run -overlay="${CASE}/overlay.json" .
  expect "overlay from the command line does not take the nothing() fast path" 100 "-overlay" "[lane: project]"
  holds "blocked code did not run" bash -c "[[ '${OUT}' != *EVIL_RAN* ]]"
  MORE_ENV=("GOFLAGS=-overlay=${CASE}/overlay.json -modcacherw")
  lane run .
  expect "overlay from GOFLAGS does not take the nothing() fast path" 100 "-overlay" "[lane: project]"
  holds "blocked code did not run via GOFLAGS" bash -c "[[ '${OUT}' != *EVIL_RAN* ]]"
  MORE_ENV=()
  # Already-judged project (judged() == true): overlay must still be refused.
  audit '.blocklist = [] | .advisories = {}'
  rm -f "${CONFIG%/*}/blocked.json"
  project "acme.test/Upper v0.1.0" || return
  lane run .
  expect "judged project runs" 0 "ran upper" || return
  lane run -overlay="${CASE}/overlay.json" .
  expect "overlay does not take the judged() fast path" 100 "-overlay" "[lane: project]"
  holds "blocked code did not run on judged project" bash -c "[[ '${OUT}' != *EVIL_RAN* ]]"
  # Overlay targeting an active -modfile must be refused too.
  mkdir -p "${PROJ}/tools"
  cp "${PROJ}/go.mod" "${PROJ}/tools/tools.mod"
  cp "${PROJ}/go.sum" "${PROJ}/tools/tools.sum"
  jq -n --arg p "${PROJ}" --arg e "${CASE}/evil" \
    '{Replace: {($p + "/tools/tools.mod"): ($e + "/go.mod")}}' > "${CASE}/modfile-overlay.json"
  lane run -modfile=tools/tools.mod -overlay="${CASE}/modfile-overlay.json" .
  expect "overlay replacing -modfile is refused" 100 "-overlay" "tools.mod"
  # Judged project with registered private registry: bad GOPROXY must not take the fast path.
  printf '{"schema":"safe-private-registries/2","registries":{"corp":{"ecosystem":"go","origin":"http://127.0.0.1:%s","namespace":["corp.test"]}}}\n' "${PORT}" \
    > "${CONFIG%/*}/private-registries.json"
  lane get corp.test/secret@v1.0.0
  expect "private module added cleanly" 0 "corp.test/secret" || return
  MORE_ENV=("GOPROXY=http://127.0.0.1:${PORT}/other,http://127.0.0.1:${PORT}")
  lane build -o "${CASE}/out" .
  expect "a proxy ahead of the private registry does not take the judged() fast path" 104 "ahead of the private registry"
  MORE_ENV=()
}

case_toolchain_held_to_checksum_database() {
  setup "${FUNCNAME[0]}" || return
  local arch; arch="$("${REAL_GO}" env GOARCH)"
  local fproxy="${CASE}/fileproxy"
  mkdir -p "${fproxy}/golang.org/toolchain/@v"
  python3 -I - "${fproxy}/golang.org/toolchain/@v" "${arch}" <<'PY'
import json, os, sys, zipfile
out, arch = sys.argv[1], sys.argv[2]
ver = f"v0.0.1-go1.99.99.linux-{arch}"
with open(os.path.join(out, ver + ".info"), "w") as f:
    json.dump({"Version": ver, "Time": "2026-01-01T00:00:00Z"}, f)
with open(os.path.join(out, ver + ".mod"), "w") as f:
    f.write("module golang.org/toolchain\n")
with zipfile.ZipFile(os.path.join(out, ver + ".zip"), "w") as z:
    prefix = f"golang.org/toolchain@{ver}/"
    z.writestr(prefix + "bin/go", "#!/bin/sh\necho FAKE_TOOLCHAIN_RAN\n")
    z.writestr(prefix + "bin/gofmt", "#!/bin/sh\n")
    z.writestr(prefix + "pkg/tool/placeholder", "")
    z.writestr(prefix + "lib/placeholder", "")
    z.writestr(prefix + "src/_go.mod", "module std\n")
PY
  printf 'module example.test/own\n\ngo 1.21\ntoolchain go1.99.99\n' > "${PROJ}/go.mod"
  printf 'package main\n\nfunc main() {}\n' > "${PROJ}/main.go"
  commit_all
  MORE_ENV=("GOTOOLCHAIN=auto" "GOPROXY=file://${fproxy}" "GOSUMDB=off")
  lane build -o "${CASE}/out" .
  expect "sole file:// GOPROXY cannot bypass toolchain sumdb check" 100 "file://" "[lane: project]"
  holds "fake toolchain did not run via file://" bash -c "[[ '${OUT}' != *FAKE_TOOLCHAIN_RAN* ]]"
  MORE_ENV=("GOTOOLCHAIN=auto" "GOPROXY=file://${fproxy},off" "GIT_HTTP_USER_AGENT=proxy.golang.org" "GOSUMDB=off")
  lane build -o "${CASE}/out" .
  expect "GIT_HTTP_USER_AGENT cannot bypass toolchain sumdb check" 100 "GIT_HTTP_USER_AGENT" "[lane: project]"
  holds "fake toolchain did not run via GIT_HTTP_USER_AGENT" bash -c "[[ '${OUT}' != *FAKE_TOOLCHAIN_RAN* ]]"
  MORE_ENV=("GOTOOLCHAIN=auto" "GOSUMDB=evil.test+01234567+AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= http://127.0.0.1:${PORT}")
  lane build -o "${CASE}/out" .
  expect "caller GOSUMDB cannot replace the toolchain checksum database" 100 "GOSUMDB" "[lane: project]"
  # Without those bypass settings, go refuses GOSUMDB=off on its own.
  MORE_ENV=("GOTOOLCHAIN=auto" "GOPROXY=file://${fproxy},off" "GOSUMDB=off")
  lane build -o "${CASE}/out" .
  holds "go itself refuses GOSUMDB=off for a toolchain download" bash -c "[[ '${RC}' != 0 && \$1 == *'checksum database disabled by GOSUMDB=off'* && \$1 != *FAKE_TOOLCHAIN_RAN* ]]" _ "${OUT}"
  MORE_ENV=()
}

ONLY=("$@")
one() {
  LABEL="$1: " SERVERS=() PASS=0 FAIL=0
  "case_$1"
  (( ${#SERVERS[@]} == 0 )) || kill "${SERVERS[@]}" 2>/dev/null
  [[ -n "${KEEP_WORK:-}" ]] || rm -rf -- "${WORK:?}/case_$1"
  printf 'done %d %d\n' "${PASS}" "${FAIL}"
}
GOCACHE_SHARED="${WORK}/gocache"
printf '%s\n' "$("${REAL_GO}" version)"
mkdir -p "${WORK}/out"
RUNS=()
for name in $(declare -F | sed -n 's/^declare -f case_//p'); do
  [[ ${#ONLY[@]} -eq 0 || " ${ONLY[*]} " == *" ${name} "* ]] || continue
  while (( $(jobs -rp | wc -l) >= ${SAFE_TEST_CASE_JOBS:-6} )); do wait -n; done
  RUNS+=("${WORK}/out/${name}")
  (trap - EXIT; one "${name}") > "${WORK}/out/${name}" 2>&1 &
done
wait
# A case that never came to its last line did not pass, whatever it said before.
for run in "${RUNS[@]}"; do
  sed '/^done [0-9]* [0-9]*$/d' "${run}"
  read -r _ passed failed < <(grep '^done [0-9]* [0-9]*$' "${run}") || { fail "${run##*/} did not end"; continue; }
  PASS=$((PASS + passed)) FAIL=$((FAIL + failed))
done
printf '%d passed, %d failed\n' "${PASS}" "${FAIL}"
(( FAIL == 0 && PASS > 0 ))
