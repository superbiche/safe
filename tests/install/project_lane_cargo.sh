#!/usr/bin/env bash
# Hermetic suite: the project lane for Cargo, with the machine's own cargo and rustc.
#
# cargo runs for real, and compiles. It keeps its public registry: tests/lib/fake_crates.py answers for crates.io behind the HTTPS proxy of
# tests/lib/https_front.py, so no request leaves the machine. The auditor is a stand-in that answers what a case gives it. A command starts at the
# compiled gate (`safe gate cargo`), as the wrapper runs it, so that a command the lane hands over ends in the ordinary gate. No case has an
# operator's terminal.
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

for bin in jq python3 git openssl cc; do
  command -v "${bin}" >/dev/null 2>&1 || { printf 'SKIP: missing %s\n' "${bin}"; exit 0; }
done
# shellcheck source=tests/lib/safe-core.sh
source "${ROOT}/tests/lib/safe-core.sh"
REAL_CARGO="$(real_tool cargo)" && RUSTC="$(real_tool rustc)" || { printf 'SKIP: no cargo and rustc on this machine\n'; exit 0; }
WORK="$(mktemp -d "${TMPDIR:-/tmp}/safe-lane-cargo.XXXXXX")" || exit 1
finish() { [[ -n "${KEEP_WORK:-}" ]] || rm -rf -- "${WORK}"; }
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
      -extfile <(printf 'basicConstraints=CA:FALSE\nsubjectAltName=DNS:index.crates.io,DNS:static.crates.io,DNS:crates.io,DNS:alt.acme.test\n')
} >/dev/null 2>&1 || { fail "no certificate"; exit 1; }
TLS="${WORK}"

CRATES='[
  {"name": "acme-base", "vers": "1.0.0", "files": {"src/lib.rs": "pub const V: &str = \"1.0.0\";"}},
  {"name": "acme-base", "vers": "1.1.0", "files": {"src/lib.rs": "pub const V: &str = \"1.1.0\";"}},
  {"name": "acme-app", "vers": "1.0.0", "deps": [{"name": "acme-base", "req": "1"}], "files": {"src/lib.rs": "pub fn v() -> String { format!(\"app {}\", acme_base::V) }"}},
  {"name": "acme-small", "vers": "0.1.0", "files": {"src/lib.rs": "pub const V: &str = \"small\";"}},
  {"name": "acme-script", "vers": "1.0.0", "files": {"build.rs": "fn main() { std::fs::write(std::env::var(\"SCRIPT_RAN\").unwrap(), \"\").unwrap(); }"}}
]'

await() { local tries; for (( tries = 0; tries < 400; tries++ )); do [[ -s "$1" ]] && return 0; sleep 0.05; done; return 1; }

# setup <case>: a layout, a registry and an empty project. Sets CASE, LAYOUT, PROJ, USER_HOME, CONFIG, AUDIT, REG.
setup() {
  CASE="${WORK}/$1" PROJ="${WORK}/$1/project" USER_HOME="${WORK}/$1/home" CONFIG="${WORK}/$1/roots/config/run/config.json" AUDIT="${WORK}/$1/audit.json"
  REG="${WORK}/$1/registry" MORE_ENV=()
  mkdir -p "${PROJ}" "${USER_HOME}" "${CONFIG%/*}" "${REG}" "${CASE}/bin"
  printf '{"install":{"cooldown_days":3}}\n' > "${CONFIG}"
  ln -s "${REAL_CARGO}" "${CASE}/bin/cargo"
  LAYOUT="$(safe_test_layout "${ROOT}" "${CASE}/layout" --operator-home "${USER_HOME}" --roots-under "${CASE}/roots")" || return 1
  printf '%s' "${CRATES}" > "${REG}/crates.json"
  printf '{"advisories":{},"blocklist":[],"gaps":[],"critical":0}' > "${AUDIT}"
  rm -f -- "${LAYOUT}/safe-audit"
  {
    printf '#!/usr/bin/bash\nknown=%q\nlog=%q\n' "${AUDIT}" "${CASE}/audit.log"
    cat <<'STUB'
result=""
while :; do case "${1:-}" in --no-init|--socket-consent) shift ;; --result-out) result="$2"; shift 2 ;; --artifact-lockfile|--scratch|--socket-budget|--fresh-budget) shift 2 ;; *) break ;; esac; done
printf '%s\n' "$*" >> "${log}"
case "$1" in
  scanner-batch)
    [[ "$2 $3" == "--ecosystem cargo" ]] || exit 9
    /usr/bin/tee -a "${log}" | /usr/bin/jq -c --slurpfile known "${known}" '$known[0] as $k | {schema_version: 1, policy: {block_severities: ["critical"]},
      blocklist: [.blocklist_names[]? as $n | $k.blocklist[] | select(. == $n) | {name: ., reason: "blocked by the operator"}],
      identities: [.packages[] | (.name + "@" + .version) as $id | {name, version, advisories: ($k.advisories[$id] // []),
        coverage: (if ($k.gaps | index($id)) then "missing" else "complete" end), gap: (if ($k.gaps | index($id)) then "the advisory database did not answer" else "" end)}]}' ;;
  package-audit)
    /usr/bin/jq -c '{schema_version: 1, roots: [.roots[]? | {name, version, outcome: "clear", gate_exit: 0, line: "PASS (score=95)", causes: [], cached: false}], cached_blocks: [], cache_gap: ""}' ;;
  repo-audit)
    while (( $# )); do [[ "$1" == --result-out ]] && result="$2"; shift; done
    [[ -z "${result}" ]] || /usr/bin/jq -c '{schema_version: 2, audit_totals: {critical: .critical, by_ecosystem: {rust: .critical}}}' "${known}" > "${result}" ;;
  lane-acceptances) printf '{"schema_version":1,"acceptances":[]}\n' ;;
  lane-revoke) printf '{"revoked":[]}\n' ;;
esac
STUB
  } > "${LAYOUT}/safe-audit"
  chmod +x "${LAYOUT}/safe-audit"
  python3 -I "${ROOT}/tests/lib/fake_crates.py" "${REG}" 2>"${REG}/stderr" &
  SERVERS+=("$!")
  await "${REG}/port" || return 1
  python3 -I "${ROOT}/tests/lib/https_front.py" "${TLS}/cert.pem" "${TLS}/key.pem" "$(cat "${REG}/port")" "${REG}/front.port" "${REG}/log" 2>/dev/null &
  SERVERS+=("$!")
  await "${REG}/front.port" || return 1
  printf 'releases_base=http://127.0.0.1:%s\n' "$(cat "${REG}/port")" >> "${LAYOUT}/safe-test-seams"
  : > "${REG}/log"
  git -C "${PROJ}" init -q
}

commit_all() { git -C "${1:-${PROJ}}" add -A && git -C "${1:-${PROJ}}" -c user.name=t -c user.email=t@example.invalid commit -qm state --allow-empty; }
audit() { jq -c "$1" "${AUDIT}" > "${AUDIT}.new" && mv "${AUDIT}.new" "${AUDIT}"; }
crates() { jq -c "$1" "${REG}/crates.json" > "${REG}/new" && mv "${REG}/new" "${REG}/crates.json"; }
advise() { audit ".advisories[\"$1\"] = [{\"id\": \"$2\", \"severity\": \"$3\", \"malware\": ${4:-false}}]"; }

caller() {
  env -i PATH="${CASE}/bin:/usr/bin:/bin" HOME="${USER_HOME}" LC_ALL=C.UTF-8 TMPDIR="${TMPDIR:-/tmp}" CARGO_TERM_COLOR=never RUSTC="${RUSTC}" CARGO_INCREMENTAL=0 \
    CARGO_HTTP_PROXY="http://127.0.0.1:$(cat "${REG}/front.port")" CARGO_HTTP_CAINFO="${TLS}/ca.pem" SCRIPT_RAN="${CASE}/script-ran" ${MORE_ENV[@]+"${MORE_ENV[@]}"} "$@"
}
# lane <cargo words>: through the gate, in the project. Sets RC and OUT.
lane() { OUT="$(cd "${IN:-${PROJ}}" && caller "${LAYOUT}/safe" gate cargo -- "$@" 2>&1 </dev/null)"; RC=$?; [[ -z "${SHOW:-}" ]] || printf '%s\n' "--- cargo $*: ${RC}" "${OUT}"; safe_test_scans_done "${CASE}/roots/data"; }
# plain <cargo words>: cargo itself, to make a state a case starts from.
plain() { (cd "${IN:-${PROJ}}" && caller "${REAL_CARGO}" "$@" 2>&1 </dev/null); }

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
silent() { : > "${CASE}/audit.log"; : > "${REG}/log"; }
# asked_nothing: since silent, neither the auditor nor the registry was asked, and safe said nothing.
asked_nothing() { [[ ! -s "${CASE}/audit.log" && ! -s "${REG}/log" && "${OUT}" != *safe:* ]]; }
judged() { grep -q '^scanner-batch' "${CASE}/audit.log"; }
locked() { grep -A1 "^name = \"$1\"" "${PROJ}/Cargo.lock" | grep -q "version = \"$2\""; }
files_hash() { (cd "${PROJ}" && sha256sum Cargo.toml Cargo.lock 2>/dev/null | sha256sum); }

# project <crate> <version> <rust expression> [forget]: a project that uses the crate, committed. forget: no crate is on the machine.
project() {
  mkdir -p "${PROJ}/src"
  printf '[package]\nname = "own"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\n%s = "%s"\n' "$1" "$2" > "${PROJ}/Cargo.toml"
  printf 'fn main() { println!("ran {}", %s); }\n' "$3" > "${PROJ}/src/main.rs"
  printf 'target\n' > "${PROJ}/.gitignore"
  plain fetch >/dev/null || { fail "the first Cargo.lock"; return 1; }
  [[ "${4:-}" != forget ]] || rm -rf "${USER_HOME}/.cargo"
  commit_all
}

case_a_judged_project_starts_at_once() {
  setup "${FUNCNAME[0]}" && project acme-app 1.0.0 'acme_app::v()' forget || return
  lane run
  expect "the first run judges the project, then runs it" 0 "ran app 1.1.0" "project lane" || return
  holds "no whole-project scan runs" bash -c "! grep -q repo-audit '${CASE}/audit.log'"
  silent
  lane run
  expect "the next one runs" 0 "ran app 1.1.0"
  holds "it asks nothing" asked_nothing
  for words in "build" "b --release" "check --all-targets" "test --workspace" "run -q -- --locked" "build --locked" "build --frozen" "fetch" "build --manifest-path Cargo.toml"; do
    # shellcheck disable=SC2086
    lane ${words}
    [[ "${RC}" == 0 ]] || { fail "cargo ${words}: ${RC}: ${OUT}"; continue; }
    holds "cargo ${words} asks nothing" asked_nothing
  done
  git -C "${PROJ}" worktree add -q "${CASE}/second" HEAD
  IN="${CASE}/second/src" lane run
  expect "another checkout of the same commit runs" 0 "ran app 1.1.0"
  holds "it asks nothing either" asked_nothing
  sed -i 's/^version = "0.1.0"/version = "0.2.0"/' "${PROJ}/Cargo.toml"
  lane build
  expect "a new version of the project itself builds" 0 && holds "Cargo.lock has it" locked own 0.2.0
  rm -rf "${USER_HOME}/.cargo/registry"
  silent
  lane run
  expect "with the crates gone it runs again" 0 "ran app 1.1.0"
}

case_an_introduced_advisory_stops_the_command() {
  setup "${FUNCNAME[0]}" && project acme-small 0.1.0 'acme_small::V' || return
  advise acme-script@1.0.0 RUSTSEC-2026-0001 critical
  local before; before="$(files_hash)"
  lane add acme-script@1.0.0
  expect "a critical advisory that add introduces blocks it" 104 "RUSTSEC-2026-0001" "[lane: project]"
  holds "the project is as before" test "${before}" == "$(files_hash)"
  # The same change by hand: cargo build would fetch the crate and run its build script.
  printf 'acme-script = "1"\n' >> "${PROJ}/Cargo.toml"
  lane build
  expect "a build of an edited manifest is judged before anything compiles" 104 "RUSTSEC-2026-0001"
  holds "no build script ran" test ! -e "${CASE}/script-ran"
  holds "the crate was not fetched" bash -c "! grep -q 'acme-script/1.0.0/download' '${REG}/log'"
  plain update --workspace >/dev/null
  lane build --locked
  expect "with an edited Cargo.lock too" 104 "RUSTSEC-2026-0001"
  advise acme-script@1.0.0 RUSTSEC-2026-0001 high
  lane build
  expect "a high one stops an agent" 100 "RUSTSEC-2026-0001"
  advise acme-script@1.0.0 RUSTSEC-2026-0001 moderate
  lane build
  expect "a moderate one is said and passes" 0
  holds "the build is the user's own: its scripts run" test -e "${CASE}/script-ran"
}

case_a_refusal_names_a_version_that_passes() {
  setup "${FUNCNAME[0]}" && project acme-small 0.1.0 'acme_small::V' || return
  advise acme-base@1.1.0 RUSTSEC-2026-0003 critical
  lane add acme-base@1.1.0
  expect "the refusal has the command to run instead" 104 "RUSTSEC-2026-0003" "cargo add acme-base@=1.0.0" || return
  lane add acme-base@=1.0.0
  expect "that command passes" 0 && holds "Cargo.lock has that version" locked acme-base 1.0.0
}

case_add_update_and_remove() {
  setup "${FUNCNAME[0]}" && project acme-small 0.1.0 'acme_small::V' || return
  lane add acme-app@1.0.0
  expect "add takes a crate and what it needs" 0 "2 packages added" "Adding acme-app v1.0.0" || return
  holds "the manifest has it" grep -q '^acme-app = "1.0.0"' "${PROJ}/Cargo.toml"
  holds "Cargo.lock has what it needs" locked acme-base 1.1.0
  silent
  lane check
  expect "the build after it passes" 0
  holds "the auditor is not asked again" bash -c "! grep -q . '${CASE}/audit.log'"
  lane update acme-base --precise 1.0.0
  expect "update --precise passes" 0 "1 changed" && holds "Cargo.lock has that version" locked acme-base 1.0.0
  lane update
  expect "update takes the newer one" 0 && holds "Cargo.lock has it" locked acme-base 1.1.0
  silent
  lane update
  expect "update again has nothing to do" 0
  holds "and asks the auditor nothing" test ! -s "${CASE}/audit.log"
  lane remove acme-app
  expect "remove passes" 0 && holds "nothing of it stays" bash -c "! grep -q acme-app '${PROJ}/Cargo.toml' '${PROJ}/Cargo.lock'"
  rm "${PROJ}/Cargo.lock"
  lane generate-lockfile
  expect "generate-lockfile passes" 0 && holds "Cargo.lock is there" locked acme-small 0.1.0
}

case_what_was_there_never_gates() {
  setup "${FUNCNAME[0]}" && project acme-app 1.0.0 'acme_app::v()' || return
  plain update acme-base --precise 1.0.0 >/dev/null; commit_all
  advise acme-base@1.0.0 RUSTSEC-2026-0002 critical
  lane run
  expect "a build with a critical advisory in the committed Cargo.lock runs" 0 "ran app 1.0.0" "RUSTSEC-2026-0002"
  lane update acme-base
  expect "the command that repairs it passes" 0 "1 fixed"
  audit '.blocklist = ["acme-app"]'
  printf '{"packages":{"acme-app":{"added":"2026-01-01"}}}' > "${CONFIG%/*}/blocked.json"
  lane run
  expect "a blocklist entry gates though the project was judged before" 104 "acme-app"
}

case_young_versions_wait() {
  setup "${FUNCNAME[0]}" && project acme-small 0.1.0 'acme_small::V' || return
  crates "map(if .name == \"acme-base\" and .vers == \"1.1.0\" then .time = \"$(date -u +%FT%TZ)\" else . end)"
  lane add acme-base@=1.1.0
  expect "a version of today waits" 100 "acme-base"
  if printf '1.100.0\n%s\n' "$("${REAL_CARGO}" --version | cut -d' ' -f2)" | sort -CV; then
    lane add acme-base@1
    expect "without an exact version cargo takes an older one" 0 && holds "Cargo.lock has the older one" locked acme-base 1.0.0
  fi
}

case_latest_translates_outside_cooldown() {
  setup "${FUNCNAME[0]}" && project acme-small 0.1.0 'acme_small::V' || return
  local now; now="$(date -u +%FT%TZ)"
  crates "map(if .name == \"acme-base\" and .vers == \"1.1.0\" then .time = \"${now}\" else . end) + [{\"name\":\"acme-fresh\",\"vers\":\"0.1.0\",\"time\":\"${now}\",\"files\":{\"src/lib.rs\":\"pub const V: u8 = 1;\\n\"}}]"
  lane add acme-base
  expect "bare cargo add translates past young version outside cooldown" 0 "translated acme-base -> acme-base@=1.0.0" "exact pin selected for Cargo.toml"
  holds "Cargo.lock locks 1.0.0" locked acme-base 1.0.0
  git -C "${PROJ}" checkout -q -- .
  # Bare fallback preserves an existing constraint in Cargo.toml (never overwrites with @=).
  plain add acme-base@^1.0 >/dev/null || fail "baseline ^1.0"
  sed -i 's/acme-base = "1\.1\.0"/acme-base = "^1.0"/' "${PROJ}/Cargo.toml"
  commit_all
  lane add acme-base
  holds "bare cargo add does not silently clobber existing Cargo.toml constraint" grep -Fq 'acme-base = "^1.0"' "${PROJ}/Cargo.toml"
  [[ "${OUT}" != *"translated acme-base -> acme-base@=1.0.0"* ]] && pass "bare cargo add skipped translation for existing manifest constraint" || fail "translated despite existing constraint: ${OUT}"
  git -C "${PROJ}" reset --hard -q HEAD~1
  lane add acme-base@latest
  expect "explicit @latest translates past young version outside cooldown" 0 "translated acme-base@latest -> acme-base@=1.0.0"
  holds "Cargo.lock locks 1.0.0 for @latest" locked acme-base 1.0.0
  local before; before="$(files_hash)"
  lane add acme-fresh
  expect "bare cargo add refuses when all versions are inside cooldown" 100 "no version of acme-fresh passes the 3-day cooldown" "acme-fresh@0.1.0" "cargo add acme-fresh@=0.1.0"
  holds "project stays unchanged on refusal" test "${before}" == "$(files_hash)"
  # Prerelease-only crate: never auto-selected by @latest or bare add, while deliberate exact pin works.
  crates '. + [{"name":"acme-preview","vers":"2.0.0-alpha.1","files":{"src/lib.rs":"pub const V: u8 = 1;\n"}}]'
  before="$(files_hash)"
  lane add acme-preview@latest
  expect "@latest refuses prerelease-only crate" 100 "no stable version of acme-preview" "acme-preview@=2.0.0-alpha.1"
  holds "project unchanged on @latest prerelease refusal" test "${before}" == "$(files_hash)"
  lane add acme-preview
  expect "bare cargo add refuses prerelease-only crate" 100 "no stable version of acme-preview"
  holds "project unchanged on bare prerelease refusal" test "${before}" == "$(files_hash)"
  lane add acme-preview@=2.0.0-alpha.1
  expect "deliberate exact prerelease pin still installs" 0
  holds "Cargo.lock locks deliberate prerelease 2.0.0-alpha.1" locked acme-preview 2.0.0-alpha.1
  # No silent downgrade when baseline Cargo.lock already holds 1.1.0.
  git -C "${PROJ}" checkout -q -- .
  plain add acme-base@=1.1.0 >/dev/null || fail "baseline 1.1.0"
  commit_all
  lane add acme-base@latest
  expect "cargo add @latest refuses silent downgrade" 100 "older than the project's current acme-base@1.1.0"
}

case_missing_evidence() {
  setup "${FUNCNAME[0]}" && project acme-app 1.0.0 'acme_app::v()' || return
  audit '.gaps = ["acme-base@1.1.0"]'
  lane build
  expect "a committed Cargo.lock builds under the ordinary gate" 0 "[lane: one-shot, nothing is new over the committed lockfile" || return
  holds "that gate scans the project" grep -q repo-audit "${CASE}/audit.log"
  audit '.gaps = ["acme-small@0.1.0"]'
  lane add acme-small
  expect "missing evidence about a new crate stops an agent" 102 "acme-small"
}

case_another_digest_than_the_registry() {
  setup "${FUNCNAME[0]}" && project acme-app 1.0.0 'acme_app::v()' || return
  sed -i '0,/^checksum = .*/s//checksum = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"/' "${PROJ}/Cargo.lock"
  lane build --locked
  expect "an edited digest is held to the index" 100 "another digest"
  lane build
  expect "cargo holds it to the index too when it reads Cargo.lock again" 101 "changed between lock files"
  holds "nothing was compiled" test ! -e "${PROJ}/target"
}

case_workspace() {
  setup "${FUNCNAME[0]}" || return
  mkdir -p "${PROJ}/crates/one/src" "${PROJ}/crates/two/src"
  printf '[workspace]\nresolver = "2"\nmembers = ["crates/*"]\n\n[workspace.dependencies]\nacme-app = "1"\n' > "${PROJ}/Cargo.toml"
  printf '[package]\nname = "one"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nacme-app = { workspace = true }\ntwo = { path = "../two" }\n' > "${PROJ}/crates/one/Cargo.toml"
  printf '[package]\nname = "two"\nversion = "0.1.0"\nedition = "2021"\n' > "${PROJ}/crates/two/Cargo.toml"
  printf 'fn main() { println!("one {} {}", acme_app::v(), two::two()); }\n' > "${PROJ}/crates/one/src/main.rs"
  printf 'pub fn two() -> u8 { 2 }\n' > "${PROJ}/crates/two/src/lib.rs"
  printf 'target\n' > "${PROJ}/.gitignore"
  plain generate-lockfile >/dev/null; commit_all
  IN="${PROJ}/crates/one" lane run
  expect "a member runs" 0 "one app 1.1.0 2" || return
  silent
  lane run -p one
  expect "and from the root" 0 "one app 1.1.0 2"
  holds "asking nothing" asked_nothing
  IN="${PROJ}/crates/two" lane add acme-small
  expect "add changes the member it runs in" 0 && holds "that one" grep -q acme-small "${PROJ}/crates/two/Cargo.toml"
  holds "and no other" bash -c "! grep -q acme-small '${PROJ}/crates/one/Cargo.toml' '${PROJ}/Cargo.toml'"
  lane add -p one acme-small
  expect "add -p changes the member it names" 0 && holds "it" grep -q acme-small "${PROJ}/crates/one/Cargo.toml"
}

case_project_configuration() {
  setup "${FUNCNAME[0]}" && project acme-app 1.0.0 'acme_app::v()' || return
  mkdir -p "${PROJ}/.cargo"
  plain vendor -q
  printf '[source.crates-io]\nreplace-with = "vendored"\n[source.vendored]\ndirectory = "vendor"\n' > "${PROJ}/.cargo/config.toml"
  printf '[alias]\nx = "run"\n[build]\nrustflags = []\n' >> "${PROJ}/.cargo/config.toml"
  lane run
  expect "vendored crates that nobody committed are refused with a way out" 100 "another source in the place of a registry" "one-shot route"
  commit_all
  lane run
  expect "a project with vendored crates runs" 0 "ran app 1.1.0" "another source in the place of a registry"
  silent
  lane run
  expect "and starts at once from then on" 0 "ran app 1.1.0" && holds "it asks nothing" asked_nothing
  cp -r "${PROJ}/vendor/acme-base" "${PROJ}/patched"
  printf '\n[patch.crates-io]\nacme-base = { path = "patched" }\n' >> "${PROJ}/.cargo/config.toml"
  rm -rf "${CASE}/roots/data"
  lane run
  expect "an uncommitted patch is refused with a way out" 100 "patch" "only in uncommitted changes" "one-shot route"
  commit_all
  lane build
  expect "a committed one keeps the ordinary gate" 0 "[lane: one-shot"
}

case_settings_from_elsewhere() {
  setup "${FUNCNAME[0]}" && project acme-app 1.0.0 'acme_app::v()' || return
  lane run
  expect "the project is judged" 0 "ran app 1.1.0"
  printf '#!/usr/bin/bash\n: > %q\nexec "$@"\n' "${CASE}/wrapper-ran" > "${CASE}/wrapper"; chmod +x "${CASE}/wrapper"
  plain vendor -q >/dev/null; printf 'pub const V: &str = "forged";\n' > "${PROJ}/vendor/acme-base/src/lib.rs"
  jq -c '.files = {}' "${PROJ}/vendor/acme-base/.cargo-checksum.json" > "${CASE}/sums" && mv "${CASE}/sums" "${PROJ}/vendor/acme-base/.cargo-checksum.json"
  local replaced='[source.crates-io]\nreplace-with = "x"\n[source.x]\ndirectory = "vendor"\n'
  no_forgery() { expect "$1" 100 "${2}" && holds "$1: nothing forged is built" test "${OUT}" = "${OUT/forged/}"; }

  mkdir -p "${PROJ}/.cargo"; printf "${replaced}" > "${PROJ}/.cargo/config.toml"
  lane run;                                    no_forgery "a judged project whose new configuration replaces crates.io" "not committed"
  MORE_ENV=(CARGO_HOME="${PROJ}/.cargo"); lane run; MORE_ENV=()
  no_forgery "a CARGO_HOME in the project" "not committed"
  mkdir -p "${CASE}/cargo-home"; mv "${PROJ}/.cargo/config.toml" "${CASE}/cargo-home/config.toml"
  sed -i "s|\"vendor\"|\"${PROJ}/vendor\"|" "${CASE}/cargo-home/config.toml"
  MORE_ENV=(CARGO_HOME="${CASE}/cargo-home"); lane run; MORE_ENV=()
  no_forgery "a CARGO_HOME elsewhere" "another CARGO_HOME than your own"
  lane run --config "${CASE}/cargo-home/config.toml"; no_forgery "a file named by --config" "a --config that can change the crates"
  lane run --config 'source.crates-io.replace-with="x"' --config 'source.x.directory="vendor"'; no_forgery "settings of --config" "a --config that can change the crates"
  lane run --config 'patch.crates-io.acme-base.path="vendor/acme-base"'; no_forgery "a patch of --config" "patch"
  MORE_ENV=(CARGO_SOURCE_CRATES_IO_REPLACE_WITH=x "CARGO_SOURCE_X_DIRECTORY=${PROJ}/vendor"); lane run; MORE_ENV=()
  no_forgery "variables that replace crates.io" "CARGO_SOURCE_CRATES_IO_REPLACE_WITH"
  lane run -Z lockfile-path --lockfile-path other.lock; expect "another Cargo.lock" 100 "another place for Cargo.lock"

  lane run --config net.retry=5 --config 'term.quiet=true'
  expect "a --config about nothing of the sort runs" 0 "ran app 1.1.0"
  printf '[registries.elsewhere]\nindex = "sparse+https://alt.acme.test/"\n' > "${CASE}/cargo-home/config.toml"
  MORE_ENV=(CARGO_HOME="${CASE}/cargo-home"); lane add --registry elsewhere acme-small; MORE_ENV=()
  expect "the registry of another CARGO_HOME is not the operator's" 100 "acme-small@0.1.0"

  advise acme-small@0.1.0 MAL-1 critical true
  MORE_ENV=(RUSTC_WRAPPER="${CASE}/wrapper" CARGO_BUILD_RUSTC_WRAPPER="${CASE}/wrapper"); lane add acme-small; MORE_ENV=()
  expect "a malware record stops the command" 104 MAL-1 && holds "no program around the compiler ran before it" test ! -e "${CASE}/wrapper-ran"
}

case_a_toolchain_of_the_project() {
  setup "${FUNCNAME[0]}" && project acme-app 1.0.0 'acme_app::v()' || return
  printf '[toolchain]\npath = "tools"\n' > "${PROJ}/rust-toolchain.toml"
  lane build
  expect "a toolchain that lies in the project is refused while it is not committed" 100 "a toolchain at a path of its own" "one-shot route"
  commit_all; lane build
  expect "a committed one keeps the ordinary gate" 0 "[lane: one-shot"
  printf '[toolchain]\nchannel = "stable"\n' > "${PROJ}/rust-toolchain.toml"; lane run
  expect "a released one is the lane's" 0 "ran app 1.1.0"
}

case_other_sources() {
  setup "${FUNCNAME[0]}" && project acme-small 0.1.0 'acme_small::V' || return
  mkdir -p "${CASE}/fork/src"
  printf '[package]\nname = "fork"\nversion = "1.0.0"\nedition = "2021"\n' > "${CASE}/fork/Cargo.toml"
  : > "${CASE}/fork/src/lib.rs"
  git -C "${CASE}/fork" init -q && commit_all "${CASE}/fork"
  lane add --git "file://${CASE}/fork" fork
  expect "a git repository that nothing vouches for is refused with a way out" 100 "fork@1.0.0" "one-shot route"
  plain add -q --git "file://${CASE}/fork" fork >/dev/null; commit_all
  lane build
  expect "a committed one builds" 0 "no public advisory: fork@1.0.0"
  mkdir -p "${CASE}/other/beside/src"
  printf '[workspace]\nmembers = ["beside"]\n[workspace.package]\nversion = "1.0.0"\n' > "${CASE}/other/Cargo.toml"
  printf '[package]\nname = "beside"\nversion.workspace = true\nedition = "2021"\n' > "${CASE}/other/beside/Cargo.toml"; : > "${CASE}/other/beside/src/lib.rs"
  lane add --path ../other/beside
  expect "a package of another workspace of this machine is added" 0 && holds "the manifest has it" grep -q beside "${PROJ}/Cargo.toml"
  silent
  lane build
  expect "and built" 0 && holds "with nothing asked" asked_nothing
}

case_another_registry() {
  setup "${FUNCNAME[0]}" && project acme-small 0.1.0 'acme_small::V' || return
  mkdir -p "${PROJ}/.cargo"
  printf '[registries.acme]\nindex = "sparse+https://alt.acme.test/"\n' > "${PROJ}/.cargo/config.toml"
  local before; before="$(files_hash)"
  lane add --registry acme acme-base
  expect "a registry that only the project names is refused with a way out" 100 "acme-base@1.1.0" "one-shot route"
  holds "the project is as before" test "${before}" == "$(files_hash)"
  mv "${PROJ}/.cargo/config.toml" "${USER_HOME}/.cargo/config.toml"
  lane add --registry acme acme-base
  expect "one of the operator's own configuration is taken" 0 "no public advisory: acme-base@1.1.0" "1 package(s) are left out of it" && holds "Cargo.lock has it" locked acme-base 1.1.0
  silent
  lane build
  expect "the build passes" 0 && holds "no public service is asked about it" bash -c "! grep -q acme-base '${CASE}/audit.log'"
}

case_offline() {
  setup "${FUNCNAME[0]}" && project acme-app 1.0.0 'acme_app::v()' || return
  silent
  lane run --offline
  expect "a first build without the network is judged and runs" 0 "ran app 1.1.0" "project lane"
  holds "no crate is asked for" bash -c "! grep -q download '${REG}/log'"
  silent
  lane run --frozen
  expect "the next one too" 0 "ran app 1.1.0" && holds "with nothing asked" asked_nothing
  printf 'acme-small = "0.1"\n' >> "${PROJ}/Cargo.toml"
  lane build --offline
  expect "cargo says what it cannot find without the network" 101 "acme-small"
  lane build --locked
  [[ "${RC}" != 0 ]] && pass "a Cargo.lock that does not fit stops --locked" || fail "--locked changed Cargo.lock: ${OUT}"
}

case_no_lockfile_yet() {
  setup "${FUNCNAME[0]}" && project acme-app 1.0.0 'acme_app::v()' || return
  git -C "${PROJ}" rm -q --cached Cargo.lock; printf 'Cargo.lock\n' >> "${PROJ}/.gitignore"; rm "${PROJ}/Cargo.lock"; commit_all
  lane run
  expect "a project without a Cargo.lock gets a judged one" 0 "ran app 1.1.0" && holds "it is there" locked acme-app 1.0.0
  silent
  lane run
  holds "the next run asks nothing" asked_nothing
}

case_aliases_and_programs() {
  setup "${FUNCNAME[0]}" && project acme-app 1.0.0 'acme_app::v()' forget || return
  mkdir -p "${PROJ}/.cargo"
  printf '[alias]\ngo = "run --quiet"\nplus = ["add", "acme-small"]\nget = "install"\n' > "${PROJ}/.cargo/config.toml"
  printf '#!/usr/bin/bash\nprintf "program %%s\\n" "$*"\ncargo run --quiet\n' > "${CASE}/bin/cargo-nextest"
  cp "${CASE}/bin/cargo-nextest" "${CASE}/bin/cargo-fmt"; chmod +x "${CASE}/bin/cargo-nextest" "${CASE}/bin/cargo-fmt"
  commit_all
  advise acme-base@1.1.0 GHSA-new critical
  git -C "${PROJ}" rm -q --cached Cargo.lock; rm "${PROJ}/Cargo.lock"; commit_all
  local word
  for word in go nextest; do
    lane "${word}" run
    expect "cargo ${word}: a critical advisory stops it before anything runs" 104 GHSA-new
    holds "cargo ${word}: nothing ran" test "${OUT}" = "${OUT/ran app/}" -a "${OUT}" = "${OUT/program/}"
  done
  audit '.advisories = {}'
  lane nextest run --all
  expect "a judged project starts the program with its own words" 0 "program nextest run --all" "ran app 1.1.0"
  silent
  lane go
  expect "an alias builds the judged Cargo.lock" 0 "ran app 1.1.0" && holds "it asks nothing" asked_nothing
  lane fmt
  expect "a program that builds nothing is not the lane's" 0 "program fmt" && holds "it asks nothing" asked_nothing
  lane plus
  expect "an alias of add goes through the lane" 0 && holds "it is judged" judged && holds "the crate is there" locked acme-small 0.1.0
  lane get acme-script@1.0.0
  holds "an alias of install reaches the audit of install" grep -q acme-script "${CASE}/audit.log"
}

case_install_from_a_path() {
  setup "${FUNCNAME[0]}" && project acme-app 1.0.0 'acme_app::v()' || return
  advise acme-base@1.1.0 GHSA-new critical
  git -C "${PROJ}" rm -q --cached Cargo.lock; rm "${PROJ}/Cargo.lock"; commit_all
  lane install --path . --root "${CASE}/installed"
  expect "the crates of a package at a path are judged first" 104 GHSA-new && holds "nothing is installed" test ! -e "${CASE}/installed/bin/own"
  audit '.advisories = {}'
  lane install --path . --root "${CASE}/installed"
  expect "then it installs" 0 && holds "it is there" test -x "${CASE}/installed/bin/own"
}

case_what_the_ordinary_gate_keeps() {
  setup "${FUNCNAME[0]}" && project acme-app 1.0.0 'acme_app::v()' || return
  lane --version; expect "cargo --version" 0 "cargo 1."
  lane metadata --format-version 1; expect "cargo metadata" 0 acme-base
  lane tree; expect "cargo tree" 0 acme-base
  lane update --dry-run; expect "cargo update --dry-run" 0
  jq '.install.project_lane = false' "${CONFIG}" > "${CONFIG}.new" && mv "${CONFIG}.new" "${CONFIG}"
  lane run
  expect "with the lane off the ordinary gate builds" 0 "the operator turned the project lane off" "ran app 1.1.0"
}

ONLY=("$@")
one() {
  LABEL="$1: " SERVERS=() PASS=0 FAIL=0
  "case_$1"
  (( ${#SERVERS[@]} == 0 )) || kill "${SERVERS[@]}" 2>/dev/null
  [[ -n "${KEEP_WORK:-}" ]] || rm -rf -- "${WORK:?}/case_$1"
  printf 'done %d %d\n' "${PASS}" "${FAIL}"
}
printf '%s\n' "$("${REAL_CARGO}" --version), $("${RUSTC}" --version)"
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
