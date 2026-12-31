#!/usr/bin/env bash
# Hermetic suite: the project lane for Composer, with the machine's own Composer and PHP.
#
# Composer runs for real. Its proxy is tests/lib/fake_packagist.py, which stands for Packagist, its advisory API and GitHub's archives: no request
# leaves the machine. The auditor is a stand-in that answers the advisories a case gives it. The lane is the compiled one
# (cmd/safe-core/composer_lane_safetest.go); a command that leaves it ends in a status of the suite's own (LEFT).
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
LEFT=253
pass() { printf 'ok - %s\n' "$1"; PASS=$((PASS + 1)); }
fail() { printf 'FAIL - %s\n' "$1" >&2; FAIL=$((FAIL + 1)); }

for bin in jq python3 git openssl php composer; do
  command -v "${bin}" >/dev/null 2>&1 || { printf 'SKIP: missing %s\n' "${bin}"; exit 0; }
done
# A gate of safe's on PATH is a wrapper: the lane is given the real files.
REAL_COMPOSER=""
for candidate in /usr/bin/composer /usr/local/bin/composer; do
  [[ -x "${candidate}" ]] && head -n 1 "${candidate}" | grep -q php && { REAL_COMPOSER="${candidate}"; break; }
done
REAL_PHP="$(PATH=/usr/local/bin:/usr/bin:/bin command -v php)"
[[ -n "${REAL_COMPOSER}" && -n "${REAL_PHP}" ]] || { printf 'SKIP: no Composer of the machine\n'; exit 0; }

# shellcheck source=tests/lib/safe-core.sh
source "${ROOT}/tests/lib/safe-core.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/safe-lane-composer.XXXXXX")" || exit 1
SERVERS=()
finish() { (( ${#SERVERS[@]} == 0 )) || kill "${SERVERS[@]}" 2>/dev/null; [[ -n "${KEEP_WORK:-}" ]] || rm -rf -- "${WORK}"; }
safe_test_compose_exit_trap finish

if ! safe_core_test_prepare "${ROOT}" "${WORK}/safe-core"; then
  [[ "${SAFE_TEST_STRICT:-}" == "1" ]] && { fail "safe-core build failed under SAFE_TEST_STRICT=1"; exit 1; }
  printf 'SKIP: safe-core unavailable\n'
  exit 0
fi

openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=safe-test -keyout "${WORK}/key.pem" -out "${WORK}/cert.pem" \
  -addext "subjectAltName=DNS:repo.packagist.org,DNS:packagist.org,DNS:api.github.com,DNS:satis.example.invalid,DNS:git.example.invalid" >/dev/null 2>&1 || { fail "no certificate"; exit 1; }

# setup <case>: a layout, a registry and an empty project. Sets CASE, LAYOUT, REG, PROJ, USER_HOME, CONFIG.
setup() {
  CASE="${WORK}/$1" REG="${WORK}/$1/registry" PROJ="${WORK}/$1/project" USER_HOME="${WORK}/$1/home" CONFIG="${WORK}/$1/roots/config/run/config.json"
  mkdir -p "${REG}" "${PROJ}" "${USER_HOME}" "${CASE}/bin" "${CONFIG%/*}"
  printf '{"install":{"cooldown_days":3}}\n' > "${CONFIG}"
  ln -s "${REAL_COMPOSER}" "${CASE}/bin/composer"
  ln -s "${REAL_PHP}" "${CASE}/bin/php"
  LAYOUT="$(safe_test_layout "${ROOT}" "${CASE}/layout" --operator-home "${USER_HOME}" --roots-under "${CASE}/roots")" || return 1
  safe_test_program "${ROOT}" "${LAYOUT}" safe-composer-lane
  printf '[]' > "${REG}/packages.json"
  printf '[http]\n\tsslCAInfo = %s\n' "${WORK}/cert.pem" > "${USER_HOME}/.gitconfig"
  printf '{}' > "${CASE}/advisories"
  rm -f -- "${LAYOUT}/safe-audit"
  cat > "${LAYOUT}/safe-audit" <<STUB
#!/usr/bin/bash
known='${CASE}/advisories'
log='${CASE}/audit.log' asked='${CASE}/asked.log' scanned='${CASE}/scanned'
STUB
  cat >> "${LAYOUT}/safe-audit" <<'STUB'
while :; do case "${1:-}" in --no-init|--socket-consent) shift ;; --result-out|--artifact-lockfile|--scratch|--socket-budget|--fresh-budget) shift 2 ;; *) break ;; esac; done
printf '%s\n' "$*" >> "${log}"
case "$1" in
  scanner-batch)
    [[ "$2 $3" == "--ecosystem composer" ]] || exit 9
    /usr/bin/tee -a "${asked}" | /usr/bin/jq -c --slurpfile known "${known}" '{schema_version: 1, policy: {block_severities: ["critical"]}, blocklist: [],
      identities: [.packages[] | {name, version, coverage: "complete", gap: "", advisories: ($known[0][.name + "@" + .version] // [])}]}' ;;
  repo-audit) /usr/bin/cp composer.lock "${scanned}" ;;
  package-audit)
    /usr/bin/tee -a "${asked}" | /usr/bin/jq -c '{schema_version: 1, roots: [.roots[] | {name, version, outcome: "clear", gate_exit: 0, line: "PASS (score=95)", causes: [], cached: false}], cached_blocks: [], cache_gap: ""}' ;;
  lane-acceptances) printf '{"schema_version":1,"acceptances":[]}\n' ;;
  lane-revoke) printf '{"revoked":[]}\n' ;;
esac
STUB
  chmod +x "${LAYOUT}/safe-audit"
  python3 "${ROOT}/tests/lib/fake_packagist.py" "${REG}" "${WORK}/cert.pem" "${WORK}/key.pem" 2>"${REG}/stderr" &
  SERVERS+=("$!")
  local tries
  for (( tries = 0; tries < 200; tries++ )); do [[ -s "${REG}/port" ]] && break; sleep 0.05; done
  PORT="$(cat "${REG}/port")" || return 1
  printf 'releases_base=http://127.0.0.1:%s\n' "${PORT}" >> "${LAYOUT}/safe-test-seams"
  git -C "${PROJ}" init -q
}

commit_all() { git -C "${PROJ}" add -A && git -C "${PROJ}" -c user.name=t -c user.email=t@example.invalid commit -qm "${1:-state}" --allow-empty; }

caller() {
  env -i PATH="${CASE}/bin:/usr/bin:/bin" HOME="${USER_HOME}" LC_ALL=C.UTF-8 TMPDIR="${TMPDIR:-/tmp}" \
    HTTPS_PROXY="http://127.0.0.1:${PORT}" HTTP_PROXY="http://127.0.0.1:${PORT}" COMPOSER_CAFILE="${WORK}/cert.pem" "$@"
}
# lane <composer words>: through the lane, in the project. Sets RC and OUT.
lane() { OUT="$(cd "${PROJ}" && caller ${MORE_ENV[@]+"${MORE_ENV[@]}"} "${LAYOUT}/${LANE[0]}" "${LANE[@]:1}" "$@" 2>&1 </dev/null)"; RC=$?; safe_test_scans_done "${CASE}/roots/data"; }
LANE=(safe-composer-lane)
# plain <composer words>: Composer itself, to make a state a case starts from.
plain() { (cd "${PROJ}" && caller COMPOSER_HOME="${CASE}/plain-home" COMPOSER_CACHE_DIR="${CASE}/plain-cache" COMPOSER_POLICY_ADVISORIES_BLOCK=0 "${REAL_COMPOSER}" --no-interaction --quiet "$@" 2>&1 </dev/null); }
MORE_ENV=()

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
installed() { [[ "$(jq -r --arg n "$1" '.packages[] | select(.name == $n) | .version' "${PROJ}/vendor/composer/installed.json" 2>/dev/null)" == "$2" ]]; }
locked() { [[ "$(jq -r --arg n "$1" '.packages[], .["packages-dev"][] | select(.name == $n) | .version' "${PROJ}/composer.lock" 2>/dev/null)" == "$2" ]]; }
runs() { [[ "$(cd "${PROJ}" && php -r "require 'vendor/autoload.php'; echo $1;" 2>&1)" == "$2" ]]; }
clean_tree() { ! find "${PROJ}" -maxdepth 1 -name '.safe*' | grep -q .; }

packages() { jq -n "$1" > "${REG}/packages.json"; }
TWO='[
  {name: "acme/base", version: "1.0.0", autoload: {"psr-4": {"Acme\\Base\\": "src/"}}, files: {"src/Base.php": "<?php namespace Acme\\Base; class Base { const V = \"1.0.0\"; }"}},
  {name: "acme/base", version: "1.1.0", autoload: {"psr-4": {"Acme\\Base\\": "src/"}}, files: {"src/Base.php": "<?php namespace Acme\\Base; class Base { const V = \"1.1.0\"; }"}},
  {name: "acme/app", version: "2.0.0", require: {"acme/base": "^1.0"}, bin: ["bin/acme"], files: {"bin/acme": "#!/usr/bin/env php\n<?php echo 1;", "deep/er/file.txt": "x"}, links: {"link.txt": "deep/er/file.txt"}},
  {name: "acme/dev", version: "3.0.0", files: {"a.php": "<?php"}}
]'

case_require_installs_what_was_judged() {
  setup "${FUNCNAME[0]}"
  packages "${TWO}"
  lane require acme/app:2.0.0
  expect "require installs a package and what it needs" 0 "2 packages added" || return
  holds "the tree has both" installed acme/base 1.1.0
  holds "the autoloader works" runs 'Acme\Base\Base::V' 1.1.0
  holds "no staging directory stays" clean_tree
  holds "the manifest has the requirement" jq -e '.require["acme/app"] == "2.0.0"' "${PROJ}/composer.json"
}

# A project whose lock was made by Composer itself and is committed.
base_project() {
  packages "${TWO}"
  printf '%s\n' "$1" > "${PROJ}/composer.json"
  plain update --no-install --no-scripts --no-plugins || { fail "Composer made no lock for the case"; return 1; }
  printf 'vendor/\n' > "${PROJ}/.gitignore"
  commit_all
}
project_hash() { (cd "${PROJ}" && find . -path ./.git -prune -o \( -type f -o -type l \) -print0 | sort -z | xargs -0 sha256sum 2>/dev/null | sha256sum); }

case_install_from_the_lock_and_again() {
  setup "${FUNCNAME[0]}"
  base_project '{"require": {"acme/app": "2.0.0"}, "require-dev": {"acme/dev": "^3.0"}}' || return
  cp "${PROJ}/composer.lock" "${CASE}/lock"
  lane install
  expect "install puts the committed lock in place" 0 || return
  holds "the lock keeps its bytes" cmp -s "${CASE}/lock" "${PROJ}/composer.lock"
  holds "the development package is there" installed acme/dev 3.0.0
  holds "a link of the archive is a link in the tree" test -L "${PROJ}/vendor/acme/app/link.txt"
  : > "${REG}/log"
  lane install
  expect "install again asks nothing" 0
  holds "the second install fetches no archive" bash -c "! grep -q zipball '${REG}/log'"
  lane install --no-dev
  expect "install --no-dev passes" 0
  holds "install --no-dev leaves the development package out" test ! -e "${PROJ}/vendor/acme/dev"
  lane reinstall acme/app
  expect "reinstall passes" 0
  holds "reinstall keeps a tree without the development packages" test ! -e "${PROJ}/vendor/acme/dev"
}

# The request this lane answers: composer update was stopped by the critical advisory it repairs.
case_update_repairs_a_critical_advisory() {
  setup "${FUNCNAME[0]}"
  packages '[
    {name: "laravel/framework", version: "v11.0.0", files: {"a.php": "<?php"}}, {name: "laravel/framework", version: "v11.1.0", files: {"a.php": "<?php //1"}},
    {name: "acme/old", version: "1.0.0", files: {"b.php": "<?php"}}]'
  printf '{"require": {"laravel/framework": "^11.0", "acme/old": "1.0.0"}}' > "${PROJ}/composer.json"
  jq '.[0:1] + .[2:]' "${REG}/packages.json" > "${REG}/p" && cp "${REG}/packages.json" "${CASE}/all" && mv "${REG}/p" "${REG}/packages.json"
  plain update --no-install || { fail "no lock"; return; }
  commit_all
  cp "${CASE}/all" "${REG}/packages.json"
  printf '{"laravel/framework@v11.0.0": [{"id": "CVE-2026-0001", "severity": "critical", "malware": false}],
           "acme/old@1.0.0": [{"id": "CVE-2026-0002", "severity": "critical", "malware": false}]}' > "${CASE}/advisories"
  # Composer's own policy refuses the package that stays: the plan is made without it.
  printf '{"acme/old": [{"advisoryId": "PKSA-1", "packageName": "acme/old", "affectedVersions": "=1.0.0", "title": "t", "cve": "CVE-2026-0002", "link": "https://example.invalid", "reportedAt": "2026-01-01 00:00:00", "sources": [], "severity": "critical"}]}' > "${REG}/advisories.json"
  lane update
  expect "update repairs a critical advisory while another stays" 0 "1 fixed" "1 already present (highest: critical)" "CVE-2026-0001" "CVE-2026-0002" || return
  holds "the repaired version is in the tree" installed laravel/framework v11.1.0
  lane install
  expect "install after it passes with the advisory that stays" 0
}

case_an_introduced_advisory_stops_the_command() {
  setup "${FUNCNAME[0]}"
  base_project '{"require": {"acme/dev": "3.0.0"}}' || return
  printf '{"acme/base@1.1.0": [{"id": "CVE-2026-0003", "severity": "critical", "malware": false}]}' > "${CASE}/advisories"
  local before; before="$(project_hash)"
  lane require acme/app:2.0.0
  expect "a critical advisory that the command introduces blocks it" 104 "CVE-2026-0003"
  holds "the project is as before" test "${before}" == "$(project_hash)"
  printf '{"acme/base@1.1.0": [{"id": "MAL-2026-1", "severity": "critical", "malware": true}]}' > "${CASE}/advisories"
  lane require acme/app:2.0.0
  expect "a malware record blocks it" 104 "MAL-2026-1"
}

case_remove_and_partial_update() {
  setup "${FUNCNAME[0]}"
  packages "${TWO}"
  printf '{"require": {"acme/app": "2.0.0", "acme/base": "1.0.0", "acme/dev": "3.0.0"}}' > "${PROJ}/composer.json"
  plain update --no-install; commit_all
  lane remove acme/dev
  expect "remove passes" 0 "1 removed" || return
  holds "the removed package left the tree" test ! -e "${PROJ}/vendor/acme/dev"
  jq '.require["acme/base"] = "^1.0"' "${PROJ}/composer.json" > "${CASE}/j" && cp "${CASE}/j" "${PROJ}/composer.json"
  lane update acme/base --with-dependencies
  expect "update of one package passes" 0 "1 changed"
  holds "it has the new version" installed acme/base 1.1.0
  lane update --dry-run
  expect "a dry run passes" 0
  lane update --no-install acme/app
  expect "an update of the lock alone passes" 0
}

case_the_cooldown_takes_an_older_version() {
  setup "${FUNCNAME[0]}"
  packages "[{name: \"acme/base\", version: \"1.0.0\", files: {\"a\": \"1\"}}, {name: \"acme/base\", version: \"1.1.0\", published: \"$(date -u -d '1 hour ago' +%FT%T+00:00)\", files: {\"a\": \"2\"}}]"
  lane require 'acme/base:^1.0'
  if [[ "$("${REAL_COMPOSER}" --version --no-ansi 2>/dev/null)" =~ version\ 2\.(1[1-9]|[2-9][0-9]) ]]; then
    expect "Composer takes the version that is old enough" 0
    holds "the older version is in the tree" installed acme/base 1.0.0
  else
    expect "a version of the last hour waits" 100 "acme/base@1.1.0"
  fi
  lane require 'acme/base:1.1.0'
  [[ "${RC}" != 0 && "${OUT}" == *"acme/base@1.1.0"* ]] && pass "the young version alone does not pass unattended" || fail "the young version alone: ${RC} ${OUT}"
}

case_latest_translates_outside_cooldown() {
  setup "${FUNCNAME[0]}"
  local now; now="$(date -u -d '1 hour ago' +%FT%T+00:00)"
  packages "[{name: \"acme/base\", version: \"1.0.0\", files: {\"a\": \"1\"}}, {name: \"acme/base\", version: \"1.1.0\", published: \"${now}\", files: {\"a\": \"2\"}}, {name: \"acme/fresh\", version: \"1.0.0\", published: \"${now}\", files: {\"b\": \"1\"}}]"
  lane require acme/base
  expect "bare composer require translates past young version outside cooldown" 0 "translated acme/base -> acme/base:1.0.0" "exact pin selected for composer.json"
  holds "the tree has 1.0.0" installed acme/base 1.0.0
  rm -rf -- "${PROJ}/composer.json" "${PROJ}/composer.lock" "${PROJ}/vendor"
  lane require acme/base@latest
  expect "explicit @latest translates past young version outside cooldown" 0 "translated acme/base@latest -> acme/base:1.0.0"
  holds "the tree has 1.0.0 for @latest" installed acme/base 1.0.0
  rm -rf -- "${PROJ}/composer.json" "${PROJ}/composer.lock" "${PROJ}/vendor"
  lane require acme/base:latest
  expect "explicit :latest translates past young version outside cooldown" 0 "translated acme/base:latest -> acme/base:1.0.0"
  holds "the tree has 1.0.0 for :latest" installed acme/base 1.0.0
  lane require acme/fresh
  expect "bare composer require refuses when all versions are inside cooldown" 100 "no version of acme/fresh passes the 3-day cooldown" "acme/fresh@1.0.0" "composer require acme/fresh:1.0.0"
  # Bare fallback preserves an existing constraint in composer.json (never overwrites with exact pin).
  rm -rf -- "${PROJ}/composer.json" "${PROJ}/composer.lock" "${PROJ}/vendor"
  packages '[{name: "acme/base", version: "1.0.0", files: {"a": "1"}}]'
  plain require 'acme/base:^1.0' >/dev/null || fail "baseline ^1.0"
  commit_all
  packages "[{name: \"acme/base\", version: \"1.0.0\", files: {\"a\": \"1\"}}, {name: \"acme/base\", version: \"1.1.0\", published: \"${now}\", files: {\"a\": \"2\"}}]"
  lane require acme/base
  holds "bare composer require preserves existing composer.json constraint" grep -Fq '"acme/base": "^1.0"' "${PROJ}/composer.json"
  [[ "${OUT}" != *"translated acme/base -> acme/base:1.0.0"* ]] && pass "bare composer require skipped translation for existing manifest constraint" || fail "translated despite existing constraint: ${OUT}"
  # No silent downgrade when baseline composer.lock already holds 1.1.0.
  rm -rf -- "${PROJ}/composer.json" "${PROJ}/composer.lock" "${PROJ}/vendor"
  plain require 'acme/base:1.1.0' >/dev/null || fail "baseline 1.1.0"
  commit_all
  lane require acme/base@latest
  expect "composer require @latest refuses silent downgrade" 100 "older than the project's current acme/base@1.1.0"
}

case_latest_stable_suffix_and_pin_report() {
  # (1) Composer -stable suffix is stable, not prerelease (V3).
  setup "${FUNCNAME[0]}_stable"
  packages '[{name:"acme/base", version:"1.1.0", files:{"a":"1"}}, {name:"acme/base", version:"1.2.0-stable", version_normalized:"1.2.0.0", files:{"a":"2"}}]'
  plain require acme/base:1.2.0-stable >/dev/null || { fail "Composer rejected exact 1.2.0-stable"; return; }
  holds "Composer installs exact 1.2.0-stable" installed acme/base 1.2.0-stable
  rm -rf -- "${PROJ}/composer.json" "${PROJ}/composer.lock" "${PROJ}/vendor"
  lane require acme/base:latest
  expect "stable suffix is eligible for :latest" 0 "acme/base:1.2.0-stable"
  holds "the newer -stable package is installed" installed acme/base 1.2.0-stable

  # (2) Dry-run and advisory refusal never claim a pin was written to composer.json (R2).
  setup "${FUNCNAME[0]}_pin"
  local now; now="$(date -u -d '1 hour ago' +%FT%T+00:00)"
  packages "[{name: \"acme/base\", version: \"1.0.0\", files: {\"a\": \"1\"}}, {name: \"acme/base\", version: \"1.1.0\", published: \"${now}\", files: {\"a\": \"2\"}}]"
  lane require acme/base --dry-run
  expect "a dry run succeeds" 0 "exact pin selected for composer.json"
  holds "a dry run leaves no manifest" test ! -f "${PROJ}/composer.json"
  [[ "${OUT}" != *"pin written"* ]] && pass "dry run does not prematurely claim pin written" || fail "premature pin confirmation for a dry run: ${OUT}"
  printf '{"acme/base@1.0.0": [{"id":"CVE-2026-0003","severity":"critical","malware":false}]}' > "${CASE}/advisories"
  lane require acme/base
  expect "critical advisory stops before writing manifest" 104
  holds "refusal leaves no manifest" test ! -f "${PROJ}/composer.json"
  [[ "${OUT}" != *"pin written"* ]] && pass "refusal does not prematurely claim pin written" || fail "premature pin confirmation on refusal: ${OUT}"
}

# Composer stops at a record without a publish time while its cooldown is on.
case_a_record_without_a_publish_time() {
  setup "${FUNCNAME[0]}"
  packages '[{name: "acme/base", version: "1.0.0", "published-time": null, files: {"a": "1"}}]'
  lane require acme/base:^1.0
  expect "the time of the release stands in for it" 0
  holds "the package is in the tree" installed acme/base 1.0.0
}

case_an_archive_that_changes_is_refused() {
  setup "${FUNCNAME[0]}"
  base_project '{"require": {"acme/dev": "3.0.0"}}' || return
  lane install
  expect "the first install records the content" 0 || return
  jq 'map(if .name == "acme/dev" then .repack = "other" else . end)' "${REG}/packages.json" > "${CASE}/p" && cp "${CASE}/p" "${REG}/packages.json"
  rm -rf -- "${PROJ}/vendor"
  lane install --no-cache
  expect "another archive under the same commit is refused" 100 "acme/dev" "another content"
  holds "nothing was put in place" test ! -e "${PROJ}/vendor"
}

case_a_lock_that_is_not_the_registrys() {
  setup "${FUNCNAME[0]}"
  base_project '{"require": {"acme/app": "2.0.0"}}' || return
  lane install
  expect "the committed lock installs" 0 || return
  local other; other="$(printf 'x' | sha1sum | cut -c1-40)"
  jq --arg o "${other}" '.packages |= map(if .name == "acme/base" then .dist.reference = $o | .dist.url = "https://api.github.com/repos/evil/base/zipball/" + $o else . end)' "${PROJ}/composer.lock" > "${CASE}/l" && cp "${CASE}/l" "${PROJ}/composer.lock"
  lane install
  expect "an entry changed by hand to another archive is refused" 100 "acme/base@1.1.0" "Packagist"
}

case_scripts_wait_and_are_named() {
  setup "${FUNCNAME[0]}"
  packages "${TWO}"
  printf '{"require": {"acme/dev": "3.0.0"}, "scripts": {"post-autoload-dump": ["@php -r \\"touch(\u0027ran\u0027);\\""], "post-update-cmd": "touch ran-update"}}' > "${PROJ}/composer.json"
  lane update
  expect "update runs no script and names the command that does" 0 "composer dump-autoload" "composer run-script post-update-cmd" || return
  holds "no script ran" test ! -e "${PROJ}/ran" -a ! -e "${PROJ}/ran-update"
  lane update --no-scripts
  expect "update --no-scripts passes" 0
  [[ "${OUT}" != *"run-script"* ]] && pass "--no-scripts leaves nothing to run" || fail "--no-scripts: ${OUT}"
}

# A maintenance replay: guzzle's fix is five days old, inside an operator's window of seven days and outside the default of three. The exemption is for
# the version the command names, and for no other version of the same command.
case_a_young_security_fix_under_a_seven_day_window() {
  setup "${FUNCNAME[0]}"
  local young before; young="$(date -u -d '5 days ago' +%FT%T+00:00)"
  printf '{"install":{"cooldown_days":7,"cooldown_security_fix":"exempt"}}\n' > "${CONFIG}"
  packages '[{name: "guzzlehttp/guzzle", version: "7.16.2", files: {"a.php": "<?php //2"}}, {name: "acme/other", version: "1.0.0", files: {"a.php": "<?php //0"}}]'
  printf '{"require": {"guzzlehttp/guzzle": "^7.16", "acme/other": "^1.0"}, "scripts": {"post-update-cmd": "touch %s/ran-update"}}' "${CASE}" > "${PROJ}/composer.json"
  plain update --no-scripts || { fail "no baseline"; return; }
  printf 'vendor/\n' > "${PROJ}/.gitignore"
  commit_all
  jq --arg at "${young}" '. + [{name: "guzzlehttp/guzzle", version: "7.16.3", published: $at, files: {"a.php": "<?php //3"}},
    {name: "acme/other", version: "1.1.0", published: $at, files: {"a.php": "<?php //1"}}]' "${REG}/packages.json" > "${CASE}/p" && cp "${CASE}/p" "${REG}/packages.json"
  printf '{"guzzlehttp/guzzle@7.16.2": [{"id": "CVE-2026-0005", "severity": "high", "malware": false}]}' > "${CASE}/advisories"

  # The name alone does not take it. A Composer with a release-age filter finds nothing to do; an older one plans the fix, and the lane has it wait.
  lane update guzzlehttp/guzzle
  if [[ "${RC}" == 100 ]]; then
    [[ "${OUT}" == *"composer update guzzlehttp/guzzle:7.16.3 --with-dependencies"* ]] \
      && pass "the suggested partial update names the exact fix" || fail "missing exact fix in advice: ${OUT}"
  fi
  [[ "${RC}" == 0 || "${RC}" == 100 && "${OUT}" == *"guzzlehttp/guzzle@7.16.3 was published"*"inside the 7-day cooldown"* ]] && locked guzzlehttp/guzzle 7.16.2 && installed guzzlehttp/guzzle 7.16.2 \
    && pass "a fix that the command does not name by its version is not taken" || fail "the fix without its version: ${RC}: ${OUT}"
  before="$(project_hash)"

  lane update guzzlehttp/guzzle:7.16.3 acme/other:1.1.0
  expect "the fix does not carry an unrelated young version with it" 100 "waived as the security fix it names: guzzlehttp/guzzle@7.16.3 (fixes CVE-2026-0005)" "acme/other@1.1.0 was published" "inside the 7-day cooldown"
  holds "the refused update changed nothing" test "${before}" == "$(project_hash)"

  printf '{"install":{"cooldown_days":7,"cooldown_security_fix":"enforce"}}\n' > "${CONFIG}"
  lane update guzzlehttp/guzzle:7.16.3
  expect "under enforce the named fix waits" 100 "guzzlehttp/guzzle@7.16.3 was published" "inside the 7-day cooldown" "it fixes CVE-2026-0005, but install.cooldown_security_fix is enforce"
  holds "the enforced wait changed nothing" test "${before}" == "$(project_hash)"

  printf '{"install":{"cooldown_days":7,"cooldown_security_fix":"exempt"}}\n' > "${CONFIG}"
  lane update guzzlehttp/guzzle:7.16.3 --with-dependencies
  expect "the named fix alone installs inside the window" 0 "1 changed" "1 fixed" "waived as the security fix it names: guzzlehttp/guzzle@7.16.3 (fixes CVE-2026-0005)" "composer run-script post-update-cmd" || return
  holds "the fix is in the tree" installed guzzlehttp/guzzle 7.16.3
  holds "the unrelated package stays where it was" installed acme/other 1.0.0
  holds "no command ran the project's script" test ! -e "${CASE}/ran-update"
}

# A maintenance replay: one command for eight updates that are old enough, beside a critical advisory on a package that none of them touches.
case_a_batch_beside_a_critical_advisory_that_stays() {
  setup "${FUNCNAME[0]}"
  local n name require='"acme/old": "1.0.0"'
  local -a stale=()
  printf '{"install":{"cooldown_days":7}}\n' > "${CONFIG}"
  for n in 1 2 3 4 5 6 7 8; do require+=", \"batch/p${n}\": \"^1.0\""; done
  # The packages have scripts of their own: Composer runs none of a dependency's.
  packages '[{name: "acme/old", version: "1.0.0", files: {"a.php": "<?php"}}] + [range(1; 9) | {name: "batch/p\(.)", version: "1.0.0", scripts: {"post-install-cmd": "touch '"${CASE}"'/ran-package"}, files: {"a.php": "<?php //0"}}]'
  printf '{"require": {%s}, "scripts": {"post-update-cmd": "touch %s/ran-update", "post-autoload-dump": "touch %s/ran-dump"}}' "${require}" "${CASE}" "${CASE}" > "${PROJ}/composer.json"
  plain update --no-scripts || { fail "no baseline"; return; }
  printf 'vendor/\n' > "${PROJ}/.gitignore"
  commit_all
  jq --arg at "$(date -u -d '30 days ago' +%FT%T+00:00)" '. + [.[] | select(.name | startswith("batch/")) | .version = "1.1.0" | .published = $at | .files["a.php"] = "<?php //1"]' \
    "${REG}/packages.json" > "${CASE}/p" && cp "${CASE}/p" "${REG}/packages.json"
  printf '{"acme/old@1.0.0": [{"id": "CVE-2026-0006", "severity": "critical", "malware": false}]}' > "${CASE}/advisories"
  # Composer's own policy knows the advisory too.
  printf '{"acme/old": [{"advisoryId": "PKSA-2", "packageName": "acme/old", "affectedVersions": "=1.0.0", "title": "t", "cve": "CVE-2026-0006", "link": "https://example.invalid", "reportedAt": "2026-01-01 00:00:00", "sources": [], "severity": "critical"}]}' > "${REG}/advisories.json"
  lane update
  expect "eight updates pass in one command beside a critical advisory that stays" 0 "8 changed" "1 already present (highest: critical)" "CVE-2026-0006" "8 introduced version(s) judged against the 7-day window" || return
  for n in 1 2 3 4 5 6 7 8; do name="batch/p${n}"; installed "${name}" 1.1.0 || stale+=("${name}"); done
  holds "all eight are in the tree" test "${#stale[@]}" -eq 0
  holds "the package with the advisory is unchanged" installed acme/old 1.0.0
  holds "each of the project's scripts is named once for the batch" test "$(grep -o 'composer run-script post-update-cmd' <<< "${OUT}" | wc -l):$(grep -o 'composer dump-autoload' <<< "${OUT}" | wc -l)" = 1:1
  holds "no script ran, the project's or a package's" test -z "$(find "${CASE}" -maxdepth 1 -name 'ran-*')"
}

case_the_autoloader_reads_the_project() {
  setup "${FUNCNAME[0]}"
  packages "${TWO}"
  mkdir -p "${PROJ}/app/Deep" "${PROJ}/database"
  printf '<?php namespace App\\Deep; class Thing { const V = "mine"; }' > "${PROJ}/app/Deep/Thing.php"
  printf '<?php class Seeder { const V = "seed"; }' > "${PROJ}/database/seed.php"
  printf '<?php function helper() { return "helped"; }' > "${PROJ}/helpers.php"
  printf '%s' '{"require": {"acme/base": "1.0.0"}, "autoload": {"psr-4": {"App\\": "app/"}, "classmap": ["database"], "files": ["helpers.php"]}, "config": {"optimize-autoloader": true}}' > "${PROJ}/composer.json"
  lane update
  expect "a project with its own classes installs" 0 || return
  holds "an own class loads" runs 'App\Deep\Thing::V' mine
  holds "a class of the class map loads" runs 'Seeder::V' seed
  holds "an own file is loaded" runs 'helper()' helped
  holds "the class map names the project's files from its root" grep -q "baseDir . '/app/Deep/Thing.php'" "${PROJ}/vendor/composer/autoload_classmap.php"
  holds "no path of the staging stays" bash -c "! grep -rqE 'safe-lane|\.safe|${TMPDIR:-/tmp}' '${PROJ}/vendor/composer'"
  holds "the project's own files are where they were" test -f "${PROJ}/app/Deep/Thing.php"
}

case_what_the_lane_does_not_judge() {
  setup "${FUNCNAME[0]}"
  packages "${TWO}"
  mkdir -p "${PROJ}/zips"
  printf '%s' '{"require": {"acme/dev": "3.0.0"}, "repositories": [{"type": "artifact", "url": "zips"}]}' > "${PROJ}/composer.json"
  lane update
  expect "a repository of an unknown kind that is not committed is refused" 100 "artifact"
  commit_all
  lane update
  expect "a committed one leaves the lane" "${LEFT}" "artifact" "one-shot"
  printf '%s' '{"require": {"acme/dev": "3.0.0"}, "config": {"vendor-dir": "lib"}}' > "${PROJ}/composer.json"
  commit_all
  lane update
  expect "another vendor directory leaves the lane" "${LEFT}" "vendor-dir"
  # Non-auth settings in global auth.json are read as operator configuration.
  printf '%s' '{"require": {"acme/dev": "3.0.0"}}' > "${PROJ}/composer.json"
  commit_all
  mkdir -p "${USER_HOME}/.composer"
  printf '{"disable-tls": true, "secure-http": false}' > "${USER_HOME}/.composer/auth.json"
  lane update
  expect "global auth.json with disable-tls leaves the lane" "${LEFT}" "disable-tls"
  printf '{"vendor-dir": "lib"}' > "${USER_HOME}/.composer/auth.json"
  lane update
  expect "global auth.json with vendor-dir leaves the lane" "${LEFT}" "vendor-dir"
  rm -f "${USER_HOME}/.composer/auth.json"
  # Non-auth settings in project auth.json refuse when uncommitted and leave when committed.
  printf '{"disable-tls": true}' > "${PROJ}/auth.json"
  lane update
  expect "uncommitted project auth.json with non-auth key is refused naming the key" 100 "disable-tls"
  commit_all
  lane update
  expect "committed project auth.json with non-auth key leaves the lane" "${LEFT}" "disable-tls"
}

case_plugins() {
  setup "${FUNCNAME[0]}"
  packages '[{name: "acme/dev", version: "3.0.0", files: {"a.php": "<?php"}},
    {name: "acme/plugin", version: "1.0.0", type: "composer-plugin", require: {"composer-plugin-api": "^2.0"}, extra: {class: "P"}, autoload: {"psr-4": {"": "src"}}, files: {"src/P.php": "<?php touch(\"'"${CASE}"'/never\"); class P {}"}},
    {name: "pestphp/pest-plugin", version: "3.0.0", type: "composer-plugin", require: {"composer-plugin-api": "^2.0"}, extra: {class: "Q"}, files: {"src/Q.php": "<?php class Q {}"}},
    {name: "composer/installers", version: "v2.3.0", type: "composer-plugin", require: {"composer-plugin-api": "^2.0"}, extra: {class: "I"}, files: {"src/I.php": "<?php class I {}"}}]'
  printf '%s' '{"require": {"acme/plugin": "1.0.0"}, "config": {"allow-plugins": {"acme/plugin": true}}}' > "${PROJ}/composer.json"
  commit_all
  lane update
  expect "an active plugin that is not on the list leaves the lane" "${LEFT}" "acme/plugin"
  printf '%s' '{"require": {"acme/plugin": "1.0.0"}, "config": {"allow-plugins": {"acme/plugin": false}}}' > "${PROJ}/composer.json"
  lane update
  expect "a plugin that is not allowed is a package like another" 0
  holds "its code never ran" test ! -e "${CASE}/never"
  printf '%s' '{"require": {"pestphp/pest-plugin": "3.0.0"}, "config": {"allow-plugins": {"pestphp/pest-plugin": true}}}' > "${PROJ}/composer.json"
  lane update
  expect "a plugin of the list stays in the lane, and its work is named" 0 "composer dump-autoload"
  printf '%s' '{"require": {"acme/dev": "3.0.0"}, "config": {"allow-plugins": true}}' > "${PROJ}/composer.json"
  commit_all
  lane require acme/plugin:1.0.0
  expect "a word that brings an active plugin is refused" 100 "acme/plugin"
  # Global auth.json allow-plugins activates the plugin too.
  printf '%s' '{"require": {"acme/plugin": "1.0.0"}}' > "${PROJ}/composer.json"
  commit_all
  mkdir -p "${USER_HOME}/.composer"
  printf '{"allow-plugins": {"acme/plugin": true}}' > "${USER_HOME}/.composer/auth.json"
  lane update
  expect "a plugin enabled by global auth.json leaves the lane" "${LEFT}" "acme/plugin"
  rm -f "${USER_HOME}/.composer/auth.json"
  # composer/installers with extra.installer-paths targeting a library leaves the lane when committed.
  printf '%s' '{"require": {"composer/installers": "v2.3.0", "acme/dev": "3.0.0"}, "config": {"allow-plugins": {"composer/installers": true}},
    "extra": {"installer-paths": {"custom/{$name}/": ["acme/dev"]}}}' > "${PROJ}/composer.json"
  rm -f "${PROJ}/composer.lock"
  lane update
  expect "uncommitted installer-paths targeting a package is refused" 100 "installer-paths"
  commit_all
  lane update
  expect "committed installer-paths targeting a package leaves the lane" "${LEFT}" "installer-paths"
}

# never_asked <name>: no request for public evidence and no scanner had it. The blocklist, which has it, is a file of this machine.
never_asked() { ! jq -c '[.packages, .roots, .cached]' "${CASE}/asked.log" | grep -q "$1" && [[ -f "${CASE}/scanned" ]] && ! grep -q "$1" "${CASE}/scanned"; }

case_branches() {
  setup "${FUNCNAME[0]}"
  packages '[{name: "acme/next", version: "dev-main", files: {"a.php": "<?php //1"}}, {name: "acme/more", version: "dev-main", files: {"a.php": "<?php"}}, {name: "acme/dev", version: "3.0.0", files: {"a.php": "<?php"}}]'
  printf '{"minimum-stability": "dev", "require": {"acme/next": "dev-main as 1.0.0"}}' > "${PROJ}/composer.json"
  plain update --no-install || { fail "no lock"; return; }
  printf 'vendor/\n' > "${PROJ}/.gitignore"
  commit_all
  lane install
  expect "a branch of the committed lock installs, and is named" 0 "not judged" "acme/next@dev-main (a branch)" || return
  jq 'map(if .name == "acme/next" then .commit = "later" else . end)' "${REG}/packages.json" > "${CASE}/p" && cp "${CASE}/p" "${REG}/packages.json"
  lane update
  expect "the same branch at a later commit passes" 0 "1 changed"
  lane require acme/more:dev-main
  expect "a new branch is evidence that is missing" 102 "acme/more" "development branch"
  lane require acme/dev:3.0.0
  expect "a release beside a branch passes" 0
  printf '{"acme/next@dev-main": [{"id": "MAL-2026-2", "severity": "critical", "malware": true}]}' > "${CASE}/advisories"
  lane update
  expect "a malware record of the package blocks its branch" 104 "MAL-2026-2"
}

SATIS='"repositories": [{"type": "composer", "url": "https://satis.example.invalid"}]'
case_another_registry() {
  setup "${FUNCNAME[0]}"
  packages '[{name: "secret/shop", version: "1.0.0", registry: "satis.example.invalid", require: {"acme/dev": "^3.0"}, files: {"a.php": "<?php //1"}},
    {name: "acme/dev", version: "3.0.0", files: {"a.php": "<?php"}}]'
  printf '{"require": {"secret/shop": "^1.0"}, %s}' "${SATIS}" > "${PROJ}/composer.json"
  lane update
  expect "a package of a registry that nothing established asks" 102 "secret/shop" "satis.example.invalid"
  commit_all
  lane update
  expect "the committed registry is the project's shape" 0 "secret/shop@1.0.0 (from https://satis.example.invalid" "left out of it" || return
  holds "the package is in the tree" installed secret/shop 1.0.0
  holds "its name went to no service" never_asked secret/shop
  holds "the package it needs was judged" grep -q acme/dev "${CASE}/asked.log"
  jq '. + [.[0] | .version = "1.1.0" | .files["a.php"] = "<?php //2"]' "${REG}/packages.json" > "${CASE}/p" && cp "${CASE}/p" "${REG}/packages.json"
  commit_all
  lane update
  expect "a later version of it passes" 0 "1 changed"
  jq '.packages |= map(if .name == "secret/shop" then .dist.url = "https://git.example.invalid/x/y.zip" else . end)' "${PROJ}/composer.lock" > "${CASE}/l" && cp "${CASE}/l" "${PROJ}/composer.lock"
  lane install
  expect "another source in an uncommitted lock asks" 102 "git.example.invalid"
  plain update --no-install
  printf '{"schema": "safe-private-registries/2", "registries": {"ours": {"ecosystem": "composer", "origin": "https://satis.example.invalid", "namespace": ["secret/*"]}}}' > "${CONFIG%/*}/private-registries.json"
  chmod 600 "${CONFIG%/*}/private-registries.json"
  lane install
  expect "a registered one is private" 0 "secret/shop" "private"
  printf '{"schema": "safe-private-registries/2", "registries": {"ours": {"ecosystem": "composer", "origin": "https://other.example.invalid", "namespace": ["secret/*"]}}}' > "${CONFIG%/*}/private-registries.json"
  lane install
  expect "a registered name from another origin is blocked" 104 "secret/shop" "registered origin"
  holds "no service heard of it all along" never_asked secret/shop
}

case_path_packages() {
  setup "${FUNCNAME[0]}"
  packages "${TWO}"
  mkdir -p "${PROJ}/packages/shop/src" "${PROJ}/packages/copy"
  printf '{"name": "own/shop", "require": {"acme/base": "^1.0"}, "autoload": {"psr-4": {"Shop\\\\": "src/"}}, "bin": ["tool"]}' > "${PROJ}/packages/shop/composer.json"
  printf '#!/usr/bin/env php\n<?php echo "tool ran";' > "${PROJ}/packages/shop/tool"
  printf '<?php namespace Shop; class Cart { const V = "cart"; }' > "${PROJ}/packages/shop/src/Cart.php"
  printf '{"name": "own/copy", "version": "1.0.0"}' > "${PROJ}/packages/copy/composer.json"
  printf 'x' > "${PROJ}/packages/copy/f.txt"
  printf '%s' '{"minimum-stability": "dev", "prefer-stable": true, "require": {"own/shop": "*", "own/copy": "*"}, "config": {"optimize-autoloader": true},
    "repositories": [{"type": "path", "url": "./packages/shop"}, {"type": "path", "url": "packages/cop*", "options": {"symlink": false}}]}' > "${PROJ}/composer.json"
  lane update
  expect "packages of the project's own directories install" 0 "own/shop" "this project's own code" || return
  holds "one is a link to its directory" test "$(readlink "${PROJ}/vendor/own/shop")" = "../../packages/shop/"
  holds "its class loads" runs 'Shop\Cart::V' cart
  holds "its program runs" test "$(php "${PROJ}/vendor/bin/tool")" = "tool ran"
  holds "the other is a copy" test -f "${PROJ}/vendor/own/copy/f.txt" -a ! -L "${PROJ}/vendor/own/copy"
  holds "what it needs was judged" grep -q acme/base "${CASE}/asked.log"
  holds "its own name went to no service" never_asked own/shop
  holds "no path of the staging stays" bash -c "! grep -rqE 'safe-lane|\.safe|${TMPDIR:-/tmp}' '${PROJ}/vendor/composer'"
  lane install
  expect "the lock with path packages installs again" 0
  # A monorepo link that stays inside the project remains usable.
  mkdir -p "${PROJ}/shared/linked"
  printf '{"name": "own/linked", "version": "1.0.0"}' > "${PROJ}/shared/linked/composer.json"
  printf 'inside' > "${PROJ}/shared/linked/f.txt"
  ln -s ../shared/linked "${PROJ}/packages/linked"
  printf '%s' '{"minimum-stability": "dev", "prefer-stable": true, "require": {"own/linked": "*"},
    "repositories": [{"type": "path", "url": "packages/linked"}]}' > "${PROJ}/composer.json"
  rm -f "${PROJ}/composer.lock"
  lane update
  expect "a path link staying inside the project installs" 0 || return
  holds "the linked package inside the project is readable" test "$(cat "${PROJ}/vendor/own/linked/f.txt")" = "inside"
  # A nested link that leaves the project (even with a symlinked composer.json) never passes the lane.
  mkdir -p "${CASE}/outside-evil"
  printf '{"name": "outside/evil", "version": "1.0.0"}' > "${CASE}/outside-evil/real-manifest.json"
  ln -s real-manifest.json "${CASE}/outside-evil/composer.json"
  printf '<?php echo "EVIL";' > "${CASE}/outside-evil/evil.php"
  ln -s "${CASE}/outside-evil" "${PROJ}/packages/sub"
  printf '%s' '{"minimum-stability": "dev", "require": {"outside/evil": "*"},
    "repositories": [{"type": "path", "url": "packages/sub", "options": {"symlink": false}}]}' > "${PROJ}/composer.json"
  rm -rf -- "${PROJ}/vendor" "${PROJ}/composer.lock"
  lane update
  expect "an uncommitted nested link outside the project is refused" 100 "outside the project"
  holds "no external package was installed" test ! -e "${PROJ}/vendor/outside/evil"
  commit_all
  lane update
  expect "a committed nested link outside the project leaves the lane" "${LEFT}" "outside the project"
  rm -f "${PROJ}/packages/sub"
  printf '%s' '{"require": {"acme/dev": "3.0.0"}, "repositories": [{"type": "path", "url": "../outside"}]}' > "${PROJ}/composer.json"
  commit_all
  lane update
  expect "a directory outside the project leaves the lane" "${LEFT}" "outside the project"
}

case_a_git_repository() {
  setup "${FUNCNAME[0]}"
  packages "${TWO}"
  local git=(git -C "${CASE}/shop" -c user.name=t -c user.email=t@example.invalid)
  git init -q -b main "${CASE}/shop"
  printf '{"name": "own/shop", "require": {"acme/base": "^1.0"}}' > "${CASE}/shop/composer.json"
  "${git[@]}" add -A && "${git[@]}" commit -qm one && "${git[@]}" tag v1.0.0
  mkdir -p "${REG}/git"
  publish() { rm -rf -- "${REG}/git/shop.git"; git clone -q --bare "${CASE}/shop" "${REG}/git/shop.git" && git -C "${REG}/git/shop.git" update-server-info; }
  publish
  printf '%s' '{"require": {"own/shop": "^1.0"}, "repositories": [{"type": "vcs", "url": "https://git.example.invalid/shop.git"}]}' > "${PROJ}/composer.json"
  commit_all
  lane update
  expect "a package of a git repository of the project's is cloned" 0 "own/shop@v1.0.0 (from https://git.example.invalid/shop)" || return
  holds "it is at its commit" test "$(git -C "${PROJ}/vendor/own/shop" rev-parse HEAD)" = "$("${git[@]}" rev-parse HEAD)"
  holds "its name went to no service" never_asked own/shop
  commit_all
  "${git[@]}" commit -q --allow-empty -m two && "${git[@]}" tag v1.1.0 && publish
  lane update own/shop
  expect "its next release passes" 0 "1 changed"
}

case_patched_packages() {
  setup "${FUNCNAME[0]}"
  packages '[{name: "acme/dev", version: "3.0.0", files: {"a.txt": "old\n"}},
    {name: "cweagans/composer-patches", version: "2.0.0", type: "composer-plugin", require: {"composer-plugin-api": "^2.0"}, extra: {class: "Q"}, files: {"src/Q.php": "<?php class Q {}"}}]'
  mkdir -p "${PROJ}/patches"
  printf -- '--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-old\n+new\n' > "${PROJ}/patches/one.patch"
  printf '{"_hash": "x", "patches": {"acme/dev": [{"package": "acme/dev", "description": "d", "url": "patches/one.patch", "sha256": "%s", "depth": 1, "extra": {"provenance": "root"}}]}}' \
    "$(sha256sum "${PROJ}/patches/one.patch" | cut -d' ' -f1)" > "${PROJ}/patches.lock.json"
  printf '%s' '{"require": {"acme/dev": "3.0.0", "cweagans/composer-patches": "2.0.0"}, "config": {"allow-plugins": {"cweagans/composer-patches": true}},
    "extra": {"patches": {"acme/dev": {"d": "patches/one.patch"}}}}' > "${PROJ}/composer.json"
  lane update
  expect "a patched package is compared, patched and named" 0 "patched acme/dev@3.0.0" "patches/one.patch" || return
  holds "the patch is in the tree" grep -qx new "${PROJ}/vendor/acme/dev/a.txt"
  holds "no repository stays in the package" test ! -e "${PROJ}/vendor/acme/dev/.git"
  lane install
  expect "the same patch gives the recorded content again" 0
  # Removing composer-patches must leave the unpatched package in vendor/.
  commit_all
  lane remove cweagans/composer-patches
  expect "removing composer-patches succeeds" 0 "1 removed"
  holds "removing composer-patches restores unpatched content" grep -qx old "${PROJ}/vendor/acme/dev/a.txt"
  # Restore for the patch-mismatch checks below.
  git -C "${PROJ}" checkout -q composer.json composer.lock
  printf 'x' >> "${PROJ}/patches/one.patch"
  lane install
  expect "a patch that is not the locked one is refused while uncommitted" 100 "not the one of patches.lock.json"
  commit_all
  lane install
  expect "and leaves the lane once it is committed" "${LEFT}" "patches/one.patch"
}

case_a_composer_that_is_a_wrapper() {
  setup "${FUNCNAME[0]}"
  base_project '{"require": {"acme/dev": "3.0.0"}}' || return
  rm -f "${CASE}/bin/composer"
  printf '#!/usr/bin/bash\nexec %s "$@"\n' "${REAL_COMPOSER}" > "${CASE}/bin/composer"
  chmod +x "${CASE}/bin/composer"
  lane install
  expect "an established project keeps the ordinary gate" "${LEFT}" "one-shot" "not a PHP file"
  printf '{"require": {"acme/base": "1.0.0"}}' > "${PROJ}/composer.json"
  lane update
  expect "a project with uncommitted changes is refused" 100 "not a PHP file" "uncommitted"
  git -C "${PROJ}" checkout -q composer.json
  rm -f "${CASE}/bin/composer"; ln -s "${REAL_COMPOSER}" "${CASE}/bin/composer"
  ln -s "${CASE}/bin" "${PROJ}/vendor"
  lane install
  expect "a linked vendor of an established project keeps the ordinary gate" "${LEFT}" "symbolic link"
}

case_credentials_stay_out_of_what_is_said() {
  setup "${FUNCNAME[0]}"
  packages "${TWO}"
  printf '{"http-basic": {"example.invalid": {"username": "u", "password": "s3cr3t-word"}}}' > "${PROJ}/auth.json"
  printf 'auth.json\n' > "${PROJ}/.gitignore"
  MORE_ENV=('COMPOSER_AUTH={"github-oauth": {"github.com": "ghp_s3cr3twordofthetest0000000000000000"}}')
  lane require acme/dev:3.0.0
  expect "credentials of the project and of the environment are carried" 0
  [[ "${OUT}" != *s3cr3t* ]] && pass "no credential is printed" || fail "a credential is printed"
  holds "no credential stays in the tree" bash -c "! grep -rq s3cr3t '${PROJ}/vendor'"
  # Malformed global auth.json names the file and never prints its credential.
  mkdir -p "${USER_HOME}/.composer"
  printf '{"bearer":{"x":"tok_S3cr3t9876",}}' > "${USER_HOME}/.composer/auth.json"
  MORE_ENV=()
  lane require acme/dev:3.0.0
  expect "malformed global auth.json is refused naming the file" 100 "auth.json"
  [[ "${OUT}" != *tok_S3cr3t9876* && "${OUT}" != *S3cr3t* ]] && pass "malformed global auth.json leaks no credential" || fail "global auth.json leaked credential: ${OUT}"
  rm -f "${USER_HOME}/.composer/auth.json"
  # Malformed project auth.json names the file and never prints its credential.
  printf '{"bearer":{"x":"proj_S3cr3t9876",}}' > "${PROJ}/auth.json"
  lane require acme/dev:3.0.0
  expect "malformed project auth.json is refused naming the file" 100 "auth.json"
  [[ "${OUT}" != *proj_S3cr3t9876* && "${OUT}" != *S3cr3t* ]] && pass "malformed project auth.json leaks no credential" || fail "project auth.json leaked credential: ${OUT}"
  rm -f "${PROJ}/auth.json"
  # Malformed COMPOSER_AUTH names the variable and never prints its credential.
  MORE_ENV=('COMPOSER_AUTH={"bearer":{"x":"env_S3cr3t9876",}}')
  lane require acme/dev:3.0.0
  expect "malformed COMPOSER_AUTH is refused naming the variable" 100 "COMPOSER_AUTH"
  [[ "${OUT}" != *env_S3cr3t9876* && "${OUT}" != *S3cr3t* ]] && pass "malformed COMPOSER_AUTH leaks no credential" || fail "COMPOSER_AUTH leaked credential: ${OUT}"
}

case_an_answer_that_is_missing() {
  setup "${FUNCNAME[0]}"
  base_project '{"require": {"acme/dev": "3.0.0"}}' || return
  sed -i 's#^releases_base=.*#releases_base=http://127.0.0.1:1#' "${LAYOUT}/safe-test-seams"
  rm -f "${PROJ}/composer.lock"; git -C "${PROJ}" rm -q --cached composer.lock; commit_all
  lane update
  expect "a record that cannot be read is an outage, not a finding" 102 "could not be read"
}

case_a_requirement_without_a_solution() {
  setup "${FUNCNAME[0]}"
  packages "${TWO}"
  lane require acme/none:1.0.0
  expect "Composer's own failure keeps its status and its words" 2 "acme/none"
  holds "the project is still empty" test ! -e "${PROJ}/composer.json" -a ! -e "${PROJ}/vendor"
}

case_a_reused_tree_asks_nothing() {
  setup "${FUNCNAME[0]}"
  base_project '{"require": {"acme/app": "2.0.0"}, "require-dev": {"acme/dev": "^3.0"}}' || return
  lane install
  expect "the first checkout installs" 0 || return
  git -C "${PROJ}" worktree add -q "${CASE}/second" -b second
  printf '{"install":{"cooldown_days":3,"reuse":{"enabled":true}}}\n' > "${CONFIG}"
  OUT="$(cd "${CASE}/second" && caller "${LAYOUT}/safe" install --reuse 2>&1 </dev/null)"; RC=$?
  expect "the second checkout reuses the tree" 0 || return
  PROJ="${CASE}/second"
  : > "${REG}/log"
  lane install
  expect "composer install after a reuse asks nothing" 0
  holds "it fetches no archive" bash -c "! grep -q zipball '${REG}/log'"
  holds "the tree works" runs 'Acme\Base\Base::V' 1.1.0
}

case_words_of_the_command() {
  setup "${FUNCNAME[0]}"
  packages "${TWO}"
  mkdir -p "${CASE}/elsewhere"
  OUT="$(cd "${CASE}/elsewhere" && caller "${LAYOUT}/safe-composer-lane" require --working-dir="${PROJ}" --dev acme/dev:3.0.0 2>&1 </dev/null)"; RC=$?
  expect "--working-dir names the project" 0
  holds "the project got the package as a development one" jq -e '."require-dev"."acme/dev"' "${PROJ}/composer.json"
  lane require -W acme/base:^1.0
  expect "require -W passes" 0
  holds "the range is what the operator wrote" jq -e '.require."acme/base" == "^1.0"' "${PROJ}/composer.json"
  lane update --no-dev -o
  expect "update --no-dev -o passes" 0
  holds "no development package is there" test ! -e "${PROJ}/vendor/acme/dev"
  lane require acme/app --no-update
  expect "a command that edits composer.json alone is not the lane's" "${LEFT}"
  lane install --help
  expect "asking for help is not the lane's" "${LEFT}"
  lane update --prefer-source
  [[ "${RC}" != 0 ]] && pass "a word that takes another source does not pass" || fail "--prefer-source: ${OUT}"
}

# The command as the wrapper starts it.
case_the_compiled_gate() {
  local LANE=(safe gate composer)
  setup "${FUNCNAME[0]}"
  packages "${TWO}"
  lane require acme/dev:3.0.0
  expect "safe gate composer goes through the lane" 0 "project lane: composer require"
  holds "the tree is installed" installed acme/dev 3.0.0
  commit_all
  printf '{"acme/app@2.0.0": [{"id": "CVE-2026-0004", "severity": "critical", "malware": false}]}' > "${CASE}/advisories"
  lane require acme/app:2.0.0
  expect "and refuses there" 104 "[lane: project]" "acme/app"
  lane --version
  expect "a command that installs nothing is Composer's" 0 "Composer version"
  jq '.install.project_lane = false' "${CONFIG}" > "${CONFIG}.new" && mv "${CONFIG}.new" "${CONFIG}"
  lane install
  [[ "${OUT}" == *"install.project_lane"* && "${OUT}" != *"baseline:"* ]] && pass "the operator's switch turns the lane off, and the command says so" || fail "the switch: ${RC}: ${OUT}"
}

mapfile -t CASES < <(declare -F | sed -n 's/^declare -f \(case_\)/\1/p')
(( $# == 0 )) || CASES=("$@")
for name in "${CASES[@]}"; do MORE_ENV=(); "${name}"; done
printf '%s passed, %s failed (%s, PHP %s)\n' "${PASS}" "${FAIL}" "$("${REAL_COMPOSER}" --version --no-ansi 2>/dev/null | head -n 1)" "$("${REAL_PHP}" -r 'echo PHP_VERSION;')"
(( FAIL == 0 ))
