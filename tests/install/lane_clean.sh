#!/usr/bin/env bash
# Ticket 1694: project-lane diagnostic cleaner (safe_gate_lane_clean and
# safe_gate_lane_clean_controls in lib/gate-lib.sh).
#
# Verifies:
#   1. Ordinary package names (basic, token, bearer, jsonwebtoken, csrf-token,
#      secret-stack, password-prompt, apikey, @scope/token) are never printed
#      as `***` across every kind of line the lane prints.
#   2. Differential guarantee against the frozen origin/main (4c2be87) function:
#      over a generated corpus (tests/install/lane_clean_corpus.py) driven in
#      line mode through `safe-core lane-redact` (6-char substring leak check),
#      every sample hidden by the reference is hidden by `lane-redact` (zero
#      exceptions); key-shaped names hide short values too; quoted JSON keys,
#      CLI option forms, and URL backslash edge cases are handled; a stratified
#      wiring sample goes through the real `safe_gate_lane_clean` from a layout;
#      and `safe_gate_lane_clean` fails closed when `safe-core` cannot run.
#   3. Proven validated-token call sites use control-character cleaning only
#      (safe_gate_lane_clean_controls); uncontrolled text keeps credential
#      redaction (safe_gate_lane_clean).
#   4. Control-character, newline/tab, C1 and invisible/bidi format-character
#      cleaning is unchanged everywhere.
#
# All credential values in this file are made up.

set -uo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=tests/lib/safe-core.sh
. "${ROOT}/tests/lib/safe-core.sh"
# shellcheck source=tests/lib/gate-lib-under-test.sh
. "${ROOT}/tests/lib/gate-lib-under-test.sh"

PASS_COUNT=0
FAIL_COUNT=0
pass() { printf 'ok - %s\n' "$*"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { printf 'not ok - %s\n' "$*" >&2; FAIL_COUNT=$((FAIL_COUNT + 1)); }

TMP_ROOT="$(mktemp -d "${SAFE_TEST_ROOT}/lane-clean.XXXXXX")"
safe_test_compose_exit_trap "rm -rf -- \"\$TMP_ROOT\""

# The compiled lane has no functions to source: under its port the same words go through its test build, one call at a time
# (internal/lane/call_safetest.go), and the cases of the Bash's own steps are left to its Go tests.
compiled=0; [[ " ${SAFE_TEST_PORT:-} " != *" safe "* ]] || compiled=1
held_by() { (( compiled )) || return 1; printf '# %s: held by %s\n' "$1" "$2"; }
if (( compiled )); then
  LANE_CALL="${TMP_ROOT}/lane-call"
  mkdir -p "${LANE_CALL}"
  safe_core_test_prepare "${ROOT}" "${LANE_CALL}/safe-lane-call" || { printf 'FAIL: safe-core cannot be built\n' >&2; exit 1; }
  install -m 0644 "${ROOT}/share/env.list" "${LANE_CALL}/safe-env.list"
  : > "${LANE_CALL}/safe-lane-call.bash"   # what says the program is a port
  safe_test_write_roots "${LANE_CALL}" "${TMP_ROOT}/lane-call-home" || exit 1
  safe_gate_lane_clean() { "${LANE_CALL}/safe-lane-call" clean "$1"; }
  safe_gate_lane_clean_controls() { "${LANE_CALL}/safe-lane-call" clean_controls "$1"; }
  safe_gate_project_lane_refuse() { REFUSED=("$3" "$4"); }
  safe_gate_project_lane_print_refusal() { "${LANE_CALL}/safe-lane-call" refuse "${REFUSED[@]}"; }
  safe_gate_project_lane_oneshot_line() { "${LANE_CALL}/safe-lane-call" oneshot_line "$2"; }
fi

# Frozen reference copy of safe_gate_lane_clean from origin/main (commit 4c2be87).
# Kept verbatim for differential verification (no exception list).
safe_gate_lane_clean_ref_4c2be87() {
  printf '%s' "$1" | LC_ALL=C tr -d '\000-\010\013-\037\177' | LC_ALL=C tr '\t\n' '  ' \
    | LC_ALL=C sed -E $'s/\xc2[\x80-\x9f]//g; s/\xe2\x80[\x8b-\x8f\xa8-\xae]//g; s/\xe2\x81[\xa0-\xaf]//g; s/\xef\xbb\xbf//g; s/\xd8\x9c//g' \
    | LC_ALL=C sed -E '
      s#([Pp][Rr][Oo][Xx][Yy]-)?[Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn][[:space:]]*[:=][[:space:]]*[^[:space:]]+([[:space:]]+[^[:space:]]+)?#Authorization: ***#g;
      s#(([Bb][Ee][Aa][Rr][Ee][Rr])|([Bb][Aa][Ss][Ii][Cc])|([Tt][Oo][Kk][Ee][Nn]))[[:space:]]+[A-Za-z0-9._~+/=-]{6,}#\1 ***#g;
      s#(://)[^/@[:space:]]*@#\1***@#g;
      s#(://[^[:space:]?\#]*)[?\#][^[:space:]]*#\1?***#g;
      s#((_auth|_authToken|_auth_token|_password|token|password|secret|apikey|api_key)[=:][[:space:]]*)[^[:space:]]+#\1***#Ig'
}

PKG_NAMES=(
  basic
  token
  bearer
  jsonwebtoken
  csrf-token
  secret-stack
  password-prompt
  apikey
  @scope/token
)

LAYOUT=""
FAKE_REAL_BIN=""
prepare_lane_layout() {
  [[ -n "${LAYOUT}" ]] && return 0
  local core_bin="${TMP_ROOT}/safe-core"
  safe_core_test_prepare "${ROOT}" "${core_bin}" || { fail "safe-core build failed"; return 1; }
  local empty_home="${TMP_ROOT}/empty-home"
  local roots_dir="${TMP_ROOT}/roots"
  mkdir -p "${empty_home}" "${roots_dir}"
  LAYOUT="$(safe_test_layout "${ROOT}" "${TMP_ROOT}/layout" --roots-under "${roots_dir}" --operator-home "${empty_home}")" \
    || { fail "safe_test_layout failed"; return 1; }
  SAFE_DIR="${LAYOUT}"
  mkdir -p "${roots_dir}/config/run" "${roots_dir}/data"
  printf '{"install":{"cooldown_days":0}}\n' > "${roots_dir}/config/run/config.json"

  # Minimal fake node + npm-cli.js for runtime resolution and probes
  # (only bash builtins, no external tools).
  local fake_prefix="${TMP_ROOT}/fake-node"
  FAKE_REAL_BIN="${fake_prefix}/bin"
  mkdir -p "${FAKE_REAL_BIN}" "${fake_prefix}/lib/node_modules/npm/bin"
  cat > "${FAKE_REAL_BIN}/node" <<'NODE'
#!/usr/bin/env bash
case "${3:-}" in
  deref) printf '{"command":"install"}\n'; exit 0 ;;
  capability) printf '{"version":"11.12.1","atFloor":true,"missing":[]}\n'; exit 0 ;;
  agreement) printf '{"disagreements":[]}\n'; exit 0 ;;
  config-discover) printf '{"names":[]}'; exit 0 ;;
  config-audit) printf '{"registries":{"schema_version":1,"registry":"https://registry.npmjs.org/","scope":"","scoped":{}},"platform":{}}'; exit 0 ;;
  config-stage|npm-run) shift 4; exec "$@" ;;
  selection) printf '{"os":"linux","cpu":"x64","libc":"glibc","omit":[]}\n'; exit 0 ;;
  registries) printf '{"schema_version":1,"registry":"https://registry.npmjs.org/","scope":"","scoped":{}}\n'; exit 0 ;;
esac
case "${1:-}" in
  */npm-cli.js)
    for a in "$@"; do
      if [[ "$a" == "config" ]]; then
        printf '{"package-lock":true,"ignore-scripts":true,"os":null,"cpu":null,"registry":"https://registry.npmjs.org/","allow-git":"none","replace-registry-host":"always","git":"/bin/false","min-release-age":0,"min-release-age-exclude":[]}\n'
        exit 0
      fi
      if [[ "$a" == "--package-lock-only" ]]; then
        printf 'npm error code E500\n' >&2
        printf 'npm error npm install jsonwebtoken express@5.1.0\n' >&2
        printf 'npm error npm install basic lodash-es@4.17.21\n' >&2
        printf 'npm error introduced: csrf-token 1.0.0-rc.1, other\n' >&2
        printf 'npm error node_modules/@scope/token: missing\n' >&2
        printf 'npm error Authorization: Bearer fake.proj.diag12345\n' >&2
        printf 'npm error --_authToken fakeprojopt12345 left-pad@1.3.0\n' >&2
        exit 9
      fi
    done
    ;;
esac
exit 1
NODE
  chmod +x "${FAKE_REAL_BIN}/node"
  printf '#!/usr/bin/env bash\nexit 1\n' > "${fake_prefix}/lib/node_modules/npm/bin/npm-cli.js"
  chmod +x "${fake_prefix}/lib/node_modules/npm/bin/npm-cli.js"
  ln -s "${fake_prefix}/lib/node_modules/npm/bin/npm-cli.js" "${FAKE_REAL_BIN}/npm"
  return 0
}

run_lane_npm() {
  local proj="$1" err="$2"
  shift 2
  (
    cd -- "${proj}" && env -i \
      PATH="${FAKE_REAL_BIN}:/usr/bin:/bin" \
      HOME="${TMP_ROOT}/empty-home" \
      TMPDIR="${TMP_ROOT}" \
      "${LAYOUT}/safe" gate npm -- "$@"
  ) </dev/null >/dev/null 2>"${err}"
}

make_lane_project() {
  local dir="$1" manifest_json="$2"
  rm -rf -- "${dir}"
  mkdir -p "${dir}"
  printf '%s\n' "${manifest_json}" > "${dir}/package.json"
  printf '{"name":"proj","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"proj","version":"1.0.0"}}}\n' > "${dir}/package-lock.json"
}

assert_eq() {
  local got="$1" want="$2" ctx="$3"
  if [[ "${got}" != "${want}" ]]; then
    fail "${ctx}: expected $(printf '%q' "${want}"), got $(printf '%q' "${got}")"
    return 1
  fi
  return 0
}

assert_hidden() {
  local out="$1" secret="$2" ctx="$3"
  if [[ "${out}" == *"${secret}"* ]]; then
    fail "${ctx}: secret '${secret}' leaked in: ${out}"
    return 1
  fi
  if [[ "${out}" != *'***'* ]]; then
    fail "${ctx}: expected '***' marker in: ${out}"
    return 1
  fi
  return 0
}

# ---------------------------------------------------------------------------
# Point 1: A package name is never printed as `***`.
# One case per kind of line the lane prints.
# ---------------------------------------------------------------------------

# 1a. Echoed command (function-level + real lane argument refusal).
case_point1_echoed_command() {
  local pkg out sample err rc
  for pkg in "${PKG_NAMES[@]}"; do
    for sample in \
      "npm install ${pkg} express@5.1.0" \
      "npm install ${pkg} lodash-es@4.17.21" \
      "npm install ${pkg} 1.0.0-rc.1" \
      "npm install ${pkg} wordvalue"
    do
      out="$(safe_gate_lane_clean "${sample}")"
      assert_eq "${out}" "${sample}" "$FUNCNAME (${sample})" || return 1
    done
  done

  # Driven through the real project lane: caller argument echoed in argument refusal.
  prepare_lane_layout || return 1
  local proj="${TMP_ROOT}/proj-echo"
  make_lane_project "${proj}" '{"name":"proj","version":"1.0.0"}'
  for sample in \
    "jsonwebtoken express@5.1.0" \
    "basic lodash-es@4.17.21" \
    "csrf-token 1.0.0-rc.1" \
    "@scope/token express@5.1.0"
  do
    err="${TMP_ROOT}/echo.err"
    rc=0
    run_lane_npm "${proj}" "${err}" install "${sample}" || rc=$?
    if (( rc != 100 )); then
      fail "$FUNCNAME: real lane expected exit 100 for '${sample}', got ${rc} ($(cat "${err}"))"
      return 1
    fi
    if ! grep -Fq -- "(${sample})" "${err}" || grep -Fq -- '***' "${err}"; then
      fail "$FUNCNAME: real lane corrupted echoed arg '${sample}': $(cat "${err}")"
      return 1
    fi
  done
  pass "$FUNCNAME"
}

# 1b. Refusal's two parts (stake and todo): driven through real lane + function.
case_point1_refusal_two_parts() {
  prepare_lane_layout || return 1
  local pkg proj="${TMP_ROOT}/proj-refusal" err="${TMP_ROOT}/refusal.err" rc
  # Real project lane: manifest.dependencies.<pkg>: ... (tests colon rule too!)
  for pkg in "${PKG_NAMES[@]}"; do
    make_lane_project "${proj}" "$(jq -cn --arg p "${pkg}" '{name:"proj",version:"1.0.0",dependencies:{($p):"file:../local-pkg"}}')"
    rc=0
    run_lane_npm "${proj}" "${err}" install || rc=$?
    if (( rc != 100 )); then
      fail "$FUNCNAME: real lane manifest refusal for '${pkg}' expected 100, got ${rc} ($(cat "${err}"))"
      return 1
    fi
    if ! grep -Fq -- "manifest.dependencies.${pkg}: " "${err}" || grep -Fq -- '***' "${err}"; then
      fail "$FUNCNAME: real lane refusal corrupted '${pkg}': $(cat "${err}")"
      return 1
    fi
  done

  # Refusal's two parts (stake + todo) via safe_gate_project_lane_refuse + print_refusal.
  local out stake todo
  for pkg in "${PKG_NAMES[@]}"; do
    stake="the installed tree differs from the judged lockfile (node_modules/${pkg}: version_mismatch; introduced: ${pkg} 1.0.0-rc.1, ${pkg} express@5.1.0)"
    todo="replace ${pkg} lodash-es@4.17.21 or ${pkg} 1.0.0-rc.1 and retry"
    out="$(
      safe_gate_project_lane_refuse 100 install "${stake}" "${todo}" || true
      safe_gate_project_lane_print_refusal 2>&1
    )"
    if [[ "${out}" != *"${stake}"* || "${out}" != *"${todo}"* || "${out}" == *'***'* ]]; then
      fail "$FUNCNAME: refusal parts corrupted for '${pkg}': ${out}"
      return 1
    fi
  done

  # One-shot line via safe_gate_project_lane_oneshot_line.
  for pkg in "${PKG_NAMES[@]}"; do
    out="$(safe_gate_project_lane_oneshot_line install "manifest.dependencies.${pkg}: file dependency (${pkg} 1.0.0-rc.1)" 2>&1)"
    if [[ "${out}" != *"manifest.dependencies.${pkg}: file dependency (${pkg} 1.0.0-rc.1)"* || "${out}" == *'***'* ]]; then
      fail "$FUNCNAME: one-shot line corrupted for '${pkg}': ${out}"
      return 1
    fi
  done
  pass "$FUNCNAME"
}

# 1c. Finding line (driven through safe_gate_project_lane_audit_roots with stub audit).
case_point1_finding() {
  ! held_by "$FUNCNAME" "the laneredact tests (package names)" || return 0
  local work="${TMP_ROOT}/finding"
  mkdir -p "${work}"
  local stub_audit="${work}/stub-audit"
  cat > "${stub_audit}" <<'STUB'
#!/usr/bin/env bash
# Only builtins and absolute paths (brief fake-program rule).
pkg=""
for a in "$@"; do
  case "$a" in
    *@*) pkg="${a%@*}" ;;
  esac
done
printf 'WARN: advisory on %s 1.0.0-rc.1 and %s express@5.1.0\n' "${pkg}" "${pkg}" >&2
exit 10
STUB
  chmod +x "${stub_audit}"

  local records_json present_json pkg
  records_json='[]'
  present_json='[]'
  for pkg in "${PKG_NAMES[@]}"; do
    records_json="$(jq -c --arg n "${pkg}" '. + [{name:$n, version:"1.0.0-rc.1", host:"registry.npmjs.org"}]' <<<"${records_json}")"
    present_json="$(jq -c --arg n "${pkg}" '. + [{name:$n, version:"1.0.0-rc.1"}]' <<<"${present_json}")"
  done
  jq -cn --argjson r "${records_json}" '{records:$r}' > "${work}/report.json"
  jq -cn --argjson p "${present_json}" '{verification:{present_direct:$p}}' > "${work}/bind.json"

  local out
  out="$(
    safe_gate_project_lane_receipt() { printf 'null'; }
    safe_gate_project_lane_audit_identity() {
      local audit="$1" id="$4" errf="$5"
      "${audit}" "${id}" 2>"${errf}"
    }
    safe_gate_project_lane_audit_roots "${stub_audit}" "/bin/true" "${work}/report.json" "${work}" "${work}/bind.json" 2>&1
  )"
  for pkg in "${PKG_NAMES[@]}"; do
    local want="safe: project lane: FINDING: ${pkg}@1.0.0-rc.1: WARN: advisory on ${pkg} 1.0.0-rc.1 and ${pkg} express@5.1.0"
    if [[ "${out}" != *"${want}"* ]]; then
      fail "$FUNCNAME: missing or corrupted finding for '${pkg}': ${out}"
      return 1
    fi
  done
  if [[ "${out}" == *'***'* ]]; then
    fail "$FUNCNAME: unexpected '***' in findings: ${out}"
    return 1
  fi
  pass "$FUNCNAME"
}

# 1d. Prompt line (driven through safe_gate_project_lane_say_items + gap/socket/malice prompt helpers).
case_point1_prompt_line() {
  ! held_by "$FUNCNAME" "the laneredact tests (package names)" || return 0
  local work="${TMP_ROOT}/prompt"
  mkdir -p "${work}"
  local items_json='[]' cov_json='[]' pkg
  for pkg in "${PKG_NAMES[@]}"; do
    items_json="$(jq -c --arg n "${pkg}" '. + [{
      name: $n,
      version: "1.0.0-rc.1",
      advisories: ["GHSA-0000-0000-0001"],
      carried: [$n],
      detail: ("introduced: " + $n + " 1.0.0-rc.1, " + $n + " express@5.1.0, " + $n + " otherword")
    }]' <<<"${items_json}")"
    cov_json="$(jq -c --arg n "${pkg}" '. + [{
      name: $n,
      version: "1.0.0-rc.1",
      gap: ("publish time unavailable for " + $n + " 1.0.0-rc.1 (" + $n + " otherword)")
    }]' <<<"${cov_json}")"
  done
  jq -cn --argjson items "${items_json}" --argjson cov "${cov_json}" \
    '{outstanding:[{class:"adverse_advisory", items:$items}], coverage:$cov}' > "${work}/report.json"

  local out
  out="$(
    safe_gate_tty_printf() { printf "$@"; }
    safe_gate_project_lane_say_items "${work}/report.json" adverse_advisory
  )"
  for pkg in "${PKG_NAMES[@]}"; do
    local want="  ${pkg}@1.0.0-rc.1 — GHSA-0000-0000-0001 (the advisory is in its bundled member ${pkg}) — introduced: ${pkg} 1.0.0-rc.1, ${pkg} express@5.1.0, ${pkg} otherword"
    if [[ "${out}" != *"${want}"* ]]; then
      fail "$FUNCNAME: say_items corrupted '${pkg}': ${out}"
      return 1
    fi
  done
  if [[ "${out}" == *'***'* ]]; then
    fail "$FUNCNAME: unexpected '***' in say_items: ${out}"
    return 1
  fi

  # Gap prompt line shape (same jq + clean loop as safe_gate_project_lane_prompt_gap)
  out="$(
    jq -r '.coverage[] | "  " + (if .name != "" then "\(.name)@\(.version): " else "" end) + .gap' "${work}/report.json" | while IFS= read -r line; do
      printf '%s\n' "$(safe_gate_lane_clean "${line}")"
    done
  )"
  for pkg in "${PKG_NAMES[@]}"; do
    local want="  ${pkg}@1.0.0-rc.1: publish time unavailable for ${pkg} 1.0.0-rc.1 (${pkg} otherword)"
    if [[ "${out}" != *"${want}"* ]]; then
      fail "$FUNCNAME: gap prompt line corrupted '${pkg}': ${out}"
      return 1
    fi
  done
  if [[ "${out}" == *'***'* ]]; then
    fail "$FUNCNAME: unexpected '***' in gap prompt lines: ${out}"
    return 1
  fi

  # Malice and Socket prompt detail lines
  for pkg in "${PKG_NAMES[@]}"; do
    local detail="alert on ${pkg} 1.0.0-rc.1 affecting ${pkg} lodash-es@4.17.21"
    out="$(safe_gate_lane_clean "${detail}")"
    assert_eq "${out}" "${detail}" "$FUNCNAME (malice/socket detail ${pkg})" || return 1
  done
  pass "$FUNCNAME"
}

# 1e. Recorded line (safe_gate_project_lane_record_confirmed, revoke, and clean).
case_point1_recorded_line() {
  ! held_by "$FUNCNAME" "the laneredact tests (package names)" || return 0
  local work="${TMP_ROOT}/recorded"
  mkdir -p "${work}"
  local conf_json='[]' present_json='[]' pkg
  for pkg in "${PKG_NAMES[@]}"; do
    conf_json="$(jq -c --arg n "${pkg}" '. + [{name:$n, version:"1.0.0-rc.1", token:"TOLERATED_WARN_TTY_OVERRIDE", gate_exit:15}]' <<<"${conf_json}")"
    present_json="$(jq -c --arg n "${pkg}" '. + [{name:$n, version:"1.0.0-rc.1"}]' <<<"${present_json}")"
  done
  jq -cn --argjson c "${conf_json}" '{confirmed_records:$c}' > "${work}/final.json"
  jq -cn --argjson p "${present_json}" '{verification:{present_direct:$p}}' > "${work}/bind.json"

  local out
  out="$(
    safe_gate_project_lane_approve() { return 0; }
    safe_gate_project_lane_receipt() { printf '{"verdict":"TOLERATED_WARN_TTY_OVERRIDE"}'; }
    safe_gate_project_lane_record_confirmed "/bin/true" "${work}" "${work}/bind.json" "${work}/final.json" 2>&1
  )"
  for pkg in "${PKG_NAMES[@]}"; do
    local want="safe: project lane: recorded ${pkg}@1.0.0-rc.1 as TOLERATED_WARN_TTY_OVERRIDE (your confirmation; exportable)"
    if [[ "${out}" != *"${want}"* ]]; then
      fail "$FUNCNAME: recorded line missing/corrupted for '${pkg}': ${out}"
      return 1
    fi
  done

  # Revoked line via safe_gate_project_lane_revoke
  local adv_json='[]'
  for pkg in "${PKG_NAMES[@]}"; do
    adv_json="$(jq -c --arg n "${pkg}" '. + [{name:$n, version:"1.0.0-rc.1", host:"registry.npmjs.org"}]' <<<"${adv_json}")"
  done
  jq -cn --argjson a "${adv_json}" '{adverse:$a}' > "${work}/rev-report.json"
  out="$(
    safe_gate_project_lane_store_call() {
      jq -c '{revoked: .identities}' "$3" > "$4"
      return 0
    }
    safe_gate_project_lane_revoke "/bin/true" "${work}/rev-report.json" "${work}" 2>&1
  )"
  for pkg in "${PKG_NAMES[@]}"; do
    local want="safe: project lane: the receipt of ${pkg}@1.0.0-rc.1 was revoked: this command's evidence supersedes it"
    if [[ "${out}" != *"${want}"* ]]; then
      fail "$FUNCNAME: revoked line missing/corrupted for '${pkg}': ${out}"
      return 1
    fi
  done

  # Recorded-style text with space-separated version/word through safe_gate_lane_clean
  for pkg in "${PKG_NAMES[@]}"; do
    local line="recorded ${pkg} 1.0.0-rc.1 (followed by ${pkg} express@5.1.0)"
    out="$(safe_gate_lane_clean "${line}")"
    assert_eq "${out}" "${line}" "$FUNCNAME (clean ${pkg})" || return 1
  done
  pass "$FUNCNAME"
}

# 1f. Rendered child diagnostic (safe_gate_lane_render + safe_gate_lane_show_npm_error + real lane).
case_point1_rendered_child_diagnostic() {
  local work="${TMP_ROOT}/child-diag"
  mkdir -p "${work}"
  local diag="${work}/npm.err" pkg
  : > "${diag}"
  for pkg in "${PKG_NAMES[@]}"; do
    printf 'npm error introduced: %s 1.0.0-rc.1, other\n' "${pkg}" >> "${diag}"
    printf 'npm error peer dep missing: %s express@5.1.0\n' "${pkg}" >> "${diag}"
    printf 'npm error could not resolve %s lodash-es@4.17.21\n' "${pkg}" >> "${diag}"
    printf 'npm error node_modules/%s: missing\n' "${pkg}" >> "${diag}"
  done

  local out
  if ! held_by "$FUNCNAME (the functions)" "the project below"; then
    out="$(safe_gate_lane_render "${diag}" "npm: " 0 2>&1)"
    for pkg in "${PKG_NAMES[@]}"; do
      if [[ "${out}" != *"npm: npm error introduced: ${pkg} 1.0.0-rc.1, other"* ]] \
        || [[ "${out}" != *"npm: npm error peer dep missing: ${pkg} express@5.1.0"* ]] \
        || [[ "${out}" != *"npm: npm error could not resolve ${pkg} lodash-es@4.17.21"* ]] \
        || [[ "${out}" != *"npm: npm error node_modules/${pkg}: missing"* ]]; then
        fail "$FUNCNAME: safe_gate_lane_render corrupted '${pkg}': ${out}"
        return 1
      fi
    done
    if [[ "${out}" == *'***'* ]]; then
      fail "$FUNCNAME: unexpected '***' in rendered child diagnostic: ${out}"
      return 1
    fi

    # Also through safe_gate_lane_show_npm_error (which strips `npm error ` and caps at 14 lines)
    local short="${work}/npm-short.err"
    printf 'npm error introduced: csrf-token 1.0.0-rc.1, other\nnpm error npm install jsonwebtoken express@5.1.0\nnpm error npm install basic lodash-es@4.17.21\nnpm error node_modules/@scope/token: missing\n' > "${short}"
    out="$(SAFE_GATE_LANE_SCRATCH="${work}" safe_gate_lane_show_npm_error "${short}" 2>&1)"
    if [[ "${out}" != *"npm: introduced: csrf-token 1.0.0-rc.1, other"* ]] \
      || [[ "${out}" != *"npm: npm install jsonwebtoken express@5.1.0"* ]] \
      || [[ "${out}" != *"npm: npm install basic lodash-es@4.17.21"* ]] \
      || [[ "${out}" != *"npm: node_modules/@scope/token: missing"* ]] \
      || [[ "${out}" == *'***'* ]]; then
      fail "$FUNCNAME: safe_gate_lane_show_npm_error corrupted package names: ${out}"
      return 1
    fi

  fi

  # Also driven end-to-end through the real project lane's projection failure
  prepare_lane_layout || return 1
  local proj="${TMP_ROOT}/proj-diag" err="${TMP_ROOT}/proj-diag.err" rc=0
  make_lane_project "${proj}" '{"name":"proj","version":"1.0.0"}'
  run_lane_npm "${proj}" "${err}" install || rc=$?
  if (( rc != 9 )); then
    fail "$FUNCNAME: real lane projection failure expected exit 9, got ${rc} ($(cat "${err}"))"
    return 1
  fi
  if ! grep -Fq -- 'npm: npm install jsonwebtoken express@5.1.0' "${err}" \
    || ! grep -Fq -- 'npm: npm install basic lodash-es@4.17.21' "${err}" \
    || ! grep -Fq -- 'npm: introduced: csrf-token 1.0.0-rc.1, other' "${err}" \
    || ! grep -Fq -- 'npm: node_modules/@scope/token: missing' "${err}" \
    || ! grep -Fq -- 'npm: --_authToken *** left-pad@1.3.0' "${err}"; then
    fail "$FUNCNAME: real lane projection diagnostic corrupted package names: $(cat "${err}")"
    return 1
  fi
  if grep -Fq -- 'fake.proj.diag12345' "${err}" || grep -Fq -- 'fakeprojopt12345' "${err}"; then
    fail "$FUNCNAME: real lane projection diagnostic leaked credential: $(cat "${err}")"
    return 1
  fi
  pass "$FUNCNAME"
}

# ---------------------------------------------------------------------------
# Point 2: Differential corpus against frozen origin/main (4c2be87),
# key-shaped short-value corpus, and per-rule focused cases (for mutations).
# ---------------------------------------------------------------------------

# 2A. Exact differential case over the generated corpus (lane_clean_corpus.py),
# driven in line mode through BOTH the frozen origin/main (4c2be87) sed
# reference and `safe-core lane-redact` with the 6-char substring leak test.
# Zero exceptions: every A/D record hidden by the reference MUST be hidden by
# `safe-core lane-redact`, and every additive X record MUST be hidden.
case_point2_differential_corpus() {
  prepare_lane_layout || return 1
  local dir="${TMP_ROOT}/diff-corpus"
  mkdir -p "${dir}"
  cat > "${dir}/ref-4c2be87.sed" <<'SED'
s#([Pp][Rr][Oo][Xx][Yy]-)?[Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn][[:space:]]*[:=][[:space:]]*[^[:space:]]+([[:space:]]+[^[:space:]]+)?#Authorization: ***#g;
s#(([Bb][Ee][Aa][Rr][Ee][Rr])|([Bb][Aa][Ss][Ii][Cc])|([Tt][Oo][Kk][Ee][Nn]))[[:space:]]+[A-Za-z0-9._~+/=-]{6,}#\1 ***#g;
s#(://)[^/@[:space:]]*@#\1***@#g;
s#(://[^[:space:]?\#]*)[?\#][^[:space:]]*#\1?***#g;
s#((_auth|_authToken|_auth_token|_password|token|password|secret|apikey|api_key)[=:][[:space:]]*)[^[:space:]]+#\1***#Ig
SED

  local gen_out cmp_out
  gen_out="$(python3 -I "${ROOT}/tests/install/lane_clean_corpus.py" generate \
    --corpus "${dir}/corpus.tsv" --text "${dir}/text.txt" --wiring "${dir}/wiring.tsv")" \
    || { fail "$FUNCNAME: corpus generator failed"; return 1; }
  LC_ALL=C sed -E -f "${dir}/ref-4c2be87.sed" "${dir}/text.txt" > "${dir}/ref.out" \
    || { fail "$FUNCNAME: reference sed failed"; return 1; }
  "${LAYOUT}/safe-core" lane-redact < "${dir}/text.txt" > "${dir}/new.out" \
    || { fail "$FUNCNAME: safe-core lane-redact failed"; return 1; }
  if ! cmp_out="$(python3 -I "${ROOT}/tests/install/lane_clean_corpus.py" compare \
      --corpus "${dir}/corpus.tsv" --ref "${dir}/ref.out" --new "${dir}/new.out" --show 25)"; then
    printf '%s\n' "${cmp_out}" >&2
    fail "$FUNCNAME: differential regression detected"
    return 1
  fi
  pass "$FUNCNAME (${gen_out}; $(printf '%s' "${cmp_out}" | tr '\n' '; '))"
}

# 2A-wire. Drive a stratified sample (~300+ lines across all corpus families)
# through the REAL `safe_gate_lane_clean` from the layout so wiring is held,
# not only the Go rules in isolation.
case_point2_wiring_through_gate_lib() {
  prepare_lane_layout || return 1
  local dir="${TMP_ROOT}/diff-corpus"
  if [[ ! -r "${dir}/wiring.tsv" ]]; then
    mkdir -p "${dir}"
    python3 -I "${ROOT}/tests/install/lane_clean_corpus.py" generate \
      --corpus "${dir}/corpus.tsv" --text "${dir}/text.txt" --wiring "${dir}/wiring.tsv" >/dev/null \
      || { fail "$FUNCNAME: corpus generator failed"; return 1; }
  fi
  local kind fam val text got core_got ref_got checked=0
  local -a lines=()
  while IFS=$'\t' read -r kind fam val text; do
    checked=$((checked + 1))
    got="$(safe_gate_lane_clean "${text}")"
    # Verify exact parity with direct safe-core lane-redact on control-clean text
    core_got="$(printf '%s\n' "${text}" | "${LAYOUT}/safe-core" lane-redact)"
    if [[ "${got}" != "${core_got}" ]]; then
      fail "$FUNCNAME: gate-lib wiring mismatch [${fam}] input=${text} got=${got} core=${core_got}"
      return 1
    fi
    # Verify 6-char substring leak check for every X record and every ref-hidden A/D record
    if [[ "${kind}" == "X" ]]; then
      if [[ "${#val}" -ge 6 ]]; then
        local i sub
        for (( i = 0; i <= ${#val} - 6; i++ )); do
          sub="${val:i:6}"
          if [[ "${got}" == *"${sub}"* ]]; then
            fail "$FUNCNAME: wiring X leaked '${sub}' [${fam}] input=${text} -> ${got}"
            return 1
          fi
        done
      elif [[ "${got}" == *"${val}"* ]]; then
        fail "$FUNCNAME: wiring X leaked '${val}' [${fam}] input=${text} -> ${got}"
        return 1
      fi
    else
      ref_got="$(safe_gate_lane_clean_ref_4c2be87 "${text}")"
      local ref_hid=1
      if [[ "${#val}" -ge 6 ]]; then
        local i
        for (( i = 0; i <= ${#val} - 6; i++ )); do
          if [[ "${ref_got}" == *"${val:i:6}"* ]]; then ref_hid=0; break; fi
        done
      elif [[ "${ref_got}" == *"${val}"* ]]; then
        ref_hid=0
      fi
      if (( ref_hid == 1 )); then
        if [[ "${#val}" -ge 6 ]]; then
          local i sub
          for (( i = 0; i <= ${#val} - 6; i++ )); do
            sub="${val:i:6}"
            if [[ "${got}" == *"${sub}"* ]]; then
              fail "$FUNCNAME: wiring LOST '${sub}' [${fam}] input=${text} -> ${got}"
              return 1
            fi
          done
        elif [[ "${got}" == *"${val}"* ]]; then
          fail "$FUNCNAME: wiring LOST '${val}' [${fam}] input=${text} -> ${got}"
          return 1
        fi
      fi
    fi
  done < "${dir}/wiring.tsv"
  if (( checked < 200 )); then
    fail "$FUNCNAME: expected at least 200 wiring samples, got ${checked}"
    return 1
  fi
  pass "$FUNCNAME (checked=${checked})"
}

# 2F. Fail closed when safe-core cannot run or violates the line-mode framing
# protocol: absent, non-executable, exits non-zero (with or without output),
# empty stdout, single empty record, two non-empty records, record followed by
# an empty record (`line\n\n`), record with no terminating newline (`line`), or
# empty record followed by the record (`\nline\n`). Never prints any 6-char
# substring of the input secret; prints a fixed breakage notice pointing to
# `rerun install.sh`.
case_point2_fail_closed_when_safe_core_unavailable() {
  ! held_by "$FUNCNAME" "one process: there is no other program to be missing" || return 0
  prepare_lane_layout || return 1
  local secret="Zq7fakeSECRET0value9"
  local input="npm error Authorization: Bearer ${secret}"
  local f1_secret="MadeUpCredential12345"
  local f1_input="token=${f1_secret}"
  local out

  assert_fail_closed_notice() {
    local got="$1" label="$2" sec="${3:-${secret}}"
    local i sub
    for (( i = 0; i <= ${#sec} - 6; i++ )); do
      sub="${sec:i:6}"
      if [[ "${got}" == *"${sub}"* ]]; then
        fail "$FUNCNAME (${label}): leaked 6-char substring '${sub}': ${got}"
        return 1
      fi
    done
    if [[ "${got}" == *"Authorization"* || "${got}" == *"token="* ]]; then
      fail "$FUNCNAME (${label}): leaked input text: ${got}"
      return 1
    fi
    if [[ "${got}" != *"rerun install.sh"* || "${got}" != *"not a package finding"* ]]; then
      fail "$FUNCNAME (${label}): text does not read as safe breakage: ${got}"
      return 1
    fi
    return 0
  }

  assert_stub_reply() {
    local stub="$1" want_bytes="$2" want_rc="$3" label="$4"
    local got_raw="" got_rc=0
    got_raw="$(
      rc=0
      printf 'probe\n' | "${stub}" lane-redact 2>/dev/null || rc=$?
      printf 'X'
      exit "${rc}"
    )" || got_rc=$?
    if (( got_rc != want_rc )); then
      fail "$FUNCNAME (stub self-check ${label}): expected rc=${want_rc}, got rc=${got_rc}"
      return 1
    fi
    if [[ "${got_raw}" != "${want_bytes}X" ]]; then
      fail "$FUNCNAME (stub self-check ${label}): bytes mismatch: got=$(printf '%s' "${got_raw%X}" | od -An -tx1 | tr -d '\n') want=$(printf '%s' "${want_bytes}" | od -An -tx1 | tr -d '\n')"
      return 1
    fi
    return 0
  }

  prepare_stub_dir() {
    local dir="$1"
    mkdir -p "${dir}"
    cp -a "${LAYOUT}/." "${dir}/"
  }

  # 1. Replaced in a scratch layout by a fake program made strictly of bash builtins exiting 1
  local fail_layout="${TMP_ROOT}/fail-closed-exit1"
  prepare_stub_dir "${fail_layout}"
  cat > "${fail_layout}/safe-core" <<'STUB'
#!/bin/bash
exit 1
STUB
  chmod 0755 "${fail_layout}/safe-core"
  assert_stub_reply "${fail_layout}/safe-core" "" 1 "exit1" || return 1

  out="$(SAFE_DIR="${fail_layout}" safe_gate_lane_clean "${input}")"
  assert_fail_closed_notice "${out}" "exit1" || return 1
  # Empty input still produces empty output even when safe-core fails
  out="$(SAFE_DIR="${fail_layout}" safe_gate_lane_clean "")"
  assert_eq "${out}" "" "$FUNCNAME (exit1 empty input stays empty)" || return 1

  # 2. Absent safe-core
  local absent_dir="${TMP_ROOT}/fail-closed-absent"
  mkdir -p "${absent_dir}"
  out="$(SAFE_DIR="${absent_dir}" safe_gate_lane_clean "${input}")"
  assert_fail_closed_notice "${out}" "absent" || return 1

  # 3. Non-executable safe-core
  local noexec_dir="${TMP_ROOT}/fail-closed-noexec"
  prepare_stub_dir "${noexec_dir}"
  cat > "${noexec_dir}/safe-core" <<'STUB'
#!/bin/bash
exit 0
STUB
  chmod 0644 "${noexec_dir}/safe-core"
  [[ ! -x "${noexec_dir}/safe-core" ]] || { fail "$FUNCNAME (stub self-check noexec): unexpectedly executable"; return 1; }
  out="$(SAFE_DIR="${noexec_dir}" safe_gate_lane_clean "${input}")"
  assert_fail_closed_notice "${out}" "noexec" || return 1

  # 4. Exits 0 with empty stdout on non-empty input
  local empty_dir="${TMP_ROOT}/fail-closed-empty"
  prepare_stub_dir "${empty_dir}"
  cat > "${empty_dir}/safe-core" <<'STUB'
#!/bin/bash
exit 0
STUB
  chmod 0755 "${empty_dir}/safe-core"
  assert_stub_reply "${empty_dir}/safe-core" "" 0 "empty stdout" || return 1
  out="$(SAFE_DIR="${empty_dir}" safe_gate_lane_clean "${input}")"
  assert_fail_closed_notice "${out}" "empty stdout" || return 1

  # 5. Returns two non-empty records (broken/incompatible binary)
  local multi_dir="${TMP_ROOT}/fail-closed-multi"
  prepare_stub_dir "${multi_dir}"
  cat > "${multi_dir}/safe-core" <<'STUB'
#!/bin/bash
printf 'line1\nline2\n'
STUB
  chmod 0755 "${multi_dir}/safe-core"
  assert_stub_reply "${multi_dir}/safe-core" $'line1\nline2\n' 0 "two non-empty records" || return 1
  out="$(SAFE_DIR="${multi_dir}" safe_gate_lane_clean "${input}")"
  assert_fail_closed_notice "${out}" "two non-empty records" || return 1

  # 6. Record followed by an empty second record (`line\n\n`, security review F1)
  local trail_empty_dir="${TMP_ROOT}/fail-closed-trailing-empty"
  prepare_stub_dir "${trail_empty_dir}"
  cat > "${trail_empty_dir}/safe-core" <<'STUB'
#!/bin/bash
IFS= read -r line
printf '%s\n\n' "$line"
STUB
  chmod 0755 "${trail_empty_dir}/safe-core"
  assert_stub_reply "${trail_empty_dir}/safe-core" $'probe\n\n' 0 "record followed by empty record (F1)" || return 1
  out="$(SAFE_DIR="${trail_empty_dir}" safe_gate_lane_clean "${f1_input}")"
  assert_fail_closed_notice "${out}" "record followed by empty record (F1)" "${f1_secret}" || return 1
  out="$(SAFE_DIR="${trail_empty_dir}" safe_gate_lane_clean "${input}")"
  assert_fail_closed_notice "${out}" "record followed by empty record" || return 1

  # 7. Record with no terminating newline (`line`)
  local no_nl_dir="${TMP_ROOT}/fail-closed-no-nl"
  prepare_stub_dir "${no_nl_dir}"
  cat > "${no_nl_dir}/safe-core" <<'STUB'
#!/bin/bash
IFS= read -r line
printf '%s' "$line"
STUB
  chmod 0755 "${no_nl_dir}/safe-core"
  assert_stub_reply "${no_nl_dir}/safe-core" "probe" 0 "record without terminating newline" || return 1
  out="$(SAFE_DIR="${no_nl_dir}" safe_gate_lane_clean "${f1_input}")"
  assert_fail_closed_notice "${out}" "record without terminating newline" "${f1_secret}" || return 1

  # 8. Empty record followed by the record (`\nline\n`)
  local lead_empty_dir="${TMP_ROOT}/fail-closed-leading-empty"
  prepare_stub_dir "${lead_empty_dir}"
  cat > "${lead_empty_dir}/safe-core" <<'STUB'
#!/bin/bash
IFS= read -r line
printf '\n%s\n' "$line"
STUB
  chmod 0755 "${lead_empty_dir}/safe-core"
  assert_stub_reply "${lead_empty_dir}/safe-core" $'\nprobe\n' 0 "empty record followed by record" || return 1
  out="$(SAFE_DIR="${lead_empty_dir}" safe_gate_lane_clean "${f1_input}")"
  assert_fail_closed_notice "${out}" "empty record followed by record" "${f1_secret}" || return 1

  # 9. Single empty record (`\n`)
  local blank_rec_dir="${TMP_ROOT}/fail-closed-blank-record"
  prepare_stub_dir "${blank_rec_dir}"
  cat > "${blank_rec_dir}/safe-core" <<'STUB'
#!/bin/bash
IFS= read -r _
printf '\n'
STUB
  chmod 0755 "${blank_rec_dir}/safe-core"
  assert_stub_reply "${blank_rec_dir}/safe-core" $'\n' 0 "single empty record" || return 1
  out="$(SAFE_DIR="${blank_rec_dir}" safe_gate_lane_clean "${f1_input}")"
  assert_fail_closed_notice "${out}" "single empty record" "${f1_secret}" || return 1

  # 10. Non-zero exit with valid-looking single-line output
  local nz_out_dir="${TMP_ROOT}/fail-closed-nz-with-output"
  prepare_stub_dir "${nz_out_dir}"
  cat > "${nz_out_dir}/safe-core" <<'STUB'
#!/bin/bash
IFS= read -r line
printf '%s\n' "$line"
exit 1
STUB
  chmod 0755 "${nz_out_dir}/safe-core"
  assert_stub_reply "${nz_out_dir}/safe-core" $'probe\n' 1 "non-zero exit with valid-looking line" || return 1
  out="$(SAFE_DIR="${nz_out_dir}" safe_gate_lane_clean "${f1_input}")"
  assert_fail_closed_notice "${out}" "non-zero exit with valid-looking line" "${f1_secret}" || return 1

  pass "$FUNCNAME"
}

# 2B. Key-shaped names hide short values too (Requirement D), across all 3 surfaces.
case_point2_short_values_key_shaped() {
  local -a short_vals=("hunter2" "abc123")
  local -a key_shaped_colon_eq=(
    token password secret apikey api_key otp
    _auth _authToken _auth_token _password
    "//registry.example.test/:_authToken"
    access_token refresh_token client_secret db_password npm_config_token
    GITHUB_TOKEN NPM_TOKEN
    authToken accessToken apiKey clientSecret dbPassword
    Authorization Proxy-Authorization X-Authorization x-amz-authorization
  )
  local -a key_shaped_space=(
    Bearer BEARER Basic BASIC Token TOKEN
    _auth _authToken _auth_token _password
    "//registry.example.test/:_authToken"
    --_auth --_authToken --_password --otp -_authToken -otp
    "--//registry.example.test/:_authToken"
    --access_token --authToken --my-token --x-api-key
    access_token refresh_token npm_config_token GITHUB_TOKEN NPM_TOKEN
    authToken accessToken
  )
  local k sep v s new_out ref_out checked=0
  for v in "${short_vals[@]}"; do
    for k in "${key_shaped_colon_eq[@]}"; do
      for sep in "=" "= " ":" ": "; do
        for s in \
          "npm error ${k}${sep}${v}" \
          "argument 1: (${k}${sep}${v})" \
          "file: ${k}${sep}${v}"
        do
          checked=$((checked + 1))
          new_out="$(safe_gate_lane_clean "${s}")"
          assert_hidden "${new_out}" "${v}" "$FUNCNAME (${k}${sep}${v})" || return 1
          ref_out="$(safe_gate_lane_clean_ref_4c2be87 "${s}")"
          if [[ "${ref_out}" != *"${v}"* && "${new_out}" == *"${v}"* ]]; then
            fail "$FUNCNAME: differential loss on ${s}"
            return 1
          fi
        done
      done
    done
    for k in "${key_shaped_space[@]}"; do
      for s in \
        "npm error ${k} ${v} left-pad@1.3.0" \
        "argument 1: (${k} ${v})" \
        "file: ${k} ${v}"
      do
        checked=$((checked + 1))
        new_out="$(safe_gate_lane_clean "${s}")"
        assert_hidden "${new_out}" "${v}" "$FUNCNAME (${k} ${v})" || return 1
      done
    done
  done
  pass "$FUNCNAME (checked=${checked})"
}

# 2C. Requirement F: quoted JSON/object keys and URL backslash bug fix.
case_point2_quoted_keys_and_url_backslash() {
  local s out v
  for v in "Zq7fakeSECRET0value9" "hunter2" "abc123"; do
    for s in \
      "npm error {\"token\":\"${v}\"}" \
      "npm error \"password\": \"${v}\"" \
      "npm error {\"access_token\": \"${v}\", \"ok\": true}" \
      "npm error {\"authToken\": \"${v}\"}" \
      "npm error {\"authorization\": \"Bearer ${v}\"}" \
      "npm error 'secret': '${v}'" \
      "argument 1: ({\"apiKey\":\"${v}\"})" \
      "file: {\"_authToken\":\"${v}\"}"
    do
      out="$(safe_gate_lane_clean "${s}")"
      assert_hidden "${out}" "${v}" "$FUNCNAME (${s})" || return 1
    done
  done
  out="$(safe_gate_lane_clean 'npm error {"token":"Zq7fakeSECRET0value9"}')"
  assert_eq "${out}" 'npm error {"token":"***"}' "$FUNCNAME (json braces preserved)" || return 1
  out="$(safe_gate_lane_clean 'npm error "password": "hunter2"')"
  assert_eq "${out}" 'npm error "password": "***"' "$FUNCNAME (quoted password exact)" || return 1
  out="$(safe_gate_lane_clean 'npm error {"otp": 123456}')"
  assert_eq "${out}" 'npm error {"otp": ***}' "$FUNCNAME (unquoted numeric otp)" || return 1

  # Requirement F2: a backslash after a URL is NOT a URL fragment
  local bs_url='git+https://example.invalid/x.git\nFAKE'
  out="$(safe_gate_lane_clean "${bs_url}")"
  assert_eq "${out}" "${bs_url}" "$FUNCNAME (url backslash preserved)" || return 1
  # Real query and fragment still redact
  out="$(safe_gate_lane_clean 'https://registry.example.test/pkg?token=Zq7fakeSECRET0value9')"
  assert_eq "${out}" 'https://registry.example.test/pkg?***' "$FUNCNAME (url query still redacted)" || return 1
  out="$(safe_gate_lane_clean 'https://registry.example.test/pkg#frag-secret')"
  assert_eq "${out}" 'https://registry.example.test/pkg?***' "$FUNCNAME (url fragment still redacted)" || return 1
  pass "$FUNCNAME"
}

check_three_surfaces() {
  local label="$1" secret="$2" diag="$3" args="$4" pfile="$5"
  local out
  out="$(safe_gate_lane_clean "${diag}")"
  assert_hidden "${out}" "${secret}" "${label} [diag]" || return 1
  out="$(safe_gate_lane_clean "${args}")"
  assert_hidden "${out}" "${secret}" "${label} [args]" || return 1
  out="$(safe_gate_lane_clean "${pfile}")"
  assert_hidden "${out}" "${secret}" "${label} [file]" || return 1
  return 0
}

# Per-rule focused cases (pinpoint every rule under per-rule mutations).
case_point2_auth_headers() {
  check_three_surfaces "Authorization: Bearer" "fake.jwt.val12345" \
    "npm error Authorization: Bearer fake.jwt.val12345" \
    "argument 1: not an exact spec (Authorization: Bearer fake.jwt.val12345)" \
    "file: Authorization: Bearer fake.jwt.val12345" || return 1
  check_three_surfaces "X-Authorization" "hunter2" \
    "npm error X-Authorization: hunter2" \
    "argument 1: (X-Authorization: hunter2)" \
    "file: X-Authorization: hunter2" || return 1
  check_three_surfaces "x-amz-authorization=" "hunter2" \
    "npm error x-amz-authorization=hunter2" \
    "argument 1: (x-amz-authorization=hunter2)" \
    "file: x-amz-authorization=hunter2" || return 1
  check_three_surfaces "authorization: bearer (lowercase)" "fakelowerjwt12345" \
    "npm error authorization: bearer fakelowerjwt12345" \
    "argument 1: (authorization: bearer fakelowerjwt12345)" \
    "file: authorization: bearer fakelowerjwt12345" || return 1
  check_three_surfaces "Proxy-Authorization: Basic" "dXNlcjpwYXNzd29yZA" \
    "npm error Proxy-Authorization: Basic dXNlcjpwYXNzd29yZA" \
    "argument 1: (Proxy-Authorization: Basic dXNlcjpwYXNzd29yZA)" \
    "file: Proxy-Authorization: Basic dXNlcjpwYXNzd29yZA" || return 1
  pass "$FUNCNAME"
}

case_point2_url_userinfo() {
  check_three_surfaces "URL userinfo" "fakepass99" \
    "npm error GET https://fakeuser:fakepass99@registry.example/pkg.tgz" \
    "argument 1: (https://fakeuser:fakepass99@registry.example/pkg.tgz)" \
    "manifest.dependencies.odd: (git+https://fakeuser:fakepass99@example.invalid/x.git)" || return 1
  local out
  out="$(safe_gate_lane_clean "https://fakeuser:fakepass99@registry.example/@scope/token/-/token-1.0.0.tgz")"
  assert_eq "${out}" "https://***@registry.example/@scope/token/-/token-1.0.0.tgz" "$FUNCNAME (scoped url)" || return 1
  pass "$FUNCNAME"
}

case_point2_url_query_and_fragment() {
  check_three_surfaces "URL query" "fakeqval99" \
    "npm error GET https://registry.example/pkg.tgz?key=fakeqval99" \
    "argument 1: (https://registry.example/pkg.tgz?key=fakeqval99)" \
    "manifest.dependencies.odd: (https://registry.example/pkg.tgz?key=fakeqval99)" || return 1
  check_three_surfaces "URL fragment" "fakefrag99" \
    "npm error GET https://registry.example/pkg.tgz#fakefrag99" \
    "argument 1: (https://registry.example/pkg.tgz#fakefrag99)" \
    "manifest.dependencies.odd: (https://registry.example/pkg.tgz#fakefrag99)" || return 1
  pass "$FUNCNAME"
}

case_point2_separate_word_options() {
  local out
  out="$(safe_gate_lane_clean "npm install --_authToken abcdef123456 left-pad@1.3.0")"
  assert_eq "${out}" "npm install --_authToken *** left-pad@1.3.0" "$FUNCNAME (trap exact output)" || return 1
  check_three_surfaces "--_auth <val>" "hunter2" \
    "npm error --_auth hunter2 left-pad@1.3.0" \
    "npm install --_auth hunter2 left-pad@1.3.0" \
    "file: --_auth hunter2" || return 1
  check_three_surfaces "--_password <val>" "hunter2" \
    "npm error --_password hunter2 left-pad@1.3.0" \
    "npm install --_password hunter2 left-pad@1.3.0" \
    "file: --_password hunter2" || return 1
  check_three_surfaces "--otp <val>" "987654" \
    "npm error --otp 987654 left-pad@1.3.0" \
    "npm install --otp 987654 left-pad@1.3.0" \
    "file: --otp 987654" || return 1
  pass "$FUNCNAME"
}

case_point2_equals_settings() {
  check_three_surfaces "no-newline-token=" "abc999" \
    "npm error last-line no-newline-token=abc999" \
    "argument 1: (no-newline-token=abc999)" \
    "file: no-newline-token=abc999" || return 1
  check_three_surfaces "--otp=" "987654" \
    "npm error --otp=987654" \
    "npm install --otp=987654 left-pad@1.3.0" \
    ".npmrc: otp=987654" || return 1
  check_three_surfaces "//host/:_authToken=" "hunter2" \
    "npm error //registry.example/:_authToken=hunter2" \
    "npm install --//registry.example/:_authToken=hunter2 left-pad@1.3.0" \
    ".npmrc: //registry.example/:_authToken=hunter2" || return 1
  pass "$FUNCNAME"
}

case_point2_colon_settings() {
  check_three_surfaces "access_token:" "hunter2" \
    "npm error access_token: hunter2" \
    "argument 1: (access_token: hunter2)" \
    "file: access_token: hunter2" || return 1
  check_three_surfaces "authToken:" "hunter2" \
    "npm error authToken: hunter2" \
    "argument 1: (authToken: hunter2)" \
    "file: authToken: hunter2" || return 1
  check_three_surfaces "my-token: <cred>" "Zq7fakeSECRET0value9" \
    "npm error my-token: Zq7fakeSECRET0value9" \
    "argument 1: (my-token: Zq7fakeSECRET0value9)" \
    "file: my-token: Zq7fakeSECRET0value9" || return 1
  pass "$FUNCNAME"
}

case_point2_space_schemes() {
  check_three_surfaces "bearer <cred>" "Zq7fakeSECRET0value9" \
    "npm error bearer Zq7fakeSECRET0value9 failed" \
    "npm install bearer Zq7fakeSECRET0value9" \
    "file: bearer Zq7fakeSECRET0value9" || return 1
  check_three_surfaces "basic <hex32>" "a1b2c3d4e5f60718293a4b5c6d7e8f90" \
    "npm error basic a1b2c3d4e5f60718293a4b5c6d7e8f90 failed" \
    "npm install basic a1b2c3d4e5f60718293a4b5c6d7e8f90" \
    "file: basic a1b2c3d4e5f60718293a4b5c6d7e8f90" || return 1
  check_three_surfaces "invalid token <cred> supplied" "Zq7fakeSECRET0value9" \
    "npm error invalid token Zq7fakeSECRET0value9 supplied" \
    "argument 1: (invalid token Zq7fakeSECRET0value9 supplied)" \
    "file: invalid token Zq7fakeSECRET0value9 supplied" || return 1
  local out
  out="$(safe_gate_lane_clean "npm error Bearer fakefirst12345 Basic fakesecond67890 Token fakethird24680")"
  assert_hidden "${out}" "fakefirst12345" "$FUNCNAME (consecutive 1)" || return 1
  assert_hidden "${out}" "fakesecond67890" "$FUNCNAME (consecutive 2)" || return 1
  assert_hidden "${out}" "fakethird24680" "$FUNCNAME (consecutive 3)" || return 1
  pass "$FUNCNAME"
}

case_point2_real_lane_redacts_credentials() {
  prepare_lane_layout || return 1
  local proj="${TMP_ROOT}/proj-cred" err="${TMP_ROOT}/cred.err" rc
  make_lane_project "${proj}" '{"name":"proj","version":"1.0.0"}'

  local arg
  for arg in \
    "https://fakeuser:fakepass99@example.invalid/x.tgz?token=fakeqval99" \
    "Authorization: Bearer fake.jwt.val12345" \
    "X-Authorization: Zq7fakeSECRET0value9" \
    '{"token":"Zq7fakeSECRET0value9"}' \
    "--_authToken abcdef123456" \
    "access_token: hunter2" \
    "bearer Zq7fakeSECRET0value9"
  do
    rc=0
    run_lane_npm "${proj}" "${err}" install "${arg}" || rc=$?
    if (( rc != 100 )); then
      fail "$FUNCNAME: expected 100 for '${arg}', got ${rc} ($(cat "${err}"))"
      return 1
    fi
    local secret
    for secret in fakepass99 fakeqval99 fake.jwt.val12345 Zq7fakeSECRET0value9 abcdef123456 hunter2; do
      if grep -Fq -- "${secret}" "${err}"; then
        fail "$FUNCNAME: real lane leaked '${secret}' for '${arg}': $(cat "${err}")"
        return 1
      fi
    done
  done
  pass "$FUNCNAME"
}

# ---------------------------------------------------------------------------
# Point 3: Split behavior (validated-token controls-only vs uncontrolled clean)
# ---------------------------------------------------------------------------

case_point3_split_controls_only_vs_redacting() {
  local raw="token=value_not_redacted secret: kept"
  local ctrl red
  ctrl="$(safe_gate_lane_clean_controls "${raw}")"
  red="$(safe_gate_lane_clean "${raw}")"
  assert_eq "${ctrl}" "${raw}" "$FUNCNAME (controls-only keeps tokens)" || return 1
  assert_hidden "${red}" "value_not_redacted" "$FUNCNAME (redacting hides token=)" || return 1
  assert_hidden "${red}" "kept" "$FUNCNAME (redacting hides secret:)" || return 1
  if declare -F safe_gate_err_lines_controls >/dev/null 2>&1; then
    fail "$FUNCNAME: safe_gate_err_lines_controls should not exist (cooldown line uses full cleaner)"
    return 1
  fi
  pass "$FUNCNAME"
}

# ---------------------------------------------------------------------------
# Point 4: Control-character and one-line cleaning unchanged everywhere
# ---------------------------------------------------------------------------

assert_no_controls_and_one_line() {
  local text="$1" ctx="$2"
  local lines
  lines="$(printf '%s\n' "${text}" | wc -l)"
  if (( lines != 1 )); then
    fail "${ctx}: expected 1 line, got ${lines}"
    return 1
  fi
  if printf '%s' "${text}" | LC_ALL=C grep -qP '[\x00-\x08\x0b-\x1f\x7f]'; then
    fail "${ctx}: C0/DEL control character remained"
    return 1
  fi
  if printf '%s' "${text}" | LC_ALL=C grep -qP '\xc2[\x80-\x9f]'; then
    fail "${ctx}: C1 control character remained"
    return 1
  fi
  if printf '%s' "${text}" | LC_ALL=C grep -qP '\xe2\x80[\x8b-\x8f\xa8-\xae]|\xe2\x81[\xa0-\xaf]|\xef\xbb\xbf|\xd8\x9c'; then
    fail "${ctx}: invisible/bidi format character remained"
    return 1
  fi
  return 0
}

case_point4_controls_and_oneline_everywhere() {
  local dirty
  dirty="$(printf 'head\033[31mred\033[0m\nline2\ttab\r\x07\x7f\xc2\x9b32m\xe2\x80\x8b\xe2\x80\x8f\xe2\x80\xae\xe2\x81\xa0\xe2\x81\xa6\xef\xbb\xbf\xd8\x9ctail')"
  local want="head[31mred[0m line2 tab32mtail"
  local out

  out="$(safe_gate_lane_clean_controls "${dirty}")"
  assert_eq "${out}" "${want}" "$FUNCNAME (clean_controls)" || return 1
  assert_no_controls_and_one_line "${out}" "$FUNCNAME (clean_controls)" || return 1

  out="$(safe_gate_lane_clean "${dirty}")"
  assert_eq "${out}" "${want}" "$FUNCNAME (clean)" || return 1
  assert_no_controls_and_one_line "${out}" "$FUNCNAME (clean)" || return 1

  if (( ! compiled )); then
    local f="${TMP_ROOT}/ctrl.err"
    printf '%s' "${dirty}" > "${f}"
    out="$(safe_gate_lane_render "${f}" "npm: " 0 2>&1)"
    assert_no_controls_and_one_line "$(printf '%s' "${out}" | tr '\n' ' ')" "$FUNCNAME (render)" || return 1
    if [[ "${out}" != *"npm: head[31mred[0m"* || "${out}" != *"npm: line2 tab32mtail"* ]]; then
      fail "$FUNCNAME: render unexpected output: ${out}"
      return 1
    fi
  fi

  out="$(
    safe_gate_project_lane_refuse 100 install "${dirty}" "${dirty}" || true
    safe_gate_project_lane_print_refusal 2>&1
  )"
  assert_no_controls_and_one_line "${out}" "$FUNCNAME (refusal)" || return 1
  if [[ "${out}" != *"${want}"* ]]; then
    fail "$FUNCNAME: refusal lost cleaned text: ${out}"
    return 1
  fi

  out="$(safe_gate_project_lane_oneshot_line install "${dirty}" 2>&1)"
  assert_no_controls_and_one_line "${out}" "$FUNCNAME (oneshot)" || return 1
  if [[ "${out}" != *"${want}"* ]]; then
    fail "$FUNCNAME: oneshot lost cleaned text: ${out}"
    return 1
  fi

  (( compiled )) || out="$(safe_gate_err_lines_clean "$(printf 'a\033[31m\xe2\x80\xae\xc2\x9bb\t\xef\xbb\xbfc')" 2>&1)"
  (( compiled )) || assert_eq "${out}" "a[31mb c" "$FUNCNAME (err_lines_clean)" || return 1

  # Real lane end-to-end refusal with ESC, newline and bidi in a git+https manifest dep
  # (also verifies Requirement F2: jq @tsv's escaped \n after a URL is not turned into ?***)
  prepare_lane_layout || return 1
  local proj="${TMP_ROOT}/proj-ctrl" err="${TMP_ROOT}/proj-ctrl.err" rc=0
  make_lane_project "${proj}" '{"name":"proj","version":"1.0.0","dependencies":{"token":"git+https://example.invalid/x.git\u001b[31m\nFAKE\u202e"}}'
  run_lane_npm "${proj}" "${err}" install || rc=$?
  if (( rc != 100 )); then
    fail "$FUNCNAME: real lane expected 100, got ${rc} ($(cat "${err}"))"
    return 1
  fi
  assert_no_controls_and_one_line "$(cat "${err}")" "$FUNCNAME (real lane)" || return 1
  if ! grep -Fq -- "manifest.dependencies.token: " "${err}" || grep -Fq -- '***' "${err}"; then
    fail "$FUNCNAME: real lane corrupted token or backslash URL while stripping controls: $(cat "${err}")"
    return 1
  fi
  pass "$FUNCNAME"
}

main() {
  prepare_lane_layout || { printf '%d passed, %d failed\n' "${PASS_COUNT}" "${FAIL_COUNT}"; return 1; }
  local -a all_cases=(
    case_point1_echoed_command
    case_point1_refusal_two_parts
    case_point1_finding
    case_point1_prompt_line
    case_point1_recorded_line
    case_point1_rendered_child_diagnostic
    case_point2_differential_corpus
    case_point2_wiring_through_gate_lib
    case_point2_fail_closed_when_safe_core_unavailable
    case_point2_short_values_key_shaped
    case_point2_quoted_keys_and_url_backslash
    case_point2_auth_headers
    case_point2_url_userinfo
    case_point2_url_query_and_fragment
    case_point2_separate_word_options
    case_point2_equals_settings
    case_point2_colon_settings
    case_point2_space_schemes
    case_point2_real_lane_redacts_credentials
    case_point3_split_controls_only_vs_redacting
    case_point4_controls_and_oneline_everywhere
  )

  if (( $# > 0 )); then
    local c
    for c in "$@"; do
      "${c}" || true
    done
  else
    local c
    for c in "${all_cases[@]}"; do
      "${c}" || true
    done
  fi

  printf '%d passed, %d failed\n' "${PASS_COUNT}" "${FAIL_COUNT}"
  [[ "${FAIL_COUNT}" -eq 0 ]]
}

main "$@"
