#!/usr/bin/env bash
# What the project lane prints is clean: one line, no control character, no credential, and package names as they are.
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
#      wiring sample goes through the lane's own cleaner.
#   3. Validated tokens get control-character cleaning only; uncontrolled text
#      keeps credential redaction.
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

PASS_COUNT=0
FAIL_COUNT=0
pass() { printf 'ok - %s\n' "$*"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { printf 'not ok - %s\n' "$*" >&2; FAIL_COUNT=$((FAIL_COUNT + 1)); }

TMP_ROOT="$(mktemp -d "${SAFE_TEST_ROOT}/lane-clean.XXXXXX")"
safe_test_compose_exit_trap "rm -rf -- \"\$TMP_ROOT\""

# One line of the lane at a time, through its test build (tests/lib/lane-calls.sh).
# shellcheck source=tests/lib/lane-calls.sh
. "${ROOT}/tests/lib/lane-calls.sh"
lane_clean() { lane_step clean "$1"; }
lane_clean_controls() { lane_step clean_controls "$1"; }

# The cleaner as it was at commit 4c2be87: what it hid stays hidden (no exception list).
reference_clean_4c2be87() {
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
      out="$(lane_clean "${sample}")"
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

  # Refusal's two parts (stake + todo).
  local out stake todo
  for pkg in "${PKG_NAMES[@]}"; do
    stake="the installed tree differs from the judged lockfile (node_modules/${pkg}: version_mismatch; introduced: ${pkg} 1.0.0-rc.1, ${pkg} express@5.1.0)"
    todo="replace ${pkg} lodash-es@4.17.21 or ${pkg} 1.0.0-rc.1 and retry"
    out="$(lane_step refuse "${stake}" "${todo}" 2>&1)"
    if [[ "${out}" != *"${stake}"* || "${out}" != *"${todo}"* || "${out}" == *'***'* ]]; then
      fail "$FUNCNAME: refusal parts corrupted for '${pkg}': ${out}"
      return 1
    fi
  done

  # One-shot line.
  for pkg in "${PKG_NAMES[@]}"; do
    out="$(lane_step oneshot_line "manifest.dependencies.${pkg}: file dependency (${pkg} 1.0.0-rc.1)" 2>&1)"
    if [[ "${out}" != *"manifest.dependencies.${pkg}: file dependency (${pkg} 1.0.0-rc.1)"* || "${out}" == *'***'* ]]; then
      fail "$FUNCNAME: one-shot line corrupted for '${pkg}': ${out}"
      return 1
    fi
  done
  pass "$FUNCNAME"
}

# 1c. The error of a program the lane started.
case_point1_rendered_child_diagnostic() {
  # Driven end-to-end through the real project lane's projection failure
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
# through the lane's own cleaner so that wiring is held,
# not only the Go rules in isolation.
case_point2_wiring_through_the_lane() {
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
    got="$(lane_clean "${text}")"
    # Verify exact parity with direct safe-core lane-redact on control-clean text
    core_got="$(printf '%s\n' "${text}" | "${LAYOUT}/safe-core" lane-redact)"
    if [[ "${got}" != "${core_got}" ]]; then
      fail "$FUNCNAME: the lane and the core differ [${fam}] input=${text} got=${got} core=${core_got}"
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
      ref_got="$(reference_clean_4c2be87 "${text}")"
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
          new_out="$(lane_clean "${s}")"
          assert_hidden "${new_out}" "${v}" "$FUNCNAME (${k}${sep}${v})" || return 1
          ref_out="$(reference_clean_4c2be87 "${s}")"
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
        new_out="$(lane_clean "${s}")"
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
      out="$(lane_clean "${s}")"
      assert_hidden "${out}" "${v}" "$FUNCNAME (${s})" || return 1
    done
  done
  out="$(lane_clean 'npm error {"token":"Zq7fakeSECRET0value9"}')"
  assert_eq "${out}" 'npm error {"token":"***"}' "$FUNCNAME (json braces preserved)" || return 1
  out="$(lane_clean 'npm error "password": "hunter2"')"
  assert_eq "${out}" 'npm error "password": "***"' "$FUNCNAME (quoted password exact)" || return 1
  out="$(lane_clean 'npm error {"otp": 123456}')"
  assert_eq "${out}" 'npm error {"otp": ***}' "$FUNCNAME (unquoted numeric otp)" || return 1

  # Requirement F2: a backslash after a URL is NOT a URL fragment
  local bs_url='git+https://example.invalid/x.git\nFAKE'
  out="$(lane_clean "${bs_url}")"
  assert_eq "${out}" "${bs_url}" "$FUNCNAME (url backslash preserved)" || return 1
  # Real query and fragment still redact
  out="$(lane_clean 'https://registry.example.test/pkg?token=Zq7fakeSECRET0value9')"
  assert_eq "${out}" 'https://registry.example.test/pkg?***' "$FUNCNAME (url query still redacted)" || return 1
  out="$(lane_clean 'https://registry.example.test/pkg#frag-secret')"
  assert_eq "${out}" 'https://registry.example.test/pkg?***' "$FUNCNAME (url fragment still redacted)" || return 1
  pass "$FUNCNAME"
}

check_three_surfaces() {
  local label="$1" secret="$2" diag="$3" args="$4" pfile="$5"
  local out
  out="$(lane_clean "${diag}")"
  assert_hidden "${out}" "${secret}" "${label} [diag]" || return 1
  out="$(lane_clean "${args}")"
  assert_hidden "${out}" "${secret}" "${label} [args]" || return 1
  out="$(lane_clean "${pfile}")"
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
  out="$(lane_clean "https://fakeuser:fakepass99@registry.example/@scope/token/-/token-1.0.0.tgz")"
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
  out="$(lane_clean "npm install --_authToken abcdef123456 left-pad@1.3.0")"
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
  out="$(lane_clean "npm error Bearer fakefirst12345 Basic fakesecond67890 Token fakethird24680")"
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
  ctrl="$(lane_clean_controls "${raw}")"
  red="$(lane_clean "${raw}")"
  assert_eq "${ctrl}" "${raw}" "$FUNCNAME (controls-only keeps tokens)" || return 1
  assert_hidden "${red}" "value_not_redacted" "$FUNCNAME (redacting hides token=)" || return 1
  assert_hidden "${red}" "kept" "$FUNCNAME (redacting hides secret:)" || return 1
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

  out="$(lane_clean_controls "${dirty}")"
  assert_eq "${out}" "${want}" "$FUNCNAME (clean_controls)" || return 1
  assert_no_controls_and_one_line "${out}" "$FUNCNAME (clean_controls)" || return 1

  out="$(lane_clean "${dirty}")"
  assert_eq "${out}" "${want}" "$FUNCNAME (clean)" || return 1
  assert_no_controls_and_one_line "${out}" "$FUNCNAME (clean)" || return 1

  out="$(lane_step refuse "${dirty}" "${dirty}" 2>&1)"
  assert_no_controls_and_one_line "${out}" "$FUNCNAME (refusal)" || return 1
  if [[ "${out}" != *"${want}"* ]]; then
    fail "$FUNCNAME: refusal lost cleaned text: ${out}"
    return 1
  fi

  out="$(lane_step oneshot_line "${dirty}" 2>&1)"
  assert_no_controls_and_one_line "${out}" "$FUNCNAME (oneshot)" || return 1
  if [[ "${out}" != *"${want}"* ]]; then
    fail "$FUNCNAME: oneshot lost cleaned text: ${out}"
    return 1
  fi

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
    case_point1_rendered_child_diagnostic
    case_point2_differential_corpus
    case_point2_wiring_through_the_lane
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
