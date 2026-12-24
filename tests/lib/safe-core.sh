#!/usr/bin/env bash
# Shared helper: build the safe-core binary that decides verdicts under test.
#
# safe-audit (and the dispatcher, and safe-run) resolve safe-core as their own
# sibling, found from their own resolved location and from nothing else
# (ticket 1682: no environment variable names a component). A suite therefore
# lays out a COPY of the components with the built core beside them
# (safe_test_layout) and runs those copies; a fixture (a stub auditor, a
# stand-in core) is placed beside them by overwriting the file there. There is
# no variable and no switch: nothing an installed gate can reach.
#
# The binary is built from the working tree, not reused from an install, so a
# suite always exercises the decision layer it ships with rather than whatever
# happens to be installed on the host.

# shellcheck source=tests/lib/real-tool.sh
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/real-tool.sh"

# safe_core_test_prepare <repo-root> <output-path>
# Exports SAFE_TEST_CORE on success. Returns non-zero if Go is unavailable or
# the build fails; callers decide whether that is a skip or a hard failure.
# The build calls the real go toolchain directly, never safe's own gate
# wrapper — the belt is harness, not a package install to audit (real-tool.sh).
safe_core_test_prepare() {
  local root="$1" out="$2" go

  if ! go="$(real_tool go)"; then
    if command -v go >/dev/null 2>&1; then
      printf "SKIP: go on PATH is only safe's gate wrapper, no real toolchain behind it; safe-core cannot be built\n" >&2
    else
      printf 'SKIP: Go is unavailable; safe-core cannot be built\n' >&2
    fi
    return 1
  fi

  # The safetest build reads its test parameters from safe-test-seams beside it
  # (internal/seam). A release has no reader: tests/go checks that.
  if ! ( cd "$root" && "$go" build -trimpath -tags safetest \
      -ldflags "-X main.version=$(tr -d '[:space:]' < VERSION)" \
      -o "$out" ./cmd/safe-core ); then
    printf 'not ok - safe-core test binary build failed\n' >&2
    return 1
  fi

  SAFE_TEST_CORE="$out"
  export SAFE_TEST_CORE
  return 0
}

# safe_test_npm_lane <repo-root> <dir>: under SAFE_TEST_PORT=safe-npm-lane, the Bash gate of the layout runs the compiled project lane in place
# of its own: the layout gets the built core under that name and a copy of the gate library whose lane is that program. Everything around the lane
# (what reaches it, what takes the command after it) stays the Bash. Nothing happens without that port.
safe_test_npm_lane() {
  local root="$1" dir="$2"
  [[ " ${SAFE_TEST_PORT:-} " == *" safe-npm-lane "* ]] || return 0
  install -m 0755 "${SAFE_TEST_CORE:?build the core first (safe_core_test_prepare)}" "$dir/safe-npm-lane" || return 1
  : > "$dir/safe-npm-lane.bash" || return 1   # the port covers every command: this is only what says the program is a port
  rm -f "$dir/safe-gate-lib.sh" || return 1
  install -m 0644 "$root/lib/gate-lib.sh" "$dir/safe-gate-lib.sh" || return 1
  cat >> "$dir/safe-gate-lib.sh" <<'LANE'
safe_gate_project_lane_in_subshell() {
  local pass=run
  [[ "${SAFE_GATE_NO_EXEC:-}" != 1 ]] || pass=audit
  safe_exec_delegate "${SAFE_DIR}/safe-npm-lane" "${pass}" "${SAFE_GATE_PROJECT_DIR:-}" "$@"
}
LANE
}

# safe_test_layout <repo-root> <dir> [--tools-dir <dir>] [--floor <N>] [--roots-under <dir>] [--root key=<dir>]...
# Lays out an installed-shaped copy of safe in <dir>: the dispatcher, safe-run,
# safe-audit, the gate library, the agent contract and the tools list beside them (as install.sh writes them) and the
# core built by safe_core_test_prepare (when it was built). Copies, never
# links: a component finds its siblings from its own RESOLVED location, so a
# link would resolve back into the checkout. Prints <dir>.
#   --tools-dir D  the copies look for their plain tools in D first (D:/usr/bin:/bin): the seam for a stub `curl` or `timeout`, since the programs read
#                  no PATH of the caller's. A real installation never has it (tests/contract/gate_tools.sh holds /usr/bin:/bin there).
#   --probe-dir D  safe-audit also looks for its scanners (osv-scanner, syft, grype, socket ...) in D first, after the tool cache: the seam for a stub scanner
#   --system-path P  the copies' whole PATH is P (a layout that lacks a plain tool: the missing-tool refusal)
#   --operator-home D  the home of the layout's record (ticket 1682, B2): where safe-audit's copy looks for scanners and runs detection's shell. Default: the suite's own home. Never HOME.
#   --roots-under D  the layout's roots (ticket 1682, B2) are D/{home,config,data,cache,completions}, bin is <dir>: written to the record `safe-roots` beside the copies, which is where
#                  every program of the copy reads them. Default: <dir>.roots. A root outside the suite's scratch ($SAFE_TEST_ROOT) is refused: a layout that would use somebody's real
#                  stores fails here, before anything runs.
#   --root key=D   one root (home, config, data, cache, completions, zshrc) elsewhere than under --roots-under; --operator-home D is --root home=D
#   --floor N      the copies accept a deadline of N seconds or more instead of the floor of 5 (ticket 1682, B1): for a case that needs a short deadline.
# safe_test_env_passthrough <program file>: edits a COPY of a program so that its entry passes on the variables of a fixture program's parameters (every non-SAFE name and SAFE_TEST_*)
# instead of removing them (ticket 1682, B3). A layout does it unless asked --strict-env; a suite that copies a program by hand calls it on its copy.
# safe_test_installed_interpreter_line <repo root>: the first line install.sh writes on a program (stage_program: `#!<bash> -p`, the bash chosen by the installer's own loop, read out of
# install.sh itself so that there is one text). A strict layout starts its programs the way an installation does.
safe_test_installed_interpreter_line() {
  local root="$1" SAFE_BASH=""
  eval "$(sed -n '/^SAFE_BASH=""$/,/^unset _candidate$/p' "$root/install.sh")"
  [[ -n "$SAFE_BASH" ]] || return 1
  printf '#!%s -p' "$SAFE_BASH"
}

safe_test_env_passthrough() {
  local f="$1" seams
  seams="$(dirname "$f")/safe-test-seams"
  if [[ "$(head -c 2 -- "${f}")" != '#!' ]]; then   # a compiled program: its test build reads the parameter from the file
    grep -qs '^env_passthrough=' "$seams" || printf 'env_passthrough=fixture\n' >> "$seams" || return 1
    [[ -f "$f.bash" ]] || return 0
    f="$f.bash"
  fi
  sed -i 's#^      \*) unset "\$__safe_n" 2>/dev/null || true ;;$#      *) ;;#' "$f" || return 1
  grep -q '^      \*) ;;$' "$f" || return 1
  sed -i 's#^      SAFE_TEST_\*) unset "\$__safe_n" 2>/dev/null || true ;;$#      SAFE_TEST_*) ;;#' "$f" || return 1
  # and the harness's own HOME: the stubs it lays out for the gate's tools keep their state under it (the home of the tools is /dev/null in the program as installed)
  sed -i 's|^  HOME=/dev/null; export HOME$|  : |' "$f" || return 1
  grep -q '^  : $' "$f" || return 1
}

# safe_test_env_passthrough_all <program file>: as safe_test_env_passthrough, and every SAFE_* name too (a suite whose stub programs are driven by hundreds of SAFE_* parameters, tests/install/run.sh).
# The purge is the thing under test elsewhere (tests/contract/env_inherit.sh runs the entry as installed); here it would only hide the stubs' parameters.
safe_test_env_passthrough_all() {
  local f="$1" seams
  seams="$(dirname "$f")/safe-test-seams"
  if [[ "$(head -c 2 -- "${f}")" != '#!' ]]; then   # a compiled program: its test build reads the parameter from the file
    sed -i 's/^env_passthrough=.*$/env_passthrough=all/' "$seams" || return 1
    grep -q '^env_passthrough=all$' "$seams" || printf 'env_passthrough=all\n' >> "$seams" || return 1
    [[ -f "$f.bash" ]] || return 0
    f="$f.bash"
  fi
  safe_test_env_passthrough "$f" || return 1
  sed -i 's#^      SAFE_\*) SAFE_PURGED+=("\$__safe_n"); unset "\$__safe_n" 2>/dev/null || true ;;$#      SAFE_*) ;;#' "$f" || return 1
  grep -q '^      SAFE_\*) ;;$' "$f" || return 1
}

# safe_test_program <repo root> <dir> <name>: lays out one program (safe, safe-run or safe-audit), with nothing beside it.
# A program is the Bash file of the checkout until it is ported, then the built core under that name: a copy, so that a suite can overwrite it with a stub.
# SAFE_TEST_PORT names the programs being ported ("safe-audit", or several with spaces): <dir> then gets the built core, which runs the commands its port covers and hands the others to the
# Bash beside it, <name>.bash (cmd/safe-core/programs_safetest.go). A suite that built no core gets one of its own, in <dir>.core.
safe_test_program() {
  local root="$1" dir="$2" prog="$3"
  mkdir -p "$dir" && rm -f -- "$dir/$prog.bash" || return 1
  if [[ -z "${SAFE_TEST_CORE:-}" && ( ! -f "$root/bin/$prog" || " ${SAFE_TEST_PORT:-} " == *" $prog "* ) ]]; then
    safe_core_test_prepare "$root" "${dir%/}.core" || return 1
  fi
  if [[ -f "$root/bin/$prog" ]]; then
    if [[ " ${SAFE_TEST_PORT:-} " != *" $prog "* ]]; then
      install -m 0755 "$root/bin/$prog" "$dir/$prog"
      return
    fi
    install -m 0755 "$root/bin/$prog" "$dir/$prog.bash" || return 1
  fi
  install -m 0755 "$SAFE_TEST_CORE" "$dir/$prog"
}

safe_test_layout() {
  local root="$1" dir="$2" tools_dir="" floor="" system_path="" probe_dir="" operator_home="" prog roots_under="" kv kev_url="" strict_env=0 seam_name seam_line
  local -a seams=()
  local -a root_overrides=()
  shift 2
  while (( $# )); do
    case "$1" in
      --tools-dir) tools_dir="$2"; shift 2 ;;
      --floor) floor="$2"; shift 2 ;;
      --kev-url) kev_url="$2"; shift 2 ;;
      --strict-env) strict_env=1; shift ;;
      --seam) seams+=("$2"); shift 2 ;;
      --probe-dir) probe_dir="$2"; shift 2 ;;
      --system-path) system_path="$2"; shift 2 ;;
      --operator-home) operator_home="$2"; root_overrides+=("home=$2"); shift 2 ;;
      --roots-under) roots_under="$2"; shift 2 ;;
      --root) root_overrides+=("$2"); shift 2 ;;
      *) return 1 ;;
    esac
  done
  mkdir -p "$dir" || return 1
  local -a shell_programs=()
  for prog in safe safe-run safe-audit; do
    safe_test_program "$root" "$dir" "$prog" || return 1
    if [[ -f "$dir/$prog.bash" ]]; then shell_programs+=("$prog.bash")
    elif [[ -f "$root/bin/$prog" ]]; then shell_programs+=("$prog"); fi
  done
  [[ ! -f "$root/lib/gate-lib.sh" ]] || install -m 0644 "$root/lib/gate-lib.sh" "$dir/safe-gate-lib.sh" || return 1
  install -m 0644 "$root/docs/contract/agent-contract.json" "$dir/safe-agent-contract.json" || return 1
  install -m 0644 "$root/share/tools.list" "$dir/safe-tools.list" || return 1
  install -m 0644 "$root/share/env.list" "$dir/safe-env.list" || return 1
  for prog in ${shell_programs[@]+"${shell_programs[@]}"}; do
    if [[ -n "$tools_dir" ]]; then
      sed -i "s#^SAFE_SYSTEM_PATH=/usr/bin:/bin\$#SAFE_SYSTEM_PATH=${tools_dir}:/usr/bin:/bin#" "$dir/$prog" || return 1
      grep -q "^SAFE_SYSTEM_PATH=${tools_dir}:" "$dir/$prog" || return 1
    fi
    if [[ -n "$probe_dir" && ( "${prog%.bash}" == safe-audit || "${prog%.bash}" == safe-run ) ]]; then
      sed -i "s#^TOOL_PROBE_DIRS=(\$#TOOL_PROBE_DIRS=(\n  \"${probe_dir}\"#" "$dir/$prog" || return 1
      grep -qF "  \"${probe_dir}\"" "$dir/$prog" || return 1
    fi
    if [[ -n "$system_path" ]]; then
      sed -i "s#^SAFE_SYSTEM_PATH=/usr/bin:/bin\$#SAFE_SYSTEM_PATH=${system_path}#" "$dir/$prog" || return 1
    fi
    if [[ -n "$floor" ]]; then
      sed -i "s#^SAFE_DEADLINE_FLOOR=5\$#SAFE_DEADLINE_FLOOR=${floor}#; s#^SAFE_DEADLINE_DEFAULT_FLOORS=1 #SAFE_DEADLINE_DEFAULT_FLOORS=0 #" "$dir/$prog" 2>/dev/null || true
    fi
  done
  # The environment entry removes every non-SAFE variable the caller exported (ticket 1682, B3), and a suite hands its fixture programs their parameters by environment (a mock's log path,
  # its mode): the COPY a layout lays out passes those on, unless the suite asks for the real thing (--strict-env: the entry as installed, which the environment cases of
  # tests/contract/env_inherit.sh use). The SAFE_* purge and the rebuilt HOME, TMPDIR and locale are not touched.
  if (( ! strict_env )); then
    for prog in ${shell_programs[@]+"${shell_programs[@]}"}; do safe_test_env_passthrough "$dir/$prog" || return 1; done
  fi
  # A name the programs no longer read from the environment (ticket 1682, B3: a channel is an argument, a weakening value is a flag or a constant) comes back, in the COPY only, for a suite that
  # drives a program through it: --seam NAME keeps NAME through the entry's purge and reads it where the program assigns it (`NAME=value` becomes `NAME="${NAME:-value}"`). The program of
  # the checkout and an unmodified layout read nothing of it; one case of tests/contract/env_inherit.sh holds that.
  for seam_name in ${seams[@]+"${seams[@]}"}; do
    for prog in ${shell_programs[@]+"${shell_programs[@]}"}; do
      sed -i "s#^      PATH|TERM|NO_COLOR|#      ${seam_name}) ;;\n&#" "$dir/$prog" || return 1
      grep -q "^      ${seam_name}) ;;\$" "$dir/$prog" || return 1
      sed -i -E 's#^('"${seam_name}"')=(.*)$#\1="${\1:-\2}"#' "$dir/$prog" || return 1
    done
  done
  # a strict layout is the programs as installed: the interpreter line the installer writes (BASH_ENV, an exported function and a `bash` on PATH then change nothing, as installed)
  if (( strict_env )); then
    local interp
    interp="$(safe_test_installed_interpreter_line "$root")" || return 1
    for prog in ${shell_programs[@]+"${shell_programs[@]}"}; do sed -i "1s|.*|${interp}|" "$dir/$prog" || return 1; done
  fi
  # the KEV address is a constant of the auditor (ticket 1682, B3): a suite that needs another one edits the COPY it lays out, never the program of the checkout.
  # Since ticket 2331 the advisory readers fetch the catalog themselves when it is due: a layout that names no address gets a closed loopback port
  # (connection refused at once), so that no suite reaches CISA and none waits on the network; the readers then keep the most severe band.
  kev_url="${kev_url:-http://127.0.0.1:1/safe-test-kev-closed.json}"
  if [[ -n "$kev_url" && -f "$root/bin/safe-audit" ]]; then
    prog=safe-audit; [[ ! -f "$dir/safe-audit.bash" ]] || prog=safe-audit.bash
    sed -i "s#^DEFAULT_CISA_KEV_URL=.*\$#DEFAULT_CISA_KEV_URL=\"${kev_url}\"#" "$dir/$prog" || return 1
    grep -qF "DEFAULT_CISA_KEV_URL=\"${kev_url}\"" "$dir/$prog" || return 1
  fi
  if [[ -n "${SAFE_TEST_CORE:-}" && -x "${SAFE_TEST_CORE}" ]]; then
    install -m 0755 "$SAFE_TEST_CORE" "$dir/safe-core" || return 1
  fi
  # The same parameters for the compiled programs, as a file their test build reads.
  {
    if [[ -n "$system_path" ]]; then printf 'system_path=%s\n' "$system_path"
    elif [[ -n "$tools_dir" ]]; then printf 'system_path=%s:/usr/bin:/bin\n' "$tools_dir"; fi
    [[ -z "$probe_dir" ]] || printf 'probe_dir=%s\n' "$probe_dir"
    [[ -z "$floor" ]] || printf 'deadline_floor=%s\n' "$floor"
    (( strict_env )) || printf 'env_passthrough=fixture\n'
    for seam_name in ${seams[@]+"${seams[@]}"}; do printf 'keep.%s=1\n' "$seam_name"; done
    printf 'kev_url=%s\n' "$kev_url"
  } > "$dir/safe-test-seams" || return 1
  safe_test_npm_lane "$root" "$dir" || return 1
  local -a defaults=()
  if [[ -z "$roots_under" ]]; then
    roots_under="${dir%/}.roots"
    # the suite's own roots (test-isolation.sh) are what a layout names unless the suite asks for another place: the suite reads its paths from the same directories
    [[ -z "${SAFE_TEST_CONFIG:-}" ]] || defaults=("home=${SAFE_TEST_HOME}" "config=${SAFE_TEST_CONFIG}" "data=${SAFE_TEST_DATA}" "cache=${SAFE_TEST_CACHE}" "completions=${SAFE_TEST_COMPLETIONS}")
  fi
  safe_test_write_roots "$dir" "$roots_under" ${defaults[@]+"${defaults[@]}"} ${root_overrides[@]+"${root_overrides[@]}"} || return 1
  safe_test_front "$dir" >/dev/null || return 1   # <dir>.front: the front a suite uses to name a case's stores per command (test parameters), see safe_test_front
  printf '%s\n' "$dir"
}

# Give the native runner the same hostname and registry as the shell
# fixtures. Use a private UTS namespace and mask the absolute curl path
# before entering the runner. Only fixture knobs reach the stub.
safe_test_signed_runner() {
  local dest=$1 runner=$2 tools=$3
  [[ $dest == "$SAFE_TEST_ROOT"/* && -x $runner && -d $tools ]] || return 1
  {
    printf '#!/usr/bin/bash\nset -eu\nrunner=%q\ntools=%q\n' "$runner" "$tools"
    cat <<'RUN'
dir=${0%/*}
# GnuPG uses /run/user/<uid>/gnupg for the default keyring even when
# HOME changes. Keep one runtime directory per fixture, shared only by
# that fixture's runner calls. Never connect to the login agent.
mkdir -p -m 700 "$dir/runtime/gnupg"
stub=$(mktemp "$dir/registry.XXXXXXXX")
trap 'rm -f -- "$stub"' EXIT
{
  echo '#!/usr/bin/bash'
  for var in TEST_STORE TEST_REGISTRY_OUTAGE TEST_WRONG_PACKAGE TEST_REGISTRY_CONTROL TEST_CONCURRENT_PIN; do
    printf 'export %s=%q\n' "$var" "${!var-}"
  done
  printf 'exec %q "$@"\n' "$tools/curl"
} > "$stub"
chmod 700 "$stub"
/usr/bin/unshare -r -u -m /usr/bin/bash -ec '
  uid=$1 gid=$2 host=$3 stub=$4
  shift 4
  /usr/bin/hostname "$host"
  # mount can print fstab hints on stdout. Reserve stdout for the runner.
  /usr/bin/mount --bind "$stub" /usr/bin/curl >&2
  if [[ -d /run/user/$uid ]]; then
    /usr/bin/mount --bind "${stub%/*}/runtime" "/run/user/$uid" >&2
  fi
  if [[ ${TEST_FAIL_HOST_STORE:-0} == 1 ]]; then
    # A bind mount can be read but cannot be replaced by rename.
    file=$TEST_STORE/host-allow.json
    /usr/bin/mount --bind "$file" "$file" >&2
  fi
  exec /usr/bin/unshare -U --map-user="$uid" --map-group="$gid" "$@"
' _ "$(id -u)" "$(id -g)" "$("$tools/hostname" -s)" "$stub" "$runner" "$@"
RUN
  } > "$dest"
  chmod +x "$dest"
}

# Run the existing host update fixtures with the native client's absolute
# curl path bound to the fixture. Restore the suite uid for the GPG agent.
# A missing mount must stop the test before any command can reach a registry.
safe_test_host_update_runner() {
  local dir=$1
  [[ $dir == "$SAFE_TEST_ROOT"/* && -x $dir/bin/curl && -x $dir/layout.front/safe-run ]] || return 1
  cat >"$dir/update" <<'RUN'
#!/usr/bin/env bash
set -eu
dir=${0%/*}
exec /usr/bin/unshare -r -m /usr/bin/bash -ec '
  dir=$1 uid=$2 gid=$3
  shift 3
  /usr/bin/mount --bind "$dir/bin/curl" /usr/bin/curl
  /usr/bin/mount --bind "$dir/audit-update" "$dir/layout/safe-audit"
  exec /usr/bin/unshare -U --map-user="$uid" --map-group="$gid" "$dir/layout.front/safe-run" "$@"
' _ "$dir" "$(id -u)" "$(id -g)" "$@"
RUN
  cat >"$dir/audit-update" <<'AUDIT'
#!/usr/bin/env bash
printf '%s\n' '{"verdict":"GO","warn_causes":[]}'
AUDIT
  chmod +x "$dir/update" "$dir/audit-update"
}

# safe_test_deny_network <installed-bin-dir> <deny-dir>
# For a suite that installs safe for real (install.sh into an isolated home) and runs the gate: the programs look for `curl` only in their own PATH, so a stub on the
# caller's PATH never reaches the auditor. The installed copies get <deny-dir> in front of /usr/bin:/bin (the suite's own copies, after the production PATH was checked):
# its curl refuses (exit 7) and answers "no advisory" to the one batch question the scanner adapter's host puts, so nothing in the suite reaches the registry or the
# advisory service and the blocklist decides without either. A suite registered in run-all must pass with no network at all (`unshare -c -n bash <suite>`).
safe_test_deny_network() {
  local bin="$1" deny="$2" prog
  mkdir -p "$deny" || return 1
  cat > "$deny/curl" <<'CURL'
#!/usr/bin/bash -p
for a in "$@"; do
  case "$a" in *api.osv.dev/v1/querybatch*) printf '{"results":[{}]}'; exit 0 ;; esac
done
printf 'curl: (7) no network in this suite\n' >&2
exit 7
CURL
  chmod +x "$deny/curl" || return 1
  for prog in safe safe-audit safe-run; do
    sed -i "s#^SAFE_SYSTEM_PATH=.*\$#SAFE_SYSTEM_PATH=${deny}:/usr/bin:/bin#" "$bin/$prog" || return 1
    grep -q "^SAFE_SYSTEM_PATH=${deny}:" "$bin/$prog" || return 1
  done
}

# safe_test_as_dispatcher <dir> <audit stub> [<run stub>]
# For a suite that SOURCES the dispatcher's definitions (`source <(sed '/^argv0=/,$d' bin/safe)`) and the gate library into its own shell: the
# sourced code takes its siblings from the directory the dispatcher was run from. The dispatcher assigns that directory (SAFE_DIR) and the
# components under it from its own resolved location; a sourced copy has no location of its own, so the suite assigns the same variables
# here, over <dir>, where <audit stub> (and <run stub>) are linked as `safe-audit` and `safe-run`. White-box: nothing the environment holds
# is read, and nothing an installed gate can reach.
safe_test_as_dispatcher() {
  local dir="$1"
  mkdir -p "$dir" || return 1
  [[ "$2" -ef "$dir/safe-audit" ]] || ln -sf "$2" "$dir/safe-audit" || return 1
  [[ -z "${3:-}" || "$3" -ef "$dir/safe-run" ]] || ln -sf "$3" "$dir/safe-run" || return 1
  SAFE_DIR="$dir"
  AUDIT_EXE="$dir/safe-audit"
  RUN_EXE="$dir/safe-run"
  CORE_EXE="$dir/safe-core"
  export SAFE_DIR
  # the roots (ticket 1682, B2): the sourced dispatcher text reads no record at source time (the suites drop that one line: a sourced copy has no location of its own); this directory
  # gets a record of its own, as a layout does, and the sourced reader reads it
  [[ -f "$dir/safe-roots" ]] || safe_test_write_roots "$dir" "${dir%/}.roots" || return 1
  # the case's own names for the stores (the test parameters a front translates) go into this record the same way; in a subshell: the suite keeps its own variables
  local front; front="$(safe_test_front "$dir")" || return 1
  ( FRONT_LAYOUT="$dir"; FRONT_TEST_ROOT="${SAFE_TEST_ROOT:?}"; . "$front/front-lib.sh"; front_bind ) || return 1
  safe_roots_load "$dir"
}

# safe_test_ported_installer <repo-root> <dest> [<passwd-home>]
# <dest>/install.sh and <dest>/uninstall.sh that start the installer of the built core, as the bootstraps of a release do after their build. With <passwd-home> the installer takes that
# directory for the home the system gives the user.
safe_test_ported_installer() {
  local root="$1" dest="$2" home="${3:-}"
  mkdir -p "$dest/built" || return 1
  [[ -n "${SAFE_TEST_CORE:-}" ]] || safe_core_test_prepare "$root" "${dest%/}.core" || return 1
  install -m 0755 "$SAFE_TEST_CORE" "$dest/built/safe-core" || return 1
  [[ -z "$home" ]] || printf 'passwd_home=%s\n' "$home" > "$dest/built/safe-test-seams" || return 1
  printf '#!/usr/bin/env bash\nexec %q self-install --checkout %q "$@"\n' "$dest/built/safe-core" "$dest" > "$dest/install.sh" || return 1
  printf '#!/usr/bin/env bash\nexec %q self-uninstall "$@"\n' "$dest/built/safe-core" > "$dest/uninstall.sh" || return 1
  chmod 0755 "$dest/install.sh" "$dest/uninstall.sh"
}

# safe_test_installer_copy <repo-root> <dest> <passwd-home>
# A COPY the suite owns of everything the installer and the uninstaller read, whose ONE passwd-home lookup (safe_installer_passwd_home) answers <passwd-home>
# (ticket 1682, B2): the real installer writes the passwd home's defaults, so a suite never runs it unmodified over anything but --print-record. The edit is
# checked: a copy whose lookup did not change is a failure, never a run against the real home.
safe_test_installer_copy() {
  local root="$1" dest="$2" fake="$3" f
  rm -rf "$dest"; mkdir -p "$dest" || return 1
  for f in install.sh uninstall.sh VERSION go.mod bin lib share docs config systemd cmd internal; do
    [[ -e "$root/$f" ]] && { cp -a "$root/$f" "$dest/" || return 1; }
  done
  for f in install.sh uninstall.sh; do
    sed -i "s#^safe_installer_passwd_home() { .*\$#safe_installer_passwd_home() { printf '%s' '$fake'; }#" "$dest/$f" || return 1
    grep -qF "safe_installer_passwd_home() { printf '%s' '$fake'; }" "$dest/$f" || { printf 'not ok - the passwd-home lookup of %s was not replaced\n' "$dest/$f" >&2; return 1; }
  done
}

# safe_test_write_roots <layout-dir> <roots-under> [key=value]...
# Writes the layout's record (the same text install.sh writes: schema=1, then the seven keys) and refuses a root that is not under the suite's scratch.
safe_test_write_roots() {
  local dir="$1" under="$2" k kv v tmp
  shift 2
  local -A r=( [home]="$under/home" [config]="$under/config" [data]="$under/data" [cache]="$under/cache" [completions]="$under/completions" [zshrc]="" [bin]="$dir" )
  for kv in "$@"; do r["${kv%%=*}"]="${kv#*=}"; done
  [[ -n "${r[zshrc]}" ]] || r[zshrc]="${r[home]}/.zshrc"
  for k in home config data bin completions cache zshrc; do
    v="${r[$k]}"
    [[ "$v" == /* ]] || { printf 'not ok - layout root %s=%s is not absolute\n' "$k" "$v" >&2; return 1; }
    if [[ -n "${SAFE_TEST_ROOT:-}" && "$v" != "$SAFE_TEST_ROOT"/* ]]; then
      printf 'not ok - layout root %s=%s is outside the suite scratch %s: a program of this layout would use a store that is not the suite'"'"'s own\n' "$k" "$v" "$SAFE_TEST_ROOT" >&2
      return 1
    fi
  done
  mkdir -p "${r[home]}" "${r[config]}" "${r[data]}" "${r[cache]}" "${r[completions]}" || return 1
  tmp="$dir/safe-roots.tmp.$$"
  { printf 'schema=1\n'; for k in home config data bin completions cache zshrc; do printf '%s=%s\n' "$k" "${r[$k]}"; done; } > "$tmp" && mv -f "$tmp" "$dir/safe-roots"
}
# safe_test_root <layout-dir> <key> : the root a layout's record names (a suite reads its paths from here, never from a variable)
safe_test_root() { sed -n "s/^$2=//p" "$1/safe-roots"; }

# safe_test_ported <program>: whether the layouts start the Go of a program (SAFE_TEST_PORT). A case about a process the Go does not have (a jq that
# fails, a core that is missing, lies or is of another release) runs only when this is false, and goes with the Bash.
safe_test_ported() { [[ " ${SAFE_TEST_PORT:-} " == *" $1 "* ]]; }

# safe_test_shell <layout-dir> <program>: the Bash file of a program in a layout, for a suite that sources it. Under SAFE_TEST_PORT the port has the program's name and the layout keeps
# the Bash beside it.
safe_test_shell() { if [[ -f "$1/$2.bash" ]]; then printf '%s\n' "$1/$2.bash"; else printf '%s\n' "$1/$2"; fi; }

# safe_test_set_aside <layout-dir> <program>: moves a program of a layout to <program>.real, for a suite that puts a stand-in in its place and still wants the real one for some commands.
# A compiled program is chosen by the name it is started under, so its .real starts it under its own.
safe_test_set_aside() {
  local prog="$1/$2"
  if [[ "$(head -c 2 -- "$prog")" == '#!' ]]; then mv -- "$prog" "$prog.real"; return; fi
  mv -- "$prog" "$prog.compiled" || return 1
  printf '#!/usr/bin/bash\nexec -a %q %q "$@"\n' "$prog" "$prog.compiled" > "$prog.real" && chmod 0755 "$prog.real"
}

# safe_test_default_layout <repo-root>: the suite's own copy of the programs, laid out once under its scratch with the suite's roots. A suite runs THIS, never bin/ of the checkout
# (a program run from the checkout with no record uses the checkout's .safe-dev-roots, which parallel suites would share).
safe_test_default_layout() {
  local root="$1" dir="${SAFE_TEST_ROOT:?}/default-layout"
  [[ -f "$dir/safe-roots" ]] || safe_test_layout "$root" "$dir" >/dev/null || return 1
  printf '%s\n' "$dir"
}

# safe_test_set_roots <layout-dir> key=<dir>...   (keys: home config data cache completions zshrc)
# Rewrites the record of a layout a suite owns: the next program started from it reads these roots. A case that needs its own configuration or data names them here, in the record,
# and never in an environment variable (nothing of the environment names a root). A root outside the suite's scratch is refused, as in safe_test_layout.
safe_test_set_roots() {
  local dir="$1" kv k line
  shift
  local -A r=()
  while IFS='=' read -r k line; do [[ "$k" == schema || -z "$k" ]] || r["$k"]="$line"; done < "$dir/safe-roots"
  for kv in "$@"; do r["${kv%%=*}"]="${kv#*=}"; done
  safe_test_write_roots "$dir" "${r[home]}" "home=${r[home]}" "config=${r[config]}" "data=${r[data]}" "cache=${r[cache]}" "completions=${r[completions]}" "zshrc=${r[zshrc]}"
}

# safe_test_front <layout-dir>: a directory <layout>.front holding the suite's FRONT of the layout's programs (`safe`, `safe-run`, `safe-audit`): prints it.
# Many suites run a program once per case, each case with its own configuration and data directories, and always did it by naming them for that one command
# (`SAFE_RUN_CONFIG_DIR=... SAFE_RUN_DATA_DIR=... cmd`). The programs read no such variable (ticket 1682, B2): they read the record beside them. The front is the test's own parameter
# translator: it takes those per-call names (test parameters, consumed here and removed from the environment before the program starts), binds them into the layout's RECORD (the
# directories a case names become the entries of the roots the record names, by links) and starts the real program of the layout, unmodified, with its own file as argv[0]'s
# program. Sourced (`source <front>/safe-audit`) it binds, then sources the real program. A name that points outside the suite's scratch, or that disagrees with a real directory
# the roots already hold, fails the case loudly. The suite replaces the layout's programs with stubs in the LAYOUT directory as before; the front follows.
# The front rewrites the layout's record on every call: two commands of ONE suite on ONE layout at the same time would race, so a suite that needs two at once lays out a second layout (safe_test_layout) for the second.
safe_test_front() {
  local layout="$1" front="${1%/}.front" prog
  mkdir -p "$front" || return 1
  cat > "$front/front-lib.sh" <<'LIB'
# test front (tests/lib/safe-core.sh): per-call test parameters -> the layout's record
front_fail() { printf 'not ok - test front: %s\n' "$*" >&2; exit 97; }
front_under() { [[ "$1" == "${SAFE_TEST_ROOT:-$FRONT_TEST_ROOT}"/* ]] || front_fail "$2=$1 is outside the suite's scratch $SAFE_TEST_ROOT"; }
front_link() { # <base> <name> <target>: <base>/<name> is <target>
  local base="$1" name="$2" target="$3"
  front_under "$target" "$name"
  # SAFE_TEST_FRONT_LAZY=1: a case about a machine that has nothing yet names a directory that does not exist: the front makes and links nothing (the program makes its own, in the roots)
  if [[ -n "${SAFE_TEST_FRONT_LAZY:-}" && ! -e "$target" ]]; then return 0; fi
  mkdir -p "$base" "$target" || front_fail "cannot make $target"
  [[ "$(readlink -f -- "$base/$name")" == "$(readlink -f -- "$target")" ]] && return 0
  if [[ -L "$base/$name" ]]; then ln -sfn "$target" "$base/$name"
  elif [[ -d "$base/$name" ]]; then rmdir "$base/$name" 2>/dev/null && ln -sfn "$target" "$base/$name" || front_fail "$base/$name is a directory with content and the case names $target for it: name one root, not two"
  elif [[ -e "$base/$name" ]]; then front_fail "$base/$name exists and is not a directory"
  else ln -sfn "$target" "$base/$name"; fi
}
front_bind() {
  local layout="$FRONT_LAYOUT" k v home config data cache completions zshrc rec="$FRONT_LAYOUT/safe-roots"
  while IFS='=' read -r k v; do
    case "$k" in home) home="$v" ;; config) config="$v" ;; data) data="$v" ;; cache) cache="$v" ;; completions) completions="$v" ;; zshrc) zshrc="$v" ;; esac
  done < "$rec"
  # HOME decides nothing: the home of the record is the layout's (--operator-home). A suite whose cases stage the operator's scanners under the HOME it sets per case says so: SAFE_TEST_FRONT_HOME=1
  [[ -z "${SAFE_TEST_FRONT_HOME:-}" || -z "${HOME:-}" || "$HOME" != "${SAFE_TEST_ROOT:-$FRONT_TEST_ROOT}"/* ]] || home="$HOME"
  local cfg="${SAFE_CONFIG_DIR:-$config}" dat="${SAFE_DATA_DIR:-$data}" key
  # a case that names directories for the stores and no root of its own gets a root of its own (one per distinct set of names): the entries of the suite's default roots are never
  # re-pointed under a case that follows it
  if [[ -z "${SAFE_CONFIG_DIR:-}" && ( -n "${SAFE_RUN_CONFIG_DIR:-}" || -n "${SAFE_AUDIT_CONFIG_DIR:-}" ) ]]; then
    key="$(printf '%s|%s' "${SAFE_RUN_CONFIG_DIR:-}" "${SAFE_AUDIT_CONFIG_DIR:-}" | sha256sum | cut -c1-12)"; cfg="$(dirname "$FRONT_LAYOUT")/$(basename "$FRONT_LAYOUT").bound/$key/config"
  fi
  if [[ -z "${SAFE_DATA_DIR:-}" && ( -n "${SAFE_RUN_DATA_DIR:-}" || -n "${SAFE_AUDIT_DATA_DIR:-}" ) ]]; then
    key="$(printf '%s|%s' "${SAFE_RUN_DATA_DIR:-}" "${SAFE_AUDIT_DATA_DIR:-}" | sha256sum | cut -c1-12)"; dat="$(dirname "$FRONT_LAYOUT")/$(basename "$FRONT_LAYOUT").bound/$key/data"
  fi
  # SAFE_TEST_FRONT_LAZY=1 and a run directory that does not exist: the roots are named beside it (<dir>.root) and nothing is made, so that "nothing was seeded" is a fact about those names
  if [[ -n "${SAFE_TEST_FRONT_LAZY:-}" && -n "${SAFE_RUN_CONFIG_DIR:-}" && ! -e "$SAFE_RUN_CONFIG_DIR" ]]; then
    cfg="$SAFE_RUN_CONFIG_DIR.root"; dat="${SAFE_RUN_DATA_DIR:-$SAFE_RUN_CONFIG_DIR}.root"
  fi
  front_under "$cfg" config; front_under "$dat" data; front_under "$home" home
  [[ -n "${SAFE_TEST_FRONT_LAZY:-}" && "$cfg" == *.root ]] || mkdir -p "$cfg" "$dat" || front_fail "cannot make the roots"
  if [[ -n "${SAFE_TEST_FRONT_LAZY:-}" && "$cfg" == *.root ]]; then :; else
    front_link "$cfg" run "${SAFE_RUN_CONFIG_DIR:-$cfg/run}"
    front_link "$cfg" audit "${SAFE_AUDIT_CONFIG_DIR:-$cfg/audit}"
    front_link "$dat" run "${SAFE_RUN_DATA_DIR:-$dat/run}"
    front_link "$dat" audit "${SAFE_AUDIT_DATA_DIR:-$dat/audit}"
  fi
  if [[ -n "${SAFE_AUDIT_SOCKET_CACHE_DIR:-}" ]]; then
    cache="$(dirname "$FRONT_LAYOUT")/$(basename "$FRONT_LAYOUT").bound/$(printf '%s' "$SAFE_AUDIT_SOCKET_CACHE_DIR" | sha256sum | cut -c1-12)/cache"
    front_link "$cache" socket "$SAFE_AUDIT_SOCKET_CACHE_DIR"
  fi
  local tmp="$rec.front.$$"
  printf 'schema=1\nhome=%s\nconfig=%s\ndata=%s\nbin=%s\ncompletions=%s\ncache=%s\nzshrc=%s\n' "$home" "$cfg" "$dat" "$layout" "$completions" "$cache" "$zshrc" > "$tmp" && mv -f "$tmp" "$rec"
  unset SAFE_TEST_FRONT_LAZY SAFE_TEST_FRONT_HOME SAFE_CONFIG_DIR SAFE_DATA_DIR SAFE_RUN_CONFIG_DIR SAFE_RUN_DATA_DIR SAFE_AUDIT_CONFIG_DIR SAFE_AUDIT_DATA_DIR SAFE_AUDIT_BIN_DIR SAFE_AUDIT_SOCKET_CACHE_DIR SAFE_BIN_DIR \
    SAFE_ZSH_COMPLETION_DIR SAFE_ZSHRC SAFE_RUN_TRUST_OVERRIDE SAFE_RUN_SEED_DIR SAFE_AUDIT_AUDIT_LOG SAFE_AUDIT_HOST_ALLOW_LOG
}
LIB
  for prog in safe safe-run safe-audit; do
    cat > "$front/$prog" <<FRONT
#!/usr/bin/bash -p
# test front of $layout/$prog (see safe_test_front in tests/lib/safe-core.sh)
FRONT_LAYOUT=$(printf '%q' "$layout")
FRONT_TEST_ROOT=$(printf '%q' "${SAFE_TEST_ROOT:?safe_test_front needs a suite under tests/lib/test-isolation.sh}")
. "\$(dirname "\$(readlink -f "\${BASH_SOURCE[0]}")")/front-lib.sh"
front_bind
if [[ "\${BASH_SOURCE[0]}" == "\$0" ]]; then
  # safe-run is also started as npx, uvx, bunx...: a link named like the runner the front was started as, to the real program, so that the program's own name is the runner's
  name="\${0##*/}"; fdir="\$(dirname "\$(readlink -f "\${BASH_SOURCE[0]}")")"
  shell=(/usr/bin/bash -p); IFS= read -r -n 2 magic < "\$FRONT_LAYOUT/$prog"; [[ "\$magic" == '#!' ]] || shell=()   # a compiled program is its own interpreter
  if [[ "\$name" != "$prog" ]]; then mkdir -p "\$fdir/by-name"; ln -sfn "\$FRONT_LAYOUT/$prog" "\$fdir/by-name/\$name"; exec "\${shell[@]}" "\$fdir/by-name/\$name" "\$@"; fi
  exec "\${shell[@]}" "\$FRONT_LAYOUT/$prog" "\$@"   # the layout keeps the checkout's first line: the interpreter is the protected one here, as install.sh writes it
fi
# a suite that sources a program while it is ported (SAFE_TEST_PORT) tests the functions of its Bash, which the layout keeps; what it starts is the port
if [[ -f "\$FRONT_LAYOUT/$prog.bash" ]]; then . "\$FRONT_LAYOUT/$prog.bash"; else . "\$FRONT_LAYOUT/$prog"; fi
FRONT
    chmod +x "$front/$prog"
  done
  printf '%s\n' "$front"
}

# safe_test_native_scanner <name>...
# Standalone executables that stand in for scanners, one per path, where a script does not do: a bundle takes no script (ticket 3420). Each prints
# "<its file name> mock 1.2.3" and nothing else. The source is built outside the checkout's module, by the real toolchain and with no request.
safe_test_native_scanner() {
  local go src out
  go="$(real_tool go)" || return 1
  src="$(mktemp -d)" || return 1
  cat > "$src/main.go" <<'GO'
package main

import (
	"fmt"
	"os"
	"path/filepath"
)

func main() { fmt.Println(filepath.Base(os.Args[0]), "mock 1.2.3") }
GO
  ( cd "$src" && env -u GOROOT GO111MODULE=off GOTOOLCHAIN=local CGO_ENABLED=0 "$go" build -o "$src/program" main.go ) || return 1
  for out in "$@"; do
    mkdir -p "$(dirname -- "$out")" && install -m 0755 "$src/program" "$out" || return 1
    printf '%s' "$out" >> "$out"   # its own bytes: two of them are never the same file
  done
  rm -rf -- "$src"
}
