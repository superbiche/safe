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

  if ! ( cd "$root" && "$go" build -trimpath \
      -ldflags "-X main.version=$(tr -d '[:space:]' < VERSION)" \
      -o "$out" ./cmd/safe-core ); then
    printf 'not ok - safe-core test binary build failed\n' >&2
    return 1
  fi

  SAFE_TEST_CORE="$out"
  export SAFE_TEST_CORE
  return 0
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
#   --operator-home D  the operator's home of safe-audit's copy (scanner directories, detection's shell): D, default: the HOME the copy is run with. An installed safe-audit reads the passwd entry.
#   --roots-under D  the layout's roots (ticket 1682, B2) are D/{home,config,data,cache,completions}, bin is <dir>: written to the record `safe-roots` beside the copies, which is where
#                  every program of the copy reads them. Default: <dir>.roots. A root outside the suite's scratch ($SAFE_TEST_ROOT) is refused: a layout that would use somebody's real
#                  stores fails here, before anything runs.
#   --root key=D   one root (home, config, data, cache, completions, zshrc) elsewhere than under --roots-under; --operator-home D is --root home=D
#   --floor N      the copies accept a deadline of N seconds or more instead of the floor of 5 (ticket 1682, B1): for a case that needs a short deadline.
safe_test_layout() {
  local root="$1" dir="$2" tools_dir="" floor="" system_path="" probe_dir="" operator_home="" prog roots_under="" kv
  local -a root_overrides=()
  shift 2
  while (( $# )); do
    case "$1" in
      --tools-dir) tools_dir="$2"; shift 2 ;;
      --floor) floor="$2"; shift 2 ;;
      --probe-dir) probe_dir="$2"; shift 2 ;;
      --system-path) system_path="$2"; shift 2 ;;
      --operator-home) operator_home="$2"; root_overrides+=("home=$2"); shift 2 ;;
      --roots-under) roots_under="$2"; shift 2 ;;
      --root) root_overrides+=("$2"); shift 2 ;;
      *) return 1 ;;
    esac
  done
  mkdir -p "$dir" || return 1
  install -m 0755 "$root/bin/safe" "$dir/safe" || return 1
  install -m 0755 "$root/bin/safe-run" "$dir/safe-run" || return 1
  install -m 0755 "$root/bin/safe-audit" "$dir/safe-audit" || return 1
  install -m 0644 "$root/lib/gate-lib.sh" "$dir/safe-gate-lib.sh" || return 1
  install -m 0644 "$root/docs/contract/agent-contract.json" "$dir/safe-agent-contract.json" || return 1
  install -m 0644 "$root/share/tools.list" "$dir/safe-tools.list" || return 1
  for prog in safe safe-run safe-audit; do
    if [[ -n "$tools_dir" ]]; then
      sed -i "s#^SAFE_SYSTEM_PATH=/usr/bin:/bin\$#SAFE_SYSTEM_PATH=${tools_dir}:/usr/bin:/bin#" "$dir/$prog" || return 1
      grep -q "^SAFE_SYSTEM_PATH=${tools_dir}:" "$dir/$prog" || return 1
    fi
    if [[ -n "$probe_dir" && ( "$prog" == safe-audit || "$prog" == safe-run ) ]]; then
      sed -i "s#^TOOL_PROBE_DIRS=(\$#TOOL_PROBE_DIRS=(\n  \"${probe_dir}\"#" "$dir/$prog" || return 1
      grep -qF "  \"${probe_dir}\"" "$dir/$prog" || return 1
    fi
    if [[ -n "$system_path" ]]; then
      sed -i "s#^SAFE_SYSTEM_PATH=/usr/bin:/bin\$#SAFE_SYSTEM_PATH=${system_path}#" "$dir/$prog" || return 1
    fi
    if [[ "$prog" == safe-audit || "$prog" == safe-run ]]; then
      # a copy a test owns follows the test's HOME (what every suite sets per case) unless a case names the operator's home
      local home_word='"${HOME:-}"'; [[ -z "$operator_home" ]] || home_word="$operator_home"
      sed -i "s#^SAFE_OPERATOR_HOME=\"\$(safe_operator_home_lookup)\"\$#SAFE_OPERATOR_HOME=${home_word}#" "$dir/$prog" || return 1
      grep -qF "SAFE_OPERATOR_HOME=${home_word}" "$dir/$prog" || return 1
    fi
    if [[ -n "$floor" ]]; then
      sed -i "s#^SAFE_DEADLINE_FLOOR=5\$#SAFE_DEADLINE_FLOOR=${floor}#" "$dir/$prog" 2>/dev/null || true
    fi
  done
  if [[ -n "${SAFE_TEST_CORE:-}" && -x "${SAFE_TEST_CORE}" ]]; then
    install -m 0755 "$SAFE_TEST_CORE" "$dir/safe-core" || return 1
  fi
  [[ -n "$roots_under" ]] || roots_under="${dir%/}.roots"
  safe_test_write_roots "$dir" "$roots_under" ${root_overrides[@]+"${root_overrides[@]}"} || return 1
  printf '%s\n' "$dir"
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
  safe_roots_load "$dir"
  safe_roots_transition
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
