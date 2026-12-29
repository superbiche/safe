#!/usr/bin/env bash
# Shared helper: build the safe-core binary that decides verdicts under test.
#
# Every program of safe is that binary, chosen by the name it is started under, and it finds the others beside its own resolved location: no
# variable names a component (ticket 1682). A suite therefore lays out copies of it (safe_test_layout) and runs those; a fixture (a stub
# auditor) takes the place of one of them: the suite removes the file there first, then writes. What a suite changes in the programs (a deadline floor, a stub's directory)
# is a test parameter: the line `name=value` of the file safe-test-seams beside them, which only this build reads (internal/seam).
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
  # It is a static program, as the installed one is.
  # Without a shared cache each suite compiles the standard library again in its own home, which is most of the time of a short suite.
  if ! ( cd "$root" && { [[ -z "${SAFE_TEST_GO_CACHE:-}" ]] || export GOCACHE="$SAFE_TEST_GO_CACHE"; } && CGO_ENABLED=0 "$go" build -trimpath -tags safetest \
      -ldflags "-s -w -X main.version=$(tr -d '[:space:]' < VERSION)" \
      -o "$out" ./cmd/safe-core ) || ! chmod 0555 "$out"; then
    printf 'not ok - safe-core test binary build failed\n' >&2
    return 1
  fi

  SAFE_TEST_CORE="$out"
  export SAFE_TEST_CORE
  return 0
}

# safe_test_set_seam <dir> <name> <value>: a test parameter of the programs laid out in <dir>. It goes first in the file: a suite may rewrite
# the end of it for each command.
safe_test_set_seam() {
  local file="$1/safe-test-seams" rest=""
  [[ ! -f "$file" ]] || rest="$(grep -v "^$2=" "$file")"
  printf '%s=%s\n%s\n' "$2" "$3" "$rest" > "$file"
}

# safe_test_program <repo root> <dir> <name>: lays out one program (safe, safe-run, safe-audit, safe-core), with nothing beside it: the built core
# under that name. A suite that built no core gets one of its own, in <dir>.core. It is a hard link, because a suite lays out hundreds of them: a
# program still finds its siblings in the directory it was started from. The file is read-only, so a stand-in written over a program that was not
# removed first fails, and never changes the others.
safe_test_program() {
  local root="$1" dir="$2" prog="$3"
  mkdir -p "$dir" || return 1
  [[ -n "${SAFE_TEST_CORE:-}" ]] || safe_core_test_prepare "$root" "${dir%/}.core" || return 1
  rm -f -- "$dir/$prog" || return 1
  ln -- "$SAFE_TEST_CORE" "$dir/$prog" 2>/dev/null || install -m 0555 "$SAFE_TEST_CORE" "$dir/$prog"
}

# safe_test_layout <repo-root> <dir> [option]...
# Lays out an installed-shaped copy of safe in <dir>: safe, safe-run, safe-audit and safe-core. Never symbolic links: a component finds its
# siblings from its own RESOLVED location, so one would resolve back into the checkout. Prints <dir>.
#   --tools-dir D  the copies look for their plain tools in D first (D:/usr/bin:/bin): the seam for a stub `curl` or `git`, since the programs read
#                  no PATH of the caller's. A real installation never has it (tests/contract/gate_tools.sh holds /usr/bin:/bin there).
#   --probe-dir D  safe-audit also looks for its scanners (osv-scanner, syft, grype, socket ...) in D first, after the tool cache: the seam for a stub scanner
#   --system-path P  the copies' whole PATH is P (a layout that lacks a plain tool: the missing-tool refusal)
#   --operator-home D  the home of the layout's record (ticket 1682, B2): where safe-audit's copy looks for scanners. Default: the suite's own home. Never HOME.
#   --roots-under D  the layout's roots (ticket 1682, B2) are D/{home,config,data,cache,completions}, bin is <dir>: written to the record `safe-roots` beside the copies, which is where
#                  every program of the copy reads them. Default: <dir>.roots. A root outside the suite's scratch ($SAFE_TEST_ROOT) is refused: a layout that would use somebody's real
#                  stores fails here, before anything runs.
#   --root key=D   one root (home, config, data, cache, completions, zshrc) elsewhere than under --roots-under; --operator-home D is --root home=D
#   --floor N      the copies accept a deadline of N seconds or more instead of the floor of 5 (ticket 1682, B1): for a case that needs a short deadline.
#   --kev-url U    the address of the KEV catalog. Default: a closed loopback port (refused at once), so that no suite reaches CISA and none waits on the
#                  network; the advisory readers then keep the most severe band.
#   --strict-env   the environment entry as installed (ticket 1682, B3), which removes every variable the caller exported. Without it the copies pass the
#                  variables of a fixture program on: every name that is not SAFE_*, and SAFE_TEST_*.
#   --seam NAME    the copies read this variable of the caller, which an installation ignores (internal/seam, Kept)
safe_test_layout() {
  local root="$1" dir="$2" floor="" system_path="" probe_dir="" prog roots_under="" kev_url="http://127.0.0.1:1/safe-test-kev-closed.json" strict_env=0 seam_name
  local -a seams=() root_overrides=()
  shift 2
  while (( $# )); do
    case "$1" in
      --tools-dir) [[ -n "$system_path" ]] || system_path="$2:/usr/bin:/bin"; shift 2 ;;
      --floor) floor="$2"; shift 2 ;;
      --kev-url) kev_url="$2"; shift 2 ;;
      --strict-env) strict_env=1; shift ;;
      --seam) seams+=("$2"); shift 2 ;;
      --probe-dir) probe_dir="$2"; shift 2 ;;
      --system-path) system_path="$2"; shift 2 ;;
      --operator-home) root_overrides+=("home=$2"); shift 2 ;;
      --roots-under) roots_under="$2"; shift 2 ;;
      --root) root_overrides+=("$2"); shift 2 ;;
      *) return 1 ;;
    esac
  done
  for prog in safe safe-run safe-audit safe-core; do safe_test_program "$root" "$dir" "$prog" || return 1; done
  {
    [[ -z "$system_path" ]] || printf 'system_path=%s\n' "$system_path"
    [[ -z "$probe_dir" ]] || printf 'probe_dir=%s\n' "$probe_dir"
    [[ -z "$floor" ]] || printf 'deadline_floor=%s\n' "$floor"
    (( strict_env )) || printf 'env_passthrough=fixture\n'
    for seam_name in ${seams[@]+"${seams[@]}"}; do printf 'keep.%s=1\n' "$seam_name"; done
    printf 'kev_url=%s\n' "$kev_url"
  } > "$dir/safe-test-seams" || return 1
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
# caller's PATH never reaches the auditor. Build the core first (safe_core_test_prepare). The installed copies get <deny-dir> in front of /usr/bin:/bin:
# its curl refuses (exit 7) and answers "no advisory" to the one batch question the scanner adapter's host puts, so nothing in the suite reaches the registry or the
# advisory service and the blocklist decides without either. A suite registered in run-all must pass with no network at all (`unshare -c -n bash <suite>`).
safe_test_deny_network() {
  local bin="$1" deny="$2"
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
  # The installed binary is a release, which reads no test parameter: the test build takes its place.
  [[ -n "${SAFE_TEST_CORE:-}" ]] && safe_test_program "" "$bin" safe-core || return 1
  safe_test_set_seam "$bin" system_path "${deny}:/usr/bin:/bin"
}

# safe_test_installer <repo-root> <dest> [<passwd-home>]
# <dest>/install.sh and <dest>/uninstall.sh that start the installer of the built core, as the bootstraps of a release do after their build. With <passwd-home> the installer takes that
# directory for the home the system gives the user.
safe_test_installer() {
  local root="$1" dest="$2" home="${3:-}"
  mkdir -p "$dest/built" || return 1
  [[ -n "${SAFE_TEST_CORE:-}" ]] || safe_core_test_prepare "$root" "${dest%/}.core" || return 1
  install -m 0755 "$SAFE_TEST_CORE" "$dest/built/safe-core" || return 1
  [[ -z "$home" ]] || printf 'passwd_home=%s\n' "$home" > "$dest/built/safe-test-seams" || return 1
  printf '#!/usr/bin/env bash\nexec %q self-install --checkout %q "$@"\n' "$dest/built/safe-core" "$dest" > "$dest/install.sh" || return 1
  printf '#!/usr/bin/env bash\nexec %q self-uninstall "$@"\n' "$dest/built/safe-core" > "$dest/uninstall.sh" || return 1
  chmod 0755 "$dest/install.sh" "$dest/uninstall.sh"
}

# safe_test_install <repo root> <installer dir> <home> [installer options...]: an installation in a scratch home, by the installer of this tree. What it says is on stdout and stderr.
safe_test_install() {
  local root="$1" dir="$2" home="$3"
  shift 3
  [[ -x "$dir/install.sh" ]] || safe_test_installer "$root" "$dir" "$home" || return 1
  env -i HOME="$home" PATH=/usr/bin:/bin "$dir/install.sh" --home-dir "$home" "$@"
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

# safe_test_scans_done <data root>: waits for the project scans that commands of the lanes left behind. Each holds its project's lock until it ends.
safe_test_scans_done() {
  local lock
  for lock in "$1"/project-lane/scans/*.lock; do
    [[ ! -e "$lock" ]] || flock -w 60 "$lock" true || { printf 'a project scan still runs after 60 s: %s\n' "$lock" >&2; return 1; }
  done
}

# safe_test_private_registry <safe-run> <id> <ecosystem> <origin> <namespace>: the operator registers a private registry, with the real command at a terminal of the suite's own.
safe_test_private_registry() {
  local said
  said="$(env -u CODEX_THREAD_ID -u CODEX_CI -u CLAUDECODE -u OPENCODE python3 -I -c 'import os, pty, sys; sys.exit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[1:])))' \
    "$1" private-registry add "$2" --ecosystem "$3" --origin "$4" --namespace "$5" 2>&1 </dev/null)" && return 0
  printf 'the private registry %s could not be registered: %s\n' "$2" "$said" >&2
  return 1
}

# safe_test_set_aside <layout-dir> <program>: moves a program of a layout to <program>.real, for a suite that puts a stand-in in its place and still wants the real one for some commands.
# A program is chosen by the name it is started under, so its .real starts it under its own.
safe_test_set_aside() {
  local prog="$1/$2"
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
# program. A name that points outside the suite's scratch, or that disagrees with a real directory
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
fdir="\$(dirname "\$(readlink -f "\${BASH_SOURCE[0]}")")"
. "\$fdir/front-lib.sh"
front_bind
# safe-run is also started as npx, uvx, bunx...: a link named like the runner the front was started as, to the real program, so that the program's own name is the runner's
name="\${0##*/}"
if [[ "\$name" != "$prog" ]]; then mkdir -p "\$fdir/by-name"; ln -sfn "\$FRONT_LAYOUT/$prog" "\$fdir/by-name/\$name"; exec "\$fdir/by-name/\$name" "\$@"; fi
exec "\$FRONT_LAYOUT/$prog" "\$@"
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
  ( cd "$src" && { [[ -z "${SAFE_TEST_GO_CACHE:-}" ]] || export GOCACHE="$SAFE_TEST_GO_CACHE"; } && env -u GOROOT GO111MODULE=off GOTOOLCHAIN=local CGO_ENABLED=0 "$go" build -o "$src/program" main.go ) || return 1
  for out in "$@"; do
    mkdir -p "$(dirname -- "$out")" && install -m 0755 "$src/program" "$out" || return 1
    printf '%s' "$out" >> "$out"   # its own bytes: two of them are never the same file
  done
  rm -rf -- "$src"
}
