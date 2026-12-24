#!/usr/bin/env bash
# SAFE_TEST_ISOLATION_MARKER
# Shared environment setup for every standalone test script.

# A program run from the checkout with no layout of the suite's own uses the checkout's git-ignored .safe-dev-roots, which every suite running in parallel would share (ticket 1682, B2):
# that is a suite that must lay out a layout (safe_test_layout / safe_test_default_layout). Under tests/run-all.sh the aggregate checks it once at the end (fifty traps would each
# blame their own suite for one offender); a suite run alone checks it here.
safe_test_dev_roots_dir() { printf '%s/.safe-dev-roots' "$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"; }
# The check compares against a STAMP taken at the start (a developer who once ran the checkout's dispatcher by hand has the directory already: anything under it newer than the stamp is a use).
safe_test_dev_roots_used() {
  local d stamp="${SAFE_TEST_DEV_ROOTS_STAMP:-}"
  d="$(safe_test_dev_roots_dir)"
  [[ -e "$d" && -n "$stamp" && -e "$stamp" ]] || return 1
  [[ -n "$(find "$d" -newer "$stamp" -print -quit 2>/dev/null)" ]]
}
safe_test_check_dev_roots() {
  [[ -z "${SAFE_TEST_AGGREGATE:-}" ]] || return 0
  ! safe_test_dev_roots_used || {
    printf 'safe-test: FATAL: a program ran from the checkout with no layout of this suite: %s was used (use safe_test_layout / safe_test_default_layout)\n' "$(safe_test_dev_roots_dir)" >&2
    return 1
  }
}

# The GnuPG daemons (gpg-agent, keyboxd, dirmngr, scdaemon) whose homedir is below $1, one PID per line. gpg starts them detached and they outlive the suite, its scratch
# tree and its keyring (ticket 2064). The homedir is the daemon's --homedir, or, for one started without it, what its environment gives GnuPG.
safe_test_gnupg_daemons() {
  local root="$1" proc comm home arg i
  local -a argv
  [[ "$root" == /*/* ]] || return 0
  for proc in /proc/[0-9]*; do
    comm=""
    { IFS= read -r comm < "$proc/comm"; } 2>/dev/null || continue
    case "$comm" in gpg-agent|keyboxd|dirmngr|scdaemon) ;; *) continue ;; esac
    argv=() home=""
    { mapfile -d '' -t argv < "$proc/cmdline"; } 2>/dev/null || continue
    for (( i = 1; i < ${#argv[@]}; i++ )); do
      case "${argv[i]}" in
        --homedir) home="${argv[i + 1]:-}"; break ;;
        --homedir=*) home="${argv[i]#*=}"; break ;;
      esac
    done
    if [[ -z "$home" ]]; then
      argv=()
      { mapfile -d '' -t argv < "$proc/environ"; } 2>/dev/null || continue
      for arg in ${argv[@]+"${argv[@]}"}; do
        case "$arg" in
          GNUPGHOME=?*) home="${arg#*=}"; break ;;
          HOME=*) home="${arg#*=}/.gnupg" ;;
        esac
      done
    fi
    [[ "$home" != "$root"/* ]] || printf '%s\n' "${proc#/proc/}"
  done
}

# Stop them, by process and never by socket: `gpgconf --kill all` for a homedir that is the default of its HOME ($HOME/.gnupg, a link to it included) speaks to
# /run/user/<uid>/gnupg/S.*, where the operator's own agent listens.
safe_test_stop_gnupg_daemons() {
  local root="$1" tries=0 pids
  pids="$(safe_test_gnupg_daemons "$root")"
  [[ -n "$pids" ]] || return 0
  # shellcheck disable=SC2086
  kill -TERM $pids 2>/dev/null || true
  while pids="$(safe_test_gnupg_daemons "$root")"; [[ -n "$pids" ]]; do
    if (( tries++ >= 20 )); then
      # shellcheck disable=SC2086
      kill -KILL $pids 2>/dev/null || true
      (( tries <= 40 )) || { printf 'safe-test: FATAL: GnuPG daemons of this suite could not be stopped: %s\n' "${pids//$'\n'/ }" >&2; return 1; }
    fi
    sleep 0.1
  done
}

# The test root is <temporary directory>/safe-test-env.XXXXXX. Its marker (.safe-test-root) says what it is, and its lock (.safe-test-lock) whether a suite still uses it: the suite holds
# the lock for as long as it lives, and so does every process it started, because they inherit it. A suite that is killed cannot remove its root, and the next run does (ticket 3335).

# The start time of process $1 (clock ticks since the boot), which with its PID names one process: a PID is used again.
safe_test_process_start() {
  local stat=""
  local -a fields
  { IFS= read -r stat < "/proc/$1/stat"; } 2>/dev/null || return 1
  read -r -a fields <<< "${stat##*) }"
  [[ "${fields[19]:-}" =~ ^[0-9]+$ ]] || return 1
  printf '%s' "${fields[19]}"
}

# Takes the lock of the new root $1, before the root gets its marker, so that a marked root is never seen without the lock of its suite. Where the lock cannot be taken (no flock, a
# file system without locks) no lock file is left, and the root is judged as one from before the lock.
safe_test_lock_root() {
  local lock="$1/.safe-test-lock" pid="$BASHPID"
  SAFE_TEST_ROOT_LOCK_FD=""
  { exec {SAFE_TEST_ROOT_LOCK_FD}> "$lock"; } 2>/dev/null || { SAFE_TEST_ROOT_LOCK_FD=""; return 0; }
  if /usr/bin/flock -n -x "$SAFE_TEST_ROOT_LOCK_FD" 2>/dev/null; then
    printf '%s %s\n' "$pid" "$(safe_test_process_start "$pid" || true)" >&"$SAFE_TEST_ROOT_LOCK_FD"
  else
    exec {SAFE_TEST_ROOT_LOCK_FD}>&-
    SAFE_TEST_ROOT_LOCK_FD=""
    /usr/bin/rm -f -- "$lock"
  fi
}

# Whether nothing is mounted on the directory $1 (its canonical path) or anywhere below it; if something is, or if that cannot be known, one line of stderr says so and the answer is no.
# The kernel's list of mounts is asked, not the device numbers: a bind mount of the same file system has the device of its surroundings, and `find -xdev` and `rm --one-file-system` enter it.
# Every row has to be a whole one, proc(5): <mount ID> <parent ID> <major:minor> <root> <mount point> <options> [<tag> ...] - <type> <source> <super options>, its fields one space apart.
# The root is a path, or for a mounted namespace (docker, ip netns) what the kernel writes there, `net:[4026532123]`. A space, a tab, a newline and a backslash of a path are \040, \011,
# \012 and \134, which printf reads in its format (not with %b, which reads `\0401` as one number). Read as bytes: a path need not be text in the caller's locale.
safe_test_nothing_mounted_in() {
  local LC_ALL=C root="$1" list line point n=0 why='the mounts of this machine cannot be read'
  local row='^[0-9]+ [0-9]+ [0-9]+:[0-9]+ (/[^ ]*|[a-z_]+:\[[0-9]+\]) (/([^ \]|\\[0-3][0-7][0-7])*) [^ ]+( [^ ]+)* - [^ ]+ [^ ]+ [^ ]'
  if list="$(/usr/bin/cat /proc/self/mountinfo 2>/dev/null && printf x)"; then
    if [[ "$list" != *$'\n'x ]]; then why='the list of mounts of this machine is empty or cut short'
    else
      while IFS= read -r line; do
        n=$((n + 1))
        [[ "$line" =~ $row ]] || { why="row $n of the list of mounts of this machine cannot be understood"; break; }
        why="" point="${BASH_REMATCH[2]}"
        # shellcheck disable=SC2059
        printf -v point "${point//%/%%}"
        [[ "$point/" != "$root"/* ]] || { why="something is mounted at $point"; break; }
      done <<< "${list%$'\n'x}"
    fi
  fi
  [[ -n "$why" ]] || return 0
  printf 'safe-test: nothing is removed from %s: %s\n' "$root" "$why" >&2
  return 1
}

# Removes the root $1: its contents first, its lock and its marker last, so that a removal that is cut short leaves a root the next run still recognizes. A read-only or closed directory
# (chmod 555, chmod 000) is opened first, one inside another too. Only directories are: removing a file does not depend on the file's mode, and a file can be a hard link to one outside the
# root (a local git clone makes them), whose mode is not ours to change. No link is followed. A root with a mount in it stays as it is, all of it: what is mounted there is not ours, and
# neither its files nor its mode may change. The invariant a shell can hold: the list of mounts is read again before each step that changes something, and in between rm neither takes an
# operand on another device than its parent (--preserve-root=all) nor enters another device (--one-file-system). A bind mount of the same device that another process makes while find or rm
# is walking the root is outside it: no shell command checks and removes in one step.
safe_test_remove_root() {
  local root
  local -a contents remove=(/usr/bin/rm -rf --one-file-system --preserve-root=all --)
  [[ ! -L "$1" ]] && root="$(/usr/bin/realpath -e -- "$1" 2>/dev/null)" && [[ -d "$root" ]] || return 1
  contents=(/usr/bin/find "$root" -mindepth 1 -maxdepth 1 ! -name .safe-test-root ! -name .safe-test-lock)
  safe_test_nothing_mounted_in "$root" || return 1
  if ! "${contents[@]}" -exec "${remove[@]}" {} + 2>/dev/null; then
    safe_test_nothing_mounted_in "$root" || return 1
    /usr/bin/find "$root" -xdev -type d ! -perm -u=rwx -exec /usr/bin/chmod u+rwx -- {} \; 2>/dev/null || true
    safe_test_nothing_mounted_in "$root" || return 1
    "${contents[@]}" -exec "${remove[@]}" {} + 2>/dev/null || true
  fi
  [[ -z "$("${contents[@]}" -print -quit 2>/dev/null)" ]] || return 1
  /usr/bin/rm -f -- "$root/.safe-test-lock" "$root/.safe-test-root" 2>/dev/null
  /usr/bin/rmdir -- "$root" 2>/dev/null
}

# Whether a process of this user has a file of the root open, runs or stands in it, or was started with an environment that names it. The arguments are the spellings of the root's path.
# 0 = yes; 1 = no; 2 = no, but a process could not be read (one in another user namespace, say). The lock file does not count: flock answers for it, and the caller has it open.
# Two kinds that cannot be read are no suite and are passed over: one that hides itself (ssh-agent, sshd), whose environ belongs to root, and one with a capability (the user's systemd, a
# keyring daemon) in the machine's own user namespace. The second is told from a suite in a namespace by its uid map, which only a caller outside any namespace can compare.
safe_test_root_in_use() {
  local name links unknown=0 p
  local -a mine theirs
  links=$'\n'"$(/usr/bin/find /proc/[0-9]*/cwd /proc/[0-9]*/exe /proc/[0-9]*/fd -maxdepth 1 -type l -printf '%l\n' 2>/dev/null | /usr/bin/sort -u)"$'\n' || true
  for name in "$@"; do
    links="${links//$'\n'"$name/.safe-test-lock"$'\n'/$'\n'}"
    [[ "$links" != *$'\n'"$name"[/$'\n']* ]] || return 0
    [[ -z "$(/usr/bin/grep -lsF -- "$name" /proc/[0-9]*/environ 2>/dev/null)" ]] || return 0
  done
  read -r -a mine < /proc/self/uid_map || return 2
  for p in /proc/[0-9]*; do
    [[ ! -O "$p/environ" ]] || { : < "$p/environ"; } 2>/dev/null || [[ ! -e "$p/environ" ]] || {
      theirs=()
      { read -r -a theirs < "$p/uid_map"; } 2>/dev/null || true
      [[ "${mine[*]}" == '0 0 4294967295' && "${theirs[*]-}" == "${mine[*]}" ]] || unknown=1
    }
  done
  (( unknown )) && return 2
  return 1
}

# Judges one candidate, $1, and removes it. 0 = removed; 1 = left alone, it is in use or not known to be a root of ours; 2 = its removal failed. The caller runs it in a subshell: the lock
# it takes is given back when that ends.
safe_test_reclaim_root() {
  local root="$1" given="$2" lock="$1/.safe-test-lock" marker="$1/.safe-test-root" fd="" pid="" start="" used=0
  [[ "${root##*/}" =~ ^safe-test-env\.[A-Za-z0-9]{6}$ ]] || return 1
  [[ ! -L "$root" && -d "$root" && -O "$root" ]] || return 1
  [[ ! -L "$marker" && -f "$marker" && -O "$marker" ]] || return 1
  if [[ -e "$lock" || -L "$lock" ]]; then
    [[ ! -L "$lock" && -f "$lock" && -O "$lock" ]] || return 1
    { exec {fd}< "$lock"; } 2>/dev/null || return 1
    /usr/bin/flock -n -x "$fd" 2>/dev/null || return 1
    # the file that was locked is still the root's lock (another run may have removed the root in between)
    [[ "/proc/$BASHPID/fd/$fd" -ef "$lock" ]] || return 1
    read -r pid start < "$lock" || true
    [[ ! "$pid" =~ ^[0-9]+$ || -z "$start" || "$(safe_test_process_start "$pid" || true)" != "$start" ]] || return 1
    safe_test_root_in_use "$root" "$given" || used=$?
    (( used )) || return 1
  else
    # A root without a lock: a suite of a checkout from before the lock made it, and that suite can be running now. A day without a change in it, and every process of this user read and none
    # of them using it.
    [[ -z "$(/usr/bin/find "$root" -xdev -newermt '24 hours ago' -print -quit 2>/dev/null)" ]] || return 1
    safe_test_root_in_use "$root" "$given" || used=$?
    (( used == 1 )) || return 1
  fi
  safe_test_remove_root "$root" || return 2
}

# Removes the abandoned test roots directly below the temporary directory $1, and says so on one line of stderr.
safe_test_reclaim_stale_roots() {
  local given="$1" parent root rc removed=0 failed=""
  parent="$(cd -P -- "$given" 2>/dev/null && pwd -P)" || return 0
  for root in "$parent"/safe-test-env.*; do
    [[ -d "$root" ]] || continue
    rc=0
    ( safe_test_reclaim_root "$root" "${given%/}/${root##*/}" ) || rc=$?
    case "$rc" in
      0) removed=$((removed + 1)) ;;
      2) failed+=" $root" ;;
    esac
  done
  (( removed == 0 )) || printf 'safe-test: removed %s abandoned test root(s) of interrupted runs in %s\n' "$removed" "$parent" >&2
  [[ -z "$failed" ]] || printf 'safe-test: abandoned test root(s) that could not be removed entirely:%s\n' "$failed" >&2
}

safe_test_cleanup() {
  local root="${SAFE_TEST_ROOT:-}" rc=0
  if [[ -z "${SAFE_TEST_INTERRUPTED_SIGNAL:-}" ]]; then
    safe_test_check_dev_roots || rc=1
  fi
  if [[ -n "$root" && -f "$root/.safe-test-root" && "${SAFE_TEST_ROOT_OWNER:-}" == "$BASHPID" ]]; then
    safe_test_stop_gnupg_daemons "$root" || rc=1
  fi
  [[ "${SAFE_TEST_DEV_ROOTS_STAMP_OWNER:-}" != "$BASHPID" || -z "${SAFE_TEST_DEV_ROOTS_STAMP:-}" ]] || rm -f -- "$SAFE_TEST_DEV_ROOTS_STAMP"
  [[ "${SAFE_TEST_MANAGER_MASK_OWNER:-}" != "$BASHPID" || -z "${SAFE_TEST_MANAGER_MASKED:-}" ]] || rm -rf -- "$SAFE_TEST_MANAGER_MASKED"
  if [[ -n "$root" && -f "$root/.safe-test-root" && "${SAFE_TEST_ROOT_OWNER:-}" == "$BASHPID" ]]; then
    safe_test_remove_root "$root" || printf 'safe-test: the test root could not be removed entirely: %s\n' "$root" >&2
    SAFE_TEST_ROOT=""
    export SAFE_TEST_ROOT
  fi
  return "$rc"
}

safe_test_run_exit_trap() {
  [[ "${SAFE_TEST_CLEANUP_RUNNING:-0}" == 0 ]] || return 0
  SAFE_TEST_CLEANUP_RUNNING=1
  if [[ -n "${SAFE_TEST_EXIT_PAYLOAD:-}" ]]; then
    eval "${SAFE_TEST_EXIT_PAYLOAD}" || true
  fi
  if [[ -n "${SAFE_TEST_INTERRUPTED_SIGNAL:-}" ]]; then
    safe_test_cleanup || true
    return 0
  fi
  safe_test_cleanup || return 1
  return 0
}

safe_test_on_exit() {
  local status=$?
  if ! safe_test_run_exit_trap; then
    exit 1
  fi
  exit "$status"
}

safe_test_on_signal() {
  local sig="$1"
  SAFE_TEST_INTERRUPTED_SIGNAL="$sig"
  safe_test_run_exit_trap || true
  trap - EXIT INT TERM HUP
  kill -s "$sig" "$BASHPID" 2>/dev/null || exit 128
}

safe_test_install_traps() {
  trap 'safe_test_on_exit' EXIT
  trap 'safe_test_on_signal INT' INT
  trap 'safe_test_on_signal TERM' TERM
  trap 'safe_test_on_signal HUP' HUP
}

safe_test_compose_exit_trap() {
  SAFE_TEST_EXIT_PAYLOAD="$1"
  safe_test_install_traps
}

safe_test_npm_global_prefix() {
  local tool="$1" stdout stderr err_file rc prefix line
  err_file="$(mktemp "$TMPDIR/safe-test-npm-prefix.XXXXXX")" || {
    printf 'SKIP: npm global prefix unavailable (rc=1); live abbreviation oracle skipped\n'
    return 1
  }
  stdout="$("$tool" prefix -g 2>"$err_file")"
  rc=$?
  stderr="$(cat "$err_file")"
  rm -f -- "$err_file"
  prefix=""
  while IFS= read -r line; do
    [[ -n "$line" ]] && prefix="$line"
  done <<< "$stdout"
  if printf '%s\n%s\n' "$stdout" "$stderr" | grep -Fq 'safe: BLOCKED'; then
    printf '%s\n' 'SKIP: npm delegate is gate-bound and refuses under the scratch HOME; live abbreviation oracle skipped'
    return 1
  fi
  if [[ "$rc" -ne 0 || ! -d "$prefix" ]]; then
    printf 'SKIP: npm global prefix unavailable (rc=%s); live abbreviation oracle skipped\n' "$rc"
    return 1
  fi
  printf '%s\n' "$prefix"
}

safe_test_normalize_path() {
  local path="${1:-}"
  while [[ "$path" != "/" && "$path" == */ ]]; do
    path="${path%/}"
  done
  printf '%s' "$path"
}

safe_test_real_home() {
  if command -v getent >/dev/null 2>&1; then
    getent passwd "$(id -u)" | cut -d: -f6
  elif [[ -n "${HOME:-}" ]]; then
    printf '%s' "$HOME"
  fi
}

safe_test_path_under_real_home() {
  local path="${1:-}" real_home
  real_home="$(safe_test_normalize_path "${SAFE_TEST_INVOKING_HOME:-}")"
  [[ -n "$path" && -n "$real_home" ]] || return 1
  case "$real_home" in
    /) [[ "$path" == /* ]] ;;
    *) [[ "$path" == "$real_home" || "$path" == "$real_home"/* ]] ;;
  esac
}

safe_test_assert_isolated_paths() {
  local name path
  local invoking_home
  invoking_home="$(safe_test_normalize_path "${SAFE_TEST_INVOKING_HOME:-}")"
  local -a path_vars=(
    SAFE_CONFIG_DIR SAFE_DATA_DIR SAFE_RUN_CONFIG_DIR SAFE_RUN_DATA_DIR
    SAFE_RUN_SEED_DIR SAFE_AUDIT_CONFIG_DIR SAFE_AUDIT_DATA_DIR
    SAFE_AUDIT_BIN_DIR SAFE_AUDIT_SCANNER_DIR SAFE_AUDIT_SOCKET_CACHE_DIR
    SAFE_BIN_DIR SAFE_ZSH_COMPLETION_DIR SAFE_AUDIT_DEFAULT_SCAN_ROOT
    SAFE_AUDIT_REMOTE_ROOT SAFE_AUDIT_IOC_ROOT SAFE_AUDIT_SETUP_VALIDATE_PATH
    SAFE_AUDIT_HOST_ALLOW_LOG
    SAFE_RUN_BLOCKED_FILE SAFE_RUN_CANONICAL_CONFIG_DIR SAFE_RUN_CONFIG_FILE
    SAFE_RUN_HOST_ALLOW_FILE SAFE_RUN_SCRIPTS_ALLOW_FILE
    SAFE_CONFIG_ROOT SAFE_DATA_ROOT SAFE_BIN_ROOT SAFE_DIR SAFE_REPO_DIR
    SAFE_INSTALL_NPM_GLOBALCONFIG SAFE_INSTALL_NPM_USERCONFIG
    SAFE_AGENT_CONTRACT SAFE_SELF AUBE_SECURITY_SCANNER COMPOSER_HOME
    CARGO_HOME PIP_CONFIG_FILE SAFE_ZSHRC SAFE_GATE_NPM_USERCONFIG
    SAFE_GATE_NPM_GLOBALCONFIG SAFE_GATE_PROJECT_DIR SAFE_INSTALL_PROJECT_DIR
  )
  if [[ -z "$invoking_home" ]]; then
    printf 'safe-test: FATAL: invoking HOME resolved empty\n' >&2
    return 1
  fi
  for name in HOME XDG_CONFIG_HOME XDG_DATA_HOME XDG_STATE_HOME XDG_CACHE_HOME GNUPGHOME; do
    path="${!name:-}"
    if safe_test_path_under_real_home "$path"; then
      printf 'safe-test: FATAL: %s resolves under invoking HOME: %s\n' "$name" "$path" >&2
      return 1
    fi
  done
  for name in "${path_vars[@]}"; do
    path="${!name:-}"
    if safe_test_path_under_real_home "$path"; then
      printf 'safe-test: FATAL: %s resolves under invoking HOME: %s\n' "$name" "$path" >&2
      return 1
    fi
  done
}

# The machine's own version manager is out of reach of a hermetic suite (ticket 2884). `safe doctor` asks the first `mise` on its caller's PATH about its trust,
# and a suite's PATH holds the system directories: its default PATH, and the literal /usr/bin:/bin that many cases give a program. When a system directory holds
# a `mise`, the suite runs again, as the same process and with the same arguments, in a user and mount namespace of its own where a stand-in is mounted over each
# such file: the stand-in answers the two trust questions as a manager that trusts file by file, and refuses everything else (127, one line). Every PATH of the
# suite then finds the stand-in where the real manager stood, whatever the case spells. Not masked: a live suite that keeps the real tools
# (SAFE_TEST_ISOLATION_KEEP_TOOLS=1) or asks the real manager itself (SAFE_TEST_REAL_MANAGER=1), and a call from a subshell (its suite did it). Where no user
# namespace can be made the suite does not run (review round 1, F2: a warning let a suite run alone pass with the real manager in reach): one line on stderr says
# why and names the way out, SAFE_TEST_REAL_MANAGER=1, which is the deliberate word that the run may reach the machine's manager; the aggregate stays red under it
# (tests/contract/home_isolation.sh, strict). SAFE_TEST_NAMESPACE_PROBE names the program of the namespace check, for the case that holds the refusal.
# The same namespace gives the suite its own /run/user/<uid>/gnupg (ticket 2064). GnuPG puts the sockets of a default homedir ($HOME/.gnupg) there whatever HOME is, and
# the installed programs run gpg with the record's home and drop GNUPGHOME, so no variable of the suite can move them: without the mask a fixture's gpg speaks to the
# operator's agent, or leaves its own daemon on the operator's socket. A `status` suite runs the installed programs with /usr/bin:/bin as their system PATH, so it also hides the scanners
# a machine has there (the `probed` rows of share/tools.list, ticket 2949): a real grype downloads its database, several GB, into the scratch home, a real socket or govulncheck asks the
# network, and the answer would depend on the machine. A hidden one is a file nobody can execute, which the lookup reads as "not installed". Where no namespace can be made and no manager has to be masked, the suite runs with one line
# that says so: most suites start no gpg, and the aggregate stays red (home_isolation.sh, strict).
safe_test_mask_system_manager() {
  local d real dir uid gid sockets="" list tool class _
  local -a targets=() engines=() hidden=() argv=()
  [[ -z "${SAFE_TEST_MANAGER_MASKED:-}" ]] || return 0
  [[ "${SAFE_TEST_ISOLATION_KEEP_TOOLS:-0}" != 1 && "${SAFE_TEST_REAL_MANAGER:-0}" != 1 ]] || return 0
  for d in /usr/local/bin /usr/bin /bin /usr/local/sbin /usr/sbin /sbin; do
    [[ -f "$d/mise" ]] || continue
    real="$(/usr/bin/realpath -e -- "$d/mise" 2>/dev/null)" || continue
    [[ " ${targets[*]-} " == *" $real "* ]] || targets+=("$real")
  done
  # Native status probes system Podman directly. Mount a version-only
  # fixture in the same private namespace as the manager stand-in.
  if [[ ${1:-} == status ]]; then
    for d in /usr/bin /bin; do
      [[ -f "$d/podman" ]] || continue
      real="$(/usr/bin/realpath -e -- "$d/podman")" || return 1
      [[ " ${engines[*]-} " == *" $real "* ]] || engines+=("$real")
    done
    list="${BASH_SOURCE[0]%/*}/../../share/tools.list"
    if [[ -r "$list" ]]; then
      while IFS=$'\t' read -r tool class _; do
        [[ "$class" == probed ]] || continue
        for d in /usr/bin /bin; do
          [[ -f "$d/$tool" && -x "$d/$tool" ]] || continue
          real="$(/usr/bin/realpath -e -- "$d/$tool")" || return 1
          [[ " ${targets[*]-} ${engines[*]-} ${hidden[*]-} " == *" $real "* ]] || hidden+=("$real")
        done
      done < "$list"
    fi
  fi
  uid="$(/usr/bin/id -u)"; gid="$(/usr/bin/id -g)"
  [[ ! -d "/run/user/$uid" || ! -O "/run/user/$uid" ]] || sockets="/run/user/$uid/gnupg"
  [[ -n "$sockets" ]] || (( ${#targets[@]} + ${#engines[@]} + ${#hidden[@]} )) || return 0
  [[ "${BASHPID}" == "$$" ]] || return 0
  if [[ ! -x /usr/bin/unshare || ! -x /usr/bin/mount ]] || ! "${SAFE_TEST_NAMESPACE_PROBE:-/usr/bin/unshare}" -r -m /usr/bin/true 2>/dev/null; then
    if (( ${#targets[@]} + ${#engines[@]} + ${#hidden[@]} == 0 )); then
      printf 'safe-test: no user namespace can be made here: a gpg with a default homedir would reach the sockets of this machine (%s)\n' "$sockets" >&2
      return 0
    fi
    local -a paths=("${targets[@]}" "${engines[@]}" "${hidden[@]}")
    printf 'safe-test: REFUSED: no user namespace can be made here, so %s cannot be masked, and a probe could start a real system tool. Enable user namespaces or set SAFE_TEST_REAL_MANAGER=1 to allow this explicitly\n' "${paths[*]}" >&2
    return 1
  fi
  dir="$(mktemp -d "${TMPDIR:-/tmp}/safe-test-manager-mask.XXXXXX")" || return 1
  cat > "$dir/mise" <<'STANDIN'
#!/usr/bin/bash
# safe-test stand-in for the version manager of the machine (tests/lib/test-isolation.sh, ticket 2884)
case "$*" in
  "settings get yes") printf 'false\n' ;;
  "settings get trusted_config_paths") printf '[]\n' ;;
  *) printf 'safe-test: the version manager of the machine is masked in a hermetic suite (asked: %s)\n' "$*" >&2; exit 127 ;;
esac
STANDIN
  chmod 0755 "$dir" "$dir/mise"
  cat >"$dir/podman" <<'ENGINE'
#!/bin/sh
[ "$*" = --version ] || exit 1
echo 'podman version fixture'
ENGINE
  chmod 0755 "$dir/podman"
  printf 'safe-test: this program of the machine is hidden from a hermetic suite (tests/lib/test-isolation.sh, ticket 2949)\n' > "$dir/hidden"
  chmod 0644 "$dir/hidden"
  readarray -d '' argv < "/proc/$$/cmdline"
  (( ${#argv[@]} )) || { rm -rf -- "$dir"; return 1; }
  if [[ -n "$sockets" ]]; then
    # the mount point is the directory GnuPG itself creates there, with its mode
    { [[ -d "$sockets" ]] || mkdir -m 0700 -- "$sockets" 2>/dev/null || [[ -d "$sockets" ]]; } && mkdir -m 0700 -- "$dir/gnupg" || { rm -rf -- "$dir"; return 1; }
  fi
  export SAFE_TEST_MANAGER_MASKED="$dir" SAFE_TEST_MANAGER_MASK_OWNER="$$"
  # shellcheck disable=SC2016
  exec /usr/bin/unshare -r -m /usr/bin/bash -c '
    uid="$1" gid="$2" standin="$3" sockets="$4" n="$5"; shift 5
    [[ -z "$sockets" ]] || /usr/bin/mount --bind "${standin%/*}/gnupg" "$sockets" || exit 125
    while (( n > 0 )); do /usr/bin/mount --bind "$standin" "$1" || exit 125; shift; n=$((n - 1)); done
    n="$1"; shift
    while (( n > 0 )); do /usr/bin/mount --bind "${standin%/*}/podman" "$1" || exit 125; shift; n=$((n - 1)); done
    n="$1"; shift
    while (( n > 0 )); do /usr/bin/mount --bind "${standin%/*}/hidden" "$1" || exit 125; shift; n=$((n - 1)); done
    exec /usr/bin/unshare -U --map-user="$uid" --map-group="$gid" "$@"' _ "$uid" "$gid" "$dir/mise" "$sockets" "${#targets[@]}" "${targets[@]}" "${#engines[@]}" "${engines[@]}" "${#hidden[@]}" "${hidden[@]}" "${argv[@]}"
}

# The names the gate itself holds about its caller's environment, one `<holder><TAB><name>` per line, read from the gate's own files so that no copy of them is kept here (ticket 2114):
#   the rows of share/env.list (what it takes: the holder is the row's second column);
#   what safe_ignored_variables_note of bin/safe names as ignored (holder `ignored`): the names of its `for name in ...` loop, the names and prefixes it compares "$name" with, and the
#   labels of its `case`.
# A name that ends in `*` is a prefix. A row that is not a name, or a source in which nothing is found any more, fails: the isolation then stops instead of scrubbing less than the gate reads.
safe_test_gate_env_names() {
  local root
  root="$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")/../.." || return 1
  # the names are ASCII; the program is awk's alone, so a name never reaches the shell as code
  LC_ALL=C awk '
    function isname(s) { return s ~ /^[A-Za-z_][A-Za-z0-9_]*[*]?$/ }
    function emit(holder, s) { if (!((holder, s) in seen)) { seen[holder, s] = 1; print holder "\t" s } }
    function bad(why) { printf "safe-test: FATAL: %s: %s\n", FILENAME, why > "/dev/stderr"; failed = 1; exit 1 }
    FNR == 1 { file++ }
    { sub(/\r$/, "") }
    file == 1 {
      if ($0 ~ /^[ \t]*(#|$)/) next
      n = split($0, col, "\t"); name = col[1]; gsub(/^ +| +$/, "", name)
      if (n < 2 || !isname(name) || col[2] == "") bad("line " FNR " is not a `name<TAB>holder` row")
      emit(col[2], name); listed++
      next
    }
    /^safe_ignored_variables_note\(\) \{/ { inside = 1; next }
    inside && /^\}/ { inside = 0 }
    !inside || /^[ \t]*#/ { next }
    {
      line = $0
      if (match(line, /^[ \t]*for name in [A-Za-z0-9_ ]+; do/)) {
        words = substr(line, RSTART, RLENGTH); sub(/^[ \t]*for name in /, "", words); sub(/; do$/, "", words)
        n = split(words, col, " ")
        for (i = 1; i <= n; i++) { if (!isname(col[i])) bad("line " FNR ": " col[i] " is not a name"); emit("ignored", col[i]); looped++ }
      }
      rest = line
      while (match(rest, /"\$name" == [A-Za-z_][A-Za-z0-9_]*[*]?/)) {
        word = substr(rest, RSTART, RLENGTH); rest = substr(rest, RSTART + RLENGTH)
        sub(/^.* == /, "", word); emit("ignored", word); compared++
      }
      if (match(line, /^[ \t]*[A-Za-z_][A-Za-z0-9_|*]*\)/)) {
        words = substr(line, RSTART, RLENGTH - 1); gsub(/[ \t]/, "", words)
        n = split(words, col, "|")
        for (i = 1; i <= n; i++) { if (!isname(col[i])) bad("line " FNR ": " col[i] " is not a name"); emit("ignored", col[i]) }
      }
    }
    END {
      if (failed) exit 1
      if (!listed || !looped || !compared) {
        printf "safe-test: FATAL: the names the gate takes and ignores were not found (share/env.list: %d, safe_ignored_variables_note of bin/safe: %d and %d)\n", listed, looped, compared > "/dev/stderr"
        exit 1
      }
    }
  ' "$root/share/env.list" "$root/bin/safe"
}

# Scrub the inherited caller environment to a strict non-secret allowlist (ticket 2240): ambient credentials, tokens, package-manager overrides and exported functions must never reach
# test processes or fixtures. Everything goes but the names below, so a name nobody thought of goes too. Three steps decide, in this order:
#   1. the names the isolation assigns itself, or the shell does, stay;
#   2. the names the gate holds (safe_test_gate_env_names) go, whatever step 3 says of them: a name that enters one of the gate's lists is scrubbed with no edit here (ticket 2114). Only the
#      `marker` rows of share/env.list stay: they say that an agent runs the suite, and the gate's terminal predicate must go on refusing it as the operator;
#   3. what a tool needs, and the controls of the tests themselves, stay.
safe_test_sanitize_env() {
  local env_name env_fn rows holder entry decided
  local -a gate_names=() markers=()
  rows="$(safe_test_gate_env_names)" || return 1
  while IFS=$'\t' read -r holder entry; do
    if [[ "$holder" == marker ]]; then markers+=("$entry"); else gate_names+=("$entry"); fi
  done <<< "$rows"
  while IFS= read -r env_name; do
    case "$env_name" in
      PATH|HOME|TMPDIR|PWD|OLDPWD|SHLVL|_) continue ;;
      XDG_CONFIG_HOME|XDG_DATA_HOME|XDG_STATE_HOME|XDG_CACHE_HOME|GNUPGHOME) continue ;;
    esac
    decided=""
    # an entry is a name, or a prefix that ends in `*`: a pattern on purpose
    # shellcheck disable=SC2053
    for entry in ${gate_names[@]+"${gate_names[@]}"}; do [[ "$env_name" != $entry ]] || { decided=scrub; break; }; done
    # shellcheck disable=SC2053
    for entry in ${markers[@]+"${markers[@]}"}; do [[ "$env_name" != $entry ]] || { decided=keep; break; }; done
    [[ "$decided" != keep ]] || continue
    if [[ -z "$decided" ]]; then
      case "$env_name" in
        USER|LOGNAME|SHELL|TZ|LANG|LANGUAGE|LC_*) continue ;;
        GOFLAGS|GOROOT) continue ;;
        SAFE_TEST_*|SAFE_LIVE_*|SAFE_ORACLE_*) continue ;;
        MISE_BIN) [[ "${SAFE_TEST_ISOLATION_KEEP_TOOLS:-0}" != 1 && "${SAFE_TEST_REAL_MANAGER:-0}" != 1 ]] || continue ;;
      esac
    fi
    unset "$env_name" 2>/dev/null || true
  done < <(compgen -e)
  while IFS= read -r env_fn; do
    case "$env_fn" in
      ''|safe_test_*) continue ;;
      *) unset -f "$env_fn" 2>/dev/null || true ;;
    esac
  done < <(declare -Fx | awk '{print $3}')
}

# SAFE_TEST_DEFAULT_SIGNALS, the words to put in front of a command that a case signals: the command starts with every signal at its default action and none blocked, whatever started the
# suite (ticket 2114). A signal that is ignored when a shell starts can be neither trapped nor reset by that shell, and the disposition is inherited: under nohup, a timer or a harness that
# ignores SIGHUP, a gate that is sent one goes on, and so it does with SIGINT in a suite that runs in the background. Only the signalled command is reset, never the suite: a run under
# nohup still outlives its terminal.
#   "${SAFE_TEST_DEFAULT_SIGNALS[@]}" "$SAFE" gate npm -- install
# env does it where it can (GNU coreutils 8.31); it cannot unblock a signal, so a blocked one, or another env, takes python3. $1: the env to ask, for the case that holds the fallback.
safe_test_set_default_signals() {
  local env_bin="${1:-}" python_bin blocked
  [[ -n "$env_bin" ]] || env_bin="$(type -P env)" || env_bin=/usr/bin/env
  # read by a child: the shell blocks SIGCHLD for itself around a substitution
  blocked="$(awk '/^SigBlk:/ {print $2}' /proc/self/status 2>/dev/null)" || blocked=""
  if [[ "$blocked" =~ ^0+$ ]] && "$env_bin" --default-signal true 2>/dev/null; then
    SAFE_TEST_DEFAULT_SIGNALS=("$env_bin" --default-signal)
    return 0
  fi
  python_bin="$(type -P python3)" || {
    printf 'safe-test: FATAL: neither env --default-signal nor python3 is here: a case that signals a command cannot start it with the default signal actions\n' >&2
    return 1
  }
  # shellcheck disable=SC2034 # the suites that source this file read the array
  SAFE_TEST_DEFAULT_SIGNALS=("$python_bin" -I -c 'import os, signal, sys
for s in range(1, signal.NSIG):
    try:
        signal.signal(s, signal.SIG_DFL)
    except (OSError, ValueError):
        pass
signal.pthread_sigmask(signal.SIG_SETMASK, ())
os.execvp(sys.argv[1], sys.argv[1:])')
}

safe_test_setup_isolation() {
  # The abandoned roots are looked for once per run, by its outermost suite, in the directory where that suite makes its own, and before the namespace below: from inside it the processes of
  # the others cannot be read.
  [[ -n "${SAFE_TEST_ROOT:-}" || -n "${SAFE_TEST_MANAGER_MASKED:-}" ]] || safe_test_reclaim_stale_roots "${TMPDIR:-/tmp}" || true
  # The aggregate passes `aggregate`: it is not masked, so that a live suite it starts can keep the real manager; each hermetic suite masks itself.
  [[ "${1:-}" == aggregate ]] || safe_test_mask_system_manager "${1:-}" || return 1
  local parent_tmp root original_home original_path original_mise_config
  local original_mise_data original_mise_cache original_prefix
  local prefix_present=0
  original_home="${HOME:-$(safe_test_real_home)}"
  original_path="${SAFE_TEST_ORIGINAL_PATH:-${PATH:-/usr/local/bin:/usr/bin:/bin}}"
  original_mise_config="${SAFE_TEST_ORIGINAL_MISE_CONFIG_DIR:-${MISE_CONFIG_DIR:-}}"
  original_mise_data="${SAFE_TEST_ORIGINAL_MISE_DATA_DIR:-${MISE_DATA_DIR:-}}"
  original_mise_cache="${SAFE_TEST_ORIGINAL_MISE_CACHE_DIR:-${MISE_CACHE_DIR:-}}"
  if [[ ${SAFE_TEST_ORIGINAL_NPM_PREFIX_PRESENT+x} ]]; then
    prefix_present="$SAFE_TEST_ORIGINAL_NPM_PREFIX_PRESENT"
    original_prefix="${SAFE_TEST_ORIGINAL_NPM_PREFIX:-}"
  elif [[ ${npm_config_prefix+x} || ${NPM_CONFIG_PREFIX+x} ]]; then
    prefix_present=1
    original_prefix="${npm_config_prefix:-${NPM_CONFIG_PREFIX:-}}"
  fi
  export SAFE_TEST_ORIGINAL_PATH="$original_path"
  export SAFE_TEST_ORIGINAL_MISE_CONFIG_DIR="$original_mise_config"
  export SAFE_TEST_ORIGINAL_MISE_DATA_DIR="$original_mise_data"
  export SAFE_TEST_ORIGINAL_MISE_CACHE_DIR="$original_mise_cache"
  export SAFE_TEST_ORIGINAL_NPM_PREFIX="${original_prefix:-}"
  export SAFE_TEST_ORIGINAL_NPM_PREFIX_PRESENT="$prefix_present"
  SAFE_TEST_EXIT_PAYLOAD=""
  SAFE_TEST_INTERRUPTED_SIGNAL=""
  SAFE_TEST_CLEANUP_RUNNING=0
  # run-all exports its original HOME so child suites can guard against it.
  if [[ -z "${SAFE_TEST_DEV_ROOTS_STAMP:-}" ]]; then
    SAFE_TEST_DEV_ROOTS_STAMP="$(mktemp "${TMPDIR:-/tmp}/safe-dev-roots-stamp.XXXXXX")" && SAFE_TEST_DEV_ROOTS_STAMP_OWNER="$BASHPID"
    export SAFE_TEST_DEV_ROOTS_STAMP SAFE_TEST_DEV_ROOTS_STAMP_OWNER
  fi
  SAFE_TEST_INVOKING_HOME="${SAFE_TEST_INVOKING_HOME:-$original_home}"
  SAFE_TEST_INVOKING_HOME="$(safe_test_normalize_path "$SAFE_TEST_INVOKING_HOME")"
  export SAFE_TEST_INVOKING_HOME
  [[ -n "$SAFE_TEST_INVOKING_HOME" ]] || {
    printf 'safe-test: FATAL: invoking HOME resolved empty\n' >&2
    return 1
  }

  parent_tmp="${TMPDIR:-/tmp}"
  export SAFE_TEST_PARENT_TMPDIR="$parent_tmp"
  root="$(mktemp -d "$parent_tmp/safe-test-env.XXXXXX")" || {
    printf 'safe-test: FATAL: cannot create an isolation tree under %s\n' "$parent_tmp" >&2
    return 1
  }
  safe_test_lock_root "$root"
  : > "$root/.safe-test-root"
  SAFE_TEST_ROOT="$root"
  SAFE_TEST_ROOT_OWNER="$BASHPID"
  export SAFE_TEST_ROOT
  safe_test_install_traps

  export HOME="$root/home"
  export XDG_CONFIG_HOME="$root/xdg/config"
  export XDG_DATA_HOME="$root/xdg/data"
  export XDG_STATE_HOME="$root/xdg/state"
  export XDG_CACHE_HOME="$root/xdg/cache"
  export GNUPGHOME="$root/gnupg"

  # KEEP_TOOLS preserves only an inherited npm prefix so a real npm can find
  # its installed tree; it is never a cache or user/global config target.
  # The npm defaults then resolve below the scratch HOME. Leaving them unset
  # also lets suites that exercise the variables set them per command.
  safe_test_sanitize_env || { safe_test_cleanup || true; return 1; }
  if [[ "$prefix_present" == 1 && "${SAFE_TEST_ISOLATION_KEEP_TOOLS:-0}" == 1 ]]; then
    export npm_config_prefix="${original_prefix:-}"
  else
    export npm_config_prefix="$root/npm/prefix"
  fi

  # The roots of this suite (ticket 1682, B2): ONE configuration root and ONE data root under the suite's scratch, which every layout the suite lays out names in its record
  # (safe_test_layout) and which the suite reads its paths from. NO selector is exported: nothing of the environment names a root, and a program started by the suite must
  # find its roots in its record. The variables below are the suite's own, plain shell variables (never in a program's environment), kept under their old names so that a suite
  # reads "$SAFE_RUN_CONFIG_DIR/host-allow.json" as the path of the store its layout names.
  unset SAFE_CONFIG_DIR SAFE_DATA_DIR SAFE_RUN_CONFIG_DIR SAFE_RUN_DATA_DIR SAFE_RUN_SEED_DIR SAFE_AUDIT_CONFIG_DIR SAFE_AUDIT_DATA_DIR SAFE_AUDIT_BIN_DIR SAFE_AUDIT_SOCKET_CACHE_DIR \
    SAFE_BIN_DIR SAFE_ZSH_COMPLETION_DIR SAFE_RUN_TRUST_OVERRIDE SAFE_AUDIT_AUDIT_LOG SAFE_AUDIT_HOST_ALLOW_LOG
  export SAFE_TEST_HOME="$HOME"
  export SAFE_TEST_CONFIG="$root/config"
  export SAFE_TEST_DATA="$root/data"
  export SAFE_TEST_CACHE="$root/cache-root"
  export SAFE_TEST_COMPLETIONS="$root/zsh/site-functions"
  SAFE_CONFIG_DIR="$root/config"
  SAFE_DATA_DIR="$root/data"
  SAFE_RUN_CONFIG_DIR="$root/config/run"
  SAFE_RUN_DATA_DIR="$root/data/run"
  SAFE_AUDIT_CONFIG_DIR="$root/config/audit"
  SAFE_AUDIT_DATA_DIR="$root/data/audit"
  SAFE_BIN_DIR="$root/bin"
  SAFE_AUDIT_SOCKET_CACHE_DIR="$root/cache-root/socket"
  SAFE_ZSH_COMPLETION_DIR="$root/zsh/site-functions"

  # Live npm/composer/shim probes opt into real tool discovery explicitly. That
  # opt preserves PATH and mise roots, while every HOME/XDG/SAFE root remains
  # scratch-isolated. All other suites get a clean tool lookup and mise state.
  if [[ "${SAFE_TEST_ISOLATION_KEEP_TOOLS:-0}" == "1" ]]; then
    tool_home="$(safe_test_real_home)"
    tool_home="${tool_home:-$original_home}"
    export MISE_CONFIG_DIR="${original_mise_config:-$tool_home/.config/mise}"
    export MISE_DATA_DIR="${original_mise_data:-$tool_home/.local/share/mise}"
    export MISE_CACHE_DIR="${original_mise_cache:-$tool_home/.cache/mise}"
  else
    export MISE_CONFIG_DIR="$root/mise/config"
    export MISE_DATA_DIR="$root/mise/data"
    export MISE_CACHE_DIR="$root/mise/cache"
  fi

  mkdir -p "$HOME" "$XDG_CONFIG_HOME" "$XDG_DATA_HOME" "$XDG_STATE_HOME" \
    "$XDG_CACHE_HOME" "$GNUPGHOME" "$SAFE_CONFIG_DIR" "$SAFE_DATA_DIR" \
    "$SAFE_RUN_CONFIG_DIR" "$SAFE_RUN_DATA_DIR" \
    "$SAFE_AUDIT_CONFIG_DIR" "$SAFE_AUDIT_DATA_DIR" \
    "$SAFE_AUDIT_SOCKET_CACHE_DIR" "$SAFE_BIN_DIR" \
    "$SAFE_ZSH_COMPLETION_DIR" "$MISE_CONFIG_DIR" "$MISE_DATA_DIR" \
    "$MISE_CACHE_DIR"
  chmod 700 "$GNUPGHOME"

  export TMPDIR="$root/tmp"
  mkdir -p "$TMPDIR"
  # Default mode does not inherit user-installed safe wrappers or version-manager
  # shims. The keep-tools opt below is reserved for the four live tool probes.
  if [[ "${SAFE_TEST_ISOLATION_KEEP_TOOLS:-0}" == "1" ]]; then
    export PATH="$root/bin:$original_path"
  else
    export PATH="$root/bin:/usr/local/bin:/usr/bin:/bin"
  fi
  export GOFLAGS="${GOFLAGS:+$GOFLAGS }-buildvcs=false"
  safe_test_assert_isolated_paths || { safe_test_cleanup || true; return 1; }
  safe_test_set_default_signals || { safe_test_cleanup || true; return 1; }
  safe_test_install_traps
}

# Synthetic operator terminal for receipt fixtures only. Never runs a package
# manager or touches the real HOME; no parent agent markers are modified.
safe_test_operator_receipt_fixture() {
  python3 - "$@" <<'PY'
import os, pathlib, pty, subprocess, sys
assert sys.argv[1].endswith('/safe-audit') and sys.argv[2] in ('record-installed', 'approvals')
root = pathlib.Path(os.environ['SAFE_TEST_ROOT']).resolve()
for name in ('HOME', 'SAFE_RUN_CONFIG_DIR', 'SAFE_AUDIT_DATA_DIR', 'SAFE_RUN_DATA_DIR', 'SAFE_AUDIT_CONFIG_DIR'):
    if os.environ.get(name):
        assert pathlib.Path(os.environ[name]).resolve().is_relative_to(root), name
env = {k: os.environ[k] for k in ('PATH', 'HOME', 'SAFE_TEST_ROOT', 'SAFE_RUN_CONFIG_DIR',
       'SAFE_AUDIT_DATA_DIR', 'SAFE_RUN_DATA_DIR', 'SAFE_AUDIT_CONFIG_DIR', 'SAFE_RUN_TRUST_OVERRIDE') if k in os.environ}
if os.environ.get('SAFE_TEST_OPERATOR_AGENT_MARKER'):
    env['CODEX_CI'] = 'fixture-agent'
master, slave = pty.openpty()
result = subprocess.run(sys.argv[1:], env=env, stdin=slave, stdout=slave, stderr=slave)
os.close(slave)
try:
    while data := os.read(master, 65536):
        sys.stdout.buffer.write(data)
except OSError:
    pass
os.close(master)
sys.exit(result.returncode)
PY
}
