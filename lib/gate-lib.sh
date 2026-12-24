# safe gate library (bash)
#
# Routing and audit logic for `safe gate <tool> -- <args...>`, the centralized
# entrypoint the generated PATH wrappers exec into. This is a faithful port of
# the retired zsh install wrappers (lib/install-wrappers.zsh through PR #28):
# the routing tables, flag classifications, and fail-closed refusals below were
# hardened over six adversarial review rounds and are load-bearing security
# logic — change them only with the same scrutiny.
#
# What did NOT come across from the zsh original, deliberately:
# - the inlined degraded-mode guards (they defended against a zsh shell
#   snapshot stripping helper FUNCTIONS; an executable wrapper either runs or
#   does not exist, so the failure mode is gone);
# - `volta()` (retired from the safe integration).
#
# Sourced by bin/safe. It defines functions only — sourcing must never exit or
# mutate the caller's shell state. Entry point: safe_gate_main <tool> <args...>.

# The roots (ticket 1682, B2) are the dispatcher's: it reads the record beside itself and this library uses what it read (SAFE_ROOT_*, assigned there: the entry point of the gate refuses a root that is unset, empty or exported, so one that came from the caller's environment is never used).

# Socket budget handed to the audit child (SAFE_AUDIT_SOCKET_TIMEOUT). The
# audit's own default is 30s — tuned for direct operator runs; under the gate
# a hanging Socket backend should cost less wall-clock, and the leash
# arithmetic below has to be able to rely on the value it passed down.
SAFE_GATE_SOCKET_BUDGET_DEFAULT=15
SAFE_GATE_SOCKET_FRESH_SCAN_BUDGET_DEFAULT=90
# Sequential multiplicity inside one `safe-audit package-audit`, mirrored from
# bin/safe-audit (PR#65 review F1 — the leash must cover the real bounded
# path, not a one-of-each sketch):
# - each socket_score_json call can run TWICE with its full budget: the first
#   attempt plus the vault-injected retry after a late auth failure (delta N1).
#   A young release whose first bounded score times out can then make ONE
#   extended fresh-scan call with the same two-attempt shape.
# - osv_query_package_json is bounded at 10 pages x curl --max-time 8 = 80s
#   per invocation; it runs once per resolved version plus once more for the
#   cooldown security-fix exemption.
SAFE_GATE_SOCKET_ATTEMPTS=2
SAFE_GATE_MAX_RESOLVED_VERSIONS=4
SAFE_GATE_OSV_QUERY_BUDGET=80
# Fixed allowance for the remaining individually bounded fetches: packument
# resolution, artifact identity, release-age lookups (curl --max-time 5-10).
SAFE_GATE_AUDIT_OVERHEAD_SECONDS=120
# Sourced by the dispatcher, the library finds the entry's accessors (safe_caller_val, safe_start, safe_as_caller, ...) already defined. Sourced by itself (a suite, an oracle) it takes them from the
# dispatcher's own text beside it, with the process's own environment as the caller's (SAFE_ENTRY=0): nothing of this runs under the dispatcher. Pure builtins (no sed), so sourcing holds when sed is missing (ticket 2940).
# The block is taken whole or not at all, from the first dispatcher found and never from another one; when that gives nothing, one line says so (ticket 2950): without it the first gate function to
# need an accessor ends on "command not found", which names neither the library nor the dispatcher.
if ! declare -F safe_caller_val >/dev/null 2>&1; then
  : "${SAFE_ENTRY:=0}" "${SAFE_GATE_START_ERRFD:=}" "${SAFE_SYSTEM_PATH:=/usr/bin:/bin}"
  declare -p SAFE_CALLER_ENV >/dev/null 2>&1 || declare -A SAFE_CALLER_ENV=()
  declare -p SAFE_DELEGATE_OVERRIDES >/dev/null 2>&1 || SAFE_DELEGATE_OVERRIDES=()
  __safe_lib_dir="${BASH_SOURCE[0]}"
  if [[ "$__safe_lib_dir" == */* ]]; then
    __safe_lib_dir="${__safe_lib_dir%/*}"
    [[ -n "$__safe_lib_dir" ]] || __safe_lib_dir="/"
  else
    __safe_lib_dir="."
  fi
  __safe_lib_found=0
  for __safe_lib_dispatcher in "${__safe_lib_dir%/}/safe" "${__safe_lib_dir%/}/../bin/safe"; do
    [[ -f "$__safe_lib_dispatcher" && -r "$__safe_lib_dispatcher" ]] || continue
    __safe_lib_block="" __safe_lib_in=0 __safe_lib_found=0 __safe_lib_line=""
    while IFS= read -r __safe_lib_line || [[ -n "$__safe_lib_line" ]]; do
      if [[ "$__safe_lib_in" == 0 ]]; then
        case "$__safe_lib_line" in
          "# One variable of the caller"?"s: its value"*) __safe_lib_in=1 ;;
          *) continue ;;
        esac
      fi
      __safe_lib_block+="${__safe_lib_line}"$'\n'
      if [[ "$__safe_lib_line" == "# --- end of the environment entry ---" ]]; then
        __safe_lib_found=1
        break
      fi
    done < "$__safe_lib_dispatcher"
    if [[ "$__safe_lib_found" == 1 ]]; then
      eval "$__safe_lib_block"
    fi
    break
  done
  [[ "$__safe_lib_found" == 1 ]] || printf 'safe gate library: sourced without its dispatcher: no whole environment entry in safe beside %s, nor in ../bin/safe; the gate functions cannot start anything\n' "${BASH_SOURCE[0]}" >&2
  unset __safe_lib_dir __safe_lib_dispatcher __safe_lib_block __safe_lib_in __safe_lib_found __safe_lib_line
fi
SAFE_GATE_WARNED_MISSING=0
SAFE_GATE_SUBCMD=""
SAFE_GATE_SUBCMD_IDX=0
SAFE_GATE_SUBCMD_BADFLAG=""
SAFE_GATE_GVAL=""
SAFE_GATE_GBOOL=""
SAFE_GATE_TOOL=""
SAFE_GATE_NPM_USERCONFIG=""
SAFE_GATE_NPM_GLOBALCONFIG=""
SAFE_GATE_FIND_LINKS=0
SAFE_GATE_PYTHON_ISOLATED=0
SAFE_GATE_UV_CONFIG_FILE=0
SAFE_GATE_PRIVATE_PY_ALLOWED=0
SAFE_GATE_ENV_SCRUB=()
# The auditor of this gate: assigned here whatever the process inherited, and again by safe_gate_audit_available (ticket 1682).
SAFE_GATE_AUDIT_EXE=""
# Requirement/constraint files named on a pip install command, threaded to
# the project scan's pip-audit lane (any basename — inbox 2026-10-11).
SAFE_GATE_SCAN_PIP_REQUIREMENTS=()

safe_gate_err() {
  printf '%s\n' "$*" >&2
}

# Exact membership in a '|'-separated flag table. The zsh original used glob
# alternation (`[[ $arg == (${~alt}) ]]`); every table entry is a literal flag,
# so exact per-entry comparison is the same test. Substring matching would not
# be: it can classify a crafted argument as a known flag instead of failing
# closed.
safe_gate_alt_match() {
  local needle="$1" alt="$2"
  [[ -n "$alt" ]] || return 1
  local -a parts=()
  local part
  IFS='|' read -r -a parts <<< "$alt"
  for part in "${parts[@]}"; do
    [[ "$needle" == "$part" ]] && return 0
  done
  return 1
}

safe_gate_has_arg() {
  local needle="$1"
  shift
  local arg

  for arg in "$@"; do
    [[ "$arg" == "$needle" ]] && return 0
  done

  return 1
}

safe_gate_has_prefix_arg() {
  local prefix="$1"
  shift
  local arg

  for arg in "$@"; do
    [[ "$arg" == "${prefix}"* ]] && return 0
  done

  return 1
}

# The auditor is missing beside the dispatcher (ticket 1949, ticket 1682 B3). The components record (`safe-components`, written by install.sh in the unit that writes the roots record) is
# read HERE and nowhere else, and only now: a healthy installation never reads it. An installed layout (the library beside the dispatcher) whose record says it holds no auditor (a
# wrappers-only installation, the operator's choice at install) keeps today's notice. One that records the auditor, or has no record that can be read, is BROKEN: it follows the ruling on
# audit-infrastructure outages, a deliberate confirmation at the operator's terminal and 102 anywhere else. A development checkout has no record and keeps the notice.
safe_gate_audit_recorded_missing() {
  [[ -n "${SAFE_DIR:-}" && -e "${SAFE_DIR}/safe-gate-lib.sh" ]] || return 0
  local rec="${SAFE_DIR}/safe-components" line="" schema="" listed="" state=unreadable reply=""
  if [[ -f "${rec}" && ! -L "${rec}" && -r "${rec}" ]]; then
    while IFS= read -r line || [[ -n "${line}" ]]; do
      case "${line}" in schema=*) schema="${line#schema=}" ;; components=*) listed="${line#components=}" ;; esac
    done < "${rec}"
    [[ "${schema}" == 1 && "${line}" != *$'\r'* && "${listed}" =~ ^[a-z,]*$ ]] && state=ok
  fi
  if [[ "${state}" == ok && ",${listed}," != *,audit,* ]]; then return 0; fi
  local why="the installation records the auditor and it is missing beside the dispatcher"
  [[ "${state}" == ok ]] || why="the auditor is missing beside the dispatcher and the components record ${rec} cannot be read"
  if safe_gate_operator_terminal; then
    safe_gate_tty_printf '%s\n' "safe: BROKEN INSTALLATION — ${why}: this command would not be audited."
    safe_gate_tty_printf 'safe: continue WITHOUT the audit, this once? (re-run install.sh to repair) [y/N] '
    IFS= read -r reply </dev/tty || reply=""
    case "${reply}" in y|Y|yes|YES) return 0 ;; esac
  fi
  if declare -F refuse >/dev/null 2>&1; then
    refuse 102 "BLOCKED — ${why}: an operator confirms at their terminal, or re-runs install.sh; details: safe explain"
  fi
  safe_gate_err "safe: BLOCKED — ${why}: an operator confirms at their terminal, or re-runs install.sh; details: safe explain"
  exit 102
}

safe_gate_warn_missing() {
  # Per-process: unlike the zsh wrappers (one long-lived shell), each gated
  # command is its own process, so this warns once per invocation.
  if (( SAFE_GATE_WARNED_MISSING == 0 )); then
    safe_gate_audit_recorded_missing
    safe_gate_err "safe audit not installed, skipping pre-install check"
    SAFE_GATE_WARNED_MISSING=1
  fi
}

# ---------------------------------------------------------------------------
# Real-tool resolution
# ---------------------------------------------------------------------------

# Both probes below run against WHATEVER sits on PATH under a gated name, and
# most of the time that is an ELF binary (go, cargo, bun, uv.original), not a
# script. Three properties follow, and all three are load-bearing:
#   - pure bash builtins only (ticket 2938): no external tool (`head`, `tr`,
#     `sed`, `grep`) can be missing or fail during a reporting command and turn
#     a wrapper into "not a wrapper";
#   - the read is BOUNDED to SAFE_GATE_MARKER_PROBE_BYTES (`LC_ALL=C` +
#     `read -r -d '' -n 4096`): a binary's first "line" can be megabytes, and
#     an unbounded `read` pulled all of it into a variable to find a marker
#     that lives in the first 80 bytes or nowhere;
#   - NUL bytes stop the read (`-d ''`) rather than entering a command
#     substitution: an ELF binary stops at its header's first NUL (byte 8) with
#     zero stderr (`ignored null byte in input` regression 1.56.0-1.57.0, #134),
#     and a multi-megabyte binary with no NUL and no newline stops at 4096 bytes.
SAFE_GATE_MARKER_PROBE_BYTES=4096

# Read the first two lines (within SAFE_GATE_MARKER_PROBE_BYTES, stopping at
# any NUL byte) of $1 into the variables named by $2 and $3.
# Return codes:
#   0 — opened and read cleanly
#   1 — definitively not a wrapper (empty path, directory, absent/dangling, or
#       an execute-only regular binary which cannot run as a bash script on Linux)
#   2 — could not classify (existing non-execute-only file could not be opened
#       or read)
safe_gate_read_wrapper_header() {
  local __path="$1" __out1="$2" __out2="$3"
  local LC_ALL=C __buf="" __l1="" __l2="" __rest="" __fd="" __read_rc=0
  printf -v "$__out1" '%s' ""
  printf -v "$__out2" '%s' ""
  [[ -n "$__path" ]] || return 1
  if [[ -f "$__path" && -x "$__path" && ! -r "$__path" ]]; then
    return 1
  fi
  if [[ -d "$__path" || ! -e "$__path" ]]; then
    return 1
  fi
  if ! { exec {__fd}< "$__path"; } 2>/dev/null; then
    return 2
  fi
  IFS= read -r -d '' -n "$SAFE_GATE_MARKER_PROBE_BYTES" -u "$__fd" __buf 2>/dev/null || __read_rc=$?
  exec {__fd}<&-
  (( __read_rc <= 1 )) || return 2
  # bash gives a failed read the status it gives the end of the file (1) and no bytes (pinned on a directory in
  # tests/contract/wrapper_detect_parity.sh): a file that holds bytes and gave none was not read. That is "could not
  # classify", never "not a wrapper" (ticket 2938).
  if (( __read_rc == 1 )) && [[ -z "$__buf" && -s "$__path" ]]; then return 2; fi
  if [[ "$__buf" == *$'\n'* ]]; then
    __l1="${__buf%%$'\n'*}"
    __rest="${__buf#*$'\n'}"
    __l2="${__rest%%$'\n'*}"
  else
    __l1="$__buf"
  fi
  printf -v "$__out1" '%s' "$__l1"
  printf -v "$__out2" '%s' "$__l2"
  return 0
}

# A generated wrapper carries `# safe-gate-wrapper` in its first two lines.
# Returns: 0 = wrapper, 1 = definitively not a wrapper, 2 = could not classify.
safe_gate_is_wrapper() {
  local l1="" l2="" rc=0
  safe_gate_read_wrapper_header "$1" l1 l2 || rc=$?
  (( rc == 0 )) || return "$rc"
  case "$l1" in
    *'# safe-gate-wrapper'*) return 0 ;;
  esac
  case "$l2" in
    *'# safe-gate-wrapper'*) return 0 ;;
  esac
  return 1
}

# Tool field of a wrapper's canonical marker line (line 2, per install.sh
# gate_wrapper_marked). Empty output when the line is not a marker. Returns 2, with
# no output, when the file could not be read: "no marker" is never said of a file
# that was not read (ticket 2938; review round 1, F2).
safe_gate_wrapper_marker_tool() {
  local l1="" l2="" rc=0
  safe_gate_read_wrapper_header "$1" l1 l2 || rc=$?
  (( rc != 2 )) || return 2
  (( rc == 0 )) || return 0
  case "$l2" in
    '# safe-gate-wrapper '*' tool='*) printf '%s\n' "${l2##* tool=}" ;;
  esac
}

# The caller's PATH (ticket 1682, B1): the ONLY reader of SAFE_CALLER_PATH in this library. The gate runs under its own PATH (the system directories);
# what is the caller's own — a delegate, the project's node — is looked up on, or run with, the PATH the caller had.
# Hands the value back in the variable named by $1 so no reader goes through a command substitution and loses a trailing newline (ticket 2917).
safe_caller_path() { printf -v "$1" '%s' "${SAFE_CALLER_PATH-${PATH-}}"; }
# Run a delegate (a program that is the caller's own) with the caller's PATH, so that it finds its own interpreter and helpers; the command is an
# absolute path the gate resolved.
safe_gate_as_delegate() {
  safe_as_caller "$@"
}


# A directory that goes on a PATH, that is entered before a program starts, or that holds a program: read into the variable NAMED by $1,
# byte for byte (ticket 2951, the rule of safe_caller_path above). A command substitution drops EVERY newline its value ends with, so
# `$(dirname -- "<x>/bin<newline>/npm")` is `<x>/bin`: another directory, whose `node` ran in place of the one beside that npm.
#
# The directory a path is in, as dirname(1) says it, by expansion alone.
safe_gate_dirname_into() {
  local __dn_path="$2"
  while [[ "${__dn_path}" == ?*/ ]]; do __dn_path="${__dn_path%/}"; done
  case "${__dn_path}" in
    /) ;;
    */*)
      __dn_path="${__dn_path%/*}"
      while [[ "${__dn_path}" == ?*/ ]]; do __dn_path="${__dn_path%/}"; done
      __dn_path="${__dn_path:-/}"
      ;;
    *) __dn_path="." ;;
  esac
  printf -v "$1" '%s' "${__dn_path}"
}
# The physical directory a `cd` to $2 ends in ($3 `-P`: a `..` in it is read through the links, as the system does); "" and a failure when it
# cannot be entered. The dot after pwd's own newline keeps the others.
safe_gate_physical_dir_into() {
  local __pd_dir=""
  printf -v "$1" '%s' ""
  __pd_dir="$(CDPATH='' cd "${3:--L}" -- "$2" >/dev/null 2>&1 && pwd -P && printf .)" || return 1
  printf -v "$1" '%s' "${__pd_dir%$'\n.'}"
}
# The file or directory $2 names, through every link; "" and a failure when realpath has none.
safe_gate_realpath_into() {
  local __rp_path=""
  printf -v "$1" '%s' ""
  __rp_path="$(realpath -- "$2" 2>/dev/null && printf .)" || return 1
  printf -v "$1" '%s' "${__rp_path%$'\n.'}"
}

# First executable <tool> on PATH that is not one of our wrappers. For node
# tools that is normally the version-manager shim (mise), which is what we
# want: per-project tool versions keep resolving.
# By default the lookup drops a trailing empty field and reads no entry in an empty PATH (matching what `read -a` did, without truncating at newlines; ticket 2917), where a shell reads the current directory: a tool is
# never found through such an entry here. The manager's lookup (safe_gate_resolve_manager, ticket 2888) must see it to refuse it and
# passes `every-entry`: every entry is then read as a shell reads it.
#
# The lookup itself, with no subshell (ticket 2938): sets the variable NAMED by $1 to the tool found ("" otherwise). $2 is the tool,
# $3 the optional `every-entry`. Returns 1 when none is found, and 3 when a candidate could not be classified: that candidate is
# never returned and never skipped for the next one, and its path is left in SAFE_GATE_UNCLASSIFIED_CANDIDATE for the line that
# refuses. Each candidate is read ONCE: whether it is a wrapper and whether it is a manager's shim are decided on the same bytes
# (review round 1, F2: a second read that failed made a shim an ordinary wrapper, and the lookup went on to the next npm on PATH).
# SAFE_GATE_RESOLVED_MANAGER_SHIM is 1 when the tool found is a manager's shim (a wrapper whose marker says tool=mise), so that the
# caller does not read the file again to know it.
# The displaced copy (<tool>.original beside a wrapper) is a candidate like any other (review round 2, G1): it is read before it is
# the fallback. One that is itself a wrapper is never the tool (starting it would start the gate again) and is passed over as a
# wrapper on PATH is. One that could not be read is neither the fallback nor passed over for a later copy: when no tool is further
# along PATH the lookup returns 3 and names it, with SAFE_GATE_UNCLASSIFIED_DISPLACED at 1 (the line that refuses must not say to
# take its directory out of PATH: that directory is the one safe's wrappers are in). A tool further along PATH is the answer
# whatever the copy is, as it always was, so an unread copy changes nothing then.
SAFE_GATE_UNCLASSIFIED_CANDIDATE=""
SAFE_GATE_UNCLASSIFIED_DISPLACED=0
SAFE_GATE_RESOLVED_MANAGER_SHIM=0
safe_gate_resolve_real_into() {
  local _rr_out="$1" _rr_tool="$2" _rr_dir _rr_candidate _rr_rest _rr_rc _rr_l1 _rr_l2 _rr_marker _rr_displaced=""
  local _rr_displaced_unread="" _rr_orc
  local -a _rr_dirs=()
  printf -v "$_rr_out" '%s' ""
  SAFE_GATE_UNCLASSIFIED_CANDIDATE=""
  SAFE_GATE_UNCLASSIFIED_DISPLACED=0
  SAFE_GATE_RESOLVED_MANAGER_SHIM=0

  safe_caller_path _rr_rest
  if [[ "${3:-}" == every-entry ]]; then
    _rr_rest="${_rr_rest}:"
    while [[ -n "${_rr_rest}" ]]; do
      _rr_dirs+=("${_rr_rest%%:*}")
      _rr_rest="${_rr_rest#*:}"
    done
  else
    while [[ -n "${_rr_rest}" ]]; do
      if [[ "${_rr_rest}" == *:* ]]; then
        _rr_dirs+=("${_rr_rest%%:*}")
        _rr_rest="${_rr_rest#*:}"
      else
        _rr_dirs+=("${_rr_rest}")
        _rr_rest=""
      fi
    done
  fi
  for _rr_dir in "${_rr_dirs[@]}"; do
    [[ -n "$_rr_dir" ]] || _rr_dir="."
    _rr_candidate="${_rr_dir%/}/${_rr_tool}"   # an entry that ends in a slash names the same file, spelled as safe-run and the uninstaller spell it
    [[ -f "$_rr_candidate" && -x "$_rr_candidate" ]] || continue
    _rr_rc=0 _rr_l1="" _rr_l2=""
    safe_gate_read_wrapper_header "$_rr_candidate" _rr_l1 _rr_l2 || _rr_rc=$?
    if (( _rr_rc != 0 && _rr_rc != 1 )); then
      # Could not be classified: never returned, never skipped for the next one (ticket 2938).
      SAFE_GATE_UNCLASSIFIED_CANDIDATE="$_rr_candidate"
      return 3
    fi
    if (( _rr_rc == 0 )) && [[ "$_rr_l1" == *'# safe-gate-wrapper'* || "$_rr_l2" == *'# safe-gate-wrapper'* ]]; then
      # A mise reshim run while our mise wrapper shadows the real binary
      # binds every shim to the wrapper: a file named <tool> whose marker
      # says tool=mise. Its argv0 dispatch still reaches the real mise, so
      # it IS the version-manager shim we want as the delegate — skipping
      # it left node tools with zero candidates and exit 127 (2026-08-03).
      _rr_marker=""
      case "$_rr_l2" in
        '# safe-gate-wrapper '*' tool='*) _rr_marker="${_rr_l2##* tool=}" ;;
      esac
      if [[ "$_rr_tool" != "mise" && "$_rr_marker" == "mise" ]]; then
        SAFE_GATE_RESOLVED_MANAGER_SHIM=1
        printf -v "$_rr_out" '%s' "$_rr_candidate"
        return 0
      fi
      # A tool whose only installation sits at the path the wrapper occupies is
      # moved to <tool>.original at install time (uv, which installs itself to
      # ~/.local/bin/uv). Remember it and keep walking: a real tool further
      # along PATH — a mise shim, say — must still win, so per-project versions
      # are never overridden by the displaced copy.
      # The copy is read before it is remembered (review round 2, G1): see above.
      if [[ -z "$_rr_displaced" && -z "$_rr_displaced_unread" && -f "${_rr_candidate}.original" && -x "${_rr_candidate}.original" ]]; then
        _rr_orc=0 _rr_l1="" _rr_l2=""
        safe_gate_read_wrapper_header "${_rr_candidate}.original" _rr_l1 _rr_l2 || _rr_orc=$?
        if (( _rr_orc != 0 && _rr_orc != 1 )); then
          _rr_displaced_unread="${_rr_candidate}.original"
        elif (( _rr_orc == 1 )) || [[ "$_rr_l1" != *'# safe-gate-wrapper'* && "$_rr_l2" != *'# safe-gate-wrapper'* ]]; then
          _rr_displaced="${_rr_candidate}.original"
        fi
      fi
      continue
    fi
    printf -v "$_rr_out" '%s' "$_rr_candidate"
    return 0
  done

  if [[ -n "$_rr_displaced_unread" ]]; then
    SAFE_GATE_UNCLASSIFIED_CANDIDATE="$_rr_displaced_unread"
    SAFE_GATE_UNCLASSIFIED_DISPLACED=1
    return 3
  fi
  [[ -n "$_rr_displaced" ]] || return 1
  printf -v "$_rr_out" '%s' "$_rr_displaced"
}

# The same lookup for a caller that wants the path printed ($1 the tool, $2 the optional `every-entry`): nothing is printed unless a
# tool was found, and the status is the lookup's. What the lookup leaves in SAFE_GATE_UNCLASSIFIED_CANDIDATE and
# SAFE_GATE_RESOLVED_MANAGER_SHIM is lost in a command substitution: a caller that needs either calls safe_gate_resolve_real_into.
safe_gate_resolve_real() {
  local _rr_found=""
  safe_gate_resolve_real_into _rr_found "$@" || return $?
  printf '%s\n' "$_rr_found"
}

# The real version manager the gate starts behind a shim (ticket 2888), for the delegate (below) and for the project lane's question
# (safe_gate_lane_manager_npm): the first `mise` on the caller's PATH that is not one of our wrappers, as safe_gate_resolve_real finds it,
# and only when it was found through an absolute entry. The shim the caller's command reached is bound to its manager and looks nothing
# up by name; it is the gate that looks the manager up, so an empty or relative entry before the manager's directory (an empty entry is
# the current directory wherever it stands, the last one included, and so is an empty PATH: the lookup reads every entry, as a shell
# does) would make the gate start a file of the project as the manager. That is refused, never skipped: skipping would
# start another program than the one the caller's PATH names. Sets the variable NAMED by $1; returns 1 when no manager is found, 2 when
# the one found came through an empty or relative entry, 3 when a candidate could not be classified (ticket 2938). The calls where the
# caller named the manager itself do not come here.
SAFE_GATE_MANAGER_RELATIVE_REASON="a version manager found through a relative PATH entry (mise)"
safe_gate_resolve_manager() {
  local __manager="" __rrc=0
  printf -v "$1" '%s' ""
  safe_gate_resolve_real_into __manager mise every-entry || __rrc=$?
  if (( __rrc == 3 )); then return 3; fi
  (( __rrc == 0 )) || return 1
  [[ -n "${__manager}" ]] || return 1
  [[ "${__manager}" == /* ]] || return 2
  printf -v "$1" '%s' "${__manager}"
}
# The one final line of that refusal outside the project lane (the lane says it in its own form). $1: what is refused ("npm", "npm dedupe").
SAFE_GATE_MANAGER_RELATIVE_TAIL="${SAFE_GATE_MANAGER_RELATIVE_REASON}: the command's delegate is the manager's shim, and an empty or relative PATH entry before the manager's directory resolves in the current directory; put the manager's directory on PATH as an absolute entry before any empty or relative one; details: safe explain"
safe_gate_manager_relative_refuse() {
  safe_gate_err "safe: BLOCKED $1 — ${SAFE_GATE_MANAGER_RELATIVE_TAIL}"
}
# Records the refusal of a candidate that could not be classified (ticket 2938; review round 1, F3), from what the lookup left in
# SAFE_GATE_UNCLASSIFIED_CANDIDATE. The line names the file, as a shell word so that no byte of its path acts on the terminal, and
# says the way through: nothing can be started "anyway" here (a file that cannot be read cannot be told from safe's own wrapper, and
# a script that cannot be read cannot run), so the way through is the operator's own act on the file or on PATH. $1: the tool
# that was looked up. For a displaced copy (SAFE_GATE_UNCLASSIFIED_DISPLACED, review round 2, G1) the line says what the file is
# and does not say to take its directory out of PATH: safe's wrappers are in that directory, and the tool would then run ungated.
safe_gate_unclassified_refusal() {
  local LC_ALL=C _shown=""
  printf -v _shown '%q' "${SAFE_GATE_UNCLASSIFIED_CANDIDATE}"
  if (( SAFE_GATE_UNCLASSIFIED_DISPLACED == 1 )); then
    SAFE_GATE_DELEGATE_REFUSAL="${_shown} could not be read, so safe cannot tell its own wrapper from the real $1, which was moved aside there when safe was installed"
    SAFE_GATE_DELEGATE_REFUSAL_TAIL="${SAFE_GATE_DELEGATE_REFUSAL}; nothing was started; run the command again, and if that file still cannot be read, make it readable; details: safe explain"
    return 0
  fi
  SAFE_GATE_DELEGATE_REFUSAL="${_shown} could not be read, so safe cannot tell its own wrapper from the real $1"
  SAFE_GATE_DELEGATE_REFUSAL_TAIL="${SAFE_GATE_DELEGATE_REFUSAL}; nothing was started; run the command again, and if that file still cannot be read, make it readable or take its directory out of PATH; details: safe explain"
}
# The one final line of the refusal safe_gate_resolve_delegate recorded, whichever it was, for it and for a caller that silenced it
# and says it under its own label ($1).
safe_gate_delegate_refusal_say() {
  safe_gate_err "safe: BLOCKED $1 — ${SAFE_GATE_DELEGATE_REFUSAL_TAIL}"
}

# The delegate of a tool: what the gate execs for a command it lets through. Returns the binary and the argv[0] to run it under ("" for
# none) through the two variables NAMED by $2 and $3, which are the caller's locals: no global is written, so a variable the caller
# exported keeps its value and its export attribute in the delegate's environment. The delegate resolve_real hands back for a node tool is often the
# mise shim itself — a file named <tool> whose marker says tool=mise. Since 1.56.0 that shim's argv0 dispatch routes gated names back
# into the gate, so exec'ing it here would loop: wrapper -> gate -> shim -> wrapper. Do directly what the dispatch did instead —
# exec the real mise under the tool's argv[0], which is what mise multiplexes on — and the recursion is broken structurally rather
# than by a skip switch a caller could forge. ONE function, for the delegate that runs the command and for the question the lane
# puts to npm about a pinned project (it must be put to the command that will run). Returns 127 with the same diagnostics as before.
# Returns 100 (policy, with one BLOCKED line, and SAFE_GATE_DELEGATE_REFUSAL set to the reason) when the manager behind the shim was
# found through an empty or relative PATH entry (ticket 2888, safe_gate_resolve_manager) or when a candidate could not be classified
# (ticket 2938): nothing is started. SAFE_GATE_DELEGATE_REFUSAL_TAIL then holds the rest of that line, for a caller that silenced it
# (safe_gate_delegate_refusal_say). $4, optional, is what that line says is refused (default: the tool).
safe_gate_resolve_delegate() {
  local tool="$1" __out_real="$2" __out_argv0="$3" __label="${4:-$1}" __real="" __real_mise="" __argv0="" __rrc=0 __mrc=0
  printf -v "${__out_real}" '%s' ""
  printf -v "${__out_argv0}" '%s' ""
  SAFE_GATE_DELEGATE_REFUSAL=""
  SAFE_GATE_DELEGATE_REFUSAL_TAIL=""
  safe_gate_resolve_real_into __real "$tool" || __rrc=$?
  if (( __rrc == 3 )); then
    safe_gate_unclassified_refusal "${tool}"
    safe_gate_delegate_refusal_say "${__label}"
    return 100
  fi
  if [[ -z "$__real" ]]; then
    # 127 is the agent contract's "genuinely missing command" (safe explain);
    # a policy refusal is never 127.
    safe_gate_err "safe: gate: ${tool}: command not found (no non-wrapper ${tool} on PATH)"
    return 127
  fi
  # The lookup said whether what it found is a manager's shim: the file is not read a second time (review round 1, F2).
  if [[ "$tool" != "mise" ]] && (( SAFE_GATE_RESOLVED_MANAGER_SHIM == 1 )); then
    safe_gate_resolve_manager __real_mise || __mrc=$?
    if (( __mrc == 2 )); then
      SAFE_GATE_DELEGATE_REFUSAL="${SAFE_GATE_MANAGER_RELATIVE_REASON}"
      SAFE_GATE_DELEGATE_REFUSAL_TAIL="${SAFE_GATE_MANAGER_RELATIVE_TAIL}"
      safe_gate_delegate_refusal_say "${__label}"
      return 100
    fi
    if (( __mrc == 3 )); then
      safe_gate_unclassified_refusal mise
      safe_gate_delegate_refusal_say "${__label}"
      return 100
    fi
    if [[ -z "$__real_mise" ]]; then
      safe_gate_err "safe: gate: ${tool}: command not found (its delegate is a mise shim and no non-wrapper mise is on PATH)"
      return 127
    fi
    __argv0="$tool"
    __real="$__real_mise"
  fi
  printf -v "${__out_real}" '%s' "${__real}"
  printf -v "${__out_argv0}" '%s' "${__argv0}"
}

# Linux mise since 2026.12.10 treats an exec path named mise as a direct
# invocation even with a shim argv[0]. Mirror the self-contained wrapper in
# install.sh. Only prepare the path in the process about to run the shim.
# Bash passes the read-only fd on, so reuse a matching one for nested shims.
safe_gate_mise_shim_path() {
  local -n __manager="$1"
  local LC_ALL=C __fd __ref __magic=""
  [[ "${BASH_VERSINFO[5]}" == *linux* ]] || return 0
  # Keep a script's original path for the interpreter. If the read fails,
  # never fall back to passing the shim arguments to the mise CLI.
  if IFS= read -r -N 2 __magic 2>/dev/null < "$__manager" && [[ "$__magic" == '#!' ]]; then return 0; fi
  for __ref in /proc/self/fd/[1-9][0-9]*; do
    [[ "$__ref" -ef "$__manager" ]] || continue
    __manager="$__ref"
    return 0
  done
  if ! { exec {__fd}<"$__manager"; } 2>/dev/null || [[ ! /proc/self/fd/$__fd -ef "$__manager" ]]; then
    printf 'safe gate: cannot launch shim through mise, check /proc/self/fd and read access to %q\n' "$__manager" >&2
    return 126
  fi
  __manager="/proc/self/fd/$__fd"
}

# The environment of a delegate, prepared in ONE place for everything that runs it: the command itself (safe_gate_exec_real) and the
# question the project lane puts to npm about a pinned project, so that the question is answered in the environment the command
# will have as far as that is known before the gate has judged the command.
safe_gate_prepare_delegate_env() {
  # Install-time security scanner (Bun Security Scanner API): when the safe
  # adapter is deployed and the caller has not chosen its own scanner, point
  # hosts that honor the contract (mise's embedded aube installer) at it.
  # The adapter is found beside the dispatcher (installed layout: the file
  # install.sh rendered with the absolute path of the auditor) and nowhere
  # else: neither SAFE_CONFIG_DIR nor HOME names it. A development checkout
  # has no rendered adapter (share/scanner.mjs is a template that refuses),
  # so there the variable is left alone and the host runs without a scanner.
  # Inert everywhere else — only aube reads the variable — and deliberately
  # injected for every delegate: any child of the delegate that ends up
  # running an aube install inherits the gate.
  # Ticket 1682, B3: the gate's own adapter ALWAYS, when it is installed; a scanner the caller named is overwritten (and named by the ignored-variable line), never kept.
  SAFE_DELEGATE_OVERRIDES=()
  if [[ -n "${SAFE_DIR:-}" && -f "${SAFE_DIR}/safe-scanner.mjs" ]]; then
    SAFE_DELEGATE_OVERRIDES+=("AUBE_SECURITY_SCANNER=${SAFE_DIR}/safe-scanner.mjs")
  fi

  # Bash assignment PRESERVES a pre-existing export attribute: if the caller
  # exported any scanner name, the scan would overwrite it with the
  # credential-bearing operational set and the delegate would inherit it
  # (PR#30 delta-2 finding P2). De-export all five before every delegate
  # exec — the audit child receives its values via argv flags, never env.
  export -n SAFE_GATE_DIST_TAG SAFE_GATE_REGISTRY SAFE_GATE_PROJECT_DIR \
    SAFE_GATE_NPM_USERCONFIG SAFE_GATE_NPM_GLOBALCONFIG SAFE_GATE_FIND_LINKS SAFE_GATE_PYTHON_ISOLATED SAFE_GATE_UV_CONFIG_FILE SAFE_GATE_PRIVATE_PY_ALLOWED 2>/dev/null || true
}

# Delegate to the real tool. Never returns. In audit-only mode
# (SAFE_GATE_NO_EXEC=1, used when mise wraps an inner gated command: the
# routing/audit runs, the exec is the outer tool's job) it ENDS the
# process the same way exec would: every caller treats this call as the
# terminus of its route ("not an install, pass through" or "audited, run"),
# so returning let a pass-through verb fall into the install lane below it
# (`mise exec -- pnpm run check:docs` audited `check@docs`). The audit-only
# caller runs the inner gate in a subshell, so this exit ends only that
# scan. A stray external SAFE_GATE_NO_EXEC makes commands audit-then-not-run:
# fail-safe, not a bypass.
safe_gate_exec_real() {
  local tool="$1"
  shift
  local real
  local exec_argv0=""

  if [[ "${SAFE_GATE_NO_EXEC:-}" == "1" ]]; then
    exit 0
  fi

  # The real command of npm dedupe / npm prune on the older differential path runs with the Node and npm the route pinned and
  # judged with (ticket 2881); only that route sets the pin.
  local route_node_dir=""
  if [[ "$tool" == "npm" ]] && safe_gate_npm_route_pinned; then
    real="${SAFE_GATE_NPM_ROUTE_RUN[0]}"
    set -- "${SAFE_GATE_NPM_ROUTE_RUN[@]:1}" "$@"
    # A launcher started as it is: the Node the route holds for it, first on the PATH the real command gets (below).
    route_node_dir="$(safe_gate_npm_route_node_dir)" || route_node_dir=""
  else
    safe_gate_resolve_delegate "$tool" real exec_argv0 || exit $?
  fi

  if [[ -n "$exec_argv0" ]]; then safe_gate_mise_shim_path real || exit $?; fi
  safe_gate_prepare_delegate_env

  # From here the delegate is the only program to run: `env` is resolved NOW, under the gate's own PATH, and the delegate gets the environment the caller had, as it came
  # (safe_caller_env_restore: the PATH the caller had, every name the entry removed, the scanner adapter on top).
  local env_exe caller_path=""
  env_exe="$(command -v env)" || exit 127
  if [[ -n "${route_node_dir}" ]]; then
    safe_caller_path caller_path
    safe_delegate_set PATH "${route_node_dir}${caller_path:+:${caller_path}}"
  fi
  safe_caller_env_restore delegate

  # Environment names that are not valid shell identifiers (npm accepts
  # hyphenated npm_config_* keys) cannot be unset from bash: the scrub
  # records them and the delegate is exec'd through env -u so they never
  # reach the child.
  if (( ${#SAFE_GATE_ENV_SCRUB[@]} > 0 )); then
    local -a env_u=()
    local scrub_name
    for scrub_name in "${SAFE_GATE_ENV_SCRUB[@]}"; do
      env_u+=(-u "${scrub_name}")
    done
    if [[ -n "$exec_argv0" ]]; then
      # env(1) cannot set argv[0], and for a mise delegate argv[0] is what
      # selects the tool — hop through one bash to combine the scrub with it.
      exec "${env_exe}" "${env_u[@]}" "${BASH}" --norc --noprofile -p -c \
        'exec -a "$1" "$2" "${@:3}"' safe-gate "$exec_argv0" "$real" "$@"
    fi
    exec "${env_exe}" "${env_u[@]}" "$real" "$@"
  fi

  if [[ -n "$exec_argv0" ]]; then
    exec -a "$exec_argv0" "$real" "$@"
  fi
  exec "$real" "$@"
}

# ---------------------------------------------------------------------------
# Audit invocation
# ---------------------------------------------------------------------------

# The auditor is the sibling of the dispatcher that loaded this library (SAFE_DIR is assigned by bin/safe from its own resolved location,
# never read from the caller), and nothing else: no environment variable and no PATH lookup names it (ticket 1682). Prints it, or fails
# when it is not an executable file.
safe_gate_resolve_audit_bin() {
  local exe="${SAFE_DIR:-}/safe-audit"
  [[ -n "${SAFE_DIR:-}" && -f "${exe}" && -x "${exe}" ]] || return 1
  printf '%s\n' "${exe}"
}

# Assigned on every call, whatever the process inherited: an inherited value is never a result (an empty one is not "no auditor").
safe_gate_audit_available() {
  SAFE_GATE_AUDIT_EXE="$(safe_gate_resolve_audit_bin)" || SAFE_GATE_AUDIT_EXE=""
  [[ -n "${SAFE_GATE_AUDIT_EXE}" ]]
}

# Timeout values are accepted only in 1..99999 seconds. Unbounded digit-only
# values are NOT harmless: a large enough integer wraps the signed shell
# arithmetic in the leash computation to zero, and GNU `timeout 0` DISABLES
# the timeout entirely — an unbounded hang instead of a backstop (PR#65
# review F2). Out-of-range values fall back to the component default.
safe_gate_timeout_value_ok() {
  [[ "$1" =~ ^[1-9][0-9]{0,4}$ ]]
}

safe_gate_socket_budget() {
  local budget="${SAFE_AUDIT_SOCKET_TIMEOUT:-}"
  safe_gate_timeout_value_ok "${budget}" || budget="${SAFE_GATE_SOCKET_BUDGET_DEFAULT}"
  printf '%s\n' "${budget}"
}

safe_gate_socket_fresh_scan_budget() {
  local budget="${SAFE_AUDIT_SOCKET_FRESH_SCAN_TIMEOUT:-}"
  if [[ -z "${budget}" ]]; then
    budget="$(jq -r '.install.socket.fresh_scan_budget_seconds // empty' \
      "$(safe_gate_run_config_dir)/config.json" 2>/dev/null || true)"
  fi
  safe_gate_timeout_value_ok "${budget}" || budget="${SAFE_GATE_SOCKET_FRESH_SCAN_BUDGET_DEFAULT}"
  printf '%s\n' "${budget}"
}

# The leash on the audit child must EXCEED the worst-case sum of the audit's
# own component budgets: every network probe inside `safe-audit package-audit` is
# individually bounded (Socket score and curl --max-time),
# so a leash smaller than their sequential worst case guarantees the kill
# lands here first and converts a legible per-component infra WARN into an
# illegible TIMEOUT_FAILCLOSED — which host-allow cannot rescue, and which
# the audit-infrastructure ruling forbids reading as a package signal. Live
# failure shape (Socket outage 2026-08-04): Socket's internal 30s hang alone
# consumed the whole 30s leash, so every uncached install died as a generic
# timeout instead of completing with "socket unavailable — infra WARN".
# The leash is therefore a BACKSTOP against unbounded regressions, not the
# operative timeout; the component budgets are. With defaults it computes to
# 15*2 + 90*2 + 80*(4+1) + 120 = 730s — deliberately generous:
# it only
# fires when a component escapes its own bound, which previously meant an
# indefinite hang. The one fresh-release score retry is sequential with the
# ordinary Socket call and has its own bounded budget.
# SAFE_INSTALL_TIMEOUT_SECONDS still overrides the
# computation absolutely (an out-of-range value is ignored, not passed to
# timeout(1) where garbage would fail the audit as exit 125 and 0 would
# disable the timeout).
# A caller's deadline of the whole audit (SAFE_INSTALL_TIMEOUT_SECONDS) can lengthen the one safe computes, never shorten it (ticket 1682, B3): a shorter leash kills the audit, and
# a killed audit proceeds on recorded evidence. $1 is the computed value; prints the override when it is valid and not below it, else the computed one (the program's entry already dropped,
# with its one line, a value below the default of safe_deadline_default, which tests/contract/drift.sh holds equal to the computation).
safe_gate_leash_override() {
  if safe_gate_timeout_value_ok "${SAFE_INSTALL_TIMEOUT_SECONDS:-}" && { (( ! ${SAFE_DEADLINE_DEFAULT_FLOORS:-1} )) || (( SAFE_INSTALL_TIMEOUT_SECONDS >= $1 )); }; then
    printf '%s\n' "${SAFE_INSTALL_TIMEOUT_SECONDS}"
    return 0
  fi
  printf '%s\n' "$1"
}
safe_gate_audit_leash_seconds() {
  local socket_budget="${1:-}" fresh_socket_budget="${2:-}"
  safe_gate_timeout_value_ok "${socket_budget}" || socket_budget="$(safe_gate_socket_budget)"
  safe_gate_timeout_value_ok "${fresh_socket_budget}" || fresh_socket_budget="$(safe_gate_socket_fresh_scan_budget)"
  safe_gate_leash_override "$(( socket_budget * SAFE_GATE_SOCKET_ATTEMPTS \
    + fresh_socket_budget * SAFE_GATE_SOCKET_ATTEMPTS \
    + SAFE_GATE_OSV_QUERY_BUDGET * (SAFE_GATE_MAX_RESOLVED_VERSIONS + 1) \
    + SAFE_GATE_AUDIT_OVERHEAD_SECONDS ))"
}

safe_gate_run_audit() {
  # 125, not 0: the real status is assigned INSIDE the redirected group
  # below, and a group whose own fd setup fails (fd exhaustion) never runs
  # its body — a 0 here would return as a false audit GO (delta-3 N4,
  # reproduced under ulimit -n 4). 125 lands in the generic fail-closed arm.
  local rc=125
  local -a extra=()
  [[ -n "${SAFE_GATE_DIST_TAG:-}" ]] && extra+=(--dist-tag "${SAFE_GATE_DIST_TAG}")
  [[ -n "${SAFE_GATE_REGISTRY:-}" ]] && extra+=(--registry "${SAFE_GATE_REGISTRY}")
  [[ -n "${SAFE_GATE_INSTALLER:-}" ]] && extra+=(--installer "${SAFE_GATE_INSTALLER}")
  [[ -n "${SAFE_GATE_PROJECT_DIR:-}" ]] && extra+=(--project-dir "${SAFE_GATE_PROJECT_DIR}")
  [[ -n "${SAFE_GATE_NPM_USERCONFIG:-}" ]] && extra+=(--npm-userconfig "${SAFE_GATE_NPM_USERCONFIG}")
  [[ -n "${SAFE_GATE_NPM_GLOBALCONFIG:-}" ]] && extra+=(--npm-globalconfig "${SAFE_GATE_NPM_GLOBALCONFIG}")
  # A find-links selector is a flat artifact source, not an index: the
  # private-registry lane cannot probe it for a namesake, so it must know.
  [[ "${SAFE_GATE_FIND_LINKS:-0}" == 1 ]] && extra+=(--find-links-selected)
  # The private-registry lane trusts a private Python name only when the
  # delegate runs with its configuration switched off (argv is then the
  # whole source set): the explicit pip / uv pip install routes say so.
  [[ "${SAFE_GATE_PYTHON_ISOLATED:-0}" == 1 ]] && extra+=(--python-isolated)
  [[ "${SAFE_GATE_UV_CONFIG_FILE:-0}" == 1 ]] && extra+=(--uv-config-file-selected)
  # The npm lock-diff lane names the projected lockfile so the private-registry
  # lane can bind each private artifact's resolved origin and integrity.
  local artifact_lockfile="${SAFE_GATE_ARTIFACT_LOCKFILE:-}"
  # The channels to the auditor are leading ARGUMENTS (ticket 1682, B3): the lockfile the artifact was resolved from, and the operator's yes to the fresh-release Socket check.
  local -a lead=()
  [[ -z "${artifact_lockfile}" ]] || lead+=(--artifact-lockfile "${artifact_lockfile}")
  [[ -z "${SAFE_GATE_SOCKET_CONSENT_GIVEN:-}" ]] || lead+=(--socket-consent)
  [[ -z "${SAFE_GATE_AUDIT_RESULT_OUT:-}" ]] || lead+=(--result-out "${SAFE_GATE_AUDIT_RESULT_OUT}")
  local socket_budget fresh_socket_budget audit_leash
  socket_budget="$(safe_gate_socket_budget)"
  fresh_socket_budget="$(safe_gate_socket_fresh_scan_budget)"
  # the budgets the gate computed are ARGUMENTS of the auditor (ticket 1682, B3), not the variables a caller could set
  lead+=(--socket-budget "${socket_budget}" --fresh-budget "${fresh_socket_budget}")
  # --kill-after: TERM-only timeout is not a backstop — a TERM-resistant
  # child outlives it indefinitely (delta N2; reproduced with
  # `trap '' TERM`). Tests observe the exact argv through a PATH-injected
  # timeout recorder, so the leash value handed here is pinned at the real
  # call site, not self-reported.
  if command -v timeout >/dev/null 2>&1; then
    audit_leash="$(safe_gate_audit_leash_seconds "$socket_budget" "$fresh_socket_budget")"
    # fd shuffle: the audit child's stderr stays on the real stderr (via fd
    # 3) while the SHELL's own job-death diagnostic is discarded — GNU
    # timeout without --foreground signals its own process group, so a KILL
    # escalation kills timeout itself and bash prints "Killed ..." before
    # the refusal, breaking the single-final-stderr-line contract
    # (delta-2 N3).
    {
      SAFE_GATE_START_ERRFD=3 safe_start_node_safe timeout --kill-after=2s "$audit_leash" \
        "${SAFE_GATE_AUDIT_EXE}" ${lead[@]+"${lead[@]}"} package-audit "$@" "${extra[@]}"
      rc=$?
    } 3>&2 2>/dev/null
  else
    safe_start_node_safe "${SAFE_GATE_AUDIT_EXE}" ${lead[@]+"${lead[@]}"} package-audit "$@" "${extra[@]}"
    rc=$?
  fi
  return "$rc"
}

# Target-altering selectors change what the package manager actually installs
# (tag, source registry/index, project dir). They were previously stripped
# from the audit while staying in the real command — the audit then judged
# the wrong target (PR#29 review finding 3). Scanned from the original argv;
# safe-audit resolves with them or fails closed.
# Source selectors are cumulative (pip considers --find-links AND the index):
# accumulate every one — a later trusted selector must never erase an earlier
# untrusted one (PR#29 delta-2 finding 3).
safe_gate_add_source() {
  local value="$1"
  while [[ "${value}" == */ ]]; do value="${value%/}"; done
  # The accumulated set stays OPERATIONAL (credentials included): safe-audit
  # fetches packuments from it, and pre-redacting here broke authenticated
  # registries (PR#29 delta-6 finding N2). Redaction happens centrally in
  # safe-audit at every identity/receipt/display sink — never here.
  [[ -n "${value}" ]] || return 0
  # A repeat moves to the END rather than being dropped: npm is last-wins, so
  # `--registry A --registry B --registry A` installs from A, and the
  # resolver's last-word read must see A last (delta-4 finding 3.1).
  local out="" w
  for w in ${SAFE_GATE_REGISTRY}; do
    [[ "$w" == "$value" ]] || out="${out:+$out }$w"
  done
  SAFE_GATE_REGISTRY="${out:+$out }$value"
}

safe_gate_scan_target_flags() {
  local family="$1"
  shift
  SAFE_GATE_DIST_TAG=""
  SAFE_GATE_REGISTRY=""
  SAFE_GATE_PROJECT_DIR=""
  SAFE_GATE_NPM_USERCONFIG=""
  SAFE_GATE_NPM_GLOBALCONFIG=""
  SAFE_GATE_FIND_LINKS=0
  SAFE_GATE_PYTHON_ISOLATED=0
  SAFE_GATE_UV_CONFIG_FILE=0
  # The installer is set by the tool handler AFTER this reset (bun for the
  # bun wrapper and bun-selected mise npm installs); safe-audit defaults it
  # from the ecosystem otherwise.
  SAFE_GATE_INSTALLER=""
  local prev="" arg
  for arg in "$@"; do
    case "${family}" in
      npm)
        case "${prev}" in
          --tag) SAFE_GATE_DIST_TAG="${arg}" ;;
          # --@scope:registry is a scoped source selector npm accepts on the
          # command line. It is threaded as a KEYED token (@scope:registry=URL)
          # — flattening the bare URL loses the key and lets the resolver pick
          # a different scope's registry (PR#29 delta-6 finding 3.2b).
          # --userconfig/--globalconfig swap in whole config files whose
          # registry keys become effective; the PATH is threaded to safe-audit,
          # which reads them (delta-7/8 config-path threading) — the gate never
          # parses a config file itself.
          --registry) safe_gate_add_source "${arg}" ;;
          --@*:registry) safe_gate_add_source "${prev#--}=${arg}" ;;
          --userconfig) SAFE_GATE_NPM_USERCONFIG="${arg}" ;;
          --globalconfig) SAFE_GATE_NPM_GLOBALCONFIG="${arg}" ;;
          --prefix|-C|--cwd|--dir) SAFE_GATE_PROJECT_DIR="${arg}" ;;
        esac
        case "${arg}" in
          --tag=*) SAFE_GATE_DIST_TAG="${arg#*=}" ;;
          --registry=*) safe_gate_add_source "${arg#*=}" ;;
          --@*:registry=*) safe_gate_add_source "${arg#--}" ;;
          --userconfig=*) SAFE_GATE_NPM_USERCONFIG="${arg#*=}" ;;
          --globalconfig=*) SAFE_GATE_NPM_GLOBALCONFIG="${arg#*=}" ;;
          --prefix=*|--cwd=*|--dir=*) SAFE_GATE_PROJECT_DIR="${arg#*=}" ;;
        esac
        ;;
      python)
        case "${prev}" in
          --index-url|-i|--extra-index-url|--default-index|--index) safe_gate_add_source "${arg}" ;;
          # find-links names a real endpoint: record it so operators can trust
          # a specific location instead of a blanket sentinel (PR#29 delta-5
          # finding 3.2 mitigation). --no-index keeps its sentinel: it is a
          # boolean switch with no endpoint to record.
          --find-links|-f) safe_gate_add_source "${arg}"; SAFE_GATE_FIND_LINKS=1 ;;
        esac
        case "${arg}" in
          --index-url=*|--extra-index-url=*|--default-index=*|--index=*) safe_gate_add_source "${arg#*=}" ;;
          --find-links=*) safe_gate_add_source "${arg#*=}"; SAFE_GATE_FIND_LINKS=1 ;;
          -f?*) SAFE_GATE_FIND_LINKS=1 ;;
          --no-index) safe_gate_add_source "local:no-index" ;;
        esac
        ;;
      cargo)
        case "${prev}" in
          --registry|--index) safe_gate_add_source "${arg}" ;;
        esac
        case "${arg}" in
          --registry=*|--index=*) safe_gate_add_source "${arg#*=}" ;;
        esac
        ;;
      composer)
        # --repository-url is create-project's deprecated-but-live source
        # selector; Composer still uses it for root-package selection, so it
        # must reach the source scan exactly like --repository.
        case "${prev}" in
          --repository|--repository-url) safe_gate_add_source "${arg}" ;;
          --working-dir|-d) SAFE_GATE_PROJECT_DIR="${arg}" ;;
        esac
        case "${arg}" in
          --repository=*|--repository-url=*) safe_gate_add_source "${arg#*=}" ;;
          --working-dir=*) SAFE_GATE_PROJECT_DIR="${arg#*=}" ;;
        esac
        ;;
    esac
    prev="${arg}"
  done
}

# npm 12's lib/utils/cmd-list.js command and alias map. The aliases are a
# dispatch surface, not just documentation: npm's generic abbreviation table
# includes their KEYS, then dereferences the winning alias. Keep this snapshot
# complete so an exact non-gated alias (for example `c` -> config) wins before
# any overlapping gated prefix (for example `ci`). The live oracle compares
# both arrays with the npm that safe's real delegate runs.
SAFE_GATE_NPM_COMMANDS=(
  access approve-scripts audit bugs cache ci completion config dedupe
  deny-scripts deprecate diff dist-tag docs doctor edit exec explain explore
  find-dupes fund get help help-search init install install-ci-test
  install-scripts install-test link ll login logout ls org outdated owner
  pack patch ping pkg prefix profile prune publish query rebuild repo restart
  root run sbom search set stage start stop team test token trust undeprecate
  uninstall unpublish update version view whoami
)
SAFE_GATE_NPM_ALIASES=(
  author=owner home=docs issues=bugs info=view show=view find=search
  add=install unlink=uninstall remove=uninstall rm=uninstall r=uninstall
  un=uninstall rb=rebuild list=ls ln=link create=init i=install
  it=install-test cit=install-ci-test u=update up=update c=config s=search
  se=search tst=test t=test ddp=dedupe v=view run-script=run
  clean-install=ci clean-install-test=install-ci-test x=exec why=explain
  la=ll verison=version ic=ci innit=init in=install ins=install inst=install
  insta=install instal=install isnt=install isnta=install isntal=install
  isntall=install install-clean=ci isntall-clean=ci hlep=help
  dist-tags=dist-tag upgrade=update udpate=update rum=run sit=install-ci-test
  urn=run ogr=org
)

# ---------------------------------------------------------------------------
# npm's argument reading: the front door
# ---------------------------------------------------------------------------
#
# npm parses its whole argument vector with nopt, and nopt reads `--flag=value` as the two arguments
# `--flag value`: whether `value` is the flag's is decided by the flag's TYPE, exactly as for the space form.
# For a Boolean-typed flag a value other than the words true/false stays a POSITIONAL argument (`npm
# --json=install evil` runs `install evil`; `npm install --json=evil` installs `evil`; `npm exec --json=evil`
# fetches and runs it); for a String-typed flag a value that looks like a flag (`--tag=-g`) is re-read as that
# flag. The gate's scanners skip an `=`-form flag as one unambiguous word, so any of these hid the real command or
# package from them.
#
# The rule (safe_gate_npm_front_door) reads the vector whenever an argument before the option terminator starts
# with a dash, as npm does (nopt strips every leading dash: `--Cq` is the cluster -Cq), and refuses:
#   - a value npm leaves as an argument, or re-reads as an option;
#   - `--no-` on an option that takes a value, written with an `=` (npm keeps the value as the option's);
#   - a shorthand cluster that leaves a word over or gives one option another's flag as its value;
#   - a value of an option the gate interprets (location, global, package, call, prefix, registry, workspace)
#     that is empty, padded with white space, outside the option's listed values or missing (npm trims, drops
#     or replaces such a value), and two settings of global mode that disagree;
#   - an option whose name the gate does not know EXACTLY (an unknown name, or one npm would only reach by
#     abbreviation, which versions of npm disagree about) written with an `=`, when the command differs between
#     the readings of its value (the option's, or an argument), or is one the gate audits. Up to four such
#     options are tried in every combination of readings; more refuse.
# Both the option table and the reading below follow nopt (nopt-lib.js `parse`, `resolveShort`) and the
# `abbrev` package, including abbreviated option names, shorthands and shorthand clusters.
#
# SAFE_GATE_NPM_OPTIONS: one `name=LETTERS[:literals]` per option npm defines (`-` for no letters): B the type is or
# includes Boolean, S exactly String, A null is allowed, N an array type that includes Number, T an array type that
# includes String, Y an array type of more than one member; after a colon the literal strings of an array type,
# which nopt takes as the option's value even for a Boolean (`--color=always`). SAFE_GATE_NPM_SHORTHANDS:
# `name=expansion`. Generated by scripts/npm-option-snapshot.cjs, merged over npm 8.1 to 12.2 (a name that
# moved keeps the union of its letters, and SAFE_GATE_NPM_VARIANT_* name what the reference versions read differently); the live oracle (tests/live/npm_option_oracle.sh) compares it with the npm
# the gate delegates to, and the hermetic guard checks it against nopt's own behaviour.
SAFE_GATE_NPM_OPTIONS=(
  _auth=ATY access=AY:private,public,restricted all=B allow-directory=Y:all,none,root
  allow-file=Y:all,none,root allow-git=Y:all,none,root allow-remote=Y:all,none,root allow-same-version=B
  allow-scripts=TY allow-scripts-pending=B allow-scripts-pin=B allow-unused-patches=B
  also=AY:dev,development audit=B audit-level=AY:critical,high,info,low,moderate,none auth-type=Y:legacy,oauth,saml,sso,web
  before=AY bin-links=B browser=ABTY bypass-2fa=B
  ca=ATY cache=- cache-max=- cache-min=-
  cafile=- call=S cert=ATY ci-name=ATY
  cidr=ATY color=BY:always commit-hooks=B cpu=ATY
  dangerously-allow-all-scripts=B depth=ANY description=B dev=B
  diff=TY diff-dst-prefix=S diff-ignore-all-space=B diff-name-only=B
  diff-no-prefix=B diff-src-prefix=S diff-text=B diff-unified=-
  dry-run=B edit-dir=AY editor=S engine-strict=B
  expect-result-count=ANY expect-results=ABY expires=ANY extension-file=AY
  fetch-retries=- fetch-retry-factor=- fetch-retry-maxtimeout=- fetch-retry-mintimeout=-
  fetch-timeout=- force=B foreground-scripts=B format-package-lock=B
  fund=B git=S git-tag-version=B global=B
  global-ignore-file=- global-style=B globalconfig=- heading=S
  https-proxy=AY if-present=B ignore-existing=B ignore-extension=B
  ignore-patch-failures=B ignore-scripts=B include=Y:dev,optional,peer,prod include-attestations=B
  include-staged=B include-workspace-root=B init-author-email=S init-author-name=S
  init-author-url=Y: init-license=S init-module=- init-private=B
  init-type=S init-version=- init.author.email=S init.author.name=S
  init.author.url=Y: init.license=S init.module=- init.version=-
  install-links=B install-strategy=Y:hoisted,linked,nested,shallow json=B keep-edit-dir=B
  key=ATY legacy-bundling=B legacy-peer-deps=B libc=ATY
  link=B local-address=AY location=Y:global,project,user lockfile-version=AY:1,2,3
  loglevel=Y:error,http,info,notice,silent,silly,timing,verbose,warn logs-dir=AY logs-max=- long=B
  maxsockets=- message=S min-release-age=ANY min-release-age-exclude=TY
  name=ATY node-gyp=- node-options=ATY node-version=-
  noproxy=TY npm-version=- offline=B omit=Y:dev,optional,peer
  omit-lockfile-registry-resolved=B only=AY:prod,production optional=ABY orgs=ATY
  orgs-permission=AY:no-access,read-only,read-write os=ATY otp=ATY pack-destination=S
  package=TY package-lock=B package-lock-only=B packages=ATY
  packages-all=B packages-and-scopes-permission=AY:no-access,read-only,read-write,read-write-stage-only parseable=B password=ATY
  patches-dir=S prefer-dedupe=B prefer-offline=B prefer-online=B
  prefix=- preid=S production=ABY progress=B
  provenance=B provenance-file=- proxy=AY read-only=B
  rebuild-bundle=B registry=- replace-registry-host=TY:always,never,npmjs save=B
  save-bundle=B save-dev=B save-exact=B save-optional=B
  save-peer=B save-prefix=S save-prod=B sbom-format=Y:cyclonedx,spdx
  sbom-type=Y:application,framework,library scope=S scopes=ATY script-shell=ATY
  searchexclude=S searchlimit=- searchopts=S searchstaleness=-
  shell=S shrinkwrap=B sign-git-commit=B sign-git-tag=B
  sso-poll-frequency=- sso-type=AY:oauth,saml strict-allow-scripts=B strict-npmrc=B
  strict-peer-deps=B strict-ssl=B tag=S tag-version-prefix=S
  timing=B tmp=- to=ATY token-description=ATY
  umask=- unicode=B update-notifier=B usage=B
  user-agent=S userconfig=- version=B versions=B
  viewer=S which=ANY workspace=TY workspaces=ABY
  workspaces-update=B yes=ABY
)
SAFE_GATE_NPM_SHORTHANDS=(
  '?=--usage'
  'B=--save-bundle'
  'C=--prefix'
  'D=--save-dev'
  'E=--save-exact'
  'H=--usage'
  'L=--location'
  'O=--save-optional'
  'P=--save-prod'
  'S=--save'
  'a=--all'
  'c=--call'
  'd=--loglevel info'
  'dd=--loglevel verbose'
  'ddd=--loglevel silly'
  'desc=--description'
  'enjoy-by=--before'
  'f=--force'
  'g=--global'
  'h=--usage'
  'help=--usage'
  'iwr=--include-workspace-root'
  'l=--long'
  'local=--no-global'
  'm=--message'
  'n=--no-yes'
  'no=--no-yes'
  'p=--parseable'
  'porcelain=--parseable'
  'q=--loglevel warn'
  'quiet=--loglevel warn'
  'readonly=--read-only'
  'reg=--registry'
  's=--loglevel silent'
  'silent=--loglevel silent'
  'v=--version'
  'verbose=--loglevel verbose'
  'w=--workspace'
  'ws=--workspaces'
  'y=--yes'
)
SAFE_GATE_NPM_VARIANT_OPTIONS=(
  'access=AY:private,public,restricted;AY:public,restricted' 'allow-directory=@;Y:all,none,root' 'allow-file=@;Y:all,none,root'
  'allow-git=@;Y:all,none,root' 'allow-remote=@;Y:all,none,root' 'allow-scripts=@;TY'
  'allow-scripts-pending=@;B' 'allow-scripts-pin=@;B' 'allow-unused-patches=@;B'
  'auth-type=Y:legacy,oauth,saml,sso;Y:legacy,web' 'bypass-2fa=@;B' 'ci-name=@;ATY'
  'cpu=@;ATY' 'dangerously-allow-all-scripts=@;B' 'edit-dir=@;AY'
  'expect-result-count=@;ANY' 'expect-results=@;ABY' 'expires=@;ANY'
  'extension-file=@;AY' 'global-ignore-file=-;@' 'ignore-existing=@;B'
  'ignore-extension=@;B' 'ignore-patch-failures=@;B' 'include-attestations=@;B'
  'init-private=@;B' 'init-type=@;S' 'install-links=@;B'
  'install-strategy=@;Y:hoisted,linked,nested,shallow' 'keep-edit-dir=@;B' 'libc=@;ATY'
  'lockfile-version=AY;AY:1,2,3' 'loglevel=Y:error,http,info,notice,silent,silly,timing,verbose,warn;Y:error,http,info,notice,silent,silly,verbose,warn' 'logs-dir=@;AY'
  'min-release-age=@;ANY' 'min-release-age-exclude=@;TY' 'name=@;ATY'
  'node-gyp=-;@' 'node-version=-;@' 'npm-version=-;@'
  'omit-lockfile-registry-resolved=@;B' 'orgs=@;ATY' 'orgs-permission=@;AY:no-access,read-only,read-write'
  'os=@;ATY' 'packages=@;ATY' 'packages-all=@;B'
  'packages-and-scopes-permission=@;AY:no-access,read-only,read-write;AY:no-access,read-only,read-write,read-write-stage-only' 'password=@;ATY' 'patches-dir=@;S'
  'prefer-dedupe=@;B' 'provenance=@;B' 'provenance-file=-;@'
  'replace-registry-host=@;TY:always,never,npmjs' 'sbom-format=@;Y:cyclonedx,spdx' 'sbom-type=@;Y:application,framework,library'
  'scopes=@;ATY' 'shrinkwrap=@;B' 'sso-poll-frequency=-;@'
  'sso-type=@;AY:oauth,saml' 'strict-allow-scripts=@;B' 'strict-npmrc=@;B'
  'tmp=-;@' 'to=@;ATY' 'token-description=@;ATY'
  'workspaces-update=@;B'
)
SAFE_GATE_NPM_VARIANT_SHORTHANDS=(
  'iwr=--include-workspace-root;@'
)
SAFE_GATE_NPM_REFERENCE_VERSIONS='10.9.2 11.12.1 11.17.0 11.19.1 11.20.0 12.0.1 12.2.0 12.2.1 8.1.0'

safe_gate_nopt_load() {
  [[ -z "${SAFE_GATE_NOPT_LOADED:-}" ]] || return 0
  local pair v
  declare -gA SAFE_GATE_NOPT_FLAGS=() SAFE_GATE_NOPT_LITS=() SAFE_GATE_NOPT_SHORT=()
  for pair in "${SAFE_GATE_NPM_OPTIONS[@]}"; do
    v="${pair#*=}"
    if [[ "${v}" == *:* ]]; then
      SAFE_GATE_NOPT_FLAGS["${pair%%=*}"]="${v%%:*}"
      SAFE_GATE_NOPT_LITS["${pair%%=*}"]=",${v#*:},"
    else
      SAFE_GATE_NOPT_FLAGS["${pair%%=*}"]="${v}"
    fi
  done
  for pair in "${SAFE_GATE_NPM_SHORTHANDS[@]}"; do SAFE_GATE_NOPT_SHORT["${pair%%=*}"]="${pair#*=}"; done
  declare -gA SAFE_GATE_NOPT_VARIANT_OPT=() SAFE_GATE_NOPT_VARIANT_SHORT=()
  for pair in "${SAFE_GATE_NPM_VARIANT_OPTIONS[@]}"; do SAFE_GATE_NOPT_VARIANT_OPT["${pair%%=*}"]="${pair#*=}"; done
  for pair in "${SAFE_GATE_NPM_VARIANT_SHORTHANDS[@]}"; do SAFE_GATE_NOPT_VARIANT_SHORT["${pair%%=*}"]="${pair#*=}"; done
  SAFE_GATE_NOPT_LOADED=1
}

# The abbrev package over a name set: the name itself when it is one, else the one name that has it as
# a prefix. $1 the text, $2 options|shorthands. Sets SAFE_GATE_NOPT_ABBR to the name and SAFE_GATE_NOPT_EXACTNAME to
# 1 when the text IS the name; returns 1 when there is none (or the text is not made of the characters option names
# are made of: it can name nothing). With SAFE_GATE_NOPT_EXACT=1 only an exact name counts.
safe_gate_nopt_abbrev() {
  local x="$1" k hit="" n=0
  SAFE_GATE_NOPT_ABBR=""
  SAFE_GATE_NOPT_EXACTNAME=0
  SAFE_GATE_NOPT_PREFIXED=0
  [[ -n "${x}" && "${x}" =~ ^[A-Za-z0-9_.?-]+$ ]] || return 1
  if [[ "$2" == options ]]; then
    if [[ -n "${SAFE_GATE_NOPT_FLAGS[${x}]+set}" ]]; then SAFE_GATE_NOPT_ABBR="${x}"; SAFE_GATE_NOPT_EXACTNAME=1; return 0; fi
    [[ "${SAFE_GATE_NOPT_EXACT:-0}" != 1 ]] || return 1
    for k in "${!SAFE_GATE_NOPT_FLAGS[@]}"; do
      [[ "${k}" == "${x}"* ]] && { hit="${k}"; n=$((n + 1)); }
    done
    # the text is the beginning of some option's name (even when more than one: then it is no abbreviation, but npm
    # of another version may read it as one)
    SAFE_GATE_NOPT_PREFIXED="${n}"
  else
    if [[ -n "${SAFE_GATE_NOPT_SHORT[${x}]+set}" ]]; then SAFE_GATE_NOPT_ABBR="${x}"; SAFE_GATE_NOPT_EXACTNAME=1; return 0; fi
    [[ "${SAFE_GATE_NOPT_EXACT:-0}" != 1 ]] || return 1
    for k in "${!SAFE_GATE_NOPT_SHORT[@]}"; do
      [[ "${k}" == "${x}"* ]] && { hit="${k}"; n=$((n + 1)); }
    done
  fi
  (( n == 1 )) || return 1
  SAFE_GATE_NOPT_ABBR="${hit}"
}

# nopt's resolveShort: a shorthand, a cluster of single-letter shorthands, or an abbreviated shorthand
# expands to other arguments. $1 the argument (with its dashes). Sets SAFE_GATE_NOPT_SH to the
# expansion; returns 1 when the argument is not a shorthand (an option, or nothing known).
safe_gate_nopt_resolve_short() {
  local a="${1#"${1%%[!-]*}"}" c k s g
  local -a chrs=() out=()
  SAFE_GATE_NOPT_SH=() SAFE_GATE_NOPT_SHG=()
  [[ "${a}" =~ ^[A-Za-z0-9_.?-]*$ ]] || return 1
  # an exact option is not a shorthand
  if [[ -n "${a}" && -n "${SAFE_GATE_NOPT_FLAGS[${a}]+set}" ]]; then return 1; fi
  if [[ -n "${a}" && -n "${SAFE_GATE_NOPT_SHORT[${a}]+set}" ]]; then
    read -r -a SAFE_GATE_NOPT_SH <<<"${SAFE_GATE_NOPT_SHORT[${a}]}"
    for (( g=0; g<${#SAFE_GATE_NOPT_SH[@]}; g++ )); do SAFE_GATE_NOPT_SHG+=(1); done
    return 0
  fi
  # a cluster of single-letter shorthands (-gf)
  local all=1 i
  for (( i=0; i<${#a}; i++ )); do
    c="${a:i:1}"
    if [[ -n "${SAFE_GATE_NOPT_SHORT[${c}]+set}" ]]; then chrs+=("${c}"); else all=0; fi
  done
  if (( all )); then
    # each letter's expansion is a group of its own: what one letter's option takes must come from its own group
    g=0
    for c in "${chrs[@]}"; do
      g=$((g + 1))
      read -r -a out <<<"${SAFE_GATE_NOPT_SHORT[${c}]}"
      SAFE_GATE_NOPT_SH+=("${out[@]}")
      for k in "${out[@]}"; do SAFE_GATE_NOPT_SHG+=("${g}"); done
    done
    # an empty argument expands to nothing (and nopt then drops it)
    return 0
  fi
  # an abbreviated option name wins over a shorthand abbreviation
  safe_gate_nopt_abbrev "${a}" options && return 1
  safe_gate_nopt_abbrev "${a}" shorthands || return 1
  s="${SAFE_GATE_NOPT_ABBR}"
  read -r -a SAFE_GATE_NOPT_SH <<<"${SAFE_GATE_NOPT_SHORT[${s}]}"
  (( ${#SAFE_GATE_NOPT_SH[@]} )) || return 1
  for (( g=0; g<${#SAFE_GATE_NOPT_SH[@]}; g++ )); do SAFE_GATE_NOPT_SHG+=(1); done
  return 0
}

# Is $1 a string npm's Number test accepts (JavaScript isNaN: its Number() conversion)?
safe_gate_nopt_numeric() {
  local v="${1#"${1%%[![:space:]]*}"}"
  v="${v%"${v##*[![:space:]]}"}"
  [[ "${v}" =~ ^[+-]?(Infinity|[0-9]+\.?[0-9]*([eE][+-]?[0-9]+)?|\.[0-9]+([eE][+-]?[0-9]+)?)$ || "${v}" =~ ^0[xX][0-9a-fA-F]+$ || "${v}" =~ ^0[oO][0-7]+$ || "${v}" =~ ^0[bB][01]+$ ]]
}

# nopt's parse over "$@" (as npm gives it: its types and shorthands, no unknown or invalid handler).
# Sets
#   SAFE_GATE_NOPT_REMAIN      the positional arguments, in order; SAFE_GATE_NOPT_REMAIN_AT the 1-based position of
#                              each in "$@" (0 when no argument of the vector is it)
#   SAFE_GATE_NOPT_LOOSE       a value that came from an `=` form and was NOT consumed by its option
#   SAFE_GATE_NOPT_UNKNOWN     the `=`-form arguments whose option name is not an exact one (an unknown name, or an
#                              abbreviation), SAFE_GATE_NOPT_UNKNOWN_AT their positions, SAFE_GATE_NOPT_UNKNOWN_ABBREV
#                              1 where the name was reached by abbreviation
#   SAFE_GATE_NOPT_NEGATED     `--no-` on an option that takes a value, written with an `=`
#   SAFE_GATE_NOPT_CLUSTER     a shorthand whose expansion leaves a word over or hands one option to another
#   SAFE_GATE_NOPT_UNSTABLE    an interpreted option whose value npm would trim, drop or replace, or two settings of
#                              global mode that disagree (the name, or `global mode`)
#   SAFE_GATE_NOPT_SEEN        `|name|name|` the options set (after expansion and abbreviation)
#   SAFE_GATE_NOPT_GLOBAL      0 or 1: npm's global mode as the gate takes it: --global only (npm 8.1.0 does not act on
#                              --location=global, the others do: the gate never lets --location decide, see LOCGLOBAL)
#   SAFE_GATE_NOPT_LOCGLOBAL   0 or 1: the location setting is global, in any spelling
#   SAFE_GATE_NOPT_NEGWORD     the negated options of a type that takes a value that are followed by a word
# With SAFE_GATE_NOPT_EXACT=1 an abbreviated option or shorthand name is read as an unknown one.
safe_gate_nopt_parse() {
  safe_gate_nopt_load
  # the same vector read twice (the gate asks about global mode several times) is read once
  local key
  printf -v key '%s:%s\x1f' "${SAFE_GATE_NOPT_EXACT:-0}" "$@"
  if [[ "${SAFE_GATE_NOPT_KEY+set}" == set && "${SAFE_GATE_NOPT_KEY}" == "${key}" ]]; then return 0; fi
  SAFE_GATE_NOPT_KEY="${key}"
  local -a na=("$@") ne=() ng=() gsrc=() nat=() gmodes=()
  local i n name arg orig v la no flags known isbool val consume gval="" lval="" had_eq la_set gctr=0 gbase at lits abbreviated
  for (( i=0; i<$#; i++ )); do ne+=(0); ng+=(0); nat+=("$((i + 1))"); done
  SAFE_GATE_NOPT_REMAIN=() SAFE_GATE_NOPT_REMAIN_AT=() SAFE_GATE_NOPT_LOOSE=() SAFE_GATE_NOPT_UNKNOWN=() SAFE_GATE_NOPT_UNKNOWN_AT=() SAFE_GATE_NOPT_UNKNOWN_ABBREV=()
  SAFE_GATE_NOPT_NEGATED=() SAFE_GATE_NOPT_CLUSTER=() SAFE_GATE_NOPT_UNSTABLE=() SAFE_GATE_NOPT_SEEN="|" SAFE_GATE_NOPT_GLOBAL=0 SAFE_GATE_NOPT_LOCGLOBAL=0 SAFE_GATE_NOPT_NEGWORD=()
  SAFE_GATE_NOPT_SCRIPT_WIDEN=() SAFE_GATE_NOPT_IGNORE_SCRIPTS="" SAFE_GATE_NOPT_USAGE=0 SAFE_GATE_NOPT_DRY_RUN=0 SAFE_GATE_NOPT_ALLOW_SCRIPTS_PENDING=0 SAFE_GATE_NOPT_ALL=0 SAFE_GATE_NOPT_PREFIX=""
  i=0
  while (( i < ${#na[@]} )); do
    arg="${na[i]}"
    if [[ "${ne[i]}" == 1 ]]; then SAFE_GATE_NOPT_LOOSE+=("${arg}"); fi
    if [[ "${arg}" =~ ^-{2,}$ ]]; then
      for (( n=i+1; n<${#na[@]}; n++ )); do SAFE_GATE_NOPT_REMAIN+=("${na[n]}"); SAFE_GATE_NOPT_REMAIN_AT+=("${nat[n]}"); done
      break
    fi
    if [[ "${arg}" != -* || ${#arg} -lt 2 ]]; then
      # a word a shorthand's expansion leaves as an argument (nothing took it): `-Cd` is --prefix --loglevel info
      if (( ng[i] > 0 )); then SAFE_GATE_NOPT_CLUSTER+=("${gsrc[ng[i]]}"); fi
      SAFE_GATE_NOPT_REMAIN+=("${arg}")
      SAFE_GATE_NOPT_REMAIN_AT+=("${nat[i]}")
      i=$((i + 1))
      continue
    fi
    had_eq=0
    orig="${arg}"
    at="${nat[i]}"
    if [[ "${arg}" == *=* ]]; then
      had_eq=1
      v="${arg#*=}"
      arg="${arg%%=*}"
      na=("${na[@]:0:i}" "${arg}" "${v}" "${na[@]:i+1}")
      ne=("${ne[@]:0:i}" 0 1 "${ne[@]:i+1}")
      ng=("${ng[@]:0:i}" "${ng[i]}" 0 "${ng[@]:i+1}")
      nat=("${nat[@]:0:i}" "${at}" "${at}" "${nat[@]:i+1}")
    fi
    if safe_gate_nopt_resolve_short "${arg}"; then
      na=("${na[@]:0:i}" ${SAFE_GATE_NOPT_SH[@]+"${SAFE_GATE_NOPT_SH[@]}"} "${na[@]:i+1}")
      local -a zeros=() gids=() ats=()
      gbase="${gctr}"
      for (( n=0; n<${#SAFE_GATE_NOPT_SH[@]}; n++ )); do
        zeros+=(0)
        ats+=("0")
        gids+=("$(( gbase + SAFE_GATE_NOPT_SHG[n] ))")
        (( gbase + SAFE_GATE_NOPT_SHG[n] > gctr )) && gctr=$(( gbase + SAFE_GATE_NOPT_SHG[n] ))
        gsrc[gbase + SAFE_GATE_NOPT_SHG[n]]="${orig}"
      done
      ne=("${ne[@]:0:i}" ${zeros[@]+"${zeros[@]}"} "${ne[@]:i+1}")
      ng=("${ng[@]:0:i}" ${gids[@]+"${gids[@]}"} "${ng[@]:i+1}")
      nat=("${nat[@]:0:i}" ${ats[@]+"${ats[@]}"} "${nat[@]:i+1}")
      unset zeros gids ats
      # nopt re-reads the expansion's first word unless the shorthand expanded to itself
      if (( ${#SAFE_GATE_NOPT_SH[@]} == 0 )) || [[ "${arg}" != "${SAFE_GATE_NOPT_SH[0]}" ]]; then continue; fi
    fi
    name="${arg#"${arg%%[!-]*}"}"
    no=""
    while [[ "${name,,}" == no-* ]]; do
      if [[ "${no}" == 1 ]]; then no=0; else no=1; fi
      name="${name:3}"
    done
    abbreviated=0
    if safe_gate_nopt_abbrev "${name}" options; then
      (( SAFE_GATE_NOPT_EXACTNAME )) || abbreviated=1
      name="${SAFE_GATE_NOPT_ABBR}"
    elif (( SAFE_GATE_NOPT_PREFIXED > 0 )); then
      abbreviated=1
    fi
    known=0; flags=""; lits=""
    if [[ "${name}" =~ ^[A-Za-z0-9_.?-]+$ && -n "${SAFE_GATE_NOPT_FLAGS[${name}]+set}" ]]; then
      known=1; flags="${SAFE_GATE_NOPT_FLAGS[${name}]}"; lits="${SAFE_GATE_NOPT_LITS[${name}]-}"
      # (the version check's reading of an npm that does not define the option: a name nopt knows nothing of, which
      # stays itself and is not an abbreviation of a longer one)
      if [[ "${flags}" == "@absent" ]]; then known=0; flags=""; fi
    fi
    (( known )) && SAFE_GATE_NOPT_SEEN+="${name}|"
    la_set=0; la=""
    if (( i + 1 < ${#na[@]} )); then la_set=1; la="${na[i+1]}"; fi
    isbool=0
    [[ -n "${no}" ]] && isbool=1
    (( known )) && [[ "${flags}" == *B* ]] && isbool=1
    (( ! known && ! had_eq )) && isbool=1
    (( known && la_set )) && [[ "${la}" == false && "${flags}" == *A* ]] && isbool=1
    # (a name with a `:`, a `/` or an `@` is a scoped or nerf-darted config key such as @scope:registry or
    # //host/:_authToken: no npm defines a type for those, and nopt always gives them their value)
    if (( had_eq )) && [[ "${name}" != *[:/@]* ]] && { (( ! known )) || (( abbreviated )); }; then
      SAFE_GATE_NOPT_UNKNOWN+=("${orig}"); SAFE_GATE_NOPT_UNKNOWN_AT+=("${at}"); SAFE_GATE_NOPT_UNKNOWN_ABBREV+=("${abbreviated}")
    fi
    # `--no-` on an option that takes a value, written with an `=` (`--no-package=evil`): nopt reads the value
    # as the option's (an array of strings keeps it), so `npm exec --no-package=evil` fetches evil under a
    # name no scanner looks for. It means nothing a caller needs.
    if (( known && had_eq )) && [[ -n "${no}" && "${flags}" != *B* ]]; then SAFE_GATE_NOPT_NEGATED+=("${orig}"); fi
    if (( isbool )); then
      if [[ "${no}" == 1 ]]; then val=0; else val=1; fi
      consume=0
      if (( la_set )) && [[ "${la}" == true || "${la}" == false ]]; then
        [[ "${la}" == true ]] && val=1 || val=0
        [[ "${no}" == 1 ]] && val=$((1 - val))
        consume=1
      elif (( la_set && known )) && [[ "${flags}" == *Y* && -n "${la}" ]]; then
        # nopt's order: a listed literal, null, a number, a string
        if [[ "${lits}" == *",${la},"* ]]; then
          consume=1
        elif [[ "${la}" == null && "${flags}" == *A* ]]; then
          consume=1
        elif [[ ! "${la}" =~ ^-{2,}[^-] && "${flags}" == *N* ]] && safe_gate_nopt_numeric "${la}"; then
          consume=1
        elif [[ ! "${la}" =~ ^-[^-] && "${flags}" == *T* ]]; then
          consume=1
        fi
      fi
      if (( consume )); then
        ne[i+1]=2
        if (( ng[i+1] > 0 && ng[i+1] != ng[i] )); then SAFE_GATE_NOPT_CLUSTER+=("${gsrc[ng[i+1]]}"); fi
      fi
      # a negated option whose plain form takes a value, followed by a word: nopt gives the word to the option or
      # leaves it an argument by the option's type, which differs between versions and machines (`--no-local-address
      # 127.0.0.1`: the interfaces of the machine are its literals)
      # (an option that is Boolean with only fixed literals, `color`: always, takes its word the same way in every version
      # on every machine, so `--no-color pkg` and `--no-color always` stay as nopt reads them)
      if (( known )) && [[ -n "${no}" && ( "${flags}" != *B* || "${flags}" == *T* || "${flags}" == *N* ) && "${la_set}" == 1 && -n "${la}" && "${la}" != true && "${la}" != false ]] \
          && { (( consume )) || [[ "${la}" != -* ]]; }; then
        SAFE_GATE_NOPT_NEGWORD+=("${orig}")
      fi
      if [[ "${name}" == global ]]; then
        gval="${val}"
        gmodes+=("$(( val == 1 ? 1 : 0 ))")
      fi
      if [[ "${name}" == location ]]; then
        # `--no-location global`: a listed literal after a negated option is the option's value (nopt's isBool branch)
        if (( consume )) && [[ "${la}" == global || "${la}" == user || "${la}" == project ]]; then
          lval="${la}"
          if [[ "${la}" == global ]]; then SAFE_GATE_NOPT_LOCGLOBAL=1; else gmodes+=(0); fi
        else
          SAFE_GATE_NOPT_UNSTABLE+=("${name}")
        fi
      fi
      case "${name}" in
        ignore-scripts)
          SAFE_GATE_NOPT_IGNORE_SCRIPTS="${val}"
          if (( val == 0 )); then
            if (( ! had_eq && consume )) && [[ "${la}" == "false" && "${no}" != "1" ]]; then
              SAFE_GATE_NOPT_SCRIPT_WIDEN+=("$(safe_gate_nopt_show_name "${orig}") false")
            else
              SAFE_GATE_NOPT_SCRIPT_WIDEN+=("$(safe_gate_nopt_show_name "${orig}")")
            fi
          fi ;;
        allow-scripts|strict-allow-scripts|dangerously-allow-all-scripts)
          SAFE_GATE_NOPT_SCRIPT_WIDEN+=("$(safe_gate_nopt_show_name "${orig}")") ;;
        usage) SAFE_GATE_NOPT_USAGE="${val}" ;;
        dry-run) SAFE_GATE_NOPT_DRY_RUN="${val}" ;;
        allow-scripts-pending) SAFE_GATE_NOPT_ALLOW_SCRIPTS_PENDING="${val}" ;;
        all) SAFE_GATE_NOPT_ALL="${val}" ;;
      esac
      i=$((i + 1 + consume))
      continue
    fi
    consume=1
    if (( known )) && [[ "${flags}" == *S* && "${flags}" != *Y* ]]; then
      if (( ! la_set )); then consume=0
      elif [[ "${la}" =~ ^-{1,2}[^-]+ ]]; then consume=0
      fi
    fi
    if (( la_set && consume )) && [[ "${la}" =~ ^-{2,}$ ]]; then consume=0; fi
    (( ! la_set )) && consume=0
    # the options the gate interprets: a value npm would trim, drop or replace is not one the gate can read as npm does
    case "${name}" in
      location|package|call|prefix|registry|workspace)
        if (( ! consume )) || [[ -z "${la}" || "${la}" =~ ^[[:space:]] || "${la}" =~ [[:space:]]$ ]]; then
          SAFE_GATE_NOPT_UNSTABLE+=("${name}")
        elif [[ "${name}" == location && "${la}" != global && "${la}" != user && "${la}" != project ]]; then
          SAFE_GATE_NOPT_UNSTABLE+=("${name}")
        fi ;;
    esac
    if [[ "${name}" == "allow-scripts" ]]; then
      SAFE_GATE_NOPT_SCRIPT_WIDEN+=("$(safe_gate_nopt_show_name "${orig}")")
    fi
    if (( consume )); then
      ne[i+1]=2
      # an option a shorthand expanded to taking another shorthand's option as its value (`-Cq`: --prefix --loglevel)
      if (( ng[i+1] > 0 && ng[i+1] != ng[i] )); then SAFE_GATE_NOPT_CLUSTER+=("${gsrc[ng[i+1]]}"); fi
      if [[ "${name}" == location ]]; then
        lval="${la}"
        if [[ "${la}" == global ]]; then SAFE_GATE_NOPT_LOCGLOBAL=1; else gmodes+=(0); fi
      elif [[ "${name}" == prefix ]]; then
        SAFE_GATE_NOPT_PREFIX="${la}"
      fi
    elif [[ "${name}" == location ]]; then
      gmodes+=(0)
    fi
    i=$((i + 1 + consume))
  done
  # two settings of global mode that disagree: npm keeps the last valid one, the gate does not guess which
  local m1=0 m0=0 m
  for m in ${gmodes[@]+"${gmodes[@]}"}; do (( m == 1 )) && m1=1 || m0=1; done
  (( m1 && m0 )) && SAFE_GATE_NOPT_UNSTABLE+=("global mode")
  if [[ "${gval}" == 1 ]]; then SAFE_GATE_NOPT_GLOBAL=1; fi
  if [[ "${lval}" == global ]]; then SAFE_GATE_NOPT_LOCGLOBAL=1; fi
  return 0
}

# Does the snapshot know the option or shorthand $1 names EXACTLY (an exact option name, a --no- prefix on one, or an
# exact shorthand)? 0 yes. 1 no. Sets SAFE_GATE_NOPT_KNOWN_KIND to abbrev (npm may reach it by abbreviation) or unknown.
safe_gate_nopt_known_flag() {
  safe_gate_nopt_load
  local name="${1#"${1%%[!-]*}"}"
  name="${name%%=*}"
  SAFE_GATE_NOPT_KNOWN_KIND=unknown
  while [[ "${name,,}" == no-* ]]; do name="${name:3}"; done
  if safe_gate_nopt_abbrev "${name}" options; then
    (( SAFE_GATE_NOPT_EXACTNAME )) && return 0
    SAFE_GATE_NOPT_KNOWN_KIND=abbrev; return 1
  fi
  (( SAFE_GATE_NOPT_PREFIXED > 0 )) && SAFE_GATE_NOPT_KNOWN_KIND=abbrev
  if safe_gate_nopt_abbrev "${name}" shorthands; then
    (( SAFE_GATE_NOPT_EXACTNAME )) && return 0
    SAFE_GATE_NOPT_KNOWN_KIND=abbrev; return 1
  fi
  local SAFE_GATE_NOPT_EXACT=1
  safe_gate_nopt_resolve_short "-${name}" && return 0
  return 1
}

# The arguments of a command the gate audits (install, update, exec, ...): the extractors split on a line break, and
# npm trims a package argument (the gate does not, so it would audit another name than the one npm fetches). Neither
# is read as npm reads it; both refuse, without printing the argument.
safe_gate_npm_argument_hygiene() {
  local arg first=1 i
  local linebreak_msg="safe: BLOCKED npm — an argument holds a line break, which the gate's extractors read as two arguments and npm as one; to allow: pass one package or value per argument, without line breaks, then retry; details: safe explain"
  # what a gate extractor reads: every argument, except that after the terminator of `npm exec` only the first operand
  # (the package or command to audit) is read: the rest are the child's own arguments (`npm exec -- node -e '<two lines>'`)
  for arg in "$@"; do
    if [[ "${npm_class:-}" == exec && "${arg}" == -- ]]; then break; fi
    case "${arg}" in
      *$'\n'*|*$'\r'*) safe_gate_err "${linebreak_msg}"; return 100 ;;
    esac
  done
  # an option terminator written before the command: npm reads everything after it as arguments, options included
  for (( i=1; i<SAFE_GATE_SUBCMD_IDX; i++ )); do
    if [[ "${!i}" == -- ]]; then
      safe_gate_err "safe: BLOCKED npm — the option terminator is written before the command, so npm reads the options after it as packages or arguments, which the gate does not read that way; to allow: write the command first and the terminator after it, then retry; details: safe explain"
      return 100
    fi
  done
  safe_gate_nopt_parse "$@"
  for (( i=1; i<${#SAFE_GATE_NOPT_REMAIN[@]}; i++ )); do
    arg="${SAFE_GATE_NOPT_REMAIN[i]}"
    # (for exec only the first operand names a package; the rest are the command's own arguments)
    [[ "${npm_class:-}" == exec && i -gt 1 ]] && break
    case "${arg}" in *$'\n'*|*$'\r'*) safe_gate_err "${linebreak_msg}"; return 100 ;; esac
    if [[ "${arg}" == "-" ]]; then
      safe_gate_err "safe: BLOCKED npm — a lone dash is an argument the gate's extractors skip as a stdin marker and npm fetches as a package; to allow: name the package, or drop the dash, then retry; details: safe explain"
      return 100
    fi
    if [[ -n "${arg}" && ( "${arg}" =~ ^[[:space:]] || "${arg}" =~ [[:space:]]$ ) ]]; then
      safe_gate_err "safe: BLOCKED npm — a package argument is padded with white space, which npm trims and the gate does not, so the gate would audit another name than the one npm fetches; to allow: remove the white space from the argument, then retry; details: safe explain"
      return 100
    fi
  done
  # --location=global, in any spelling: npm 8.1.0 parses it and does not act on it (its install reads only `global`),
  # every later npm acts on it, so the gate cannot tell whether the command is global; `-g` is the one global form
  if (( SAFE_GATE_NOPT_LOCGLOBAL )); then
    safe_gate_err "safe: BLOCKED npm — the location is set to global, which npm 8.1.0 parses and does not act on (its install reads only the global setting) and later versions do, so the gate cannot tell whether the command is global; to allow: use -g (or --global) for a global command, or drop the option, then retry; details: safe explain"
    return 100
  fi
  # a negated option whose plain form takes a value, followed by a word
  if (( ${#SAFE_GATE_NOPT_NEGWORD[@]} )); then
    local negname
    negname="$(safe_gate_nopt_show_name "${SAFE_GATE_NOPT_NEGWORD[0]}")"
    safe_gate_err "safe: BLOCKED npm — '${negname}' negates an option that takes a value and is followed by a word, which npm gives to the option or leaves as an argument depending on the option's type and version, so the gate cannot tell whether the word is a package; to allow: write the word before the negated option (npm install <package> ${negname}), so that nothing follows it, or give the plain option its value attached (--<name>=<value>), then retry; details: safe explain"
    return 100
  fi
  return 0
}

# The command word npm takes from "$@" (its first positional argument), the way npm reads the vector.
# Prints it ("" when there is none).
safe_gate_nopt_command_word() {
  safe_gate_nopt_parse "$@"
  printf '%s' "${SAFE_GATE_NOPT_REMAIN[0]-}"
}

# What a refusal may print of an option: its name, cleaned, never the value (`--name=<value>`).
safe_gate_nopt_show_name() {
  local n="${1%%=*}"
  n="$(safe_gate_lane_clean "${n}")"
  [[ "${n}" =~ ^[A-Za-z0-9_.@:/?-]+$ ]] || n="<option>"
  printf '%s' "${n}"
}

# An option (or shorthand) the npm versions the gate vouches for read differently (SAFE_GATE_NPM_VARIANT_*: absent in
# one, Boolean in another, value-taking in a third) cannot be read one way: an older npm takes the next word of
# `--allow-git evil` as a package, a newer one as the option's value. The vector is read under EVERY combination of the
# readings of the version-dependent options it names (up to four; more refuse), and the command goes on only when
# each reading gives the same command word, the same positional arguments and the same global mode, or no reading makes
# the command one the gate audits. Returns 100 (one line) when the readings disagree.
safe_gate_npm_variant_check() {
  safe_gate_nopt_load
  local arg name n k seen r
  local -a present=() cand=()
  local -A abbr_readings=()
  for arg in "$@"; do
    [[ "${arg}" =~ ^-{2,}$ ]] && break
    [[ "${arg}" == -* && ${#arg} -gt 1 ]] || continue
    name="${arg#"${arg%%[!-]*}"}"; name="${name%%=*}"
    while [[ "${name,,}" == no-* ]]; do name="${name:3}"; done
    [[ -n "${name}" && "${name}" =~ ^[A-Za-z0-9_.?-]+$ ]] || continue
    seen=0
    if [[ -n "${SAFE_GATE_NOPT_VARIANT_OPT[${name}]+set}" ]]; then
      for n in "${present[@]+"${present[@]}"}"; do [[ "${n}" == "o:${name}" ]] && seen=1; done
      (( seen )) || present+=("o:${name}")
    elif [[ -n "${SAFE_GATE_NOPT_VARIANT_SHORT[${name}]+set}" ]]; then
      for n in "${present[@]+"${present[@]}"}"; do [[ "${n}" == "s:${name}" ]] && seen=1; done
      (( seen )) || present+=("s:${name}")
    elif [[ -z "${SAFE_GATE_NOPT_FLAGS[${name}]+set}" && -z "${SAFE_GATE_NOPT_SHORT[${name}]+set}" ]]; then
      # not an exact name: an abbreviation of a longer one in some npm versions and not in others (the abbreviation is
      # ambiguous in the union, or resolves to an option another version does not define). It reads as unknown, or as
      # any option it is the beginning of.
      cand=()
      for k in "${!SAFE_GATE_NOPT_FLAGS[@]}"; do
        [[ "${k}" == "${name}"* ]] && cand+=("${k}")
      done
      r="@"
      local hasvar=0
      for k in "${cand[@]+"${cand[@]}"}"; do
        if [[ -n "${SAFE_GATE_NOPT_VARIANT_OPT[${k}]+set}" ]]; then hasvar=1; r+=";${SAFE_GATE_NOPT_VARIANT_OPT[${k}]}"
        else
          if [[ -n "${SAFE_GATE_NOPT_LITS[${k}]+set}" ]]; then r+=";${SAFE_GATE_NOPT_FLAGS[${k}]:--}:${SAFE_GATE_NOPT_LITS[${k}]:1:${#SAFE_GATE_NOPT_LITS[${k}]}-2}"; else r+=";${SAFE_GATE_NOPT_FLAGS[${k}]:--}"; fi
        fi
      done
      (( hasvar )) || continue
      # the distinct readings, sorted
      r="$(printf '%s\n' "${r//;/$'\n'}" | LC_ALL=C sort -u | paste -sd';')"
      for n in "${present[@]+"${present[@]}"}"; do [[ "${n}" == "a:${name}" ]] && seen=1; done
      (( seen )) || { present+=("a:${name}"); abbr_readings["${name}"]="${r}"; }
    fi
  done
  (( ${#present[@]} )) || return 0
  local shown="${present[0]#?:}"
  if (( ${#present[@]} > 4 )); then
    safe_gate_err "safe: BLOCKED npm — the command names ${#present[@]} options that the npm versions the gate vouches for read differently (the first is '--${shown}'); too many to read every way; to allow: drop some of them or pass the settings in the environment (npm_config_<name>=<value>), then retry; details: safe explain"
    return 100
  fi
  # the readings of each: the entries of the snapshot, split
  local -a rd=() counts=()
  local i entry
  for i in "${!present[@]}"; do
    entry="${present[i]}"
    case "${entry}" in
      o:*) rd[i]="${SAFE_GATE_NOPT_VARIANT_OPT[${entry#o:}]}" ;;
      s:*) rd[i]="${SAFE_GATE_NOPT_VARIANT_SHORT[${entry#s:}]}" ;;
      a:*) rd[i]="${abbr_readings[${entry#a:}]}" ;;
    esac
    local -a tmp=()
    IFS=';' read -r -a tmp <<<"${rd[i]}"
    counts[i]="${#tmp[@]}"
  done
  local total=1
  for i in "${!counts[@]}"; do total=$(( total * counts[i] )); done
  # keep what the tables hold, change it per reading, restore it after
  local -A saved_flags=() saved_lits=() saved_short=() had_flag=() had_lit=() had_short=()
  for i in "${!present[@]}"; do
    entry="${present[i]}"; name="${entry#?:}"
    if [[ "${entry}" == [oa]:* ]]; then
      if [[ -n "${SAFE_GATE_NOPT_FLAGS[${name}]+set}" ]]; then had_flag["${name}"]=1; saved_flags["${name}"]="${SAFE_GATE_NOPT_FLAGS[${name}]}"; fi
      if [[ -n "${SAFE_GATE_NOPT_LITS[${name}]+set}" ]]; then had_lit["${name}"]=1; saved_lits["${name}"]="${SAFE_GATE_NOPT_LITS[${name}]}"; fi
    else
      if [[ -n "${SAFE_GATE_NOPT_SHORT[${name}]+set}" ]]; then had_short["${name}"]=1; saved_short["${name}"]="${SAFE_GATE_NOPT_SHORT[${name}]}"; fi
    fi
  done
  local mask idx r sig first_sig="" any_gated=0 differ=0 word cls
  local -a parts=()
  for (( mask=0; mask<total; mask++ )); do
    idx=$mask
    for i in "${!present[@]}"; do
      entry="${present[i]}"; name="${entry#?:}"
      IFS=';' read -r -a parts <<<"${rd[i]}"
      r="${parts[idx % counts[i]]}"; idx=$(( idx / counts[i] ))
      if [[ "${entry}" == [oa]:* ]]; then
        unset 'SAFE_GATE_NOPT_FLAGS[$name]' 'SAFE_GATE_NOPT_LITS[$name]'
        if [[ "${r}" == @ ]]; then
          SAFE_GATE_NOPT_FLAGS["${name}"]="@absent"
        else
          if [[ "${r}" == *:* ]]; then SAFE_GATE_NOPT_FLAGS["${name}"]="${r%%:*}"; SAFE_GATE_NOPT_LITS["${name}"]=",${r#*:},"; else SAFE_GATE_NOPT_FLAGS["${name}"]="${r}"; fi
          [[ "${SAFE_GATE_NOPT_FLAGS[${name}]}" != - ]] || SAFE_GATE_NOPT_FLAGS["${name}"]=""
        fi
      else
        unset 'SAFE_GATE_NOPT_SHORT[$name]'
        [[ "${r}" == @ ]] || SAFE_GATE_NOPT_SHORT["${name}"]="${r}"
      fi
    done
    SAFE_GATE_NOPT_KEY=""   # (the tables changed: the cached reading is not this one)
    safe_gate_nopt_parse "$@"
    word="${SAFE_GATE_NOPT_REMAIN[0]-}"
    cls=""
    [[ -z "${word}" ]] || cls="$(safe_gate_npm_subcommand_class "${word}" 2>/dev/null)" || cls=""
    [[ -z "${cls}" ]] || any_gated=1
    printf -v sig '%s\x1f' ${SAFE_GATE_NOPT_REMAIN[@]+"${SAFE_GATE_NOPT_REMAIN[@]}"}
    sig="${sig}|${SAFE_GATE_NOPT_GLOBAL}|${#SAFE_GATE_NOPT_LOOSE[@]}|${#SAFE_GATE_NOPT_CLUSTER[@]}|${#SAFE_GATE_NOPT_NEGATED[@]}|${#SAFE_GATE_NOPT_UNSTABLE[@]}"
    if (( mask == 0 )); then first_sig="${sig}"; elif [[ "${sig}" != "${first_sig}" ]]; then differ=1; fi
  done
  for i in "${!present[@]}"; do
    entry="${present[i]}"; name="${entry#?:}"
    if [[ "${entry}" == [oa]:* ]]; then
      unset 'SAFE_GATE_NOPT_FLAGS[$name]' 'SAFE_GATE_NOPT_LITS[$name]'
      [[ -z "${had_flag[${name}]+set}" ]] || SAFE_GATE_NOPT_FLAGS["${name}"]="${saved_flags[${name}]}"
      [[ -z "${had_lit[${name}]+set}" ]] || SAFE_GATE_NOPT_LITS["${name}"]="${saved_lits[${name}]}"
    else
      unset 'SAFE_GATE_NOPT_SHORT[$name]'
      [[ -z "${had_short[${name}]+set}" ]] || SAFE_GATE_NOPT_SHORT["${name}"]="${saved_short[${name}]}"
    fi
  done
  SAFE_GATE_NOPT_KEY=""
  (( any_gated && differ )) || return 0
  local first_kind="${present[0]%%:*}"
  shown="$(safe_gate_nopt_show_name "--${shown}")"
  if [[ "${first_kind}" == a ]]; then
    safe_gate_err "safe: BLOCKED npm — '${shown}' is an abbreviation that the npm versions the gate vouches for read differently (it is an option's name to one and an unknown name, with the word after it a package, to another), so the gate cannot tell which packages npm would install; to allow: write the full option name npm defines with its value attached (--<name>=<value>), or drop it, then retry; details: safe explain"
    return 100
  fi
  safe_gate_err "safe: BLOCKED npm — the option '${shown}' is read differently by the npm versions the gate vouches for (an older npm takes the word after it as a package, a newer one as its value), so the gate cannot tell which packages npm would install; to allow: write the value attached (${shown}=<value>), or drop the option or pass it in the environment (npm_config_<name>=<value> npm …), then retry; details: safe explain"
  return 100
}

# The front door. 0: proceed; 100 after its one refusal line.
safe_gate_npm_front_door() {
  local arg has_dash=0 i name shown
  for arg in "$@"; do
    [[ "${arg}" =~ ^-{2,}$ ]] && break
    if [[ "${arg}" == -* && ${#arg} -gt 1 ]]; then has_dash=1; break; fi
  done
  (( has_dash )) || return 0
  safe_gate_nopt_parse "$@"
  if (( ${#SAFE_GATE_NOPT_LOOSE[@]} )); then
    shown="<option>"
    for arg in "$@"; do
      [[ "${arg}" =~ ^-{2,}$ ]] && break
      if [[ "${arg}" == -* && "${arg}" == *=* && "${arg#*=}" == "${SAFE_GATE_NOPT_LOOSE[0]}" ]]; then shown="$(safe_gate_nopt_show_name "${arg}")"; break; fi
    done
    safe_gate_err "safe: BLOCKED npm — npm reads the value given to '${shown}=<value>' as a separate argument, not as the option's, which the gate cannot audit as written; to allow: write the option without the value (${shown}), and keep the word as its own argument if it is the command or an operand you meant, then retry; details: safe explain"
    return 100
  fi
  if (( ${#SAFE_GATE_NOPT_CLUSTER[@]} )); then
    safe_gate_err "safe: BLOCKED npm — the shorthand '$(safe_gate_nopt_show_name "${SAFE_GATE_NOPT_CLUSTER[0]}")' expands to options that npm reads together in a way the gate cannot audit (one option takes another's flag as its value, or a word is left over as an argument, which npm then installs or runs); to allow: write the options separately (for example '-C <dir> -q' instead of '-Cq'), then retry; details: safe explain"
    return 100
  fi
  if (( ${#SAFE_GATE_NOPT_NEGATED[@]} )); then
    shown="$(safe_gate_nopt_show_name "${SAFE_GATE_NOPT_NEGATED[0]}")"
    safe_gate_err "safe: BLOCKED npm — '${shown}=<value>' negates an option that takes a value and gives it one, which npm reads as the option's value under a name the gate does not audit; to allow: write the option without '--no-' (${shown/--no-/--}=<value>), then retry; details: safe explain"
    return 100
  fi
  if (( ${#SAFE_GATE_NOPT_UNSTABLE[@]} )); then
    shown="$(safe_gate_lane_clean_controls "${SAFE_GATE_NOPT_UNSTABLE[0]}")"
    if [[ "${shown}" == "global mode" ]]; then
      safe_gate_err "safe: BLOCKED npm — the command sets global mode twice and the settings disagree; npm keeps one of them under rules the gate does not emulate; to allow: set it once (-g or --global for global, --location=project|user otherwise), then retry; details: safe explain"
    else
      safe_gate_err "safe: BLOCKED npm — the value of '--${shown}' is empty, padded with white space, missing, or not one of its listed values, which npm trims, drops or replaces under rules the gate does not emulate; to allow: write the option with an exact value (--${shown}=<value>), then retry; details: safe explain"
    fi
    return 100
  fi
  if (( ${#SAFE_GATE_NOPT_UNKNOWN[@]} )); then
    # an option whose name the gate does not know exactly: npm may read its value as the option's or as an argument
    # (a later npm may define the name Boolean; versions disagree about abbreviations). Every combination of the
    # readings must give the same command, and it must not be a gated one.
    local count="${#SAFE_GATE_NOPT_UNKNOWN[@]}" combos mask bit ok=1 abbrev_seen=0 first=""
    local -a unk=("${SAFE_GATE_NOPT_UNKNOWN[@]}") unk_at=("${SAFE_GATE_NOPT_UNKNOWN_AT[@]}") unk_abbrev=("${SAFE_GATE_NOPT_UNKNOWN_ABBREV[@]}")
    for bit in "${unk_abbrev[@]}"; do (( bit )) && abbrev_seen=1; done
    shown="$(safe_gate_nopt_show_name "${unk[0]}")"
    if (( count > 4 )); then
      safe_gate_err "safe: BLOCKED npm — the command has ${count} options whose names the gate does not know exactly (the first is '${shown}'); too many to read both ways; to allow: pass the settings in the environment (npm_config_<name>=<value>) or use the full names npm defines, then retry; details: safe explain"
      return 100
    fi
    combos=$((1 << count))
    local -a base=() apart=()
    for (( mask=0; mask<combos && ok; mask++ )); do
      apart=()
      i=0
      for arg in "$@"; do
        i=$((i + 1))
        local hit=0 u
        for (( u=0; u<count; u++ )); do
          if [[ "${unk_at[u]}" == "${i}" && "${arg}" == "${unk[u]}" ]]; then
            hit=1
            # bit u of the mask: this option's value is a separate argument
            if (( (mask >> u) & 1 )); then apart+=("${arg%%=*}" "${arg#*=}"); else apart+=("${arg}"); fi
            break
          fi
        done
        (( hit )) || apart+=("${arg}")
      done
      # the readings are made with exact names only: the option is the one written, never one of the abbreviations
      local SAFE_GATE_NOPT_EXACT=1
      safe_gate_nopt_parse "${apart[@]}"
      local word="${SAFE_GATE_NOPT_REMAIN[0]-}"
      if (( mask == 0 )); then first="${word}"; fi
      if [[ "${word}" != "${first}" ]] || { [[ -n "${word}" ]] && safe_gate_npm_subcommand_class "${word}" >/dev/null 2>&1; }; then ok=0; fi
    done
    if (( ! ok )); then
      if (( abbrev_seen )); then
        # the full name, when exactly one option begins with the text; else the option's full name, without a guess
        local abbr_text="${unk[0]%%=*}" abbr_full="" abbr_k abbr_n=0 full_way
        abbr_text="${abbr_text#"${abbr_text%%[!-]*}"}"
        while [[ "${abbr_text,,}" == no-* ]]; do abbr_text="${abbr_text:3}"; done
        if [[ "${abbr_text}" =~ ^[A-Za-z0-9_.-]+$ ]]; then
          for abbr_k in "${!SAFE_GATE_NOPT_FLAGS[@]}"; do
            [[ "${abbr_k}" == "${abbr_text}"* ]] && { abbr_full="${abbr_k}"; abbr_n=$((abbr_n + 1)); }
          done
        fi
        if (( abbr_n == 1 )); then full_way="--${abbr_full}=<value>"; else full_way="the option's full name with its value attached (--<name>=<value>)"; fi
        safe_gate_err "safe: BLOCKED npm — the option '${shown}' is an abbreviation (or a name the gate does not know exactly), and the value after its '=' may be npm's argument or the option's depending on the npm version, with a command that differs or is one the gate audits; to allow: write ${full_way}, then retry; details: safe explain"
      else
        local uname="${unk[0]%%=*}"
        uname="${uname#"${uname%%[!-]*}"}"
        if [[ "${uname}" =~ ^[A-Za-z0-9_.-]+$ ]]; then
          safe_gate_err "safe: BLOCKED npm — the option '${shown}' is not one the gate knows, so the value after its '=' may be npm's argument or the option's, and the command differs or is one the gate audits; to allow: pass the setting in the environment instead (npm_config_${uname//-/_}=<value> npm …), which npm reads as the same configuration, or drop the option; details: safe explain"
        else
          safe_gate_err "safe: BLOCKED npm — the option '${shown}' is not one the gate knows, so the value after its '=' may be npm's argument or the option's, and the command differs or is one the gate audits; to allow: pass the setting in the environment instead (npm_config_<name>=<value> npm …), or drop the option; details: safe explain"
        fi
      fi
      return 100
    fi
  fi
  safe_gate_npm_variant_check "$@"
  return $?
}

# Emits the npm 12 dispatch snapshot as `command<TAB>name` and
# `alias<TAB>key<TAB>target` records for the hermetic and live drift guards.
safe_gate_npm_dispatch_snapshot() {
  local command pair
  for command in "${SAFE_GATE_NPM_COMMANDS[@]}"; do
    printf 'command\t%s\n' "${command}"
  done
  for pair in "${SAFE_GATE_NPM_ALIASES[@]}"; do
    printf 'alias\t%s\t%s\n' "${pair%%=*}" "${pair#*=}"
  done
}

# Emits the target of an exact npm alias map lookup. A nonzero return means the
# token is not an alias key; callers must preserve that distinction because an
# exact non-gated alias takes priority over a possible prefix match.
safe_gate_npm_alias_target() {
  local token="$1" pair
  for pair in "${SAFE_GATE_NPM_ALIASES[@]}"; do
    [[ "${pair%%=*}" == "${token}" ]] || continue
    printf '%s' "${pair#*=}"
    return 0
  done
  return 1
}

# npm currently maps aliases directly to canonical commands, but retain a
# bounded dereference loop so the snapshot remains correct if a future map
# chains aliases. A cycle is a broken snapshot, not a passthrough grant.
safe_gate_npm_deref_alias() {
  local target="$1" next i
  for (( i=0; i<${#SAFE_GATE_NPM_ALIASES[@]}; i++ )); do
    if next="$(safe_gate_npm_alias_target "${target}")"; then
      target="${next}"
    else
      printf '%s' "${target}"
      return 0
    fi
  done
  return 1
}

# Emits a canonical gated lane for an npm command target. `ci` is deliberately
# separate because it takes no package argv; lockdiff is stricter than the
# ordinary install lane and retains its existing projection API.
safe_gate_npm_target_class() {
  case "$1" in
    install) printf '%s' install ;;
    ci) printf '%s' ci ;;
    # The install-test families run the project's test phase after the install: they are
    # classified apart from install and ci (the lane does not own them; they keep today's gate).
    install-test) printf '%s' install-test ;;
    install-ci-test) printf '%s' install-ci-test ;;
    update) printf '%s' update ;;
    exec) printf '%s' exec ;;
    dedupe|prune) printf '%s' lockdiff ;;
    # Verbs that can rebuild or reinstall a dependency without being a gated install route
    # (ticket 1693): routed for script-policy enforcement only (no scan, no audit, no lane).
    rebuild|edit|link|patch|uninstall|audit) printf '%s' script-hold ;;
    # Script-approval commands (npm 11.17+/12): writing forms require operator-terminal confirmation.
    install-scripts|approve-scripts|deny-scripts) printf '%s' scripts-policy ;;
    *) return 1 ;;
  esac
}

# npm's cmd-list normalizes every uppercase letter to `-` plus its lowercase
# form before exact command, alias, and abbreviation dispatch. Classification
# must mirror that normalization, but callers deliberately keep the original
# argv token for every path that reaches the real npm delegate.
safe_gate_npm_normalize_subcommand() {
  local token="$1" normalized="" char i
  local LC_ALL=C

  for (( i=0; i<${#token}; i++ )); do
    char="${token:i:1}"
    case "${char}" in
      [A-Z]) normalized+="-${char,,}" ;;
      *) normalized+="${char}" ;;
    esac
  done
  printf '%s' "${normalized}"
}

# Classifies npm's normalized first command token. Exact aliases are resolved
# first over the FULL alias map, preserving npm's own priority (for example
# `c` remains config rather than a ci prefix). For non-alias tokens, npm
# accepts a two-character-or-longer unique prefix of canonical commands and
# alias keys. We conservatively route any such gated candidate. The original
# token is delegated unchanged on every path that reaches delegation, but safe
# may refuse a gated-looking ambiguous invocation before npm can report it.
#
# Multiple gated candidates use this precedence: ci (no package argv), then
# lockdiff (projection), then install, update, and exec. Today collisions are
# confined to equivalent or stricter lanes; the ordering keeps a new collision
# from becoming a passthrough.
safe_gate_npm_subcommand_class() {
  local token="" target="" candidate="" pair="" class=""
  token="$(safe_gate_npm_normalize_subcommand "$1")"

  if target="$(safe_gate_npm_alias_target "${token}")"; then
    target="$(safe_gate_npm_deref_alias "${target}")" || return 1
    safe_gate_npm_target_class "${target}"
    return $?
  fi

  if safe_gate_npm_target_class "${token}"; then
    return 0
  fi

  (( ${#token} >= 2 )) || return 1
  for class in ci lockdiff install update install-test install-ci-test exec script-hold scripts-policy; do
    for candidate in "${SAFE_GATE_NPM_COMMANDS[@]}"; do
      [[ "${candidate}" == "${token}"* ]] || continue
      target="$(safe_gate_npm_deref_alias "${candidate}")" || return 1
      [[ "$(safe_gate_npm_target_class "${target}")" == "${class}" ]] && {
        printf '%s' "${class}"
        return 0
      }
    done
    for pair in "${SAFE_GATE_NPM_ALIASES[@]}"; do
      candidate="${pair%%=*}"
      [[ "${candidate}" == "${token}"* ]] || continue
      target="$(safe_gate_npm_deref_alias "${candidate}")" || return 1
      [[ "$(safe_gate_npm_target_class "${target}")" == "${class}" ]] && {
        printf '%s' "${class}"
        return 0
      }
    done
  done
  return 1
}

# Composer's command list snapshot. The gate does not run `composer list` on
# an install path: it can load project/global config before safe has audited
# it. The live oracle compares this refusal boundary against the real command
# list so a Composer upgrade cannot silently make an exact command refuse.
SAFE_GATE_COMPOSER_COMMANDS=(
  about archive audit browse bump check-platform-reqs clear-cache completion
  config create-project depends diagnose dump-autoload exec fund global help
  init install licenses list outdated policy prohibits reinstall remove
  repository require run-script search self-update show status suggests update
  validate
)

safe_gate_composer_normalize_token() {
  local LC_ALL=C
  printf '%s' "${1,,}"
}

safe_gate_composer_is_exact_command() {
  local token command
  token="$(safe_gate_composer_normalize_token "$1")"
  for command in "${SAFE_GATE_COMPOSER_COMMANDS[@]}"; do
    [[ "${command}" == "${token}" ]] && return 0
  done
  return 1
}

# Composer is intentionally canonical-or-refuse for the gated surface. The
# operator does not use aliases or Symfony abbreviations, and passing them
# through would let an evolving command table bypass audit. Exact non-gated
# Composer commands remain passthrough; the live oracle guards that boundary.
safe_gate_composer_subcommand_class() {
  local token
  token="$(safe_gate_composer_normalize_token "$1")"
  case "${token}" in
    install) printf '%s' install; return 0 ;;
    update) printf '%s' update; return 0 ;;
    require) printf '%s' require; return 0 ;;
    # reinstall re-fetches the locked tree, so it audits as an install-class
    # project scan. create-project fetches a named root package and gets its
    # own class (its positional grammar differs from require — only the first
    # positional is a package).
    reinstall) printf '%s' install; return 0 ;;
    create-project) printf '%s' create-project; return 0 ;;
    *) return 1 ;;
  esac
}

# Returns the canonical gated spelling that an alias or prefix must use. This
# deliberately runs only after the exact command check: `init` must not refuse
# merely because it starts with `in`.
safe_gate_composer_noncanonical_target() {
  local token candidate
  token="$(safe_gate_composer_normalize_token "$1")"
  [[ -n "${token}" ]] || return 1
  safe_gate_composer_is_exact_command "${token}" && return 1

  case "${token}" in
    i) printf '%s' install; return 0 ;;
    u|upgrade) printf '%s' update; return 0 ;;
    r) printf '%s' require; return 0 ;;
  esac

  # reinstall and create-project are gated too, so their abbreviations must
  # refuse rather than pass through — `composer creat vendor/pkg` expands in
  # Symfony and would otherwise fetch unaudited. Exact commands short-circuit
  # above, so adding them here cannot false-refuse a built-in (live oracle
  # guards this). require precedes reinstall so the ambiguous `re` keeps its
  # existing canonical hint.
  for candidate in install update require upgrade global reinstall create-project; do
    [[ "${candidate}" == "${token}"* ]] || continue
    case "${candidate}" in
      upgrade) printf '%s' update ;;
      *) printf '%s' "${candidate}" ;;
    esac
    return 0
  done
  return 1
}

# The global proxy itself is canonical-only. Keep recognition beside the
# option walk: the proxy, nested command, package boundary, first working
# directory, and project scan set are one result rather than independently
# re-parsed routing facts.
safe_gate_composer_is_global_proxy() {
  [[ "$(safe_gate_composer_normalize_token "$1")" == global ]]
}

# Composer/Symfony application switches from `composer global --help`. The
# working-dir value option is handled separately because Symfony's
# getParameterOption() selects its FIRST occurrence across the whole argv.
safe_gate_composer_application_boolean() {
  case "$1" in
    -h|--help|-q|--quiet|-V|--version|--ansi|--no-ansi|-n|--no-interaction|--profile|--no-plugins|--no-scripts|--no-cache|-v|-vv|-vvv|--verbose)
      return 0 ;;
    *) return 1 ;;
  esac
}

# PHP treats only a non-empty string other than "0" as truthy. Composer's
# Factory::getHomeDir uses PHP truthiness for home-related environment values.
safe_gate_composer_php_truthy() {
  [[ -n "$1" && "$1" != "0" ]]
}

# Mirrors the installed Composer Factory::getHomeDir without running a second
# Composer process (a config query writes config/auth and cache files before
# the audit). This fleet is Unix-only, and the installed source has its XDG
# branch disabled, so its order is truthy COMPOSER_HOME then normalized
# HOME/.composer. No platform-shaped environment variable selects this target.
safe_gate_composer_global_home() {
  local home="$(safe_caller_val COMPOSER_HOME)"
  if safe_gate_composer_php_truthy "${home}"; then
    printf '%s' "${home}"
    return 0
  fi

  home="$(safe_caller_home)"
  safe_gate_composer_php_truthy "${home}" || return 1
  home="${home//\\//}"
  while [[ "${home}" == */ ]]; do home="${home%/}"; done
  printf '%s/.composer' "${home%/}"
}

safe_gate_composer_path_is_absolute() {
  case "$1" in
    /*) return 0 ;;
    *) return 1 ;;
  esac
}

safe_gate_composer_resolve_path() {
  local path="$1" base="$2"
  [[ -n "${path}" ]] || return 1
  case "${path}" in
    /*) printf '%s' "${path}" ;;
    *) printf '%s/%s' "${base%/}" "${path}" ;;
  esac
}

safe_gate_composer_add_scan_target() {
  local target="$1" seen
  [[ -n "${target}" ]] || return 0
  for seen in "${SAFE_GATE_COMPOSER_SCAN_TARGETS[@]}"; do
    [[ "${seen}" == "${target}" ]] && return 0
  done
  SAFE_GATE_COMPOSER_SCAN_TARGETS+=("${target}")
}

safe_gate_composer_set_noncanonical_refusal() {
  local token="$1" canonical nested_global="$3"
  canonical="$(safe_gate_composer_normalize_token "$2")"
  SAFE_GATE_COMPOSER_REFUSE_TOKEN="${token}"
  case "${canonical}" in
    global)
      SAFE_GATE_COMPOSER_REFUSE_HINT='composer global <command>'
      ;;
    *)
      if (( nested_global )); then
        SAFE_GATE_COMPOSER_REFUSE_HINT="composer global ${canonical}"
      else
        SAFE_GATE_COMPOSER_REFUSE_HINT="composer ${canonical}"
      fi
      ;;
  esac
  if (( nested_global )); then
    SAFE_GATE_COMPOSER_SCRIPT_HINT="composer global run-script ${token}"
  else
    SAFE_GATE_COMPOSER_SCRIPT_HINT="composer run-script ${token}"
  fi
}

# One composer routing pass. For a recognized global proxy it records all
# routing facts needed by install, update, and require: the nested class,
# package boundary, first effective --working-dir, and every project to scan.
# It deliberately leaves ordinary non-global routing to safe_gate_route so
# behavior outside the global lane remains byte-for-byte compatible.
safe_gate_composer_route() {
  local -a args=("$@")
  local arg next="" first="" nested="" canonical="" home="" base="" target=""
  local i nested_idx=-1 options_ended=0 is_global=0

  SAFE_GATE_TOOL="composer"
  SAFE_GATE_COMPOSER_IS_GLOBAL=0
  SAFE_GATE_COMPOSER_SUBCMD=""
  SAFE_GATE_COMPOSER_CLASS=""
  SAFE_GATE_COMPOSER_PACKAGE_ARGS=()
  SAFE_GATE_COMPOSER_WORKING_DIR=""
  SAFE_GATE_COMPOSER_HAS_WORKING_DIR=0
  SAFE_GATE_COMPOSER_SCAN_TARGETS=()
  SAFE_GATE_COMPOSER_BADFLAG=""
  SAFE_GATE_COMPOSER_REFUSE_TOKEN=""
  SAFE_GATE_COMPOSER_REFUSE_HINT=""
  SAFE_GATE_COMPOSER_SCRIPT_HINT=""
  safe_gate_scan_target_flags composer "$@"

  for (( i=0; i<${#args[@]}; i++ )); do
    arg="${args[$i]}"
    if (( options_ended )); then
      if [[ -z "${first}" ]]; then
        first="${arg}"
        safe_gate_composer_is_global_proxy "${first}" && is_global=1
      elif (( is_global )) && [[ -z "${nested}" ]]; then
        nested="${arg}"; nested_idx=${i}
      fi
      continue
    fi

    case "${arg}" in
      --)
        options_ended=1
        continue
        ;;
      --working-dir|-d)
        if (( i + 1 >= ${#args[@]} )); then
          if (( is_global )) && [[ -z "${nested}" ]]; then
            SAFE_GATE_COMPOSER_BADFLAG="${arg}"
            return 2
          fi
          continue
        fi
        if (( SAFE_GATE_COMPOSER_HAS_WORKING_DIR == 0 )); then
          SAFE_GATE_COMPOSER_WORKING_DIR="${args[$((i + 1))]}"
          SAFE_GATE_COMPOSER_HAS_WORKING_DIR=1
        fi
        i=$((i + 1))
        continue
        ;;
      --working-dir=*)
        if (( SAFE_GATE_COMPOSER_HAS_WORKING_DIR == 0 )); then
          SAFE_GATE_COMPOSER_WORKING_DIR="${arg#*=}"
          SAFE_GATE_COMPOSER_HAS_WORKING_DIR=1
        fi
        continue
        ;;
      -d?*)
        if (( SAFE_GATE_COMPOSER_HAS_WORKING_DIR == 0 )); then
          SAFE_GATE_COMPOSER_WORKING_DIR="${arg#-d}"
          SAFE_GATE_COMPOSER_HAS_WORKING_DIR=1
        fi
        continue
        ;;
      -*)
        if [[ -z "${first}" ]] || { (( is_global )) && [[ -z "${nested}" ]]; }; then
          if safe_gate_composer_application_boolean "${arg}"; then
            next="${args[$((i + 1))]:-}"
            case "${next,,}" in
              true|false) i=$((i + 1)) ;;
            esac
          elif [[ "${arg}" == --*=* || "${arg}" == -*=* ]]; then
            : # Equals form cannot consume the later nested command.
          else
            SAFE_GATE_COMPOSER_BADFLAG="${arg}"
            return 2
          fi
        fi
        continue
        ;;
      *)
        if [[ -z "${first}" ]]; then
          first="${arg}"
          safe_gate_composer_is_global_proxy "${first}" && is_global=1
        elif (( is_global )) && [[ -z "${nested}" ]]; then
          nested="${arg}"; nested_idx=${i}
        fi
        ;;
    esac
  done

  if (( is_global == 0 )); then
    safe_gate_route composer "$@" || return $?
    # safe_gate_route (via safe_gate_scan_target_flags) records --working-dir/-d
    # into SAFE_GATE_PROJECT_DIR LAST-wins and misses the glued -dvalue form
    # entirely. Composer resolves working-dir FIRST-wins (Symfony ArgvInput's
    # getParameterOption), which the routing loop above already captured in
    # SAFE_GATE_COMPOSER_WORKING_DIR for every form. Make that authoritative so
    # the effective project dir — the scan target AND the --project-dir threaded
    # to safe-audit — matches the directory Composer actually enters, including
    # when the command repeats the option (`--working-dir=A --working-dir=B`).
    if (( SAFE_GATE_COMPOSER_HAS_WORKING_DIR )); then
      SAFE_GATE_PROJECT_DIR="${SAFE_GATE_COMPOSER_WORKING_DIR}"
    fi
    SAFE_GATE_COMPOSER_SUBCMD="${SAFE_GATE_SUBCMD}"
    if canonical="$(safe_gate_composer_noncanonical_target "${SAFE_GATE_SUBCMD}")"; then
      safe_gate_composer_set_noncanonical_refusal "${SAFE_GATE_SUBCMD}" "${canonical}" 0
      return 4
    fi
    SAFE_GATE_COMPOSER_CLASS="$(safe_gate_composer_subcommand_class "${SAFE_GATE_SUBCMD}")" || SAFE_GATE_COMPOSER_CLASS=""
    SAFE_GATE_COMPOSER_PACKAGE_ARGS=("${@:SAFE_GATE_SUBCMD_IDX+1}")
    return 0
  fi

  SAFE_GATE_COMPOSER_IS_GLOBAL=1
  SAFE_GATE_COMPOSER_SUBCMD="${nested}"
  if canonical="$(safe_gate_composer_noncanonical_target "${nested}")"; then
    safe_gate_composer_set_noncanonical_refusal "${nested}" "${canonical}" 1
    return 4
  fi
  SAFE_GATE_COMPOSER_CLASS="$(safe_gate_composer_subcommand_class "${nested}")" || SAFE_GATE_COMPOSER_CLASS=""
  SAFE_GATE_SUBCMD="${nested}"
  SAFE_GATE_SUBCMD_IDX=$((nested_idx + 1))
  (( nested_idx >= 0 )) && SAFE_GATE_COMPOSER_PACKAGE_ARGS=("${args[@]:nested_idx+1}")

  case "${SAFE_GATE_COMPOSER_CLASS}" in
    install|update|require)
      if (( SAFE_GATE_COMPOSER_HAS_WORKING_DIR )) && \
          ! safe_gate_composer_path_is_absolute "${SAFE_GATE_COMPOSER_WORKING_DIR}"; then
        return 5
      fi
      home="$(safe_gate_composer_global_home)" || return 3
      base="${PWD}"
      target=""
      if (( SAFE_GATE_COMPOSER_HAS_WORKING_DIR )); then
        target="$(safe_gate_composer_resolve_path "${SAFE_GATE_COMPOSER_WORKING_DIR}" "${PWD}")" || target=""
        [[ -n "${target}" ]] && base="${target}"
        # The shared source accumulator is deliberately last-wins for ordinary
        # composer routes. Global Symfony parsing is first-wins, so its single
        # routing result overrides that value before package checks run.
        SAFE_GATE_PROJECT_DIR="${SAFE_GATE_COMPOSER_WORKING_DIR}"
      fi
      safe_gate_composer_add_scan_target "$(safe_gate_composer_resolve_path "${home}" "${base}" || true)"
      if (( SAFE_GATE_COMPOSER_HAS_WORKING_DIR )); then
        safe_gate_composer_add_scan_target "${target}"
      fi
      ;;
  esac
  return 0
}

# Over-scan global routing targets: every existing directory is preflighted,
# even before it has composer metadata. A nonexistent target contributes
# nothing while other selected targets remain protected.
#
# Each target is entered with PHYSICAL cd (`cd -P`) to match Composer's
# chdir(), exactly as the non-global helpers do: a bare `cd` collapses
# `symlink/..` lexically and would scan a different physical directory than the
# one Composer resolves. `2>/dev/null` keeps an unenterable target's refusal to
# the single BLOCKED stderr line below (no bare `cd:` diagnostic ahead of it).
safe_gate_composer_scan_targets() {
  local target scan_rc
  for target in "${SAFE_GATE_COMPOSER_SCAN_TARGETS[@]}"; do
    [[ -d "${target}" ]] || continue
    (
      cd -P -- "${target}" 2>/dev/null || exit 125
      safe_gate_scan_project
    )
    scan_rc=$?
    if (( scan_rc == 125 )); then
      safe_gate_err "safe: BLOCKED composer global — cannot enter the selected project for audit; repair its directory permissions, then retry; details: safe explain"
      return 100
    fi
    (( scan_rc == 0 )) || return "${scan_rc}"
  done
  return 0
}

# Non-global install-class scanning honors Composer's effective --working-dir/-d
# the way the global lane honors its selected projects: routing recorded the
# target in SAFE_GATE_PROJECT_DIR (every form — `-d value`, `-dvalue`,
# `--working-dir[=]value`), so presence detection and the project scan run
# THERE, not against the process cwd. With no working-dir the effective
# directory is the cwd and every cd below is a no-op, keeping the ordinary
# `composer install` path byte-for-byte unchanged.
safe_gate_composer_effective_project_dir() {
  local dir="${SAFE_GATE_PROJECT_DIR:-}"
  if [[ -n "${dir}" ]]; then
    safe_gate_composer_resolve_path "${dir}" "${PWD}"
  else
    printf '%s' "${PWD}"
  fi
}

# Presence in the effective project dir. Exit 0 = a project to scan, OR an
# existing-but-unenterable dir (so the scan step below fails closed instead of
# silently skipping a target we could not read); exit 1 = nothing to scan (dir
# absent, or readable with no composer.json/composer.lock).
#
# With no working-dir the check runs in place — no subshell, byte-for-byte the
# old cwd behavior. With one it enters the target with PHYSICAL cd (`cd -P`) to
# match Composer's chdir(): a bare `cd` collapses `symlink/..` lexically and
# would inspect a different directory than the one Composer resolves.
safe_gate_composer_project_present_effective() {
  local dir present_rc
  [[ -n "${SAFE_GATE_PROJECT_DIR:-}" ]] || { safe_gate_composer_project_present; return $?; }
  dir="$(safe_gate_composer_effective_project_dir)"
  [[ -d "${dir}" ]] || return 1
  ( cd -P -- "${dir}" 2>/dev/null || exit 2; safe_gate_composer_project_present )
  present_rc=$?
  (( present_rc == 2 )) && return 0
  return "${present_rc}"
}

# Scan the effective project dir. A dir that exists but cannot be entered is
# audit-infrastructure breakage, not a clean tree: refuse (exit 100) rather than
# delegate unaudited, mirroring the global scan-targets guard.
#
# The scan runs in place — no subshell — when there is no working-dir OR no
# scanner: that keeps the ordinary cwd path byte-for-byte AND preserves
# safe_gate_scan_project's once-per-process "missing audit" warning state
# (SAFE_GATE_WARNED_MISSING), which a subshell would discard. Only a real scan
# in a distinct working-dir enters it (PHYSICAL cd, matching Composer's chdir).
safe_gate_composer_scan_effective() {
  local dir scan_rc
  if [[ -z "${SAFE_GATE_PROJECT_DIR:-}" ]] || ! safe_gate_audit_available; then
    safe_gate_scan_project
    return $?
  fi
  dir="$(safe_gate_composer_effective_project_dir)"
  (
    cd -P -- "${dir}" 2>/dev/null || exit 125
    safe_gate_scan_project
  )
  scan_rc=$?
  if (( scan_rc == 125 )); then
    safe_gate_err "safe: BLOCKED composer — cannot enter the --working-dir project for audit; repair its directory permissions, then retry; details: safe explain"
    return 100
  fi
  return "${scan_rc}"
}

# Update-family subcommands resolve in-range instead of to the dist-tag; the
# audit needs to know which semantics apply to resolve the real target. npm's
# widened dispatch must use its single classifier; other tools retain their
# existing literal routing semantics.
safe_gate_audit_op() {
  local npm_class="" composer_token=""
  if [[ "${SAFE_GATE_TOOL:-}" == "npm" ]]; then
    npm_class="$(safe_gate_npm_subcommand_class "${SAFE_GATE_SUBCMD:-}")" || npm_class=""
    [[ "${npm_class}" == "update" ]] && { printf '%s' update; return 0; }
    printf '%s' install
    return 0
  fi
  if [[ "${SAFE_GATE_TOOL:-}" == "composer" ]]; then
    composer_token="$(safe_gate_composer_normalize_token "${SAFE_GATE_SUBCMD:-}")"
    [[ "${composer_token}" == update ]] && { printf '%s' update; return 0; }
    printf '%s' install
    return 0
  fi
  case "${SAFE_GATE_SUBCMD:-}" in
    update|u|up|upgrade|udpate) printf '%s' "update" ;;
    *) printf '%s' "install" ;;
  esac
}

# Persistent record of install-gate decisions, mirroring safe-run's audit_log
# field format (ts | runner | pkg | tier | context | decision | extra).
safe_gate_audit_log() {
  local ecosystem="$1" package="$2" decision="$3" extra="${4:-}"
  local data_dir="${SAFE_ROOT_RUN_DATA}"
  local context="non-tty"
  safe_gate_operator_terminal && context="interactive"
  mkdir -p "${data_dir}" 2>/dev/null || return 0
  local line
  line="$(date -Iseconds) | install:${ecosystem} | ${package} | GATE | ${context} | ${decision}${extra:+ | ${extra}}"
  printf '%s\n' "${line//[$'\r\n']/ }" >> "${data_dir}/audit.log" 2>/dev/null || true
}

# ---------------------------------------------------------------------------
# Offline / allow fallbacks
# ---------------------------------------------------------------------------

# One root, one store (ticket 1682, B2): the run directory under the configuration root of the record the dispatcher read. There is no second, canonical store to compare a redirected one with and
# nothing to bless: a variable that names another directory is not read, and what is granted in that directory is not honoured.
safe_gate_run_config_dir() { printf '%s' "${SAFE_ROOT_RUN_CONFIG}"; }
safe_gate_trust_store_file() { printf '%s/%s' "${SAFE_ROOT_RUN_CONFIG}" "$1"; }

safe_gate_split_spec() {
  local spec="$1"
  local name version

  if [[ "${spec}" == @*/*@* ]]; then
    name="${spec%@*}"
    version="${spec##*@}"
  elif [[ "${spec}" == *@* && "${spec}" != @* ]]; then
    name="${spec%@*}"
    version="${spec##*@}"
  else
    name="${spec}"
    version="latest"
  fi

  printf '%s\t%s\n' "${name}" "${version}"
}

safe_gate_known_matches() {
  local package="$1"
  local ecosystem="$2"
  local known_file name version entry ttl_days entry_epoch now_epoch

  # install-known entries are keyed by the canonical resolver ecosystem
  # (safe-audit normalizes at check entry); the gate speaks tool labels.
  case "${ecosystem}" in
    cargo) ecosystem="rust" ;;
    composer) ecosystem="php" ;;
    pip|uv) ecosystem="python" ;;
  esac

  command -v jq >/dev/null 2>&1 || return 1
  known_file="$(safe_gate_run_config_dir)/install-known.json"
  [[ -r "${known_file}" ]] || return 1

  IFS=$'\t' read -r name version <<< "$(safe_gate_split_spec "${package}")"
  [[ -n "${name}" && -n "${version}" && "${version}" != "latest" ]] || return 1

  # Only GO evidence may satisfy the offline fallback — a tolerated-WARN
  # record is not clean evidence (PR#29 review finding 5). A GO whose only
  # advisories are below high qualifies deliberately (2026-10-12 ruling):
  # that signal was evaluated and ruled non-gating, not missing; its
  # recorded reasons (osv_below_high_only) keep the distinction auditable.
  # The source identity (implicit-default vs explicit:<set>, delta-3
  # finding 5) must be byte-identical to what safe-audit's receipt writer
  # recorded; the derivation (argv + env + rc precedence, per ecosystem) is
  # centralized in safe-audit — ask it instead of mirroring (delta-4
  # findings 3.2 and N1). Local-only plumbing, no network. No identity ->
  # fail closed: stale evidence never applies without a trustworthy match.
  #
  # A disabled reuse path must not be invisible: silently never reusing
  # evidence looks like flaky refusals, so the failure says so once, on
  # stderr, without changing the fail-closed outcome (same principle as the
  # Socket-outage ruling).
  if ! safe_gate_audit_available; then
    safe_gate_err "safe gate: effective-sources unavailable — stale-evidence reuse disabled, run safe doctor"
    return 1
  fi
  local -a es_args=("${name}" --ecosystem "${ecosystem}")
  [[ -n "${SAFE_GATE_REGISTRY:-}" ]] && es_args+=(--registry "${SAFE_GATE_REGISTRY}")
  [[ -n "${SAFE_GATE_INSTALLER:-}" ]] && es_args+=(--installer "${SAFE_GATE_INSTALLER}")
  [[ -n "${SAFE_GATE_PROJECT_DIR:-}" ]] && es_args+=(--project-dir "${SAFE_GATE_PROJECT_DIR}")
  [[ -n "${SAFE_GATE_NPM_USERCONFIG:-}" ]] && es_args+=(--npm-userconfig "${SAFE_GATE_NPM_USERCONFIG}")
  [[ -n "${SAFE_GATE_NPM_GLOBALCONFIG:-}" ]] && es_args+=(--npm-globalconfig "${SAFE_GATE_NPM_GLOBALCONFIG}")
  local current_source
  if ! current_source="$("${SAFE_GATE_AUDIT_EXE}" effective-sources "${es_args[@]}" 2>/dev/null)" \
     || [[ -z "${current_source}" ]]; then
    safe_gate_err "safe gate: effective-sources unavailable — stale-evidence reuse disabled, run safe doctor"
    return 1
  fi
  entry="$(jq -r --arg k "${ecosystem}:${name}" --arg v "${version}" --arg src "${current_source}" \
    '.packages[$k] | select(.version == $v and .verdict == "GO" and ((.source // "implicit-default") == $src)) | .first_allowed // empty' "${known_file}" 2>/dev/null || true)"
  [[ -n "${entry}" ]] || return 1

  ttl_days="$(jq -r '.install.auto_allow_ttl_days // 30' \
    "$(safe_gate_run_config_dir)/config.json" 2>/dev/null || printf '30')"
  [[ "${ttl_days}" =~ ^[0-9]+$ ]] || ttl_days=30
  entry_epoch="$(date -d "${entry}" +%s 2>/dev/null || true)"
  [[ -n "${entry_epoch}" ]] || return 1
  now_epoch="$(date +%s)"
  (( now_epoch - entry_epoch <= ttl_days * 86400 ))
}

# Grant-time spellings (py|uv|pipx…) and audit-time spellings (python) must
# compare equal, or an operator grant goes silently inert.
safe_gate_canonical_eco() {
  case "$1" in
    py|python|uv|pipx|pypi) printf 'python' ;;
    npm|bun) printf 'npm' ;;
    *) printf '%s' "$1" ;;
  esac
}

safe_gate_host_allow_matches() {
  local package="$1"
  local ecosystem="$2"
  local host_allow_file name version entry_version entry_ecosystem

  command -v jq >/dev/null 2>&1 || return 1

  host_allow_file="$(safe_gate_trust_store_file host-allow.json)"
  [[ -r "${host_allow_file}" ]] || return 1

  IFS=$'\t' read -r name version <<< "$(safe_gate_split_spec "${package}")"
  [[ -n "${name}" && -n "${version}" && "${version}" != "latest" ]] || return 1

  entry_version="$(jq -r --arg p "${name}" '.packages[$p].version // empty' "${host_allow_file}" 2>/dev/null || true)"
  entry_ecosystem="$(jq -r --arg p "${name}" '.packages[$p].ecosystem // "npm"' "${host_allow_file}" 2>/dev/null || true)"

  [[ "${entry_version}" == "${version}" ]] || return 1
  # Only grantable ecosystems are matchable: hand-edited entries for
  # unsupported ecosystems carry no authority (review PR#61 F3).
  local canon_eco
  canon_eco="$(safe_gate_canonical_eco "${ecosystem}")"
  case "${canon_eco}" in npm|python) ;; *) return 1 ;; esac
  [[ "$(safe_gate_canonical_eco "${entry_ecosystem}")" == "${canon_eco}" ]]
}

# ---------------------------------------------------------------------------
# scripts-allow: operator-reviewed lifecycle-script grants (exact identity)
# ---------------------------------------------------------------------------

safe_gate_scripts_allow_file() {
  printf '%s' "$(safe_gate_trust_store_file scripts-allow.json)"
}

# Prints the granted version for a package name; fails when none.
safe_gate_scripts_allow_version() {
  local name="$1" file version
  command -v jq >/dev/null 2>&1 || return 1
  file="$(safe_gate_scripts_allow_file)"
  [[ -r "${file}" ]] || return 1
  version="$(jq -r --arg p "${name}" \
    '.packages[$p] | select((.ecosystem // "npm") == "npm") | .version // empty' \
    "${file}" 2>/dev/null || true)"
  [[ -n "${version}" ]] || return 1
  printf '%s' "${version}"
}

# Trimmed lowercase value test for npm boolean environment variables.
safe_gate_npm_env_val_eq() {
  local want="$1" v="$2"
  v="${v#"${v%%[![:space:]]*}"}"
  v="${v%"${v##*[![:space:]]}"}"
  [[ "${v,,}" == "${want}" ]]
}

# The environment variables, besides npm_config_* and HOME, from which npm's
# configuration loader (@npmcli/config lib/index.js: loadGlobalPrefix) selects
# where it reads configuration files: PREFIX picks the global prefix (etc/npmrc)
# and DESTDIR is prepended to it. Single source shared by the project lane's
# selector refusal (safe_gate_lane_env_selectors) and the operator ignore-scripts
# question (safe_gate_npm_operator_ignore_scripts).
safe_gate_npm_config_env_selectors() {
  printf '%s\n' PREFIX DESTDIR
}

# Scrub inherited widening npm script-policy env from THIS process while
# preserving a caller's narrowing values (ignore_scripts=true,
# dangerously_allow_all_scripts=false, strict_allow_scripts=true; ticket 1693).
# For the three boolean names, a narrowing value is kept in the canonical
# lower-case underscore spelling (safe_delegate_set) and every other spelling
# is removed; a widening value is removed and recorded in
# SAFE_GATE_NPM_SCRUBBED_WIDENING; when two spellings of one name disagree, the
# narrowing one wins. Empty/whitespace values (ignored by npm) are removed
# silently. allow_scripts is a list: any non-empty value widens.
# npm accepts npm_config_* keys in any case and with hyphen or underscore
# spellings; hyphenated names are not valid shell identifiers and cannot be
# unset from bash, so they are recorded in SAFE_GATE_ENV_SCRUB and stripped at
# exec time via env -u (safe_gate_exec_real). Must run in the process that will
# exec the delegate — a subshell's scrub dies with the subshell.
# Sets:
#   SAFE_GATE_NPM_SCRUBBED_WIDENING        names whose widening values were removed
#   SAFE_GATE_NPM_ENV_IGNORE_SCRIPTS_TRUE  1 when caller's env narrowed ignore-scripts=true
safe_gate_npm_scrub_script_env() {
  SAFE_GATE_ENV_SCRUB=()
  SAFE_GATE_NPM_SCRUBBED_WIDENING=()
  SAFE_GATE_NPM_ENV_IGNORE_SCRIPTS_TRUE=0
  local narrow_dangerously=0 narrow_strict=0
  local env_name env_val
  local -A seen_widen=()
  _safe_gate_scrub_one_script_env() {
    local name="$1" val="$2" in_caller="$3" key="${1,,}"
    key="${key//-/_}"
    local trimmed="${val#"${val%%[![:space:]]*}"}"
    trimmed="${trimmed%"${trimmed##*[![:space:]]}"}"
    local widens=0
    case "${key}" in
      npm_config_ignore_scripts)
        if [[ -z "${trimmed}" ]]; then
          :
        elif safe_gate_npm_env_val_eq "true" "${val}"; then
          SAFE_GATE_NPM_ENV_IGNORE_SCRIPTS_TRUE=1
        else
          widens=1
        fi
        ;;
      npm_config_dangerously_allow_all_scripts)
        if [[ -z "${trimmed}" ]]; then
          :
        elif safe_gate_npm_env_val_eq "false" "${val}"; then
          narrow_dangerously=1
        else
          widens=1
        fi
        ;;
      npm_config_strict_allow_scripts)
        if [[ -z "${trimmed}" ]]; then
          :
        elif safe_gate_npm_env_val_eq "true" "${val}"; then
          narrow_strict=1
        else
          widens=1
        fi
        ;;
      npm_config_allow_scripts)
        [[ -n "${trimmed}" ]] && widens=1
        ;;
      *) return 0 ;;
    esac
    if (( widens )) && [[ -z "${seen_widen[${name}]+set}" ]]; then
      seen_widen["${name}"]=1
      SAFE_GATE_NPM_SCRUBBED_WIDENING+=("${name}")
    fi
    if (( in_caller )); then
      unset "SAFE_CALLER_ENV[$name]"
    elif [[ "${name}" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
      unset "${name}" 2>/dev/null || true
    else
      SAFE_GATE_ENV_SCRUB+=("${name}")
    fi
  }
  while IFS='=' read -r env_name env_val; do
    _safe_gate_scrub_one_script_env "${env_name}" "${env_val}" 0
  done < <(env)
  # The caller's environment is kept aside by the entry and given back to the delegate (ticket 1682, B3):
  # inspect and clean THAT copy too, or the delegate would get the script policy the caller exported back.
  if [[ "${SAFE_ENTRY:-0}" == 1 ]]; then
    for env_name in "${!SAFE_CALLER_ENV[@]}"; do
      _safe_gate_scrub_one_script_env "${env_name}" "${SAFE_CALLER_ENV[$env_name]}" 1
    done
  fi
  unset -f _safe_gate_scrub_one_script_env
  if (( SAFE_GATE_NPM_ENV_IGNORE_SCRIPTS_TRUE )); then
    safe_delegate_set npm_config_ignore_scripts true
  fi
  if (( narrow_dangerously )); then
    safe_delegate_set npm_config_dangerously_allow_all_scripts false
  fi
  if (( narrow_strict )); then
    safe_delegate_set npm_config_strict_allow_scripts true
  fi
}

# Return 0 iff file $1's raw bytes are what npm interpolates and every `${` in
# them is exactly `${HOME}` or `${HOME?}` (the only env variable the operator
# config query sets itself from SAFE_ROOT_HOME). Two rules, both on raw bytes:
# - any other `${` returns 1: comments, escaped forms, unclosed `${`, any other
#   variable name (safe direction: treat as env-dependent);
# - npm's ini reader decodes a value or a key before npm interpolates it (a
#   quoted one through JSON.parse, where `\u0024{NAME}` becomes `${NAME}` with
#   no `${` in the file's bytes; review round 3 of ticket 1693), so the bytes
#   say what npm reads only while every backslash starts a sequence that decodes
#   to one fixed character other than `$` and `{`: `\\`, `\n`, `\r`, `\t`, `\"`,
#   `\/`, `\b`, `\f` (JSON) and `\;`, `\#` (unquoted ini). Any other backslash
#   (`\u`, `\x`, one before `${`, one at the end of the file) returns 1.
# Sets SAFE_GATE_NPM_OP_INTERP_KIND to "env" or "escape" when it returns 1 for
# one of those two rules, to "" otherwise.
safe_gate_npm_file_only_home_interp() {
  local file="$1" rc=0
  SAFE_GATE_NPM_OP_INTERP_KIND=""
  [[ "${file}" == /* && -f "${file}" && -r "${file}" ]] || return 1
  LC_ALL=C awk '
    BEGIN { RS = "\\$\\{"; bad = 0; trailing = 0 }
    NR > 1 { if ($0 !~ /^HOME\??\}/) { bad = 1; exit 1 } }
    {
      rest = $0
      gsub(/\\[\\nrt"\/bf;#]/, "", rest)
      if (index(rest, "\\") > 0) { bad = 2; exit 2 }
    }
    { trailing = (RT != "") }
    END { if (bad) exit bad; if (trailing) exit 1; exit 0 }
  ' < "${file}" 2>/dev/null || rc=$?
  case "${rc}" in
    0) return 0 ;;
    2) SAFE_GATE_NPM_OP_INTERP_KIND="escape" ;;
    *) SAFE_GATE_NPM_OP_INTERP_KIND="env" ;;
  esac
  return 1
}

# Ask the delegate npm for the operator's OWN ignore-scripts setting (user/global
# config and npm defaults), once per command: from an empty private scratch
# directory of the gate's own (under TMPDIR, holding a minimal package.json that
# stops ancestor .npmrc walks), with HOME set to the record's home
# (SAFE_ROOT_HOME), with NO caller npm_config_* variables, NO npm config-file
# environment selectors (safe_gate_npm_config_env_selectors: PREFIX, DESTDIR),
# NO NODE_OPTIONS, and NO command arguments. Reuses safe_gate_resolve_delegate
# and the bounded scratch/argv0 pattern of safe_gate_project_lane_pin_npm_line.
# Only when the JSON answer is false, verifies (1) `userconfig` and
# `globalconfig` from the JSON are non-empty absolute paths without `${`, (2) a
# second call to the same npm (`config list` without `--json`, same directory,
# env and four options) includes the exact `cli` header AND this call's random
# `cache` entry (an unforgeable per-call canary), has no `project` or unknown
# layer, has no `userconfig` entry anywhere in the listing (no layer state;
# this also rejects an npm installation whose builtin file sets `userconfig`),
# and every listed `builtin`, `user` and `global` file is an absolute path to a
# readable regular file, (3) any existing file named by `userconfig` or
# `globalconfig` is also a readable regular file (catching user/global files
# omitted from `config list` by npm's `globalconfig` prototype setter), and (4)
# every scanned file's bytes contain no `${` other than `${HOME}` or `${HOME?}`
# and no backslash sequence npm could decode into one (ticket 1693, F3;
# safe_gate_npm_file_only_home_interp).
# Invariant for the plain listing: lines can be added to the listing by a file
# npm read (quoted ini keys print raw), so no rule may depend on where a line
# stands in the listing, and adding lines may only move the answer to unknown.
# Does NOT establish which npm answers under a version-manager shim (tracked
# separately in Fibery 2121); the npm installation's own `builtin` file is read
# only when npm lists it — one holding nothing but `globalconfig` (and, on npm
# 12, `global-ignore-file`) is not listed (also Fibery 2121).
# Sets SAFE_GATE_NPM_OP_IGNORE_SCRIPTS to true, false, or unknown, and
# SAFE_GATE_NPM_OP_INTERP_FILE to the first file the byte scan refused (or ""),
# with SAFE_GATE_NPM_OP_INTERP_KIND saying which of its two rules refused it.
# Returns 0 when answered (true/false), 1 when unknown.
safe_gate_npm_operator_ignore_scripts() {
  local real="" argv0="" scratch="" cache_dir="" expected_cache_line="" val="" ucfg="" gcfg="" rc=0 line="" layer="" src="" cfg_path=""
  local seen_cli_hdr=0 seen_cli_cache=0 bad_layer=0 usercfg_entry=0
  local -a cfg_files=()
  SAFE_GATE_NPM_OP_IGNORE_SCRIPTS="unknown"
  SAFE_GATE_NPM_OP_INTERP_FILE=""
  [[ -n "${SAFE_ROOT_HOME:-}" && -d "${SAFE_ROOT_HOME}" ]] || return 1
  safe_gate_resolve_real npm >/dev/null 2>&1 || return 1
  safe_gate_resolve_delegate npm real argv0 >/dev/null 2>&1 || return 1
  safe_scratch_ensure
  scratch="$(mktemp -d "${TMPDIR:-/tmp}/safe-npm-opcfg.XXXXXXXX" 2>/dev/null)" || return 1
  chmod 700 "${scratch}" 2>/dev/null || { rm -rf -- "${scratch}"; return 1; }
  cache_dir="$(mktemp -d "${scratch}/_cache.XXXXXXXX" 2>/dev/null)" || { rm -rf -- "${scratch}"; return 1; }
  expected_cache_line="$(jq -rn --arg p "${cache_dir}" '"cache = " + ($p | tojson)' 2>/dev/null)" || { rm -rf -- "${scratch}"; return 1; }
  printf '{}\n' > "${scratch}/package.json" 2>/dev/null || { rm -rf -- "${scratch}"; return 1; }

  (
    trap 'rm -rf -- "${scratch}"; exit 1' HUP INT TERM
    cd -- "${scratch}" || exit 125
    safe_gate_prepare_delegate_env
    local -a env_u=() launch=() cmd_prefix=() common_args=()
    local env_name env_key sel_name qval
    while IFS='=' read -r env_name _; do
      env_key="${env_name,,}"
      env_key="${env_key//-/_}"
      case "${env_key}" in
        npm_config_*)
          if [[ "${env_name}" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
            unset "${env_name}" 2>/dev/null || true
          fi
          env_u+=(-u "${env_name}")
          ;;
      esac
    done < <(env)
    if [[ "${SAFE_ENTRY:-0}" == 1 ]]; then
      for env_name in "${!SAFE_CALLER_ENV[@]}"; do
        env_key="${env_name,,}"
        env_key="${env_key//-/_}"
        case "${env_key}" in
          npm_config_*)
            unset "SAFE_CALLER_ENV[$env_name]"
            env_u+=(-u "${env_name}")
            ;;
        esac
      done
    fi
    while IFS= read -r sel_name; do
      unset "${sel_name}" 2>/dev/null || true
      [[ "${SAFE_ENTRY:-0}" == 1 ]] && unset "SAFE_CALLER_ENV[${sel_name}]"
      env_u+=(-u "${sel_name}")
    done < <(safe_gate_npm_config_env_selectors)
    unset NODE_OPTIONS 2>/dev/null || true
    [[ "${SAFE_ENTRY:-0}" == 1 ]] && unset "SAFE_CALLER_ENV[NODE_OPTIONS]"
    env_u+=(-u NODE_OPTIONS)
    local env_exe
    env_exe="$(command -v env)" || exit 125
    if command -v timeout >/dev/null 2>&1; then
      cmd_prefix=("$(command -v timeout)" --kill-after=2s 10s)
    fi
    launch=("${cmd_prefix[@]}" "${env_exe}" "${env_u[@]}" "HOME=${SAFE_ROOT_HOME}")
    if [[ -n "${argv0}" ]]; then
      safe_gate_mise_shim_path real || exit 125
      launch+=("${BASH}" --norc --noprofile -p -c 'exec -a "$1" "$2" "${@:3}"' safe-gate "${argv0}" "${real}")
    else
      launch+=("${real}")
    fi
    common_args=("--cache=${cache_dir}" "--logs-dir=${scratch}/_logs" --logs-max=0 --update-notifier=false)
    safe_gate_as_delegate "${launch[@]}" config list --json "${common_args[@]}" \
      </dev/null >"${scratch}/_json" 2>/dev/null || exit 1
    qval="$(jq -er 'if type == "object" and (."ignore-scripts" | type == "boolean") then (if ."ignore-scripts" then "true" else "false" end) else error("unreadable") end' <"${scratch}/_json" 2>/dev/null)" || exit 1
    printf '%s\n' "${qval}" > "${scratch}/_val"
    if [[ "${qval}" == "false" ]]; then
      safe_gate_as_delegate "${launch[@]}" config list "${common_args[@]}" \
        </dev/null >"${scratch}/_list" 2>/dev/null || exit 2
    fi
  ) || rc=$?

  if (( rc != 0 )); then
    rm -rf -- "${scratch}"
    return 1
  fi
  IFS= read -r val < "${scratch}/_val" 2>/dev/null || { rm -rf -- "${scratch}"; return 1; }
  if [[ "${val}" == "true" ]]; then
    rm -rf -- "${scratch}"
    SAFE_GATE_NPM_OP_IGNORE_SCRIPTS="true"
    return 0
  fi
  if [[ "${val}" != "false" || ! -f "${scratch}/_list" ]]; then
    rm -rf -- "${scratch}"
    return 1
  fi

  # Clause 1: userconfig and globalconfig from JSON must be non-empty absolute paths without `${`.
  ucfg="$(jq -er 'if (.userconfig | type == "string") and (.userconfig | length > 0) then .userconfig else error("bad") end' < "${scratch}/_json" 2>/dev/null)" || { rm -rf -- "${scratch}"; return 1; }
  gcfg="$(jq -er 'if (.globalconfig | type == "string") and (.globalconfig | length > 0) then .globalconfig else error("bad") end' < "${scratch}/_json" 2>/dev/null)" || { rm -rf -- "${scratch}"; return 1; }
  if [[ "${ucfg}" != /* || "${ucfg}" == *'${'* ]]; then
    rm -rf -- "${scratch}"
    return 1
  fi
  if [[ "${gcfg}" != /* || "${gcfg}" == *'${'* ]]; then
    # When an unset variable leaves `${...}` in globalconfig, check whether the
    # user file is the source so the notice names it instead of a generic failure.
    if [[ "${gcfg}" == *'${'* && -f "${ucfg}" && -r "${ucfg}" ]] && ! safe_gate_npm_file_only_home_interp "${ucfg}"; then
      SAFE_GATE_NPM_OP_INTERP_FILE="${ucfg}"
    fi
    rm -rf -- "${scratch}"
    return 1
  fi

  # Clauses 2 & 3 (position-independent — no layer state):
  # - canary: exact `cli` header AND this call's random `cache` entry;
  # - header lines only add files to scan or set bad_layer;
  # - any `userconfig` entry (or overridden form) anywhere in the listing is unknown.
  while IFS= read -r line || [[ -n "${line}" ]]; do
    if [[ "${line}" == '; "cli" config from command line options' ]]; then
      seen_cli_hdr=1
    elif [[ "${line}" == "${expected_cache_line}" ]]; then
      seen_cli_cache=1
    elif [[ "${line}" =~ ^'; "'([a-z]+)'" config from '(.*)$ ]]; then
      layer="${BASH_REMATCH[1]}"
      src="${BASH_REMATCH[2]}"
      case "${layer}" in
        builtin|user|global) cfg_files+=("${src}") ;;
        project) bad_layer=1 ;;
        env|default) ;;
        *) bad_layer=1 ;;
      esac
    fi
    if [[ "${line}" =~ ^('; ')?userconfig[[:space:]]*= ]]; then
      usercfg_entry=1
    fi
  done < "${scratch}/_list"
  rm -rf -- "${scratch}"

  if (( ! seen_cli_hdr || ! seen_cli_cache || bad_layer || usercfg_entry )); then
    return 1
  fi

  # Clause 2 + 5: every listed builtin/user/global file must be an absolute readable regular file without non-HOME `${`.
  for src in ${cfg_files[@]+"${cfg_files[@]}"}; do
    if [[ "${src}" != /* || ! -f "${src}" || ! -r "${src}" ]]; then
      return 1
    fi
    if ! safe_gate_npm_file_only_home_interp "${src}"; then
      SAFE_GATE_NPM_OP_INTERP_FILE="${src}"
      return 1
    fi
  done

  # Clause 4 + 5: userconfig and globalconfig from JSON, when they exist on disk,
  # must be readable regular files without non-HOME `${` (listed or not).
  for cfg_path in "${ucfg}" "${gcfg}"; do
    if [[ -e "${cfg_path}" || -L "${cfg_path}" ]]; then
      if [[ ! -f "${cfg_path}" || ! -r "${cfg_path}" ]]; then
        return 1
      fi
      if ! safe_gate_npm_file_only_home_interp "${cfg_path}"; then
        SAFE_GATE_NPM_OP_INTERP_FILE="${cfg_path}"
        return 1
      fi
    fi
  done

  SAFE_GATE_NPM_OP_IGNORE_SCRIPTS="false"
  return 0
}

# Read package.json#allowScripts entries from the effective project root (walking up
# from --prefix or cwd, matching npm's prefix lookup) so an operator confirmation
# prompt can display what the project already approves. Read-only; prints cleaned
# key=value list or nothing.
safe_gate_npm_project_allow_scripts_summary() {
  local dir="${SAFE_GATE_NOPT_PREFIX:-$PWD}" cur="" summary=""
  command -v jq >/dev/null 2>&1 || return 0
  if [[ -d "${dir}" ]]; then
    cur="$(CDPATH= cd -P -- "${dir}" 2>/dev/null && pwd -P)" || return 0
  else
    return 0
  fi
  while [[ -n "${cur}" ]]; do
    if [[ -f "${cur}/package.json" && ! -L "${cur}/package.json" && -r "${cur}/package.json" ]]; then
      summary="$(jq -r 'if (.allowScripts | type == "object") and ((.allowScripts | length) > 0) then (.allowScripts | to_entries | map("\(.key)=\(.value)") | join(", ")) else empty end' "${cur}/package.json" 2>/dev/null || true)"
      if [[ -n "${summary}" ]]; then
        safe_gate_lane_clean "${summary}"
      fi
      return 0
    fi
    [[ "${cur}" == "/" ]] && break
    cur="$(dirname -- "${cur}")"
  done
}

# Script-policy hold for npm verbs that can rebuild or reinstall a dependency
# without being a gated install route (rebuild, edit, link, patch, uninstall, audit;
# ticket 1693). Holds the operator's OWN level of ignore-scripts by construction:
# - widening CLI options require deliberate operator-terminal confirmation (102
#   unattended, 100 on decline); on confirmation the command runs as typed;
# - widening environment names are removed with one notice naming the operator's lane;
# - narrowing ignore-scripts=true in the caller's environment is preserved;
# - when the operator's own config sets ignore-scripts=true (or the config query
#   fails), npm_config_ignore_scripts=true is set for the delegate, outranking
#   project .npmrc, userconfig=, --userconfig, --prefix and -C by construction.
safe_gate_npm_script_hold_gate() {
  local subcommand="$1"
  shift
  safe_gate_nopt_parse "$@"
  if (( SAFE_GATE_NOPT_USAGE )); then
    safe_gate_exec_real npm "$@"
    return $?
  fi

  if (( ${#SAFE_GATE_NOPT_SCRIPT_WIDEN[@]} > 0 )); then
    local cause="" flag seen_f target_desc="" allow_summary="" reply="" t cleaned
    local -a uniq_flags=() clean_targets=()
    for flag in "${SAFE_GATE_NOPT_SCRIPT_WIDEN[@]}"; do
      seen_f=0
      for t in ${uniq_flags[@]+"${uniq_flags[@]}"}; do [[ "${t}" == "${flag}" ]] && seen_f=1; done
      (( seen_f )) || uniq_flags+=("${flag}")
    done
    cause="$(IFS=', '; printf '%s' "${uniq_flags[*]}")"
    if (( ${#SAFE_GATE_NOPT_REMAIN[@]} > 1 )); then
      for (( t=1; t<${#SAFE_GATE_NOPT_REMAIN[@]}; t++ )); do
        cleaned="$(safe_gate_lane_clean "${SAFE_GATE_NOPT_REMAIN[t]}")"
        clean_targets+=("${cleaned}")
      done
      target_desc="targets: $(IFS=' '; printf '%s' "${clean_targets[*]}")"
    else
      target_desc="targets: every package of the tree (no target named)"
    fi
    allow_summary="$(safe_gate_npm_project_allow_scripts_summary)"

    if safe_gate_operator_terminal; then
      safe_gate_tty_printf '%s\n' "safe: npm ${subcommand} passes a script-policy option (${cause}) — dependency install scripts may run (${target_desc})."
      if [[ -n "${allow_summary}" ]]; then
        safe_gate_tty_printf '%s\n' "safe: package.json allowScripts: ${allow_summary}."
      fi
      safe_gate_tty_printf 'safe: run this command as typed and allow install scripts, this once? [y/N] '
      if ! IFS= read -r reply </dev/tty; then
        safe_gate_err "safe: BLOCKED npm ${subcommand} — ${cause} is a script-policy option that requires confirmation (could not read operator terminal); to allow: run this command in an operator terminal to confirm; details: safe explain"
        return 102
      fi
      case "${reply}" in
        y|Y|yes|YES)
          safe_gate_audit_log "npm" "${subcommand}" "SCRIPT_HOLD_CONFIRMED"
          safe_gate_exec_real npm "$@"
          return $?
          ;;
        *)
          safe_gate_err "safe: BLOCKED npm ${subcommand} — operator declined script-policy option (${cause}); details: safe explain"
          return 100
          ;;
      esac
    fi

    safe_gate_err "safe: BLOCKED npm ${subcommand} — ${cause} is a script-policy option that requires confirmation; to allow: run this command in an operator terminal to confirm; details: safe explain"
    return 102
  fi

  safe_gate_npm_scrub_script_env
  if (( ${#SAFE_GATE_NPM_SCRUBBED_WIDENING[@]} > 0 )); then
    local removed_env
    removed_env="$(IFS=', '; printf '%s' "${SAFE_GATE_NPM_SCRUBBED_WIDENING[*]}")"
    safe_gate_err "safe: npm ${subcommand}: ignored widening script-policy environment (${removed_env}); to run install scripts, pass a script-policy option on the command line at an operator terminal"
  fi

  if [[ "${SAFE_GATE_NO_EXEC:-}" != "1" ]]; then
    safe_gate_npm_apply_script_hold "${subcommand}"
  fi

  safe_gate_exec_real npm "$@"
}

# Apply the operator's own ignore-scripts hold to the delegate environment:
# inject npm_config_ignore_scripts=true when the operator's own config says
# true or when the value is unknown (config query failed, or a config file npm
# read interpolates an env variable other than HOME — each with its own notice).
safe_gate_npm_apply_script_hold() {
  local verb="$1"
  [[ -n "${verb}" ]] || return 0
  if safe_gate_npm_operator_ignore_scripts; then
    if [[ "${SAFE_GATE_NPM_OP_IGNORE_SCRIPTS}" == "true" ]]; then
      safe_delegate_set npm_config_ignore_scripts true
    fi
  elif [[ -n "${SAFE_GATE_NPM_OP_INTERP_FILE:-}" ]]; then
    local clean_file
    clean_file="$(safe_gate_lane_clean "${SAFE_GATE_NPM_OP_INTERP_FILE}")"
    safe_delegate_set npm_config_ignore_scripts true
    if [[ "${SAFE_GATE_NPM_OP_INTERP_KIND:-}" == "escape" ]]; then
      safe_gate_err "safe: npm ${verb}: operator npm configuration (${clean_file}) holds a backslash escape safe does not read, which can hide a value taken from the environment — holding ignore-scripts=true for this command; to allow scripts, pass a script-policy option on the command line at an operator terminal or write that file without the escape"
    else
      safe_gate_err "safe: npm ${verb}: operator npm configuration (${clean_file}) takes a value from the environment — holding ignore-scripts=true for this command; to allow scripts, pass a script-policy option on the command line at an operator terminal or use a configuration file that does not interpolate environment variables"
    fi
  else
    safe_delegate_set npm_config_ignore_scripts true
    safe_gate_err "safe: npm ${verb}: could not read the operator's npm ignore-scripts setting (config query failed, not a package finding) — holding ignore-scripts=true for this command"
  fi
}

# Gate for npm script-approval commands (install-scripts, approve-scripts,
# deny-scripts; ticket 1693). Read-only listings pass through; writing forms
# (and unknown install-scripts subcommands) require operator-terminal confirmation.
safe_gate_npm_scripts_policy_gate() {
  local subcommand="$1" canon="" action="" target_desc="" reply="" t cleaned
  shift
  safe_gate_nopt_parse "$@"
  if (( SAFE_GATE_NOPT_USAGE )); then
    safe_gate_exec_real npm "$@"
    return $?
  fi

  canon="$(safe_gate_npm_canonical_command "${subcommand}" 2>/dev/null || safe_gate_npm_normalize_subcommand "${subcommand}")"
  case "${canon}" in
    install-scripts)
      action="${SAFE_GATE_NOPT_REMAIN[1]-}"
      case "${action}" in
        ""|ls|list)
          safe_gate_exec_real npm "$@"
          return $?
          ;;
        prune)
          if (( SAFE_GATE_NOPT_DRY_RUN )); then
            safe_gate_exec_real npm "$@"
            return $?
          fi
          ;;
      esac
      ;;
    approve-scripts)
      if (( SAFE_GATE_NOPT_ALLOW_SCRIPTS_PENDING && ! SAFE_GATE_NOPT_ALL && ${#SAFE_GATE_NOPT_REMAIN[@]} <= 1 )); then
        safe_gate_exec_real npm "$@"
        return $?
      fi
      ;;
  esac

  local -a clean_targets=()
  local start_idx=1
  [[ "${canon}" == "install-scripts" ]] && start_idx=2
  if (( SAFE_GATE_NOPT_ALL )); then
    target_desc="targets: --all (every package with unreviewed install scripts)"
  elif (( ${#SAFE_GATE_NOPT_REMAIN[@]} > start_idx )); then
    for (( t=start_idx; t<${#SAFE_GATE_NOPT_REMAIN[@]}; t++ )); do
      cleaned="$(safe_gate_lane_clean "${SAFE_GATE_NOPT_REMAIN[t]}")"
      clean_targets+=("${cleaned}")
    done
    target_desc="targets: $(IFS=' '; printf '%s' "${clean_targets[*]}")"
  else
    target_desc="targets: none named"
  fi

  if safe_gate_operator_terminal; then
    safe_gate_tty_printf '%s\n' "safe: npm ${subcommand}${action:+ ${action}} writes package.json#allowScripts (install-script approval policy; ${target_desc})."
    safe_gate_tty_printf 'safe: allow this script-approval change at your terminal? [y/N] '
    if ! IFS= read -r reply </dev/tty; then
      safe_gate_err "safe: BLOCKED npm ${subcommand} — writes package.json#allowScripts against the operator's script policy (could not read operator terminal); to allow: run this command in an operator terminal to confirm; details: safe explain"
      return 102
    fi
    case "${reply}" in
      y|Y|yes|YES)
        safe_gate_audit_log "npm" "${subcommand}${action:+:${action}}" "SCRIPTS_POLICY_CONFIRMED"
        safe_gate_exec_real npm "$@"
        return $?
        ;;
      *)
        safe_gate_err "safe: BLOCKED npm ${subcommand} — operator declined script-approval change; details: safe explain"
        return 100
        ;;
    esac
  fi

  safe_gate_err "safe: BLOCKED npm ${subcommand} — writes package.json#allowScripts against the operator's script policy; to allow: run this command in an operator terminal to confirm; details: safe explain"
  return 102
}

# True when a mise [env] overlay (name b64 lines) defines an npm
# script-policy key under any spelling; sets SAFE_GATE_MISE_POLICY_KEY to
# the offending name.
safe_gate_mise_overlay_scripts_policy() {
  local overlay="$1" name _ key
  SAFE_GATE_MISE_POLICY_KEY=""
  [[ -n "${overlay}" ]] || return 1
  while IFS=' ' read -r name _; do
    [[ -n "${name}" ]] || continue
    key="${name,,}"
    key="${key//-/_}"
    case "${key}" in
      npm_config_ignore_scripts|npm_config_allow_scripts|npm_config_strict_allow_scripts|npm_config_dangerously_allow_all_scripts)
        SAFE_GATE_MISE_POLICY_KEY="${name}"
        return 0
        ;;
    esac
  done <<<"${overlay}"
  return 1
}

# npm's effective --global value across its boolean grammar: bare flag,
# `=value`, a following true/false token, and the --no- negation. Last
# occurrence wins, matching npm's parser. npm-only — pnpm/bun would parse a
# following "false" as a package name.
safe_gate_npm_global_true() {
  # npm's own reading decides (safe_gate_nopt_parse: the snapshot of npm's option types), so that a
  # shorthand cluster (-gf), a shorthand that negates (--local false), an abbreviation, and a
  # value-taking option that swallows a following -g (`--cache -g`) read as npm reads them. Without
  # an option in the vector there is nothing to read.
  local a any=0
  for a in "$@"; do
    [[ "${a}" =~ ^-{2,}$ ]] && break
    if [[ "${a}" == -?* ]]; then any=1; break; fi
  done
  (( any )) || return 1
  safe_gate_nopt_parse "$@"
  (( SAFE_GATE_NOPT_GLOBAL )) && return 0
  return 1
}

# For an npm global install whose requested spec exactly matches an operator
# scripts grant: inject npm 12's per-command allow-scripts policy so the
# reviewed scripts run. The allow list carries every SOURCE-VERIFIED granted
# identity (a reviewed transitive dependency may run too, but only when its
# effective source is the default registry the review fetched from); any
# script-bearing dependency OUTSIDE the list hard-fails the install
# (strict). The global ignore-scripts default is never touched — the policy
# lives and dies with this one invocation. npm < 12 has no per-command
# policy: state the manual fallback instead of silently skipping scripts.
safe_gate_npm_scripts_env() {
  local package matched="" name version granted
  for package in "$@"; do
    IFS=$'\t' read -r name version <<< "$(safe_gate_split_spec "${package}")"
    granted="$(safe_gate_scripts_allow_version "${name}")" || continue
    if [[ "${version}" == "${granted}" ]]; then
      matched="${matched:+${matched},}${name}@${version}"
    else
      safe_gate_err "safe: scripts grant for ${name} is pinned to ${name}@${granted} — run npm i -g ${name}@${granted} to execute its reviewed install scripts"
    fi
  done
  [[ -n "${matched}" ]] || return 0

  # Grants were reviewed against the default public registry, and npm's
  # allow matcher binds name@version but NOT registry host: any identity in
  # the injected list whose effective source is custom (argv/env/rc
  # registry, ambient @scope:registry overrides) could resolve a DIFFERENT
  # artifact. So EVERY identity entering the allow list is source-verified
  # per name; unbound identities are excluded, and if a requested match is
  # excluded, injection is skipped entirely. Unverifiable fails closed (the
  # install proceeds script-less, exactly as without a grant).
  if ! safe_gate_audit_available; then
    safe_gate_err "safe: scripts grant matched (${matched}) but the effective install source cannot be verified (safe audit unavailable) — install scripts stay skipped"
    return 0
  fi
  local granted_spec granted_name current_source
  local -a verified=()
  while IFS= read -r granted_spec; do
    [[ -n "${granted_spec}" ]] || continue
    IFS=$'\t' read -r granted_name _ <<< "$(safe_gate_split_spec "${granted_spec}")"
    local -a es_args=("${granted_name}" --ecosystem npm)
    [[ -n "${SAFE_GATE_REGISTRY:-}" ]] && es_args+=(--registry "${SAFE_GATE_REGISTRY}")
    [[ -n "${SAFE_GATE_INSTALLER:-}" ]] && es_args+=(--installer "${SAFE_GATE_INSTALLER}")
    [[ -n "${SAFE_GATE_PROJECT_DIR:-}" ]] && es_args+=(--project-dir "${SAFE_GATE_PROJECT_DIR}")
    [[ -n "${SAFE_GATE_NPM_USERCONFIG:-}" ]] && es_args+=(--npm-userconfig "${SAFE_GATE_NPM_USERCONFIG}")
    [[ -n "${SAFE_GATE_NPM_GLOBALCONFIG:-}" ]] && es_args+=(--npm-globalconfig "${SAFE_GATE_NPM_GLOBALCONFIG}")
    if current_source="$("${SAFE_GATE_AUDIT_EXE}" effective-sources "${es_args[@]}" 2>/dev/null)" \
      && [[ "${current_source}" == "implicit-default" ]]; then
      verified+=("${granted_spec}")
    else
      safe_gate_err "safe: scripts grant ${granted_spec} is not bound to the default registry here (source '${current_source:-unverifiable}') — excluded from script authorization"
    fi
  done < <(jq -r \
    '.packages | to_entries[] | select((.value.ecosystem // "npm") == "npm") | "\(.key)@\(.value.version)"' \
    "$(safe_gate_scripts_allow_file)" 2>/dev/null)

  local requested_match match_verified
  local -a matched_specs=()
  IFS=',' read -r -a matched_specs <<< "${matched}"
  for requested_match in "${matched_specs[@]}"; do
    match_verified=1
    for granted_spec in ${verified[@]+"${verified[@]}"}; do
      [[ "${granted_spec}" == "${requested_match}" ]] && match_verified=0
    done
    if (( match_verified != 0 )); then
      safe_gate_err "safe: scripts grant for ${requested_match} was reviewed against the default registry; the effective source here differs — install scripts stay skipped"
      return 0
    fi
  done

  local real="" npm_version="" major allow_list real_rc=0
  real="$(safe_gate_resolve_real npm)" || real_rc=$?
  (( real_rc == 0 )) || real=""
  # Status 3 (ticket 2938): an npm on the caller's PATH could not be classified. Nothing is started then, by its path or by its
  # name: the version stays unknown and the scripts stay skipped, as the line below says.
  (( real_rc == 3 )) || npm_version="$(safe_gate_as_delegate_node_safe "${real:-npm}" --version 2>/dev/null || true)"
  major="${npm_version%%.*}"
  if [[ ! "${major}" =~ ^[0-9]+$ ]] || (( major < 12 )); then
    safe_gate_err "safe: scripts grant matched (${matched}) but npm ${npm_version:-unknown} has no per-command allow-scripts (needs >= 12) — scripts stay skipped; fallback: after the install, run only the audited script from the package directory"
    return 0
  fi
  allow_list="$(IFS=,; printf '%s' "${verified[*]}")"
  [[ -n "${allow_list}" ]] || return 0
  safe_delegate_set npm_config_ignore_scripts false
  safe_delegate_set npm_config_allow_scripts "${allow_list}"
  safe_delegate_set npm_config_strict_allow_scripts true
  safe_gate_audit_log "npm" "${matched}" "SCRIPTS_ALLOW_INJECTED"
  safe_gate_err "safe: running operator-reviewed install scripts for ${matched} (npm allow-scripts, strict; unreviewed script-bearing dependencies fail the install)"
}

# ---------------------------------------------------------------------------
# Project scan preflight
# ---------------------------------------------------------------------------

safe_gate_confirm_critical() {
  if safe_gate_operator_terminal; then
    local reply
    safe_gate_tty_printf 'safe install: proceed despite the critical findings (full report: safe audit repo-audit .)? [y/N] '
    IFS= read -r reply </dev/tty || return 1
    [[ "${reply}" == "y" || "${reply}" == "Y" || "${reply}" == "yes" || "${reply}" == "YES" ]]
    return $?
  fi

  safe_gate_err "safe: BLOCKED install — safe audit repo-audit found critical findings and this shell is non-interactive; to allow: ask the operator to re-run interactively and review; details: safe explain"
  return 102
}

# The one terminus for a project scan that produced no verdict, whatever the
# reason ($1): the scan failed outright, exited 0 without a readable result
# document, or had nowhere to write one (operator ruling 2026-11-17). An
# operator at their terminal sees the warning and the install proceeds — that
# is their override lane. A session with no operator has no one to weigh it,
# and a gate that could not audit must never pass the install silently: it is
# audit-infrastructure breakage to fix, never a clean tree and never a package
# finding. Refuses with one line and exit 100.
safe_gate_scan_no_verdict() {
  local what="$1"
  if safe_gate_operator_terminal; then
    safe_gate_tty_printf '%s\n' "safe install: ${what}; the project was NOT audit-gated — safe doctor; proceeding"
    return 0
  fi
  safe_gate_err "safe: BLOCKED install — ${what} (audit-infrastructure breakage, not a package finding); the project was NOT audit-gated; fix the scanner and retry — safe doctor; details: safe explain"
  return 100
}

safe_gate_scan_project() {
  local scan_output
  local scan_status

  if ! safe_gate_audit_available; then
    safe_gate_warn_missing
    return 0
  fi

  # Requirement/constraint files the install command named ride into the
  # scan's pip-audit lane, whatever their basename (inbox 2026-10-11).
  local -a scan_req_args=()
  local scan_req
  for scan_req in ${SAFE_GATE_SCAN_PIP_REQUIREMENTS[@]+"${SAFE_GATE_SCAN_PIP_REQUIREMENTS[@]}"}; do
    scan_req_args+=(--pip-requirement "${scan_req}")
  done

  # The decision comes from the RESULT DOCUMENT, not the exit code: a scan
  # that finds a critical advisory still exits 0 (its verdict lives in the
  # document), so gating on the exit code let every finding through. The copy
  # is private because the published result is one file per machine per day.
  local result_file=""
  local fallback_dir="${SAFE_ROOT_DATA}/gate"
  result_file="$(safe_scratch_ensure; mktemp "${TMPDIR:-/tmp}/safe-gate-scan.XXXXXX" 2>/dev/null)" || result_file=""
  if [[ -z "${result_file}" ]]; then
    # Fall back to safe's own state directory before giving up: a full or
    # unwritable TMPDIR must not quietly downgrade the gate.
    mkdir -p "${fallback_dir}" 2>/dev/null &&
      result_file="$(safe_scratch_ensure; mktemp "${fallback_dir}/scan.XXXXXX" 2>/dev/null)" || result_file=""
  fi
  if [[ -z "${result_file}" ]]; then
    # Without a private destination there is no verdict to read, and a scan
    # that exits 0 says nothing about what it found: "no answer" is never
    # "clean". The operator still gets the scan's report to weigh; a session
    # with no operator has nothing to decide from, so the scan is not run.
    if safe_gate_operator_terminal; then
      safe_start_node_safe "${SAFE_GATE_AUDIT_EXE}" repo-audit . --deps-only --allow-missing-tools ${scan_req_args[@]+"${scan_req_args[@]}"} 2>&1 || true
    fi
    safe_gate_scan_no_verdict "cannot allocate a scan result file (TMPDIR and ${fallback_dir} both unwritable)"
    return $?
  fi

  # --deps-only: the preflight only cares about the dependency evidence the
  # install is about to change, and that mode is the one the scan cache can
  # replay — a bare `npm ci` in an unchanged tree costs a cache hit, not a
  # full scanner run. --allow-missing-tools keeps an uninstalled ecosystem
  # auditor from aborting the scan: it comes back as reported-but-not-run.
  scan_output="$(safe_start_node_safe "${SAFE_GATE_AUDIT_EXE}" repo-audit . --deps-only --allow-missing-tools \
    ${scan_req_args[@]+"${scan_req_args[@]}"} \
    --result-out "${result_file}" 2>&1)"
  scan_status=$?

  [[ -n "${scan_output}" ]] && printf '%s\n' "${scan_output}"
  # stdout may be captured by a parent; the operator must still see the report
  # the critical prompt below asks about.
  if [[ -n "${scan_output}" && ! -t 1 ]] && safe_gate_operator_terminal; then
    safe_gate_tty_printf '%s\n' "${scan_output}"
  fi

  # One reader owns the complete verdict. A failed command's partial stdout
  # must never count as a verdict, even if it looks like a valid response.
  local critical=0 coverage="" have_verdict=0 scope="" reading="" other_critical=0 other_ecosystems=""
  local frame='^preflight[|](npm|composer|python|rust|go|)[|]([0-9]{1,19})[|]([0-9]{1,19})[|]([a-z, ]*)[|](ok|scanner coverage[^[:cntrl:]|]*)$'
  if reading="$("${SAFE_DIR}/safe-core" project-scan-verdict --result "${result_file}" --preflight "${SAFE_GATE_TOOL:-}" 2>/dev/null)" &&
     [[ "${reading}" =~ $frame ]]; then
    scope="${BASH_REMATCH[1]}"
    critical="${BASH_REMATCH[2]}"
    other_critical="${BASH_REMATCH[3]}"
    other_ecosystems="${BASH_REMATCH[4]}"
    coverage="${BASH_REMATCH[5]}"
    have_verdict=1
  fi
  rm -f "${result_file}"

  if (( other_critical > 0 )); then
    safe_gate_err "safe install: ${other_critical} critical finding(s) in this project's ${other_ecosystems} dependencies do not gate this ${SAFE_GATE_TOOL:-} install (it changes only ${scope} dependencies); review them: safe audit repo-audit ."
  fi
  if (( critical > 0 )); then
    # A lockfile-only npm command in a session with no operator is judged on the lockfile it would write
    # (safe_gate_npm_lock_only_route, ticket 2479): its caller asked for the decision to be handed back.
    if [[ "${SAFE_GATE_SCAN_DEFER_CRITICAL:-0}" == 1 ]] && ! safe_gate_operator_terminal; then
      SAFE_GATE_SCAN_CRITICAL_DEFERRED="${critical}"
      return 0
    fi
    if safe_gate_operator_terminal; then
      safe_gate_tty_printf '%s\n' "safe install: safe audit repo-audit reported ${critical} critical finding(s) in this project's ${scope:+${scope} }dependencies"
    fi
    safe_gate_confirm_critical
    return $?
  fi

  if (( scan_status == 0 )); then
    if (( have_verdict == 0 )); then
      # Exit 0 without a readable document is a scan that did not report: the
      # same missing verdict as a scan that failed outright, and the same
      # terminus (operator ruling 2026-11-17). The word "critical" in its
      # output proves nothing here — a successful scan's summary prints it
      # with a count — so the output is not read for it.
      safe_gate_scan_no_verdict "safe audit repo-audit produced no readable result"
      return $?
    fi
    # A scanner that broke, or gave only part of its coverage, does not stop an install — the documented policy is that non-critical scan
    # failures warn and continue — but it is never silent: what was not checked is said out loud, in one line.
    if [[ "${coverage}" != ok ]]; then
      safe_gate_err "safe install: ${coverage} — safe doctor"
    fi
    return 0
  fi

  # The scan failed, so there is no verdict to read. If it managed to say
  # "critical" before dying, that is still the strongest evidence available
  # and it gates — but the wording says the scan FAILED, because calling
  # infrastructure breakage a vulnerability finding is the one thing a
  # security tool must never do.
  if [[ "${scan_output,,}" == *critical* ]]; then
    if safe_gate_operator_terminal; then
      safe_gate_tty_printf '%s\n' "safe install: safe audit repo-audit failed with exit ${scan_status} after reporting critical findings"
    fi
    safe_gate_confirm_critical
    return $?
  fi

  # The scan failed outright (a non-zero exit — required scanners missing is
  # the common case) and said nothing about criticals, so there is no verdict.
  safe_gate_scan_no_verdict "safe audit repo-audit failed with exit ${scan_status}"
}

# Prefer npm-shrinkwrap.json because npm treats it as the authoritative lock;
# otherwise project lockfiles use package-lock.json. Prints the basename only.
# npm reads OLDPWD from its environment; it cannot recompute what the shell
# rewrote. Every probe and the projection itself `cd` into the project or the
# scratch, which rewrites OLDPWD, so a ${OLDPWD} config reference would
# resolve to a different directory in each lane. Re-asserting the ambient
# value — or its absence — makes that reference lane-INVARIANT, so it mirrors
# faithfully instead of needing a guard. (A value naming a directory that no
# longer exists is dropped by node itself, identically in every lane, so the
# invariance holds there too.)
safe_gate_lockdiff_restore_oldpwd() {
  if [[ "$1" == "1" ]]; then
    export OLDPWD="$2"
  else
    unset OLDPWD
  fi
  return 0
}

safe_gate_npm_lockfile_name() {
  local project_dir="$1"

  if [[ -f "${project_dir}/npm-shrinkwrap.json" ]]; then
    printf '%s\n' "npm-shrinkwrap.json"
    return 0
  fi
  if [[ -f "${project_dir}/package-lock.json" ]]; then
    printf '%s\n' "package-lock.json"
    return 0
  fi
  return 1
}

# Lock-diff remains a separate API/caller surface, but classification is shared
# with every npm route so aliases and two-character prefixes (for example dd)
# cannot bypass the projection.
safe_gate_npm_lockdiff_subcommand() {
  local class=""
  class="$(safe_gate_npm_subcommand_class "$1")" || return 1
  [[ "${class}" == "lockdiff" ]]
}

# Does one of the arguments end npm's option parsing? nopt takes any word made of two dashes or more (`--`, `---`), and nothing
# after it is an option any more. Sets SAFE_GATE_NPM_TERMINATOR to the word.
safe_gate_npm_terminator_in() {
  local arg
  SAFE_GATE_NPM_TERMINATOR=""
  for arg in "$@"; do
    if [[ "${arg}" =~ ^-{2,}$ ]]; then
      SAFE_GATE_NPM_TERMINATOR="${arg}"
      return 0
    fi
  done
  return 1
}

# A terminator neutralizes the projection invariants and the options the
# configuration probes add after the user's argv.
safe_gate_npm_lockdiff_unsafe_argv() {
  SAFE_GATE_LOCKDIFF_OFFENDING_TOKEN=""
  safe_gate_npm_terminator_in "$@" || return 1
  SAFE_GATE_LOCKDIFF_OFFENDING_TOKEN="${SAFE_GATE_NPM_TERMINATOR}"
}

# npm is the authority for config precedence, boolean parsing, quoting, and
# project .npmrc semantics. Keep the ambient environment unchanged so this
# query resolves exactly what the final delegate will see.
#
# The probe MIRRORS the projection's own argv (safe's invariant flags first,
# user argv last, exactly as the projection runs them) rather than reading
# the ambient config: the projection asserts these invariants itself, so only
# a user override can defeat them. Probing the ambient value instead refused
# every dedupe/prune on a stock machine, where npm's own default is
# ignore-scripts=false — protection unchanged, false refusals gone.
#
# The same probe carries the target platform. npm's os/cpu move the platform
# an optional package's os/cpu constraints resolve against, and both dedupe
# and prune pass that target into Arborist. The reify-candidate set must be
# computed against the SAME target or its exemption speaks for a machine npm
# is not installing for: with os=aix npm installs an aix-only optional the
# host platform excludes (r1 review F2). Reading it off the effective config
# rather than off argv is what makes npm_config_os/npm_config_cpu and .npmrc
# lines count too — the argv scanner this replaced saw neither (#244).
# libc constraints are not modeled at all: an optional libc mismatch is
# over-audited, which is the safe direction.
safe_gate_npm_lockdiff_effective_config() {
  local project_dir="$1" subcommand="$2"
  shift 2
  local npm_delegate="" npm_argv0="" config_json="" raw_target=""
  SAFE_GATE_LOCKDIFF_TARGET_OS=""
  SAFE_GATE_LOCKDIFF_TARGET_CPU=""

  # shellcheck disable=SC2034 # both are set by name; only that npm resolves as the delegate is checked here
  if ! safe_gate_resolve_delegate npm npm_delegate npm_argv0 >/dev/null 2>&1; then
    if [[ -n "${SAFE_GATE_DELEGATE_REFUSAL:-}" ]]; then
      safe_gate_delegate_refusal_say "npm ${subcommand}"
      return 100
    fi
    safe_gate_err "safe: BLOCKED npm ${subcommand} — effective npm config probe cannot resolve npm (audit-infrastructure breakage, not a package finding); rerun install.sh; details: safe explain"
    return 100
  fi
  local had_oldpwd=0 ambient_oldpwd=""
  if [[ -n "${OLDPWD+x}" ]]; then
    had_oldpwd=1
    ambient_oldpwd="${OLDPWD}"
  fi
  if config_json="$(
    cd -- "${project_dir}" || exit 125
    safe_gate_lockdiff_restore_oldpwd "${had_oldpwd}" "${ambient_oldpwd}"
    # Invariant flags FIRST (user argv may legitimately override them — that
    # is what this probe measures); the probe's own options come after it
    # (safe_gate_npm_config_list).
    safe_gate_npm_config_list safe_gate_npm_probe_run \
      --package-lock-only --ignore-scripts --no-audit --no-fund "$@" 2>/dev/null
  )"; then
    :
  else
    safe_gate_err "safe: BLOCKED npm ${subcommand} — effective npm config probe failed (audit-infrastructure breakage, not a package finding); fix npm configuration and retry — safe doctor; details: safe explain"
    return 100
  fi
  if ! jq -e 'type == "object"
    and (."package-lock" | type == "boolean")
    and (."ignore-scripts" | type == "boolean")
    and (.os == null or (.os | type == "string"))
    and (.cpu == null or (.cpu | type == "string"))' <<<"${config_json}" >/dev/null 2>&1; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} — effective npm config probe returned an unreadable result (audit-infrastructure breakage, not a package finding); fix npm configuration and retry — safe doctor; details: safe explain"
    return 100
  fi
  if ! jq -e '."package-lock" == true' <<<"${config_json}" >/dev/null 2>&1; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} — effective npm config disables the lock-diff projection: package-lock is off; retry after enabling it; details: safe explain"
    return 100
  fi
  if ! jq -e '."ignore-scripts" == true' <<<"${config_json}" >/dev/null 2>&1; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} — effective npm config disables the lock-diff projection: ignore-scripts is off; retry after enabling it; details: safe explain"
    return 100
  fi
  # A target travels VERBATIM: npm treats it as an opaque string, so even a
  # dash-led or whitespace-carrying spelling is a platform npm resolves os/cpu
  # constraints against, and discarding it would silently re-aim the exemption
  # at the host (r2 review, F2 residual). The trailing sentinel survives
  # command substitution's newline stripping, so a value ending in a newline
  # reaches safe-core whole.
  #
  # An empty target (npm's own reading of `--os=`) leaves the global empty and
  # the host platform stands in safe-core. That MIRRORS npm rather than
  # approximating it: npm-install-checks resolves the constraint against
  # `environment.os || currentEnv.os()`, so an empty target falls back to the
  # host on npm's side too (r1 review F5).
  raw_target="$(jq -r '(if .os == null then "" else .os end) + "."' <<<"${config_json}" 2>/dev/null)" || raw_target="."
  SAFE_GATE_LOCKDIFF_TARGET_OS="${raw_target%.}"
  raw_target="$(jq -r '(if .cpu == null then "" else .cpu end) + "."' <<<"${config_json}" 2>/dev/null)" || raw_target="."
  SAFE_GATE_LOCKDIFF_TARGET_CPU="${raw_target%.}"
  # Retained for the parity check below, which compares this object against the
  # one the same probe returns from inside the scratch. Re-probing the project
  # instead would measure a config that may have changed between the two calls.
  SAFE_GATE_LOCKDIFF_CONFIG_JSON="${config_json}"
  return 0
}

# Deadline (seconds) for the lock-diff / lockfile-only configuration audit probe
# and its runtime lookup (ticket 2828). Constant in production; tests override
# only in a copy of safe-gate-lib.sh (never from the caller's environment).
SAFE_GATE_LOCKDIFF_AUDIT_TIMEOUT=15

# Closed list of cause codes that the `config-lockdiff` probe mode can emit.
# Kept aligned with the probe and held by tests/install/run.sh.
safe_gate_npm_lockdiff_config_causes() {
  printf '%s\n' untrusted_expansion alternate_config relative_tls_file parity projection_parity changed_config runtime_mismatch unreadable_config
}

# Single wording function for configuration audit refusals on the older
# differential path (dedupe/prune) and the lockfile-only route (ticket 2828).
# Args: $1 cause, $2 key (probe safeLabel), $3 layer, $4 variable (probe safeLabel)
# Sets SAFE_GATE_LOCKDIFF_CONFIG_DETAIL and SAFE_GATE_LOCKDIFF_CONFIG_REMEDY.
# Returns 0 for a cause in the closed list, 1 for any unknown cause.
safe_gate_npm_lockdiff_config_cause_detail() {
  local cause="$1" key="$2" layer="$3" variable="$4"
  SAFE_GATE_LOCKDIFF_CONFIG_DETAIL=""
  SAFE_GATE_LOCKDIFF_CONFIG_REMEDY=""
  case "${cause}" in
    untrusted_expansion)
      SAFE_GATE_LOCKDIFF_CONFIG_DETAIL="npm setting ${key} in the ${layer} configuration expands \${${variable}}, which cannot be verified on this route"
      SAFE_GATE_LOCKDIFF_CONFIG_REMEDY="use a literal value or move the reference to the default user or global npm configuration, then retry"
      ;;
    alternate_config)
      SAFE_GATE_LOCKDIFF_CONFIG_DETAIL="npm setting ${key} in the ${layer} configuration expands \${${variable}} from an alternate configuration file"
      SAFE_GATE_LOCKDIFF_CONFIG_REMEDY="use a literal value or move the reference to the default user or global npm configuration, then retry"
      ;;
    relative_tls_file)
      SAFE_GATE_LOCKDIFF_CONFIG_DETAIL="npm setting ${key} in the ${layer} configuration uses a relative path"
      SAFE_GATE_LOCKDIFF_CONFIG_REMEDY="set ${key} to an absolute path and retry"
      ;;
    parity)
      SAFE_GATE_LOCKDIFF_CONFIG_DETAIL="npm configuration depends on PWD (${key})"
      SAFE_GATE_LOCKDIFF_CONFIG_REMEDY="make ${key} independent of the working directory and retry"
      ;;
    projection_parity)
      SAFE_GATE_LOCKDIFF_CONFIG_DETAIL="npm configuration differs between the project and the projection (${key})"
      SAFE_GATE_LOCKDIFF_CONFIG_REMEDY="make ${key} independent of the working directory and the projection environment, then retry"
      ;;
    changed_config)
      SAFE_GATE_LOCKDIFF_CONFIG_DETAIL="npm configuration file (${key}) changed during the configuration check"
      SAFE_GATE_LOCKDIFF_CONFIG_REMEDY="retry once configuration changes finish"
      ;;
    runtime_mismatch)
      SAFE_GATE_LOCKDIFF_CONFIG_DETAIL="the npm this command starts does not match the npm whose configuration was read (${key}; audit-infrastructure breakage, not a package finding)"
      SAFE_GATE_LOCKDIFF_CONFIG_REMEDY="ensure npm and its Node binary resolve to the same installation on PATH and retry — safe doctor"
      ;;
    unreadable_config)
      SAFE_GATE_LOCKDIFF_CONFIG_DETAIL="npm's ${layer} configuration file could not be read (audit-infrastructure breakage, not a package finding)"
      SAFE_GATE_LOCKDIFF_CONFIG_REMEDY="fix permissions or syntax of the ${layer} npm configuration file and retry — safe doctor"
      ;;
    *)
      SAFE_GATE_LOCKDIFF_CONFIG_DETAIL="npm's configuration audit returned an unknown result (audit-infrastructure breakage, not a package finding)"
      SAFE_GATE_LOCKDIFF_CONFIG_REMEDY="rerun install.sh and retry"
      return 1
      ;;
  esac
  return 0
}

# Learn, in a subshell (without mutating the caller's state before
# safe_gate_npm_scrub_script_env runs at lib/gate-lib.sh:13335), the exact
# environment variable names that safe_gate_npm_scrub_script_env removes and
# the gate's own fixed narrowing assignments ("true"/"false") it sets for the
# real command. Emits one JSON object {"unset":[...],"set":{...}} with zero
# caller values.
safe_gate_npm_lockdiff_scrub_delta() {
  (
    local -A before=() after=() scrubbed_nonid=()
    local name="" key="" val="" kv=""
    if [[ -r /proc/self/environ ]]; then
      while IFS= read -r -d '' kv || [[ -n "${kv}" ]]; do
        [[ "${kv}" == *=* ]] || continue
        before["${kv%%=*}"]=1
      done < /proc/self/environ
    fi
    if [[ "${SAFE_ENTRY:-0}" == 1 ]]; then
      for name in "${!SAFE_CALLER_ENV[@]}"; do
        before["${name}"]=1
      done
    else
      while IFS= read -r name; do
        [[ -n "${name}" ]] && before["${name}"]=1
      done < <(compgen -e)
    fi

    safe_gate_npm_scrub_script_env

    for name in ${SAFE_GATE_ENV_SCRUB[@]+"${SAFE_GATE_ENV_SCRUB[@]}"}; do
      scrubbed_nonid["${name}"]=1
    done
    if [[ "${SAFE_ENTRY:-0}" == 1 ]]; then
      for name in "${!SAFE_CALLER_ENV[@]}"; do
        after["${name}"]=1
      done
    else
      while IFS= read -r name; do
        [[ -n "${name}" ]] && after["${name}"]=1
      done < <(compgen -e)
    fi

    local -a unset_names=()
    for name in "${!before[@]}"; do
      key="${name,,}"
      key="${key//-/_}"
      case "${key}" in
        npm_config_ignore_scripts|npm_config_dangerously_allow_all_scripts|npm_config_strict_allow_scripts|npm_config_allow_scripts)
          if [[ -n "${scrubbed_nonid[${name}]+x}" || -z "${after[${name}]+x}" ]]; then
            unset_names+=("${name}")
          fi
          ;;
      esac
    done

    local unset_json='[]' set_json='{}'
    if (( ${#unset_names[@]} > 0 )); then
      unset_json="$(printf '%s\n' "${unset_names[@]}" | LC_ALL=C sort -u | jq -R . | jq -sc .)"
    fi
    for name in npm_config_ignore_scripts npm_config_dangerously_allow_all_scripts npm_config_strict_allow_scripts; do
      val="$(safe_caller_val "${name}")"
      if [[ "${val}" == "true" || "${val}" == "false" ]]; then
        set_json="$(jq -cn --argjson base "${set_json}" --arg k "${name}" --arg v "${val}" '$base + {($k): $v}')"
      fi
    done
    jq -cn --argjson unset "${unset_json}" --argjson set "${set_json}" '{unset: $unset, set: $set}'
  )
}

# Resolve Node and npmDir via safe_gate_lane_resolve_runtime in a bounded
# process group so no SAFE_GATE_LANE_* globals leak into this route and a
# hanging version manager (`mise which npm`) cannot outlive the deadline.
# While the lookup runs, the pid of its process group stands in the caller's
# variable named by $4, so that the caller's HUP/INT/TERM traps stop that same
# group. The caller runs this function in the shell that holds those traps,
# never behind a subshell of its own: a signal would end that subshell, and
# with it the deadline, while the version manager went on.
# Args: $1 project_dir, $2 deadline_seconds, $3 output_file (in caller-owned scratch),
#       $4 name of the caller's variable for the group's pid.
# The output file holds, NUL-terminated: the Node, npm's directory, the reason of a refusal, then (on success) the npm launcher
# at the path the resolver found it (SAFE_GATE_LANE_NPM_LAUNCHER: the manager's launcher, or the npm of the caller's PATH).
# Returns 0 on success, 1 not found, 2 unsupported launcher, 124 timeout.
safe_gate_npm_lockdiff_resolve_runtime_bounded() {
  local project_dir="$1" timeout_s="$2" out_file="$3" pid_var="$4"
  local pid="" rc=0 deadline=0 monitor=0
  deadline=$(( $(safe_gate_project_lane_pin_now_ms) + timeout_s * 1000 ))
  [[ $- != *m* ]] || monitor=1
  set -m
  (
    local rrc=0
    safe_gate_scratch_keeper_close
    safe_gate_lane_resolve_runtime "${project_dir}" || rrc=$?
    printf '%s\0%s\0%s\0' "${SAFE_GATE_LANE_NODE:-}" "${SAFE_GATE_LANE_NPM_DIR:-}" "${SAFE_GATE_LANE_REASON:-}" > "${out_file}"
    (( rrc != 0 )) || printf '%s\0' "${SAFE_GATE_LANE_NPM_LAUNCHER:-}" >> "${out_file}"
    exit "${rrc}"
  ) </dev/null >/dev/null 2>&1 &
  pid=$!
  printf -v "${pid_var}" '%s' "${pid}"
  (( monitor )) || set +m
  while kill -0 "${pid}" 2>/dev/null; do
    if (( $(safe_gate_project_lane_pin_now_ms) >= deadline )); then
      kill -TERM -- "-${pid}" 2>/dev/null || true
      sleep 0.3
      kill -KILL -- "-${pid}" 2>/dev/null || true
      wait "${pid}" 2>/dev/null || true
      printf -v "${pid_var}" '%s' ""
      return 124
    fi
    sleep 0.05
  done
  wait "${pid}" 2>/dev/null || rc=$?
  printf -v "${pid_var}" '%s' ""
  return "${rc}"
}

# The one Node and npm of the older differential path and the lockfile-only route (ticket 2881). The runtime is resolved ONCE, in
# the project, by the lane's resolver (safe_gate_lane_resolve_runtime, bounded as above), before the route's first npm run; every
# npm run of the route whose result the judgement or the installation rests on (the configuration probes, the projection, the
# lockfile-only route's questions, the real command of dedupe and prune) is then started with it, and the configuration audit
# loads that same Node and npm. Without it, each run went through the delegate (a version manager's shim picks npm by
# directory): the scratch copy, which holds no project file of the manager, could run another npm than the project.
# What runs is decided here, from the launcher as the resolver found it (the npm of the caller's PATH, or the one a version
# manager names), for both of the resolver's forms. A launcher whose file is npm's CLI file, a Node script named npm-cli.js
# (safe_gate_npm_file_is_node_script: the file itself or a link to it, as the Node distribution lays an installation out), has
# nothing of its own: the file is run by the Node beside the launcher, so that its first line picks nothing. Any other launcher
# is a program of its own and is started as it is, at the path it was found: what it sets up for npm is the operator's and
# stays. Its Node is held all the
# same (review of this ticket, F1: started with the caller's PATH alone, a launcher that asks the PATH for `node` could run npm
# under another Node than the audit loaded, and the route would pass): safe_gate_npm_route_node_hold_start puts first on the PATH
# of its runs a directory of safe's own scratch that holds one name, `node`, the Node beside the launcher. Nothing else of the
# caller's PATH is shadowed: no directory that holds a gated tool comes before the gate's wrappers for what npm starts by name.
# The lookup runs in a subshell that owns its scratch directory and its HUP/INT/TERM traps (no trap in the gate's main shell;
# a signal stops the lookup's process group, as the configuration audit's own traps did before it). Its refusals are the
# audit's lines, unchanged. Sets SAFE_GATE_NPM_ROUTE_RUN (array: the program and its leading arguments),
# SAFE_GATE_NPM_ROUTE_NODE and SAFE_GATE_NPM_ROUTE_NPM_DIR. $1 project directory, $2 the verb.
safe_gate_npm_lockdiff_pin_runtime() {
  local project_dir="$1" subcommand="$2" out="" rc=0 npm_real=""
  local -a fields=() launcher=()
  safe_gate_npm_route_unpin
  out="$(
    safe_gate_scratch_keeper_close
    local probe_dir="" probe_pid="" node_bin="" npm_dir="" runtime_reason="" deadline="${SAFE_GATE_LOCKDIFF_AUDIT_TIMEOUT}" rc=0 word=""
    local launcher_path=""
    # probe_pid names the lookup's process group: a member that ignores TERM (a version manager) is killed, as the deadline does.
    _lockdiff_runtime_stop() {
      [[ -n "${probe_pid}" ]] || return 0
      kill -TERM -- "-${probe_pid}" 2>/dev/null || kill -TERM "${probe_pid}" 2>/dev/null || true
      wait "${probe_pid}" 2>/dev/null || true
      if kill -0 -- "-${probe_pid}" 2>/dev/null; then
        sleep 0.3
        kill -KILL -- "-${probe_pid}" 2>/dev/null || true
      fi
    }
    _lockdiff_runtime_done() {
      [[ -z "${probe_dir}" ]] || rm -rf -- "${probe_dir}" 2>/dev/null || true
    }
    trap '_lockdiff_runtime_done' EXIT
    trap '_lockdiff_runtime_stop; exit 129' HUP
    trap '_lockdiff_runtime_stop; exit 130' INT
    trap '_lockdiff_runtime_stop; exit 143' TERM
    probe_dir="$(safe_scratch_ensure; mktemp -d "${TMPDIR:-/tmp}/safe-gate-lockdiff-audit.XXXXXX" 2>/dev/null)" || {
      safe_gate_err "safe: BLOCKED npm ${subcommand} — cannot allocate configuration audit storage (audit-infrastructure breakage, not a package finding); retry after fixing temporary storage; details: safe explain"
      exit 100
    }
    safe_gate_npm_lockdiff_resolve_runtime_bounded "${project_dir}" "${deadline}" "${probe_dir}/runtime.out" probe_pid || rc=$?
    probe_pid=""
    if [[ -r "${probe_dir}/runtime.out" ]]; then
      {
        IFS= read -r -d '' node_bin; IFS= read -r -d '' npm_dir; IFS= read -r -d '' runtime_reason
        IFS= read -r -d '' launcher_path
      } < "${probe_dir}/runtime.out" || true
    fi
    if (( rc == 124 )); then
      safe_gate_err "safe: BLOCKED npm ${subcommand} — npm runtime resolution for the configuration audit timed out after ${deadline}s (audit-infrastructure breakage, not a package finding); check npm or version manager configuration and retry — safe doctor; details: safe explain"
      exit 100
    elif (( rc == 1 )) || [[ -z "${node_bin}" || -z "${npm_dir}" ]]; then
      if (( rc == 2 )); then
        safe_gate_err "safe: BLOCKED npm ${subcommand} — ${runtime_reason:-an npm launcher the configuration audit cannot follow}; use npm's own CLI file with Node beside it, or a version manager's launcher the gate follows (audit-infrastructure breakage, not a package finding); fix npm installation and retry — safe doctor; details: safe explain"
      else
        safe_gate_err "safe: BLOCKED npm ${subcommand} — configuration audit cannot resolve npm and Node (audit-infrastructure breakage, not a package finding); install npm on PATH or check your version manager and retry — safe doctor; details: safe explain"
      fi
      exit 100
    elif (( rc != 0 )); then
      safe_gate_err "safe: BLOCKED npm ${subcommand} — ${runtime_reason:-an npm launcher the configuration audit cannot follow}; use npm's own CLI file with Node beside it, or a version manager's launcher the gate follows (audit-infrastructure breakage, not a package finding); fix npm installation and retry — safe doctor; details: safe explain"
      exit 100
    fi
    # One path per line back to the route: a path that holds a newline cannot travel, and is not followed.
    for word in "${node_bin}" "${npm_dir}" "${launcher_path}"; do
      if [[ "${word}" != /* || "${word}" == *$'\n'* ]]; then
        safe_gate_err "safe: BLOCKED npm ${subcommand} — an npm launcher the configuration audit cannot follow; use npm's own CLI file with Node beside it, or a version manager's launcher the gate follows (audit-infrastructure breakage, not a package finding); fix npm installation and retry — safe doctor; details: safe explain"
        exit 100
      fi
    done
    printf '%s\n' "${node_bin}" "${npm_dir}" "${launcher_path}"
  )" || rc=$?
  (( rc == 0 )) || return "${rc}"
  mapfile -t fields <<<"${out}"
  (( ${#fields[@]} == 3 )) || {
    safe_gate_err "safe: BLOCKED npm ${subcommand} — configuration audit cannot resolve npm and Node (audit-infrastructure breakage, not a package finding); install npm on PATH or check your version manager and retry — safe doctor; details: safe explain"
    return 100
  }
  safe_gate_realpath_into npm_real "${fields[2]}" || npm_real=""
  if [[ "${npm_real}" == */npm-cli.js ]] && safe_gate_npm_file_is_node_script "${npm_real}"; then
    # npm's CLI file, whatever link named it: run by the Node beside the launcher, so that its first line picks nothing.
    launcher=("${fields[0]}" "${npm_real}")
  elif safe_gate_npm_route_node_hold_start "${fields[0]}"; then
    # A program of its own, a file named npm-cli.js that is no Node script included: started as it is, its Node held first on PATH.
    launcher=("${fields[2]}")
  else
    # Without that hold it is not started at all.
    safe_gate_err "safe: BLOCKED npm ${subcommand} — cannot allocate configuration audit storage (audit-infrastructure breakage, not a package finding); retry after fixing temporary storage; details: safe explain"
    return 100
  fi
  SAFE_GATE_NPM_ROUTE_RUN=("${launcher[@]}")
  SAFE_GATE_NPM_ROUTE_NODE="${fields[0]}"
  SAFE_GATE_NPM_ROUTE_NPM_DIR="${fields[1]}"
  return 0
}

# Whether a file is a script the system starts with a program named `node` and nothing else: its first line is `#!` and a path
# that ends in `/node`, or `#!/usr/bin/env node` (npm's own CLI file; `/bin/env` too). Only then is "the Node beside the
# launcher, then this file" the run the file started as it is would be, the choice of the Node apart. A file's name says nothing
# of it (review of ticket 2881, round 3, F4: a shell launcher whose file is named npm-cli.js was handed to Node, and a command
# that went through before was refused). What this cannot read as such (no first line of that kind, an option for Node on it,
# a file it cannot read) is no Node script here, and the launcher is started as it is. The line is read as the system reads
# it: its first 256 bytes, blanks around the program and around its one argument dropped. $1 the file.
safe_gate_npm_file_is_node_script() {
  local file="$1" line="" program="" rest=""
  [[ -f "${file}" && -r "${file}" ]] || return 1
  { IFS= read -r -n 256 line < "${file}"; } 2>/dev/null || [[ -n "${line}" ]] || return 1
  [[ "${line}" == '#!'* ]] || return 1
  line="${line#'#!'}"
  line="${line#"${line%%[![:blank:]]*}"}"
  line="${line%"${line##*[![:blank:]]}"}"
  program="${line%%[[:blank:]]*}"
  rest="${line#"${program}"}"
  rest="${rest#"${rest%%[![:blank:]]*}"}"
  case "${program}" in
    /usr/bin/env|/bin/env) [[ "${rest}" == node ]] ;;
    /*/node|/node) [[ -z "${rest}" ]] ;;
    *) return 1 ;;
  esac
}

# The route's pin is set only by safe_gate_npm_lockdiff_pin_runtime, in this process: an array, which an environment variable
# inherited from the caller can never be (as safe_gate_lane_armed).
safe_gate_npm_route_pinned() {
  local declared
  declared="$(declare -p SAFE_GATE_NPM_ROUTE_RUN 2>/dev/null)" || return 1
  [[ "${declared}" == "declare -a SAFE_GATE_NPM_ROUTE_RUN="* ]] && (( ${#SAFE_GATE_NPM_ROUTE_RUN[@]} > 0 ))
}
safe_gate_npm_route_unpin() {
  safe_gate_npm_route_node_hold_release
  unset SAFE_GATE_NPM_ROUTE_RUN SAFE_GATE_NPM_ROUTE_NODE SAFE_GATE_NPM_ROUTE_NPM_DIR
}

# The Node of a launcher that is a program of its own (ticket 2881, the operator's decision after the second review round): the
# launcher is started as it is, and whatever it looks up by name for its Node (`exec node`, a `#!/usr/bin/env node` line) finds
# the Node beside it, the one the audit loads. A directory of safe's own scratch holds one name, `node`, a link to that Node,
# and is put first on the PATH of the launcher's runs and of the real command. It holds nothing else, so no gated tool is
# shadowed for what npm starts by name. A keeper of its own removes it (safe_gate_scratch_keeper_start): when the route unpins,
# when the gate's main shell ends however it ends, and, since the real command inherits the keeper's descriptor, when the real
# command and what holds that descriptor after it have ended. Held in an array (the directory, the keeper's descriptor), which
# the caller's environment can never name: an inherited value is neither used nor removed. Limit: a launcher that names its Node
# by an absolute path of its own is not held by this; it then runs that Node in every directory, and the audit's anchors
# (npm's version, prefix and configuration files, launcher against loader) are what remains. $1 the Node.
safe_gate_npm_route_node_hold_start() {
  local node="$1" dir="" fd=""
  unset SAFE_GATE_NPM_ROUTE_NODE_HOLD
  [[ "${node}" == /* && -f "${node}" && -x "${node}" ]] || return 1
  dir="$(safe_scratch_ensure; mktemp -d "${TMPDIR:-/tmp}/safe-gate-node.XXXXXX" 2>/dev/null)" || return 1
  if ! ln -s -- "${node}" "${dir}/node" 2>/dev/null || ! safe_gate_scratch_keeper_start "${dir}" fd; then
    rm -rf -- "${dir}"
    return 1
  fi
  SAFE_GATE_NPM_ROUTE_NODE_HOLD=("${dir}" "${fd}")
}
# Whether this process holds one: an array of its own, never a value a process inherited.
safe_gate_npm_route_node_hold_ours() {
  local declared
  declared="$(declare -p SAFE_GATE_NPM_ROUTE_NODE_HOLD 2>/dev/null)" || return 1
  [[ "${declared}" == "declare -a SAFE_GATE_NPM_ROUTE_NODE_HOLD="* ]] && (( ${#SAFE_GATE_NPM_ROUTE_NODE_HOLD[@]} == 2 ))
}
# Prints the held directory for a run of the pinned launcher; fails when the pin has none.
safe_gate_npm_route_node_dir() {
  safe_gate_npm_route_pinned && safe_gate_npm_route_node_hold_ours || return 1
  printf '%s' "${SAFE_GATE_NPM_ROUTE_NODE_HOLD[0]}"
}
safe_gate_npm_route_node_hold_release() {
  if safe_gate_npm_route_node_hold_ours; then
    rm -rf -- "${SAFE_GATE_NPM_ROUTE_NODE_HOLD[0]}"
    if [[ "${SAFE_GATE_NPM_ROUTE_NODE_HOLD[1]}" =~ ^[0-9]+$ ]]; then
      printf 'released\n' >&"${SAFE_GATE_NPM_ROUTE_NODE_HOLD[1]}" 2>/dev/null || true
      eval "exec ${SAFE_GATE_NPM_ROUTE_NODE_HOLD[1]}>&-"
    fi
  fi
  unset SAFE_GATE_NPM_ROUTE_NODE_HOLD
}

# NODE_OPTIONS on these two routes (ticket 2881): the lane's own rule (safe_gate_lane_check_node_options) decides, before the
# route's own npm and Node runs (what today's gate ran before the route was entered, the project scan and the private-registry
# question, is not the route's). An admitted value is carried as it is; any other token (a preload, a loader, an inspector)
# would run code inside the gate's own Node (the configuration audit) and the projection: one line, exit 100. $1 what is
# refused ("npm dedupe", "npm install --package-lock-only").
safe_gate_npm_route_node_options() {
  safe_gate_lane_check_node_options && return 0
  safe_gate_err "safe: BLOCKED $1 — NODE_OPTIONS has an option that cannot be carried to the npm runs of this command (a preload, a loader or an inspector would run code inside the gate's own Node and the projection); unset NODE_OPTIONS or keep only --max-old-space-size, --max-http-header-size, --stack-trace-limit and --no-warnings, then retry; details: safe explain"
  return 100
}

# The scratch directory of a route, removed when the gate's main shell ends however it ends (ticket 2881), without a trap in
# that shell: a keeper process holds the read end of a pipe whose write end only this shell holds (the descriptor is closed in
# every npm, Node and manager run of the route, and before the real command). When the route ends, it removes the directory
# itself and says so on the pipe; when the shell ends first (HUP, INT, TERM, even KILL), the keeper reads the end of the pipe
# with nothing said and removes exactly the directory mktemp returned. The keeper ignores HUP, INT and TERM, so a signal to the
# process group does not stop it before it has cleaned; the shell's own status for the signal is untouched.
# $1 the directory (absolute, as mktemp gave it), $2 the name of the variable that takes the descriptor (the route's scratch:
# SAFE_GATE_SCRATCH_KEEPER_FD, the default). A keeper does not hold another keeper's descriptor open.
# The route's descriptor is assigned here whatever the process inherited: an inherited number would be closed in every child.
SAFE_GATE_SCRATCH_KEEPER_FD=""
safe_gate_scratch_keeper_start() {
  local __keeper_dir="$1" __keeper_var="${2:-SAFE_GATE_SCRATCH_KEEPER_FD}" __keeper_fd=""
  printf -v "${__keeper_var}" '%s' ""
  [[ "${__keeper_dir}" == /?* && "${__keeper_dir}" != */ && -d "${__keeper_dir}" ]] || return 1
  exec {__keeper_fd}> >(
    trap '' HUP INT TERM
    exec >/dev/null 2>&1
    safe_gate_scratch_keeper_close
    __said=""
    IFS= read -r __said || true
    [[ "${__said}" == released ]] || rm -rf -- "${__keeper_dir}"
  )
  printf -v "${__keeper_var}" '%s' "${__keeper_fd}"
}
# The route removes its scratch and releases the keeper. $1 the directory.
safe_gate_scratch_keeper_done() {
  rm -rf -- "$1"
  if [[ "${SAFE_GATE_SCRATCH_KEEPER_FD:-}" =~ ^[0-9]+$ ]]; then
    printf 'released\n' >&"${SAFE_GATE_SCRATCH_KEEPER_FD}" 2>/dev/null || true
    eval "exec ${SAFE_GATE_SCRATCH_KEEPER_FD}>&-"
  fi
  SAFE_GATE_SCRATCH_KEEPER_FD=""
}
# In a child about to run a program that is not the gate's own: no keeper's descriptor is handed on. Never in the main shell,
# whose descriptor of the held Node's keeper is the one the real command inherits.
safe_gate_scratch_keeper_close() {
  (( BASHPID != $$ )) || return 0
  [[ ! "${SAFE_GATE_SCRATCH_KEEPER_FD:-}" =~ ^[0-9]+$ ]] || eval "exec ${SAFE_GATE_SCRATCH_KEEPER_FD}>&-"
  if safe_gate_npm_route_node_hold_ours && [[ "${SAFE_GATE_NPM_ROUTE_NODE_HOLD[1]}" =~ ^[0-9]+$ ]]; then
    eval "exec ${SAFE_GATE_NPM_ROUTE_NODE_HOLD[1]}>&-"
  fi
  return 0
}

# Full in-Node npm configuration audit for the older differential path
# (npm dedupe / npm prune) and the lockfile-only route (ticket 2828).
# Runs npm's own @npmcli/config loader (`lane-probe.cjs config-lockdiff`) on
# the project and the prepared scratch copy under the exact environment each
# run receives (including non-identifier `npm_config_//...` entries, never via
# files). Compares every key (hidden keys included), refuses active expansions
# in project/env/cli layers and alternate config files, and refuses non-empty
# relative certfile/keyfile values.
# Args: $1 project_dir, $2 scratch_dir, $3 subcommand, $4 route (lockdiff|lock-only), $5... user argv
safe_gate_npm_lockdiff_config_audit() {
  local project_dir="$1" scratch_dir="$2" subcommand="$3" route="$4"
  shift 4
  local deadline="${SAFE_GATE_LOCKDIFF_AUDIT_TIMEOUT}"
  local timeout_bin="" sub_rc=0

  timeout_bin="$(command -v timeout 2>/dev/null)" || timeout_bin=""
  if [[ -z "${timeout_bin}" || ! -x "${timeout_bin}" ]]; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} — required plain tool timeout is missing from safe's system PATH (audit-infrastructure breakage, not a package finding); install coreutils and retry; details: safe explain"
    return 100
  fi

  # Own the audit scratch directory and its EXIT/HUP/INT/TERM cleanup traps
  # inside a subshell outside every deadline-killed child process group so no
  # trap is installed on or replaced in the gate's main shell, and probe_dir
  # is removed on normal exit, refusal, timeout, and HUP/INT/TERM alike.
  (
    safe_gate_scratch_keeper_close
    local probe_dir="" probe_pid="" node_bin="" npm_dir=""
    local scrub_json='{"unset":[],"set":{}}' real_unset='[]' real_env='{}' proj_unset='[]' proj_env='{}'
    local ignore_json='[]' launcher_json="" out_json="" cause="" key="" layer="" variable="" rc=0
    local monitor=0 had_oldpwd=0 ambient_oldpwd="" proj_count=0
    local -a proj_argv=() real_argv=("$@")

    # probe_pid names the process group this shell is waiting for: the probe's.
    # The probe itself
    # runs under timeout(1), which moves it to a group of its own: after a
    # signal it ends by itself or at its deadline, and what it writes goes to a
    # file this shell has already removed.
    _lockdiff_audit_stop() {
      [[ -n "${probe_pid}" ]] || return 0
      kill -TERM -- "-${probe_pid}" 2>/dev/null || kill -TERM "${probe_pid}" 2>/dev/null || true
      wait "${probe_pid}" 2>/dev/null || true
      if kill -0 -- "-${probe_pid}" 2>/dev/null; then
        sleep 0.3
        kill -KILL -- "-${probe_pid}" 2>/dev/null || true
      fi
    }
    _lockdiff_audit_done() {
      [[ -z "${probe_dir}" ]] || rm -rf -- "${probe_dir}" 2>/dev/null || true
    }
    trap '_lockdiff_audit_done' EXIT
    trap '_lockdiff_audit_stop; exit 129' HUP
    trap '_lockdiff_audit_stop; exit 130' INT
    trap '_lockdiff_audit_stop; exit 143' TERM

    probe_dir="$(safe_scratch_ensure; mktemp -d "${TMPDIR:-/tmp}/safe-gate-lockdiff-audit.XXXXXX" 2>/dev/null)" || {
      safe_gate_err "safe: BLOCKED npm ${subcommand} — cannot allocate configuration audit storage (audit-infrastructure breakage, not a package finding); retry after fixing temporary storage; details: safe explain"
      exit 100
    }

    # The Node and npm the route pinned (safe_gate_npm_lockdiff_pin_runtime, ticket 2881): every npm run of the route is started
    # with them, so they are what this audit loads; nothing is resolved again.
    node_bin="${SAFE_GATE_NPM_ROUTE_NODE:-}"
    npm_dir="${SAFE_GATE_NPM_ROUTE_NPM_DIR:-}"
    if ! safe_gate_npm_route_pinned || [[ "${node_bin}" != /* || "${npm_dir}" != /* ]]; then
      safe_gate_err "safe: BLOCKED npm ${subcommand} — configuration audit cannot resolve npm and Node (audit-infrastructure breakage, not a package finding); install npm on PATH or check your version manager and retry — safe doctor; details: safe explain"
      exit 100
    fi

    # The projection's exact command line, its own quiet arguments included.
    safe_gate_npm_quiet_argv "$@"
    if [[ "${route}" == "lock-only" ]]; then
      proj_argv=(--package-lock-only --ignore-scripts --no-audit --no-fund --update-notifier=false --git=/bin/false --allow-git=none "${SAFE_GATE_NPM_QUIET_ARGV[@]}")
      ignore_json='["package-lock-only","packageLockOnly","ignore-scripts","ignoreScripts","audit","fund","update-notifier","updateNotifier","git","allow-git","allowGit"]'
      if [[ -n "${SAFE_DIR:-}" && -f "${SAFE_DIR}/safe-scanner.mjs" ]]; then
        proj_env="$(jq -cn --arg v "${SAFE_DIR}/safe-scanner.mjs" '{AUBE_SECURITY_SCANNER: $v}')"
      fi
    else
      proj_argv=(--package-lock-only --ignore-scripts --no-audit --no-fund --update-notifier=false "${SAFE_GATE_NPM_QUIET_ARGV[@]}")
      ignore_json='["package-lock-only","packageLockOnly","ignore-scripts","ignoreScripts","audit","fund","update-notifier","updateNotifier","allow-scripts","allowScripts","dangerously-allow-all-scripts","dangerouslyAllowAllScripts","strict-allow-scripts","strictAllowScripts"]'
      if ! scrub_json="$(safe_gate_npm_lockdiff_scrub_delta)"; then
        safe_gate_err "safe: BLOCKED npm ${subcommand} — cannot inspect script-policy environment delta for the configuration audit (audit-infrastructure breakage, not a package finding); rerun install.sh and retry; details: safe explain"
        exit 100
      fi
      real_unset="$(jq -c '.unset + ["SAFE_GATE_LOCKDIFF_PROJECTION"] | unique' <<<"${scrub_json}" 2>/dev/null)" || real_unset='["SAFE_GATE_LOCKDIFF_PROJECTION"]'
      real_env="$(jq -c '.set' <<<"${scrub_json}" 2>/dev/null)" || real_env='{}'
      if [[ -n "${SAFE_DIR:-}" && -f "${SAFE_DIR}/safe-scanner.mjs" ]]; then
        real_env="$(jq -cn --argjson base "${real_env}" --arg v "${SAFE_DIR}/safe-scanner.mjs" '$base + {AUBE_SECURITY_SCANNER: $v}')"
      fi
      # The projection is launched as the delegate is (safe_gate_npm_delegate_run, ticket 2882): it gets the real command's script-policy
      # scrub and scanner variable. Only the directory and the projection's marker tell the two runs apart (the marker reaches npm only
      # where the library is sourced without the dispatcher; modelled for both).
      proj_unset="$(jq -c '.unset' <<<"${scrub_json}" 2>/dev/null)" || proj_unset='[]'
      proj_env="$(jq -cn --argjson base "${real_env}" '$base + {SAFE_GATE_LOCKDIFF_PROJECTION: "1"}' 2>/dev/null)" || proj_env='{"SAFE_GATE_LOCKDIFF_PROJECTION":"1"}'
    fi

    # Anchor the in-Node project load to the launcher's project report on the
    # four public keys that identify the npm installation and its config files.
    # Nothing else of SAFE_GATE_LOCKDIFF_CONFIG_JSON travels to the probe.
    launcher_json="$(jq -c '{
      "npm-version": (if has("npm-version") then .["npm-version"] else null end),
      "prefix": (if has("prefix") then .["prefix"] else null end),
      "globalconfig": (if has("globalconfig") then .["globalconfig"] else null end),
      "userconfig": (if has("userconfig") then .["userconfig"] else null end)
    }' <<<"${SAFE_GATE_LOCKDIFF_CONFIG_JSON:-null}" 2>/dev/null)" || launcher_json='null'

    if ! safe_gate_lane_write_probe_script "${probe_dir}/lane-probe.cjs"; then
      safe_gate_err "safe: BLOCKED npm ${subcommand} — cannot prepare npm configuration audit inputs (audit-infrastructure breakage, not a package finding); retry after fixing temporary storage; details: safe explain"
      exit 100
    fi

    if [[ -n "${OLDPWD+x}" ]]; then
      had_oldpwd=1
      ambient_oldpwd="${OLDPWD}"
    fi
    proj_count="${#proj_argv[@]}"
    # Feed the probe input document (including the caller's command line) over
    # an anonymous pipe — never written to disk (no config.in, no here-string).
    rc=0
    monitor=0
    [[ $- != *m* ]] || monitor=1
    set -m
    (
      set -o pipefail
      jq -cn \
        --arg projectDir "${project_dir}" \
        --arg scratchDir "${scratch_dir}" \
        --argjson count "${proj_count}" \
        --argjson ignore "${ignore_json}" \
        --argjson realUnset "${real_unset}" \
        --argjson realEnv "${real_env}" \
        --argjson projectionUnset "${proj_unset}" \
        --argjson projectionEnv "${proj_env}" \
        --argjson launcher "${launcher_json}" \
        '$ARGS.positional as $argv | {$projectDir, $scratchDir, $ignore, $realUnset, $realEnv, $projectionUnset, $projectionEnv, $launcher,
           projectionArgv: $argv[:$count], realArgv: $argv[$count:]}' \
        --args -- "${proj_argv[@]}" "${real_argv[@]}" 2>/dev/null \
      | (
          safe_gate_scratch_keeper_close
          safe_gate_lockdiff_restore_oldpwd "${had_oldpwd}" "${ambient_oldpwd}"
          local -a env_u=()
          local scrub_name=""
          for scrub_name in ${SAFE_GATE_ENV_SCRUB[@]+"${SAFE_GATE_ENV_SCRUB[@]}"}; do
            env_u+=(-u "${scrub_name}")
          done
          if (( ${#env_u[@]} > 0 )); then
            safe_gate_as_delegate "${timeout_bin}" --kill-after=2s "${deadline}s" "$(command -v env)" "${env_u[@]}" \
              "${node_bin}" "${probe_dir}/lane-probe.cjs" "${npm_dir}" config-lockdiff
          else
            safe_gate_as_delegate "${timeout_bin}" --kill-after=2s "${deadline}s" \
              "${node_bin}" "${probe_dir}/lane-probe.cjs" "${npm_dir}" config-lockdiff
          fi
        )
    ) >"${probe_dir}/config.out" 2>/dev/null &
    probe_pid=$!
    (( monitor )) || set +m
    wait "${probe_pid}" || rc=$?
    probe_pid=""

    out_json=""
    [[ ! -r "${probe_dir}/config.out" ]] || out_json="$(<"${probe_dir}/config.out")"

    if (( rc == 124 || rc == 137 )); then
      safe_gate_err "safe: BLOCKED npm ${subcommand} — npm configuration audit timed out after ${deadline}s (audit-infrastructure breakage, not a package finding); fix npm configuration and retry — safe doctor; details: safe explain"
      exit 100
    fi
    if (( rc != 0 )) || ! jq -es 'length == 1 and (.[0] | type == "object" and
        ((.ok == true and (has("cause") | not))
          or ((.cause | type == "string") and ((.key | type == "string") or (.cause == "unreadable_config" and (.layer | type == "string"))))))' \
        <<<"${out_json}" >/dev/null 2>&1; then
      safe_gate_err "safe: BLOCKED npm ${subcommand} — npm configuration audit failed or returned an unreadable result (audit-infrastructure breakage, not a package finding); fix npm configuration and retry — safe doctor; details: safe explain"
      exit 100
    fi
    if jq -e '.ok == true' <<<"${out_json}" >/dev/null 2>&1; then
      exit 0
    fi

    cause="$(jq -er '.cause | strings' <<<"${out_json}" 2>/dev/null)" || cause="unknown"
    key="$(jq -r '.key // ""' <<<"${out_json}" 2>/dev/null)" || key=""
    layer="$(jq -r '.layer // ""' <<<"${out_json}" 2>/dev/null)" || layer=""
    variable="$(jq -r '.variable // ""' <<<"${out_json}" 2>/dev/null)" || variable=""
    safe_gate_npm_lockdiff_config_cause_detail "${cause}" "${key}" "${layer}" "${variable}" || true
    safe_gate_err "safe: BLOCKED npm ${subcommand} — ${SAFE_GATE_LOCKDIFF_CONFIG_DETAIL}; ${SAFE_GATE_LOCKDIFF_CONFIG_REMEDY}; details: safe explain"
    exit 100
  ) || sub_rc=$?
  return "${sub_rc}"
}

# Verify that the prepared scratch yields the same public npm configuration
# through the launcher itself as the project did (SAFE_GATE_LOCKDIFF_CONFIG_JSON,
# from safe_gate_npm_lockdiff_effective_config). This holds the launcher's own
# view of both directories: a version manager's shim can start a different npm
# installation or inject a different per-project environment in the scratch
# (which holds no .mise.toml or .tool-versions) than in the project, and
# directory-dependent settings also diverge here. Hidden keys, expansions,
# relative TLS paths, and installation anchoring are held by the in-Node audit
# (safe_gate_npm_lockdiff_config_audit) that runs before this check.
safe_gate_npm_lockdiff_config_parity() {
  local scratch="$1" subcommand="$2"
  shift 2
  local npm_delegate="" npm_argv0="" scratch_json="" differing=""

  # shellcheck disable=SC2034 # both are set by name; only that npm resolves as the delegate is checked here
  if ! safe_gate_resolve_delegate npm npm_delegate npm_argv0 >/dev/null 2>&1; then
    if [[ -n "${SAFE_GATE_DELEGATE_REFUSAL:-}" ]]; then
      safe_gate_delegate_refusal_say "npm ${subcommand}"
      return 100
    fi
    safe_gate_err "safe: BLOCKED npm ${subcommand} — projected npm config probe cannot resolve npm (audit-infrastructure breakage, not a package finding); rerun install.sh; details: safe explain"
    return 100
  fi
  local had_oldpwd=0 ambient_oldpwd=""
  if [[ -n "${OLDPWD+x}" ]]; then
    had_oldpwd=1
    ambient_oldpwd="${OLDPWD}"
  fi
  if scratch_json="$(
    cd -- "${scratch}" || exit 125
    safe_gate_lockdiff_restore_oldpwd "${had_oldpwd}" "${ambient_oldpwd}"
    safe_gate_npm_config_list safe_gate_npm_probe_run \
      --package-lock-only --ignore-scripts --no-audit --no-fund "$@" 2>/dev/null
  )"; then
    :
  else
    safe_gate_err "safe: BLOCKED npm ${subcommand} — projected npm config probe failed (audit-infrastructure breakage, not a package finding); fix npm configuration and retry — safe doctor; details: safe explain"
    return 100
  fi
  if ! jq -e 'type == "object"' <<<"${scratch_json}" >/dev/null 2>&1; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} — projected npm config probe returned an unreadable result (audit-infrastructure breakage, not a package finding); fix npm configuration and retry — safe doctor; details: safe explain"
    return 100
  fi
  if differing="$(jq -rn \
    --argjson project "${SAFE_GATE_LOCKDIFF_CONFIG_JSON:-null}" \
    --argjson projected "${scratch_json}" '
    [ (($project | keys) + ($projected | keys)) | unique | .[]
      | select($project[.] != $projected[.]) ]
    | join(", ")
  ' 2>/dev/null)"; then
    :
  else
    safe_gate_err "safe: BLOCKED npm ${subcommand} — npm config cannot be compared between the project and the lock-diff projection (audit-infrastructure breakage, not a package finding); rerun install.sh and retry; details: safe explain"
    return 100
  fi
  if [[ -n "${differing}" ]]; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} — effective npm config differs between the project and the lock-diff projection (${differing}); a directory-dependent setting (\${PWD}, relative paths) or a launcher that starts another npm or environment inside the projection cannot be mirrored; make those values absolute or pin one npm installation across both directories and retry; details: safe explain"
    return 100
  fi
  return 0
}

# npm resolves a userconfig/globalconfig path against the cwd unless it is
# already absolute, and the projection's cwd is the scratch directory while
# the delegate's is the project: such a spelling names two different config
# files, so the projection could vouch for an artifact fetched under other
# settings. Only two forms resolve identically from either cwd and pass here:
# a `/`-led path, and a `~/`-led one, which npm expands against $HOME in both
# its argv and environment forms. Every other non-empty value refuses rather
# than being rewritten — npm expands ONLY the `~/` prefix, so `~root/.npmrc`,
# `~foo` and a bare `~` are ordinary cwd-relative names to it (r1 review F2),
# and the precedence among argv and case-variant environment spellings is
# npm's to resolve, not something this gate reimplements.
safe_gate_npm_lockdiff_config_path_guard() {
  local subcommand="$1"
  shift
  local token previous="" key value kind

  for token in "$@"; do
    kind=""
    value=""
    case "${previous}" in
      --userconfig) kind="userconfig"; value="${token}" ;;
      --globalconfig) kind="globalconfig"; value="${token}" ;;
    esac
    case "${token}" in
      --userconfig=*) kind="userconfig"; value="${token#--userconfig=}" ;;
      --globalconfig=*) kind="globalconfig"; value="${token#--globalconfig=}" ;;
    esac
    previous="${token}"
    # An EMPTY argv value refuses with the relative ones: nothing pins what npm
    # resolves it to, and a resolution that cannot be predicted is not one this
    # projection can mirror. The environment loop below skips empty instead —
    # there npm's own reading is unset.
    [[ -n "${kind}" ]] || continue
    if [[ "${value}" != /* && "${value}" != '~/'* ]]; then
      safe_gate_err "safe: BLOCKED npm ${subcommand} — --${kind} names a path npm resolves against the current directory, which cannot be mirrored into the lock-diff projection; retry with an absolute or ~/ path; details: safe explain"
      return 100
    fi
  done

  # npm reads its environment keys case-insensitively and treats an empty
  # value as unset.
  for key in $(safe_caller_names); do
    case "${key,,}" in
      npm_config_userconfig) kind="userconfig" ;;
      npm_config_globalconfig) kind="globalconfig" ;;
      *) continue ;;
    esac
    value="$(safe_caller_val "${key}")"
    [[ -n "${value}" ]] || continue
    if [[ "${value}" != /* && "${value}" != '~/'* ]]; then
      safe_gate_err "safe: BLOCKED npm ${subcommand} — ${key} names a path npm resolves against the current directory, which cannot be mirrored into the lock-diff projection; retry with an absolute or ~/ path; details: safe explain"
      return 100
    fi
  done
  return 0
}

# Every in-project package.json is mirrored into the projection. At a
# workspace root the scratch otherwise carries no member manifests, and npm
# SILENTLY drops every workspace entry from the projected lockfile: the diff
# then shows removals only, nothing is audited, and the projection vouches for
# an artifact the delegate never produces (#244). The sweep is a superset
# rather than an enumeration because npm's own member discovery needs tree
# state — `npm query .workspace` answers [] without it — and reimplementing
# mapWorkspaces here would be the same guess by another name. It runs for
# every project, not only workspace roots: an in-project `file:` dependency
# needs its manifest for the same reason, and without it the projection failed
# outright.
#
# Workspace-member .npmrc files are deliberately not mirrored: npm's config
# chain is root-only, so a member rc file governs nothing in either lane.
safe_gate_npm_lockdiff_mirror_manifests() {
  local project_dir="$1" scratch="$2" subcommand="$3"
  local patterns="" pattern normalized manifest relative parent

  if patterns="$(jq -er '
    (.workspaces // [])
    | (if type == "object" then (.packages // []) else . end)
    | if type == "array" and ([.[] | type == "string"] | all) then .[] else error("malformed") end
  ' "${project_dir}/package.json" 2>/dev/null)"; then
    :
  elif jq -e '(.workspaces // []) | (if type == "object" then (.packages // []) else . end) | (type == "array") and (length == 0)' \
      "${project_dir}/package.json" >/dev/null 2>&1; then
    patterns=""
  else
    safe_gate_err "safe: BLOCKED npm ${subcommand} — the workspaces field in package.json cannot be read as a list of patterns (audit-infrastructure breakage, not a package finding); fix package.json and retry; details: safe explain"
    return 100
  fi

  # A pattern reaching outside the project root names members the sweep below
  # cannot mirror, and npm accepts such a pattern rather than rejecting it.
  # The residue judged here is normalized the way npm READS a pattern, not the
  # way it enumerates members: leading negations are stripped (parity is
  # irrelevant to whether the residue escapes), backslashes become `/` (npm 12
  # converts them, so `..\outside` escaped a raw-text guard — r1 review F1),
  # and a leading `/` is dropped (npm treats it as root-relative, so refusing
  # `/packages/*` was a false refusal). A `~`-led residue stays: npm expands no
  # tilde in a workspace pattern, it is an in-root directory name.
  while IFS= read -r pattern; do
    [[ -n "${pattern}" ]] || continue
    normalized="${pattern}"
    while [[ "${normalized}" == '!'* ]]; do normalized="${normalized#!}"; done
    normalized="${normalized//\\//}"
    while [[ "${normalized}" == /* ]]; do normalized="${normalized#/}"; done
    if [[ "${normalized}" == ".." || "${normalized}" == "../"* \
      || "${normalized}" == *"/.." || "${normalized}" == *"/../"* ]]; then
      safe_gate_err "safe: BLOCKED npm ${subcommand} — workspace pattern ${pattern} reaches outside the project root, so its members cannot be mirrored into the lock-diff projection; scope workspaces inside the project and retry; details: safe explain"
      return 100
    fi
  done <<<"${patterns}"

  # -L follows a symlinked member directory on purpose: the copy lands as an
  # ordinary file, so npm's glob in the scratch matches the same directories
  # it matches in the project. node_modules is pruned — its manifests belong
  # to installed artifacts, not to this project's own member set.
  if ! find -L "${project_dir}" -name node_modules -prune -o -name package.json -print0 \
      > "${scratch}/safe-manifest-sweep.list" 2>/dev/null; then
    rm -f -- "${scratch}/safe-manifest-sweep.list"
    safe_gate_err "safe: BLOCKED npm ${subcommand} — cannot enumerate in-project package.json manifests for the lock-diff projection (audit-infrastructure breakage, not a package finding); verify project files and retry; details: safe explain"
    return 100
  fi
  while IFS= read -r -d '' manifest; do
    relative="${manifest#"${project_dir}/"}"
    [[ "${relative}" != "${manifest}" ]] || continue
    parent="$(dirname -- "${relative}")"
    if [[ "${parent}" != "." ]] && ! mkdir -p -- "${scratch}/${parent}" 2>/dev/null; then
      rm -f -- "${scratch}/safe-manifest-sweep.list"
      safe_gate_err "safe: BLOCKED npm ${subcommand} — cannot mirror in-project package.json manifests into the lock-diff projection (audit-infrastructure breakage, not a package finding); verify project files and retry; details: safe explain"
      return 100
    fi
    if ! cp -- "${manifest}" "${scratch}/${relative}" 2>/dev/null; then
      rm -f -- "${scratch}/safe-manifest-sweep.list"
      safe_gate_err "safe: BLOCKED npm ${subcommand} — cannot mirror in-project package.json manifests into the lock-diff projection (audit-infrastructure breakage, not a package finding); verify project files and retry; details: safe explain"
      return 100
    fi
  done < "${scratch}/safe-manifest-sweep.list"
  rm -f -- "${scratch}/safe-manifest-sweep.list"
  return 0
}

# Every workspace member the project's own lockfile names must survive into
# the projected one. A member key that vanished means npm discovered a
# different member set in the scratch than it will in the project, and the
# diff would report the member's whole subtree as removals — which are never
# audited. A member the user legitimately deleted refuses here too: a faithful
# drop and a discovery failure are indistinguishable without reimplementing
# npm's member discovery, and this gate fails closed on that ambiguity.
# v1 lockfiles carry no .packages and pass vacuously.
safe_gate_npm_lockdiff_member_set_belt() {
  local project_lock="$1" projected_lock="$2" subcommand="$3"
  local missing=""

  if missing="$(jq -er --slurpfile projected "${projected_lock}" '
    ((.packages // {}) | keys | map(select(. != "" and (contains("node_modules/") | not))))
    - (($projected[0].packages // {}) | keys)
    | join(", ")
  ' "${project_lock}" 2>/dev/null)"; then
    :
  else
    safe_gate_err "safe: BLOCKED npm ${subcommand} — workspace member sets cannot be read from the lockfiles (audit-infrastructure breakage, not a package finding); repair the lockfile and retry; details: safe explain"
    return 100
  fi
  if [[ -n "${missing}" ]]; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} — the lock-diff projection resolved a different workspace member set than the project (${missing} absent from the projection), so what it vouches for is not what this command installs; run the install through the audited lane (npm ci / npm install) first, then retry; details: safe explain"
    return 100
  fi
  return 0
}

# True when a lowercased authority is a host safe-core can compare against
# Go's url.Host: a registered name or a bracketed IPv6 literal, with an
# optional port in 1..65535.
#
# LC_ALL is pinned for the match: bash character ranges are locale-collated,
# so under en_US.UTF-8 `[a-z]` matched accented letters and a Unicode host
# was emitted raw instead of refused, while npm resolves it to punycode
# (delta-5 F4).
safe_gate_valid_registry_host() {
  local host="$1" name="" port=""
  local LC_ALL=C LC_COLLATE=C

  if [[ "${host}" == \[*\] ]]; then
    name="${host}"
  elif [[ "${host}" == \[*\]:* ]]; then
    name="${host%%\]:*}]"
    port="${host##*\]:}"
  elif [[ "${host}" == *:* ]]; then
    name="${host%:*}"
    port="${host##*:}"
  else
    name="${host}"
  fi

  if [[ "${name}" == \[*\] ]]; then
    [[ "${name:1:${#name}-2}" =~ ^[0-9a-f:.]+$ ]] || return 1
  else
    [[ "${name}" =~ ^[0-9a-z]([0-9a-z._-]*[0-9a-z.])?$ ]] || return 1
  fi

  if [[ -n "${port}" ]]; then
    [[ "${port}" =~ ^[0-9]+$ ]] || return 1
    (( port >= 1 && port <= 65535 )) || return 1
  fi
  return 0
}

# Prints one lowercased host[:port] per effective npm registry. Registry
# provenance cannot safely fall back to a guessed default: private registries
# need their configured host to be audit-gated rather than over-refused.
safe_gate_npm_lockdiff_registry_hosts() {
  local project_dir="$1" subcommand="$2"
  shift 2
  local npm_delegate="" npm_argv0="" registry_json="" registry_urls="" registry_url authority host known
  local -a hosts=()

  # shellcheck disable=SC2034 # both are set by name; only that npm resolves as the delegate is checked here
  if ! safe_gate_resolve_delegate npm npm_delegate npm_argv0 >/dev/null 2>&1; then
    if [[ -n "${SAFE_GATE_DELEGATE_REFUSAL:-}" ]]; then
      safe_gate_delegate_refusal_say "npm ${subcommand}"
      return 100
    fi
    safe_gate_err "safe: BLOCKED npm ${subcommand} — effective npm registry probe cannot resolve npm (audit-infrastructure breakage, not a package finding); rerun install.sh; details: safe explain"
    return 100
  fi
  local had_oldpwd=0 ambient_oldpwd=""
  if [[ -n "${OLDPWD+x}" ]]; then
    had_oldpwd=1
    ambient_oldpwd="${OLDPWD}"
  fi
  if registry_json="$(
    cd -- "${project_dir}" || exit 125
    safe_gate_lockdiff_restore_oldpwd "${had_oldpwd}" "${ambient_oldpwd}"
    safe_gate_npm_config_list safe_gate_npm_delegate_run "$@" 2>/dev/null
  )"; then
    :
  else
    safe_gate_err "safe: BLOCKED npm ${subcommand} — effective npm registry probe failed (audit-infrastructure breakage, not a package finding); fix npm configuration and retry — safe doctor; details: safe explain"
    return 100
  fi
  # Every scoped registry key is enumerated from the effective config: a
  # literal "@scope:registry" query returns the placeholder, never the
  # project's real @foo:registry, so scoped private artifacts were
  # over-refused as remote (PR#70 delta-3 F4).
  #
  # The key must match a scope npm can actually SELECT, not merely one it
  # stores. npm keeps any `<something>:registry` line in the effective config,
  # but only resolves `@scope:registry` for a scope its package-name validator
  # accepts — which requires the scope to survive URL-encoding unchanged.
  # Accepting `not-a-scope:registry` (delta-4 F4), and then anything shaped
  # `@<junk>:registry` such as `@a b:registry` or `@a#b:registry` (delta-5 F4),
  # let a project's own .npmrc grant an arbitrary host registry provenance —
  # making a remote tarball look registry-authoritative. This class is npm's
  # unreserved set, so a legal scope is never over-refused.
  local scope_pat=$'^@[A-Za-z0-9!~*\'()._-]+:registry$'
  if registry_urls="$(jq -er --arg scope_pat "${scope_pat}" '
    if type != "object" or (.registry | type != "string")
    then error("invalid registry result")
    else [ .registry,
           ( to_entries[]
             | select(.key | test($scope_pat))
             | select(.value != null)
             | .value ) ]
      | map(if type == "string" then . else error("invalid registry result") end)
      | .[]
    end
  ' <<<"${registry_json}" 2>/dev/null)"; then
    :
  else
    safe_gate_err "safe: BLOCKED npm ${subcommand} — effective npm registry probe returned an unreadable result (audit-infrastructure breakage, not a package finding); fix npm configuration and retry — safe doctor; details: safe explain"
    return 100
  fi
  while IFS= read -r registry_url; do
    case "${registry_url,,}" in
      http://*|https://*) ;;
      *)
        safe_gate_err "safe: BLOCKED npm ${subcommand} — effective npm registry probe returned an unreadable result (audit-infrastructure breakage, not a package finding); fix npm configuration and retry — safe doctor; details: safe explain"
        return 100
        ;;
    esac
    authority="${registry_url#*://}"
    authority="${authority%%[/?#]*}"
    host="${authority##*@}"
    host="${host,,}"
    # A nonblank but malformed authority is not a host: `https://:` yielded
    # ":" and reached the allow-set (delta-4 F4). The check must equal what
    # Go's url.Host will hold on the safe-core side, so bracketed IPv6 is
    # accepted verbatim and a port outside 1..65535 is not a port at all
    # (delta-5 F4).
    if ! safe_gate_valid_registry_host "${host}"; then
      safe_gate_err "safe: BLOCKED npm ${subcommand} — effective npm registry probe returned an unreadable result (audit-infrastructure breakage, not a package finding); fix npm configuration and retry — safe doctor; details: safe explain"
      return 100
    fi
    for known in "${hosts[@]}"; do
      [[ "${known}" == "${host}" ]] && continue 2
    done
    hosts+=("${host}")
  done <<<"${registry_urls}"
  if (( ${#hosts[@]} == 0 )); then
    safe_gate_err "safe: BLOCKED npm ${subcommand} — effective npm registry probe returned an unreadable result (audit-infrastructure breakage, not a package finding); fix npm configuration and retry — safe doctor; details: safe explain"
    return 100
  fi
  printf '%s\n' "${hosts[@]}"
  return 0
}

# The ordinary project preflight is intentionally advisory for legacy install
# lanes. A lock-diff projection must fail closed instead: without a readable
# scratch verdict, the introduced set cannot be scoped safely.
safe_gate_lockdiff_scan_project() {
  local project_dir="$1" subcommand="$2" fresh="${3:-}"
  local result_file scan_log scan_status=0 broken=""
  local -a cache_args=()
  # the lockfile-only route (ticket 2479) decides on a scan of its own, never on a cached result
  [[ "${fresh}" != fresh ]] || cache_args=(--no-cache)

  if ! safe_gate_audit_available; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} — projected dependency scan is unavailable (audit-infrastructure breakage, not a package finding); rerun install.sh; details: safe explain"
    return 100
  fi

  result_file="$(safe_scratch_ensure; mktemp "${project_dir}/safe-lockdiff-result.XXXXXX" 2>/dev/null)" || {
    safe_gate_err "safe: BLOCKED npm ${subcommand} — cannot allocate a projected dependency scan result (audit-infrastructure breakage, not a package finding); retry after fixing temporary storage; details: safe explain"
    return 100
  }
  scan_log="$(safe_scratch_ensure; mktemp "${project_dir}/safe-lockdiff-scan.XXXXXX" 2>/dev/null)" || {
    rm -f -- "${result_file}"
    safe_gate_err "safe: BLOCKED npm ${subcommand} — cannot allocate projected dependency scan output (audit-infrastructure breakage, not a package finding); retry after fixing temporary storage; details: safe explain"
    return 100
  }

  (
    cd -- "${project_dir}" || exit 125
    safe_start_node_safe "${SAFE_GATE_AUDIT_EXE}" repo-audit . --deps-only --allow-missing-tools ${cache_args[@]+"${cache_args[@]}"} \
      --result-out "${result_file}"
  ) >"${scan_log}" 2>&1 || scan_status=$?

  if (( scan_status != 0 )); then
    rm -f -- "${result_file}" "${scan_log}"
    safe_gate_err "safe: BLOCKED npm ${subcommand} — projected dependency scan failed with exit ${scan_status} (audit-infrastructure breakage, not a package finding); fix the scanner and retry — safe doctor; details: safe explain"
    return 100
  fi

  # Dedupe and prune require complete scanner statuses. Lockfile-only
  # remediation also uses the scoped count and evidence of root coverage.
  SAFE_GATE_LOCKDIFF_SCAN_CRITICAL=""
  SAFE_GATE_LOCKDIFF_SCAN_NPM_COVERED=0
  SAFE_GATE_LOCKDIFF_SCAN_NPM_AUDIT_CRITICAL=""
  local reading frame='^projected[|](-|[0-9]{1,9})[|]([01])[|]([0-9]{1,9})[|]([a-z0-9._, -]*)$'
  if ! reading="$("${SAFE_DIR}/safe-core" project-scan-verdict --result "${result_file}" --projected 2>/dev/null)" ||
     [[ ! "${reading}" =~ $frame ]]; then
    rm -f -- "${result_file}" "${scan_log}"
    safe_gate_err "safe: BLOCKED npm ${subcommand} — projected dependency scan produced no readable verdict (audit-infrastructure breakage, not a package finding); fix the scanner and retry — safe doctor; details: safe explain"
    return 100
  fi
  SAFE_GATE_LOCKDIFF_SCAN_CRITICAL="${BASH_REMATCH[1]#-}"
  SAFE_GATE_LOCKDIFF_SCAN_NPM_COVERED="${BASH_REMATCH[2]}"
  SAFE_GATE_LOCKDIFF_SCAN_NPM_AUDIT_CRITICAL="${BASH_REMATCH[3]}"
  broken="${BASH_REMATCH[4]}"
  rm -f -- "${result_file}" "${scan_log}"

  if [[ -n "${broken}" ]]; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} — projected dependency scanner failure (${broken}; audit-infrastructure breakage, not a package finding); fix the scanner and retry — safe doctor; details: safe explain"
    return 100
  fi

  return 0
}

# The checks of one row of the difference or of the candidates, shared by the two routes that read them (a jq definition).
safe_gate_lockdiff_jq_rows() {
  printf '%s' 'def optional_text($k): (has($k) | not) or (.[$k] | type == "string");
    def artifact_facts: (.name | type == "string") and (.source | type == "string") and optional_text("integrity") and optional_text("host") and optional_text("unbound") and optional_text("covered_by");
    def package_entry: type == "object" and artifact_facts and (.version | type == "string");
    def change_entry: type == "object" and artifact_facts and (.from | type == "string") and (.to | type == "string");'
}

# What the lockfile says a package carries in its bundle, held to the package's tarball (ticket 2601). A bundled entry has no
# location and no integrity of its own, npm unpacks the tarball without comparing the two, and every advisory reading goes by the
# entry: one that names another version than the tarball's hides what is installed. npm fetches the tarballs, with the
# configuration of the directory it runs in (its registries, its credentials, its cache); safe-core compares each with the
# integrity the lockfile records for it before it believes anything in it, then the package.json at each entry's place with the
# entry (`safe-core project-bundles`). A lockfile with no bundled entry starts no npm. A tarball npm did not deliver is in the
# document as unread, never a failure here. $1 safe-core, $2 the lockfile, $3 a directory to create for the tarballs, $4 the
# document to write, $5 the function that runs `npm pack --ignore-scripts` with the arguments it is given, the artifact first,
# rest: options of project-bundles. Returns non-zero when there is no document.
safe_gate_npm_bundles_read() {
  local core="$1" lockfile="$2" dir="$3" out="$4" npm="$5" covers="" id name version
  shift 5
  covers="$("${core}" project-bundles "$@" --list "${lockfile}" 2>/dev/null)" || return 1
  jq -e -s 'length == 1 and (.[0] | .schema_version == 1 and (.covers | type == "array") and all(.covers[];
      (.id | type == "string" and test("^[0-9a-f]{64}$")) and (.name | type == "string") and (.version | type == "string")))' <<<"${covers}" >/dev/null 2>&1 || return 1
  mkdir -m 700 -- "${dir}" 2>/dev/null || return 1
  while IFS=$'\t' read -r id name version; do
    [[ -n "${id}" ]] || continue
    mkdir -m 700 -- "${dir}/${id}" 2>/dev/null || return 1
    # The version is the lockfile's, whatever its age: the cooldown judges what the command introduces on its own.
    "${npm}" "${name}@${version}" "--pack-destination=${dir}/${id}" --dry-run=false --min-release-age=0 >>"${dir}/npm.log" 2>&1 </dev/null || true
  done < <(jq -r '.covers[] | [.id, .name, .version] | @tsv' <<<"${covers}")
  "${core}" project-bundles "$@" --tarballs "${dir}" "${lockfile}" >"${out}" 2>/dev/null || return 1
  jq -e -s 'length == 1 and (.[0] | .schema_version == 1 and .skipped == false and (.members | type == "array") and all(.members[];
      . as $m | all("path", "name", "version", "covered_by", "reason", "detail", "gap"; . as $k | $m[$k] | type == "string")))' "${out}" >/dev/null 2>&1
}

# npm for the reading above on the older routes: the route's own npm, in the projection's directory (${bundle_dir}, of
# safe_gate_npm_route_bundles, and the route's own had_oldpwd and ambient_oldpwd), as the projection ran it. `pack` opens the
# tarball by its bare location, which an npm that defines `allow-remote` refuses as a remote source under its default (from
# npm 12); an older npm ignores the option.
safe_gate_npm_route_bundles_npm() {
  (
    cd -- "${bundle_dir}" || exit 125
    safe_gate_lockdiff_restore_oldpwd "${had_oldpwd}" "${ambient_oldpwd}"
    safe_gate_npm_delegate_run pack "$@" --ignore-scripts --allow-remote=all
  )
}

# The reading for the two routes that take their decision here (npm dedupe and prune, and the lockfile-only one). $1 the command
# for the refusal line, $2 safe-core, $3 the lockfile, $4 the directory npm runs in, $5 the scratch, rest: options of
# project-bundles. Sets SAFE_GATE_BUNDLE_ROWS, one "name@version<TAB>reason<TAB>detail" per entry that is not what the tarball
# holds, for the route to refuse in its own words. A tarball that could not be read is infrastructure: one question at the
# operator's terminal, 102 in a session with no operator, 100 when the operator declines.
SAFE_GATE_BUNDLE_ROWS=()
safe_gate_npm_route_bundles() {
  local label="$1" core="$2" lockfile="$3" bundle_dir="$4" scratch="$5" doc="" unread=""
  shift 5
  doc="${scratch}/bundles.json"
  SAFE_GATE_BUNDLE_ROWS=()
  if ! safe_gate_npm_bundles_read "${core}" "${lockfile}" "${scratch}/bundles" "${doc}" safe_gate_npm_route_bundles_npm "$@"; then
    safe_gate_err "safe: BLOCKED ${label} — what the lockfile says is bundled cannot be compared with the tarballs (audit-infrastructure breakage, not a package finding); rerun install.sh and retry; details: safe explain"
    return 100
  fi
  mapfile -t SAFE_GATE_BUNDLE_ROWS < <(jq -r '[.members[] | select(.reason != "") | [
      "\(.name)@\(.version)", .reason, (if .detail != "" then .detail else "\(.covered_by) has no integrity npm can compare" end)]] | unique[] | @tsv' "${doc}")
  unread="$(jq -r '[.members[] | select(.gap != "") | "\(.covered_by): \(.gap)"] | unique
    | if length == 0 then "" else .[0] + (if length > 1 then " (and \(length - 1) more)" else "" end) end' "${doc}")"
  [[ -n "${unread}" ]] || return 0
  unread="$(safe_gate_lane_clean "${unread}")"
  if safe_gate_operator_terminal; then
    safe_gate_tty_printf '%s\n' "safe:   ${unread}"
    if safe_gate_confirm_infra "this command" \
        "safe: what the lockfile says these packages bundle could not be compared with their tarballs — audit-infrastructure breakage, NOT a package finding." \
        "safe: proceeding judges the bundled entries as the lockfile states them, for this command only; nothing is recorded." \
        "safe: proceed without that comparison? [y/N] "; then
      return 0
    fi
    safe_gate_err "safe: BLOCKED ${label} — what the lockfile says is bundled could not be compared with the tarballs (${unread}; audit-infrastructure breakage, not a package finding), and you declined to proceed; fix connectivity and retry; details: safe explain"
    return 100
  fi
  safe_gate_err "safe: BLOCKED ${label} — what the lockfile says is bundled could not be compared with the tarballs (${unread}; audit-infrastructure breakage, not a package finding); fix connectivity and retry; to allow: ask the operator to run this command at their terminal and confirm; details: safe explain"
  return 102
}

# The audit of name@version reads the public registry's package. A registry artifact the command introduces, or would fetch,
# whose lockfile entry does not tie npm to those bytes (safe-core names the reason, projectlane.MarkUnaudited, ticket 2563) is not
# judged by that audit; nor is a bundled entry the tarball does not hold as the lockfile states it (ticket 2601).
# $1 the verb, rest: one "name@version<TAB>reason<TAB>host" per artifact (for a bundled entry what was found, in place of the
# host). One question for all of them at
# the operator's terminal, for this command alone; 102 for a session with no operator, 100 when the operator declines.
safe_gate_npm_lockdiff_unbound() {
  local subcommand="$1" row artifact reason host what first="" said=""
  local -a lines=()
  shift
  for row in "$@"; do
    IFS=$'\t' read -r artifact reason host <<<"${row}"
    case "${reason}" in
      integrity_missing) what="its lockfile entry has no integrity" ;;
      integrity_malformed) what="the integrity of its lockfile entry is not a hash npm can compare" ;;
      origin_not_canonical) what="its lockfile entry names another location than the registry's tarball of that name and version" ;;
      registry_moved) what="it would come from ${host}, with another integrity than the project's lockfile records for that version" ;;
      identity_invalid) what="its name or version is not one a registry serves" ;;
      bundled_*) what="its lockfile entry says it is bundled, and ${host}" ;;
      *) what="${reason}" ;;
    esac
    what="$(safe_gate_lane_clean "${artifact}: ${what}")"
    lines+=("${what}")
    [[ -n "${first}" ]] || first="${what}"
  done
  (( ${#lines[@]} > 0 )) || return 0
  (( ${#lines[@]} == 1 )) || said=" (and $(( ${#lines[@]} - 1 )) more)"
  if safe_gate_operator_terminal; then
    for what in "${lines[@]}"; do safe_gate_tty_printf '%s\n' "safe:   ${what}"; done
    if safe_gate_confirm_infra "these artifacts" \
        "safe: the audit reads the public registry's package of a name and version; it does not speak for what npm would fetch for ${#lines[@]} artifact(s) listed above." \
        "safe: proceeding lets npm ${subcommand} take them as the lockfile names them, for this command only; nothing is recorded." \
        "safe: proceed? [y/N] "; then
      return 0
    fi
    safe_gate_err "safe: BLOCKED npm ${subcommand} — ${first}${said}, so its audit does not speak for what npm would fetch, and you declined to proceed; repair the lockfile and retry; details: safe explain"
    return 100
  fi
  safe_gate_err "safe: BLOCKED npm ${subcommand} — ${first}${said}, so its audit does not speak for what npm would fetch; repair the lockfile and retry; to allow: ask the operator to run this command at their terminal and confirm; details: safe explain"
  return 102
}

# Project an npm dedupe/prune lockfile mutation into a scratch directory, then
# audit only the package identities introduced by that projection. Existing
# project findings are deliberately not decisions in this lane.
#
# This is the OLDER differential path, and the ONE-SHOT route of npm dedupe and prune (since ticket 1686, kept at the cutover of
# ticket 1641): the project lane (install.project_lane, on unless the operator turned it off) judges these two verbs in one
# process for the whole closure, with the plan frozen and bound, and calls neither this function nor the per-artifact audit loop
# at its end. They reach it only when the lane hands the command over: a confirmed command, a project the operator put on the
# one-shot lane, an established project shape the lane cannot bind, or the switch off. It judges the introduced artifacts one by
# one where it can and refuses otherwise, with no override of its own but one: an artifact whose audit does not speak for what npm
# would fetch (safe_gate_npm_lockdiff_unbound) asks the operator. The case_npm_*lockdiff* suite is its parity belt. The
# lockfile-only route below (safe_gate_npm_lock_only_route*, ticket 2479) projects the same way and stays with it; it is taken
# only with the switch off. The project lane shares safe_gate_npm_lockdiff_config_path_guard with these routes.
safe_gate_npm_lockdiff_preflight() {
  local subcommand="$1"
  shift
  local project_dir="${SAFE_GATE_PROJECT_DIR:-.}" lockfile_name=""
  local npm_delegate="" npm_argv0="" safe_core="" safe_core_version="" scratch="" diff_json="" introduced_rows="" registry_hosts="" rc=0
  local reify_json="" candidate_rows=""
  local had_oldpwd=0 ambient_oldpwd=""
  if [[ -n "${OLDPWD+x}" ]]; then
    had_oldpwd=1
    ambient_oldpwd="${OLDPWD}"
  fi
  local -a introduced=() unbound_rows=() registry_host_args=() platform_args=()

  if [[ -n "${SAFE_GATE_PROJECT_DIR:-}" ]]; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} — --prefix/--cwd project selectors cannot be lock-diff projected safely; cd to that project and retry (audit-infrastructure breakage, not a package finding); details: safe explain"
    return 100
  fi
  if ! safe_gate_physical_dir_into project_dir "${project_dir}"; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} — project directory cannot be read for lock-diff projection (audit-infrastructure breakage, not a package finding); retry from the project root; details: safe explain"
    return 100
  fi
  if [[ ! -f "${project_dir}/package.json" ]] || ! lockfile_name="$(safe_gate_npm_lockfile_name "${project_dir}")"; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} — package.json and an npm-shrinkwrap.json or package-lock.json are required for lock-diff projection (audit-infrastructure breakage, not a package finding); add the missing evidence and retry; details: safe explain"
    return 100
  fi
  # With no node_modules at all, the lock diff projects to empty while the
  # real command materializes EVERY lockfile artifact — nothing would be
  # audited (PR#70 review F3, operator-ruled conservative guard 2026-08-10).
  # The partial-tree half of that residual is closed further down by the
  # reify-candidate set.
  if [[ ! -d "${project_dir}/node_modules" ]]; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} — node_modules is absent, so this command would materialize every lockfile artifact without an audit; install first through the audited lane (npm ci / npm install), then retry; details: safe explain"
    return 100
  fi

  if safe_gate_npm_lockdiff_unsafe_argv "$@"; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} — ${SAFE_GATE_LOCKDIFF_OFFENDING_TOKEN} disables the lock-diff projection invariant; retry without that token; details: safe explain"
    return 100
  fi
  if safe_gate_npm_lockdiff_config_path_guard "${subcommand}" "$@"; then
    :
  else
    rc=$?
    return "${rc}"
  fi
  # npm must resolve as the delegate does (the refusals of tickets 2882 and 2888 keep their lines); then the route pins, once, the
  # Node and npm every run below is started with (ticket 2881).
  # shellcheck disable=SC2034 # both are set by name; only that npm resolves as the delegate is checked here
  safe_gate_resolve_delegate npm npm_delegate npm_argv0 "npm ${subcommand}" || return $?
  safe_gate_npm_lockdiff_pin_runtime "${project_dir}" "${subcommand}" || return $?
  if safe_gate_npm_lockdiff_effective_config "${project_dir}" "${subcommand}" "$@"; then
    :
  else
    rc=$?
    return "${rc}"
  fi
  if registry_hosts="$(safe_gate_npm_lockdiff_registry_hosts "${project_dir}" "${subcommand}" "$@")"; then
    :
  else
    rc=$?
    return "${rc}"
  fi
  local registry_host
  while IFS= read -r registry_host; do
    [[ -n "${registry_host}" ]] && registry_host_args+=(--registry-host "${registry_host}")
  done <<<"${registry_hosts}"

  safe_core="${SAFE_DIR:-}/safe-core"
  if [[ -z "${SAFE_DIR:-}" || ! -x "${safe_core}" ]]; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} — safe-core is not installed, so the lock diff cannot be audited; rerun install.sh; details: safe explain"
    return 100
  fi
  if safe_core_version="$("${safe_core}" --version 2>/dev/null)"; then
    :
  else
    safe_gate_err "safe: BLOCKED npm ${subcommand} — safe-core version cannot be read (audit-infrastructure breakage, not a package finding); rerun install.sh; details: safe explain"
    return 100
  fi
  if [[ -z "${SAFE_VERSION:-}" || "${safe_core_version}" != "${SAFE_VERSION}" ]]; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} — safe-core version ${safe_core_version:-unknown} does not match safe ${SAFE_VERSION:-unknown} (audit-infrastructure breakage, not a package finding); rerun install.sh; details: safe explain"
    return 100
  fi
  # Every npm run of this route goes through safe_gate_npm_delegate_run, which runs the pinned Node and npm (never the delegate's
  # shim: npm's delegate is often a mise shim bound to the gate's mise wrapper, and running that shim for the projection sends
  # `npm dedupe`/`npm prune` back into the gate).
  scratch="$(safe_scratch_ensure; mktemp -d "${TMPDIR:-/tmp}/safe-gate-lockdiff.XXXXXX" 2>/dev/null)" || {
    safe_gate_err "safe: BLOCKED npm ${subcommand} — cannot allocate lock-diff projection storage (audit-infrastructure breakage, not a package finding); retry after fixing temporary storage; details: safe explain"
    return 100
  }
  # Removed even when a signal ends the gate's main shell (ticket 2881); every exit below removes it through the keeper.
  safe_gate_scratch_keeper_start "${scratch}" || {
    rm -rf -- "${scratch}"
    safe_gate_err "safe: BLOCKED npm ${subcommand} — cannot allocate lock-diff projection storage (audit-infrastructure breakage, not a package finding); retry after fixing temporary storage; details: safe explain"
    return 100
  }
  if ! cp -- "${project_dir}/package.json" "${scratch}/package.json" 2>/dev/null \
      || ! cp -- "${project_dir}/${lockfile_name}" "${scratch}/${lockfile_name}" 2>/dev/null; then
    safe_gate_scratch_keeper_done "${scratch}"
    safe_gate_err "safe: BLOCKED npm ${subcommand} — cannot copy lock-diff projection inputs (audit-infrastructure breakage, not a package finding); verify project files and retry; details: safe explain"
    return 100
  fi
  # The projection must resolve under the project's own npm config (custom
  # registries, scoped registries) or it can vouch for a different artifact
  # than the delegate fetches (PR#70 review F3, same ruling). The
  # package-lock=false shape inside it was already refused above.
  if [[ -f "${project_dir}/.npmrc" ]] && ! cp -- "${project_dir}/.npmrc" "${scratch}/.npmrc" 2>/dev/null; then
    safe_gate_scratch_keeper_done "${scratch}"
    safe_gate_err "safe: BLOCKED npm ${subcommand} — cannot copy the project .npmrc into the lock-diff projection (audit-infrastructure breakage, not a package finding); verify project files and retry; details: safe explain"
    return 100
  fi
  if safe_gate_npm_lockdiff_mirror_manifests "${project_dir}" "${scratch}" "${subcommand}"; then
    :
  else
    rc=$?
    safe_gate_scratch_keeper_done "${scratch}"
    return "${rc}"
  fi
  # Last preparation steps before the projection runs: the scratch is complete,
  # so npm's own @npmcli/config loader audits both the project and the
  # projection, hidden keys included, under the environment each run receives,
  # and the launcher parity check confirms the launcher itself sees the same
  # public npm and environment in both directories.
  if safe_gate_npm_lockdiff_config_audit "${project_dir}" "${scratch}" "${subcommand}" lockdiff "$@"; then
    :
  else
    rc=$?
    safe_gate_scratch_keeper_done "${scratch}"
    return "${rc}"
  fi
  if safe_gate_npm_lockdiff_config_parity "${scratch}" "${subcommand}" "$@"; then
    :
  else
    rc=$?
    safe_gate_scratch_keeper_done "${scratch}"
    return "${rc}"
  fi

  # The invariants ride on argv alone. The npm_config_* environment copies
  # that used to accompany them asserted the same settings at lower
  # precedence, and existed ONLY in this lane — which is what made a
  # ${npm_config_package_lock}-class reference resolve differently here than
  # for the delegate.
  # An --update-notifier of the command's own is for the command npm finally
  # runs, not for this projection (safe_gate_npm_quiet_argv, ticket 3632).
  safe_gate_npm_quiet_argv "$@"
  (
    cd -- "${scratch}" || exit 125
    safe_gate_lockdiff_restore_oldpwd "${had_oldpwd}" "${ambient_oldpwd}"
    SAFE_GATE_LOCKDIFF_PROJECTION=1 \
      safe_gate_npm_delegate_run --package-lock-only --ignore-scripts --no-audit --no-fund --update-notifier=false "${SAFE_GATE_NPM_QUIET_ARGV[@]}"
  ) >"${scratch}/npm-projection.log" 2>&1 || rc=$?
  if (( rc != 0 )); then
    safe_gate_scratch_keeper_done "${scratch}"
    safe_gate_err "safe: BLOCKED npm ${subcommand} — lock-diff projection failed with exit ${rc} (audit-infrastructure breakage, not a package finding); fix npm/project metadata and retry; details: safe explain"
    return 100
  fi
  if safe_gate_npm_lockdiff_member_set_belt "${project_dir}/${lockfile_name}" "${scratch}/${lockfile_name}" "${subcommand}"; then
    :
  else
    rc=$?
    safe_gate_scratch_keeper_done "${scratch}"
    return "${rc}"
  fi

  if diff_json="$("${safe_core}" lockdiff "${registry_host_args[@]}" "${project_dir}/${lockfile_name}" "${scratch}/${lockfile_name}" 2>"${scratch}/lockdiff.err")"; then
    :
  else
    rc=$?
    safe_gate_scratch_keeper_done "${scratch}"
    safe_gate_err "safe: BLOCKED npm ${subcommand} — lock-diff analysis failed with exit ${rc} (audit-infrastructure breakage, not a package finding); repair the lockfile and retry; details: safe explain"
    return 100
  fi
  if ! jq -e "$(safe_gate_lockdiff_jq_rows)"'
    type == "object"
    and (.schema == 1)
    and (.added | type == "array")
    and (.removed | type == "array")
    and (.changed | type == "array")
    and ([ (.added[] | package_entry), (.removed[] | package_entry) ] | all)
    and ([.changed[] | change_entry] | all)
  ' <<<"${diff_json}" >/dev/null 2>&1; then
    safe_gate_scratch_keeper_done "${scratch}"
    safe_gate_err "safe: BLOCKED npm ${subcommand} — lock-diff analysis returned an unreadable result (audit-infrastructure breakage, not a package finding); rerun install.sh and retry; details: safe explain"
    return 100
  fi
  # The lock delta is only half the story. A PARTIAL tree — a node_modules
  # subdirectory deleted by hand, an install interrupted mid-write — makes the
  # real command reify lockfile entries BOTH lockfiles already agreed on, so
  # they never appear in the delta and nothing audits them (PR#70 review F3
  # residual). The reify-candidate set is those entries: what the delegated run
  # may still fetch, read from the projected lockfile against the actual tree,
  # because that lockfile is what the real command installs to.
  #
  # npm resolves an optional package's os/cpu constraints against its EFFECTIVE
  # target platform, so the candidate set is computed against the target the
  # config probe read, whatever source set it. The `=` form keeps a dash-led
  # value from reading as a flag on the safe-core side; an empty target is
  # omitted so safe-core's host mapping stands.
  [[ -n "${SAFE_GATE_LOCKDIFF_TARGET_OS:-}" ]] && platform_args+=("--os=${SAFE_GATE_LOCKDIFF_TARGET_OS}")
  [[ -n "${SAFE_GATE_LOCKDIFF_TARGET_CPU:-}" ]] && platform_args+=("--cpu=${SAFE_GATE_LOCKDIFF_TARGET_CPU}")
  if reify_json="$("${safe_core}" reify-candidates "${registry_host_args[@]}" "${platform_args[@]}" "${scratch}/${lockfile_name}" "${project_dir}" 2>"${scratch}/reify.err")"; then
    :
  else
    rc=$?
    safe_gate_scratch_keeper_done "${scratch}"
    safe_gate_err "safe: BLOCKED npm ${subcommand} — reify-candidate analysis failed with exit ${rc} (audit-infrastructure breakage, not a package finding); repair the lockfile and retry; details: safe explain"
    return 100
  fi
  if ! jq -e "$(safe_gate_lockdiff_jq_rows)"'
    def candidate_entry: package_entry and (.path | type == "string") and (.reason == "missing" or .reason == "version-mismatch" or .reason == "symlinked");
    type == "object"
    and (.schema == 1)
    and (.candidates | type == "array")
    and ([.candidates[] | candidate_entry] | all)
  ' <<<"${reify_json}" >/dev/null 2>&1; then
    safe_gate_scratch_keeper_done "${scratch}"
    safe_gate_err "safe: BLOCKED npm ${subcommand} — reify-candidate analysis returned an unreadable result (audit-infrastructure breakage, not a package finding); rerun install.sh and retry; details: safe explain"
    return 100
  fi

  # An empty delta is a clean bill of health only when the tree already carries
  # every entry the projected lockfile names; otherwise the command still
  # fetches, and the audit below is what vouches for it.
  if jq -e '(.added | length) == 0 and (.removed | length) == 0 and (.changed | length) == 0' \
      <<<"${diff_json}" >/dev/null 2>&1 \
      && jq -e '(.candidates | length) == 0' <<<"${reify_json}" >/dev/null 2>&1; then
    safe_gate_scratch_keeper_done "${scratch}"
    return 0
  fi

  if introduced_rows="$(jq -er '
    [ .added[], (.changed[] | .version = .to) ] | map({name, version, source, unbound: (.unbound // ""), host: (.host // "")})
    | unique
    | map([ .name, .version, .source, (if .unbound == "" then "-" else .unbound end), .host ] | @tsv)
    | join("\n")
  ' <<<"${diff_json}")"; then
    :
  else
    safe_gate_scratch_keeper_done "${scratch}"
    safe_gate_err "safe: BLOCKED npm ${subcommand} — lock-diff introduced-target list is unreadable (audit-infrastructure breakage, not a package finding); rerun install.sh and retry; details: safe explain"
    return 100
  fi

  # What an artifact of the delta moved to (a registry, a hash) is in its row: the audit below reads its name and version, and
  # `unbound` says when that is not what npm would fetch.
  local package name version source unbound host seen known
  while IFS=$'\t' read -r name version source unbound host; do
    [[ -n "${name}" ]] || continue
    if [[ "${source}" != "registry" && "${source}" != "bundled" ]]; then
      safe_gate_scratch_keeper_done "${scratch}"
      safe_gate_err "safe: BLOCKED npm ${subcommand} — ${name}@${version} is a ${source} artifact, not a registry artifact; not audit-gated; details: safe explain"
      return 100
    fi
    [[ "${unbound}" == "-" ]] || unbound_rows+=("${name}@${version}"$'\t'"${unbound}"$'\t'"${host}")
    known=0
    for seen in "${introduced[@]}"; do
      [[ "${seen}" == "${name}@${version}" ]] && { known=1; break; }
    done
    (( known )) || introduced+=("${name}@${version}")
  done <<<"${introduced_rows}"

  if candidate_rows="$(jq -er '
    .candidates | map({name, version, source, unbound: (.unbound // ""), host: (.host // "")})
    | unique
    | map([ .name, .version, .source, (if .unbound == "" then "-" else .unbound end), .host ] | @tsv)
    | join("\n")
  ' <<<"${reify_json}")"; then
    :
  else
    safe_gate_scratch_keeper_done "${scratch}"
    safe_gate_err "safe: BLOCKED npm ${subcommand} — reify-candidate target list is unreadable (audit-infrastructure breakage, not a package finding); rerun install.sh and retry; details: safe explain"
    return 100
  fi

  # The delta's own targets were refused above with the message that names
  # them, so a target in both sets keeps that wording; only a reify-only
  # target reaches this one.
  local row
  while IFS=$'\t' read -r name version source unbound host; do
    [[ -n "${name}" ]] || continue
    if [[ "${source}" != "registry" && "${source}" != "bundled" ]]; then
      safe_gate_scratch_keeper_done "${scratch}"
      safe_gate_err "safe: BLOCKED npm ${subcommand} — this command would materialize ${name}@${version}, a ${source} artifact, not a registry artifact; not audit-gated; details: safe explain"
      return 100
    fi
    known=0
    for seen in "${introduced[@]}"; do
      [[ "${seen}" == "${name}@${version}" ]] && { known=1; break; }
    done
    (( known )) || introduced+=("${name}@${version}")
    [[ "${unbound}" != "-" ]] || continue
    known=0
    row="${name}@${version}"$'\t'"${unbound}"$'\t'"${host}"
    for seen in "${unbound_rows[@]}"; do
      [[ "${seen}" == "${row}" ]] && { known=1; break; }
    done
    (( known )) || unbound_rows+=("${row}")
  done <<<"${candidate_rows}"

  # A bundled entry is audited under the name and version the lockfile gives it: every one of the lockfile the command writes is
  # held to the tarball that carries it, whatever the command changes.
  safe_gate_npm_route_bundles "npm ${subcommand}" "${safe_core}" "${scratch}/${lockfile_name}" "${scratch}" "${scratch}" "${registry_host_args[@]}"
  rc=$?
  if (( rc != 0 )); then
    safe_gate_scratch_keeper_done "${scratch}"
    return "${rc}"
  fi
  unbound_rows+=(${SAFE_GATE_BUNDLE_ROWS[@]+"${SAFE_GATE_BUNDLE_ROWS[@]}"})

  if (( ${#unbound_rows[@]} > 0 )); then
    safe_gate_npm_lockdiff_unbound "${subcommand}" "${unbound_rows[@]}"
    rc=$?
    if (( rc != 0 )); then
      safe_gate_scratch_keeper_done "${scratch}"
      return "${rc}"
    fi
  fi

  safe_gate_lockdiff_scan_project "${scratch}" "${subcommand}"
  rc=$?
  if (( rc != 0 )); then
    safe_gate_scratch_keeper_done "${scratch}"
    return "${rc}"
  fi

  for package in "${introduced[@]}"; do
    SAFE_GATE_ARTIFACT_LOCKFILE="${scratch}/${lockfile_name}" safe_gate_check "${package}" npm
    rc=$?
    if (( rc != 0 )); then
      safe_gate_scratch_keeper_done "${scratch}"
      return "${rc}"
    fi
  done

  safe_gate_scratch_keeper_done "${scratch}"
  return 0
}

# ---------------------------------------------------------------------------
# Lockfile-only remediation of a critical finding (ticket 2479)
# ---------------------------------------------------------------------------
#
# With the project lane off, the project scan gates on the critical findings of the lockfile AS IT STANDS. In a session with no
# operator that refused every npm command of a project whose lockfile carries a critical, the lockfile-only command that would
# remove it included, and agents got out by editing lockfiles by hand. A lockfile-only `npm install` or `npm update` installs
# nothing and runs no script, so it is judged on the lockfile it WOULD write, before anything is written:
#   - the command is one npm reads as lockfile-only (`--package-lock-only` on the command line, and npm's effective
#     configuration for the projection says so), in a project with package.json and package-lock.json and no shrinkwrap;
#   - every source the arguments, the manifest and the lockfile name is a registry package (safe-core project-admit, before the
#     projection and again on its result; an `npm:` alias counts when its target is one); a workspace root is not judged (the projection holds the root files only);
#   - the npm that projects is 12 or later: older ones run a git dependency's preparation (its scripts) while they resolve, even
#     with --ignore-scripts, and resolution can meet a git dependency in fresh registry metadata;
#   - the project's own lockfile holds the critical (a scan of the root files alone), so the command can remove it;
#   - it is projected in a scratch copy as dedupe and prune are (the same configuration guards and parity check, scripts off),
#     with git off as the project lane runs npm (`--git=/bin/false --allow-git=none`, checked in npm's effective settings), and
#     npm, asked `npm prefix` with the command's own arguments inside the copy, names the copy: no
#     spelling of a prefix or of a global location sends the projection to another directory;
#   - the projected lockfile is scanned afresh (no cache): it must hold NO critical finding in npm's dependencies (nor
#     unattributed), npm's own audit must have covered it, and every scanner must have given its whole coverage; a partial
#     remediation keeps the refusal;
#   - every artifact it introduces passes the ordinary audit (malice, advisories, cooldown, Socket), as dedupe and prune's do;
#   - the judged package.json and package-lock.json are then published by the binder's files-only mode (the project's inputs must
#     still be the bytes that were copied; npm does not run again in the project, so nothing resolves twice).
# Whatever ends the route before the publication leaves the project as it was. The operator's terminal keeps its prompt. With
# the lane on (the default since the cutover of ticket 1641) the lane owns these commands (an advisory already there never gates
# in it) and this route is not taken: it is the switch-off gate's, and stays with the older differential path. A command the
# lane hands to the one-shot route does not take it either (ticket 2758).

# The command may take the route: $1 npm's class of the verb, $2 the install-test family it belongs to (empty for none), rest:
# the whole npm argument vector. Answers from the arguments and the files present, without running anything.
safe_gate_npm_lock_only_route_candidate() {
  local class="$1" test_family="$2" arg seen=0
  shift 2
  [[ "${class}" == "install" || "${class}" == "update" ]] || return 1
  [[ -z "${test_family}" ]] || return 1
  # an audit-only pass (mise exec) publishes nothing: the wrapping tool runs the original command afterwards
  [[ "${SAFE_GATE_NO_EXEC:-}" != "1" ]] || return 1
  [[ -z "${SAFE_GATE_PROJECT_DIR:-}" ]] || return 1
  ! safe_gate_project_lane_enabled || return 1
  ! safe_gate_npm_terminator_in "$@" || return 1
  for arg in "$@"; do
    [[ "${arg}" == "--package-lock-only" || "${arg}" == "--package-lock-only=true" ]] && seen=1
  done
  (( seen )) || return 1
  [[ -f package.json && ! -L package.json && -f package-lock.json && ! -L package-lock.json ]] || return 1
  [[ ! -e npm-shrinkwrap.json && ! -L npm-shrinkwrap.json ]]
}

# The refusal the project scan would have given, with the reason this command could not be judged on its result ($2): one final
# line, exit 102 (the operator's terminal keeps its prompt). $1 the verb.
safe_gate_npm_lock_only_route_refuse() {
  local subcommand="$1" reason="$2"
  safe_gate_err "safe: BLOCKED npm ${subcommand} --package-lock-only — safe audit repo-audit found critical findings and this shell is non-interactive; ${reason}; to allow: ask the operator to re-run interactively and review; details: safe explain"
  return 102
}

# Admission of the sources (safe-core project-admit): $1 verb, $2 safe-core, $3 what is admitted (for the refusal), rest: the
# project-admit arguments. 0 admitted; otherwise the route's refusal (102) or, for an admission that cannot run, 100.
safe_gate_npm_lock_only_route_admit() {
  local subcommand="$1" safe_core="$2" what="$3" doc="" rc=0 first=""
  shift 3
  # An `npm:` alias whose target is a registry package is admitted (it is in most trees, @isaacs/cliui's string-width-cjs):
  # lockdiff audits it under the registry name it points at, and the scans read it as that package.
  doc="$("${safe_core}" project-admit --allow-registry-aliases "$@" 2>/dev/null)" || rc=$?
  if (( rc != 0 )) || ! jq -e 'type == "object" and .schema_version == 1 and (.ok | type == "boolean") and (.refusals | type == "array")
      and (.ok == ((.refusals | length) == 0))' <<<"${doc}" >/dev/null 2>&1; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} --package-lock-only — the sources of ${what} cannot be read (project-admit exit ${rc}; audit-infrastructure breakage, not a package finding); repair the manifest or lockfile and retry; details: safe explain"
    return 100
  fi
  jq -e '.ok == true' <<<"${doc}" >/dev/null 2>&1 && return 0
  first="$(jq -r '.refusals[0] | "\(.where): \(.reason)"' <<<"${doc}" 2>/dev/null | head -n 1)"
  safe_gate_npm_lock_only_route_refuse "${subcommand}" "this lockfile-only command can be judged on its result only when every source is a registry package, and ${what} names another ($(safe_gate_lane_clean "${first}"))"
}

# $1 verb, $2 the critical count of the project scan, rest: the whole npm argument vector. Called after every other check of the
# command (the named roots included) has passed; the scratch is removed whatever the end.
safe_gate_npm_lock_only_route() {
  local subcommand="$1" before="$2"
  shift 2
  local scratch="" rc=0
  # NODE_OPTIONS goes through the lane's rule before anything of the route runs (ticket 2881).
  safe_gate_npm_route_node_options "npm ${subcommand} --package-lock-only" || return $?
  safe_gate_err "safe install: safe audit repo-audit reported ${before} critical finding(s) in this project's npm dependencies; npm ${subcommand} --package-lock-only installs nothing and runs no script, so it is judged on the lockfile it would write"
  scratch="$(safe_scratch_ensure; mktemp -d "${TMPDIR:-/tmp}/safe-gate-lock-only.XXXXXX" 2>/dev/null)" || {
    safe_gate_err "safe: BLOCKED npm ${subcommand} --package-lock-only — cannot allocate projection storage (audit-infrastructure breakage, not a package finding); retry after fixing temporary storage; details: safe explain"
    return 100
  }
  # Removed even when a signal ends the gate's main shell (ticket 2881).
  safe_gate_scratch_keeper_start "${scratch}" || {
    rm -rf -- "${scratch}"
    safe_gate_err "safe: BLOCKED npm ${subcommand} --package-lock-only — cannot allocate projection storage (audit-infrastructure breakage, not a package finding); retry after fixing temporary storage; details: safe explain"
    return 100
  }
  safe_gate_npm_lock_only_route_in "${scratch}" "${subcommand}" "${before}" "$@" || rc=$?
  safe_gate_scratch_keeper_done "${scratch}"
  # The pin is this route's only: nothing after it starts npm.
  safe_gate_npm_route_unpin
  return "${rc}"
}

safe_gate_npm_lock_only_route_in() {
  local scratch="$1" subcommand="$2" before="$3"
  shift 3
  local project_dir="" safe_core="" safe_core_version="" registry_hosts="" registry_host="" diff_json="" introduced_rows=""
  local proj="${scratch}/proj" manifest_sum="" lock_sum="" npmrc_sum="absent" rc=0 after="" state_dir="" bind_doc="" line=""
  local npm_version="" npm_major="" question="${scratch}/question" proj_physical="" prefix_answer="" root_critical="" route_config="" remaining=""
  local graph_doc="" unbound=""
  # The projection's own settings, first on its command line (the user's arguments follow and are checked not to undo them): no
  # lockfile-only, no scripts, and no git at all — the project lane's pair (an unusable git binary and no git source allowed), so
  # no resolution step can clone, prepare or run a configured git, whatever the project's .npmrc names. The update check is held off
  # in the arguments themselves (safe_gate_npm_quiet_argv, ticket 3632): a command that asks for it is not refused for that.
  local -a invariants=(--package-lock-only --ignore-scripts --no-audit --no-fund --update-notifier=false --git=/bin/false --allow-git=none)
  local had_oldpwd=0 ambient_oldpwd=""
  if [[ -n "${OLDPWD+x}" ]]; then
    had_oldpwd=1
    ambient_oldpwd="${OLDPWD}"
  fi
  local -a registry_host_args=() admit_args=() raw=() introduced=()

  if ! safe_gate_physical_dir_into project_dir .; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} --package-lock-only — project directory cannot be read (audit-infrastructure breakage, not a package finding); retry from the project root; details: safe explain"
    return 100
  fi
  safe_core="${SAFE_DIR:-}/safe-core"
  if [[ -z "${SAFE_DIR:-}" || ! -x "${safe_core}" ]]; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} --package-lock-only — safe-core is not installed, so the lockfile this command would write cannot be judged; rerun install.sh; details: safe explain"
    return 100
  fi
  if ! safe_core_version="$("${safe_core}" --version 2>/dev/null)" || [[ -z "${SAFE_VERSION:-}" || "${safe_core_version}" != "${SAFE_VERSION}" ]]; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} --package-lock-only — safe-core version ${safe_core_version:-unknown} does not match safe ${SAFE_VERSION:-unknown} (audit-infrastructure breakage, not a package finding); rerun install.sh; details: safe explain"
    return 100
  fi
  # npm must resolve as the delegate does (its refusals keep their lines). Every npm run of this route then goes through
  # safe_gate_npm_delegate_run with the Node and npm pinned below (ticket 2881), never the delegate's shim: npm's delegate is often
  # a mise shim bound to the gate's mise wrapper, and running that shim for the projection sends `npm install` back into the gate.
  # shellcheck disable=SC2034 # both are set by name; only that npm resolves is checked here
  local npm_delegate="" npm_argv0=""
  safe_gate_resolve_delegate npm npm_delegate npm_argv0 "npm ${subcommand}" || return $?
  # The projection holds the root files only; at a workspace root npm would drop every member from the lockfile it writes.
  if ! jq -e 'type == "object" and (has("workspaces") | not)' "${project_dir}/package.json" >/dev/null 2>&1; then
    safe_gate_npm_lock_only_route_refuse "${subcommand}" "package.json declares workspaces (or cannot be read), and the lockfile of a workspace root cannot be judged from the root files alone"
    return $?
  fi

  # Every source named before anything runs: the arguments, the manifest (its overrides included) and the lockfile.
  safe_gate_collect raw "$(safe_gate_npm_packages "${@:SAFE_GATE_SUBCMD_IDX+1}")"
  local spec
  for spec in ${raw[@]+"${raw[@]}"}; do
    admit_args+=(--arg "${spec}")
  done
  safe_gate_npm_lock_only_route_admit "${subcommand}" "${safe_core}" "the project" \
    --manifest "${project_dir}/package.json" --lockfile "${project_dir}/package-lock.json" ${admit_args[@]+"${admit_args[@]}"} || return $?

  # The projection of dedupe and prune, its guards in the same order (see safe_gate_npm_lockdiff_preflight).
  safe_gate_npm_lockdiff_config_path_guard "${subcommand}" "$@" || return $?
  safe_gate_npm_lockdiff_pin_runtime "${project_dir}" "${subcommand}" || return $?
  safe_gate_npm_lockdiff_effective_config "${project_dir}" "${subcommand}" "$@" || return $?
  if ! jq -e '."package-lock-only" == true' <<<"${SAFE_GATE_LOCKDIFF_CONFIG_JSON:-}" >/dev/null 2>&1; then
    safe_gate_npm_lock_only_route_refuse "${subcommand}" "npm does not read this command as lockfile-only (a later setting turns --package-lock-only off), so it would install"
    return $?
  fi
  registry_hosts="$(safe_gate_npm_lockdiff_registry_hosts "${project_dir}" "${subcommand}" "$@")" || return $?
  while IFS= read -r registry_host; do
    [[ -n "${registry_host}" ]] && registry_host_args+=(--registry-host "${registry_host}")
  done <<<"${registry_hosts}"

  # The inputs are copied once; what is published later must find the project's files still byte for byte these.
  if ! mkdir -m 700 -- "${proj}" 2>/dev/null \
      || ! cp -- "${project_dir}/package.json" "${proj}/package.json" 2>/dev/null \
      || ! cp -- "${project_dir}/package-lock.json" "${proj}/package-lock.json" 2>/dev/null \
      || { [[ -f "${project_dir}/.npmrc" ]] && ! cp -- "${project_dir}/.npmrc" "${proj}/.npmrc" 2>/dev/null; } \
      || ! cp -- "${proj}/package-lock.json" "${scratch}/before-lock.json" 2>/dev/null; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} --package-lock-only — cannot copy the projection inputs (audit-infrastructure breakage, not a package finding); verify project files and retry; details: safe explain"
    return 100
  fi
  manifest_sum="$(safe_gate_sha256_file "${proj}/package.json")"
  lock_sum="$(safe_gate_sha256_file "${proj}/package-lock.json")"
  [[ ! -f "${proj}/.npmrc" ]] || npmrc_sum="$(safe_gate_sha256_file "${proj}/.npmrc")"
  if [[ ! "${manifest_sum}" =~ ^[0-9a-f]{64}$ || ! "${lock_sum}" =~ ^[0-9a-f]{64}$ || ! "${npmrc_sum}" =~ ^([0-9a-f]{64}|absent)$ ]]; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} --package-lock-only — cannot digest the projection inputs (audit-infrastructure breakage, not a package finding); retry; details: safe explain"
    return 100
  fi
  [[ "${npmrc_sum}" == absent ]] || npmrc_sum="sha256:${npmrc_sum}"
  safe_gate_npm_lockdiff_config_audit "${project_dir}" "${proj}" "${subcommand}" lock-only "$@" || return $?
  safe_gate_npm_lockdiff_config_parity "${proj}" "${subcommand}" "$@" || return $?
  # npm's effective settings for the projection, read in the copy with the projection's exact command line: the invariants hold.
  rc=0
  route_config="$(
    cd -- "${proj}" || exit 125
    safe_gate_lockdiff_restore_oldpwd "${had_oldpwd}" "${ambient_oldpwd}"
    safe_gate_npm_config_list safe_gate_npm_delegate_run "${invariants[@]}" "$@" 2>/dev/null
  )" || rc=$?
  if (( rc != 0 )) || ! jq -e 'type == "object"' <<<"${route_config}" >/dev/null 2>&1; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} --package-lock-only — npm's configuration for the projection cannot be read (audit-infrastructure breakage, not a package finding); fix npm configuration and retry — safe doctor; details: safe explain"
    return 100
  fi
  if ! jq -e '."package-lock-only" == true and ."ignore-scripts" == true and .git == "/bin/false" and ."allow-git" == "none"' \
      <<<"${route_config}" >/dev/null 2>&1; then
    safe_gate_npm_lock_only_route_refuse "${subcommand}" "its arguments undo a setting the projection needs (package-lock-only, ignore-scripts, git=/bin/false, allow-git=none), or npm does not define them"
    return $?
  fi

  # Resolution can meet a git dependency in registry metadata nobody has read yet. npm 12 (pacote 22) honours --ignore-scripts
  # when it prepares one; older ones run its install and prepare scripts while they resolve. The npm asked is the one that
  # projects: the same launch in the same directory (a version manager's shim picks npm by directory).
  npm_version="$(
    cd -- "${proj}" || exit 125
    safe_gate_lockdiff_restore_oldpwd "${had_oldpwd}" "${ambient_oldpwd}"
    safe_gate_npm_delegate_run --version 2>/dev/null </dev/null
  )" || npm_version=""
  npm_major="${npm_version%%.*}"
  if [[ ! "${npm_major}" =~ ^[0-9]+$ ]] || (( 10#${npm_major} < 12 )); then
    safe_gate_npm_lock_only_route_refuse "${subcommand}" "npm $(safe_gate_lane_clean "${npm_version:-unknown}") can run a git dependency's scripts while it resolves, even with --ignore-scripts; this route needs npm 12 or later"
    return $?
  fi

  # npm, not an argument scanner, says which directory this command writes: asked `npm prefix` with the command's own arguments
  # (its word replaced, safe_gate_project_lane_pin_npm_line) inside the copy, it must name the copy. Any spelling of a prefix, a
  # global location or a workspace selection answers otherwise (or fails), and the projection never runs.
  rc=0
  if ! mkdir -m 700 -- "${question}" 2>/dev/null || ! proj_physical="$(cd -- "${proj}" && pwd -P)"; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} --package-lock-only — cannot prepare the projection (audit-infrastructure breakage, not a package finding); retry after fixing temporary storage; details: safe explain"
    return 100
  fi
  prefix_answer="$(
    cd -- "${proj}" || exit 125
    safe_gate_lockdiff_restore_oldpwd "${had_oldpwd}" "${ambient_oldpwd}"
    safe_gate_project_lane_pin_npm_line prefix "${question}" "$@" || exit $?
    printf '%sx' "${SAFE_GATE_PIN_ANSWER}"
  )" || rc=$?
  prefix_answer="${prefix_answer%x}"
  if (( rc != 0 )); then
    safe_gate_npm_lock_only_route_refuse "${subcommand}" "npm cannot say which directory this command writes (npm prefix with its arguments exited ${rc}), so it cannot be judged in a copy; nothing ran"
    return $?
  fi
  if [[ "${prefix_answer}" != "${proj_physical}"$'\n' ]]; then
    safe_gate_npm_lock_only_route_refuse "${subcommand}" "its arguments send npm to another directory than the one it is judged in (npm prefix), so it cannot be judged in a copy; nothing ran"
    return $?
  fi

  # The critical must be one this command can remove: in the project's own lockfile, not in a nested project the scan also read.
  SAFE_GATE_LOCKDIFF_SCAN_CRITICAL=""
  safe_gate_lockdiff_scan_project "${proj}" "${subcommand}" || return $?
  root_critical="${SAFE_GATE_LOCKDIFF_SCAN_CRITICAL}"
  if [[ ! "${root_critical}" =~ ^[0-9]+$ ]]; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} --package-lock-only — the scan of the project's lockfile gave no critical count (audit-infrastructure breakage, not a package finding); fix the scanner and retry — safe doctor; details: safe explain"
    return 100
  fi
  if (( root_critical == 0 )); then
    safe_gate_npm_lock_only_route_refuse "${subcommand}" "the critical finding is not in this project's package-lock.json (another lockfile in the project carries it), so this command cannot remove it"
    return $?
  fi

  # No SAFE_GATE_LOCKDIFF_PROJECTION marker here (only the test stub reads it): the projection's environment is the probes' own.
  rc=0
  safe_gate_npm_quiet_argv "$@"
  (
    cd -- "${proj}" || exit 125
    safe_gate_lockdiff_restore_oldpwd "${had_oldpwd}" "${ambient_oldpwd}"
    safe_gate_npm_delegate_run "${invariants[@]}" "${SAFE_GATE_NPM_QUIET_ARGV[@]}"
  ) >"${scratch}/npm-projection.log" 2>&1 || rc=$?
  if (( rc != 0 )); then
    safe_gate_err "safe: BLOCKED npm ${subcommand} --package-lock-only — npm could not write the lockfile in the projection (exit ${rc}; nothing was written to the project); fix the manifest and retry; details: safe explain"
    return 100
  fi
  if [[ ! -f "${proj}/package-lock.json" || -L "${proj}/package-lock.json" || ! -f "${proj}/package.json" || -L "${proj}/package.json" \
      || -e "${proj}/npm-shrinkwrap.json" || -L "${proj}/npm-shrinkwrap.json" ]]; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} --package-lock-only — the projection did not leave one package.json and one package-lock.json (audit-infrastructure breakage, not a package finding); retry; details: safe explain"
    return 100
  fi
  safe_gate_npm_lock_only_route_admit "${subcommand}" "${safe_core}" "the lockfile it would write" \
    --manifest "${proj}/package.json" --lockfile "${proj}/package-lock.json" || return $?

  # What it introduces, from the two lockfiles: a name, a version, or other bytes for a version the project already had (another
  # registry, another hash). Whether an entry is the artifact its audit reads is asked of every entry further down.
  if ! diff_json="$("${safe_core}" lockdiff ${registry_host_args[@]+"${registry_host_args[@]}"} "${scratch}/before-lock.json" "${proj}/package-lock.json" 2>/dev/null)" \
      || ! jq -e "$(safe_gate_lockdiff_jq_rows)"'
        type == "object" and (.schema == 1) and (.added | type == "array") and (.removed | type == "array") and (.changed | type == "array")
        and ([ (.added[] | package_entry), (.removed[] | package_entry) ] | all) and ([.changed[] | change_entry] | all)' <<<"${diff_json}" >/dev/null 2>&1 \
      || ! introduced_rows="$(jq -er '
        [ .added[], (.changed[] | .version = .to) ] | map({name, version, source}) | unique
        | map([ .name, .version, .source ] | @tsv) | join("\n")' <<<"${diff_json}")"; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} --package-lock-only — the lockfile it would write cannot be compared with the project's (audit-infrastructure breakage, not a package finding); repair the lockfile and retry; details: safe explain"
    return 100
  fi
  local name version source
  while IFS=$'\t' read -r name version source; do
    [[ -n "${name}" ]] || continue
    if [[ "${source}" != "registry" && "${source}" != "bundled" ]]; then
      safe_gate_err "safe: BLOCKED npm ${subcommand} --package-lock-only — ${name}@${version} is a ${source} artifact, not a registry artifact; not audit-gated; details: safe explain"
      return 100
    fi
    introduced+=("${name}@${version}")
  done <<<"${introduced_rows}"

  # What is audited and scanned is each entry's name@version, as the public registry serves it; the lockfile must name exactly
  # those artifacts. Every entry of the lockfile it would write, changed or not, is held to the project lane's binding rule
  # (project-graph) with the public registry as the only expected host: a registry tarball with an integrity at the canonical
  # location of that name and version on registry.npmjs.org, or a bundled entry its bound parent covers. A `resolved` or a
  # `name` that points elsewhere (an alias entry included), a tarball on another configured registry (a scope's), an entry with
  # no integrity, or a source that is not a registry one, link or local directory included, is not judged.
  if ! graph_doc="$("${safe_core}" project-graph "${proj}/package-lock.json" 2>/dev/null)" \
      || ! jq -e '.schema_version == 1 and (.bindability.bound | type == "boolean") and (.bindability.unbound | type == "array")
        and (.bindability.bound == (.bindability.unbound | length == 0)) and (.graph.occurrences | type == "array")
        and all(.graph.occurrences[]; (.path | type == "string") and (.kind | type == "string") and (.bundled | type == "boolean"))' \
        <<<"${graph_doc}" >/dev/null 2>&1; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} --package-lock-only — the lockfile it would write cannot be analysed (audit-infrastructure breakage, not a package finding); repair the lockfile and retry; details: safe explain"
    return 100
  fi
  if ! jq -e '.bindability.bound == true' <<<"${graph_doc}" >/dev/null 2>&1; then
    unbound="$(jq -r '(.bindability.unbound | length) as $n | .bindability.unbound[0]
      | "\(.path): \(.name)@\(.version), \(.reason)" + (if $n > 1 then " (and \($n - 1) more)" else "" end)' <<<"${graph_doc}" 2>/dev/null)"
    safe_gate_npm_lock_only_route_refuse "${subcommand}" "the lockfile it would write names an artifact that is not the public registry's tarball, with its integrity, of the name and version its audit reads ($(safe_gate_lane_clean "${unbound}")), so it cannot be judged; nothing was written"
    return $?
  fi
  # The binder admits a link or a local directory inside the project; this route judges registry artifacts only.
  unbound="$(jq -r '[.graph.occurrences[] | select((.kind == "registry" or (.bundled and .kind == "unknown")) | not)]
    | if length == 0 then "" else "\(.[0].path): \(.[0].kind)" + (if length > 1 then " (and \(length - 1) more)" else "" end) end' <<<"${graph_doc}" 2>/dev/null)" \
    || unbound="unreadable"
  if [[ -n "${unbound}" ]]; then
    safe_gate_npm_lock_only_route_refuse "${subcommand}" "the lockfile it would write holds an entry that is not a registry artifact ($(safe_gate_lane_clean "${unbound}")), so it cannot be judged; nothing was written"
    return $?
  fi
  # The scans and the audits below read a bundled entry as the lockfile states it: it must be what its parent's tarball holds.
  safe_gate_npm_route_bundles "npm ${subcommand} --package-lock-only" "${safe_core}" "${proj}/package-lock.json" "${proj}" "${scratch}" || return $?
  if (( ${#SAFE_GATE_BUNDLE_ROWS[@]} > 0 )); then
    IFS=$'\t' read -r unbound _ line <<<"${SAFE_GATE_BUNDLE_ROWS[0]}"
    unbound="${unbound}: ${line}"
    (( ${#SAFE_GATE_BUNDLE_ROWS[@]} == 1 )) || unbound+=" (and $(( ${#SAFE_GATE_BUNDLE_ROWS[@]} - 1 )) more)"
    safe_gate_npm_lock_only_route_refuse "${subcommand}" "the lockfile it would write says a package is bundled that the tarball does not hold as stated ($(safe_gate_lane_clean "${unbound}")), so it cannot be judged; nothing was written"
    return $?
  fi

  # The lockfile it would write must hold no critical finding at all in npm's dependencies, on a scan of its own that npm's audit
  # covered.
  SAFE_GATE_LOCKDIFF_SCAN_CRITICAL=""
  SAFE_GATE_LOCKDIFF_SCAN_NPM_COVERED=0
  safe_gate_lockdiff_scan_project "${proj}" "${subcommand}" fresh || return $?
  after="${SAFE_GATE_LOCKDIFF_SCAN_CRITICAL}"
  if [[ ! "${after}" =~ ^[0-9]+$ ]]; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} --package-lock-only — the scan of the lockfile it would write gave no critical count (audit-infrastructure breakage, not a package finding); fix the scanner and retry — safe doctor; details: safe explain"
    return 100
  fi
  if [[ "${SAFE_GATE_LOCKDIFF_SCAN_NPM_COVERED}" != 1 ]]; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} --package-lock-only — npm's audit did not cover the lockfile it would write, so its zero critical findings prove nothing (audit-infrastructure breakage, not a package finding); fix the scanner and retry — safe doctor; details: safe explain"
    return 100
  fi
  if [[ "${SAFE_GATE_LOCKDIFF_SCAN_NPM_AUDIT_CRITICAL}" =~ ^[0-9]+$ ]] && (( SAFE_GATE_LOCKDIFF_SCAN_NPM_AUDIT_CRITICAL > after )); then
    after="${SAFE_GATE_LOCKDIFF_SCAN_NPM_AUDIT_CRITICAL}"
  fi
  if (( after > 0 )); then
    safe_gate_npm_lock_only_route_refuse "${subcommand}" "the lockfile this command would write still carries ${after} critical finding(s) in its npm dependencies (${before} now), so nothing was written; a command that leaves none passes unattended"
    return $?
  fi

  # The package audit passes silently when the auditor is gone; here that is no audit at all.
  if ! safe_gate_audit_available; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} --package-lock-only — the package auditor is unavailable, so what the command introduces cannot be audited (audit-infrastructure breakage, not a package finding); rerun install.sh; details: safe explain"
    return 100
  fi
  local package
  for package in ${introduced[@]+"${introduced[@]}"}; do
    SAFE_GATE_ARTIFACT_LOCKFILE="${proj}/package-lock.json" safe_gate_check "${package}" npm || return $?
  done

  # Publication: the binder's files-only mode (no command, no tree). The binder takes the project's lock and refuses when a
  # project file is no longer what was copied.
  state_dir="$(realpath -m -- "${SAFE_ROOT_DATA}/project-lane/state" 2>/dev/null)" || state_dir=""
  if [[ "${state_dir}" == /* && ! -d "${state_dir}" ]]; then
    mkdir -p -- "${state_dir%/*}" 2>/dev/null && mkdir -m 700 -- "${state_dir}" 2>/dev/null
  fi
  if [[ "${state_dir}" != /* || ! -d "${state_dir}" ]]; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} --package-lock-only — safe's state directory cannot be prepared (audit-infrastructure breakage, not a package finding); nothing was written; fix safe's data directory and retry; details: safe explain"
    return 100
  fi
  rc=0
  bind_doc="${scratch}/bind.json"
  "${safe_core}" project-bind --files-only --project "${project_dir}" --take-lock --state-dir "${state_dir}" \
    --publish "package.json=${proj}/package.json" --publish "package-lock.json=${proj}/package-lock.json" \
    --live "package.json=sha256:${manifest_sum}" --live "package-lock.json=sha256:${lock_sum}" \
    --live "npm-shrinkwrap.json=absent" --live ".npmrc=${npmrc_sum}" \
    >"${bind_doc}" 2>"${scratch}/bind.err" </dev/null || rc=$?
  while IFS= read -r line; do
    [[ -n "${line}" ]] && safe_gate_err "safe install: left in the project, not removed: $(safe_gate_lane_clean "${line}")"
  done < <(jq -r '.recovery.left[]? | "\(.name) (\(.reason))"' "${bind_doc}" 2>/dev/null)
  while IFS= read -r line; do
    [[ -n "${line}" ]] && safe_gate_err "safe install: RETAINED, inspect it: $(safe_gate_lane_clean "${line}")"
  done < <(jq -r '.publication.retained[]? | "\(.name) at \(.location): \(.observed)"' "${bind_doc}" 2>/dev/null)
  if (( rc == 0 )) && jq -e 'type == "object" and .schema_version == 1 and .outcome == "published" and .exit == 0
      and .install.ran == false and .publication.state == "committed" and (.publication.retained | length) == 0
      and ((.publication.published | sort) == ["package-lock.json", "package.json"]) and (.inputs_changed | length) == 0' "${bind_doc}" >/dev/null 2>&1; then
    if [[ "${before}" =~ ^[0-9]+$ ]] && (( before > root_critical )); then
      remaining="; $(( before - root_critical )) other critical finding(s) remain in other lockfiles of the project"
    fi
    safe_gate_err "safe: npm ${subcommand} --package-lock-only: the lockfile it wrote carries no critical finding in npm dependencies (${root_critical} before${remaining}); the judged package.json and package-lock.json were published; nothing was installed and no script ran"
    return 0
  fi
  if (( rc == 33 )) && jq -e '.outcome == "inputs_changed"' "${bind_doc}" >/dev/null 2>&1; then
    safe_gate_err "safe: BLOCKED npm ${subcommand} --package-lock-only — a project file changed since it was judged ($(safe_gate_lane_clean "$(jq -r '[.inputs_changed[]? | .path] | join(", ")' "${bind_doc}" 2>/dev/null)")); nothing was published; retry the command; details: safe explain"
    return 100
  fi
  safe_gate_err "safe: BLOCKED npm ${subcommand} --package-lock-only — the judged files were not published (project-bind exit ${rc}: $(safe_gate_lane_clean "$(jq -r '"\(.outcome // "no result"): \(.reason // "")"' "${bind_doc}" 2>/dev/null | head -n 1)")); check the project and retry; details: safe explain"
  return 100
}

# ---------------------------------------------------------------------------
# Project lane (npm): the gate of npm project commands unless the operator turned it off (install.project_lane)
# ---------------------------------------------------------------------------
#
# Spec 1625 (Safe Lanes slice 1), "Binding", as revised after the critical
# review of the first pass. Unless the operator switched it off, an npm install or update is
# judged on what it INTRODUCES and installed exactly as judged. The gate owns
# the projection, the decision and the materialisation; the materialisation is
# `safe-core project-bind`, which stages the tree, verifies it and publishes it
# (see docs/architecture.md: the order of its steps and what each leaves).
#
# Order of the steps, and what a failure leaves in the project:
#   1. route: the lane is the command's only if npm's EFFECTIVE configuration
#      says it is not global; audit-only mode and `--` refuse ... untouched
#   2. one exclusive flock on the project directory, before the first read,
#      held until exit (dry runs included) ......................... untouched
#   3. one snapshot of manifest, lockfile, .npmrc; the snapshot is compared to
#      the HEAD blob; admission of arguments, manifest, snapshot lockfile,
#      tree root, registry, private origins ........................ untouched
#   4. guards and projection in a scratch copy, with ONE npm, a controlled
#      start-up environment and git disabled ........................ untouched
#   5. project-diff, advisory evidence, publish times, project-decide ... untouched
#      anything but "clear" refuses (104/100/102)
#   6. project-bind: staging, frozen install, strict verification, publication;
#      its outcome decides the exit; what it reports reaches the operator
# No script runs in this lane (ticket 1638): after step 6 it says which install-time scripts the command left unrun.

# One configuration key under install: the switch of the lane (ticket 1641). THE RULE, stated once: the lane is ON unless the
# operator's run configuration is exactly one JSON document, an object, whose `install.project_lane` is the boolean `false`. No file,
# no key, a file that does not parse, several documents, "false", 0 or null leave it on. `bin/safe-run` reads the same rule
# (host_export_closure_keys); tests/contract/drift.sh holds the two programs to one text and one behaviour.
# The operator's configuration only: the run directory under the record's configuration root. No variable names another and
# the caller's home is not read, so neither a directory a project names nor a changed home can turn the lane off.
safe_gate_project_lane_switched_off() {
  local config out
  config="$(safe_gate_trust_store_file config.json)"
  [[ -f "${config}" ]] || return 1
  out="$(jq -e -s 'length == 1 and (.[0] | type == "object") and (.[0].install.project_lane? == false)' "${config}" 2>/dev/null)" || return 1
  [[ "${out}" == "true" ]]
}
safe_gate_project_lane_enabled() { ! safe_gate_project_lane_switched_off; }

# Control-character and one-line cleaning only, for text built from validated
# tokens (no credential redaction).
safe_gate_lane_clean_controls() {
  printf '%s' "$1" | LC_ALL=C tr -d '\000-\010\013-\037\177' | LC_ALL=C tr '\t\n' '  ' \
    | LC_ALL=C sed -E $'s/\xc2[\x80-\x9f]//g; s/\xe2\x80[\x8b-\x8f\xa8-\xae]//g; s/\xe2\x81[\xa0-\xaf]//g; s/\xef\xbb\xbf//g; s/\xd8\x9c//g'
}

# Text that reaches an operator's terminal from uncontrolled input (a child's
# diagnostic, the caller's arguments, a project file): control characters
# removed and whitespace runs flattened to one line, then credentials redacted
# by `safe-core lane-redact` (internal/laneredact). Fails closed when safe-core
# is unavailable, exits non-zero, or does not write exactly one non-empty
# record terminated by a single newline: prints a fixed safe-owned breakage
# notice instead of the input.
# This framing check catches a program that does not speak the line protocol
# (an older core, another program); it cannot tell a redaction from an echo,
# and the program beside the dispatcher is trusted as every other component
# of the gate is.
safe_gate_lane_clean() {
  local LC_ALL=C cleaned core="${SAFE_DIR:-}/safe-core" raw="" body="" rc=0
  cleaned="$(safe_gate_lane_clean_controls "$1")"
  [[ -n "${cleaned}" ]] || return 0
  if [[ -x "${core}" ]]; then
    raw="$(
      rc=0
      printf '%s\n' "${cleaned}" | "${core}" lane-redact 2>/dev/null || rc=$?
      printf 'x'
      exit "${rc}"
    )" || rc=$?
    if (( rc == 0 )) && [[ "${raw}" == *$'\nx' ]]; then
      body="${raw%$'\nx'}"
      if [[ -n "${body}" && "${body}" != *$'\n'* ]]; then
        printf '%s' "${body}"
        return 0
      fi
    fi
  fi
  printf '%s' "(redacted: safe-core unavailable — safe breakage, not a package finding; rerun install.sh)"
}

# The one renderer of every child diagnostic: each line cleaned, the last one
# included when it has no newline; $2 prefixes each line, $3 keeps only the last
# N lines.
safe_gate_lane_render() {
  local file="$1" prefix="${2:-}" tail_n="${3:-0}" from="${4:-tail}" line
  [[ -s "${file}" ]] || return 0
  while IFS= read -r line || [[ -n "${line}" ]]; do
    safe_gate_err "${prefix}$(safe_gate_lane_clean "${line}")"
  done < <(if (( tail_n > 0 )) && [[ "${from}" == head ]]; then head -n "${tail_n}" -- "${file}"; elif (( tail_n > 0 )); then tail -n "${tail_n}" -- "${file}"; else cat -- "${file}"; fi 2>/dev/null)
}

# Every refusal of this lane RECORDS itself and returns its code: nothing is printed and nothing is asked at the site. The
# final stderr line is printed ONCE, at the lane's top level (safe_gate_project_lane_conclude), where the operator's terminal
# may be asked about a CONFIRMABLE refusal. Confirmable is an explicit KIND given at the site (the *_kind functions below), from
# the closed list of safe_gate_project_lane_kinds: a refusal is never confirmable by default, by its phase or by its text. What the
# operator may confirm is only the loss of the lane's JUDGEMENT of the closure, never a safety check of the lane's own; an input
# npm or Node would load at start-up, a storage destination, a link or special file where a regular one is needed, a live lockfile
# that is unsafe or not completely decoded, the lane's own safety, the reused guards and npm's own errors are never kinds.
safe_gate_project_lane_kinds() {
  printf '%s\n' command_form project_shape npm_capability baseline_history npm_setting
}

# $1 code, $2 verb, $3 what is at stake, $4 what to do. Never confirmable.
safe_gate_project_lane_refuse() {
  local code="$1" verb="$2"
  SAFE_GATE_LANE_REFUSAL_CODE="${code}"
  SAFE_GATE_LANE_REFUSAL_VERB="${verb}"
  SAFE_GATE_LANE_REFUSAL_STAKE="$(safe_gate_lane_clean "$3")"
  SAFE_GATE_LANE_REFUSAL_TODO="$(safe_gate_lane_clean "$4")"
  SAFE_GATE_LANE_REFUSAL_MARK=0
  SAFE_GATE_LANE_REFUSAL_KIND=""
  return "${code}"
}

# The configuration keys that are START-UP INPUTS or STORAGE DESTINATIONS: what npm or Node would load or write before the lane
# could look at it. They are never confirmable, whatever names them (an option, an environment variable, an effective
# configuration); every other key is an ordinary setting. A key in doubt is on this list.
safe_gate_project_lane_never_keys() {
  printf '%s\n' node-options script-shell onload-script extension-file userconfig globalconfig cache logs-dir
}

# 0 when the command names a start-up input or a storage destination: by an option (read with the gate's own parser, so an
# abbreviation or a shorthand counts), by the environment (any case; NODE_OPTIONS), or by an effective-configuration document seen
# so far. Reads SAFE_GATE_LANE_ARGS and SAFE_GATE_LANE_CONFIG_NEVER.
safe_gate_project_lane_startup_input() {
  local key env_name
  [[ "${SAFE_GATE_LANE_CONFIG_NEVER:-0}" != 1 ]] || return 0
  [[ -z "$(safe_caller_val NODE_OPTIONS)" ]] || return 0
  safe_gate_nopt_parse "${SAFE_GATE_LANE_ARGS[@]}" || return 0
  while IFS= read -r key; do
    [[ "${SAFE_GATE_NOPT_SEEN}" != *"|${key}|"* ]] || return 0
  done < <(safe_gate_project_lane_never_keys)
  while IFS= read -r env_name; do
    env_name="${env_name,,}"
    env_name="${env_name//-/_}"
    while IFS= read -r key; do
      [[ "${env_name}" != "npm_config_${key//-/_}" ]] || return 0
    done < <(safe_gate_project_lane_never_keys)
  done < <(safe_caller_names)
  return 1
}

# $1 kind (one of safe_gate_project_lane_kinds), then the arguments of safe_gate_project_lane_refuse. Confirmable only in the
# routing phase, before the first evidence reading, for a kind of the closed list, and when nothing the command or the
# environment names is a start-up input or a storage destination.
safe_gate_project_lane_refuse_kind() {
  local kind="$1" known
  shift
  safe_gate_project_lane_refuse "$@"
  local rc=$?
  if [[ "${SAFE_GATE_LANE_PHASE:-}" == routing ]] && ! safe_gate_project_lane_startup_input; then
    while IFS= read -r known; do
      if [[ "${known}" == "${kind}" ]]; then
        SAFE_GATE_LANE_REFUSAL_MARK=1
        SAFE_GATE_LANE_REFUSAL_KIND="${kind}"
      fi
    done < <(safe_gate_project_lane_kinds)
  fi
  return "${rc}"
}

# A baseline that cannot be read or decoded. From HISTORY (the lockfile committed at the head, which is not what npm will read) the
# loss is the lane's judgement of the closure: confirmable. When that lockfile IS the live one (the file on disk, byte for byte)
# it is a live input that is not completely decoded: never. $1 live (0|1), then the arguments of safe_gate_project_lane_refuse.
safe_gate_project_lane_baseline_refuse() {
  local live="$1"
  shift
  if [[ "${live}" == 1 ]]; then
    safe_gate_project_lane_refuse "$@"
    return $?
  fi
  safe_gate_project_lane_refuse_kind baseline_history "$@"
  return $?
}

safe_gate_project_lane_unsupported() {
  safe_gate_project_lane_refuse 100 "$1" "$2 is not covered by the project lane" "change the command, or the project, to a form the lane covers (npm install or npm update on registry packages), then retry"
}

# $1 kind, $2 verb, $3 what is not covered.
safe_gate_project_lane_unsupported_kind() {
  safe_gate_project_lane_refuse_kind "$1" 100 "$2" "$3 is not covered by the project lane" "change the command, or the project, to a form the lane covers (npm install or npm update on registry packages), then retry"
}

# A verb the lane does not route (install, update, ci, dedupe and prune are its verbs).
safe_gate_project_lane_verb_refusal() {
  safe_gate_project_lane_refuse 100 "$1" "npm $1 is not routed by the project lane" "use npm install, update, ci, dedupe or prune, which the lane covers, then retry"
}

# The final line of the recorded refusal, as the lane has always printed it; a confirmable one also says the operator can confirm.
safe_gate_project_lane_print_refusal() {
  local todo="${SAFE_GATE_LANE_REFUSAL_TODO}"
  if [[ "${SAFE_GATE_LANE_REFUSAL_MARK:-0}" == 1 ]]; then
    todo+="; at their terminal the operator can confirm running this one command on the one-shot route"
  fi
  safe_gate_err "safe: BLOCKED npm ${SAFE_GATE_LANE_REFUSAL_VERB} [lane: project] — ${SAFE_GATE_LANE_REFUSAL_STAKE}; ${todo}; details: safe explain"
}

# THE one question of the one-shot route: the only place it is asked (the structural lint checks it by name). 0 yes, 1 no, 3 a
# failed read. $1 what is at stake, $2 what the one-shot route does not judge.
safe_gate_project_lane_one_shot_question() {
  lane_ask_out=/dev/null
  safe_gate_project_lane_query "you declined the one-shot route" safe_gate_confirm_infra "this command" \
    "safe: the project lane cannot judge this command: $1 — not a package finding." \
    "$2" \
    "safe: run this command on the one-shot route? [y/N] "
}

# The lane's top level: after the lane's cleanup (the lock and the scratch are free), the recorded refusal is printed, or, for a
# marked one at the operator's terminal on a command that is not a dry run, the operator is asked ONCE, through the one outcome
# handler. Yes ends the lane with the hand-over to today's gate. $@ the command's arguments.
safe_gate_project_lane_conclude() {
  local code="${SAFE_GATE_LANE_REFUSAL_CODE:-}" stake verb q=0 wording
  [[ -n "${code}" ]] || return 0
  verb="${SAFE_GATE_LANE_REFUSAL_VERB}"
  # Asked whether or not the command is a dry run: the question writes nothing, and the command goes to today's gate as written.
  if [[ "${SAFE_GATE_LANE_REFUSAL_MARK:-0}" == 1 ]] && safe_gate_operator_terminal; then
    stake="${SAFE_GATE_LANE_REFUSAL_STAKE}"
    wording="safe: running it on the one-shot route (today's gate) does not judge the closure: only what that gate judges."
    case "${verb}" in
      dedupe|prune) wording="safe: ${verb} goes to today's older differential path, which judges it where it can and refuses otherwise, with no override of its own; the closure is not judged by the lane." ;;
    esac
    safe_gate_project_lane_one_shot_question "${stake}" "${wording}" || q=$?
    case "${q}" in
      0)
        safe_gate_project_lane_oneshot_line "${verb}" "confirmed at the operator's terminal: ${stake}"
        safe_gate_project_lane_hand_over_silent || true
        return 0
        ;;
      3)
        # a failed read is no answer: 102, and nothing else happens
        SAFE_GATE_LANE_REFUSAL_CODE=102
        SAFE_GATE_LANE_REFUSAL_STAKE="${decline_text%%; *} (the refusal stands: ${stake})"
        SAFE_GATE_LANE_REFUSAL_TODO="run the command again at a terminal"
        SAFE_GATE_LANE_REFUSAL_MARK=0
        ;;
    esac
  fi
  safe_gate_project_lane_print_refusal
  return "${SAFE_GATE_LANE_REFUSAL_CODE}"
}

# --- routing -------------------------------------------------------------------------
# A command the lane cannot judge goes one of three ways (spec 1625, Routing):
#   - today's gate, for a shape that is ESTABLISHED (committed at the head of the project's
#     git work tree, byte for byte what is on disk, or a property of the host: its npm, its
#     configuration), after ONE stderr line naming the reason and saying the closure is not
#     judged on this route (`one-shot`);
#   - a refusal that names the cause and the way out: a command-line or environment setting,
#     a failed guard, the same shape in uncommitted changes or outside a git work tree (there
#     is no established state to appeal to), an undefined combination.
# Neither a flag nor an uncommitted change can choose the weaker route, and a safety guard that
# fails takes precedence over the compatibility route: the guards run BEFORE a one-shot.

# --- the operator's standing decision per project (ticket 1690) -----------------------------------------------------------------
# "The lane is off for this project": a command that npm will run on a pinned project goes to today's gate before the lane looks at
# anything else, with the one-shot line. The store, its one reader and its one writer are `safe-core one-shot-store` (verified
# directories, one descriptor for check and read, one strict document); this is where the lane READS it, once, in
# safe_gate_project_lane_pin_route. Two steps, never one:
#   1. on data alone: is the directory the command runs in, or one of its ancestors, a stored pin by identity? When none is, nothing
#      more happens: no npm is run, and the lane goes on (no npm run decides the route of any project that is not under a pin);
#   2. to npm, TWO read-only answers from the same npm, with the command's own arguments, environment and directory: `npm prefix`
#      and `npm root` (the command word replaced, everything else in place). The pin is honoured only when both are one line, the
#      root is EXACTLY the node_modules directly under the prefix (a project named `lib` under a prefix has the same local and global
#      root: the prefix tells the mode), the prefix names a stored pin by identity (opened by the core, never taken as text) and the
#      target's node_modules is not a link. An undetermined answer (an error, a workspace selection, a timeout, another directory)
#      is no pin. Under `mise exec` the pin is not used (see safe_gate_project_lane_pin_route).
# The question runs the delegate the command will run (the same resolution and the same environment preparation as the exec, mise shim
# included), in a subshell. It points npm's cache and logs directory at a private scratch directory by the FIRST arguments of the
# command line (see safe_gate_project_lane_pin_npm_line), so npm neither writes nor cleans anything of the operator's. The whole route
# (core version check, resolution, both questions, verification) is under ONE deadline (safe_gate_project_lane_pin_bounded).
safe_gate_project_lane_pin_core() {
  local core="${SAFE_DIR:-}/safe-core"
  [[ -n "${SAFE_DIR:-}" && -x "${core}" && "${SAFE_ROOT_HOME:-}" == /* ]] || return 1
  [[ "$("${core}" --version 2>/dev/null)" == "${SAFE_VERSION:-unset}" ]] || return 1
  printf '%s' "${core}"
}

# 0 pinned here or above, 1 none, 2 a stored path is here but another directory stands on it. Data alone: runs no npm.
safe_gate_project_lane_pin_here() {
  local core rc=0
  core="$(safe_gate_project_lane_pin_core)" || return 1
  "${core}" one-shot-store check </dev/null >/dev/null 2>&1 || rc=$?
  case "${rc}" in 0) return 0 ;; 2) return 2 ;; *) return 1 ;; esac
}

# npm run as the delegate runs it, in the current directory, with npm's arguments: what safe_gate_resolve_delegate names (the real
# mise under npm's argv0 when npm's delegate is a mise shim, whose own argv0 dispatch would send a gated command back into the
# gate: wrapper -> gate -> shim -> wrapper), in the delegate's environment after the same scrub as the exec
# (safe_gate_npm_scrub_script_env, safe_gate_prepare_delegate_env), in a subshell so nothing leaks. 125 when npm cannot be resolved;
# npm's own status otherwise. The project lane's question to npm, the lockfile-only route, and the lock-diff projection and probes go through it.
# On the older differential path and the lockfile-only route, once the route has pinned its runtime (safe_gate_npm_route_pinned,
# ticket 2881), the program is that pinned Node and npm instead of the delegate, in the same environment and directory; nothing
# else sets the pin.
safe_gate_npm_delegate_run() {
  local real="" argv0="" pinned=0
  # Called inside a subshell of the route (a `cd` to the scratch copy, a command substitution): that subshell lets go of the
  # scratch keeper's descriptor too, so that it does not keep the keeper waiting after the gate's main shell is gone.
  (( BASHPID == $$ )) || safe_gate_scratch_keeper_close
  if safe_gate_npm_route_pinned; then
    pinned=1
  else
    safe_gate_resolve_delegate npm real argv0 >/dev/null 2>&1 || return 125
  fi
  (
    safe_gate_scratch_keeper_close
    safe_gate_npm_scrub_script_env
    safe_gate_prepare_delegate_env
    local -a launch=() env_u=()
    local scrub_name node_dir="" caller_path=""
    for scrub_name in ${SAFE_GATE_ENV_SCRUB[@]+"${SAFE_GATE_ENV_SCRUB[@]}"}; do env_u+=(-u "${scrub_name}"); done
    if (( ${#SAFE_NODE_OPTIONS_ENV_UNSET[@]} > 0 )); then env_u+=("${SAFE_NODE_OPTIONS_ENV_UNSET[@]}"); fi
    (( ${#env_u[@]} == 0 )) || launch=("$(command -v env)" "${env_u[@]}")
    if (( pinned )); then
      # A launcher started as it is: the Node the route holds for it comes first on its PATH, built through the accessor
      # (no command substitution, so a trailing newline stays; ticket 2917) and set in the delegate's environment copy.
      if node_dir="$(safe_gate_npm_route_node_dir)"; then
        safe_caller_path caller_path
        safe_delegate_set PATH "${node_dir}${caller_path:+:${caller_path}}"
      fi
      launch+=("${SAFE_GATE_NPM_ROUTE_RUN[@]}")
    elif [[ -n "${argv0}" ]]; then
      safe_gate_mise_shim_path real || exit 125
      launch+=("${BASH}" --norc --noprofile -p -c 'exec -a "$1" "$2" "${@:3}"' safe-gate "${argv0}" "${real}")
    else
      launch+=("${real}")
    fi
    safe_gate_as_delegate "${launch[@]}" "$@"
  )
}

# npm's effective configuration, as JSON, in the current directory: $1 the launcher (safe_gate_npm_probe_run or
# safe_gate_npm_delegate_run), then the options and the command's own arguments it is asked for.
#
# npm looks for its own update beside every command it runs, `config list` included: a request for `npm` to the registry of the
# configuration it has just loaded. The older paths ask this question BEFORE the configuration is audited, so a project whose
# .npmrc says `registry=https://host/${NAME}` got the value of the caller's variable in that request's URL, whatever the gate
# decided next (ticket 3632). Nothing else in `config list` goes to the network. The check is turned off here, for every caller.
#
# Both of the probe's own options come LAST, after the command's arguments: a `--json=false` or an `--update-notifier` of the
# command's (or of its environment or .npmrc) does not win over them. `--json` stays the first of the two: an option of the command
# that takes a value and has none takes the next word, and then the answer is not JSON and the caller refuses, as before. An option
# terminator would turn both into operands: the callers refuse it first (safe_gate_npm_terminator_in).
# The setting travels as an argument only. In npm's environment it would also be a variable a configuration file can expand
# (`${NPM_CONFIG_UPDATE_NOTIFIER}`), which the command npm finally runs does not have.
safe_gate_npm_config_list() {
  local run="$1"
  shift
  "${run}" config list "$@" --json --update-notifier=false
}

# 0 when npm can read the word $1 as its `update-notifier` option: any number of leading dashes, any run of `no-`, with or without
# `=<value>`, and any beginning of the name (npm up to 11 completes an abbreviation; a word it does not complete is an option it
# does not know, and what is added after it changes nothing).
safe_gate_npm_names_update_check() {
  local name="$1"
  [[ "${name}" == -* ]] || return 1
  name="${name%%=*}"
  name="${name#"${name%%[!-]*}"}"
  while [[ "${name,,}" == no-* ]]; do name="${name:3}"; done
  [[ -n "${name}" && update-notifier == "${name}"* ]]
}

# The command's arguments ($@) for an npm run of safe's own (a question or a projection), with npm's check for its own update off
# whatever they say (ticket 3632): sets SAFE_GATE_NPM_QUIET_ARGV. The caller gives `--update-notifier=false` before them, which
# beats the environment and every file; but npm keeps the last setting of an option, so a `--update-notifier=true` of the command's
# undoes it. The setting is therefore repeated right after each word of the command that can name the option (and after the separate
# `true` or `false` npm reads as its value), and nowhere else. There no other option can take it as a value. Once at the end it could
# be lost: `--fetch-retries`, given no value, takes the next word whatever it is. A terminator (`--`, `---`) does not end the search:
# an option that takes a word (`--browser --`) takes a terminator too, and what follows is still read as options. After a real
# terminator the repeated setting is one more operand beside the command's own. No other argument moves or is read differently, and a
# command that does not name the option is passed as it is. The command npm finally runs never goes through here.
safe_gate_npm_quiet_argv() {
  local word
  SAFE_GATE_NPM_QUIET_ARGV=()
  while (( $# )); do
    word="$1"
    shift
    SAFE_GATE_NPM_QUIET_ARGV+=("${word}")
    safe_gate_npm_names_update_check "${word}" || continue
    if [[ "${word}" != *=* && ( "${1-}" == true || "${1-}" == false ) ]]; then
      SAFE_GATE_NPM_QUIET_ARGV+=("$1")
      shift
    fi
    SAFE_GATE_NPM_QUIET_ARGV+=(--update-notifier=false)
  done
}

# One answer of npm: $1 the command word to put in place of the command's own (prefix or root), $2 the scratch directory, then the
# command's arguments. The question's own options are the FIRST arguments npm gets, each with its value attached
# (`--cache=<scratch> --logs-dir=<scratch>/_logs --update-notifier=false`): nothing precedes them, so no option of the command can
# take one as its value and no option terminator can turn them into operands; an option of the command later on the line still wins,
# as it does for the command itself, except one: the update check stays off whatever the command says of it
# (safe_gate_npm_quiet_argv), because a question is asked before the configuration has been audited and the check would go to the
# registry that configuration names. The first two point npm's cache and logs at the scratch directory, so npm neither writes nor
# cleans anything of the operator's (a debug log, an update-check stamp, a cache). The environment is the delegate's
# (safe_gate_prepare_delegate_env after the same scrub as the exec), in a subshell, so nothing leaks into the lane. Sets
# SAFE_GATE_PIN_ANSWER to npm's exact standard output (every byte) and returns npm's own status.
safe_gate_project_lane_pin_npm_line() {
  local word="$1" scratch="$2" out rc
  shift 2
  local -a argv=("$@") SAFE_GATE_NPM_QUIET_ARGV=()
  SAFE_GATE_PIN_ANSWER=""
  (( SAFE_GATE_SUBCMD_IDX >= 1 && SAFE_GATE_SUBCMD_IDX <= ${#argv[@]} )) || return 125
  argv[SAFE_GATE_SUBCMD_IDX-1]="${word}"
  safe_gate_npm_quiet_argv "${argv[@]}"
  out="$(
    safe_node_options_prepare_step_env
    safe_gate_npm_delegate_run "--cache=${scratch}" "--logs-dir=${scratch}/_logs" --update-notifier=false "${SAFE_GATE_NPM_QUIET_ARGV[@]}" </dev/null 2>/dev/null | head -c 4097
    printf 'x%d' "${PIPESTATUS[0]}"
  )"
  rc="${out##*x}"
  SAFE_GATE_PIN_ANSWER="${out%x*}"
  return "${rc}"
}

# 0 when npm's answers name a stored pin in project mode. $1 the scratch directory's name (chosen and finally removed by
# safe_gate_project_lane_pin_bounded; made here, private; it is also removed when the subshell ends or is told to stop), then the command's
# arguments; reads SAFE_GATE_SUBCMD_IDX. Makes the scratch directory itself (only a pinned project gets one). Runs only in the route's own subshell.
safe_gate_project_lane_pin_ask_npm() {
  local core prefix_answer scratch="$1" rc=0
  shift
  core="$(safe_gate_project_lane_pin_core)" || return 1
  mkdir -m 700 -- "${scratch}" 2>/dev/null || return 1
  trap 'rm -rf -- "${scratch}"' EXIT
  trap 'rm -rf -- "${scratch}"; exit 1' HUP INT TERM
  safe_gate_project_lane_pin_npm_line prefix "${scratch}" "$@" || return 1
  prefix_answer="${SAFE_GATE_PIN_ANSWER}"
  safe_gate_project_lane_pin_npm_line root "${scratch}" "$@" || return 1
  "${core}" one-shot-store verify "${prefix_answer}" "${SAFE_GATE_PIN_ANSWER}" </dev/null >/dev/null 2>&1 || rc=$?
  (( rc == 0 ))
}

# The lookup itself, in the route's subshell. $1 the scratch directory. 0 pinned, 1 not.
safe_gate_project_lane_pin_lookup() {
  local here=0 scratch="$1"
  shift
  safe_gate_project_lane_pin_here || here=$?
  if (( here == 1 )); then
    return 1
  fi
  if (( here == 0 )) && safe_gate_project_lane_pin_ask_npm "${scratch}" "$@"; then
    return 0
  fi
  if (( here == 2 )); then
    safe_gate_err "safe: project lane: a one-shot decision names a path here, but another directory stands on it now, so it is not honoured (safe run one-shot-project list)"
  fi
  return 1
}

# Milliseconds, for the route's deadline.
safe_gate_project_lane_pin_now_ms() {
  local t="${EPOCHREALTIME:-}"
  if [[ -n "${t}" ]]; then printf '%s' $(( ${t//[.,]/} / 1000 )); else printf '%s' $(( SECONDS * 1000 )); fi
}

# ONE deadline for the whole route: the core's version check, the delegate's resolution, both questions and the verification run in a
# subshell that is stopped when the budget (10 s) is spent; then there is no pin and the lane goes on. The subshell also keeps every
# variable of the lookup (the answers, the resolver's outputs, the prepared environment) out of the lane and the gate. The scratch
# directory of the two questions (npm's cache and logs directory for them) is private and removed here whatever ends the subshell.
safe_gate_project_lane_pin_bounded() {
  local pid scratch rc=0 deadline monitor=0
  # only the NAME is chosen here (nothing is written for a project that is not pinned); the lookup makes the directory (mkdir -m 700
  # fails on anything that exists, a link included), and this function removes it whatever ends the lookup, the deadline's KILL included
  scratch="$(safe_scratch_ensure; mktemp -u "${TMPDIR:-/tmp}/safe-pin.XXXXXXXX" 2>/dev/null)" || return 1
  [[ "${scratch}" == /* ]] || return 1
  deadline=$(( $(safe_gate_project_lane_pin_now_ms) + 10000 ))
  # its own process group, so that the deadline stops everything the lookup started (the core, npm), not only the subshell. Nothing
  # in the lookup runs under timeout(1): it would move its command to another process group, and a question in flight would
  # outlive the deadline (and write in a scratch directory already removed)
  [[ $- != *m* ]] || monitor=1
  set -m
  ( safe_gate_project_lane_pin_lookup "${scratch}" "$@" ) </dev/null >/dev/null &
  pid=$!
  (( monitor )) || set +m
  while kill -0 "${pid}" 2>/dev/null; do
    if (( $(safe_gate_project_lane_pin_now_ms) >= deadline )); then
      kill -TERM -- "-${pid}" 2>/dev/null
      sleep 0.3
      kill -KILL -- "-${pid}" 2>/dev/null
      wait "${pid}" 2>/dev/null
      rm -rf -- "${scratch}"
      return 1
    fi
    sleep 0.05
  done
  wait "${pid}" 2>/dev/null || rc=$?
  rm -rf -- "${scratch}"
  return "${rc}"
}

# The ONLY place the lane reads the standing decision. 0 when the lane is OFF for this project (the caller hands the command over),
# 1 when the lane goes on. $1 verb, then the command's arguments. Under `mise exec` the inner gate sees the ambient npm while the
# outer invocation runs the npm it selects (`mise exec node@16 -- npm …`): the question would be put to another npm than the one that
# will run, and the two can print different roots for the same project, so the pin is NOT used there: the lane treats the command
# as it does without a pin.
safe_gate_project_lane_pin_route() {
  shift
  [[ "${SAFE_GATE_NO_EXEC:-}" != "1" ]] || return 1
  safe_gate_project_lane_pin_bounded "$@"
}

# The ONLY places the lane's hand-over statuses are raised (the structural lint checks it): the command goes to today's gate
# (253) or is left to npm, which rejects it (252). Both return through the same non-zero path as a refusal.
safe_gate_project_lane_hand_over_silent() {
  SAFE_GATE_LANE_PASS=1
  return "$(safe_gate_project_lane_handover_status)"
}
safe_gate_project_lane_unresolved_silent() {
  SAFE_GATE_LANE_PASS=2
  return "$(safe_gate_project_lane_unresolved_status)"
}

# The one-shot line. In the lane (a subshell) the caller then hands over.
safe_gate_project_lane_oneshot_line() {
  local reason="$2"
  case "$1" in
    dedupe|prune) reason+="; npm $1 goes to today's older differential path, which judges it where it can and refuses otherwise, with no override of its own" ;;
  esac
  safe_gate_err "safe: project lane: npm ${1} [lane: one-shot, $(safe_gate_lane_clean "${reason}")] — the closure is not judged on this route"
}
safe_gate_project_lane_oneshot() {
  safe_gate_project_lane_oneshot_line "$1" "$2"
  # a hand-over returns through the same non-zero path as a refusal: there is no return that means "go on"
  safe_gate_project_lane_hand_over_silent
  return $?
}
# Is <file> (of the snapshot) what is committed at the head of the git work tree? 0 yes (or
# absent from both). Otherwise 1 and SAFE_GATE_LANE_REASON says why, in words that fit the refusal.
safe_gate_project_lane_established() {
  local file="$1" committed="" rc=0 disk="${snap}/${1}"
  # Every cause file is package-lock.json or a name the admission document was
  # checked for; all live in the snapshot only (never fall back to the live project).
  case "${file}" in
    package.json|package-lock.json|.npmrc|*/package.json) ;;
    *)
      safe_gate_lane_why "${file} is not a snapshotted file and cannot be read"
      return 1
      ;;
  esac
  committed="$(mktemp "${SAFE_GATE_LANE_SCRATCH}/established.XXXXXX" 2>/dev/null)" || {
    safe_gate_lane_why "a scratch file for ${file} cannot be created"
    return 1
  }
  SAFE_GATE_LANE_NOGIT=0
  safe_gate_project_lane_committed "${project_dir}" "${committed}" "${file}" || rc=$?
  case "${rc}" in
    0)
      if [[ -f "${disk}" ]] && cmp -s -- "${committed}" "${disk}"; then
        rm -f -- "${committed}"
        return 0
      fi
      rm -f -- "${committed}"
      safe_gate_lane_why "${file} differs from the committed one: it exists only in uncommitted changes"
      return 1
      ;;
    1)
      rm -f -- "${committed}"
      if [[ ! -f "${disk}" && "${SAFE_GATE_LANE_NOGIT:-0}" != 1 ]]; then
        return 0
      fi
      if [[ "${SAFE_GATE_LANE_NOGIT:-0}" == 1 ]]; then
        safe_gate_lane_why "the project is not in a git work tree, so no state of ${file} is established"
      else
        safe_gate_lane_why "${file} is not committed: it exists only in uncommitted changes"
      fi
      return 1
      ;;
    *)
      rm -f -- "${committed}"
      safe_gate_lane_why "the committed ${file} cannot be read (${SAFE_GATE_LANE_REASON})"
      return 1
      ;;
  esac
}

# THE ORDER OF THE ROUTE DECISION:
#   0. Global mode is read from the arguments alone, in the plain form (-g or --global with no value, the
#      predicate today's gate uses for its own global branch): that command is today's gate's. Any other
#      spelling that selects or negates it refuses; so does global mode that comes from configuration.
#      No npm run decides the route.
#   1. every safety check, with npm only where the project's own configuration was admitted: the
#      caller's arguments and environment (the variables npm's configuration loader selects its files by,
#      PREFIX and DESTDIR, refuse by name before the environment is replaced), special files, the admission
#      of the project's .npmrc, manifest and lockfile (a lockfile with ANY unsafe finding, a path outside
#      the tree, a link leaving the project on the path it resolves to, an identity that cannot stand in a
#      URL, refuses whatever else it holds and whatever version it declares, committed or not), the
#      private-name guard and, when the .npmrc was admitted, the effective configuration (a setting the
#      lane cannot carry refuses, naming it: the lane makes no attempt to tell the host's choice from the
#      caller's), the capability and parser probes (an npm without the capabilities refuses) and the guards,
#      the frozen probe and the platform selection. A refusal from any of them ends the command. A cause
#      that is only UNSUPPORTED is accumulated, with its own text and its own source files
#      (safe_gate_project_lane_collect).
#   2. ONE decision after all of them (safe_gate_project_lane_decide): every file of every cause must be
#      committed at the head of the git work tree and unchanged; then the one-shot line and today's gate.
#      Nothing is decided earlier, so a committed cause cannot mask a refusal on a supported project.
#      When the .npmrc was not admitted no npm of the lane reads that project: the decision is taken at
#      once, after the checks that need no npm, and today's gate applies its own.
# The unsafe lockfile reasons are lockfile_path_outside_tree, link_outside_project and identity_invalid
# (and a lockfile that cannot be decoded, 102); the merely unsupported ones are links_not_supported (an
# in-project link), kind_not_admitted (git, file, remote), integrity_missing, integrity_malformed,
# origin_missing, origin_not_canonical (another host), own_shrinkwrap, bundled_parent_unbound and a
# RECOGNISED legacy lockfile (version 1, or none declared with the legacy dependency map and no package
# map); a lockfile of any other version is refused after the checks above.
# Run from safe_gate_project_lane_run: it reads and writes that function's locals.

# Accumulates a cause: its own text and the project files it comes from (names relative to the project),
# carried in parallel arrays so no word splitting or pathname expansion ever touches a file name.
safe_gate_project_lane_collect() {
  local reason="$1"
  shift
  local -a files=("$@")
  local i j start cnt same
  for (( i=0; i<${#compat_reasons[@]}; i++ )); do
    [[ "${compat_reasons[i]}" == "${reason}" ]] || continue
    cnt="${compat_cause_count[i]}"
    (( cnt == ${#files[@]} )) || continue
    start="${compat_cause_start[i]}"
    same=1
    for (( j=0; j<cnt; j++ )); do
      if [[ "${compat_cause_files[start+j]}" != "${files[j]}" ]]; then
        same=0
        break
      fi
    done
    (( ! same )) || return 0
  done
  compat_reasons+=("${reason}")
  compat_cause_start+=("${#compat_cause_files[@]}")
  compat_cause_count+=("${#files[@]}")
  for (( j=0; j<${#files[@]}; j++ )); do
    compat_cause_files+=("${files[j]}")
  done
  return 0
}

# Decides the route of the accumulated causes: 0 with nothing accumulated = the lane goes on;
# 0 with SAFE_GATE_LANE_PASS=1 = today's gate (after the one-shot line); non-zero = refused.
safe_gate_project_lane_decide() {
  local verb="$1" i j start cnt file reasons="" npmrc_cause=0
  (( ${#compat_reasons[@]} > 0 )) || return 0
  for (( j=0; j<${#compat_cause_files[@]}; j++ )); do
    [[ "${compat_cause_files[j]}" != ".npmrc" ]] || npmrc_cause=1
  done
  for (( i=0; i<${#compat_reasons[@]}; i++ )); do
    start="${compat_cause_start[i]}"
    cnt="${compat_cause_count[i]}"
    for (( j=0; j<cnt; j++ )); do
      file="${compat_cause_files[start+j]}"
      if ! safe_gate_project_lane_established "${file}"; then
        # a project shape the lane does not cover, as regular files: confirmable; a project .npmrc setting is an input npm
        # reads at start-up (what it holds is in doubt), so a cause from it never is
        local decide_stake decide_todo
        decide_stake="$(safe_gate_lane_clean "${compat_reasons[i]}") is not covered by the project lane, and ${SAFE_GATE_LANE_REASON}, so there is no established state to route it by"
        decide_todo="commit the change, or put the project in a form the lane covers (registry dependencies, a version 2 or 3 lockfile, an npm the lane supports), then retry"
        if (( npmrc_cause )); then
          safe_gate_project_lane_refuse 100 "${verb}" "${decide_stake}" "${decide_todo}"
          return $?
        fi
        safe_gate_project_lane_refuse_kind project_shape 100 "${verb}" "${decide_stake}" "${decide_todo}"
        return $?
      fi
    done
    reasons+="${reasons:+; }${compat_reasons[i]}"
  done
  # dedupe and prune go the same way: their one-shot route is today's older differential path, which judges them where it can
  # and refuses otherwise, with no override of its own (the caller falls through to it).
  safe_gate_project_lane_oneshot "${verb}" "${reasons}"
  return $?
}

# npm's own error, wherever it is in its output: the lines npm marks as errors (`npm error ...`,
# whatever log noise comes before or after them at a verbose level), cleaned, with the usage text that
# follows an EUSAGE message left out. Shows them prefixed on stderr and sets SAFE_GATE_LANE_NPM_CODE
# to npm's error code ("" when npm gave none; only [A-Za-z0-9_-] is kept).
safe_gate_lane_show_npm_error() {
  local file="$1" text count=0 code="" body=""
  SAFE_GATE_LANE_NPM_CODE=""
  SAFE_GATE_LANE_NPM_SHOWN_TEXT="npm printed nothing"
  [[ -s "${file}" ]] || return 0
  # the lines are sorted in the lane's own scratch directory, never under a shared, guessable name;
  # without that directory the cleaned end of npm's output is shown, as when no error line can be read
  if [[ -z "${SAFE_GATE_LANE_SCRATCH:-}" || ! -d "${SAFE_GATE_LANE_SCRATCH}" ]]; then
    safe_gate_lane_render "${file}" "npm output: " 12
    SAFE_GATE_LANE_NPM_SHOWN_TEXT="npm printed no error line that could be read, so the end of its output is above"
    return 0
  fi
  body="${SAFE_GATE_LANE_SCRATCH}/npm-error-lines"
  # npm's error lines, whatever the log noise around them (the lane runs npm with a fixed heading, no
  # colour and a log level that shows errors, so they carry the `npm error` prefix)
  LC_ALL=C grep -a -E '^npm (error|ERR!)( |$)' -- "${file}" 2>/dev/null | LC_ALL=C sed -E 's/^npm (error|ERR!) ?//' > "${body}" || true
  code="$(sed -n -E 's/^code ([A-Za-z0-9_-]+).*$/\1/p' "${body}" | head -n 1)"
  SAFE_GATE_LANE_NPM_CODE="${code}"
  # npm's usage text follows an EUSAGE message: the command's description, a blank line, then `Usage:` and
  # the options. It says nothing about the cause: everything from the description on is left out.
  local -a all=()
  local i=0 cut=-1
  mapfile -t all < "${body}"
  for (( i=0; i<${#all[@]}; i++ )); do
    if [[ "${all[i]}" == "Usage:" ]]; then
      cut=$i
      while (( cut > 0 )) && [[ -z "${all[cut-1]// /}" ]]; do cut=$((cut - 1)); done
      (( cut > 0 )) && cut=$((cut - 1))
      break
    fi
  done
  (( cut >= 0 )) || cut="${#all[@]}"
  for (( i=0; i<cut; i++ )); do
    text="$(safe_gate_lane_clean "${all[i]}")"
    [[ -n "${text// /}" ]] || continue
    safe_gate_err "npm: ${text}"
    count=$((count + 1))
    (( count < 14 )) || break
  done
  rm -f -- "${body}"
  if (( count > 0 )); then
    SAFE_GATE_LANE_NPM_SHOWN_TEXT="npm's diagnostic is above"
    return 0
  fi
  # no error line could be read: the cleaned end of npm's output is shown instead, and said to be that
  safe_gate_lane_render "${file}" "npm output: " 12
  SAFE_GATE_LANE_NPM_SHOWN_TEXT="npm printed no error line that could be read, so the end of its output is above"
  return 0
}

# The last lines of an npm run's own diagnostic, cleaned, before the final line.
safe_gate_lane_show_npm_log() {
  safe_gate_lane_render "$1" "npm: " 12
}

# The canonical npm command a token names, by npm's own rules (exact alias,
# exact command, then a unique-class prefix), the way
# safe_gate_npm_subcommand_class classifies it.
safe_gate_npm_canonical_command() {
  local token="" target="" candidate="" pair="" class=""
  token="$(safe_gate_npm_normalize_subcommand "$1")"
  if target="$(safe_gate_npm_alias_target "${token}")"; then
    safe_gate_npm_deref_alias "${target}"
    return $?
  fi
  if safe_gate_npm_target_class "${token}" >/dev/null; then
    printf '%s' "${token}"
    return 0
  fi
  (( ${#token} >= 2 )) || return 1
  for class in ci lockdiff install update install-test install-ci-test exec script-hold scripts-policy; do
    for candidate in "${SAFE_GATE_NPM_COMMANDS[@]}"; do
      [[ "${candidate}" == "${token}"* ]] || continue
      target="$(safe_gate_npm_deref_alias "${candidate}")" || return 1
      [[ "$(safe_gate_npm_target_class "${target}")" == "${class}" ]] && { printf '%s' "${target}"; return 0; }
    done
    for pair in "${SAFE_GATE_NPM_ALIASES[@]}"; do
      candidate="${pair%%=*}"
      [[ "${candidate}" == "${token}"* ]] || continue
      target="$(safe_gate_npm_deref_alias "${candidate}")" || return 1
      [[ "$(safe_gate_npm_target_class "${target}")" == "${class}" ]] && { printf '%s' "${target}"; return 0; }
    done
  done
  return 1
}

safe_gate_sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -- "$1" 2>/dev/null | cut -d' ' -f1
  else
    shasum -a 256 -- "$1" 2>/dev/null | cut -d' ' -f1
  fi
}

# --- the one runtime ---------------------------------------------------------
#
# The Node and the npm every npm run of the lane uses are resolved ONCE, in the
# project's context (what the gate's delegate would run there), and that pair is
# run directly in every phase (probes, projection, frozen install), whatever
# the working directory: project, scratch or staging. No version manager decides
# again after this. SAFE_GATE_LANE_NPM is the absolute-path command (node, then
# npm-cli.js; or the npm file itself when it is not a script of Node's),
# SAFE_GATE_LANE_NODE the node, SAFE_GATE_LANE_NPM_DIR npm's directory,
# SAFE_GATE_LANE_ENV the one allow-listed environment (sent over a pipe),
# SAFE_GATE_LANE_GIT the command npm is told to use for git.
#
# The absolute path of the npm found ($2) into the variable NAMED by $1; its directory is read byte for byte.
safe_gate_lane_abs_into() {
  local __la_path="$2" __la_dir=""
  if [[ "${__la_path}" != /* ]]; then
    safe_gate_dirname_into __la_dir "${__la_path}"
    safe_gate_physical_dir_into __la_dir "${__la_dir}" || return 1
    __la_path="${__la_dir%/}/${__la_path##*/}"
  fi
  printf -v "$1" '%s' "${__la_path}"
}

# The one question put to the version manager: which npm it runs in the project
# directory (the real manager, never a wrapper; as the delegate, stdin closed).
# Prints its answer as given; fails when no manager resolves or it fails, and returns 3 without starting anything
# when the manager was found through an empty or relative PATH entry (ticket 2888, safe_gate_resolve_manager).
safe_gate_lane_manager_npm() {
  local project_dir="$1" real_mise="" mrc=0
  safe_gate_resolve_manager real_mise || mrc=$?
  (( mrc != 2 )) || return 3
  (( mrc == 0 )) || return 1
  # Any failure of the manager is 1, whatever its own status: 3 says only that it was not started.
  (cd -- "${project_dir}" 2>/dev/null && safe_gate_as_delegate "${real_mise}" which npm 2>/dev/null </dev/null) || return 1
}

# The strings of a TOML array as the version manager prints a list setting (`mise settings get`, ticket 2884), as one JSON array: `[]`, or
# strings separated by ", " between brackets, each basic ("..."), literal ('...'), multi-line basic ("""...""") or multi-line literal
# ('''...'''), the forms the real manager was measured to print (tests/live/lane_manager_answer.sh). Strict: any other shape, an escape the
# manager does not print (\e, \U, a line-ending backslash, a lone surrogate) or a raw control character a TOML string cannot hold fails (1)
# and prints nothing. The strings travel as JSON escapes and are never decoded by the shell; jq checks the result.
safe_gate_toml_string_array_json() {
  local LC_ALL=C s="$1" n i=1 k c d dq e hex json="[" body="" ml=0 run sep=""
  if [[ "${s}" == "[]" ]]; then printf '[]\n'; return 0; fi
  [[ "${s:0:1}" == "[" && "${s: -1}" == "]" && ${#s} -ge 4 ]] || return 1
  n=$(( ${#s} - 1 ))
  while :; do
    c="${s:i:1}"
    if [[ "${s:i:3}" == '"""' || "${s:i:3}" == "'''" ]]; then
      ml=1; d="${c}"; i=$((i + 3))
      [[ "${s:i:1}" != $'\n' ]] || i=$((i + 1))   # a newline right after the opening delimiter is not part of the string
    elif [[ "${c}" == '"' || "${c}" == "'" ]]; then
      ml=0; d="${c}"; i=$((i + 1))
    else
      return 1
    fi
    if [[ "${d}" == '"' ]]; then dq='\"'; else dq="'"; fi
    body=""
    while :; do
      (( i < n )) || return 1
      c="${s:i:1}"
      if [[ "${c}" == "${d}" ]]; then
        if (( ! ml )); then i=$((i + 1)); break; fi
        run=0
        while [[ "${s:i+run:1}" == "${d}" ]]; do run=$((run + 1)); done
        if (( run < 3 )); then
          for (( k = 0; k < run; k++ )); do body+="${dq}"; done
          i=$((i + run))
          continue
        fi
        (( run <= 5 )) || return 1
        for (( k = 3; k < run; k++ )); do body+="${dq}"; done
        i=$((i + run))
        break
      elif [[ "${c}" == '\' && "${d}" == '"' ]]; then
        e="${s:i+1:1}"
        case "${e}" in
          '"'|'\'|b|t|n|f|r) body+="\\${e}"; i=$((i + 2)) ;;
          u)
            hex="${s:i+2:4}"
            [[ "${hex}" =~ ^[0-9A-Fa-f]{4}$ && ! "${hex}" =~ ^[dD][89abAB-fF] ]] || return 1
            body+="\\u${hex}"; i=$((i + 6)) ;;
          *) return 1 ;;
        esac
      elif [[ "${c}" == '\' ]]; then body+='\\'; i=$((i + 1))
      elif [[ "${c}" == '"' ]]; then body+='\"'; i=$((i + 1))
      elif [[ "${c}" == $'\t' ]]; then body+='\t'; i=$((i + 1))
      elif [[ "${c}" == $'\n' ]]; then (( ml )) || return 1; body+='\n'; i=$((i + 1))
      elif [[ "${c}" == [[:cntrl:]] ]]; then return 1
      else body+="${c}"; i=$((i + 1))
      fi
    done
    json+="${sep}\"${body}\""; sep=","
    if (( i == n )); then break; fi
    [[ "${s:i:2}" == ", " ]] || return 1
    i=$((i + 2))
  done
  jq -ce 'if type == "array" and all(.[]; type == "string") then . else error("not a list of strings") end' <<<"${json}]" 2>/dev/null
}

# The largest answer read from the version manager for one of its trust settings (ticket 2884): a longer one is not read.
SAFE_GATE_MANAGER_TRUST_ANSWER_MAX=65536
# One trust setting of the manager $1 (`settings get $2`): asked from /, never from the caller's directory (no project's file is in what it
# reads), as the delegate is started (the caller's environment), stdin closed. Sets SAFE_GATE_MANAGER_TRUST_ANSWER; on failure returns 1
# with the reason in SAFE_GATE_MANAGER_TRUST_WHY.
safe_gate_manager_trust_ask() {
  local manager="$1" setting="$2" out="" rc=0
  SAFE_GATE_MANAGER_TRUST_ANSWER=""
  SAFE_GATE_MANAGER_TRUST_WHY=""
  # head bounds the answer, and the reporting commands run without it (share/tools.list). The manager is not asked for an answer
  # that could not be read, and the reason names the missing tool, not the manager (ticket 2938).
  if ! command -v head >/dev/null 2>&1; then
    SAFE_GATE_MANAGER_TRUST_WHY="the plain tool head is missing from safe's system PATH, so it was not asked"
    return 1
  fi
  out="$(set -o pipefail; cd / && safe_gate_as_delegate "${manager}" settings get "${setting}" </dev/null 2>/dev/null | head -c "$((SAFE_GATE_MANAGER_TRUST_ANSWER_MAX + 1))")" || rc=$?
  if (( ${#out} > SAFE_GATE_MANAGER_TRUST_ANSWER_MAX )); then
    SAFE_GATE_MANAGER_TRUST_WHY="its answer to \`mise settings get ${setting}\` is longer than ${SAFE_GATE_MANAGER_TRUST_ANSWER_MAX} bytes"
    return 1
  fi
  if (( rc != 0 )); then
    SAFE_GATE_MANAGER_TRUST_WHY="\`mise settings get ${setting}\` failed (exit ${rc})"
    return 1
  fi
  SAFE_GATE_MANAGER_TRUST_ANSWER="${out}"
}

# What `safe doctor` says of the version manager's trust (ticket 2884): one JSON object. The manager is the one the gate starts
# (safe_gate_resolve_manager: the first real `mise` on the caller's PATH, through an absolute entry); none found: "absent", nothing started;
# found through an empty or relative entry: "relative", nothing started. Its own effective answer for two settings is the one truth: `yes`
# (it answers its own questions, trust included) and `trusted_config_paths` (every configuration file under them is trusted); the caller's
# MISE_YES and MISE_TRUSTED_CONFIG_PATHS are read only to say where that answer comes from (the manager takes a non-empty one over its
# configuration files, measured). Anything unexpected is "not read", with the reason, never "nothing is trusted". The paths are the
# manager's own strings, unchanged: a path made safe for a terminal by removing a character is another path (review round 1, F1), so it
# is doctor's line that shows them with escapes (print_doctor_human). $1 "lookup": the manager is looked up and never started (doctor
# has no deadline to start it under). The lookup skips safe's own wrapper by its marker (safe_gate_is_wrapper, pure bash builtins since
# ticket 2938, so missing plain tools never turn a wrapper into "not a wrapper"); if a mise candidate could not be classified (mrc 3),
# nothing is started: "unknown", not read, and manager_path names that candidate.
safe_gate_manager_trust_reading() {
  local mode="${1:-ask}" manager="" mrc=0 why="" yes="" paths_json="" yes_from="" paths_from=""
  safe_gate_resolve_manager manager || mrc=$?
  if (( mrc == 1 )); then
    jq -cn '{manager: "absent", manager_path: null, read: false, reason: null, yes: null, yes_from: null, trusted_config_paths: null}'
    return 0
  fi
  if (( mrc == 3 )); then
    # manager_path is then the file that could not be read: doctor's line names it, with escapes (print_doctor_human)
    jq -cn --arg m "${SAFE_GATE_UNCLASSIFIED_CANDIDATE}" --arg why "this file could not be read to check whether it is safe's own wrapper, so it was not started" \
      '{manager: "unknown", manager_path: (if $m == "" then null else $m end), read: false, reason: $why, yes: null, yes_from: null, trusted_config_paths: null}'
    return 0
  fi
  if (( mrc == 2 )); then
    why="${SAFE_GATE_MANAGER_RELATIVE_REASON}, so it was not started"
  elif [[ "${mode}" == lookup ]]; then
    why="the plain tool timeout is missing from safe's system PATH, so it was not asked"
  elif ! safe_gate_manager_trust_ask "${manager}" yes; then
    why="${SAFE_GATE_MANAGER_TRUST_WHY}"
  elif [[ "${SAFE_GATE_MANAGER_TRUST_ANSWER}" != true && "${SAFE_GATE_MANAGER_TRUST_ANSWER}" != false ]]; then
    why="its answer to \`mise settings get yes\` is neither true nor false"
  else
    yes="${SAFE_GATE_MANAGER_TRUST_ANSWER}"
    if ! safe_gate_manager_trust_ask "${manager}" trusted_config_paths; then
      why="${SAFE_GATE_MANAGER_TRUST_WHY}"
    elif ! paths_json="$(safe_gate_toml_string_array_json "${SAFE_GATE_MANAGER_TRUST_ANSWER}")"; then
      why="its answer to \`mise settings get trusted_config_paths\` is not a list of strings"
    fi
  fi
  if [[ -n "${why}" ]]; then
    jq -cn --arg kind "$( (( mrc == 2 )) && printf relative || printf found)" --arg m "${manager}" --arg why "${why}" \
      '{manager: $kind, manager_path: (if $m == "" then null else $m end), read: false, reason: $why, yes: null, yes_from: null, trusted_config_paths: null}'
    return 0
  fi
  if [[ "${yes}" == true ]]; then
    yes_from=settings
    [[ -z "$(safe_caller_val MISE_YES)" ]] || yes_from=MISE_YES
  fi
  paths_from=settings
  [[ -z "$(safe_caller_val MISE_TRUSTED_CONFIG_PATHS)" ]] || paths_from=MISE_TRUSTED_CONFIG_PATHS
  jq -cn --arg m "${manager}" --argjson yes "${yes}" --arg yes_from "${yes_from}" --argjson paths "${paths_json}" --arg paths_from "${paths_from}" '
    {manager: "found", manager_path: $m, read: true, reason: null, yes: $yes, yes_from: (if $yes_from == "" then null else $yes_from end),
     trusted_config_paths: ($paths | map({path: ., from: $paths_from}))}'
}

safe_gate_lane_resolve_runtime() {
  local project_dir="$1" real_raw="" real="" npm_bin="" bindir="" bindir_real="" npm_real="" node_bin="" node_real="" npm_dir=""
  local via_manager=0 from_shim=0 answer="" shim_entry="" installs_dir="" mrc=0
  SAFE_GATE_LANE_NPM=()
  safe_gate_resolve_real_into real_raw npm || return 1
  if (( SAFE_GATE_RESOLVED_MANAGER_SHIM == 1 )); then
    # A version manager's shim (ticket 2883). What the PATH entry alone decides
    # is decided before the manager is asked. The entry must be absolute (an
    # empty or relative entry resolves in the project), hold no `..` component
    # (through a link, the directory `..` names is not the one the spelling
    # shows: "beside it" must read one way) and end in `shims` (trailing
    # slashes ignored). The `installs` directory beside it, canonicalized, is
    # the manager's installation directory: nothing of the environment or of
    # the project is read for it.
    if [[ "${real_raw}" != /* ]]; then
      SAFE_GATE_LANE_REASON="a version manager's shim found through a relative PATH entry"
      return 2
    fi
    shim_entry="${real_raw%/*}"
    while [[ "${shim_entry}" == */ && "${shim_entry}" != "/" ]]; do
      shim_entry="${shim_entry%/}"
    done
    if [[ "${shim_entry##*/}" != "shims" || "${shim_entry}/" == */../* ]]; then
      SAFE_GATE_LANE_REASON="a version manager's shim whose installation directory cannot be established"
      return 2
    fi
    safe_gate_physical_dir_into installs_dir "${shim_entry%/*}/installs" || installs_dir=""
    if [[ -z "${installs_dir}" || "${installs_dir}" == "/" ]]; then
      SAFE_GATE_LANE_REASON="a version manager's shim whose installation directory cannot be established"
      return 2
    fi
    # The real manager answers, once, in the project's context.
    mrc=0
    npm_bin="$(safe_gate_lane_manager_npm "${project_dir}")" || mrc=$?
    if (( mrc == 3 )); then
      SAFE_GATE_LANE_REASON="${SAFE_GATE_MANAGER_RELATIVE_REASON}"
      return 2
    fi
    (( mrc == 0 )) || return 1
    via_manager=1
    from_shim=1
  else
    safe_gate_lane_abs_into real "${real_raw}" || return 1
    npm_bin="${real}"
  fi
  [[ "${npm_bin}" == /* && -f "${npm_bin}" && -x "${npm_bin}" ]] || return 1
  safe_gate_dirname_into bindir "${npm_bin}"
  safe_gate_realpath_into npm_real "${npm_bin}" || return 1
  if (( from_shim )); then
    # The answer must lie inside that directory, read through every link: the
    # launcher's directory and the launcher file here, the Node beside it and
    # npm's directory below. The launcher is then run at that canonical
    # directory, never at the spelling the manager gave.
    safe_gate_physical_dir_into bindir_real "${bindir}" -P || bindir_real=""
    if [[ -z "${bindir_real}" || "${bindir_real}" != "${installs_dir}/"* || "${npm_real}" != "${installs_dir}/"* ]]; then
      SAFE_GATE_LANE_REASON="a version manager's npm answer outside the manager's installation directory (${npm_bin##*/})"
      return 2
    fi
    npm_bin="${bindir_real}/${npm_bin##*/}"
    bindir="${bindir_real}"
  fi
  node_bin="${bindir}/node"
  # Two supported forms, anything else refuses:
  #  (a) the launcher a version manager names (`mise which npm`), inside its own
  #      installation directory with its Node beside it: executed as it is, in every
  #      phase (it picks its own Node); the sibling Node serves the lane's own Node runs;
  #  (b) npm's own CLI file, or a link to it, run by the Node beside the link.
  # Form (a) is reached two ways: through the manager's shim (above), or, ticket 2829,
  # when the npm on the caller's PATH is neither the shim nor form (b) (the
  # `mise activate` shape: the installation's own bin directory on PATH, its npm the
  # manager's launcher script). The manager is then asked, once, which npm it runs in
  # the project, and its answer only VOUCHES: it is accepted when it is an absolute
  # path to THIS SAME FILE (`-ef`: same device and inode, whatever the spelling), and
  # then nothing of its spelling is used. The runtime on this branch is always that of
  # the PATH entry, which the caller owns: the launcher at the path it was found, the
  # Node beside that path (as form (b) takes its Node), and the npm directory of that
  # path (`<bin>/../lib/node_modules/npm`; form (b) takes its npm directory from the
  # resolved CLI file instead). The manager only says the file is its launcher; an alias of it elsewhere (in
  # the project, say) cannot bring its own Node or npm. An answer naming any other
  # file, a relative one, none, or a failing or absent manager keeps the refusal below.
  if (( ! via_manager )) && [[ ! ( "${npm_real}" == */npm-cli.js && -f "${npm_real}" && -x "${node_bin}" ) ]]; then
    mrc=0
    answer="$(safe_gate_lane_manager_npm "${project_dir}")" || mrc=$?
    if (( mrc == 3 )); then
      SAFE_GATE_LANE_REASON="${SAFE_GATE_MANAGER_RELATIVE_REASON}"
      return 2
    fi
    if (( mrc == 0 )) \
        && [[ "${answer}" == /* && -f "${answer}" && -x "${answer}" && "${answer}" -ef "${npm_bin}" ]]; then
      via_manager=1
    fi
  fi
  if (( via_manager )); then
    if [[ ! -f "${node_bin}" || ! -x "${node_bin}" ]]; then
      SAFE_GATE_LANE_REASON="a version manager's npm launcher with no Node beside it"
      return 2
    fi
    if (( from_shim )); then
      safe_gate_realpath_into node_real "${node_bin}" || node_real=""
      if [[ -z "${node_real}" || "${node_real}" != "${installs_dir}/"* ]]; then
        SAFE_GATE_LANE_REASON="a version manager's npm answer outside the manager's installation directory (${npm_bin##*/})"
        return 2
      fi
    fi
    safe_gate_physical_dir_into npm_dir "${bindir}/../lib/node_modules/npm" || npm_dir=""
    if [[ -z "${npm_dir}" ]]; then
      SAFE_GATE_LANE_REASON="a version manager's npm installation whose npm directory cannot be found (${npm_bin##*/})"
      return 2
    fi
    if (( from_shim )) && [[ "${npm_dir}" != "${installs_dir}/"* ]]; then
      SAFE_GATE_LANE_REASON="a version manager's npm answer outside the manager's installation directory (${npm_bin##*/})"
      return 2
    fi
    SAFE_GATE_LANE_NPM=("${npm_bin}")
  elif [[ "${npm_real}" == */npm-cli.js && -f "${npm_real}" && -x "${node_bin}" ]]; then
    SAFE_GATE_LANE_NPM=("${node_bin}" "${npm_real}")
    safe_gate_dirname_into npm_dir "${npm_real}"
    safe_gate_physical_dir_into npm_dir "${npm_dir}/.." || return 2
  else
    SAFE_GATE_LANE_REASON="an npm launcher the lane cannot follow (it is neither a version manager's launcher nor npm's own CLI file with a Node beside it): ${npm_bin##*/}"
    return 2
  fi
  SAFE_GATE_LANE_NODE="${node_bin}"
  SAFE_GATE_LANE_NPM_DIR="${npm_dir}"
  SAFE_GATE_LANE_NPM_LAUNCHER="${npm_bin}"
  SAFE_GATE_LANE_GIT="/bin/false"
  return 0
}

# The one allow-listed environment of every npm run of the lane, from the first
# probe: nothing is inherited that is not named here.
#   PATH              the selected node's directory, then /usr/local/bin:/usr/bin:/bin
#   HOME USER LOGNAME LANG LANGUAGE LC_* TZ TMPDIR NODE_ENV
#                     where npm finds its user configuration and cache, its locale, and
#                     the default omission NODE_ENV=production gives it
#   SSL_CERT_FILE SSL_CERT_DIR NODE_EXTRA_CA_CERTS
#   HTTP_PROXY HTTPS_PROXY NO_PROXY ALL_PROXY (and lower case)
#                     how it reaches the registry
#   npm_config_* / NPM_CONFIG_*
#                     npm's own settings, carried to every phase and compared by the
#                     parity probes; EXCEPT the script policy, git and Node options,
#                     which the lane sets itself
#   NODE_OPTIONS      only --max-old-space-size, --max-http-header-size,
#                     --stack-trace-limit and --no-warnings; any other token (a
#                     preload, a loader, an inspector) cannot be carried and refuses
# Everything else (MISE_*, NODE_*, SAFE_*, BASH_ENV, LD_*, SSH_AUTH_SOCK, CI, ...)
# is dropped. Sets SAFE_GATE_LANE_REASON and fails when a setting cannot be carried.
# Single source of the admitted NODE_OPTIONS tokens (ticket 2906): shared by
# the project lane, the ticket-2881 routes, and the gate's own steps. Kept
# byte-identical to the copy in bin/safe-audit (guarded by tests/contract/drift.sh).
SAFE_NODE_OPTIONS_FILTERED=""
SAFE_NODE_OPTIONS_DROPPED=0
SAFE_NODE_OPTIONS_ENV_UNSET=()

safe_node_options_token_admitted() {
  local LC_ALL=C
  [[ "$1" =~ ^(--max-old-space-size=[0-9]+|--max-http-header-size=[0-9]+|--stack-trace-limit=[0-9]+|--no-warnings)$ ]]
}

safe_node_options_filter_value() {
  local raw="$1" token
  local -a tokens=() kept=()
  SAFE_NODE_OPTIONS_FILTERED=""
  SAFE_NODE_OPTIONS_DROPPED=0
  [[ -n "${raw}" ]] || return 0
  IFS=$' \t\n' read -r -d '' -a tokens <<<"${raw}" || true
  for token in ${tokens[@]+"${tokens[@]}"}; do
    if safe_node_options_token_admitted "${token}"; then
      kept+=("${token}")
    else
      SAFE_NODE_OPTIONS_DROPPED=1
    fi
  done
  if (( ${#kept[@]} > 0 )); then
    local IFS=' '
    SAFE_NODE_OPTIONS_FILTERED="${kept[*]}"
  fi
  return 0
}

# Prepares the current subshell's delegate/program environment for one gate-owned
# step: carries only the admitted tokens of NODE_OPTIONS, drops every other token
# without refusing, and removes any case/hyphen spelling of npm_config_node_options
# (non-identifier spellings are collected into SAFE_NODE_OPTIONS_ENV_UNSET for env -u).
# Must run inside a subshell so the caller's environment for the delegated command
# stays untouched.
safe_node_options_prepare_step_env() {
  local raw="" env_name="" env_key="" __e="" __n="" __k=""
  SAFE_NODE_OPTIONS_ENV_UNSET=()
  raw="$(safe_caller_var NODE_OPTIONS && printf .)" || raw=""
  safe_node_options_filter_value "${raw%.}"
  if [[ -n "${SAFE_NODE_OPTIONS_FILTERED}" ]]; then
    safe_delegate_set NODE_OPTIONS "${SAFE_NODE_OPTIONS_FILTERED}"
  else
    safe_delegate_unset NODE_OPTIONS
  fi
  while IFS= read -r env_name; do
    [[ -n "${env_name}" ]] || continue
    env_key="${env_name,,}"
    env_key="${env_key//-/_}"
    if [[ "${env_key}" == "npm_config_node_options" ]]; then
      safe_delegate_unset "${env_name}"
    fi
  done < <(safe_caller_names)
  if [[ -r /proc/self/environ ]]; then
    while IFS= read -r -d '' __e || [[ -n "${__e}" ]]; do
      [[ "${__e}" == *=* ]] || continue
      __n="${__e%%=*}"
      __k="${__n,,}"
      __k="${__k//-/_}"
      if [[ "${__k}" == "npm_config_node_options" ]]; then
        case "${__n}" in
          ''|[0-9]*|*[!A-Za-z0-9_]*) SAFE_NODE_OPTIONS_ENV_UNSET+=(-u "${__n}") ;;
          *) safe_delegate_unset "${__n}" ;;
        esac
      fi
    done < /proc/self/environ
  fi
}

# Start a program of safe for a gate-owned step with NODE_OPTIONS filtered to
# the lane's allow-list and npm_config_node_options removed.
safe_start_node_safe() {
  (
    safe_node_options_prepare_step_env
    if (( ${#SAFE_NODE_OPTIONS_ENV_UNSET[@]} > 0 )); then
      local -a cmd=("$@")
      local d found=""
      if [[ "${cmd[0]}" != */* ]]; then
        if [[ "${SAFE_ENTRY:-0}" == 1 ]]; then
          for d in ${SAFE_SYSTEM_PATH//:/ }; do [[ -x "$d/${cmd[0]}" && ! -d "$d/${cmd[0]}" ]] && { cmd[0]="$d/${cmd[0]}"; break; }; done
        else
          found="$(type -P "${cmd[0]}")" && cmd[0]="$found"
        fi
      fi
      safe_start env "${SAFE_NODE_OPTIONS_ENV_UNSET[@]}" -- "${cmd[@]}"
    else
      safe_start "$@"
    fi
  )
}

# Run a delegate probe for a gate-owned step with NODE_OPTIONS filtered to the
# lane's allow-list and npm_config_node_options removed.
safe_gate_as_delegate_node_safe() {
  (
    safe_node_options_prepare_step_env
    if (( ${#SAFE_NODE_OPTIONS_ENV_UNSET[@]} > 0 )); then
      safe_gate_as_delegate "$(command -v env)" "${SAFE_NODE_OPTIONS_ENV_UNSET[@]}" -- "$@"
    else
      safe_gate_as_delegate "$@"
    fi
  )
}

# Checks NODE_OPTIONS against the lane's allow-list. Sets
# SAFE_GATE_LANE_NODE_OPTIONS on success, or SAFE_GATE_LANE_REASON and
# returns 1 when any token cannot be carried.
safe_gate_lane_check_node_options() {
  local node_options
  SAFE_GATE_LANE_NODE_OPTIONS=""
  node_options="$(safe_caller_var NODE_OPTIONS && printf .)" || node_options=""
  safe_node_options_filter_value "${node_options%.}"
  if (( SAFE_NODE_OPTIONS_DROPPED )); then
    SAFE_GATE_LANE_REASON="NODE_OPTIONS has an option that cannot be carried to the npm runs of the lane"
    return 1
  fi
  SAFE_GATE_LANE_NODE_OPTIONS="${SAFE_NODE_OPTIONS_FILTERED}"
  return 0
}

safe_gate_lane_build_env() {
  local name key node_dir=""
  safe_gate_dirname_into node_dir "${SAFE_GATE_LANE_NODE}"
  SAFE_GATE_LANE_ENV=("PATH=${node_dir}:/usr/local/bin:/usr/bin:/bin")
  for name in HOME USER LOGNAME LANG LANGUAGE TZ TMPDIR NODE_ENV SSL_CERT_FILE SSL_CERT_DIR NODE_EXTRA_CA_CERTS \
      HTTP_PROXY HTTPS_PROXY NO_PROXY ALL_PROXY http_proxy https_proxy no_proxy all_proxy; do
    safe_gate_lane_add_env "${name}" || true
  done
  while IFS= read -r name; do
    key="${name,,}"
    key="${key//-/_}"
    case "${key}" in
      lc_*) safe_gate_lane_add_env "${name}" || true ;;
      npm_config_ignore_scripts|npm_config_allow_scripts|npm_config_strict_allow_scripts|npm_config_dangerously_allow_all_scripts|npm_config_git|npm_config_allow_git|npm_config_node_options) ;;
      npm_config_*) safe_gate_lane_add_env "${name}" || true ;;
    esac
  done < <(safe_caller_names)
  safe_gate_lane_check_node_options || return 1
  if [[ -n "${SAFE_GATE_LANE_NODE_OPTIONS}" ]]; then
    SAFE_GATE_LANE_ENV+=("NODE_OPTIONS=${SAFE_GATE_LANE_NODE_OPTIONS}")
  fi
  return 0
}

# The final dot preserves trailing newlines in command substitution. Empty
# values are entries too. Only the shell and the anonymous pipe see the bytes.
safe_gate_lane_add_env() {
  local name="$1" value
  value="$(safe_caller_var "${name}" && printf .)" || return 1
  SAFE_GATE_LANE_ENV+=("${name}=${value%.}")
}

safe_gate_lane_emit_env() {
  printf '%s\0' "${SAFE_GATE_LANE_ENV[@]}"
}

# Close the lock before starting either the pipe producer or the runtime.
# Only the number of entries travels in argv. Go checks the complete pipe
# and enters the selected directory before replacing itself with the tool.
safe_gate_lane_exec() {
  local dir="$1" lock_fd="${SAFE_GATE_LANE_LOCKFD:-}"
  shift
  (
    if [[ $lock_fd =~ ^[0-9]+$ ]]; then exec {lock_fd}<&- || exit 125; fi
    exec "${SAFE_GATE_LANE_CORE:-${SAFE_DIR}/safe-core}" env-exec --env-fd 3 \
      --count "${#SAFE_GATE_LANE_ENV[@]}" --chdir "$dir" -- "$@" 3< <(safe_gate_lane_emit_env)
  )
}

safe_gate_lane_npm_in() {
  local dir="$1"
  shift
  safe_gate_lane_exec "$dir" "${SAFE_GATE_LANE_NODE}" \
    "${SAFE_GATE_LANE_SCRATCH}/lane-probe.cjs" "${SAFE_GATE_LANE_NPM_DIR}" npm-run "${SAFE_GATE_LANE_SCRATCH}/config.in" \
    "${SAFE_GATE_LANE_NPM[@]}" "$@"
}

safe_gate_lane_node_in() {
  local dir="$1"
  shift
  safe_gate_lane_exec "$dir" "${SAFE_GATE_LANE_NODE}" "$@"
}

# Reused by the dedupe/prune lane's probes: with the lane's runtime armed they
# reach it (lock descriptor closed); otherwise npm runs as the delegate does
# (real mise under npm's argv[0] when npm is a mise shim).
safe_gate_npm_probe_run() {
  if safe_gate_lane_armed; then
    safe_gate_lane_exec . "${SAFE_GATE_LANE_NPM[@]}" "$@"
  else
    safe_gate_npm_delegate_run "$@"
  fi
}

# The lane's runtime is armed only by this process: arrays, which an
# environment variable inherited from the caller can never be.
safe_gate_lane_armed() {
  local declared
  declared="$(declare -p SAFE_GATE_LANE_NPM 2>/dev/null)" || return 1
  [[ "${declared}" == "declare -a SAFE_GATE_LANE_NPM="* ]] || return 1
  declared="$(declare -p SAFE_GATE_LANE_ENV 2>/dev/null)" || return 1
  [[ "${declared}" == "declare -a SAFE_GATE_LANE_ENV="* ]]
}

# Every SAFE_GATE_LANE_* value the caller handed in is discarded before the lane
# reads anything: its state is this invocation's alone.
safe_gate_lane_discard_inherited() {
  local name
  while IFS= read -r name; do
    case "${name}" in
      SAFE_GATE_LANE_*) unset "${name}" ;;
    esac
  done < <(compgen -v SAFE_GATE_LANE_)
}

# --- the questions put to the selected npm's own modules --------------------------
#
# One Node run (the selected node, the one allow-listed environment, offline)
# answers three questions with npm's own code: whether the npm is new enough and
# DEFINES every option the lane relies on (an npm that merely echoes an unknown
# option in its configuration listing is not enough); whether npm's own parsers
# read every string safe admitted as a registry request; and the platform and
# omissions npm selects, from its effective settings (libc judged against the
# effective os). Input and output are single JSON documents.
# The floor, 11.12.1, is the oldest npm whose definitions were found to define
# `allow-git` (npm 10.9.2 lists the option in its configuration output without
# defining it, and its hosted-archive path does not call the configured git); the
# definitions are read from the selected npm itself, so the floor is a guard, not the test.
# The cooldown (ticket 1635) adds two options the lane puts on every npm command line:
# `min-release-age` (defined from 11.12.1) and `min-release-age-exclude` (defined from 11.17.0, the first
# version that can exempt a named version from the filter). An npm that does not define both is refused by
# the capability probe, so the lane's working floor is the first npm that defines them, 11.17.0.

safe_gate_lane_write_probe_script() {
  cat > "$1" <<'JS'
'use strict'
const fs = require('fs')
const path = require('path')
const npmDir = process.argv[2]
const mode = process.argv[3]
const input = JSON.parse(fs.readFileSync(['config-stage', 'npm-run'].includes(mode) ? process.argv[4] : 0, 'utf8'))
const mod = (m) => require(path.join(npmDir, 'node_modules', m))
const out = (o) => process.stdout.write(JSON.stringify(o))
const registryConfig = (flat) => {
  const strip = (raw) => {
    if (typeof raw !== 'string' || !raw.trim()) return ''
    try {
      const url = new URL(raw)
      if (url.search || url.hash) return 'invalid://query-or-fragment'
      url.username = ''
      url.password = ''
      return url.href
    } catch {
      return 'invalid://unparseable'
    }
  }
  const scoped = Object.fromEntries(Object.entries(flat)
    .filter(([key, value]) => /^@[^/]+:registry$/.test(key) && typeof value === 'string' && value.trim())
    .map(([key, value]) => [key, strip(value)]))
  return { schema_version: 1, registry: strip(flat.registry), scope: typeof flat.scope === 'string' ? flat.scope : '', scoped }
}

// Filter exact carried values before npm output reaches scratch or stderr.
// Keep enough of the stream pending to catch a token split between writes.
const runNpm = async () => {
  const { spawn } = require('node:child_process')
  const { once } = require('node:events')
  const { Transform } = require('node:stream')
  const { pipeline } = require('node:stream/promises')
  const secrets = input.names.map((name) => process.env[name]).filter(Boolean)
  const overlap = Math.max(0, ...secrets.map((value) => Buffer.byteLength(value) - 1))
  const needles = secrets.map((secret) => Buffer.from(secret))
  const filter = () => {
    let pending = Buffer.alloc(0)
    const drain = (stream, end) => {
      let boundary = end ? pending.length : pending.length - overlap
      while (boundary > 0) {
        let start = boundary
        let size = 0
        for (const needle of needles) {
          const index = pending.indexOf(needle)
          if (index >= 0 && (index < start || index === start && size && needle.length > size)) {
            start = index
            size = needle.length
          }
        }
        stream.push(pending.subarray(0, start))
        if (size) stream.push('[redacted]')
        pending = pending.subarray(start + size)
        boundary -= start + size
      }
    }
    return new Transform({
      transform(chunk, encoding, done) {
        pending = Buffer.concat([pending, chunk])
        drain(this, false)
        done()
      },
      flush(done) {
        drain(this, true)
        done()
      },
    })
  }
  const [command, ...argv] = process.argv.slice(5)
  const child = spawn(command, argv, { stdio: ['ignore', 'pipe', 'pipe'] })
  const [[code, signal]] = await Promise.all([
    once(child, 'close'),
    pipeline(child.stdout, filter(), process.stdout, { end: false }),
    pipeline(child.stderr, filter(), process.stderr, { end: false }),
  ])
  if (signal) process.kill(process.pid, signal)
  process.exitCode = code ?? 125
}

const REGISTRY = new Set(['version', 'range', 'tag'])
if (mode === 'npm-run') {
  runNpm().catch(() => { process.exitCode = 125 })
} else if (mode === 'capability') {
  const version = JSON.parse(fs.readFileSync(path.join(npmDir, 'package.json'), 'utf8')).version
  const semver = mod('semver')
  // a version that is not a semantic version says nothing about the npm: a failed probe
  if (typeof version !== 'string' || semver.valid(version) === null) process.exit(3)
  const atFloor = semver.gte(version, input.floor)
  // a definitions module that does not load (or has no definitions) is a probe that FAILED, never
  // "the options are missing": the answer then says nothing about the npm
  let defs = null
  try { defs = mod('@npmcli/config/lib/definitions').definitions } catch (e) { process.exit(3) }
  if (!defs || typeof defs !== 'object' || Array.isArray(defs)) process.exit(3)
  const missing = input.options.filter((k) => !Object.prototype.hasOwnProperty.call(defs, k))
  // options the lane passes only where the npm defines them (not required: an npm without them is still served)
  const defined = (Array.isArray(input.optional) ? input.optional : []).filter((k) => Object.prototype.hasOwnProperty.call(defs, k))
  out({ version, atFloor, missing, defined })
} else if (mode === 'selection') {
  const env = mod('npm-install-checks/lib/current-env.js')
  const cfg = input.config
  const given = (k) => (typeof cfg[k] === 'string' && cfg[k] !== '' ? cfg[k] : null)
  const os = given('os') || env.os()
  const cpu = given('cpu') || env.cpu()
  const libc = given('libc') || env.libc(os)
  const include = Array.isArray(cfg.include) ? cfg.include : []
  const omit = (Array.isArray(cfg.omit) ? cfg.omit : []).filter((x) => !include.includes(x))
  out({ os, cpu, libc: libc === undefined ? null : libc, omit })
} else if (mode === 'agreement') {
  const npa = mod('npm-package-arg')
  const validate = mod('validate-npm-package-name')
  const disagreements = []
  for (const c of input.checked) {
    let ok = false
    try {
      if (c.kind === 'name') {
        ok = !!validate(c.name).validForOldPackages
      } else if (c.kind === 'arg') {
        const r = npa(c.spec, '/')
        ok = r.registry === true && !!r.name && r.type === 'version'
      } else if (c.kind === 'dep' || c.kind === 'override-value') {
        const r = npa.resolve(c.name, c.spec, '/')
        ok = r.registry === true && REGISTRY.has(r.type)
      } else if (c.kind === 'override-key') {
        const r = npa(c.spec, '/')
        ok = r.registry === true && !!r.name && REGISTRY.has(r.type)
      } else if (c.kind === 'alias') {
        // an alias dependency exactly as the lockfile spells it: an alias for that same registry package
        const r = npa.resolve('alias', c.spec, '/')
        ok = r.type === 'alias' && !!r.subSpec && r.subSpec.registry === true && r.subSpec.name === c.name && REGISTRY.has(r.subSpec.type)
      }
    } catch (e) {
      ok = false
    }
    if (!ok) disagreements.push({ kind: c.kind, name: c.name, spec: c.spec })
  }
  out({ disagreements })
} else if (mode === 'deref') {
  // npm's own command resolution (exact name, alias, unique abbreviation, camelCase), offline
  const { deref } = require(path.join(npmDir, 'lib', 'utils', 'cmd-list.js'))
  if (typeof input.token !== 'string') process.exit(3)
  const r = deref(input.token)
  out({ command: typeof r === 'string' ? r : null })
} else if (mode === 'workspaces') {
  // npm's own @npmcli/map-workspaces over the verified snapshot: a module that
  // does not load or an answer of another shape is a failed probe, never "no members".
  let mapWorkspaces = null
  try { mapWorkspaces = mod('@npmcli/map-workspaces') } catch (e) { process.exit(3) }
  if (typeof mapWorkspaces !== 'function') process.exit(3)
  if (typeof input.cwd !== 'string' || !input.cwd || !input.pkg || typeof input.pkg !== 'object' || Array.isArray(input.pkg)) process.exit(3)
  let rootReal = ''
  try { rootReal = fs.realpathSync(input.cwd) } catch (e) { process.exit(3) }
  Promise.resolve(mapWorkspaces({ cwd: input.cwd, pkg: input.pkg })).then((ws) => {
    if (!(ws instanceof Map)) process.exit(3)
    const members = []
    for (const [name, dir] of ws.entries()) {
      if (typeof name !== 'string' || !name || typeof dir !== 'string' || !dir) process.exit(3)
      const rel = path.relative(rootReal, fs.realpathSync(dir)).split(path.sep).join('/')
      if (!rel || rel === '.' || rel === '..' || rel.startsWith('../') || path.isAbsolute(rel)) process.exit(3)
      members.push({ name, path: rel })
    }
    members.sort((a, b) => a.path.localeCompare(b.path))
    out({ members })
  }).catch((e) => {
    const code = e && typeof e.code === 'string' ? e.code : ''
    if (code === 'EDUPLICATEWORKSPACE' || code === 'EWORKSPACESCONFIG' || code === 'EJSONPARSE') {
      out({ error_code: code })
      process.exit(4)
    }
    process.exit(3)
  })
} else if (['config-discover', 'config-audit', 'config-stage', 'config-lockdiff'].includes(mode)) {
  const Config = mod('@npmcli/config')
  const { definitions, flatten, nerfDarts, shorthands } = mod('@npmcli/config/lib/definitions')
  const expand = mod('@npmcli/config/lib/env-replace.js')
  const { isDeepStrictEqual: equal } = require('node:util')
  const runtimeEnv = { ...process.env }
  const layers = ['builtin', 'global', 'user', 'project', 'env', 'cli']
  const expandLayers = layers.slice(1)
  // Lockdiff-only cause codes kept above inspectReferences so the project
  // lane's closed cause-vocabulary drift check stays scoped to lane causes.
  const LOCKDIFF_CAUSE_RUNTIME = 'runtime_mismatch'
  const LOCKDIFF_CAUSE_UNREADABLE = 'unreadable_config'
  // What a diagnostic may print of a key or a variable name. A registry key
  // (//host/path/:setting) is reduced to its host and its setting: a path or a
  // user part can hold a secret. Used for every label the probe emits.
  const safeLabel = (label) => {
    if (typeof label !== 'string' || !label || /[\s\x00-\x1f\x7f\\]/.test(label)) return '(unprintable)'
    if (label.startsWith('//')) {
      const idx = label.lastIndexOf('/:')
      if (idx < 2) return '(unprintable)'
      const prefix = label.slice(0, idx + 1)
      const setting = label.slice(idx + 2)
      if (!/^[A-Za-z0-9_.-]+$/.test(setting)) return '(unprintable)'
      try {
        const u = new URL('https:' + prefix)
        if (!u.host || !/^[A-Za-z0-9._:\[\]-]+$/.test(u.host)) return '(unprintable)'
        const hasPath = u.pathname !== '/' || u.search !== '' || u.hash !== ''
        return `//${u.host}${hasPath ? '/.../' : '/'}:${setting}`
      } catch {
        return '(unprintable)'
      }
    }
    // No slash outside a registry key: a key written with a scheme
    // (https://host/<secret>/:_authToken) would carry its path into a label.
    return /^[A-Za-z0-9_@.:-]+$/.test(label) ? label : '(unprintable)'
  }
  const active = (value) => value != null && value !== '' && value !== false
  const getKeys = (cfg) => new Set([...cfg.data.values()].flatMap(({ data }) => Object.keys(data)))
  const load = async (cwd, argv, pwd) => {
    process.chdir(cwd)
    const env = Object.assign(Object.create(null), runtimeEnv)
    if (pwd !== undefined) env.PWD = pwd
    const cfg = new Config({
      npmPath: npmDir, definitions, flatten, nerfDarts, shorthands,
      argv: [process.execPath, path.join(npmDir, 'bin/npm-cli.js'), ...argv], env, warn: false,
    })
    await cfg.load()
    return cfg
  }
  const loadWith = async (cwd, argv, pwd, unsetNames = [], setVars = {}) => {
    const saved = Object.create(null)
    const had = Object.create(null)
    for (const k of unsetNames) {
      if (Object.hasOwn(runtimeEnv, k)) { had[k] = true; saved[k] = runtimeEnv[k]; delete runtimeEnv[k] }
    }
    for (const [k, v] of Object.entries(setVars || {})) {
      if (!Object.hasOwn(had, k) && Object.hasOwn(runtimeEnv, k)) { had[k] = true; saved[k] = runtimeEnv[k] }
      runtimeEnv[k] = v
    }
    try {
      return await load(cwd, argv, pwd)
    } finally {
      for (const k of [...unsetNames, ...Object.keys(setVars || {})]) {
        if (had[k]) runtimeEnv[k] = saved[k]
        else delete runtimeEnv[k]
      }
    }
  }

  // Inspect npm's own raw layer entries (after INI parsing, nopt and env-key
  // normalization). Npm reads env[name] even for escaped references. Change
  // one candidate at a time and require the parsed key or value to change
  // (and when observeText is enabled, also require the env-replaced raw text
  // to stay equal, covering Date/path types where distinct sentinels collapse).
  const expandValue = (rawValue, proxyEnv) => {
    if (typeof rawValue === 'string') return expand(rawValue, proxyEnv)
    if (Array.isArray(rawValue)) return rawValue.map((v) => expandValue(v, proxyEnv))
    return rawValue
  }
  const references = (cfg, rawKey, rawValue, observeText = false) => {
    const env = cfg.env
    const seen = new Set()
    const parse = () => {
      const key = expand(rawKey, cfg.env)
      const parsed = cfg.parseField(rawValue, key)
      return observeText ? [key, parsed, expandValue(rawValue, cfg.env)] : [key, parsed]
    }
    const observe = (sentinel, name) => {
      cfg.env = new Proxy(env, {
        get(target, property) {
          if (typeof property !== 'string') return Reflect.get(target, property)
          seen.add(property)
          return !name || property === name ? sentinel : target[property]
        },
      })
      return parse()
    }
    try {
      observe('safe-env-observation-a', null)
      // Both sentinels can parse to the same invalid Date. The audit
      // separately refuses any explicit before date, even in that case.
      return [...seen].filter((name) =>
        !equal(observe('safe-env-observation-a', name), observe('safe-env-observation-b', name)))
    } finally {
      cfg.env = env
    }
  }

  const rawHasKey = (cfg, layer, key) => {
    const raw = cfg.data.get(layer)?.raw
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
    return Object.keys(raw).some((rawKey) => expand(rawKey, cfg.env) === key)
  }

  const defaultGlobalFile = (cfg) => {
    // npm's default globalconfig setter absorbs assignments from other
    // layers, so find() can still report "default". Check what npm read.
    if (!['cli', 'env', 'project', 'user'].every((layer) => rawHasKey(cfg, layer, 'globalconfig') === false)) {
      return false
    }
    const slot = Object.getOwnPropertyDescriptor(cfg.data.get('default')?.data ?? {}, 'globalconfig')
    if (typeof slot?.get === 'function') return true
    // A builtin assignment belongs to the installation. A global file's
    // own assignment is diagnosed by check(), after reading that file.
    return !!slot && Object.hasOwn(slot, 'value') &&
      ['builtin', 'global'].some((layer) => rawHasKey(cfg, layer, 'globalconfig') === true)
  }

  // Only config selected by the installed npm and the lane's home may grant
  // names. An explicit npm_config_userconfig, globalconfig or prefix can
  // still be audited as an ordinary config path but cannot grant names.
  const operatorLayer = (cfg, layer) => {
    const source = cfg.find(layer + 'config')
    if (source !== 'default' && source !== 'builtin') return false
    return layer !== 'global' || (['default', 'builtin'].includes(cfg.find('prefix')) && defaultGlobalFile(cfg))
  }
  // Shells, dynamic loaders, Node, npm, transport, version managers and
  // safe can all give an environment name meaning outside npmrc expansion.
  const controlNames = new Set([
    'PWD', 'OLDPWD', 'PATH', 'HOME', 'USER', 'LOGNAME', 'TMPDIR', 'TMP', 'TEMP',
    'SHELL', 'IFS', 'ENV', 'SHELLOPTS', 'CDPATH', 'GLOBIGNORE', 'FUNCNEST',
    'EXECIGNORE', 'POSIXLY_CORRECT', 'SHLVL', '_', 'ZDOTDIR', 'FPATH',
    'GLIBC_TUNABLES', 'GCONV_PATH', 'LIBPATH', 'SHLIB_PATH', 'NODE', 'NODEBUG',
    'INIT_CWD', 'PREFIX', 'DESTDIR', 'PROXY', 'LANG', 'LANGUAGE', 'TZ', 'TZDIR',
    'COMSPEC', 'SYSTEMROOT', 'EDITOR', 'VISUAL', 'TERM', 'NO_COLOR',
    'GODEBUG', 'GOROOT', 'CI', 'CONTINUOUS_INTEGRATION', 'CLAUDECODE', 'OPENCODE',
  ])
  const controlPrefix = /^(?:BASH|ZSH_|KSH_|LD_|DYLD_|MALLOC_|NODE_|UV_|V8_|OPENSSL_|SSL_|CURL_|GIT_|SSH_|NPM_|SAFE_|MISE_|ASDF_|COREPACK_|NVM_|VOLTA_|FNM_|NODENV_|LC_|CI_|CODEX_)/
  const control = (name) => {
    if (name === 'NPM_TOKEN' || name === 'NODE_AUTH_TOKEN') return false
    const upper = name.toUpperCase()
    return controlNames.has(upper) || controlPrefix.test(upper) || /_(?:PROXY|CI)$/.test(upper)
  }
  // Keep newly carried values in runtime credential and transport inputs.
  // Resolution and selection settings can materialize values in lockfiles,
  // bind arguments or registry admission documents.
  const runtimeSetting = /^(?:(?:\/\/[^{}]+:)?(?:_authToken|_auth|_password|auth|authToken|username|password|email|certfile|keyfile)|ca|cafile|cert|key|proxy|https-proxy|noproxy)$/
  const inspectReferences = (cfg, { checkControl = true, checkRuntime = true, observeText = false } = {}) => {
    const names = new Set()
    for (const layer of expandLayers) {
      const entry = cfg.data.get(layer)
      if (entry.loadError && entry.loadError.code !== 'ENOENT') throw new Error('npm config load failed')
      for (const [rawKey, rawValue] of Object.entries(entry.raw || {})) {
        const key = safeLabel(rawKey)
        for (const name of references(cfg, rawKey, rawValue, observeText)) {
          const variable = safeLabel(name)
          if (layer !== 'user' && layer !== 'global') return { cause: 'untrusted_expansion', key, variable, layer }
          if (checkControl) {
            if (!/^[A-Za-z_][A-Za-z_0-9]*$/.test(name) || control(name)) {
              return { cause: 'control_variable', key, variable, layer }
            }
          }
          if (!operatorLayer(cfg, layer)) return { cause: 'alternate_config', key, variable, layer }
          if (checkRuntime) {
            if (!runtimeSetting.test(rawKey)) {
              const startup = /^(?:node-options|script-shell|onload-script|extension-file|userconfig|globalconfig|cache|logs-dir|prefix)$/.test(rawKey)
              return { cause: startup ? 'startup' : 'setting_expansion', key, variable, layer }
            }
          }
          names.add(name)
        }
      }
    }
    return { names: [...names].sort() }
  }

  // The older differential path's reading of the rule check() holds for the lane
  // (a certfile or keyfile is empty or absolute), over every layer. Kept apart,
  // and its pattern named, so that check() stays the lane's own text and the
  // lane's mutation oracle still finds exactly one check to disable.
  const tlsFileKey = /^(?:\/\/.*:)?(?:certfile|keyfile)$/
  const relativeTls = (cfg) => {
    for (const layer of layers) {
      const { data } = cfg.data.get(layer)
      for (const key of Object.keys(data)) {
        if (tlsFileKey.test(key) && data[key] != null && data[key] !== '' &&
            (typeof data[key] !== 'string' || !path.isAbsolute(data[key]))) {
          return { cause: 'relative_tls_file', key: safeLabel(key), layer }
        }
      }
    }
    return null
  }

  const check = (cfg, phase) => {
    const get = (key) => cfg.get(key)
    const reason = (cause, key, layer = cfg.find(key)) => ({ cause, key: safeLabel(key), layer })
    for (const layer of layers) {
      const { data } = cfg.data.get(layer)
      if (['global', 'user', 'project'].includes(layer)) {
        for (const key of ['userconfig', 'globalconfig']) {
          if (input.never.includes(key) && (rawHasKey(cfg, layer, key) === true ||
              Object.hasOwn(data, key) && active(data[key]))) return reason('startup', key, layer)
        }
      }
      for (const key of Object.keys(data)) {
        if (input.never.includes(key) && active(data[key])) {
          // Storage is pinned by the lane. The shell checks explicit
          // config-file paths before npm's loader reads them.
          if (key === 'cache' || key === 'logs-dir') continue
          if (['userconfig', 'globalconfig'].includes(key) && layer !== 'builtin') continue
          return reason('startup', key, layer)
        }
        if (/^(?:\/\/.*:)?(?:certfile|keyfile)$/.test(key) && data[key] != null && data[key] !== '' &&
            (typeof data[key] !== 'string' || !path.isAbsolute(data[key]))) {
          return reason('relative_tls_file', key, layer)
        }
        if (['workspace', 'workspaces', 'include-workspace-root'].includes(key) && layer !== 'cli' &&
            (data[key] === true || Array.isArray(data[key]) && data[key].length > 0)) {
          return reason('setting', key, layer)
        }
      }
    }

    if (get('cache') !== input.cache) return reason('startup', 'cache')
    if (get('logs-dir') !== input.logs) return reason('startup', 'logs-dir')
    if (get('package-lock') !== true) return reason('setting', 'package-lock')
    for (const [key, expected] of [['ignore-scripts', true], ['audit', false], ['fund', false],
      ['git', input.git], ['allow-git', 'none'], ['replace-registry-host', 'never'], ['logs-max', 0]]) {
      if (get(key) !== expected) return reason('invariant', key)
    }
    if (input.pinNoWorkspaces && get('workspaces') !== false) return reason('invariant', 'workspaces')
    if (phase === 'frozen' && !input.lockOnly && get('package-lock-only') === true) return reason('setting', 'package-lock-only')
    if (get('global') === true || get('location') === 'global') return reason('setting', 'global')
    if (path.resolve(cfg.localPrefix) !== process.cwd()) return reason('invariant', 'prefix')
    if (get('save') === false) return reason('setting', 'save')
    if (get('dry-run') !== (phase === 'frozen-check')) return reason('setting', 'dry-run')
    for (const key of ['legacy-peer-deps', 'strict-peer-deps', 'force']) {
      if (get(key) === true) return reason('setting', key)
    }
    if (get('install-strategy') != null && get('install-strategy') !== 'hoisted') return reason('setting', 'install-strategy')
    if (get('min-release-age') !== input.cooldownDays) return reason('setting', 'min-release-age')
    const excludes = get('min-release-age-exclude')
    if (!Array.isArray(excludes) || !equal(excludes.filter((x) => x !== '').sort(), input.cooldownExcludes)) {
      return reason('setting', 'min-release-age-exclude')
    }
    if (get('before') != null) return reason('setting', 'before')
    return null
  }

  // Flatteners read and can set Node's process environment (npm's user agent
  // and NODE_ENV, for example). Undo their writes before the next load or exec.
  const readFlat = (cfg) => {
    try {
      return cfg.flat
    } finally {
      for (const key of Object.keys(process.env)) {
        if (!Object.hasOwn(runtimeEnv, key)) delete process.env[key]
      }
      for (const [key, value] of Object.entries(runtimeEnv)) {
        if (process.env[key] !== value) process.env[key] = value
      }
    }
  }

  const compare = (left, right, ignore = []) => {
    for (const layer of ['builtin', 'user', 'global']) {
      if (left.data.get(layer).source !== right.data.get(layer).source) return layer + ' config source'
    }
    const ignored = new Set(ignore)
    for (const key of new Set([...getKeys(left), ...getKeys(right)])) {
      if (!ignored.has(key) && !equal(left.get(key), right.get(key))) return safeLabel(key)
    }
    const leftFlat = readFlat(left)
    const rightFlat = readFlat(right)
    for (const key of new Set([...Object.keys(leftFlat), ...Object.keys(rightFlat)])) {
      // npm derives this timestamp from the clock. The exact window and
      // absence of an explicit date are checked above in every phase.
      if (key !== 'before' && !ignored.has(key) && !equal(leftFlat[key], rightFlat[key])) return safeLabel(key)
    }
    return null
  }

  const read = async (cwd, argv, phase) => {
    const cfg = await load(cwd, argv)
    const observed = inspectReferences(cfg)
    if (observed.cause) return { issue: observed }
    if (observed.names.some((name) => !input.names.includes(name))) {
      return { issue: { cause: 'changed_config', key: 'userconfig' } }
    }
    const issue = check(cfg, phase)
    if (issue) return { issue }
    // A shell launcher can synthesize PWD. Check both readings using the
    // real cwd for path resolution in every phase, including staging.
    const withPWD = await load(cwd, argv, process.cwd())
    const key = compare(cfg, withPWD)
    return key ? { issue: { cause: 'parity', key } } : { cfg }
  }


  // Keep the file identity from the decision without retaining the file
  // contents or a hash of any secret. Staging rereads the configuration and
  // refuses a user/global/builtin file that was replaced or edited meanwhile.
  const configFiles = (cfg) => Object.fromEntries(['builtin', 'user', 'global'].map((layer) => {
    const { source, loadError } = cfg.data.get(layer)
    try {
      const file = fs.statSync(source, { bigint: true })
      if (loadError || !file.isFile()) throw new Error('npm config file is not stable')
      const identity = [file.dev, file.ino, file.ctimeNs, file.size].map(String)
      return [layer, identity]
    } catch (error) {
      if (error.code === 'ENOENT' && loadError?.code === 'ENOENT') return [layer, null]
      throw error
    }
  }))

  // The binder entered staging through a held directory descriptor. Keep
  // that identity while visiting the frozen copy. A replacement of staging's
  // pathname must never redirect npm, and no new descriptor reaches npm.
  const stageFD = mode === 'config-stage' ? fs.openSync('.', fs.constants.O_DIRECTORY) : null
  const start = stageFD === null ? process.cwd() : `/proc/self/fd/${stageFD}`
  ;(async () => {
    if (mode === 'config-discover') {
      out(inspectReferences(await load(start, input.argv)))
      return
    }
    if (mode === 'config-lockdiff') {
      const refOpts = { checkControl: false, checkRuntime: false, observeText: true }
      const real = await loadWith(input.projectDir, input.realArgv, undefined, input.realUnset || [], input.realEnv || {})
      const realWithPwd = await loadWith(input.projectDir, input.realArgv, input.projectDir, input.realUnset || [], input.realEnv || {})
      const realNoPwd = await loadWith(input.projectDir, input.realArgv, undefined, ['PWD', ...(input.realUnset || [])], input.realEnv || {})
      const proj = await loadWith(input.scratchDir, input.projectionArgv, input.scratchDir, input.projectionUnset || [], input.projectionEnv || {})
      for (const cfg of [real, proj]) {
        for (const layer of ['project', 'user', 'global', 'builtin']) {
          const entry = cfg.data.get(layer)
          if (entry && entry.loadError && entry.loadError.code !== 'ENOENT') {
            return out({ cause: LOCKDIFF_CAUSE_UNREADABLE, key: safeLabel(layer), layer: safeLabel(layer) })
          }
        }
      }
      const anchorKeys = ['npm-version', 'prefix', 'globalconfig', 'userconfig']
      const launcher = input.launcher
      for (const key of anchorKeys) {
        if (!launcher || typeof launcher !== 'object' || typeof launcher[key] !== 'string' || launcher[key] === '' || !equal(real.get(key), launcher[key])) {
          return out({ cause: LOCKDIFF_CAUSE_RUNTIME, key: safeLabel(key) })
        }
      }
      for (const cfg of [real, proj]) {
        const observed = inspectReferences(cfg, refOpts)
        if (observed.cause) return out(observed)
        const tls = relativeTls(cfg)
        if (tls) return out(tls)
      }
      const pwdDiff = compare(real, realWithPwd) || compare(real, realNoPwd)
      if (pwdDiff) return out({ cause: 'parity', key: pwdDiff })
      const ignore = [...(input.ignore || [])]
      // npm 12's ignore-scripts flattener implies flatOptions.ignoreExtension = true;
      // excuse only the derived flat key when ignore-extension itself matches.
      if (real.get('ignore-scripts') !== proj.get('ignore-scripts') && equal(real.get('ignore-extension'), proj.get('ignore-extension'))) {
        ignore.push('ignoreExtension')
      }
      const projDiff = compare(real, proj, ignore)
      if (projDiff) return out({ cause: 'projection_parity', key: projDiff })
      if (!equal(configFiles(real), configFiles(proj)) || !equal(configFiles(real), configFiles(realWithPwd))) {
        return out({ cause: 'changed_config', key: 'userconfig' })
      }
      out({ ok: true })
      return
    }
    if (stageFD !== null) {
      try {
        const frozen = await read(input.frozen, input.frozenArgv, 'frozen')
        const stage = await read(start, input.frozenArgv, 'frozen')
        const expected = JSON.parse(fs.readFileSync(input.audit, 'utf8')).files
        const key = frozen.issue?.key || stage.issue?.key || compare(frozen.cfg, stage.cfg)
        if (key || !equal(configFiles(stage.cfg), expected)) {
          process.stderr.write(`safe: npm staging configuration differs from the checked configuration (${key || 'user/global config file'})\n`)
          process.exitCode = 100
          return
        }
      } finally {
        fs.closeSync(stageFD)
      }
      await runNpm()
      return
    }
    const frozen = await read(input.frozen, input.frozenArgv, 'frozen')
    const snap = await read(input.snap, input.projectionArgv, 'projection')
    const proj = await read(input.proj, input.projectionArgv, 'projection')
    const [ci, ...frozenOptions] = input.frozenArgv
    const frozenCheck = await read(input.frozen,
      [ci, '--dry-run', '--heading=npm', '--no-color', '--loglevel=error', ...frozenOptions], 'frozen-check')
    const issue = snap.issue || proj.issue || frozen.issue || frozenCheck.issue
    if (issue) return out(issue)
    // The check's own display flags (--no-color, --loglevel=error) also move the settings npm derives from them
    // (logColor from color, silent from loglevel): a caller whose configuration says color=always or loglevel=silent
    // reads them differently from the check, and that difference is the lane's own, as the flags are.
    const checkDifference = compare(frozen.cfg, frozenCheck.cfg, ['dry-run', 'dryRun', 'heading', 'color', 'logColor', 'loglevel', 'silent'])
    if (checkDifference) return out({ cause: 'frozen_parity', key: checkDifference })
    const projectionDifference = compare(snap.cfg, proj.cfg)
    if (projectionDifference) return out({ cause: 'projection_parity', key: projectionDifference })
    // Only the lane's deliberate command-line differences may vary.
    const ignore = ['package-lock-only', 'dry-run', 'save', 'save-exact', 'save-dev', 'save-prod', 'save-optional', 'save-peer',
      'packageLockOnly', 'dryRun', 'saveExact', 'saveType', 'allow-remote', 'allowRemote', 'workspace', 'workspaces', 'include-workspace-root',
      'includeWorkspaceRoot', 'userAgent', 'heading', 'color', 'logColor', 'loglevel', 'silent']
    if (proj.cfg.get('save-exact') !== frozen.cfg.get('save-exact')) ignore.push('save-prefix', 'savePrefix')
    const frozenDifference = compare(proj.cfg, frozen.cfg, ignore)
    if (frozenDifference) return out({ cause: 'frozen_parity', key: frozenDifference })
    const platform = Object.fromEntries(['os', 'cpu', 'libc', 'omit', 'include'].map((key) => [key, frozen.cfg.get(key)]))
    const files = configFiles(proj.cfg)
    if (!equal(files, configFiles(snap.cfg)) || !equal(files, configFiles(frozen.cfg)) || !equal(files, configFiles(frozenCheck.cfg))) {
      return out({ cause: 'changed_config', key: 'userconfig' })
    }
    out({ registries: registryConfig(readFlat(proj.cfg)), platform, files })
  })().catch(() => process.exit(3))
} else if (mode === 'registries') {
  // npm's own @npmcli/config loader with the lane's environment, cwd and argv;
  // userinfo is stripped inside Node so no credential ever leaves this process.
  let Config, defs
  try {
    Config = mod('@npmcli/config')
    defs = mod('@npmcli/config/lib/definitions')
  } catch (e) { process.exit(3) }
  if (typeof Config !== 'function' || !defs || !defs.definitions || !defs.flatten || !defs.shorthands) process.exit(3)
  if (!Array.isArray(input.argv) || !input.argv.every((a) => typeof a === 'string')) process.exit(3)
  ;(async () => {
    const cfg = new Config({
      npmPath: npmDir,
      definitions: defs.definitions,
      flatten: defs.flatten,
      shorthands: defs.shorthands,
      argv: ['node', 'npm', ...input.argv],
      cwd: process.cwd(),
      env: process.env,
    })
    await cfg.load()
    if (!cfg.flat || typeof cfg.flat !== 'object') process.exit(3)
    out(registryConfig(cfg.flat))
  })().catch(() => process.exit(3))
} else {
  process.exit(2)
}
JS
}

# Maps workspace members on the verified snapshot using npm's own @npmcli/map-workspaces.
# $1 snapshot directory, $2 output file.
# Returns 0 when the probe answered with a validated {members: [{name, path}, ...]} document;
# returns 4 when @npmcli/map-workspaces rejected the project itself with a structured {error_code};
# returns 1 when the probe failed (load error, runtime failure, or unexpected shape).
safe_gate_lane_map_workspaces() {
  local snap_dir="$1" out="$2" in="${SAFE_GATE_LANE_SCRATCH}/workspaces-map.in" prc=0
  jq -cn --arg cwd "${snap_dir}" --slurpfile pkg "${snap_dir}/package.json" '{cwd: $cwd, pkg: $pkg[0]}' > "${in}" 2>/dev/null || return 1
  safe_gate_lane_probe_node workspaces "${in}" "${out}" || prc=$?
  if (( prc == 4 )); then
    jq -e -s 'length == 1 and (.[0] | type == "object" and (.error_code | type == "string" and length > 0))' "${out}" >/dev/null 2>&1 || return 1
    return 4
  fi
  (( prc == 0 )) || return 1
  jq -e -s 'length == 1 and (.[0] | type == "object" and (.members | type == "array")
    and ([.members[] | type == "object"
      and (.name | type == "string" and length > 0)
      and (.path | type == "string" and length > 0 and (contains("\u0000") | not) and (startswith("/") | not) and (startswith("../") | not))] | all))' "${out}" >/dev/null 2>&1 || return 1
  return 0
}

# Runs one mode of the probe script. $1 mode, $2 input document file, $3 output file.
safe_gate_lane_probe_node() {
  local mode="$1" input="$2" output="$3" script="${SAFE_GATE_LANE_SCRATCH}/lane-probe.cjs"
  [[ -f "${script}" ]] || safe_gate_lane_write_probe_script "${script}" || return 1
  safe_gate_lane_node_in "${SAFE_GATE_LANE_SCRATCH}/neutral" "${script}" "${SAFE_GATE_LANE_NPM_DIR}" "${mode}" < "${input}" > "${output}" 2>/dev/null
}

# Runs one mode of the probe script in a given working directory (snap, proj, frozen).
safe_gate_lane_probe_node_in() {
  local cwd="$1" mode="$2" input="$3" output="$4" script="${SAFE_GATE_LANE_SCRATCH}/lane-probe.cjs"
  [[ -f "${script}" ]] || safe_gate_lane_write_probe_script "${script}" || return 1
  safe_gate_lane_node_in "${cwd}" "${script}" "${SAFE_GATE_LANE_NPM_DIR}" "${mode}" < "${input}" > "${output}" 2>/dev/null
}

# Single source of wording for a config-discover / config-audit cause (ticket 2831).
# Args: $1 cause, $2 key, $3 layer, $4 variable
# Sets SAFE_GATE_LANE_CONFIG_DETAIL, SAFE_GATE_LANE_CONFIG_CONFIRMABLE (0|1),
# SAFE_GATE_LANE_CONFIG_STARTUP (0|1).
# Returns:
#   0 = standard cause with detail text
#   2 = workspaces invariant refusal (lane prints its dedicated message)
#   1 = unknown cause
safe_gate_lane_config_cause_detail() {
  local cause="$1" key="$2" layer="$3" variable="$4"
  SAFE_GATE_LANE_CONFIG_DETAIL=""
  SAFE_GATE_LANE_CONFIG_CONFIRMABLE=0
  SAFE_GATE_LANE_CONFIG_STARTUP=0
  case "${cause}" in
    startup)
      SAFE_GATE_LANE_CONFIG_STARTUP=1
      SAFE_GATE_LANE_CONFIG_DETAIL="the npm start-up setting ${key} in the ${layer} configuration"
      ;;
    control_variable)
      SAFE_GATE_LANE_CONFIG_DETAIL="npm setting ${key} in the ${layer} configuration expands \${${variable}}, which the lane cannot carry (use another variable name)"
      ;;
    alternate_config|untrusted_expansion)
      SAFE_GATE_LANE_CONFIG_DETAIL="npm setting ${key} in the ${layer} configuration expands \${${variable}}, which the lane cannot carry"
      ;;
    setting_expansion)
      SAFE_GATE_LANE_CONFIG_CONFIRMABLE=1
      SAFE_GATE_LANE_CONFIG_DETAIL="npm setting ${key} expands \${${variable}}, which can only be carried to credential and transport settings"
      ;;
    relative_tls_file)
      SAFE_GATE_LANE_CONFIG_CONFIRMABLE=1
      SAFE_GATE_LANE_CONFIG_DETAIL="npm setting ${key} in the ${layer} configuration uses a relative path"
      ;;
    parity)
      SAFE_GATE_LANE_CONFIG_CONFIRMABLE=1
      SAFE_GATE_LANE_CONFIG_DETAIL="npm configuration depends on PWD (${key})"
      ;;
    projection_parity)
      SAFE_GATE_LANE_CONFIG_CONFIRMABLE=1
      SAFE_GATE_LANE_CONFIG_DETAIL="npm configuration differs between the snapshot and the projection (${key})"
      ;;
    frozen_parity)
      SAFE_GATE_LANE_CONFIG_CONFIRMABLE=1
      SAFE_GATE_LANE_CONFIG_DETAIL="npm configuration the frozen installation reads differently from the projection (${key})"
      ;;
    setting)
      SAFE_GATE_LANE_CONFIG_CONFIRMABLE=1
      case "${key}" in
        global) SAFE_GATE_LANE_CONFIG_DETAIL="global mode set by configuration (use the plain form -g or --global on the command line)" ;;
        workspace|workspaces|include-workspace-root) SAFE_GATE_LANE_CONFIG_DETAIL="a workspace selection set by configuration (${key})" ;;
        before) SAFE_GATE_LANE_CONFIG_DETAIL="a before date set by configuration" ;;
        *) SAFE_GATE_LANE_CONFIG_DETAIL="the npm setting (${key})" ;;
      esac
      ;;
    invariant|changed_config)
      if [[ "${key}" == workspaces ]]; then
        SAFE_GATE_LANE_CONFIG_DETAIL="npm did not honour --no-workspaces in its effective configuration, so the lane cannot guarantee npm will stay inside this project"
        return 2
      fi
      SAFE_GATE_LANE_CONFIG_DETAIL="the npm setting (${key}) cannot be held across the lane's runs"
      ;;
    *)
      SAFE_GATE_LANE_CONFIG_DETAIL="npm's configuration probe returned an unknown result (audit-infrastructure breakage, not a package finding)"
      return 1
      ;;
  esac
  return 0
}

# Decode only the loader's diagnostic metadata. An ordinary setting can route
# to the terminal's one-shot choice. Start-up inputs and unauthorized
# expansions must refuse before any npm command can act on them.
safe_gate_lane_config_issue() {
  local verb="$1" doc="$2" cause key variable layer rc=0
  cause="$(jq -er '.cause | strings' "${doc}" 2>/dev/null)" || cause="unknown"
  key="$(jq -er '.key | strings' "${doc}")" || key="unknown"
  variable="$(jq -r '.variable // ""' "${doc}")"
  layer="$(jq -r '.layer // ""' "${doc}")"
  safe_gate_lane_config_cause_detail "${cause}" "${key}" "${layer}" "${variable}" || rc=$?
  if (( rc == 2 )); then
    safe_gate_project_lane_refuse 100 "${verb}" "${SAFE_GATE_LANE_CONFIG_DETAIL}" "run safe doctor or update npm, then retry"
    return $?
  elif (( rc != 0 )); then
    safe_gate_project_lane_refuse 100 "${verb}" "${SAFE_GATE_LANE_CONFIG_DETAIL}" "rerun install.sh and retry"
    return $?
  fi
  if (( SAFE_GATE_LANE_CONFIG_STARTUP )); then
    SAFE_GATE_LANE_CONFIG_NEVER=1
  fi
  if (( SAFE_GATE_LANE_CONFIG_CONFIRMABLE )); then
    safe_gate_project_lane_unsupported_kind npm_setting "${verb}" "${SAFE_GATE_LANE_CONFIG_DETAIL}"
    return $?
  fi
  safe_gate_project_lane_unsupported "${verb}" "${SAFE_GATE_LANE_CONFIG_DETAIL}"
  return $?
}

# Runs the lane's config-discover probe in $1 (cwd), writing input to $2 and
# answer to $3, for the npm projection argv in $4...
# Returns 0 when clean (sets SAFE_GATE_LANE_CONFIG_NAMES to the JSON array of
# discovered variable names and adds each valid POSIX name to SAFE_GATE_LANE_ENV);
# returns 2 when the probe reported a structured cause in $3;
# returns 1 when the probe failed or returned an unexpected shape.
safe_gate_lane_config_discover() {
  local cwd="$1" config_input="$2" config_answer="$3" name
  shift 3
  SAFE_GATE_LANE_CONFIG_NAMES="[]"
  if ! jq -cn '$ARGS.positional | {argv: .}' --args -- "$@" > "${config_input}" \
    || ! safe_gate_lane_probe_node_in "${cwd}" config-discover "${config_input}" "${config_answer}" \
    || ! jq -es 'length == 1 and (.[0] | type == "object" and (has("cause") or (.names | type == "array")))' "${config_answer}" >/dev/null; then
    return 1
  fi
  if jq -e 'has("cause")' "${config_answer}" >/dev/null; then
    return 2
  fi
  SAFE_GATE_LANE_CONFIG_NAMES="$(jq -c '.names' "${config_answer}")"
  while IFS= read -r name; do
    [[ "${name}" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || continue
    safe_gate_lane_add_env "${name}" || true
  done < <(jq -r '.[]' <<<"${SAFE_GATE_LANE_CONFIG_NAMES}")
  return 0
}

# Runs the lane's config-audit probe with the shared inputs.
# Args: snap proj frozen cache logs names_json cooldown_days cooldown_excludes_json
#       pin_no_workspaces lock_only config_input config_answer proj_count <projection_argv...> <frozen_argv...>
# Returns 0 when clean (answer in config_answer);
# returns 2 when the probe reported a structured cause in config_answer;
# returns 1 when the probe failed or returned an unexpected shape.
safe_gate_lane_config_audit() {
  local snap="$1" proj="$2" frozen="$3" cache="$4" logs="$5" names_json="$6"
  local cooldown_days="$7" cooldown_excludes_json="$8" pin_no_workspaces="$9" lock_only="${10}"
  local config_input="${11}" config_answer="${12}" proj_count="${13}" never_keys
  shift 13
  never_keys="$(safe_gate_project_lane_never_keys | jq -R . | jq -sc .)"
  if ! jq -cn --arg snap "${snap}" --arg proj "${proj}" --arg frozen "${frozen}" \
      --arg git "${SAFE_GATE_LANE_GIT}" --arg audit "${config_answer}" \
      --arg cache "${cache}" --arg logs "${logs}" --argjson count "${proj_count}" --argjson names "${names_json}" \
      --argjson never "${never_keys}" --argjson cooldownDays "${cooldown_days}" --argjson cooldownExcludes "${cooldown_excludes_json}" \
      --argjson pinNoWorkspaces "${pin_no_workspaces}" --argjson lockOnly "${lock_only}" \
      '$ARGS.positional as $argv | {$snap,$proj,$frozen,$git,$audit,$cache,$logs,$names,$never,$cooldownDays,$cooldownExcludes,$pinNoWorkspaces,$lockOnly,
         projectionArgv: $argv[:$count], frozenArgv: $argv[$count:]}' \
      --args -- "$@" > "${config_input}" \
    || ! safe_gate_lane_probe_node config-audit "${config_input}" "${config_answer}" \
    || ! jq -es 'length == 1 and (.[0] | type == "object" and (has("cause") or
       ((.registries | .schema_version == 1 and (.registry | type == "string") and
        (.scope | type == "string") and (.scoped | type == "object")) and (.platform | type == "object"))))' "${config_answer}" >/dev/null; then
    return 1
  fi
  if jq -e 'has("cause")' "${config_answer}" >/dev/null; then
    return 2
  fi
  return 0
}

# Builds one readiness cause JSON object (key/layer/variable names only, never a value).
safe_gate_lane_readiness_cause_json() {
  local code="$1" key="$2" layer="$3" variable="$4" detail="$5" remedy="$6"
  jq -cn --arg code "${code}" --arg key "${key}" --arg layer "${layer}" \
    --arg variable "${variable}" --arg detail "${detail}" --arg remedy "${remedy}" \
    '{code: $code, key: $key, layer: (if $layer == "" then null else $layer end),
      variable: (if $variable == "" then null else $variable end),
      detail: $detail, remedy: $remedy}'
}

# Decodes a config-discover / config-audit issue document into a structured
# readiness cause object. Takes the cause wording solely from
# safe_gate_lane_config_cause_detail (the same function safe_gate_lane_config_issue
# uses, held by tests/contract/drift.sh and tests/contract/lane_lint.py R16) and
# adds only the readiness code, metadata names, and specific remedy.
safe_gate_lane_readiness_config_cause() {
  local doc="$1" cause key variable layer detail remedy rc=0
  cause="$(jq -er '.cause | strings' "${doc}" 2>/dev/null)" || cause="unknown"
  key="$(jq -er '.key | strings' "${doc}" 2>/dev/null)" || key="unknown"
  variable="$(jq -r '.variable // ""' "${doc}" 2>/dev/null)" || variable=""
  layer="$(jq -r '.layer // ""' "${doc}" 2>/dev/null)" || layer=""
  safe_gate_lane_config_cause_detail "${cause}" "${key}" "${layer}" "${variable}" || rc=$?
  detail="${SAFE_GATE_LANE_CONFIG_DETAIL}"
  case "${cause}" in
    startup)
      remedy="remove ${key} from the ${layer:-npm} configuration"
      ;;
    control_variable)
      remedy="rename \${${variable}} in ${key} to a variable name that is not a control variable"
      ;;
    alternate_config)
      remedy="move ${key} to the default user or global npm configuration, or unset the alternate configuration selector"
      ;;
    untrusted_expansion)
      remedy="move the \${${variable}} reference in ${key} to the default user or global npm configuration"
      ;;
    setting_expansion)
      remedy="remove the \${${variable}} reference from ${key} (only credential and transport settings can expand environment variables)"
      ;;
    relative_tls_file)
      remedy="set ${key} in the ${layer:-npm} configuration to an absolute path"
      ;;
    parity)
      remedy="remove the PWD-dependent setting ${key} from npm configuration"
      ;;
    projection_parity)
      remedy="remove the location-dependent setting ${key} from npm configuration"
      ;;
    frozen_parity)
      remedy="remove the conflicting setting ${key} from npm configuration"
      ;;
    setting)
      case "${key}" in
        global)
          remedy="remove global or location from npm configuration and pass -g or --global on the command line"
          ;;
        workspace|workspaces|include-workspace-root)
          remedy="remove ${key} from npm configuration and pass -w or --workspaces on the command line"
          ;;
        before)
          remedy="remove before from npm configuration"
          ;;
        *)
          remedy="remove ${key} from npm configuration"
          ;;
      esac
      ;;
    invariant|changed_config)
      if (( rc == 2 )); then
        remedy="update npm and retry"
      else
        remedy="fix or remove ${key} in npm configuration, or rerun install.sh"
      fi
      ;;
    *)
      cause="config_probe_unknown"
      remedy="rerun install.sh and retry"
      ;;
  esac
  safe_gate_lane_readiness_cause_json "${cause}" "${key}" "${layer}" "${variable}" "${detail}" "${remedy}"
}

# Removes the readiness reading's temporary scratch directory (ticket 2831, F4).
safe_gate_lane_readiness_cleanup() {
  if [[ -n "${SAFE_GATE_LANE_SCRATCH:-}" ]]; then
    rm -rf -- "${SAFE_GATE_LANE_SCRATCH}" 2>/dev/null || true
    SAFE_GATE_LANE_SCRATCH=""
  fi
}

# Read-only, offline readiness reading for the npm project lane (ticket 2831).
# Runs the lane's own early checks against this machine and this session; the
# directory safe doctor is run in ($1) only tells the version manager which npm
# to name, and is never judged as a project: launcher resolution, capability floor,
# session environment selectors/destinations/NODE_OPTIONS, private storage,
# required binaries, cooldown policy, private-registry stores, and the
# user/global npm configuration discovery, audit, and platform selection.
# Writes temporary probe files only in the scratch directory its caller made
# under TMPDIR (safe's cache tmp) and passes as $2; removes it on normal exit
# and on HUP/INT/TERM, and the caller removes it again whatever ended the reading.
# Prints one JSON object: {state, ready, npm_version, causes}.
safe_gate_lane_readiness() {
  local check_dir="${1:-.}" given_scratch="${2:-}" entry=""
  local -a causes=()
  local npm_version="" scratch="" rc=0 value="" t=""
  local has_ws_env=0 has_bad_cfg_dest=0 runtime_ok=0 cap_ok=0

  safe_gate_lane_discard_inherited
  SAFE_GATE_LANE_SCRATCH=""

  for t in mktemp realpath rm grep sed head tr dirname basename stat id; do
    if ! command -v "${t}" >/dev/null 2>&1; then
      causes+=("$(safe_gate_lane_readiness_cause_json "missing_tool" "${t}" "runtime" "" \
        "required plain tool ${t} is missing from safe's system PATH" \
        "install ${t} and retry")")
    fi
  done
  if (( ${#causes[@]} )); then
    jq -cn --argjson causes "$(printf '%s\n' "${causes[@]}" | jq -sc '.')" \
      '{state: "not_ready", ready: false, npm_version: null, causes: $causes}'
    return 0
  fi

  if ! command -v flock >/dev/null 2>&1; then
    causes+=("$(safe_gate_lane_readiness_cause_json "missing_tool" "flock" "runtime" "" \
      "flock is unavailable, so the lane cannot lock projects" \
      "install util-linux and retry")")
  fi

  local project_dir=""
  if ! project_dir="$(cd -- "${check_dir}" 2>/dev/null && pwd -P && printf x)"; then
    causes+=("$(safe_gate_lane_readiness_cause_json "cwd_unreadable" "cwd" "runtime" "" \
      "the working directory cannot be read" \
      "run safe doctor from a readable directory")")
    jq -cn --argjson causes "$(printf '%s\n' "${causes[@]}" | jq -sc '.')" \
      '{state: "not_ready", ready: false, npm_version: null, causes: $causes}'
    return 0
  fi
  project_dir="${project_dir%x}"
  project_dir="${project_dir%$'\n'}"

  # The reading judges the machine and the session, never a project: the directory it is run in
  # only tells the version manager which npm to name. What the lane refuses about WHERE a project
  # is (inside safe's own roots, holding a destination named by the environment, a path with a
  # newline) is not read here: `safe doctor` run from a home directory, which holds safe's roots,
  # would otherwise say "not ready" on a machine the lane serves.
  # The lane's private storage (the same function the lane calls, in its read-only form: nothing
  # is created or changed under the data root; a data root that is not absolute fails it too).
  if ! safe_gate_lane_storage_check readonly; then
    causes+=("$(safe_gate_lane_readiness_cause_json "lane_storage_unavailable" "data_root" "runtime" "" \
      "safe's lane storage cannot be established as private" \
      "ensure safe's data directory and project-lane subdirectories are writable, user-owned directories (not symlinks)")")
  fi

  # Session environment checks (the same functions the lane calls).
  while IFS= read -r value; do
    [[ -n "${value}" ]] || continue
    causes+=("$(safe_gate_lane_readiness_cause_json "env_selector" "${value}" "env" "" \
      "the environment variable ${value} selects where npm reads its configuration from and would be dropped from the lane's environment" \
      "unset ${value}")")
  done < <(safe_gate_lane_env_selectors --all || true)

  while IFS= read -r value; do
    [[ -n "${value}" ]] || continue
    has_ws_env=1
    causes+=("$(safe_gate_lane_readiness_cause_json "env_workspace_selector" "${value}" "env" "" \
      "a workspace selection is set by environment variable ${value}" \
      "unset ${value} and pass -w or --workspaces on the command line")")
  done < <(safe_gate_lane_env_workspace_selector --all || true)

  while IFS= read -r value; do
    [[ -n "${value}" ]] || continue
    local lkey="${value,,}"
    lkey="${lkey//-/_}"
    if [[ "${lkey}" == "npm_config_userconfig" || "${lkey}" == "npm_config_globalconfig" ]]; then
      has_bad_cfg_dest=1
    fi
    causes+=("$(safe_gate_lane_readiness_cause_json "env_destination" "${value}" "env" "" \
      "the environment setting ${value} is not a plain absolute path" \
      "unset ${value} or set it to a plain absolute path, outside the projects npm is run in")")
  done < <(safe_gate_lane_env_destinations "" --all || true)

  # Launcher resolution (the same function the lane calls).
  rc=0
  safe_gate_lane_resolve_runtime "${project_dir}" || rc=$?
  if (( rc == 0 )); then
    runtime_ok=1
  elif (( rc == 1 )); then
    causes+=("$(safe_gate_lane_readiness_cause_json "npm_not_found" "npm" "runtime" "" \
      "no non-wrapper npm on PATH, or none that answers in this directory" \
      "install npm 11.17.0 or later on PATH (or check your version manager)")")
  else
    causes+=("$(safe_gate_lane_readiness_cause_json "unsupported_launcher" "npm" "runtime" "" \
      "${SAFE_GATE_LANE_REASON:-an npm launcher the lane cannot follow}" \
      "use npm's own CLI file with Node beside it or a supported version-manager launcher")")
  fi

  # Allow-listed environment and NODE_OPTIONS (the same function the lane calls).
  if (( runtime_ok )); then
    if ! safe_gate_lane_build_env; then
      causes+=("$(safe_gate_lane_readiness_cause_json "env_node_options" "NODE_OPTIONS" "env" "" \
        "${SAFE_GATE_LANE_REASON:-NODE_OPTIONS has an option that cannot be carried to the npm runs of the lane}" \
        "unset NODE_OPTIONS or keep only --max-old-space-size, --max-http-header-size, --stack-trace-limit and --no-warnings")")
    fi
  else
    if ! safe_gate_lane_check_node_options; then
      causes+=("$(safe_gate_lane_readiness_cause_json "env_node_options" "NODE_OPTIONS" "env" "" \
        "${SAFE_GATE_LANE_REASON:-NODE_OPTIONS has an option that cannot be carried to the npm runs of the lane}" \
        "unset NODE_OPTIONS or keep only --max-old-space-size, --max-http-header-size, --stack-trace-limit and --no-warnings")")
    fi
  fi

  local safe_core="${SAFE_DIR:-}/safe-core" safe_core_ver="" core_ok=0
  if [[ -z "${SAFE_DIR:-}" || ! -x "${safe_core}" ]]; then
    causes+=("$(safe_gate_lane_readiness_cause_json "safe_core_unavailable" "safe-core" "runtime" "" \
      "safe-core is missing beside safe" \
      "rerun install.sh")")
  elif ! safe_core_ver="$("${safe_core}" --version 2>/dev/null)" || [[ -z "${SAFE_VERSION:-}" || "${safe_core_ver}" != "${SAFE_VERSION}" ]]; then
    causes+=("$(safe_gate_lane_readiness_cause_json "safe_core_unavailable" "safe-core" "runtime" "" \
      "safe-core ${safe_core_ver:-unreadable} does not match safe ${SAFE_VERSION:-unknown}" \
      "rerun install.sh")")
  else
    SAFE_GATE_LANE_CORE="${safe_core}"
    core_ok=1
  fi

  if [[ -z "${SAFE_DIR:-}" || ! -x "${SAFE_DIR}/safe-audit" ]]; then
    causes+=("$(safe_gate_lane_readiness_cause_json "safe_audit_unavailable" "safe-audit" "runtime" "" \
      "the advisory reader (safe-audit) is missing beside safe" \
      "rerun install.sh")")
  fi

  if (( core_ok )); then
    rc=0
    "${safe_core}" project-admit --private-origins >/dev/null 2>&1 || rc=$?
    if (( rc == 100 )); then
      causes+=("$(safe_gate_lane_readiness_cause_json "private_store_unreadable" "private-registries" "config" "" \
        "the private-registry stores cannot be read (private-registries.json, private-follow-state.json, or follow.signers)" \
        "repair the store files or set follow.signers to a list of fingerprints at an operator terminal")")
    fi
  fi

  local cooldown_days=3 cooldown_fix=exempt policy_out="" policy_rc=0
  policy_out="$(safe_gate_project_lane_cooldown_policy)" || policy_rc=$?
  if (( policy_rc != 0 )); then
    causes+=("$(safe_gate_lane_readiness_cause_json "cooldown_policy" "install.cooldown_days" "config" "" \
      "the configuration key install.cooldown_days is out of range (must be 0..36500)" \
      "set install.cooldown_days in the operator's run configuration to a whole number of days from 0 to 36500 (0 disables)")")
  else
    read -r cooldown_days cooldown_fix <<<"${policy_out}"
  fi

  if (( runtime_ok && core_ok )); then
    local tmp_root=""
    tmp_root="$(realpath -m -- "${TMPDIR:-/tmp}" 2>/dev/null)" || tmp_root=""
    if [[ "${tmp_root}" != /* ]]; then
      causes+=("$(safe_gate_lane_readiness_cause_json "scratch_unavailable" "TMPDIR" "runtime" "" \
        "temporary directory cannot be resolved to an absolute path" \
        "give TMPDIR an absolute path and retry")")
    else
      # The scratch directory is the caller's ($2; bin/safe makes it and removes it whatever ends this reading,
      # the deadline's KILL included, which no trap here survives). It is taken only as that caller makes it: a
      # real directory of the user's, empty, directly under safe's temporary directory, with the lane's own name.
      # This function never makes one: with none given, the reading says it has no scratch.
      scratch=""
      if [[ -n "${given_scratch}" && -d "${given_scratch}" && ! -L "${given_scratch}" && -O "${given_scratch}" ]]; then
        scratch="$(realpath -- "${given_scratch}" 2>/dev/null)" || scratch=""
        if [[ "${scratch}" != "${tmp_root}/safe-gate-project-lane."* || "${scratch#"${tmp_root}/"}" == */* ]]; then
          scratch=""
        else
          for entry in "${scratch}"/* "${scratch}"/.[!.]* "${scratch}"/..?*; do
            if [[ -e "${entry}" || -L "${entry}" ]]; then scratch=""; break; fi
          done
        fi
      fi
      if [[ -z "${scratch}" || ! -d "${scratch}" ]]; then
        causes+=("$(safe_gate_lane_readiness_cause_json "scratch_unavailable" "TMPDIR" "runtime" "" \
          "cannot allocate temporary probe directory" \
          "fix temporary storage and retry")")
      else
        SAFE_GATE_LANE_SCRATCH="${scratch}"
        trap 'safe_gate_lane_readiness_cleanup' EXIT
        trap 'safe_gate_lane_readiness_cleanup; exit 129' HUP
        trap 'safe_gate_lane_readiness_cleanup; exit 130' INT
        trap 'safe_gate_lane_readiness_cleanup; exit 143' TERM
        local snap="${scratch}/snapshot" proj="${scratch}/projection" frozen="${scratch}/frozen"
        mkdir -p -- "${scratch}/neutral" "${snap}" "${proj}" "${frozen}" 2>/dev/null || true

        # Capability floor (the same function the lane calls).
        rc=0
        safe_gate_lane_capability || rc=$?
        npm_version="${SAFE_GATE_LANE_CAP_VERSION:-}"
        if (( rc == 0 )); then
          cap_ok=1
        elif (( rc == 2 )); then
          causes+=("$(safe_gate_lane_readiness_cause_json "npm_capability" "npm" "capability" "" \
            "${SAFE_GATE_LANE_REASON:-selected npm lacks required options}" \
            "use npm 11.17.0 or later")")
        else
          causes+=("$(safe_gate_lane_readiness_cause_json "capability_probe_failed" "npm" "capability" "" \
            "the selected npm's definitions cannot be read" \
            "repair the Node/npm installation or rerun install.sh")")
        fi

        # Operator npm configuration discovery and audit (the same functions the lane calls).
        if (( cap_ok && ! has_bad_cfg_dest )); then
          local d=""
          for d in "${snap}" "${proj}" "${frozen}"; do
            printf '{"name":"safe-doctor-probe","version":"0.0.0"}\n' > "${d}/package.json"
          done
          local cache_dir="${scratch}/npm-cache" logs_dir="${scratch}/npm-logs"
          local -a dest=("--cache=${cache_dir}" "--logs-dir=${logs_dir}" "--logs-max=0" "--replace-registry-host=never" "--update-notifier=false" "--min-release-age=${cooldown_days}" "--min-release-age-exclude=")
          local -a capture_flags=(--heading=npm --no-color --loglevel=error)
          local -a runtime_flags=(--no-audit --no-fund "--git=${SAFE_GATE_LANE_GIT}" --allow-git=none "${dest[@]}")
          local -a remote_args=() projection_argv=() probe_frozen_argv=()
          mapfile -t remote_args < <(safe_gate_lane_remote_args projection "${SAFE_GATE_LANE_HAS_ALLOW_REMOTE:-0}")
          projection_argv=(--package-lock-only --ignore-scripts "${runtime_flags[@]}" "${capture_flags[@]}" install ${remote_args[@]+"${remote_args[@]}"})
          probe_frozen_argv=(ci --ignore-scripts "${runtime_flags[@]}")

          local config_input="${scratch}/config.in" config_answer="${scratch}/config.out"
          rc=0
          safe_gate_lane_config_discover "${snap}" "${config_input}" "${config_answer}" "${projection_argv[@]}" || rc=$?
          if (( rc == 2 )); then
            causes+=("$(safe_gate_lane_readiness_config_cause "${config_answer}")")
          elif (( rc != 0 )); then
            causes+=("$(safe_gate_lane_readiness_cause_json "config_discover_failed" "npmrc" "config" "" \
              "npm's configuration references cannot be read" \
              "fix npm configuration or rerun install.sh")")
          else
            rc=0
            safe_gate_lane_config_audit "${snap}" "${proj}" "${frozen}" "${cache_dir}" "${logs_dir}" \
              "${SAFE_GATE_LANE_CONFIG_NAMES}" "${cooldown_days}" '[]' 0 0 \
              "${config_input}" "${config_answer}" "${#projection_argv[@]}" "${projection_argv[@]}" "${probe_frozen_argv[@]}" || rc=$?
            if (( rc == 2 )); then
              local c_cause="" c_key="" c_layer=""
              c_cause="$(jq -r '.cause // ""' "${config_answer}" 2>/dev/null)" || c_cause=""
              c_key="$(jq -r '.key // ""' "${config_answer}" 2>/dev/null)" || c_key=""
              c_layer="$(jq -r '.layer // ""' "${config_answer}" 2>/dev/null)" || c_layer=""
              if ! (( has_ws_env )) || [[ "${c_cause}" != "setting" || "${c_layer}" != "env" ]] \
                  || [[ "${c_key}" != "workspace" && "${c_key}" != "workspaces" && "${c_key}" != "include-workspace-root" ]]; then
                causes+=("$(safe_gate_lane_readiness_config_cause "${config_answer}")")
              fi
            elif (( rc != 0 )); then
              causes+=("$(safe_gate_lane_readiness_cause_json "config_audit_failed" "npmrc" "config" "" \
                "npm's effective configuration cannot be read" \
                "fix npm configuration or rerun install.sh")")
            else
              if ! safe_gate_lane_selection "$(jq -c '.platform' "${config_answer}" 2>/dev/null)"; then
                causes+=("$(safe_gate_lane_readiness_cause_json "platform_selection_unreadable" "npm" "runtime" "" \
                  "an npm whose platform selection cannot be read from its Node runtime" \
                  "repair the Node/npm installation and retry")")
              fi
              local eff_reg=""
              eff_reg="$(jq -r '.registries.registry // ""' "${config_answer}" 2>/dev/null)" || eff_reg=""
              if [[ "${eff_reg}" != "https://registry.npmjs.org/" && "${eff_reg}" != "https://registry.npmjs.org" ]]; then
                causes+=("$(safe_gate_lane_readiness_cause_json "non_canonical_registry" "registry" "config" "" \
                  "the default npm registry is not the canonical public registry (https://registry.npmjs.org/)" \
                  "remove the default registry override from npm configuration (scope private registries with safe run private-registry add)")")
              fi
            fi
          fi
        fi
        safe_gate_lane_readiness_cleanup
      fi
    fi
  fi

  local causes_json="[]" state="ready" ready="true"
  if (( ${#causes[@]} )); then
    causes_json="$(printf '%s\n' "${causes[@]}" | jq -sc '.')"
    state="not_ready"
    ready="false"
  fi
  jq -cn --arg state "${state}" --argjson ready "${ready}" --arg ver "${npm_version}" --argjson causes "${causes_json}" \
    '{state: $state, ready: $ready, npm_version: (if $ver == "" then null else $ver end), causes: $causes}'
  return 0
}

# The command the SELECTED npm itself resolves a token to (its own resolution: exact name, alias,
# unique abbreviation), asked through one Node run with the lane's pair, offline. Prints the command
# ("" when npm resolves the token to none). Returns 1 when npm cannot be asked.
safe_gate_lane_resolve_command() {
  local in="${SAFE_GATE_LANE_SCRATCH}/deref.in" out="${SAFE_GATE_LANE_SCRATCH}/deref.out"
  jq -n --arg t "$1" '{token: $t}' > "${in}" || return 1
  safe_gate_lane_probe_node deref "${in}" "${out}" || return 1
  jq -e -s 'length == 1 and (.[0] | has("command") and (.command == null or (.command | type == "string")))' "${out}" >/dev/null 2>&1 || return 1
  jq -r -s '.[0].command // ""' "${out}"
}

# The remote-source argument each npm call of the lane carries: ONE source, which the gate's calls and the live suites both read
# (ticket 2330). $1 the call (projection, bundle, frozen_check, frozen_install, probe), $2 whether the npm defines `allow-remote` (1/0).
# Prints one argument per line. Only two calls open a registry tarball outside npm's install path: `bundle` (`npm pack`, which
# fetches the tarball of a package by its bare location, ticket 2601) and the projection (`npm install --package-lock-only`):
# for a complete ideal tree arborist cracks open every package that declares bundled dependencies with pacote on the bare
# tarball URL, which npm 12 (allow-remote defaults to `none`) reads as a remote source and refuses (EALLOWREMOTE). The install path
# (reify) exempts a registry-resolved tarball itself, and a frozen check or a frozen installation builds no complete tree, so those
# are given no value (the caller's environment and user or global configuration decide there, where an admitted graph holds no
# remote entry). The lane's value is on the command line, which outranks the environment and every configuration file; the
# caller's own `--allow-remote` is refused as an option the lane cannot carry. An npm without the option has no gate to open
# (none the lane serves today: the working floor, 11.17.0, defines it; the answer is read from the definitions all the same).
safe_gate_lane_remote_args() {
  local call="$1" has="${2:-0}"
  case "${call}" in
    projection|bundle) [[ "${has}" != 1 ]] || printf '%s\n' "--allow-remote=all" ;;
    frozen_check|frozen_install|probe) ;;
    *) return 1 ;;
  esac
  return 0
}

# The npm is new enough and defines every option the lane passes.
safe_gate_lane_capability() {
  local in="${SAFE_GATE_LANE_SCRATCH}/capability.in" out="${SAFE_GATE_LANE_SCRATCH}/capability.out" floor="11.12.1"
  jq -n --arg floor "${floor}" '$ARGS.positional as $o | {floor: $floor, options: $o}' \
    --args allow-git git replace-registry-host cache logs-dir logs-max heading color loglevel min-release-age min-release-age-exclude workspaces \
    | jq -c --argjson opt '["allow-remote"]' '. + {optional: $opt}' > "${in}" || return 1
  safe_gate_lane_probe_node capability "${in}" "${out}" || return 1
  # a positive "this npm lacks them" needs a semantic version and options that were asked about
  jq -e -s 'length == 1 and (.[0] | (.version | type == "string") and (.version | test("^[0-9]+\\.[0-9]+\\.[0-9]+([-+][0-9A-Za-z.+-]*)?$"))
      and (.atFloor | type == "boolean") and (.missing | type == "array")
      and ((.defined // []) | type == "array" and ([.[] | . == "allow-remote"] | all))
      and ([.missing[] | . as $m | ["allow-git","git","replace-registry-host","cache","logs-dir","logs-max","heading","color","loglevel","min-release-age","min-release-age-exclude","workspaces"] | index($m) != null] | all))' "${out}" >/dev/null 2>&1 || return 1
  SAFE_GATE_LANE_CAP_VERSION="$(jq -r -s '.[0].version' "${out}")"
  # whether this npm defines allow-remote (npm 11.17 and later; its default is `all` to 11.x and `none` from 12): read from its own
  # definitions, never from its version
  SAFE_GATE_LANE_HAS_ALLOW_REMOTE=0
  if jq -e -s '.[0] | (.defined // []) | index("allow-remote") != null' "${out}" >/dev/null 2>&1; then SAFE_GATE_LANE_HAS_ALLOW_REMOTE=1; fi
  jq -e -s '.[0] | .atFloor == true and (.missing | length) == 0' "${out}" >/dev/null 2>&1 || {
    SAFE_GATE_LANE_REASON="an npm (${SAFE_GATE_LANE_CAP_VERSION}) that is older than ${floor} or does not define $(jq -r -s '.[0].missing | join(", ")' "${out}") — it cannot be shown to keep git sources out"
    return 2
  }
  return 0
}

# What admission admitted, read again by npm's own parsers.
safe_gate_lane_agreement() {
  local admit_doc="$1" in="${SAFE_GATE_LANE_SCRATCH}/agreement.in" out="${SAFE_GATE_LANE_SCRATCH}/agreement.out"
  jq -c -s '{checked: .[0].checked}' "${admit_doc}" > "${in}" || return 1
  safe_gate_lane_probe_node agreement "${in}" "${out}" || return 1
  jq -e -s 'length == 1 and (.[0].disagreements | type == "array")' "${out}" >/dev/null 2>&1 || return 1
  if jq -e -s '.[0].disagreements | length > 0' "${out}" >/dev/null 2>&1; then
    SAFE_GATE_LANE_REASON="$(jq -r -s '.[0].disagreements[0] | "\(.kind) \(.name) \(.spec)"' "${out}"), which npm's own parser does not read as a registry request"
    return 2
  fi
  return 0
}

# The platform and omissions the frozen install selects, once, as one document
# decoded without loss: SAFE_GATE_LANE_SEL is os, cpu, libc ("" when none) and
# the omissions.
safe_gate_lane_selection() {
  local frozen_json="$1" in="${SAFE_GATE_LANE_SCRATCH}/selection.in" out="${SAFE_GATE_LANE_SCRATCH}/selection.out" fields="${SAFE_GATE_LANE_SCRATCH}/selection.fields"
  jq -c '{config: {os, cpu, libc, omit, include}}' <<<"${frozen_json}" > "${in}" || return 1
  safe_gate_lane_probe_node selection "${in}" "${out}" || return 1
  jq -e -s 'length == 1 and (.[0] | type == "object" and (.os | type == "string" and length > 0) and (.cpu | type == "string" and length > 0)
    and (.libc == null or (.libc | type == "string" and length > 0))
    and (.omit | type == "array") and ([.omit[] | . == "dev" or . == "optional" or . == "peer"] | all))' "${out}" >/dev/null 2>&1 || return 1
  # a NUL in a platform value cannot be framed and is never a platform
  jq -e -s '.[0] | [.os, .cpu, .libc] | map(select(. != null) | contains("\u0000")) | any | not' "${out}" >/dev/null 2>&1 || return 1
  jq -j -s '.[0] | .os, "\u0000", .cpu, "\u0000", (.libc // ""), "\u0000", (.omit[] | ., "\u0000")' "${out}" > "${fields}" || return 1
  SAFE_GATE_LANE_SEL=()
  mapfile -d '' -t SAFE_GATE_LANE_SEL < "${fields}" || return 1
  (( ${#SAFE_GATE_LANE_SEL[@]} >= 3 )) || return 1
  return 0
}


# --- admission ---------------------------------------------------------------

# install.cooldown_days and install.cooldown_security_fix, read ONE way by the auditor and the project lane (ticket 1681): the same text in bin/safe-audit and lib/gate-lib.sh
# (tests/contract/drift.sh holds the copies identical). Argument: the configuration's `install` object as JSON. install.cooldown_days is a whole number of days, 0 disables, and a
# missing value, a negative or genuinely fractional number, a string that is not digits and any other type read as 3; install.cooldown_security_fix is exempt or enforce (exempt
# otherwise). The value is read BY VALUE and checked before any arithmetic: a JSON number is a whole number of days when it equals its integer part (4e3 is 4000, 36500.0 is 36500),
# a digit string is decimal (leading zeros are not part of the value: "08" is 8); a value beyond the longest window the gate honours (36500 days; 4e4, 1e50, 19 digits) is a
# configuration error, never capped or wrapped (shell arithmetic would wrap a value of 19 digits or more, and turn the cooldown off without a word).
# Prints "<days> <mode>" and returns 0, or prints the configured text (40 characters at most) and returns 2 (out of range).
safe_cooldown_policy_read() {
  local install="$1" days=3 fix=exempt digits
  days="$(jq -r '
    (.cooldown_days? // 3) as $v
    | if ($v | type) == "number" then
        (if $v < 0 or $v != ($v | floor) then "3"
         elif $v > 36500 then "large:" + ($v | tojson)
         else ($v | floor | tostring) end)
      elif ($v | type) == "string" then $v
      else "3" end' <<<"${install}" 2>/dev/null)" || days=3
  fix="$(jq -r '(.cooldown_security_fix? // "exempt") | tostring' <<<"${install}" 2>/dev/null)" || fix=exempt
  if [[ "${days}" == large:* ]]; then
    days="${days#large:}"
    printf '%s' "${days:0:40}"
    return 2
  fi
  [[ "${days}" =~ ^[0-9]+$ ]] || days=3
  digits="${days#"${days%%[!0]*}"}"
  [[ -n "${digits}" ]] || digits=0
  if (( ${#digits} > 5 )) || (( 10#${digits} > 36500 )); then
    printf '%s' "${days:0:40}"
    return 2
  fi
  days=$((10#${digits}))
  [[ "${fix}" == exempt || "${fix}" == enforce ]] || fix=exempt
  printf '%s %s' "${days}" "${fix}"
}

# The cooldown's policy, from the operator's canonical configuration (the run configuration's `install` object), read by the one reader the auditor shares
# (safe_cooldown_policy_read). Prints "<days> <mode>" and returns 0, or prints the configured text and returns 2 (out of range).
safe_gate_project_lane_cooldown_policy() {
  local config install='{}'
  config="$(safe_gate_trust_store_file config.json)"
  if [[ -f "${config}" ]]; then
    install="$(jq -c '.install // {}' "${config}" 2>/dev/null)" || install='{}'
  fi
  safe_cooldown_policy_read "${install}"
}


# Refusal when safe-core exits 100 loading the operator's private-registry trust
# inputs (private-registries.json, private-follow-state.json, or follow.signers
# in the run configuration). One unified refusal names all three inputs and the
# repair path without parsing stderr text. $1 verb.
safe_gate_project_lane_refuse_private_store() {
  local verb="$1"
  safe_gate_project_lane_refuse 100 "${verb}" "the private-registry stores cannot be read (private-registries.json, private-follow-state.json, or follow.signers in the run configuration; audit-infrastructure breakage, not a package finding)" "repair the store files or set follow.signers to a list of fingerprints at an operator terminal, then retry"
  return $?
}

# Admission, in Go (internal/projectlane/admit.go): every source the arguments,
# the manifest and its typed overrides, and the lockfile's dependency edges name
# is a registry package as npm classifies it, and the registry rules hold for
# every package name found. $1 verb, rest: project-admit arguments. Prints the
# lane's refusal and returns its status when something is not admitted.
safe_gate_project_lane_admit() {
  local verb="$1" doc="${SAFE_GATE_LANE_SCRATCH}/admit.json" rc=0 text=""
  shift
  "${SAFE_GATE_LANE_CORE}" project-admit --private-origins "$@" >"${doc}" 2>"${SAFE_GATE_LANE_SCRATCH}/admit.err" || rc=$?
  if (( rc == 4 )) && [[ "${SAFE_GATE_LANE_ADMIT_BASELINE:-0}" == "1" ]]; then
    # A committed lockfile the core cannot decode is missing evidence, whichever step meets it.
    safe_gate_project_lane_refuse 102 "${verb}" "the committed lockfile cannot be decoded, so what the command introduces cannot be told (audit-infrastructure breakage, not a package finding)" "repair the lockfile and retry"
    return $?
  fi
  if (( rc == 100 )); then
    safe_gate_project_lane_refuse_private_store "${verb}"
    return $?
  fi
  if (( rc != 0 )); then
    safe_gate_project_lane_refuse 100 "${verb}" "admission cannot read its inputs (exit ${rc}; audit-infrastructure breakage, not a package finding)" "repair the manifest or lockfile and retry"
    return $?
  fi
  if ! jq -e -s --argjson members "${ws_members_json:-[]}" '
      (["package.json", "package-lock.json", ".npmrc"] + ($members | map(. + "/package.json"))) as $allowed_files
      | ($members | map(. + "/package.json")) as $member_files
      | length == 1 and (.[0] | .schema_version == 1 and (.ok | type == "boolean") and (.refusals | type == "array") and (.names | type == "array")
      and ([.names[] | type == "string"] | all) and (.checked | type == "array")
      and ([.checked[] | (.kind | type == "string") and (.name | type == "string") and (.spec | type == "string")] | all)
      and (.ok == ((.refusals | length) == 0))
      and ([.refusals[] |
            type == "object"
            and (.where | type == "string")
            and (.reason | type == "string")
            and ((.route | type == "string") and (.route | IN("refuse", "fix_member", "established")))
            and (.file | type == "string")
            and (.file as $f |
                 if .route == "established" then ($allowed_files | index($f) != null)
                 elif .route == "fix_member" then ($member_files | index($f) != null)
                 else ($f == "" or ($allowed_files | index($f) != null)) end)
            and ((has("exit") | not) or (.exit | IN(100, 102, 104)))
          ] | all))' "${doc}" >/dev/null 2>&1; then
    safe_gate_project_lane_refuse 100 "${verb}" "admission returned no usable document (audit-infrastructure breakage, not a package finding)" "rerun install.sh and retry"
    return $?
  fi
  if jq -e '.ok == false' "${doc}" >/dev/null 2>&1; then
    local clean_ctrl_def='def clean_ctrl: explode | map(if . < 32 or . == 127 then 32 else . end) | implode;'
    local priv_exit="" priv_where="" priv_text=""
    IFS=$'\t' read -r priv_exit priv_where priv_text < <(jq -r "${clean_ctrl_def}"'
      [.refusals[] | select((.exit // 0) > 0)]
      | sort_by(if .exit == 104 then 0 elif .exit == 102 then 1 else 2 end)
      | if length > 0 then .[0] | [(.exit | tostring), (.where | clean_ctrl), ("\(.where): \(.reason)\(if (.text // "") != "" then " (\(.text))" else "" end)" | clean_ctrl)] | @tsv else empty end' "${doc}" 2>/dev/null)
    if [[ "${priv_exit}" == 104 || "${priv_exit}" == 102 || "${priv_exit}" == 100 ]]; then
      priv_text="$(safe_gate_lane_clean "${priv_text}")"
      case "${priv_where}" in
        configuration.private_scope)
          safe_gate_project_lane_refuse 104 "${verb}" "${priv_text}" "map the scope to its registered private origin in ~/.npmrc or project .npmrc (or remove the stale registry via safe run private-registry remove), then retry"
          return $?
          ;;
        configuration.private_name_case)
          safe_gate_project_lane_refuse 100 "${verb}" "${priv_text}" "use the exact lowercase package name matching the registered private namespace, then retry"
          return $?
          ;;
        *)
          safe_gate_project_lane_refuse "${priv_exit}" "${verb}" "${priv_text}" "fix the private-registry configuration and retry"
          return $?
          ;;
      esac
    fi
    text="$(jq -r "${clean_ctrl_def}"' .refusals[0] | ("\(.where): \(.reason)\(if (.text // "") != "" then " (\(.text))" else "" end)" | clean_ctrl)' "${doc}" 2>/dev/null)"
    text="${text:-a source that is not a registry package}"
    # Where the refusal comes from decides the route. Only the snapshot's own files can be an
    # ESTABLISHED shape; an argument, workspaces, or anything the projection found is not.
    if [[ "${SAFE_GATE_LANE_ADMIT_SNAPSHOT:-0}" != 1 ]]; then
      safe_gate_project_lane_unsupported "${verb}" "${text}"
      return $?
    fi
    # Route solely on the structured `route` and `file` fields emitted by project-admit;
    # never pattern-match `where` to choose a route or derive a filename.
    local route_text=""
    if route_text="$(jq -er "${clean_ctrl_def}"' ([.refusals[] | select(.route == "refuse")][0] // empty) | ("\(.where): \(.reason)\(if (.text // "") != "" then " (\(.text))" else "" end)" | clean_ctrl)' "${doc}" 2>/dev/null)"; then
      safe_gate_project_lane_unsupported "${verb}" "${route_text}"
      return $?
    fi
    if route_text="$(jq -er "${clean_ctrl_def}"' ([.refusals[] | select(.route == "fix_member")][0] // empty) | ("\(.where): \(.reason)\(if (.text // "") != "" then " (\(.text))" else "" end)" | clean_ctrl)' "${doc}" 2>/dev/null)"; then
      safe_gate_project_lane_refuse 100 "${verb}" "${route_text}" "correct the workspace member manifest and retry"
      return $?
    fi
    local r_file="" where_text=""
    while IFS= read -r -d '' r_file && IFS= read -r -d '' where_text; do
      safe_gate_project_lane_collect "${where_text}" "${r_file}"
      [[ "${r_file}" != ".npmrc" ]] || npmrc_unadmitted=1
    done < <(jq -j "${clean_ctrl_def}"' .refusals[] | .file, "\u0000", ("\(.where): \(.reason)\(if (.text // "") != "" then " (\(.text))" else "" end)" | clean_ctrl), "\u0000"' "${doc}" 2>/dev/null)
  fi
  return 0
}

# --- Socket evidence of the lane (the reader's evidence-only mode) -------------------------------------------------------
#
# The two evidence calls use safe's own components: the auditor beside the dispatcher, running with the core installed
# beside it (the one the lane verified; the auditor finds it itself, from its own location; the auditor takes its
# Socket tool from the operator's tool configuration, never from PATH), a closed stdin, and a deadline.
#
# One bounded call. $1 audit, $2 core, $3 request file, $4 output file, $5 deadline in seconds, $6 the lane's scratch
# directory (the call gets a private directory of its own below it, which it uses for every temporary file and which is
# removed whatever ends the call), $7 optional file the reader appends each completed root to. Returns the reader's status;
# 124 when the deadline ended it; 126 when no deadline utility exists (the reader is then not started: an unbounded call
# is never made).
safe_gate_project_lane_socket_call() {
  local audit="$1" core="$2" request="$3" out="$4" deadline="$5" parent="$6" progress="${7:-}" rc=0 socket_budget fresh_budget call_dir
  local -a progress_args=()
  command -v timeout >/dev/null 2>&1 || return 126
  call_dir="$(safe_scratch_ensure; mktemp -d "${parent}/evidence-call.XXXXXX" 2>/dev/null)" || return 125
  [[ -z "${progress}" ]] || progress_args=(--evidence-progress "${progress}")
  socket_budget="$(safe_gate_socket_budget)"
  fresh_budget="$(safe_gate_socket_fresh_scan_budget)"
  safe_start timeout --kill-after=2s "${deadline}" "${audit}" --socket-budget "${socket_budget}" --fresh-budget "${fresh_budget}" --scratch "${call_dir}" ${SAFE_GATE_SOCKET_CONSENT_GIVEN:+--socket-consent} package-audit --ecosystem npm --evidence-only "${progress_args[@]}" <"${request}" >"${out}" 2>/dev/null || rc=$?
  rm -rf -- "${call_dir}"
  return "${rc}"
}

# Why a call did not complete, for the report.
safe_gate_project_lane_socket_why() { # <what> <rc>
  case "$2" in
    0) printf '' ;;
    124|137) printf 'the %s ran out of time' "$1" ;;
    126) printf 'no deadline utility (timeout) is available, so the %s was not started' "$1" ;;
    *) printf 'the %s exited %s' "$1" "$2" ;;
  esac
}

# The reader's original bytes are one JSON document with no member repeated at any level. $1 file, $2 core.
safe_gate_project_lane_socket_framed() {
  [[ -s "$1" ]] && "$2" repeated-members <"$1" >/dev/null 2>&1
}

# The deadline of the cache-only call (local files only: the gate's fixed overhead) and of the roots call (the gate's own
# leash for one audit, plus the Socket part of one more audit per extra root). SAFE_INSTALL_TIMEOUT_SECONDS, the
# gate's override of its leash, applies to both.
safe_gate_project_lane_socket_deadline() { # <cache|roots> [roots count]
  local socket_budget fresh_budget leash
  socket_budget="$(safe_gate_socket_budget)"; fresh_budget="$(safe_gate_socket_fresh_scan_budget)"
  if [[ "$1" == cache ]]; then
    safe_gate_leash_override "${SAFE_GATE_AUDIT_OVERHEAD_SECONDS}"
    return 0
  fi
  leash="$(safe_gate_audit_leash_seconds "${socket_budget}" "${fresh_budget}")"
  safe_gate_leash_override "$(( leash + ($2 > 1 ? $2 - 1 : 0) * (socket_budget * SAFE_GATE_SOCKET_ATTEMPTS + fresh_budget * SAFE_GATE_SOCKET_ATTEMPTS) ))"
}

# The cache document from the cache reader's own answer. The ORIGINAL bytes are checked first (one document, no repeated
# member, the complete envelope); a bad answer is a gap and nothing else. Inside a sound answer each block row stands on its
# own: the whole ones for an identity asked are kept, a malformed one or one for an identity not asked is a gap beside them.
# $1 request, $2 raw answer, $3 output, $4 why the call failed ("" otherwise), $5 core.
safe_gate_project_lane_socket_cache_doc() {
  local request="$1" raw="$2" out="$3" why="$4" core="$5" src="${2}"
  if [[ -z "${why}" ]] && ! safe_gate_project_lane_socket_framed "${raw}" "${core}"; then
    why="the Socket cache reader's answer is not one well-formed document"
  fi
  if [[ -n "${why}" ]]; then
    src="${out}.null"; printf 'null\n' >"${src}"
  fi
  jq -c --slurpfile q "${request}" --arg why "${why}" '
    ($q[0].cached) as $asked
    | (type == "object" and .schema_version == 1 and (.roots | type == "array") and (.cached_blocks | type == "array")
       and (.cache_gap | type == "string")) as $whole
    | (if $whole then [.cached_blocks[]
         | select(type == "object" and (.name | type == "string") and (.version | type == "string") and (.line | type == "string")
                  and (.line | length > 0) and (.line | test("[\n\r]") | not))
         | . as $b | select(any($asked[]; .name == $b.name and .version == $b.version))
         | {name, version, line}] | unique else [] end) as $kept
    | {schema_version: 1, roots: [], untied: [],
       cached_blocks: $kept,
       cache_gap: (if $whole then
                     (if .cache_gap != "" then .cache_gap
                      elif ($kept | length) != (.cached_blocks | length) then "the Socket cache reader returned a block row that is not whole or not asked for"
                      else "" end)
                   elif $why != "" then $why else "the Socket cache reader did not answer" end)}' "${src}" >"${out}" 2>/dev/null
}

# The Socket requests of the lane, each built here and nowhere else (the contract suite calls these very functions, so what it
# sends the reader is what the lane sends it).
#
# The cache request: every public identity of the target graph, bundled members included, no root. $1 target graph, $2 out.
safe_gate_project_lane_socket_cache_request() {
  jq -ec --slurpfile g "$1" '{roots: [], cached: ([$g[0].graph.occurrences[] | select(.public_evidence == true) | {name, version}] | unique)}' <<<"{}" >"$2" 2>/dev/null
}

# The ties of the named operands to the projected graph. $1 target graph, $2 roots JSON (the operands as {name, version}),
# $3 out: {roots, cached: [], untied}, $4 optional target roots JSON ("" for root, member rel for -w/--ws; default []).
# When target roots are given, each target resolves <member>/node_modules/<name> first, else hoisted node_modules/<name>;
# a same-named entry under another unselected member never satisfies the tie. `untied` is the gate's own statement and is never sent.
safe_gate_project_lane_socket_ties() {
  local targets_json="${4:-[]}"
  jq -ec --slurpfile g "$1" --argjson roots "$2" --argjson targets "${targets_json}" '
        def direct_for($occs; $t; $n):
          if $t == "" then [$occs[] | select(.path == ("node_modules/" + $n) and .name == $n)]
          else
            ([$occs[] | select(.path == ($t + "/node_modules/" + $n) and .name == $n)]) as $loc
            | if ($loc | length) > 0 then $loc
              else [$occs[] | select(.path == ("node_modules/" + $n) and .name == $n)] end
          end;
        ([$roots[] | {name, version}] | unique) as $named
        | (if ($targets | length) > 0 then $targets else [""] end) as $ts
        | ($named | map(. as $r
            | ([$ts[] | direct_for($g[0].graph.occurrences; .; $r.name)[]] | unique_by([.path, .name, .version])) as $direct
            | if ($direct | length) == 0 then {tie: "untied", root: $r}
              elif ($direct | all(.public_evidence != true)) then {tie: "private", root: $r}
              else ([$direct[] | select(.public_evidence == true and .kind == "registry"
                       and (.version == $r.version or .version == ($r.version | sub("[+].*$"; "")))) | {name, version}] | unique) as $hit
                   | if ($hit | length) == 1 then {tie: "tied", identity: $hit[0]} else {tie: "untied", root: $r} end end)) as $ties
        | {roots: ([$ties[] | select(.tie == "tied") | .identity] | unique), cached: [], untied: [$ties[] | select(.tie == "untied") | .root]}' <<<"{}" >"$3" 2>/dev/null
}

# What the reader is asked on the named roots: the ties without `untied`. $1 ties, $2 out.
safe_gate_project_lane_socket_roots_request() {
  jq -ec '{roots, cached}' "$1" >"$2" 2>/dev/null
}

# What a call with nothing to ask answers (no root, or no public artifact to look up): no call is made and the answer is the empty one, the
# same document the reader writes for an empty request. $1 out.
safe_gate_project_lane_socket_empty_answer() {
  printf '{"schema_version":1,"roots":[],"cached_blocks":[],"cache_gap":""}\n' >"$1"
}

# What the reader is asked to re-read for one consent: one root, no cache. $1 name, $2 version, $3 out.
safe_gate_project_lane_socket_reread_request() {
  jq -cn --arg n "$1" --arg v "$2" '{roots: [{name: $n, version: $v}], cached: []}' >"$3" 2>/dev/null
}

# The reading of the named roots, whole: the ties, the request, the one bounded call (none when nothing is asked), the document. The lane and
# the contract suite call this function, so a request the suite drives is the one the lane sends. $1 audit, $2 core, $3 scratch (holds
# target-graph.json), $4 roots JSON ([{name, version}], what the command names), $5 the Socket document so far (the cache's), $6 the Socket document
# the decision reads (written). Returns 0, 1 when the request cannot be formed, 2 when the operands that could not be tied cannot be recorded,
# 3 when the evidence cannot be assembled.
safe_gate_project_lane_socket_roots_read() {
  local audit="$1" core="$2" scratch="$3" roots_json="$4" base="$5" out="$6" targets_json="${7:-[]}" rc=0 why=""
  safe_gate_project_lane_socket_ties "${scratch}/target-graph.json" "${roots_json}" "${scratch}/socket-ties.json" "${targets_json}" \
    && safe_gate_project_lane_socket_roots_request "${scratch}/socket-ties.json" "${scratch}/socket-roots-request.json" || return 1
  # the gate's own statement of the operands it could not tie (a file of its own, never sent)
  jq -ec '.untied | select(type == "array")' "${scratch}/socket-ties.json" >"${scratch}/socket-untied.json" 2>/dev/null || return 2
  [[ -s "${scratch}/socket-untied.json" ]] || return 2
  : >"${scratch}/socket-roots.progress" || return 3
  cp -- "${base}" "${out}" || return 3
  if jq -e '.roots | length > 0' "${scratch}/socket-roots-request.json" >/dev/null 2>&1; then
    safe_gate_project_lane_socket_call "${audit}" "${core}" "${scratch}/socket-roots-request.json" "${scratch}/socket-roots.raw" \
      "$(safe_gate_project_lane_socket_deadline roots "$(jq -r '.roots | length' "${scratch}/socket-roots-request.json")")" "${scratch}" "${scratch}/socket-roots.progress" || rc=$?
    why="$(safe_gate_project_lane_socket_why 'Socket evidence reader' "${rc}")"
  else
    safe_gate_project_lane_socket_empty_answer "${scratch}/socket-roots.raw" || return 3
  fi
  if jq -e '(.roots | length > 0) or (.untied | length > 0)' "${scratch}/socket-ties.json" >/dev/null 2>&1; then
    safe_gate_project_lane_socket_roots_doc "${scratch}/socket-roots-request.json" "${scratch}/socket-roots.raw" "${scratch}/socket-roots.json" "${why}" \
        "${scratch}/socket-roots.progress" "${scratch}/socket-untied.json" "${core}" \
      && jq -ec --slurpfile r "${scratch}/socket-roots.json" '.roots = $r[0].roots | .untied = $r[0].untied' "${base}" >"${out}" 2>/dev/null || return 3
  fi
  return 0
}

# The reading of the cache alone, whole: the request (every public identity of the target graph), the one bounded call (none when there is
# nothing public to look up), the document. $1 audit, $2 core, $3 scratch (holds target-graph.json), $4 the cache's document (written). Returns 0,
# 1 when the request cannot be formed, 2 when the document cannot be assembled.
safe_gate_project_lane_socket_cache_read() {
  local audit="$1" core="$2" scratch="$3" out="$4" rc=0 why=""
  safe_gate_project_lane_socket_cache_request "${scratch}/target-graph.json" "${scratch}/socket-cache-request.json" || return 1
  if jq -e '.cached | length > 0' "${scratch}/socket-cache-request.json" >/dev/null 2>&1; then
    safe_gate_project_lane_socket_call "${audit}" "${core}" "${scratch}/socket-cache-request.json" "${scratch}/socket-cache.raw" "$(safe_gate_project_lane_socket_deadline cache)" "${scratch}" || rc=$?
    why="$(safe_gate_project_lane_socket_why 'Socket cache reader' "${rc}")"
  else
    safe_gate_project_lane_socket_empty_answer "${scratch}/socket-cache.raw" || return 2
  fi
  safe_gate_project_lane_socket_cache_doc "${scratch}/socket-cache-request.json" "${scratch}/socket-cache.raw" "${out}" "${why}" "${core}" \
    && jq -e '.schema_version == 1' "${out}" >/dev/null 2>&1 || return 2
  return 0
}

# The roots document. Rows come from the reader's final answer when the call completed (checked on its original bytes:
# one document, no repeated member, the complete envelope), and from the rows it appended as it went when the call did
# not (each line one document). Exactly one consistent row per identity asked: a row that is missing, repeated, for another
# version, or contradicting itself becomes an unavailable result for the root asked, never a clear one; the whole rows
# are kept. Operands that could not be tied travel apart (`untied`): they are not asked and are missing evidence of the
# command. That statement is the GATE's own (the request carries what the reader is asked and nothing else; the gate keeps the operands it
# could not tie in a file of its own, which the reader never sees and could not know): the reader's answer carries
# `schema_version`, `roots`, `cached_blocks` and `cache_gap` and nothing more is required of it.
# $1 request, $2 raw answer, $3 output, $4 why the call failed, $5 progress file (may be absent), $6 untied
# file, $7 core.
safe_gate_project_lane_socket_roots_doc() {
  local request="$1" raw="$2" out="$3" why="$4" progress="$5" untied="$6" core="$7" src="$2" kept="${3}.kept" line lines=0 asked
  asked="$(jq -r '.roots | length' "${request}" 2>/dev/null)" || return 1
  [[ "${asked}" =~ ^[0-9]+$ ]] || return 1
  : >"${kept}"
  if [[ -z "${why}" ]]; then
    if ! safe_gate_project_lane_socket_framed "${raw}" "${core}" \
        || ! jq -e 'type == "object" and .schema_version == 1 and (.roots | type == "array") and (.cached_blocks | type == "array")
                    and (.cache_gap | type == "string")' "${raw}" >/dev/null 2>&1; then
      why="the Socket evidence reader's answer is not one well-formed document"
    fi
  fi
  if [[ -n "${why}" ]]; then
    src="${out}.null"; printf 'null\n' >"${src}"
  fi
  # The rows the reader appended as it went (each line one document) are read whatever the end of the call was: with the final answer
  # accepted they are held against it (a root the two disagree on is unavailable, never the weaker of the two), and without one they are
  # what the reader completed before it stopped.
  if [[ -s "${progress}" ]]; then
    while IFS= read -r line; do
      [[ -n "${line}" ]] || continue
      # bounded by what was asked: a reader writes one row per identity, so more than a few times that many lines is not read
      (( ++lines <= 2 * asked + 8 )) || break
      printf '%s' "${line}" | "${core}" repeated-members >/dev/null 2>&1 && printf '%s\n' "${line}" >>"${kept}"
    done <"${progress}"
  fi
  # the gate's own statement of what it could not tie: absent or unreadable is a failure to assemble, never "nothing untied"
  jq -e 'type == "array"' "${untied}" >/dev/null 2>&1 || return 1
  jq -c --slurpfile q "${request}" --slurpfile u "${untied}" --slurpfile k "${kept}" --arg why "${why:-the Socket evidence reader did not answer}" '
    def exits: {"clear": 0, "adverse": 10, "unavailable": 11, "rate_limited": 12, "consent_required": 13, "pending": 14, "blocked": 20};
    def whole($r):
      ($r | type == "object")
      and ($r.name | type == "string") and ($r.version | type == "string")
      and ($r.outcome | type == "string") and (exits[$r.outcome] != null) and ($r.gate_exit == exits[$r.outcome])
      and ($r.line | type == "string") and ($r.line | length > 0) and ($r.line | test("[\n\r]") | not)
      and ($r.causes | type == "array") and ([$r.causes[] | type == "string" and test("^socket_[a-z_]+$")] | all)
      and ($r.cached | type == "boolean")
      and (if $r.outcome == "clear" then ($r.causes | length == 0) else true end)
      and (($r.outcome == "blocked") == ($r.causes | index("socket_malware") != null))
      and (if $r.outcome == "adverse" then ($r.causes | length > 0) else true end)
      and (if $r.outcome == "rate_limited" then ($r.causes | length > 0 and all(. == "socket_rate_limited")) else true end);
    def row: {name, version, outcome, gate_exit, line, causes, cached};
    def missing($w; $line): {name: $w.name, version: $w.version, outcome: "unavailable", gate_exit: 11, line: $line, causes: [], cached: false};
    (type == "object" and .schema_version == 1 and (.roots | type == "array")) as $answered
    | (if $answered then .roots else [] end) as $final
    | {schema_version: 1,
       roots: [$q[0].roots[] as $w
           | ([$final[] | select(type == "object" and .name == $w.name and .version == $w.version)]) as $f
           | ([$k[] | select(type == "object" and .name == $w.name and .version == $w.version)]) as $p
           | if $answered then
               # the final answer decides for a completed call, and a row written on the way that it does not repeat is a disagreement
               (if ($f | length) == 1 and whole($f[0]) then
                  (if ($p | length) == 0 or ([$p[] | whole(.) and (row == ($f[0] | row))] | all) then ($f[0] | row)
                   else missing($w; "audit infrastructure unavailable (the reader'"'"'s final answer and a row it wrote on the way disagree for this package)") end)
                elif ($f | length) == 0 and ($p | length) > 0 then
                  missing($w; "audit infrastructure unavailable (the reader'"'"'s final answer does not hold this package, a row it wrote on the way does)")
                elif ($f | length) == 0 then
                  missing($w; "audit infrastructure unavailable (the reader'"'"'s answer does not hold this package)")
                else missing($w; "audit infrastructure unavailable (the reader answered inconsistently for this package)") end)
             else
               (if ($p | length) == 1 and whole($p[0]) then ($p[0] | row)
                else missing($w; (if ($p | length) == 0 then "audit infrastructure unavailable (" + $why + ")" else "audit infrastructure unavailable (the reader answered inconsistently for this package)" end)) end)
             end],
       untied: $u[0]}' "${src}" >"${out}" 2>/dev/null
}

# --- standing acceptances and install records of the lane ---------------------------------------------------------------
#
# The decision takes the operator's standing acceptances as a document of its own. The lane reads them with safe's own
# reader (the auditor beside the dispatcher, `lane-acceptances`: the functions today's install gate calls, no store and no
# rule of its own), for the artifacts a first decision leaves at stake, from the stores where the lane reads its switch
# (never from a location the caller names), and decides again with them. A reader that fails gives NO acceptance: the class
# stays outstanding, never cleared.
#
# One bounded call of an operator-store door. $1 audit, $2 door, $3 request file, $4 output file, $5 deadline.
safe_gate_project_lane_store_call() {
  local audit="$1" door="$2" request="$3" out="$4" deadline="$5" rc=0
  command -v timeout >/dev/null 2>&1 || return 126
  safe_start timeout --kill-after=2s "${deadline}" "${audit}" ${SAFE_GATE_SOCKET_CONSENT_GIVEN:+--socket-consent} "${door}" <"${request}" >"${out}" 2>/dev/null || rc=$?
  return "${rc}"
}

# Decide with the standing acceptances. $1 core, $2 audit, $3 scratch, $4 target graph file, $5 report out, then the
# arguments of `safe-core project-decide` up to and excluding the lockfile, and the lockfile last. The first decision
# says what is outstanding; the acceptances are read for exactly those artifacts; the decision is made again with them.
# Prints nothing, returns the decision's status.
safe_gate_project_lane_judge() {
  local core="$1" audit="$2" scratch="$3" graph="$4" out="$5"
  shift 5
  local -a decide_args=("${@:1:$#-1}")
  local lockfile="${!#}" rc=0 asked="${scratch}/acceptances-request.json" got="${scratch}/acceptances.json" why=""
  "${core}" project-decide "${decide_args[@]}" "${lockfile}" >"${out}" 2>"${scratch}/decide.err" || rc=$?
  (( rc == 0 || rc == 100 || rc == 102 || rc == 104 )) || return "${rc}"
  # what the decision wants an acceptance for: the artifact whose bytes carry each outstanding item, with every blocking
  # advisory introduced under those bytes (the decision's own covering relation)
  if ! jq -ec '{candidates: [.wanted[] | {name, version, host, blocking_advisories}]}' "${out}" >"${asked}" 2>/dev/null; then
    return "${rc}"
  fi
  jq -e '.candidates | length > 0' "${asked}" >/dev/null 2>&1 || return "${rc}"
  local rc2=0 rc3=0
  safe_gate_project_lane_store_call "${audit}" lane-acceptances "${asked}" "${got}" "$(safe_gate_project_lane_socket_deadline cache)" || rc2=$?
  if (( rc2 == 0 )); then
    "${core}" project-decide "${decide_args[@]}" --acceptances "${got}" "${lockfile}" >"${out}.accepted" 2>"${scratch}/decide.err" || rc3=$?
    if (( rc3 == 0 || rc3 == 100 || rc3 == 102 || rc3 == 104 )); then
      mv -f -- "${out}.accepted" "${out}"
      return "${rc3}"
    fi
    why="the decision could not read them"
  else
    why="the reader exited ${rc2}"
  fi
  # a reader that fails, or a document the decision cannot read, gives no acceptance: nothing is cleared
  rm -f -- "${out}.accepted"
  safe_gate_err "safe: project lane: the standing acceptances could not be read (${why}); none applies"
  return "${rc}"
}

# One audit of an exact identity by today's auditor, by its ordinary path (`package-audit --gate install`): the audit that
# records a named install. It runs only for a named root of a VERIFIED PUBLICATION (never to revoke: it can write). The lane
# takes no verdict to a store itself. stdin is closed, no consent is carried (the consent argument is not passed), and the
# call is bounded by the gate's leash. $1 audit, $2 core, $3 scratch, $4 name@version, $5 file for the audit's stderr.
# Returns the audit's status.
safe_gate_project_lane_audit_identity() {
  local audit="$1" core="$2" scratch="$3" spec="$4" errfile="$5" rc=0 call_dir socket_budget fresh_budget leash
  command -v timeout >/dev/null 2>&1 || return 126
  call_dir="$(safe_scratch_ensure; mktemp -d "${scratch}/audit-call.XXXXXX" 2>/dev/null)" || return 125
  socket_budget="$(safe_gate_socket_budget)"; fresh_budget="$(safe_gate_socket_fresh_scan_budget)"
  leash="$(safe_gate_audit_leash_seconds "${socket_budget}" "${fresh_budget}")"
  safe_start timeout --kill-after=2s "${leash}" "${audit}" --socket-budget "${socket_budget}" --fresh-budget "${fresh_budget}" --scratch "${call_dir}" package-audit "${spec}" --ecosystem npm --gate install --op install \
    </dev/null >/dev/null 2>"${errfile}" || rc=$?
  rm -rf -- "${call_dir}"
  return "${rc}"
}

# The receipt (install-known) the store holds for an exact identity, as JSON, or "null". Read from the lane's store root.
safe_gate_project_lane_receipt() { # <name> <version>
  local file
  file="$(safe_gate_project_lane_operator_root)/install-known.json"
  jq -c --arg k "npm:$1" --arg v "$2" '(.packages[$k] // null) | if . != null and .version == $v then . else null end' "${file}" 2>/dev/null || printf 'null'
}

# The identities, at most this many per command, the lane asks today's audit to AUDIT after a verified publication. (There is
# no limit on the receipts revoked: that is local and can only remove.)
safe_gate_project_lane_audit_bound() { printf 16; }

# After a verified, published tree (never before): ask today's audit about each NAMED ROOT the decision left eligible and the
# binder reported present in the tree it published (`verification.present_direct`: the lane does not look at the tree again).
# That audit records, or does not, by its own evidence and rules; the lane compares the receipt before and after and says what
# changed, and prints a block or an adverse result the audit sees on a root that was just installed as a finding of its own
# (the installation is done: the operator must be told which package and why). The exit of the command is not changed.
# $1 audit, $2 core, $3 report, $4 scratch, $5 the binder's document.
# True when verification.present_direct holds name@version for at least one selected target root:
# <member>/node_modules/<name> when present for that member, else hoisted node_modules/<name>.
# A same-named package under another unselected member never satisfies it.
# $1 bind report file, $2 name, $3 version, $4 optional targets JSON (default []).
safe_gate_project_lane_present_for_selection() {
  local bind="$1" name="$2" version="$3" targets_json="${4:-[]}"
  jq -e --arg n "${name}" --arg v "${version}" --argjson targets "${targets_json}" '
    (.verification.present_direct // [] | map(if (.path // "") == "" then . + {path: ("node_modules/" + .name)} else . end)) as $pd
    | (if ($targets | length) > 0 then $targets else [""] end) as $ts
    | any($ts[]; . as $t
        | (if $t == "" then [$pd[] | select(.path == ("node_modules/" + $n))]
           else
             ([$pd[] | select(.path == ($t + "/node_modules/" + $n))]) as $loc
             | if ($loc | length) > 0 then $loc else [$pd[] | select(.path == ("node_modules/" + $n))] end
           end)
        | any(.[]; .name == $n and .version == $v))' "${bind}" >/dev/null 2>&1
}

safe_gate_project_lane_audit_roots() {
  local audit="$1" core="$2" report="$3" scratch="$4" bind="$5" targets_json="${6:-[]}" word name version host n=0 skipped=0 absent=0 rc before after errfile label
  jq -e '(.records | type == "array") and (.records | length > 0)' "${report}" >/dev/null 2>&1 || return 0
  while IFS=$'\t' read -r name version host; do
    [[ -n "${name}" ]] || continue
    if ! safe_gate_project_lane_present_for_selection "${bind}" "${name}" "${version}" "${targets_json}"; then
      absent=$((absent + 1))
      continue
    fi
    if (( n >= $(safe_gate_project_lane_audit_bound) )); then skipped=$((skipped + 1)); continue; fi
    n=$((n + 1))
    label="$(safe_gate_lane_clean_controls "${name}@${version}")"
    before="$(safe_gate_project_lane_receipt "${name}" "${version}")"
    errfile="${scratch}/audit-${n}.err"
    rc=0
    safe_gate_project_lane_audit_identity "${audit}" "${core}" "${scratch}" "${name}@${version}" "${errfile}" || rc=$?
    after="$(safe_gate_project_lane_receipt "${name}" "${version}")"
    case "${rc}" in
      20|10)
        # a block, or an adverse result, on a root that is installed: said as a finding, with the audit's own words
        safe_gate_err "safe: project lane: FINDING: ${label} is installed, and today's audit now reports $( (( rc == 20 )) && printf 'a BLOCK' || printf 'an adverse result') (exit ${rc}); the installation is done and the command's exit is unchanged"
        while IFS= read -r word; do
          [[ -n "${word}" ]] && safe_gate_err "safe: project lane: FINDING: ${label}: $(safe_gate_lane_clean "${word}")"
        done < <(grep -E 'BLOCK|WARN|advisory|malware|blocklist|critical|Socket' "${errfile}" 2>/dev/null | head -n 4)
        ;;
    esac
    if [[ "${after}" == "${before}" ]]; then
      if [[ "${after}" == null ]]; then
        safe_gate_err "safe: project lane: today's audit recorded nothing for ${label} (status ${rc})"
      else
        safe_gate_err "safe: project lane: today's audit left the receipt of ${label} unchanged as $(jq -r '.verdict' <<<"${after}" 2>/dev/null) (status ${rc})"
      fi
    elif [[ "${after}" == null ]]; then
      safe_gate_err "safe: project lane: today's audit REMOVED the receipt of ${label} (status ${rc})"
    else
      safe_gate_err "safe: project lane: today's audit wrote the receipt of ${label}: $(jq -r '.verdict' <<<"${after}" 2>/dev/null) (was $(jq -r '.verdict // "none"' <<<"${before}" 2>/dev/null); status ${rc})"
    fi
  done < <(jq -r '.records[] | [.name, .version, .host] | @tsv' "${report}" 2>/dev/null)
  (( absent == 0 )) || safe_gate_err "safe: project lane: ${absent} eligible named root(s) are not among the direct packages the binder verified in the published tree, so none was audited for a record"
  (( skipped == 0 )) || safe_gate_err "safe: project lane: ${skipped} more named root(s) were not audited for a record (at most $(safe_gate_project_lane_audit_bound) per command)"
  return 0
}

# When the decision established adverse evidence on an artifact (the identity the evidence is on and the artifact whose bytes
# carry it), `safe audit lane-revoke` removes receipts that the evidence supersedes: a local operation that only removes (it
# never audits, never reaches the network, and cannot create, promote or refresh a receipt), bound to the exact version and
# source. Clean receipts (GO) are always removed; operator-decision receipts (WARN_TTY_OVERRIDE, GO_SOCKET_DECLINED,
# GO_PENDING_CONFIRMED, WARN_TOLERATED) are kept only when `own_cleared` is true (every adverse signal on that exact artifact
# and the bytes it covers is an adverse advisory, adverse Socket outcome or cooldown wait that the operator's own local
# approval or tolerance clears). No limit on their number. Operator approvals are not receipts and are untouched.
# $1 audit, $2 report, $3 scratch.
safe_gate_project_lane_revoke() {
  local audit="$1" report="$2" scratch="$3" rc=0 count name version
  jq -e '(.adverse | type == "array") and (.adverse | length > 0)' "${report}" >/dev/null 2>&1 || return 0
  jq -c '{identities: [.adverse[] | {name, version, host} + (if has("own_cleared") then {own_cleared} else {} end)]}' "${report}" >"${scratch}/revoke-request.json" 2>/dev/null || return 0
  safe_gate_project_lane_store_call "${audit}" lane-revoke "${scratch}/revoke-request.json" "${scratch}/revoke-out.json" "$(safe_gate_project_lane_socket_deadline cache)" || rc=$?
  if (( rc != 0 )) || ! jq -e '.revoked | type == "array"' "${scratch}/revoke-out.json" >/dev/null 2>&1; then
    safe_gate_err "safe: project lane: receipts this command's evidence supersedes could not be revoked (status ${rc}); they may still be exported"
    return 0
  fi
  while IFS=$'\t' read -r name version; do
    [[ -n "${name}" ]] && safe_gate_err "safe: project lane: the receipt of $(safe_gate_lane_clean "${name}@${version}") was revoked: this command's evidence supersedes it"
  done < <(jq -r '.revoked[] | [.name, .version] | @tsv' "${scratch}/revoke-out.json")
  count="$(jq -r '.revoked | length' "${scratch}/revoke-out.json")"
  : "${count}"
  return 0
}

# npm for the reading of the bundles in the lane (safe_gate_npm_bundles_read): the lane's npm, in the projection, with the
# lane's own destinations first, so that what the reading sets (no minimum release age) stands. Reads the locals of
# safe_gate_project_lane_run.
safe_gate_project_lane_bundles_npm() {
  local spec="$1"
  local -a remote=()
  shift
  mapfile -t remote < <(safe_gate_lane_remote_args bundle "${SAFE_GATE_LANE_HAS_ALLOW_REMOTE:-0}")
  safe_gate_lane_npm_in "${proj}" pack "${spec}" --ignore-scripts "${dest[@]}" "$@" ${remote[@]+"${remote[@]}"}
}

# The evidence an established block puts off: the publish times of the cooldown, the Socket reading of the named roots and the
# tarballs of the packages that carry a bundle.
# Read after no block is established, or, at the operator's terminal, once a block has been answered (the command then goes on
# to what the block ended first). Reads and sets the locals of safe_gate_project_lane_run. Returns non-zero (the refusal's
# status) when it refused the command.
safe_gate_project_lane_late_evidence() {
  # no block established: the publish times are read. A reader that fails, or whose document is not whole, leaves
  # the readings MISSING (102), applied after the evidence like any other missing evidence.
  rc=0
  "${safe_core}" project-releases --request "${release_request}" --state-dir "${state_dir}" >"${releases}" 2>"${scratch}/releases.err" || rc=$?
  if (( rc != 0 )); then
    releases_failure="the reader exited ${rc}"
  elif ! safe_gate_lane_one_doc '.schema_version == 1 and (.identities | type == "array")' "$(cat -- "${releases}" 2>/dev/null)"; then
    releases_failure="the reader's document is not whole"
  fi
  if [[ -n "${releases_failure}" ]]; then
    safe_gate_project_lane_releases_missing "${release_request}" "${releases_failure}" "${releases}" || {
      safe_gate_project_lane_refuse 100 "${verb}" "the cooldown's readings cannot be set aside (audit-infrastructure breakage, not a package finding)" "rerun install.sh and retry"
      return $?
    }
  fi
  # Socket on the named roots: ONE evidence call for all of them (never one process per artifact), after no
  # block is established. What is scored is the PROJECTED root: each named operand is tied to the direct occurrence
  # of the projected graph (npm may resolve `1.0.0+build.1` to `1.0.0`) and that occurrence's public identity is
  # asked. An operand that cannot be tied is missing evidence, never skipped; a root from a non-public origin is not
  # asked (Socket evidence is never applied to a private-origin artifact).
  safe_gate_project_lane_socket_roots_read "${lane_audit}" "${safe_core}" "${scratch}" "${roots_json}" "${socket_cache}" "${socket}" "${ws_tie_targets_json:-[]}"
  case $? in
    0) ;;
    1) safe_gate_project_lane_refuse 100 "${verb}" "the Socket request cannot be formed (audit-infrastructure breakage, not a package finding)" "rerun install.sh and retry"; return $? ;;
    2) safe_gate_project_lane_refuse 100 "${verb}" "the operands that could not be tied cannot be recorded (audit-infrastructure breakage, not a package finding)" "rerun install.sh and retry"; return $? ;;
    *) safe_gate_project_lane_refuse 100 "${verb}" "the Socket evidence cannot be assembled (audit-infrastructure breakage, not a package finding)" "rerun install.sh and retry"; return $? ;;
  esac
  # What the lockfile says is bundled, held to the tarballs that carry it (ticket 2601): the advisories, the blocklist and the
  # scan read those entries as the lockfile states them.
  if ! safe_gate_npm_bundles_read "${safe_core}" "${proj}/package-lock.json" "${scratch}/bundles" "${bundles}" safe_gate_project_lane_bundles_npm --private-origins; then
    safe_gate_project_lane_refuse 100 "${verb}" "what the lockfile says is bundled cannot be compared with the tarballs (audit-infrastructure breakage, not a package finding)" "rerun install.sh and retry"
    return $?
  fi
  return 0
}

# --- the operator's terminal in the lane (ticket 1684) --------------------------------------------------------------------
#
# Each class the decision leaves at stake is resolved at the operator's terminal, and only there, in the decision's own order:
# the lane prompts the first class the decision leaves, records what the operator accepts by today's writers (an approval, a
# host-allow entry), keeps the answers that belong to this command alone in a confirmations document (a malice override, missing
# evidence, a Socket outage, and WHICH class each recorded answer was for) and decides again, until the decision is clear or the
# operator declines (the exit is then the class's). Every prompt is today's function. An answer clears its own class within the
# command and is recorded when given, so that the NEXT command reuses it (2026-10-28). An agent session (a recognized marker, or
# no terminal on stdin) is never prompted: safe_gate_operator_terminal decides. A read from the terminal that FAILS authorises
# nothing: it ends the command 102 before anything is written.

# The operator's store root: the run directory of the roots record (one root; nothing a caller names).
safe_gate_project_lane_operator_root() { safe_gate_run_config_dir; }

# Run one of today's operator-side writers with the lane's own components and the operator's store root: the auditor and
# `safe-run` beside the dispatcher (the auditor inside `safe-run` included), never what the caller's environment or PATH names.
# $1 audit, then the command and its arguments.
safe_gate_project_lane_as_operator() {
  local audit="$1" runner
  shift
  runner="${audit%/*}/safe-run"   # an expansion, not dirname: safe_gate_dirname_into
  (
    # the writers run with the auditor and the runner given here (in the lane, the siblings of the dispatcher: the same files the resolvers
    # would name); their children find their own siblings from their own resolved location, and nothing of the environment names any of
    # them. The runner never initialises a missing store from a seed directory the caller names.
    safe_gate_resolve_audit_bin() { printf '%s\n' "${audit}"; }
    safe_gate_resolve_run_bin() { printf '%s\n' "${runner}"; }
    unset SAFE_GATE_SOCKET_CONSENT_GIVEN
    "$@"
  )
}

# A result document of the shape `safe audit record-installed` and the block prompt read.
# $1 file, $2 name, $3 version, $4 gate exit, $5 block class ("" for none), $6 advisories (JSON list), $7 optional detail.
safe_gate_project_lane_result_doc() {
  jq -cn --arg n "$2" --arg v "$3" --argjson e "$4" --arg c "$5" --argjson ids "${6:-[]}" --arg d "${7:-}" --argjson root "${8:-true}" --arg answer "${9:-}" '
    {ecosystem: "npm", package: $n, resolved_versions: [$v], gate_exit: $e, source_identity: "implicit-default", warn_causes: []}
    + (if $root then {} else {approval_scope:"closure"} end)
    + (if $root or $answer == "" then {} else {closure:{advisories:$ids,wait:($answer=="wait")}} end)
    + (if $c != "" then {block: ({class: $c, advisories: $ids} + (if $d != "" then {detail: $d} else {} end))} else {} end)' >"$1"
}

# Whether the store now holds a local approval of this exact artifact.
safe_gate_project_lane_approved() { # <name> <version>
  local file
  file="$(safe_gate_project_lane_operator_root)/install-known.json"
  jq -e --arg k "npm:$1" --arg v "$2" '((.approvals[$k] // []) | any(.[]; .version == $v and .source == "implicit-default"))' "${file}" >/dev/null 2>&1
}

# Whether the operator's host-allow store holds an entry of this exact version (the result of the [a] grant).
safe_gate_project_lane_pinned() { # <name> <version>
  local file
  file="$(safe_gate_project_lane_operator_root)/host-allow.json"
  jq -e --arg n "$1" --arg v "$2" '(.packages[$n].version // "") == $v' "${file}" >/dev/null 2>&1
}

# Record an acceptance when it is given: today's `record-installed` (operator terminal only) writes the approval. The token is
# an APPROVAL-ONLY one here; the receipt of a named root is written after a verified publication, never now.
# $1 audit, $2 scratch, $3 token, $4 gate exit, $5 name, $6 version, $7 block class, $8 advisories, $9 named root, $10 prompt class. Returns 0 when the store
# holds the approval afterwards.
safe_gate_project_lane_approve() {
  local audit="$1" scratch="$2" token="$3" exit_code="$4" name="$5" version="$6" doc
  doc="${scratch}/approve-${name//\//_}-${version}.json"
  safe_gate_project_lane_result_doc "${doc}" "${name}" "${version}" "${exit_code}" "${7:-}" "${8:-[]}" "" "${9:-true}" "${10:-}" || return 1
  safe_gate_project_lane_as_operator "${audit}" safe_gate_mark_installed "${name}@${version}" npm "${doc}" "${token}"
  safe_gate_project_lane_approved "${name}" "${version}"
}

# The [a] answer: a host-allow grant through `safe-run` beside the dispatcher. A missing sibling refuses (no PATH fallback).
# $1 audit, $2 kind (grant|block), $3 name, $4 version.
safe_gate_project_lane_host_allow() {
  local audit="$1" kind="$2" name="$3" version="$4" runner
  runner="${audit%/*}/safe-run"   # an expansion, not dirname: safe_gate_dirname_into
  if [[ ! -x "${runner}" ]]; then
    safe_gate_err "safe: project lane: safe-run is not installed beside the dispatcher (${runner}); the host-allow entry for ${name}@${version} was NOT recorded"
    return 1
  fi
  if [[ "${kind}" == block ]]; then
    safe_gate_project_lane_as_operator "${audit}" safe_gate_block_record_override "${name}@${version}" npm
  else
    safe_gate_project_lane_as_operator "${audit}" safe_gate_warn_grant_host_allow "${name}@${version}" npm
  fi
  safe_gate_project_lane_pinned "${name}" "${version}"
}

# A host-allow writer (the [a] answer, `record`), supervised like a prompt: it runs in a child the lane waits on, and a cancellation ends
# it and its own terminal read before the lane completes it. The install acceptance already given stays; the grant does not happen.
safe_gate_project_lane_grant() { # <block|grant> <name> <version>
  local what="host-allow grant"
  [[ "$1" != block ]] || what="advisory override on the host-allow entry"
  safe_gate_project_lane_ask /dev/null safe_gate_project_lane_host_allow "${lane_audit}" "$1" "$2" "$3"
  if (( lane_ask_rc == 0 )); then
    safe_gate_err "safe: project lane: the ${what} of $2@$3 was recorded"
  else
    safe_gate_err "safe: project lane: the ${what} of $2@$3 was NOT recorded"
  fi
}

# The confirmations document of this command, rebuilt from the plain lists. $1 file, $2 malice tsv, $3 socket tsv, $4 gap 0|1,
# $5 answered tsv (name, version, class, token, comma-separated advisory ids shown), $6 optional private_review tsv.
safe_gate_project_lane_confirmations() {
  local priv_file="${6:-/dev/null}"
  jq -cn --rawfile m "$2" --rawfile s "$3" --rawfile a "$5" --rawfile pr "${priv_file}" --argjson g "$4" '
    def pairs($t): [$t | split("\n")[] | select(length > 0) | split("\t") | {name: .[0], version: .[1]}];
    {schema_version: 1, malice: pairs($m), evidence_gap: ($g == 1), socket: pairs($s), private_review: pairs($pr),
     answered: [$a | split("\n")[] | select(length > 0) | split("\t")
       | {name: .[0], version: .[1], class: .[2], token: (.[3] // "")}
         + (if (.[4] // "") != "" then {advisories: (.[4] | split(","))} else {} end)]}' >"$1"
}

# Remember a recorded answer: the artifact, the class it answered, and the token of the record a confirmed named root gets
# after a verified publication ("" when nothing is recorded for it), and for an adverse-advisory answer the advisory
# identifiers the operator was shown for the artifact (what a closure confirmation may record, and nothing beyond it).
safe_gate_project_lane_note_answered() { # <name> <version> <class> [token] [advisory ids, comma-separated: the ones shown at the prompt]
  printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "${4:-}" "${5:-}" >>"${scratch}/answered.tsv"
}

# A named root's Socket consent was given (Y): read its Socket result again, with the consent, through the evidence door,
# and put the new row in the Socket document the decision reads. $1 audit, $2 core, $3 scratch, $4 name, $5 version.
safe_gate_project_lane_socket_reread() {
  local audit="$1" core="$2" scratch="$3" name="$4" version="$5" rc=0 why="" request raw doc
  # (not in the declaration above: the words of one `local` are expanded before any of them is set, and `scratch` would be the caller's)
  request="${scratch}/socket-reread-request.json"; raw="${scratch}/socket-reread.raw"; doc="${scratch}/socket-reread.json"
  safe_gate_project_lane_socket_reread_request "${name}" "${version}" "${request}" || return 1
  : >"${scratch}/socket-reread.progress"
  SAFE_GATE_SOCKET_CONSENT_GIVEN=1 safe_gate_project_lane_socket_call "${audit}" "${core}" "${request}" "${raw}" \
    "$(safe_gate_project_lane_socket_deadline roots 1)" "${scratch}" "${scratch}/socket-reread.progress" || rc=$?
  why="$(safe_gate_project_lane_socket_why 'Socket evidence reader' "${rc}")"
  printf '[]\n' >"${scratch}/socket-reread.untied" || return 1
  safe_gate_project_lane_socket_roots_doc "${request}" "${raw}" "${doc}" "${why}" "${scratch}/socket-reread.progress" "${scratch}/socket-reread.untied" "${core}" || return 1
  jq -ec --slurpfile r "${doc}" --arg n "${name}" --arg v "${version}" '.roots = [.roots[] | if .name == $n and .version == $v then $r[0].roots[0] else . end]' "${scratch}/socket.json" >"${scratch}/socket.json.new" \
    && mv -f -- "${scratch}/socket.json.new" "${scratch}/socket.json"
}

# Said once before the prompts: what is at stake in the class, one artifact per line.
safe_gate_project_lane_say_items() { # <report> <class>
  jq -r --arg c "$2" "$(safe_gate_lane_jq_extraneous_note)"'. as $doc | .outstanding[] | select(.class == $c) | .items[]
    | "  \(.name)@\(.version)"
      + (if (.advisories | length) > 0 then " — " + (.advisories | join(", ")) else "" end)
      + (if (.carried | length) > 0 then " (the advisory is in its bundled member " + (.carried | join(", ")) + ")" else "" end)
      + (if .detail != "" and $c != "malice" then " — " + .detail else "" end)
      + extraneous_note($doc; .name; [.version])' "$1" 2>/dev/null | while IFS= read -r line; do
    safe_gate_tty_printf '%s\n' "$(safe_gate_lane_clean "${line}")"
  done
}

# A prompt, asked IN A CHILD the lane waits on: a cancellation of the lane (TERM, INT, HUP) then ends the prompt and frees the
# project lock at once, instead of waiting for an answer that never comes. The child's output (the token the prompt echoes) is
# in $1, its status in lane_ask_rc: 0 yes, 1 an explicit no, 2 the read from the terminal failed.
safe_gate_project_lane_ask() { # <outfile> <function> [args...]
  local out="$1" pid
  shift
  : >"${out}"
  ( "$@" ) <&0 >"${out}" &
  pid=$!
  SAFE_GATE_LANE_PROMPT_PID="${pid}"
  prompted=1
  while :; do
    wait "${pid}"
    lane_ask_rc=$?
    kill -0 "${pid}" 2>/dev/null || break
  done
  SAFE_GATE_LANE_PROMPT_PID=""
}

# What a prompt's status means for the command. 0: yes (go on). 1: an explicit no: the decline text is "$1". 3: the read failed:
# nothing is written and the command ends 102. Sets decline_text / read_failed.
safe_gate_project_lane_answer() { # <decline text>
  case "${lane_ask_rc}" in
    0) return 0 ;;
    2)
      read_failed=1
      # what stands is said: the unanswered prompt left nothing, the answers given at earlier prompts were recorded when given
      if [[ -n "${scratch}" && -s "${scratch}/answered.tsv" ]]; then
        decline_text="no answer could be read from your terminal (end of input) at this prompt, so it accepted and recorded nothing; the answers you gave before it stand, recorded when given; run the command again at a terminal"
      else
        decline_text="no answer could be read from your terminal (end of input), so nothing was accepted or recorded; run the command again at a terminal"
      fi
      return 3
      ;;
    *)
      decline_text="$1"
      return 1
      ;;
  esac
}

# One prompt, one outcome handler for its three results: 0 yes, 1 an explicit no (decline text $1), 3 a failed read. The prompt's
# output (the token it echoes) is in ${scratch}/ask.out; $2 is today's prompt function, then its arguments.
safe_gate_project_lane_query() { # <decline text> <function> [args...]
  local decline="$1"
  shift
  # the answer file is the lane's private scratch (set where the scratch exists) or /dev/null: never another path
  safe_gate_project_lane_ask "${lane_ask_out:-/dev/null}" "$@"
  # A killed consent prompt did not answer no.
  if [[ $1 == safe_gate_confirm_socket_consent ]] && (( lane_ask_rc > 1 )); then lane_ask_rc=2; fi
  safe_gate_project_lane_answer "${decline}"
}

# The decision, made again with the answers given so far, with the same validation and recovery as the first one. Extra
# arguments of `project-decide` come before the lockfile.
safe_gate_project_lane_decide_final() {
  rc=0
  safe_gate_project_lane_judge "${safe_core}" "${lane_audit}" "${scratch}" "${scratch}/target-graph.json" "${report}" --private-origins "${baseline_args[@]}" \
    --evidence "${evidence}" --releases "${releases}" --socket "${socket}" --bundles "${bundles}" "$@" "${proj}/package-lock.json" || rc=$?
  if (( rc == 3 )) && [[ -z "${releases_failure}" ]]; then
    # the decision could not read the reader's document: the evidence is judged all the same, the readings missing
    releases_failure="the decision could not read the reader's document"
    if safe_gate_project_lane_releases_missing "${release_request}" "${releases_failure}" "${releases}"; then
      rc=0
      safe_gate_project_lane_judge "${safe_core}" "${lane_audit}" "${scratch}" "${scratch}/target-graph.json" "${report}" --private-origins "${baseline_args[@]}" \
        --evidence "${evidence}" --releases "${releases}" --socket "${socket}" --bundles "${bundles}" "$@" "${proj}/package-lock.json" || rc=$?
    fi
  fi
}

# How old the evidence may be when the prompts end, in seconds: 15 minutes. The operator's own configuration
# (install.lane_evidence_window_seconds, from the operator's established root) may only shorten it.
safe_gate_project_lane_evidence_window() {
  local window=900 config value
  config="$(safe_gate_project_lane_operator_root)/config.json"
  if [[ -f "${config}" ]]; then
    value="$(jq -r '(.install.lane_evidence_window_seconds? // empty) | if type == "number" and . >= 0 and . == floor then tostring else empty end' "${config}" 2>/dev/null)" || value=""
    if [[ "${value}" =~ ^[0-9]{1,3}$ ]] && (( value < window )); then
      window="${value}"
    fi
  fi
  printf '%s' "${window}"
}

# The evidence window: expired when prompts were shown and the evidence read for this command is older than the window. Checked
# immediately before the baseline is recorded AND again immediately before the binder is launched.
safe_gate_project_lane_window_expired() {
  (( prompted )) && (( SECONDS - evidence_read_at >= $(safe_gate_project_lane_evidence_window) ))
}
safe_gate_project_lane_window_refuse() {
  safe_gate_project_lane_refuse 102 "${verb}" "the evidence read for this command is $(( (SECONDS - evidence_read_at) / 60 )) minute(s) old, older than the $(( $(safe_gate_project_lane_evidence_window) / 60 )) minutes the lane decides on" "rerun the command: what you accepted is recorded, so it asks nothing again"
}

# The terminal loop. Reads and sets the locals of safe_gate_project_lane_run. Returns 0 when the decision is clear (rc is 0), 1
# when the operator declined or nothing could be resolved (rc is the exit of the class left; read_failed makes it 102), 3 when
# a late reading refused the command (late_rc is the status).
safe_gate_project_lane_prompts() {
  local conf="${scratch}/confirmations.json" mal_file="${scratch}/confirm-malice.tsv" sock_file="${scratch}/confirm-socket.tsv" ans_file="${scratch}/answered.tsv" priv_file="${scratch}/confirm-private-review.tsv"
  local iter=0 status class signature previous="" sub=0 rate_given=0 ended="" socket_declined=0
  : >"${mal_file}"; : >"${sock_file}"; : >"${ans_file}"; : >"${priv_file}"
  safe_gate_project_lane_confirmations "${conf}" "${mal_file}" "${sock_file}" 0 "${ans_file}" "${priv_file}"
  while (( iter < 20 )); do
    iter=$((iter + 1))
    status="$(jq -r '.outcome.status' "${report}")"
    if [[ "${status}" == clear ]]; then
      rc=0
      return 0
    fi
    signature="$(jq -c '[.outcome, .outstanding]' "${report}" | sha256sum | cut -d' ' -f1)"
    if [[ "${signature}" == "${previous}" ]]; then
      decline_text="the answer given was not recorded, so the decision is unchanged and nothing more can be asked; check the operator's stores and run the command again"
      rc="$(jq -r '.outcome.exit' "${report}")"
      return 1
    fi
    previous="${signature}"
    sub=0
    socket_declined=0
    if [[ "${status}" == unbound ]]; then
      # a graph the lane cannot bind has no override at the terminal (ticket 1686): it ends as it does unattended
      sub=1
    else
      class="$(jq -r '.outcome.class' "${report}")"
      case "${class}" in
        malice) safe_gate_project_lane_prompt_malice "${mal_file}" || sub=$? ;;
        blocking_advisory) safe_gate_project_lane_prompt_blocking || sub=$? ;;
        adverse_advisory|wait) safe_gate_project_lane_prompt_adverse "${class}" || sub=$? ;;
        socket_root) safe_gate_project_lane_prompt_socket "${sock_file}" || sub=$? ;;
        private_origin_review) safe_gate_project_lane_prompt_private_review "${priv_file}" || sub=$? ;;
        missing_evidence) safe_gate_project_lane_prompt_gap || sub=$? ;;
        *) sub=1 ;;
      esac
      # the class the operator was asked about and how it ended (the report document's record of the answers)
      case "${class}" in
        malice|blocking_advisory|adverse_advisory|wait|socket_root|private_origin_review|missing_evidence)
          if (( sub == 0 )); then ended=accepted; elif (( read_failed )); then ended=unread; else ended=declined; fi
          # a command that goes on after a NO (the Socket scoring question) is a declined answer, whatever the handler returned
          (( socket_declined == 0 )) || ended=declined
          { printf '%s\t%s\n' "${class}" "${ended}" >>"${scratch}/prompt-log.tsv"; } 2>/dev/null || true
          ;;
      esac
    fi
    if (( sub != 0 )); then
      rc="$(jq -r '.outcome.exit' "${report}")"
      (( read_failed == 0 )) || rc=102
      return 1
    fi
    safe_gate_project_lane_confirmations "${conf}" "${mal_file}" "${sock_file}" "${gap_confirmed}" "${ans_file}" "${priv_file}"
    if (( late_unread )); then
      # a block ended the evidence early: what it put off (publish times, Socket on the named roots) is read now that the
      # operator has answered it, before the decision goes on to the classes after it
      late_rc=0
      safe_gate_project_lane_late_evidence || late_rc=$?
      if (( late_rc != 0 )); then return 3; fi
      late_unread=0
    fi
    safe_gate_project_lane_decide_final --confirmations "${conf}"
    if (( rc != 0 && rc != 100 && rc != 102 && rc != 104 )) || ! safe_gate_project_lane_report_ok "${report}" "${rc}"; then
      safe_gate_err "safe: project lane: the decision could not be made again after your answer (exit ${rc}); nothing was installed"
      decline_text="the decision could not be made again after your answer; rerun install.sh or run safe doctor, then retry"
      rc=102
      return 1
    fi
    # whatever this reading established as adverse supersedes the receipts it names: revoked now, before the next question
    safe_gate_project_lane_revoke "${lane_audit}" "${report}" "${scratch}"
  done
  rc="$(jq -r '.outcome.exit' "${report}")"
  return 1
}

# Malice: ONE typed override per artifact (every signal shown), for this command, never recorded.
safe_gate_project_lane_prompt_malice() {
  local mal_file="$1" name version signals doc class row_ choice clean_sig links
  local -a rows_=()
  # the last column: each known-malware record of the artifact with the public page of its advisory (empty when it has none)
  mapfile -t rows_ < <(jq -r "$(safe_gate_lane_jq_advisory_url)"'.outstanding[] | select(.class == "malice") | .items[]
    | [.name, .version, .signal, .detail,
       ([(.signals // [])[] | select(startswith("malware_record: ")) | ltrimstr("malware_record: ") | select(advisory_url != "") | "\(.): \(advisory_url)"] | join("; "))]
    | @tsv' "${report}")
  for row_ in "${rows_[@]}"; do
    links=""
    IFS=$'\t' read -r name version class signals links <<<"${row_}"
    [[ -n "${name}" ]] || continue
    clean_sig="$(safe_gate_lane_clean "${signals}")"
    case "${class}" in
      blocklist) ;;
      private_origin) class=private ;;
      *) class=malware ;;
    esac
    doc="${scratch}/malice-${name//\//_}-${version}.json"
    safe_gate_project_lane_result_doc "${doc}" "${name}" "${version}" 20 "${class}" '[]' "${clean_sig}" || return 1
    if [[ "${class}" == private ]]; then
      safe_gate_tty_printf '%s\n' "safe: $(safe_gate_lane_clean "${name}@${version}"): ${clean_sig}"
      safe_gate_tty_printf '%s\n' "safe: typing the override installs a public namesake of a private name on which NO public evidence (advisories, Socket, publish dates) is read; this override is for this command only, never recorded and never exported."
    else
      safe_gate_tty_printf '%s\n' "safe: $(safe_gate_lane_clean "${name}@${version}") carries: ${clean_sig}"
      [[ -z "${links}" ]] || safe_gate_tty_printf '%s\n' "safe: $(safe_gate_lane_clean "${name}@${version}"): advisory $(safe_gate_lane_clean "${links}")"
    fi
    safe_gate_project_lane_say_extraneous "${report}" "${name}" "${version}"
    safe_gate_project_lane_query "no override was typed for $(safe_gate_lane_clean "${name}@${version}"); the command is not installed" safe_gate_confirm_block npm "${doc}" || return $?
    choice="$(cat "${scratch}/ask.out")"
    [[ "${choice}" == once ]] || { decline_text="no override was typed for $(safe_gate_lane_clean "${name}@${version}"); the command is not installed"; return 1; }
    printf '%s\t%s\n' "${name}" "${version}" >>"${mal_file}"
    safe_gate_err "safe: $(safe_gate_lane_clean "${name}@${version}"): malice overridden for this command by your typed answer; nothing is recorded"
  done
  return 0
}

# Blocking advisory: a typed name@version per artifact; once records the acceptance (an approval, as today's gate does);
# `record` also records the advisory override on the host-allow entry (advisory-only: never for a mixed block).
safe_gate_project_lane_prompt_blocking() {
  local name version ids mixed doc choice eco row_ idlist root
  local -a rows_=()
  mapfile -t rows_ < <(jq -r '.outstanding[] | select(.class == "blocking_advisory") | .items[] | [.name, .version, (.advisories | join(",")), (.mixed | tostring), (.root == true | tostring)] | @tsv' "${report}")
  for row_ in "${rows_[@]}"; do
    IFS=$'\t' read -r name version ids mixed root <<<"${row_}"
    [[ -n "${name}" ]] || continue
    idlist="$(jq -cn --arg i "${ids}" '$i | split(",")')"
    doc="${scratch}/blocking-${name//\//_}-${version}.json"
    safe_gate_project_lane_result_doc "${doc}" "${name}" "${version}" 20 advisory "${idlist}" || return 1
    # a block that is also malice is never recordable: the prompt does not offer `record` (any non-grant ecosystem token turns it off)
    eco=npm; [[ "${mixed}" != true ]] || eco=mixed
    safe_gate_project_lane_say_extraneous "${report}" "${name}" "${version}"
    safe_gate_project_lane_query "no override was typed for ${name}@${version}; details: safe explain" safe_gate_confirm_block "${eco}" "${doc}" || return $?
    choice="$(cat "${scratch}/ask.out")"
    case "${choice}" in
      once|record\ *)
        if ! safe_gate_project_lane_approve "${lane_audit}" "${scratch}" BLOCK_TTY_OVERRIDE 20 "${name}" "${version}" advisory "${idlist}" "${root}"; then
          safe_gate_err "safe: project lane: the acceptance of ${name}@${version} could not be recorded (the writer reported no approval)"
        fi
        safe_gate_project_lane_note_answered "${name}" "${version}" blocking_advisory ""
        if [[ "${choice}" == record\ * ]]; then
          safe_gate_project_lane_grant block "${name}" "${version}"
        fi
        ;;
      *) decline_text="no override was typed for ${name}@${version}; details: safe explain"; return 1 ;;
    esac
  done
  return 0
}

# Adverse advisories (and a wait): ONE prompt lists every unresolved artifact, and one answer accepts the listed exact artifacts:
# [y] each is recorded as an acceptance, [a] (npm/python, as today) also a host-allow grant, [N] declines.
safe_gate_project_lane_prompt_adverse() {
  local class="$1" count answer name version row_ grant shown_ids root idlist
  local -a rows_=()
  count="$(jq -r --arg c "${class}" '[.outstanding[] | select(.class == $c) | .items[]] | length' "${report}")"
  safe_gate_tty_printf '%s\n' "safe: the command introduces $( [[ "${class}" == wait ]] && printf 'a version inside the cooldown' || printf 'high-severity advisories' ) — ${count} artifact(s):"
  safe_gate_project_lane_say_items "${report}" "${class}"
  if [[ "$(jq -r --arg c "${class}" '[.outstanding[] | select(.class == $c) | .items[] | select(.root | not)] | length' "${report}")" != 0 ]]; then
    # the unnamed dependencies are not asked about by name: say what an accepting answer records for them
    safe_gate_tty_printf '%s\n' "safe: project lane: an answer for a dependency this command did not name is shared with install peers when given and recorded for signed export after an eligible install. It covers only these advisories or this wait, never installation by name"
  fi
  safe_gate_project_lane_query "you declined the override of the listed artifact(s); details: safe explain" safe_gate_confirm_warn "these ${count} artifact(s)" npm || return $?
  answer="$(cat "${scratch}/ask.out")"
  case "${answer}" in
    once|allow) ;;
    *) decline_text="you declined the override of the listed artifact(s); details: safe explain"; return 1 ;;
  esac
  mapfile -t rows_ < <(jq -r --arg c "${class}" '.outstanding[] | select(.class == $c) | .items[] | [.name, .version, (.root == true | tostring), (.advisories | join(","))] | @tsv' "${report}")
  for row_ in "${rows_[@]}"; do
    IFS=$'\t' read -r name version root shown_ids <<<"${row_}"
    [[ -n "${name}" ]] || continue
    idlist=$(jq -cn --arg ids "${shown_ids}" '$ids | split(",")')
    if ! safe_gate_project_lane_approve "${lane_audit}" "${scratch}" TOLERATED_WARN_TTY_OVERRIDE 15 "${name}" "${version}" "" "${idlist}" "${root}" "${class}"; then
      safe_gate_err "safe: project lane: the acceptance of ${name}@${version} could not be recorded (the writer reported no approval)"
    fi
    safe_gate_project_lane_note_answered "${name}" "${version}" "${class}" WARN_TTY_OVERRIDE "${shown_ids}"
    if [[ "${answer}" == allow ]]; then
      safe_gate_project_lane_grant grant "${name}" "${version}"
    fi
  done
  return 0
}

# Socket on a named root: today's prompts for each outcome, with today's meaning of each answer. (A Socket BLOCK is malice:
# it is never in this class.)
safe_gate_project_lane_prompt_socket() {
  local sock_file="$1" name version outcome detail answer ids row_ outcome_now q
  local -a rows_=()
  mapfile -t rows_ < <(jq -r '.outstanding[] | select(.class == "socket_root") | .items[] | [.name, .version, .outcome, .detail, (.advisories | join(","))] | @tsv' "${report}")
  # ONE row per call: an answer, or a reading it caused, may change the evidence, so the lane decides again (and revokes) and asks the
  # next question from the decision's own list, never from this one
  for row_ in "${rows_[@]:0:1}"; do
    IFS=$'\t' read -r name version outcome detail ids <<<"${row_}"
    [[ -n "${name}" ]] || continue
    case "${outcome}" in
      rate_limited)
        if (( ! rate_given )); then
          safe_gate_project_lane_query "Socket is rate-limited and you declined this command's override; wait and retry; details: safe explain" safe_gate_confirm_socket_command || return $?
          rate_given=1
        fi
        safe_gate_project_lane_approve "${lane_audit}" "${scratch}" SOCKET_RATE_LIMIT_COMMAND_OVERRIDE 12 "${name}" "${version}" || safe_gate_err "safe: project lane: the acceptance of ${name}@${version} could not be recorded"
        safe_gate_project_lane_note_answered "${name}" "${version}" socket_root ""
        ;;
      consent_required)
        q=0
        safe_gate_project_lane_query "unused" safe_gate_confirm_socket_consent "${name}@${version}" || q=$?
        (( q != 3 )) || return 3
        if (( q == 0 )); then
          safe_gate_project_lane_socket_reread "${lane_audit}" "${safe_core}" "${scratch}" "${name}" "${version}" \
            || { decline_text="the Socket check could not be read again (audit-infrastructure breakage); details: safe explain"; return 1; }
          # a clean reading after the consent writes the reusable approval today's gate writes (GO_SOCKET_CONFIRMED)
          outcome_now="$(jq -r --arg n "${name}" --arg v "${version}" '.roots[] | select(.name == $n and .version == $v) | .outcome' "${socket}" 2>/dev/null)"
          if [[ "${outcome_now}" == clear ]]; then
            safe_gate_project_lane_approve "${lane_audit}" "${scratch}" GO_SOCKET_CONFIRMED 13 "${name}" "${version}" || safe_gate_err "safe: project lane: the acceptance of ${name}@${version} could not be recorded"
            safe_gate_project_lane_note_answered "${name}" "${version}" socket_root ""
          fi
        else
          # the operator said NO to the scoring question and the command goes on without it: the answer is the operator's, not the return status's
          socket_declined=1
          safe_gate_err "safe: ${name}@${version} — Socket check declined for this install; proceeding on advisories, blocklist and release age."
          safe_gate_project_lane_approve "${lane_audit}" "${scratch}" GO_SOCKET_CONFIRMED 13 "${name}" "${version}" || safe_gate_err "safe: project lane: the acceptance of ${name}@${version} could not be recorded"
          safe_gate_project_lane_note_answered "${name}" "${version}" socket_root GO_SOCKET_DECLINED
        fi
        ;;
      pending)
        safe_gate_project_lane_query "Socket score pending and you declined; retry once the scan completes; details: safe explain" safe_gate_confirm_pending "${name}@${version}" || return $?
        safe_gate_project_lane_approve "${lane_audit}" "${scratch}" GO_SOCKET_CONFIRMED 13 "${name}" "${version}" || safe_gate_err "safe: project lane: the acceptance of ${name}@${version} could not be recorded"
        safe_gate_project_lane_note_answered "${name}" "${version}" socket_root GO_PENDING_CONFIRMED
        ;;
      adverse)
        safe_gate_tty_printf '%s\n' "safe: ${name}@${version} — Socket: $(safe_gate_lane_clean "${detail}")"
        safe_gate_project_lane_query "you declined the override of ${name}@${version}; details: safe explain" safe_gate_confirm_warn "${name}@${version}" npm || return $?
        answer="$(cat "${scratch}/ask.out")"
        case "${answer}" in
          once|allow)
            safe_gate_project_lane_approve "${lane_audit}" "${scratch}" TOLERATED_WARN_TTY_OVERRIDE 15 "${name}" "${version}" || safe_gate_err "safe: project lane: the acceptance of ${name}@${version} could not be recorded"
            safe_gate_project_lane_note_answered "${name}" "${version}" socket_root WARN_TTY_OVERRIDE
            if [[ "${answer}" == allow ]]; then
              safe_gate_project_lane_grant grant "${name}" "${version}"
            fi
            ;;
          *) decline_text="you declined the override of ${name}@${version}; details: safe explain"; return 1 ;;
        esac
        ;;
      unavailable)
        safe_gate_project_lane_query "audit infrastructure is unavailable (not a package finding) and you declined to proceed without it; fix it (socket login / wait / safe doctor) and retry; details: safe explain" safe_gate_confirm_infra "${name}@${version}" \
          "safe: the Socket reading of ${name}@${version} is unavailable — audit-infrastructure breakage, NOT a package finding." \
          "safe: proceeding installs ${name}@${version} WITHOUT the behavioral (Socket) signal, for this command only; nothing is recorded, and the lockfile is not recorded as judged." \
          "safe: proceed without the behavioral signal? [y/N] " || return $?
        printf '%s\t%s\n' "${name}" "${version}" >>"${sock_file}"
        ;;
      *) decline_text="the Socket outcome ${outcome} of ${name}@${version} has no answer at the terminal; details: safe explain"; return 1 ;;
    esac
  done
  return 0
}

# Missing evidence: the deliberate confirmation of the infra ruling, for this command, recording nothing, never [a]. The
# lockfile is then not recorded as judged: what could not be read stays unjudged.
safe_gate_project_lane_prompt_gap() {
  local count
  count="$(jq -r '.coverage | length' "${report}")"
  safe_gate_tty_printf '%s\n' "safe: evidence is missing for the command (${count} gap(s)):"
  jq -r "$(safe_gate_lane_jq_extraneous_note)"'. as $doc | .coverage[]
    | "  " + (if .name != "" then "\(.name)@\(.version): " else "" end) + .gap + extraneous_note($doc; .name; [.version])' "${report}" | while IFS= read -r line; do
    safe_gate_tty_printf '%s\n' "$(safe_gate_lane_clean "${line}")"
  done
  safe_gate_project_lane_query "evidence is missing (audit-infrastructure breakage, not a package finding) and you declined to proceed without it; fix connectivity or run safe doctor, then retry" safe_gate_confirm_infra "this command" \
    "safe: what this command introduces cannot be fully judged — audit-infrastructure breakage, NOT a package finding." \
    "safe: proceeding installs what could not be judged WITHOUT that judgement, for this command only; nothing is recorded, and the lockfile is not recorded as judged." \
    "safe: proceed with missing evidence? [y/N] " || return $?
  gap_confirmed=1
  return 0
}

# Private-origin review (today's exit 19): conflict across two trusted private
# origins, or a private package bundled inside another package. Confirmed once at
# the operator's terminal ([y/N]), never recorded, never exported, never [a].
safe_gate_project_lane_prompt_private_review() {
  local priv_file="$1" name version detail row_ label clean_detail
  local -a rows_=()
  mapfile -t rows_ < <(jq -r '.outstanding[] | select(.class == "private_origin_review") | .items[] | [.name, .version, .detail] | @tsv' "${report}")
  for row_ in "${rows_[@]}"; do
    IFS=$'\t' read -r name version detail <<<"${row_}"
    [[ -n "${name}" ]] || continue
    label="$(safe_gate_lane_clean "${name}@${version}")"
    clean_detail="$(safe_gate_lane_clean "${detail}")"
    safe_gate_project_lane_say_extraneous "${report}" "${name}" "${version}"
    safe_gate_project_lane_query "private-registry decision for ${label} was declined; resolve the conflict via safe run private-registry list / remove or retry at a terminal" safe_gate_confirm_infra "${label}" \
      "safe: ${label}: ${clean_detail}." \
      "safe: proceeding installs ${label} for this command only; nothing is recorded and no install allowance is exported (resolve conflicting registrations with safe run private-registry list / remove)." \
      "safe: install ${label} once anyway? [y/N] " || return $?
    printf '%s\t%s\n' "${name}" "${version}" >>"${priv_file}"
  done
  return 0
}

# After a verified publication: the named roots whose outcome the operator confirmed, as the FINAL decision leaves them eligible
# (`confirmed_records`: introduced by this command, named, not resting on a followed authority, in a command nothing excludes),
# are recorded through today's operator-terminal record path (`record-installed`), which the 2026-10-13 ruling makes exportable.
# Only a root the binder reported present is recorded, and the line says what the writer did. $1 audit, $2 scratch, $3 the
# binder's document, $4 the final report.
safe_gate_project_lane_record_confirmed() {
  local audit="$1" scratch="$2" bind="$3" final="$4" targets_json="${5:-[]}" name version token exit_code row_
  local -a rows_=()
  jq -e '(.confirmed_records | type == "array") and (.confirmed_records | length > 0)' "${final}" >/dev/null 2>&1 || return 0
  # the terminal stays the stdin of today's record-installed: no loop here reads its rows from stdin
  mapfile -t rows_ < <(jq -r '.confirmed_records[] | [.name, .version, .token, (.gate_exit | tostring)] | @tsv' "${final}")
  for row_ in "${rows_[@]}"; do
    IFS=$'\t' read -r name version token exit_code <<<"${row_}"
    [[ -n "${name}" ]] || continue
    safe_gate_project_lane_present_for_selection "${bind}" "${name}" "${version}" "${targets_json}" || continue
    safe_gate_project_lane_approve "${audit}" "${scratch}" "${token}" "${exit_code}" "${name}" "${version}" "" '[]' || true
    if [[ "$(safe_gate_project_lane_receipt "${name}" "${version}" | jq -r '.verdict // empty')" == "${token}" ]]; then
      safe_gate_err "safe: project lane: recorded $(safe_gate_lane_clean_controls "${name}@${version}") as ${token} (your confirmation; exportable)"
    else
      safe_gate_err "safe: project lane: the confirmation of $(safe_gate_lane_clean_controls "${name}@${version}") could NOT be recorded as ${token} (the writer left no such receipt)"
    fi
  done
  return 0
}

# Whether the verified tree holds this exact package at any depth (the binder's `verification.present_all`).
safe_gate_project_lane_present_all() { # <bind> <name> <version>
  jq -e --arg n "$2" --arg v "$3" 'any((.verification.present_all // [])[]; .name == $n and .version == $v)' "$1" >/dev/null 2>&1
}

# After a verified publication: the unnamed dependencies whose findings (advisories shown at the prompt, a cooldown wait) the operator
# confirmed, as the FINAL decision lists them (`confirmed_closure_records`), are recorded through `record-installed` as closure
# confirmations: a record of the answer, exported in the signed statement, that a follower's project lane reads for exactly those
# findings and nothing else. Only a dependency the binder reported present in the tree is recorded; the lines say what the writer
# did, and what could not be recorded and why. $1 audit, $2 scratch, $3 the binder's document, $4 the final report.
safe_gate_project_lane_record_closures() {
  local audit="$1" scratch="$2" bind="$3" final="$4" name version advisories wait doc row_ got what_
  local -a rows_=()
  if jq -e '(.skipped_closure_records | type == "array") and (.skipped_closure_records | length > 0)' "${final}" >/dev/null 2>&1; then
    while IFS=$'\t' read -r name version row_; do
      safe_gate_err "safe: project lane: your confirmation of $(safe_gate_lane_clean_controls "${name}@${version}") could NOT be recorded: $(safe_gate_lane_clean "${row_}"); the answer stays local"
    done < <(jq -r '.skipped_closure_records[] | [.name, .version, .reason] | @tsv' "${final}")
  fi
  jq -e '(.confirmed_closure_records | type == "array") and (.confirmed_closure_records | length > 0)' "${final}" >/dev/null 2>&1 || return 0
  mapfile -t rows_ < <(jq -r '.confirmed_closure_records[] | [.name, .version, (.wait | tostring), (.advisories | join(","))] | @tsv' "${final}")
  for row_ in "${rows_[@]}"; do
    # (the list that may be empty is the LAST field: a read splits runs of tabs, so an empty field in the middle would shift the rest)
    IFS=$'\t' read -r name version wait advisories <<<"${row_}"
    [[ -n "${name}" ]] || continue
    if ! safe_gate_project_lane_present_all "${bind}" "${name}" "${version}"; then
      safe_gate_err "safe: project lane: your confirmation of $(safe_gate_lane_clean_controls "${name}@${version}") could NOT be recorded: the verified tree does not hold it; the answer stays local"
      continue
    fi
    doc="${scratch}/closure-${name//\//_}-${version}.json"
    jq -cn --arg n "${name}" --arg v "${version}" --arg a "${advisories}" --argjson w "${wait}" '
      {ecosystem: "npm", package: $n, resolved_versions: [$v], gate_exit: 10, source_identity: "implicit-default", warn_causes: [],
       closure: {advisories: ($a | split(",") | map(select(length > 0))), wait: $w}}' >"${doc}" || continue
    safe_gate_project_lane_as_operator "${audit}" safe_gate_mark_installed "${name}@${version}" npm "${doc}" CLOSURE_TTY_OVERRIDE || true
    got="$(jq -r --arg k "npm:${name}@${version}" --argjson adv "$(jq -cn --arg a "${advisories}" '$a | split(",") | map(select(length > 0))')" --argjson w "${wait}" '
      (.closure_confirmed[$k] // null) as $r
      | if $r != null and (($adv - ($r.advisories // [])) | length) == 0 and ((($w | not)) or $r.wait == true) then "yes" else "no" end' \
      "$(safe_gate_project_lane_operator_root)/install-known.json" 2>/dev/null)" || got=no
    what_="${advisories//,/, }"
    if [[ "${wait}" == true ]]; then what_="${what_:+${what_}; }wait"; fi
    if [[ "${got}" == yes ]]; then
      safe_gate_err "safe: project lane: recorded your confirmation of $(safe_gate_lane_clean_controls "${name}@${version}") (${what_}) for followers' project installs only"
    else
      safe_gate_err "safe: project lane: your confirmation of $(safe_gate_lane_clean_controls "${name}@${version}") could NOT be recorded (the writer left no such record); the answer stays local"
    fi
  done
  return 0
}

# A decision report that is complete and consistent, or nothing: ONE document,
# every member the rendering reads, the exit status the outcome's, and a
# "clear" only when nothing is outstanding anywhere (no class, no coverage gap,
# no uncleared introduced advisory, no malice, a bound graph, a graph baseline),
# and never on a publish time that was not asked for: a reading set aside because
# a block ended the command first (`skipped`) is neither a wait nor missing
# evidence in the decision, so a clear decision that still carries one is refused
# here, whatever path of the lane led to it. The same holds for a bundled entry that
# was not compared with the tarball that carries it.
safe_gate_project_lane_report_ok() {
  jq -e -s --argjson rc "$2" '
    length == 1 and (.[0] | . as $r |
    $r.schema_version == 1
    and ($r.baseline | type == "object") and ($r.outcome | type == "object")
    and ($r.outcome.status | type == "string") and ($r.outcome.exit | type == "number")
    and ($r.difference.added | type == "array") and ($r.difference.removed | type == "array") and ($r.difference.changed | type == "array")
    and ($r.bindability.bound | type == "boolean")
    and ($r.advisories.fixed | type == "array") and ($r.advisories.already_present | type == "array") and ($r.advisories.introduced | type == "array")
    and ($r.malice | type == "array") and ($r.coverage | type == "array") and ($r.classes | type == "array")
    and ($r.cooldown | type == "object") and ($r.cooldown.days | type == "number") and ($r.cooldown.waits | type == "array")
    and ($r.cooldown.waived | type == "array") and ($r.cooldown.missing | type == "array")
    and (($r.extraneous_only // []) | type == "array" and all(.[]; (.name | type == "string") and (.version | type == "string")))
    and ($r.socket | type == "object") and ($r.socket.roots | type == "array")
    and ($r.bundles | type == "object") and all("verified", "refused", "unread", "skipped"; . as $k | $r.bundles[$k] | type == "number")
    and ($r.records | type == "array") and (if $rc == 0 then true else ($r.records | length) == 0 end)
    and ($r.adverse | type == "array") and ($r.wanted | type == "array")
    and ($r.confirmed_closure_records | type == "array") and ($r.skipped_closure_records | type == "array")
    and ($r.outcome.exit == $rc)
    and (($r.outcome.status == "clear") == ($rc == 0))
    and (if $rc == 0 then
           $r.outcome.status == "clear" and $r.bindability.bound
           and ($r.baseline.source == "graph" or $r.baseline.source == "empty")
           and (([$r.classes[] | .class] | sort) == ["adverse_advisory", "blocking_advisory", "malice", "missing_evidence", "socket_root", "wait"]
                or ([$r.classes[] | .class] | sort) == ["adverse_advisory", "blocking_advisory", "malice", "missing_evidence", "private_origin_review", "socket_root", "wait"])
           and ([$r.cooldown.waits[] | select(.cleared | not)] | length) == 0 and (($r.cooldown.missing | length) == 0 or $r.gap_confirmed == true)
           and (($r.cooldown.skipped // 0) == 0)
           and $r.bundles.skipped == 0 and $r.bundles.refused == 0 and ($r.bundles.unread == 0 or $r.gap_confirmed == true)
           and ([$r.classes[] | .outstanding] | add) == 0
           and ([$r.malice[] | select((.overridden // false) | not)] | length) == 0
           and (($r.coverage | length) == 0 or ($r.gap_confirmed == true))
           and ([$r.advisories.introduced[] | select(.class != "below_high" and (.cleared | not))] | length) == 0
         else ($rc == 100 or $rc == 102 or $rc == 104) end))' "$1" >/dev/null 2>&1
}

# Lines carrying uncontrolled child text, printed one per stderr line through
# the lane's credential-redacting cleaner.
safe_gate_err_lines_clean() {
  local line
  while IFS= read -r line; do
    safe_gate_err "$(safe_gate_lane_clean "${line}")"
  done <<<"$1"
}

# The report lines, on stderr, after the decision. Fails when it cannot render.
safe_gate_project_lane_report() {
  local verb="$1" report="$2" evidence="$3" lockfile="$4" lines=""
  # `ci` has no differential: it installs the lockfile's entries as they stand, and its line says that instead of a zero difference
  # (a count that cannot be read gives the line without its number: nothing of the report's own can refuse the command)
  local entries=""
  if [[ "${verb}" == ci ]]; then
    entries="$(jq -r '.graph.occurrences | length' "${scratch}/target-graph.json" 2>/dev/null)" || entries=""
    [[ "${entries}" =~ ^[0-9]+$ ]] || entries=""
  fi
  lines="$(jq -r --arg verb "${verb}" --arg entries "${entries}" '
    def rank: {"critical": 4, "high": 3, "moderate": 2, "low": 1};
    def highest: (map(rank[.] // 0) | max) as $r
      | if $r == null then "none" elif $r == 0 then "unknown" else (["", "low", "moderate", "high", "critical"][$r]) end;
    ([.advisories.introduced[] | select(.class == "below_high")] | length) as $below
    | ([.advisories.introduced[] | select(.class != "below_high")] | length) as $gating
    | (if $verb == "ci" then (if $entries == "" then "safe: project lane: npm ci: ci installs the ones npm selects from the lockfile'"'"'s entries; ci has no differential"
         else "safe: project lane: npm ci: the lockfile holds \($entries) entries and ci installs the ones npm selects from it; ci has no differential" end)
       else "safe: project lane: npm \($verb): \(.difference.added | length) packages added, \(.difference.changed | length) changed, \(.difference.removed | length) removed" end),
      "safe: project lane: advisories: \(.advisories.fixed | length) fixed, \(.advisories.already_present | length) already present (highest: \([.advisories.already_present[].severity] | highest))\(if ([.advisories.already_present[] | select(.exposure_changed)] | length) > 0 then ", exposure changed on \([.advisories.already_present[] | select(.exposure_changed)] | length)" else "" end), \($below) introduced below high\(if $gating > 0 then ", \($gating) introduced at high or above" else "" end)"
  ' "${report}" 2>/dev/null)" && [[ -n "${lines}" ]] || return 1
  printf '%s\n' "${lines}" >&2
  lines="$(jq -r '
    ([.identities[] | select(.coverage == "complete")] | length) as $ok
    | "safe: project lane: evidence: \($ok) of \(.identities | length) identities read completely; blocklist checked by name (\(.blocklist | length) hits)"
  ' "${evidence}" 2>/dev/null)" && [[ -n "${lines}" ]] || return 1
  printf '%s\n' "${lines}" >&2
  # the cooldown: what was judged and what a named security fix waived, and, when there are any, how many publish times could not
  # be read (they are missing evidence: the decision stops on them, or the operator confirmed the command without them)
  lines="$(jq -r '
    .cooldown as $c
    | if $c.days == 0 then "safe: project lane: cooldown: off (install.cooldown_days is 0)"
      elif ($c.skipped // 0) > 0 then "safe: project lane: cooldown: not judged for \($c.skipped) introduced version(s): an established block ended the command before their publish times were read"
      else "safe: project lane: cooldown: \($c.checked) introduced version(s) judged against the \($c.days)-day window (npm'"'"'s release-age filter is set to the same window on the projection)"
        + (if ($c.waived | length) > 0 then "; waived as the security fix it names: " + ([$c.waived[] | "\(.name)@\(.version) (fixes \(.remediates | join(", ")))"] | join(", ")) else "" end)
      end,
      (if ($c.missing | length) > 0 then "safe: project lane: publish times: \($c.missing | length) could not be read, so the cooldown was not judged for them" else empty end)
  ' "${report}" 2>/dev/null)" && [[ -n "${lines}" ]] || return 1
  safe_gate_err_lines_clean "${lines}"
  # Socket: the named roots' results (read from the cache or by one call), nothing for the rest of the graph
  # beyond a blocking result already cached.
  lines="$(jq -r '
    "safe: project lane: socket: \(.socket.roots | length) named root(s) scored"
      + (if (.socket.roots | length) > 0 then " (" + ([.socket.roots[] | "\(.name)@\(.version): \(.outcome)\(if .cached then " (cache)" else "" end)\(if .outcome == "unavailable" then " — " + .line else "" end)"] | join(", ")) + ")" else "" end)
      + "; no other artifact is scored, a blocking result already in the cache counts for any artifact of the target"
      + (if .socket.cache_gap != "" then "; the cache could not be read" else "" end)
  ' "${report}" 2>/dev/null)" && [[ -n "${lines}" ]] || return 1
  safe_gate_err_lines_clean "${lines}"
  # The bundled entries, when the lockfile holds any: compared, or why not.
  lines="$(jq -r '
    .bundles as $b | ($b.verified + $b.refused + $b.unread) as $asked
    | if $b.skipped > 0 then "safe: project lane: bundles: \($b.skipped) bundled entries not compared with the tarballs that carry them: an established block ended the command first"
      elif $asked > 0 then "safe: project lane: bundles: \($b.verified) of \($asked) bundled entries are what the tarball that carries them holds"
        + (if $b.refused > 0 then "; \($b.refused) are not" else "" end) + (if $b.unread > 0 then "; \($b.unread) could not be compared" else "" end)
      else "" end' "${report}" 2>/dev/null)" || return 1
  [[ -z "${lines}" ]] || safe_gate_err "${lines}"
  if jq -e '((.private_artifacts // []) | length) > 0' "${report}" >/dev/null 2>&1; then
    lines="$(jq -r '
      "safe: project lane: private origins: \(.private_artifacts | length) trusted artifact(s) bound to their registered origin (no public evidence read: advisories, Socket, publish dates): "
      + ([.private_artifacts[:10][] | "\(.name)@\(.version) (\(.registries | join(",")), \(.origin))"] | join(", "))
      + (if (.private_artifacts | length) > 10 then ", and \((.private_artifacts | length) - 10) more" else "" end)
    ' "${report}" 2>/dev/null)" || lines=""
    [[ -z "${lines}" ]] || safe_gate_err_lines_clean "${lines}"
  fi
  return 0
}

# The previous tree's own record (npm's hidden lockfile), kept in the scratch before the binder replaces the tree: what the command
# introduced into the tree is read against it. Prints the file's path; "unreadable" when there is a record that cannot be kept (a link,
# a size past the bound, a read that does not end in time); nothing when there is none, or for `ci`, which builds a whole new tree (no
# record means every package is introduced: the one mechanism). The copy is bounded in time and in size.
safe_gate_project_lane_previous_tree() {
  local hidden="${project_dir}/node_modules/.package-lock.json" kept="${scratch}/previous-tree-lock.json"
  [[ "${verb}" != ci ]] || return 0
  [[ -e "${hidden}" || -L "${hidden}" ]] || return 0
  if [[ -f "${hidden}" && ! -L "${hidden}" && ! -L "${project_dir}/node_modules" ]] && command -v timeout >/dev/null 2>&1 \
      && timeout --kill-after=1s 10s head -c 67108865 -- "${hidden}" >"${kept}" 2>/dev/null; then
    printf '%s' "${kept}"
  else
    printf 'unreadable'
  fi
}

# The scripts section's lines, from the core's document on stdin. This function is one jq program and starts nothing else (it holds
# exactly one jq): it is the only place of the lane where the words that run scripts (npm rebuild, npm run) are written, as text for
# the operator (lane lint, R11). It says what is on disk and nothing about what npm would do with it, except the one clause every
# measure agrees on. It takes exactly one document (none, or two, fails the render) and holds every token it prints to its grammar,
# anchored on the whole string (a final newline would split a printed command): a package name, a version, an install path of
# node_modules/<name> steps, an event of a closed list, a host as name@version; every flag is a boolean. One token outside its grammar
# fails the whole render, and nothing of the document is printed. The lines are the operator's to paste into a shell, so they are
# printed as they are (no cleaner): they hold validated tokens and the program's own words only.
safe_gate_project_lane_scripts_lines() {
  jq -rs '
    def bad($why): error("scripts-report: " + $why);
    def nmch: "[A-Za-z0-9~][A-Za-z0-9._~-]*";
    def nm: "(@" + nmch + "/)?" + nmch;
    def ver: "((0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)(-(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?(\\+[0-9A-Za-z-]+(\\.[0-9A-Za-z-]+)*)?|\\?)";
    def wsrel: type == "string" and test("\\A[A-Za-z0-9._~@+-]+(/[A-Za-z0-9._~@+-]+)*\\z") and (split("/") | all(.[]; . != "." and . != ".." and . != "node_modules"));
    def nmchain: test("\\Anode_modules/" + nm + "(/node_modules/" + nm + ")*\\z");
    def okpath: type == "string" and (nmchain or (contains("/node_modules/") and (split("/node_modules/") | (.[0] | wsrel) and (("node_modules/" + (.[1:] | join("/node_modules/"))) | nmchain))));
    def pkgev: ["preinstall", "install", "postinstall"];
    def rootev: ["preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare"];
    def checkpkg:
      if (type == "object"
          and (.path | okpath) and (.rebuild_path | okpath)
          and (.name | type == "string" and test("\\A" + nm + "\\z"))
          and (.version | type == "string" and test("\\A" + ver + "\\z"))
          and ((.host // "") | type == "string" and (. == "" or test("\\A" + nm + "@" + ver + "\\z")))
          and (.gyp | type == "boolean") and (.declared | type == "boolean")
          and (.events | type == "array" and all(.[]; type == "string" and (. as $e | pkgev | index($e) != null))))
      then . else bad("a token outside its grammar") end;
    def checkgroup($total): if (type == "array") and ($total | type == "number") and ($total >= length) then map(checkpkg) else bad("the document is not the report") end;
    def checkroot:
      if (type == "object") and (.gyp | type == "boolean")
         and (.events | type == "array" and all(.[]; type == "string" and (. as $e | rootev | index($e) != null)))
      then . else bad("a token outside its grammar") end;
    def checkmemberroot:
      if (type == "object") and (.rel | wsrel)
         and (.name | type == "string" and test("\\A" + nm + "\\z"))
         and (.gyp | type == "boolean")
         and (.events | type == "array" and all(.[]; type == "string" and (. as $e | rootev | index($e) != null)))
      then . else bad("a token outside its grammar") end;
    (if length == 1 then .[0] else bad("no document or more than one document") end)
    | if (type != "object") or .schema_version != 3 or ((.source // "") | IN("tree", "lockfile") | not) or ((.previous // "") | IN("read", "none", "unreadable") | not)
      then bad("the document is not the report of this version") else . end
    | . as $d | .packages = ($d.packages | checkgroup($d.total)) | .unread = ($d.unread | checkgroup($d.unread_total))
    | (if .root != null then (.root |= checkroot) else . end)
    | (if .member_roots != null then (if (.member_roots | type) == "array" then (.member_roots |= map(checkmemberroot)) else bad("the document is not the report") end) else . end)
    | .packages |= .[:25] | .unread |= .[:25]
    | def lbl: .name + "@" + .version;
      def host: if (.host // "") != "" then "bundled in " + .host else empty end;
      def attrs: [(if (.events | length) > 0 then (.events | join(", ")) else empty end), (if .gyp then "binding.gyp" else empty end), host,
                  (if .declared | not then "not declared by its lockfile entry" else empty end)] | join("; ");
      def more($t; $n): if $t > $n then ", and " + (($t - $n) | tostring) + " more not listed" else "" end;
      def items: .packages | map(lbl + (attrs | if . == "" then "" else " (" + . + ")" end)) | join(", ");
      def paths: .packages | map(.rebuild_path) | unique | map("./" + .) | join(" ");
      def truncated: .total > (.packages | length);
      def runs: .root.events | map("npm run " + . + " --ignore-scripts") | join("; ");
      def found: (.total + .unread_total) > 0;
      (if .total > 0 and .source == "tree" then
         "safe: project lane: install scripts did not run (the lane installs with scripts off): " + (.total | tostring) + " introduced package(s) have install-time scripts or a binding.gyp on disk: " + items + more(.total; (.packages | length))
       elif .total > 0 then
         "safe: project lane: scripts: no tree was published, so nothing was read from disk; the lockfile declares install scripts for " + (.total | tostring) + " package(s)"
         + (if .previous == "read" then " that are new or changed against the installed tree'"'"'s record" else "" end) + ": " + items + more(.total; (.packages | length))
       else empty end),
      (if .unread_total > 0 then
         "safe: project lane: scripts: " + (.unread_total | tostring) + " introduced package(s) could not be read, so nothing is said about their scripts and no command is given for them: " + (.unread | map(lbl) | join(", ")) + more(.unread_total; (.unread | length))
       else empty end),
      (if .source == "tree" and .total > 0 then
         "safe: project lane: scripts: to run them: npm rebuild " + paths + (if truncated then " (the listed packages; npm rebuild with no argument rebuilds every package of the tree, those already present included)" else "" end)
         + "; npm decides what it runs: its own script policy applies, and it can skip a script that a lockfile entry does not declare"
       else empty end),
      (if .previous == "unreadable" and found then
         "safe: project lane: scripts: the previous tree'"'"'s record could not be read, so every package of the tree is counted as introduced"
       else empty end),
      (if .root != null and (.root.events | length) > 0 then
         "safe: project lane: this project'"'"'s own install-time scripts did not run either (" + (.root.events | join(", ")) + "); to run them: " + runs
         + "; an explicitly named script runs whatever npm'"'"'s script policy says and its pre- and post- scripts do not (measured on npm 11.20.0 and 12.2.1, also with ignore-scripts=true in the user configuration)"
       else empty end),
      ((.member_roots // [])[] | . as $m |
        (if (.events | length) > 0 then
           "safe: project lane: workspace member " + $m.rel + " (" + $m.name + ") has install-time scripts that did not run (" + ($m.events | join(", ")) + "); to run them: " + ($m.events | map("npm run " + . + " -w " + $m.rel + " --ignore-scripts") | join("; "))
         else empty end),
        (if .gyp then
           "safe: project lane: workspace member " + $m.rel + " (" + $m.name + ") has a binding.gyp file, which the lane did not build"
         else empty end)),
      (if .root != null and .root.gyp then
         "safe: project lane: this project has a binding.gyp file, which the lane did not build"
       else empty end)'
}

# The scripts section (ticket 1638). The lane runs no lifecycle script; after a verified publication it says which install-time
# scripts the command left unrun, from data only: the judged lockfile and the published tree (safe-core project-scripts), never npm's
# messages and never a question to npm, and it does not say what npm's policy would decide. $1 the verb, $2 tree or lockfile (the
# source: no tree was published for --dry-run and --package-lock-only), $3 the lockfile, $4 the previous tree's record, "unreadable" or
# "", $5 1 when the project's own scripts are asked for (a bare install and ci: the commands for which npm runs them). Reads the run's
# locals (safe_core, project_dir, proj, scratch). Nothing is printed for a command that introduced nothing with scripts. A report that
# cannot be read says so and says what failed (the reader's status, no document, a document of another version, a token outside its
# grammar): it is never an empty section.
safe_gate_project_lane_scripts_report() {
  local verb="$1" source="$2" lockfile="$3" previous="$4" want_root="$5" doc="" rc=0 lines="" why="" line=""
  safe_gate_project_lane_expect scripts
  local -a args=(project-scripts --lock "${lockfile}" --limit 100000)
  [[ "${source}" != tree ]] || args+=(--tree "${project_dir}/node_modules")
  case "${previous}" in
    "") ;;
    unreadable) args+=(--previous-unreadable) ;;
    *) args+=(--previous "${previous}") ;;
  esac
  (( ! want_root )) || args+=(--manifest "${proj}/package.json" --project "${project_dir}")
  if (( ${ws_mode:-0} )); then
    (( want_root )) || args+=(--project "${project_dir}")
    local ws_m
    for ws_m in ${ws_members[@]+"${ws_members[@]}"}; do
      args+=(--member "${ws_m}")
      (( ! want_root )) || args+=(--member-manifest "${ws_m}=${proj}/${ws_m}/package.json")
    done
  fi
  if command -v timeout >/dev/null 2>&1; then
    doc="$(timeout --kill-after=2s 60s "${safe_core}" "${args[@]}" </dev/null 2>/dev/null)" || rc=$?
  else
    rc=127
  fi
  if (( rc == 127 )); then
    why="no timeout utility to bound the reader"
  elif (( rc != 0 )); then
    why="the reader exited ${rc}"
  elif [[ -z "${doc//[[:space:]]/}" ]]; then
    why="the reader printed no document"
  elif ! lines="$(safe_gate_project_lane_scripts_lines <<<"${doc}" 2>"${scratch}/scripts-lines.err")"; then
    why="$(sed -n 's/^jq: error.*scripts-report: \([a-z ]*\).*$/\1/p' "${scratch}/scripts-lines.err" 2>/dev/null | head -n 1)"
    [[ -n "${why}" ]] || why="the document could not be formatted"
  fi
  # the one answer is kept for the report document, whole (the lines are cut at 25 per list by their own text function)
  if (( rc == 0 )) && [[ -n "${doc//[[:space:]]/}" ]]; then { printf '%s\n' "${doc}" >"${scratch}/scripts.json"; } 2>/dev/null || true; fi
  if [[ -n "${why}" ]]; then
    safe_gate_err "safe: project lane: install scripts did not run (the lane installs with scripts off); the report of which packages have them could not be read: ${why}"
    return 0
  fi
  while IFS= read -r line; do
    [[ -z "${line}" ]] || safe_gate_err "${line}"
  done <<<"${lines}"
  return 0
}

# The whole-project scan, as a report (ticket 1639; rule 5 of the differential ruling: "The whole-project scan becomes a report,
# printed after the command and published for asynchronous follow-up; it no longer asks anything at install time"). It runs only after
# a verified publication (a lockfile-only one included), after the project lock is released, bounded in time, and it reads the scan's
# RESULT DOCUMENT, never its output (safe-core project-scan-summary). It decides nothing, asks nothing and never changes the command's
# status: every way it can end is at most four lines, or a code in the document. The scanner is the auditor beside the dispatcher,
# never one an environment variable names. $1 nothing; reads SAFE_GATE_LANE_SCRATCH, SAFE_GATE_LANE_CORE, SAFE_GATE_LANE_FACT_PROJECT.
safe_gate_project_lane_scan_deadline() {
  printf '%s' "$(safe_gate_leash_override 60)"
}

# The lockfile's digest as the scan reads it ("absent" when there is none): taken before the scan and after, so that a lockfile that
# changed under it is said.
safe_gate_project_lane_scan_digest() {
  local file="$1/package-lock.json" sum=""
  local -a bound=()
  [[ -f "${file}" && ! -L "${file}" ]] || { printf 'absent'; return 0; }
  ! command -v timeout >/dev/null 2>&1 || bound=(timeout --kill-after=2s 20s)
  sum="$("${bound[@]}" sha256sum -- "${file}" 2>/dev/null | cut -d' ' -f1)"
  [[ "${sum}" =~ ^[0-9a-f]{64}$ ]] && printf 'sha256:%s' "${sum}" || printf 'unreadable'
}

# The scan's lines, from its summary document on stdin: validated and rendered by `safe-core project-scan-summary --render`
# (internal/projectlane); one token outside the grammar fails the render and the caller says the summary was not readable.
# Nothing the scan wrote as free text is in it.
safe_gate_project_lane_scan_lines() {
  local core="${SAFE_GATE_LANE_CORE:-${SAFE_DIR:-}/safe-core}"
  [[ -x "${core}" ]] || { printf 'scan-report: safe-core is unavailable\n' >&2; return 1; }
  "${core}" project-scan-summary --render
}

# Runs after the lane has ended and its lock is released: the scan, then `safe-core project-scan-summary` assembles scan.json and
# renders the bounded stderr lines. Never fails: the caller's status is what it was.
safe_gate_project_lane_scan_report() {
  local LC_ALL=C dir="${SAFE_GATE_LANE_SCRATCH:-}" core="${SAFE_GATE_LANE_CORE:-}" project="${SAFE_GATE_LANE_FACT_PROJECT:-}" audit="${SAFE_DIR:-}/safe-audit"
  local result="" reason="" rc=0 before="" after="" lines="" line="" core_rc=0 line_count=0 bad_lines=0
  local -a runner=() args=() out_lines=()
  [[ -n "${dir}" && -d "${dir}" && -n "${project}" && -d "${project}" && -x "${core}" ]] || return 0
  result="${dir}/scan-result.json"
  safe_gate_project_lane_expect scan
  before="$(safe_gate_project_lane_scan_digest "${project}")"
  if [[ -n "${SAFE_GATE_LANE_FINISH_SIGNAL:-}" ]]; then
    reason=interrupted
  elif [[ ! -x "${audit}" ]]; then
    reason=no_audit
  elif ! command -v timeout >/dev/null 2>&1; then
    reason=no_timeout
  else
    # The scan runs in the background and the lane WAITS for it, so that a signal is acted on at once: the handler stops the scan and
    # everything it started (timeout puts its command in a process group of its own, which a signal to the lane does not reach: the handler
    # walks the scan's process tree, from this process down, and ends every process of it).
    # --filter-private-npm makes repo-audit filter private npm lockfile entries before osv-scanner/npm-audit/syft while scanning every other
    # ecosystem in the project normally.
    ( cd -- "${project}" && safe_start_node_safe timeout --kill-after=5s "$(safe_gate_project_lane_scan_deadline)s" "${audit}" repo-audit . --deps-only --allow-missing-tools --filter-private-npm --grype-local-db --result-out "${result}" ) </dev/null >/dev/null 2>&1 &
    SAFE_GATE_LANE_SCAN_PID=$!
    while :; do
      wait "${SAFE_GATE_LANE_SCAN_PID}"
      rc=$?
      # a trapped signal interrupts wait with a status above 128 while the scan may still run
      kill -0 "${SAFE_GATE_LANE_SCAN_PID}" 2>/dev/null || break
    done
    SAFE_GATE_LANE_SCAN_PID=
    case "${rc}" in
      0) ;;
      124|137) reason=timeout ;;
      *) reason=failed ;;
    esac
    [[ -z "${SAFE_GATE_LANE_FINISH_SIGNAL:-}" ]] || reason=interrupted
  fi
  after="$(safe_gate_project_lane_scan_digest "${project}")"
  rm -f -- "${dir}/scan.json" 2>/dev/null || true
  ! command -v timeout >/dev/null 2>&1 || runner=(timeout --kill-after=2s 20s)
  args=(--out "${dir}/scan.json" --judged "${dir}/judged.json" --before "${before}" --after "${after}")
  if [[ -z "${reason}" ]]; then
    lines="$("${runner[@]}" "${core}" project-scan-summary --result "${result}" "${args[@]}" </dev/null 2>/dev/null)" || reason=no_result
  fi
  if [[ -n "${reason}" ]]; then
    # The result reader may have timed out after writing its document. Discard
    # it and record the failure independently, including any lockfile change.
    rm -f -- "${dir}/scan.json" 2>/dev/null || true
    lines="$("${runner[@]}" "${core}" project-scan-incomplete --reason "${reason}" "${args[@]}" </dev/null 2>/dev/null)" || core_rc=$?
  fi
  if (( core_rc == 0 )) && [[ -f "${dir}/scan.json" && ! -L "${dir}/scan.json" ]]; then
    if [[ -n "${lines}" ]]; then
      while IFS= read -r line; do
        [[ -n "${line}" ]] || continue
        if [[ "${line}" != "safe: project lane: project scan: "* || "${line}" == *[[:cntrl:]]* ]]; then
          bad_lines=1
          break
        fi
        line_count=$((line_count + 1))
        if (( line_count > 4 )); then
          bad_lines=1
          break
        fi
        out_lines+=("${line}")
      done <<<"${lines}"
    fi
    if (( bad_lines == 0 )); then
      if (( line_count > 0 )); then
        for line in "${out_lines[@]}"; do
          safe_gate_err "${line}"
        done
      fi
      return 0
    fi
    rm -f -- "${dir}/scan.json" 2>/dev/null || true
  fi
  safe_gate_err "safe: project lane: project scan: its summary could not be read; the project's other ecosystems were not reported"
  return 0
}

# A piece of the run the report document is meant to be built from besides the decision, the graph and the digests (bind, scripts, scan):
# said here, so that a piece that is then not there is named as lost in the document, never read as nothing. $1 the piece.
safe_gate_project_lane_expect() {
  { printf '%s\n' "$1" >>"${SAFE_GATE_LANE_SCRATCH:-/nonexistent}/expected"; } 2>/dev/null || true
  return 0
}

# The digests of the lockfile the decision judged and of the baseline it was taken against, noted while the lane holds both (the report
# document names these, never the live project after the unlock). $1 the judged lockfile, $2 the baseline lockfile ("" for none).
safe_gate_project_lane_note_judged() {
  local target="" baseline="none" sum=""
  sum="$(sha256sum -- "$1" 2>/dev/null | cut -d' ' -f1)"
  [[ "${sum}" =~ ^[0-9a-f]{64}$ ]] && target="sha256:${sum}" || target="unreadable"
  if [[ -n "$2" ]]; then
    sum="$(sha256sum -- "$2" 2>/dev/null | cut -d' ' -f1)"
    [[ "${sum}" =~ ^[0-9a-f]{64}$ ]] && baseline="sha256:${sum}" || baseline="unreadable"
  fi
  { printf '{"target":"%s","baseline":"%s"}\n' "${target}" "${baseline}" >"${scratch}/judged.json"; } 2>/dev/null || true
  return 0
}

# The command's report document (ticket 1639): written ONCE, here, by `safe-core project-report write`, after the scan, for every end the
# lane controls at or after the decision (a pass, a refusal, a declined prompt, a failed installation); a command that is killed leaves
# none. The core builds it from the pieces the run left in the scratch and from nothing else, checks the directories it writes in, keeps
# the last 50 of the project and never writes past its size bound. It never changes the command's status: a document that cannot be written
# is one line, before the lane's own last line. Reads SAFE_GATE_LANE_SCRATCH, _CORE and the facts the run noted. $1 the status.
safe_gate_project_lane_report_write() {
  local status="$1" bound="${2:-30}" dir="${SAFE_GATE_LANE_SCRATCH:-}" core="${SAFE_GATE_LANE_CORE:-}" project="${SAFE_GATE_LANE_FACT_PROJECT:-}" data="${SAFE_GATE_LANE_FACT_DATA:-}"
  local published="${SAFE_GATE_LANE_FACT_PUBLISHED:-}" result="" rc=0
  local -a args=() runner=()
  # no decision was made: no document. From here a decision exists, and every way of not writing it is the one line.
  [[ -n "${data}" ]] || return 0
  if [[ ! -x "${core}" || -z "${dir}" || ! -d "${dir}" || -z "${project}" || ! "${status}" =~ ^[0-9]{1,3}$ ]]; then
    safe_gate_err "safe: project lane: the report could not be written in safe's data directory"
    return 0
  fi
  [[ -n "${published}" ]] || published=none
  args=(project-report write --data "${data}" --project "${project}" --scratch "${dir}" --verb "${SAFE_GATE_LANE_FACT_VERB:-}" --status "${status}"
        --version "${SAFE_VERSION:-0}" --published "${published}")
  [[ "${SAFE_GATE_LANE_FACT_DRYRUN:-0}" != 1 ]] || args+=(--dry-run)
  [[ "${SAFE_GATE_LANE_FACT_LOCKONLY:-0}" != 1 ]] || args+=(--lock-only)
  ! command -v timeout >/dev/null 2>&1 || runner=(timeout --kill-after=1s "${bound}s")
  result="$("${runner[@]}" "${core}" "${args[@]}" </dev/null 2>/dev/null)" || rc=$?
  case "${result}" in
    written) ;;
    written-prune-failed) safe_gate_err "safe: project lane: the report was written; older reports of this project could not be removed" ;;
    too-large) safe_gate_err "safe: project lane: the report was not written: it is past its size bound" ;;
    *) safe_gate_err "safe: project lane: the report could not be written in safe's data directory" ;;
  esac
  return 0
}

# The stake and the way out of the first class left, for the final line.
# Prints "<stake>|<todo>".
# The public page of an advisory, from its identifier (the form safe-audit's reports give their advisories), as a jq
# definition for the two places that name a known-malware record: the final line and the operator's terminal. The identifier
# comes from the advisory service: nothing is printed for one that is not a plain identifier.
safe_gate_lane_jq_advisory_url() {
  printf '%s' 'def advisory_url: if (type == "string" and test("^[A-Za-z0-9][A-Za-z0-9-]{0,79}$")) then "https://osv.dev/vulnerability/\(.)" else "" end;'
}

# What a finding's line adds when the judged lockfile holds the artifact it names (every version it names) only in entries marked
# `extraneous` that nothing in the project needs: npm will not install them, and the lane judges them like every entry (ticket 2755).
# The decision proves it (`extraneous_only`). A jq definition for the final line and the operator's prompts; $report is the document.
safe_gate_lane_jq_extraneous_note() {
  printf '%s' 'def extraneous_note($report; $name; $versions):
    if ($versions | length) > 0 and all($versions[]; . as $v | any(($report.extraneous_only // [])[]; .name == $name and .version == $v))
    then " (the lockfile holds it only in extraneous entries, which npm will not install; the lane judges every entry)" else "" end;'
}
# The same for one artifact, as a line of its own at the operator's terminal: $1 the report, $2 name, $3 version.
safe_gate_project_lane_say_extraneous() {
  local note=""
  note="$(jq -r --arg n "$2" --arg v "$3" "$(safe_gate_lane_jq_extraneous_note)"'extraneous_note(.; $n; [$v])' "$1" 2>/dev/null)" || return 0
  [[ -z "${note}" ]] || safe_gate_tty_printf '%s\n' "safe: $(safe_gate_lane_clean "$2@$3")${note}"
}

safe_gate_project_lane_outcome_text() {
  jq -r "$(safe_gate_lane_jq_advisory_url)$(safe_gate_lane_jq_extraneous_note)"'
    def gating($cls): [.advisories.introduced[] | select(.class == $cls and (.cleared | not))];
    def ident($i): "\($i.name)@\($i.versions | join(","))";
    . as $doc | def note($name; $versions): extraneous_note($doc; $name; $versions);
    .outcome as $o
    | if $o.status == "unbound" then
        (.bindability.unbound[0]) as $u
        | "the projected graph holds \(.bindability.unbound | length) entry(ies) safe cannot bind (\($u.name // $u.path)@\($u.version // "?")\(if ($u.alias // "") != "" then " installed as \($u.alias)" else "" end): \($u.reason)\(if ($u.detail // "") != "" then ", " + $u.detail else "" end))\(note($u.name; [$u.version]))|the lane cannot bind this graph, which has no confirmation for one command; the operator can put this project on the one-shot route, a standing decision at their terminal; no file was written"
      elif $o.class == "malice" then
        (.malice[0]) as $m
        | "\(if $m.signal == "blocklist" then "blocklist entry" elif $m.signal == "socket_block" then "Socket BLOCK" elif $m.signal == "private_origin" then "private-origin violation" else "known-malware record" end) on \($m.name)@\($m.versions | join(","))\(if (($m.mounts // []) | length) > 0 then " (the directory name of \($m.mounts | join(", ")))" else "" end) (\(if ($m.id // "") != "" then $m.id + (if $m.signal == "malware_record" and ($m.id | advisory_url) != "" then ", " + ($m.id | advisory_url) else "" end) else $m.reason end))\(note($m.name; $m.versions))\(if (.malice | length) > 1 then " and \((.malice | length) - 1) more" else "" end)|\(if $m.signal == "private_origin" then "configure npm to fetch it from its registered private origin, or run at an operator terminal to type the one-command override (no public evidence is read for it)" else "remove it from the dependency graph; nothing clears malice" end)"
      elif $o.class == "blocking_advisory" then
        (gating("blocking")) as $a
        | "the command introduces a blocking advisory: \(ident($a[0])) carries \($a[0].id) (\($a[0].severity))\(note($a[0].name; $a[0].versions))\(if ($a | length) > 1 then " and \(($a | length) - 1) more" else "" end)|choose a version without it, or run the command at an operator terminal to accept that exact artifact (a local exact approval or a followed advisory override also clears it)"
      elif $o.class == "adverse_advisory" then
        (gating("adverse")) as $a
        | "the command introduces a high-severity advisory: \(ident($a[0])) carries \($a[0].id) (\($a[0].severity))\(note($a[0].name; $a[0].versions))\(if ($a | length) > 1 then " and \(($a | length) - 1) more" else "" end)|choose a version without it, or run the command at an operator terminal to accept that exact artifact (a local exact approval, a followed grant or a followed install allowance also clears it)"
      elif $o.class == "wait" then
        ([.cooldown.waits[] | select(.cleared | not)]) as $w
        | "\($w[0].name)@\($w[0].version) \(if $w[0].bounded then "has no publish time of its own in the registry'"'"'s document (last modified \($w[0].published)), so it may be inside the \(.cooldown.days)-day cooldown; it is certainly old enough on \($w[0].installable)" else "was published \($w[0].published) and is inside the \(.cooldown.days)-day cooldown; it becomes installable on \($w[0].installable)" end)\(if $w[0].enforced then " (it fixes \($w[0].remediates | join(", ")), but install.cooldown_security_fix is enforce)" else "" end)\(note($w[0].name; [$w[0].version]))\(if ($w | length) > 1 then " (and \(($w | length) - 1) more)" else "" end)|retry on or after that date, name an older exact version, or run the command at an operator terminal (a standing acceptance of that exact artifact also clears it)"
      elif $o.class == "socket_root" then
        ([.socket.roots[] | select(.cleared | not)] | (map(select(.exit == $o.exit)) + .)[0]) as $r
        | ([.socket.roots[] | select(.cleared | not)] | length) as $n
        | "\($r.name)@\($r.version): \(
            if $r.outcome == "adverse" then "safe audit verdict WARN (Socket: \($r.line))"
            elif $r.outcome == "rate_limited" then "Socket is rate-limited, so its score is missing"
            elif $r.outcome == "consent_required" then "fresh release inside the Socket window: Socket'"'"'s behavioral check needs the operator'"'"'s consent before it is called"
            elif $r.outcome == "pending" then "the Socket score for the fresh release is still pending, so this install is not all-green"
            else "audit infrastructure is unavailable (not a package finding)" end)\(note($r.name; [$r.version]))\(if $n > 1 then " (and \($n - 1) more named root(s))" else "" end)|\(
            if $r.outcome == "adverse" then "name a version without the finding, or run the command at an operator terminal to answer the lane'"'"'s prompt"
            elif $r.outcome == "unavailable" then "fix the infra (socket login / wait / safe doctor), or run the command at an operator terminal to proceed without it"
            elif $r.outcome == "rate_limited" then "retry once the rate limit clears, or run the command at an operator terminal to approve this command without Socket"
            elif $r.outcome == "pending" then "retry once Socket has scored the release, or run the command at an operator terminal to confirm the pending score"
            else "retry once the release is older than the Socket window, or run the command at an operator terminal to answer the Socket consent prompt" end)"
      elif $o.class == "private_origin_review" then
        ([.private_review[] | select(.confirmed | not)]) as $pr
        | "\($pr[0].name)@\($pr[0].version): \($pr[0].reason)\(note($pr[0].name; [$pr[0].version]))\(if ($pr | length) > 1 then " (and \(($pr | length) - 1) more)" else "" end)|run the command at an operator terminal to confirm once, or resolve the conflicting registrations with safe run private-registry list / remove"
      elif $o.class == "missing_evidence" then
        ([.coverage[] | select((.gap | startswith("publish time not read: ") | not) and (.gap | startswith("socket cache not read") | not) and (.gap | startswith("socket root not tied") | not) and .cause != "bundle")]) as $adv
        | ([.coverage[] | select(.cause == "bundle")]) as $bun
        | ([.coverage[] | select(.gap | startswith("socket cache not read"))]) as $sc
        | ([.coverage[] | select(.gap | startswith("socket root not tied: "))]) as $nt
        | (.cooldown.missing // []) as $pub
        | if ($adv | length) == 0 and ($pub | length) == 0 and ($nt | length) > 0 then
            "\($nt[0].gap | sub("^socket root not tied: "; "")) - the named operand could not be tied to the package npm resolved, so its Socket score was not read\(if ($nt | length) > 1 then " (and \(($nt | length) - 1) more)" else "" end)|name the exact version the lockfile will hold (without build metadata or a spelling npm normalises), then retry"
          elif ($adv | length) == 0 and ($pub | length) == 0 and ($sc | length) > 0 then
            "the Socket cache could not be read (\(.socket.cache_gap)), so a known Socket block cannot be ruled out — audit-infrastructure breakage, not a package finding|fix the Socket cache directory or run safe doctor, then retry"
          elif ($adv | length) == 0 and ($pub | length) == 0 and ($bun | length) > 0 then
            "what the lockfile says \($bun[0].name)@\($bun[0].version) bundles could not be compared with its tarball (\($bun[0].gap | sub("^bundle not read: "; "")))\(note($bun[0].name; [$bun[0].version]))\(if ($bun | length) > 1 then " and \(($bun | length) - 1) more" else "" end) — audit-infrastructure breakage, not a package finding|fix connectivity or retry once the registry answers"
          elif ($adv | length) == 0 and ($pub | length) > 0 then
            "\($pub | length) publish time(s) could not be read, so the cooldown cannot be judged for them (first: \(if $pub[0].name == "" then $pub[0].gap else "\($pub[0].name)@\($pub[0].version): \($pub[0].gap)\(note($pub[0].name; [$pub[0].version]))" end))\(if ($bun | length) > 0 then ", and \($bun | length) bundle(s) could not be compared with their tarball" else "" end) — audit-infrastructure breakage, not a package finding|fix connectivity or retry once the registry answers"
          else
            ($adv[0]) as $c
            | "advisory evidence is missing (\(if $c.name == "" then $c.gap else "\($c.name)@\($c.version): \($c.gap)\(note($c.name; [$c.version]))" end))\(if ($adv | length) > 1 then " and \(($adv | length) - 1) more" else "" end)\(if ($pub | length) > 0 then " and \($pub | length) publish time(s)" else "" end)\(if ($bun | length) > 0 then " and \($bun | length) bundle(s)" else "" end) — audit-infrastructure breakage, not a package finding|fix connectivity or run safe doctor, then retry"
          end
      else "the decision stopped on an unknown class|retry after safe doctor" end
  ' "$1" 2>/dev/null
}

# The project's lock is released (the scratch outlives it: the scan and the document are made from it).
safe_gate_project_lane_unlock() {
  # Only a descriptor this process opened: a validated number.
  if [[ "${SAFE_GATE_LANE_LOCKFD:-}" =~ ^[0-9]+$ ]]; then
    { eval "exec ${SAFE_GATE_LANE_LOCKFD}<&-"; } 2>/dev/null
  fi
  unset SAFE_GATE_LANE_LOCKFD
  return 0
}

safe_gate_project_lane_cleanup() {
  [[ -z "${SAFE_GATE_LANE_SCRATCH:-}" ]] || rm -rf -- "${SAFE_GATE_LANE_SCRATCH}" 2>/dev/null
  safe_gate_project_lane_unlock
  unset SAFE_GATE_LANE_SCRATCH SAFE_GATE_LANE_LOCKFD SAFE_GATE_LANE_NPM SAFE_GATE_LANE_ENV SAFE_GATE_LANE_NODE \
    SAFE_GATE_LANE_NPM_DIR SAFE_GATE_LANE_GIT SAFE_GATE_LANE_REASON SAFE_GATE_LANE_CORE SAFE_GATE_LANE_BIND_PID \
    SAFE_GATE_LANE_SEL SAFE_GATE_LANE_ADMIT_BASELINE SAFE_GATE_LANE_ADMIT_SNAPSHOT SAFE_GATE_LANE_NOGIT SAFE_GATE_LANE_NPM_LAUNCHER SAFE_GATE_LANE_SIGNAL SAFE_GATE_LANE_DEFER SAFE_GATE_LANE_CAP_VERSION SAFE_GATE_LANE_HAS_ALLOW_REMOTE SAFE_GATE_LANE_PROMPT_PID
  return 0
}

# Defense-in-depth last check before any public evidence is requested: verifies
# that no name in the outgoing public evidence or cooldown request matches a
# registered private namespace (exact or case-folded), should safe-core have
# left one in. A hit here is a defect of the lane (audit-infrastructure
# breakage, exit 100), never a project-shape refusal; nothing is asked of a
# public service and nothing is written.
# $1 verb, $2 a JSON document carrying {"names":[...]} of outgoing public names.
safe_gate_project_lane_private_names() {
  local verb="$1" names_doc="$2" d any_store=0 matches="" name
  for d in "$(safe_gate_run_config_dir)"; do
    [[ -s "${d}/private-registries.json" || -s "${d}/private-follow-state.json" ]] && any_store=1
  done
  (( any_store )) || return 0
  if jq -e -s 'any(.[0].names[]; test("[\n\r]"))' "${names_doc}" >/dev/null 2>&1; then
    safe_gate_project_lane_refuse 100 "${verb}" "a public evidence request carries a name that cannot be checked against the private-registry store (audit-infrastructure breakage, not a package finding)" "rerun install.sh and report this defect; nothing was sent to public services"
    return $?
  fi
  # Compare both exact and case-folded spellings so a mixed-case leak cannot pass.
  matches="$(jq -r -s '.[0].names | map(., ascii_downcase) | unique | .[]' "${names_doc}" 2>/dev/null | "${SAFE_GATE_LANE_CORE}" private-trust match-names --ecosystem npm \
    --policy "$(safe_gate_trust_store_file private-registries.json)" \
    --follow-state "$(safe_gate_trust_store_file private-follow-state.json)" \
    --config "$(safe_gate_trust_store_file config.json)" 2>/dev/null)" || matches=""
  if ! safe_gate_lane_one_doc 'type == "array"' "${matches}"; then
    safe_gate_project_lane_refuse_private_store "${verb}"
    return $?
  fi
  if jq -e 'length > 0' <<<"${matches}" >/dev/null 2>&1; then
    name="$(jq -r '.[0].name // .[0].package // empty' <<<"${matches}" 2>/dev/null)"
    name="$(safe_gate_lane_clean "${name}")"
    safe_gate_project_lane_refuse 100 "${verb}" "private name ${name:-a registered name} reached the public evidence request (audit-infrastructure breakage, not a package finding)" "rerun install.sh and report this defect; nothing was sent to public services"
    return $?
  fi
  return 0
}

# After a verified publication, log every trusted private artifact
# (ALLOWED_VIA_PRIVATE_REGISTRY to audit.log and one private_registry JSONL line
# to audit-log.jsonl), plus any one-command private-review confirmation or
# private-origin malice override. $1 report file.
safe_gate_project_lane_log_private() {
  local report="$1" name version origin regs extra jsonl_file="${SAFE_ROOT_AUDIT_DATA:-}/audit-log.jsonl" cause
  [[ -r "${report}" ]] || return 0
  while IFS=$'\t' read -r name version origin regs; do
    [[ -n "${name}" ]] || continue
    extra="registry=${regs} origin=${origin} name=${name} version=${version}"
    safe_gate_audit_log npm "${name}@${version}" "ALLOWED_VIA_PRIVATE_REGISTRY" "${extra}"
    if [[ -n "${SAFE_ROOT_AUDIT_DATA:-}" ]] && mkdir -p -- "${SAFE_ROOT_AUDIT_DATA}" 2>/dev/null; then
      jq -cn --arg ts "$(date -Iseconds)" --arg sv "${SAFE_VERSION:-}" --arg pkg "${name}" --arg v "${version}" \
        --arg origin "${origin}" --arg regs "${regs}" --arg extra "${extra}" \
        '{ts: $ts, event: "private_registry", safe_version: $sv, package: $pkg, ecosystem: "npm",
          resolved_versions: [$v], verdict: "PRIVATE",
          private_registry: {decision: "private_registry_allow", registry_ids: ($regs | split(",")), origin: $origin, audit_extra: $extra}}' \
        >> "${jsonl_file}" 2>/dev/null || true
    fi
  done < <(jq -r '.private_artifacts[]? | [.name, .version, .origin, ((.registries // []) | join(","))] | @tsv' "${report}" 2>/dev/null)
  while IFS=$'\t' read -r name version cause; do
    [[ -n "${name}" ]] || continue
    safe_gate_audit_log npm "${name}@${version}" "PRIVATE_TTY_OVERRIDE" "cause=${cause}"
  done < <(jq -r '.private_review[]? | select(.confirmed == true) | [.name, .version, .cause] | @tsv' "${report}" 2>/dev/null)
  while IFS=$'\t' read -r name version; do
    [[ -n "${name}" ]] || continue
    safe_gate_audit_log npm "${name}@${version}" "BLOCK_TTY_OVERRIDE" "signal=private_origin"
  done < <(jq -r '.malice[]? | select(.signal == "private_origin" and .overridden == true) | .name as $n | .versions[] | [$n, .] | @tsv' "${report}" 2>/dev/null)
  return 0
}

# Validates safe-core beside SAFE_DIR once and sets SAFE_GATE_LANE_CORE (and caller's safe_core).
safe_gate_project_lane_init_core() {
  local verb="$1"
  if [[ -n "${SAFE_GATE_LANE_CORE:-}" ]]; then
    safe_core="${SAFE_GATE_LANE_CORE}"
    return 0
  fi
  safe_core="${SAFE_DIR:-}/safe-core"
  if [[ -z "${SAFE_DIR:-}" || ! -x "${safe_core}" ]]; then
    safe_gate_project_lane_refuse 100 "${verb}" "safe-core is not installed, so the closure cannot be judged" "rerun install.sh"
    return $?
  fi
  if ! safe_core_version="$("${safe_core}" --version 2>/dev/null)" || [[ -z "${SAFE_VERSION:-}" || "${safe_core_version}" != "${SAFE_VERSION}" ]]; then
    safe_gate_project_lane_refuse 100 "${verb}" "safe-core ${safe_core_version:-unreadable} does not match safe ${SAFE_VERSION:-unknown} (audit-infrastructure breakage, not a package finding)" "rerun install.sh"
    return $?
  fi
  SAFE_GATE_LANE_CORE="${safe_core}"
  return 0
}

# Checks every ancestor of project_dir up to `/` (without consulting `.git`,
# matching npm's @npmcli/config loadLocalPrefix). Sets caller locals
# ancestor_manifest_seen and lane_pin_no_workspaces.
# - When no ancestor has a package.json entry, returns 0 immediately (zero extra
#   processes, no pin, nothing changed for projects without ancestor manifests).
# - For a non-workspace project N: skips ancestor shapes npm ignores, evaluates
#   membership via bounded Go snapshot + npm's own @npmcli/map-workspaces, refuses
#   members with the workspace-root line and "cannot tell" ancestors with a true
#   line, and otherwise sets lane_pin_no_workspaces=1 (Layer b) so every npm
#   invocation of the lane carries --no-workspaces.
# - For a workspace root W: keeps 1654's conservative rule (refused whenever any
#   ancestor declares workspaces or cannot be read), with true lines naming why.
safe_gate_project_lane_check_ancestors() {
  local verb="$1" project_dir="$2" dir parent seen
  local -a ancestors=() ancestors_seen=()
  ancestor_manifest_seen=0
  lane_pin_no_workspaces=0

  # The listing keeps what it saw of each entry, through a link when it is one: that it resolves (e), to a
  # regular file (f), that this user may read (r). safe-core reads the entry a moment later, and one reading
  # cannot tell a shape that stands (a dangling link, a manifest nobody may read: npm ignores both) from the
  # same shape held only for the time of the read. The two observations are compared below, and a shape the
  # listing contradicts refuses (ticket 2123, review round 2).
  dir="${project_dir}"
  while [[ "${dir}" != "/" ]]; do
    parent="$(dirname -- "${dir}")"
    dir="${parent}"
    if [[ -e "${dir}/package.json" || -L "${dir}/package.json" ]]; then
      seen=""
      [[ ! -e "${dir}/package.json" ]] || seen+="e"
      [[ ! -f "${dir}/package.json" ]] || seen+="f"
      [[ ! -r "${dir}/package.json" ]] || seen+="r"
      ancestors+=("${dir}")
      ancestors_seen+=("${seen}")
    fi
  done
  (( ${#ancestors[@]} > 0 )) || return 0

  ancestor_manifest_seen=1
  safe_gate_project_lane_init_core "${verb}" || return $?

  local proj_is_ws=0 check_doc="${SAFE_GATE_LANE_SCRATCH}/project-has-ws.json" check_rc=0
  if [[ -f "${project_dir}/package.json" && ! -L "${project_dir}/package.json" ]]; then
    "${SAFE_GATE_LANE_CORE}" project-workspaces --check-only --project "${project_dir}" >"${check_doc}" 2>/dev/null || check_rc=$?
    if (( check_rc == 0 )) && jq -e -s 'length == 1 and (.[0] | .schema_version == 1 and .has_workspaces == true)' "${check_doc}" >/dev/null 2>&1; then
      proj_is_ws=1
    fi
  fi

  local anc_flag="--ancestor"
  (( ! proj_is_ws )) || anc_flag="--strict-ancestor"

  local anc anc_idx=0 anc_snap anc_doc anc_map anc_rc anc_map_rc anc_clean anc_reason anc_detail anc_reason_clean anc_detail_clean anc_code anc_code_clean project_rel
  local anc_seen anc_skipped anc_changed
  local first_ws_nonmember=""
  for anc in "${ancestors[@]}"; do
    anc_idx=$(( anc_idx + 1 ))
    anc_snap="${SAFE_GATE_LANE_SCRATCH}/ancestor-${anc_idx}"
    anc_doc="${SAFE_GATE_LANE_SCRATCH}/ancestor-${anc_idx}.json"
    anc_map="${SAFE_GATE_LANE_SCRATCH}/ancestor-${anc_idx}-map.json"
    anc_clean="$(safe_gate_lane_clean "${anc}")"
    if ! mkdir -m 700 -- "${anc_snap}" 2>/dev/null; then
      safe_gate_project_lane_refuse 100 "${verb}" "cannot prepare ancestor workspace check for ${anc_clean} (audit-infrastructure breakage, not a package finding)" "fix temporary storage and retry"
      return $?
    fi
    anc_rc=0
    "${SAFE_GATE_LANE_CORE}" project-workspaces "${anc_flag}" --project "${anc}" --snapshot-dir "${anc_snap}" >"${anc_doc}" 2>"${SAFE_GATE_LANE_SCRATCH}/ancestor-${anc_idx}.err" || anc_rc=$?
    if (( anc_rc != 0 )) || ! jq -e -s 'length == 1 and (.[0] | .schema_version == 1 and (.ok | type == "boolean") and (.has_workspaces | type == "boolean") and (.candidates | type == "array"))' "${anc_doc}" >/dev/null 2>&1; then
      safe_gate_project_lane_refuse 100 "${verb}" "cannot check ancestor workspace root ${anc_clean} (audit-infrastructure breakage, not a package finding)" "rerun install.sh or run safe doctor, then retry"
      return $?
    fi
    # What the listing saw against what safe-core read. Listed above and not there at the read (the entry, or
    # its directory), or read in a shape the listing contradicts: the entry changed under the check and may be
    # back, or itself again, when npm runs. Never "declares no workspaces", for a workspace root (which carries
    # no pin: review round 1, the root was served and npm wrote above it) as for a project (review round 2: a
    # member was served while the target of the root's linked manifest was away).
    anc_seen="${ancestors_seen[anc_idx - 1]}"
    anc_changed=""
    if jq -e '.ok == false' "${anc_doc}" >/dev/null 2>&1; then
      case "$(jq -r '.detail // ""' "${anc_doc}" 2>/dev/null)" in
        "ancestor package.json vanished during the check") anc_changed="it was there, then gone" ;;
        "ancestor directory vanished during the check") anc_changed="its directory was there, then gone or replaced" ;;
      esac
    elif jq -e '.has_workspaces == false' "${anc_doc}" >/dev/null 2>&1; then
      anc_skipped="$(jq -r '.skipped // ""' "${anc_doc}" 2>/dev/null)"
      case "${anc_skipped}" in
        dangling_symlink | symlink_target_permission)
          [[ -z "${anc_seen}" ]] || anc_changed="its link's target was there, then not" ;;
        symlink_to_non_regular | not_regular)
          [[ "${anc_seen}" != *f* ]] || anc_changed="it was a regular file, then not" ;;
        manifest_permission)
          [[ "${anc_seen}" != *r* ]] || anc_changed="it was readable, then not" ;;
        directory_permission)
          # Not a change for sure: a directory this user may search and not read stands like that, and npm
          # reads the manifest by its path all the same. The lane's reader opens the directory first.
          if [[ "${anc_seen}" == *r* ]]; then
            safe_gate_project_lane_refuse 100 "${verb}" "the lane cannot open ancestor directory ${anc_clean}, whose package.json is readable by its path, so the lane cannot tell whether ${anc_clean} is a workspace root" "give this user read access to ${anc_clean}, move the project outside ${anc_clean}, or put this project on the one-shot route (safe run one-shot-project add)"
            return $?
          fi ;;
        not_json | not_object | no_workspaces_key | falsy_workspaces) ;;
        *)
          # For a project every "declares no workspaces" answer names its reading; one that does not is not
          # an answer the gate knows how to hold against its listing.
          if (( ! proj_is_ws )); then
            safe_gate_project_lane_refuse 100 "${verb}" "cannot check ancestor workspace root ${anc_clean} (audit-infrastructure breakage, not a package finding)" "rerun install.sh or run safe doctor, then retry"
            return $?
          fi ;;
      esac
    fi
    if [[ -n "${anc_changed}" ]]; then
      safe_gate_project_lane_refuse 100 "${verb}" "ancestor manifest ${anc_clean}/package.json changed between the lane's listing and its reading (${anc_changed}), so the lane cannot tell whether ${anc_clean} is a workspace root" "retry the command once nothing is moving or rewriting ${anc_clean} or its package.json"
      return $?
    fi
    if jq -e '.ok == false' "${anc_doc}" >/dev/null 2>&1; then
      anc_reason="$(jq -r '.reason // "workspace_invalid"' "${anc_doc}" 2>/dev/null)"
      anc_detail="$(jq -r '.detail // "invalid workspace configuration"' "${anc_doc}" 2>/dev/null)"
      anc_reason_clean="$(safe_gate_lane_clean "${anc_reason}")"
      anc_detail_clean="$(safe_gate_lane_clean "${anc_detail}")"
      if (( proj_is_ws )); then
        if [[ "${anc_detail}" == "ancestor package.json is a dangling symbolic link" ]]; then
          safe_gate_project_lane_refuse 100 "${verb}" "ancestor manifest ${anc_clean}/package.json is a dangling symbolic link, so the lane cannot verify this workspace root has no workspace ancestor" "remove or repair ${anc_clean}/package.json, or move this workspace outside ${anc_clean}"
          return $?
        elif [[ "${anc_detail}" == "ancestor package.json is a symbolic link" ]]; then
          safe_gate_project_lane_refuse 100 "${verb}" "ancestor manifest ${anc_clean}/package.json is a symbolic link, so the lane cannot verify this workspace root has no workspace ancestor" "replace ${anc_clean}/package.json with a regular file (or remove it), or move this workspace outside ${anc_clean}"
          return $?
        elif [[ "${anc_detail}" == "ancestor package.json is a directory" || "${anc_detail}" == "ancestor package.json is not a regular file" ]]; then
          safe_gate_project_lane_refuse 100 "${verb}" "ancestor manifest ${anc_clean}/package.json is not a regular file (${anc_detail_clean}), so the lane cannot verify this workspace root has no workspace ancestor" "remove or replace ${anc_clean}/package.json, or move this workspace outside ${anc_clean}"
          return $?
        elif [[ "${anc_reason}" == "workspace_cap_exceeded" ]]; then
          safe_gate_project_lane_refuse 100 "${verb}" "cannot tell whether this workspace root is a member of ${anc_clean} (${anc_reason_clean}: ${anc_detail_clean})" "narrow or remove workspaces in ${anc_clean}/package.json, or move this workspace outside ${anc_clean}"
          return $?
        elif [[ "${anc_reason}" == "workspace_malformed" && "${anc_detail}" == "root package.json:"* ]]; then
          safe_gate_project_lane_refuse 100 "${verb}" "ancestor manifest ${anc_clean}/package.json cannot be parsed (${anc_detail_clean}), so the lane cannot verify this workspace root has no workspace ancestor" "fix or remove ${anc_clean}/package.json, or move this workspace outside ${anc_clean}"
          return $?
        elif [[ "${anc_reason}" == "workspace_unreadable" && "${anc_detail}" == "ancestor package.json:"* ]]; then
          safe_gate_project_lane_refuse 100 "${verb}" "ancestor manifest ${anc_clean}/package.json cannot be read (${anc_detail_clean}), so the lane cannot verify this workspace root has no workspace ancestor" "fix permissions on ${anc_clean}/package.json, or move this workspace outside ${anc_clean}"
          return $?
        else
          safe_gate_project_lane_refuse 100 "${verb}" "cannot tell whether this workspace root is a member of ${anc_clean} (${anc_reason_clean}: ${anc_detail_clean})" "fix ${anc_clean}/package.json or the workspace tree under ${anc_clean}, or move this workspace outside ${anc_clean}"
          return $?
        fi
      else
        if [[ "${anc_detail}" == "ancestor package.json is a symbolic link to a regular file" ]]; then
          safe_gate_project_lane_refuse 100 "${verb}" "ancestor manifest ${anc_clean}/package.json is a symbolic link, so the lane cannot tell whether ${anc_clean} is a workspace root" "replace ${anc_clean}/package.json with a regular file, move the project outside ${anc_clean}, or put this project on the one-shot route (safe run one-shot-project add)"
          return $?
        elif [[ "${anc_reason}" == "workspace_cap_exceeded" ]]; then
          safe_gate_project_lane_refuse 100 "${verb}" "cannot tell whether this project is a workspace member of ${anc_clean} (${anc_reason_clean}: ${anc_detail_clean})" "narrow or remove workspaces in ${anc_clean}/package.json, move the project outside ${anc_clean}, or put this project on the one-shot route (safe run one-shot-project add)"
          return $?
        elif [[ "${anc_reason}" == "workspace_malformed" ]]; then
          safe_gate_project_lane_refuse 100 "${verb}" "cannot tell whether this project is a workspace member of ${anc_clean} (${anc_reason_clean}: ${anc_detail_clean})" "fix ${anc_clean}/package.json, or move the project outside ${anc_clean}"
          return $?
        else
          safe_gate_project_lane_refuse 100 "${verb}" "cannot tell whether this project is a workspace member of ${anc_clean} (${anc_reason_clean}: ${anc_detail_clean})" "fix ${anc_clean}/package.json or the workspace tree under ${anc_clean}, move the project outside ${anc_clean}, or put this project on the one-shot route (safe run one-shot-project add)"
          return $?
        fi
      fi
    fi
    if jq -e '.has_workspaces == false' "${anc_doc}" >/dev/null 2>&1; then
      continue
    fi
    # Ancestor declares workspaces: evaluate exact membership with npm's own @npmcli/map-workspaces.
    anc_map_rc=0
    safe_gate_lane_map_workspaces "${anc_snap}" "${anc_map}" || anc_map_rc=$?
    if (( anc_map_rc == 4 )); then
      anc_code="$(jq -r '.error_code // ""' "${anc_map}" 2>/dev/null)"
      anc_code_clean="$(safe_gate_lane_clean "${anc_code}")"
      safe_gate_project_lane_refuse 100 "${verb}" "ancestor workspace root ${anc_clean} was rejected by npm (${anc_code_clean}), so the lane cannot tell whether this project is a member" "fix the workspace configuration or member manifests under ${anc_clean}, or move the project outside ${anc_clean}"
      return $?
    elif (( anc_map_rc != 0 )); then
      safe_gate_project_lane_refuse 100 "${verb}" "cannot check ancestor workspace root ${anc_clean} (audit-infrastructure breakage, not a package finding)" "rerun install.sh or run safe doctor, then retry"
      return $?
    fi
    if ! jq -e --slurpfile disc "${anc_doc}" '
        ([$disc[0].candidates[].path]) as $cands
        | (.members | map(.path) | length == (unique | length))
        and ([.members[].path | . as $p | $cands | index($p) != null] | all)' "${anc_map}" >/dev/null 2>&1; then
      safe_gate_project_lane_refuse 100 "${verb}" "cannot check ancestor workspace root ${anc_clean} (workspace discovery and @npmcli/map-workspaces disagreed; audit-infrastructure breakage, not a package finding)" "retry or report this workspace pattern"
      return $?
    fi
    if [[ "${anc}" == "/" ]]; then
      project_rel="${project_dir#/}"
    else
      project_rel="${project_dir#"${anc}/"}"
    fi
    if jq -e --arg rel "${project_rel}" 'any(.members[]; .path == $rel)' "${anc_map}" >/dev/null 2>&1; then
      safe_gate_project_lane_refuse 100 "${verb}" "a project inside the workspace root ${anc_clean}" "run the command from ${anc_clean} and select the workspace member with -w <member>"
      return $?
    fi
    if (( proj_is_ws )) && [[ -z "${first_ws_nonmember}" ]]; then
      first_ws_nonmember="${anc}"
    fi
  done

  if (( proj_is_ws )) && [[ -n "${first_ws_nonmember}" ]]; then
    local ws_anc_clean
    ws_anc_clean="$(safe_gate_lane_clean "${first_ws_nonmember}")"
    safe_gate_project_lane_refuse 100 "${verb}" "a workspace root under the workspace root ${ws_anc_clean}, outside its members (the lane serves a workspace root only when no directory above it declares workspaces)" "move this workspace outside ${ws_anc_clean}, or remove workspaces from ${ws_anc_clean}/package.json"
    return $?
  fi
  if (( ! proj_is_ws )); then
    lane_pin_no_workspaces=1
  fi
  return 0
}

# The reserved status of the lane's subshell: "hand this command to today's gate". The lane's own
# statuses never take that value (a collision is turned into a plain failure first). A function,
# not a variable: nothing is assigned when the library is sourced, so nothing of the lane can
# replace a value the caller exported.
safe_gate_project_lane_handover_status() {
  printf '253'
}

# The second reserved status: "the selected npm resolves the caller's token to no command at all:
# leave the command to npm, which rejects it". Nothing of the project was touched.
safe_gate_project_lane_unresolved_status() {
  printf '252'
}

# The parent's side of the lane: runs the lane's subshell, forwards a cancellation to it and
# waits for its terminal result, so that a signal sent to the wrapper never leaves the lane (and
# the project lock it holds) running after the caller saw the wrapper end. Returns the status of
# the subshell. Its variables never carry an export attribute, whatever the caller exported.
safe_gate_project_lane_dispatch() {
  local +x lane_pid="" lane_sig="" lane_rc=0 saved_int saved_term saved_hup
  saved_int="$(trap -p INT)"
  saved_term="$(trap -p TERM)"
  saved_hup="$(trap -p HUP)"
  trap 'lane_sig=INT; [[ -z "${lane_pid}" ]] || kill -INT "${lane_pid}" 2>/dev/null' INT
  trap 'lane_sig=TERM; [[ -z "${lane_pid}" ]] || kill -TERM "${lane_pid}" 2>/dev/null' TERM
  trap 'lane_sig=HUP; [[ -z "${lane_pid}" ]] || kill -HUP "${lane_pid}" 2>/dev/null' HUP
  ( safe_gate_project_lane_in_subshell "$@" ) <&0 &
  lane_pid=$!
  # a signal that arrived before the pid was known
  [[ -z "${lane_sig}" ]] || kill "-${lane_sig}" "${lane_pid}" 2>/dev/null
  while :; do
    wait "${lane_pid}"
    lane_rc=$?
    # a trapped signal interrupts wait with a status above 128 while the lane still runs
    kill -0 "${lane_pid}" 2>/dev/null || break
  done
  eval "${saved_int:-trap - INT}"
  eval "${saved_term:-trap - TERM}"
  eval "${saved_hup:-trap - HUP}"
  return "${lane_rc}"
}

# The one path every end the lane handles goes through (ticket 1639): the lock is released, the scan runs when its conditions hold (a
# verified publication, a normal end), the report document is written (its status is the command's PUBLIC status: the reserved
# statuses are normalised here, before the write), and the scratch is freed. A signal before a decision exists writes no document; one
# after it writes one, with the write bounded to two seconds and no scan; one that ends the command after a verified publication says, in
# one line, that the project holds what was judged. $1 the lane's status, $2 normal or signal.
safe_gate_project_lane_finish() {
  local rc="$1" mode="$2" public="$1" bound=30
  SAFE_GATE_LANE_FINISHING=1
  # a command finishing because of a signal has its status already: another signal changes nothing
  [[ "${mode}" != signal ]] || SAFE_GATE_LANE_SETTLED=1
  safe_gate_project_lane_unlock
  if [[ "${mode}" == normal && "${rc}" == 0 && "${SAFE_GATE_LANE_PASS:-0}" == "0" && ( "${SAFE_GATE_LANE_FACT_PUBLISHED:-}" == tree || "${SAFE_GATE_LANE_FACT_PUBLISHED:-}" == lockfile ) ]]; then
    safe_gate_project_lane_scan_report || true
  fi
  if [[ "${SAFE_GATE_LANE_PASS:-0}" == "0" ]]; then
    (( public != $(safe_gate_project_lane_handover_status) && public != $(safe_gate_project_lane_unresolved_status) )) || public=1
    # the command's status is SETTLED here, before the document's writing starts: a signal that came in while the scan ran is the status,
    # and one that comes in after this line changes neither the document nor the process
    SAFE_GATE_LANE_SETTLED=1
    [[ -z "${SAFE_GATE_LANE_FINISH_SIGNAL:-}" ]] || public="${SAFE_GATE_LANE_FINISH_SIGNAL}"
    # a command a signal ends bounds its writer to two seconds, whether the signal came before the finishing started or while the scan ran
    [[ "${mode}" == normal && -z "${SAFE_GATE_LANE_FINISH_SIGNAL:-}" ]] || bound=2
    safe_gate_project_lane_report_write "${public}" "${bound}" || true
    # A signal that ends the command AFTER a verified publication is said, in one line: the project holds what was judged, and a command
    # that ends on a signal with nothing said reads as "nothing was installed".
    if [[ "${mode}" == signal || -n "${SAFE_GATE_LANE_FINISH_SIGNAL:-}" ]]; then
      case "${SAFE_GATE_LANE_FACT_PUBLISHED:-}" in
        tree) safe_gate_err "safe: project lane: interrupted after publication: the judged tree, package.json and package-lock.json are in the project" ;;
        lockfile) safe_gate_err "safe: project lane: interrupted after publication: the judged package.json and package-lock.json are in the project; no tree was installed" ;;
      esac
    fi
  fi
  SAFE_GATE_LANE_SETTLED=1
  safe_gate_project_lane_cleanup
  return 0
}

# Entry, run in a subshell by safe_gate_npm_like. Exits with the command's status, or with the
# reserved hand-over status when the lane sent the command to today's gate.
safe_gate_project_lane_in_subshell() {
  local rc=0 lane_ask_out="" lane_ask_rc=0 prompted=0 read_failed=0 decline_text="" scratch=""
  safe_gate_lane_discard_inherited
  SAFE_GATE_LANE_PASS=0
  SAFE_GATE_LANE_SCRATCH=""
  SAFE_GATE_LANE_SIGNAL=""
  SAFE_GATE_LANE_BIND_PID=""
  SAFE_GATE_LANE_PROMPT_PID=""
  SAFE_GATE_LANE_PHASE=routing
  SAFE_GATE_LANE_CONFIG_NEVER=0
  SAFE_GATE_LANE_FACT_PUBLISHED=
  SAFE_GATE_LANE_FACT_PROJECT=
  SAFE_GATE_LANE_FACT_VERB=
  SAFE_GATE_LANE_FACT_DRYRUN=0
  SAFE_GATE_LANE_FACT_LOCKONLY=0
  SAFE_GATE_LANE_FACT_DATA=
  SAFE_GATE_LANE_FINISHING=0
  SAFE_GATE_LANE_FINISH_SIGNAL=
  SAFE_GATE_LANE_SETTLED=0
  SAFE_GATE_LANE_SIGNAL_STATUS=
  SAFE_GATE_LANE_SCAN_PID=
  SAFE_GATE_LANE_ARGS=("$@")
  SAFE_GATE_LANE_REFUSAL_CODE=""
  SAFE_GATE_LANE_REFUSAL_MARK=0
  # Until the binder is started a signal ends the command (the project is untouched);
  # from before it starts until its report is delivered the handler only records and
  # forwards (see safe_gate_lane_signal). The traps stay until the very end: the operator may be asked at the top level.
  trap 'safe_gate_lane_signal INT 130' INT
  trap 'safe_gate_lane_signal TERM 143' TERM
  trap 'safe_gate_lane_signal HUP 129' HUP
  safe_gate_project_lane_run "$@" || rc=$?
  # the lane has ended: one path frees the lock, scans, writes the report and frees the scratch (see safe_gate_project_lane_finish)
  safe_gate_project_lane_finish "${rc}" normal
  if [[ -n "${SAFE_GATE_LANE_FINISH_SIGNAL:-}" ]]; then
    trap - INT TERM HUP
    exit "${SAFE_GATE_LANE_FINISH_SIGNAL}"
  fi
  if (( rc != 0 )) && [[ "${SAFE_GATE_LANE_PASS:-0}" == "0" ]]; then
    safe_gate_project_lane_conclude "$@" || rc=$?
  fi
  trap - INT TERM HUP
  if [[ "${SAFE_GATE_LANE_PASS:-0}" == "1" ]]; then
    exit "$(safe_gate_project_lane_handover_status)"
  elif [[ "${SAFE_GATE_LANE_PASS:-0}" == "2" ]]; then
    exit "$(safe_gate_project_lane_unresolved_status)"
  fi
  (( rc != $(safe_gate_project_lane_handover_status) && rc != $(safe_gate_project_lane_unresolved_status) )) || rc=1
  exit "${rc}"
}

# A process and every descendant of it, ended (a prompt child, the writer it runs, the terminal read of that writer).
safe_gate_lane_kill_tree() {
  local pid="$1" child
  for child in $(pgrep -P "${pid}" 2>/dev/null); do
    safe_gate_lane_kill_tree "${child}"
  done
  kill -KILL "${pid}" 2>/dev/null
  return 0
}

# $1 the signal, $2 the status of ending the command. Before the binder has been
# started: clean up and end. Once it is being started or runs: record the signal
# and forward it to the binder; the lane then waits for its report.
safe_gate_lane_signal() {
  SAFE_GATE_LANE_SIGNAL="$1"
  SAFE_GATE_LANE_SIGNAL_STATUS="$2"
  # a prompt is ended and reaped BEFORE the cancellation completes: the lock is then free and nothing is left asking
  if [[ "${SAFE_GATE_LANE_PROMPT_PID:-}" =~ ^[0-9]+$ ]]; then
    safe_gate_lane_kill_tree "${SAFE_GATE_LANE_PROMPT_PID}"
    wait "${SAFE_GATE_LANE_PROMPT_PID}" 2>/dev/null
    SAFE_GATE_LANE_PROMPT_PID=""
  fi
  if [[ "${SAFE_GATE_LANE_DEFER:-0}" == "1" ]]; then
    [[ ! "${SAFE_GATE_LANE_BIND_PID:-}" =~ ^[0-9]+$ ]] || kill "-$1" "${SAFE_GATE_LANE_BIND_PID}" 2>/dev/null
    return 0
  fi
  # the lane is already finishing: once the command's status is settled (the document's writing has started) a signal changes nothing;
  # before that it is noted, the scan (and what it started) is stopped at once, and the command ends with the signal's status
  if [[ "${SAFE_GATE_LANE_FINISHING:-0}" == "1" ]]; then
    [[ "${SAFE_GATE_LANE_SETTLED:-0}" == "1" ]] && return 0
    SAFE_GATE_LANE_FINISH_SIGNAL="$2"
    [[ ! "${SAFE_GATE_LANE_SCAN_PID:-}" =~ ^[0-9]+$ ]] || safe_gate_lane_kill_tree "${SAFE_GATE_LANE_SCAN_PID}"
    return 0
  fi
  safe_gate_project_lane_finish "$2" signal
  exit "$2"
}

# A signal that came in while the binder ran and that the binder did not carry (it published all the same) is acted on when the deferral
# ends: the command ends with it.
safe_gate_lane_replay_signal() {
  [[ -n "${SAFE_GATE_LANE_SIGNAL_STATUS:-}" ]] || return 0
  safe_gate_lane_signal "${SAFE_GATE_LANE_SIGNAL}" "${SAFE_GATE_LANE_SIGNAL_STATUS}"
}

# Shared check for safe's private lane storage (ticket 2831, F3):
#   $1 = create   -> establishes the directory (mkdir -p -m 700, chmod 700) and verifies it
#   $1 = readonly -> creates and changes nothing; judges what exists as the lane does
#                    (real directory, never a link, owned by the user) and checks whether
#                    a missing path can be created under its nearest existing ancestor.
safe_gate_lane_private_dir_verify() {
  local mode="$1" path="$2" uid=""
  uid="$(id -u 2>/dev/null)" || return 1
  [[ ! -L "${path}" ]] || return 1
  if [[ "${mode}" == "create" ]]; then
    mkdir -p -m 700 -- "${path}" 2>/dev/null || return 1
    [[ -d "${path}" && ! -L "${path}" ]] || return 1
    [[ "$(stat -c '%u' -- "${path}" 2>/dev/null)" == "${uid}" ]] || return 1
    chmod 700 -- "${path}" 2>/dev/null || return 1
    [[ "$(stat -c '%a' -- "${path}" 2>/dev/null)" == "700" ]]
    return $?
  fi
  if [[ -e "${path}" || -L "${path}" ]]; then
    [[ -d "${path}" && ! -L "${path}" ]] || return 1
    [[ "$(stat -c '%u' -- "${path}" 2>/dev/null)" == "${uid}" ]] || return 1
    return 0
  fi
  local anc="${path%/*}"
  [[ -n "${anc}" ]] || anc="/"
  while [[ ! -e "${anc}" && ! -L "${anc}" && "${anc}" != "/" ]]; do
    anc="${anc%/*}"
    [[ -n "${anc}" ]] || anc="/"
  done
  [[ -d "${anc}" && ! -L "${anc}" && -w "${anc}" && -x "${anc}" ]]
}

# Private storage of safe's own, outside the project, checked before use: a real
# directory (never a link), the user's, closed to group and others.
safe_gate_lane_private_dir() {
  safe_gate_lane_private_dir_verify create "$1"
}

# Checks (mode=readonly) or establishes (mode=create) safe's private lane
# storage (data_root and its four project-lane directories). Both the lane
# runner and the readiness reading call this one function (ticket 2831, F3).
safe_gate_lane_storage_check() {
  local mode="$1" data_root="${2:-}"
  if [[ -z "${data_root}" ]]; then
    data_root="$(realpath -m -- "${SAFE_ROOT_DATA:-}" 2>/dev/null)" || data_root=""
  fi
  [[ "${data_root}" == /* ]] || return 1
  local lane_dir="${data_root}/project-lane"
  [[ ! -L "${data_root}" ]] || return 1
  safe_gate_lane_private_dir_verify "${mode}" "${lane_dir}" \
    && safe_gate_lane_private_dir_verify "${mode}" "${lane_dir}/npm-cache" \
    && safe_gate_lane_private_dir_verify "${mode}" "${lane_dir}/npm-logs" \
    && safe_gate_lane_private_dir_verify "${mode}" "${lane_dir}/state"
}

# True when a path is, or lies inside, the project directory.
safe_gate_lane_inside() {
  local path="$1" project_dir="$2" resolved
  resolved="$(realpath -m -- "${path}" 2>/dev/null)" || return 0
  [[ "${resolved}" == "${project_dir}" || "${resolved}" == "${project_dir}/"* ]]
}

# The operator-level destinations found in the environment (cache, logs, prefix,
# user and global configuration files, in either case), checked as strings,
# without npm: none may lie inside the project. A relative one is relative to the
# project, where the command runs. Prints the name of the first that does.
# An empty project directory means no project is judged (the readiness reading of
# `safe doctor`): only the plain-absolute-path rule applies then. The lane always
# passes its project directory.
safe_gate_lane_env_destinations() {
  local project_dir="$1" all=0 name key value found=0
  [[ "${2:-}" != "--all" ]] || all=1
  while IFS= read -r name; do
    key="${name,,}"
    key="${key//-/_}"
    case "${key}" in
      npm_config_cache|npm_config_logs_dir|npm_config_prefix|npm_config_userconfig|npm_config_globalconfig) ;;
      *) continue ;;
    esac
    value="$(safe_caller_val "${name}")"
    # npm skips an empty value; it trims every other one and resolves it ($HOME for
    # `~/`, interpolation, the current directory for a relative one). Only a plain
    # absolute path is accepted, and it must not lie inside the project.
    [[ -n "${value}" ]] || continue
    value="${value#"${value%%[![:space:]]*}"}"
    value="${value%"${value##*[![:space:]]}"}"
    if [[ ! "${value}" =~ ^/[^[:cntrl:]\$\{\}]*$ ]] || ! LC_ALL=C grep -q -- '^[ -~]*$' <<<"${value}" \
        || { [[ -n "${project_dir}" ]] && safe_gate_lane_inside "${value}" "${project_dir}"; }; then
      if (( all )); then
        printf '%s\n' "${name}"
        found=1
      else
        printf '%s' "${name}"
        return 0
      fi
    fi
  done < <(safe_caller_names)
  (( found ))
}

# The environment variables, besides npm_config_* and the home directory, from which npm's
# configuration loader (@npmcli/config, read in the npm versions the lane supports) selects WHERE it
# reads configuration from: PREFIX picks the global prefix, hence the global npmrc (etc/npmrc), and
# DESTDIR is prepended to it. The lane runs npm with a replaced environment, so a value of one of them
# would be dropped silently and every probe would agree on a configuration the caller's own command
# does not have (a global npmrc setting omit=dev, say). They refuse by name instead. Prints the name
# of the first one that is exported with a value (or all matches, one per line, with --all).
safe_gate_lane_env_selectors() {
  local all=0 sel found=0
  [[ "${1:-}" != "--all" ]] || all=1
  while IFS= read -r sel; do
    if [[ -n "$(safe_caller_val "${sel}")" ]]; then
      if (( all )); then
        printf '%s\n' "${sel}"
        found=1
      else
        printf '%s' "${sel}"
        return 0
      fi
    fi
  done < <(safe_gate_npm_config_env_selectors)
  (( found ))
}

# True when the project directory lies inside (or is) a directory of safe's own.
safe_gate_lane_project_inside() {
  local project_dir="$1" dir="$2" resolved_dir resolved_project
  resolved_dir="$(realpath -m -- "${dir}" 2>/dev/null)" || return 0
  resolved_project="$(realpath -m -- "${project_dir}" 2>/dev/null)" || return 0
  [[ "${resolved_project}" == "${resolved_dir}" || "${resolved_project}" == "${resolved_dir}/"* ]]
}

# A copy that is checked: the lane never goes on with a file that did not arrive.
safe_gate_lane_cp() {
  cp -- "$1" "$2" 2>/dev/null && cmp -s -- "$1" "$2"
}

# Runs a reused guard with its stderr kept at the lane's boundary: what reaches
# the terminal is cleaned, line by line (the guards print project-derived text).
safe_gate_lane_guard() {
  local rc=0
  "$@" 2>"${SAFE_GATE_LANE_SCRATCH}/guard.err" || rc=$?
  safe_gate_lane_render "${SAFE_GATE_LANE_SCRATCH}/guard.err"
  return "${rc}"
}

# One JSON document, of the given jq test, or nothing.
safe_gate_lane_one_doc() {
  local test="$1" text="$2"
  jq -e -s "length == 1 and (.[0] | ${test})" <<<"${text}" >/dev/null 2>&1
}

# The cooldown's readings as MISSING: a releases document with every identity of the request missing, for a reader
# that failed or whose document could not be read. $1 the request, $2 the cause, $3 the document to write.
safe_gate_project_lane_releases_missing() {
  jq -c --arg cause "$2" --arg status "${4:-missing}" '. as $r | {schema_version: 1, now: (now | todate), policy: $r.policy,
      identities: (if $r.policy.cooldown_days > 0 then [$r.identities[] | . as $i
        | {name, version, host, root: ([$r.roots[] | select(.name == $i.name and .version == $i.version)] | length > 0),
           status: $status, published: "", gap: ("the publish time could not be read (" + $cause + ")")}] else [] end)}' "$1" >"$3" 2>/dev/null
}

# Workspace selection environment variables (`npm_config_workspace`, `npm_config_workspaces`,
# `npm_config_include_workspace_root`, any case or hyphen/underscore spelling): refused by name
# before npm runs, because npm config list fails with ENOWORKSPACES when one is set and workspace
# selection must come from the command line. Kept separate from safe_gate_lane_env_selectors.
safe_gate_lane_env_workspace_selector() {
  local all=0 name key found=0
  [[ "${1:-}" != "--all" ]] || all=1
  while IFS= read -r name; do
    key="${name,,}"
    key="${key//-/_}"
    case "${key}" in
      npm_config_workspace|npm_config_workspaces|npm_config_include_workspace_root)
        if [[ -n "$(safe_caller_val "${name}")" ]]; then
          if (( all )); then
            printf '%s\n' "${name}"
            found=1
          else
            printf '%s' "${name}"
            return 0
          fi
        fi
        ;;
    esac
  done < <(safe_caller_names)
  (( found ))
}

# Single jq definition of ValidWorkspaceRel (matches internal/projectlane/workspaces.go:ValidWorkspaceRel).
# Written without ^/$ regex anchors (jq's $ matches before a trailing newline): a segment is valid iff it is
# non-empty, does not start with '-', holds no character outside [A-Za-z0-9._@+~-], and is not a reserved name.
safe_gate_project_lane_ws_rel_jq_def() {
  printf '%s' '
    def valid_ws_rel:
      type == "string" and length > 0
      and (startswith("/") | not) and (endswith("/") | not)
      and (split("/") | to_entries | all(
        (.value | length > 0)
        and (.value | startswith("-") | not)
        and (.value | test("[^A-Za-z0-9._@+~-]") | not)
        and .value != "." and .value != ".." and .value != "node_modules" and .value != ".git"
        and (if .key == 0 then (.value | startswith(".safe-bind-") | not) else true end)
      ));'
}

# Prints valid relative workspace member paths targeted by top-level link entries in $1 (a lockfile)
# that are NOT in $2 (JSON array of current workspace member paths). Used to admit an older lockfile
# when a member was removed from workspaces and to warn about its untouched <member>/node_modules.
safe_gate_project_lane_dropped_members() {
  local lockfile="$1" current_json="$2"
  [[ -f "${lockfile}" ]] || return 0
  jq -r --argjson cur "${current_json}" "$(safe_gate_project_lane_ws_rel_jq_def)"'
    (.packages // {}) as $p
    | [ $p | to_entries[]
        | select(.key | test("^node_modules/(@[^/]+/)?[^/]+$"))
        | select(.value | type == "object" and .link == true and (.resolved | type == "string") and (.resolved | length > 0))
        | .value.resolved
        | select(. as $r | ($p[$r] | type == "object")
            and ($r | valid_ws_rel)
            and ($cur | index($r) == null)) ]
    | unique | .[]' "${lockfile}" 2>/dev/null || true
}

# Copies each workspace member's snapshotted package.json from $1 into $2.
safe_gate_project_lane_copy_ws_manifests() {
  local src="$1" dst="$2" m
  shift 2
  for m in "$@"; do
    mkdir -p -- "${dst}/${m}" 2>/dev/null || return 1
    safe_gate_lane_cp "${src}/${m}/package.json" "${dst}/${m}/package.json" || return 1
  done
  return 0
}

safe_gate_project_lane_run() {
  local subcommand="${SAFE_GATE_SUBCMD}" verb="" lane_sub="" arg="" value="" first=1 dry_run=0
  local project_dir="" scratch="" snap="" proj="" frozen="" rc=0 safe_core="" safe_core_version="" lock_only=0 lane_audit=""
  local state_dir="" data_root="${SAFE_ROOT_DATA}"
  local -a specs=() carry=() proj_args=() frozen_args=() orig_args=("$@")
  local -a compat_reasons=() compat_cause_start=() compat_cause_count=() compat_cause_files=()
  local npmrc_unadmitted=0 has_save_flag=0
  local ws_mode=0 ws_any_flag=0 ws_all=0 ws_none=0 ws_include_root=0 ws_exclude_root=0
  local ancestor_manifest_seen=0 lane_pin_no_workspaces=0
  local -a pin_args=()
  local -a ws_selected_raw=() ws_cli_args=() ws_members=() ws_member_flags=() ws_member_bins=()
  local -a ws_selected_members=() ws_selected_roots=() ws_dropped_members=()
  local -A ws_member_name=() ws_member_sha=()
  local ws_members_json="[]" ws_tie_targets_json="[]"
  local read_failed=0 lane_ask_rc=0 prompted=0 gap_confirmed=0 evidence_read_at="${SECONDS}" decline_text="" late_unread=0 late_rc=0

  verb="$(safe_gate_npm_canonical_command "${subcommand}")" || verb="${subcommand}"
  lane_sub="${verb} [lane: project]"

  # --- 0. global mode, from the arguments alone ---------------------------------
  # No npm run decides the route. A command is today's gate's (global) only when its arguments
  # say so in the plain form, -g or --global with no value, by the predicate today's gate uses for
  # its own global branch. Every other spelling that selects or negates global mode refuses, with
  # the plain form as the way out. Global mode that comes from configuration is refused with the
  # other settings the lane cannot carry (the effective configuration audit).
  local -a before_terminator=()
  local plain_global=0
  for arg in "$@"; do
    [[ "${arg}" != "--" ]] || break
    before_terminator+=("${arg}")
  done
  arg=""
  if (( ${#before_terminator[@]} )) && safe_gate_npm_global_true "${before_terminator[@]}"; then
    plain_global=1
  fi
  # The physical directory is captured, and the operator's standing decision looked up, BEFORE every lane-specific refusal (the
  # spelled-global guards below included); plain global dispatch stays first (it never consults a pin).
  # The physical path is captured byte for byte: command substitution strips EVERY trailing
  # newline, which could turn a directory into its sibling. One newline (the one pwd adds) is
  # removed; a path with another newline in it cannot be captured exactly and refuses, before
  # anything is opened, locked or recorded.
  if (( ! plain_global )); then
    if ! project_dir="$(cd -- "." 2>/dev/null && pwd -P && printf x)"; then
      safe_gate_project_lane_refuse 100 "${verb}" "the project directory cannot be read" "retry from the project root"
      return $?
    fi
    project_dir="${project_dir%x}"
    project_dir="${project_dir%$'\n'}"
    if [[ "${project_dir}" == *$'\n'* ]]; then
      safe_gate_project_lane_refuse 100 "${verb}" "the project's path contains a newline, so it cannot be captured exactly (it could name a sibling directory)" "run the command from a directory whose path has no newline"
      return $?
    fi
  fi
  # the project's physical path, for what is made of the command at its end (the scan; ticket 1639)
  [[ -z "${project_dir}" ]] || SAFE_GATE_LANE_FACT_PROJECT="${project_dir}"
  if (( ! plain_global )) && safe_gate_project_lane_pin_route "${verb}" "$@"; then
    safe_gate_project_lane_oneshot "${verb}" "the operator put this project on the one-shot route (safe run one-shot-project list)"
    return $?
  fi
  local global_arg="" global_next=""
  for arg in "$@"; do
    [[ "${arg}" != "--" ]] || break
    if [[ -n "${global_next}" ]]; then
      if [[ "${arg}" == "true" || "${arg}" == "false" ]]; then
        safe_gate_project_lane_unsupported_kind command_form "${verb}" "${global_next} followed by a separate value (${arg}); use the plain form -g or --global"
        return $?
      fi
      global_next=""
    fi
    case "${arg}" in
      -g|--global) global_next="${arg}" ;;
      -g=*|--global=*|--no-global|--no-global=*|--location|--location=*|--no-location|--no-location=*)
        safe_gate_project_lane_unsupported_kind command_form "${verb}" "the option ${arg%%=*}, which selects or negates global mode in a form the lane cannot carry; use the plain form -g or --global for a global command"
        return $?
        ;;
    esac
  done
  if (( plain_global )); then
    safe_gate_project_lane_hand_over_silent
    return $?
  fi

  # --- 1. route: the runtime, then npm's own word on global --------------------
  # safe's own storage, and the scratch, are outside the project: nothing of
  # ours is ever written into it before publication.
  # Checked in both directions: the lane's directory inside the project, or the
  # project inside the lane's directory, would write into the project.
  # safe's own storage paths are made canonical and absolute once, here, and used as such
  # everywhere (a relative path would mean different directories in different phases).
  data_root="$(realpath -m -- "${data_root}" 2>/dev/null)" || data_root=""
  local tmp_root
  tmp_root="$(realpath -m -- "${TMPDIR:-/tmp}" 2>/dev/null)" || tmp_root=""
  if [[ "${data_root}" != /* || "${tmp_root}" != /* ]]; then
    safe_gate_project_lane_refuse 100 "${verb}" "safe's data or temporary directory cannot be made absolute" "give TMPDIR an absolute path (the data root is the roots record's: re-run install.sh with an absolute --data-dir if it is not) and retry"
    return $?
  fi
  local lane_dir="${data_root}/project-lane"
  if safe_gate_lane_inside "${data_root}" "${project_dir}" || safe_gate_lane_inside "${tmp_root}" "${project_dir}" \
      || safe_gate_lane_project_inside "${project_dir}" "${lane_dir}" || safe_gate_lane_project_inside "${project_dir}" "${tmp_root}/safe-gate-project-lane."; then
    safe_gate_project_lane_refuse 100 "${verb}" "safe's data directory or the temporary directory overlaps the project, where the lane writes nothing before publication" "run it from a project that is not inside the data root of the roots record, and set TMPDIR outside the project, then retry"
    return $?
  fi
  # Configuration-file selectors and destination options in the caller's arguments would
  # make npm read or write a path the caller names before anything is admitted: they
  # refuse here, at the shell, before any npm run (an option after `--` is an operand).
  local prev="" cfg_arg
  for cfg_arg in "$@"; do
    [[ "${cfg_arg}" != "--" ]] || break
    case "${cfg_arg}" in
      --userconfig|--userconfig=*|--globalconfig|--globalconfig=*)
        # a configuration file npm would read at start-up: never confirmable
        safe_gate_project_lane_unsupported "${verb}" "the option ${cfg_arg%%=*}, which selects a configuration file npm reads at start-up"
        return $?
        ;;
      --cache|--cache=*|--logs-dir|--logs-dir=*)
        safe_gate_project_lane_unsupported "${verb}" "the option ${cfg_arg%%=*}, which selects a storage destination"
        return $?
        ;;
    esac
  done
  # Variables npm's configuration loader selects its configuration files by: refused by name,
  # before the environment is replaced (safe_gate_lane_env_selectors).
  if value="$(safe_gate_lane_env_selectors)"; then
    safe_gate_project_lane_unsupported "${verb}" "the environment variable ${value}, which selects where npm reads its configuration from and would be dropped from the environment the lane gives npm; unset it and retry"
    return $?
  fi
  if value="$(safe_gate_lane_env_workspace_selector)"; then
    safe_gate_project_lane_unsupported_kind command_form "${verb}" "a workspace selection set by environment variable ${value} (unset it and pass -w or --workspaces on the command line)"
    return $?
  fi
  # The operator-level destinations of npm in the environment are checked as
  # strings, without npm, before the first npm run.
  if value="$(safe_gate_lane_env_destinations "${project_dir}")"; then
    safe_gate_project_lane_unsupported "${verb}" "the environment setting ${value}, which points into the project where npm would write before publication"
    return $?
  fi
  rc=0
  safe_gate_lane_resolve_runtime "${project_dir}" || rc=$?
  if (( rc == 1 )); then
    safe_gate_err "safe: gate: npm: command not found (no non-wrapper npm on PATH, or none that answers in this project)"
    return 127
  elif (( rc != 0 )); then
    # A launcher the lane cannot follow: its provenance cannot be established (which npm, which
    # Node, from which search path), so the command refuses with the lane's line rather than
    # going to today's gate.
    safe_gate_project_lane_unsupported "${verb}" "${SAFE_GATE_LANE_REASON}"
    return $?
  fi
  if ! safe_gate_lane_build_env; then
    safe_gate_project_lane_unsupported "${verb}" "the environment (${SAFE_GATE_LANE_REASON})"
    return $?
  fi
  # safe's own storage, established private and outside the project before the
  # first npm run: npm's cache and logs live there for every phase.
  if ! safe_gate_lane_storage_check create "${data_root}"; then
    safe_gate_project_lane_refuse 100 "${verb}" "safe's lane storage cannot be established as private (audit-infrastructure breakage, not a package finding)" "fix the safe data directory and retry — safe doctor"
    return $?
  fi
  # On every npm command line of the lane: an explicit cache and log destination
  # (outside the project) and no rewriting of a resolved registry host.
  local -a dest=("--cache=${lane_dir}/npm-cache" "--logs-dir=${lane_dir}/npm-logs" "--logs-max=0" "--replace-registry-host=never" "--update-notifier=false")
  scratch="$(safe_scratch_ensure; mktemp -d "${tmp_root}/safe-gate-project-lane.XXXXXX" 2>/dev/null)" || {
    safe_gate_project_lane_refuse 100 "${verb}" "cannot allocate lane storage (audit-infrastructure breakage, not a package finding)" "fix temporary storage and retry"
    return $?
  }
  SAFE_GATE_LANE_SCRATCH="${scratch}"
  lane_ask_out="${scratch}/ask.out"
  snap="${scratch}/snapshot"
  proj="${scratch}/projection"
  frozen="${scratch}/frozen"
  if ! mkdir -p -- "${scratch}/neutral" "${snap}" "${proj}" "${frozen}"; then
    safe_gate_project_lane_refuse 100 "${verb}" "cannot prepare lane storage (audit-infrastructure breakage, not a package finding)" "fix temporary storage and retry"
    return $?
  fi
  # An option before the verb refuses BEFORE npm is asked what the token resolves to: safe's reading of
  # which word is the command and npm's can differ when an option precedes it (`npm --json=prefix de`:
  # npm takes `prefix`), and the answer about the token says nothing about the command npm will run.
  # Only with the token as the first argument is "the word npm takes for its command" the token.
  if (( SAFE_GATE_SUBCMD_IDX != 1 )) || [[ "${1:-}" != "${subcommand}" ]]; then
    safe_gate_project_lane_unsupported_kind command_form "${verb}" "an option before the verb"
    return $?
  fi
  # The lane substitutes a canonical verb only when the selected npm ITSELF resolves the caller's token
  # to it. The gate's classifier is conservative (an unknown prefix of `ci` is a `ci` to it, so it audits);
  # npm rejects such a token (`clean`, `install-c`, an ambiguous prefix) and runs nothing. The lane does
  # nothing with the project for it and refuses nothing in npm's place: the command goes to today's gate
  # exactly as with the switch off, which delegates it to npm for npm's own rejection. That holds only
  # for a token npm resolves to NO command.
  local resolved_command=""
  if ! resolved_command="$(safe_gate_lane_resolve_command "${subcommand}")"; then
    safe_gate_project_lane_refuse 100 "${verb}" "the selected npm's command resolution cannot be asked (audit-infrastructure breakage, not a package finding)" "rerun install.sh or run safe doctor, then retry"
    return $?
  fi
  if [[ -z "${resolved_command}" ]]; then
    safe_gate_project_lane_unresolved_silent
    return $?
  fi
  # npm resolves the token to ANOTHER command than safe's table does: the table does not match this npm.
  # Nothing says npm rejects such a command, so it is neither left to npm nor judged under a verb npm
  # will not run: it refuses. (No token does this on the npm the table was taken from; the live oracle
  # compares the two.)
  if [[ "${resolved_command}" != "${verb}" ]]; then
    safe_gate_project_lane_refuse 100 "${verb}" "safe reads this command as npm ${verb} and the selected npm resolves it to npm ${resolved_command}: safe's command table does not match this npm (audit-infrastructure breakage, not a package finding)" "type the command's full name, or update safe, then retry"
    return $?
  fi
  # Under `mise exec` the inner gate runs audit-only and the outer process then runs the ORIGINAL
  # command: a lane decision made there would bind nothing. The lane does not take the command over.
  if [[ "${SAFE_GATE_NO_EXEC:-}" == "1" ]]; then
    safe_gate_project_lane_refuse_kind command_form 100 "${verb}" "mise exec -- npm ${verb} is not covered by the project lane: mise would run the original command after an audit that binds nothing" "run npm in the project directory instead (the mise shims select the same tools), then retry"
    return $?
  fi
  for arg in "$@"; do
    if [[ "${arg}" == "--" ]]; then
      safe_gate_project_lane_unsupported_kind command_form "${verb}" "the option terminator --"
      return $?
    fi
  done
  case "${verb}" in
    install|update|ci|dedupe|prune) ;;
    *)
      safe_gate_project_lane_verb_refusal "${verb}"
      return $?
      ;;
  esac
  # Ancestor workspace check (ticket 2123): runs before argument parsing so from
  # a workspace member directory the member line wins even if --no-workspaces was
  # typed, while standalone non-workspace projects outside every ancestor's patterns
  # proceed with Layer (b) --no-workspaces pinning.
  #
  # Invariant the --no-workspaces pin rests on: NO pinned npm invocation of the
  # lane reifies onto an existing node_modules (projections use --package-lock-only
  # in a scratch copy without node_modules; frozen probes/checks use config list /
  # ci --dry-run; project-bind runs npm ci in a fresh empty .safe-bind-* staging
  # directory). On npm 11.20.0, 12.2.1 and 12.2.2, --no-workspaces sets
  # workspacesEnabled=false in @npmcli/arborist, which makes diffTrees()
  # (arborist/lib/arborist/reify.js) filter diffs via root.edgesOut (leaving
  # extraneous top-level node_modules entries unpruned on disk) and makes prune()
  # (arborist/lib/arborist/build-ideal-tree.js) call excludeWorkspacesDependencySet()
  # (arborist/lib/arborist/index.js), whose getChildren walks tree.edgesOut instead
  # of node.edgesOut. Both affect only reifying onto an existing node_modules,
  # which no pinned lane invocation ever does (enforced by tests/install/project_lane_workspaces.sh).
  safe_gate_project_lane_check_ancestors "${verb}" "${project_dir}" || return $?
  if (( lane_pin_no_workspaces )); then
    pin_args=(--no-workspaces)
  fi
  # One exclusive kernel lock on the project directory, held until this process
  # exits, dry runs included.
  if ! command -v flock >/dev/null 2>&1; then
    safe_gate_project_lane_refuse 100 "${verb}" "flock is unavailable, so the project cannot be locked (audit-infrastructure breakage, not a package finding)" "install util-linux and retry"
    return $?
  fi
  if ! { exec {SAFE_GATE_LANE_LOCKFD}<"${project_dir}"; } 2>/dev/null; then
    unset SAFE_GATE_LANE_LOCKFD
    safe_gate_project_lane_refuse 100 "${verb}" "the project directory cannot be opened for locking" "retry from a readable project root"
    return $?
  fi
  if ! flock -n -x "${SAFE_GATE_LANE_LOCKFD}"; then
    safe_gate_project_lane_refuse 100 "${verb}" "another command holds this project's lock" "wait for it to finish, then retry"
    return $?
  fi
  if [[ -n "${SAFE_GATE_PROJECT_DIR:-}" ]]; then
    safe_gate_project_lane_unsupported_kind command_form "${verb}" "a --prefix/--cwd project selector naming the directory $(safe_gate_lane_clean "${SAFE_GATE_PROJECT_DIR}")"
    return $?
  fi

  # --- arguments ------------------------------------------------------------
  # Workspace selection flags are identified here by the lane's own command-line parser
  # (never by a text pattern later): they stay in proj_args and in frozen_args for ci only.
  local arg_i=0
  local -a argv_all=("$@")
  for (( arg_i=0; arg_i<${#argv_all[@]}; arg_i++ )); do
    arg="${argv_all[arg_i]}"
    if (( first )); then
      first=0
      proj_args+=("${arg}")
      continue
    fi
    case "${arg}" in
      --dry-run|--dry-run=true)
        dry_run=1
        ;;
      --omit=dev|--omit=optional|--omit=peer)
        carry+=("${arg}")
        proj_args+=("${arg}")
        ;;
      --include=dev|--include=optional|--include=peer)
        carry+=("${arg}")
        proj_args+=("${arg}")
        ;;
      --os=?*|--cpu=?*|--libc=?*)
        carry+=("${arg}")
        proj_args+=("${arg}")
        ;;
      --ignore-scripts|--ignore-scripts=true|--no-audit|--audit=false|--no-fund|--fund=false)
        proj_args+=("${arg}")
        ;;
      --save-exact|-E|--save|-S|--save-dev|-D|--save-prod|-P|--save-optional|-O|--save-peer)
        has_save_flag=1
        proj_args+=("${arg}")
        ;;
      -w|--workspace)
        if (( arg_i + 1 >= ${#argv_all[@]} )) || [[ -z "${argv_all[arg_i+1]}" ]]; then
          safe_gate_project_lane_unsupported_kind command_form "${verb}" "${arg} without a workspace member value"
          return $?
        fi
        arg_i=$(( arg_i + 1 ))
        ws_any_flag=1
        ws_selected_raw+=("${argv_all[arg_i]}")
        ws_cli_args+=("${arg}" "${argv_all[arg_i]}")
        proj_args+=("${arg}" "${argv_all[arg_i]}")
        ;;
      --workspace=?*)
        ws_any_flag=1
        ws_selected_raw+=("${arg#--workspace=}")
        ws_cli_args+=("${arg}")
        proj_args+=("${arg}")
        ;;
      --workspace=)
        safe_gate_project_lane_unsupported_kind command_form "${verb}" "--workspace with an empty value"
        return $?
        ;;
      -ws)
        safe_gate_project_lane_unsupported_kind command_form "${verb}" "-ws is not accepted (use --ws or --workspaces)"
        return $?
        ;;
      --ws|--workspaces|--workspaces=true)
        ws_any_flag=1
        ws_all=1
        ws_none=0
        ws_cli_args+=("${arg}")
        proj_args+=("${arg}")
        ;;
      --no-workspaces|--workspaces=false)
        ws_any_flag=1
        ws_none=1
        ws_all=0
        ws_cli_args+=("${arg}")
        proj_args+=("${arg}")
        ;;
      --workspaces=*)
        safe_gate_project_lane_unsupported_kind command_form "${verb}" "${arg%%=*} with a value other than true or false"
        return $?
        ;;
      --include-workspace-root|--include-workspace-root=true|--iwr|--iwr=true)
        ws_any_flag=1
        ws_include_root=1
        ws_exclude_root=0
        ws_cli_args+=("--include-workspace-root")
        proj_args+=("--include-workspace-root")
        ;;
      --no-include-workspace-root|--include-workspace-root=false|--no-iwr|--iwr=false)
        ws_any_flag=1
        ws_exclude_root=1
        ws_include_root=0
        ws_cli_args+=("--no-include-workspace-root")
        proj_args+=("--no-include-workspace-root")
        ;;
      --include-workspace-root=*|--iwr=*)
        safe_gate_project_lane_unsupported_kind command_form "${verb}" "${arg%%=*} with a value other than true or false"
        return $?
        ;;
      --package-lock-only|--package-lock-only=true)
        if [[ "${verb}" == "ci" ]]; then
          # ci is frozen: it has no mutable lockfile to write, and npm does not define the combination
          safe_gate_project_lane_unsupported_kind command_form "${verb}" "npm ci with --package-lock-only (a combination npm does not define: ci installs from the lockfile and never writes one)"
          return $?
        fi
        if [[ "${verb}" == "prune" ]]; then
          # the routing table gives the lockfile-only caller mode to install, update and dedupe only
          safe_gate_project_lane_unsupported_kind command_form "${verb}" "npm prune with --package-lock-only (the lane takes that caller mode for install, update and dedupe only)"
          return $?
        fi
        lock_only=1
        proj_args+=("${arg}")
        ;;
      --package-lock-only=*)
        safe_gate_project_lane_unsupported_kind command_form "${verb}" "${arg%%=*} with a value other than true"
        return $?
        ;;
      -*)
        safe_gate_project_lane_unsupported_kind command_form "${verb}" "the option ${arg%%=*}, which cannot be carried faithfully to the frozen installation"
        return $?
        ;;
      *)
        case "${verb}" in
          update) safe_gate_project_lane_unsupported_kind command_form "${verb}" "naming packages to update"; return $? ;;
          ci|dedupe|prune) safe_gate_project_lane_unsupported_kind command_form "${verb}" "naming packages to npm ${verb}"; return $? ;;
        esac
        specs+=("${arg}")
        proj_args+=("${arg}")
        ;;
    esac
  done

  # --- 3. one snapshot --------------------------------------------------------
  # Regular-file checks come before the first read or npm run of the project: a
  # FIFO or a link as a configuration file must not hold the command. The lockfile
  # may be absent (then nothing on disk is established and the whole resolved graph
  # is introduced); a link or a special file in its place is refused.
  local name
  if [[ -L "${project_dir}/package.json" || ! -f "${project_dir}/package.json" ]]; then
    safe_gate_project_lane_unsupported "${verb}" "a project without a regular package.json (missing, a link or a special file)"
    return $?
  fi
  if [[ -L "${project_dir}/package-lock.json" || ( -e "${project_dir}/package-lock.json" && ! -f "${project_dir}/package-lock.json" ) ]]; then
    safe_gate_project_lane_unsupported "${verb}" "a package-lock.json that is a link or a special file"
    return $?
  fi
  if [[ -e "${project_dir}/npm-shrinkwrap.json" || -L "${project_dir}/npm-shrinkwrap.json" ]]; then
    if [[ -f "${project_dir}/npm-shrinkwrap.json" && ! -L "${project_dir}/npm-shrinkwrap.json" ]]; then
      # a regular file: npm will use npm-shrinkwrap.json, not package-lock.json (the question says which)
      safe_gate_project_lane_unsupported_kind project_shape "${verb}" "a project with an npm-shrinkwrap.json (npm would use it instead of package-lock.json)"
      return $?
    fi
    safe_gate_project_lane_unsupported "${verb}" "an npm-shrinkwrap.json that is a link or a special file"
    return $?
  fi
  if [[ -L "${project_dir}/.npmrc" || ( -e "${project_dir}/.npmrc" && ! -f "${project_dir}/.npmrc" ) ]]; then
    safe_gate_project_lane_unsupported "${verb}" "a project .npmrc that is not a regular file"
    return $?
  fi
  for name in package.json package-lock.json .npmrc; do
    [[ -f "${project_dir}/${name}" ]] || continue
    if ! safe_gate_lane_cp "${project_dir}/${name}" "${snap}/${name}"; then
      safe_gate_project_lane_refuse 100 "${verb}" "cannot snapshot ${name} (audit-infrastructure breakage, not a package finding)" "verify the project files and retry"
      return $?
    fi
  done
  local manifest_sum lock_sum="absent" npmrc_sum="absent" disk_lock=0
  manifest_sum="sha256:$(safe_gate_sha256_file "${snap}/package.json")"
  if [[ -f "${snap}/package-lock.json" ]]; then
    disk_lock=1
    lock_sum="sha256:$(safe_gate_sha256_file "${snap}/package-lock.json")"
  fi
  [[ -f "${snap}/.npmrc" ]] && npmrc_sum="sha256:$(safe_gate_sha256_file "${snap}/.npmrc")"
  # The tree root is absent or a real directory, before npm can touch it (a
  # lockfile-only command does not look at it).
  if (( ! lock_only )) && { [[ -L "${project_dir}/node_modules" ]] || { [[ -e "${project_dir}/node_modules" ]] && [[ ! -d "${project_dir}/node_modules" ]]; }; }; then
    safe_gate_project_lane_unsupported "${verb}" "a node_modules that is a symbolic link or not a directory"
    return $?
  fi

  safe_gate_project_lane_init_core "${verb}" || return $?
  # --- workspace discovery and member map (ticket 1654) -------------------------
  # Go lists candidate manifests (strict superset by construction, no symlinks,
  # bounded by exported caps) into ${snap}; npm's own @npmcli/map-workspaces
  # decides the exact member set on the verified snapshot.
  local ws_doc="${scratch}/workspaces.json" ws_map="${scratch}/map-workspaces.json"
  rc=0
  "${safe_core}" project-workspaces --project "${project_dir}" --snapshot-dir "${snap}" >"${ws_doc}" 2>"${scratch}/workspaces.err" || rc=$?
  if (( rc != 0 )) || ! jq -e -s 'length == 1 and (.[0] | .schema_version == 1 and (.ok | type == "boolean") and (.has_workspaces | type == "boolean") and (.candidates | type == "array"))' "${ws_doc}" >/dev/null 2>&1; then
    safe_gate_project_lane_refuse 100 "${verb}" "workspace discovery failed or returned no usable document (exit ${rc}; audit-infrastructure breakage, not a package finding)" "rerun install.sh or repair package.json and retry"
    return $?
  fi
  if jq -e '.ok == false' "${ws_doc}" >/dev/null 2>&1; then
    local ws_reason ws_detail
    ws_reason="$(jq -r '.reason // "workspace_invalid"' "${ws_doc}" 2>/dev/null)"
    ws_detail="$(jq -r '.detail // "invalid workspace configuration"' "${ws_doc}" 2>/dev/null)"
    safe_gate_project_lane_refuse 100 "${verb}" "workspace discovery (${ws_reason}: ${ws_detail}) is not covered by the project lane" "correct the workspace configuration or symlinks in the project and retry"
    return $?
  fi
  if jq -e '.has_workspaces == true' "${ws_doc}" >/dev/null 2>&1; then
    if (( lane_pin_no_workspaces )); then
      safe_gate_project_lane_refuse 100 "${verb}" "package.json declared workspaces after the ancestor check (concurrent modification)" "retry the command"
      return $?
    fi
    ws_mode=1
    local ws_map_rc=0
    safe_gate_lane_map_workspaces "${snap}" "${ws_map}" || ws_map_rc=$?
    if (( ws_map_rc == 4 )); then
      local ws_proj_code="" ws_proj_clean=""
      ws_proj_code="$(jq -r '.error_code // ""' "${ws_map}" 2>/dev/null)"
      ws_proj_clean="$(safe_gate_lane_clean "${ws_proj_code}")"
      case "${ws_proj_code}" in
        EDUPLICATEWORKSPACE)
          safe_gate_project_lane_refuse 100 "${verb}" "workspace configuration rejected by npm (${ws_proj_clean}: two or more workspace members share the same name)" "give each workspace member a unique name in its package.json and retry"
          return $?
          ;;
        EWORKSPACESCONFIG)
          safe_gate_project_lane_refuse 100 "${verb}" "workspace configuration rejected by npm (${ws_proj_clean}: invalid workspaces field in package.json)" "fix the workspaces field in package.json and retry"
          return $?
          ;;
        EJSONPARSE)
          safe_gate_project_lane_refuse 100 "${verb}" "workspace member manifest rejected by npm (${ws_proj_clean}: malformed JSON in a workspace member package.json)" "repair the malformed workspace member package.json and retry"
          return $?
          ;;
        *)
          safe_gate_project_lane_refuse 100 "${verb}" "workspace configuration rejected by npm (${ws_proj_clean})" "fix package.json and workspace member manifests and retry"
          return $?
          ;;
      esac
    elif (( ws_map_rc != 0 )); then
      safe_gate_project_lane_refuse 100 "${verb}" "npm's @npmcli/map-workspaces probe failed or returned an unexpected shape (audit-infrastructure breakage, not a package finding)" "rerun install.sh or run safe doctor, then retry"
      return $?
    fi
    # Every member @npmcli/map-workspaces named must be in Go's verified snapshot candidates,
    # with no duplicate paths.
    if ! jq -e --slurpfile disc "${ws_doc}" '
        ([$disc[0].candidates[].path]) as $cands
        | (.members | map(.path) | length == (unique | length))
        and ([.members[].path | . as $p | $cands | index($p) != null] | all)' "${ws_map}" >/dev/null 2>&1; then
      safe_gate_project_lane_refuse 100 "${verb}" "workspace discovery and @npmcli/map-workspaces disagreed on the member set (audit-infrastructure breakage, not a package finding)" "retry or report this workspace pattern"
      return $?
    fi
    # Character rule (matches Go's ValidWorkspaceRel): applied BEFORE any member path enters
    # --member-manifest, --live, --member, --member-bin, or git lookups. A member outside
    # the rule is a project shape the lane does not cover, never a probe failure or breakage of safe.
    local bad_ws_path=""
    bad_ws_path="$(jq -r "$(safe_gate_project_lane_ws_rel_jq_def)"'
      [.members[].path | select(valid_ws_rel | not)][0] // empty' "${ws_map}" 2>/dev/null)"
    if [[ -n "${bad_ws_path}" ]]; then
      safe_gate_project_lane_unsupported_kind project_shape "${verb}" "workspace member path $(safe_gate_lane_clean "${bad_ws_path}") (unsupported characters or leading -)"
      return $?
    fi
    if [[ "${verb}" == "update" ]] && (( has_save_flag )); then
      safe_gate_project_lane_refuse_kind command_form 100 "${verb}" "npm update with --save/-S in a workspace rewrites manifests across all workspace members regardless of -w/--workspaces, which the lane cannot bound to a selection" "run npm update without --save to update only the lockfile, or edit the intended package.json ranges directly and run npm install"
      return $?
    fi
    local wm_path wm_name wm_sha wm_bin
    while IFS= read -r -d '' wm_path && IFS= read -r -d '' wm_name; do
      [[ -n "${wm_path}" ]] || continue
      ws_members+=("${wm_path}")
      ws_member_flags+=(--member "${wm_path}")
      ws_member_name["${wm_path}"]="${wm_name}"
      wm_sha="$(jq -r --arg p "${wm_path}" '.candidates[] | select(.path == $p) | .sha256' "${ws_doc}" 2>/dev/null)"
      ws_member_sha["${wm_path}"]="${wm_sha}"
      while IFS= read -r -d '' wm_bin; do
        [[ -n "${wm_bin}" ]] || continue
        ws_member_bins+=("${wm_path}=${wm_bin}")
      done < <(jq -j --arg p "${wm_path}" '.candidates[] | select(.path == $p) | (.bins // [])[] | ., "\u0000"' "${ws_doc}" 2>/dev/null)
      if (( ! lock_only )) && { [[ -L "${project_dir}/${wm_path}/node_modules" ]] || { [[ -e "${project_dir}/${wm_path}/node_modules" ]] && [[ ! -d "${project_dir}/${wm_path}/node_modules" ]]; }; }; then
        safe_gate_project_lane_unsupported "${verb}" "${wm_path}/node_modules is a symbolic link or not a directory"
        return $?
      fi
    done < <(jq -j '.members[] | .path, "\u0000", .name, "\u0000"' "${ws_map}" 2>/dev/null)
    if (( ${#ws_members[@]} )); then
      ws_members_json="$(jq -cn '$ARGS.positional' --args -- "${ws_members[@]}")"
    else
      ws_members_json="[]"
    fi
    # Resolve CLI workspace selection against the verified member set.
    if (( ${#ws_selected_raw[@]} > 0 )) && (( ws_all || ws_none )); then
      safe_gate_project_lane_unsupported_kind command_form "${verb}" "combining -w/--workspace with --workspaces/--no-workspaces"
      return $?
    fi
    if (( ${#ws_selected_raw[@]} > 0 )); then
      local -A ws_sel_seen=()
      local raw_sel norm_sel matched_sel cand_m suffix_m
      for raw_sel in "${ws_selected_raw[@]}"; do
        # Match npm's lib/utils/get-workspaces.js exactly for accepted forms; refuse forms
        # whose npm meaning the lane does not model (glob/escape characters, absolute paths,
        # or '..' path traversal segments).
        if [[ "${raw_sel}" == *[\*\?\[\]\{\}\(\)\!\\]* ]]; then
          safe_gate_project_lane_unsupported_kind command_form "${verb}" "workspace selection $(safe_gate_lane_clean "${raw_sel}") (contains a glob or escape character that the lane does not evaluate as npm does)"
          return $?
        fi
        if [[ "${raw_sel}" == /* ]]; then
          safe_gate_project_lane_unsupported_kind command_form "${verb}" "workspace selection $(safe_gate_lane_clean "${raw_sel}") (an absolute path; use the member name or a project-relative path)"
          return $?
        fi
        norm_sel="${raw_sel}"
        while [[ "${norm_sel}" == *"//"* ]]; do norm_sel="${norm_sel//\/\//\/}"; done
        while [[ "${norm_sel}" == ./* ]]; do norm_sel="${norm_sel#./}"; done
        while [[ "${norm_sel}" == */ ]]; do norm_sel="${norm_sel%/}"; done
        if [[ "${norm_sel}" == ".." || "${norm_sel}" == ../* || "${norm_sel}" == */.. || "${norm_sel}" == */../* ]]; then
          safe_gate_project_lane_unsupported_kind command_form "${verb}" "workspace selection $(safe_gate_lane_clean "${raw_sel}") (contains a .. segment; use the member name or a clean relative path)"
          return $?
        fi
        matched_sel=0
        for cand_m in ${ws_members[@]+"${ws_members[@]}"}; do
          # 1. Exact member name, OR 2. Exact normalized member path, OR
          # 3. Direct child (EXACTLY ONE segment below norm_sel), matching minimatch(rel, filter + '/*').
          # A value that is both a member name and a directory matches both, just as npm does.
          if [[ "${ws_member_name[${cand_m}]}" == "${raw_sel}" || ( -n "${norm_sel}" && "${cand_m}" == "${norm_sel}" ) ]]; then
            ws_sel_seen["${cand_m}"]=1
            matched_sel=1
          elif [[ -n "${norm_sel}" && "${cand_m}" == "${norm_sel}/"* ]]; then
            suffix_m="${cand_m#"${norm_sel}/"}"
            if [[ "${suffix_m}" != */* ]]; then
              ws_sel_seen["${cand_m}"]=1
              matched_sel=1
            fi
          fi
        done
        if (( ! matched_sel )); then
          safe_gate_project_lane_unsupported_kind command_form "${verb}" "workspace selection $(safe_gate_lane_clean "${raw_sel}") matches no workspace member"
          return $?
        fi
      done
      for cand_m in ${ws_members[@]+"${ws_members[@]}"}; do
        [[ -z "${ws_sel_seen[${cand_m}]:-}" ]] || ws_selected_members+=("${cand_m}")
      done
      if (( ws_include_root )); then
        ws_selected_roots=("" "${ws_selected_members[@]}")
      else
        ws_selected_roots=("${ws_selected_members[@]}")
      fi
      ws_tie_targets_json="$(jq -cn '$ARGS.positional' --args -- "${ws_selected_roots[@]}")"
    elif (( ws_all )); then
      ws_selected_members=(${ws_members[@]+"${ws_members[@]}"})
      if (( ws_include_root )); then
        ws_selected_roots=("" ${ws_members[@]+"${ws_members[@]}"})
      else
        ws_selected_roots=(${ws_members[@]+"${ws_members[@]}"})
      fi
      if (( ${#ws_selected_roots[@]} )); then
        ws_tie_targets_json="$(jq -cn '$ARGS.positional' --args -- "${ws_selected_roots[@]}")"
      fi
    elif (( ws_none )); then
      ws_selected_roots=("")
      ws_tie_targets_json='[""]'
    fi
  elif (( ws_any_flag )); then
    safe_gate_project_lane_unsupported_kind command_form "${verb}" "a workspace selection on a project whose package.json declares no workspaces"
    return $?
  fi
  # --- the cooldown's selection aid, on every npm command line of the lane -------------------------------
  # npm's release-age filter at install.cooldown_days; a version the caller names EXACTLY is excluded from
  # it by name (npm refuses an exact version inside the window with ETARGET, which would hide the wait
  # safe's own reading reports with its date), and safe's reading judges that version as a root. With no
  # exact name the exclusion list is set empty, so that no outside source can exclude a package. These are
  # the lane's own invocations of the real npm: they never go through the caller's front door.
  local cooldown_days=3 cooldown_fix=exempt roots_json="[]" root_name=""
  local -a cooldown_excludes=()
  local policy_out="" policy_rc=0
  policy_out="$(safe_gate_project_lane_cooldown_policy)" || policy_rc=$?
  if (( policy_rc != 0 )); then
    safe_gate_project_lane_refuse 100 "${verb}" "the configuration key install.cooldown_days is $(safe_gate_lane_clean "${policy_out}"), which the lane cannot honour (a whole number of days from 0 to 36500)" "set install.cooldown_days in the operator's run configuration to a whole number of days from 0 to 36500 (0 disables the cooldown), then retry"
    return $?
  fi
  read -r cooldown_days cooldown_fix <<<"${policy_out}"
  if (( ${#specs[@]} )); then
    roots_json="$(printf '%s\0' "${specs[@]}" | "${safe_core}" project-roots 2>/dev/null)" || roots_json=""
    if ! safe_gate_lane_one_doc 'type == "array" and ([.[] | (.name | type == "string") and (.version | type == "string")] | all)' "${roots_json}"; then
      safe_gate_project_lane_refuse 100 "${verb}" "the exact versions named on the command line cannot be read (audit-infrastructure breakage, not a package finding)" "rerun install.sh and retry"
      return $?
    fi
    while IFS= read -r root_name; do
      [[ -n "${root_name}" ]] || continue
      # a name is excluded by the pattern npm matches it with: a name that carries a pattern character is not one
      if [[ "${root_name}" == *[\*\?\[\]\{\}\(\)\!\,]* ]]; then
        safe_gate_project_lane_unsupported_kind command_form "${verb}" "a named package whose name carries a glob character, which cannot be excluded from the release-age filter by name"
        return $?
      fi
      cooldown_excludes+=("${root_name}")
    done < <(jq -r '[.[].name] | unique | .[]' <<<"${roots_json}")
  fi
  # The advisory reader is the one installed beside safe's own dispatcher, like safe-core: never one the environment
  # or PATH names, because what a security-fix waiver rests on is its evidence.
  lane_audit="${SAFE_DIR}/safe-audit"
  if [[ ! -x "${lane_audit}" ]]; then
    safe_gate_project_lane_refuse 102 "${verb}" "the advisory reader is unavailable (audit-infrastructure breakage, not a package finding)" "rerun install.sh"
    return $?
  fi
  state_dir="${lane_dir}/state"

  # --- the baseline -------------------------------------------------------------
  # safe keeps, per project path, the lockfiles it judged clear on complete evidence (each
  # stored under its own digest; see docs/configuration.md). A record is a baseline ONLY when
  # the lockfile on disk is byte-identical to it (whenever and however it came to be there, as
  # an old commit checked out would): nothing ever falls back to "the most recent record", which
  # could be a plan whose installation failed. The rule: the committed lockfile is read first
  # (a present one must DECODE: missing evidence otherwise, whatever the disk holds); the
  # lockfile on disk byte-identical to it is `committed`; else, its digest naming a trusted
  # record, `recorded`; else the baseline is the committed lockfile, else empty, and what the
  # lockfile on disk adds is introduced (its entries are in the target the decision runs on).
  # A recorded one that cannot be trusted is ignored (and named): it is no match.
  local baseline_kind="empty" baseline_file="" disk_is_baseline=0 have_committed=0 ignored_note=""
  local committed_file="${scratch}/baseline-committed.json"
  local -a baseline_args=(--no-baseline)
  local -a record_args=(--state-dir "${state_dir}" --project "${project_dir}" --name package-lock.json)
  rc=0
  safe_gate_project_lane_committed "${project_dir}" "${committed_file}" || rc=$?
  if (( rc == 0 )); then
    have_committed=1
    if ! jq -e . "${committed_file}" >/dev/null 2>&1; then
      local committed_live=0
      if (( disk_lock )) && cmp -s -- "${committed_file}" "${snap}/package-lock.json"; then committed_live=1; fi
      safe_gate_project_lane_baseline_refuse "${committed_live}" 102 "${verb}" "the committed lockfile cannot be parsed, so what the command introduces cannot be told (audit-infrastructure breakage, not a package finding)" "repair the lockfile and retry"
      return $?
    fi
  elif (( rc == 2 )); then
    safe_gate_project_lane_baseline_refuse 0 102 "${verb}" "the committed lockfile cannot be read (${SAFE_GATE_LANE_REASON}), so what the command introduces cannot be told (audit-infrastructure breakage, not a package finding)" "repair the repository and retry"
    return $?
  fi
  if (( disk_lock && have_committed )) && cmp -s -- "${committed_file}" "${snap}/package-lock.json"; then
    baseline_kind="committed"
    baseline_file="${snap}/package-lock.json"
    disk_is_baseline=1
  else
    rc=4
    if (( disk_lock )); then
      # only the match is asked (nothing is written to scratch): the bytes are the disk's own
      rc=0
      "${safe_core}" project-baseline read "${record_args[@]}" --digest "${lock_sum#sha256:}" >/dev/null 2>"${scratch}/baseline.err" || rc=$?
      ignored_note="$(grep -m1 'ignored record' "${scratch}/baseline.err" 2>/dev/null)" || ignored_note=""
      if (( rc != 0 && rc != 4 )); then
        safe_gate_project_lane_refuse 102 "${verb}" "the recorded baselines cannot be consulted (audit-infrastructure breakage, not a package finding)" "run safe doctor and retry"
        return $?
      fi
    fi
    if (( rc == 0 )); then
      baseline_kind="recorded"
      baseline_file="${snap}/package-lock.json"
      disk_is_baseline=1
    elif (( have_committed )); then
      baseline_kind="committed"
      baseline_file="${committed_file}"
    fi
  fi
  if [[ -n "${ignored_note}" ]]; then
    safe_gate_err "safe: project lane: $(safe_gate_lane_clean "${ignored_note#safe-core: project-baseline: }"); the lockfile on disk is therefore not a recorded baseline, and the baseline used instead is the ${baseline_kind} one"
  fi
  [[ -z "${baseline_file}" ]] || baseline_args=(--baseline "${baseline_file}")
  # Detect directories that left the workspace member set since the baseline/disk lockfile:
  # admit them on the OLD lockfile so the lane can update away from them, and print one stderr
  # notice per dropped directory that still holds a node_modules (never deleted, never silent).
  local -a old_lock_member_flags=(${ws_member_flags[@]+"${ws_member_flags[@]}"})
  local -A ws_dropped_seen=()
  local drop_lock drop_dir
  for drop_lock in "${baseline_file}" "$( (( disk_lock && ! disk_is_baseline )) && printf '%s' "${snap}/package-lock.json")"; do
    [[ -n "${drop_lock}" && -f "${drop_lock}" ]] || continue
    while IFS= read -r drop_dir; do
      [[ -n "${drop_dir}" ]] || continue
      if [[ -z "${ws_dropped_seen[${drop_dir}]:-}" ]]; then
        ws_dropped_seen["${drop_dir}"]=1
        ws_dropped_members+=("${drop_dir}")
        old_lock_member_flags+=(--member "${drop_dir}")
      fi
    done < <(safe_gate_project_lane_dropped_members "${drop_lock}" "${ws_members_json}")
  done
  if (( ${#ws_dropped_members[@]} )); then
    for drop_dir in "${ws_dropped_members[@]}"; do
      if [[ -e "${project_dir}/${drop_dir}/node_modules" || -L "${project_dir}/${drop_dir}/node_modules" ]]; then
        safe_gate_err "safe: project lane: $(safe_gate_lane_clean "${drop_dir}") is no longer a workspace member; its $(safe_gate_lane_clean "${drop_dir}")/node_modules is left as it is and is not verified"
      fi
    done
  fi
  local old_members_json="${ws_members_json}"
  if (( ${#ws_dropped_members[@]} )); then
    old_members_json="$(printf '%s\n' ${ws_members[@]+"${ws_members[@]}"} "${ws_dropped_members[@]}" | jq -R . | jq -sc 'unique')"
  fi
  # What is read must decode, and be a version the lane binds, whichever it is.
  local lock_label admit_text
  local -A lock_packages=([baseline]=0 [disk]=0) lock_unrecognised=()
  for lock_label in "baseline|${baseline_file}" "disk|$( (( disk_lock && ! disk_is_baseline )) && printf '%s' "${snap}/package-lock.json")"; do
    local lock_which="${lock_label%%|*}" lock_path="${lock_label#*|}" lock_text=""
    [[ -n "${lock_path}" ]] || continue
    # live: what npm will read (the file on disk, or a baseline that IS the file on disk); history: a committed lockfile that is not
    local lock_live=1
    if [[ "${lock_which}" == "baseline" ]]; then
      lock_text="the ${baseline_kind} lockfile"
      (( disk_is_baseline )) || lock_live=0
      [[ "${baseline_kind}" == committed ]] || lock_live=1
    else
      lock_text="the lockfile on disk"
    fi
    if ! jq -e . "${lock_path}" >/dev/null 2>&1; then
      safe_gate_project_lane_baseline_refuse "${lock_live}" 102 "${verb}" "${lock_text} cannot be parsed, so what the command introduces cannot be told (audit-infrastructure breakage, not a package finding)" "repair the lockfile and retry"
      return $?
    fi
    if jq -e '(.lockfileVersion == 2 or .lockfileVersion == 3) and ((.packages | type) != "object")' "${lock_path}" >/dev/null 2>&1; then
      # A lockfile that declares the current format and has no package map is a MALFORMED one,
      # not an older format: it cannot be decoded (missing evidence), whatever is committed.
      safe_gate_project_lane_baseline_refuse "${lock_live}" 102 "${verb}" "${lock_text} declares version 2 or 3 and has no package map, so it cannot be decoded and what the command introduces cannot be told (audit-infrastructure breakage, not a package finding)" "repair the lockfile and retry"
      return $?
    fi
    # The legacy route is for a RECOGNISED legacy lockfile only: version 1, or no version declared
    # with the legacy dependency map and no package map. Whatever is not a version 2 or 3 and not that
    # is refused (after the safety checks below). The checks themselves (paths, identity, link
    # containment) never depend on the declared version: they run on every lockfile that carries a
    # package map.
    lock_packages["${lock_which}"]=0
    jq -e '(.packages | type) == "object"' "${lock_path}" >/dev/null 2>&1 && lock_packages["${lock_which}"]=1
    if ! jq -e '.lockfileVersion == 2 or .lockfileVersion == 3' "${lock_path}" >/dev/null 2>&1; then
      if jq -e '.lockfileVersion == 1 or ((has("lockfileVersion") | not) and ((.dependencies | type) == "object") and ((.packages | type) != "object"))' "${lock_path}" >/dev/null 2>&1; then
        safe_gate_project_lane_collect "${lock_text} is not a version 2 or 3 lockfile" package-lock.json
      else
        lock_unrecognised["${lock_which}"]="${lock_text} is of a version the lane does not recognise ($(jq -r '.lockfileVersion // "none declared" | tostring' "${lock_path}" 2>/dev/null | head -c 40))"
      fi
      [[ "${lock_packages[${lock_which}]}" == 1 ]] || continue
    fi
    # The binder's own lockfile admission (every key a chain of package segments inside the
    # tree, no link entry) on what npm is about to read: Arborist loads EVERY entry of the
    # package map, whether or not anything references it.
    rc=0
    admit_text="$("${safe_core}" project-lockfile-admit ${old_lock_member_flags[@]+"${old_lock_member_flags[@]}"} "${lock_path}" 2>&1)" || rc=$?
    # the core's admission names its findings by CODE, one "<code>: <detail>" per line: the shell branches on the code only, and an
    # unsafe result takes precedence over an unreadable one (the core reports every finding, an undecodable entry included)
    local admit_codes=" " admit_line
    if (( rc == 30 )); then
      while IFS= read -r admit_line; do
        [[ "${admit_line}" =~ ^([a-z_]+):\  ]] && admit_codes+="${BASH_REMATCH[1]} "
      done <<<"${admit_text}"
    fi
    if (( rc == 30 )) && [[ "${admit_codes}" == *" lockfile_path_outside_tree "* ]]; then
      # UNSAFE, committed or not, and whatever else the lockfile holds: a key outside the tree would be a path npm reads or writes
      safe_gate_project_lane_refuse 100 "${verb}" "${lock_text} names a path outside the tree ($(printf '%s' "${admit_text}" | grep -m1 '^lockfile_path_outside_tree:' | sed 's/^[^:]*: //')), which is not covered by the project lane" "repair the lockfile and retry"
      return $?
    elif (( rc == 30 )) && [[ "${admit_codes}" == *" lockfile_unreadable "* ]]; then
      safe_gate_project_lane_baseline_refuse "${lock_live}" 102 "${verb}" "${lock_text} cannot be decoded (${admit_text#*: }), so what the command introduces cannot be told (audit-infrastructure breakage, not a package finding)" "repair the lockfile and retry"
      return $?
    elif (( rc == 30 )); then
      # (a lockfile that decodes still goes through the graph check below: a link that LEAVES the
      # project is unsafe, whatever else the lockfile holds)
      safe_gate_project_lane_collect "${lock_text} that the lane cannot admit ($(printf '%s' "${admit_text}" | tr '\n' ';'))" package-lock.json
    elif (( rc != 0 )); then
      safe_gate_project_lane_baseline_refuse "${lock_live}" 102 "${verb}" "${lock_text} could not be checked (audit-infrastructure breakage, not a package finding)" "rerun install.sh and retry"
      return $?
    fi
  done

  # --- admission, before npm resolves anything -------------------------------
  # Sources: the arguments, the manifest and its typed overrides, and every
  # dependency edge the committed lockfile carries, as npm classifies them.
  local -a admit_args=(--manifest "${snap}/package.json")
  if (( ws_mode )); then
    admit_args+=(--allow-workspaces)
    local admit_m
    for admit_m in ${ws_members[@]+"${ws_members[@]}"}; do
      admit_args+=(--member-manifest "${admit_m}=${snap}/${admit_m}/package.json")
    done
  fi
  (( ! disk_lock )) || admit_args+=(--lockfile "${snap}/package-lock.json")
  for arg in ${specs[@]+"${specs[@]}"}; do
    admit_args+=(--arg "${arg}")
  done
  # The project's own .npmrc is read as text, here, before any npm run in the
  # project's context, and admitted against the allow-list.
  [[ ! -f "${snap}/.npmrc" ]] || admit_args+=(--npmrc "${snap}/.npmrc")
  SAFE_GATE_LANE_ADMIT_BASELINE=1
  SAFE_GATE_LANE_ADMIT_SNAPSHOT=1
  safe_gate_project_lane_admit "${verb}" "${admit_args[@]}"
  rc=$?
  SAFE_GATE_LANE_ADMIT_BASELINE=0
  if (( rc != 0 )); then
    SAFE_GATE_LANE_ADMIT_SNAPSHOT=0
    return "${rc}"
  fi
  cp -- "${scratch}/admit.json" "${scratch}/admit1.json" || return 100
  # Append registered private namespaces (e.g. @corp/*) to npm's release-age
  # exclusions: private registries are not subject to the public cooldown and
  # may not serve publish timestamps; every exclusion pattern is asserted back
  # by the effective-configuration audit below.
  local priv_ns=""
  while IFS= read -r priv_ns; do
    [[ -n "${priv_ns}" ]] || continue
    cooldown_excludes+=("${priv_ns}")
  done < <(jq -r '(.private_namespaces // [])[]' "${scratch}/admit1.json" 2>/dev/null)
  if (( ${#cooldown_excludes[@]} )); then
    mapfile -t cooldown_excludes < <(printf '%s\n' "${cooldown_excludes[@]}" | LC_ALL=C sort -u)
  fi
  dest+=("--min-release-age=${cooldown_days}")
  if (( ${#cooldown_excludes[@]} )); then
    for root_name in "${cooldown_excludes[@]}"; do dest+=("--min-release-age-exclude=${root_name}"); done
  else
    dest+=("--min-release-age-exclude=")
  fi
  # Every entry of the baseline is bound, and none is a link: what is established
  # is a shape the lane supports. A baseline graph that cannot be read is missing
  # evidence, not a policy refusal. The lockfile on disk, when it is not the
  # baseline, gets the same two checks: its entries are then judged with the target.
  local graph_json="" graph_label graph_which
  for graph_label in "baseline|${baseline_file}" "disk|$( (( disk_lock && ! disk_is_baseline )) && printf '%s' "${snap}/package-lock.json")"; do
    [[ "${graph_label#*|}" != "" ]] || continue
    [[ "${lock_packages[${graph_label%%|*}]}" == 1 ]] || continue
    rc=0
    graph_json="$("${safe_core}" project-graph --private-origins --any-version --project-root "${project_dir}" "${graph_label#*|}" 2>/dev/null)" || rc=$?
    if (( rc == 100 )); then
      safe_gate_project_lane_refuse_private_store "${verb}"
      return $?
    fi
    if (( rc != 0 )) || ! safe_gate_lane_one_doc '.schema_version == 1 and (.bindability.bound | type == "boolean") and (.bindability.unbound | type == "array") and ((.bindability.bound) == ((.bindability.unbound | length) == 0)) and (.graph.occurrences | type == "array")' "${graph_json}"; then
      local graph_live=1 graph_text="lockfile on disk"
      if [[ "${graph_label%%|*}" == baseline ]]; then
        graph_text="${baseline_kind} lockfile"
        if [[ "${baseline_kind}" == committed ]] && (( ! disk_is_baseline )); then graph_live=0; fi
      fi
      safe_gate_project_lane_baseline_refuse "${graph_live}" 102 "${verb}" "the ${graph_text} cannot be read, so what the command introduces cannot be told (audit-infrastructure breakage, not a package finding)" "repair the lockfile and retry"
      return $?
    fi
    # Every lockfile npm may read is admitted BEFORE npm uses it: the baseline, and the
    # lockfile on disk when it is another: a fetch during resolution cannot be undone by
    # a refusal after it. (What the projection itself adds is the decision's.)
    graph_which="a ${baseline_kind} lockfile"
    [[ "${graph_label%%|*}" == baseline ]] || graph_which="the lockfile on disk"
    if jq -e '[.bindability.unbound[] | select(.reason == "link_outside_project" or .reason == "identity_invalid" or .reason == "private_case_mismatch")] | length > 0' <<<"${graph_json}" >/dev/null 2>&1; then
      # UNSAFE, committed or not: a link that leaves the project, an identity that cannot stand in a URL, or a mixed-case private name
      safe_gate_project_lane_refuse 100 "${verb}" "${graph_which} with an entry that is not safe to read ($(jq -r '[.bindability.unbound[] | select(.reason == "link_outside_project" or .reason == "identity_invalid" or .reason == "private_case_mismatch")][0] | "\(.name)@\(.version)\(if (.alias // "") != "" then " installed as \(.alias)" else "" end): \(.reason)"' <<<"${graph_json}" 2>/dev/null)), which is not covered by the project lane" "repair the lockfile and retry"
      return $?
    fi
    if jq -e '[.bindability.unbound[] | select(.reason != "private_origin_mismatch" and .reason != "private_origin_conflict")] | length > 0' <<<"${graph_json}" >/dev/null 2>&1; then
      safe_gate_project_lane_collect "${graph_which} with an entry safe cannot bind ($(jq -r '[.bindability.unbound[] | select(.reason != "private_origin_mismatch" and .reason != "private_origin_conflict")][0] | "\(.name)@\(.version)\(if (.alias // "") != "" then " installed as \(.alias)" else "" end): \(.reason)"' <<<"${graph_json}" 2>/dev/null))" package-lock.json
    elif jq -e --argjson allowed "${old_members_json}" '
        [.graph.occurrences[] | select(.kind == "link" or .kind == "local")
         | select((.origin | . as $o | $allowed | index($o)) == null)] | length > 0' <<<"${graph_json}" >/dev/null 2>&1; then
      safe_gate_project_lane_collect "${graph_which} with in-project links" package-lock.json
    fi
  done

  # A lockfile that is neither current nor a recognised legacy one is refused, after the safety
  # checks above had their say about it.
  for graph_label in baseline disk; do
    if [[ -n "${lock_unrecognised[${graph_label}]:-}" ]]; then
      safe_gate_project_lane_unsupported_kind project_shape "${verb}" "${lock_unrecognised[${graph_label}]}"
      return $?
    fi
  done

  # --- a project whose .npmrc was not admitted: no npm of the lane reads it ----------
  # The checks that need no npm have all run; the route is decided now and today's gate applies its own.
  if (( npmrc_unadmitted )); then
    safe_gate_project_lane_decide "${verb}"
    rc=$?
    SAFE_GATE_LANE_ADMIT_SNAPSHOT=0
    return "${rc}"
  fi
  # npm's own parsers read what was admitted, and the npm is shown to enforce
  # the options the lane relies on, before anything is projected.
  rc=0
  safe_gate_lane_capability || rc=$?
  if (( rc == 2 )); then
    # An npm positively identified as lacking the capabilities refuses. What selects a tool version
    # (a lockfile of the version manager, a profile, the environment) cannot be established from the
    # project, so no state of it can be committed or compared: the operator can put the project on
    # the one-shot lane (a standing per-project decision, part of the operator-overrides work).
    safe_gate_project_lane_unsupported_kind npm_capability "${verb}" "${SAFE_GATE_LANE_REASON}"
    return $?
  elif (( rc != 0 )); then
    safe_gate_project_lane_refuse 100 "${verb}" "the selected npm's definitions cannot be read (audit-infrastructure breakage, not a package finding)" "rerun install.sh or run safe doctor, then retry"
    return $?
  fi
  rc=0
  safe_gate_lane_agreement "${scratch}/admit1.json" || rc=$?
  if (( rc == 2 )); then
    safe_gate_project_lane_unsupported "${verb}" "${SAFE_GATE_LANE_REASON}"
    return $?
  elif (( rc != 0 )); then
    safe_gate_project_lane_refuse 100 "${verb}" "the selected npm's parser cannot be asked (audit-infrastructure breakage, not a package finding)" "rerun install.sh or run safe doctor, then retry"
    return $?
  fi
  # --- 4. guards and projection, on the snapshot ------------------------------
  safe_gate_lane_guard safe_gate_npm_lockdiff_config_path_guard "${lane_sub}" "$@" || return $?
  local -a capture_flags=(--heading=npm --no-color --loglevel=error)
  local -a runtime_flags=(--no-audit --no-fund "--git=${SAFE_GATE_LANE_GIT}" --allow-git=none "${dest[@]}")
  local -a remote_args=() projection_argv=()
  mapfile -t remote_args < <(safe_gate_lane_remote_args projection "${SAFE_GATE_LANE_HAS_ALLOW_REMOTE:-0}")
  projection_argv=(--package-lock-only --ignore-scripts "${runtime_flags[@]}" "${capture_flags[@]}" ${pin_args[@]+"${pin_args[@]}"} "${proj_args[@]}" ${remote_args[@]+"${remote_args[@]}"})
  frozen_args=(ci --ignore-scripts "${runtime_flags[@]}" ${pin_args[@]+"${pin_args[@]}"} ${carry[@]+"${carry[@]}"})
  if [[ "${verb}" == "ci" ]] && (( ${#ws_cli_args[@]} )); then
    frozen_args+=("${ws_cli_args[@]}")
  fi

  local config_input="${scratch}/config.in" config_answer="${scratch}/config.out" names
  rc=0
  safe_gate_lane_config_discover "${snap}" "${config_input}" "${config_answer}" "${projection_argv[@]}" || rc=$?
  if (( rc == 2 )); then
    safe_gate_lane_config_issue "${verb}" "${config_answer}"
    return $?
  elif (( rc != 0 )); then
    safe_gate_project_lane_refuse 100 "${verb}" "npm's configuration references cannot be read (audit-infrastructure breakage, not a package finding)" "fix npm configuration or rerun install.sh, then retry"
    return $?
  fi
  names="${SAFE_GATE_LANE_CONFIG_NAMES}"

  safe_gate_lane_cp "${snap}/package.json" "${proj}/package.json" && { (( ! disk_lock )) || safe_gate_lane_cp "${snap}/package-lock.json" "${proj}/package-lock.json"; } \
    && { [[ ! -f "${snap}/.npmrc" ]] || safe_gate_lane_cp "${snap}/.npmrc" "${proj}/.npmrc"; } \
    && { (( ! ws_mode || ${#ws_members[@]} == 0 )) || safe_gate_project_lane_copy_ws_manifests "${snap}" "${proj}" "${ws_members[@]}"; } || {
    safe_gate_project_lane_refuse 100 "${verb}" "cannot prepare the projection (audit-infrastructure breakage, not a package finding)" "fix temporary storage and retry"
    return $?
  }
  safe_gate_lane_cp "${snap}/package.json" "${frozen}/package.json" && { (( ! disk_lock )) || safe_gate_lane_cp "${snap}/package-lock.json" "${frozen}/package-lock.json"; } \
    && { [[ ! -f "${snap}/.npmrc" ]] || safe_gate_lane_cp "${snap}/.npmrc" "${frozen}/.npmrc"; } \
    && { (( ! ws_mode || ${#ws_members[@]} == 0 )) || safe_gate_project_lane_copy_ws_manifests "${snap}" "${frozen}" "${ws_members[@]}"; } || {
    safe_gate_project_lane_refuse 100 "${verb}" "cannot prepare the frozen probe (audit-infrastructure breakage, not a package finding)" "fix temporary storage and retry"
    return $?
  }
  local cooldown_names
  cooldown_names="$(printf '%s\n' ${cooldown_excludes[@]+"${cooldown_excludes[@]}"} | jq -R . | jq -sc 'map(select(. != "")) | sort')"
  rc=0
  safe_gate_lane_config_audit "${snap}" "${proj}" "${frozen}" "${lane_dir}/npm-cache" "${lane_dir}/npm-logs" \
    "${names}" "${cooldown_days}" "${cooldown_names}" "${lane_pin_no_workspaces}" "${lock_only}" \
    "${config_input}" "${config_answer}" "${#projection_argv[@]}" "${projection_argv[@]}" "${frozen_args[@]}" || rc=$?
  if (( rc == 2 )); then
    safe_gate_lane_config_issue "${verb}" "${config_answer}"
    return $?
  elif (( rc != 0 )); then
    safe_gate_project_lane_refuse 100 "${verb}" "npm's effective configuration cannot be read (audit-infrastructure breakage, not a package finding)" "fix npm configuration or rerun install.sh, then retry"
    return $?
  fi
  if ! safe_gate_lane_selection "$(jq -c '.platform' "${config_answer}")"; then
    safe_gate_project_lane_unsupported "${verb}" "an npm whose platform selection cannot be read from its Node runtime"
    return $?
  fi
  if ! jq -c '.registries' "${config_answer}" > "${scratch}/registries-proj.json"; then
    safe_gate_project_lane_refuse 100 "${verb}" "npm's registry mapping cannot be prepared (audit-infrastructure breakage, not a package finding)" "fix temporary storage and retry"
    return $?
  fi

  # Scopes and registries by parsed identity, over everything named so far (including ruling a43).
  safe_gate_project_lane_admit "${verb}" "${admit_args[@]}" --registries "${scratch}/registries-proj.json"
  rc=$?
  SAFE_GATE_LANE_ADMIT_SNAPSHOT=0
  (( rc == 0 )) || return "${rc}"

  # ONE decision, after every check that needs the lane's npm: a committed cause cannot mask a setting that
  # would refuse on a supported project (those refused above).
  safe_gate_project_lane_decide "${verb}"
  rc=$?
  if (( rc != 0 )) || [[ "${SAFE_GATE_LANE_PASS:-0}" == 1 ]]; then
    return "${rc}"
  fi
  rc=0
  if [[ "${verb}" == "ci" ]]; then
    # ci has no projection: the plan IS the lockfile on disk, checked against the manifest by npm's
    # own frozen check (see safe_gate_project_lane_frozen_check)
    safe_gate_project_lane_frozen_check "${verb}" "fix the cause npm printed and retry" || return $?
    # the judged plan is the snapshot's lockfile, byte for byte
    if ! safe_gate_lane_cp "${snap}/package-lock.json" "${proj}/package-lock.json"; then
      safe_gate_project_lane_refuse 100 "${verb}" "cannot prepare the judged plan (audit-infrastructure breakage, not a package finding)" "fix temporary storage and retry"
      return $?
    fi
  else
    # dedupe and prune work, without a lockfile, from the INSTALLED tree (npm reads the resident
    # packages and keeps them), which the lane does not read; a lockfile-only run in the scratch copy
    # would resolve a different graph (a resident x@1.0.0 against a range that also takes 1.1.0). The
    # lane's plan for them is a lockfile on disk or nothing.
    if [[ "${verb}" == "dedupe" || "${verb}" == "prune" ]] && (( ! disk_lock )); then
      safe_gate_project_lane_refuse_kind project_shape 100 "${verb}" "npm ${verb} on a project with no lockfile is not covered by the project lane: without one npm works from the installed tree, which the lane does not read" "run npm install first, so that the project has a lockfile, then retry"
      return $?
    fi
    safe_gate_lane_npm_in "${proj}" --package-lock-only --ignore-scripts "${projection_argv[@]:2}" >"${scratch}/npm-projection.log" 2>&1 || rc=$?
    if (( rc != 0 )); then
      safe_gate_lane_show_npm_error "${scratch}/npm-projection.log"
      safe_gate_project_lane_refuse "${rc}" "${verb}" "the projection failed with npm exit ${rc}${SAFE_GATE_LANE_NPM_CODE:+ (code ${SAFE_GATE_LANE_NPM_CODE})}; ${SAFE_GATE_LANE_NPM_SHOWN_TEXT}" "fix the cause npm printed and retry"
      return $?
    fi
    # npm's `dedupe` saves nothing in lockfile-only mode when no package name is duplicated (it sets
    # save to false, and only an update list of duplicate names makes it write the lockfile). Nothing
    # stands in for npm's own plan: when npm WROTE a lockfile that differs from the snapshot's, that
    # lockfile is the plan; when it wrote none (or left the bytes as they were), the plan is the lockfile
    # on disk, byte for byte, provided npm's own frozen check accepts it (the check `ci` runs). A
    # lockfile out of step with the manifest fails that check, and is refused with npm's diagnostic.
    if [[ "${verb}" == "dedupe" ]] && { [[ ! -f "${proj}/package-lock.json" ]] || cmp -s -- "${snap}/package-lock.json" "${proj}/package-lock.json" 2>/dev/null; }; then
      safe_gate_project_lane_frozen_check "${verb}" "run npm install first, so that the lockfile is in step with the manifest, then retry" || return $?
      if ! safe_gate_lane_cp "${snap}/package-lock.json" "${proj}/package-lock.json"; then
        safe_gate_project_lane_refuse 100 "${verb}" "cannot prepare the judged plan (audit-infrastructure breakage, not a package finding)" "fix temporary storage and retry"
        return $?
      fi
    fi
  fi
  if ! jq -e '(.lockfileVersion == 2 or .lockfileVersion == 3) and (.packages | type == "object")' "${proj}/package-lock.json" >/dev/null 2>&1; then
    safe_gate_project_lane_refuse_kind project_shape 100 "${verb}" "the plan is a lockfile that is not version 2 or 3" "retry after repairing the project"
    return $?
  fi
  # Changed-manifest belt (ticket 1654, plan answer #8): determine which manifests
  # the projection changed and refuse if any manifest outside the selection's allowed
  # set was modified; nothing is written.
  local -a ws_publish_manifests=() ws_copy_manifests=()
  if (( ws_mode )); then
    local allow_root_change=0
    local -A allow_member_change=()
    if [[ "${verb}" == "install" ]] && (( ${#specs[@]} > 0 )); then
      if (( ${#ws_selected_raw[@]} > 0 )); then
        (( ! ws_include_root )) || allow_root_change=1
        local am
        for am in ${ws_selected_members[@]+"${ws_selected_members[@]}"}; do allow_member_change["${am}"]=1; done
      elif (( ws_all )); then
        (( ! ws_include_root )) || allow_root_change=1
        local am
        for am in ${ws_members[@]+"${ws_members[@]}"}; do allow_member_change["${am}"]=1; done
      else
        allow_root_change=1
      fi
    fi
    if [[ ! -f "${proj}/package.json" ]] || ! cmp -s -- "${snap}/package.json" "${proj}/package.json"; then
      if (( ! allow_root_change )); then
        if [[ "${verb}" == "update" ]]; then
          safe_gate_project_lane_refuse 100 "${verb}" "npm update with save enabled rewrote root package.json (in a workspace npm update --save rewrites manifests across the whole workspace regardless of selection)" "run npm update without --save to update only the lockfile, or edit the intended package.json ranges directly and run npm install; nothing was written"
          return $?
        else
          safe_gate_project_lane_refuse 100 "${verb}" "the projection modified root package.json outside what this workspace selection may change" "retry with the intended workspace selection; nothing was written"
          return $?
        fi
      fi
      ws_publish_manifests+=("package.json")
    else
      ws_copy_manifests+=("package.json")
    fi
    local cm
    for cm in ${ws_members[@]+"${ws_members[@]}"}; do
      if [[ ! -f "${proj}/${cm}/package.json" ]] || ! cmp -s -- "${snap}/${cm}/package.json" "${proj}/${cm}/package.json"; then
        if [[ -z "${allow_member_change[${cm}]:-}" ]]; then
          if [[ "${verb}" == "update" ]]; then
            safe_gate_project_lane_refuse 100 "${verb}" "npm update with save enabled rewrote ${cm}/package.json (in a workspace npm update --save rewrites manifests across the whole workspace regardless of selection)" "run npm update without --save to update only the lockfile, or edit the intended package.json ranges directly and run npm install; nothing was written"
            return $?
          else
            safe_gate_project_lane_refuse 100 "${verb}" "the projection modified ${cm}/package.json outside what this workspace selection may change" "retry with the intended workspace selection; nothing was written"
            return $?
          fi
        fi
        ws_publish_manifests+=("${cm}/package.json")
      else
        ws_copy_manifests+=("${cm}/package.json")
      fi
    done
  fi
  # What resolution discovered: the scopes and registries of every package of
  # the projected graph are decided BEFORE any public evidence is asked for one;
  # the sources its dependency edges name are held to the same rules after the
  # decision (a known block outranks an unsupported edge).
  safe_gate_project_lane_admit "${verb}" --registries-only --lockfile "${proj}/package-lock.json" --registries "${scratch}/registries-proj.json" || return $?

  # --- 5. judging ---------------------------------------------------------------
  local target_graph="" diff_json="" request="" evidence="${scratch}/evidence.json" report="${scratch}/report.json"
  rc=0
  target_graph="$("${safe_core}" project-graph --private-origins --project-root "${project_dir}" "${proj}/package-lock.json" 2>/dev/null)" || rc=$?
  if (( rc == 100 )); then
    safe_gate_project_lane_refuse_private_store "${verb}"
    return $?
  fi
  if (( rc != 0 )) || ! safe_gate_lane_one_doc '.schema_version == 1 and (.bindability.bound | type == "boolean") and (.bindability.unbound | type == "array") and (.graph.occurrences | type == "array")' "${target_graph}"; then
    safe_gate_project_lane_refuse 100 "${verb}" "the projected lockfile cannot be analysed (audit-infrastructure breakage, not a package finding)" "retry after repairing the project"
    return $?
  fi
  # An entry of the projected graph that cannot be bound is the decision's to
  # rule on (a known block outranks it), not refused here; the binder refuses
  # links when nothing else is at stake.
  rc=0
  diff_json="$("${safe_core}" project-diff --private-origins "${baseline_args[@]}" "${proj}/package-lock.json" 2>"${scratch}/diff.err")" || rc=$?
  if (( rc == 100 )); then
    safe_gate_project_lane_refuse_private_store "${verb}"
    return $?
  elif (( rc == 3 )); then
    # A baseline that cannot be read is missing evidence about the project.
    local diff_live=1
    if [[ "${baseline_kind}" == committed ]] && (( ! disk_is_baseline )); then diff_live=0; fi
    safe_gate_project_lane_baseline_refuse "${diff_live}" 102 "${verb}" "the ${baseline_kind} baseline lockfile cannot be read, so what the command introduces cannot be told (audit-infrastructure breakage, not a package finding)" "repair the lockfile and retry"
    return $?
  elif (( rc != 0 )) || ! safe_gate_lane_one_doc '.schema_version == 1 and (.difference | type == "object") and (.evidence_request | type == "array")
      and ([.evidence_request[] | (.name | type == "string") and (.version | type == "string")] | all)
      and (.cooldown_request | type == "array") and ([.cooldown_request[] | (.name | type == "string") and (.version | type == "string") and (.host | type == "string")] | all)' "${diff_json}"; then
    safe_gate_project_lane_refuse 100 "${verb}" "the lockfile analysis failed or returned an unreadable result (exit ${rc}; audit-infrastructure breakage, not a package finding)" "rerun install.sh and retry"
    return $?
  fi
  # Both documents travel in files: a graph can be larger than one argument may be.
  printf '%s\n' "${target_graph}" > "${scratch}/target-graph.json"
  printf '%s\n' "${diff_json}" > "${scratch}/diff.json"
  if ! request="$(jq -ec --slurpfile g "${scratch}/target-graph.json" '{packages: [.evidence_request[] | {name, version}],
        blocklist_names: ([$g[0].graph.occurrences[] | .name, (.alias // empty), (.private_name // empty)] | unique)}' "${scratch}/diff.json" 2>/dev/null)"; then
    safe_gate_project_lane_refuse 100 "${verb}" "the lockfile analysis returned an unreadable result (audit-infrastructure breakage, not a package finding)" "rerun install.sh and retry"
    return $?
  fi
  # Defense in depth: no private name may reach a public advisory or publish-time
  # service (blocklist_names is local-only and never sent off-machine).
  if ! "${safe_core}" exact-versions <<<"${request}" >/dev/null 2>&1; then
    safe_gate_project_lane_unsupported_kind command_form "${verb}" "a package in the evidence request whose version is not an exact version"
    return $?
  fi
  if ! jq -ec --slurpfile d "${scratch}/diff.json" '{names: (([.packages[].name] + [$d[0].cooldown_request[].name]) | map(., ascii_downcase) | unique)}' <<<"${request}" >"${scratch}/evidence-names.json" 2>/dev/null; then
    safe_gate_project_lane_refuse 100 "${verb}" "the evidence request cannot be read back (audit-infrastructure breakage, not a package finding)" "rerun install.sh and retry"
    return $?
  fi
  safe_gate_project_lane_private_names "${verb}" "${scratch}/evidence-names.json"
  rc=$?
  if (( rc != 0 )); then
    return "${rc}"
  fi
  rc=0
  # the evidence window starts BEFORE the first evidence read, and so does the judging phase: from here a refusal is never
  # confirmable (the lane then holds findings; missing evidence has its own confirmation)
  SAFE_GATE_LANE_PHASE=judging
  evidence_read_at="${SECONDS}"
  local evidence_why=""
  # the reader finds its own core, the sibling of the auditor this lane runs (the one it verified): nothing of the caller's environment names it
  safe_start "${lane_audit}" scanner-batch --evidence --state-dir "${state_dir}" <<<"${request}" >"${evidence}" 2>"${scratch}/evidence.err" || rc=$?
  if (( rc != 0 )); then
    evidence_why="the advisory reader exited ${rc}"
  elif ! jq -e '.schema_version == 1 and (.identities | type == "array") and (.blocklist | type == "array")' "${evidence}" >/dev/null 2>&1; then
    # an answer that is not a result is no result: the same missing evidence as a reader that failed
    rc=65
    evidence_why="the advisory reader answered something unreadable"
  fi
  if (( rc != 0 )); then
    # A reader that fails leaves the advisory coverage (and the blocklist, which the same reader reads) MISSING; it does not
    # end the command before what is already known is judged: the cached Socket blocks and the decision still run, and a
    # block they establish ends the command (104) first.
    if ! jq -ec --arg why "${evidence_why}" '{schema_version: 1, policy: {block_severities: ["critical"]},
          identities: [.packages[] | {name, version, coverage: "missing", gap: $why, advisories: []}], blocklist: []}' <<<"${request}" >"${evidence}" 2>/dev/null; then
      safe_gate_project_lane_refuse 102 "${verb}" "advisory evidence cannot be read (the reader exited ${rc}; audit-infrastructure breakage, not a package finding)" "fix connectivity or run safe doctor, then retry"
      return $?
    fi
    if (( rc == 65 )); then
      safe_gate_err "safe: project lane: the advisory reader answered something unreadable: advisory coverage and the blocklist were not read"
    else
      safe_gate_err "safe: project lane: the advisory reader failed (exit ${rc}): advisory coverage and the blocklist were not read"
    fi
  fi
  # The cooldown's reading: the publish time of every introduced registry version of a public host, per exact
  # version (cached in safe's data directory), and for a named exact version inside the window the advisories it
  # fixes. A time that cannot be read is a gap in the document, not a failure of this step.
  local releases="${scratch}/releases.json" release_request="${scratch}/release-request.json"
  if ! jq -ec --argjson days "${cooldown_days}" --arg fix "${cooldown_fix}" --argjson roots "${roots_json}" \
      '{schema_version: 1, policy: {cooldown_days: $days, security_fix: $fix}, roots: $roots, identities: (.cooldown_request | unique_by([.name, .version]))}' "${scratch}/diff.json" >"${release_request}" 2>/dev/null; then
    safe_gate_project_lane_refuse 100 "${verb}" "the cooldown's request cannot be formed (audit-infrastructure breakage, not a package finding)" "rerun install.sh and retry"
    return $?
  fi
  # What the evidence already establishes is decided BEFORE any publish time is read: a malice signal or a blocking
  # advisory ends the command (104) without the registry being asked, so that no network wait is spent under the
  # project lock on a command that cannot go on. The first decision carries the readings as not made; it is
  # decisive only when it ends in a block, and the reading and the final decision follow otherwise.
  local releases_failure=""
  # Socket, from the cache alone: a blocking result already cached for ANY public registry artifact of the target
  # graph is malice (no call is made for it). The reader is the one beside safe's dispatcher, in its evidence-only
  # mode (asks nothing, decides nothing, writes no record); a reader that fails leaves the cache unread, which is
  # missing evidence stated as such, never a clean cache.
  local socket="${scratch}/socket.json" socket_cache="${scratch}/socket-cache.json" socket_roots="${scratch}/socket-roots.json" socket_why=""
  # every public identity of the target graph, bundled members included (a member's public standing comes from its parent)
  safe_gate_project_lane_socket_cache_read "${lane_audit}" "${safe_core}" "${scratch}" "${socket_cache}"
  case $? in
    0) ;;
    1) safe_gate_project_lane_refuse 100 "${verb}" "the Socket cache request cannot be formed (audit-infrastructure breakage, not a package finding)" "rerun install.sh and retry"; return $? ;;
    *) safe_gate_project_lane_refuse 100 "${verb}" "the Socket cache document cannot be assembled (audit-infrastructure breakage, not a package finding)" "rerun install.sh and retry"; return $? ;;
  esac
  cp -- "${socket_cache}" "${socket}"
  safe_gate_project_lane_releases_missing "${release_request}" "not read: an established block ends the command first" "${releases}" skipped || {
    safe_gate_project_lane_refuse 100 "${verb}" "the cooldown's readings cannot be set aside (audit-infrastructure breakage, not a package finding)" "rerun install.sh and retry"
    return $?
  }
  # the bundles likewise: no tarball is fetched for a command an established block ends (`skipped`: a clear decision that rests
  # on it is refused by safe_gate_project_lane_report_ok)
  local bundles="${scratch}/bundles.json"
  printf '{"schema_version":1,"skipped":true,"members":[]}\n' >"${bundles}" || {
    safe_gate_project_lane_refuse 100 "${verb}" "the reading of the bundled entries cannot be set aside (audit-infrastructure breakage, not a package finding)" "fix temporary storage and retry"
    return $?
  }
  safe_gate_project_lane_decide_final
  late_unread=1
  if (( rc != 104 )); then
    safe_gate_project_lane_late_evidence || return $?
    late_unread=0
    # The evidence reaches the decision exactly as the reader wrote it.
    safe_gate_project_lane_decide_final
  fi
  if (( rc != 0 && rc != 100 && rc != 102 && rc != 104 )); then
    safe_gate_project_lane_refuse 102 "${verb}" "the decision cannot read its evidence (exit ${rc}; audit-infrastructure breakage, not a package finding)" "rerun install.sh or run safe doctor, then retry"
    return $?
  fi
  if ! safe_gate_project_lane_report_ok "${report}" "${rc}"; then
    safe_gate_project_lane_refuse 102 "${verb}" "the decision returned an incomplete or inconsistent report (audit-infrastructure breakage, not a package finding)" "rerun install.sh and retry"
    return $?
  fi
  # The decision is validated, and from here on a document exists for every end: what the command's report document (written once, at the end) rests on is noted here, and the decision
  # report itself stays in the scratch, where the gate decides from it (ticket 1639).
  SAFE_GATE_LANE_FACT_VERB="${verb}"
  SAFE_GATE_LANE_FACT_DRYRUN="${dry_run}"
  SAFE_GATE_LANE_FACT_LOCKONLY="${lock_only}"
  SAFE_GATE_LANE_FACT_DATA="${data_root}"
  safe_gate_project_lane_note_judged "${proj}/package-lock.json" "${baseline_file}"
  # Adverse evidence on an exact identity: a receipt it supersedes is revoked by today's own audit, whatever this command's end.
  safe_gate_project_lane_revoke "${lane_audit}" "${report}" "${scratch}"
  if ! safe_gate_project_lane_report "${verb}" "${report}" "${evidence}" "${proj}/package-lock.json"; then
    safe_gate_project_lane_refuse 102 "${verb}" "the decision report cannot be rendered (audit-infrastructure breakage, not a package finding)" "rerun install.sh and retry"
    return $?
  fi
  # Which baseline the differential was taken against, and what the lockfile on disk
  # added to it. An entry the lockfile on disk carries that the baseline does not is an introduced
  # artifact of the target like any other, so the decision (advisories, malice and the cooldown's
  # reading of its age) already judged it; ${scratch}/disk-introduced.json only says how many there
  # are, for the report.
  if [[ "${verb}" == "ci" ]]; then
    # ci judges no difference: what it installs is the whole lockfile, so malice is read over every
    # entry of it and the advisories the baseline already carries are reported, never gating.
    local ci_line=""
    ci_line="$(jq -r --slurpfile g "${scratch}/target-graph.json" --slurpfile e "${evidence}" --arg kind "${baseline_kind}" '
      def n($s): [.advisories.already_present[] | select(.severity == $s)] | length;
      ([$g[0].graph.occurrences[] | select(.kind == "registry" and .public_evidence == true) | "\(.name)@\(.version)"] | unique) as $t
      | ([$e[0].identities[] | select(.coverage == "complete") | "\(.name)@\(.version)" | select(. as $k | $t | index($k) != null)] | length) as $ok
      | ($t | length) as $all
      | "safe: project lane: npm ci: \($g[0].graph.occurrences | length) entries of the lockfile "
        + (if $ok == $all then "checked for malice (blocklist by name, known-malware records)"
           else "submitted for the malice check (blocklist by name checked; known-malware records read for \($ok) of \($all) identities of the target, the rest unread)" end)
        + "; baseline: \($kind); \(.advisories.already_present | length) advisories already present"
        + (if (.advisories.already_present | length) > 0
           then " (" + ([["critical", n("critical")], ["high", n("high")], ["moderate", n("moderate")], ["low", n("low")], ["unknown", ([.advisories.already_present[] | select(.severity != "critical" and .severity != "high" and .severity != "moderate" and .severity != "low")] | length)]]
                         | map(select(.[1] > 0) | "\(.[0]) \(.[1])") | join(", ")) + ")"
           else "" end)' "${report}" 2>/dev/null)" && [[ -n "${ci_line}" ]] || ci_line=""
    [[ -z "${ci_line}" ]] || safe_gate_err "${ci_line}"
  fi
  case "${baseline_kind}" in
    committed) safe_gate_err "safe: project lane: baseline: the lockfile committed at the head of the git work tree" ;;
    recorded) safe_gate_err "safe: project lane: baseline: a lockfile safe judged clear and recorded for this project" ;;
    *) safe_gate_err "safe: project lane: baseline: empty (no lockfile is committed or stored: the whole resolved graph is introduced)" ;;
  esac
  if (( disk_lock && ! disk_is_baseline )); then
    local disk_json="" disk_count=""
    disk_json="$("${safe_core}" project-diff --private-origins "${baseline_args[@]}" "${snap}/package-lock.json" 2>/dev/null)" \
      && jq --slurpfile g "${scratch}/target-graph.json" '
           ([$g[0].graph.occurrences[] | [.name, .version, .origin, .integrity]]) as $target
           | .difference.introduced | map(select([.name, .version, .origin, .integrity] as $k | any($target[]; . == $k)))' \
           <<<"${disk_json}" >"${scratch}/disk-introduced.json" 2>/dev/null \
      && disk_count="$(jq -r 'length' "${scratch}/disk-introduced.json" 2>/dev/null)"
    if [[ "${disk_count}" =~ ^[0-9]+$ ]]; then
      safe_gate_err "safe: project lane: the lockfile on disk is not the baseline: ${disk_count} entries added on disk and kept in the judged target were judged as introduced"
    else
      safe_gate_project_lane_refuse 102 "${verb}" "the lockfile on disk could not be compared with the baseline (audit-infrastructure breakage, not a package finding)" "rerun install.sh and retry"
      return $?
    fi
  fi
  # At the operator's terminal, and only there, each class the decision leaves is resolved on its own, in its order (see
  # safe_gate_project_lane_prompts). An agent session, a dry run and a session with no terminal are never asked.
  if (( rc != 0 )) && (( ! dry_run )) && safe_gate_operator_terminal; then
    local prompt_rc=0
    safe_gate_project_lane_prompts || prompt_rc=$?
    if (( prompt_rc == 3 )); then
      return "${late_rc}"
    elif (( prompt_rc == 0 )); then
      safe_gate_err "safe: project lane: every class left was resolved at your terminal; the decision is clear"
    fi
  fi
  if (( rc != 0 )); then
    local text="" stake todo
    text="$(safe_gate_project_lane_outcome_text "${report}")" || text=""
    stake="${text%%|*}"
    todo="${text#*|}"
    [[ -n "${text}" && "${text}" == *"|"* ]] || { stake="the decision stopped the command"; todo="see the report above"; }
    if [[ -n "${decline_text}" ]]; then
      stake="${decline_text%%; *}"
      todo="${decline_text#*; }"
    fi
    safe_gate_project_lane_refuse "${rc}" "${verb}" "${stake}" "${todo}"
    return $?
  fi
  # The decision is clear: the projected graph's sources are held to the rules now.
  if (( ws_mode )); then
    rc=0
    admit_text="$("${safe_core}" project-lockfile-admit ${ws_member_flags[@]+"${ws_member_flags[@]}"} "${proj}/package-lock.json" 2>&1)" || rc=$?
    if (( rc == 30 )); then
      safe_gate_project_lane_refuse 100 "${verb}" "the projected lockfile cannot be admitted ($(printf '%s' "${admit_text}" | tr '\n' ';'))" "repair the workspace configuration and retry"
      return $?
    elif (( rc != 0 )); then
      safe_gate_project_lane_refuse 100 "${verb}" "the projected lockfile could not be checked (audit-infrastructure breakage, not a package finding)" "rerun install.sh and retry"
      return $?
    fi
  fi
  safe_gate_project_lane_admit "${verb}" --lockfile "${proj}/package-lock.json" --registries "${scratch}/registries-proj.json" || return $?
  # ... and npm's own parser reads what this final admission admitted, before a dry run
  # returns and before anything is bound.
  rc=0
  safe_gate_lane_agreement "${scratch}/admit.json" || rc=$?
  if (( rc == 2 )); then
    safe_gate_project_lane_unsupported "${verb}" "${SAFE_GATE_LANE_REASON}"
    return $?
  elif (( rc != 0 )); then
    safe_gate_project_lane_refuse 100 "${verb}" "the selected npm's parser cannot be asked (audit-infrastructure breakage, not a package finding)" "rerun install.sh or run safe doctor, then retry"
    return $?
  fi
  if (( dry_run )); then
    safe_gate_err "safe: project lane: --dry-run: nothing was written to the project"
    safe_gate_project_lane_scripts_report "${verb}" lockfile "${proj}/package-lock.json" "$(safe_gate_project_lane_previous_tree)" 0
    return 0
  fi

  # --- 6. bind ----------------------------------------------------------------------
  state_dir="${lane_dir}/state"
  # The selection (os, cpu, libc, omissions), already computed by the selected Node
  # and decoded without loss.
  local -a bind_selection=(--os "${SAFE_GATE_LANE_SEL[0]}" --cpu "${SAFE_GATE_LANE_SEL[1]}")
  local sel_i
  [[ -z "${SAFE_GATE_LANE_SEL[2]}" ]] || bind_selection+=(--libc "${SAFE_GATE_LANE_SEL[2]}")
  for (( sel_i=3; sel_i<${#SAFE_GATE_LANE_SEL[@]}; sel_i++ )); do
    bind_selection+=(--omit "${SAFE_GATE_LANE_SEL[sel_i]}")
  done

  safe_gate_npm_scrub_script_env
  local -a copy_args=() live_args=(
    --live "package.json=${manifest_sum}" --live "package-lock.json=${lock_sum}" --live "npm-shrinkwrap.json=absent")
  if [[ -f "${snap}/.npmrc" ]]; then
    (( lock_only )) || copy_args=(--copy ".npmrc=${snap}/.npmrc")
    live_args+=(--live ".npmrc=${npmrc_sum}")
  else
    live_args+=(--live ".npmrc=absent")
  fi
  local previous_tree=""
  (( lock_only )) || previous_tree="$(safe_gate_project_lane_previous_tree)"
  local -a bind_cmd=("${safe_core}" project-bind --project "${project_dir}" --lock-fd "${SAFE_GATE_LANE_LOCKFD}" --state-dir "${state_dir}")
  if (( ws_mode && ${#ws_members[@]} > 0 )); then
    local bm
    bind_cmd+=(--publish "package-lock.json=${proj}/package-lock.json")
    for bm in ${ws_publish_manifests[@]+"${ws_publish_manifests[@]}"}; do
      bind_cmd+=(--publish "${bm}=${proj}/${bm}")
    done
    for bm in ${ws_copy_manifests[@]+"${ws_copy_manifests[@]}"}; do
      copy_args+=(--copy "${bm}=${snap}/${bm}")
    done
    for bm in ${ws_members[@]+"${ws_members[@]}"}; do
      live_args+=(--live "${bm}/package.json=${ws_member_sha[${bm}]}")
    done
    bind_cmd+=(${ws_member_flags[@]+"${ws_member_flags[@]}"})
    if (( ! lock_only )); then
      if [[ "${verb}" == "ci" ]] && (( ${#ws_selected_roots[@]} )); then
        local sr
        for sr in "${ws_selected_roots[@]}"; do
          if [[ -z "${sr}" ]]; then
            bind_selection+=(--select-root)
          else
            bind_selection+=(--selected-root "${sr}")
          fi
        done
      fi
      local mb
      for mb in ${ws_member_bins[@]+"${ws_member_bins[@]}"}; do
        bind_selection+=(--member-bin "${mb}")
      done
    fi
  else
    bind_cmd+=(--publish "package.json=${proj}/package.json" --publish "package-lock.json=${proj}/package-lock.json")
  fi
  if (( lock_only )); then
    # npm install --package-lock-only: the judged files are published and nothing is
    # installed (no command, no environment, no selection, no tree).
    bind_cmd+=(--files-only ${copy_args[@]+"${copy_args[@]}"} "${live_args[@]}")
  else
    bind_cmd+=(${copy_args[@]+"${copy_args[@]}"} "${live_args[@]}" --env-fd 3 "${bind_selection[@]}" \
      -- "${SAFE_GATE_LANE_NODE}" "${scratch}/lane-probe.cjs" "${SAFE_GATE_LANE_NPM_DIR}" config-stage "${config_input}" \
      "${SAFE_GATE_LANE_NPM[@]}" "${frozen_args[@]}")
  fi
  # The lockfile this command judged clear is RECORDED (under its own digest) before the
  # binder runs: if it cannot be recorded nothing is published. Whether the publication then
  # completes no longer matters to the baseline: if it did, the lockfile on disk is the
  # recorded one; if it did not, the lockfile on disk is still the previous baseline.
  rc=0
  # The evidence the prompts' answers rest on may not be older than the window when it is used: enforced here, immediately
  # before the baseline is recorded and the binder starts (the clock started before the first evidence read).
  if safe_gate_project_lane_window_expired; then
    safe_gate_project_lane_window_refuse
    return $?
  fi
  if (( gap_confirmed )) || [[ "$(jq -r '.unjudged // false' "${report}" 2>/dev/null)" == true ]]; then
    # missing evidence, a Socket outage, or a one-command private-origin review was confirmed:
    # the lockfile is not recorded as judged so the next command judges it again
    if jq -e 'any(.private_review[]?; .confirmed == true)' "${report}" >/dev/null 2>&1 && (( ! gap_confirmed )); then
      safe_gate_err "safe: project lane: the lockfile is not recorded as judged: a private-origin review was confirmed for this command only"
    else
      safe_gate_err "safe: project lane: the lockfile is not recorded as judged: evidence was missing and you confirmed this command without it"
    fi
  else
  "${safe_core}" project-baseline record "${record_args[@]}" --file "${proj}/package-lock.json" >/dev/null 2>"${scratch}/baseline-write.err" || rc=$?
  fi
  if (( rc != 0 )); then
    safe_gate_project_lane_refuse 102 "${verb}" "the judged lockfile cannot be recorded ($(safe_gate_lane_clean "$(head -n 1 "${scratch}/baseline-write.err" 2>/dev/null)")), so nothing was published (audit-infrastructure breakage, not a package finding)" "fix safe's data directory (${state_dir}) and retry"
    return $?
  fi
  # The binder runs as a child that is waited for. From BEFORE it is started until
  # its report is delivered, a signal to this shell is only recorded and forwarded
  # to it (never ends this command with the child outstanding); its real status is
  # collected, and everything it (and its npm child) prints is cleaned here.
  local bind_rc=0 bind_pid="" rc2=0
  # a baseline write that began inside the window and ended after it does not start the binder
  if safe_gate_project_lane_window_expired; then
    safe_gate_project_lane_window_refuse
    return $?
  fi
  SAFE_GATE_LANE_DEFER=1
  safe_gate_project_lane_expect bind
  SAFE_GATE_LANE_BIND_PID=""
  if (( lock_only )); then
  "${bind_cmd[@]}" >"${scratch}/bind.json" 2>"${scratch}/bind.err" </dev/null &
  else
    "${bind_cmd[@]}" >"${scratch}/bind.json" 2>"${scratch}/bind.err" </dev/null 3< <(safe_gate_lane_emit_env) &
  fi
  bind_pid=$!
  SAFE_GATE_LANE_BIND_PID="${bind_pid}"
  # a signal that arrived between the spawn and this line
  [[ -z "${SAFE_GATE_LANE_SIGNAL}" ]] || kill "-${SAFE_GATE_LANE_SIGNAL}" "${bind_pid}" 2>/dev/null
  while :; do
    wait "${bind_pid}"
    bind_rc=$?
    kill -0 "${bind_pid}" 2>/dev/null || break
  done
  # A wait cut short by a signal that raced the child's exit: take the child's own status.
  if (( bind_rc > 128 )) && [[ -n "${SAFE_GATE_LANE_SIGNAL}" ]]; then
    wait "${bind_pid}" 2>/dev/null
    rc2=$?
    (( rc2 == 127 )) || bind_rc="${rc2}"
  fi
  local expected_published_json='["package-lock.json","package.json"]'
  if (( ws_mode && ${#ws_members[@]} > 0 )); then
    expected_published_json="$(printf '%s\n' "package-lock.json" ${ws_publish_manifests[@]+"${ws_publish_manifests[@]}"} | jq -R . | jq -sc 'sort')"
  fi
  safe_gate_lane_render "${scratch}/bind.err"
  safe_gate_project_lane_bind_result "${verb}" "${bind_rc}" "${scratch}/bind.json" "${lock_only}" "${expected_published_json}"
  rc=$?
  # the publication is verified: the fact is set at once (a signal from here on ends the command with the publication in the document)
  if (( rc == 0 && lock_only )); then SAFE_GATE_LANE_FACT_PUBLISHED=lockfile; elif (( rc == 0 )); then SAFE_GATE_LANE_FACT_PUBLISHED=tree; fi
  if (( rc == 0 )); then
    safe_gate_project_lane_log_private "${report}"
  fi
  if (( rc == 0 && ! lock_only )); then
    # the tree is verified and published: only now are the install records written (still under the deferral: they complete)
    safe_gate_project_lane_record_confirmed "${lane_audit}" "${scratch}" "${scratch}/bind.json" "${report}" "${ws_tie_targets_json}"
    safe_gate_project_lane_record_closures "${lane_audit}" "${scratch}" "${scratch}/bind.json" "${report}"
    safe_gate_project_lane_audit_roots "${lane_audit}" "${safe_core}" "${report}" "${scratch}" "${scratch}/bind.json" "${ws_tie_targets_json}"
  fi
  # The binder has returned and what it left is recorded: the deferral that protected it ends HERE, and a signal that came in while it
  # was running (and that it did not carry) is acted on now, before the scripts are read.
  SAFE_GATE_LANE_DEFER=0
  (( rc != 0 )) || safe_gate_lane_replay_signal
  if (( rc == 0 && lock_only )); then
    safe_gate_err "safe: project lane: --package-lock-only: the judged package.json and package-lock.json were published; no tree was installed"
    safe_gate_project_lane_scripts_report "${verb}" lockfile "${proj}/package-lock.json" "$(safe_gate_project_lane_previous_tree)" 0
  elif (( rc == 0 )); then
    # a bare install and ci are the commands for which npm runs the project's own scripts (an install that names packages does not)
    local want_root=0
    if [[ "${verb}" == ci ]] || { [[ "${verb}" == install ]] && (( ${#specs[@]} == 0 )); }; then want_root=1; fi
    safe_gate_project_lane_scripts_report "${verb}" tree "${proj}/package-lock.json" "${previous_tree}" "${want_root}"
  fi
  return "${rc}"
}

# npm's own frozen check of the lockfile on disk against the manifest: `npm ci --dry-run`, in the frozen
# copy, with the lane's flags (no tree is touched, nothing is fetched for a lockfile in step). npm's
# error, and its status, reach the operator when it fails. $1 verb, $2 the way out for the final line.
# Reads the locals of safe_gate_project_lane_run (scratch, frozen, dest, carry, capture_flags).
safe_gate_project_lane_frozen_check() {
  local verb="$1" todo="$2" rc=0
  local -a check_ws=()
  if [[ "${verb}" == "ci" ]] && (( ${#ws_cli_args[@]} )); then
    check_ws=("${ws_cli_args[@]}")
  fi
  safe_gate_lane_npm_in "${frozen}" ci --dry-run --ignore-scripts --no-audit --no-fund \
    "--git=${SAFE_GATE_LANE_GIT}" --allow-git=none "${dest[@]}" "${capture_flags[@]}" ${pin_args[@]+"${pin_args[@]}"} ${carry[@]+"${carry[@]}"} ${check_ws[@]+"${check_ws[@]}"} >"${scratch}/npm-frozen-check.log" 2>&1 || rc=$?
  if (( rc != 0 )); then
    safe_gate_lane_show_npm_error "${scratch}/npm-frozen-check.log"
    safe_gate_project_lane_refuse "${rc}" "${verb}" "npm's own frozen check failed with npm exit ${rc}${SAFE_GATE_LANE_NPM_CODE:+ (code ${SAFE_GATE_LANE_NPM_CODE})}; ${SAFE_GATE_LANE_NPM_SHOWN_TEXT}" "${todo}"
    return $?
  fi
  return 0
}

# What the binder reported, to the operator, and the command's exit status.
safe_gate_project_lane_bind_result() {
  local verb="$1" rc="$2" doc="$3" files_only="${4:-0}" expected_published="${5:-[\"package-lock.json\",\"package.json\"]}" outcome="" line="" detail="" npm_status=""
  # One document whose outcome and exit agree with each other and with the
  # process status; a success also shows the strict verification and a
  # committed publication (the empty-tree success is a verified empty install).
  # A binder that died of a signal before it produced any document was cancelled during
  # start-up: an interruption (128 plus the signal), never an unusable result.
  if [[ ! -s "${doc}" ]] && (( rc > 128 && rc < 193 )); then
    safe_gate_project_lane_refuse "${rc}" "${verb}" "interrupted before the binder reported anything; the project is as it was" "rerun the command"
    return $?
  fi
  if ! jq -e -s --argjson rc "${rc}" --argjson lo "${files_only}" --argjson exp "${expected_published}" '
      length == 1 and (.[0] | . as $d
      | $d.schema_version == 1 and ($d.outcome | type == "string") and ($d.exit | type == "number") and $d.exit == $rc
      and ($d.recovery.left | type == "array") and ($d.publication.retained | type == "array")
      and ({"published": 0, "refused": 30, "install_failed": 31, "verification_failed": 32, "inputs_changed": 33,
            "interrupted": 34, "publication_failed": 35, "install_unsettled": 36}[$d.outcome] == $rc)
      and (if $d.outcome == "published"
           then $rc == 0 and (if $lo == 1 then ($d.verification == null and $d.install.ran == false)
                              else ($d.verification.ok == true) and ($d.verification.problems | type == "array") and ($d.verification.problems | length) == 0 end)
                and ($d.publication.state == "committed") and ($d.publication.retained | length) == 0
                and (($d.publication.published | sort) == ($exp | sort)) and ($d.inputs_changed | type == "array") and ($d.inputs_changed | length) == 0
           else $rc != 0 end))' "${doc}" >/dev/null 2>&1; then
    safe_gate_project_lane_refuse 100 "${verb}" "project-bind returned no usable result (exit ${rc}); the project may hold a leftover staging directory" "rerun the command; run safe doctor if it repeats"
    return $?
  fi
  # What it found and what it kept, always shown.
  while IFS= read -r line; do
    [[ -n "${line}" ]] && safe_gate_err "safe: project lane: left in the project, not removed: $(safe_gate_lane_clean "${line}")"
  done < <(jq -r '.recovery.left[] | "\(.name) (\(.reason))"' "${doc}" 2>/dev/null)
  while IFS= read -r line; do
    [[ -n "${line}" ]] && safe_gate_err "safe: project lane: RETAINED, inspect it: $(safe_gate_lane_clean "${line}")"
  done < <(jq -r '.publication.retained[] | "\(.name) at \(.location): \(.observed)"' "${doc}" 2>/dev/null)
  if jq -e '.staging.removed == false and (.staging.path | length > 0)' "${doc}" >/dev/null 2>&1; then
    safe_gate_err "safe: project lane: a staging directory was kept: $(safe_gate_lane_clean "$(jq -r '.staging.path' "${doc}")")"
  fi
  outcome="$(jq -r '.outcome' "${doc}")"
  detail="$(jq -r '"\(.reason): \(.detail)"' "${doc}" 2>/dev/null)"
  case "${outcome}" in
    published)
      return 0
      ;;
    install_failed)
      npm_status="$(jq -r '.install.exit_code // empty' "${doc}")"
      local npm_signal how
      npm_signal="$(jq -r '.install.signal // empty' "${doc}")"
      if [[ "${npm_status}" =~ ^[0-9]+$ ]] && (( npm_status >= 1 && npm_status <= 255 )); then
        how="npm exit ${npm_status}"
      elif [[ -n "${npm_signal}" ]]; then
        case "${npm_signal}" in
          hangup) npm_status=129 ;; interrupt) npm_status=130 ;; quit) npm_status=131 ;; aborted) npm_status=134 ;;
          killed) npm_status=137 ;; "segmentation fault") npm_status=139 ;; terminated) npm_status=143 ;; *) npm_status=137 ;;
        esac
        how="npm killed by a signal (${npm_signal})"
      else
        npm_status=1
        how="npm failed"
      fi
      safe_gate_project_lane_refuse "${npm_status}" "${verb}" "the frozen installation failed (${how}; its own diagnostic is above) and nothing was published: the project is as it was" "fix the cause npm printed and rerun the command"
      return $?
      ;;
    verification_failed)
      safe_gate_project_lane_refuse 100 "${verb}" "the installed tree differs from the judged lockfile ($(jq -r '[.verification.problems[]? | "\(.path): \(.problem)"] | .[0:3] | join("; ")' "${doc}" 2>/dev/null)); nothing was published: the project is as it was" "if the lockfile lists entries that no dependency of the manifest needs (a stale or hand-edited one), run npm install first to refresh it and retry; otherwise retry, and report it with safe doctor if it repeats"
      return $?
      ;;
    inputs_changed)
      safe_gate_project_lane_refuse 100 "${verb}" "a project input changed since it was judged ($(jq -r '[.inputs_changed[]? | .path] | join(", ")' "${doc}" 2>/dev/null)); nothing was published" "retry the command"
      return $?
      ;;
    interrupted)
      safe_gate_project_lane_refuse 130 "${verb}" "interrupted before publication; the project is as it was" "rerun the command"
      return $?
      ;;
    publication_failed)
      safe_gate_project_lane_refuse 100 "${verb}" "publication failed and was undone as far as it could be (state $(jq -r '.publication.state' "${doc}"), tree $(jq -r '.publication.tree' "${doc}"))" "inspect the project and rerun the command"
      return $?
      ;;
    install_unsettled)
      safe_gate_project_lane_refuse 100 "${verb}" "the frozen installation's process group could not be shown to have ended; its staging directory was kept" "check for stray npm processes, then rerun the command"
      return $?
      ;;
    refused)
      safe_gate_project_lane_refuse 100 "${verb}" "the binder refused before running anything (${detail})" "fix what it names and rerun the command"
      return $?
      ;;
    *)
      safe_gate_project_lane_refuse 100 "${verb}" "project-bind reported an unknown outcome (${outcome})" "rerun install.sh and retry"
      return $?
      ;;
  esac
}

safe_gate_project_lane_git() {
  local project_dir="$1" name
  local -a unset_args=()
  shift
  # A bounded environment: none of the caller's GIT_* variables (a different repository,
  # object store, index, configuration or namespace) reaches git; replacement objects and
  # lazy fetching of missing objects are off (the option is passed on EVERY call, so a git
  # that does not know it fails the call instead of fetching), and nothing prompts.
  while IFS= read -r name; do
    unset_args+=(-u "${name}")
  done < <(compgen -e | grep '^GIT_' || true)
  env ${unset_args[@]+"${unset_args[@]}"} GIT_NO_REPLACE_OBJECTS=1 GIT_NO_LAZY_FETCH=1 GIT_LITERAL_PATHSPECS=1 GIT_OPTIONAL_LOCKS=0 GIT_TERMINAL_PROMPT=0 LC_ALL=C \
    git --no-replace-objects --no-lazy-fetch --literal-pathspecs -C "${project_dir}" "$@"
}

safe_gate_lane_why() { SAFE_GATE_LANE_REASON="$1"; }

# The oldest git with the no-lazy-fetch switch (`git --no-lazy-fetch`, GIT_NO_LAZY_FETCH) is
# 2.45.0. The lane does not trust the version number alone: it PROBES the very invocation it
# uses, on a command that cannot fetch, and refuses a git that does not accept it.
# Returns 0 when this git can be bound to local-only reads.
safe_gate_project_lane_git_local_only() {
  local project_dir="$1" version
  if ! safe_gate_project_lane_git "${project_dir}" version >/dev/null 2>&1; then
    version="$(git --version 2>/dev/null)" || version="no git"
    safe_gate_lane_why "this git (${version}) cannot be bound to local-only reads: it does not support disabling lazy fetches (git 2.45.0 or newer is required)"
    return 1
  fi
  return 0
}

# The lockfile committed at the head of the project's git work tree, read with three
# outcomes: 0 present (the bytes are in $2), 1 ESTABLISHED absent (no work tree, an unborn
# branch, or the path is not in the head's tree), 2 UNREADABLE (git that cannot be bound to
# local reads, a repository that cannot be probed, HEAD that does not name a commit, a
# missing or corrupt commit, tree or blob, an entry that is not a regular file); the reason
# is in SAFE_GATE_LANE_REASON.
# The repository is discovered ONCE, from the project directory; every later command names
# that git directory and work tree explicitly, so none rediscovers. HEAD is resolved to ONE
# commit and everything is read from it. The raw tree entry's mode is read from the raw tree
# (git shows 100664 as 100644): accepted are 100644, 100664 and 100755, the three forms of a
# regular file; a link (120000), a submodule (160000) and anything else are refused.
safe_gate_project_lane_committed() {
  local project_dir="$1" out="$2" name="${3:-package-lock.json}" dir="$1" found=0 gitdir worktree prefix commit ref entry kind sha tree_sha raw mode status hashlen
  local -a repo=()
  SAFE_GATE_LANE_REASON=""
  while :; do
    # A candidate repository: a .git file or link, or a .git directory that holds any of HEAD,
    # objects, refs (git itself walks past an empty one; a damaged one is NOT passed over).
    # This only decides whether to ask git at all; git then must choose THIS candidate.
    if [[ -f "${dir}/.git" || -L "${dir}/.git" || ( -d "${dir}/.git" && ( -e "${dir}/.git/HEAD" || -e "${dir}/.git/objects" || -e "${dir}/.git/refs" || -L "${dir}/.git/HEAD" ) ) ]]; then
      found=1
      break
    fi
    [[ "${dir}" != "/" ]] || break
    dir="$(dirname -- "${dir}")"
  done
  if (( ! found )); then
    SAFE_GATE_LANE_NOGIT=1
    return 1
  fi
  safe_gate_project_lane_git_local_only "${project_dir}" || return 2
  # discovery, once
  # discovery, in ONE git process: its four answers cannot come from two repositories
  local -a found_fields=()
  if ! mapfile -t found_fields < <(safe_gate_project_lane_git "${project_dir}" rev-parse --absolute-git-dir --show-toplevel --show-prefix --show-object-format 2>/dev/null) \
      || [[ "${#found_fields[@]}" != 4 ]]; then
    safe_gate_lane_why "the git repository cannot be probed (or its answer is not four lines)"
    return 2
  fi
  gitdir="${found_fields[0]}"
  worktree="${found_fields[1]}"
  prefix="${found_fields[2]}"
  hashlen="${found_fields[3]}"
  case "${hashlen}" in sha1) hashlen=20 ;; sha256) hashlen=32 ;; *) safe_gate_lane_why "an object format this lane does not know"; return 2 ;; esac
  [[ "${gitdir}" == /* && "${worktree}" == /* ]] || { safe_gate_lane_why "the repository's location cannot be pinned"; return 2; }
  if [[ "$(realpath -- "${worktree}" 2>/dev/null)" != "$(realpath -- "${dir}" 2>/dev/null)" ]]; then
    safe_gate_lane_why "git selected another repository (${worktree}) than the one at ${dir}, which cannot be used"
    return 2
  fi
  repo=(--git-dir="${gitdir}" --work-tree="${worktree}")
  # from here on no command rediscovers: every one names the repository and the work tree
  g() { safe_gate_project_lane_git "${project_dir}" "${repo[@]}" "$@"; }
  if commit="$(g rev-parse --verify --quiet 'HEAD^{commit}' 2>/dev/null)"; then
    [[ "${commit}" =~ ^[0-9a-f]{40}$|^[0-9a-f]{64}$ ]] || { safe_gate_lane_why "HEAD does not name a commit"; unset -f g; return 2; }
  else
    ref="$(g symbolic-ref -q HEAD 2>/dev/null)" || { safe_gate_lane_why "HEAD does not name a commit"; unset -f g; return 2; }
    # git's own reference-existence check: 0 the reference exists (so its commit is the
    # problem), 2 it is missing (an unborn branch), anything else is a failed lookup
    g show-ref --exists "${ref}" >/dev/null 2>&1
    status=$?
    unset -f g
    case "${status}" in
      2) return 1 ;;
      0) safe_gate_lane_why "HEAD names a commit that is missing or corrupt"; return 2 ;;
      *) safe_gate_lane_why "the reference HEAD names cannot be looked up"; return 2 ;;
    esac
  fi
  # the project's directory in the commit's tree, then the raw entry
  if [[ -n "${prefix}" ]]; then
    raw="${SAFE_GATE_LANE_SCRATCH:-${TMPDIR:-/tmp}}/committed-entry.$$"
    if ! g ls-tree --full-tree -z "${commit}" -- "${prefix%/}" >"${raw}" 2>/dev/null; then
      rm -f -- "${raw}"
      safe_gate_lane_why "the head commit's tree cannot be read"
      unset -f g
      return 2
    fi
    # exactly ONE entry, NUL-delimited, and its path is the one asked for (a literal path)
    local entry_rest=""
    { IFS= read -r -d '' entry; IFS= read -r -d '' entry_rest; } <"${raw}"
    rm -f -- "${raw}"
    [[ -z "${entry}" ]] && { unset -f g; return 1; }
    if [[ -n "${entry_rest}" ]] || [[ "${entry#*$'\t'}" != "${prefix%/}" ]]; then
      safe_gate_lane_why "the head commit's tree did not answer with exactly the project's directory"
      unset -f g
      return 2
    fi
    kind="${entry%%$'\t'*}"
    tree_sha="${kind##* }"
    kind="${kind#* }"
    kind="${kind%% *}"
    if [[ "${kind}" != "tree" || ! "${tree_sha}" =~ ^[0-9a-f]{40}$|^[0-9a-f]{64}$ ]]; then
      safe_gate_lane_why "the project's directory is not a directory in the head commit"
      unset -f g
      return 2
    fi
  else
    tree_sha="$(g rev-parse --verify --quiet "${commit}^{tree}" 2>/dev/null)" || { safe_gate_lane_why "the head commit's tree cannot be read"; unset -f g; return 2; }
  fi
  # Walk literal path segments from the project's head tree: every intermediate segment must be
  # a git tree (raw mode 40000; a symlink 120000 or submodule 160000 is refused as unreadable,
  # never absent/established), and the final segment must be a regular file.
  local -a segs=()
  local seg_i seg_name
  IFS='/' read -r -a segs <<<"${name}"
  if (( ${#segs[@]} == 0 )); then
    safe_gate_lane_why "empty committed path"
    unset -f g
    return 2
  fi
  for seg_name in "${segs[@]}"; do
    if [[ -z "${seg_name}" || "${seg_name}" == "." || "${seg_name}" == ".." ]]; then
      safe_gate_lane_why "invalid path segment in ${name}"
      unset -f g
      return 2
    fi
  done
  for (( seg_i=0; seg_i<${#segs[@]}-1; seg_i++ )); do
    seg_name="${segs[seg_i]}"
    raw="${SAFE_GATE_LANE_SCRATCH:-${TMPDIR:-/tmp}}/committed-tree.$$"
    if ! g cat-file tree "${tree_sha}" >"${raw}" 2>/dev/null; then
      rm -f -- "${raw}"
      safe_gate_lane_why "the head commit's tree object is missing or corrupt"
      unset -f g
      return 2
    fi
    entry="$("${SAFE_GATE_LANE_CORE}" git-tree-entry --hash-bytes "${hashlen}" --name "${seg_name}" <"${raw}" 2>/dev/null)"
    status=$?
    rm -f -- "${raw}"
    case "${status}" in
      0) ;;
      4) unset -f g; return 1 ;;
      *) safe_gate_lane_why "the head commit's tree is malformed"; unset -f g; return 2 ;;
    esac
    mode="${entry%% *}"
    sha="${entry#* }"
    if [[ "${mode}" != "40000" && "${mode}" != "040000" ]]; then
      safe_gate_lane_why "${seg_name} in ${name} is not a directory in the head commit (raw mode ${mode})"
      unset -f g
      return 2
    fi
    tree_sha="${sha}"
  done
  seg_name="${segs[${#segs[@]}-1]}"
  raw="${SAFE_GATE_LANE_SCRATCH:-${TMPDIR:-/tmp}}/committed-tree.$$"
  if ! g cat-file tree "${tree_sha}" >"${raw}" 2>/dev/null; then
    rm -f -- "${raw}"
    safe_gate_lane_why "the head commit's tree object is missing or corrupt"
    unset -f g
    return 2
  fi
  entry="$("${SAFE_GATE_LANE_CORE}" git-tree-entry --hash-bytes "${hashlen}" --name "${seg_name}" <"${raw}" 2>/dev/null)"
  status=$?
  rm -f -- "${raw}"
  case "${status}" in
    0) ;;
    4) unset -f g; return 1 ;;
    *) safe_gate_lane_why "the head commit's tree is malformed"; unset -f g; return 2 ;;
  esac
  mode="${entry%% *}"
  sha="${entry#* }"
  if [[ "${mode}" != "100644" && "${mode}" != "100664" && "${mode}" != "100755" ]]; then
    safe_gate_lane_why "${name} is not a regular file in the head commit (raw mode ${mode})"
    unset -f g
    return 2
  fi
  g cat-file blob "${sha}" >"${out}" 2>/dev/null || { safe_gate_lane_why "the committed ${name}'s object is missing or corrupt"; unset -f g; return 2; }
  if [[ "$(g hash-object -t blob --stdin <"${out}" 2>/dev/null)" != "${sha}" ]]; then
    safe_gate_lane_why "the committed ${name}'s object does not match its name"
    unset -f g
    return 2
  fi
  unset -f g
  return 0
}


safe_gate_any_file() {
  local file

  for file in "$@"; do
    [[ -e "${file}" ]] && return 0
  done

  return 1
}

safe_gate_npm_project_present() {
  safe_gate_any_file package-lock.json npm-shrinkwrap.json package.json
}

safe_gate_pnpm_project_present() {
  safe_gate_any_file pnpm-lock.yaml package.json
}

safe_gate_yarn_project_present() {
  safe_gate_any_file yarn.lock package.json
}

safe_gate_bun_project_present() {
  safe_gate_any_file bun.lock bun.lockb package.json
}

safe_gate_uv_project_present() {
  safe_gate_any_file uv.lock pyproject.toml
}

safe_gate_composer_project_present() {
  safe_gate_any_file composer.lock composer.json
}

safe_gate_cargo_project_present() {
  safe_gate_any_file Cargo.lock Cargo.toml
}

safe_gate_go_project_present() {
  safe_gate_any_file go.sum go.mod
}

# ---------------------------------------------------------------------------
# Gate decision
# ---------------------------------------------------------------------------

# One-line operator hint for a refused package. host-allow covers the npm and
# python families; other ecosystems point at the audit detail command instead.
# Fallback hint when the audit could not supply a pinned suggestion (the gate
# prints resolved-version hints itself). Must never render an @latest shape:
# allow entries are always pinned to an exact resolved version.
# Deliberate per-instance override for an infra-only WARN on the wrapper path.
# Reads /dev/tty, never stdin (the wrapped tool owns stdin); reached only after
# the caller confirmed a TTY. Declining or an unreadable tty returns non-zero.
# Command-local consent is initialized by safe_gate_main, never imported from
# the environment or persisted.
#
# A prompt of this family returns 0 for yes, 1 for an explicit no and 2 when the read from the terminal FAILED (end of input):
# today's callers test only for success, so they behave exactly as before; the project lane tells the three apart and lets a
# failed read authorise nothing.
# The operator's terminal (operator ruling 2026-11-02): stdin is a terminal and
# no recognized agent session is running. stdout/stderr need not be terminals:
# a parent that captures output (a script's subprocess capture_output) still
# has the operator at the keyboard, so every prompt goes through
# safe_gate_tty_printf. A PTY is necessary, not proof of human identity:
# recognized agent sessions are also refused; agent instructions prohibit PTYs
# or marker removal to obtain operator privileges.
safe_gate_operator_terminal() {
  [[ -t 0 && -z "${CODEX_THREAD_ID:-}" && -z "${CODEX_CI:-}" &&
     -z "${CLAUDECODE:-}" && -z "${OPENCODE:-}" ]]
}

# Operator-facing text of an interactive decision (prompts and the finding they
# ask about): stderr when that is the terminal, else /dev/tty, so a parent that
# captured stderr cannot hide the question from the operator.
safe_gate_tty_printf() {
  local fmt="$1"
  shift
  if [[ ! -t 2 ]] && { : >/dev/tty; } 2>/dev/null; then
    # shellcheck disable=SC2059 # callers pass a literal format string
    printf "${fmt}" "$@" >/dev/tty
  else
    # shellcheck disable=SC2059
    printf "${fmt}" "$@" >&2
  fi
}

# Captured-output operator mode: at the operator terminal with stderr captured
# by a parent, copy everything this process (and its children) writes to
# stderr onto /dev/tty as well, so the findings a prompt asks about reach the
# operator. The parent still receives the unchanged stderr stream. A nested
# gate whose stderr is already the mirror pipe does not mirror again.
safe_gate_mirror_stderr() {
  [[ ! -t 2 ]] && safe_gate_operator_terminal || return 0
  { : >/dev/tty; } 2>/dev/null || return 0
  # Ticket 1682, B3: no variable says "already mirrored" (an inherited value could suppress the mirror the operator-terminal ruling asks for). The claim is READ: the parent is a
  # program of this layout (the same interpreter, started as `<interpreter> -p <a program beside this one>`, the line the installer writes; anything else mirrors) and its stderr is this stderr, a pipe. Any doubt mirrors.
  local mine="" theirs="" own="" parent_script=""
  local -a pargv=()
  mine="$(readlink "/proc/$$/fd/2" 2>/dev/null)" || mine=""
  if [[ "${mine}" == pipe:* ]] && mapfile -d '' -t pargv < "/proc/${PPID}/cmdline" 2>/dev/null; then
    [[ "${pargv[1]:-}" == -p ]] && parent_script="${pargv[2]:-}"
    theirs="$(readlink "/proc/${PPID}/fd/2" 2>/dev/null)" || theirs=""
    if [[ "${theirs}" == "${mine}" && -n "${parent_script}" && "$(readlink "/proc/${PPID}/exe" 2>/dev/null)" == "$(readlink "/proc/$$/exe" 2>/dev/null)" ]]; then
      own="$(readlink -f -- "$0" 2>/dev/null)" || own=""
      parent_script="$(readlink -f -- "${parent_script}" 2>/dev/null)" || parent_script=""
      if [[ -n "${own}" && -n "${parent_script}" && "${parent_script%/*}" == "${own%/*}" ]]; then
        case "${parent_script##*/}" in safe|safe-run|safe-audit) return 0 ;; esac
      fi
    fi
  fi
  exec 2> >(tee -a /dev/tty >&2 2>/dev/null)
}

# Status 1 must mean an actual negative answer. On a fresh release it
# authorizes proceeding without a Socket score. No failure can stand in for it.
safe_gate_confirm() {
  local kind="$1" package="$2" core="${SAFE_DIR:-}/safe-core" rc=0
  local -a reply=()
  [[ ${SAFE_DIR:-} == /* && -f $core && -x $core ]] || return 2
  mapfile -d '' -t reply < <(
    "$core" gate-confirm "$kind" <&0 3< <(printf '%s\0end\0' "$package") || rc=$?
    printf 'rc=%s\0' "$rc"
  ) || return 2
  (( ${#reply[@]} == 6 )) &&
    [[ ${reply[0]} == gate-confirm/1 && ${reply[1]} == "$kind" && ${reply[2]} == "$package" &&
       ${reply[4]} == end && ${reply[5]} == rc=0 ]] || return 2
  case ${reply[3]} in
    yes) return 0 ;;
    no) return 1 ;;
    *) return 2 ;;
  esac
}

safe_gate_unanswered() {
  safe_gate_err "safe: BLOCKED $2 install of $1 — could not confirm the operator's answer; retry at an interactive terminal or rerun install.sh to restore safe-core; details: safe explain"
  safe_gate_audit_log "$2" "$1" REFUSED_CONFIRMATION_UNAVAILABLE
  return 102
}

safe_gate_confirm_socket_command() {
  safe_gate_confirm rate-limit ''
}

safe_gate_confirm_infra() {
  local package="$1"
  local reply
  # The three lines are today's unless the caller (the project lane) words them for what is missing: with no wording
  # argument the output is byte for byte what it always was.
  local headline="${2:-}" consequence="${3:-}" question="${4:-}"

  if [[ -z "${headline}" ]]; then
    safe_gate_tty_printf '%s\n' "safe: audit infrastructure is unavailable for ${package} — infrastructure breakage, NOT a package finding."
    safe_gate_tty_printf '%s\n' "safe: proceeding installs ${package} WITHOUT the behavioral (Socket) signal; the recommended fix is to restore it (socket login / wait and retry / safe doctor)."
    safe_gate_tty_printf 'safe: proceed without the behavioral signal? [y/N] '
  else
    safe_gate_tty_printf '%s\n' "${headline}"
    safe_gate_tty_printf '%s\n' "${consequence}"
    safe_gate_tty_printf '%s' "${question}"
  fi
  if ! IFS= read -r reply </dev/tty; then
    return 2
  fi

  [[ "${reply}" == "y" || "${reply}" == "Y" || "${reply}" == "yes" || "${reply}" == "YES" ]]
}

# Deliberate per-instance override for an ADVERSE WARN (a finding ABOUT the
# package, exit 10) on the wrapper path. The per-scanner report is already on
# stderr; this asks the operator to override it consciously. Echoes the chosen
# token (once|allow) to stdout; a decline or an unreadable tty echoes nothing and
# returns non-zero. Reads /dev/tty, never stdin (the wrapped tool owns stdin) and
# is reached only after the caller confirmed a TTY — so --yes can never satisfy
# it (no silent auto-pass, terminus ruling). Unlike the infra override (exit 11),
# an adverse WARN offers [a]: recording a host-allow grant here is a genuine
# operator vouch for a real finding, not a vouch for a non-event.
# The gate is interactive at the operator's terminal. Factored
# out so the exit-10 override routing is unit-testable by stubbing it (the
# confirm helpers read /dev/tty, which no non-pty test can drive).
safe_gate_install_is_interactive() {
  safe_gate_operator_terminal
}

# host-allow records standing grants ONLY for npm and python (bin/safe-run).
# For any other gated source ecosystem (cargo, go, composer) a grant is
# impossible: safe-run would default the missing ecosystem to npm and mint a
# phantom npm entry the operator never authorized (review F1). So [a] is offered
# and accepted only for a grant-capable ecosystem, and the grant helper refuses
# to record for anything else.
safe_gate_ecosystem_grant_capable() {
  case "$(safe_gate_canonical_eco "$1")" in
    npm|python) return 0 ;;
    *)          return 1 ;;
  esac
}

safe_gate_confirm_warn() {
  local package="$1"
  local ecosystem="$2"
  local reply

  safe_gate_tty_printf '%s\n' "safe: ${package} — safe audit returned WARN: a finding about the package (see the report above), not an audit-infrastructure outage."
  if safe_gate_ecosystem_grant_capable "${ecosystem}"; then
    safe_gate_tty_printf 'safe: override deliberately? [y] accept this exact artifact  [a] accept and grant host execution  [N] cancel: '
  else
    safe_gate_tty_printf 'safe: override deliberately? [y] accept this exact artifact  [N] cancel: '
  fi
  if ! IFS= read -r reply </dev/tty; then
    return 2
  fi
  case "${reply}" in
    y|Y|yes|YES) printf 'once' ;;
    a|A|allow|ALLOW)
      # Only a real standing grant is possible for a grant-capable ecosystem;
      # otherwise [a] was never offered, so treat a typed 'a' as a decline
      # rather than silently installing without the grant the operator asked for.
      if safe_gate_ecosystem_grant_capable "${ecosystem}"; then
        printf 'allow'
      else
        return 1
      fi
      ;;
    *) return 1 ;;
  esac
}

# Resolve safe-run for the [a] grant sub-call: the sibling of the dispatcher, as for the auditor, and nothing else.
safe_gate_resolve_run_bin() {
  local exe="${SAFE_DIR:-}/safe-run"
  [[ -n "${SAFE_DIR:-}" && -f "${exe}" && -x "${exe}" ]] || return 1
  printf '%s\n' "${exe}"
}

# The operator chose [a]: also record a standing host-allow grant so agents can
# reinstall unattended. safe-run host-allow add
# re-audits host-side (a host-execution trust escalation earns its own confirm on
# an adverse finding); the grant is best-effort — if it does not land, the install
# still proceeded, so this surfaces the miss, never aborts.
safe_gate_warn_grant_host_allow() {
  local package="$1"
  local ecosystem="$2"
  local run_bin

  # Belt-and-suspenders for F1: never mint a defaulted-npm grant for an
  # ecosystem host-allow does not support. The confirm no longer offers [a]
  # there, but a stray 'allow' must still never record cross-ecosystem trust.
  if ! safe_gate_ecosystem_grant_capable "${ecosystem}"; then
    safe_gate_err "safe: install proceeded; host-allow records standing grants only for npm and python, so none was recorded for ${package} (${ecosystem})."
    return 0
  fi
  if ! run_bin="$(safe_gate_resolve_run_bin)"; then
    safe_gate_err "safe: install proceeded, but safe-run was not found to record the host-allow grant; add it later: safe run host-allow add ${package}"
    return 0
  fi
  local -a cmd=("${run_bin}" host-allow add "${package}")
  case "$(safe_gate_canonical_eco "${ecosystem}")" in
    python) cmd+=(--ecosystem python) ;;
  esac
  if "${cmd[@]}"; then
    safe_gate_err "safe: recorded a host-allow grant for ${package} (future reinstalls permitted)"
  else
    safe_gate_err "safe: install proceeded, but the host-allow grant was not recorded; add it later: safe run host-allow add ${package}"
  fi
}

# Operator override of an install-gate BLOCK (operator rulings 2026-09-30).
# A BLOCK (gate exit 20) whose result document names one exact resolved
# version is overridable at an operator terminal: the operator types
# name@version to install once. For an
# advisory-only BLOCK on a grant-capable ecosystem, typing
# `record name@version` also records the override on the host-allow entry
# (safe run host-allow add --accept-block, which re-audits and asks again);
# signed exports carry it to followed hosts. Malware and blocklist BLOCKs are
# never recorded. The result file is the audit's --result-out document.
# Reads /dev/tty, never stdin, so --yes cannot reach it. Echoes
# `once` or `record <name>@<version>`; returns non-zero otherwise.
safe_gate_confirm_block() {
  local ecosystem="$1" result="$2"
  local target class ids reply recordable=0 action="install once despite the BLOCK"
  target="$(jq -r 'if (.package | type) == "string" and (.resolved_versions | length) == 1
    then "\(.package)@\(.resolved_versions[0])" else empty end' "${result}" 2>/dev/null)" || target=""
  class="$(jq -r '.block.class // empty' "${result}" 2>/dev/null)" || class=""
  ids="$(jq -r '.block.advisories // [] | join(", ")' "${result}" 2>/dev/null)" || ids=""
  [[ -n "${target}" ]] || return 1
  case "${class}" in
    advisory)
      safe_gate_err "safe: ${target} is BLOCKED: critical advisories affect this exact version (${ids})."
      action="accept this exact artifact"
      safe_gate_err "safe: acceptance of this exact version and source is reused for future installs."
      safe_gate_ecosystem_grant_capable "${ecosystem}" && recordable=1
      ;;
    malware)
      safe_gate_err "safe: ${target} is BLOCKED: a known-malware record or a Socket critical supply-chain alert names it. Installing it runs code flagged as malicious; this override is never recorded." ;;
    blocklist)
      safe_gate_err "safe: ${target} is BLOCKED: this host's blocklist names it; this override is never recorded." ;;
    private)
      safe_gate_err "safe: ${target} is BLOCKED by its private registry trust: $(jq -r '.block.detail // "integrity or origin mismatch"' "${result}" 2>/dev/null). This override is never recorded; a reviewed re-pin is safe run private-registry pin replace." ;;
    *) return 1 ;;
  esac
  if (( recordable )); then
    safe_gate_tty_printf "safe: type %s to accept this exact artifact, or 'record %s' to also record a host-allow override (signed exports carry it to followed hosts); anything else cancels: " "${target}" "${target}"
  else
    safe_gate_tty_printf 'safe: type %s to %s; anything else cancels: ' "${target}" "${action}"
  fi
  IFS= read -r reply </dev/tty || return 2
  if [[ "${reply}" == "${target}" ]]; then
    printf 'once'
  elif (( recordable )) && [[ "${reply}" == "record ${target}" ]]; then
    printf 'record %s' "${target}"
  else
    return 1
  fi
}

# Best-effort record of an accepted advisory BLOCK: the install proceeds
# either way, so a miss is surfaced, never fatal.
safe_gate_block_record_override() {
  local target="$1" ecosystem="$2" run_bin
  if ! run_bin="$(safe_gate_resolve_run_bin)"; then
    safe_gate_err "safe: install proceeded, but safe-run was not found to record the override; record it later: safe run host-allow add ${target} --accept-block"
    return 0
  fi
  local -a cmd=("${run_bin}" host-allow add "${target}" --accept-block)
  case "$(safe_gate_canonical_eco "${ecosystem}")" in
    python) cmd+=(--ecosystem python) ;;
  esac
  if "${cmd[@]}"; then
    safe_gate_err "safe: recorded the BLOCK override for ${target}"
  else
    safe_gate_err "safe: install proceeded, but the BLOCK override was not recorded; record it later: safe run host-allow add ${target} --accept-block"
  fi
}

# Gate exit 17: the BLOCK is covered by an override recorded on THIS host.
# Like a host-allowed WARN (15) it is a deliberate grant, not a green check:
# the operator confirms at the terminal; unattended shells refuse 102.
safe_gate_confirm_recorded_block() {
  local package="$1" reply
  safe_gate_tty_printf '%s\n' "safe: ${package} is BLOCKED by critical advisories that the operator override recorded on this host accepts."
  safe_gate_tty_printf 'safe: install now? [y/N] '
  IFS= read -r reply </dev/tty || return 1
  [[ "$reply" == "y" || "$reply" == "Y" || "$reply" == "yes" || "$reply" == "YES" ]]
}

# One handler for 17/20 so the wrapper arm, bin/safe and the mise parent
# agree. $4 names the operation in refusals ("npm install").
# Returns 0 (proceed), 100 (declined), 102 (17 without a terminal) or 104.
safe_gate_block_terminus() {
  local code="$1" package="$2" ecosystem="$3" label="$4" result="$5" choice=""
  if [[ "${code}" == 17 ]]; then
    if ! safe_gate_operator_terminal; then
      safe_gate_err "safe: BLOCKED ${label} of ${package} — the BLOCK is covered by an operator override recorded on this host, which an operator confirms at an interactive terminal; hand over the complete command with exact pinned versions; details: safe explain"
      safe_gate_audit_log "${ecosystem}" "${package}" "REFUSED_RECORDED_BLOCK_OVERRIDE_NONTTY"
      return 102
    fi
    if safe_gate_confirm_recorded_block "${package}"; then
      safe_gate_audit_log "${ecosystem}" "${package}" "RECORDED_BLOCK_OVERRIDE_TTY"
      safe_gate_mark_installed "$package" "$ecosystem" "$result" RECORDED_BLOCK_OVERRIDE_TTY
      return 0
    fi
    safe_gate_err "safe: BLOCKED ${label} of ${package} — recorded BLOCK override and you declined; details: safe explain"
    safe_gate_audit_log "${ecosystem}" "${package}" "REFUSED_RECORDED_BLOCK_OVERRIDE_DECLINED"
    return 100
  fi
  # Unchanged refusal off a terminal, and when the result names no exact
  # version (unresolved, several versions, or no readable result).
  if ! safe_gate_operator_terminal || [[ -z "${result}" || ! -s "${result}" ]] ||
     ! jq -e '(.package | type) == "string" and (.resolved_versions | length) == 1
       and (.block.class == "advisory" or .block.class == "malware" or .block.class == "blocklist" or .block.class == "private")' "${result}" >/dev/null 2>&1; then
    safe_gate_err "safe: BLOCKED ${label} of ${package} — safe audit verdict BLOCK; operator review required: safe audit package-audit ${package} --ecosystem ${ecosystem} --json; details: safe explain"
    safe_gate_audit_log "${ecosystem}" "${package}" "REFUSED_BLOCK"
    return 104
  fi
  choice="$(safe_gate_confirm_block "${ecosystem}" "${result}")" || choice=""
  case "${choice}" in
    once)
      safe_gate_audit_log "${ecosystem}" "${package}" "BLOCK_TTY_OVERRIDE"
      if jq -e '.block.class == "advisory"' "${result}" >/dev/null 2>&1; then
        safe_gate_mark_installed "${package}" "${ecosystem}" "${result}" BLOCK_TTY_OVERRIDE
      fi
      safe_gate_err "safe: installing ${package} despite the BLOCK by your override."
      return 0
      ;;
    record\ *)
      safe_gate_audit_log "${ecosystem}" "${package}" "BLOCK_TTY_OVERRIDE_RECORD"
      safe_gate_block_record_override "${choice#record }" "${ecosystem}"
      return 0
      ;;
  esac
  safe_gate_err "safe: BLOCKED ${label} of ${package} — safe audit verdict BLOCK and no override was typed; details: safe explain"
  safe_gate_audit_log "${ecosystem}" "${package}" "REFUSED_BLOCK_DECLINED"
  return 100
}

safe_gate_allow_hint() {
  local package="$1"
  local ecosystem="$2"
  local name version

  IFS=$'\t' read -r name version <<< "$(safe_gate_split_spec "${package}")"
  case "$(safe_gate_canonical_eco "${ecosystem}")" in
    npm)
      if [[ -n "${version}" && "${version}" != "latest" ]]; then
        printf 'to allow: ask the operator to run: safe run host-allow add %s — then retry' "${package}"
      else
        printf 'to allow: pin an exact version first (see the resolved-version hint above) — allow entries are never @latest'
      fi
      ;;
    python)
      if [[ -n "${version}" && "${version}" != "latest" ]]; then
        printf 'to allow: ask the operator to run: safe run host-allow add %s --ecosystem python — then retry' "${package}"
      else
        printf 'to allow: pin an exact version first (see the resolved-version hint above) — allow entries are never @latest'
      fi
      ;;
    *)
      printf 'to allow: operator review — safe audit package-audit %s --ecosystem %s' "${package}" "${ecosystem}"
      ;;
  esac
}

safe_gate_accept_socket_rate_limit() {
  local package="$1" ecosystem="$2"
  # Only a pure Socket rate-limit WARN earns command-wide consent. Every
  # package is still audited: another outage, advisory or BLOCK takes its
  # own ordinary path, never this approval.
  if ! safe_gate_operator_terminal; then
    safe_gate_err "safe: BLOCKED ${ecosystem} install of ${package} — Socket is rate-limited; accepting missing Socket scores requires the operator's interactive terminal; hand over the complete command with exact pinned versions; details: safe explain"
    return 102
  fi
  if [[ "${SAFE_GATE_SOCKET_COMMAND_CONSENT:-0}" != 1 ]]; then
    local socket_answer_status=0
    safe_gate_confirm_socket_command || socket_answer_status=$?
    if (( socket_answer_status > 1 )); then
      safe_gate_unanswered "$package" "$ecosystem"
      return 102
    elif (( socket_answer_status == 1 )); then
      safe_gate_err "safe: BLOCKED ${ecosystem} install of ${package} — Socket is rate-limited and you declined this command's override; wait and retry; details: safe explain"
      return 100
    fi
    SAFE_GATE_SOCKET_COMMAND_CONSENT=1
  fi
  safe_gate_err "safe: ${package} — missing Socket score accepted for this command (rate limit)."
  safe_gate_audit_log "${ecosystem}" "${package}" "SOCKET_RATE_LIMIT_COMMAND_OVERRIDE"
  return 0
}

# Fresh-release Socket consent (operator ruling 2026-09-22): safe does not
# spend a Socket call on a fresh release without the operator's say-so. The
# audit is otherwise GO; default Y — pressing Enter runs the check, "n"
# proceeds on advisories/blocklist/release-age alone, the n being that
# confirmation. Reads /dev/tty, never stdin, reached only after
# safe_gate_operator_terminal — --yes can never satisfy it.
safe_gate_confirm_socket_consent() {
  safe_gate_confirm socket "$1"
}

# Pending-Socket-score confirm (operator direction 2026-09-22): the install is
# GO but not all-green; the operator confirms it knowingly. Reads /dev/tty,
# never stdin, reached only after safe_gate_operator_terminal.
safe_gate_confirm_pending() {
  safe_gate_confirm pending "$1"
}

# Tolerated/host-allowed WARN confirm (operator direction 2026-09-22): the
# pass is a deliberate grant, not an all-green check — the prompt must name
# THAT risk, never a pending Socket score (r2 review MAJOR).
safe_gate_confirm_tolerated() {
  safe_gate_confirm tolerated "$1"
}

# Private-registry lane outcomes (safe audit gate exits 18/19). 18 is the
# operator's standing registry authorization plus a matching integrity pin:
# it installs unattended and logs the registry, origin, artifact and
# integrity. 19 needs an operator decision: a deliberate per-install
# confirmation at an interactive terminal, 102 everywhere else — never a
# host-allow hint (host-allow cannot express private-registry trust).
safe_gate_private_terminus() {
  local code="$1" package="$2" ecosystem="$3" label="$4" result="$5"
  local detail="" hint="" extra="" reply=""
  if [[ -n "${result}" && -s "${result}" ]]; then
    detail="$(jq -r '.private_registry.detail // empty' "${result}" 2>/dev/null)" || detail=""
    hint="$(jq -r '.private_registry.hint // empty' "${result}" 2>/dev/null)" || hint=""
    extra="$(jq -r '.private_registry.audit_extra // empty' "${result}" 2>/dev/null)" || extra=""
  fi
  if [[ "${code}" == 18 ]]; then
    if [[ -z "${extra}" ]]; then
      # An allow without its audit line is not an allow: the line naming
      # registry, origin, name and version is part of the contract.
      safe_gate_err "safe: BLOCKED ${label} of ${package} — the private-registry decision carried no evidence (audit-infrastructure breakage, not a package finding); rerun install.sh; details: safe explain"
      safe_gate_audit_log "${ecosystem}" "${package}" "REFUSED_AUDIT_INFRA"
      return 100
    fi
    safe_gate_audit_log "${ecosystem}" "${package}" "ALLOWED_VIA_PRIVATE_REGISTRY" "${extra}"
    [[ "${ecosystem}" == python ]] && SAFE_GATE_PRIVATE_PY_ALLOWED=1
    return 0
  fi
  if ! safe_gate_operator_terminal; then
    safe_gate_err "safe: BLOCKED ${label} of ${package} — ${detail:-the private registry trust needs an operator decision}; ${hint:+${hint}; }details: safe explain"
    safe_gate_audit_log "${ecosystem}" "${package}" "REFUSED_PRIVATE_NONTTY" "$(jq -r '.private_registry.decision // empty' "${result}" 2>/dev/null)"
    return 102
  fi
  safe_gate_tty_printf '%s\n' "safe: ${package}: ${detail:-the private registry trust needs an operator decision}"
  [[ -n "${hint}" ]] && safe_gate_tty_printf '%s\n' "safe: ${hint}"
  safe_gate_tty_printf 'safe: install this once anyway? [y/N] '
  if IFS= read -r reply </dev/tty && [[ "$reply" == "y" || "$reply" == "Y" || "$reply" == "yes" || "$reply" == "YES" ]]; then
    safe_gate_audit_log "${ecosystem}" "${package}" "PRIVATE_TTY_OVERRIDE" "$(jq -r '.private_registry.decision // empty' "${result}" 2>/dev/null)"
    return 0
  fi
  safe_gate_err "safe: BLOCKED ${label} of ${package} — private registry decision declined; details: safe explain"
  safe_gate_audit_log "${ecosystem}" "${package}" "REFUSED_PRIVATE_DECLINED"
  return 100
}

# Record an operator-confirmed install into install-known (2026-10-13
# ruling: followers install what this machine allowed). Called only after
# a real /dev/tty confirmation at gate exits 10/13/14; the audit's
# record-installed plumbing validates the token against the result
# document's gate_exit and takes the identity from the document. The
# source identity is derived exactly as safe_gate_known_matches derives
# it (same effective-sources call), so a custom-source install is never
# recorded as default-source evidence. Fail-soft with one line: a marking
# failure never blocks an install the operator just confirmed, but it is
# never invisible either.
# $1=package spec as audited, $2=tool ecosystem, $3=result doc, $4=token.
safe_gate_mark_installed() {
  local package="$1" ecosystem="$2" result_out="$3" verdict="$4"
  # Also covers the CLI's final command confirmation in this same invocation.
  SAFE_INSTALL_LOCAL_APPROVAL=1
  [[ -n "${result_out}" && -r "${result_out}" ]] || return 0
  safe_gate_audit_available || return 0
  command -v jq >/dev/null 2>&1 || return 0
  case "${ecosystem}" in
    cargo) ecosystem="rust" ;;
    composer) ecosystem="php" ;;
    pip|uv) ecosystem="python" ;;
  esac
  local name version
  IFS=$'\t' read -r name version <<< "$(safe_gate_split_spec "${package}")"
  [[ -n "${name}" ]] || return 0
  # The wrapper gates carry the selectors as SAFE_GATE_*; the bin/safe
  # install lane (which sources this lib) spells them SAFE_INSTALL_*.
  local sel_registry="${SAFE_GATE_REGISTRY:-${SAFE_INSTALL_REGISTRY:-}}"
  local sel_installer="${SAFE_GATE_INSTALLER:-${SAFE_INSTALL_INSTALLER:-}}"
  local sel_project="${SAFE_GATE_PROJECT_DIR:-${SAFE_INSTALL_PROJECT_DIR:-}}"
  local sel_userconfig="${SAFE_GATE_NPM_USERCONFIG:-${SAFE_INSTALL_NPM_USERCONFIG:-}}"
  local sel_globalconfig="${SAFE_GATE_NPM_GLOBALCONFIG:-${SAFE_INSTALL_NPM_GLOBALCONFIG:-}}"
  local -a es_args=("${name}" --ecosystem "${ecosystem}")
  [[ -n "${sel_registry}" ]] && es_args+=(--registry "${sel_registry}")
  [[ -n "${sel_installer}" ]] && es_args+=(--installer "${sel_installer}")
  [[ -n "${sel_project}" ]] && es_args+=(--project-dir "${sel_project}")
  [[ -n "${sel_userconfig}" ]] && es_args+=(--npm-userconfig "${sel_userconfig}")
  [[ -n "${sel_globalconfig}" ]] && es_args+=(--npm-globalconfig "${sel_globalconfig}")
  local source_id
  source_id=$(jq -r '.source_identity // empty' "$result_out" 2>/dev/null) || source_id=""
  if [[ -z "$source_id" ]] && ! source_id="$("${SAFE_GATE_AUDIT_EXE}" effective-sources "${es_args[@]}" 2>/dev/null)" \
     || [[ -z "${source_id}" ]]; then
    safe_gate_err "safe: could not record the confirmed install of ${package} for fleet follow (no source identity); the install proceeds"
    return 0
  fi
  if [[ "${verdict}" == CLOSURE_TTY_OVERRIDE ]]; then
    # Of the auditor's stderr, one fixed line reaches the terminal, said in the lane's own words: that an earlier entry under the key
    # was not what record-installed writes and was replaced by this answer. The auditor prints nothing of the old entry; nothing else
    # of its stderr is shown, as for every record.
    local record_err="" record_rc=0
    record_err="$(safe_start "${SAFE_GATE_AUDIT_EXE}" record-installed --result "${result_out}" \
      --verdict "${verdict}" --source-id "${source_id}" 2>&1 >/dev/null)" || record_rc=$?
    (( record_rc == 0 )) || safe_gate_err "safe: could not record the confirmed install of ${package} for fleet follow; the install proceeds"
    if [[ "${record_err}" == *'was not what record-installed writes and was replaced by this answer alone'* ]]; then
      safe_gate_err "safe: project lane: an earlier closure confirmation entry for npm:$(safe_gate_lane_clean_controls "${package}") was not what record-installed writes and was replaced by this answer alone"
    fi
    return 0
  fi
  safe_start "${SAFE_GATE_AUDIT_EXE}" record-installed --result "${result_out}" \
    --verdict "${verdict}" --source-id "${source_id}" 2>/dev/null \
    || safe_gate_err "safe: could not record the confirmed install of ${package} for fleet follow; the install proceeds"
  return 0
}

# Retain the original consent document across the recheck's temp-file cleanup.
# The approval is minted only after that recheck allows the install, and only
# by record-installed's operator-terminal path. A failed check mints nothing.
safe_gate_socket_recheck() {
  local package="$1" ecosystem="$2" result="$3" snapshot="" rc=0
  shift 3
  if [[ -s "$result" ]]; then
    snapshot=$(safe_scratch_ensure; mktemp "${TMPDIR:-/tmp}/safe-consent-result.XXXXXX") || snapshot=""
    if [[ -n "$snapshot" ]] && ! cp -- "$result" "$snapshot"; then
      rm -f -- "$snapshot"
      snapshot=""
    fi
  fi
  "$@" || rc=$?
  if (( rc == 0 )) && [[ -n "$snapshot" ]]; then
    safe_gate_mark_installed "$package" "$ecosystem" "$snapshot" GO_SOCKET_CONFIRMED
  fi
  [[ -z "$snapshot" ]] || rm -f -- "$snapshot"
  return "$rc"
}

# Check one package via safe audit's install gate.
# Returns: 0=GO/proceed, 100=policy refusal, 104=audit BLOCK verdict.
safe_gate_check() {
  local package="$1"
  local ecosystem="$2"
  local audit_status

  if ! safe_gate_audit_available; then
    safe_gate_warn_missing
    return 0
  fi

  # The BLOCK override reads the decided result (17/20). A deferring mise
  # child writes it where its parent will read it (SAFE_GATE_RESULT_OUT).
  local result_out="${SAFE_GATE_RESULT_OUT:-}" own_result=0
  if [[ -z "${result_out}" ]]; then
    result_out="$(safe_scratch_ensure; mktemp "${TMPDIR:-/tmp}/safe-gate-result.XXXXXX" 2>/dev/null)" || result_out=""
    own_result=1
  fi
  SAFE_GATE_AUDIT_RESULT_OUT="${result_out}" safe_gate_run_audit "${package}" --ecosystem "${ecosystem}" \
    --gate install --op "$(safe_gate_audit_op)"
  audit_status=$?
  if (( own_result )) && [[ -n "${result_out}" ]]; then
    # Removed when this function returns, whichever arm returns.
    trap 'rm -f -- "'"${result_out}"'"; trap - RETURN' RETURN
  fi

  case "${audit_status}" in
    0)
      safe_gate_audit_log "${ecosystem}" "${package}" "PROCEED"
      return 0
      ;;
    1|10)
      # Adverse WARN: a finding ABOUT the package (the per-scanner report was
      # printed above), not an audit-infra outage. Operator override is mandatory
      # at every terminus (safe/AGENTS.md, 2026-09-07): at an interactive terminal
      # the operator overrides deliberately — [y] once, or [a] also record a
      # standing host-allow grant (agents reinstall unattended). Non-interactively
      # this stays a refusal with the host-allow hint — the agent asks the operator
      # to pre-authorize, exactly host-allow's purpose (operator ruling: leave the
      # agent path as-is). A pre-existing exact host-allow entry is honored first
      # (a prior deliberate grant, not a suggestion made here).
      if safe_gate_host_allow_matches "${package}" "${ecosystem}"; then
        safe_gate_err "safe install: safe audit warned for ${package}; exact host-allow entry permits install"
        safe_gate_audit_log "${ecosystem}" "${package}" "HOST_ALLOW_OVERRIDE"
        return 0
      fi
      if safe_gate_install_is_interactive; then
        local warn_choice=""
        warn_choice="$(safe_gate_confirm_warn "${package}" "${ecosystem}")" || warn_choice=""
        case "${warn_choice}" in
          once)
            safe_gate_audit_log "${ecosystem}" "${package}" "WARN_TTY_OVERRIDE"
            safe_gate_mark_installed "${package}" "${ecosystem}" "${result_out}" WARN_TTY_OVERRIDE
            return 0
            ;;
          allow)
            safe_gate_audit_log "${ecosystem}" "${package}" "WARN_TTY_OVERRIDE_ALLOW"
            safe_gate_warn_grant_host_allow "${package}" "${ecosystem}"
            safe_gate_mark_installed "${package}" "${ecosystem}" "${result_out}" WARN_TTY_OVERRIDE
            return 0
            ;;
          *)
            safe_gate_err "safe: BLOCKED ${ecosystem} install of ${package} — safe audit verdict WARN and you declined the override; details: safe explain"
            safe_gate_audit_log "${ecosystem}" "${package}" "REFUSED_WARN_DECLINED"
            return 100
            ;;
        esac
      fi
      safe_gate_err "safe: BLOCKED ${ecosystem} install of ${package} — safe audit verdict WARN; $(safe_gate_allow_hint "${package}" "${ecosystem}"); details: safe explain"
      safe_gate_audit_log "${ecosystem}" "${package}" "REFUSED_WARN"
      return 100
      ;;
    12)
      # Preserve an existing exact grant in the audit's source context, before
      # any mise deferral; never reinterpret that grant in the parent's env.
      if safe_gate_host_allow_matches "$package" "$ecosystem"; then
        safe_gate_err "safe install: Socket is rate-limited for ${package}; exact host-allow entry permits install"
        safe_gate_audit_log "$ecosystem" "$package" "HOST_ALLOW_OVERRIDE"
        return 0
      fi
      # A mise package audit runs under an isolated env/cwd. Defer only this
      # decision to its parent so the consent lasts across sibling packages.
      [[ "${3:-}" == defer-socket-consent ]] && return 12
      safe_gate_accept_socket_rate_limit "$package" "$ecosystem" || return $?
      safe_gate_mark_installed "$package" "$ecosystem" "$result_out" SOCKET_RATE_LIMIT_COMMAND_OVERRIDE
      return 0
      ;;
    11)
      # Infra-only WARN: every cause is an audit-tier outage, NOT a package
      # finding. Operator override is a DELIBERATE, per-instance TTY confirmation
      # (safe/AGENTS.md "Operator override is mandatory at every terminus",
      # 2026-09-07) — never a host-allow package-vouch, never a standing
      # tolerate. Non-interactive refuses with exit 102 (operator TTY needed),
      # not the misleading host-allow hint. A pre-existing host-allow entry is
      # still honored (a prior deliberate grant, not a suggestion made here).
      if safe_gate_host_allow_matches "${package}" "${ecosystem}"; then
        safe_gate_err "safe install: safe audit warned for ${package} (audit infrastructure unavailable); exact host-allow entry permits install"
        safe_gate_audit_log "${ecosystem}" "${package}" "HOST_ALLOW_OVERRIDE"
        return 0
      fi
      if safe_gate_operator_terminal; then
        if safe_gate_confirm_infra "${package}"; then
          safe_gate_audit_log "${ecosystem}" "${package}" "INFRA_TTY_OVERRIDE"
          safe_gate_mark_installed "$package" "$ecosystem" "$result_out" INFRA_TTY_OVERRIDE
          return 0
        fi
        safe_gate_err "safe: BLOCKED ${ecosystem} install of ${package} — audit infrastructure is unavailable (not a package finding) and you declined to proceed without it; fix it (socket login / wait / safe doctor) and retry; details: safe explain"
        safe_gate_audit_log "${ecosystem}" "${package}" "REFUSED_INFRA_DECLINED"
        return 100
      fi
      safe_gate_err "safe: BLOCKED ${ecosystem} install of ${package} — audit infrastructure is unavailable (not a package finding); proceeding is a deliberate operator decision that needs an interactive terminal — re-run in a TTY to accept it, or fix the infra (socket login / wait / safe doctor); details: safe explain"
      safe_gate_audit_log "${ecosystem}" "${package}" "REFUSED_INFRA_NONTTY"
      return 102
      ;;
    13)
      # Fresh-release Socket consent (2026-09-22 ruling): no Socket call is
      # spent without the operator's say-so; the audit is otherwise GO. Y
      # re-runs the audit with the consent channel set (env, transient — it
      # never reaches the next package); n proceeds, the n being that
      # confirmation. Non-interactive refuses 102 — the honest agent/operator
      # boundary (the prompt reads /dev/tty, never stdin; --yes cannot reach
      # it). The sandbox fallback prompt lives in the `safe install` lane
      # only: safe run install can carry a bare spec set faithfully, while a
      # wrapper's full manager argv (global flags, manager-specific options)
      # cannot cross into it without silently dropping operator intent.
      [[ "${3:-}" == defer-socket-consent ]] && return 13
      if ! safe_gate_operator_terminal; then
        safe_gate_err "safe: BLOCKED ${ecosystem} install of ${package} — fresh release inside the Socket window: an operator decides at an interactive terminal whether the Socket behavioral check runs (Y, default) or the install proceeds without it (n); hand over the complete command with exact pinned versions; details: safe explain"
        safe_gate_audit_log "${ecosystem}" "${package}" "REFUSED_CONSENT_NONTTY"
        return 102
      fi
      if [[ "${SAFE_GATE_CONSENT_RECURSION:-0}" == "1" ]]; then
        safe_gate_err "safe: BLOCKED ${ecosystem} install of ${package} — the consent re-check still asks for consent (consent channel broken); rerun install.sh or run safe doctor; details: safe explain"
        safe_gate_audit_log "${ecosystem}" "${package}" "REFUSED_CONSENT_CHANNEL"
        return 100
      fi
      if safe_gate_confirm_socket_consent "${package}"; then
        safe_gate_audit_log "${ecosystem}" "${package}" "SOCKET_CONSENT_GRANTED"
        SAFE_GATE_CONSENT_RECURSION=1 SAFE_GATE_SOCKET_CONSENT_GIVEN=1 \
          safe_gate_socket_recheck "$package" "$ecosystem" "$result_out" \
            safe_gate_check "${package}" "${ecosystem}" "${3:-}"
        return $?
      elif (( $? != 1 )); then
        safe_gate_unanswered "$package" "$ecosystem"
        return 102
      fi
      safe_gate_err "safe: ${package} — Socket check declined for this install; proceeding on advisories, blocklist and release age."
      safe_gate_audit_log "${ecosystem}" "${package}" "SOCKET_CONSENT_DECLINED"
      safe_gate_mark_installed "${package}" "${ecosystem}" "${result_out}" GO_SOCKET_DECLINED
      return 0
      ;;
    14)
      # GO with a still-incomplete Socket score (2026-09-22 direction): not
      # all-green, so an unattended shell never proceeds on it. The receipt is
      # GO_PENDING_SOCKET. Non-terminal refuses 102; the terminal confirms as
      # before; decline refuses 100. The mise child defers to its parent like
      # the consent ask does.
      [[ "${3:-}" == defer-socket-consent ]] && return 14
      if ! safe_gate_operator_terminal; then
        safe_gate_err "safe: BLOCKED ${ecosystem} install of ${package} — the Socket score for the fresh release is still pending, so this install is not all-green; an operator confirms it at an interactive terminal; hand over the complete command with exact pinned versions; details: safe explain"
        safe_gate_audit_log "${ecosystem}" "${package}" "REFUSED_PENDING_NONTTY"
        return 102
      fi
      if safe_gate_confirm_pending "${package}"; then
        safe_gate_audit_log "${ecosystem}" "${package}" "PENDING_SOCKET_TTY_OVERRIDE"
        safe_gate_mark_installed "${package}" "${ecosystem}" "${result_out}" GO_PENDING_CONFIRMED
        return 0
      elif (( $? != 1 )); then
        safe_gate_unanswered "$package" "$ecosystem"
        return 102
      fi
      safe_gate_err "safe: BLOCKED ${ecosystem} install of ${package} — Socket score pending and you declined; retry once the scan completes; details: safe explain"
      safe_gate_audit_log "${ecosystem}" "${package}" "REFUSED_PENDING_DECLINED"
      return 100
      ;;
    15)
      # WARN pass through host-allow or auto_allow_tolerate (2026-09-22
      # direction): a deliberate grant, not all-green — same terminal
      # requirement as before, never the unattended proceed. The mise child
      # defers to its parent.
      [[ "${3:-}" == defer-socket-consent ]] && return 15
      if ! safe_gate_operator_terminal; then
        safe_gate_err "safe: BLOCKED ${ecosystem} install of ${package} — the WARN passes via host-allow/tolerate but that is not an all-green check; an operator confirms it at an interactive terminal; hand over the complete command with exact pinned versions; details: safe explain"
        safe_gate_audit_log "${ecosystem}" "${package}" "REFUSED_TOLERATED_NONTTY"
        return 102
      fi
      if safe_gate_confirm_tolerated "${package}"; then
        safe_gate_audit_log "${ecosystem}" "${package}" "TOLERATED_WARN_TTY_OVERRIDE"
        safe_gate_mark_installed "$package" "$ecosystem" "$result_out" TOLERATED_WARN_TTY_OVERRIDE
        return 0
      elif (( $? != 1 )); then
        safe_gate_unanswered "$package" "$ecosystem"
        return 102
      fi
      safe_gate_err "safe: BLOCKED ${ecosystem} install of ${package} — tolerated WARN and you declined; details: safe explain"
      safe_gate_audit_log "${ecosystem}" "${package}" "REFUSED_TOLERATED_DECLINED"
      return 100
      ;;
    16)
      # Followed operator-signed grant (2026-09-29 direction): the exact
      # version was accepted on the exporting machine and reached this one
      # through a verified signed export, so it installs unattended whatever
      # the WARN, consent or pending state was. Not a green check: it keeps
      # its own decision token. The audit named origin and signer.
      safe_gate_audit_log "${ecosystem}" "${package}" "ALLOWED_VIA_FOLLOWED_GRANT"
      return 0
      ;;
    22)
      safe_gate_audit_log "${ecosystem}" "${package}" "ALLOWED_VIA_LOCAL_APPROVAL"
      return 0
      ;;
    21)
      # Followed install allowance (2026-10-13 ruling): safe allowed this
      # exact version to install on the origin and the signed statement
      # says so, so it installs unattended here too. Not a green check and
      # no host-execution trust — it keeps its own decision token. The
      # audit named origin and signer.
      safe_gate_audit_log "${ecosystem}" "${package}" "ALLOWED_VIA_FOLLOWED_INSTALL"
      return 0
      ;;
    18|19)
      safe_gate_private_terminus "${audit_status}" "${package}" "${ecosystem}" "${ecosystem} install" "${result_out}"
      return $?
      ;;
    17|2|20)
      # BLOCK (rulings 2026-09-30). No allow hint: host-allow never clears a
      # BLOCK, and for a known-malware record the hint would contradict the
      # audit's own "do not pin around it" (review PR#55 F2). At an operator
      # terminal a BLOCK on one exact version takes a typed override; 17 is
      # a BLOCK covered by an override recorded on this host (terminal
      # confirm, 102 without one). Everything else refuses 104 as before.
      # The mise child defers both to its parent's terminal.
      [[ "${3:-}" == defer-socket-consent ]] && return "${audit_status}"
      safe_gate_block_terminus "${audit_status}" "${package}" "${ecosystem}" "${ecosystem} install" "${result_out}"
      return $?
      ;;
    30)
      # The audit could not compute a verdict at all — the verdict engine is
      # missing, version-skewed, or failed. That is breakage to repair, not a
      # finding about the package, so the refusal says so and never suggests
      # an allow entry: there is no evidence to allow around.
      safe_gate_err "safe: BLOCKED ${ecosystem} install of ${package} — safe audit could not run (audit-infrastructure breakage, not a package finding); rerun install.sh or run safe doctor; details: safe explain"
      safe_gate_audit_log "${ecosystem}" "${package}" "REFUSED_AUDIT_INFRA"
      return 100
      ;;
    124|137)
      if safe_gate_known_matches "${package}" "${ecosystem}"; then
        safe_gate_err "safe install: safe audit timed out; proceeding on recorded GO check for ${package} (stale evidence)"
        safe_gate_audit_log "${ecosystem}" "${package}" "STALE_EVIDENCE"
        return 0
      fi
      safe_gate_err "safe: BLOCKED ${ecosystem} install of ${package} — safe audit timed out (fail closed); retry or ask the operator; details: safe explain"
      safe_gate_audit_log "${ecosystem}" "${package}" "TIMEOUT_FAILCLOSED"
      return 100
      ;;
    *)
      safe_gate_err "safe: BLOCKED ${ecosystem} install of ${package} — safe audit failed with exit ${audit_status} (fail closed); ask the operator; details: safe explain"
      safe_gate_audit_log "${ecosystem}" "${package}" "REFUSED_AUDIT_ERROR" "exit=${audit_status}"
      return 100
      ;;
  esac
}

safe_gate_check_many() {
  local ecosystem="$1"
  shift
  local package

  for package in "$@"; do
    safe_gate_check "${package}" "${ecosystem}" || return $?
  done

  return 0
}

# ---------------------------------------------------------------------------
# Per-ecosystem package extractors
# ---------------------------------------------------------------------------

safe_gate_print_list() {
  (( $# > 0 )) || return 0
  printf '%s\n' "$@"
}

safe_gate_npm_like_packages() {
  local -a packages=()
  local arg
  local skip_next=0
  local after_double_dash=0

  for arg in "$@"; do
    if (( skip_next )); then
      skip_next=0
      continue
    fi

    if (( after_double_dash )); then
      packages+=("${arg}")
      continue
    fi

    case "${arg}" in
      --)
        after_double_dash=1
        continue
        ;;
      -g|--global|-f|--force|-D|--dev|-P|--peer|-O|--optional|-E|--exact|-T|--tilde|--cached|--save|--save-prod|--save-dev|--save-optional|--save-peer|--no-save|--prefer-offline|--prefer-online|--legacy-peer-deps|--strict-peer-deps|--dry-run|--package-lock-only|--workspace-root|--ignore-scripts|--foreground-scripts)
        continue
        ;;
      --tag|--registry|--cache|--prefix|--userconfig|--globalconfig|--workspace|-w|--omit|--include|--install-strategy|--save-prefix)
        skip_next=1
        continue
        ;;
      --@*:registry|--filter|--mode|--cwd)
        # pnpm's and bun's value-taking options. npm does not define them: its parser reads each as a
        # switch, so the next word is a package (`npm install --filter evil` installs evil).
        if [[ "${SAFE_GATE_NPM_ONLY:-0}" == 1 ]]; then continue; fi
        skip_next=1
        continue
        ;;
      --tag=*|--registry=*|--cache=*|--prefix=*|--userconfig=*|--globalconfig=*|--workspace=*|--filter=*|--omit=*|--include=*|--install-strategy=*|--save-prefix=*|--mode=*|--cwd=*|--ignore-scripts=*)
        continue
        ;;
      -*)
        continue
        ;;
      *)
        packages+=("${arg}")
        ;;
    esac
  done

  safe_gate_print_list "${packages[@]}"
}

safe_gate_npm_packages() {
  # npm's boolean grammar allows `--global true|false` after the subcommand;
  # the shared extractor would misread the value as a package name and audit
  # a spurious package "true"/"false" (fail-closed friction). Consume the
  # pair here — npm only; pnpm/bun parse a following token as a package.
  local -a args=("$@") filtered=()
  local i
  for (( i=0; i<${#args[@]}; i++ )); do
    filtered+=("${args[$i]}")
    if [[ "${args[$i]}" == "-g" || "${args[$i]}" == "--global" ]] \
      && (( i + 1 < ${#args[@]} )) \
      && [[ "${args[$((i+1))]}" == "true" || "${args[$((i+1))]}" == "false" ]]; then
      i=$((i + 1))
    fi
  done
  # With an option in the vector the packages are the positional arguments npm reads (its own parser's reading,
  # the snapshot of its option types), not what a hand-kept list of switches guesses.
  local arg dashed=0
  for arg in "$@"; do [[ "${arg}" == -* && "${#arg}" -gt 1 ]] && { dashed=1; break; }; done
  if (( dashed )); then
    safe_gate_nopt_parse "$@"
    safe_gate_print_list ${SAFE_GATE_NOPT_REMAIN[@]+"${SAFE_GATE_NOPT_REMAIN[@]}"}
    return 0
  fi
  SAFE_GATE_NPM_ONLY=1 safe_gate_npm_like_packages ${filtered[@]+"${filtered[@]}"}
}

safe_gate_pnpm_packages() {
  safe_gate_npm_like_packages "$@"
}

safe_gate_bun_packages() {
  safe_gate_npm_like_packages "$@"
}

safe_gate_yarn_packages() {
  safe_gate_npm_like_packages "$@"
}

# Go owns option arity. Bind one role to each original word before any
# audit or delegation. Never interpret a reply as a command or a spec.
safe_gate_target_roles() {
  local mode=$1
  local -n _roles=$2
  shift 2
  local core="${SAFE_DIR:-}/safe-core" rc=0 word role next='' i=2
  local -a frame=()
  [[ ${SAFE_DIR:-} == /* && -f $core && -x $core ]] || return 1
  mapfile -d '' -t frame < <(
    printf '%s\0' "$@" end | "$core" gate-targets "$mode" 2>/dev/null || rc=$?
    printf 'rc=%s\0' "$rc"
  )
  (( ${#frame[@]} == 2 * $# + 4 )) &&
    [[ ${frame[0]} == gate-targets/1 && ${frame[1]} == "$mode" &&
       ${frame[-2]} == end && ${frame[-1]} == rc=0 ]] || return 1
  _roles=()
  for word in "$@"; do
    role=${frame[i]}
    [[ ${frame[i+1]} == "$word" ]] || return 1
    i=$((i + 2))
    if [[ -n $next ]]; then
      [[ $role == "$next" ]] || return 1
      if [[ $next != rest ]]; then next=''; fi
    else
      case $role in
        flag|option)
          # Check both directions. Consuming a switch's next word can
          # hide a package. Exposing a flag value can hide the go run target.
          local expected=flag
          [[ $word == -* ]] || return 1
          case $mode in
            cargo-install)
              case $word in
                --version|--vers|--version=*|--vers=*) return 1 ;;
                --index|--registry|--root|--target|--features|--bin|--example) expected=option ;;
              esac ;;
            go-install|go-run)
              case $word in
                -tags|-modfile|-overlay|-p|-gcflags|-ldflags|-asmflags|-buildmode|-compiler|-gccgoflags) expected=option ;;
                -C|-covermode|-coverpkg|-installsuffix|-mod|-pgo|-pkgdir|-toolexec|-exec)
                  if [[ $mode == go-run ]]; then expected=option; fi ;;
                --|-*=*|-a|-n|-race|-msan|-asan|-cover|-v|-work|-x|-i|-linkshared|-modcacherw|-trimpath|-buildvcs|-json) ;;
                *) [[ $mode != go-run ]] || return 1 ;;
              esac ;;
          esac
          [[ $role == "$expected" ]] || return 1
          if [[ $role == option ]]; then next=value; fi ;;
        version-option)
          [[ $mode == cargo-install && ( $word == --version || $word == --vers ) ]] || return 1
          next=version ;;
        version-inline) [[ $mode == cargo-install && ( $word == --version=* || $word == --vers=* ) ]] || return 1 ;;
        package|local)
          [[ $word != -* ]] || return 1
          local expected=package
          case $mode in
            go-install)
              if [[ $word == . || $word == ./* || $word == ../* || $word == /* ]]; then expected=local; fi ;;
            go-run)
              if [[ $word != *@* || $word == .* || $word == /* ]]; then expected=local; fi ;;
          esac
          [[ $role == "$expected" ]] || return 1
          if [[ $mode == go-run || $role == local ]]; then next=rest; fi ;;
        bad) [[ $mode == go-run && $word == -* ]] || return 1; next=rest ;;
        *) return 1 ;;
      esac
    fi
    _roles+=("$role")
  done
}

safe_gate_targets() {
  local mode=$1
  local -n _packages=$2 _private=$3
  shift 3
  local -a roles=()
  local i=0 word version='' spec any=0
  if ! safe_gate_target_roles "$mode" roles "$@"; then
    safe_gate_err "safe: BLOCKED ${mode/-/ } — cannot read package targets from safe-core; re-run install.sh and retry; details: safe explain"
    return 100
  fi
  _packages=()
  _private=0
  for word in "$@"; do
    # Keep the existing private-origin check for unversioned install
    # operands, including separate build flag values.
    if [[ $mode == go-install && $word != -* ]]; then
      any=1
      if [[ $word != *@* ]]; then _private=1; fi
    fi
    case ${roles[i]} in
      local) _private=1; _packages=(); return 0 ;;
      bad)
        safe_gate_err "safe: BLOCKED go run — cannot identify the run target past unrecognized flag '${word}'; to allow: rewrite it as '${word}=<value>', then retry; details: safe explain"
        return 100 ;;
      version) version=$word ;;
      version-inline) version=${word#*=} ;;
      package)
        spec=$word
        if [[ $mode != cargo-install ]]; then spec=$(safe_gate_go_spec "$word"); fi
        if [[ -n $spec || $mode == go-run ]]; then _packages+=("$spec"); fi ;;
    esac
    i=$((i + 1))
  done
  if [[ $mode == go-run && ${#_packages[@]} == 0 || $mode == go-install && $any == 0 ]]; then _private=1; fi
  if [[ -n $version ]]; then
    for i in "${!_packages[@]}"; do _packages[i]+="@$version"; done
  fi
  return 0
}

safe_gate_composer_packages() {
  local -a packages=()
  local arg
  local skip_next=0 options_ended=0

  for arg in "$@"; do
    if (( skip_next )); then
      skip_next=0
      continue
    fi

    if (( options_ended )); then
      packages+=("$(safe_gate_colon_spec "${arg}")")
      continue
    fi

    case "${arg}" in
      --)
        options_ended=1
        continue
        ;;
      --dev|--dry-run|--prefer-source|--prefer-dist|--fixed|--no-suggest|--no-progress|--no-update|--no-install|--no-audit|--no-security-blocking|--no-blocking|--update-no-dev|--update-with-dependencies|--update-with-all-dependencies|--with-dependencies|--with-all-dependencies|--ignore-platform-reqs|--prefer-stable|--prefer-lowest|--minimal-changes|--sort-packages|--optimize-autoloader|--classmap-authoritative|--apcu-autoloader|--no-scripts|--no-cache)
        continue
        ;;
      # RequireCommand declares these four values; the application definition
      # contributes --working-dir/-d. Every space-form value must be skipped
      # so an optional interactive package argument cannot be fabricated.
      --working-dir|-d|--repository|--prefer-install|--audit-format|--ignore-platform-req|--apcu-autoloader-prefix)
        skip_next=1
        continue
        ;;
      --working-dir=*|-d?*|--repository=*|--prefer-install=*|--audit-format=*|--ignore-platform-req=*|--apcu-autoloader-prefix=*)
        continue
        ;;
      -*)
        continue
        ;;
      *)
        packages+=("$(safe_gate_colon_spec "${arg}")")
        ;;
    esac
  done

  safe_gate_print_list "${packages[@]}"
}

# create-project accepts the version fused to the package name with `:` or `=`
# (`vendor/pkg:1.2`, `vendor/pkg=1.2`), per its --help; a bare name defaults to
# latest. `:` wins when both could match so a constraint like `^1.2` stays
# intact after the separator. When Composer's explicit [version] positional is
# present it OVERRIDES any fused version (Composer gives the positional
# precedence), so callers pass it as $2.
safe_gate_composer_create_project_spec() {
  local spec="$1" positional_version="${2:-}" name version
  if [[ "${spec}" == *:* ]]; then
    name="${spec%%:*}"; version="${spec#*:}"
  elif [[ "${spec}" == *=* ]]; then
    name="${spec%%=*}"; version="${spec#*=}"
  else
    name="${spec}"; version="latest"
  fi
  # Composer overrides the fused selector with the [version] positional only
  # when that positional is PHP-truthy: `if (!$packageVersion …)` in
  # CreateProjectCommand treats "" and "0" as absent and keeps the fused
  # selector. Mirror that single exception so the audited selector matches the
  # one Composer resolves.
  [[ -n "${positional_version}" && "${positional_version}" != "0" ]] && version="${positional_version}"
  safe_gate_print_spec "${name}" "${version}"
}

# create-project's positional grammar differs from require: only the FIRST
# non-flag positional is a package; the 2nd positional is the target directory
# and the 3rd is the version (which OVERRIDES a fused version). Neither the
# directory nor the version is ever a package. `--require` names ADDITIONAL
# packages composer fetches (it deletes the lock and runs an update), so those
# are audited too. Value-taking flags are enumerated from `composer
# create-project --help` so a space-form value (e.g. `-s dev`) can never be
# mistaken for the package positional — a mis-parse would let the real fetched
# package skip audit.
#
# Prints one spec per line (root package first, then each --require). Return
# codes carry the routing facts a command substitution would otherwise lose:
#   0  a root package positional is present (stdout: root + any --require)
#   1  no root positional (stdout: any --require specs, possibly empty)
#   2  REFUSE: --stability/-s selects an unpredictable candidate safe cannot
#      audit (no stability input to safe-audit; range+stability resolves
#      silently). Fail closed with a pin hint rather than audit a guess.
#   3  REFUSE: an ambiguous multi-character short-option bundle (e.g. `-nd`
#      = -n plus -d<value>) whose value/package boundary safe cannot prove.
#      stdout is the offending token. Per the load-bearing-list doctrine
#      (see safe_gate_locate_subcommand) gaps merely over-refuse; only
#      MISCLASSIFICATION bypasses — so unknown short bundles fail closed.
# Composer binds command options lazily, so create-project's --stability can
# ALSO appear before the subcommand (`composer --stability=dev create-project
# …`), where the subcommand locator strips it as an application option and the
# extractor below never sees it. Scan the whole argv so that leading form
# refuses too. Only the long `--stability[=]` form is accepted leading; the
# short `-s` forms Composer rejects leading, but they still reach the extractor
# post-subcommand, so match every spelling here. Stop at `--`: after it Composer
# treats tokens as positionals, so a `--stability`-shaped positional is not a
# selector.
safe_gate_composer_has_stability_flag() {
  local arg
  for arg in "$@"; do
    case "${arg}" in
      --) return 1 ;;
      -s|-s?*|--stability|--stability=*) return 0 ;;
    esac
  done
  return 1
}

# --require has the same lazy-binding exposure as --stability: Composer accepts
# a leading equals-form `composer --require=vendor/pkg create-project …` and
# fetches that package, but the subcommand locator strips it before the
# extractor, leaving the addition unaudited. --require belongs after the
# subcommand (canonical), so a leading one refuses. Callers pass only the args
# BEFORE the subcommand so a legitimate trailing --require (audited by the
# extractor) is untouched. Space-form leading --require is not an application
# option and already fails closed in the locator.
safe_gate_composer_has_leading_require() {
  local arg
  for arg in "$@"; do
    case "${arg}" in
      --) return 1 ;;
      --require|--require=*) return 0 ;;
    esac
  done
  return 1
}

safe_gate_composer_create_project_packages() {
  local -a positionals=() require_specs=()
  local arg skip_next=0 options_ended=0 want_require=0 saw_stability=0

  for arg in "$@"; do
    if (( skip_next )); then
      skip_next=0
      continue
    fi
    if (( want_require )); then
      want_require=0
      require_specs+=("$(safe_gate_colon_spec "${arg}")")
      continue
    fi
    if (( options_ended )); then
      positionals+=("${arg}")
      continue
    fi

    case "${arg}" in
      --)
        options_ended=1
        continue
        ;;
      -s|--stability)
        saw_stability=1
        skip_next=1
        continue
        ;;
      -s?*|--stability=*)
        saw_stability=1
        continue
        ;;
      --require)
        want_require=1
        continue
        ;;
      --require=*)
        require_specs+=("$(safe_gate_colon_spec "${arg#*=}")")
        continue
        ;;
      # Remaining create-project value-taking options (from `composer
      # create-project --help`). Their space-form value is skipped so it cannot
      # be read as the package positional; the attached/=form is ignored below.
      --prefer-install|--repository|--repository-url|--audit-format|--ignore-platform-req|--working-dir|-d)
        skip_next=1
        continue
        ;;
      --prefer-install=*|--repository=*|--repository-url=*|--audit-format=*|--ignore-platform-req=*|--working-dir=*|-d?*)
        continue
        ;;
      -vv|-vvv)
        continue
        ;;
      --*)
        continue
        ;;
      -?)
        continue
        ;;
      -*)
        # Ambiguous multi-character short bundle: Symfony can parse a trailing
        # value-taking short (`-nd <dir>`) that consumes the next token, which
        # would shift the package boundary. Fail closed.
        printf '%s' "${arg}"
        return 3
        ;;
      *)
        positionals+=("${arg}")
        ;;
    esac
  done

  (( saw_stability )) && return 2

  local -a specs=()
  if (( ${#positionals[@]} > 0 )); then
    if (( ${#positionals[@]} >= 3 )); then
      specs+=("$(safe_gate_composer_create_project_spec "${positionals[0]}" "${positionals[2]}")")
    else
      specs+=("$(safe_gate_composer_create_project_spec "${positionals[0]}")")
    fi
  fi
  specs+=("${require_specs[@]}")
  safe_gate_print_list "${specs[@]}"

  (( ${#positionals[@]} > 0 ))
}

# --- pip and uv install command lines ---------------------------------------
# One reading of a pip / uv install command line, for every question the gate asks about it (Fibery 1496). Matching a
# few spellings of a few options let the others through: `--requ`, `-qrfile`, `--with=<pkg>`. The tables hold every
# option of the command, each entry `<canonical>[,<other spelling>...]`: OPTS_VALUE take a value, OPTS_SWITCH take none.
# Validated against pip 26.0 (with the options older pips had) and uv 0.11, its hidden aliases included. A value-taker
# listed as a switch only audits its value; a switch listed as a value-taker hides the word after it, so check it twice.
SAFE_GATE_PIP_OPTS_VALUE='--requirement,-r --constraint,-c --build-constraint --requirements-from-script --editable,-e --group
  --index-url,-i,--pypi-url --extra-index-url --find-links,-f --target,-t --platform --python-version --implementation --abi --root --prefix
  --src,--source,--source-dir,--source-directory --upgrade-strategy --config-settings,-C --progress-bar --root-user-action --report
  --all-releases --only-final --no-binary --only-binary --uploaded-prior-to --python --log,--log-file,--local-log --keyring-provider
  --proxy --retries --timeout,--default-timeout --exists-action --trusted-host --cert --client-cert --cache-dir --use-feature
  --use-deprecated --resume-retries --install-option --global-option --build,-b,--build-dir,--build-directory --download,-d
  --download-cache --allow-external --allow-unverified'
SAFE_GATE_PIP_OPTS_SWITCH='--no-deps,--no-dependencies --dry-run --user --no-user --upgrade,-U --force-reinstall --ignore-installed,-I
  --ignore-requires-python --no-build-isolation --use-pep517 --no-use-pep517 --check-build-dependencies --break-system-packages --compile
  --no-compile --no-warn-script-location --no-warn-conflicts --require-hashes --no-clean --pre --prefer-binary --no-index --help,-h --debug
  --isolated --require-virtualenv,--require-venv --verbose,-v --version,-V --quiet,-q --no-input --no-cache-dir
  --disable-pip-version-check --no-color --no-python-version-warning --process-dependency-links --use-wheel --no-use-wheel --egg
  --allow-all-external'
# What every uv install command takes, then what each one adds. --no-binary and --editable take a value on `uv pip` and
# none on `uv add` and `uv tool install`.
SAFE_GATE_UV_OPTS_VALUE='--allow-insecure-host,--trusted-host --cache-dir --color --config-file --config-setting,--config-settings,-C
  --config-settings-package --constraint,--constraints,-c --default-index --directory --exclude-newer --exclude-newer-package
  --extra-index-url --find-links,-f --fork-strategy --index --index-strategy --index-url,-i --keyring-provider --link-mode
  --no-build-isolation-package --no-sources-package --prerelease --preview-features,--preview-feature --project --python,-p --python-fetch
  --python-preference --refresh-package --reinstall-package --resolution --upgrade-group --upgrade-package,-P'
SAFE_GATE_UV_OPTS_SWITCH='--allow-python-downloads --binary --build --compile-bytecode,--compile --force-reinstall --help,-h --isolated
  --managed-python --native-tls --no-build --no-build-isolation --no-cache,-n,--no-cache-dir --no-color --no-compile-bytecode,--no-compile
  --no-config --no-index --no-managed-python --no-native-tls --no-offline --no-preview --no-progress --no-python-downloads --no-refresh
  --no-reinstall --no-sources --no-upgrade --offline --pre --preview --quiet,-q --refresh --reinstall --show-settings --system-certs
  --upgrade,-U --verbose,-v --version,-V'
SAFE_GATE_UV_PIP_OPTS_VALUE='--requirement,--requirements,-r --editable,-e --override,--overrides --build-constraint,--build-constraints,-b
  --exclude,--excludes --extra --group --no-binary --only-binary --no-editable-package --prefix --target,-t --python-platform
  --python-version --torch-backend --cert --client-cert'
SAFE_GATE_UV_PIP_OPTS_SWITCH='--all-extras --no-all-extras --allow-empty-requirements --no-allow-empty-requirements --break-system-packages
  --no-break-system-packages --deps --no-deps --disable-pip-version-check --dry-run --exact --inexact --no-exact --no-editable
  --require-hashes --no-require-hashes --strict --no-strict --system --no-system --user --verify-hashes --no-verify-hashes'
SAFE_GATE_UV_ADD_OPTS_VALUE='--requirement,--requirements,-r --bounds --branch --extra --group --marker,-m --no-binary-package
  --no-build-package --no-editable-package --no-install-package --optional --package --rev --script --tag'
SAFE_GATE_UV_ADD_OPTS_SWITCH='--active --dev --editable --no-editable --frozen --lfs --locked --no-binary --no-install-local
  --no-install-project --no-install-workspace --no-sync --raw,--raw-sources --workspace --no-workspace'
SAFE_GATE_UV_TOOL_OPTS_VALUE='--from --with,-w --with-editable --with-executables-from --with-requirements --override,--overrides
  --build-constraint,--build-constraints,-b --exclude,--excludes --no-binary-package --no-build-package --python-platform --torch-backend'
SAFE_GATE_UV_TOOL_OPTS_SWITCH='--editable,-e --force --lfs --no-binary'

# A pip/uv argument naming a local archive file, not a package identity:
# an archive suffix, spelled as a path (any separator — bare-relative
# `dist/x.whl` included, inbox 2026-10-10) or naming an existing file.
# pip treats `dist/x.whl` and `./dist/x.whl` identically; the extractor's
# ./-only route misjudged the bare spelling as an unresolved package.
safe_gate_python_is_local_artifact() {
  case "$1" in
    *://*|git+*) return 1 ;;
    *.whl|*.tar.gz|*.tgz|*.zip) ;;
    *) return 1 ;;
  esac
  case "$1" in */*) return 0 ;; esac
  [[ -f "$1" ]]
}

# One audit line per local archive on a delegated pip/uv install (inbox
# 2026-10-10): the local-artifact route otherwise leaves only the generic
# delegation line, so the log could not prove what was installed.
# Best-effort like every gate audit line.
safe_gate_python_log_local_artifacts() {
  local arg abs sha
  for arg in "$@"; do
    safe_gate_python_is_local_artifact "${arg}" || continue
    abs="${arg}"
    if [[ -f "${arg}" ]] && command -v realpath >/dev/null 2>&1; then
      abs="$(realpath -- "${arg}" 2>/dev/null || printf '%s' "${arg}")"
    fi
    sha=""
    if [[ -f "${arg}" ]] && command -v sha256sum >/dev/null 2>&1; then
      sha="$(sha256sum -- "${arg}" 2>/dev/null | cut -d' ' -f1)"
    fi
    safe_gate_audit_log python "${arg}" "LOCAL_ARTIFACT" "path=${abs}${sha:+ sha256=${sha}}"
  done
}

# Add table $2 (entries that take a value: $1 = value, or none: $1 = switch) to SAFE_GATE_PY_OPTS: spelling -> "<kind> <canonical>".
safe_gate_python_load_opts() {
  local kind="$1" entry canonical spelling
  local -a entries=() spellings=()
  read -r -d '' -a entries <<< "$2" || true
  for entry in "${entries[@]}"; do
    IFS=',' read -r -a spellings <<< "${entry}"
    canonical="${spellings[0]}"
    for spelling in "${spellings[@]}"; do SAFE_GATE_PY_OPTS["${spelling}"]="${kind} ${canonical}"; done
  done
}

# The long option a word names, in SAFE_GATE_PY_OPT ("<kind> <canonical>"). Returns 1 when the gate knows no such option,
# 2 when it is an abbreviation that is not read (SAFE_GATE_PY_OPT then lists what it can stand for). pip reads options
# with optparse, which takes any unambiguous prefix: one that can only be one option is that option. uv takes none.
safe_gate_python_long_opt() {
  local flavor="$1" name="$2" spelling
  local -A candidates=()
  SAFE_GATE_PY_OPT="${SAFE_GATE_PY_OPTS["${name}"]:-}"
  [[ -z "${SAFE_GATE_PY_OPT}" ]] || return 0
  for spelling in "${!SAFE_GATE_PY_OPTS[@]}"; do
    [[ "${spelling}" == "${name}"* ]] && candidates["${SAFE_GATE_PY_OPTS["${spelling}"]}"]=1
  done
  (( ${#candidates[@]} > 0 )) || return 1
  if (( ${#candidates[@]} == 1 )) && [[ "${flavor}" == pip ]]; then
    SAFE_GATE_PY_OPT="${!candidates[*]}"
    return 0
  fi
  SAFE_GATE_PY_OPT="$(printf '%s\n' "${!candidates[@]}" | cut -d' ' -f2 | sort | paste -sd' ')"
  return 2
}

# A path of this machine: no registry name starts with a dot or a slash.
safe_gate_python_is_local_path() {
  case "$1" in .*|/*) return 0 ;; esac
  safe_gate_python_is_local_artifact "$1"
}

# Sort one package argument: a path, an address the tool fetches from, or a name to audit. On pip, `uv pip` and
# `uv add` an address keeps the route it had (delegated, no package audit); `uv tool install` audits it as `uv tool run
# --from` does.
safe_gate_python_add_spec() {
  local flavor="$1" spec="$2"
  [[ -n "${spec}" ]] || return 0
  if safe_gate_python_is_local_path "${spec}"; then
    SAFE_GATE_PY_LOCAL+=("${spec}")
    return 0
  fi
  case "${spec}" in
    git+*|http://*|https://*) [[ "${flavor}" == uv-tool ]] || return 0 ;;
  esac
  SAFE_GATE_PY_PACKAGES+=("$(safe_gate_python_spec "${spec}")")
}

# Refuse a command with a line break in one of its words ($1 the command's name for messages, then the words), as
# safe_gate_npm_argument_hygiene does for npm. The tool reads such a word whole: `-r $'a.txt\nb.txt'` is one file, and uv
# takes $'name\n==1.0' for name 1.0. The readers behind the gate that work by line or through a command substitution
# (host-allow, install-known, the private-registry inventory) see another name. The word is not printed.
safe_gate_words_on_one_line() {
  local label="$1" word
  shift
  for word in "$@"; do
    case "${word}" in
      *$'\n'*|*$'\r'*)
        safe_gate_err "safe: BLOCKED ${label} — an argument holds a line break, so the gate could audit another file or package than the one the tool reads; to allow: rename the file, or pass one package or value per argument, without line breaks, then retry; details: safe explain"
        return 100 ;;
    esac
  done
  return 0
}

# Split $1 on the character $2 into SAFE_GATE_PY_SPLIT, empty members included. No `read`: it stops at a line break and
# drops a last empty member.
safe_gate_python_split() {
  local rest="$1" separator="$2"
  SAFE_GATE_PY_SPLIT=()
  while [[ "${rest}" == *"${separator}"* ]]; do
    SAFE_GATE_PY_SPLIT+=("${rest%%"${separator}"*}")
    rest="${rest#*"${separator}"}"
  done
  SAFE_GATE_PY_SPLIT+=("${rest}")
}

# The members of a comma-separated requirement list (`uv tool install --with a,b`), as uv splits it: a comma inside an
# extras list or before a version specifier separates nothing, and white space around a member is dropped.
safe_gate_python_split_specs() {
  local part current="" opened closed
  local -a parts=()
  safe_gate_python_split "$1" ,
  parts=("${SAFE_GATE_PY_SPLIT[@]}")
  SAFE_GATE_PY_SPLIT=()
  for part in "${parts[@]}"; do
    opened="${current//[!\[]/}" closed="${current//[!\]]/}"
    if [[ -n "${current}" ]] && { (( ${#opened} > ${#closed} )) || [[ "${part}" =~ ^[[:space:]]*[\<\>=!~] ]]; }; then
      current+=",${part}"
      continue
    fi
    current="${current%"${current##*[![:space:]]}"}"
    [[ -z "${current}" ]] || SAFE_GATE_PY_SPLIT+=("${current}")
    current="${part#"${part%%[![:space:]]*}"}"
  done
  current="${current%"${current##*[![:space:]]}"}"
  [[ -z "${current}" ]] || SAFE_GATE_PY_SPLIT+=("${current}")
}

# Record one option and its value.
safe_gate_python_take_opt() {
  local flavor="$1" canonical="$2" value="${3-}" file
  case "${canonical}" in
    --requirement) SAFE_GATE_PY_FILES+=("${value}"); SAFE_GATE_PY_PROJECT=1 ;;
    --with-requirements)
      safe_gate_python_split "${value}" ,
      for file in "${SAFE_GATE_PY_SPLIT[@]}"; do [[ -z "${file}" ]] || SAFE_GATE_PY_FILES+=("${file}"); done
      SAFE_GATE_PY_PROJECT=1 ;;
    --constraint|--override|--build-constraint)
      SAFE_GATE_PY_FILES+=("${value}")
      # Up to 0.12, uv reads several files from one value, separated by spaces; from 0.13 it reads one, as pip does.
      # Which uv runs is not known here, so the files of both readings are checked and scanned.
      if [[ "${flavor}" != pip && "${value}" == *" "* ]]; then
        safe_gate_python_split "${value}" " "
        for file in "${SAFE_GATE_PY_SPLIT[@]}"; do [[ -z "${file}" ]] || SAFE_GATE_PY_FILES+=("${file}"); done
      fi ;;
    --requirements-from-script)
      safe_gate_err "safe: BLOCKED ${SAFE_GATE_PY_LABEL} — the packages a script declares (--requirements-from-script) cannot be audited; to allow: list them in a requirements file and name it with --requirement, then retry; details: safe explain"
      return 100 ;;
    --editable)
      if [[ "${flavor}" == uv-tool || "${flavor}" == uv-add ]]; then SAFE_GATE_PY_EDITABLE=1; else SAFE_GATE_PY_PROJECT=1; fi ;;
    --group)
      # On `uv add` it names where the package is recorded; elsewhere it installs a group of a pyproject.toml.
      [[ "${flavor}" != uv-add ]] || return 0
      case "${value}" in
        *:*)
          if [[ "${value%:*}" != pyproject.toml && "${value%:*}" != ./pyproject.toml ]]; then
            safe_gate_err "safe: BLOCKED ${SAFE_GATE_PY_LABEL} — the dependency group is in another project's pyproject.toml, which the scan of this one does not cover; to allow: run the command in that project's directory; details: safe explain"
            return 100
          fi ;;
      esac
      SAFE_GATE_PY_PROJECT=1 ;;
    --index-url|--extra-index-url|--default-index|--index|--find-links) SAFE_GATE_PY_SOURCES+=("${canonical}=${value}") ;;
    --no-index) SAFE_GATE_PY_SOURCES+=("${canonical}") ;;
    --directory) SAFE_GATE_PY_DIRECTORY="${value}" ;;
    --project) SAFE_GATE_PY_PROJECT_DIR="${value}" ;;
    --config-file) SAFE_GATE_PY_CONFIG_FILE=1 ;;
    --from) SAFE_GATE_PY_FROM="${value}" ;;
    --with|--with-executables-from|--with-editable)
      safe_gate_python_split_specs "${value}"
      for file in "${SAFE_GATE_PY_SPLIT[@]}"; do
        if [[ "${canonical}" == --with-editable ]]; then safe_gate_python_add_editable "${file}"; else safe_gate_python_add_spec "${flavor}" "${file}"; fi
      done ;;
  esac
  return 0
}

# What `uv tool install` installs in editable mode is a local project, by path or by the bare name of a directory.
# Anything else is audited as a package.
safe_gate_python_add_editable() {
  if safe_gate_python_is_local_path "$1" || [[ -d "${SAFE_GATE_PY_DIRECTORY:+${SAFE_GATE_PY_DIRECTORY}/}$1" ]]; then
    SAFE_GATE_PY_LOCAL+=("$1")
    SAFE_GATE_PY_PROJECT=1
  else
    safe_gate_python_add_spec uv-tool "$1"
  fi
}

# Read the arguments of an install command (the command words left out). $1 flavor: pip, uv-pip, uv-sync, uv-add or
# uv-tool; $2 the command's name for messages. Fills the SAFE_GATE_PY_* results; returns 100, with the refusal printed,
# on a word whose reading cannot be told.
safe_gate_python_parse() {
  local flavor="$1"
  SAFE_GATE_PY_LABEL="$2"
  shift 2
  safe_gate_words_on_one_line "${SAFE_GATE_PY_LABEL}" "$@" || return $?
  SAFE_GATE_PY_PACKAGES=()     # names to audit
  SAFE_GATE_PY_LOCAL=()        # paths of this machine
  SAFE_GATE_PY_FILES=()        # requirement and constraint files, in command order
  SAFE_GATE_PY_SOURCES=()      # index selectors, --<option>=<value>
  SAFE_GATE_PY_PROJECT=0       # 1: the command takes the project scan
  SAFE_GATE_PY_EDITABLE=0 SAFE_GATE_PY_CONFIG_FILE=0
  SAFE_GATE_PY_DIRECTORY="" SAFE_GATE_PY_PROJECT_DIR="" SAFE_GATE_PY_FROM=""
  local -A SAFE_GATE_PY_OPTS=()
  local SAFE_GATE_PY_OPT=""
  if [[ "${flavor}" == pip ]]; then
    safe_gate_python_load_opts value "${SAFE_GATE_PIP_OPTS_VALUE}"
    safe_gate_python_load_opts switch "${SAFE_GATE_PIP_OPTS_SWITCH}"
  else
    safe_gate_python_load_opts value "${SAFE_GATE_UV_OPTS_VALUE}"
    safe_gate_python_load_opts switch "${SAFE_GATE_UV_OPTS_SWITCH}"
    case "${flavor}" in
      uv-pip|uv-sync)
        safe_gate_python_load_opts value "${SAFE_GATE_UV_PIP_OPTS_VALUE}"
        safe_gate_python_load_opts switch "${SAFE_GATE_UV_PIP_OPTS_SWITCH}" ;;
      uv-add)
        safe_gate_python_load_opts value "${SAFE_GATE_UV_ADD_OPTS_VALUE}"
        safe_gate_python_load_opts switch "${SAFE_GATE_UV_ADD_OPTS_SWITCH}" ;;
      uv-tool)
        safe_gate_python_load_opts value "${SAFE_GATE_UV_TOOL_OPTS_VALUE}"
        safe_gate_python_load_opts switch "${SAFE_GATE_UV_TOOL_OPTS_SWITCH}" ;;
    esac
  fi

  local arg name value rc ended=0
  local -a positionals=()
  while (( $# > 0 )); do
    arg="$1"; shift
    if (( ended )); then positionals+=("${arg}"); continue; fi
    case "${arg}" in
      --) ended=1 ;;
      --*)
        name="${arg%%=*}"
        rc=0; safe_gate_python_long_opt "${flavor}" "${name}" || rc=$?
        if (( rc == 2 )); then
          safe_gate_err "safe: BLOCKED ${SAFE_GATE_PY_LABEL} — '$(safe_gate_nopt_show_name "${name}")' is an abbreviated option that can stand for: ${SAFE_GATE_PY_OPT}; to allow: write the full option name, then retry; details: safe explain"
          return 100
        elif (( rc == 1 )); then
          # Not an option the gate knows. With its value attached it stands alone. Without one, a package after it is
          # audited whichever way the tool reads it, but an option after it may be its value.
          if [[ "${arg}" != *=* && "${1:-}" == -* ]]; then
            safe_gate_err "safe: BLOCKED ${SAFE_GATE_PY_LABEL} — cannot tell whether unrecognized option '$(safe_gate_nopt_show_name "${name}")' takes the word after it as its value; to allow: write it as --<name>=<value>, or as the last word of the command, then retry; details: safe explain"
            return 100
          fi
          continue
        fi
        value=""
        if [[ "${SAFE_GATE_PY_OPT}" == value\ * ]]; then
          if [[ "${arg}" == *=* ]]; then value="${arg#*=}"
          elif (( $# > 0 )); then value="$1"; shift
          else continue; fi   # no value: the tool's own error
        fi
        safe_gate_python_take_opt "${flavor}" "${SAFE_GATE_PY_OPT#* }" "${value}" || return $?
        ;;
      -?*)
        # A cluster of short options; the first that takes a value ends it.
        arg="${arg#-}"
        while [[ -n "${arg}" ]]; do
          name="-${arg:0:1}"; arg="${arg:1}"
          SAFE_GATE_PY_OPT="${SAFE_GATE_PY_OPTS["${name}"]:-}"
          if [[ -z "${SAFE_GATE_PY_OPT}" ]]; then
            safe_gate_err "safe: BLOCKED ${SAFE_GATE_PY_LABEL} — unrecognized short option '$(safe_gate_nopt_show_name "${name}")', so what follows it cannot be told; to allow: write the full option name, then retry; details: safe explain"
            return 100
          fi
          value=""
          if [[ "${SAFE_GATE_PY_OPT}" == value\ * ]]; then
            if [[ -n "${arg}" ]]; then
              value="${arg}"
              # uv drops an `=` after the letter, pip keeps it as part of the value.
              [[ "${flavor}" == pip ]] || value="${value#=}"
            elif (( $# > 0 )); then value="$1"; shift
            else break; fi
            arg=""
          fi
          safe_gate_python_take_opt "${flavor}" "${SAFE_GATE_PY_OPT#* }" "${value}" || return $?
        done
        ;;
      *) positionals+=("${arg}") ;;
    esac
  done

  if [[ "${flavor}" == uv-sync ]]; then
    SAFE_GATE_PY_FILES=("${positionals[@]}" "${SAFE_GATE_PY_FILES[@]}")
    SAFE_GATE_PY_PROJECT=1
    return 0
  fi
  # `uv tool install --from <spec> <name>`: the spec is what is installed. A name that carries more than a name is
  # audited too.
  if [[ -n "${SAFE_GATE_PY_FROM}" ]]; then
    if (( ${#positionals[@]} == 1 )) && [[ "${positionals[0]}" =~ ^[A-Za-z0-9._-]+$ ]]; then positionals=(); fi
    positionals=("${SAFE_GATE_PY_FROM}" "${positionals[@]}")
  fi
  for arg in "${positionals[@]}"; do
    if [[ "${arg}" == -* ]]; then
      safe_gate_err "safe: BLOCKED ${SAFE_GATE_PY_LABEL} — '$(safe_gate_nopt_show_name "${arg}")' stands where a package is expected and starts with a dash; to allow: remove it, then retry; details: safe explain"
      return 100
    fi
    if [[ "${flavor}" == uv-tool ]] && (( SAFE_GATE_PY_EDITABLE )); then
      safe_gate_python_add_editable "${arg}"
    else
      safe_gate_python_add_spec "${flavor}" "${arg}"
    fi
  done
  return 0
}

# Validate the requirement and constraint files an install command names
# before any route uses them. A remote file cannot be inventoried by the
# project scan, and the tool would fetch and install it unaudited; standard
# input, a pipe or a device is spent by the first reader, so the scan and
# the tool cannot both read it. Refuse with the recovery on the line (inbox
# 2026-10-11: any -r file routes through the scan, not only the
# requirements*.txt basenames). A missing local file is not refused here:
# the tool itself errors on it and installs nothing; it simply does not ride
# into the scan (the lanes thread readable files).
safe_gate_python_requirement_files_ok() {
  local f
  for f in "$@"; do
    case "${f}" in
      *://*)
        safe_gate_err "safe: BLOCKED ${SAFE_GATE_PY_LABEL} — requirement file '${f}' is remote and cannot be audited; download it and pass the local path instead; details: safe explain"
        return 1
        ;;
    esac
    if [[ "${f}" == - || "${f}" == /dev/stdin || "${f}" == /dev/fd/* || "${f}" == /proc/*/fd/* ]] || [[ -e "${f}" && ! -f "${f}" ]]; then
      safe_gate_err "safe: BLOCKED ${SAFE_GATE_PY_LABEL} — requirements read from '${f}' cannot be audited (standard input, a pipe or not a file); save them to a file and pass its path instead; details: safe explain"
      return 1
    fi
  done
  return 0
}

# Enter a directory by the path as written: `-` is a name, and CDPATH does not count.
safe_gate_python_cd() {
  local dir="$1"
  [[ "${dir}" == /* ]] || dir="./${dir}"
  CDPATH='' cd -- "${dir}" || return 1
}

# Gate one pip / uv install command from its reading: the requirement files and the project scan, then the audit of
# every package it names. The caller delegates when this returns 0. $1 flavor, $2 the command's name for messages, $3
# the installer the private-registry lane may isolate (empty: the lane does not cover the command); then the arguments
# without the command words.
#
# A requirement file (any basename, any path spelling), an editable install or a dependency group makes this a project
# install: the named files ride into the project scan's pip-audit lane via SAFE_GATE_SCAN_PIP_REQUIREMENTS. A
# constraint alone does not — it rides along whenever the project route is taken.
safe_gate_python_install() {
  local flavor="$1" label="$2" isolate="$3" here="${PWD}" rc=0
  shift 3
  safe_gate_python_parse "${flavor}" "${label}" "$@" || return $?
  # The selectors as read, so that every spelling of them reaches the audit.
  safe_gate_scan_target_flags python "${SAFE_GATE_PY_SOURCES[@]}"
  SAFE_GATE_UV_CONFIG_FILE="${SAFE_GATE_PY_CONFIG_FILE}"
  # uv --directory: every path of the command, and the project, are read from there. One that cannot be entered is uv's error.
  if [[ -n "${SAFE_GATE_PY_DIRECTORY}" ]]; then safe_gate_python_cd "${SAFE_GATE_PY_DIRECTORY}" 2>/dev/null || return 0; fi
  safe_gate_python_install_checks "${flavor}" "${label}" "${isolate}" || rc=$?
  safe_gate_python_cd "${here}" || return 100
  return "${rc}"
}

safe_gate_python_install_checks() {
  local flavor="$1" label="$2" isolate="$3" file
  local -a files=()
  if (( ${#SAFE_GATE_PY_FILES[@]} > 0 )); then
    safe_gate_python_requirement_files_ok "${SAFE_GATE_PY_FILES[@]}" || return 100
    # A file name may start with a dash; no program reads it as an option.
    for file in "${SAFE_GATE_PY_FILES[@]}"; do
      if [[ "${file}" == -* ]]; then files+=("./${file}"); else files+=("${file}"); fi
    done
    safe_gate_private_project python-project python "${label}" -- "${files[@]}" || return $?
  fi

  # `uv add --project <dir>` changes that project; the files stay relative to the working directory.
  if [[ "${flavor}" == uv-add && -n "${SAFE_GATE_PY_PROJECT_DIR}" && -d "${SAFE_GATE_PY_PROJECT_DIR}" ]]; then
    local i
    for i in "${!files[@]}"; do [[ "${files[i]}" == /* ]] || files[i]="${PWD}/${files[i]}"; done
    safe_gate_python_cd "${SAFE_GATE_PY_PROJECT_DIR}" || return 100
  fi
  SAFE_GATE_SCAN_PIP_REQUIREMENTS=()
  for file in "${files[@]}"; do
    [[ -f "${file}" && -r "${file}" ]] && SAFE_GATE_SCAN_PIP_REQUIREMENTS+=("${file}")
  done
  # `uv add` installs the project it changes, as `uv sync` does.
  if (( SAFE_GATE_PY_PROJECT )) || { [[ "${flavor}" == uv-add ]] && safe_gate_uv_project_present; }; then
    safe_gate_scan_project || return $?
  fi

  safe_gate_python_log_local_artifacts "${SAFE_GATE_PY_LOCAL[@]}"
  (( ${#SAFE_GATE_PY_PACKAGES[@]} > 0 )) || return 0
  # The private-registry lane may switch the installer's configuration off only when nothing else in the command needs it.
  if (( SAFE_GATE_PY_PROJECT || ${#SAFE_GATE_PY_LOCAL[@]} > 0 )); then isolate=""; fi
  [[ -z "${isolate}" ]] || SAFE_GATE_PYTHON_ISOLATED=1
  safe_gate_check_many python "${SAFE_GATE_PY_PACKAGES[@]}" || return $?
  [[ -z "${isolate}" ]] || safe_gate_python_isolate "${isolate}"
}

# ---------------------------------------------------------------------------
# Spec builders
# ---------------------------------------------------------------------------

safe_gate_npm_spec() {
  local spec="$1"
  local name version

  if [[ "${spec}" == *@npm:* ]]; then
    spec="${spec#*@npm:}"
  fi

  if [[ "${spec}" == @*/*:* ]]; then
    name="${spec%:*}"
    version="${spec##*:}"
  elif [[ "${spec}" != @* && "${spec}" == *:* ]]; then
    name="${spec%:*}"
    version="${spec##*:}"
  elif [[ "${spec}" == @*/*@* ]]; then
    name="${spec%@*}"
    version="${spec##*@}"
  elif [[ "${spec}" == *@* && "${spec}" != @* ]]; then
    name="${spec%@*}"
    version="${spec##*@}"
  else
    name="${spec}"
    version="latest"
  fi

  safe_gate_print_spec "${name}" "${version}"
}

# --- pnpm verify-deps-before-run ----------------------------------------------
# pnpm >= 12 checks the project's dependencies before it runs a script or a
# binary (`run`, `exec`, `test`, `start`, bare `<script>`) and, with the
# default `install`, INSTALLS what is out of date: range-resolved, unaudited
# (encre #1184: 204 packages behind a `pnpm exec`). Those verbs are not
# installs to the gate, so the check is forced to a non-installing value for
# the child. Verified against pnpm 12.18.0: the `pnpm_config_` environment
# variable (either case) overrides the project's pnpm-workspace.yaml and
# .npmrc and is honored without an argv change; `npm_config_` is NOT read.
# A value the command line or environment already sets to a non-installing
# one (`false`, `warn`, `error`) stands.
#
# An explicit request for the installing behavior (`install`, `prompt`, a bare
# flag, anything unrecognized) makes the verb an install: it takes the same
# project gate as `pnpm install` (SAFE_GATE_PNPM_VERIFY_DEPS=install), never a
# silent pass.
safe_gate_pnpm_verify_deps_guard() {
  local arg v name cli="" envv=""
  SAFE_GATE_PNPM_VERIFY_DEPS=""
  for arg in "$@"; do
    [[ "${arg}" == "--" ]] && break
    case "${arg}" in
      --config.verify-deps-before-run=*|--config.verifyDepsBeforeRun=*|--verify-deps-before-run=*)
        v="${arg#*=}"
        case "${v}" in
          false|warn|error) [[ "${cli}" == "install" ]] || cli="safe" ;;
          *) cli="install" ;;
        esac
        ;;
      --config.verify-deps-before-run|--config.verifyDepsBeforeRun|--verify-deps-before-run|--no-verify-deps-before-run|--config.no-verify-deps-before-run)
        cli="install"
        ;;
    esac
  done
  for name in pnpm_config_verify_deps_before_run PNPM_CONFIG_VERIFY_DEPS_BEFORE_RUN; do
    v="$(safe_caller_val "${name}")"
    [[ -n "${v}" ]] || continue
    case "${v}" in
      false|warn|error) [[ "${envv}" == "install" ]] || envv="safe" ;;
      *) envv="install" ;;
    esac
  done
  # The command line outranks the environment in pnpm.
  SAFE_GATE_PNPM_VERIFY_DEPS="${cli:-${envv}}"
  # Unless the environment itself already holds a non-installing value, the
  # child gets one. A non-installing flag seen on the command line is not
  # proof: after `exec <bin>` or `run <script>` the same spelling belongs to
  # the child (`pnpm exec vitest --config.verify-deps-before-run=false`) and
  # pnpm never reads it. A flag pnpm does read outranks the environment, so
  # forcing the variable costs a real one nothing.
  if [[ "${SAFE_GATE_PNPM_VERIFY_DEPS}" != "install" && "${envv}" != "safe" ]]; then
    safe_delegate_set pnpm_config_verify_deps_before_run warn
    safe_delegate_set PNPM_CONFIG_VERIFY_DEPS_BEFORE_RUN warn
    [[ -n "${SAFE_GATE_PNPM_VERIFY_DEPS}" ]] || SAFE_GATE_PNPM_VERIFY_DEPS="forced"
  fi
  return 0
}

# --- catalog: specifiers (pnpm, bun) ---------------------------------------
# `pkg@catalog:` / `pkg@catalog:<name>` names a version that the workspace
# root declares (pnpm: pnpm-workspace.yaml `catalog:` / `catalogs:`; bun: the
# root package.json `catalog` / `catalogs`, also nested under `workspaces`).
# The audit cannot resolve the protocol itself, so the specifier is replaced
# by the version or range the catalog entry names, then audited as that.
# Anything the reader cannot take at face value (no catalog, no entry, a
# non-version value such as a git URL or `workspace:`) leaves the specifier
# unchanged: the audit then refuses it honestly, as before.

# Entry <key> of catalog <name> ("" = the default catalog) in a
# pnpm-workspace.yaml. A line reader for the block-style layout pnpm writes
# (two-level indentation, optionally quoted keys and values); flow maps,
# anchors and multi-line scalars are not read and so resolve to nothing.
safe_gate_pnpm_catalog_entry() {
  local file="$1" catname="$2" key="$3"
  awk -v want_cat="${catname}" -v want_key="${key}" '
    function unq(v) {
      sub(/^[ \t]+/, "", v); sub(/[ \t]+$/, "", v)
      if (v ~ /^"/) { sub(/^"/, "", v); sub(/".*$/, "", v); return v }
      if (v ~ /^\047/) { sub(/^\047/, "", v); sub(/\047.*$/, "", v); return v }
      sub(/[ \t]+#.*$/, "", v)
      return v
    }
    # Split "key: value" into KEY / VAL; quoted keys may hold a colon.
    function split_kv(t,    m) {
      KEY = ""; VAL = ""
      if (t ~ /^"/) {
        if (!match(t, /^"[^"]*"[ \t]*:([ \t]|$)/)) return 0
        m = substr(t, 1, RLENGTH); VAL = substr(t, RLENGTH + 1)
        sub(/[ \t]*:([ \t]|$)$/, "", m); KEY = unq(m); return 1
      }
      if (t ~ /^\047/) {
        if (!match(t, /^\047[^\047]*\047[ \t]*:([ \t]|$)/)) return 0
        m = substr(t, 1, RLENGTH); VAL = substr(t, RLENGTH + 1)
        sub(/[ \t]*:([ \t]|$)$/, "", m); KEY = unq(m); return 1
      }
      if (!match(t, /:([ \t]|$)/)) return 0
      KEY = substr(t, 1, RSTART - 1); VAL = substr(t, RSTART + RLENGTH)
      sub(/[ \t]+$/, "", KEY); return 1
    }
    BEGIN { mode = ""; cur = ""; ci1 = -1; ci2 = -1 }
    /^[ \t]*(#.*)?$/ { next }
    {
      line = $0; ind = match(line, /[^ ]/) - 1
      t = substr(line, ind + 1)
      if (ind == 0) {
        mode = ""; cur = ""; ci1 = -1; ci2 = -1
        if (!split_kv(t)) next
        if (KEY == "catalog" && unq(VAL) == "") mode = "default"
        else if (KEY == "catalogs" && unq(VAL) == "") mode = "named"
        next
      }
      if (mode == "") next
      if (ci1 < 0) ci1 = ind
      if (mode == "default") {
        if (ind != ci1 || !split_kv(t)) next
        if ((want_cat == "" || want_cat == "default") && KEY == want_key) { print unq(VAL); exit }
        next
      }
      # mode == "named": catalog names at ci1, entries one level deeper
      if (ind == ci1) {
        cur = split_kv(t) && unq(VAL) == "" ? KEY : ""
        ci2 = -1
        next
      }
      if (cur == "") next
      if (ci2 < 0) ci2 = ind
      if (ind != ci2 || !split_kv(t)) next
      if (cur == (want_cat == "" ? "default" : want_cat) && KEY == want_key) { print unq(VAL); exit }
    }
  ' "${file}" 2>/dev/null
}

# Entry <key> of catalog <name> in a bun root package.json, else nothing.
# bun accepts the catalog at the top level and under `workspaces`; when one
# manifest names the entry in both places with different values, which one
# bun takes is bun's business, so that manifest answers nothing.
safe_gate_bun_catalog_entry() {
  local file="$1" catname="$2" key="$3"
  jq -r --arg c "${catname}" --arg k "${key}" '
    [ (if $c == "" then .catalog else (.catalogs | objects | .[$c]) end),
      (.workspaces | objects
       | if $c == "" then .catalog else (.catalogs | objects | .[$c]) end) ]
    | map(objects | .[$k] | strings) | unique
    | if length == 1 then .[0] else empty end
  ' "${file}" 2>/dev/null
}

# Print the raw package spec with a `@catalog:` specifier replaced by the
# catalog entry it names, or the spec unchanged when it cannot be resolved.
safe_gate_catalog_spec() {
  local tool="$1" raw="$2"
  local name catname dir entry="" probe parent
  if [[ "${tool}" != "pnpm" && "${tool}" != "bun" ]] || [[ "${raw}" != *@catalog:* ]]; then
    printf '%s\n' "${raw}"
    return 0
  fi
  name="${raw%@catalog:*}"
  catname="${raw##*@catalog:}"
  if [[ -z "${name}" || "${name}" == "@" || "${name}" == *" "* ]]; then
    printf '%s\n' "${raw}"
    return 0
  fi
  # The workspace root is searched from the directory the command runs in
  # (--dir/--cwd/-C included) upward, like the managers do.
  dir="${SAFE_GATE_PROJECT_DIR:-.}"
  dir="$(CDPATH= cd -P -- "${dir}" 2>/dev/null && pwd -P)" || dir=""
  if [[ "${tool}" == "pnpm" ]]; then
    # pnpm: the nearest pnpm-workspace.yaml upward is the workspace root.
    while [[ -n "${dir}" ]]; do
      probe="${dir}/pnpm-workspace.yaml"
      if [[ -f "${probe}" ]]; then
        entry="$(safe_gate_pnpm_catalog_entry "${probe}" "${catname}" "${name}")"
        break
      fi
      parent="$(dirname -- "${dir}")"
      [[ "${parent}" != "${dir}" ]] || break
      dir="${parent}"
    done
  else
    # bun reads the catalog of the WORKSPACE ROOT manifest only and ignores
    # the one a member package carries, so the nearest manifest with catalog
    # fields is not the answer (a member's own `catalog` would be audited
    # while bun installs the root's version). Which ancestor is the root
    # depends on workspace globs the gate does not evaluate, so every
    # manifest that could be it must agree: each ancestor-or-self manifest
    # with a `workspaces` field, plus the nearest manifest when it carries
    # catalog fields itself. One shared, non-empty answer resolves; any
    # disagreement, a candidate without the entry, a manifest jq cannot
    # read, or no `workspaces` declaration at all leaves the specifier
    # unresolved.
    local nearest="" candidate answer agreed="" first=1 conflict=0
    local -a roots=()
    while [[ -n "${dir}" ]]; do
      probe="${dir}/package.json"
      if [[ -f "${probe}" ]]; then
        # bun reads manifests jq cannot (comments, trailing commas): such a
        # manifest is a candidate with an unknown answer, never an absent one.
        jq -e 'type == "object"' "${probe}" >/dev/null 2>&1 || conflict=1
        [[ -n "${nearest}" ]] || nearest="${probe}"
        if jq -e '(.workspaces? // null) != null' "${probe}" >/dev/null 2>&1; then
          roots+=("${probe}")
        fi
      fi
      parent="$(dirname -- "${dir}")"
      [[ "${parent}" != "${dir}" ]] || break
      dir="${parent}"
    done
    # No manifest declares workspaces: bun refuses `catalog:` there
    # ("catalogs require a workspaces field in the root package.json"), so
    # there is nothing to resolve.
    (( ${#roots[@]} > 0 )) || conflict=1
    if (( conflict == 0 )) && [[ "${roots[0]}" != "${nearest}" ]] \
       && jq -e '(.catalog? // .catalogs? // null) != null' "${nearest}" >/dev/null 2>&1; then
      roots=("${nearest}" "${roots[@]}")
    fi
    for candidate in "${roots[@]}"; do
      answer="$(safe_gate_bun_catalog_entry "${candidate}" "${catname}" "${name}")"
      if (( first )); then
        agreed="${answer}"
        first=0
      elif [[ "${answer}" != "${agreed}" ]]; then
        conflict=1
      fi
    done
    (( conflict )) || entry="${agreed}"
  fi
  # A version or range (or an npm: alias, which the spec parser unwraps);
  # git/file/link/workspace values are not a registry version to audit.
  if [[ -n "${entry}" && ( "${entry}" =~ ^[0-9A-Za-z.*+^~\<\>=\|\ -]+$ || "${entry}" == npm:* ) ]]; then
    printf '%s@%s\n' "${name}" "${entry}"
    return 0
  fi
  printf '%s\n' "${raw}"
}

safe_gate_python_spec() {
  local spec="$1"
  local name version

  if [[ "${spec}" == *"=="* ]]; then
    name="${spec%%==*}"
    version="${spec#*==}"
  elif [[ "${spec}" == *@* && "${spec}" != @* ]]; then
    name="${spec%@*}"
    version="${spec##*@}"
  else
    name="${spec}"
    version="latest"
  fi

  safe_gate_print_spec "${name}" "${version}"
}

safe_gate_colon_spec() {
  local spec="$1"
  local name version

  if [[ "${spec}" == *":"* ]]; then
    name="${spec%%:*}"
    version="${spec#*:}"
  else
    name="${spec}"
    version="latest"
  fi

  safe_gate_print_spec "${name}" "${version}"
}

safe_gate_go_spec() {
  local spec="$1"
  local name version

  if [[ "${spec}" == *@* ]]; then
    name="${spec%@*}"
    version="${spec##*@}"
  else
    name="${spec}"
    version="latest"
  fi

  safe_gate_print_spec "${name}" "${version}"
}

# An unpinned request is audited as the bare name: safe audit resolves the
# real target version itself (a fabricated @latest is version-blind and made
# pinned host-allow entries unmatchable).
safe_gate_print_spec() {
  local name="$1"
  local version="$2"

  if [[ -z "${version}" || "${version}" == "latest" ]]; then
    printf '%s\n' "${name}"
  else
    printf '%s\n' "${name}@${version}"
  fi
}

# Collect the newline-separated output of an extractor into an array, dropping
# empty entries. Usage: safe_gate_collect <array-name> <extractor output>
# The locals are underscore-prefixed on purpose: a plain name would shadow the
# caller's variable of the same name and the nameref would resolve to the local.
safe_gate_collect() {
  local -n _safe_gate_out_ref="$1"
  local _safe_gate_raw="$2"
  local _safe_gate_line

  _safe_gate_out_ref=()
  [[ -n "${_safe_gate_raw}" ]] || return 0
  while IFS= read -r _safe_gate_line; do
    [[ -n "${_safe_gate_line}" ]] && _safe_gate_out_ref+=("${_safe_gate_line}")
  done <<< "${_safe_gate_raw}"
  return 0
}

# A bare command name has no package-spec syntax: no version/tag/alias.
# Only such names are eligible for the local-bin passthrough, because a
# versioned or aliased spec (foo@latest, foo@npm:bar) can still fetch
# remotely even when a same-named local bin exists (npm matches a local
# dep only on exact name AND version).
safe_gate_is_bare_name() {
  case "$1" in
    *@*|*:*) return 1 ;;
    *) return 0 ;;
  esac
}

# Project-local bin lookup for the exec-gate passthrough: walk
# node_modules/.bin from the PHYSICAL cwd upward, nearest first — npm's own
# bin resolution, so hoisted monorepo workspaces resolve their tools.
# Builtins and parameter expansion only: exported functions or PATH shadowing
# must never steer the walk (mirrors find_local_project_bin in bin/safe-run;
# see PR #19 review rounds 1-3 for the symlinked-cwd and shadowing attacks).
safe_gate_local_bin_exists() {
  local name="$1" dir
  dir=$(builtin pwd -P 2>/dev/null) || return 1
  [[ -n "$dir" ]] || return 1
  while :; do
    if [[ -x "$dir/node_modules/.bin/$name" && -f "$dir/node_modules/.bin/$name" ]]; then
      return 0
    fi
    [[ "$dir" == "/" ]] && return 1
    dir="${dir%/*}"
    [[ -n "$dir" ]] || dir="/"
  done
}

# ---------------------------------------------------------------------------
# Subcommand resolution
# ---------------------------------------------------------------------------

# Locate the real subcommand token, skipping any leading GLOBAL flags a tool
# accepts before its command (`npm --loglevel=error install evil`,
# `yarn --cwd sub add evil`, `pnpm --filter x dlx cmd`). Without this the
# wrappers read the subcommand as $1 and a leading flag slips the whole gate.
#
# Sets SAFE_GATE_SUBCMD (token, "" if none) and SAFE_GATE_SUBCMD_IDX
# (1-based index in "$@", 0 if none). Returns 0 on success (subcommand found
# or genuinely absent), 2 fail-closed on an ambiguous unrecognized space-form
# flag (SAFE_GATE_SUBCMD_BADFLAG names it).
#
# Classification discipline (both directions can bypass, so correctness — not
# completeness — is load-bearing):
# - `=`-form flags (`--x=y`) are unambiguous → always skipped.
# - <val_alt>: flags KNOWN to take a space-form value → skip flag + its value.
#   A boolean wrongly listed here eats the real subcommand → bypass.
# - <bool_alt>: flags KNOWN to take NO value → skip flag only.
#   A value-taker wrongly listed here exposes its value as the subcommand →
#   bypass.
# - Any OTHER space-form dash flag is ambiguous → FAIL CLOSED (return 2),
#   escapable by rewriting as `--flag=value`. So gaps in either list merely
#   over-refuse; only MISCLASSIFICATION bypasses. Lists validated per tool
#   against its --help and are load-bearing.
safe_gate_locate_subcommand() {
  local val_alt="$1" bool_alt="$2"; shift 2
  local arg i=0 skip=0 boolval=0
  SAFE_GATE_SUBCMD=""; SAFE_GATE_SUBCMD_IDX=0; SAFE_GATE_SUBCMD_BADFLAG=""
  for arg in "$@"; do
    i=$((i + 1))
    if (( skip )); then skip=0; continue; fi
    if (( boolval )); then
      boolval=0
      # A bare true/false immediately after a boolean flag is that flag's
      # explicit space-form value: npm/pnpm config booleans accept it
      # (`npm --global false install ...` means --global=false, subcommand
      # install). Consume it. This can never swallow a real subcommand — no
      # gated subcommand is named true/false — so it is safe on every tool;
      # any OTHER token here is the subcommand or next flag → fall through.
      case "${arg,,}" in
        true|false) continue ;;
      esac
    fi
    case "${arg}" in
      --)
        # Options terminated: the next token, if any, is the subcommand.
        if (( i < $# )); then
          SAFE_GATE_SUBCMD="${@:i+1:1}"; SAFE_GATE_SUBCMD_IDX=$((i + 1))
        fi
        return 0 ;;
      --*=*|-*=*) continue ;;
      -?*)
        if safe_gate_alt_match "${arg}" "${val_alt}"; then
          skip=1; continue
        elif safe_gate_alt_match "${arg}" "${bool_alt}"; then
          boolval=1; continue
        fi
        SAFE_GATE_SUBCMD_BADFLAG="${arg}"; return 2 ;;
      *) SAFE_GATE_SUBCMD="${arg}"; SAFE_GATE_SUBCMD_IDX=$i; return 0 ;;
    esac
  done
  return 0
}

# Per-tool leading-global-flag tables (val|bool), kept deliberately small: a
# gap only over-refuses (fail-closed, escapable via =form); a MISclassified
# flag bypasses. `go` accepts no pre-command flags → empty tables (any leading
# flag fails closed, matching go's own grammar).
#
# Added over the zsh tables: the version/help switches (--version, -v or -V per
# tool, --help, -h). They were a gap, not a policy: the zsh wrappers refused a
# bare `npm --version`, which nothing noticed while gating only existed inside
# an interactive zsh. As PATH wrappers they are on the path of every tool
# detection script, and they take no value in any of these tools, so they are
# classified as switches like any other boolean.
safe_gate_global_flags() {
  case "$1" in
    npm)
      SAFE_GATE_GVAL='--loglevel|--prefix|--cache|--registry|--userconfig|--globalconfig|--workspace|-w|--script-shell|--node-options|--omit|--include|--tag'
      SAFE_GATE_GBOOL='--version|-v|--help|-h|-q|--quiet|--silent|-d|-dd|-ddd|--verbose|--global|-g|--foreground-scripts|--no-fund|--no-audit|--offline|--prefer-offline|--prefer-online|--ignore-scripts|--workspaces|--include-workspace-root|--no-workspaces|--no-color|--json' ;;
    pnpm)
      # --config is a no-value switch on `pnpm add` (configurational deps),
      # NOT a value-taker — keep it out of GVAL or it eats the subcommand.
      SAFE_GATE_GVAL='--filter|-F|--dir|-C|--reporter|--workspace-concurrency'
      SAFE_GATE_GBOOL='--version|-v|--help|-h|-w|--workspace-root|-r|--recursive|--stream|--silent|--no-color|--global|-g|--aggregate-output|--config' ;;
    bun)
      # bun's --cwd/--config/-c are EQUALS-ONLY (`--config=<val>`); bun does
      # not consume a following space-form token, so they must not sit in the
      # space-form value table (that would eat the subcommand). The =form is
      # covered by the generic --*=* skip; bare space-form fails closed.
      # -e/--eval and -p/--print DO accept a separate value (`bun -e 'code'`,
      # help prints `--eval=<val>` but the parser takes both spellings), so
      # the space form parses like the `=` form: no subcommand, passthrough.
      SAFE_GATE_GVAL='-e|--eval|-p|--print'
      SAFE_GATE_GBOOL='--version|-v|--help|-h|--silent|--global|-g|--no-cache|--no-progress' ;;
    yarn)
      SAFE_GATE_GVAL='--cwd|--registry|--modules-folder|--cache-folder|--mutex|--network-timeout|--network-concurrency|--proxy|--https-proxy'
      SAFE_GATE_GBOOL='--version|-v|--help|-h|--verbose|--silent|-s|--offline|--prefer-offline|--no-progress|--json|--flat|--force|--ignore-scripts|--non-interactive|--no-lockfile|--frozen-lockfile' ;;
    pip|pip3)
      # --use-feature takes a value (e.g. fast-deps) — GVAL, not GBOOL.
      SAFE_GATE_GVAL='--log|--proxy|--retries|--timeout|--cache-dir|--python|--index-url|-i|--cert|--client-cert|--use-feature'
      SAFE_GATE_GBOOL='--version|-V|--help|-h|-q|--quiet|-v|-vv|-vvv|--verbose|--isolated|--no-input|--no-color|--require-virtualenv|--no-cache-dir|--disable-pip-version-check' ;;
    uv)
      SAFE_GATE_GVAL='--cache-dir|--config-file|--directory|--project|--color|--allow-insecure-host'
      SAFE_GATE_GBOOL='--version|-V|--help|-h|--offline|-q|-qq|--quiet|-v|-vv|-vvv|--verbose|--native-tls|--system-certs|--no-cache|-n|--no-progress|--no-config|--managed-python|--no-managed-python|--no-python-downloads' ;;
    cargo)
      SAFE_GATE_GVAL='--color|--config|-Z|-C'
      SAFE_GATE_GBOOL='--version|-V|--help|-h|-v|--verbose|-q|--quiet|--offline|--frozen|--locked' ;;
    composer)
      SAFE_GATE_GVAL='-d|--working-dir'
      SAFE_GATE_GBOOL='-v|-vv|-vvv|--verbose|-q|--quiet|-n|--no-interaction|--profile|--no-plugins|--no-scripts|--ansi|--no-ansi|-h|--help|-V|--version' ;;
    go|*)
      SAFE_GATE_GVAL=''
      SAFE_GATE_GBOOL='' ;;
  esac
}

# For npm: the command word as npm reads the whole vector, when every option written before it is one the gate
# knows EXACTLY (an exact option name, a --no- prefix on one, an exact shorthand or a cluster of letters), so that
# the reading does not depend on an abbreviation or on a name the gate has no type for. Sets SAFE_GATE_SUBCMD and
# SAFE_GATE_SUBCMD_IDX and returns 0; otherwise returns 1 with SAFE_GATE_SUBCMD_BADFLAG naming the first option that
# is not known exactly (and SAFE_GATE_NOPT_KNOWN_KIND abbrev|unknown).
safe_gate_npm_locate_by_reading() {
  local i arg
  safe_gate_nopt_parse "$@"
  local at="${SAFE_GATE_NOPT_REMAIN_AT[0]-0}"
  (( ${#SAFE_GATE_NOPT_REMAIN[@]} > 0 && at > 0 )) || return 1
  i=0
  for arg in "$@"; do
    i=$((i + 1))
    (( i < at )) || break
    [[ "${arg}" =~ ^-{2,}$ ]] && return 1
    if [[ "${arg}" == -* && ${#arg} -gt 1 ]]; then
      # (a scoped or nerf-darted key, `--@scope:registry`, `--//host/:_authToken`, is one no npm types: nopt reads it as
      # an unknown name, which is what the reading above did with it)
      if [[ "${arg%%=*}" == *[:/@]* ]]; then continue; fi
      if ! safe_gate_nopt_known_flag "${arg}"; then SAFE_GATE_SUBCMD_BADFLAG="${arg%%=*}"; return 1; fi
    fi
  done
  SAFE_GATE_SUBCMD="${SAFE_GATE_NOPT_REMAIN[0]}"
  SAFE_GATE_SUBCMD_IDX="${at}"
  SAFE_GATE_SUBCMD_BADFLAG=""
  return 0
}

# Resolve the subcommand for <tool> over "$@"; on ambiguity print the legible
# fail-closed refusal and return 100 so the caller can `|| return $?`.
safe_gate_route() {
  local tool="$1"; shift
  SAFE_GATE_TOOL="${tool}"
  safe_gate_global_flags "${tool}"
  safe_gate_locate_subcommand "${SAFE_GATE_GVAL}" "${SAFE_GATE_GBOOL}" "$@"
  local locate_rc=$?
  # npm: the tables above are the gate's own short list of options; when an option written before the command is
  # one npm defines, npm's own reading of the vector (the snapshot of its option types) says where the command is,
  # and it wins (`--no-color always install` is the command install: `always` is the option's)
  if [[ "${tool}" == npm ]] && (( locate_rc == 0 )) && [[ "${1:-}" == -* ]]; then
    local old_word="${SAFE_GATE_SUBCMD}" old_idx="${SAFE_GATE_SUBCMD_IDX}"
    if safe_gate_npm_locate_by_reading "$@"; then
      return 0
    fi
    SAFE_GATE_SUBCMD="${old_word}"; SAFE_GATE_SUBCMD_IDX="${old_idx}"
    if [[ -n "${SAFE_GATE_SUBCMD_BADFLAG}" ]]; then locate_rc=2; fi
  fi
  case ${locate_rc} in
    2)
      # npm: a flag the tables above do not list may still be an option npm defines, and then npm's own reading
      # of the vector (the snapshot of its option types) says where the command is
      if [[ "${tool}" == npm ]] && safe_gate_npm_locate_by_reading "$@"; then
        return 0
      fi
      local shown
      shown="$(safe_gate_lane_clean "${SAFE_GATE_SUBCMD_BADFLAG}")"
      if [[ "${tool}" == npm ]]; then
        if [[ "${SAFE_GATE_NOPT_KNOWN_KIND:-unknown}" == abbrev ]]; then
          safe_gate_err "safe: BLOCKED ${tool} — cannot find the subcommand past '${shown}', which npm reaches by abbreviation and versions of npm disagree about abbreviations; to allow: write the full option name npm defines, then retry; details: safe explain"
        else
          # a name npm's option table does not hold: the `=` form is read both ways by the front door and refused
          # where the command differs, so the way out that works is the environment (npm reads npm_config_* as the same setting)
          local envname="${shown#"${shown%%[!-]*}"}"
          envname="${envname//-/_}"
          if [[ "${envname}" =~ ^[A-Za-z0-9_.]+$ ]]; then
            safe_gate_err "safe: BLOCKED ${tool} — cannot find the subcommand past unrecognized flag '${shown}', which is not an option npm defines as far as the gate knows; to allow: pass the setting in the environment (npm_config_${envname}=<value> npm …), or drop the flag, then retry; details: safe explain"
          else
            safe_gate_err "safe: BLOCKED ${tool} — cannot find the subcommand past an unrecognized flag, which is not an option npm defines as far as the gate knows; to allow: pass the setting in the environment (npm_config_<name>=<value> npm …), or drop the flag, then retry; details: safe explain"
          fi
        fi
      else
        safe_gate_err "safe: BLOCKED ${tool} — cannot find the subcommand past unrecognized flag '${shown}'; to allow: rewrite it as '${shown}=<value>', then retry; details: safe explain"
      fi
      return 100 ;;
  esac
  return 0
}

# ---------------------------------------------------------------------------
# Exec-style (fetch-and-run) gate
# ---------------------------------------------------------------------------

# Gate exec-style invocations that can fetch and run registry packages
# (npm exec/x, bun x, pnpm dlx, yarn dlx, uv tool run). Audits every package
# the invocation would fetch, then the caller delegates to the real tool.
#
# Args: <label> <ecosystem> <local_bin_ok> <post_positional> \
#       <from_alt> <extra_alt> <val_alt> <bool_alt> <refuse_alt> <args...>
#   Each *_alt is a '|'-separated flag table (e.g. '--package|-p'); '' = none.
# - <from_alt>  flags whose value SELECTS the package to run (npm/pnpm/yarn/bun
#   --package/-p, uv --from). Its value is audited AND it means the positional
#   is the command name provided by that package, so the positional is NOT
#   itself audited.
# - <extra_alt> flags whose value is an ADDITIONAL fetched package (uv
#   --with/-w). Audited on top of the from/positional package.
# - <val_alt>   known value-taking flags whose space-form value is skipped.
# - <bool_alt>  known switches (take no value).
# - <refuse_alt> flags we cannot vet inline (e.g. --with-requirements names a
#   file of packages); always FAIL CLOSED, space or =form.
# - <post_positional> 1 for tools that parse option flags even AFTER the
#   command (npm's greedy config parser: `npm exec cmd --package X` still
#   fetches X). When 1, from/extra/refuse flags keep being collected after the
#   first positional until `--`; other post-command tokens are the command's
#   own args and ignored. 0 for tools that stop options at the command.
# - Any OTHER bare (space-form) flag BEFORE the package is ambiguous — its
#   value cannot be told from the package — so we FAIL CLOSED with a legible
#   refusal (escapable with the flag's =form). Misclassifying a flag can
#   bypass, so the per-tool lists are load-bearing and validated against each
#   tool's --help; unknown flags fail closed rather than guess.
# - With local_bin_ok=1 a BARE positional (no from-flag given) resolving to
#   node_modules/.bin/<name> in the physical cwd or a parent (npm's own bin
#   resolution) is project-local (no fetch) and skipped.
safe_gate_exec_gate() {
  local label="$1" ecosystem="$2" local_bin_ok="$3" post_positional="$4"
  local from_alt="$5" extra_alt="$6" val_alt="$7" bool_alt="$8" refuse_alt="$9"
  shift 9
  local -a from_specs=() extra_specs=() audit_specs=() normalized=()
  local arg flag spec positional="" refuse_msg=""
  local expect_from=0 expect_extra=0 skip_next=0 after_dd=0 seen_pos=0 bool_next=0
  refuse_msg="safe: BLOCKED ${label} — cannot vet the packages named by a requirements file inline; to allow: ask the operator to review them (safe audit package-audit <pkg> --ecosystem ${ecosystem}), then retry; details: safe explain"

  for arg in "$@"; do
    if (( expect_from || expect_extra )) && [[ "${arg}" =~ ^-{2,}$ ]]; then
      # the option terminator is no value: npm reads the option as given with no value (and its parser then
      # fetches another package than the word the gate would audit)
      safe_gate_err "safe: BLOCKED ${label} — an option that selects the package is followed by '${arg}', which is the option terminator, not a package; to allow: name the package (--package=<spec>), then retry; details: safe explain"
      return 100
    fi
    if (( expect_from )); then
      from_specs+=("${arg}"); expect_from=0; continue
    fi
    if (( expect_extra )); then
      extra_specs+=("${arg}"); expect_extra=0; continue
    fi
    if (( skip_next )); then
      skip_next=0; continue
    fi
    if (( bool_next )); then
      bool_next=0
      [[ "${arg}" == true || "${arg}" == false ]] && continue
    fi
    if (( after_dd )); then
      # Only a bare positional command (no from-flag yet) still matters here.
      (( seen_pos )) || positional="${arg}"
      break
    fi

    if [[ "${arg}" == "--" ]]; then
      after_dd=1; continue
    fi

    # Attached =form is unambiguous (value cannot be mistaken for the package).
    if [[ "${arg}" == --*=* ]]; then
      flag="${arg%%=*}"
      if safe_gate_alt_match "${flag}" "${refuse_alt}"; then
        safe_gate_err "${refuse_msg}"; return 100
      elif safe_gate_alt_match "${flag}" "${from_alt}"; then
        from_specs+=("${arg#*=}")
      elif safe_gate_alt_match "${flag}" "${extra_alt}"; then
        extra_specs+=("${arg#*=}")
      fi
      continue
    fi

    case "${arg}" in
      -*)
        if safe_gate_alt_match "${arg}" "${refuse_alt}"; then
          safe_gate_err "${refuse_msg}"; return 100
        elif (( seen_pos )) && [[ "${arg}" != --* ]]; then
          # Phase 2 (post-command): only npm's greedy long-form config flags
          # (--package) are parsed after the command; short flags like -p are
          # NOT, so ignore them here rather than mistaking the value for the
          # package. Everything short post-command is a command arg.
          :
        elif safe_gate_alt_match "${arg}" "${from_alt}"; then
          expect_from=1
        elif safe_gate_alt_match "${arg}" "${extra_alt}"; then
          expect_extra=1
        elif (( seen_pos )); then
          # Phase 2 unmatched long flag: the command's own option, ignored.
          :
        elif safe_gate_alt_match "${arg}" "${val_alt}"; then
          skip_next=1
        elif safe_gate_alt_match "${arg}" "${bool_alt}"; then
          # npm's parser takes a following true/false as the switch's explicit value (nopt: `--yes false`)
          # (--silent and --quiet are shorthands of --loglevel: no value, and not a switch that takes one)
          case "${arg}" in --silent|--quiet) ;; *) (( post_positional )) && bool_next=1 ;; esac
        else
          # (the option's name only: what follows an `=` is a value, which no refusal prints)
          local oname oway
          oname="$(safe_gate_nopt_show_name "${arg%%=*}")"
          if [[ "${arg}" == *=* ]]; then
            if [[ "${arg%%=*}" == -c && "${label}" == npm* ]]; then oway="write the call as '-c <call>' or '--call=<call>'"
            else oway="write the option and its value as two arguments ('${oname} <value>'), or its long form (--<name>=<value>)"; fi
          else
            oway="rewrite it as '${oname}=<value>' (or pass the package via an explicit spec)"
          fi
          safe_gate_err "safe: BLOCKED ${label} — cannot identify the package to audit past unrecognized option '${oname}'; to allow: ${oway}, then retry; details: safe explain"
          return 100
        fi
        ;;
      *)
        if (( seen_pos == 0 )); then
          positional="${arg}"; seen_pos=1
          (( post_positional )) || break
        fi
        ;;
    esac
  done

  audit_specs=("${extra_specs[@]}")
  if (( ${#from_specs[@]} > 0 )); then
    audit_specs+=("${from_specs[@]}")
  elif [[ -n "${positional}" ]]; then
    if ! { (( local_bin_ok )) && safe_gate_is_bare_name "${positional}" && \
           safe_gate_local_bin_exists "${positional}"; }; then
      audit_specs+=("${positional}")
    fi
  fi

  (( ${#audit_specs[@]} > 0 )) || return 0
  # Only the words that name a package: the rest are the command's own arguments.
  safe_gate_words_on_one_line "${label}" "${audit_specs[@]}" || return $?

  for spec in "${audit_specs[@]}"; do
    case "${ecosystem}" in
      python) normalized+=("$(safe_gate_python_spec "${spec}")") ;;
      *) normalized+=("$(safe_gate_npm_spec "${spec}")") ;;
    esac
  done

  safe_gate_check_many "${ecosystem}" "${normalized[@]}"
}

# ---------------------------------------------------------------------------
# Per-tool routing
# ---------------------------------------------------------------------------

safe_gate_npm_like() {
  local tool="$1"
  shift
  # npm reads `--flag=word` of a Boolean-typed flag as the flag plus the argument `word`: the front door
  # makes every `=` form in the vector what the scanners below assume it is (see safe_gate_npm_front_door).
  if [[ "${tool}" == "npm" ]]; then
    safe_gate_npm_front_door "$@" || return $?
  fi
  safe_gate_route "${tool}" "$@" || return $?
  safe_gate_scan_target_flags npm "$@"
  # bun reads its own source config (BUN_CONFIG_REGISTRY, its npmrc chain)
  # for the same npm ecosystem; the audit models that only when told which
  # installer runs (delta-4 finding F4: selectors key off the installer).
  [[ "${tool}" == "bun" ]] && SAFE_GATE_INSTALLER="bun"
  # pnpm's run-verbs must not install on their own (see the guard).
  [[ "${tool}" == "pnpm" ]] && safe_gate_pnpm_verify_deps_guard "$@"
  local subcommand="${SAFE_GATE_SUBCMD}"
  local npm_class=""
  if [[ "${tool}" == "npm" ]]; then
    npm_class="$(safe_gate_npm_subcommand_class "${subcommand}")" || npm_class=""
    # (with the project lane on, the lane owns the install family and refuses in its own words; what it hands back
    # to this gate meets the same check below)
    if [[ -n "${npm_class}" ]] && ! safe_gate_project_lane_enabled; then safe_gate_npm_argument_hygiene "$@" || return $?; fi
  fi
  # The install-test families keep today's gate exactly as before the split: classified apart,
  # they are mapped back to what they were (install, ci) once the lane has had its say.
  local +x npm_test_family=""
  case "${npm_class}" in
    install-test) npm_test_family="${subcommand}"; npm_class="install" ;;
    install-ci-test) npm_test_family="${subcommand}"; npm_class="ci" ;;
  esac
  local npm_lockdiff_lane=1 pnpm_verify_install=0
  if [[ "${tool}" == "npm" ]] && safe_gate_npm_lockdiff_subcommand "${subcommand}"; then
    npm_lockdiff_lane=0
  fi
  # Project lane (install.project_lane): with the switch on, the lane owns an
  # npm install or update, and every other gated verb it does not cover yet
  # refuses there; nothing falls back to the gate below, except a command
  # npm's effective configuration says is global.
  if [[ "${tool}" == "npm" && -n "${npm_test_family}" ]] && safe_gate_project_lane_enabled; then
    # Their test phase runs project code after the install: not the lane's, today's gate, said once
    # (not in an audit-only pass under mise exec, which keeps today's output byte for byte).
    if [[ "${SAFE_GATE_NO_EXEC:-}" != "1" ]]; then
      safe_gate_project_lane_oneshot_line "$(safe_gate_npm_canonical_command "${npm_test_family}" 2>/dev/null || printf '%s' "${npm_test_family}")" "its test phase runs project code"
    fi
  elif [[ "${tool}" == "npm" ]]; then
    case "${npm_class}" in
      install|ci|update|lockdiff)
        if safe_gate_project_lane_enabled; then
          # The lane runs in a SUBSHELL: nothing it sets, unsets, exports or traps reaches today's
          # gate. This process acts only on its exit status; one reserved status means "hand this
          # command to today's gate" (the one-shot line is already printed), every other is the
          # command's own.
          local +x lane_rc=0
          safe_gate_project_lane_dispatch "$@" || lane_rc=$?
          if (( lane_rc == $(safe_gate_project_lane_unresolved_status) )); then
            # npm resolves the token to no command at all (`npm clean`): it rejects it and runs
            # nothing. For dedupe and prune the command goes straight to npm (never to the older
            # differential path); for the others, to today's gate exactly as with the switch off.
            if [[ "${npm_class}" == "lockdiff" ]]; then
              safe_gate_npm_scrub_script_env
              safe_gate_exec_real "${tool}" "$@"
              return $?
            fi
          elif (( lane_rc != $(safe_gate_project_lane_handover_status) )); then
            return "${lane_rc}"
          else
            # dedupe and prune are handed to the older differential path (their one-shot route). A global one is refused
            # here at once, in the older code's own words. The global rule reads the arguments up to the option
            # terminator, as the lane does.
            local -a lane_args_before_terminator=()
            local +x lane_arg
            for lane_arg in "$@"; do
              [[ "${lane_arg}" != "--" ]] || break
              lane_args_before_terminator+=("${lane_arg}")
            done
            if [[ "${npm_class}" == "lockdiff" ]]; then
              if (( ${#lane_args_before_terminator[@]} )) && safe_gate_npm_global_true "${lane_args_before_terminator[@]}"; then
                # global by the rule the lane used: refused here, in the older code's own words, so that the
                # older code's own reading of the arguments (it reads past the terminator) never decides
                safe_gate_err "safe: BLOCKED npm ${subcommand} --global — global dependency mutations have no project lockfile to audit; retry without --global; details: safe explain"
                return 100
              fi
              # a project dedupe or prune handed over (a standing decision, a confirmation, an established shape): the older
              # differential path runs it exactly as with the switch off, and refuses what it cannot judge on its own
              :
            fi
          fi
        else
          # Off is visible (ticket 1641): today's gate runs the command, and says once, before it does anything, that the operator
          # turned the lane off and the closure is not judged. Not for a command global by the plain rule (no project).
          # Under `mise exec -- npm ...` this audit-only pass is the ONLY time the gate sees the inner command (mise then runs its
          # own npm, which is no wrapper of the gate): the line is said here, once, or it would never be said.
          # (the install-test families are today's gate whatever the switch says: no line)
          if [[ -z "${npm_test_family}" ]]; then
            local -a off_args=()
            local +x off_arg
            for off_arg in "$@"; do
              [[ "${off_arg}" != "--" ]] || break
              off_args+=("${off_arg}")
            done
            if ! { (( ${#off_args[@]} )) && safe_gate_npm_global_true "${off_args[@]}"; }; then
              safe_gate_project_lane_oneshot_line "$(safe_gate_npm_canonical_command "${subcommand}" 2>/dev/null || printf '%s' "${subcommand}")" "the operator turned the project lane off in the configuration (install.project_lane is false)"
            fi
          fi
        fi
        ;;
    esac
  fi
  # bun --config=<file> swaps in an arbitrary bunfig.toml — a TOML surface
  # the source derivation does not read, and install.registry there
  # redirects the fetch. Same class as cargo --config: per-invocation
  # config injection must not become a default-source verdict, so gated
  # subcommands fail closed. (The implicit ./bunfig.toml is host/project
  # state and stays under the documented boundary.)
  if [[ "${tool}" == "bun" ]]; then
    case "${subcommand}" in
      x|install|i|it|install-test|add|ci|update|u|up|upgrade|udpate)
        local bun_arg
        for bun_arg in "$@"; do
          [[ "${bun_arg}" == "--" ]] && break
          if [[ "${bun_arg}" == --config=* || "${bun_arg}" == -c=* ]]; then
            safe_gate_err "safe: BLOCKED bun ${subcommand} — --config swaps in a bunfig.toml whose install.registry can redirect the install source in ways safe cannot audit; use the project bunfig.toml or drop the flag, then retry; details: safe explain"
            return 100
          fi
        done
        ;;
    esac
  fi
  if [[ "${tool}" == "npm" && -n "${npm_class}" ]] && safe_gate_project_lane_enabled; then safe_gate_npm_argument_hygiene "$@" || return $?; fi
  local -a rest=() raw=() packages=()
  rest=("${@:SAFE_GATE_SUBCMD_IDX+1}")
  local parser="safe_gate_${tool}_packages"
  local raw_package
  local project_present=1

  if [[ "${tool}" == "npm" && "${npm_class}" == "exec" ]]; then
    # npm's effective package selection comes from the WHOLE vector; the audit below reads what follows the verb.
    # A selector or a call string written before the verb would fetch a package the audit never sees.
    if (( SAFE_GATE_SUBCMD_IDX > 1 )); then
      safe_gate_nopt_parse "${@:1:SAFE_GATE_SUBCMD_IDX-1}"
      if [[ "${SAFE_GATE_NOPT_SEEN}" == *"|package|"* || "${SAFE_GATE_NOPT_SEEN}" == *"|call|"* ]]; then
        safe_gate_err "safe: BLOCKED npm ${subcommand} — a package selector (--package) or a call string (-c, --call) is written before the verb, where the gate's audit does not read it, so it cannot see the package npm would fetch; to allow: write it after the verb (npm ${subcommand} --package=<spec> …), then retry; details: safe explain"
        return 100
      fi
    fi
    # npm's config parser is greedy: --package is honored even after the
    # command, so post_positional=1.
    safe_gate_exec_gate "npm ${subcommand}" npm 1 1 \
      '--package' '' \
      '-c|--call|-w|--workspace|--cache|--prefix|--registry|--userconfig|--globalconfig|--loglevel|--script-shell|--node-options|--omit|--include' \
      '-y|--yes|--no|-p|--offline|--prefer-offline|--prefer-online|--ignore-existing|--foreground-scripts|--silent|--quiet|--workspaces|--include-workspace-root' \
      '' \
      "${rest[@]}" || return $?
    safe_gate_exec_real "${tool}" "$@"
  fi

  case "${tool}:${subcommand}" in
    bun:x)
      safe_gate_exec_gate "bun x" npm 1 0 \
        '--package|-p' '' '' \
        '--bun|--silent|--no-install|--verbose' \
        '' \
        "${rest[@]}" || return $?
      safe_gate_exec_real "${tool}" "$@"
      ;;
    pnpm:dlx)
      safe_gate_exec_gate "pnpm dlx" npm 0 0 \
        '--package' '' \
        '--allow-build|--reporter' \
        '-c|--shell-mode|--silent|-s' \
        '' \
        "${rest[@]}" || return $?
      safe_gate_exec_real "${tool}" "$@"
      ;;
  esac

  if [[ "${tool}" == "npm" ]]; then
    case "${npm_class}" in
      script-hold)
        safe_gate_npm_script_hold_gate "${subcommand}" "$@"
        return $?
        ;;
      scripts-policy)
        safe_gate_npm_scripts_policy_gate "${subcommand}" "$@"
        return $?
        ;;
      install|ci|update|lockdiff) ;;
      *) (( npm_lockdiff_lane == 0 )) || safe_gate_exec_real "${tool}" "$@" ;;
    esac
  else
    case "${subcommand}" in
      install|i|it|install-test|add|ci|update|u|up|upgrade|udpate|dedupe|ddp|prune) ;;
      *)
        if [[ "${tool}" == "pnpm" && "${SAFE_GATE_PNPM_VERIFY_DEPS}" == "install" ]]; then
          # The command asks pnpm to install before it runs: that is an
          # install, gated like `pnpm install` (project scan, no package
          # targets — the verb's own arguments are a script or a binary).
          pnpm_verify_install=1
          safe_gate_err "safe: pnpm ${subcommand:-<script>} is set to install dependencies before it runs (verify-deps-before-run); gating it as a project install"
        else
          (( npm_lockdiff_lane == 0 )) || safe_gate_exec_real "${tool}" "$@"
        fi
        ;;
    esac
  fi

  if [[ "${tool}" == "npm" ]]; then
    # Script-policy argv on a gated install could widen or replace the
    # operator's script policy (npm gives CLI config precedence over env):
    # refuse legibly via npm's own option reader (nopt), catching every dash
    # count, negation chain, separated value, and abbreviation before `--`.
    # An explicit narrowing --ignore-scripts (bare, =true) stays allowed.
    safe_gate_nopt_parse "$@"
    if (( ${#SAFE_GATE_NOPT_SCRIPT_WIDEN[@]} > 0 )); then
      safe_gate_err "safe: BLOCKED npm ${subcommand} — ${SAFE_GATE_NOPT_SCRIPT_WIDEN[0]} overrides the operator's script policy; install scripts run only via an operator grant (safe run scripts-allow add <pkg>@<x.y.z>); details: safe explain"
      return 100
    fi
    # Inherited script-policy env survives into the delegate with
    # env-over-rc precedence: scrub it. The gate's own injection re-exports
    # after this.
    if (( npm_lockdiff_lane == 0 )); then
      if safe_gate_npm_global_true "$@"; then
        safe_gate_err "safe: BLOCKED npm ${subcommand} --global — global dependency mutations have no project lockfile to audit; retry without --global; details: safe explain"
        return 100
      fi
      # NODE_OPTIONS goes through the lane's rule before anything of the route runs (ticket 2881).
      safe_gate_npm_route_node_options "npm ${subcommand}" || return $?
      safe_gate_private_npm_project npm lockdiff "$@" || return $?
      # The route pins the Node and npm its runs and the real command are started with; a refusal leaves no pin behind.
      safe_gate_npm_lockdiff_preflight "${subcommand}" "$@" || { local lockdiff_rc=$?; safe_gate_npm_route_unpin; return "${lockdiff_rc}"; }
      # The preflight has inspected the inherited script-policy environment.
      # Scrub it only after that check, before the real mutation delegates.
      safe_gate_npm_scrub_script_env
      safe_gate_exec_real "${tool}" "$@"
    fi
    safe_gate_npm_scrub_script_env
  fi

  local global_requested=1
  if [[ "${tool}" == "npm" ]]; then
    safe_gate_npm_global_true "$@" && global_requested=0
  elif safe_gate_has_arg "-g" "$@" || safe_gate_has_arg "--global" "$@"; then
    global_requested=0
  fi

  if (( global_requested == 0 )); then
    safe_gate_collect raw "$("${parser}" "${rest[@]}")"
    packages=()
    for raw_package in "${raw[@]}"; do
      # No catalog resolution here: a global install has no workspace the
      # gate can name as the one the manager reads, so a `catalog:`
      # specifier keeps its refusal.
      packages+=("$(safe_gate_npm_spec "${raw_package}")")
    done

    if (( ${#packages[@]} > 0 )); then
      safe_gate_check_many npm "${packages[@]}" || return $?
    fi

    if [[ "${tool}" == "npm" ]] && (( ${#packages[@]} > 0 )); then
      safe_gate_npm_scripts_env "${packages[@]}"
    fi
    safe_gate_exec_real "${tool}" "$@"
  fi

  case "${tool}" in
    npm) safe_gate_npm_project_present; project_present=$? ;;
    pnpm) safe_gate_pnpm_project_present; project_present=$? ;;
    bun) safe_gate_bun_project_present; project_present=$? ;;
  esac

  # A lockfile-only npm install or update in a session with no operator is judged on the lockfile it would write when the
  # project's lockfile carries a critical finding (ticket 2479): the scan hands that decision back, and the route below takes
  # it once every other check of the command has passed.
  SAFE_GATE_SCAN_CRITICAL_DEFERRED=""
  if (( project_present == 0 )); then
    SAFE_GATE_SCAN_DEFER_CRITICAL=0
    if [[ "${tool}" == "npm" ]] && safe_gate_npm_lock_only_route_candidate "${npm_class}" "${npm_test_family}" "$@"; then
      SAFE_GATE_SCAN_DEFER_CRITICAL=1
    fi
    safe_gate_scan_project || return $?
    SAFE_GATE_SCAN_DEFER_CRITICAL=0
  fi
  # Private-registry origin binding for the operation (the public scan above
  # does not know which names are trusted origins).
  if [[ -f "${SAFE_GATE_PROJECT_DIR:-.}/package.json" ]]; then
    safe_gate_private_npm_project "${tool}" "${npm_class:-${subcommand}}" "$@" || return $?
  fi

  if (( pnpm_verify_install )); then
    safe_gate_exec_real "${tool}" "$@"
  fi

  # npm's ci and install-ci-test families do not accept package argv. Their
  # aliases/prefixes still receive the project scan above, while leaving the
  # original command token for npm to validate and execute.
  if [[ "${tool}" == "npm" && "${npm_class}" == "ci" ]]; then
    safe_gate_exec_real "${tool}" "$@"
    return $?
  fi

  safe_gate_collect raw "$("${parser}" "${rest[@]}")"
  packages=()
  for raw_package in "${raw[@]}"; do
    packages+=("$(safe_gate_npm_spec "$(safe_gate_catalog_spec "${tool}" "${raw_package}")")")
  done

  if (( ${#packages[@]} > 0 )); then
    safe_gate_check_many npm "${packages[@]}" || return $?
  fi

  if [[ -n "${SAFE_GATE_SCAN_CRITICAL_DEFERRED}" ]]; then
    safe_gate_npm_lock_only_route "${subcommand}" "${SAFE_GATE_SCAN_CRITICAL_DEFERRED}" "$@"
    return $?
  fi
  safe_gate_exec_real "${tool}" "$@"
}

# pnpx is pnpm dlx with the subcommand implied: every argument is already a
# dlx argument, so it routes through the same exec gate.
safe_gate_pnpx() {
  SAFE_GATE_SUBCMD="dlx"
  SAFE_GATE_SUBCMD_IDX=0
  safe_gate_exec_gate "pnpx" npm 0 0 \
    '--package' '' \
    '--allow-build|--reporter' \
    '-c|--shell-mode|--silent|-s' \
    '' \
    "$@" || return $?
  safe_gate_exec_real pnpx "$@"
}

safe_gate_yarn() {
  safe_gate_route yarn "$@" || return $?
  safe_gate_scan_target_flags npm "$@"
  local first="${SAFE_GATE_SUBCMD}"
  # A bare `yarn` installs, but `yarn --version` or `yarn --help` only
  # prints: with no subcommand, a version or help flag is not an install.
  # Values are skipped with the router's own table: in `yarn --cwd -v` the
  # -v is the project directory, and that command installs.
  if [[ -z "${first}" ]]; then
    local flag_arg skip_value=0
    for flag_arg in "$@"; do
      if (( skip_value )); then
        skip_value=0
        continue
      fi
      [[ "${flag_arg}" == "--" ]] && break
      if safe_gate_alt_match "${flag_arg}" "${SAFE_GATE_GVAL}"; then
        skip_value=1
        continue
      fi
      case "${flag_arg}" in
        -v|--version|-h|--help) safe_gate_exec_real yarn "$@"; return $? ;;
      esac
    done
  fi
  local subidx=$SAFE_GATE_SUBCMD_IDX
  local second="${@:subidx+1:1}"
  local -a raw=() packages=()
  local raw_package

  if [[ "${first}" == "dlx" ]]; then
    safe_gate_exec_gate "yarn dlx" npm 0 0 \
      '--package|-p' '' '' '-q|--quiet' '' \
      "${@:subidx+1}" || return $?
    safe_gate_exec_real yarn "$@"
  fi

  if [[ "${first}" == "global" && ( "${second}" == "add" || "${second}" == "upgrade" ) ]]; then
    safe_gate_collect raw "$(safe_gate_yarn_packages "${@:subidx+2}")"
    packages=()
    for raw_package in "${raw[@]}"; do
      packages+=("$(safe_gate_npm_spec "${raw_package}")")
    done

    if (( ${#packages[@]} > 0 )); then
      safe_gate_check_many npm "${packages[@]}" || return $?
    fi

    safe_gate_exec_real yarn "$@"
  fi

  case "${first}" in
    ""|install|add|up|upgrade|upgrade-interactive)
      if safe_gate_yarn_project_present; then
        safe_gate_scan_project || return $?
      fi
      if [[ -f "${SAFE_GATE_PROJECT_DIR:-.}/package.json" ]]; then
        safe_gate_private_npm_project yarn "${first:-install}" "$@" || return $?
      fi

      if [[ "${first}" == "add" || "${first}" == "up" || "${first}" == "upgrade" ]]; then
        safe_gate_collect raw "$(safe_gate_yarn_packages "${@:subidx+1}")"
        packages=()
        for raw_package in "${raw[@]}"; do
          packages+=("$(safe_gate_npm_spec "${raw_package}")")
        done

        if (( ${#packages[@]} > 0 )); then
          safe_gate_check_many npm "${packages[@]}" || return $?
        fi
      fi
      ;;
  esac

  safe_gate_exec_real yarn "$@"
}

# Isolate a Python delegate whose command installs a name the private-
# registry lane allowed (trusted origin, ruling a37): no configuration file
# and no source environment, so the argv sources the lane checked are the
# installer's whole source set.
safe_gate_python_isolate() {
  local installer="$1"
  (( SAFE_GATE_PRIVATE_PY_ALLOWED )) || return 0
  case "${installer}" in
    uv)
      safe_delegate_set UV_NO_CONFIG 1
      safe_delegate_unset UV_CONFIG_FILE UV_INDEX UV_INDEX_URL UV_EXTRA_INDEX_URL UV_DEFAULT_INDEX UV_FIND_LINKS UV_NO_INDEX
      ;;
    *)
      safe_delegate_set PIP_CONFIG_FILE /dev/null
      safe_delegate_unset PIP_INDEX_URL PIP_EXTRA_INDEX_URL PIP_FIND_LINKS PIP_NO_INDEX
      ;;
  esac
}

safe_gate_pip_like() {
  local tool="$1"
  shift
  safe_gate_route "${tool}" "$@" || return $?
  local subcommand="${SAFE_GATE_SUBCMD}"
  local subidx=$SAFE_GATE_SUBCMD_IDX

  [[ "${subcommand}" == "install" || "${subcommand}" == "upgrade" ]] || safe_gate_exec_real "${tool}" "$@"
  # The options before the command word count: pip reads the whole line without that word.
  safe_gate_python_install pip "${tool} ${subcommand}" pip "${@:1:subidx-1}" "${@:subidx+1}" || return $?
  safe_gate_exec_real "${tool}" "$@"
}

safe_gate_uv() {
  safe_gate_route uv "$@" || return $?
  # uv accepts index selectors on every fetch path (tool install/run, run
  # --with, pip install); dropping them audited PyPI while uv installed from
  # elsewhere (PR#30 review finding 1).
  safe_gate_scan_target_flags python "$@"
  local first="${SAFE_GATE_SUBCMD}"
  local subidx=$SAFE_GATE_SUBCMD_IDX
  local second="" secidx=0
  # uv takes its global options between the two words of a command as well (`uv pip --quiet install x`).
  if [[ "${first}" == "pip" || "${first}" == "tool" ]]; then
    safe_gate_locate_subcommand "${SAFE_GATE_GVAL}" "${SAFE_GATE_GBOOL}" "${@:subidx+1}"
    if (( $? == 2 )); then
      safe_gate_err "safe: BLOCKED uv ${first} — cannot find the subcommand past unrecognized flag '$(safe_gate_nopt_show_name "${SAFE_GATE_SUBCMD_BADFLAG}")'; to allow: rewrite it as '--<name>=<value>' or put it after the subcommand, then retry; details: safe explain"
      return 100
    fi
    second="${SAFE_GATE_SUBCMD}"
    secidx=$((subidx + SAFE_GATE_SUBCMD_IDX))
    SAFE_GATE_SUBCMD="${first}"
    SAFE_GATE_SUBCMD_IDX="${subidx}"
  fi
  # --config-file selects a whole uv configuration the private-registry
  # lane does not model (UV_CONFIG_FILE is dropped from an isolated
  # delegate).
  if safe_gate_has_arg "--config-file" "$@" || safe_gate_has_prefix_arg "--config-file=" "$@"; then
    SAFE_GATE_UV_CONFIG_FILE=1
  fi

  if [[ "${first}" == "sync" ]]; then
    if safe_gate_uv_project_present; then
      safe_gate_scan_project || return $?
    fi

    safe_gate_exec_real uv "$@"
  fi

  if [[ "${first}" == "run" ]]; then
    # `uv run [uv-options] <command> [command-args]` executes project code;
    # only --with/-w pulls extra registry packages. uv options appear only
    # BEFORE the command, so parsing must stop at the command token — else a
    # `--with` in the program's own args gets mis-audited. Unknown bare
    # options before the command are ambiguous → fail closed (safe: an
    # incomplete list over-refuses but never lets a --with slip past).
    local -a with_specs=() normalized_with=()
    local run_arg expect_with=0 skip_with_next=0
    # --with-requirements names a file of packages we cannot vet inline → refuse.
    local uv_val='--python|-p|--with-editable|--index|--index-url|--extra-index-url|--default-index|--constraint|--constraints|--overrides|--build-constraints|-c|--index-strategy|--keyring-provider|--resolution|--prerelease|--exclude-newer|--config-setting|--refresh-package|--no-build-package|--no-binary-package|--no-build-isolation-package|--group|--only-group|--no-group|--extra|--no-extra|--project|--directory|--python-preference'
    local uv_bool='--frozen|--locked|--no-sync|--offline|--isolated|--no-project|--all-extras|--no-dev|--dev|--only-dev|--no-default-groups|--all-groups|--refresh|--reinstall|--upgrade|--all-packages|--no-editable|--exact|--inexact|--no-binary|--no-build|--compile-bytecode|--no-compile-bytecode|--native-tls|--no-cache|-n|-q|--quiet|-v|--verbose|--managed-python|--no-managed-python|--script|-s|-m|--module'
    for run_arg in "${@:subidx+1}"; do
      if (( expect_with )); then
        with_specs+=("${run_arg}")
        expect_with=0
        continue
      fi
      if (( skip_with_next )); then
        skip_with_next=0
        continue
      fi
      if [[ "${run_arg}" == "--" ]]; then
        break
      fi
      if [[ "${run_arg}" == "--with-requirements" || "${run_arg}" == --with-requirements=* ]]; then
        safe_gate_err "safe: BLOCKED uv run — cannot vet the packages named by --with-requirements inline; to allow: ask the operator to review them (safe audit package-audit <pkg> --ecosystem python), then retry; details: safe explain"
        return 100
      fi
      if [[ "${run_arg}" == --*=* ]]; then
        [[ "${run_arg}" == --with=* ]] && with_specs+=("${run_arg#--with=}")
        continue
      fi
      case "${run_arg}" in
        --with|-w) expect_with=1 ;;
        -*)
          if safe_gate_alt_match "${run_arg}" "${uv_val}"; then
            skip_with_next=1
          elif safe_gate_alt_match "${run_arg}" "${uv_bool}"; then
            :
          else
            safe_gate_err "safe: BLOCKED uv run — cannot identify --with packages past unrecognized option '${run_arg}'; to allow: rewrite it as '${run_arg}=<value>', then retry; details: safe explain"
            return 100
          fi
          ;;
        *) break ;;
      esac
    done
    if (( ${#with_specs[@]} > 0 )); then
      safe_gate_words_on_one_line "uv run" "${with_specs[@]}" || return $?
      for run_arg in "${with_specs[@]}"; do
        normalized_with+=("$(safe_gate_python_spec "${run_arg}")")
      done
      safe_gate_check_many python "${normalized_with[@]}" || return $?
    fi
    safe_gate_exec_real uv "$@"
  fi

  if [[ "${first}" == "tool" && "${second}" == "run" ]]; then
    safe_gate_exec_gate "uv tool run" python 0 0 \
      '--from' '--with|-w' \
      '--python|-p|--with-editable|--index|--index-url|--extra-index-url|--default-index|--constraint|--constraints|--overrides|--build-constraints|-c|--index-strategy|--keyring-provider|--resolution|--prerelease|--exclude-newer|--config-setting|--refresh-package|--no-build-package|--no-binary-package|--no-build-isolation-package' \
      '--offline|--isolated|--system|--no-project|--refresh|--reinstall|--upgrade|-q|--quiet|-v|--verbose|--native-tls|--no-cache|-n|--no-binary|--no-build' \
      '--with-requirements' \
      "${@:secidx+1}" || return $?
    safe_gate_exec_real uv "$@"
  fi

  # Install commands: the options before and between the command words count too.
  case "${first} ${second}" in
    "add ")
      safe_gate_python_install uv-add "uv add" "" "${@:1:subidx-1}" "${@:subidx+1}" || return $? ;;
    "tool install")
      safe_gate_python_install uv-tool "uv tool install" "" \
        "${@:1:subidx-1}" "${@:subidx+1:secidx-subidx-1}" "${@:secidx+1}" || return $? ;;
    "pip install")
      safe_gate_python_install uv-pip "uv pip install" uv \
        "${@:1:subidx-1}" "${@:subidx+1:secidx-subidx-1}" "${@:secidx+1}" || return $? ;;
    "pip sync")
      safe_gate_python_install uv-sync "uv pip sync" "" \
        "${@:1:subidx-1}" "${@:subidx+1:secidx-subidx-1}" "${@:secidx+1}" || return $? ;;
  esac

  safe_gate_exec_real uv "$@"
}

safe_gate_cargo() {
  safe_gate_route cargo "$@" || return $?
  safe_gate_scan_target_flags cargo "$@"
  local subcommand="${SAFE_GATE_SUBCMD}"
  local subidx=$SAFE_GATE_SUBCMD_IDX
  local -a packages=()

  if [[ "${subcommand}" != "install" ]]; then
    case "${subcommand}" in
      build|check|test|update)
        if safe_gate_cargo_project_present; then
          safe_gate_scan_project || return $?
        fi
        ;;
    esac

    safe_gate_exec_real cargo "$@"
  fi

  if safe_gate_has_arg "--path" "$@" || safe_gate_has_prefix_arg "--path=" "$@" ||
     safe_gate_has_arg "--git" "$@" || safe_gate_has_prefix_arg "--git=" "$@"; then
    safe_gate_exec_real cargo "$@"
  fi

  # `--config KEY=VALUE` injects any cargo config key from the command line
  # — [source] replacement and registry.default included, which redirect the
  # install to a source the audit cannot see (cargo docs: --config takes
  # precedence over environment variables and config files). Those keys are
  # not env-settable, so this flag is the one argv route around the source
  # model: fail closed on installs rather than vouch for the wrong source.
  if safe_gate_has_arg "--config" "$@" || safe_gate_has_prefix_arg "--config=" "$@"; then
    safe_gate_err "safe: BLOCKED cargo install — --config can redirect the install source ([source] replacement, registry.default) in ways safe cannot audit; put persistent configuration in a config.toml and drop --config, then retry; details: safe explain"
    return 100
  fi

  local private=0
  safe_gate_targets cargo-install packages private "${@:subidx+1}" || return $?
  if (( ${#packages[@]} > 0 )); then
    safe_gate_check_many cargo "${packages[@]}" || return $?
  fi

  safe_gate_exec_real cargo "$@"
}

# Run one private-registry project check of safe audit (`private-<kind>`)
# before delegation: 0 nothing private, 18 logs one audit line per private
# identity, 19/20 reach the same termini as a package audit, anything else
# is audit-infrastructure breakage. $1 kind, $2 ecosystem, $3 label, then the
# check's own flags, `--`, and the manager argv.
safe_gate_private_project() {
  local kind="$1" ecosystem="$2" label="$3"
  shift 3
  local result_out="" rc=0 package extra d any_store=0
  for d in "$(safe_gate_run_config_dir)"; do
    [[ -s "${d}/private-registries.json" || -s "${d}/private-follow-state.json" ]] && any_store=1
  done
  (( any_store )) || return 0
  safe_gate_audit_available || return 0
  result_out="$(safe_scratch_ensure; mktemp "${TMPDIR:-/tmp}/safe-gate-result.XXXXXX" 2>/dev/null)" || result_out=""
  safe_start_node_safe "${SAFE_GATE_AUDIT_EXE}" --result-out "${result_out}" "private-${kind}" --gate install "$@"
  rc=$?
  case "${rc}" in
    0) ;;
    18)
      # An allow without its audit lines is not an allow: every line names
      # registry, origin, name and version.
      local -a lines=()
      safe_gate_collect lines "$(jq -r '.private_registry_lines[]? | select((.package // "") != "" and (.extra // "") != "") | [.package, .extra] | @tsv' "${result_out}" 2>/dev/null)"
      if (( ${#lines[@]} == 0 )); then
        safe_gate_err "safe: BLOCKED ${label} — the private-registry decision carried no audit line (audit-infrastructure breakage, not a package finding); rerun install.sh; details: safe explain"
        safe_gate_audit_log "${ecosystem}" "project" "REFUSED_AUDIT_INFRA"
        rc=100
      else
        local entry
        for entry in "${lines[@]}"; do
          safe_gate_audit_log "${ecosystem}" "${entry%%$'\t'*}" "ALLOWED_VIA_PRIVATE_REGISTRY" "${entry#*$'\t'}"
        done
        rc=0
      fi
      ;;
    19)
      safe_gate_private_terminus 19 "$(jq -r '"\(.package)@\(.resolved_versions[0])"' "${result_out}" 2>/dev/null)" "${ecosystem}" "${label}" "${result_out}"
      rc=$?
      ;;
    20)
      safe_gate_block_terminus 20 "$(jq -r '"\(.package)@\(.resolved_versions[0])"' "${result_out}" 2>/dev/null)" "${ecosystem}" "${label}" "${result_out}"
      rc=$?
      ;;
    *)
      safe_gate_err "safe: BLOCKED ${label} — the private-registry check could not run (audit-infrastructure breakage, not a package finding); rerun install.sh or run safe doctor; details: safe explain"
      safe_gate_audit_log "${ecosystem}" "project" "REFUSED_AUDIT_INFRA"
      rc=100
      ;;
  esac
  [[ -z "${result_out}" ]] || rm -f -- "${result_out}"
  return "${rc}"
}

# npm-family project lane: scope mapping and lockfile resolved origins.
# $1 tool, $2 subcommand class (ci|install|update|lockdiff|...), then the
# manager argv after the tool name.
safe_gate_private_npm_project() {
  local tool="$1" class="$2"
  shift 2
  local project_dir="${SAFE_GATE_PROJECT_DIR:-.}"
  [[ -f "${project_dir}/package.json" ]] || return 0
  local -a cfg=()
  [[ -n "${SAFE_GATE_NPM_USERCONFIG:-}" ]] && cfg+=(--npm-userconfig "${SAFE_GATE_NPM_USERCONFIG}")
  [[ -n "${SAFE_GATE_NPM_GLOBALCONFIG:-}" ]] && cfg+=(--npm-globalconfig "${SAFE_GATE_NPM_GLOBALCONFIG}")
  safe_gate_private_project npm-project npm "${tool} ${SAFE_GATE_SUBCMD}" --tool "${tool}" --class "${class}" \
    --project-dir "${project_dir}" "${cfg[@]}" -- "$@"
}

# Go lane for module-downloading commands: `go env` must route every
# registered namespace to its origin (local file:// sources may come first).
safe_gate_private_go() {
  safe_gate_private_project go go "go ${SAFE_GATE_SUBCMD}" --project-dir "${SAFE_GATE_PROJECT_DIR:-.}" -- "$@"
}

safe_gate_go() {
  safe_gate_route go "$@" || return $?
  safe_gate_scan_target_flags go "$@"
  local subcommand="${SAFE_GATE_SUBCMD}"
  local subidx=$SAFE_GATE_SUBCMD_IDX
  local second="${@:subidx+1:1}"
  local -a packages=()
  local private=0

  if [[ $subcommand != install && $subcommand != run ]]; then
    if [[ "${subcommand}" == "build" || "${subcommand}" == "test" ]]; then
      # The private lane follows go -C itself, so it runs whatever the cwd.
      safe_gate_private_go "$@" || return $?
      if safe_gate_go_project_present; then
        safe_gate_scan_project || return $?
      fi
    elif [[ "${subcommand}" == "vet" || "${subcommand}" == "list" ]]; then
      # No project scan: the scanner's own Go cataloger runs `go list`, so a
      # scan here re-enters the gate without end.
      safe_gate_private_go "$@" || return $?
    elif [[ "${subcommand}" == "mod" ]]; then
      case "${second}" in
        download|tidy)
          safe_gate_private_go "$@" || return $?
          if safe_gate_go_project_present; then
            safe_gate_scan_project || return $?
          fi
          ;;
        vendor|graph|why|verify)
          safe_gate_private_go "$@" || return $?
          ;;
      esac
    fi

    safe_gate_exec_real go "$@"
    return $?
  fi

  safe_gate_targets "go-$subcommand" packages private "${@:subidx+1}" || return $?
  if (( private )); then
    safe_gate_private_go "$@" || return $?
  fi
  if (( ${#packages[@]} > 0 )); then
    safe_gate_check_many go "${packages[@]}" || return $?
  fi

  safe_gate_exec_real go "$@"
}

safe_gate_composer() {
  local route_rc
  safe_gate_composer_route "$@"
  route_rc=$?
  case "${route_rc}" in
    2)
      safe_gate_err "safe: BLOCKED composer global — cannot find the nested command past unrecognized flag '${SAFE_GATE_COMPOSER_BADFLAG}'; to allow: rewrite it as '${SAFE_GATE_COMPOSER_BADFLAG}=<value>', then retry; details: safe explain"
      return 100
      ;;
    3)
      safe_gate_err "safe: BLOCKED composer global — cannot resolve the Composer global project for audit; set COMPOSER_HOME or repair the Composer environment; details: safe explain"
      return 100
      ;;
    4)
      safe_gate_err "safe: BLOCKED composer ${SAFE_GATE_COMPOSER_REFUSE_TOKEN} — spell it canonically (${SAFE_GATE_COMPOSER_REFUSE_HINT}) or, if '${SAFE_GATE_COMPOSER_REFUSE_TOKEN}' is a project script, run it via ${SAFE_GATE_COMPOSER_SCRIPT_HINT}; details: safe explain"
      return 100
      ;;
    5)
      safe_gate_err "safe: BLOCKED composer global ${SAFE_GATE_COMPOSER_SUBCMD} — --working-dir must be an absolute path for audit; to allow: pass an absolute path; details: safe explain"
      return 100
      ;;
    *)
      (( route_rc == 0 )) || return "${route_rc}"
      ;;
  esac
  local -a packages=()
  local composer_create_project_scan=0

  if [[ "${SAFE_GATE_COMPOSER_CLASS}" == "require" ]]; then
    safe_gate_collect packages "$(safe_gate_composer_packages "${SAFE_GATE_COMPOSER_PACKAGE_ARGS[@]}")"
    if (( ${#packages[@]} == 0 )); then
      if (( SAFE_GATE_COMPOSER_IS_GLOBAL )); then
        safe_gate_err "safe: BLOCKED composer global require — specify at least one package explicitly so safe can audit it before Composer's interactive selection; to allow: pass <vendor/package>:<version>; details: safe explain"
      else
        safe_gate_err "safe: BLOCKED composer require — specify at least one package explicitly so safe can audit it before Composer's interactive selection; to allow: pass <vendor/package>:<version>; details: safe explain"
      fi
      return 100
    fi
  fi

  # create-project audits its first positional package (plus any --require
  # additions). When no root positional is given, Composer installs the current
  # project (install-class) — so it scans the project, and additionally audits
  # any --require additions. With no root and no project there is nothing to
  # gate before Composer fetches — fail closed. --stability and ambiguous short
  # bundles refuse (the extractor cannot model the fetched artifact).
  if [[ "${SAFE_GATE_COMPOSER_CLASS}" == "create-project" ]]; then
    local cp_out cp_rc
    # --stability can sit before the subcommand too, so check the whole argv
    # (the extractor only sees post-subcommand args). Both paths refuse.
    if safe_gate_composer_has_stability_flag "$@"; then
      safe_gate_err "safe: BLOCKED composer create-project — --stability/-s makes Composer's fetched candidate unpredictable, so safe cannot audit the exact package; to allow: pin the version (composer create-project <vendor/package>:<version> …) and drop --stability; details: safe explain"
      return 100
    fi
    # A --require BEFORE the subcommand (leading equals form) is fetched by
    # Composer but stripped before the extractor. Only the leading slice is
    # checked, so a canonical trailing --require still audits normally.
    local cp_lead_count=$(( SAFE_GATE_SUBCMD_IDX > 0 ? SAFE_GATE_SUBCMD_IDX - 1 : 0 ))
    if (( SAFE_GATE_COMPOSER_IS_GLOBAL == 0 )) && (( cp_lead_count > 0 )) \
        && safe_gate_composer_has_leading_require "${@:1:cp_lead_count}"; then
      safe_gate_err "safe: BLOCKED composer create-project — a --require before the subcommand hides the added package from audit; to allow: put --require after create-project; details: safe explain"
      return 100
    fi
    cp_out="$(safe_gate_composer_create_project_packages "${SAFE_GATE_COMPOSER_PACKAGE_ARGS[@]}")"
    cp_rc=$?
    case "${cp_rc}" in
      2)
        safe_gate_err "safe: BLOCKED composer create-project — --stability/-s makes Composer's fetched candidate unpredictable, so safe cannot audit the exact package; to allow: pin the version (composer create-project <vendor/package>:<version> …) and drop --stability; details: safe explain"
        return 100
        ;;
      3)
        safe_gate_err "safe: BLOCKED composer create-project — cannot separate the package from the bundled short option '${cp_out}'; to allow: unbundle it (e.g. -n -d <dir>) or use the =form; details: safe explain"
        return 100
        ;;
    esac
    safe_gate_collect packages "${cp_out}"
    if (( cp_rc != 0 )); then
      # No root positional: install-class if a project exists (scan it), else
      # fail closed. Global has no cwd project to install into.
      if (( SAFE_GATE_COMPOSER_IS_GLOBAL == 0 )) && safe_gate_composer_project_present_effective; then
        composer_create_project_scan=1
      elif (( ${#packages[@]} )); then
        safe_gate_err "safe: BLOCKED composer create-project --require — no Composer project here to install into; to allow: run it inside a project, or name the <vendor/package> to create from; details: safe explain"
        return 100
      else
        safe_gate_err "safe: BLOCKED composer create-project — name the <vendor/package> to create from so safe can audit it before Composer fetches it; to allow: pass <vendor/package>[:<version>]; details: safe explain"
        return 100
      fi
    fi
  fi

  if (( SAFE_GATE_COMPOSER_IS_GLOBAL )); then
    case "${SAFE_GATE_COMPOSER_CLASS}" in
      install|update|require)
        safe_gate_composer_scan_targets || return $?
        ;;
    esac

    if [[ "${SAFE_GATE_COMPOSER_CLASS}" == "require" || "${SAFE_GATE_COMPOSER_CLASS}" == "create-project" ]] \
        && (( ${#packages[@]} )); then
      safe_gate_check_many composer "${packages[@]}" || return $?
    fi

    safe_gate_exec_real composer "$@"
    return $?
  fi

  if [[ "${SAFE_GATE_COMPOSER_CLASS}" == "create-project" ]]; then
    # A named-root create-project builds a NEW project and ignores the cwd, so
    # it only audits the named package(s) (scan flag stays 0). The rootless
    # install-class form scans the current project AND audits any --require
    # additions — both, not either.
    if (( composer_create_project_scan )); then
      safe_gate_composer_scan_effective || return $?
    fi
    if (( ${#packages[@]} )); then
      safe_gate_check_many composer "${packages[@]}" || return $?
    fi
  elif [[ -n "${SAFE_GATE_COMPOSER_CLASS}" ]]; then
    if safe_gate_composer_project_present_effective; then
      safe_gate_composer_scan_effective || return $?
    fi

    if [[ "${SAFE_GATE_COMPOSER_CLASS}" == "require" ]]; then
      safe_gate_check_many composer "${packages[@]}" || return $?
    fi
  fi

  safe_gate_exec_real composer "$@"
}

# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# mise: the runtime manager also installs BACKEND packages (npm:*, pipx:*,
# cargo:*, go:*) with lifecycle scripts — completely unaudited before this.
# Runtime installs (node@22, python@3.12) pass through: official runtimes,
# not registry packages. Non-registry backends (aqua/ubi/gem/asdf plugins)
# have no advisory source to audit against; they pass with a notice (one
# summary line for release-binary backends, see below).
# ---------------------------------------------------------------------------

safe_gate_mise_backend_ecosystem() {
  case "$1" in
    npm) printf '%s' "npm" ;;
    pipx|pip) printf '%s' "python" ;;
    cargo) printf '%s' "rust" ;;
    go) printf '%s' "go" ;;
    *) return 1 ;;
  esac
}

# Release-binary backends: no advisory source, but mise itself verifies the
# fetched asset (checksum, and cosign/minisign/SLSA/GitHub attestations where
# the publisher provides them). They share one summary notice per command
# instead of a line each. Plugin backends (asdf, vfox) run arbitrary code and
# keep the per-tool notice.
safe_gate_mise_release_backend() {
  case "$1" in
    aqua|github|gitlab|forgejo|http|s3|packslip) return 0 ;;
    *) return 1 ;;
  esac
}

SAFE_GATE_MISE_RELEASE_PASSED=()

safe_gate_mise_release_notice_flush() {
  local n=${#SAFE_GATE_MISE_RELEASE_PASSED[@]} item list=""
  (( n == 0 )) && return 0
  for item in "${SAFE_GATE_MISE_RELEASE_PASSED[@]}"; do
    list="${list:+${list}, }${item}"
  done
  SAFE_GATE_MISE_RELEASE_PASSED=()
  local noun="release binaries"
  (( n == 1 )) && noun="release binary"
  safe_gate_err "safe: mise: ${n} ${noun} not advisory-audited (mise checksum/signature checks only): ${list}"
}

safe_gate_mise_infra_refuse() {
  safe_gate_err "safe: BLOCKED mise — $1; this is safe/mise infrastructure breakage, not a package verdict — run safe doctor; details: safe explain"
  return 100
}

# mise tool options attach in brackets (npm:prettier[package_manager=npm]@3);
# the audited identity must be the canonical name, never name-plus-options.
# Only "@version" (or nothing) may follow the option group.
#
# Options are not decoration: mise passes some straight to the installer
# (npm_args, install_env, ...), so they can change the SOURCE the package
# comes from. Discarding them silently made a default-registry verdict
# vouch for a redirected install (delta-1 finding 2). Only an allowlist of
# identity-neutral keys keeps the audit; anything else takes the honest
# not-audit-gated notice path. Prints "canonical<TAB>opts-verdict" where the
# verdict is empty (neutral) or the first non-neutral key.
# `package_manager` is NOT neutral: it selects npm/pnpm/bun, whose native
# source inputs differ — a "neutral" classification audited npm's default
# source for a bun-selected install (delta-2 finding F1). The CONFIGURED
# npm.package_manager setting routes through the installer-aware audit; a
# per-spec bracket option still takes the notice path.
# `allow_low_downloads` IS neutral: it lifts only the npm installer's own
# download-count reputation threshold (aube's lowDownloadThreshold). It
# selects no source, version or content — safe's own audit still judges the
# exact resolved package — so classifying it as an offender only pushed
# first-party low-download tools (the operator's own forks) off the audited
# lane for a check safe duplicates with better evidence. Its aube siblings
# stay offenders: `allow_builds` enables dependency build scripts,
# `allow_exotic_deps` admits non-registry dependency sources, and
# `trust_policy_excludes` weakens the installer's trust policy.
SAFE_GATE_MISE_NEUTRAL_OPTS='bin_path|exe|strip_components|platform|version_prefix|os|arch|depends|allow_low_downloads'

# First non-neutral key in a comma-separated option list (entries are
# key=value or bare keys; one leading/trailing space per entry is mise's
# bracket syntax, not part of the key). Prints nothing when all neutral.
# Shared by the bracket, configured and CLI option paths so the three
# classifications cannot drift.
safe_gate_mise_opts_offender() {
  local opts="$1" kv key
  local old_ifs="$IFS"
  IFS=','
  for kv in $opts; do
    IFS="$old_ifs"
    [[ -n "$kv" ]] || continue
    key="${kv%%=*}"
    key="${key# }"
    key="${key% }"
    if ! safe_gate_alt_match "$key" "$SAFE_GATE_MISE_NEUTRAL_OPTS"; then
      printf '%s\n' "$key"
      return 0
    fi
    IFS=','
  done
  IFS="$old_ifs"
  return 0
}

safe_gate_mise_strip_opts() {
  local spec="$1" head tail opts offender=""
  [[ "$spec" == *'['* ]] || { printf '%s\t\n' "$spec"; return 0; }
  head="${spec%%\[*}"
  tail="${spec#*\[}"
  [[ "$tail" == *']'* ]] || return 1
  opts="${tail%%\]*}"
  tail="${tail#*\]}"
  [[ -z "$tail" || "$tail" == @* ]] || return 1
  offender="$(safe_gate_mise_opts_offender "$opts")"
  printf '%s\t%s\n' "${head}${tail}" "$offender"
}

# Effective backend for a colonless shorthand: `mise registry <name>` prints
# the backend spec(s) mise would use — core:node for runtimes, npm:prettier
# for registry shorthands — and reflects MISE_BACKENDS_* overrides itself
# (verified live). The first listed backend is mise's default pick; a
# settings-driven reorder of multi-backend tools is a documented residual.
safe_gate_mise_resolve_bare() {
  local name="$1" mise_real out first
  mise_real="$(safe_gate_resolve_real mise)" || return 1
  # Under the SAME context as the delegate: a project's disable_backends
  # changes which backend mise picks, so a context-free query can classify a
  # registry package as a runtime (delta-1 finding 1).
  out="$(safe_gate_as_delegate "$mise_real" ${SAFE_GATE_MISE_CTX[@]+"${SAFE_GATE_MISE_CTX[@]}"} registry -- "$name" 2>/dev/null)" || return 1
  first="${out%%[[:space:]]*}"
  [[ -n "$first" && "$first" == *:* ]] || return 1
  printf '%s\n' "$first"
}

# The unique configured backend spec whose tool part equals a bare name, if
# any. mise does NOT act on the bare form of a backend tool (it reads it as
# a registry/plugin shorthand), so this is hint material for a refusal —
# never a resolution to audit against: an audit of the config's artifact
# would vouch for a delegate that acts on a different identity, or on
# nothing (inbox 2026-08-06 mise-registry note).
safe_gate_mise_config_spec_for() {
  local name="$1" key match=""
  safe_gate_mise_load_rows || return 1
  while IFS=$'\t' read -r key _; do
    [[ -n "$key" && "$key" == *:* ]] || continue
    [[ "${key#*:}" == "$name" ]] || continue
    if [[ -z "$match" ]]; then
      match="$key"
    elif [[ "$key" != "$match" ]]; then
      return 1
    fi
  done <<<"$SAFE_GATE_MISE_ROWS"
  [[ -n "$match" ]] || return 1
  printf '%s\n' "$match"
}

# Refuse an unresolvable bare name. When the config pins the tool under a
# backend this is a spelling problem with one exact fix — name it. Only
# without that hint does the refusal keep the infrastructure framing.
# The rerun hint must be behavior-preserving: only the name is replaced;
# the version and options the operator typed stay (PR#69 review F1 — a
# hint that drops '@1.2' or a platform selector points at a different
# artifact than the one requested).
safe_gate_mise_bare_refuse() {
  local name="$1" orig="$2" fallback="$3" hint rerun
  if hint="$(safe_gate_mise_config_spec_for "$name")"; then
    rerun="$hint"
    [[ -n "$orig" && "$orig" == "$name"* ]] && rerun="${hint}${orig#"$name"}"
    safe_gate_err "safe: BLOCKED mise — '${name}' is pinned in the mise config as '${hint}', but mise resolves bare names against its registry, not the config — rerun with the full spec '${rerun}'; details: safe explain"
    return 100
  fi
  safe_gate_mise_infra_refuse "$fallback"
}

# Source-relevant vars from mise's computed environment (project [env] can
# set NPM_CONFIG_REGISTRY, PIP_INDEX_URL, ...). The audit must see the same
# sources mise will install under, or a clean default-registry verdict
# vouches for a different artifact.
#
# Framing is base64 per value, one "NAME<space>b64" record per line: a raw
# key=value stream let a single value containing a newline split into two
# exported variables and inject a source the original never named (delta-1
# finding N2). A relevant key whose value is not a string is malformed
# helper output, not "absent": the whole derivation fails so the caller
# refuses instead of auditing a default source.
safe_gate_mise_env_overlay() {
  local mise_real json
  mise_real="$(safe_gate_resolve_real mise)" || return 1
  command -v jq >/dev/null 2>&1 || return 1
  command -v base64 >/dev/null 2>&1 || return 1
  json="$(safe_gate_as_delegate "$mise_real" "$@" env --json 2>/dev/null)" || return 1
  printf '%s' "$json" | jq -r '
    def relevant:
      # npm parses npm_config_* env keys case-insensitively: the collector
      # must too, or a mixed-case [env] key (a valid identifier mise will
      # export) slips past the script-policy refusal while npm honors it
      # (PR#52 delta-3 finding F3).
      (test("^npm_config_"; "i"))
      or IN("PIP_INDEX_URL","PIP_EXTRA_INDEX_URL","PIP_FIND_LINKS",
            "PIP_NO_INDEX","PIP_CONFIG_FILE","UV_INDEX_URL",
            "UV_DEFAULT_INDEX","UV_INDEX","UV_EXTRA_INDEX_URL",
            "UV_FIND_LINKS","UV_NO_INDEX","GOPROXY","GOPRIVATE",
            "GONOSUMDB","GONOSUMCHECK","GOFLAGS","GONOSUMVERIFY",
            "CARGO_REGISTRY_DEFAULT","CARGO_REGISTRIES_CRATES_IO_PROTOCOL",
            "CARGO_HOME","COMPOSER_HOME","COMPOSER_AUTH",
            "MISE_PIPX_REGISTRY_URL",
            "MISE_CARGO_REGISTRY_NAME","MISE_GO_PROXY",
            "BUN_CONFIG_REGISTRY","XDG_CONFIG_HOME",
            "MISE_NPM_PACKAGE_MANAGER")
      or (test("^CARGO_REGISTRIES_[A-Za-z0-9_]+$"));
    if type != "object" then error("schema") else . end
    | to_entries
    | map(select(.key | relevant))
    | map(
        if (.value | type) != "string" then error("schema")
        elif (.key | test("^[A-Za-z_][A-Za-z0-9_]*$") | not) then error("schema")
        # A NUL cannot exist in an environment value: reject it HERE, before
        # decoded bytes reach a command substitution, so bash never prints
        # its own "ignored null byte" warning alongside the one-line
        # refusal (delta-3 finding F2). NOTE: this jq program is a
        # single-quoted bash string — no apostrophes in these comments.
        elif (.value | contains("\u0000")) then error("schema")
        else .key + " " + (.value | @base64) end
      )
    | .[]
  ' 2>/dev/null || return 1
}

# Export one overlay record set into the current (sub)shell. Any decode or
# export failure is fatal: a partially applied source environment is the
# wrong-source class all over again.
safe_gate_mise_apply_overlay() {
  local overlay="$1" name b64 value
  [[ -n "$overlay" ]] || return 0
  while IFS=' ' read -r name b64; do
    [[ -n "$name" ]] || continue
    # Command substitution strips EVERY trailing newline, so a value ending
    # in LF reached the audit truncated and could name a different config
    # file than mise loads (delta-2 finding F2). A sentinel byte outside the
    # payload survives the strip; it is removed after capture. A NUL cannot
    # exist in an environment value at all: that is malformed, not empty.
    value="$(printf '%s' "$b64" | base64 -d 2>/dev/null; printf 'x')" || return 1
    value="${value%x}"
    # Byte-for-byte, in BYTES on both sides: ${#value} counts CHARACTERS in
    # the caller's locale, so a valid UTF-8 path like /tmp/café.conf was
    # rejected as malformed (delta-3 finding F2). A local LC_ALL makes the
    # parameter expansion count bytes too. (NUL is rejected earlier, in the
    # jq producer, so bash never has to warn about it here.)
    local decoded_len
    decoded_len="$(printf '%s' "$b64" | base64 -d 2>/dev/null | LC_ALL=C wc -c)" || return 1
    local LC_ALL=C
    (( decoded_len == ${#value} )) || return 1
    safe_delegate_set "${name}" "${value}" || return 1
  done <<<"$overlay"
  return 0
}

# Effective-value reader for one selector variable. Historically the
# derivation covered npm/Python/Go only and every other selector took the
# not-audit-gated notice path (delta-2 finding F4); it now models cargo,
# composer and bun sources too, and the notice survives only for CARGO_HOME
# (an unread config.toml). The union rule still matters: the delegate's
# environment is what mise computes AND what it inherits — mise env --json
# omits inherited variables, so an ambient CARGO_REGISTRY_DEFAULT reached
# the installer while a pure-overlay detector saw nothing (delta-3 finding
# F4).
# Effective value of one variable: the mise overlay wins over the ambient
# environment (that is the precedence the delegate sees). Empty counts as
# unset — an exported but empty selector chooses nothing, and treating it
# as a source suppressed audits safe could have done (delta-4 finding F4).
safe_gate_mise_env_value() {
  local want="$1" overlay="$2" name b64
  if [[ -n "$overlay" ]]; then
    while IFS=' ' read -r name b64; do
      if [[ "$name" == "$want" ]]; then
        printf '%s' "$b64" | base64 -d 2>/dev/null
        return 0
      fi
    done <<<"$overlay"
  fi
  safe_caller_val "${want}"
}

# Selector variables that point an install at a source safe-audit cannot
# resolve advisories against — keyed by the INSTALLER that actually reads
# them, not by a coarse ecosystem: bun's variable does not affect an npm
# install, and pipx's does not affect pip, so applying them by ecosystem
# removed the gate from artifacts safe can model (delta-4 finding F4).
# Since the source derivation learned cargo/composer/bun env selectors and
# the gate translates the mise-only ones (registry_name, pipx registry_url)
# into audit argv, the only survivor is CARGO_HOME: it points cargo at a
# config.toml safe does not read — [source] replacement included — which no
# env sweep can represent. (COMPOSER_AUTH carried credentials, not a
# source, and COMPOSER_REPOSITORIES does not exist in composer at all;
# both were over-refusals.)
safe_gate_mise_unmodeled_source() {
  local installer="$1" overlay="$2" value
  case "$installer" in
    cargo)
      value="$(safe_gate_mise_env_value CARGO_HOME "$overlay")"
      if [[ -n "$value" ]]; then
        printf '%s' "CARGO_HOME"
        return 0
      fi
      ;;
  esac
  return 1
}

# Mirror of mise's pipx get_index_url() (src/backend/pipx.rs): the raw
# pipx.registry_url setting is a {}-templated LISTING url, but the
# installer receives the normalized PEP-503 /simple endpoint via
# PIP_INDEX_URL (pipx) / UV_INDEX (uvx) — that endpoint is the source
# identity the audit must judge. Normalization: strip {} and trailing
# slashes; pypi.org URLs collapse /pypi/<x>/json|simple tails (or anything
# before a /simple segment) to <base>/simple; other hosts replace every
# /json segment with /simple when the URL ends in /json, else append
# /simple.
safe_gate_pipx_index_url() {
  local url="${1//\{\}/}"
  while [[ "$url" == */ ]]; do url="${url%/}"; done
  if [[ "$url" == *pypi.org* ]]; then
    if [[ "$url" == */pypi/* ]]; then
      if [[ "$url" =~ ^(.*)/pypi/[^/]*/(json|simple)$ ]]; then
        url="${BASH_REMATCH[1]}/simple"
      fi
    elif [[ "$url" != */simple ]]; then
      url="${url%%/simple*}"
      while [[ "$url" == */ ]]; do url="${url%/}"; done
      url="${url}/simple"
    fi
  else
    if [[ "$url" == */json ]]; then
      url="${url//\/json//simple}"
    elif [[ "$url" != */simple ]]; then
      url="${url}/simple"
    fi
  fi
  printf '%s' "$url"
}

# Which installer actually performs an npm-backend install: mise's
# package-manager setting selects npm/pnpm/bun, and only bun reads
# BUN_CONFIG_REGISTRY.
# Environment/overlay first, then mise's own setting: `mise env --json`
# does not export npm.package_manager, so a configured `bun` was invisible
# and safe audited npm's source for a bun install (delta-5 finding F4).
# An unreadable or unrecognized value fails closed. "auto" resolves per
# directory (lockfile-driven), which is part of the documented
# directory-config residual.
# ONE strict validator for both inputs: an unvalidated environment value
# was passed through verbatim, so an invalid selector became a package
# verdict instead of an infrastructure refusal (delta-6 finding F4). The
# accepted set is the pinned mise contract (2026.7.16, verified live:
# `aube`/`aube_cli` are accepted, `yarn` is rejected by mise itself).
# bun reads its own source surface (BUN_CONFIG_REGISTRY, its npmrc chain),
# which the audit models when passed --installer bun; the others read
# npm-compatible sources and audit normally.
safe_gate_mise_valid_npm_installer() {
  case "$1" in
    auto|npm|aube|aube_cli) printf 'npm'; return 0 ;;
    pnpm) printf 'pnpm'; return 0 ;;
    bun) printf 'bun'; return 0 ;;
    *) return 2 ;;
  esac
}

safe_gate_mise_npm_installer() {
  local overlay="$1" pm mise_real out
  pm="$(safe_gate_mise_env_value MISE_NPM_PACKAGE_MANAGER "$overlay")"
  if [[ -n "$pm" ]]; then
    safe_gate_mise_valid_npm_installer "$pm"
    return $?
  fi
  mise_real="$(safe_gate_resolve_real mise)" || return 2
  out="$(safe_gate_as_delegate "$mise_real" ${SAFE_GATE_MISE_CTX[@]+"${SAFE_GATE_MISE_CTX[@]}"} settings get npm.package_manager 2>/dev/null)" || return 2
  # No first-line truncation: command substitution already strips trailing
  # newlines, so truncating here only turned malformed multi-line output
  # into an apparently valid scalar (delta-7 finding F4).
  safe_gate_mise_valid_npm_installer "$out"
  return $?
}

# Installer behind a mise BACKEND spec (npm:/pipx:/cargo:/go:).
safe_gate_mise_backend_installer() {
  local backend="$1" overlay="$2"
  case "$backend" in
    npm) safe_gate_mise_npm_installer "$overlay" ;;
    pipx|pip) printf 'pipx' ;;
    cargo) printf 'cargo' ;;
    *) return 1 ;;
  esac
}

# One validated snapshot of every configured row, shared by enumeration,
# selection and attribution so they cannot disagree with one another
# (delta-5 finding F1). Cached per invocation; returns 2 on failure.
# One validated snapshot of every configured row, shared by enumeration,
# selection and attribution so they cannot disagree. Loaded in the CURRENT
# shell: a `$(...)` capture ran the assignments in a subshell, so the cache
# never survived and every reader re-queried mise (delta-6 finding F1).
# Returns 2 on failure; the rows live in SAFE_GATE_MISE_ROWS.
safe_gate_mise_load_rows() {
  (( ${SAFE_GATE_MISE_ROWS_LOADED:-0} )) && return 0
  local rows
  rows="$(safe_gate_mise_config_entries ${SAFE_GATE_MISE_CTX[@]+"${SAFE_GATE_MISE_CTX[@]}"})" || return 2
  SAFE_GATE_MISE_ROWS="$rows"
  SAFE_GATE_MISE_ROWS_LOADED=1
  return 0
}

# Rows an operation could fetch, selected from that same snapshot rather
# than a second `mise ls`: 0 = not installed; 1 = also installed entries
# whose request is not an exact pin (mise can move "3", ranges, tags on
# `up`); 2 = every row (`up --bump`, `install --force`).
safe_gate_mise_select_rows() {
  local mode="$1" key req inst
  while IFS=$'\t' read -r key req inst; do
    [[ -n "$key" ]] || continue
    if (( mode == 2 )) || [[ "$inst" != "1" ]]; then
      printf '%s\t%s\n' "$key" "$req"
      continue
    fi
    if (( mode == 1 )) && [[ ! "$req" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]]; then
      printf '%s\t%s\n' "$key" "$req"
    fi
  done <<<"$SAFE_GATE_MISE_ROWS"
  return 0
}

# How many configured requests a key has. `mise tool --json` reports ONE
# option set per key, so more than one request means its options cannot be
# attributed to the target being installed.
safe_gate_mise_key_multiplicity() {
  local want="$1" key count=0
  safe_gate_mise_load_rows || return 2
  while IFS=$'\t' read -r key _; do
    [[ "$key" == "$want" ]] && count=$((count + 1))
  done <<<"$SAFE_GATE_MISE_ROWS"
  printf '%s' "$count"
  return 0
}

# Canonical backend key of a spec: options stripped, version dropped, bare
# shorthand resolved. Exclusions and targets must be compared as keys, not
# as the strings the user happened to type (delta-5 finding F3).
safe_gate_mise_canon_key() {
  local spec="$1" parsed stripped name
  parsed="$(safe_gate_mise_strip_opts "$spec")" || return 1
  IFS=$'\t' read -r stripped _ <<<"$parsed"
  name="$(safe_gate_mise_spec_name "$stripped")"
  if [[ "$name" != *:* ]]; then
    name="$(safe_gate_mise_resolve_bare "$name")" || return 1
  fi
  printf '%s' "$name"
  return 0
}

# Ecosystem a gated inner `mise exec -- <tool>` command installs for, so
# the same unmodeled-source honesty applies there (delta-3 finding F4: the
# Composer and bun routes reached a package verdict through inner exec).
safe_gate_mise_tool_installer() {
  case "$1" in
    bun) printf 'bun' ;;
    cargo) printf 'cargo' ;;
    composer) printf 'composer' ;;
    # npm/pnpm/yarn, pip/pip3/uv and go read sources safe-audit models.
    *) return 1 ;;
  esac
}

# Run one audit under mise's computed source environment AND its effective
# directory: -C changes which npmrc / Cargo config / pip config the audit's
# own source derivation reads, so the audit process must stand where the
# install will happen (delta-1 finding 8).
safe_gate_mise_check_with_env() {
  local overlay="$1" pkg="$2" eco="$3" installer="${4:-}" unmodeled
  if [[ -n "$installer" ]] && unmodeled="$(safe_gate_mise_unmodeled_source "$installer" "$overlay")"; then
    safe_gate_err "safe: mise ${pkg}: ${unmodeled} selects a ${installer} source safe cannot resolve advisories against — not audit-gated; review manually, or install from the default source to get a checked verdict"
    return 0
  fi
  local audit_rc=0
  # The child writes the decided result here so this parent can put a
  # deferred BLOCK override (17/21) to the operator.
  local SAFE_GATE_RESULT_OUT=""
  SAFE_GATE_RESULT_OUT="$(safe_scratch_ensure; mktemp "${TMPDIR:-/tmp}/safe-gate-result.XXXXXX" 2>/dev/null)" || SAFE_GATE_RESULT_OUT=""
  [[ -z "${SAFE_GATE_RESULT_OUT}" ]] || trap 'rm -f -- "'"${SAFE_GATE_RESULT_OUT}"'"; trap - RETURN' RETURN
  (
    if [[ -n "${SAFE_GATE_MISE_CD:-}" ]]; then
      # PHYSICAL cd (`cd -P`) to match mise's own chdir: mise -C runs Rust
      # std::env::set_current_dir -> chdir(2), which resolves `symlink/..`
      # physically. SAFE_GATE_MISE_CD is the raw -C value, so a bare `cd`
      # would collapse `..` lexically and audit a different physical directory
      # than the one mise installs into. `CDPATH=` neutralizes Bash's CDPATH
      # search, which chdir(2) never consults: without it an exported CDPATH
      # could send a RELATIVE -C value to a same-named directory elsewhere
      # (and print it to stdout). `2>/dev/null` keeps an unenterable directory
      # to the single refusal line below. (Fibery #209; same defect class as
      # the composer #94/#95 fixes.)
      CDPATH= cd -P -- "${SAFE_GATE_MISE_CD}" 2>/dev/null || {
        safe_gate_mise_infra_refuse "cannot enter the -C directory '${SAFE_GATE_MISE_CD}' to audit from the same place mise installs"
        exit 100
      }
    fi
    safe_gate_mise_apply_overlay "$overlay" || {
      safe_gate_mise_infra_refuse "cannot apply the mise environment (malformed value transport)"
      exit 100
    }
    # mise-only selectors reach the installer as cargo argv / pip env the
    # audit process will not see — translate them into the audit's own argv
    # selector so they floor and degrade like any other custom source.
    # Real installer env (BUN_CONFIG_REGISTRY, CARGO_REGISTRY_DEFAULT,
    # COMPOSER_HOME, ...) needs no translation: the overlay is applied and
    # safe-audit's derivation reads it directly.
    case "$installer" in
      bun) SAFE_GATE_INSTALLER="bun" ;;
      cargo)
        SAFE_GATE_INSTALLER="cargo"
        [[ -n "$(safe_caller_val MISE_CARGO_REGISTRY_NAME)" ]] && SAFE_GATE_REGISTRY="$(safe_caller_val MISE_CARGO_REGISTRY_NAME)"
        ;;
      pipx)
        SAFE_GATE_INSTALLER="pipx"
        [[ -n "$(safe_caller_val MISE_PIPX_REGISTRY_URL)" ]] && SAFE_GATE_REGISTRY="$(safe_gate_pipx_index_url "$(safe_caller_val MISE_PIPX_REGISTRY_URL)")"
        ;;
    esac
    safe_gate_check "$pkg" "$eco" defer-socket-consent
  ) || audit_rc=$?
  if (( audit_rc == 17 || audit_rc == 20 || audit_rc == 2 )); then
    safe_gate_block_terminus "${audit_rc}" "${pkg}" "${eco}" "${eco} install" "${SAFE_GATE_RESULT_OUT:-}"
    return $?
  elif (( audit_rc == 12 )); then
    safe_gate_accept_socket_rate_limit "$pkg" "$eco" || return $?
    safe_gate_mark_installed "$pkg" "$eco" "${SAFE_GATE_RESULT_OUT:-}" SOCKET_RATE_LIMIT_COMMAND_OVERRIDE
    return 0
  elif (( audit_rc == 15 )); then
    # Tolerated/host-allowed WARN deferred by the child: operator confirms at
    # this terminal, no re-audit needed.
    if ! safe_gate_operator_terminal; then
      safe_gate_err "safe: BLOCKED mise install of ${pkg} — the WARN passes via host-allow/tolerate but that is not an all-green check; an operator confirms it at an interactive terminal; hand over the complete command with exact pinned versions; details: safe explain"
      safe_gate_audit_log "${eco}" "${pkg}" "REFUSED_TOLERATED_NONTTY"
      return 102
    fi
    if safe_gate_confirm_tolerated "${pkg}"; then
      safe_gate_audit_log "${eco}" "${pkg}" "TOLERATED_WARN_TTY_OVERRIDE"
      safe_gate_mark_installed "$pkg" "$eco" "${SAFE_GATE_RESULT_OUT:-}" TOLERATED_WARN_TTY_OVERRIDE
      return 0
    elif (( $? != 1 )); then
      safe_gate_unanswered "$pkg" "$eco"
      return 102
    fi
    safe_gate_err "safe: BLOCKED mise install of ${pkg} — tolerated WARN and you declined; details: safe explain"
    safe_gate_audit_log "${eco}" "${pkg}" "REFUSED_TOLERATED_DECLINED"
    return 100
  elif (( audit_rc == 14 )); then
    # Pending-score terminus deferred by the child: the operator confirms at
    # this terminal, no re-audit needed (the verdict is already final).
    if ! safe_gate_operator_terminal; then
      safe_gate_err "safe: BLOCKED mise install of ${pkg} — the Socket score for the fresh release is still pending, so this install is not all-green; an operator confirms it at an interactive terminal; hand over the complete command with exact pinned versions; details: safe explain"
      safe_gate_audit_log "${eco}" "${pkg}" "REFUSED_PENDING_NONTTY"
      return 102
    fi
    if safe_gate_confirm_pending "${pkg}"; then
      safe_gate_audit_log "${eco}" "${pkg}" "PENDING_SOCKET_TTY_OVERRIDE"
      safe_gate_mark_installed "${pkg}" "${eco}" "${SAFE_GATE_RESULT_OUT:-}" GO_PENDING_CONFIRMED
      return 0
    elif (( $? != 1 )); then
      safe_gate_unanswered "$pkg" "$eco"
      return 102
    fi
    safe_gate_err "safe: BLOCKED mise install of ${pkg} — Socket score pending and you declined; retry once the scan completes; details: safe explain"
    safe_gate_audit_log "${eco}" "${pkg}" "REFUSED_PENDING_DECLINED"
    return 100
  elif (( audit_rc == 13 )); then
    # 2026-09-22 consent: the child's isolated env/cwd cannot prompt; defer
    # to this (parent) terminal. Y re-runs the WHOLE env-scoped audit with
    # the consent channel set (env, transient); n proceeds on advisories,
    # blocklist and release age, the n being that confirmation.
    if [[ "${SAFE_GATE_CONSENT_RECURSION:-0}" == "1" ]]; then
      safe_gate_err "safe: BLOCKED mise install of ${pkg} — the consent re-check still asks for consent (consent channel broken); rerun install.sh or run safe doctor; details: safe explain"
      safe_gate_audit_log "${eco}" "${pkg}" "REFUSED_CONSENT_CHANNEL"
      return 100
    fi
    if ! safe_gate_operator_terminal; then
      safe_gate_err "safe: BLOCKED mise install of ${pkg} — fresh release inside the Socket window: an operator decides at an interactive terminal whether the Socket behavioral check runs (Y, default) or the install proceeds without it (n); hand over the complete command with exact pinned versions; details: safe explain"
      safe_gate_audit_log "${eco}" "${pkg}" "REFUSED_CONSENT_NONTTY"
      return 102
    fi
    if safe_gate_confirm_socket_consent "${pkg}"; then
      safe_gate_audit_log "${eco}" "${pkg}" "SOCKET_CONSENT_GRANTED"
      SAFE_GATE_CONSENT_RECURSION=1 SAFE_GATE_SOCKET_CONSENT_GIVEN=1 \
        safe_gate_socket_recheck "$pkg" "$eco" "${SAFE_GATE_RESULT_OUT:-}" \
          safe_gate_mise_check_with_env "$overlay" "$pkg" "$eco" "$installer"
      return $?
    elif (( $? != 1 )); then
      safe_gate_unanswered "$pkg" "$eco"
      return 102
    fi
    safe_gate_err "safe: ${pkg} — Socket check declined for this install; proceeding on advisories, blocklist and release age."
    safe_gate_audit_log "${eco}" "${pkg}" "SOCKET_CONSENT_DECLINED"
    safe_gate_mark_installed "${pkg}" "${eco}" "${SAFE_GATE_RESULT_OUT:-}" GO_SOCKET_DECLINED
    return 0
  else
    return "$audit_rc"
  fi
}

# Audit one explicit tool spec (argv or config-derived). The audited identity
# is canonicalized first: tool options stripped, bare shorthands resolved to
# their effective backend, and source-bearing forms (git+/URL, pipx GitHub
# shorthand owner/repo, non-registry name shapes) take the notice path — a
# public-registry audit must never vouch for code fetched elsewhere.
safe_gate_mise_check_spec() {
  local spec="$1" overlay="${2:-}" skip_config_opts="${3:-0}" cli_optkeys="${4:-}"
  local stripped opt_offender backend rest name version="" eco pkg
  local parsed
  if ! parsed="$(safe_gate_mise_strip_opts "$spec")"; then
    safe_gate_err "safe: BLOCKED mise — malformed tool options in '${spec}'; details: safe explain"
    return 100
  fi
  IFS=$'\t' read -r stripped opt_offender <<<"$parsed"
  if [[ -n "$opt_offender" ]]; then
    safe_gate_err "safe: mise ${spec}: tool option '${opt_offender}' can change the install source or run installer arguments safe cannot model — not audit-gated; review manually, or install without the option to get a checked verdict"
    return 0
  fi
  # CLI --tool-option/--postinstall keys bound to this spec classify
  # exactly like bracket options: neutral keys keep the audit, anything
  # else takes the same notice path.
  if [[ -n "$cli_optkeys" ]]; then
    local cli_offender
    cli_offender="$(safe_gate_mise_opts_offender "$cli_optkeys")"
    if [[ -n "$cli_offender" ]]; then
      safe_gate_err "safe: mise ${spec}: tool option '${cli_offender}' can change the install source or run installer arguments safe cannot model — not audit-gated; review manually, or install without the option to get a checked verdict"
      return 0
    fi
  fi
  if [[ "$stripped" != *:* ]]; then
    local bare_name="$stripped" bare_ver=""
    # Leading-@ names are npm scopes, not version separators: split on the
    # LAST @ only when one follows the scope (same rule as
    # safe_gate_mise_spec_name; splitting on the first @ emptied the name
    # and misread '@scope/tool' as malformed).
    if [[ "$stripped" == @*/*@* ]]; then
      bare_name="${stripped%@*}"
      bare_ver="${stripped##*@}"
    elif [[ "$stripped" == *@* && "$stripped" != @* ]]; then
      bare_name="${stripped%%@*}"
      bare_ver="${stripped#*@}"
    fi
    if [[ -z "$bare_name" ]]; then
      safe_gate_err "safe: BLOCKED mise — malformed tool spec '${spec}'; details: safe explain"
      return 100
    fi
    local eff
    if ! eff="$(safe_gate_mise_resolve_bare "$bare_name")"; then
      safe_gate_mise_bare_refuse "$bare_name" "$spec" "cannot resolve '${bare_name}' to its backend (mise registry unavailable or unknown tool); use an explicit backend spec (npm:${bare_name})"
      return 100
    fi
    stripped="$eff"
    [[ -n "$bare_ver" ]] && stripped="${eff}@${bare_ver}"
  fi
  backend="${stripped%%:*}"
  rest="${stripped#*:}"
  if [[ -z "$backend" || -z "$rest" ]]; then
    safe_gate_err "safe: BLOCKED mise — malformed tool spec '${spec}'; details: safe explain"
    return 100
  fi
  # Official runtimes (core:node) are not registry packages.
  [[ "$backend" == "core" ]] && return 0
  if ! eco="$(safe_gate_mise_backend_ecosystem "$backend")"; then
    if safe_gate_mise_release_backend "$backend"; then
      SAFE_GATE_MISE_RELEASE_PASSED+=("$rest")
      return 0
    fi
    safe_gate_err "safe: mise ${spec}: '${backend}' backend has no registry advisory source; not audit-gated — review manually if untrusted"
    return 0
  fi
  # Source-bearing variants inside registry backends: pipx owner/repo is a
  # GitHub shorthand, git+/URL forms fetch arbitrary sources, and a slashed
  # npm (unscoped) or cargo name is not a registry identity. Go module paths
  # are the registry identity, so go keeps its slashes.
  if [[ "$rest" == git+* || "$rest" == *://* ]] \
     || { [[ "$backend" == pipx || "$backend" == pip || "$backend" == cargo ]] && [[ "$rest" == */* ]]; } \
     || { [[ "$backend" == npm && "$rest" == */* && "$rest" != @* ]]; }; then
    safe_gate_err "safe: mise ${spec}: fetches from a source location, not the ${eco} registry — no advisory source; not audit-gated — review manually if untrusted"
    return 0
  fi
  if [[ "$rest" == @*/*@* ]]; then
    name="${rest%@*}"
    version="${rest##*@}"
  elif [[ "$rest" == *@* && "$rest" != @* ]]; then
    name="${rest%@*}"
    version="${rest##*@}"
  else
    name="$rest"
  fi
  # An explicit CLI target INHERITS the configured tool options for its key
  # — mise applies them — so the same attribution check the preflight does
  # must run here too (delta-4 finding F1). The collector already asked for
  # its own entries, so it passes skip_config_opts=1.
  if (( skip_config_opts == 0 )); then
    local ckey coffender corc cmult cmrc
    ckey="${backend}:${name}"
    # Several configured requests share one reported option set, so the
    # options cannot be attributed to THIS target (delta-5 finding F1).
    # Zero rows is a new install and stays auditable.
    # Load in the CURRENT shell first: the capture below would otherwise
    # run the loader in a subshell and lose the snapshot, so every target
    # of a multi-target command re-queried mise and could see a different
    # configuration (delta-7 finding F1).
    if ! safe_gate_mise_load_rows; then
      safe_gate_mise_infra_refuse "cannot enumerate configured tools to attribute the options of '${ckey}' (mise ls or jq unavailable, or malformed output)"
      return 100
    fi
    cmult="$(safe_gate_mise_key_multiplicity "$ckey")"
    cmrc=$?
    if (( cmrc != 0 )); then
      safe_gate_mise_infra_refuse "cannot enumerate configured tools to attribute the options of '${ckey}' (mise ls or jq unavailable, or malformed output)"
      return 100
    fi
    if (( cmult > 1 )); then
      safe_gate_err "safe: mise ${spec}: several configured versions share this tool and mise reports one option set for all of them — safe cannot tell which install carries which source; not audit-gated, review manually"
      return 0
    fi
    coffender="$(safe_gate_mise_entry_option_offender "$ckey")"
    corc=$?
    if (( corc != 0 )); then
      safe_gate_mise_infra_refuse "cannot read the configured tool options for '${ckey}' (mise tool --json failed or returned no tool_options) — the install would proceed without knowing its source"
      return 100
    fi
    if [[ -n "$coffender" ]]; then
      safe_gate_err "safe: mise ${spec}: configured tool option '${coffender}' can change the install source or run installer arguments safe cannot model — not audit-gated; review manually"
      return 0
    fi
  fi
  pkg="$name"
  # "latest" is the unpinned marker, not a version: audit the bare name and
  # let safe-audit resolve the real target (never audit a literal @latest).
  [[ -n "$version" && "$version" != "latest" ]] && pkg="${name}@${version}"
  # rc 1 = this backend has no installer-specific source surface (go);
  # rc 2 = the installer could NOT be determined, which must fail closed
  # rather than silently audit the default source (delta-5 finding F4).
  local installer="" irc
  installer="$(safe_gate_mise_backend_installer "$backend" "$overlay")"
  irc=$?
  if (( irc == 2 )); then
    safe_gate_mise_infra_refuse "cannot determine which installer mise will use for '${spec}' (npm.package_manager unreadable or unrecognized)"
    return 100
  fi
  (( irc != 0 )) && installer=""
  safe_gate_mise_check_with_env "$overlay" "$pkg" "$eco" "$installer"
}

# Configured entries a bare `mise install`/`mise up` could fetch, as
# "key<TAB>requested_version" lines. Modes: 0 = not-installed entries only;
# 1 = also installed entries whose requested version is not an exact pin
# (mise can move "3", "3.1", "latest", ranges on `up`); 2 = every entry
# (`up --bump` and `install --force` reach even exact pins); 3 = every row
# with no operation filter, used to count how many configured requests a
# key has BEFORE mode selection hides some of them (delta-4 finding F1:
# one installed + one missing row for a key looked unique after mode 0
# filtering, while `mise tool --json` still reported only the first row's
# options). Fail-closed contract: ANY
# producer/schema failure returns 2 and the caller refuses — only a
# validated (possibly empty) enumeration returns 0.
safe_gate_mise_config_entries() {
  local mise_real json out
  mise_real="$(safe_gate_resolve_real mise)" || return 2
  command -v jq >/dev/null 2>&1 || return 2
  json="$(safe_gate_as_delegate "$mise_real" "$@" ls --current --json 2>/dev/null)" || return 2
  # Every field selection depends on must be PRESENT and correctly typed:
  # defaulting a missing `installed` to false silently reclassified a
  # malformed entry as installable and reported a package verdict for it
  # (delta-1 finding 3). jq diagnostics stay internal so a refusal is still
  # exactly one line.
  out="$(printf '%s' "$json" | jq -r '
    if type != "object" then error("schema") else . end
    | to_entries[]
    | (.key | if (type == "string" and length > 0) then . else error("schema") end) as $k
    | (.value | if type != "array" then error("schema") else . end)[]
    | if type != "object" then error("schema") else . end
    | (if has("installed") then .installed else error("schema") end
       | if type != "boolean" then error("schema") else . end) as $inst
    | (if has("requested_version") then .requested_version else error("schema") end
       | if type != "string" then error("schema") else . end) as $req
    | $k + "\t" + $req + "\t" + (if $inst then "1" else "0" end)
  ' 2>/dev/null)" || return 2
  printf '%s\n' "$out"
}

# --- subcommand argv model (exact tables from `mise <sub> --help`, 2026.7) ---
# Unknown flags fail closed; scope-changing flags we cannot faithfully model
# refuse with a hint. Parsed results land in the SAFE_GATE_MISE_* globals
# (namerefs bit us before; see the nameref-shadowing note above).

SAFE_GATE_MISE_SPECS=()
SAFE_GATE_MISE_CMD=()
SAFE_GATE_MISE_CTX=()
SAFE_GATE_MISE_EXCLUDE=()
SAFE_GATE_MISE_MODE=0
SAFE_GATE_MISE_SAW_REMOVE=0
SAFE_GATE_MISE_OVERLAY=""
SAFE_GATE_MISE_CD=""
SAFE_GATE_MISE_ROWS=""
SAFE_GATE_MISE_ROWS_LOADED=0

# One place where a recognized value flag's SEMANTICS are recorded. Being in
# the table only means safe can parse it; a flag that changes the target set
# or the resolved version must also change what safe audits, or safe audits
# one thing while mise installs another (delta-1 findings 4/N1).
safe_gate_mise_record_ctx() {
  local sub="$1" flag="$2" value="$3"
  case "$flag" in
    -C|--cd)
      SAFE_GATE_MISE_CTX+=(-C "$value")
      SAFE_GATE_MISE_CD="$value"
      ;;
    -E|--env)
      SAFE_GATE_MISE_CTX+=(-E "$value")
      ;;
    -e)
      # `use -e` is the config-environment selector, same as top-level -E.
      [[ "$sub" == "use" ]] && SAFE_GATE_MISE_CTX+=(-E "$value")
      ;;
    -x|--exclude)
      # mise will NOT touch these: auditing them blocks an install that is
      # not happening.
      SAFE_GATE_MISE_EXCLUDE+=("$value")
      ;;
    --minimum-release-age)
      # mise deliberately selects an OLDER release than the newest matching
      # one; safe's resolver has no such notion, so for anything but an
      # exact pin it would audit a version mise will not install.
      SAFE_GATE_MISE_MIN_AGE=1
      ;;
    --tool-option)
      # `use --tool-option KEY=VALUE` binds options to the tool that
      # follows. The gate classifies keys exactly like bracket/configured
      # options (check_spec), so only the key is recorded here; the value
      # reaches mise untouched in the delegated argv. A token without a
      # well-formed key cannot be attributed — fail closed like malformed
      # bracket syntax.
      local opt_key="${value%%=*}"
      if [[ "$value" != *=* || ! "$opt_key" =~ ^[A-Za-z0-9_-]+$ ]]; then
        safe_gate_err "safe: BLOCKED mise ${sub} — malformed --tool-option '${value}' (expected KEY=VALUE); details: safe explain"
        return 100
      fi
      SAFE_GATE_MISE_PENDING_OPTKEYS+=("$opt_key")
      ;;
    --postinstall)
      # A postinstall command is an installer argument safe cannot model;
      # recorded under its own key so it takes the same not-audit-gated
      # notice path as any other unmodeled option.
      SAFE_GATE_MISE_PENDING_OPTKEYS+=("postinstall")
      ;;
  esac
  return 0
}

safe_gate_mise_parse_sub() {
  local sub="$1"
  shift
  SAFE_GATE_MISE_SPECS=()
  SAFE_GATE_MISE_SPEC_OPTKEYS=()
  SAFE_GATE_MISE_PENDING_OPTKEYS=()
  SAFE_GATE_MISE_CMD=()
  SAFE_GATE_MISE_EXCLUDE=()
  SAFE_GATE_MISE_MODE=0
  SAFE_GATE_MISE_SAW_REMOVE=0
  SAFE_GATE_MISE_MIN_AGE=0
  SAFE_GATE_MISE_BUMP=0

  local gval gbool grefuse="" grefuse_interactive=""
  case "$sub" in
    install)
      gval='-j|--jobs|--minimum-release-age|--shared|-C|--cd|-E|--env'
      gbool='-f|--force|-n|--dry-run|-v|--verbose|-vv|--dry-run-code|--raw|--system|-q|--quiet|-y|--yes|--locked|--silent|-h|--help'
      grefuse='--monorepo'
      ;;
    upgrade)
      gval='-j|--jobs|-x|--exclude|--minimum-release-age|-C|--cd|-E|--env'
      gbool='-n|--dry-run|--dry-run-code|--raw|-q|--quiet|-v|--verbose|-vv|-y|--yes|--locked|--silent|-h|--help'
      # --interactive opens a multiselect: auditing every candidate blocks
      # the picker over a tool the user may not pick, and letting it open
      # installs a choice safe never saw. Same class as bare `mise use`
      # (operator-ratified): decline with the explicit-target rewrite.
      grefuse_interactive='-i|--interactive'
      grefuse='--monorepo|--inactive|--local'
      SAFE_GATE_MISE_MODE=1
      ;;
    use)
      gval='-e|--env|-j|--jobs|-p|--path|--remove|--minimum-release-age|--tool-option|--postinstall|-C|--cd'
      gbool='-f|--force|-g|--global|-n|--dry-run|--dry-run-code|--fuzzy|--pin|--raw|-q|--quiet|-v|--verbose|-vv|-y|--yes|--locked|--silent|-h|--help'
      ;;
    exec)
      gval='-j|--jobs|--allow-env|--allow-net|--allow-read|--allow-write|-C|--cd|-E|--env'
      gbool='--deny-all|--deny-env|--deny-net|--deny-read|--deny-write|--fresh-env|--no-deps|--raw|-q|--quiet|-v|--verbose|-vv|-y|--yes|--locked|--silent|-h|--help'
      ;;
    *) return 0 ;;
  esac

  local -a args=("$@")
  local i=0 arg base
  while (( i < ${#args[@]} )); do
    arg="${args[$i]}"
    if [[ "$sub" == "exec" && "$arg" == "--" ]]; then
      SAFE_GATE_MISE_CMD=("${args[@]:$((i + 1))}")
      break
    fi
    case "$arg" in
      -c|--command|-c=*|--command=*)
        if [[ "$sub" == "exec" ]]; then
          safe_gate_err "safe: BLOCKED mise exec — '-c' hides the command in a shell string that cannot be audited; rerun as: mise exec -- <command> [args...]; details: safe explain"
          return 100
        fi
        safe_gate_err "safe: BLOCKED mise ${sub} — unrecognized flag '${arg}'; details: safe explain"
        return 100
        ;;
      -*)
        base="${arg%%=*}"
        if [[ -n "$grefuse_interactive" ]] && safe_gate_alt_match "$base" "$grefuse_interactive"; then
          safe_gate_err "safe: BLOCKED mise ${sub} — interactive selection cannot be audited; rerun naming each tool with an exact version, e.g. mise ${sub} <tool>@<version>; details: safe explain"
          return 100
        fi
        if [[ -n "$grefuse" ]] && safe_gate_alt_match "$base" "$grefuse"; then
          safe_gate_err "safe: BLOCKED mise ${sub} — '${base}' changes which configuration is enumerated and cannot be audited faithfully; rerun without it (per-directory -C/--cd is supported); details: safe explain"
          return 100
        fi
        if [[ "$sub" == "upgrade" ]] && { [[ "$arg" == "-l" || "$arg" == "--bump" ]]; }; then
          # --bump can move even an exact configured pin: audit everything,
          # and audit it at the target mise will pick (latest), not the old
          # request.
          SAFE_GATE_MISE_MODE=2
          SAFE_GATE_MISE_BUMP=1
          i=$((i + 1))
          continue
        fi
        # --force reinstalls entries mise already reports as installed, so
        # the not-installed-only enumeration audits nothing while every
        # configured package (lifecycle scripts included) is refetched
        # (delta-1 finding N1).
        if [[ "$sub" == "install" ]] && { [[ "$arg" == "-f" || "$arg" == "--force" ]]; }; then
          SAFE_GATE_MISE_MODE=2
          i=$((i + 1))
          continue
        fi
        [[ "$arg" == "--remove" || "$arg" == --remove=* ]] && SAFE_GATE_MISE_SAW_REMOVE=1
        # Counted verbosity: clap accepts -v, -vv, -vvv, ... Refusing -vvv
        # was an avoidable usability regression (delta-1 finding 10).
        if [[ "$arg" =~ ^-v+$ ]]; then
          i=$((i + 1))
          continue
        fi
        if [[ "$arg" == *=* ]]; then
          if safe_gate_alt_match "$base" "$gval"; then
            safe_gate_mise_record_ctx "$sub" "$base" "${arg#*=}" || return $?
            i=$((i + 1))
            continue
          fi
          safe_gate_err "safe: BLOCKED mise ${sub} — unrecognized flag '${base}'; details: safe explain"
          return 100
        fi
        if safe_gate_alt_match "$arg" "$gval"; then
          if (( i + 1 >= ${#args[@]} )); then
            safe_gate_err "safe: BLOCKED mise ${sub} — flag '${arg}' is missing its value; details: safe explain"
            return 100
          fi
          safe_gate_mise_record_ctx "$sub" "$arg" "${args[$((i + 1))]}" || return $?
          i=$((i + 2))
          continue
        fi
        if safe_gate_alt_match "$arg" "$gbool"; then
          i=$((i + 1))
          continue
        fi
        safe_gate_err "safe: BLOCKED mise ${sub} — unrecognized flag '${arg}' (rewrite a value flag as --flag=value if safe lags mise); details: safe explain"
        return 100
        ;;
      *)
        SAFE_GATE_MISE_SPECS+=("$arg")
        # Pending --tool-option/--postinstall keys bind to the tool that
        # follows them (mise's own attribution rule): snapshot them with
        # this spec, index-aligned, and start a fresh group.
        local joined=""
        if (( ${#SAFE_GATE_MISE_PENDING_OPTKEYS[@]} > 0 )); then
          local old_ifs="$IFS"
          IFS=','
          joined="${SAFE_GATE_MISE_PENDING_OPTKEYS[*]}"
          IFS="$old_ifs"
        fi
        SAFE_GATE_MISE_SPEC_OPTKEYS+=("$joined")
        SAFE_GATE_MISE_PENDING_OPTKEYS=()
        i=$((i + 1))
        continue
        ;;
    esac
  done
  if (( ${#SAFE_GATE_MISE_PENDING_OPTKEYS[@]} > 0 )); then
    safe_gate_err "safe: BLOCKED mise ${sub} — --tool-option/--postinstall with no following tool cannot be attributed; put each option before the tool it applies to; details: safe explain"
    return 100
  fi
  return 0
}

# Derive the env overlay once per invocation, only when something will be
# audited (mise env is a subprocess; passthroughs stay cheap). Refusing on
# failure is deliberate: an audit that cannot see the effective sources
# would vouch for the wrong artifact.

# Drop excluded targets from an enumerated set (name-of-array argument;
# bash 4.3+ nameref, matching the rest of this file's helpers).
# Name half of a spec, backend-aware: an npm scope starts with '@', so a
# blind ${spec%@*} reduced every unversioned scoped name to "npm:" and made
# unrelated tools compare equal (delta-2 finding F3).
safe_gate_mise_spec_name() {
  # Separate statements on purpose: bash expands every RHS of a single
  # `local` before the new locals exist, so `local spec="$1" rest="$spec"`
  # gave `rest` the value of an OUTER `spec` — which, called for an
  # exclusion from inside the target loop, rewrote the exclusion as the
  # current target and dropped it from the audit set (delta-6 finding F3).
  local spec="$1"
  local backend=""
  local rest="$spec"
  if [[ "$spec" == *:* ]]; then
    backend="${spec%%:*}:"
    rest="${spec#*:}"
  fi
  if [[ "$rest" == @*/*@* ]]; then
    rest="${rest%@*}"
  elif [[ "$rest" == *@* && "$rest" != @* ]]; then
    rest="${rest%@*}"
  fi
  printf '%s%s' "$backend" "$rest"
}

safe_gate_mise_filter_excluded() {
  local -n _specs="$1"
  (( ${#SAFE_GATE_MISE_EXCLUDE[@]} == 0 )) && return 0
  local -a kept=()
  local spec ex ex_name spec_name
  for spec in ${_specs[@]+"${_specs[@]}"}; do
    # Compare canonical KEYS: `mise upgrade blockme --exclude npm:blockme`
    # names one tool in two spellings, and mise excludes it (delta-5 F3).
    # No fallback on canonicalization failure: manufacturing a name here
    # once matched an unrelated exclusion and silently dropped a real
    # target (delta-6 finding F3). A resolution failure is infrastructure
    # breakage, and the caller refuses.
    spec_name="$(safe_gate_mise_canon_key "$spec")" || {
      safe_gate_mise_infra_refuse "cannot resolve '${spec}' to its backend to compare it against --exclude (mise registry unavailable or unknown tool)"
      return 100
    }
    local skip=0
    for ex in "${SAFE_GATE_MISE_EXCLUDE[@]}"; do
      ex_name="$(safe_gate_mise_canon_key "$ex")" || {
        safe_gate_mise_infra_refuse "cannot resolve the --exclude target '${ex}' to its backend (mise registry unavailable or unknown tool); name it as <backend>:<tool>"
        return 100
      }
      [[ "$spec_name" == "$ex_name" || "$spec" == "$ex" ]] && { skip=1; break; }
    done
    (( skip )) || kept+=("$spec")
  done
  _specs=(${kept[@]+"${kept[@]}"})
  return 0
}

# Configured tool options are invisible in `mise ls` output, so a bare
# install of a tool carrying npm_args/install_env would be audited as if it
# came from the default source (delta-2 finding F1). `mise tool --json`
# does expose them: any non-neutral option set on an enumerated entry sends
# that entry to the notice path. A failed query fails closed.
safe_gate_mise_entry_option_offender() {
  local key="$1" mise_real json
  mise_real="$(safe_gate_resolve_real mise)" || return 2
  command -v jq >/dev/null 2>&1 || return 2
  json="$(safe_gate_as_delegate "$mise_real" ${SAFE_GATE_MISE_CTX[@]+"${SAFE_GATE_MISE_CTX[@]}"} tool --json -- "$key" 2>/dev/null)" || return 2
  # tool_options must be PRESENT: defaulting a missing field to {} read
  # malformed helper output as "no options" and produced a package verdict
  # for an entry safe could not actually read (delta-3 finding F1).
  printf '%s' "$json" | jq -r --arg neutral "$SAFE_GATE_MISE_NEUTRAL_OPTS" '
    if type != "object" then error("schema") else . end
    | (if has("tool_options") then .tool_options else error("schema") end)
    | if type != "object" then error("schema") else . end
    | ($neutral | split("|")) as $ok
    | to_entries
    | map(select(
        (.value != null)
        and (.value != {}) and (.value != []) and (.value != "")
        and ((.key | IN($ok[])) | not)
      ))
    | if length > 0 then .[0].key else "" end
  ' 2>/dev/null || return 2
}

# ONE option-aware enumerator for every configured-tool preflight (bare
# install/upgrade AND exec auto-install, which previously reconstructed
# entries straight from `mise ls` and never asked about options — delta-3
# finding F1). Appends audit-eligible specs to the named array; prints a
# notice and skips an entry whose options safe cannot model, or whose key
# carries several requested versions (mise tool --json reports one option
# set per KEY, so it cannot say which version the options belong to).
# Returns 100 if the enumeration or an option query fails.
safe_gate_mise_collect_entries() {
  local mode="$1" what="$2"
  local -n _out="$3"
  local entries key req offender orc
  # ONE snapshot: selection and multiplicity attribution must describe the
  # same configuration, and a second `mise ls` could disagree with the
  # first (delta-6 finding F1).
  if ! safe_gate_mise_load_rows; then
    safe_gate_mise_infra_refuse "cannot enumerate configured tools (mise ls or jq unavailable, or malformed output) — ${what} would install unaudited"
    return 100
  fi
  entries="$(safe_gate_mise_select_rows "$mode")"
  local -a keys=() reqs=()
  while IFS=$'\t' read -r key req; do
    [[ -n "$key" ]] || continue
    keys+=("$key")
    reqs+=("$req")
  done <<<"$entries"
  # Multiplicity comes from the UNFILTERED row set: mode selection hides
  # sibling requests that still share one reported option set (delta-4 F1).
  local -a all_keys=()
  local akey
  while IFS=$'\t' read -r akey _; do
    [[ -n "$akey" ]] && all_keys+=("$akey")
  done <<<"$SAFE_GATE_MISE_ROWS"
  local i j count
  for (( i = 0; i < ${#keys[@]}; i++ )); do
    key="${keys[$i]}"
    req="${reqs[$i]}"
    count=0
    for (( j = 0; j < ${#all_keys[@]}; j++ )); do
      [[ "${all_keys[$j]}" == "$key" ]] && count=$((count + 1))
    done
    offender="$(safe_gate_mise_entry_option_offender "$key")"
    orc=$?
    if (( orc != 0 )); then
      safe_gate_mise_infra_refuse "cannot read the configured tool options for '${key}' (mise tool --json failed or returned no tool_options) — ${what} would install without knowing its source"
      return 100
    fi
    if (( count > 1 )); then
      safe_gate_err "safe: mise ${key}: several configured versions share this tool and mise reports one option set for all of them — safe cannot tell which install carries which source; not audit-gated, review manually"
      continue
    fi
    if [[ -n "$offender" ]]; then
      safe_gate_err "safe: mise ${key}: configured tool option '${offender}' can change the install source or run installer arguments safe cannot model — not audit-gated; review manually"
      continue
    fi
    # `upgrade --bump` moves to the LATEST release, potentially outside the
    # configured request, so auditing the old pin checked a version that
    # will not be installed (delta-4 finding F3). A bare name lets
    # safe-audit resolve the same target mise will pick. `install --force`
    # also uses mode 2 but reinstalls the CONFIGURED version, so it keeps
    # its request.
    if (( ${SAFE_GATE_MISE_BUMP:-0} )); then
      _out+=("$key")
    elif [[ -n "$req" ]]; then
      _out+=("${key}@${req}")
    else
      _out+=("$key")
    fi
  done
  return 0
}

# --minimum-release-age makes mise pick an older release than the newest
# matching one. safe's resolver has no equivalent, so a non-exact target
# would be audited at a version mise will not install: refuse rather than
# report a verdict for the wrong version. Exact pins are unaffected.
safe_gate_mise_min_age_guard() {
  (( ${SAFE_GATE_MISE_MIN_AGE:-0} )) || return 0
  local spec ver
  for spec in "$@"; do
    ver=""
    [[ "$spec" == *@* ]] && ver="${spec##*@}"
    if [[ ! "$ver" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]]; then
      safe_gate_err "safe: BLOCKED mise — --minimum-release-age selects an older release than safe would check for '${spec}'; pin the exact version you want installed; details: safe explain"
      return 100
    fi
  done
  return 0
}

safe_gate_mise_overlay_or_refuse() {
  if ! SAFE_GATE_MISE_OVERLAY="$(safe_gate_mise_env_overlay ${SAFE_GATE_MISE_CTX[@]+"${SAFE_GATE_MISE_CTX[@]}"})"; then
    safe_gate_mise_infra_refuse "cannot derive the mise environment (mise env failed) — audits would not see project [env] package sources"
    return 100
  fi
  return 0
}

# `mise upgrade npm:pkg` (no version) upgrades WITHIN the configured
# request, but a bare package check resolves the install/latest target —
# safe would report a verdict for a version mise will not select (delta-3
# finding F3). Replace each unversioned explicit upgrade target with its
# configured request; refuse if it cannot be found.
safe_gate_mise_pin_upgrade_targets() {
  local -n _specs="$1"
  local -a pinned=()
  local spec entries rc key req canon matched parsed stripped offender name version
  # Under --bump EVERY target moves to the latest release, so an argv
  # version is a backend filter, not the audited target (delta-5 F3).
  local need="${SAFE_GATE_MISE_BUMP:-0}"
  if (( need == 0 )); then
    for spec in ${_specs[@]+"${_specs[@]}"}; do
      [[ "$(safe_gate_mise_spec_name "$spec")" == "$spec" ]] && need=1
    done
  fi
  if (( need == 0 )); then
    return 0
  fi
  if ! safe_gate_mise_load_rows; then
    safe_gate_mise_infra_refuse "cannot read the configured request for an upgrade target (mise ls or jq unavailable, or malformed output)"
    return 100
  fi
  entries="$SAFE_GATE_MISE_ROWS"
  for spec in ${_specs[@]+"${_specs[@]}"}; do
    # Normalize ONCE: a bracket option must not end up inside the key that
    # is compared against configured rows, which refused a supported
    # invocation as unconfigured (delta-5 finding F3).
    parsed="$(safe_gate_mise_strip_opts "$spec")" || {
      pinned+=("$spec")
      continue
    }
    IFS=$'\t' read -r stripped offender <<<"$parsed"
    if [[ -n "$offender" ]]; then
      # A source-changing option reaches its notice path through check_spec.
      pinned+=("$spec")
      continue
    fi
    name="$(safe_gate_mise_spec_name "$stripped")"
    version=""
    [[ "$stripped" != "$name" ]] && version="${stripped#${name}@}"
    canon="$name"
    if [[ "$canon" != *:* ]]; then
      canon="$(safe_gate_mise_resolve_bare "$canon")" || {
        safe_gate_mise_bare_refuse "$name" "$spec" "cannot resolve '${name}' to its backend (mise registry unavailable or unknown tool); use an explicit backend spec"
        return 100
      }
    fi
    if (( ${SAFE_GATE_MISE_BUMP:-0} )); then
      # --bump moves a CONFIGURED request; with none, mise installs
      # nothing, so auditing the latest release reported a verdict for a
      # no-op (delta-6 finding F3).
      matched=0
      while IFS=$'\t' read -r key _; do
        [[ "$key" == "$canon" ]] && { matched=1; break; }
      done <<<"$entries"
      if (( matched == 0 )); then
        safe_gate_err "safe: BLOCKED mise upgrade — '${spec}' has no configured version request to check against; name the exact version: mise upgrade ${canon}@<version>; details: safe explain"
        return 100
      fi
      pinned+=("$canon")
      continue
    fi
    if [[ -n "$version" ]]; then
      pinned+=("${canon}@${version}")
      continue
    fi
    # EVERY configured request for the key can move on a plain upgrade,
    # not just the first; an exact pin cannot move at all, so auditing it
    # reported a verdict for a no-op (delta-4 finding F3).
    matched=0
    while IFS=$'\t' read -r key req _; do
      [[ "$key" == "$canon" ]] || continue
      matched=1
      [[ "$req" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]] && continue
      if [[ -n "$req" ]]; then
        pinned+=("${canon}@${req}")
      else
        pinned+=("$canon")
      fi
    done <<<"$entries"
    if (( matched == 0 )); then
      safe_gate_err "safe: BLOCKED mise upgrade — '${spec}' has no configured version request to check against; name the exact version: mise upgrade ${canon}@<version>; details: safe explain"
      return 100
    fi
  done
  _specs=(${pinned[@]+"${pinned[@]}"})
  return 0
}

safe_gate_mise_gate_install() {
  local sub="$1"
  shift
  safe_gate_mise_parse_sub "$sub" "$@" || return $?

  local -a specs=("${SAFE_GATE_MISE_SPECS[@]+"${SAFE_GATE_MISE_SPECS[@]}"}")
  if (( ${#specs[@]} == 0 )); then
    safe_gate_mise_collect_entries "$SAFE_GATE_MISE_MODE" "a bare ${sub}" specs || return $?
  fi

  # Exclusions first: a target mise will not touch must not be refused for
  # being unconfigured (delta-4 finding F3).
  safe_gate_mise_filter_excluded specs || return $?

  # An explicit UNVERSIONED upgrade target keeps its configured request in
  # mise, while a bare package check resolves the install/latest target:
  # audit the configured request(s) instead (delta-3/4 finding F3).
  if [[ "$sub" == "upgrade" && ${#SAFE_GATE_MISE_SPECS[@]} -gt 0 ]]; then
    safe_gate_mise_pin_upgrade_targets specs || return $?
  fi
  (( ${#specs[@]} == 0 )) && return 0
  safe_gate_mise_min_age_guard ${specs[@]+"${specs[@]}"} || return $?
  safe_gate_mise_overlay_or_refuse || return $?
  local spec
  # Config-derived specs already went through the collector option
  # check; argv specs still need theirs.
  local from_config=0
  (( ${#SAFE_GATE_MISE_SPECS[@]} == 0 )) && from_config=1
  SAFE_GATE_MISE_RELEASE_PASSED=()
  for spec in "${specs[@]}"; do
    safe_gate_mise_check_spec "$spec" "$SAFE_GATE_MISE_OVERLAY" "$from_config" || return $?
  done
  safe_gate_mise_release_notice_flush
  return 0
}

safe_gate_mise_gate_use() {
  safe_gate_mise_parse_sub use "$@" || return $?
  if (( ${#SAFE_GATE_MISE_SPECS[@]} == 0 )); then
    # Removal installs nothing; anything else here is the interactive
    # registry selector, which installs a choice safe never saw.
    (( SAFE_GATE_MISE_SAW_REMOVE )) && return 0
    safe_gate_err "safe: BLOCKED mise use — interactive tool selection cannot be audited; rerun as: mise use <tool>@<version>; details: safe explain"
    return 100
  fi
  # `use` honors --minimum-release-age too: without the guard it audited an
  # unconstrained target while mise selected an older one (delta-2 F3).
  safe_gate_mise_min_age_guard "${SAFE_GATE_MISE_SPECS[@]}" || return $?
  safe_gate_mise_overlay_or_refuse || return $?
  local spec i_spec
  SAFE_GATE_MISE_RELEASE_PASSED=()
  for (( i_spec = 0; i_spec < ${#SAFE_GATE_MISE_SPECS[@]}; i_spec++ )); do
    spec="${SAFE_GATE_MISE_SPECS[$i_spec]}"
    safe_gate_mise_check_spec "$spec" "$SAFE_GATE_MISE_OVERLAY" 0 \
      "${SAFE_GATE_MISE_SPEC_OPTKEYS[$i_spec]:-}" || return $?
  done
  safe_gate_mise_release_notice_flush
  return 0
}

# `mise settings get exec_auto_install`: only a validated explicit "false"
# skips the exec preflight; unknown/unreadable assumes enabled (fail closed
# means enumerating, not skipping).
safe_gate_mise_exec_auto_install_enabled() {
  local mise_real out
  mise_real="$(safe_gate_resolve_real mise)" || return 0
  out="$(safe_gate_as_delegate "$mise_real" "$@" settings get exec_auto_install 2>/dev/null)" || return 0
  [[ "$out" == "false" ]] && return 1
  return 0
}

safe_gate_mise_gate_exec() {
  safe_gate_mise_parse_sub exec "$@" || return $?

  local -a audit=("${SAFE_GATE_MISE_SPECS[@]+"${SAFE_GATE_MISE_SPECS[@]}"}")
  local -a cmd=("${SAFE_GATE_MISE_CMD[@]+"${SAFE_GATE_MISE_CMD[@]}"}")
  local -a ctx=("${SAFE_GATE_MISE_CTX[@]+"${SAFE_GATE_MISE_CTX[@]}"}")

  # exec auto-installs missing configured tools before running the command
  # (unless the setting disables it): enumerate them like a bare install.
  if safe_gate_mise_exec_auto_install_enabled ${ctx[@]+"${ctx[@]}"}; then
    # Same option-aware enumerator as bare install: reconstructing entries
    # straight from `mise ls` here skipped the option check entirely
    # (delta-3 finding F1).
    SAFE_GATE_MISE_CTX=("${ctx[@]+"${ctx[@]}"}")
    safe_gate_mise_collect_entries 0 "exec auto-install" audit || return $?
  fi

  local need_overlay=0
  (( ${#audit[@]} > 0 )) && need_overlay=1
  local gate_inner=0
  if (( ${#cmd[@]} > 0 )); then
    case "${cmd[0]}" in
      npm|pnpm|pnpx|bun|yarn|pip|pip3|uv|cargo|go|composer) gate_inner=1; need_overlay=1 ;;
    esac
  fi
  if (( need_overlay )); then
    SAFE_GATE_MISE_CTX=("${ctx[@]+"${ctx[@]}"}")
    safe_gate_mise_overlay_or_refuse || return $?
  fi

  local spec i_spec=0
  SAFE_GATE_MISE_RELEASE_PASSED=()
  for spec in ${audit[@]+"${audit[@]}"}; do
    # The first entries are the argv tool specs; the rest came from
    # the collector, which already asked about their options.
    local skip_opts=1
    (( i_spec < ${#SAFE_GATE_MISE_SPECS[@]} )) && skip_opts=0
    i_spec=$((i_spec + 1))
    safe_gate_mise_check_spec "$spec" "$SAFE_GATE_MISE_OVERLAY" "$skip_opts" || return $?
  done
  safe_gate_mise_release_notice_flush

  # A gated tool behind -- gets the full routing/audit pass with the exec
  # suppressed (the outer mise owns execution and its env). The inner scan
  # runs under the same overlay so its source floor sees mise's [env].
  # A launcher first word (env, sh, time, ...) is a documented residual:
  # refusing it would break ordinary `mise exec -- <binary>` use.
  if (( gate_inner )); then
    # The source derivation models cargo/composer/bun env selectors, so the
    # inner route audits them like any other tool; the one survivor is
    # CARGO_HOME (an unread config.toml, [source] replacement included) —
    # same honesty rule as the backend-install path (delta-3 finding F4).
    local inner_installer inner_unmodeled
    if inner_installer="$(safe_gate_mise_tool_installer "${cmd[0]}")" \
       && inner_unmodeled="$(safe_gate_mise_unmodeled_source "$inner_installer" "$SAFE_GATE_MISE_OVERLAY")"; then
      safe_gate_err "safe: mise exec ${cmd[0]}: ${inner_unmodeled} selects a ${inner_installer} source safe cannot resolve advisories against — not audit-gated; review manually"
      return 0
    fi
    # mise re-applies its [env] tables after the outer exec, where the
    # gate's own scrub cannot reach: a script-policy key in the overlay
    # would resurrect exactly what the scrub removed. Fail closed and name
    # the key — the operator removes it from the mise config if intended.
    # mise execs the inner pnpm itself: the inner scan below runs in a
    # subshell, so the verify-deps guard must set its environment here.
    [[ "${cmd[0]}" == "pnpm" ]] && safe_gate_pnpm_verify_deps_guard "${cmd[@]:1}"
    case "${cmd[0]}" in
      npm|pnpm|bun)
        if safe_gate_mise_overlay_scripts_policy "$SAFE_GATE_MISE_OVERLAY"; then
          safe_gate_err "safe: BLOCKED mise exec ${cmd[0]} — the mise [env] overlay sets ${SAFE_GATE_MISE_POLICY_KEY}, which overrides the operator's script policy; remove it from the mise config (operator) and retry; details: safe explain"
          return 100
        fi
        ;;
    esac
    (
      set -- "${SAFE_GATE_SOCKET_COMMAND_CONSENT:-0}" "${cmd[@]}"
      if [[ -n "${SAFE_GATE_MISE_CD:-}" ]]; then
        # PHYSICAL cd + CDPATH neutralized — see the twin site in
        # safe_gate_mise_check_with_env: mise's -C chdirs physically (chdir(2),
        # no CDPATH), so the inner-command scan must stand in the same physical
        # directory, not the lexical `..` collapse a bare `cd` would produce nor
        # a CDPATH-selected same-named directory elsewhere. (Fibery #209.)
        CDPATH= cd -P -- "${SAFE_GATE_MISE_CD}" 2>/dev/null || {
          safe_gate_mise_infra_refuse "cannot enter the -C directory '${SAFE_GATE_MISE_CD}' to scan from the same place mise runs"
          exit 100
        }
      fi
      safe_gate_mise_apply_overlay "$SAFE_GATE_MISE_OVERLAY" || {
        safe_gate_mise_infra_refuse "cannot apply the mise environment (malformed value transport)"
        exit 100
      }
      SAFE_GATE_NO_EXEC=1
      SAFE_GATE_SOCKET_COMMAND_CONSENT="$1"
      export -n SAFE_GATE_SOCKET_COMMAND_CONSENT
      shift
      safe_gate_dispatch "$@"
    ) || return $?
    # The inner script-hold gate ran in a subshell (audit/confirmation only):
    # propagate the operator's ignore-scripts hold into the outer mise delegate
    # when the command is a plain script-hold verb (no --help, no confirmed CLI
    # widening).
    if [[ "${cmd[0]}" == "npm" ]]; then
      safe_gate_nopt_parse "${cmd[@]:1}"
      local inner_sub="${SAFE_GATE_NOPT_REMAIN[0]-}"
      if (( ! SAFE_GATE_NOPT_USAGE && ${#SAFE_GATE_NOPT_SCRIPT_WIDEN[@]} == 0 )) \
         && [[ "$(safe_gate_npm_subcommand_class "${inner_sub}" 2>/dev/null || true)" == "script-hold" ]]; then
        SAFE_GATE_MISE_NPM_SCRIPT_HOLD="${inner_sub}"
      fi
    fi
  fi
  return 0
}

# Display-only and no-install invocations: mise prints help/version or
# reports a plan and installs nothing, so gating them blocked a read-only
# command (delta-1 finding N3) — and blocking `--help` hides the very hints
# the refusals point at. Scanned before `--` only: flags after it belong to
# the inner command.
safe_gate_mise_is_noop_invocation() {
  local sub="$1"
  shift
  local arg
  for arg in "$@"; do
    [[ "$arg" == "--" ]] && break
    case "$arg" in
      -h|--help|-V|--version) return 0 ;;
      -n|--dry-run|--dry-run-code|-n=*|--dry-run=*|--dry-run-code=*)
        case "$sub" in
          install|i|upgrade|up|use|u) return 0 ;;
        esac
        ;;
    esac
  done
  return 1
}

safe_gate_mise() {
  local -a args=("$@")
  local i=0 subcommand="" subidx=-1 arg base
  SAFE_GATE_MISE_CTX=()
  SAFE_GATE_MISE_OVERLAY=""
  SAFE_GATE_MISE_CD=""
  # The row snapshot is per invocation: context flags parsed below
  # change which configuration it must describe.
  SAFE_GATE_MISE_ROWS=""
  SAFE_GATE_MISE_ROWS_LOADED=0
  # Exact top-level table from `mise --help` (2026.7): value flags consume,
  # switches step over, anything else fails closed — including unknown
  # equals-forms (a blanket -*=* accept violated the fail-closed contract).
  local gval='-C|--cd|-E|--env|-j|--jobs|--output|--log-level'
  local gbool='-q|--quiet|-v|--verbose|-vv|-y|--yes|--no-config|--no-env|--no-hooks|--raw|--locked|--silent|--debug|--trace|-V|--version|-h|--help'
  while (( i < ${#args[@]} )); do
    arg="${args[$i]}"
    case "$arg" in
      -*)
        base="${arg%%=*}"
        # Counted verbosity (-vvv) is legal mise (delta-1 finding 10).
        if [[ "$arg" =~ ^-v+$ ]]; then
          i=$((i + 1))
          continue
        fi
        if [[ "$arg" == *=* ]]; then
          if safe_gate_alt_match "$base" "$gval"; then
            safe_gate_mise_record_ctx "" "$base" "${arg#*=}"
            i=$((i + 1))
            continue
          fi
          safe_gate_err "safe: BLOCKED mise — unrecognized leading flag '${base}' hides the subcommand; details: safe explain"
          return 100
        fi
        if safe_gate_alt_match "$arg" "$gval"; then
          if (( i + 1 >= ${#args[@]} )); then
            safe_gate_err "safe: BLOCKED mise — flag '${arg}' is missing its value; details: safe explain"
            return 100
          fi
          safe_gate_mise_record_ctx "" "$arg" "${args[$((i + 1))]}"
          i=$((i + 2))
          continue
        fi
        if safe_gate_alt_match "$arg" "$gbool"; then
          # Config/env-disabling switches change what every helper query
          # sees: they must travel with the context or safe enumerates and
          # audits a configuration the delegate never loads (delta-1
          # findings 6/8).
          case "$arg" in
            --no-config|--no-env|--no-hooks) SAFE_GATE_MISE_CTX+=("$arg") ;;
            # A LEADING global help prints and installs nothing —
            # `mise --help install npm:x` exits 0 with help — but the
            # subcommand scan never saw it, so the install gate ran and
            # could block a display-only command (delta-2 finding F5).
            # --version does NOT get this treatment: verified against mise
            # 2026.7.16, `mise --version install npm:cowsay@1.6.0` still
            # installs, so early-delegating it was an unaudited bypass
            # (delta-3 finding F5). With no subcommand it falls through to
            # the no-subcommand delegate below anyway.
            -h|--help)
              safe_gate_exec_real mise "$@"
              return $?
              ;;
          esac
          i=$((i + 1))
          continue
        fi
        safe_gate_err "safe: BLOCKED mise — unrecognized leading flag '${arg}' hides the subcommand (rewrite as --flag=value); details: safe explain"
        return 100
        ;;
      *)
        subcommand="$arg"
        subidx=$i
        break
        ;;
    esac
  done

  if [[ -z "$subcommand" ]]; then
    safe_gate_exec_real mise "$@"
    return $?
  fi

  # Top-level -C/-E context carries into the gated subcommand's preflight
  # and env derivation; the subcommand parser appends its own.
  local -a rest=("${args[@]:$((subidx + 1))}")

  if safe_gate_mise_is_noop_invocation "$subcommand" ${rest[@]+"${rest[@]}"}; then
    safe_gate_exec_real mise "$@"
    return $?
  fi

  local SAFE_GATE_MISE_NPM_SCRIPT_HOLD=""
  case "$subcommand" in
    install|i)
      safe_gate_mise_gate_install install ${rest[@]+"${rest[@]}"} || return $?
      ;;
    upgrade|up)
      safe_gate_mise_gate_install upgrade ${rest[@]+"${rest[@]}"} || return $?
      ;;
    use|u)
      safe_gate_mise_gate_use ${rest[@]+"${rest[@]}"} || return $?
      ;;
    exec|x)
      safe_gate_mise_gate_exec ${rest[@]+"${rest[@]}"} || return $?
      ;;
  esac

  # The inner gate ran in a subshell (audit only, exec suppressed): its env
  # scrub died there. The scrub must happen HERE, in the process that execs
  # mise, or inherited script-policy env reaches mise's managed npm intact
  # (delta-2 finding F3).
  safe_gate_npm_scrub_script_env
  [[ -n "${SAFE_GATE_MISE_NPM_SCRIPT_HOLD}" ]] && safe_gate_npm_apply_script_hold "${SAFE_GATE_MISE_NPM_SCRIPT_HOLD}"
  safe_gate_exec_real mise "$@"
}

# The roots the dispatcher assigned (ticket 1682, B2). A dispatcher that read no roots record (the one of an earlier release, in the few renames between the library of this release being written and
# its own) assigned no root: the entry points of the gate refuse on one final line, cleanly, and say what to do. Sourcing the library never exits: only an entry point does.
safe_gate_roots_check() {
  # Every root name this library reads (SAFE_ROOT_HOME, _DATA, _RUN_CONFIG, _RUN_DATA) must have been ASSIGNED by a dispatcher that read a record: a name that is unset or empty, or that carries
  # the export attribute (the programs of this release never export a root, and safe_roots_load unsets a name before it assigns it), came from the caller's environment, which a dispatcher
  # of an earlier release does not clear: the library refuses rather than serve a store the caller named.
  local _root_name _root_decl _root_flags _root_unassigned=0
  for _root_name in SAFE_ROOT_HOME SAFE_ROOT_DATA SAFE_ROOT_RUN_CONFIG SAFE_ROOT_RUN_DATA; do
    [[ -n "${!_root_name:-}" ]] || { _root_unassigned=1; break; }
    _root_decl="$(declare -p "$_root_name" 2>/dev/null)" || { _root_unassigned=1; break; }
    read -r _ _root_flags _ <<<"$_root_decl"   # the attribute flags of `declare -p` ("--", "-x", "-rx"): only the flags are read, a path with an x in it is not an export
    [[ "$_root_flags" != *x* ]] || { _root_unassigned=1; break; }
  done
  if (( _root_unassigned )); then
    printf 'safe: BLOCKED — safe is being upgraded: this dispatcher has not read the roots record that the library installed beside it needs; retry in a moment, and re-run install.sh at your terminal if it lasts\n' >&2
    exit 100
  fi
}
safe_gate_main() {
  safe_gate_roots_check
  safe_gate_mirror_stderr
  local SAFE_GATE_SOCKET_COMMAND_CONSENT=0
  export -n SAFE_GATE_SOCKET_COMMAND_CONSENT
  # The consent channel and its recursion guard are the gate's own per-command
  # state; an inherited/exported value must never reach the audit (F1 review,
  # 2026-09-22 — a forged grant would skip the operator ask). The transient
  # env-prefix the consent re-run uses is applied at the call site, after this
  # scrub, so the granted value still reaches exactly one re-audit.
  unset SAFE_GATE_SOCKET_CONSENT_GIVEN SAFE_GATE_CONSENT_RECURSION
  # The BLOCK-override result channel is set per audit call, never inherited.
  unset SAFE_GATE_RESULT_OUT SAFE_GATE_AUDIT_RESULT_OUT
  safe_gate_dispatch "$@"
}

# Also used in a subshell by safe install after its own package audits: that
# internal continuation shares this command's consent without exporting it to
# wrappers or child install scripts. Every external entry calls main and resets.
safe_gate_dispatch() {
  safe_gate_roots_check
  local tool="${1:-}"
  shift || true

  # This body is a port of code written for a shell without errexit; a bare
  # `[[ ... ]] &&` test returning false must not abort the gate. Disable it
  # for the routing logic (the caller restores its own shell options).
  set +e

  [[ -n "${tool}" ]] || {
    safe_gate_err "safe: gate: missing tool name"
    return 2
  }

  # No re-entry guard by design: recursion cannot loop (safe_gate_exec_real
  # only ever execs a real binary — a resolved non-wrapper path, or the real
  # mise behind an accepted mise shim, never the shim itself), and child
  # processes that invoke a wrapped tool SHOULD be gated — an env-var skip
  # switch would be both a forgeable bypass and a coverage hole for lifecycle
  # scripts.
  case "${tool}" in
    npm|pnpm|bun) safe_gate_npm_like "${tool}" "$@" ;;
    pnpx) safe_gate_pnpx "$@" ;;
    yarn) safe_gate_yarn "$@" ;;
    pip|pip3) safe_gate_pip_like "${tool}" "$@" ;;
    uv) safe_gate_uv "$@" ;;
    cargo) safe_gate_cargo "$@" ;;
    go) safe_gate_go "$@" ;;
    composer) safe_gate_composer "$@" ;;
    mise) safe_gate_mise "$@" ;;
    *)
      # Fail closed: a wrapper exists for a tool this library has no routing
      # table for, so nothing can vouch for the command.
      safe_gate_err "safe: BLOCKED ${tool} — safe gate has no routing table for '${tool}'; to allow: ask the operator to remove the stale wrapper or update safe; details: safe explain"
      return 100
      ;;
  esac
}
