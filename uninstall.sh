#!/usr/bin/bash -p
set -euo pipefail

# The installer protects itself as far as a script can: started as `./uninstall.sh` its interpreter is the absolute `bash -p` of the first line; started any other way without `-p` (`bash uninstall.sh`: the
# caller's bash, which has already read BASH_ENV), it starts itself again under the system bash, which imports no exported function and ignores SHELLOPTS. What a re-start cannot undo is a BASH_ENV
# file that already ran. Started under `-p` already, there is nothing to do.
if [[ "$-" != *p* ]]; then
  for _safe_bash in /usr/bin/bash /bin/bash; do
    [[ -x "$_safe_bash" && ! -d "$_safe_bash" ]] && exec "$_safe_bash" --norc --noprofile -p "${BASH_SOURCE[0]}" "$@"
  done
  printf '%s: no bash in /usr/bin or /bin: install the distribution'"'"'s bash package, then rerun\n' "${BASH_SOURCE[0]##*/}" >&2
  exit 1
fi

# The uninstaller runs under the system directories too (see install.sh): what it removes is decided by safe's own tools, not by a program first on the caller's PATH.
SAFE_CALLER_PATH="${PATH-}"
SAFE_SYSTEM_PATH=/usr/bin:/bin
PATH="$SAFE_SYSTEM_PATH"
export PATH
safe_caller_path() { printf -v "$1" '%s' "${SAFE_CALLER_PATH-${PATH-}}"; }

# BEGIN script-dir (the same text in install.sh and uninstall.sh; tests/contract/drift.sh holds the two copies identical)
# The directory of this script, for every form of the call: a path, a bare `bash <script>` with no slash, and a link to the script, resolved with the system's readlink (tickets 2940, 2950).
# It runs before the start tools are checked, so everything but that readlink is a builtin. The directory goes into the variable named by $1.
script_dir_into() {
  local _sd_src="${BASH_SOURCE[0]}" _sd_rest="${SAFE_SYSTEM_PATH}:" _sd_resolved="" _sd_dir=""
  if [[ -L "$_sd_src" ]]; then
    while [[ -n "$_sd_rest" ]]; do
      _sd_dir="${_sd_rest%%:*}"
      _sd_rest="${_sd_rest#*:}"
      [[ -n "$_sd_dir" && -x "$_sd_dir/readlink" && ! -d "$_sd_dir/readlink" ]] || continue
      _sd_resolved="$("$_sd_dir/readlink" -f -- "$_sd_src" 2>/dev/null || true)"
      break
    done
    [[ -z "$_sd_resolved" ]] || _sd_src="$_sd_resolved"
  fi
  if [[ "$_sd_src" == */* ]]; then
    _sd_dir="${_sd_src%/*}"
    printf -v "$1" '%s' "${_sd_dir:-/}"
  else
    printf -v "$1" '%s' .
  fi
}
# END script-dir

ARG_HOME="" ARG_BIN="" ARG_CONFIG="" ARG_DATA="" ARG_COMPLETIONS="" ARG_ZSHRC="" ARG_CACHE=""
ARG_SKILL_DIRS=()

REMOVE_CONFIG=0
REMOVE_FLAG=""
REMOVE_SOURCE=0

# BEGIN roots-layout (the same text in install.sh and uninstall.sh; tests/contract/drift.sh holds the two copies identical)
# The layout this run works on (ticket 1682, B2): the roots come from ARGUMENTS and from the passwd home of the user running this script, never from the environment. A caller's HOME
# that is not that passwd home is refused unless --home-dir names the home; a root variable that is set and EQUALS what is chosen has no effect (the release updater of older releases
# passes them), one that differs is refused. The record `safe-roots` beside the dispatcher is what the programs read.
ROOT_KEYS=(home config data bin completions cache zshrc)
# The passwd home of this user, as the dispatcher's report (safe_roots_json) reads it: /etc/passwd first (builtins only), then the name service (getent) for a user it holds (systemd-homed, LDAP).
roots_passwd_home() {
  local n x uid rest h line
  if [[ -r /etc/passwd ]]; then
    while IFS=: read -r n x uid rest; do [[ "$uid" == "$UID" ]] && { IFS=: read -r _ _ h _ <<<"$rest"; printf '%s' "$h"; return 0; }; done < /etc/passwd
  fi
  line="$(getent passwd "$UID" 2>/dev/null)" || line=""
  IFS=: read -r n x uid _ _ h _ <<<"$line" || true
  printf '%s' "$h"
}
safe_installer_passwd_home() { roots_passwd_home; }
roots_refuse() { err "$*"; exit 100; }
roots_abs() { # $1 option name, $2 value -> the value without trailing slashes, or a refusal
  local v="$2"
  [[ "$v" == /* && "$v" != *[[:cntrl:]]* ]] || roots_refuse "refused: $1 needs an absolute path without control characters, got '$2'"
  while [[ "$v" == */ && "$v" != / ]]; do v="${v%/}"; done
  printf '%s' "$v"
}
roots_same() { [[ "$(realpath -m -- "$1")" == "$(realpath -m -- "$2")" ]]; }
# Parse a record into REC_<key>; returns 1 for anything that is not a whole, absolute, schema-1 record (the installer is the way out of a broken one).
roots_parse_record() {
  local file="$1" line key val first=1 k seen=" " content="" LC_ALL=C _nul=""
  for k in "${ROOT_KEYS[@]}"; do printf -v "REC_$k" '%s' ""; done
  [[ -f "$file" && ! -L "$file" && -r "$file" ]] || return 1
  # what the readers read and nothing else: the bound of 4096 bytes and no NUL byte (a record the programs refuse cannot be "readable" here)
  IFS= read -r -d '' -N 4097 content < "$file" || true
  (( ${#content} <= 4096 )) || return 1
  if IFS= read -r -d '' _nul < "$file"; then return 1; fi
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ "$line" != *$'\r'* ]] || return 1
    [[ -z "$line" || "$line" == '#'* ]] && continue
    [[ "$line" == *=* ]] || return 1
    key="${line%%=*}"; val="${line#*=}"
    if (( first )); then first=0; [[ "$key" == schema && "$val" == 1 ]] || return 1; continue; fi
    [[ " ${ROOT_KEYS[*]} " == *" $key "* && "$val" == /* && "$seen" != *" $key "* ]] || return 1
    while [[ "$val" == */ && "$val" != / ]]; do val="${val%/}"; done   # a root read from a record is spelled as an argument is (roots_abs): a trailing slash would make rm -rf follow a link
    seen+="$key "; printf -v "REC_$key" '%s' "$val"
  done < "$file"
  for k in "${ROOT_KEYS[@]}"; do [[ "$seen" == *" $k "* ]] || return 1; done
}
roots_operator_terminal() { [[ -t 0 && -z "${CODEX_THREAD_ID:-}" && -z "${CODEX_CI:-}" && -z "${CLAUDECODE:-}" && -z "${OPENCODE:-}" ]]; }
# $1 what differs (one line). At an operator terminal: a typed confirmation that names the old and the new roots; anywhere else: 102.
roots_confirm() {
  local old="$1" new="$2" reply=""
  # --print-record only prints (it writes nothing): the confirmation an install of these roots would need is said, not asked
  if (( ${PRINT_RECORD:-0} )); then printf 'safe: note: installing these roots over this installation (%s -> %s) would need the typed confirmation at an operator terminal\n' "$old" "$new" >&2; return 0; fi
  if ! roots_operator_terminal || [[ ! -r /dev/tty ]]; then
    err "refused: the roots differ from this installation's ($old -> $new); nothing was moved. Re-run at your terminal to confirm the change"
    exit 102
  fi
  printf '%s\n  old: %s\n  new: %s\nNothing is moved or copied: the stores stay where they are. Type "change roots" to proceed: ' \
    "safe: the roots of this installation would change" "$old" "$new" >/dev/tty
  IFS= read -r reply </dev/tty || reply=""
  [[ "$reply" == "change roots" ]] || { err "refused: not confirmed; nothing was changed"; exit 102; }
}
roots_describe() { local k out="" v; for k in "${ROOT_KEYS[@]}"; do v="ROOT_$k"; out+="${out:+ }$k=${!v}"; done; printf '%s' "$out"; }
# A root that is safe's own: --purge and --all remove config, data and cache with everything in them, so a root that is `/`, the home, an ancestor of the home, or that is or contains another
# root (the bin directory, the completions directory, the directory of the .zshrc, or one another) is refused: someone reads `--config-dir` as "the .config directory".
roots_inside() { local a b; a="$(realpath -m -- "$1")"; b="$(realpath -m -- "$2")"; [[ "$a" == "$b"/* ]]; }
roots_check_own() {
  local key v other ov
  for key in config data cache; do
    v="ROOT_$key"; v="${!v}"
    if [[ "$(realpath -m -- "$v")" == / ]] || roots_same "$v" "$ROOT_home" || roots_inside "$ROOT_home" "$v"; then
      roots_refuse "refused: the $key root $v is not a directory of safe's own (it is /, the home or an ancestor of the home): --purge and --all remove it with everything in it; name a directory made for safe, such as $ROOT_home/.config/safe"
    fi
    for other in bin completions zshrc config data cache; do
      [[ "$other" != "$key" ]] || continue
      ov="ROOT_$other"; ov="${!ov}"; [[ "$other" != zshrc ]] || ov="$(dirname -- "$ov")"
      if roots_same "$v" "$ov" || roots_inside "$ov" "$v"; then
        roots_refuse "refused: the $key root $v is not a directory of safe's own (it is or contains the $other root $ov): --purge and --all remove it with everything in it; give each root a directory of its own"
      fi
    done
  done
}
# A record that is there and cannot be read: the roots of that installation are unknown (never a fallback to the defaults).
roots_record_present() { [[ -e "$1" || -L "$1" ]]; }
# roots_define <install|uninstall>: reads ARG_HOME ARG_BIN ARG_CONFIG ARG_DATA ARG_COMPLETIONS ARG_ZSHRC ARG_CACHE (empty when not given), sets ROOT_<key>.
roots_define() {
  local mode="$1" k v w name want pair existing_bin differs="" dfl_home
  PW_HOME="$(safe_installer_passwd_home)"
  [[ "$PW_HOME" == /* ]] || roots_refuse "refused: the passwd home of this user cannot be read"
  if [[ -z "$ARG_HOME" && -n "${HOME-}" ]] && ! roots_same "$HOME" "$PW_HOME"; then
    roots_refuse "refused: HOME is $HOME, not the passwd home $PW_HOME, and --home-dir names no home: HOME decides nothing here; give --home-dir (and the other roots) as arguments"
  fi
  ROOT_home="${ARG_HOME:-$PW_HOME}"
  existing_bin="${ARG_BIN:-$ROOT_home/.local/bin}"
  BROKEN_RECORD=0
  if roots_record_present "$existing_bin/safe-roots" && ! roots_parse_record "$existing_bin/safe-roots"; then BROKEN_RECORD=1; fi
  if [[ "$mode" == uninstall ]] && (( BROKEN_RECORD )) && { [[ -z "$ARG_HOME" || -z "$ARG_BIN" || -z "$ARG_CONFIG" || -z "$ARG_DATA" || -z "$ARG_COMPLETIONS" || -z "$ARG_ZSHRC" || -z "$ARG_CACHE" ]]; }; then
    roots_refuse "refused: the roots record $existing_bin/safe-roots is there and cannot be read, so the roots of this installation are unknown and nothing is guessed; nothing was removed. Give every root as an argument: --home-dir, --bin-dir, --config-dir, --data-dir, --completions-dir, --cache-dir and --zshrc"
  fi
  if [[ "$mode" == uninstall ]] && roots_parse_record "$existing_bin/safe-roots"; then
    ROOT_config="${ARG_CONFIG:-$REC_config}"; ROOT_data="${ARG_DATA:-$REC_data}"; ROOT_completions="${ARG_COMPLETIONS:-$REC_completions}"
    ROOT_cache="${ARG_CACHE:-$REC_cache}"; ROOT_zshrc="${ARG_ZSHRC:-$REC_zshrc}"; ROOT_home="${ARG_HOME:-$REC_home}"
  else
    ROOT_config="${ARG_CONFIG:-$ROOT_home/.config/safe}"; ROOT_data="${ARG_DATA:-$ROOT_home/.local/share/safe}"
    ROOT_completions="${ARG_COMPLETIONS:-$ROOT_home/.local/share/zsh/site-functions}"; ROOT_cache="${ARG_CACHE:-$ROOT_home/.cache/safe}"; ROOT_zshrc="${ARG_ZSHRC:-$ROOT_home/.zshrc}"
  fi
  ROOT_bin="$existing_bin"
  for pair in "SAFE_BIN_DIR:$ROOT_bin" "SAFE_CONFIG_DIR:$ROOT_config" "SAFE_DATA_DIR:$ROOT_data" "SAFE_RUN_CONFIG_DIR:$ROOT_config/run" "SAFE_RUN_DATA_DIR:$ROOT_data/run" \
              "SAFE_AUDIT_CONFIG_DIR:$ROOT_config/audit" "SAFE_AUDIT_DATA_DIR:$ROOT_data/audit" "SAFE_ZSH_COMPLETION_DIR:$ROOT_completions" "SAFE_ZSHRC:$ROOT_zshrc"; do
    name="${pair%%:*}"; want="${pair#*:}"; v="${!name-}"
    [[ -n "$v" ]] || continue
    roots_same "$v" "$want" || roots_refuse "refused: $name=$v is set and differs from the root chosen here ($want); the environment names no root: give --bin-dir, --config-dir, --data-dir, --completions-dir, --zshrc, --home-dir as arguments, or unset $name"
  done
  # the list of agent skill directories: the variable of the earlier releases, one that differs from the list this run uses is refused (it moved where links are written in the home)
  if [[ -n "${SAFE_AGENT_SKILL_DIRS-}" ]]; then
    local -a want_dirs=() have_dirs=(); local i same=1
    if (( ${#ARG_SKILL_DIRS[@]} )); then want_dirs=("${ARG_SKILL_DIRS[@]}"); else want_dirs=("$ROOT_home/.claude/skills" "$ROOT_home/.codex/skills"); fi
    IFS=':' read -r -a have_dirs <<<"$SAFE_AGENT_SKILL_DIRS"
    (( ${#have_dirs[@]} == ${#want_dirs[@]} )) || same=0
    if (( same )); then for i in "${!want_dirs[@]}"; do roots_same "${have_dirs[$i]}" "${want_dirs[$i]}" || same=0; done; fi
    (( same )) || roots_refuse "refused: SAFE_AGENT_SKILL_DIRS=$SAFE_AGENT_SKILL_DIRS is set and differs from the skill directories chosen here (${want_dirs[*]}); the environment names no root: give --agent-skill-dir as arguments, or unset SAFE_AGENT_SKILL_DIRS"
  fi
  if (( ${REMOVE_CONFIG-1} )); then roots_check_own; fi
  if [[ "$mode" == install ]] && (( BROKEN_RECORD )); then
    roots_confirm "the record $ROOT_bin/safe-roots is there and cannot be read: the roots of that installation are unknown" "$(roots_describe)"
  fi
  # An installation that is there already: its record, or a dispatcher with no record (an installation of an earlier release). The roots may only change at an operator terminal.
  if (( BROKEN_RECORD )); then
    :
  elif roots_parse_record "$ROOT_bin/safe-roots"; then
    for k in "${ROOT_KEYS[@]}"; do v="ROOT_$k"; w="REC_$k"; roots_same "${!v}" "${!w}" || differs+="$k "; done
    [[ -z "$differs" ]] || { local old="" k2; for k2 in "${ROOT_KEYS[@]}"; do w="REC_$k2"; old+="${old:+ }$k2=${!w}"; done; roots_confirm "$old" "$(roots_describe)"; }
  elif [[ -e "$ROOT_bin/safe" || -L "$ROOT_bin/safe" ]]; then
    dfl_home="$PW_HOME"
    for k in home config data completions cache zshrc; do
      case "$k" in
        home) want="$dfl_home" ;; config) want="$dfl_home/.config/safe" ;; data) want="$dfl_home/.local/share/safe" ;;
        completions) want="$dfl_home/.local/share/zsh/site-functions" ;; cache) want="$dfl_home/.cache/safe" ;; zshrc) want="$dfl_home/.zshrc" ;;
      esac
      v="ROOT_$k"; roots_same "${!v}" "$want" || differs+="$k "
    done
    roots_same "$ROOT_bin" "$PW_HOME/.local/bin" || differs+="bin "
    [[ -z "$differs" ]] || roots_confirm "the defaults of the passwd home $PW_HOME (a dispatcher with no record is installed in $ROOT_bin)" "$(roots_describe)"
  fi
}
roots_record_text() { local k v; printf 'schema=1\n'; for k in "${ROOT_KEYS[@]}"; do v="ROOT_$k"; printf '%s=%s\n' "$k" "${!v}"; done; }
# END roots-layout

info() { printf '\033[36muninstall:\033[0m %s\n' "$*" >&2; }
warn() { printf '\033[33muninstall:\033[0m %s\n' "$*" >&2; }
err() { printf '\033[31muninstall:\033[0m %s\n' "$*" >&2; }

usage() {
  cat <<'EOF'
usage: ./uninstall.sh [--all|--purge] [--home-dir D] [--bin-dir D] [--config-dir D] [--data-dir D] [--completions-dir D] [--zshrc F] [--cache-dir D] [--agent-skill-dir D]...

Default removes binaries and completions, preserving config and data. The roots are read from the record `safe-roots` beside the dispatcher
(or the passwd home's defaults); another layout is given as arguments, never by environment variables or HOME.
EOF
}

zshrc_quote() { printf "'%s'" "${1//\'/\'\\\'\'}"; }   # the same text install.sh writes
strip_zshrc_line() {
  local target="$1" line="$2"
  [[ -f "$target" ]] || return 0
  local tmp status
  tmp=$(mktemp)
  if grep -Fvx "$line" "$target" > "$tmp"; then
    :
  else
    status=$?
    if [[ "$status" -gt 1 ]]; then
      rm -f "$tmp"
      return "$status"
    fi
  fi
  if cat "$tmp" > "$target"; then
    rm -f "$tmp"
  else
    status=$?
    rm -f "$tmp"
    return "$status"
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --all)
      REMOVE_CONFIG=1
      REMOVE_FLAG="--all"
      ;;
    --purge)
      REMOVE_CONFIG=1
      REMOVE_FLAG="--purge"
      REMOVE_SOURCE=1
      ;;
    --home-dir|--bin-dir|--config-dir|--data-dir|--completions-dir|--zshrc|--cache-dir|--agent-skill-dir)
      [[ $# -ge 2 ]] || { usage >&2; exit 2; }
      case "$1" in
        --home-dir) ARG_HOME="$(roots_abs "$1" "$2")" ;;
        --bin-dir) ARG_BIN="$(roots_abs "$1" "$2")" ;;
        --config-dir) ARG_CONFIG="$(roots_abs "$1" "$2")" ;;
        --data-dir) ARG_DATA="$(roots_abs "$1" "$2")" ;;
        --completions-dir) ARG_COMPLETIONS="$(roots_abs "$1" "$2")" ;;
        --zshrc) ARG_ZSHRC="$(roots_abs "$1" "$2")" ;;
        --cache-dir) ARG_CACHE="$(roots_abs "$1" "$2")" ;;
        --agent-skill-dir) ARG_SKILL_DIRS+=("$(roots_abs "$1" "$2")") ;;
      esac
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      usage >&2
      exit 2
      ;;
  esac
  shift
done

# Every plain tool the uninstaller runs is a row of the tools list (share/tools.list beside this script, or the installed copy), checked with builtins BEFORE anything is removed:
# a half-removed installation is worse than a refusal. It is checked before the roots are read too: the roots' own rules run realpath and dirname, and a missing one must be this
# refusal, not a comparison of two empty answers (ticket 2950). The installed copy is looked for where roots_define will put the bin directory: the argument, or the chosen home's
# default. Refuse before removing anything if no readable tools list can be found (ticket 2940).
script_dir_into _uninstall_dir
_uninstall_bin="$ARG_BIN"
[[ -n "$_uninstall_bin" ]] || _uninstall_bin="${ARG_HOME:-$(safe_installer_passwd_home)}/.local/bin"
_uninstall_list_script="${_uninstall_dir%/}/share/tools.list"
_uninstall_list_installed="$_uninstall_bin/safe-tools.list"
_uninstall_list=""
for _c in "$_uninstall_list_script" "$_uninstall_list_installed"; do
  [[ -f "$_c" && -r "$_c" ]] && { _uninstall_list="$_c"; break; }
done
if [[ -z "$_uninstall_list" ]]; then
  printf 'uninstall: no readable tools list (checked %s and %s): run uninstall.sh from a safe checkout with share/tools.list or restore safe-tools.list in %s; nothing was removed\n' \
    "$_uninstall_list_script" "$_uninstall_list_installed" "$_uninstall_bin" >&2
  exit 1
fi
_missing=""
_uninstall_checked=0
while IFS=$'\t' read -r _t _class _pkg _pkgdeb _when _by _rep; do
  [[ "$_class" == plain && "$_when" == start ]] || continue
  _uninstall_checked=$((_uninstall_checked + 1))
  _found=0
  _sp_rest="${SAFE_SYSTEM_PATH}:"
  while [[ -n "$_sp_rest" ]]; do
    _d="${_sp_rest%%:*}"
    _sp_rest="${_sp_rest#*:}"
    [[ -n "$_d" && -x "$_d/$_t" && ! -d "$_d/$_t" ]] && { _found=1; break; }
  done
  (( _found )) || _missing+=" $_t ($_pkg${_pkgdeb:+, Debian: $_pkgdeb});"
done < "$_uninstall_list"
if (( _uninstall_checked == 0 )); then
  printf 'uninstall: tools list %s has no start-tool entries: run uninstall.sh from a safe checkout with share/tools.list or restore safe-tools.list in %s; nothing was removed\n' \
    "$_uninstall_list" "$_uninstall_bin" >&2
  exit 1
fi
[[ -z "$_missing" ]] || { printf 'uninstall: missing system tools (safe looks for them only in %s):%s install the packages, then rerun; nothing was removed\n' "${SAFE_SYSTEM_PATH//:/ and }" "$_missing" >&2; exit 1; }
unset _uninstall_dir _uninstall_bin _uninstall_list_script _uninstall_list_installed _uninstall_list _c _missing _uninstall_checked _found _sp_rest _d _t _class _pkg _pkgdeb _when _by _rep

# What is removed is what the record names (or the arguments), never what the environment or HOME names; the same rules as install.sh (the roots, the refusals, the confirmation).
roots_define uninstall
# --all and --purge both remove the config, data and cache roots recursively: a root that is not the default of the record's home for its key is listed and typed for, at an operator terminal
# (102 anywhere else), before anything is removed. The default roots are removed unattended, as ever.
if (( REMOVE_CONFIG )) && { ! roots_same "$ROOT_config" "$ROOT_home/.config/safe" || ! roots_same "$ROOT_data" "$ROOT_home/.local/share/safe" || ! roots_same "$ROOT_cache" "$ROOT_home/.cache/safe"; }; then
  _listed="$ROOT_config $ROOT_data $ROOT_cache"
  if ! roots_operator_terminal || [[ ! -r /dev/tty ]]; then
    err "refused: $REMOVE_FLAG would remove these directories recursively, and they are not the defaults of $ROOT_home ($_listed); nothing was removed. Re-run at your terminal to confirm"
    exit 102
  fi
  printf '%s\n' "safe: $REMOVE_FLAG would remove these directories and everything in them:" >/dev/tty
  for _d in "$ROOT_config" "$ROOT_data" "$ROOT_cache"; do printf '  %s\n' "$_d" >/dev/tty; done
  printf 'Type "remove roots" to proceed: ' >/dev/tty
  IFS= read -r _reply </dev/tty || _reply=""
  [[ "$_reply" == "remove roots" ]] || { err "refused: not confirmed; nothing was removed"; exit 102; }
  unset _listed _d _reply
fi
BIN_DIR="$ROOT_bin"
CONFIG_BASE="$ROOT_config"
DATA_BASE="$ROOT_data"
COMPLETION_DIR="$ROOT_completions"
ZSHRC="$ROOT_zshrc"
LEGACY_SAFE_RUN_CONFIG_DIR="$ROOT_home/.config/safe-run"
LEGACY_SAFE_AUDIT_CONFIG_DIR="$ROOT_home/.config/safe-audit"
LEGACY_SAFE_RUN_DATA_DIR="$ROOT_home/.local/share/safe-run"
LEGACY_SAFE_AUDIT_DATA_DIR="$ROOT_home/.local/share/safe-audit"
if [[ -x "$BIN_DIR/safe-run" ]]; then
  if ! "$BIN_DIR/safe-run" unlink >/dev/null 2>&1; then
    warn "safe run unlink failed; PATH may still contain linked runner shims"
  fi
fi

# Runner links install.sh created or adopted, per its manifest. Only a symlink
# that still resolves to safe-run is removed; a file the operator replaced it
# with since is theirs. Runs before safe-run is deleted so the comparison holds.
remove_runner_links() {
  local manifest="$CONFIG_BASE/runner-links" runner target removed=()
  [[ -f "$manifest" ]] || return 0
  while IFS= read -r runner; do
    case "$runner" in npx|bunx|uvx) ;; *) continue ;; esac
    target="$BIN_DIR/$runner"
    if [[ ! -L "$target" || "$(readlink -f -- "$target" 2>/dev/null)" != "$(readlink -f -- "$BIN_DIR/safe-run" 2>/dev/null)" ]]; then
      # Not our link any more, so it stays and the original is not put back over
      # it. Say where that one is: the manifest that listed the runner goes below.
      if [[ -e "$target.original" || -L "$target.original" ]]; then
        warn "left $target.original in place: $target no longer links to safe-run, so the original $runner was not put back — move it to $target yourself, or delete it if you do not need it"
      fi
      continue
    fi
    rm -f -- "$target" && removed+=("$runner")
    # A displaced original (uvx) goes back where uv put it.
    if [[ -f "$target.original" && ! -e "$target" ]]; then
      mv -- "$target.original" "$target"
    fi
  done < "$manifest"
  rm -f -- "$manifest"
  [[ "${#removed[@]}" -eq 0 ]] || info "removed runner links: ${removed[*]}"
}
remove_runner_links

rm -f \
  "$BIN_DIR/safe" \
  "$BIN_DIR/safe-run" \
  "$BIN_DIR/safe-audit" \
  "$BIN_DIR/safe-core" \
  "$BIN_DIR/safe-install" \
  "$BIN_DIR/safe-npx" \
  "$BIN_DIR/safe-bunx" \
  "$BIN_DIR/safe-uvx" \
  "$BIN_DIR/safe-pipx-run"
rm -f "$COMPLETION_DIR/_safe"
rm -f "$LEGACY_SAFE_RUN_CONFIG_DIR/completions/_safe-install"
info "removed binaries and zsh completions"

# Only files we generated: a regular (never symlinked) file whose second line
# is EXACTLY our per-tool marker. Anything else belongs to somebody else and
# stays (PR#30 review finding 5).
gate_wrapper_marked() {
  local path="$1" tool="$2"
  [[ -f "$path" && ! -L "$path" ]] || return 1
  # Byte-stream comparison, never a command substitution: these paths hold
  # arbitrary foreign executables, and capturing an ELF second line into a
  # shell variable made bash emit "ignored null byte in input" warnings from
  # status/doctor/install (PR#30 round regression R1). Same exact whole-line
  # test, no capture.
  LC_ALL=C sed -n '2p' -- "$path" 2>/dev/null \
    | LC_ALL=C grep -qxF -- "# safe-gate-wrapper v1 tool=${tool}"
}

# Whether $1 is one of safe's wrappers, by the gate's own rule and reading (safe_gate_is_wrapper in lib/gate-lib.sh, ticket 2938): the marker in the first two lines, read with
# builtins, at most 4096 bytes, up to a NUL. Returns 0 = wrapper; 1 = not a wrapper (absent, a directory, no marker, or an execute-only program: a script that cannot be read
# cannot run, so that is no wrapper); 2 = could not be read, so nothing is known. tests/contract/wrapper_detect_parity.sh holds the copies to one answer.
uninstall_is_wrapper() {
  local path="$1" LC_ALL=C buf="" fd="" rc=0
  [[ -n "$path" && -e "$path" && ! -d "$path" ]] || return 1
  if [[ -f "$path" && -x "$path" && ! -r "$path" ]]; then return 1; fi
  if ! { exec {fd}< "$path"; } 2>/dev/null; then return 2; fi
  IFS= read -r -d '' -n 4096 -u "$fd" buf 2>/dev/null || rc=$?
  exec {fd}<&-
  (( rc <= 1 )) || return 2
  # bash gives a failed read the status of the end of the file and no bytes: a file that holds bytes and gave none was not read
  if (( rc == 1 )) && [[ -z "$buf" && -s "$path" ]]; then return 2; fi
  [[ "${buf%%$'\n'*}" != *'# safe-gate-wrapper'* ]] || return 0
  [[ "$buf" == *$'\n'* ]] || return 1
  buf="${buf#*$'\n'}"
  [[ "${buf%%$'\n'*}" == *'# safe-gate-wrapper'* ]]
}

# First executable mise on PATH that is not one of our wrappers, accepted
# only when found through an absolute PATH entry (ticket 2890; same rule as
# safe_gate_resolve_manager in lib/gate-lib.sh, ticket 2888). Every entry of
# the caller's PATH is read as a shell reads it — an empty entry (first,
# middle, last, or an empty PATH) means the current directory — and without
# a command substitution so a trailing newline in the last entry is kept as
# part of that entry's name rather than turned into an empty entry.
# Writes the resolved path into the variable named by $1 (empty otherwise).
# Returns: 0 = found through an absolute entry; 1 = none found; 2 = first
# non-wrapper mise came through an empty or relative entry; 3 = a candidate
# could not be read (ticket 2950), its path in the variable, for the line that
# names it. Neither 2 nor 3 goes on to a later candidate.
resolve_real_mise() {
  local _rm_out="$1" _rm_dir _rm_candidate _rm_rest="" _rm_rc
  printf -v "$_rm_out" '%s' ""

  safe_caller_path _rm_rest
  _rm_rest="${_rm_rest}:"
  while [[ -n "$_rm_rest" ]]; do
    _rm_dir="${_rm_rest%%:*}"
    _rm_rest="${_rm_rest#*:}"
    [[ -n "$_rm_dir" ]] || _rm_dir="."
    _rm_candidate="${_rm_dir%/}/mise"
    [[ -f "$_rm_candidate" && -x "$_rm_candidate" ]] || continue
    _rm_rc=0
    uninstall_is_wrapper "$_rm_candidate" || _rm_rc=$?
    (( _rm_rc != 0 )) || continue
    if (( _rm_rc != 1 )); then
      printf -v "$_rm_out" '%s' "$_rm_candidate"
      return 3
    fi
    [[ "$_rm_candidate" == /* ]] || return 2
    printf -v "$_rm_out" '%s' "$_rm_candidate"
    return 0
  done
  return 1
}

# Install binds mise's shims to our mise wrapper (install.sh
# normalize_mise_shims), so deleting that wrapper without putting them back
# leaves EVERY mise-managed tool — node and java included, not just the gated
# ones — a dangling symlink until the operator thinks to run `mise reshim`.
# Removing the gate must never uninstall the tools it was gating: this is the
# shim-fleet twin of the <tool>.original restore below. Runs BEFORE the wrapper
# is removed, because identifying the shims bound to it needs it on disk.
restore_mise_shims() {
  local wrapper="$BIN_DIR/mise"
  local shims_dir="${MISE_DATA_DIR:-$ROOT_home/.local/share/mise}/shims"
  local shim real_mise="" repointed=0 foreign=0
  local -a bound=()

  [[ -d "$shims_dir" ]] || return 0
  # Not our wrapper: the removal loop will not touch it either, so its shims
  # are nobody's business here.
  gate_wrapper_marked "$wrapper" mise || return 0

  while IFS= read -r -d '' shim; do
    if [[ ! -L "$shim" ]]; then
      foreign=$((foreign + 1))
      continue
    fi
    [[ "$shim" -ef "$wrapper" ]] || continue
    bound+=("$shim")
  done < <(find "$shims_dir" -mindepth 1 -maxdepth 1 -print0 2>/dev/null)

  [[ "${#bound[@]}" -gt 0 ]] || return 0

  local resolve_rc=0
  resolve_real_mise real_mise || resolve_rc=$?
  if (( resolve_rc == 2 )); then
    warn "a version manager found through a relative PATH entry (mise): ${#bound[@]} mise shims in $shims_dir left as they are (still point at the wrapper being removed) — put the manager's directory on PATH as an absolute entry before any empty or relative one, then run 'mise reshim' to rebuild them"
    return 0
  fi
  if (( resolve_rc == 3 )); then
    # As a shell word: no byte of the path acts on the terminal.
    printf -v real_mise '%q' "$real_mise"
    warn "$real_mise could not be read, so safe cannot tell its own wrapper from the real mise: ${#bound[@]} mise shims in $shims_dir left as they are (still point at the wrapper being removed) — make that file readable or take its directory out of PATH, then run 'mise reshim' to rebuild them"
    return 0
  fi
  if (( resolve_rc != 0 )) || [[ -z "$real_mise" ]]; then
    # Leave them and say so. A dangling shim is one `mise reshim` from
    # repaired; a deleted one is gone with no signal it ever existed.
    warn "no non-wrapper mise on PATH: ${#bound[@]} mise shims in $shims_dir still point at the wrapper being removed — run 'mise reshim' to rebuild them"
    return 0
  fi

  for shim in "${bound[@]}"; do
    if ln -sfn -- "$real_mise" "$shim"; then
      repointed=$((repointed + 1))
    else
      warn "could not re-point mise shim $shim at $real_mise — run 'mise reshim' to rebuild it"
    fi
  done
  info "mise shims in $shims_dir: $repointed re-pointed at $real_mise, $foreign non-symlink left alone"
}

restore_mise_shims

removed_wrappers=()
restored_originals=()
for tool in npm pnpm pnpx yarn bun pip pip3 uv cargo go composer mise; do
  if gate_wrapper_marked "$BIN_DIR/$tool" "$tool"; then
    rm -f "$BIN_DIR/$tool"
    removed_wrappers+=("$tool")
    # A displaced binary is put back where its owner installed it. Removing the
    # wrapper without this would uninstall the tool itself, not just the gate.
    if [[ -f "$BIN_DIR/$tool.original" && ! -L "$BIN_DIR/$tool.original" ]]; then
      mv -- "$BIN_DIR/$tool.original" "$BIN_DIR/$tool"
      restored_originals+=("$tool")
    fi
  fi
done
rm -f "$CONFIG_BASE/gate-lib.sh" "$BIN_DIR/safe-gate-lib.sh"
rm -f "$CONFIG_BASE/agent-contract.json" "$BIN_DIR/safe-agent-contract.json" "$BIN_DIR/safe-tools.list" "$BIN_DIR/safe-env.list"
# Managed scanner adapter: leaving it behind with safe-audit gone would make
# any host still configured to load it (bunfig, AUBE_SECURITY_SCANNER) fail
# closed on every install until the stale module is diagnosed.
rm -f "$CONFIG_BASE/scanner.mjs" "$BIN_DIR/safe-scanner.mjs"
# Agent skills: the installed copies, and only the harness links that point
# at them (a skill directory or link safe did not create is left alone).
skill_dirs=("$ROOT_home/.claude/skills" "$ROOT_home/.codex/skills")
(( ${#ARG_SKILL_DIRS[@]} == 0 )) || skill_dirs=("${ARG_SKILL_DIRS[@]}")
for skill_dir in "${skill_dirs[@]}"; do
  for link in "$skill_dir"/*; do
    if [[ -L "$link" && "$(readlink -- "$link")" == "$DATA_BASE/skills/"* ]]; then
      rm -f -- "$link"
    fi
  done
done
rm -rf -- "$DATA_BASE/skills"
if [[ "${#removed_wrappers[@]}" -gt 0 ]]; then
  info "removed gate wrappers: ${removed_wrappers[*]}"
fi
if [[ "${#restored_originals[@]}" -gt 0 ]]; then
  info "restored displaced binaries: ${restored_originals[*]}"
fi

if [[ -f "$ZSHRC" ]]; then
  strip_zshrc_line "$ZSHRC" 'source "$HOME/.config/safe/install-wrappers.zsh"'
  strip_zshrc_line "$ZSHRC" "source $(zshrc_quote "$CONFIG_BASE/install-wrappers.zsh")"
  strip_zshrc_line "$ZSHRC" "source \"$CONFIG_BASE/install-wrappers.zsh\""   # the form of the release that wrote the path in double quotes
  strip_zshrc_line "$ZSHRC" "fpath=($(zshrc_quote "$COMPLETION_DIR") \$fpath)"
  strip_zshrc_line "$ZSHRC" "fpath=(\"$COMPLETION_DIR\" \$fpath)"
  strip_zshrc_line "$ZSHRC" 'source ~/.config/safe/install-wrappers.zsh'
  strip_zshrc_line "$ZSHRC" 'fpath=("$HOME/.local/share/zsh/site-functions" $fpath)'
  strip_zshrc_line "$ZSHRC" 'source "$HOME/.config/safe-run/install-wrappers.zsh"'
  strip_zshrc_line "$ZSHRC" 'source ~/.config/safe-run/install-wrappers.zsh'
  strip_zshrc_line "$ZSHRC" 'fpath=("$HOME/.config/safe-run/completions" $fpath)'
  info "removed safe shell activation lines from $ZSHRC"
fi

if (( REMOVE_CONFIG )); then
  rm -rf \
    "$CONFIG_BASE" \
    "$DATA_BASE" \
    "$LEGACY_SAFE_RUN_CONFIG_DIR" \
    "$LEGACY_SAFE_AUDIT_CONFIG_DIR" \
    "$LEGACY_SAFE_RUN_DATA_DIR" \
    "$LEGACY_SAFE_AUDIT_DATA_DIR" \
    "$ROOT_cache"
  info "removed config and data"
fi

if (( REMOVE_SOURCE )) && [[ -f "$ZSHRC" ]]; then
  info "removed source/fpath lines from $ZSHRC"
fi

# The record goes last: until here a dispatcher that reads it finds it (ticket 1682, B2).
rm -f -- "$BIN_DIR/safe-components"
rm -f -- "$BIN_DIR/safe-roots"
