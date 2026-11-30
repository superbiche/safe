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
safe_caller_path() { printf '%s' "$SAFE_CALLER_PATH"; }

BIN_DIR="${SAFE_BIN_DIR:-$HOME/.local/bin}"
CONFIG_BASE="${SAFE_CONFIG_DIR:-$HOME/.config/safe}"
DATA_BASE="${SAFE_DATA_DIR:-$HOME/.local/share/safe}"
COMPLETION_DIR="${SAFE_ZSH_COMPLETION_DIR:-$HOME/.local/share/zsh/site-functions}"
ZSHRC="${SAFE_ZSHRC:-$HOME/.zshrc}"
LEGACY_SAFE_RUN_CONFIG_DIR="${SAFE_RUN_CONFIG_DIR:-$HOME/.config/safe-run}"
LEGACY_SAFE_AUDIT_CONFIG_DIR="${SAFE_AUDIT_CONFIG_DIR:-$HOME/.config/safe-audit}"
LEGACY_SAFE_RUN_DATA_DIR="${SAFE_RUN_DATA_DIR:-$HOME/.local/share/safe-run}"
LEGACY_SAFE_AUDIT_DATA_DIR="${SAFE_AUDIT_DATA_DIR:-$HOME/.local/share/safe-audit}"

# Every plain tool the uninstaller runs is a row of the tools list (share/tools.list beside this script, or the installed copy), checked with builtins BEFORE anything is removed:
# a half-removed installation is worse than a refusal.
_uninstall_list=""
for _c in "${BASH_SOURCE[0]%/*}/share/tools.list" "$BIN_DIR/safe-tools.list"; do [[ -r "$_c" ]] && { _uninstall_list="$_c"; break; }; done
if [[ -n "$_uninstall_list" ]]; then
  _missing=""
  while IFS=$'\t' read -r _t _class _pkg _pkgdeb _when _by _rep; do
    [[ "$_class" == plain && "$_when" == start ]] || continue
    [[ -x "/usr/bin/$_t" && ! -d "/usr/bin/$_t" ]] || [[ -x "/bin/$_t" && ! -d "/bin/$_t" ]] || _missing+=" $_t ($_pkg${_pkgdeb:+, Debian: $_pkgdeb});"
  done < "$_uninstall_list"
  [[ -z "$_missing" ]] || { printf 'uninstall: missing system tools (safe looks for them only in /usr/bin and /bin):%s install the packages, then rerun; nothing was removed\n' "$_missing" >&2; exit 1; }
  unset _missing _t _class _pkg _pkgdeb _when _by _rep
fi
unset _uninstall_list _c
REMOVE_CONFIG=0
REMOVE_SOURCE=0

info() { printf '\033[36muninstall:\033[0m %s\n' "$*" >&2; }
warn() { printf '\033[33muninstall:\033[0m %s\n' "$*" >&2; }

usage() {
  cat <<'EOF'
usage: ./uninstall.sh [--all|--purge]

Default removes binaries and completions, preserving config and data.
EOF
}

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
      ;;
    --purge)
      REMOVE_CONFIG=1
      REMOVE_SOURCE=1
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
    [[ -L "$target" ]] || continue
    [[ "$(readlink -f -- "$target" 2>/dev/null)" == "$(readlink -f -- "$BIN_DIR/safe-run" 2>/dev/null)" ]] || continue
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

# First executable mise on PATH that is not one of our wrappers — the same
# marker-skipping walk the wrapper's own argv0 dispatch performs.
resolve_real_mise() {
  local dir candidate
  local -a dirs=()

  IFS=':' read -r -a dirs <<< "$(safe_caller_path)"
  for dir in "${dirs[@]}"; do
    [[ -n "$dir" ]] || dir="."
    candidate="${dir}/mise"
    [[ -f "$candidate" && -x "$candidate" ]] || continue
    if LC_ALL=C sed -n '2p' -- "$candidate" 2>/dev/null \
      | LC_ALL=C grep -qxF -- '# safe-gate-wrapper v1 tool=mise'; then
      continue
    fi
    printf '%s\n' "$candidate"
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
  local shims_dir="${MISE_DATA_DIR:-$HOME/.local/share/mise}/shims"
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

  real_mise="$(resolve_real_mise)" || real_mise=""
  if [[ -z "$real_mise" ]]; then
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
rm -f "$CONFIG_BASE/agent-contract.json" "$BIN_DIR/safe-agent-contract.json" "$BIN_DIR/safe-tools.list"
# Managed scanner adapter: leaving it behind with safe-audit gone would make
# any host still configured to load it (bunfig, AUBE_SECURITY_SCANNER) fail
# closed on every install until the stale module is diagnosed.
rm -f "$CONFIG_BASE/scanner.mjs" "$BIN_DIR/safe-scanner.mjs"
# Agent skills: the installed copies, and only the harness links that point
# at them (a skill directory or link safe did not create is left alone).
skill_dirs=("$HOME/.claude/skills" "$HOME/.codex/skills")
[[ -z "${SAFE_AGENT_SKILL_DIRS:-}" ]] || IFS=':' read -r -a skill_dirs <<<"$SAFE_AGENT_SKILL_DIRS"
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
    "$LEGACY_SAFE_AUDIT_DATA_DIR"
  info "removed config and data"
fi

if (( REMOVE_SOURCE )) && [[ -f "$ZSHRC" ]]; then
  info "removed source/fpath lines from $ZSHRC"
fi
