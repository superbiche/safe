#!/usr/bin/bash -p
set -euo pipefail

# The installer protects itself as far as a script can: started as `./install.sh` its interpreter is the absolute `bash -p` of the first line; started any other way without `-p` (`bash install.sh`: the
# caller's bash, which has already read BASH_ENV), it starts itself again under the system bash, which imports no exported function and ignores SHELLOPTS. What a re-start cannot undo is a BASH_ENV
# file that already ran. The release updater starts it as `"$BASH" --norc --noprofile -p install.sh`: nothing to do then.
if [[ "$-" != *p* ]]; then
  for _safe_bash in /usr/bin/bash /bin/bash; do
    [[ -x "$_safe_bash" && ! -d "$_safe_bash" ]] && exec "$_safe_bash" --norc --noprofile -p "${BASH_SOURCE[0]}" "$@"
  done
  printf '%s: no bash in /usr/bin or /bin: install the distribution'"'"'s bash package, then rerun\n' "${BASH_SOURCE[0]##*/}" >&2
  exit 1
fi

# The installer runs under the system directories, like the three programs (ticket 1682, B1): a `tail`, an `install` or a `jq` first on the PATH of the session that runs it must not
# decide the text of the gate it writes. The caller's PATH is kept aside and read in ONE function, for the one thing that is the caller's own here: the Go toolchain.
SAFE_CALLER_PATH="${PATH-}"
SAFE_SYSTEM_PATH=/usr/bin:/bin
PATH="$SAFE_SYSTEM_PATH"
export PATH
safe_caller_path() { printf '%s' "$SAFE_CALLER_PATH"; }

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="${SAFE_BIN_DIR:-$HOME/.local/bin}"
CONFIG_BASE="${SAFE_CONFIG_DIR:-$HOME/.config/safe}"
DATA_BASE="${SAFE_DATA_DIR:-$HOME/.local/share/safe}"
RUN_CONFIG_DIR="$CONFIG_BASE/run"
RUN_DATA_DIR="$DATA_BASE/run"
AUDIT_CONFIG_DIR="$CONFIG_BASE/audit"
AUDIT_DATA_DIR="$DATA_BASE/audit"
WRAPPER_TARGET="$CONFIG_BASE/install-wrappers.zsh"
# The gate library is laid BESIDE the dispatcher: `safe` finds it from its own resolved location and never in a directory the environment or HOME
# names (ticket 1682). The copy that earlier releases kept under the config root is removed once the new dispatcher is installed.
GATE_LIB_TARGET="$BIN_DIR/safe-gate-lib.sh"
LEGACY_GATE_LIB_TARGET="$CONFIG_BASE/gate-lib.sh"
# The agent contract travels with the dispatcher: `safe explain` runs from
# ~/.local/bin, which has no ../docs, so the single source is installed here.
AGENT_CONTRACT_TARGET="$BIN_DIR/safe-agent-contract.json"
TOOLS_LIST_TARGET="$BIN_DIR/safe-tools.list"
LEGACY_AGENT_CONTRACT_TARGET="$CONFIG_BASE/agent-contract.json"
LEGACY_SCANNER_ADAPTER_TARGET="$CONFIG_BASE/scanner.mjs"
# Agent skills travel with the release that implements what they describe:
# installed on every run, linked into agent harnesses only with
# --agent-skills, and never over a skill directory safe did not create.
SKILL_SOURCE_DIR="$REPO_DIR/share/agent/skills"
SKILL_TARGET_DIR="$DATA_BASE/skills"
# Tools that get a PATH wrapper. Every wrapper is a dumb 3-line shim into
# `safe gate`; all routing lives in gate-lib.sh, so upgrading safe upgrades the
# gate without rewriting a single wrapper.
GATE_TOOLS=(npm pnpm pnpx yarn bun pip pip3 uv cargo go composer mise)
# Tools installed at exactly the path their wrapper must occupy, so the only
# way to gate them is to move the real binary to <tool>.original.
GATE_DISPLACE_TOOLS=(uv)
# Fetch-and-execute runners. Each is a symlink to $BIN_DIR/safe-run (which
# dispatches on argv[0]), owned by this installer and listed in the manifest
# below so uninstall removes exactly what install made. uvx is installed by uv
# at the very path its link needs, so it is displaced like uv (RUNNER_DISPLACE).
# pnpx and `bun x` are not runner links: they are gate routes (GATE_TOOLS).
RUNNER_LINKS=(npx bunx uvx)
RUNNER_DISPLACE=(uvx)
RUNNER_LINKS_MANIFEST="$CONFIG_BASE/runner-links"
# Tools whose wrapper could not be written. Non-empty means the install did not
# achieve what it was asked to, and the exit status must say so.
GATE_WRAPPER_FAILURES=()
COMPLETION_DIR="${SAFE_ZSH_COMPLETION_DIR:-$HOME/.local/share/zsh/site-functions}"
COMPLETION_TARGET="$COMPLETION_DIR/_safe"
ZSHRC="${SAFE_ZSHRC:-$HOME/.zshrc}"
SOURCE_LINE='source "$HOME/.config/safe/install-wrappers.zsh"'
FPATH_LINE='fpath=("$HOME/.local/share/zsh/site-functions" $fpath)'
LEGACY_SAFE_RUN_CONFIG_DIR="${SAFE_RUN_CONFIG_DIR:-$HOME/.config/safe-run}"
LEGACY_SAFE_AUDIT_CONFIG_DIR="${SAFE_AUDIT_CONFIG_DIR:-$HOME/.config/safe-audit}"
LEGACY_SAFE_RUN_DATA_DIR="${SAFE_RUN_DATA_DIR:-$HOME/.local/share/safe-run}"
LEGACY_SAFE_AUDIT_DATA_DIR="${SAFE_AUDIT_DATA_DIR:-$HOME/.local/share/safe-audit}"
LEGACY_WRAPPER_TARGET="$LEGACY_SAFE_RUN_CONFIG_DIR/install-wrappers.zsh"
LEGACY_COMPLETION_TARGET="$LEGACY_SAFE_RUN_CONFIG_DIR/completions/_safe-install"
LEGACY_SOURCE_LINE='source "$HOME/.config/safe-run/install-wrappers.zsh"'
LEGACY_SOURCE_LINE_TILDE='source ~/.config/safe-run/install-wrappers.zsh'
LEGACY_FPATH_LINE='fpath=("$HOME/.config/safe-run/completions" $fpath)'

DO_RUN=0
DO_AUDIT=0
DO_WRAPPERS=0
DO_REVIEW_TIMER=0
DO_TOOLS_SCAN_TIMER=0
DO_AGENT_SKILLS=0
INSTALL_FLAGS_WERE_SUPPLIED=0
WITH_COMPLETIONS=0

err()  { printf '\033[31minstall:\033[0m %s\n' "$*" >&2; }
info() { printf '\033[36minstall:\033[0m %s\n' "$*" >&2; }
warn() { printf '\033[33minstall:\033[0m %s\n' "$*" >&2; }
die()  { err "$@"; exit 1; }

# Stage a replacement BESIDE the file it will replace, and print its path.
#
# `mv` is an atomic rename only within one filesystem, and $TMPDIR is routinely
# a tmpfs while safe's config tree is not. Across the two, `mv` degrades to
# copy-then-unlink: for the length of the copy every concurrent reader of the
# destination sees a truncated file. install.sh replaces live state — trust
# stores and the scanner cache — that a gated build running at the same moment
# reads, and a torn read of the scanner cache is exactly what once failed the
# gate closed on scanners that were installed all along. Same directory, same
# filesystem, so the `mv` is a rename(2).
stage_beside() {
  local dest="$1"
  mktemp "$dest.XXXXXX" || die "cannot stage a write next to $dest"
}

# Create or replace a shared file from a source file, atomically. Seeding a
# destination that does not exist yet needs this just as much as replacing one
# that does: a plain `cp` creates the path first and fills it afterwards, so a
# gated build reading that store in between finds it present and truncated —
# which for a trust store reads as "no grants" and for the scanner cache as
# "no scanners".
publish_beside() {
  local src="$1" dest="$2" tmp
  tmp=$(stage_beside "$dest")
  if ! cp "$src" "$tmp" || ! mv "$tmp" "$dest"; then
    rm -f "$tmp"
    die "cannot publish $dest from $src"
  fi
}

# A previous safe install may still own `go` on PATH while this invocation is
# rebuilding its target HOME. Calling that wrapper before this installer has
# copied gate-lib.sh into the target config fails bootstrap. Select the first
# executable `go` that is not a safe wrapper; the normal PATH order still
# chooses a version-manager or system toolchain behind the wrapper.
resolve_real_go() {
  local dir candidate
  local -a dirs=()

  IFS=':' read -r -a dirs <<< "$(safe_caller_path)"
  for dir in "${dirs[@]}"; do
    [[ -n "$dir" ]] || dir="."
    candidate="${dir}/go"
    [[ -f "$candidate" && -x "$candidate" ]] || continue
    if LC_ALL=C sed -n '2p' -- "$candidate" 2>/dev/null \
      | LC_ALL=C grep -qxF -- '# safe-gate-wrapper v1 tool=go'; then
      continue
    fi
    printf '%s\n' "$candidate"
    return 0
  done
  return 1
}

usage() {
  cat <<'EOF'
usage: ./install.sh [--all] [--run] [--audit] [--wrappers] [--no-wrappers] [--review-timer] [--tools-scan-timer] [--agent-skills] [--uninstall]

Default is --all. --review-timer additionally installs and enables the weekly
host-allow staleness review as a systemd user timer (opt-in; machine state).
--tools-scan-timer installs and enables the daily tools-scan, which publishes
advisories in installed mise tools to ~/Sync/state/tool-vulns (opt-in).
The agent skill is installed to ~/.local/share/safe/skills/safe on every run;
--agent-skills also links it into ~/.claude/skills and ~/.codex/skills (for
each harness present), never over an existing entry (opt-in).
EOF
}

if [[ $# -eq 0 ]]; then
  DO_RUN=1
  DO_AUDIT=1
  DO_WRAPPERS=1
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --all)
      INSTALL_FLAGS_WERE_SUPPLIED=1
      DO_RUN=1
      DO_AUDIT=1
      DO_WRAPPERS=1
      ;;
    --run)
      INSTALL_FLAGS_WERE_SUPPLIED=1
      DO_RUN=1
      ;;
    --audit)
      INSTALL_FLAGS_WERE_SUPPLIED=1
      DO_AUDIT=1
      ;;
    --wrappers)
      INSTALL_FLAGS_WERE_SUPPLIED=1
      DO_WRAPPERS=1
      ;;
    --review-timer)
      INSTALL_FLAGS_WERE_SUPPLIED=1
      DO_REVIEW_TIMER=1
      ;;
    --tools-scan-timer)
      INSTALL_FLAGS_WERE_SUPPLIED=1
      DO_TOOLS_SCAN_TIMER=1
      ;;
    --no-wrappers)
      INSTALL_FLAGS_WERE_SUPPLIED=1
      DO_RUN=1
      DO_AUDIT=1
      DO_WRAPPERS=0
      ;;
    --with-completions)
      INSTALL_FLAGS_WERE_SUPPLIED=1
      WITH_COMPLETIONS=1
      ;;
    --agent-skills)
      INSTALL_FLAGS_WERE_SUPPLIED=1
      DO_AGENT_SKILLS=1
      ;;
    --uninstall)
      exec "$REPO_DIR/uninstall.sh"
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

release_follow_install_flags_json() {
  if (( ! INSTALL_FLAGS_WERE_SUPPLIED )); then
    jq -cn '["--all"]'
    return
  fi
  local -a flags=()
  if (( DO_RUN && DO_AUDIT && DO_WRAPPERS )); then
    flags+=(--all)
  elif (( DO_RUN && DO_AUDIT && !DO_WRAPPERS )); then
    flags+=(--no-wrappers)
  else
    (( DO_RUN )) && flags+=(--run)
    (( DO_AUDIT )) && flags+=(--audit)
    (( DO_WRAPPERS )) && flags+=(--wrappers)
  fi
  (( DO_REVIEW_TIMER )) && flags+=(--review-timer)
  (( DO_TOOLS_SCAN_TIMER )) && flags+=(--tools-scan-timer)
  (( WITH_COMPLETIONS )) && flags+=(--with-completions)
  (( DO_AGENT_SKILLS )) && flags+=(--agent-skills)
  printf '%s\n' "${flags[@]}" | jq -Rsc 'split("\n") | map(select(length > 0))'
}

release_follow_union_install_flags_json() {
  local current="$1" existing="$2"
  jq -cn --argjson current "$current" --argjson existing "$existing" '
    def expanded:
      reduce .[] as $flag ([ ];
        if $flag == "--all" then . + ["--run", "--audit", "--wrappers"]
        elif $flag == "--no-wrappers" then . + ["--run", "--audit"]
        else . + [$flag] end) | unique;
    ($existing + $current) as $flags
    | ($flags | expanded) as $components
    | (any($flags[]; . == "--all" or . == "--wrappers")) as $wrappers
    | (any($components[]; . == "--run")) as $run
    | (any($components[]; . == "--audit")) as $audit
    | (if ($run and $audit and $wrappers) then ["--all"]
       elif ($run and $audit) then ["--no-wrappers"]
       else ([
         (if $run then "--run" else empty end),
         (if $audit then "--audit" else empty end),
         (if $wrappers then "--wrappers" else empty end)
       ]) end)
    + (if any($components[]; . == "--review-timer") then ["--review-timer"] else [] end)
    + (if any($components[]; . == "--tools-scan-timer") then ["--tools-scan-timer"] else [] end)
    + (if any($components[]; . == "--with-completions") then ["--with-completions"] else [] end)
    + (if any($components[]; . == "--agent-skills") then ["--agent-skills"] else [] end)'
}

record_release_follow_source() {
  local checkout flags_json record tmp current_flags existing_flags
  checkout="${SAFE_RELEASE_FOLLOW_CHECKOUT:-$REPO_DIR}"
  [[ "$checkout" = /* ]] || die "release-follow checkout record must be an absolute path: $checkout"
  checkout=$(cd -- "$checkout" 2>/dev/null && pwd -P) ||
    die "release-follow checkout does not exist: $checkout"
  record="$CONFIG_BASE/release-follow.json"
  current_flags="${SAFE_RELEASE_FOLLOW_FLAGS_JSON:-$(release_follow_install_flags_json)}"
  jq -e 'type == "array" and length > 0 and all(.[]; type == "string")' \
    <<<"$current_flags" >/dev/null || die "release-follow installer flags are malformed"
  existing_flags='[]'
  if [[ -f "$record" && ! -L "$record" ]]; then
    existing_flags=$(jq -ce '.install_flags | select(type == "array" and length > 0 and all(.[]; type == "string"))' "$record" 2>/dev/null) ||
      die "existing release-follow installer flags are malformed"
  fi
  flags_json=$(release_follow_union_install_flags_json "$current_flags" "$existing_flags") ||
    die "cannot merge release-follow installer flags"
  mkdir -p -- "$CONFIG_BASE"
  tmp=$(stage_beside "$record") || die "cannot stage release-follow record"
  jq -cn --arg checkout "$checkout" --argjson flags "$flags_json" \
    '{schema:"safe-release-follow/1", checkout:$checkout, install_flags:$flags}' > "$tmp" || {
    rm -f -- "$tmp"
    die "cannot render release-follow record"
  }
  chmod 0600 -- "$tmp"
  mv -f -- "$tmp" "$record" || {
    rm -f -- "$tmp"
    die "cannot publish release-follow record: $record"
  }
}

# The interpreter every installed program starts under (ticket 1682, B1): an absolute bash from the system directories, run with -p, so that the
# caller's BASH_ENV, exported functions, SHELLOPTS and a `bash` placed first on PATH cannot change what the gate is. Refused when neither exists.
SAFE_BASH=""
for _candidate in /usr/bin/bash /bin/bash; do
  if [[ -f "$_candidate" && -x "$_candidate" ]]; then SAFE_BASH="$_candidate"; break; fi
done
unset _candidate
[[ -n "$SAFE_BASH" ]] || die "no bash in /usr/bin or /bin: safe starts its programs under a system bash (install the distribution's bash package); nothing was installed"

# The plain tools safe's programs run are looked up only in /usr/bin and /bin (share/tools.list, the one source). One the gate cannot start without (a `start` row) is refused
# HERE, before anything is installed, naming the tool and the package that provides it (Fedora and Debian); one only a feature needs (a `use` row: podman for the sandbox, gpg
# for a signed release, systemctl for the timer, ps, ssh ...) is a warning that names the feature, and that feature refuses with the same line when it is used.
[[ -f "$REPO_DIR/share/tools.list" ]] || die "missing tools list source: $REPO_DIR/share/tools.list"
_missing_tools="" _missing_features=""
while IFS=$'\t' read -r _tool _class _package _package_deb _when _needed_by _report; do
  [[ "$_class" == plain ]] || continue
  [[ -x "/usr/bin/$_tool" && ! -d "/usr/bin/$_tool" ]] || [[ -x "/bin/$_tool" && ! -d "/bin/$_tool" ]] || {
    _pkg_text="$_package"; [[ "$_package_deb" == "$_package" ]] || _pkg_text="$_package (Debian: $_package_deb)"
    if [[ "$_when" == start ]]; then _missing_tools+=" $_tool ($_pkg_text);"; else _missing_features+=" $_tool ($_pkg_text) for ${_needed_by};"; fi
  }
done < "$REPO_DIR/share/tools.list"
[[ -z "$_missing_tools" ]] || die "missing system tools (safe looks for them only in /usr/bin and /bin):${_missing_tools} install the packages, then rerun; nothing was installed"
[[ -z "$_missing_features" ]] || warn "missing system tools that a feature needs (safe looks for them only in /usr/bin and /bin):${_missing_features} the feature refuses until the package is installed"
unset _missing_tools _missing_features _tool _class _package _package_deb _when _needed_by _report _pkg_text

# Install a program of safe's with its first line replaced by the absolute interpreter line (`#!<bash> -p`).
install_program() {
  local src="$1" dst="$2" tmp
  tmp="$(stage_beside "$dst")" || die "cannot stage $dst"
  { printf '#!%s -p\n' "$SAFE_BASH"; tail -n +2 -- "$src"; } > "$tmp" \
    && chmod 0755 "$tmp" && mv -f -- "$tmp" "$dst" || { rm -f -- "$tmp"; die "cannot install $dst"; }
}
command -v jq >/dev/null 2>&1 || die "missing dependency: jq"
GO_BIN="$(resolve_real_go)" || die "missing dependency: go"

for script in "$REPO_DIR/bin/safe" "$REPO_DIR/bin/safe-run" "$REPO_DIR/bin/safe-audit"; do
  [[ -f "$script" ]] || die "missing source file: $script"
done
[[ -f "$REPO_DIR/lib/install-wrappers.zsh" ]] || die "missing wrapper source"
[[ -f "$REPO_DIR/lib/gate-lib.sh" ]] || die "missing gate library source"
[[ -f "$REPO_DIR/docs/contract/agent-contract.json" ]] || die "missing agent contract source"
[[ -f "$REPO_DIR/lib/completions/_safe" ]] || die "missing zsh completion"

# Ownership check: a regular (never symlinked) file whose second line is
# EXACTLY our per-tool marker. A loose substring match let a foreign file
# carrying the phrase be overwritten/deleted, and a marked symlink let a
# reinstall truncate its target outside BIN_DIR (PR#30 review finding 5).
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

# Any owned wrapper anywhere in the set means gating is live on this machine
# and the library it loads must be refreshed. Probing npm alone missed an
# installation that kept, say, an owned pnpm wrapper and no npm one, leaving
# the library unrestored (PR#30 delta finding 2).
gate_wrappers_exist() {
  local tool
  for tool in "${GATE_TOOLS[@]}"; do
    gate_wrapper_marked "$BIN_DIR/$tool" "$tool" && return 0
  done
  return 1
}

# PATH wrappers are what makes gating work in every shell (bash -c, Makefiles,
# CI, agent harnesses), not just an interactive zsh. A pre-existing file
# without our marker is somebody else's binary: report it and leave it alone.
gate_tool_displaceable() {
  local tool="$1" candidate
  for candidate in "${GATE_DISPLACE_TOOLS[@]}"; do
    [[ "$candidate" == "$tool" ]] && return 0
  done
  return 1
}

# The Bun scanner adapter names the auditor by the absolute path of the one installed beside the dispatcher: not an environment variable, not PATH.
# $1 source, $2 target, $3 absolute path of safe-audit.
render_scanner_adapter() {
  local src="$1" dst="$2" exe="$3" exe_json tmp
  exe_json="$(jq -n --arg p "$exe" '$p')" || die "cannot render the scanner adapter"
  tmp="$(stage_beside "$dst")" || die "cannot stage the scanner adapter"
  SAFE_RENDER_EXE_JSON="$exe_json" awk -v q='"__SAFE_AUDIT_EXE__"' '{ r = ENVIRON["SAFE_RENDER_EXE_JSON"]; while ((i = index($0, q)) > 0) $0 = substr($0, 1, i - 1) r substr($0, i + length(q)); print }' "$src" > "$tmp" \
    && chmod 0644 "$tmp" && mv -f -- "$tmp" "$dst" || { rm -f -- "$tmp"; die "cannot install the scanner adapter"; }
}

# A wrapper reaches the dispatcher by the ABSOLUTE path this installer wrote, never by the name `safe` through PATH: a `safe` placed ahead on PATH (by
# a project file, a shell profile) must not be what the gate is (ticket 1682).
write_gate_wrapper() {
  local target="$1" tool="$2" dispatcher
  dispatcher="$(cd "$BIN_DIR" && pwd)/safe" || return 1
  if [[ "$tool" == "mise" ]]; then
    # mise multiplexes on argv[0]: its shims are symlinks to whatever `mise`
    # resolves to on PATH, and a reshim run while this wrapper shadows the
    # real binary binds every shim here (2026-08-02: all 36 shims broke and
    # every node-family tool executed mise bare). So an argv[0] that is not
    # `mise` is a shim dispatch, and it splits two ways.
    #
    # A shim named after a GATED tool was a silent bypass: on any PATH that
    # puts the shims dir ahead of this one — `mise activate` in a
    # non-interactive shell, an agent harness environment — `npm install` and
    # `yarn install` resolved to the shim, forwarded to the real installer
    # with argv[0] intact, and installed with zero audit while the same
    # command through $BIN_DIR/npm audited (2026-08-31: two full 500+-package
    # yarn installs went through ungated). Gated argv[0]s therefore enter the
    # gate, and fail closed if safe is broken — exactly what the plain npm
    # wrapper beside this one already does.
    #
    # Every other shim name (node, java, gemini, …) keeps the self-contained
    # forward to the real mise with argv[0] intact and never enters the gate,
    # so the 2026-08-02 property still holds where it matters: a gate bug can
    # never take the whole shim fleet down with it.
    #
    # The gated list is spliced from GATE_TOOLS at install time — a
    # hand-maintained second copy would drift the day a tool is added.
    local gated="" candidate
    for candidate in "${GATE_TOOLS[@]}"; do
      [[ "$candidate" == "mise" ]] && continue
      gated+="${gated:+ }$(printf '%q' "$candidate")"
    done
    # Runners (npx/bunx/uvx) are not `safe gate` tools: a shim named after one
    # was a silent fetch-and-execute bypass (bunx resolved through the shim to
    # the raw bun binary). They route to safe-run beside this wrapper — the
    # same gate their $BIN_DIR link reaches — with argv[0] preserved.
    local runners=""
    for candidate in "${RUNNER_LINKS[@]}"; do
      runners+="${runners:+ }$(printf '%q' "$candidate")"
    done
    {
      printf '#!%s -p\n' "$SAFE_BASH"
      printf '%s\n' '# safe-gate-wrapper v1 tool=mise'
      printf '__safe_dispatcher=%q\n' "$dispatcher"
      printf '__safe_gated_argv0s=(%s)\n' "$gated"
      printf '__safe_runner_argv0s=(%s)\n' "$runners"
      cat <<'EOF'
__safe_argv0="${0##*/}"
if [[ "$__safe_argv0" != "mise" ]]; then
  for __t in "${__safe_runner_argv0s[@]}"; do
    [[ "$__safe_argv0" == "$__t" ]] || continue
    __r="${__safe_dispatcher%/*}/safe-run"
    [[ -x "$__r" ]] || __r=""
    if [[ -z "$__r" ]]; then
      printf 'safe gate: BLOCKED %s — safe-run not found beside the mise wrapper; rerun install.sh\n' "$__safe_argv0" >&2
      exit 100
    fi
    SAFE_RUN_RUNNER_ARGV0="$__safe_argv0" exec "$__r" "$@"
  done
  for __t in "${__safe_gated_argv0s[@]}"; do
    [[ "$__safe_argv0" == "$__t" ]] || continue
    exec "$__safe_dispatcher" gate "$__safe_argv0" -- "$@"
  done
  IFS=: read -ra __dirs <<< "$PATH"
  for __d in "${__dirs[@]}"; do
    [[ -n "$__d" ]] || continue
    __c="${__d%/}/mise"
    [[ -f "$__c" && -x "$__c" ]] || continue
    [[ "$__c" -ef "${BASH_SOURCE[0]}" ]] && continue
    __l1="" __l2=""
    { IFS= read -r -n 512 __l1; IFS= read -r -n 512 __l2; } < "$__c" 2>/dev/null
    [[ "$__l1" == '# safe-gate-wrapper'* || "$__l2" == '# safe-gate-wrapper'* ]] && continue
    exec -a "$0" "$__c" "$@"
  done
  printf 'safe gate: real mise not found on PATH (argv0 dispatch for %s)\n' "$__safe_argv0" >&2
  exit 127
fi
exec "$__safe_dispatcher" gate mise -- "$@"
EOF
    } > "$target" || return 1
    chmod 0755 "$target" || return 1
    return 0
  fi
  {
    printf '#!%s -p\n' "$SAFE_BASH"
    printf '%s\n' "# safe-gate-wrapper v1 tool=${tool}"
    printf 'exec %q gate %s -- "$@"\n' "$dispatcher" "$tool"
  } > "$target" || return 1
  chmod 0755 "$target" || return 1
}

install_gate_wrappers() {
  local tool target moved
  local -a written=() skipped=() displaced=() conflicted=() failed=()

  mkdir -p "$BIN_DIR"
  for tool in "${GATE_TOOLS[@]}"; do
    target="$BIN_DIR/$tool"
    moved=""
    if [[ -e "$target" || -L "$target" ]] && ! gate_wrapper_marked "$target" "$tool"; then
      # For most tools an unmarked file is somebody else's binary and the tool
      # goes ungated. For a tool whose ONLY installation sits at exactly the
      # path the wrapper needs, that rule means it can never be gated at all —
      # uv installs itself to $BIN_DIR/uv, so skipping left `uv add`/`uv sync`
      # permanently outside the gate. Those tools are moved aside instead, and
      # safe_gate_resolve_real falls back to <tool>.original: the convention
      # already in use for uvx.
      if gate_tool_displaceable "$tool" && [[ -f "$target" && ! -L "$target" ]]; then
        if [[ -e "$target.original" || -L "$target.original" ]]; then
          # Never clobber: an existing .original means either a prior
          # displacement whose wrapper was overwritten (a self-update), or a
          # foreign file. Leave both alone and say the tool is ungated.
          conflicted+=("$tool")
          skipped+=("$tool")
          continue
        fi
        if ! mv -- "$target" "$target.original"; then
          skipped+=("$tool")
          continue
        fi
        moved="$target.original"
      else
        skipped+=("$tool")
        continue
      fi
    fi
    rm -f "$target"
    if write_gate_wrapper "$target" "$tool"; then
      [[ -n "$moved" ]] && displaced+=("$tool")
      written+=("$tool")
    else
      # The displacement is only complete once the wrapper is on disk and
      # executable. If the write or the chmod fails — a full filesystem, an I/O
      # error — the user is left with a truncated `uv` and their real binary
      # stranded at uv.original, and every later `uv` call breaks until they
      # find it. Undo both halves: a failed install must never cost the
      # operator their tool.
      rm -f "$target"
      if [[ -n "$moved" ]] && ! mv -- "$moved" "$target"; then
        warn "could not restore $moved to $target — the real $tool binary is at $moved"
      fi
      failed+=("$tool")
    fi
  done

  if [[ "${#written[@]}" -gt 0 ]]; then
    info "installed gate wrappers in $BIN_DIR: ${written[*]}"
  fi
  if [[ "${#displaced[@]}" -gt 0 ]]; then
    info "moved real binaries aside to <tool>.original and gated them: ${displaced[*]}"
  fi
  if [[ "${#failed[@]}" -gt 0 ]]; then
    warn "could not write gate wrappers for: ${failed[*]} — nothing was left half-installed, and these tools stay ungated"
    # Remembered, not raised here: the remaining install steps still run so the
    # machine is left in the most complete state we can reach. The exit status
    # is settled at the end. Before the rollback existed, `set -e` turned a
    # failed wrapper write into a non-zero exit; swallowing it would tell
    # automation, and an operator reading $?, that gating is active when it is
    # not.
    GATE_WRAPPER_FAILURES=("${failed[@]}")
  fi
  if [[ "${#conflicted[@]}" -gt 0 ]]; then
    warn "found an existing <tool>.original for: ${conflicted[*]} — left it and the current binary untouched, so these stay ungated"
  fi
  if [[ "${#skipped[@]}" -gt 0 ]]; then
    warn "kept existing non-safe files, gating NOT active for: ${skipped[*]} (remove them and re-run to gate these tools)"
  fi
}

runner_in_list() {
  local needle="$1"; shift
  local item
  for item in "$@"; do [[ "$item" == "$needle" ]] && return 0; done
  return 1
}

# Own the fetch-and-execute runner links in $BIN_DIR, ahead of the mise shims.
# Per runner: absent -> link; a symlink already resolving to safe-run (ours, or
# a hand-made one) -> kept and adopted; a displaceable regular file (uvx, put
# there by uv itself) -> moved to <runner>.original and recorded as the real
# runner; anything else is somebody else's and is left alone with a warning.
install_runner_links() {
  local safe_run="$BIN_DIR/safe-run" runner target
  local -a created=() kept=() displaced=() skipped=() failed=() owned=()

  mkdir -p "$BIN_DIR"
  for runner in "${RUNNER_LINKS[@]}"; do
    target="$BIN_DIR/$runner"
    if [[ -L "$target" ]]; then
      if [[ "$(readlink -f -- "$target" 2>/dev/null)" == "$(readlink -f -- "$safe_run" 2>/dev/null)" ]]; then
        kept+=("$runner"); owned+=("$runner")
      else
        skipped+=("$runner")
      fi
      continue
    fi
    if [[ -e "$target" ]]; then
      if runner_in_list "$runner" "${RUNNER_DISPLACE[@]}" && [[ -f "$target" ]] \
         && [[ ! -e "$target.original" && ! -L "$target.original" ]]; then
        if mv -- "$target" "$target.original" && ln -s -- "$safe_run" "$target"; then
          record_runner_real "$runner" "$target.original"
          displaced+=("$runner"); owned+=("$runner")
        else
          [[ -e "$target" || -L "$target" ]] || mv -- "$target.original" "$target" 2>/dev/null || true
          failed+=("$runner")
        fi
      else
        skipped+=("$runner")
      fi
      continue
    fi
    if ln -s -- "$safe_run" "$target"; then
      created+=("$runner"); owned+=("$runner")
    else
      failed+=("$runner")
    fi
  done

  mkdir -p "$CONFIG_BASE"
  if [[ "${#owned[@]}" -gt 0 ]]; then
    printf '%s\n' "${owned[@]}" > "$RUNNER_LINKS_MANIFEST"
  else
    rm -f -- "$RUNNER_LINKS_MANIFEST"
  fi

  [[ "${#created[@]}" -eq 0 ]] || info "linked runners to safe-run in $BIN_DIR: ${created[*]}"
  [[ "${#displaced[@]}" -eq 0 ]] || info "moved real runners aside to <runner>.original and linked them: ${displaced[*]}"
  [[ "${#kept[@]}" -eq 0 ]] || info "runner links already point to safe-run (kept): ${kept[*]}"
  if [[ "${#skipped[@]}" -gt 0 ]]; then
    warn "kept existing non-safe files, runner gating NOT active from $BIN_DIR for: ${skipped[*]} (remove them and re-run; safe doctor reports what resolves)"
  fi
  if [[ "${#failed[@]}" -gt 0 ]]; then
    warn "could not link runners: ${failed[*]} — nothing was left half-installed, and these stay ungated"
    GATE_WRAPPER_FAILURES+=("${failed[@]}")
  fi
}

# Same record `safe run link` writes: runners.<runner>_real -> the real binary.
record_runner_real() {
  local runner="$1" real="$2" cfg="$RUN_CONFIG_DIR/config.json" tmp
  mkdir -p "$RUN_CONFIG_DIR"
  [[ -f "$cfg" ]] || printf '{}\n' > "$cfg"
  tmp="$(mktemp "$cfg.XXXXXX")" || return 1
  if jq --arg k "${runner}_real" --arg v "$real" '.runners = ((.runners // {}) + {($k): $v})' "$cfg" > "$tmp"; then
    mv -- "$tmp" "$cfg"
  else
    rm -f -- "$tmp"
    warn "could not record $runner real path in $cfg"
  fi
}

# Gate coverage under mise depends on the shims pointing HERE: a shims dir
# whose symlinks resolve to the real mise never runs the wrapper, so a gated
# tool name arriving through it is ungated no matter what the wrapper does.
# Re-point them. Only symlinks — a regular file in that directory is not
# something mise generated, and a wrapper that is not ours is never a target
# (re-pointing 36 shims at a foreign file is precisely the 2026-08-02 breakage
# the argv0 dispatch exists to prevent).
normalize_mise_shims() {
  local wrapper="$BIN_DIR/mise"
  local shims_dir="${MISE_DATA_DIR:-$HOME/.local/share/mise}/shims"
  local shim repointed=0 kept=0 foreign=0

  [[ -d "$shims_dir" ]] || return 0
  if ! gate_wrapper_marked "$wrapper" mise; then
    info "left the mise shims in $shims_dir alone: $wrapper is not a safe gate wrapper"
    return 0
  fi

  while IFS= read -r -d '' shim; do
    if [[ ! -L "$shim" ]]; then
      foreign=$((foreign + 1))
      continue
    fi
    if [[ "$shim" -ef "$wrapper" ]]; then
      kept=$((kept + 1))
      continue
    fi
    if ln -sfn -- "$wrapper" "$shim"; then
      repointed=$((repointed + 1))
    else
      warn "could not re-point mise shim $shim at $wrapper — tools reached through it stay ungated"
    fi
  done < <(find "$shims_dir" -mindepth 1 -maxdepth 1 -print0 2>/dev/null)

  info "mise shims in $shims_dir: $repointed re-pointed at the gate wrapper, $kept already bound, $foreign non-symlink left alone"
}

migrate_dir() {
  local old="$1" new="$2"
  if [[ -e "$old" && ! -e "$new" ]]; then
    mkdir -p "$(dirname "$new")"
    mv "$old" "$new"
    info "migrated $old -> $new"
  elif [[ -e "$old" && -e "$new" ]]; then
    info "both $old and $new exist; merging legacy state into new path"
  fi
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

cleanup_legacy_install_artifacts() {
  local had_legacy=0
  if [[ -e "$BIN_DIR/safe-install" ]]; then
    rm -f "$BIN_DIR/safe-install"
    had_legacy=1
  fi
  if [[ -e "$LEGACY_WRAPPER_TARGET" ]]; then
    rm -f "$LEGACY_WRAPPER_TARGET"
    had_legacy=1
  fi
  # the library earlier releases kept under the config root: the dispatcher no longer looks there, and a copy left behind would only age
  if [[ -e "$LEGACY_GATE_LIB_TARGET" || -L "$LEGACY_GATE_LIB_TARGET" ]]; then
    rm -f "$LEGACY_GATE_LIB_TARGET"
    info "removed the gate library the config root held: $LEGACY_GATE_LIB_TARGET (the library is now beside the dispatcher)"
  fi
  # the agent contract and the scanner adapter earlier releases kept there too. Removed HERE, after the new dispatcher is in place, like the library:
  # until then an earlier dispatcher still serves commands, and it finds its adapter and its contract only under the config root. Removing them before
  # the core is built left a window, as long as the build, in which an aube install was handed no scanner and `safe explain` had no contract.
  local legacy
  for legacy in "$LEGACY_AGENT_CONTRACT_TARGET" "$LEGACY_SCANNER_ADAPTER_TARGET"; do
    if [[ -e "$legacy" || -L "$legacy" ]]; then
      rm -f -- "$legacy"
      info "removed $legacy (it is now beside the dispatcher)"
    fi
  done
  if [[ -e "$LEGACY_COMPLETION_TARGET" ]]; then
    rm -f "$LEGACY_COMPLETION_TARGET"
    had_legacy=1
  fi
  if [[ -d "${LEGACY_SAFE_RUN_CONFIG_DIR}/completions" ]] && [[ -z "$(find "${LEGACY_SAFE_RUN_CONFIG_DIR}/completions" -mindepth 1 -print -quit 2>/dev/null)" ]]; then
    rmdir "${LEGACY_SAFE_RUN_CONFIG_DIR}/completions" 2>/dev/null || true
  fi
  if [[ -f "$ZSHRC" ]]; then
    strip_zshrc_line "$ZSHRC" "$LEGACY_SOURCE_LINE"
    strip_zshrc_line "$ZSHRC" "$LEGACY_SOURCE_LINE_TILDE"
    strip_zshrc_line "$ZSHRC" "$LEGACY_FPATH_LINE"
  fi
  if (( had_legacy )); then
    info "removed legacy safe-install artifacts"
  fi
}

merge_unique_lines() {
  local src="$1" dst="$2"
  [[ -f "$src" ]] || return 0
  mkdir -p "$(dirname "$dst")"
  touch "$dst"
  local tmp
  tmp=$(stage_beside "$dst")
  awk '!seen[$0]++' "$dst" "$src" > "$tmp"
  mv "$tmp" "$dst"
}

merge_tree_files() {
  local src_root="$1" dst_root="$2"
  [[ -d "$src_root" ]] || return 0
  local src_file rel dst_file alt n
  while IFS= read -r -d '' src_file; do
    rel="${src_file#$src_root/}"
    dst_file="$dst_root/$rel"
    mkdir -p "$(dirname "$dst_file")"
    if [[ ! -e "$dst_file" ]]; then
      cp "$src_file" "$dst_file"
    elif ! cmp -s "$src_file" "$dst_file"; then
      alt="${dst_file}.legacy"
      n=1
      while [[ -e "$alt" ]]; do
        alt="${dst_file}.legacy.$n"
        n=$((n + 1))
      done
      cp "$src_file" "$alt"
    fi
  done < <(find "$src_root" -type f -print0)
}

machine_key_for_legacy_name() {
  local machines_file="$1" legacy_name="$2" resolved
  resolved=$(jq -r --arg name "$legacy_name" '
    .machines
    | to_entries[]
    | select(.key == $name or (.value.host // "") == $name)
    | .key
  ' "$machines_file" 2>/dev/null | head -n 1)
  if [[ -n "$resolved" ]]; then
    printf '%s' "$resolved"
  else
    printf '%s' "$legacy_name"
  fi
}

merge_json_prefer_legacy() {
  local legacy="$1" current="$2" query="$3"
  [[ -f "$legacy" ]] || return 0
  mkdir -p "$(dirname "$current")"
  if [[ ! -f "$current" ]]; then
    publish_beside "$legacy" "$current"
    return 0
  fi
  local tmp
  tmp=$(stage_beside "$current")
  jq -s "$query" "$current" "$legacy" > "$tmp"
  mv "$tmp" "$current"
}

merge_run_config_state() {
  merge_json_prefer_legacy \
    "$LEGACY_SAFE_RUN_CONFIG_DIR/blocked.json" \
    "$RUN_CONFIG_DIR/blocked.json" \
    '{
      _note: (.[1]._note // .[0]._note // null),
      packages: ((.[0].packages // {}) + (.[1].packages // {}))
    }'
  merge_json_prefer_legacy \
    "$LEGACY_SAFE_RUN_CONFIG_DIR/host-allow.json" \
    "$RUN_CONFIG_DIR/host-allow.json" \
    '{
      _note: (.[1]._note // .[0]._note // null),
      packages: ((.[0].packages // {}) + (.[1].packages // {}))
    }'
  merge_json_prefer_legacy \
    "$LEGACY_SAFE_RUN_CONFIG_DIR/sandbox-known.json" \
    "$RUN_CONFIG_DIR/sandbox-known.json" \
    '{packages: ((.[0].packages // {}) + (.[1].packages // {}))}'
  merge_json_prefer_legacy \
    "$LEGACY_SAFE_RUN_CONFIG_DIR/config.json" \
    "$RUN_CONFIG_DIR/config.json" \
    '(.[0] // {}) as $current
     | (.[1] // {}) as $legacy
     | ($current + $legacy)
     | .defaults = (($current.defaults // {}) + ($legacy.defaults // {}))
     | .runners = (($current.runners // {}) + ($legacy.runners // {}))
     | .sandbox = (($current.sandbox // {}) + ($legacy.sandbox // {}))
     | .linked_targets = ((($current.linked_targets // []) + ($legacy.linked_targets // [])) | unique)
     | .warn_env_files = (if ($legacy | has("warn_env_files")) then $legacy.warn_env_files else $current.warn_env_files end)'
}

merge_audit_config_state() {
  merge_json_prefer_legacy \
    "$LEGACY_SAFE_AUDIT_CONFIG_DIR/machines.json" \
    "$AUDIT_CONFIG_DIR/machines.json" \
    '{machines: ((.[0].machines // {}) + (.[1].machines // {}))}'

  [[ -f "$LEGACY_SAFE_AUDIT_CONFIG_DIR/tools.json" ]] || return 0
  mkdir -p "$(dirname "$AUDIT_CONFIG_DIR/tools.json")"
  if [[ ! -f "$AUDIT_CONFIG_DIR/tools.json" ]]; then
    publish_beside "$LEGACY_SAFE_AUDIT_CONFIG_DIR/tools.json" "$AUDIT_CONFIG_DIR/tools.json"
  else
    local normalized_tools tmp
    normalized_tools=$(mktemp)
    jq -n \
      --slurpfile machines "$AUDIT_CONFIG_DIR/machines.json" \
      --slurpfile tools "$LEGACY_SAFE_AUDIT_CONFIG_DIR/tools.json" '
      ($machines[0].machines // {}) as $machines
      | ($tools[0] // {}) as $tools
      | reduce ($machines | to_entries[]) as $entry ($tools;
          if .[$entry.key] == null and .[$entry.value.host // ""] != null
          then .[$entry.key] = .[$entry.value.host] | del(.[$entry.value.host])
          else .
          end
        )
    ' > "$normalized_tools"
    tmp=$(stage_beside "$AUDIT_CONFIG_DIR/tools.json")
    if jq -s '((.[0] // {}) + (.[1] // {}))' "$AUDIT_CONFIG_DIR/tools.json" "$normalized_tools" > "$tmp" \
       && jq -e -s 'length == 1 and (.[0] | type == "object")' "$tmp" >/dev/null 2>&1; then
      mv "$tmp" "$AUDIT_CONFIG_DIR/tools.json"
    else
      rm -f "$tmp"
    fi
    rm -f "$normalized_tools"
  fi

  # A legacy tools.json that was empty, truncated, or a multi-document stream
  # imports verbatim through the `cp` above and would poison every audit's jq
  # cache ops (safe-audit self-heals on its next run, but leaving a broken file
  # installed is a needless footgun). The cache is re-derivable — detection
  # re-probes — so normalizing anything but a single JSON object to `{}` loses
  # nothing. Slurp-and-count so a `[]\n{}` stream is rejected, not accepted on
  # its last document.
  if ! jq -e -s 'length == 1 and (.[0] | type == "object")' "$AUDIT_CONFIG_DIR/tools.json" >/dev/null 2>&1; then
    printf '%s\n' '{}' > "$AUDIT_CONFIG_DIR/tools.json"
  fi
}

merge_audit_machine_data_tree() {
  local src_root="$1" dst_root="$2" machines_file="$3"
  [[ -d "$src_root" ]] || return 0
  local legacy_dir legacy_name canonical dst_dir
  while IFS= read -r -d '' legacy_dir; do
    legacy_name=$(basename "$legacy_dir")
    canonical=$(machine_key_for_legacy_name "$machines_file" "$legacy_name")
    dst_dir="$dst_root/$canonical"
    merge_tree_files "$legacy_dir" "$dst_dir"
  done < <(find "$src_root" -mindepth 1 -maxdepth 1 -type d -print0)
}

merge_legacy_state() {
  merge_run_config_state
  merge_audit_config_state

  merge_unique_lines "$LEGACY_SAFE_RUN_DATA_DIR/audit.log" "$RUN_DATA_DIR/audit.log"
  merge_unique_lines "$LEGACY_SAFE_AUDIT_DATA_DIR/host-allow-log.jsonl" "$AUDIT_DATA_DIR/host-allow-log.jsonl"
  merge_tree_files "$LEGACY_SAFE_AUDIT_DATA_DIR/checks" "$AUDIT_DATA_DIR/checks"
  merge_tree_files "$LEGACY_SAFE_AUDIT_DATA_DIR/ioc" "$AUDIT_DATA_DIR/ioc"
  merge_audit_machine_data_tree "$LEGACY_SAFE_AUDIT_DATA_DIR/results" "$AUDIT_DATA_DIR/results" "$AUDIT_CONFIG_DIR/machines.json"
  merge_audit_machine_data_tree "$LEGACY_SAFE_AUDIT_DATA_DIR/sbom" "$AUDIT_DATA_DIR/sbom" "$AUDIT_CONFIG_DIR/machines.json"
}

# Replace each installed skill directory as a whole: a file a newer release
# dropped must not linger in it.
install_agent_skills() {
  local src skill dest tmp
  [[ -d "$SKILL_SOURCE_DIR" ]] || die "missing agent skills source: $SKILL_SOURCE_DIR"
  mkdir -p -- "$SKILL_TARGET_DIR"
  for src in "$SKILL_SOURCE_DIR"/*/; do
    skill="$(basename -- "$src")"
    dest="$SKILL_TARGET_DIR/$skill"
    tmp="$(mktemp -d "$SKILL_TARGET_DIR/.$skill.XXXXXX")" || die "cannot stage agent skill $skill"
    if ! cp -R -- "$src." "$tmp/" || ! chmod -R u=rwX,go=rX -- "$tmp"; then
      rm -rf -- "$tmp"
      die "cannot stage agent skill $skill"
    fi
    rm -rf -- "$dest.previous"
    if [[ -e "$dest" || -L "$dest" ]]; then
      mv -- "$dest" "$dest.previous" || { rm -rf -- "$tmp"; die "cannot replace agent skill $dest"; }
    fi
    mv -- "$tmp" "$dest" || die "cannot install agent skill $dest"
    rm -rf -- "$dest.previous"
  done
  info "installed agent skills to $SKILL_TARGET_DIR"
}

# Link every installed skill into each present harness's skill directory.
# An entry safe did not create is never replaced: it is named and left.
link_agent_skills() {
  local dir root src skill link want
  local -a dirs=()
  if [[ -n "${SAFE_AGENT_SKILL_DIRS:-}" ]]; then
    IFS=':' read -r -a dirs <<<"$SAFE_AGENT_SKILL_DIRS"
  else
    dirs=("$HOME/.claude/skills" "$HOME/.codex/skills")
  fi
  for dir in "${dirs[@]}"; do
    [[ -n "$dir" ]] || continue
    root="$(dirname -- "$dir")"
    if [[ ! -d "$root" ]]; then
      info "agent skills: $root absent, not linking into $dir"
      continue
    fi
    mkdir -p -- "$dir"
    for src in "$SKILL_TARGET_DIR"/*/; do
      skill="$(basename -- "$src")"
      link="$dir/$skill"
      want="$SKILL_TARGET_DIR/$skill"
      if [[ -L "$link" ]]; then
        if [[ "$(readlink -- "$link")" == "$want" ]]; then
          continue
        fi
        warn "agent skills: $link already links to $(readlink -- "$link"); left as is"
      elif [[ -e "$link" ]]; then
        warn "agent skills: $link already exists; left as is (remove it to let safe link its skill)"
      else
        ln -s -- "$want" "$link"
        info "agent skills: linked $link"
      fi
    done
  done
}

seed_file() {
  local src="$1" dst="$2"
  if [[ -e "$dst" ]]; then
    info "config exists, skipping: $dst"
  else
    mkdir -p "$(dirname "$dst")"
    install -m 0644 "$src" "$dst"
    info "seeded $dst"
  fi
}

detect_local_tools_json() {
  local machine="$1" tool path entries=()
  for tool in osv-scanner grype syft govulncheck cargo-audit pip-audit socket; do
    path=$(command -v "$tool" 2>/dev/null || true)
    entries+=("$(jq -n --arg tool "$tool" --arg path "$path" '{key:$tool,value:(if $path == "" then null else $path end)}')")
  done
  printf '%s\n' "${entries[@]}" | jq -s --arg machine "$machine" '{($machine): from_entries}'
}

# Grants carry no reason field (operator ruling 2026-10-13). Strip the
# legacy key from existing grant stores at install time; writers no longer
# emit it and readers ignore it, so this is the one-time cleanup. Signed
# statement files in the sync state dir are NOT touched (editing would
# break their signatures) — they regenerate clean on the next signed export.
strip_grant_reasons() {
  local file tmp
  for file in "$RUN_CONFIG_DIR/host-allow.json" "$RUN_CONFIG_DIR/scripts-allow.json" "$RUN_CONFIG_DIR/blocked.json"; do
    [[ -f "$file" ]] || continue
    jq -e '(.packages // {}) | to_entries | map(.value | objects | has("reason")) | any' "$file" >/dev/null 2>&1 || continue
    tmp=$(stage_beside "$file") || continue
    if jq 'if (.packages | type) == "object" then .packages |= with_entries(.value |= (if type == "object" then del(.reason) else . end)) else . end' "$file" > "$tmp" 2>/dev/null; then
      mv "$tmp" "$file"
      info "stripped legacy grant reasons: $file"
    else
      rm -f "$tmp"
    fi
  done
  file="$RUN_CONFIG_DIR/private-registries.json"
  if [[ -f "$file" ]] && jq -e '(.registries // {}) | to_entries | map(.value | objects | has("reason")) | any' "$file" >/dev/null 2>&1; then
    tmp=$(stage_beside "$file") || tmp=""
    if [[ -n "$tmp" ]] && jq 'if (.registries | type) == "object" then .registries |= with_entries(.value |= (if type == "object" then del(.reason) else . end)) else . end' "$file" > "$tmp" 2>/dev/null; then
      mv "$tmp" "$file"
      info "stripped legacy grant reasons: $file"
    else
      [[ -n "$tmp" ]] && rm -f "$tmp"
    fi
  fi
}

migrate_dir "$LEGACY_SAFE_RUN_CONFIG_DIR" "$RUN_CONFIG_DIR"
migrate_dir "$LEGACY_SAFE_AUDIT_CONFIG_DIR" "$AUDIT_CONFIG_DIR"
migrate_dir "$LEGACY_SAFE_RUN_DATA_DIR" "$RUN_DATA_DIR"
migrate_dir "$LEGACY_SAFE_AUDIT_DATA_DIR" "$AUDIT_DATA_DIR"
merge_legacy_state
strip_grant_reasons

mkdir -p "$BIN_DIR"
# The dispatcher and its installed gate library are ONE upgrade unit: the
# dispatcher loads the library from beside itself and nothing else, so the two
# are always written by the same run, the library FIRST (never a new dispatcher
# with an old library, PR#30 review finding 2).
install -m 0644 "$REPO_DIR/lib/gate-lib.sh" "$GATE_LIB_TARGET"
info "installed gate library at $GATE_LIB_TARGET"
mkdir -p "$CONFIG_BASE"
# The agent contract and the scanner adapter sit beside the dispatcher like the library: found from its location, never from the configuration root.
install -m 0644 "$REPO_DIR/docs/contract/agent-contract.json" "$AGENT_CONTRACT_TARGET"
install -m 0644 "$REPO_DIR/share/tools.list" "$TOOLS_LIST_TARGET"
# Bun Security Scanner API adapter: consumed by hosts implementing Bun's
# scanner contract (mise aube via AUBE_SECURITY_SCANNER, bun >= 1.3 via
# bunfig). The gate injects the env var when this file is present.
render_scanner_adapter "$REPO_DIR/share/scanner.mjs" "$BIN_DIR/safe-scanner.mjs" "$(cd "$BIN_DIR" && pwd)/safe-audit"
# (the copies earlier releases kept under the configuration root are removed by cleanup_legacy_install_artifacts, once the new dispatcher is in place)
install_agent_skills
(( DO_AGENT_SKILLS )) && link_agent_skills
safe_core_build="$(mktemp "${TMPDIR:-/tmp}/safe-core.XXXXXX" 2>/dev/null)" || die "cannot allocate safe-core build output"
safe_core_version="$(tr -d '[:space:]' < "$REPO_DIR/VERSION")"
# The build starts the Go toolchain and nothing else: no revision stamping (the build would start `git`, found on the caller's PATH), no cgo (it would start a C compiler found there),
# no toolchain download, no module download, no workspace and no go.env of the caller's. This is the ONE definition of the core's build environment: the release updater runs this script
# under a cleared environment and builds the same way. The toolchain runs with the PATH the caller had (it finds its own helpers there, or its version manager), and with nothing else of
# the caller's environment but HOME and the three directories a build may be given (the updater gives isolated ones).
GO_BUILD_ENV=(GOENV=off GOTOOLCHAIN=local GOWORK=off GOPROXY=off GOFLAGS=-buildvcs=false CGO_ENABLED=0)
if ! (
  cd "$REPO_DIR"
  env -i HOME="$HOME" PATH="$(safe_caller_path)" TMPDIR="${TMPDIR:-/tmp}" \
    ${GOCACHE:+GOCACHE="$GOCACHE"} ${GOMODCACHE:+GOMODCACHE="$GOMODCACHE"} ${GOPATH:+GOPATH="$GOPATH"} \
    "${GO_BUILD_ENV[@]}" "$GO_BIN" build -trimpath -ldflags "-X main.version=$safe_core_version" \
    -o "$safe_core_build" ./cmd/safe-core
); then
  rm -f -- "$safe_core_build"
  die "safe-core build failed (the build runs offline, with the local toolchain only: GOTOOLCHAIN=local GOPROXY=off GOFLAGS=-buildvcs=false CGO_ENABLED=0; the core has no module dependency, so a message above about a module or a toolchain it would have downloaded means go.mod asks for a newer Go than $GO_BIN)"
fi
install_program "$REPO_DIR/bin/safe-run" "$BIN_DIR/safe-run"
install_program "$REPO_DIR/bin/safe-audit" "$BIN_DIR/safe-audit"
install -m 0755 "$safe_core_build" "$BIN_DIR/safe-core"
# Install the dispatcher last: a completed safe binary then has the matching
# safe-core/safe-run/safe-audit siblings already written by this install run.
install_program "$REPO_DIR/bin/safe" "$BIN_DIR/safe"
rm -f -- "$safe_core_build"
cleanup_legacy_install_artifacts
info "installed binaries to $BIN_DIR"

if (( DO_RUN )); then
  mkdir -p "$RUN_CONFIG_DIR" "$RUN_DATA_DIR"
  seed_file "$REPO_DIR/config/seed/run/host-allow.json" "$RUN_CONFIG_DIR/host-allow.json"
  seed_file "$REPO_DIR/config/seed/run/scripts-allow.json" "$RUN_CONFIG_DIR/scripts-allow.json"
  seed_file "$REPO_DIR/config/seed/run/sandbox-known.json" "$RUN_CONFIG_DIR/sandbox-known.json"
  seed_file "$REPO_DIR/config/seed/run/blocked.json" "$RUN_CONFIG_DIR/blocked.json"
  seed_file "$REPO_DIR/config/seed/run/config.json" "$RUN_CONFIG_DIR/config.json"
  touch "$RUN_DATA_DIR/audit.log"
fi

if (( DO_AUDIT )); then
  mkdir -p "$AUDIT_CONFIG_DIR" "$AUDIT_DATA_DIR"
  seed_file "$REPO_DIR/config/seed/audit/machines.json" "$AUDIT_CONFIG_DIR/machines.json"
  if [[ -e "$AUDIT_CONFIG_DIR/tools.json" ]]; then
    info "config exists, skipping: $AUDIT_CONFIG_DIR/tools.json"
  else
    local_machine=$(jq -r '.machines | to_entries[] | select(.value.type == "local") | .key' "$AUDIT_CONFIG_DIR/machines.json" | head -n 1)
    [[ -n "$local_machine" ]] || local_machine="local"
    detect_local_tools_json "$local_machine" > "$AUDIT_CONFIG_DIR/tools.json"
    info "seeded $AUDIT_CONFIG_DIR/tools.json"
  fi
  touch "$AUDIT_DATA_DIR/host-allow-log.jsonl"
fi

if (( DO_WRAPPERS )); then
  mkdir -p "$CONFIG_BASE"
  install -m 0644 "$REPO_DIR/lib/install-wrappers.zsh" "$WRAPPER_TARGET"
  install_gate_wrappers
  install_runner_links
  normalize_mise_shims
  touch "$ZSHRC"
  if grep -Fqx "$SOURCE_LINE" "$ZSHRC" || grep -Fqx 'source ~/.config/safe/install-wrappers.zsh' "$ZSHRC"; then
    info "wrapper source line already present in $ZSHRC"
  else
    {
      printf '\n'
      printf '# safe persistent install wrappers\n'
      printf '%s\n' "$SOURCE_LINE"
    } >> "$ZSHRC"
    info "added wrapper source line to $ZSHRC"
  fi
fi

mkdir -p "$COMPLETION_DIR"
install -m 0644 "$REPO_DIR/lib/completions/_safe" "$COMPLETION_TARGET"
touch "$ZSHRC"
if grep -Fqx "$FPATH_LINE" "$ZSHRC"; then
  info "completion fpath already present in $ZSHRC"
else
  {
    printf '\n'
    printf '# safe zsh completions\n'
    printf '%s\n' "$FPATH_LINE"
  } >> "$ZSHRC"
  info "added completion fpath line to $ZSHRC"
fi

# Installs a timer's units and enables it. `safe release follow` runs this
# installer under env -i, where the user manager is unreachable: the units are
# still refreshed and the timer enabled by an earlier install keeps running, so
# that case warns instead of failing the whole install.
install_user_timer() {
  local name="$1" what="$2" dir="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
  mkdir -p "$dir"
  install -m 0644 "$REPO_DIR/systemd/$name.service" "$dir/"
  install -m 0644 "$REPO_DIR/systemd/$name.timer" "$dir/"
  if ! command -v systemctl >/dev/null 2>&1; then
    warn "systemctl not found; timer units installed to $dir but not enabled"
  elif systemctl --user daemon-reload >/dev/null 2>&1 \
      && systemctl --user enable --now "$name.timer" >/dev/null 2>&1; then
    info "enabled $what ($name.timer)"
  else
    warn "user systemd manager unreachable; $name units installed to $dir; enable with: systemctl --user daemon-reload && systemctl --user enable --now $name.timer"
  fi
}

if (( DO_REVIEW_TIMER )); then
  install_user_timer safe-host-allow-review "weekly host-allow review timer"
fi

if (( DO_TOOLS_SCAN_TIMER )); then
  install_user_timer safe-tools-scan "daily tools-scan timer"
fi

record_release_follow_source

info ""
info "installed safe $("$BIN_DIR/safe" version | head -n 1 | awk '{print $2}')"
info "next steps:"
info "  1. Ensure $BIN_DIR is in PATH"
info "  2. Run: safe run link"
info "  3. Review: $AUDIT_CONFIG_DIR/machines.json"
info "  4. Run: safe audit setup"
info "  5. Verify: safe status"

if [[ "${#GATE_WRAPPER_FAILURES[@]}" -gt 0 ]]; then
  err "gate wrappers could not be installed for: ${GATE_WRAPPER_FAILURES[*]} — these tools are NOT gated"
  exit 1
fi
