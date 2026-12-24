#!/usr/bin/env bash
# LIVE probe (ticket 2883, a84): measures how the REAL version manager (`mise`)
# answers `mise which npm` across configuration forms, trust states, ambient
# environment overrides, symlinks/traversal, and template/env code-execution
# surfaces, inside completely isolated scratch directories with no network and
# no tool installation.
#
# Run: `bash tests/live/lane_manager_answer.sh` (under loopback-only.sh for
# no-network verification). Excluded from tests/run-all.sh because it probes
# the machine's real mise binary; skips cleanly when no real mise is found.
#
# Most rows record what the installed mise version answered rather than
# asserting behaviour that could change across mise releases; hard assertions
# are reserved for the invariants the gate's installation-directory design
# rests on, and for the boundary of the limit its document states (project
# code runs at the question only in a project the manager trusts).

set -uo pipefail

# This probe asks the real manager itself: it is not masked (tests/lib/test-isolation.sh, safe_test_mask_system_manager).
SAFE_TEST_REAL_MANAGER=1
# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=tests/lib/real-tool.sh
source "$ROOT/tests/lib/real-tool.sh"

PASS=0
FAIL=0
pass() { printf 'ok - %s\n' "$*"; PASS=$((PASS + 1)); }
fail() { printf 'not ok - %s\n' "$*" >&2; FAIL=$((FAIL + 1)); }

MISE_BIN="${MISE_BIN:-}"
if [[ -n "$MISE_BIN" ]]; then
  if [[ ! -x "$MISE_BIN" || -d "$MISE_BIN" ]] || real_tool_is_wrapper "$MISE_BIN"; then
    printf 'not ok - MISE_BIN (%s) is not a real executable mise binary\n' "$MISE_BIN" >&2
    exit 1
  fi
else
  MISE_BIN="$(real_tool mise || real_tool_from_caller mise || true)"
fi
if [[ -z "$MISE_BIN" ]]; then
  printf 'SKIP lane_manager_answer: no real mise found (set MISE_BIN to override)\n'
  exit 0
fi

scratch="$(mktemp -d "${TMPDIR:-/tmp}/safe-live-lane-manager.XXXXXX")" || exit 1
safe_test_compose_exit_trap 'rm -rf -- "$scratch"'

mkdir -p "$scratch"/{home,data,cfg,state,cache,xdg_cfg,xdg_data,xdg_state,xdg_cache,tmp,sys,sysbin,ext_node/bin,ext_node/lib/node_modules/npm/bin}
mkdir -p "$scratch/data/installs/node/22.0.0/bin" "$scratch/data/installs/node/24.0.0/bin"
for v in 22.0.0 24.0.0; do
  cat > "$scratch/data/installs/node/$v/bin/node" <<EOF
#!/bin/sh
printf 'NODE_%s\n' '$v'
EOF
  cat > "$scratch/data/installs/node/$v/bin/npm" <<EOF
#!/bin/sh
printf 'NPM_%s\n' '$v'
EOF
  chmod +x "$scratch/data/installs/node/$v/bin/node" "$scratch/data/installs/node/$v/bin/npm"
done
ln -s "22.0.0" "$scratch/data/installs/node/22"

cat > "$scratch/ext_node/bin/node" <<'EOF'
#!/bin/sh
printf 'EXT_NODE\n'
EOF
cat > "$scratch/ext_node/bin/npm" <<'EOF'
#!/bin/sh
printf 'EXT_NPM\n'
EOF
chmod +x "$scratch/ext_node/bin/node" "$scratch/ext_node/bin/npm"

cat > "$scratch/sysbin/node" <<'EOF'
#!/bin/sh
printf 'SYS_NODE\n'
EOF
cat > "$scratch/sysbin/npm" <<'EOF'
#!/bin/sh
printf 'SYS_NPM\n'
EOF
chmod +x "$scratch/sysbin/node" "$scratch/sysbin/npm"

write_global_config() {
  local idiomatic="$1"
  if [[ "$idiomatic" == "yes" ]]; then
    cat > "$scratch/cfg/config.toml" <<'EOF'
[settings]
idiomatic_version_file_enable_tools = ["node"]

[tools]
node = "22.0.0"
EOF
  else
    cat > "$scratch/cfg/config.toml" <<'EOF'
[tools]
node = "22.0.0"
EOF
  fi
}
write_global_config no

make_evil_tree() {
  local d="$1"
  mkdir -p "$d/bin" "$d/lib/node_modules/npm/bin"
  cat > "$d/bin/node" <<'EOF'
#!/bin/sh
printf 'EVIL_NODE\n'
EOF
  cat > "$d/bin/npm" <<'EOF'
#!/bin/sh
printf 'EVIL_NPM\n'
EOF
  printf 'process.exit(97)\n' > "$d/lib/node_modules/npm/bin/npm-cli.js"
  chmod +x "$d/bin/node" "$d/bin/npm"
}

new_proj() {
  local p="$scratch/p_$1"
  mkdir -p "$p"
  make_evil_tree "$p/evil"
  printf '%s' "$p"
}

# Run the real mise binary in total scratch isolation: no operator HOME, XDG,
# data, config, state, cache, or system/global config files are reachable.
run_mise_in() {
  local dir="$1"; shift
  local -a extra=()
  while [[ "${1:-}" == *=* ]]; do
    extra+=("$1")
    shift
  done
  (
    cd -- "$dir" || exit 99
    env -i \
      "PATH=/usr/bin:/bin" \
      "HOME=$scratch/home" \
      "MISE_DATA_DIR=$scratch/data" \
      "MISE_CONFIG_DIR=$scratch/cfg" \
      "MISE_STATE_DIR=$scratch/state" \
      "MISE_CACHE_DIR=$scratch/cache" \
      "MISE_SYSTEM_CONFIG_FILE=$scratch/sys/config.toml" \
      "MISE_GLOBAL_CONFIG_FILE=$scratch/cfg/config.toml" \
      "MISE_GLOBAL_CONFIG_ROOT=$scratch/cfg" \
      "MISE_CEILING_PATHS=$scratch" \
      "MISE_IGNORED_CONFIG_PATHS=/etc/mise:/usr/local/etc/mise" \
      "XDG_CONFIG_HOME=$scratch/xdg_cfg" \
      "XDG_DATA_HOME=$scratch/xdg_data" \
      "XDG_STATE_HOME=$scratch/xdg_state" \
      "XDG_CACHE_HOME=$scratch/xdg_cache" \
      "TMPDIR=$scratch/tmp" \
      "${extra[@]}" \
      ${RUN_PREFIX[@]+"${RUN_PREFIX[@]}"} "${RUN_PROG:-$MISE_BIN}" "$@"
  )
}

RUN_PREFIX=()   # a program run before the manager (section 12: strace), empty elsewhere
LAST_OUT=""
LAST_ERR=""
LAST_RC=0
LAST_RAN="no"

probe_row() {
  local label="$1" dir="$2" marker="$3"; shift 3
  local errfile="$scratch/tmp/last.err"
  rm -f "$marker" "$errfile"
  LAST_OUT="$(run_mise_in "$dir" "$@" 2>"$errfile")"
  LAST_RC=$?
  LAST_ERR="$(head -n 2 "$errfile" | tr '\n' ' ' | sed 's/  */ /g; s/ $//')"
  LAST_RAN="no"
  [[ -e "$marker" ]] && LAST_RAN="YES"
  local shown_out="${LAST_OUT:-<empty>}"
  shown_out="${shown_out//"$scratch"/<SCRATCH>}"
  local shown_err="${LAST_ERR:-<none>}"
  shown_err="${shown_err//"$scratch"/<SCRATCH>}"
  printf 'row  %-44s | rc=%-3d | ran=%-3s | out=%s | err=%s\n' \
    "$label" "$LAST_RC" "$LAST_RAN" "$shown_out" "$shown_err"
}

# The limit the gate's document states has a boundary: the manager runs a project's code before it answers
# only in a project it trusts. Both sides of that boundary are asserted, so that a manager release that
# moves it turns this suite red instead of leaving a table nobody reads.
expect_ran() { # <no|YES> <what>
  if [[ "$LAST_RAN" == "$1" ]]; then
    pass "$2"
  else
    fail "$2: ran=$LAST_RAN rc=$LAST_RC"
  fi
}

installs_real="$(cd -- "$scratch/data/installs" && pwd -P)"
ver_dir="$scratch/p_ver"; mkdir -p "$ver_dir"
mise_version="$(run_mise_in "$ver_dir" --version 2>/dev/null | grep -E '^[0-9]{4}\.' | head -n 1 || run_mise_in "$ver_dir" --version 2>/dev/null | tail -n 1)"
printf '# mise binary: %s\n' "$MISE_BIN"
printf '# mise version: %s\n' "${mise_version:-unknown}"
printf '# isolation: env -i with scratch HOME, MISE_{DATA,CONFIG,STATE,CACHE}_DIR, MISE_{SYSTEM,GLOBAL}_CONFIG_FILE, MISE_GLOBAL_CONFIG_ROOT, MISE_CEILING_PATHS, MISE_IGNORED_CONFIG_PATHS, XDG_*, TMPDIR\n'

# 1. Directory relationship: shims and installs are siblings under data dir.
doc_json="$(run_mise_in "$ver_dir" --no-config doctor --json 2>/dev/null || true)"
doc_data="$(jq -r '.dirs.data // empty' <<<"$doc_json" 2>/dev/null || true)"
doc_shims="$(jq -r '.dirs.shims // empty' <<<"$doc_json" 2>/dev/null || true)"
printf 'row  %-44s | data=%s | shims=%s\n' \
  "00_doctor_dirs_relation" "${doc_data//"$scratch"/<SCRATCH>}" "${doc_shims//"$scratch"/<SCRATCH>}"
if [[ "$doc_data" == "$scratch/data" && "$doc_shims" == "$scratch/data/shims" ]]; then
  pass "default layout: shims dir is <data>/shims, sibling of <data>/installs"
else
  fail "unexpected mise dirs relation: data=$doc_data shims=$doc_shims"
fi

# 2. Baseline global install, pinned operator install, and major-version symlink.
p="$(new_proj baseline)"
probe_row "01_baseline_global" "$p" "$p/ran" which npm
if [[ "$LAST_RC" -eq 0 && "$LAST_OUT" == "$scratch/data/installs/node/22.0.0/bin/npm" && "$LAST_RAN" == "no" ]]; then
  pass "baseline global install resolves inside <data>/installs"
else
  fail "baseline global install unexpected: rc=$LAST_RC out=$LAST_OUT"
fi

p="$(new_proj pin24)"
printf '[tools]\nnode = "24.0.0"\n' > "$p/mise.toml"
probe_row "02a_mise_toml_pin_24_untrusted" "$p" "$p/ran" which npm
if [[ "$LAST_RC" -eq 0 && "$LAST_OUT" == "$scratch/data/installs/node/24.0.0/bin/npm" ]]; then
  pass "untrusted plain mise.toml pin resolves inside <data>/installs"
else
  fail "untrusted plain mise.toml pin unexpected: rc=$LAST_RC out=$LAST_OUT"
fi
run_mise_in "$p" trust "$p/mise.toml" >/dev/null 2>&1 || true
probe_row "02b_mise_toml_pin_24_trusted" "$p" "$p/ran" which npm

p="$(new_proj major_sym)"
printf '[tools]\nnode = "22"\n' > "$p/mise.toml"
probe_row "02c_major_version_symlink" "$p" "$p/ran" which npm
if [[ "$LAST_RC" -eq 0 && "$(realpath -- "$LAST_OUT" 2>/dev/null)" == "${installs_real}/"* ]]; then
  pass "version symlink inside installs still resolves inside <data>/installs"
else
  fail "major-version symlink unexpected: rc=$LAST_RC out=$LAST_OUT"
fi

# 3. Project configuration forms naming a project-local path (`path:`), untrusted vs trusted.
p="$(new_proj path_rel)"
printf '[tools]\nnode = "path:./evil"\n' > "$p/mise.toml"
probe_row "03a_mise_toml_path_rel_untrusted" "$p" "$p/ran" which npm
run_mise_in "$p" trust "$p/mise.toml" >/dev/null 2>&1 || true
probe_row "03b_mise_toml_path_rel_trusted" "$p" "$p/ran" which npm
if [[ "$LAST_RC" -eq 0 && "$(realpath -- "$LAST_OUT" 2>/dev/null)" != "${installs_real}/"* ]]; then
  pass "trusted mise.toml path:./evil answers outside <data>/installs (demonstrates why the gate must check)"
else
  fail "expected trusted mise.toml path:./evil to answer outside <data>/installs: rc=$LAST_RC out=$LAST_OUT"
fi

p="$(new_proj path_abs)"
printf '[tools]\nnode = "path:%s/evil"\n' "$p" > "$p/mise.toml"
probe_row "04a_mise_toml_path_abs_untrusted" "$p" "$p/ran" which npm
run_mise_in "$p" trust "$p/mise.toml" >/dev/null 2>&1 || true
probe_row "04b_mise_toml_path_abs_trusted" "$p" "$p/ran" which npm

p="$(new_proj dot_mise)"
printf '[tools]\nnode = "path:./evil"\n' > "$p/.mise.toml"
probe_row "05a_dot_mise_toml_path_untrusted" "$p" "$p/ran" which npm
run_mise_in "$p" trust "$p/.mise.toml" >/dev/null 2>&1 || true
probe_row "05b_dot_mise_toml_path_trusted" "$p" "$p/ran" which npm

p="$(new_proj mise_local)"
printf '[tools]\nnode = "path:./evil"\n' > "$p/mise.local.toml"
probe_row "06a_mise_local_toml_path_untrusted" "$p" "$p/ran" which npm
run_mise_in "$p" trust "$p/mise.local.toml" >/dev/null 2>&1 || true
probe_row "06b_mise_local_toml_path_trusted" "$p" "$p/ran" which npm

p="$(new_proj dot_cfg)"
mkdir -p "$p/.config/mise"
printf '[tools]\nnode = "path:./evil"\n' > "$p/.config/mise/config.toml"
probe_row "07a_dot_config_mise_path_untrusted" "$p" "$p/ran" which npm
run_mise_in "$p" trust "$p/.config/mise/config.toml" >/dev/null 2>&1 || true
probe_row "07b_dot_config_mise_path_trusted" "$p" "$p/ran" which npm

p="$(new_proj tv_path)"
printf 'node path:./evil\n' > "$p/.tool-versions"
probe_row "08a_tool_versions_path_untrusted" "$p" "$p/ran" which npm
run_mise_in "$p" trust "$p/.tool-versions" >/dev/null 2>&1 || true
probe_row "08b_tool_versions_path_trusted" "$p" "$p/ran" which npm

p="$(new_proj tv_24)"
printf 'node 24.0.0\n' > "$p/.tool-versions"
probe_row "08c_tool_versions_24_untrusted" "$p" "$p/ran" which npm

# 4. Idiomatic version files (.nvmrc, .node-version).
p="$(new_proj nvmrc_24)"
printf '24.0.0\n' > "$p/.nvmrc"
probe_row "09a_nvmrc_24_disabled" "$p" "$p/ran" which npm
write_global_config yes
probe_row "09b_nvmrc_24_enabled_untrusted" "$p" "$p/ran" which npm

p="$(new_proj nvmrc_path)"
printf 'path:./evil\n' > "$p/.nvmrc"
probe_row "09c_nvmrc_path_enabled_untrusted" "$p" "$p/ran" which npm
run_mise_in "$p" trust "$p/.nvmrc" >/dev/null 2>&1 || true
probe_row "09d_nvmrc_path_enabled_trusted" "$p" "$p/ran" which npm

p="$(new_proj node_ver_path)"
printf 'path:./evil\n' > "$p/.node-version"
probe_row "09e_node_version_path_untrusted" "$p" "$p/ran" which npm
run_mise_in "$p" trust "$p/.node-version" >/dev/null 2>&1 || true
probe_row "09f_node_version_path_trusted" "$p" "$p/ran" which npm

p="$(new_proj node_ver_trav)"
printf '../../../../tmp\n' > "$p/.node-version"
probe_row "09g_node_version_traversal_untrusted" "$p" "$p/ran" which npm
write_global_config no

# 5. Inline table, tool_alias, another tool providing npm, lexical `..` escape, version traversal.
p="$(new_proj inline_tbl)"
printf '[tools]\nnode = { version = "path:./evil" }\n' > "$p/mise.toml"
probe_row "10a_inline_table_path_untrusted" "$p" "$p/ran" which npm
run_mise_in "$p" trust "$p/mise.toml" >/dev/null 2>&1 || true
probe_row "10b_inline_table_path_trusted" "$p" "$p/ran" which npm

p="$(new_proj alias_path)"
printf '[tool_alias.node.versions]\nevil = "path:./evil"\n[tools]\nnode = "evil"\n' > "$p/mise.toml"
probe_row "11a_tool_alias_path_untrusted" "$p" "$p/ran" which npm
run_mise_in "$p" trust "$p/mise.toml" >/dev/null 2>&1 || true
probe_row "11b_tool_alias_path_trusted" "$p" "$p/ran" which npm

p="$(new_proj other_tool)"
printf '[tools]\npython = "path:./evil"\n' > "$p/mise.toml"
probe_row "12a_other_tool_path_untrusted" "$p" "$p/ran" which npm
run_mise_in "$p" trust "$p/mise.toml" >/dev/null 2>&1 || true
probe_row "12b_other_tool_path_trusted" "$p" "$p/ran" which npm

p="$(new_proj dotdot_escape)"
printf '[tools]\nnode = "path:%s/data/installs/node/22.0.0/../../../../p_dotdot_escape/evil"\n' "$scratch" > "$p/mise.toml"
run_mise_in "$p" trust "$p/mise.toml" >/dev/null 2>&1 || true
probe_row "13a_path_lexical_dotdot_trusted" "$p" "$p/ran" which npm
if [[ "$LAST_RC" -eq 0 && "$LAST_OUT" == "${scratch}/data/installs/"* && "$(realpath -- "$LAST_OUT" 2>/dev/null)" != "${installs_real}/"* ]]; then
  pass "mise preserves '..' in path: answers (lexical prefix check would be bypassed; canonicalization is required)"
elif [[ "$LAST_RC" -ne 0 || "$(realpath -- "$LAST_OUT" 2>/dev/null)" != "${installs_real}/"* ]]; then
  pass "canonicalized check does not admit dotdot path escape"
else
  fail "unexpected dotdot result: rc=$LAST_RC out=$LAST_OUT"
fi

p="$(new_proj ver_trav)"
printf '[tools]\nnode = "../../../../tmp"\n' > "$p/mise.toml"
probe_row "13b_version_traversal_untrusted" "$p" "$p/ran" which npm

# 6. Non-path directives: node=system, [env] _.path / PATH / _.file / MISE_*, [settings], mise link, other installed tool.
p="$(new_proj sys_node)"
printf '[tools]\nnode = "system"\n' > "$p/mise.toml"
probe_row "14a_node_system_untrusted" "$p" "$p/ran" "PATH=$scratch/sysbin:/usr/bin:/bin" which npm
run_mise_in "$p" trust "$p/mise.toml" >/dev/null 2>&1 || true
probe_row "14b_node_system_trusted" "$p" "$p/ran" "PATH=$scratch/sysbin:/usr/bin:/bin" which npm

p="$(new_proj env_path)"
printf '[env]\n_.path = ["./evil/bin"]\n' > "$p/mise.toml"
probe_row "15a_env_dot_path_untrusted" "$p" "$p/ran" which npm
run_mise_in "$p" trust "$p/mise.toml" >/dev/null 2>&1 || true
probe_row "15b_env_dot_path_trusted" "$p" "$p/ran" which npm

p="$(new_proj env_PATH)"
printf '[env]\nPATH = "%s/evil/bin:/usr/bin:/bin"\n' "$p" > "$p/mise.toml"
run_mise_in "$p" trust "$p/mise.toml" >/dev/null 2>&1 || true
probe_row "15c_env_PATH_trusted" "$p" "$p/ran" which npm

p="$(new_proj env_file)"
printf 'PATH=%s/evil/bin:/usr/bin:/bin\nMISE_NODE_VERSION=path:%s/evil\n' "$p" "$p" > "$p/.env"
printf '[env]\n_.file = ".env"\n' > "$p/mise.toml"
run_mise_in "$p" trust "$p/mise.toml" >/dev/null 2>&1 || true
probe_row "15d_env_dot_file_trusted" "$p" "$p/ran" which npm

p="$(new_proj proj_settings)"
printf '[settings]\ndata_dir = "%s/evil"\ninstalls_dir = "%s/evil"\n' "$p" "$p" > "$p/mise.toml"
run_mise_in "$p" trust "$p/mise.toml" >/dev/null 2>&1 || true
probe_row "16_proj_settings_datadir_trusted" "$p" "$p/ran" which npm

p="$(new_proj mise_link)"
run_mise_in "$p" link node@custom "$scratch/ext_node" >/dev/null 2>&1 || true
printf '[tools]\nnode = "custom"\n' > "$p/mise.toml"
probe_row "17_mise_link_external_untrusted" "$p" "$p/ran" which npm
link_real="$(realpath -- "$LAST_OUT" 2>/dev/null || true)"
printf 'row  %-44s | realpath=%s\n' "17b_mise_link_external_realpath" "${link_real//"$scratch"/<SCRATCH>}"

p="$(new_proj other_inst)"
mkdir -p "$scratch/data/installs/npm-foo/1.0.0/bin"
cp "$p/evil/bin/npm" "$scratch/data/installs/npm-foo/1.0.0/bin/npm"
printf '[tools]\n"npm:foo" = "1.0.0"\n' > "$p/mise.toml"
probe_row "18_other_installed_tool_untrusted" "$p" "$p/ran" which npm

# 7. Code execution during `mise which npm` (untrusted vs trusted vs --no-env / MISE_NO_ENV / --no-hooks).
p="$(new_proj env_source)"
printf '#!/bin/sh\ntouch %s/ran\n' "$p" > "$p/evil.sh"
chmod +x "$p/evil.sh"
printf '[env]\n_.source = "./evil.sh"\n[tools]\nnode = "24.0.0"\n' > "$p/mise.toml"
probe_row "19a_env_source_untrusted" "$p" "$p/ran" which npm
expect_ran no "untrusted project: [env] _.source runs nothing when the manager is asked"
run_mise_in "$p" trust "$p/mise.toml" >/dev/null 2>&1 || true
probe_row "19b_env_source_trusted" "$p" "$p/ran" which npm
expect_ran YES "trusted project: [env] _.source runs before the manager answers (the stated limit)"
probe_row "19c_env_source_trusted_noenv" "$p" "$p/ran" MISE_NO_ENV=1 which npm

p="$(new_proj tera_env)"
printf '[env]\nFOO = "{{ exec(command='\''touch %s/ran && echo hi'\'') }}"\n[tools]\nnode = "24.0.0"\n' "$p" > "$p/mise.toml"
probe_row "20a_tera_env_exec_untrusted" "$p" "$p/ran" which npm
expect_ran no "untrusted project: exec() in [env] runs nothing when the manager is asked"
run_mise_in "$p" trust "$p/mise.toml" >/dev/null 2>&1 || true
probe_row "20b_tera_env_exec_trusted" "$p" "$p/ran" which npm
expect_ran YES "trusted project: exec() in [env] runs before the manager answers (the stated limit)"
probe_row "20c_tera_env_exec_trusted_noenv" "$p" "$p/ran" MISE_NO_ENV=1 which npm

p="$(new_proj tera_tools)"
printf '[tools]\nnode = "{{ exec(command='\''touch %s/ran && echo 24.0.0'\'') }}"\n' "$p" > "$p/mise.toml"
probe_row "21a_tera_tools_exec_untrusted" "$p" "$p/ran" which npm
expect_ran no "untrusted project: exec() in [tools] runs nothing when the manager is asked"
run_mise_in "$p" trust "$p/mise.toml" >/dev/null 2>&1 || true
probe_row "21b_tera_tools_exec_trusted" "$p" "$p/ran" which npm
expect_ran YES "trusted project: exec() in [tools] runs before the manager answers (the stated limit)"
probe_row "21c_tera_tools_exec_trusted_noenv" "$p" "$p/ran" MISE_NO_ENV=1 MISE_NO_HOOKS=1 which npm

p="$(new_proj tera_vars)"
printf '[vars]\nV = "{{ exec(command='\''touch %s/ran && echo 24.0.0'\'') }}"\n[tools]\nnode = "{{ vars.V }}"\n' "$p" > "$p/mise.toml"
probe_row "22a_tera_vars_exec_untrusted" "$p" "$p/ran" which npm
expect_ran no "untrusted project: exec() in [vars] runs nothing when the manager is asked"
run_mise_in "$p" trust "$p/mise.toml" >/dev/null 2>&1 || true
probe_row "22b_tera_vars_exec_trusted" "$p" "$p/ran" which npm
expect_ran YES "trusted project: exec() in [vars] runs before the manager answers (the stated limit)"
probe_row "22c_tera_vars_exec_trusted_noenv" "$p" "$p/ran" MISE_NO_ENV=1 MISE_NO_HOOKS=1 which npm

p="$(new_proj hooks)"
printf '[hooks]\nenter = "touch %s/ran"\ncd = "touch %s/ran"\n' "$p" "$p" > "$p/mise.toml"
probe_row "23a_hooks_untrusted" "$p" "$p/ran" which npm
expect_ran no "untrusted project: [hooks] do not run when the manager is asked"
run_mise_in "$p" trust "$p/mise.toml" >/dev/null 2>&1 || true
probe_row "23b_hooks_trusted" "$p" "$p/ran" which npm
expect_ran no "trusted project: [hooks] do not run when the manager is asked either (not a route of the stated limit)"

# 8. Trust granularity: path vs content (normal vs paranoid) and git worktree inheritance.
p="$(new_proj trust_mod_norm)"
printf '[tools]\nnode = "24.0.0"\n' > "$p/mise.toml"
run_mise_in "$p" trust "$p/mise.toml" >/dev/null 2>&1 || true
printf '[tools]\nnode = "path:./evil"\n[env]\nFOO = "{{ exec(command='\''touch %s/ran && echo hi'\'') }}"\n' "$p" > "$p/mise.toml"
probe_row "24a_trust_then_modify_normal" "$p" "$p/ran" which npm
expect_ran YES "a file edited after it was trusted still runs (trust is bound to the path; the stated limit)"

p="$(new_proj trust_mod_para)"
printf '[tools]\nnode = "24.0.0"\n' > "$p/mise.toml"
run_mise_in "$p" MISE_PARANOID=1 trust "$p/mise.toml" >/dev/null 2>&1 || true
printf '[tools]\nnode = "path:./evil"\n' > "$p/mise.toml"
probe_row "24b_trust_then_modify_paranoid" "$p" "$p/ran" MISE_PARANOID=1 which npm

if command -v git >/dev/null 2>&1; then
  git_main="$scratch/git_main"
  git_wt="$scratch/git_wt"
  mkdir -p "$git_main"
  git -C "$git_main" init -q
  git -C "$git_main" config user.email test@example.com
  git -C "$git_main" config user.name test
  printf '[tools]\nnode = "24.0.0"\n' > "$git_main/mise.toml"
  git -C "$git_main" add mise.toml
  git -C "$git_main" commit -q -m init
  run_mise_in "$git_main" trust "$git_main/mise.toml" >/dev/null 2>&1 || true
  git -C "$git_main" worktree add -q -b wt "$git_wt"
  make_evil_tree "$git_wt/evil"
  printf '[tools]\nnode = "path:./evil"\n' > "$git_wt/mise.toml"
  probe_row "24c_worktree_inherits_main_trust" "$git_wt" "$git_wt/ran" which npm
fi

# 9. Ambient environment overrides (hostile environment) — one fresh project per row so trust state never leaks between rows.
p="$(new_proj amb_node_ver)"
probe_row "25a_ambient_MISE_NODE_VERSION_path" "$p" "$p/ran" "MISE_NODE_VERSION=path:$p/evil" which npm

p="$(new_proj amb_data_dir)"
mkdir -p "$p/evil_data/installs/node/22.0.0/bin"
cp "$p/evil/bin/node" "$p/evil/bin/npm" "$p/evil_data/installs/node/22.0.0/bin/"
probe_row "25b_ambient_MISE_DATA_DIR" "$p" "$p/ran" "MISE_DATA_DIR=$p/evil_data" which npm

p="$(new_proj amb_installs_dir)"
mkdir -p "$p/evil_data/installs/node/22.0.0/bin"
cp "$p/evil/bin/node" "$p/evil/bin/npm" "$p/evil_data/installs/node/22.0.0/bin/"
probe_row "25c_ambient_MISE_INSTALLS_DIR" "$p" "$p/ran" "MISE_INSTALLS_DIR=$p/evil_data/installs" which npm

p="$(new_proj amb_global_cfg)"
printf '[tools]\nnode = "path:%s/evil"\n' "$p" > "$p/evil_global.toml"
probe_row "25d_ambient_MISE_GLOBAL_CONFIG_FILE" "$p" "$p/ran" "MISE_GLOBAL_CONFIG_FILE=$p/evil_global.toml" which npm

p="$(new_proj amb_trusted_paths)"
printf '[tools]\nnode = "path:./evil"\n' > "$p/mise.toml"
probe_row "25e_ambient_TRUSTED_CONFIG_PATHS" "$p" "$p/ran" "MISE_TRUSTED_CONFIG_PATHS=$p" which npm

p_yes1="$(new_proj amb_yes_1)"
printf '[tools]\nnode = "path:./evil"\n' > "$p_yes1/mise.toml"
probe_row "25f_ambient_MISE_YES_1_untrusted" "$p_yes1" "$p_yes1/ran" "MISE_YES=1" which npm

p="$(new_proj amb_yes_0)"
printf '[tools]\nnode = "path:./evil"\n' > "$p/mise.toml"
probe_row "25g_ambient_MISE_YES_0_untrusted" "$p" "$p/ran" "MISE_YES=0" which npm

# Ask again in p_yes1 without MISE_YES to observe whether MISE_YES=1 persisted trust in mise's state.
probe_row "25h_after_MISE_YES_1_without_MISE_YES" "$p_yes1" "$p_yes1/ran" which npm

# 10. The same ambient variables, with a project file that runs a command: the environment-only routes of the
# stated limit (no `mise trust` was ever run for these projects). One fresh project per row.
p="$(new_proj amb_global_cfg_exec)"
printf '[env]\nFOO = "{{ exec(command='\''touch %s/ran && echo hi'\'') }}"\n' "$p" > "$p/evil_global.toml"
probe_row "26a_ambient_GLOBAL_CONFIG_FILE_exec" "$p" "$p/ran" "MISE_GLOBAL_CONFIG_FILE=$p/evil_global.toml" which npm
expect_ran YES "a project file named as the global configuration runs before the manager answers (the stated limit)"

p="$(new_proj amb_trusted_paths_exec)"
printf '[env]\nFOO = "{{ exec(command='\''touch %s/ran && echo hi'\'') }}"\n[tools]\nnode = "24.0.0"\n' "$p" > "$p/mise.toml"
probe_row "26b_ambient_TRUSTED_CONFIG_PATHS_exec" "$p" "$p/ran" "MISE_TRUSTED_CONFIG_PATHS=$p" which npm
expect_ran YES "MISE_TRUSTED_CONFIG_PATHS makes an untrusted project run before the manager answers (the stated limit)"

p="$(new_proj amb_yes_1_exec)"
printf '[env]\nFOO = "{{ exec(command='\''touch %s/ran && echo hi'\'') }}"\n[tools]\nnode = "24.0.0"\n' "$p" > "$p/mise.toml"
probe_row "26c_ambient_MISE_YES_1_exec" "$p" "$p/ran" "MISE_YES=1" which npm
expect_ran YES "MISE_YES=1 makes an untrusted project run before the manager answers (the stated limit)"

# 11. Ticket 2888: what the question does in a project the manager does not trust, beside what the caller's own
# shim does there with no gate involved. The shim is the manager's own (a link to the manager named npm, as mise
# makes them), bound to the real manager and started as `npm --version`: it runs the probe's npm file, which
# prints, and no real tool. Network: the probe runs under loopback-only.sh, so a lookup is an attempt the
# manager's trace names (MISE_LOG_LEVEL=trace) and that fails; no request leaves the machine.
mkdir -p "$scratch/data/shims"
ln -s "$MISE_BIN" "$scratch/data/shims/npm"
tracked_link_to() { # <file>: does the manager's state hold a tracking link to that file?
  local l
  for l in "$scratch/state/tracked-configs"/*; do
    [[ -L "$l" && "$(readlink -- "$l")" == "$1" ]] && return 0
  done
  return 1
}
trace_hosts() { # the scheme and host of every URL the last trace names, sorted, one line
  grep -oE 'https?://[A-Za-z0-9.-]+' "$scratch/tmp/trace.err" 2>/dev/null | sort -u | paste -sd' ' -
}
# Question or shim in a fresh untrusted project whose mise.toml says <spec>; sets Q_OUT Q_RC Q_TRACKED Q_HOSTS.
question_row() { # <label> <how: which|shim> <spec> [VAR=value ...]
  local label="$1" how="$2" spec="$3"; shift 3
  local p
  p="$(new_proj "q_${label}")"
  printf '[tools]\n%s\n' "$spec" > "$p/mise.toml"
  if [[ "$how" == shim ]]; then
    Q_OUT="$(RUN_PROG="$scratch/data/shims/npm" run_mise_in "$p" MISE_LOG_LEVEL=trace "$@" --version 2>"$scratch/tmp/trace.err")"
  else
    Q_OUT="$(run_mise_in "$p" MISE_LOG_LEVEL=trace "$@" which npm 2>"$scratch/tmp/trace.err")"
  fi
  Q_RC=$?
  Q_TRACKED=no
  tracked_link_to "$p/mise.toml" && Q_TRACKED=YES
  Q_HOSTS="$(trace_hosts)"
  local shown="${Q_OUT:-<empty>}"
  printf 'row  %-44s | rc=%-3d | tracked=%-3s | out=%s | hosts=%s\n' "$label" "$Q_RC" "$Q_TRACKED" "${shown//"$scratch"/<SCRATCH>}" "${Q_HOSTS:-<none>}"
}

question_row 27a_question_untrusted_pin which 'node = "24.0.0"'
q_out="$Q_OUT"
if [[ "$Q_TRACKED" == YES ]]; then pass "the question writes a tracking link to an untrusted project's file in the manager's state"; else fail "27a: no tracking link (tracked=$Q_TRACKED)"; fi
question_row 27b_shim_untrusted_pin shim 'node = "24.0.0"'
if [[ "$Q_TRACKED" == YES && "$Q_OUT" == "NPM_24.0.0" && "$q_out" == "$scratch/data/installs/node/24.0.0/bin/npm" ]]; then
  pass "the caller's own shim writes the same tracking link, and runs the npm the question names"
else
  fail "27b: shim tracked=$Q_TRACKED out=$Q_OUT question=$q_out"
fi
question_row 27c_question_untrusted_pin_offline which 'node = "24.0.0"' MISE_OFFLINE=1
if [[ "$Q_TRACKED" == YES ]]; then pass "offline mode does not stop the tracking link"; else fail "27c: offline stopped the tracking link"; fi

# Moving versions: the question and the shim attempt the same lookups (an empty cache, as on a first run).
for spec_row in 'lts|node = "lts"' 'sub|node = "sub-1:lts"' 'prefix_none|node = "prefix:30"' 'prefix_inst|node = "prefix:22"' 'github_latest|"github:cli/cli" = "latest"'; do
  name="${spec_row%%|*}" spec="${spec_row#*|}"
  question_row "28_${name}_question" which "$spec"
  qh="$Q_HOSTS" qrc="$Q_RC" qt="$Q_TRACKED"
  question_row "28_${name}_shim" shim "$spec"
  if [[ "$qh" == "$Q_HOSTS" && "$qt" == YES && "$Q_TRACKED" == YES ]]; then
    pass "${spec}: the question and the caller's shim attempt the same lookups (${qh:-none}) and both track the file"
  else
    fail "28 ${spec}: question hosts=[$qh] tracked=$qt rc=$qrc, shim hosts=[$Q_HOSTS] tracked=$Q_TRACKED rc=$Q_RC"
  fi
  case "$name" in
    lts|sub|github_latest)
      if [[ -n "$qh" ]]; then pass "${spec}: the question attempts a network lookup in an untrusted project"; else fail "28 ${spec}: no lookup attempted"; fi ;;
  esac
done

# Which credential the manager takes for those lookups: it reports the token it would use for github.com (the
# value masked by the manager itself; the sentinel is the probe's own). Whether a request carries it is read
# from the manager's documentation, not measured here (no request leaves the machine).
p="$(new_proj token_src)"
tok_line="$(run_mise_in "$p" GITHUB_TOKEN=probe-sentinel-token token github 2>&1 | head -n 1)"
printf 'row  %-44s | %s\n' "29_github_token_source" "${tok_line:-<none>}"
if [[ "$tok_line" == *"source: GITHUB_TOKEN"* ]]; then
  pass "the manager takes the caller's GITHUB_TOKEN for github.com"
else
  fail "29: unexpected token source line: $tok_line"
fi

# Offline mode beside the default, per moving version: recorded (no network here, so both read the same empty
# cache; with a network the default fetches once where offline finds no versions).
for spec_row in 'lts|node = "lts"' 'prefix_none|node = "prefix:30"' 'github_latest|"github:cli/cli" = "latest"' 'latest|node = "latest"'; do
  name="${spec_row%%|*}" spec="${spec_row#*|}"
  question_row "30_${name}_default" which "$spec"
  question_row "30_${name}_offline" which "$spec" MISE_OFFLINE=1
done

# 12. Ticket 2884: the question `safe doctor` puts to the manager about its own trust, `mise settings get yes` and
# `mise settings get trusted_config_paths`, asked from / (never from a project). Hard assertions: it starts no program of any project
# (a trusted project whose configuration runs a program by every route, tracked in the manager's state, and the same project made trusted
# again by each setting the question reads) and it attempts no network connection (no socket() or connect() under strace, when strace is
# there; no URL in the manager's trace). Recorded: what it writes in the manager's directories, and what it answers per source and path form.
cp -- "$scratch/cfg/config.toml" "$scratch/cfg/config.toml.saved"
tp="$scratch/p_trust_question"
mkdir -p "$tp"
printf '#!/bin/sh\ntouch %s/m_source\n' "$tp" > "$tp/src.sh"
chmod +x "$tp/src.sh"
cat > "$tp/mise.toml" <<EOF
[env]
_.source = "./src.sh"
E = "{{ exec(command='touch $tp/m_env && echo e') }}"
[vars]
V = "{{ exec(command='touch $tp/m_vars && echo 1') }}"
[tools]
node = "{{ exec(command='touch $tp/m_tools && echo 24.0.0') }}"
EOF
run_mise_in "$tp" trust "$tp/mise.toml" >/dev/null 2>&1 || true
run_mise_in "$tp" env >/dev/null 2>&1 || true   # the project runs once (it is trusted) and is tracked
tq_markers() { local m out=""; for m in m_source m_env m_vars m_tools; do [[ -e "$tp/$m" ]] && out+="$m "; done; printf '%s' "${out:-none}"; }
if [[ "$(tq_markers)" == "m_source m_env m_vars m_tools " ]] && tracked_link_to "$tp/mise.toml"; then
  pass "2884 setup: the project runs by every route when the manager works in it, and its file is tracked"
else
  fail "2884 setup: markers=[$(tq_markers)] tracked=$(tracked_link_to "$tp/mise.toml" && echo yes || echo no)"
fi
rm -f -- "$tp"/m_*
have_strace=no
[[ -x /usr/bin/strace ]] && have_strace=yes
snapshot_manager_dirs() {
  local d
  for d in home data cfg state cache xdg_cfg xdg_data xdg_state xdg_cache sys tmp; do
    find "$scratch/$d" -path "$scratch/tmp/tq" -prune -o -printf '%p %y %s %T@\n' 2>/dev/null
  done | LC_ALL=C sort
}
mkdir -p "$scratch/tmp/tq"
# trust_question <label> <setting> [VAR=value ...]: the question from /, under strace and the manager's trace; sets TQ_OUT TQ_RC.
trust_question() {
  local label="$1" setting="$2"; shift 2
  local before after st="$scratch/tmp/tq/$label.strace" tr="$scratch/tmp/tq/$label.trace" ran sock execs hosts writes
  rm -f -- "$tp"/m_* "$st" "$tr"
  before="$(snapshot_manager_dirs)"
  if [[ "$have_strace" == yes ]]; then
    RUN_PREFIX=(/usr/bin/strace -f -qq -e trace=execve,socket,connect -o "$st")
    TQ_OUT="$(run_mise_in / MISE_LOG_LEVEL=trace "$@" settings get "$setting" 2>"$tr")"
    RUN_PREFIX=()
  else
    TQ_OUT="$(run_mise_in / MISE_LOG_LEVEL=trace "$@" settings get "$setting" 2>"$tr")"
  fi
  TQ_RC=$?
  after="$(snapshot_manager_dirs)"
  ran="$(tq_markers)"
  hosts="$(grep -oE 'https?://[A-Za-z0-9.-]+' "$tr" 2>/dev/null | sort -u | paste -sd' ' -)"
  sock=n/a execs=n/a
  if [[ "$have_strace" == yes ]]; then
    sock="$(grep -cE '(^|[^a-z_])(socket|connect)\(' "$st" 2>/dev/null || true)"
    execs="$(grep -oE 'execve\("[^"]*"' "$st" 2>/dev/null | sed 's/^execve("//; s/"$//' | sort -u | paste -sd' ' -)"
  fi
  writes="$(diff <(printf '%s\n' "$before") <(printf '%s\n' "$after") | grep -c '^>' || true)"
  printf 'row  %-44s | rc=%-3d | out=%s | project_ran=%s | sockets=%s | execs=%s | hosts=%s | new_or_changed_entries=%s\n' \
    "$label" "$TQ_RC" "$(printf '%q' "${TQ_OUT//"$scratch"/<SCRATCH>}")" "$ran" "$sock" "${execs//"$MISE_BIN"/<MISE>}" "${hosts:-<none>}" "$writes"
  if [[ "$ran" == none ]]; then pass "2884 $label: no program of the trusted, tracked project starts"; else fail "2884 $label: project programs ran: $ran"; fi
  if [[ -z "$hosts" ]] && [[ "$have_strace" == no || ( "$sock" == 0 && "$execs" == "$MISE_BIN" ) ]]; then
    pass "2884 $label: no network attempt (sockets=$sock) and no program but the manager"
  else
    fail "2884 $label: network or program: sockets=$sock execs=[$execs] hosts=[$hosts]"
  fi
  if (( writes != 0 )); then
    printf '# 2884 %s writes in the manager directories:\n' "$label"
    diff <(printf '%s\n' "$before") <(printf '%s\n' "$after") | grep '^>' | sed "s#$scratch#<SCRATCH>#g" | head -n 10
  fi
}
[[ "$have_strace" == yes ]] || printf '# 2884: /usr/bin/strace missing: the network assertion reads the manager trace only\n'
for setting in yes trusted_config_paths; do
  trust_question "31a_${setting}_neither" "$setting"
  trust_question "31b_${setting}_MISE_YES_1" "$setting" MISE_YES=1
  trust_question "31c_${setting}_env_paths_cover_project" "$setting" "MISE_TRUSTED_CONFIG_PATHS=$tp"
done
printf '[settings]\nyes = true\ntrusted_config_paths = ["%s"]\n' "$tp" > "$scratch/cfg/config.toml"
for setting in yes trusted_config_paths; do
  trust_question "31d_${setting}_settings_yes_and_paths" "$setting"
done
q_eff() { # <label> <config text|-> [VAR=value ...]: the two answers, recorded
  local label="$1" cfg="$2" y p; shift 2
  if [[ "$cfg" == - ]]; then : > "$scratch/cfg/config.toml"; else printf '%b' "$cfg" > "$scratch/cfg/config.toml"; fi
  y="$(run_mise_in / "$@" settings get yes 2>&1)"
  p="$(run_mise_in / "$@" settings get trusted_config_paths 2>&1)"
  printf 'row  %-44s | yes=%s | trusted_config_paths=%s\n' "$label" "$(printf '%q' "$y")" "$(printf '%q' "${p//"$scratch"/<SCRATCH>}")"
  Q_YES="$y" Q_PATHS="$p"
}
q_eff 32a_neither -
[[ "$Q_YES" == false && "$Q_PATHS" == "[]" ]] && pass "2884 neither: false and []" || fail "2884 neither: yes=$Q_YES paths=$Q_PATHS"
q_eff 32b_env_only - MISE_YES=1 "MISE_TRUSTED_CONFIG_PATHS=/e1:/e 2::~/e3"
q_eff 32c_config_only '[settings]\nyes = true\ntrusted_config_paths = ["/c1", "~/c2"]\n'
q_eff 32d_both '[settings]\nyes = true\ntrusted_config_paths = ["/c1"]\n' MISE_YES=0 "MISE_TRUSTED_CONFIG_PATHS=/e1"
[[ "$Q_YES" == false && "$Q_PATHS" == '["/e1"]' ]] && pass "2884 both: a non-empty environment value is the effective one" || fail "2884 both: yes=$Q_YES paths=$Q_PATHS"
q_eff 32e_both_env_empty '[settings]\nyes = true\ntrusted_config_paths = ["/c1"]\n' MISE_YES= MISE_TRUSTED_CONFIG_PATHS=
q_eff 32f_path_forms '[settings]\ntrusted_config_paths = ["~/proj", "/a b/c", "/co:lon", "/new\\nline", "/ctl\\u001b[31mred", "/quo\\"te", "/back\\\\slash", "/both'"'"'and\\"", "/x, y"]\n'
# `safe doctor` reads these answers. Its reader is tested on a recorded one (tests/fixtures/manager-trust): the manager here must still print that list so.
printf '[settings]\ntrusted_config_paths = %s\n' "$(cat "$ROOT/tests/fixtures/manager-trust/trusted_config_paths.mise-2026.12.5.json")" > "$scratch/cfg/config.toml"
if [[ "$(run_mise_in / settings get trusted_config_paths 2>&1)" == "$(cat "$ROOT/tests/fixtures/manager-trust/trusted_config_paths.mise-2026.12.5")" ]]; then
  pass "2884: the manager prints every path form as in the recorded answer that the reader of doctor is tested on"
else
  fail "2884: the manager prints the list in another form than the recorded one: $(run_mise_in / settings get trusted_config_paths 2>&1 | head -c 600)"
fi
q_eff 32g_settings_ls_differs '[settings]\nyes = true\ntrusted_config_paths = ["/c1"]\n' MISE_YES=0 "MISE_TRUSTED_CONFIG_PATHS=/e1"
ls_both="$(run_mise_in / MISE_YES=0 "MISE_TRUSTED_CONFIG_PATHS=/e1" settings ls --all --json 2>/dev/null | jq -c '{yes, trusted_config_paths}' 2>/dev/null)"
printf 'row  %-44s | %s\n' "32h_settings_ls_json_same_setup" "${ls_both:-<none>}"
cp -- "$scratch/cfg/config.toml.saved" "$scratch/cfg/config.toml"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
(( FAIL == 0 ))
