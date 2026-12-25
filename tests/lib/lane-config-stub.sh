# The hermetic Node stand-in supplies canned replies and copies part of the
# settings policy to exercise Bash routing and diagnostics. The live suite
# holds the production policy against npm's actual loader.
safe_test_lane_config_causes() {
  printf '%s\n' alternate_config changed_config control_variable frozen_parity invariant parity projection_parity relative_tls_file setting setting_expansion startup untrusted_expansion
}

safe_test_lockdiff_config_causes() {
  printf '%s\n' alternate_config changed_config parity projection_parity relative_tls_file runtime_mismatch unreadable_config untrusted_expansion
}

safe_test_lane_config_reply() {
  local mode="${3:-}" answer cause
  answer="$(safe_test_lane_config_answer "$@")" || return "$?"
  cause="$(/usr/bin/jq -r '.cause // ""' <<<"${answer}" 2>/dev/null)" || return 3
  if [[ -n "${cause}" ]]; then
    if [[ "${mode}" == config-lockdiff ]]; then
      safe_test_lockdiff_config_causes | /usr/bin/grep -Fxq -- "${cause}" || return 3
    else
      safe_test_lane_config_causes | /usr/bin/grep -Fxq -- "${cause}" || return 3
    fi
  fi
  printf '%s' "${answer}"
}

safe_test_lane_config_answer() (
  local script="$1" npm_dir="$2" mode="$3" input="$4"
  if [[ "${mode}" == config-discover ]]; then
    if [[ -f "${HOME}/.stub-discovery.json" ]]; then
      /usr/bin/cat "${HOME}/.stub-discovery.json"
    else
      printf '{"names":[]}'
    fi
    return
  fi
  if [[ "${mode}" == config-lockdiff ]]; then
    if [[ -f "${HOME}/.stub-lockdiff-trap-term" ]]; then
      trap '' TERM
    fi
    if [[ -f "${HOME}/.stub-lockdiff-sleep" ]]; then
      : > "${HOME}/.stub-lockdiff-paused"
      /usr/bin/sleep "$(/usr/bin/cat "${HOME}/.stub-lockdiff-sleep")"
    fi
    if [[ -f "${HOME}/.stub-lockdiff-status" ]]; then
      exit "$(/usr/bin/cat "${HOME}/.stub-lockdiff-status")"
    fi
    if [[ -f "${HOME}/.stub-lockdiff-audit.json" ]]; then
      /usr/bin/cat "${HOME}/.stub-lockdiff-audit.json"
      return
    fi
    /usr/bin/jq -e 'type == "object" and (.projectDir | type == "string") and (.scratchDir | type == "string") and (.launcher | type == "object")' <<<"${input}" >/dev/null || return 3
    printf '{"ok":true}'
    return
  fi
  local phase dir cfg reg snap_cfg="" snap_reg="" scope key
  local -a argv=() opts=()
  for phase in snap proj frozen; do
    dir="$(/usr/bin/jq -er --arg p "${phase}" '.[$p]' <<<"${input}")" || return 3
    key=projectionArgv
    [[ "${phase}" != frozen ]] || key=frozenArgv
    mapfile -d '' -t argv < <(/usr/bin/jq -j --arg k "${key}" '.[$k][] | ., "\u0000"' <<<"${input}")
    opts=()
    local skip=0 a
    for a in "${argv[@]}"; do
      if (( skip )); then skip=0; continue; fi
      case "${a}" in
        -w|--workspace) skip=1 ;;
        --allow-remote=*) ;; # The real audit passes this to the loader, not to an npm command.
        --workspace=*|--workspaces|--workspaces=true|--ws|--include-workspace-root|--no-include-workspace-root) ;;
        *) opts+=("${a}") ;;
      esac
    done
    [[ "${phase}" != frozen ]] || opts=("${opts[@]:1}")
    cd -- "${dir}" || return 3
    cfg="$("$0" "${npm_dir}/bin/npm-cli.js" config list "${opts[@]}" --json 2>/dev/null)" || return 3
    # npm reports workspaces=false under --no-workspaces. A stand-in that names the key itself (one that ignores the option) keeps its own answer.
    for a in "${argv[@]}"; do
      [[ "${a}" != --no-workspaces && "${a}" != --workspaces=false ]] || cfg="$(/usr/bin/jq -c '{workspaces: false} + .' <<<"${cfg}")" || return 3
    done
    reg="$(/usr/bin/jq -c --arg k "${key}" '{argv: .[$k]}' <<<"${input}" | "$0" "${script}" "${npm_dir}" registries)" || return 3
    /usr/bin/jq -e 'type == "object" and (."package-lock" | type == "boolean") and (."ignore-scripts" | type == "boolean")' <<<"${cfg}" >/dev/null || return 3
    /usr/bin/jq -e 'type == "object" and .schema_version == 1' <<<"${reg}" >/dev/null || return 3
    scope="$(/usr/bin/jq -r --argjson cfg "${cfg}" --arg phase "${phase}" '
      # The lane sets its own window on the command line; the environment names itself; anything else is a file of the operator.
      def layer($key): if $key | startswith("min-release-age") then "cli"
        elif any($ENV | to_entries[]; .value != "" and (.key | ascii_downcase) == "npm_config_" + ($key | gsub("-"; "_"))) then "env" else "user" end;
      def report($cause; $key): {$cause, $key, layer: layer($key)};
      if ($cfg."node-options" // "") != "" then report("startup"; "node-options")
      elif ($cfg."script-shell" // "") != "" then report("startup"; "script-shell")
      elif ($cfg."onload-script" // "") != "" then report("startup"; "onload-script")
      elif ($cfg.workspace // [] | length) > 0 or $cfg.workspaces == true or $cfg."include-workspace-root" == true then report("setting"; "workspace")
      elif $cfg."package-lock" != true then report("setting"; "package-lock")
      elif $cfg."ignore-scripts" != true then report("invariant"; "ignore-scripts")
      elif (.pinNoWorkspaces == 1 or .pinNoWorkspaces == true) and $cfg.workspaces != false then report("invariant"; "workspaces")
      elif $phase == "frozen" and (.lockOnly == 0 or .lockOnly == false) and $cfg."package-lock-only" == true then report("setting"; "package-lock-only")
      elif $cfg.global == true or $cfg.location == "global" then report("setting"; "global")
      elif ($cfg."install-strategy" // "hoisted") != "hoisted" then report("setting"; "install-strategy")
      elif $cfg."legacy-peer-deps" == true then report("setting"; "legacy-peer-deps")
      elif $cfg."strict-peer-deps" == true then report("setting"; "strict-peer-deps")
      elif $cfg.force == true then report("setting"; "force")
      elif $cfg."dry-run" == true then report("setting"; "dry-run")
      elif $cfg.save == false then report("setting"; "save")
      elif $cfg.before != null then report("setting"; "before")
      elif $cfg."min-release-age" != .cooldownDays then report("setting"; "min-release-age")
      elif ($cfg."min-release-age-exclude" | type) != "array" then report("setting"; "min-release-age-exclude")
      elif ($cfg."min-release-age-exclude" | map(select(. != "")) | sort) != .cooldownExcludes then report("setting"; "min-release-age-exclude")
      elif ($cfg.cache // "" | contains("/.npm")) then report("startup"; "cache")
      else empty end | @json' <<<"${input}")" || return 3
    if [[ -n "${scope}" ]]; then printf '%s' "${scope}"; return; fi
    if [[ "${phase}" == snap ]]; then snap_cfg="${cfg}"; snap_reg="${reg}"; continue; fi
    if [[ "$( /usr/bin/jq -cS . <<<"${reg}")" != "$( /usr/bin/jq -cS . <<<"${snap_reg}")" ]]; then
      if [[ "${phase}" == proj ]]; then
        printf '{"cause":"projection_parity","key":"registry"}'
      else
        printf '{"cause":"frozen_parity","key":"registry"}'
      fi
      return
    fi
    key="$(/usr/bin/jq -rn --argjson a "${snap_cfg}" --argjson b "${cfg}" --arg p "${phase}" '
      [ (($a|keys) + ($b|keys)) | unique | .[]
        | select($p != "frozen" or (. != "package-lock-only" and . != "workspaces"))
        | select($a[.] != $b[.]) ][0] // empty')" || return 3
    if [[ -n "${key}" ]]; then
      if [[ "${phase}" == proj ]]; then a=projection_parity; else a=frozen_parity; fi
      /usr/bin/jq -cn --arg cause "${a}" --arg key "${key}" '{$cause, $key}'
      return
    fi
  done
  /usr/bin/jq -cn --argjson registries "${reg}" --argjson cfg "${cfg}" '{$registries, platform: ($cfg | {os,cpu,libc,omit,include})}'
)
