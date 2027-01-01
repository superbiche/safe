# bash completion for safe

_safe_machines() {
  local file=@CONFIG@/audit/machines.json
  [[ -r $file ]] && command -v jq >/dev/null && jq -r '.machines | keys_unsorted[]' "$file" 2>/dev/null
}

_safe() {
  local cur=${COMP_WORDS[COMP_CWORD]} prev=${COMP_WORDS[COMP_CWORD-1]} words="" files=0
  COMPREPLY=()
  if (( COMP_CWORD == 1 )); then
    words="run audit install vendor ref release setup status doctor explain report-fp version help"
  else
    case "${COMP_WORDS[1]}" in
      run)
        if (( COMP_CWORD == 2 )); then
          words="host-allow scripts-allow private-registry block link unlink audit status install version help
            --strict --node22 --py312 --proxy --write --network --allow-secrets --yes --manager-checks"
        elif (( COMP_CWORD == 3 )); then
          case "${COMP_WORDS[2]}" in
            --manager-checks) words="status warn enforce" ;;
            host-allow) words="add update remove list review export import follow" ;;
            scripts-allow) words="add remove list" ;;
            private-registry) words="add remove list export follow forget-origin" ;;
            block) words="add remove list import" ;;
            link) words="--force" ;;
            audit) words="--blocked --since" ;;
          esac
        fi
        ;;
      audit)
        if (( COMP_CWORD == 2 )); then
          words="package-audit repo-audit machine-audit tools-scan socket-prefetch sas relais ioc setup diff status capabilities tools-report lockfile-support help"
        elif [[ $prev == --machine ]]; then
          words=$(_safe_machines)
        else
          case "${COMP_WORDS[2]}" in
            machine-audit) words="--all --machine --project --verbose --deps-only --full --no-cache --result-out --allow-missing-tools --pip-requirement" ;;
            repo-audit) files=1 words="--verbose --deps-only --full --no-cache --result-out --allow-missing-tools --pip-requirement --filter-private-npm --grype-local-db" ;;
            package-audit) words="--ecosystem --installer --json" ;;
            capabilities|tools-report|lockfile-support) words="--json" ;;
            tools-scan) words="--publish --out --host" ;;
            socket-prefetch) files=1 ;;
            sas|relais)
              if (( COMP_CWORD == 3 )); then
                if [[ ${COMP_WORDS[2]} == sas ]]; then words="collect probe unavailable pack supplement keygen sign verify installed"
                else words="inventory watch select campaign compare plan"; fi
              elif [[ $prev == --ecosystem ]]; then words="npm composer"
              elif [[ $prev == --profile ]]; then words="production production-legacy-peers"
              elif [[ $prev == --socket ]]; then words="prefetch"
              elif [[ $prev == --packagist ]]; then words="advisories"
              elif [[ $prev == --deployment ]]; then words="in-place"
              elif [[ $prev == --pins ]]; then words="update"
              elif [[ $prev == --scope ]]; then words="subset"
              elif [[ $prev == --* ]]; then files=1
              else
                case "${COMP_WORDS[3]}" in
                  collect) words="--watch --archives --socket --packagist" ;;
                  probe|unavailable) words="--watch" ;;
                  pack) words="--watch --out-dir" ;;
                  supplement) words="--watch --input --socket" ;;
                  keygen) words="--out" ;;
                  sign) words="--watch --input --key --out-dir" ;;
                  verify) words="--bundle --feed --watch --trust" ;;
                  installed) words="--tool --node-modules --bundle --feed --watch --trust" ;;
                  inventory) words="--project --ecosystem --profile" ;;
                  watch) words="--project --ecosystem --head --known-public" ;;
                  select) words="--project --policy --baseline --bundle --feed --watch --trust" ;;
                  campaign) words="--project --policy --pins --candidates --candidate --renovate-selection --baseline --scope --archives --bundle --feed --watch --trust" ;;
                  compare) words="--project --policy --archives --head --bundle --feed --watch --trust --events --mitigation" ;;
                  plan) words="--project --policy --head --baseline --bundle --feed --watch --trust --service --smoke --archives --events --mitigation --deployment --baseline-lock" ;;
                esac
              fi
              ;;
            ioc) words="--all --machine --list --update --since" ;;
            setup) words="--all --machine --bundle --create-bundle --validate-path $(_safe_machines)" ;;
            diff) words="--all --machine --since --project" ;;
          esac
        fi
        ;;
      install)
        if [[ $prev == --manager ]]; then
          words="npm pnpm yarn bun composer"
        elif [[ $prev == --reuse-from ]]; then
          files=1
        else
          words="--global --host --project --manager --yes --trust-host --sandbox --reuse --reuse-from --dry-run --allow-scripts --write --network --allow-secrets"
        fi
        ;;
      setup)
        if [[ $prev == --machine ]]; then words=$(_safe_machines)
        else words="--all --machine --bundle --create-bundle --validate-path $(_safe_machines)"; fi
        ;;
      vendor)
        if (( COMP_CWORD == 2 )); then words="update"
        elif [[ $prev == --path ]]; then files=1
        else words="--name --path --reason --"; fi
        ;;
      ref)
        if (( COMP_CWORD == 2 )); then words="add list remove"
        else words="--for --why --at --name"; fi
        ;;
      release)
        if (( COMP_CWORD == 2 )); then words="follow"
        elif [[ $prev == --checkout ]]; then files=1
        else words="--dry-run --checkout"; fi
        ;;
      doctor|explain) words="--json" ;;
      report-fp) words="--ecosystem --source --stdout" ;;
    esac
  fi
  [[ -z $words ]] || mapfile -t COMPREPLY < <(compgen -W "$words" -- "$cur")
  (( ! files )) || mapfile -t -O "${#COMPREPLY[@]}" COMPREPLY < <(compgen -d -- "$cur")
}

complete -F _safe safe
