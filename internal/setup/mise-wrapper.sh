#!@BASH@ -p
# safe-gate-wrapper v1 tool=mise
__safe_dispatcher=@DISPATCHER@
__safe_gated_argv0s=(@GATED@)
__safe_runner_argv0s=(@RUNNERS@)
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
    exec "$__r" --runner-name "$__safe_argv0" "$@"
  done
  for __t in "${__safe_gated_argv0s[@]}"; do
    [[ "$__safe_argv0" == "$__t" ]] || continue
    exec "$__safe_dispatcher" gate "$__safe_argv0" -- "$@"
  done
  __p="${PATH-}:"
  while [[ -n "$__p" ]]; do
    __d="${__p%%:*}"
    __p="${__p#*:}"
    [[ -n "$__d" ]] || __d="."
    __c="${__d%/}/mise"
    [[ -f "$__c" && -x "$__c" ]] || continue
    [[ "$__c" -ef "${BASH_SOURCE[0]}" ]] && continue
    __l1="" __l2=""
    { IFS= read -r -n 512 __l1; IFS= read -r -n 512 __l2; } 2>/dev/null < "$__c"
    [[ "$__l1" == '# safe-gate-wrapper'* || "$__l2" == '# safe-gate-wrapper'* ]] && continue
    if [[ "$__c" != /* ]]; then
      printf 'safe: BLOCKED %s — a version manager found through a relative PATH entry (mise): this shim is bound to the mise wrapper of safe, which looks the manager up by name, and an empty or relative PATH entry before the manager'"'"'s directory resolves in the current directory; put the manager'"'"'s directory on PATH as an absolute entry before any empty or relative one; details: safe explain\n' "$__safe_argv0" >&2
      exit 100
    fi
    # Since mise 2026.12.10, Linux AT_EXECFN ending in /mise overrides
    # argv[0]. Use a descriptor path, reusing it for nested shims.
    # A script needs its original path for the interpreter.
    if [[ "${BASH_VERSINFO[5]}" == *linux* && "$__l1" != '#!'* ]]; then
      for __ref in /proc/self/fd/[1-9][0-9]*; do
        [[ "$__ref" -ef "$__c" ]] || continue
        exec -a "$0" "$__ref" "$@"
      done
      # Unlike the special builtin :, true lets us report open failures in POSIX mode.
      if ! { true {__fd}<"$__c"; } 2>/dev/null || [[ ! /proc/self/fd/$__fd -ef "$__c" ]]; then
        printf 'safe gate: cannot launch %s through mise, check /proc/self/fd and read access to %q\n' "$__safe_argv0" "$__c" >&2
        exit 126
      fi
      __c="/proc/self/fd/$__fd"
    fi
    exec -a "$0" "$__c" "$@"
  done
  printf 'safe gate: real mise not found on PATH (argv0 dispatch for %s)\n' "$__safe_argv0" >&2
  exit 127
fi
exec "$__safe_dispatcher" gate mise -- "$@"
