#!/usr/bin/env bash
# What a suite inherits must not change its result (ticket 2114): the environment the isolation scrubs is what the gate's own lists hold, never a copy of them, and a command that a case
# signals starts with the default signal actions, whatever harness, timer or login shell started the run.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=tests/lib/safe-core.sh
. "$ROOT/tests/lib/safe-core.sh"
PASS_COUNT=0; FAIL_COUNT=0
pass() { printf 'ok - %s\n' "$*"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { printf 'not ok - %s\n' "$*" >&2; FAIL_COUNT=$((FAIL_COUNT + 1)); }
CALLER_HOME="$SAFE_TEST_ROOT/caller-home"; mkdir -p "$CALLER_HOME"

# The probe prints names, never a value.
PROBE="$SAFE_TEST_ROOT/scrub-probe.sh"
cat > "$PROBE" <<'PROBE'
# <isolation> <sanitize|setup> <names...>: which of the names are still exported after the scrub, on one line
set -euo pipefail
. "$1"; how="$2"; shift 2
if [[ "$how" == setup ]]; then safe_test_setup_isolation || exit 1; else safe_test_sanitize_env || exit 1; fi
exported=" $(compgen -e | tr '\n' ' ') "
for name in "$@"; do [[ "$exported" != *" $name "* ]] || printf '%s ' "$name"; done
PROBE
survivors() { # <checkout> <sanitize|setup> <names...>: each name goes into a child of its own environment with a synthetic value
  local tree="$1" how="$2" name
  local -a given=()
  shift 2
  for name in "$@"; do given+=("$name=synthetic-2114"); done
  env -i PATH=/usr/bin:/bin HOME="$CALLER_HOME" TMPDIR="$TMPDIR" SAFE_TEST_REAL_MANAGER=1 "${given[@]}" /usr/bin/bash "$PROBE" "$tree/tests/lib/test-isolation.sh" "$how" "$@"
}

# --- 1. every name of the gate's lists is cleared, but its agent markers --------------------------------------------------------------------------------------------------------------
# The names are taken in another way than the isolation takes them: the rows of share/env.list by their first column; the ignored ones from the line the dispatcher itself prints when every
# name its note mentions is set (a prefix, with a made-up end; not the note's own variables, which it expands or assigns).
readarray -t LISTED < <(grep -vE '^[[:space:]]*(#|$)' "$ROOT/share/env.list" | cut -f1)
MARKERS="$(awk -F'\t' '!/^#/ && $2 == "marker" {printf "%s ", $1}' "$ROOT/share/env.list")"
readarray -t CANDIDATES < <(sed -n '/^safe_ignored_variables_note() {$/,/^}$/p' "$ROOT/bin/safe" | sed -E 's/\$\{?[#!]?[A-Za-z_]+//g; s/[A-Z_]+(\+?=|\[)//g' | grep -oE '\b([A-Z]+_[A-Z0-9_]*\*?|(all|no|http|https)_proxy\b)' | sed 's/\*$/SYNTH_2114/' | LC_ALL=C sort -u)
GIVEN=(); for name in "${CANDIDATES[@]}"; do GIVEN+=("$name=synthetic-2114"); done
LAYOUT="$(safe_test_layout "$ROOT" "$SAFE_TEST_ROOT/layout" --strict-env)" || { fail 'layout'; exit 1; }
line="$(cd "$SAFE_TEST_ROOT" && env -i PATH=/usr/bin:/bin HOME="$CALLER_HOME" "${GIVEN[@]}" "$LAYOUT/safe" --version 2>&1 >/dev/null || true)"
IFS=', ' read -r -a IGNORED <<< "$(sed -n 's/^safe: ignoring \(.*\) from the environment (.*/\1/p' <<< "$line")"
if (( ${#LISTED[@]} >= 10 && ${#IGNORED[@]} >= 20 )) && [[ -n "$MARKERS" && " ${IGNORED[*]} " == *" SOCKET_SYNTH_2114 "* && " ${IGNORED[*]} " == *" SSL_CERT_FILE "* && " ${IGNORED[*]} " == *" https_proxy "* ]]; then
  pass "the gate's lists are read: ${#LISTED[@]} names it takes, ${#IGNORED[@]} it says it ignores"
else fail "the gate's lists could not be read: ${#LISTED[@]} taken, ${#IGNORED[@]} ignored: $line"; fi
for how in sanitize setup; do
  if out="$(survivors "$ROOT" "$how" "${LISTED[@]}" "${IGNORED[@]}" 2>&1)" && [[ "$out" == "$MARKERS" ]]; then pass "scrub ($how): no name the gate takes or ignores survives, but its agent markers"
  else fail "scrub ($how): expected only the markers [$MARKERS] to survive, got [$out]"; fi
done

# --- 2. a name that enters a list is scrubbed with no edit of the isolation, even one it keeps for the tools (LC_*, GOROOT) -----------------------------------------------------------
TREE="$SAFE_TEST_ROOT/other-checkout"; mkdir -p "$TREE/tests/lib" "$TREE/share" "$TREE/bin"
cp "$ROOT/tests/lib/test-isolation.sh" "$TREE/tests/lib/"
fresh_lists() { cp "$ROOT/share/env.list" "$TREE/share/"; cp "$ROOT/bin/safe" "$TREE/bin/"; }
NAMES=(LC_SYNTH_LISTED LC_SYNTHPFX_ONE LC_SYNTH_IGNORED GOROOT LC_SYNTH_KEPT)
fresh_lists
out="$(survivors "$TREE" sanitize "${NAMES[@]}" 2>&1)" || true
[[ "$out" == "${NAMES[*]} " ]] && pass 'control: names that are on no list and that a tool needs are kept' || fail "control: not all kept: $out"
printf '\n  # a comment: LC_SYNTH_KEPT\tsafe\n   \nLC_SYNTH_LISTED\tsafe\ta new name\nLC_SYNTHPFX_*\tsafe\ta new prefix\n' >> "$TREE/share/env.list"
sed -i 's/^  for name in SSL_CERT_FILE /&LC_SYNTH_IGNORED GOROOT /' "$TREE/bin/safe"
out="$(survivors "$TREE" sanitize "${NAMES[@]}" 2>&1)" || true
[[ "$out" == 'LC_SYNTH_KEPT ' ]] && pass 'a name, a prefix and an ignored name added to the lists of the gate are scrubbed; comments and blank lines are not names' || fail "new names: expected only LC_SYNTH_KEPT, got [$out]"

# --- 3. a list that cannot be read stops the suite: it never scrubs less in silence ----------------------------------------------------------------------------------------------------
for how in 'a row that is not a name' 'the note renamed' 'no list'; do
  fresh_lists
  case "$how" in
    'a row'*) printf 'NOT A NAME\tsafe\tx\n' >> "$TREE/share/env.list" ;;
    'the note'*) sed -i 's/^safe_ignored_variables_note() {$/safe_renamed_note() {/' "$TREE/bin/safe" ;;
    'no list') rm "$TREE/share/env.list" ;;
  esac
  rc=0; out="$(survivors "$TREE" setup "${NAMES[@]}" 2>&1)" || rc=$?
  [[ "$rc" == 1 ]] && pass "unreadable ($how): the isolation stops the suite" || fail "unreadable ($how): rc=$rc $out"
done

# --- 4. a signalled command starts with the default actions and nothing blocked ---------------------------------------------------------------------------------------------------------
# The control is the fault itself: a shell started with SIGHUP ignored cannot trap it, and goes on.
if out="$(python3 -I - "$ROOT/tests/lib/test-isolation.sh" 2>&1 <<'PY'
import signal, subprocess, sys

SIGNALS = [signal.SIGHUP, signal.SIGINT, signal.SIGQUIT, signal.SIGTERM, signal.SIGPIPE]
SUBJECT = 'trap "exit 7" HUP; kill -HUP $$; exit 0'
PROBE = r'''
. "$1"
safe_test_set_default_signals ${2:+"$2"} || exit 90
[[ "$3" != control ]] || SAFE_TEST_DEFAULT_SIGNALS=(env)
"${SAFE_TEST_DEFAULT_SIGNALS[@]}" bash -c "$4"; printf 'trap=%s ' "$?"
"${SAFE_TEST_DEFAULT_SIGNALS[@]}" grep -E '^Sig(Blk|Ign):' /proc/self/status
'''
bad = 0
for how in ('ignored', 'blocked'):
    def start():
        if how == 'ignored':
            for s in SIGNALS:
                signal.signal(s, signal.SIG_IGN)
        else:
            signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)
    for env, kind in (('', 'default'), ('/usr/bin/false', 'python3'), ('', 'control')):
        r = subprocess.run(['/usr/bin/bash', '-c', PROBE, '_', sys.argv[1], env, kind, SUBJECT], env={'PATH': '/usr/bin:/bin'},
                           preexec_fn=start, restore_signals=False, capture_output=True, text=True, timeout=30)
        clean = r.stdout.split() == ('trap=7 SigBlk: %s SigIgn: %s' % ('0' * 16, '0' * 16)).split()
        if r.returncode or clean == (kind == 'control'):
            bad = 1
            print('%s/%s: rc=%d %s%s' % (how, kind, r.returncode, r.stdout, r.stderr))
sys.exit(bad)
PY
)"; then pass 'SAFE_TEST_DEFAULT_SIGNALS: ignored and blocked signals are at their default for the command, by env and by python3; the control is not'
else fail "SAFE_TEST_DEFAULT_SIGNALS: $out"; fi

printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
