#!/usr/bin/env bash
# The roots record (ticket 1682, B2): the one file beside the dispatcher that names where safe keeps its configuration, stores, receipts, logs, caches and
# state. This suite holds the reader: the three bash programs and the Go core give the same answer for the same directory, a record that cannot be used is a
# refusal (exit 100, one line, nothing printed after it) and never a fallback, an installed layout without a record is breakage, a development checkout without
# one uses its own git-ignored directory and creates nothing, and an inherited variable of the reader's own names is never read.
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

W="$SAFE_TEST_ROOT/roots"; mkdir -p "$W"
if ! safe_core_test_prepare "$ROOT" "$W/safe-core"; then
  [[ "${SAFE_TEST_STRICT:-}" != 1 ]] || { echo 'not ok - safe-core cannot be built' >&2; exit 1; }
  exit 0
fi

# The reader as each program carries it: its two functions and the key list, run from a shell of their own.
reader_of() { # $1 program -> a script text
  sed -n '/^SAFE_ROOT_KEYS=/p;/^safe_roots_refuse() {/p;/^safe_roots_derive() {/p;/^safe_roots_load() {/,/^}$/p' "$ROOT/bin/$1"
}
bash_answer() { # $1 program, $2 directory -> the core's format, or the refusal line, and the exit code on the last line
  local prog="$1" dir="$2"
  ( set +e
    # SIGPIPE at its default action, whatever started the suite: the reader stops at the first bad line, and where the signal is
    # ignored bash adds a "Broken pipe" line of its own for the rest of the record it was still writing.
    out="$(timeout 10 env --default-signal=PIPE bash -c '
      set -euo pipefail
      eval "$1"
      safe_roots_load "$2"
      printf "home=%s\nconfig=%s\ndata=%s\nbin=%s\ncompletions=%s\ncache=%s\nzshrc=%s\nsource=%s\nrecord=%s\n" \
        "$SAFE_ROOT_HOME" "$SAFE_ROOT_CONFIG" "$SAFE_ROOT_DATA" "$SAFE_ROOT_BIN" "$SAFE_ROOT_COMPLETIONS" "$SAFE_ROOT_CACHE" "$SAFE_ROOT_ZSHRC" "$SAFE_ROOT_SOURCE" "${SAFE_ROOT_RECORD:-}"
    ' _ "$(reader_of "$prog")" "$dir" 2>&1)"; rc=$?
    printf '%s\n%s\n' "$out" "$rc" )
}
core_answer() { # $1 directory (a copy of the core sits there)
  ( set +e; out="$(timeout 10 "$1/safe-core" roots 2>&1)"; rc=$?; printf '%s\n%s\n' "$out" "$rc" )   # bounded: a reader that blocks (a FIFO opened) fails the case, it does not hang the suite
}

# an installed-shaped directory: the three programs, the library beside them, the core
new_installed() { # $1 name [record text with @BIN@]
  local d="$W/$1"; rm -rf "$d"; mkdir -p "$d"
  : > "$d/safe-gate-lib.sh"; cp "$W/safe-core" "$d/safe-core"
  [[ $# -lt 2 ]] || printf '%s\n' "${2//@BIN@/$d}" > "$d/safe-roots"
  printf '%s' "$d"
}
GOOD='schema=1
home=/h
config=/h/.config/safe
data=/h/.local/share/safe
bin=@BIN@
completions=/h/.local/share/zsh/site-functions
cache=/h/.cache/safe
zshrc=/h/.zshrc'

agree() { # $1 directory: every program and the core answer the same; prints the answer
  local d="$1" a b p
  a="$(core_answer "$d")"
  for p in safe safe-run safe-audit; do
    b="$(bash_answer "$p" "$d")"
    # the Go refusal line starts with safe-core:, the bash one with safe:; the rest of the sentence is the same
    [[ "${a//safe-core: BLOCKED/safe: BLOCKED}" == "$b" ]] || { printf 'DIFF %s:\n--core--\n%s\n--%s--\n%s\n' "$p" "$a" "$p" "$b" >&2; return 1; }
  done
  printf '%s' "$a"
}

d="$(new_installed good "$GOOD")"
if ans="$(agree "$d")" && grep -qx "config=/h/.config/safe" <<<"$ans" && grep -qx "source=record" <<<"$ans" && [[ "$(tail -n1 <<<"$ans")" == 0 ]]; then
  pass "a good record: the three programs and the core read the same seven roots"
else fail "a good record is read the same by the three programs and the core"; fi

refusal_case() { # $1 label, $2 directory: all four refuse 100 on ONE line
  local label="$1" dir="$2" ans lines
  if ! ans="$(agree "$dir")"; then fail "$label: the four readers disagree"; return; fi
  lines="$(grep -c '' <<<"$ans")"
  if [[ "$(tail -n1 <<<"$ans")" == 100 && "$lines" == 2 ]] && grep -q '^safe.*BLOCKED — the roots record' <<<"$ans"; then pass "$label: refused 100 on one line, no fallback"
  else fail "$label: expected exit 100 and one line, got: $ans"; fi
}
refusal_case "an installed layout with no record" "$(new_installed norecord)"
refusal_case "a record with no schema line" "$(new_installed noschema "${GOOD#schema=1}")"
refusal_case "a record naming a relative path" "$(new_installed relative "${GOOD/home=\/h/home=h}")"
refusal_case "a record naming an unknown key" "$(new_installed unknown "$GOOD"$'\n'extra=/x)"
refusal_case "a record naming a key twice" "$(new_installed twice "$GOOD"$'\n'home=/h)"
refusal_case "a record with a line that is not key=value" "$(new_installed notkv "$GOOD"$'\n'junk)"
refusal_case "a record that lacks a key" "$(new_installed lacks "${GOOD/zshrc=\/h\/.zshrc/}")"
refusal_case "an empty record" "$(new_installed empty '# nothing')"
refusal_case "a record whose bin is not the directory it is in" "$(new_installed otherbin "${GOOD/bin=@BIN@/bin=/elsewhere}")"
d="$(new_installed link)"; printf '%s\n' "${GOOD//@BIN@/$d}" > "$W/real-record"; ln -s "$W/real-record" "$d/safe-roots"
refusal_case "a record that is a symbolic link" "$d"
d="$(new_installed unreadable "$GOOD")"; mkdir -p "$d/x"; rm "$d/safe-roots"; mkdir "$d/safe-roots"
refusal_case "a record that is a directory" "$d"

# the inputs the four readers must read the same way (the review of PR #243 pinned these in a scratch script): line ends, the size bound, a record that is not a regular file, odd values
d="$(new_installed crlf)"; printf '%s\n' "${GOOD//@BIN@/$d}" | sed 's/$/\r/' > "$d/safe-roots"
refusal_case "a record with CRLF line ends" "$d"
d="$(new_installed nultrail)"; { printf '%s\n' "${GOOD//@BIN@/$d}"; printf '\0'; } > "$d/safe-roots"
refusal_case "a record with a NUL byte at the end (bash drops it from what it reads: the four refuse it alike)" "$d"
d="$(new_installed nulvalue)"; { printf '%s\n' "${GOOD//@BIN@/$d}" | sed 's#^config=/h/.config/safe#config=/h/.config/sa\x00fe#' ; } > "$d/safe-roots"
refusal_case "a record with a NUL byte inside a value" "$d"
d="$(new_installed fifo)"; mkfifo "$d/safe-roots"
refusal_case "a record that is a FIFO (a reader that opens it blocks; it is checked for a regular file first)" "$d"
d="$(new_installed dangling)"; ln -s "$W/does-not-exist" "$d/safe-roots"
refusal_case "a record that is a dangling symbolic link" "$d"
d="$(new_installed bigcomment)"; { printf '%s\n' "${GOOD//@BIN@/$d}"; head -c 5000 /dev/zero | tr '\0' 'x' | sed 's/^/# /'; printf '\n'; } > "$d/safe-roots"
refusal_case "a record larger than the one bound of 4096 bytes" "$d"
d="$(new_installed hugecomment)"; { printf '%s\n' "${GOOD//@BIN@/$d}"; printf '# '; head -c 2000000 /dev/zero | tr '\0' 'x'; printf '\n'; } > "$d/safe-roots"
refusal_case "a record with a 2 MB comment line" "$d"
for want in 4096 4097; do
  d="$(new_installed "exact$want")"; body="${GOOD//@BIN@/$d}"$'\n'; pad=$(( want - ${#body} - 3 ))
  { printf '%s' "$body"; printf '# '; head -c "$pad" /dev/zero | tr '\0' 'x'; printf '\n'; } > "$d/safe-roots"
  [[ "$(stat -c %s "$d/safe-roots")" == "$want" ]] || fail "the fixture is not $want bytes"
  if [[ "$want" == 4096 ]]; then
    if ans="$(agree "$d")" && [[ "$(tail -n1 <<<"$ans")" == 0 ]]; then pass "a record of exactly 4096 bytes is read by the four readers"; else fail "a record of 4096 bytes: $ans"; fi
  else refusal_case "a record of 4097 bytes" "$d"; fi
done
agree_ok() { # <label> <record text with @BIN@> <printf format for the file, default %s\n> <expected config value>
  local label="$1" d; d="$(new_installed "ok-$label")"; printf "${3:-%s\n}" "${2//@BIN@/$d}" > "$d/safe-roots"
  if ans="$(agree "$d")" && [[ "$(tail -n1 <<<"$ans")" == 0 ]] && grep -qxF "config=$4" <<<"$ans"; then pass "$1: read the same by the four readers, the value as written"; else fail "$1: $ans"; fi
}
agree_ok "a value holding =" "${GOOD/config=\/h\/.config\/safe/config=\/h\/a=b}" "%s\n" "/h/a=b"
agree_ok "a path with a space" "${GOOD/config=\/h\/.config\/safe/config=\/h\/my config}" "%s\n" "/h/my config"
agree_ok "a path with glob characters" "${GOOD/config=\/h\/.config\/safe/config=\/h\/c*[a]?}" "%s\n" "/h/c*[a]?"
agree_ok "a record with no final newline" "$GOOD" "%s" "/h/.config/safe"
agree_ok "a path with a trailing slash" "${GOOD/config=\/h\/.config\/safe/config=\/h\/.config\/safe\/}" "%s\n" "/h/.config/safe/"
d="$(new_installed realdir "$GOOD")"; ln -s "$d" "$W/dirlink"
# the programs resolve their own location before they read (readlink -f), so the bash readers are given the resolved directory; the core is started through the link and resolves it itself
core_via_link="$(core_answer "$W/dirlink")"; core_real="$(core_answer "$d")"
if [[ "$core_via_link" == "$core_real" && "$(tail -n1 <<<"$core_via_link")" == 0 ]] && grep -qx "source=record" <<<"$core_via_link" && ans="$(agree "$d")" && [[ "${core_via_link//safe-core: BLOCKED/safe: BLOCKED}" == "$ans" ]]; then
  pass "a layout reached through a symbolic link to its directory: the core started through the link and the programs' resolved location read the same record"
else fail "layout reached through a link: $core_via_link"; fi

# a bin directory that is a link is an ordinary machine (a dotfiles manager does that): equality is on resolved paths
d="$(new_installed realbin)"; ln -s "$d" "$W/binlink"
printf '%s\n' "${GOOD//@BIN@/$W/binlink}" > "$d/safe-roots"
if ans="$(agree "$d")" && [[ "$(tail -n1 <<<"$ans")" == 0 ]]; then pass "a bin directory that is a symbolic link is accepted (resolved paths)"; else fail "a bin directory that is a link must be accepted: $ans"; fi

# a development checkout: library in ../lib, no record -> its own git-ignored directory, and the reader creates nothing
mk_dev() { local c="$W/$1"; rm -rf "$c"; mkdir -p "$c/bin" "$c/lib"; : > "$c/lib/gate-lib.sh"; cp "$W/safe-core" "$c/bin/safe-core"; printf '%s' "$c/bin"; }
d="$(mk_dev devcheckout)"
if ans="$(agree "$d")" && grep -qx "config=$W/devcheckout/.safe-dev-roots/config" <<<"$ans" && grep -qx "source=dev-checkout" <<<"$ans" \
   && grep -qx "home=$W/devcheckout/.safe-dev-roots/home" <<<"$ans" && [[ ! -e "$W/devcheckout/.safe-dev-roots" ]]; then
  pass "a development checkout with no record uses .safe-dev-roots inside the checkout and creates nothing"
else fail "development checkout default: $ans"; fi
d="$(mk_dev devrecord)"
printf '%s\n' "${GOOD//@BIN@/$W/devrecord-bin}" > "$d/safe-roots"
if ans="$(agree "$d")" && grep -qx "source=dev-record" <<<"$ans" && [[ "$(tail -n1 <<<"$ans")" == 0 ]]; then pass "a git-ignored bin/safe-roots in a checkout is read (bin need not be the checkout's bin)"; else fail "dev record: $ans"; fi
d="$(mk_dev devownbin)"; printf '%s\n' "${GOOD//@BIN@/$d}" > "$d/safe-roots"
refusal_case "a development record naming the checkout's tracked bin/ as bin" "$d"

# the reader's own names are assigned, never read: an inherited value is overwritten
d="$(new_installed inherit "$GOOD")"
got="$(SAFE_ROOT_CONFIG=/evil SAFE_ROOT_SOURCE=evil bash -c 'set -euo pipefail; eval "$1"; safe_roots_load "$2"; printf "%s %s" "$SAFE_ROOT_CONFIG" "$SAFE_ROOT_SOURCE"' _ "$(reader_of safe)" "$d")"
[[ "$got" == "/h/.config/safe record" ]] && pass "an inherited SAFE_ROOT_* variable is overwritten by the record" || fail "inherited variable read: $got"

printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
