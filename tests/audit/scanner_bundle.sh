#!/usr/bin/env bash
# What `safe audit setup --create-bundle` packs (ticket 3420).
#
# A bundle carries the scanners of this machine to another one. On a machine where mise installs them, what a scan finds is a shim: a link to safe's wrapper for mise (a
# few lines of bash) or to mise itself, which picks the program when it runs. The bundle held those shims, its manifest named them, the version probe had
# answered through them, and the command said it was done; nothing of it ran on the other machine. Held here: the program behind the shim is what is packed and named, and
# what is not a standalone executable is refused, with the reason and with no archive.
#
# Hermetic: a home of the suite's, a stand-in mise, stand-in scanners built here; no network, and no mise and no scanner of the machine.

set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1
exec </dev/null

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=tests/lib/safe-core.sh
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/report-core" || exit 1

PASS_COUNT=0
FAIL_COUNT=0
pass() { printf 'ok - %s\n' "$*"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { printf 'not ok - %s\n' "$*" >&2; FAIL_COUNT=$((FAIL_COUNT + 1)); }

TEST_ROOT="$(mktemp -d "$SAFE_TEST_ROOT/scanner-bundle.XXXXXX")"
SCANNERS=(osv-scanner syft grype)
STORE="$TEST_ROOT/native"
safe_test_native_scanner "$STORE/osv-scanner" "$STORE/syft" "$STORE/grype" "$STORE/other" || { echo 'not ok - the stand-in scanners could not be built' >&2; exit 1; }

# The system tools of the machine the suite runs on, without its mise and its scanners: a case has the ones it puts there.
SYSTEM="$TEST_ROOT/system"
mkdir -p "$SYSTEM"
find /usr/bin -mindepth 1 -maxdepth 1 ! -name mise ! -name osv-scanner ! -name syft ! -name grype -exec ln -s -t "$SYSTEM" -- {} +

# fixture <name>: a machine of its own. H is the operator's home with nothing in it, TOOLS the system directory where a case puts the machine's mise, AUDIT the auditor.
fixture() {
  C="$TEST_ROOT/$1"; H="$C/home"; TOOLS="$C/tools"; LOG="$C/mise.log"; OUT="$C/scanners.tar.gz"
  INSTALLS="$H/.local/share/mise/installs"; SHIMS="$H/.local/share/mise/shims"
  mkdir -p "$H/.local/bin" "$SHIMS" "$TOOLS" "$C/elsewhere"
  safe_test_layout "$ROOT" "$C/layout" --system-path "$TOOLS:$SYSTEM" --operator-home "$H" --roots-under "$C/roots" >/dev/null
  AUDIT="$C/layout/safe-audit"
}
# the machine's mise at <path>: `which <tool>` answers from <case>/which/<tool>, and what it was asked, where and for which home goes to the log
put_mise() {
  mkdir -p "$C/which"
  cat > "$1" <<SH
#!/bin/sh
printf '%s|%s|%s\n' "\$*" "\$PWD" "\$HOME" >> '$LOG'
[ "\$1" = which ] && [ -f '$C/which/'"\$2" ] || { echo "mise ERROR \$2 is not a mise bin" >&2; exit 1; }
cat '$C/which/'"\$2"
SH
  chmod +x "$1"
}
# safe's wrapper for mise, as install.sh writes its first lines, where install.sh puts it: the shims of a machine with safe are links to it
put_wrapper() {
  printf '#!/bin/bash -p\n# safe-gate-wrapper v1 tool=mise\nprintf "%%s mock 1.2.3\\n" "${0##*/}"\n' > "$H/.local/bin/mise"
  chmod +x "$H/.local/bin/mise"
}
# mise's installation of <tool>, and its answer
install_tool() {
  mkdir -p "$INSTALLS/$1/1.2.3"
  cp -- "$STORE/$1" "$INSTALLS/$1/1.2.3/$1"
  printf '%s\n' "$INSTALLS/$1/1.2.3/$1" > "$C/which/$1"
}
create() { RC=0; ( cd "$C/elsewhere" && "$AUDIT" setup --create-bundle "$OUT" ) > "$C/out" 2> "$C/err" || RC=$?; }
# packed <tool> <program>: the archive holds the bytes of <program> for <tool>, and its manifest names it with the version it gives
packed() {
  cmp -s <(tar -xzOf "$OUT" "bin/$1") "$2" \
    && tar -xzOf "$OUT" manifest.json | jq -e --arg n "$1" --arg s "$2" '.tools[] | select(.name == $n) | .source == $s and .version == ($n + " mock 1.2.3")' >/dev/null
}
# refused <what the message must say>: a failure, no archive, and the reason
refused() { [[ "$RC" != 0 && ! -e "$OUT" && ! -s "$C/out" ]] && grep -qF -e "$1" "$C/err"; }
show() { printf 'exit %s\n' "$RC" >&2; cat "$C/out" "$C/err" >&2; [[ ! -e "$OUT" ]] || tar -xzOf "$OUT" manifest.json >&2; }

# --- a shim is followed to the program ------------------------------------------------------------------------------------------------------------
case_the_program_behind_safes_wrapper_is_packed() {
  local t bad=""
  fixture wrapper; put_wrapper; put_mise "$TOOLS/mise"
  for t in "${SCANNERS[@]}"; do install_tool "$t"; ln -s "$H/.local/bin/mise" "$SHIMS/$t"; done
  create
  [[ "$RC" == 0 && "$(cat "$C/out")" == "$OUT" ]] || { show; fail "$FUNCNAME: the bundle was not made"; return; }
  for t in "${SCANNERS[@]}"; do packed "$t" "$INSTALLS/$t/1.2.3/$t" || bad+=" $t"; done
  [[ -z "$bad" ]] || { show; fail "$FUNCNAME: not the program mise names:$bad"; return; }
  # asked for the operator's home and from it: a project's own mise.toml does not choose what another machine gets
  [[ "$(sort "$LOG")" == "$(for t in "${SCANNERS[@]}"; do printf 'which %s|%s|%s\n' "$t" "$H" "$H"; done | sort)" ]] || { cat "$LOG" >&2; fail "$FUNCNAME: mise was not asked once per scanner in the operator's home"; return; }
  pass "$FUNCNAME"
}

case_each_way_to_a_shim_is_followed() {
  local way bad=""
  for way in cached linked direct copied; do
    fixture "way-$way"; put_mise "$TOOLS/mise"
    for t in "${SCANNERS[@]}"; do install_tool "$t"; done
    cp -- "$STORE/osv-scanner" "$STORE/grype" "$H/.local/bin/"
    case "$way" in
      cached)   # the tool cache names the shim
        put_wrapper; ln -s "$H/.local/bin/mise" "$SHIMS/syft"
        mkdir -p "$C/roots/config/audit"
        jq -n --arg s "$SHIMS/syft" --arg o "$H/.local/bin/osv-scanner" --arg g "$H/.local/bin/grype" '{local: {syft: $s, "osv-scanner": $o, grype: $g}}' > "$C/roots/config/audit/tools.json" ;;
      linked)   # a link in an install directory leads to the shim
        put_wrapper; ln -s "$H/.local/bin/mise" "$SHIMS/syft"; ln -s "$SHIMS/syft" "$H/.local/bin/syft" ;;
      direct)   # no wrapper of safe's: the shim is a link to mise
        ln -s "$TOOLS/mise" "$SHIMS/syft" ;;
      copied)   # a shim that is a file of its own
        printf '#!/bin/sh\necho "syft mock 1.2.3"\n' > "$SHIMS/syft"; chmod +x "$SHIMS/syft" ;;
    esac
    create
    [[ "$RC" == 0 ]] && packed syft "$INSTALLS/syft/1.2.3/syft" && packed grype "$H/.local/bin/grype" || { show; bad+=" $way"; }
  done
  if [[ -z "$bad" ]]; then pass "$FUNCNAME"; else fail "$FUNCNAME:$bad"; fi
}

case_a_standalone_program_is_packed_and_mise_is_not_asked() {
  local t
  fixture standalone; put_mise "$TOOLS/mise"
  mkdir -p "$C/opt"; cp -- "$STORE/syft" "$C/opt/syft-1.2.3"; ln -s "$C/opt/syft-1.2.3" "$H/.local/bin/syft"
  for t in osv-scanner grype; do cp -- "$STORE/$t" "$H/.local/bin/"; done
  create
  if [[ "$RC" == 0 && ! -e "$LOG" ]] && packed syft "$H/.local/bin/syft" && packed grype "$H/.local/bin/grype"; then pass "$FUNCNAME"; else show; fail "$FUNCNAME"; fi
}

# --- what is not the scanner is refused ------------------------------------------------------------------------------------------------------------
case_a_shim_that_leads_nowhere_is_refused() {
  local why bad="" said
  for why in unknown relative absent itself script no-mise; do
    fixture "nowhere-$why"; put_wrapper
    [[ "$why" == no-mise ]] || put_mise "$TOOLS/mise"
    mkdir -p "$C/which"
    for t in osv-scanner grype; do cp -- "$STORE/$t" "$H/.local/bin/"; done
    ln -s "$H/.local/bin/mise" "$SHIMS/syft"
    said="$SHIMS/syft is a mise shim, and \`mise which syft\` names no program for it"
    case "$why" in
      unknown) ;;
      relative) printf 'syft\n' > "$C/which/syft" ;;
      absent) printf '%s\n' "$INSTALLS/syft/9/syft" > "$C/which/syft" ;;
      itself) printf '%s\n' "$SHIMS/syft" > "$C/which/syft" ;;
      script) install_tool syft; printf '#!/bin/sh\necho "syft mock 1.2.3"\n' > "$INSTALLS/syft/1.2.3/syft"; said="syft: $INSTALLS/syft/1.2.3/syft is a script, not a standalone executable" ;;
      no-mise) said="$SHIMS/syft is a mise shim, and no mise was found" ;;
    esac
    create
    refused "$said" || { show; bad+=" $why"; }
  done
  if [[ -z "$bad" ]]; then pass "$FUNCNAME"; else fail "$FUNCNAME: not refused with its reason:$bad"; fi
}

case_a_script_in_an_install_directory_is_refused_and_the_last_bundle_stays() {
  local t before
  fixture script
  for t in "${SCANNERS[@]}"; do cp -- "$STORE/$t" "$H/.local/bin/"; done
  create
  [[ "$RC" == 0 ]] || { show; fail "$FUNCNAME: the first bundle"; return; }
  before="$(sha256sum < "$OUT")"
  printf '#!/bin/sh\nexec %s/other "$@"\n' "$STORE" > "$H/.local/bin/grype"
  create
  [[ "$RC" != 0 && ! -s "$C/out" && "$(sha256sum < "$OUT")" == "$before" ]] && grep -qF "grype: $H/.local/bin/grype is a script, not a standalone executable" "$C/err" \
    || { show; fail "$FUNCNAME"; return; }
  pass "$FUNCNAME"
}

# What the caller's PATH names is copied to other machines if it is believed: a mise there is not asked, as a scanner there is not used.
case_a_mise_of_the_callers_path_is_not_asked() {
  fixture callers; put_wrapper
  for t in osv-scanner grype; do cp -- "$STORE/$t" "$H/.local/bin/"; done
  ln -s "$H/.local/bin/mise" "$SHIMS/syft"
  mkdir -p "$C/callers"; put_mise "$C/callers/mise"; printf '%s\n' "$STORE/other" > "$C/which/syft"
  local PATH="$C/callers:$PATH"
  create
  if refused 'no mise was found' && [[ ! -e "$LOG" ]]; then pass "$FUNCNAME"; else show; fail "$FUNCNAME"; fi
}

case_the_program_behind_safes_wrapper_is_packed
case_each_way_to_a_shim_is_followed
case_a_standalone_program_is_packed_and_mise_is_not_asked
case_a_shim_that_leads_nowhere_is_refused
case_a_script_in_an_install_directory_is_refused_and_the_last_bundle_stays
case_a_mise_of_the_callers_path_is_not_asked

printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
