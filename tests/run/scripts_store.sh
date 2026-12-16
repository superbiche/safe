#!/usr/bin/env bash
# Synthetic script store writes only, without invoking npm or a terminal.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: no real runner stores or packages.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/core"
work=$SAFE_TEST_ROOT/tmp
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }

exercise() (
  local mode=$1 layout file script pid v i
  local -a pids=()
  layout=$(safe_test_layout "$ROOT" "$work/$mode" --roots-under "$work/$mode-roots")
  set -- --no-init --version
  source "$layout/safe-run" >/dev/null
  if [[ $mode == standalone ]]; then CORE_EXE="$layout/no-core"; fi
  date() { if [[ $1 == -I ]]; then echo 2026-03-01; else command date "$@"; fi; }
  file=$SCRIPTS_ALLOW_FILE
  refuse() {
    local rc=0
    ( "$@" ) >"$work/out" 2>"$work/err" || rc=$?
    [[ $rc == 1 && ! -s $work/out && -s $work/err ]] || fail "$mode $1 returned $rc"
    if [[ -f $file ]]; then cmp "$file" "$work/saved"; fi
    if compgen -G "$CONFIG_DIR/.scripts-allow.*" >/dev/null; then fail 'staging leak'; fi
  }
  cmd_scripts_allow_remove missing 2>"$work/err"
  [[ ! -e $file && ! -e $file.lock ]] || fail 'seeded on absent removal'
  ensure_dirs
  printf '%s\n' '{"extra":7,"packages":{"Z":{},"z":{"note":3},"other":{"added":"old"}}}' >"$file"
  script='{"preinstall":"a & b","postinstall":"echo \"hi\"\n","prepare":"end"}'
  { edit_scripts_store add '@org/item' '1.2.3-beta+build' sha512-STUB "$script"; read -r v; } <<<stdin
  [[ $v == stdin && $(stat -c %a "$file") == 600 ]]
  edit_scripts_store add end 2.0.0 sha512-STUB '{}'
  edit_scripts_store add z 1.0.0 sha512-SECOND '{}'
  cmd_scripts_allow_remove Z 2>/dev/null
  cmd_scripts_allow_remove ' OTHER ' 2>/dev/null
  jq -e --argjson scripts "$script" '
    .extra == 7 and (.packages|keys_unsorted) == ["z","@org/item","end"] and
    .packages["@org/item"] == {version:"1.2.3-beta+build",ecosystem:"npm",sha:"sha512-STUB",added:"2026-03-01",scripts:$scripts} and
    .packages.z == {version:"1.0.0",ecosystem:"npm",sha:"sha512-SECOND",added:"2026-03-01",scripts:{}}' "$file" >/dev/null
  jq -Sc . "$file" >"$work/$mode.json"
  printf -v script '%0160000d' 0
  edit_scripts_store add huge 1.0.0 sha512-STUB "{\"install\":\"$script\"}"
  jq -e '(.packages.huge.scripts.install|length)==160000' "$file" >/dev/null
  for i in {1..8}; do
    (if (( i % 2 )); then CORE_EXE="$layout/no-core"; fi
     edit_scripts_store add "pkg$i" 1.0.0 sha512-STUB '{}') &
    pids+=("$!")
  done
  cmd_scripts_allow_remove huge 2>/dev/null
  for pid in "${pids[@]}"; do wait "$pid" || fail 'concurrent update'; done
  jq -e '(.packages|length)==11 and .packages.huge==null' "$file" >/dev/null
  cp "$file" "$work/saved"
  refuse edit_scripts_store add foo 1.2.3 '' '{}'
  refuse edit_scripts_store add foo 1.x sha512-STUB '{}'
  for v in '{' '[]' 'null' '{} {}' '{"postinstall":3}' '{"test":"ignored"}'; do
    refuse edit_scripts_store add foo 1.2.3 sha512-STUB "$v"
  done
  for v in '{' '{}' '{"packages":[]} ' '{"packages":{}} {}' '{"packages":{"pkg":"legacy"}}'; do
    printf '%s\n' "$v" >"$file"
    cp "$file" "$work/saved"
    refuse cmd_scripts_allow_remove pkg
    refuse edit_scripts_store add foo 1.2.3 sha512-STUB '{}'
  done
  rm "$file"
  mkfifo "$file"
  refuse cmd_scripts_allow_remove pkg
  rm "$file"
  echo '{"packages":{"pkg":{}}}' >"$work/$mode.real"
  ln -s "$work/$mode.real" "$file"
  cmd_scripts_allow_remove pkg 2>/dev/null
  [[ ! -L $file ]] && jq -e '.packages.pkg=={}' "$work/$mode.real" >/dev/null
  echo "ok - $mode script snapshots, legacy removal, concurrent writers, invalid stores"
  if [[ $mode == standalone ]]; then exit 0; fi
  export REAL_CORE=$CORE_EXE FAULT
  CORE_EXE="$work/skew"
  cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/env bash
case $FAULT in
  tamper) echo '{"install":"different"}' >"$3/scripts" ;;
esac
"$REAL_CORE" "$@" >"$3/frame" || exit 3
case $FAULT in
  silent) exit 0 ;;
  short) printf '%s\0' scripts-allow add end; exit 0 ;;
  wrong) printf '%s\0' scripts-allow add different end; exit 0 ;;
  extra) printf '%s\0' extra ;;
  unrelated) echo '{"packages":{"other":{}}}' >"$3/candidate" ;;
  link) rm "$3/candidate"; ln -s store "$3/candidate" ;;
esac
cat "$3/frame"
if [[ $FAULT == late ]]; then exit 3; fi
STUB
  chmod +x "$CORE_EXE"
  echo '{"packages":{"pkg":{}}}' >"$file"
  cp "$file" "$work/saved"
  for FAULT in silent short wrong extra unrelated link late; do
    refuse edit_scripts_store add pkg 1.0.0 sha512-STUB '{}'
    refuse cmd_scripts_allow_remove pkg
  done
  FAULT=tamper
  refuse edit_scripts_store add pkg 1.0.0 sha512-STUB '{}'
  echo 'ok - broken frames, changed scripts and unrelated edits refused'
)
exercise built
exercise standalone
cmp "$work/built.json" "$work/standalone.json"
