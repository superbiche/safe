#!/usr/bin/env bash
# Native script revocation, project terminal checks and lost write receipts.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: no real runner stores or packages.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/core"
work=$SAFE_TEST_ROOT/tmp
layout=$(safe_test_layout "$ROOT" "$work/layout" --strict-env --roots-under "$work/roots")
file=$work/roots/config/run/scripts-allow.json
shell=$layout/safe-run
core=$layout/safe-core
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }
check() {
  local want=$1 rc=0
  shift
  { "$@" >"$work/out" 2>"$work/err" || rc=$?; read -r v; } <<<caller
  [[ $v == caller && $rc == "$want" && ! -s $work/out && -s $work/err ]] || fail "$* returned $rc"
}
native() { PATH=/missing "$core" run --no-init "$@"; }
for entry in native "$shell"; do
  for verb in add remove rm; do
    check 102 "$entry" one-shot-project "$verb" 'a directory'
    grep -q 'interactive operator terminal' "$work/err"
  done
  if [[ $entry == native ]]; then
    check 102 native scripts-allow add foo@1.2.3 --bad
    check 0 native scripts-allow rm missing
  else
    check 102 "$entry" --no-init scripts-allow add foo@1.2.3 --bad
    check 0 "$entry" --no-init scripts-allow remove missing
  fi
  [[ ! -e $file && ! -e $file.lock && ! -e $work/roots/data/run/audit.log ]] || fail 'seeded a cold store'
done
echo 'ok - terminal checks precede options and probes, absent removal and project refusals leave cold roots alone'

mkdir -p "${file%/*}"
printf '%s\n' '{"extra":9007199254740993,"packages":{"Z":{},"z":{"note":3},"other":{"added":"old"}}}' >"$file"
check 0 native scripts-allow remove Z
check 0 "$shell" --no-init scripts-allow rm ' OTHER '
[[ $(stat -c %a "$file") == 600 ]]
grep -q '9007199254740993' "$file"
jq -e '(.packages|keys_unsorted)==["z"] and .packages.z.note==3' "$file" >/dev/null
jq -n '{packages:([range(8)|{key:("item"+tostring),value:{}}]|from_entries)}' >"$file"
pids=()
for i in {0..7}; do
  if (( i % 2 )); then native scripts-allow rm "item$i" 2>/dev/null &
  else "$shell" --no-init scripts-allow remove "item$i" 2>/dev/null & fi
  pids+=("$!")
done
for pid in "${pids[@]}"; do wait "$pid" || fail 'concurrent update'; done
jq -e '.packages=={}' "$file" >/dev/null
for bad in '{' '{}' '{"packages":[]} ' '{"packages":{}} {}' '{"packages":{"pkg":"legacy"}}' '{"packages":{},"packages":{}}'; do
  printf '%s\n' "$bad" >"$file"
  cp "$file" "$work/saved"
  check 1 "$shell" --no-init scripts-allow remove pkg
  check 1 native scripts-allow rm pkg
  check 1 "$shell" --no-init scripts-allow rm "legacy!"
  grep -q "cannot update scripts-allow" "$work/err"
  cmp "$file" "$work/saved"
done
rm "$file"
mkfifo "$file"
check 1 "$shell" --no-init scripts-allow remove pkg
rm "$file"
echo '{"packages":{"pkg":{}}}' >"$work/real"
ln -s "$work/real" "$file"
check 0 native scripts-allow remove pkg
[[ ! -L $file ]]
jq -e '.packages.pkg=={}' "$work/real" >/dev/null
cp "$work/real" "$file"
rm "$file.lock"
ln -s "$work/real" "$file.lock"
check 1 native scripts-allow remove pkg
cmp "$work/real" "$file"
rm "$file.lock"
echo 'ok - legacy keys, mixed writers, invalid stores, FIFOs and links'

mv "$core" "$core.real"
check 100 "$shell" --no-init scripts-allow remove pkg
grep -q 'install.sh' "$work/err"
cat >"$core" <<'STUB'
#!/usr/bin/env bash
dir=${0%/*}
[[ $1 == run-change ]] || exec "$0.real" "$@"
echo call >>"$dir/calls"
case $(cat "$dir/fault") in
  silent) exit 0 ;;
  failed) exit 3 ;;
  short) printf '%s\0' run-change/2 "$2"; exit 0 ;;
  late) "$0.real" "$@"; exit 3 ;;
  wrong) set -- "$1" block "$3" ;;
  op) set -- "$1" "$2" list ;;
  terminal) printf '%s\0' run-change/2 "$2" "$3" 102 end; exit 0 ;;
  code) printf '%s\0' run-change/2 "$2" "$3" 4 end; exit 0 ;;
  extra) printf '%s\0' extra ;;
esac
printf '%s\0' run-change/2 "$2" "$3" 0 end
STUB
chmod +x "$core"
for fault in silent failed short wrong op extra code terminal late; do
  echo "$fault" >"$layout/fault"
  : >"$layout/calls"
  check 100 "$shell" --no-init scripts-allow rm pkg
  grep -q 'unconfirmed' "$work/err"
  [[ $(wc -l <"$layout/calls") == 1 ]] || fail 'retried an uncertain write'
  if [[ $fault == late ]]; then jq -e '.packages=={}' "$file" >/dev/null
  else cmp "$work/real" "$file"; fi
done
echo 'ok - absent writer, broken receipts and late failure after commit never retry'
