#!/usr/bin/env bash
# Read signer snapshots and account for each file without using real keys.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: isolated layouts, synthetic outcomes and no live stores.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/core"
work=$SAFE_TEST_ROOT/tmp
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }

exercise() (
  trap 'echo "failed at line $LINENO" >&2' ERR
  local layout variant=$1 signers config a b valid expected bad rc line
  layout=$(safe_test_layout "$ROOT" "$work/$variant" --roots-under "$work/$variant-roots")
  set -- --no-init --version
  source "$layout/safe-run" >/dev/null
  if [[ $variant == standalone ]]; then CORE_EXE=$layout/missing; fi
  config=$CONFIG_DIR/config.json
  [[ $config == "$SAFE_TEST_ROOT"/* ]]
  follow_pinned_signers signers
  [[ $signers == '[]' && ! -e $config ]]
  mkdir -p "$CONFIG_DIR"
  printf -v a '%040x' 10
  printf -v b '%064x' 11
  b=${b//0/b}
  valid="{\"follow\":{\"signers\":[\"$b\",\"$a\",\"${a^^}\"]}}"
  expected="[\"${a^^}\",\"${b^^}\"]"
  for line in '{}' '{"follow":null}' '{"follow":{"Signers":true}}' '{"follow":{"signers":null}}'; do
    printf '%s' "$line" >"$config"
    follow_pinned_signers signers
    [[ $signers == '[]' ]]
  done
  printf '%s\n' "$valid" >"$work/config"
  ln -sfT "$work/config" "$config"
  {
    follow_pinned_signers signers
    read -r line
    [[ $line == untouched && $signers == "$expected" ]]
  } <<<untouched
  reject() {
    local signers=''
    rc=0
    follow_pinned_signers signers || rc=$?
    [[ $rc == 1 && -z $signers ]] || fail "$variant invalid signers"
  }
  rm "$work/config"
  reject
  rm "$config"
  mkfifo "$config"
  reject
  rm "$config"
  for bad in '' null '[]' "$valid {}" '{"follow":false}' '{"follow":{"signers":false}}' \
      "{\"follow\":{\"signers\":[\"$a\",null]}}" "{\"follow\":{\"signers\":[\"$a\\n\"]}}" \
      "{\"follow\":{\"signers\":[\"$a\",\"${b}0\"]}}"; do
    printf '%s' "$bad" >"$config"
    reject
  done
  printf '%s\0' "$valid" >"$config"
  reject
  if [[ $variant == built ]]; then
    printf '{"follow":{"signers":[],"sign\\u0065rs":[]}}' >"$config"
    reject
    printf '{"extra":"\377"}' >"$config"
    reject
  fi
  echo "ok - $variant exact signer keys, normalization, missing and malformed inputs, stdin"

  local src=$work/$variant-source
  mkdir "$src"
  touch "$src/host-allow.first.json" "$src/private-registries.first.json"
  hostname() { printf local; }
  require_cmd() { :; }
  follow_keyring_init() { printf '%s\n' "$2" >>"$work/rings"; }
  follow_verify_copy() { touch "$work/verified"; [[ $1 != *.skip.json ]]; }
  follow_verified_primary() { printf -v "$3" '%s' "${a^^}"; }
  prepare_follow_statement() { [[ $3 != invalid ]]; }
  follow_apply_generation() {
    case $3 in
      stale) return 2 ;;
      first) return 3 ;;
      failed) return 1 ;;
      *) return 0 ;;
    esac
  }
  private_core_path() { printf '%s' "$work/private"; }
  cat >"$work/private" <<'STUB'
#!/usr/bin/env bash
case $6 in
  first) printf '{"result":"current"}\n' ;;
  old) exit 5 ;;
  *) printf '{"result":"applied","generation":"G","registries":["r"]}\n' ;;
esac
STUB
  chmod +x "$work/private"
  invoke() {
    rc=0
    "$2" --from "$src" --dry-run >"$work/out" 2>"$work/err" || rc=$?
    [[ $rc == "$1" && ! -s $work/out ]] || fail "$variant $2 expected $1 got $rc"
  }
  rm -f "$work/verified"
  printf '%s {}' "$valid" >"$config"
  : >"$work/rings"
  invoke 1 cmd_host_allow_follow
  grep -q '0 verified, 1 signature skips' "$work/err"
  invoke 1 cmd_private_registry_follow
  grep -q 'invalid signer config' "$work/err"
  [[ ! -e $work/verified && $(cat "$work/rings") == $'[]\n[]' ]]
  printf '%s\n' "$valid" >"$config"
  : >"$work/rings"
  invoke 0 cmd_host_allow_follow
  grep -q 'follow: already at the current generation (1 files)' "$work/err"
  invoke 0 cmd_private_registry_follow
  grep -q 'private-registry follow: already at the current generation (1 files)' "$work/err"
  [[ $(cat "$work/rings") == "$expected"$'\n'"$expected" ]]
  touch "$src"/host-allow.{new,invalid,skip,failed,stale}.json "$src/private-registries.new.json"
  invoke 1 cmd_host_allow_follow
  grep -q 'follow complete: 5 verified, 1 signature skips, 1 freshness skips, 2 files with validation errors or conflicts' "$work/err"
  grep -q 'operator override:' "$work/err"
  invoke 0 cmd_private_registry_follow
  [[ $(wc -l <"$work/err") == 1 ]] && grep -q 'would follow private registries' "$work/err"
  touch "$src"/private-registries.{old,skip}.json
  invoke 1 cmd_private_registry_follow
  grep -q 'refused an older statement' "$work/err"
  [[ ! -e $CONFIG_DIR/follow-state.json && ! -e $CONFIG_DIR/private-follow-state.json ]]
  echo "ok - $variant invalid signer skips, verified failures, current generations and private silence"
  if [[ $variant != built ]]; then return 0; fi

  export REAL_CORE=$CORE_EXE FAULT TARGET SNAPSHOT=$config
  CORE_EXE=$work/skew
  cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/env bash
set -eu
if [[ "$1 $2" != "$TARGET" ]]; then exec "$REAL_CORE" "$@"; fi
if [[ $FAULT == changed ]]; then printf '{}' >"$SNAPSHOT"; exec "$REAL_CORE" "$@"; fi
mapfile -d '' -t frame < <("$REAL_CORE" "$@")
case $FAULT in
  silent) exit 0 ;;
  short) printf '%s\0' "${frame[0]}"; exit 0 ;;
  extra) printf 'extra\0' ;;
  header) frame[0]=other ;;
  body) frame[1]='[]' ;;
  late) ;;
esac
printf '%s\0' "${frame[@]}"
if [[ $FAULT == late ]]; then exit 3; fi
STUB
  chmod +x "$CORE_EXE"
  TARGET='run-config signers' FAULT=changed
  follow_pinned_signers signers
  [[ $signers == "$expected" && $(cat "$config") == '{}' ]]
  printf '%s' "$valid" >"$config"
  for TARGET in 'run-config signers' 'run-history follow'; do
    for FAULT in silent short extra header body late; do
      : >"$work/rings"
      invoke 100 cmd_host_allow_follow
      grep -q 'dispatcher unusable' "$work/err"
      if grep -q 'follow complete:' "$work/err"; then fail 'partial summary'; fi
      invoke 100 cmd_private_registry_follow
      grep -q 'dispatcher unusable' "$work/err"
      if [[ $TARGET == 'run-config signers' && -s $work/rings ]]; then fail 'unconfirmed keyring'; fi
    done
  done
  echo "ok - one signer snapshot, skew stops before keyring or summary"
)

exercise built
exercise standalone
