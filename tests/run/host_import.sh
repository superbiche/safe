#!/usr/bin/env bash
# Manual imports use one snapshot. No live registry or operator confirmation.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: synthetic exports and isolated stores only.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/core"
work=$SAFE_TEST_ROOT/tmp
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }

exercise() (
  local layout variant=$1 doc="$work/$1 in file" word
  layout=$(safe_test_layout "$ROOT" "$work/$variant" --roots-under "$work/$variant-roots")
  set -- --no-init --version
  source "$layout/safe-run" >/dev/null
  if [[ $variant == standalone ]]; then CORE_EXE="$layout/no-core"; fi
  registry_verified_integrity() {
    printf '%s %s %s\n' "$@" >>"$work/calls"
    printf '{}\n' >"$doc"
    printf sha-STUB
  }
  refuse() {
    local expected=$1 rc=0
    shift
    # Exercise the recovery reader, including its legacy helper protocol.
    (standalone_host_import "$doc" "$#" </dev/null) >"$work/out" 2>"$work/err" || rc=$?
    [[ $rc == "$expected" && ! -s $work/out && -s $work/err && ! -s $work/calls ]] || fail "$variant refusal ($rc)"
    [[ ! -e $HOST_ALLOW_FILE && ! -e $CONFIG_FILE ]] || fail "unexpected initialization"
  }
  : >"$work/calls"
  mkfifo "$doc"
  refuse 1 --dry-run
  rm "$doc"
  printf '{"schema":"safe-host-allow-export/1","packages":{}}\0' >"$doc"
  refuse 1 --dry-run
  printf '{"schema":"safe-host-allow-export/1","packages":{}} {}' >"$doc"
  refuse 1
  if [[ $variant == built ]]; then
    printf '%s' '{"schema":"safe-host-allow-export/1","packages":{"p":{"version":"1","\u0076ersion":"2"}}}' >"$doc"
    refuse 1 --dry-run
  fi
  cat >"$doc" <<'JSON'
{"schema":"safe-host-allow-export/2","host":"other","install_allowances":[{}],"packages":{
 "Z":{"version":"1","added":"2026-02-29","sha":"sha-STUB"},
 " @Pack/Tool ":{"version":"1.0","ecosystem":"bun","reason":"old","added":"2024-02-29",
   "block_override":{"advisories":["STUB:1"],"accepted":"2024-02-29"}},
 "Py_Name":{"version":"1!2.3","ecosystem":"py"},
 "e":{"version":"1","ecosystem":"other"},
 "invalid@1":{"version":"1"},
 "name\nextra":{"version":"1"},
 "bad-date":{"version":"1","block_override":{"advisories":["A"],"accepted":"2026-02-29"}},
 "bad-id":{"version":"1","block_override":{"advisories":["A\n"],"accepted":"2024-02-29"}},
 "bad-version":{"version":"1\n"},
 "null":null,"range":{"version":"^2"},"x":{"version":"1","sha":"a\u0000b"}
}}
JSON
  SAFE_RUN_NO_INIT=0
  refuse 102
  local -a plan=()
  prepare_host_import plan "$doc"
  [[ ${#plan[@]} == 84 && ${plan[1]} == @pack/tool && ${plan[5]} == 2024-02-29 &&
     ${plan[6]} == '{"advisories":["STUB:1"],"accepted":"2024-02-29"}' && -z ${plan[19]} ]]
  { standalone_host_import "$doc" 1 2>"$work/$variant.err"; read -r word; } <<<stdin
  [[ $word == stdin && ! -e $HOST_ALLOW_FILE && ! -e $CONFIG_FILE ]]
  diff -u <(printf '%s\n' '@pack/tool 1.0 bun' 'Py_Name 1!2.3 py' 'z 1 npm') "$work/calls"
  grep -q '3 to add, 9 skipped' "$work/$variant.err"
  echo "ok - $variant manual import preserves stdin, validates once and does not initialize on refusal or preview"

  [[ $variant == built ]] || exit 0
  : >"$work/calls"
  printf '%s' '{"schema":"safe-host-allow-export/1","packages":{"a":{"version":"1"},"b":{"version":"2"}}}' >"$doc"
  export REAL_CORE=$CORE_EXE
  CORE_EXE="$work/skew"
  cat >"$CORE_EXE" <<'SH'
#!/usr/bin/env bash
set -eu
[[ $1 == run-host-import ]] || exec "$REAL_CORE" "$@"
mapfile -d '' -t frame < <("$REAL_CORE" "$@")
case $FAULT in
  silent) exit 0 ;;
  short) printf '%s\0' host-import; exit 0 ;;
  header) frame[0]=other ;;
  extra) frame+=(extra) ;;
  order) frame[1]=$(jq -c reverse <<<"${frame[1]}") ;;
  missing) frame[1]='[]' ;;
  version) frame[1]=$(jq -c '.[1].version="3"' <<<"${frame[1]}") ;;
  override) frame[1]=$(jq -c '.[0].override={advisories:["A"],accepted:"2024-02-29"}' <<<"${frame[1]}") ;;
esac
printf '%s\0' "${frame[@]}"
if [[ $FAULT == late ]]; then exit 3; fi
SH
  chmod +x "$CORE_EXE"
  export FAULT
  for FAULT in silent short header extra order missing version override late; do
    refuse 100 --dry-run
    grep -q 'dispatcher unusable' "$work/err"
  done
  echo 'ok - broken import replies stop before any registry lookup'
)
exercise built
exercise standalone
cmp "$work/built.err" "$work/standalone.err"

# Exercise the storage boundary with a synthetic registry. Each lookup
# completes a competing edit before returning the requested integrity.
exercise_writes() (
  local layout variant=$1 doc="$work/$1.rows" word
  local -a rows=()
  layout=$(safe_test_layout "$ROOT" "$work/$variant-writes" --roots-under "$work/$variant-state")
  set -- --no-init --version
  source "$layout/safe-run" >/dev/null
  if [[ $variant == standalone ]]; then CORE_EXE="$layout/no-core"; fi
  ensure_dirs
  date() { if [[ $1 == -I ]]; then echo 2026-03-01; else command date "$@"; fi; }
  host_allow_auto_export() { :; }
  refresh_signed_export() { :; }
  audit_log() { echo "$2 $3 $5 $6" >>"$work/$variant.events"; }
  cat >"$HOST_ALLOW_FILE" <<'JSON'
{"ext":7,"packages":{
 "changed":{"version":"1","sha":"old"},
 "removed":{"version":"1","sha":"old"},
 "same":{"version":"1","sha":"old","ecosystem":"npm"}
}}
JSON
  cat >"$doc" <<'JSON'
{"schema":"safe-host-allow-export/1","packages":{
 "added":{"version":"1"},
 "changed":{"version":"1","block_override":{"advisories":["STUB:1"],"accepted":"2024-02-29"}},
 "removed":{"version":"1","block_override":{"advisories":["STUB:2"],"accepted":"2024-02-29"}},
 "same":{"version":"1","ecosystem":"bun","added":"2024-01-03","block_override":{"advisories":["STUB:3"],"accepted":"2024-02-29"}},
 "tail":{"version":"1!2.0","ecosystem":"py","reason":"old","followed_from":"elsewhere"}
}}
JSON
  prepare_host_import rows "$doc"
  peer_write() {
    jq --arg key "$1" --arg v "$2" '.packages[$key]={version:$v,sha:"sha-OTHER",ecosystem:"npm"}' "$HOST_ALLOW_FILE" >"$work/peer"
    mv "$work/peer" "$HOST_ALLOW_FILE"
  }
  registry_verified_integrity() {
    case $1 in
      added) with_host_allow_lock "$HOST_ALLOW_FILE" peer_write added 2 ;;
      changed) with_host_allow_lock "$HOST_ALLOW_FILE" peer_write changed 1 ;;
      removed) cmd_host_allow_remove removed ;;
      same) with_host_allow_lock "$HOST_ALLOW_FILE" peer_write sibling 5 ;;
    esac
    printf sha-VERIFIED
  }
  { host_allow_apply_export "$doc" 0 '' "$HOST_ALLOW_FILE" import '[]' rows 2>"$work/err"; read -r word; } <<<stdin
  [[ $word == stdin && $(stat -c %a "$HOST_ALLOW_FILE") == 600 ]]
  for word in added changed removed; do
    grep -q "CONFLICT $word: local pin changed" "$work/err"
  done
  grep -q 'import complete: 2 added, 3 skipped' "$work/err"
  jq -e '.ext == 7 and (.packages|keys_unsorted) == ["changed","same","added","sibling","tail"]
    and .packages.added.version == "2" and .packages.changed.sha == "sha-OTHER"
    and .packages.changed.block_override == null and .packages.sibling.version == "5"
    and .packages.same == {version:"1",sha:"sha-VERIFIED",ecosystem:"bun",added:"2024-01-03",
      block_override:{advisories:["STUB:3"],accepted:"2024-02-29"}}
    and .packages.tail == {version:"1!2.0",sha:"sha-VERIFIED",ecosystem:"py",added:"2026-03-01"}' "$HOST_ALLOW_FILE" >/dev/null
  diff -u - <(grep 'op=import' "$work/$variant.events") <<'EVENTS'
same@1 TRUST HOST_ALLOW_WRITE op=import entries=4
tail@1!2.0 TRUST HOST_ALLOW_WRITE op=import entries=5
EVENTS
  jq -Sc . "$HOST_ALLOW_FILE" >"$work/$variant.result"
  if compgen -G "$CONFIG_DIR/.host-allow.*" >/dev/null; then fail 'staging leak'; fi
  echo "ok - $variant import preserves concurrent additions, edits and removals, then commits unaffected pins"
)
exercise_writes built
exercise_writes standalone
cmp "$work/built.result" "$work/standalone.result"

# A cold native preview must work without the shell. Bind the only registry
# client inside a private mount namespace before running any public lookup.
native_preview() (
  local layout
  layout=$(safe_test_layout "$ROOT" "$work/native" --strict-env --roots-under "$work/native-roots")
  cat >"$work/curl" <<'STUB'
#!/usr/bin/bash
case ${!#} in
  https://registry.npmjs.org/pkg/1.0.0) echo '{"name":"pkg","version":"1.0.0","dist":{"integrity":"sha-ok"}}' ;;
  https://pypi.org/pypi/Py_Name/1!2.0/json) echo '{"info":{"name":"py-name","version":"1!2.0"},"urls":[{"digests":{"sha256":"abc"}}]}' ;;
  *) exit 1 ;;
esac
STUB
  chmod +x "$work/curl"
  cat >"$work/import" <<'JSON'
{"schema":"safe-host-allow-export/2","packages":{"pkg":{"version":"1.0.0","sha":"sha-ok"},"Py_Name":{"version":"1!2.0","ecosystem":"py"}}}
JSON
  /usr/bin/unshare -r -m /usr/bin/bash -ec '
    /usr/bin/mount --bind "$1/curl" /usr/bin/curl
    /usr/bin/mkfifo "$1/fifo"
    printf "%s\\0" "$(<"$1/import")" >"$1/nul"
    for input in "$1/fifo" "$1/nul" "$1/import"; do
      rc=0
      PATH=/missing "$2/safe-core" run host-allow import "$input" >"$1/out" 2>"$1/err" || rc=$?
      [[ ! -s $1/out && -s $1/err ]]
      if [[ $input == "$1/import" ]]; then [[ $rc == 102 ]]; else [[ $rc == 1 ]]; fi
    done
    PATH=/missing "$2/safe-core" run host-allow import --dry-run "$1/import" >"$1/out" 2>"$1/err"
    read -r word
    [[ $word == caller ]]
  ' _ "$work" "$layout" <<<caller
  [[ ! -s $work/out && ! -e $(safe_test_root "$layout" config)/run && ! -e $(safe_test_root "$layout" data)/run ]]
  grep -Fq 'would-add Py_Name@1!2.0 [py]' "$work/err"
  grep -Fq 'would-add pkg@1.0.0 [npm]' "$work/err"
  grep -Fq '2 to add, 0 skipped' "$work/err"
  echo 'ok - native import verifies both registries without seeding stores or reading stdin'
)
if [[ -x /usr/bin/curl && -x /usr/bin/mount ]] && /usr/bin/unshare -r -m /usr/bin/true 2>/dev/null; then
  native_preview
elif [[ ${SAFE_TEST_STRICT:-0} == 1 ]]; then
  fail 'native registry preview needs a mount namespace to mask curl'
else
  echo 'skip - cannot mask system curl for native preview'
fi

# A late error might follow a successful commit. Never feed an uncertain
# import back through the recovery path.
check_receipts() (
  local layout rc
  layout=$(safe_test_layout "$ROOT" "$work/receipt" --roots-under "$work/receipt-roots")
  set -- --no-init --version
  source "$layout/safe-run" >/dev/null
  export REAL_CORE=$CORE_EXE FAULT
  CORE_EXE="$work/receipt-core"
  cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/bash
set -eu
[[ $1 == run-transfer ]] || exec "$REAL_CORE" "$@"
echo call >>"$0.log"
case $FAULT in
  silent) exit 0 ;;
  late) "$REAL_CORE" "$@"; exit 1 ;;
  wrong) printf '%s\0' run-transfer/1 export 0 '' bogus end ;;
esac
STUB
  chmod +x "$CORE_EXE"
  echo '{"schema":"safe-host-allow-export/1","packages":{}}' >"$work/empty"
  for FAULT in silent late wrong; do
    : >"$CORE_EXE.log"
    rc=0
    (cmd_host_allow_import "$work/empty" --dry-run) >"$work/body" 2>"$work/diag" || rc=$?
    [[ $rc == 100 && ! -s $work/body && $(<"$CORE_EXE.log") == call ]]
    grep -q 'import unconfirmed' "$work/diag"
  done
  echo 'ok - broken import receipts are never retried'
)
check_receipts
