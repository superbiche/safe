#!/usr/bin/env bash
# Follow ledger selection and publication with synthetic statement plans.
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
  local layout variant=$1 stamp=2026-03-01T00:00:00Z ledger previous selected rc fault
  layout=$(safe_test_layout "$ROOT" "$work/$variant" --roots-under "$work/$variant-roots")
  set -- --no-init --version
  source "$layout/safe-run" >/dev/null
  if [[ $variant == standalone ]]; then CORE_EXE="$layout/no-core"; fi
  ledger=$CONFIG_DIR/follow-state.json
  [[ $ledger == "$SAFE_TEST_ROOT"/* ]]
  local -a statement=("$stamp" digest '[]' '{}' '[]')
  follow_apply_generation unused 1 alpha "$HOST_ALLOW_FILE" STUB statement
  [[ ! -e $ledger && ! -e $HOST_ALLOW_FILE.lock ]]
  mkdir -p "$CONFIG_DIR"
  local valid='{"extra":7,"origins":{"alpha":{"accepted":"2026-02-28T19:00:00-05:00","applied":["x@1"],"statement_sha256":"digest"},"other":{"accepted":"2026-02-28T01:00:00Z","applied":[],"ext":7}}}'
  printf '%s\n' "$valid" >"$ledger"
  follow_read_generation previous selected "$ledger" alpha "$stamp" digest
  [[ $previous == "$valid" && $previous == "$selected" ]]
  rc=0
  follow_read_generation previous selected "$ledger" alpha "$stamp" changed 2>"$work/err" || rc=$?
  [[ $rc == 1 ]] && grep -q 'different signed statement' "$work/err" || fail 'same-second collision'
  rc=0
  follow_read_generation previous selected "$ledger" alpha 2026-03-01T01:59:59+02:00 changed 2>"$work/err" || rc=$?
  [[ $rc == 2 ]] && grep -q 'older than accepted' "$work/err" || fail 'older generation'
  follow_read_generation previous selected "$ledger" alpha 2026-03-01T02:00:01+02:00 changed
  jq -e '.origins.alpha == {accepted:"2026-03-01T02:00:01+02:00",applied:[],replaced:[],refused:[]}
    and .extra==7 and .origins.other.ext==7' <<<"$selected" >/dev/null

  reject() {
    rc=0
    (follow_apply_generation unused 1 alpha "$HOST_ALLOW_FILE" STUB statement) >"$work/out" 2>"$work/err" || rc=$?
    [[ $rc == 1 && ! -s $work/out ]] && grep -q 'malformed' "$work/err" || fail "malformed ledger rc=$rc"
  }
  for fault in 'null' '{}' "$valid$valid" '{"origins":{"other":null}}' \
      '{"origins":{"other":{"accepted":"","applied":[]}}}' \
      '{"origins":{"alpha":{"accepted":"2026-02-30T00:00:00Z","applied":[]}}}' \
      '{"origins":{"alpha":{"accepted":"2026-02-28T00:00:00Z","applied":[""]}}}'; do
    printf '%s' "$fault" >"$ledger"; reject
  done
  printf '%s\0' "$valid" >"$ledger"; reject
  rm "$ledger"; mkfifo "$ledger"; reject
  rm "$ledger"; ln -s missing "$ledger"; reject
  rm "$ledger"
  if [[ $variant == built ]]; then
    printf '{"origins":{},"orig\\u0069ns":{}}' >"$ledger"; reject
    printf '{"origins":{},"extra":"\377"}' >"$ledger"; reject
  fi
  (
    # A pin already applied to this generation still contributes its signed
    # identity. A failed lookup or conflict cannot create a new grant.
    local large calls=$work/calls word
    large=$(jq -nr '"x"*160000')
    : >"$calls"
    registry_verified_integrity() {
      printf '%s\n' "$1" >>"$calls"
      case $1 in unavailable) return 1 ;; *) printf 'registry' ;; esac
    }
    audit_log() { :; }
    printf '%s\n' "$valid" >"$ledger"
    printf '%s\n' '{"packages":{"end":{"version":"1","sha":"kept"},"conflict":{"version":"1","ecosystem":"py"},"change":{"version":"0"}}}' >"$HOST_ALLOW_FILE"
    statement=("$stamp" digest '[]' '{}' '[]'
      ready x 1 bun '' '' '{"advisories":["STUB:2","STUB:1","STUB:2"],"accepted":"2026-03-01"}'
      ready end 1 npm "$large" '' ''
      ready conflict 1 npm '' '' ''
      ready unavailable 2 py '' '' ''
      ready mismatch 3 npm wrong '' ''
      ready change 2 npm registry '' ''
      ready Py 1 uv '' '' '{"accepted":"2026-03-01","advisories":["STUB:3"]}')
    rc=0
    { follow_apply_generation unused 0 alpha "$HOST_ALLOW_FILE" STUB statement 2>"$work/err" || rc=$?; read -r word; } <<<stdin
    [[ $word == stdin && $rc == 1 && $(cat "$calls") == $'unavailable\nmismatch\nchange\nPy' ]]
    grep -q 'integrity mismatch' "$work/err"
    grep -q 'could not verify' "$work/err"
    grep -q 'CONFLICT conflict' "$work/err"
    jq -e '.origins.alpha |
      .applied==["x@1","end@1","change@2","Py@1"] and .replaced==["change@0->2"]
      and .granted==["npm:change@2","npm:end@1","npm:x@1","python:Py@1"]
      and .block_overrides=={"npm:x@1":["STUB:1","STUB:2"],"python:Py@1":["STUB:3"]}' "$ledger" >/dev/null
    jq -e '.packages | keys_unsorted==["end","conflict","change","Py"] and .end.sha=="kept"
      and .conflict.ecosystem=="py" and .change.version=="2" and .Py.sha=="registry"' "$HOST_ALLOW_FILE" >/dev/null
    cp "$ledger" "$work/$variant.collected"
    echo "ok - $variant collection preserves applied identities, large fields, overrides, lookup order and stdin"
  )

  (
    printf '%s\n' "$valid" >"$ledger"
    printf '%s\n' '{"packages":{}}' >"$HOST_ALLOW_FILE"
    cp "$HOST_ALLOW_FILE" "$work/before"
    registry_verified_integrity() { printf 'registry'; }
    statement=(2026-03-02T00:00:00Z newer '[]' '{}' '[]' ready end 1 npm '' '' '')
    local -a faults
    local expected diagnostic
    if [[ $variant == built ]]; then
      expected=100 diagnostic='dispatcher unusable'
      faults=(silent short extra late 0 1 2 3 4 candidates sha disposition stamp ids overrides)
      export REAL_CORE=$CORE_EXE FAULT
      CORE_EXE=$work/collect-skew
      cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/env bash
set -eu
if [[ $1 != run-follow-collect ]]; then exec "$REAL_CORE" "$@"; fi
mapfile -d '' -t frame < <("$REAL_CORE" "$@")
case $FAULT in
  silent) exit 0 ;;
  short) printf 'follow-collect\0'; exit 0 ;;
  extra) printf 'extra\0' ;;
  late) ;;
  candidates) frame[3]=$(jq -c '.candidates=[]' <<<"${frame[3]}") ;;
  sha) frame[3]=$(jq -c '.candidates[0].sha="other"' <<<"${frame[3]}") ;;
  disposition) frame[3]=$(jq -c '.candidates[0].disposition="replace"' <<<"${frame[3]}") ;;
  stamp) frame[3]=$(jq -c '.candidates[0].generation="other"' <<<"${frame[3]}") ;;
  ids) frame[3]=$(jq -c '.ids+=["npm:other@1"]' <<<"${frame[3]}") ;;
  overrides) frame[3]=$(jq -c '.overrides={"npm:end@1":["OTHER"]}' <<<"${frame[3]}") ;;
  *) frame[FAULT]=wrong ;;
esac
printf '%s\0' "${frame[@]}"
if [[ $FAULT == late ]]; then exit 3; fi
STUB
      chmod +x "$CORE_EXE"
    else
      expected=1 diagnostic='cannot collect signed pins with jq'
      faults=(failed)
      follow_collection_rows() { cat >/dev/null; return 1; }
    fi
    for FAULT in "${faults[@]}"; do
      rc=0
      (follow_apply_generation unused 0 alpha "$HOST_ALLOW_FILE" STUB statement) >"$work/out" 2>"$work/err" || rc=$?
      [[ $rc == "$expected" && ! -s $work/out && $(cat "$ledger") == "$valid" ]] &&
        grep -q "$diagnostic" "$work/err" || fail "$variant collection $FAULT rc=$rc"
      cmp "$HOST_ALLOW_FILE" "$work/before"
    done
    echo "ok - $variant broken collection stops before the generation reset"
  )

  rm -f -- "$HOST_ALLOW_FILE"
  # The second selection must see a newer generation committed during the lookup.
  printf '{"origins":{}}' >"$ledger"
  statement+=(ready pkg 1 npm '' '' '')
  registry_verified_integrity() {
    printf '{"origins":{"alpha":{"accepted":"2026-03-01T00:00:01Z","applied":["else@2"]}}}' >"$ledger"
    printf sha-STUB
  }
  rc=0
  follow_apply_generation unused 0 alpha "$HOST_ALLOW_FILE" STUB statement 2>"$work/err" || rc=$?
  [[ $rc == 2 && ! -e $HOST_ALLOW_FILE ]] && grep -q 'older than accepted' "$work/err" || fail 'stale writer'
  jq -e '.origins.alpha.applied == ["else@2"]' "$ledger" >/dev/null

  # Each collection and the resulting ledger exceed Linux single-argument limits.
  printf '%s\n' "$valid" >"$ledger"
  statement=("$stamp" digest)
  statement+=("$(jq -cn '[range(8000)|"npm:package-\(.)@1.2.3"]')")
  statement+=("$(jq -cn '[range(3500)|{key:"npm:x\(.)@1",value:{advisories:[],wait:true}}]|from_entries')" '[]')
  cp "$ledger" "$work/original"
  follow_apply_generation unused 1 alpha "$HOST_ALLOW_FILE" STUB statement 2>"$work/report"
  grep -q 'would-follow-installs from alpha: 8000' "$work/report"
  grep -q 'would-follow-closure-confirmations from alpha: 3500' "$work/report"
  cmp "$ledger" "$work/original"
  follow_apply_generation unused 0 alpha "$HOST_ALLOW_FILE" STUB statement 2>"$work/report"
  grep -q 'followed 3500 closure' "$work/report"
  jq -e '.extra==7 and .origins.other.ext==7 and (.origins.alpha |
    (.installed|length)==8000 and (.closure_allowances|length)==3500 and .applied==["x@1"]
    and .accepted=="2026-02-28T19:00:00-05:00" and .signer=="STUB")' "$ledger" >/dev/null
  cp "$ledger" "$work/$variant.result"
  rc=0
  follow_apply_generation unused 0 alpha "$HOST_ALLOW_FILE" STUB statement || rc=$?
  [[ $rc == 3 ]]
  cmp "$ledger" "$work/$variant.result"
  echo "ok - $variant ledger timestamps, malformed stores, concurrent changes, large preview, publication and replay"
  # A single large override must cross both the ledger and pin writer.
  registry_verified_integrity() { printf sha-STUB; }
  audit_log() { :; }
  local ids
  ids=$(jq -cn '{accepted:"2026-03-01",advisories:[range(14000)|"TEST-ID-\(.)"]}')
  statement=('2026-03-01T00:00:01Z' updated '[]' '{}' '[]' ready large 1 npm '' 2026-03-01 "$ids")
  follow_apply_generation unused 0 alpha "$HOST_ALLOW_FILE" STUB statement 2>"$work/override.err"
  jq -e '(.origins.alpha.block_overrides["npm:large@1"]|length) == 14000' "$ledger" >/dev/null
  jq -e '(.packages.large.block_override.advisories|length) == 14000' "$HOST_ALLOW_FILE" >/dev/null
  echo "ok - $variant publishes a single large override in both stores"

  # Replacements preserve earlier marks. A newer pin from another origin
  # causes a refusal, and matching it later clears only that refusal.
  printf '%s\n' "$valid" >"$ledger"
  printf '%s\n' '{"packages":{"a":{"version":"0"},"b":{"version":"0","followed_from":"beta","followed_generation":"2026-03-01T00:00:01Z"}}}' >"$HOST_ALLOW_FILE"
  statement=("$stamp" digest '["npm:other@1"]' '{}' '[]' ready a 1 npm '' '' '' ready b 1 npm '' '' '')
  rc=0
  follow_apply_generation unused 0 alpha "$HOST_ALLOW_FILE" STUB statement 2>"$work/err" || rc=$?
  [[ $rc == 1 ]] && grep -q 'refusing b@1' "$work/err" || fail 'missing cross-origin refusal'
  jq -e '.origins.alpha | .applied==["x@1","a@1"] and .replaced==["a@0->1"] and .refused==["b@1"]
    and .granted==["npm:a@1"] and .installed==["npm:other@1"]' "$ledger" >/dev/null
  jq -e '.packages.a.version=="1" and .packages.b.version=="0"' "$HOST_ALLOW_FILE" >/dev/null
  printf '%s\n' '{"packages":{"b":{"version":"1"}}}' >"$HOST_ALLOW_FILE"
  follow_apply_generation unused 0 alpha "$HOST_ALLOW_FILE" STUB statement
  jq -e '.origins.alpha | .applied==["x@1","a@1","b@1"] and .replaced==["a@0->1"] and .refused==[]
    and .granted==["npm:a@1","npm:b@1"]' "$ledger" >/dev/null
  jq -e '.packages | keys==["b"]' "$HOST_ALLOW_FILE" >/dev/null
  cp "$ledger" "$work/$variant.marks"
  # The mark must already be visible when the writer runs. A reported
  # failure restores the exact state before this identity, including peers.
  (
    write_host_allow_entry_locked() {
      jq -e '.origins.alpha.applied[-1]=="c@1"' "$ledger" >/dev/null && touch "$work/$variant.marked"
      return 1
    }
    statement=("$stamp" digest '[]' '{}' '[]' ready c 1 npm '' '' '')
    rc=0
    follow_apply_generation unused 0 alpha "$HOST_ALLOW_FILE" STUB statement || rc=$?
    [[ $rc == 1 && -f $work/$variant.marked ]] || fail 'grant ran before its mark'
    cmp "$work/$variant.marks" "$ledger"
  )
  echo "ok - $variant replacement, refusal, retry, removal and grant rollback"

  (
    local override='{"advisories":["STUB:1"],"accepted":"2026-03-01"}' follow_planned='{}'
    local events="$work/$variant.events"
    audit_log() { printf '%s %s %s\n' "$2" "$5" "$6" >>"$events"; }
    printf '%s\n' "$valid" >"$ledger"
    printf '%s\n' '{"ext":7,"packages":{"z":{"note":3},"a":{"version":"0","followed_from":"beta","followed_generation":"2026-02-28T18:59:59-05:00"},"b":{"version":"1","sha":"kept","followed_from":"alpha"},"c":{"version":"1","sha":"local"}}}' >"$HOST_ALLOW_FILE"
    statement=("$stamp" digest '[]' '{}' '[]' ready a 1 bun '' 2024-02-29 '' ready b 1 npm '' 2025-01-01 "$override" ready c 1 npm '' '' "$override")
    cp "$HOST_ALLOW_FILE" "$work/before"
    follow_apply_generation unused 1 alpha "$HOST_ALLOW_FILE" STUB statement 2>"$work/err"
    cmp "$HOST_ALLOW_FILE" "$work/before"
    grep -q 'would-replace a@0 -> @1' "$work/err"
    jq -e '.a.version=="1" and .a.followed_from=="alpha"' <<<"$follow_planned" >/dev/null
    follow_apply_generation unused 0 alpha "$HOST_ALLOW_FILE" STUB statement 2>"$work/err"
    jq -e '.ext==7 and (.packages|keys_unsorted)==["z","a","b","c"] and .packages.z.note==3
      and .packages.a=={version:"1",sha:"sha-STUB",ecosystem:"bun",added:"2024-02-29",followed_from:"alpha",followed_generation:"2026-03-01T00:00:00Z"}
      and .packages.b.sha=="kept" and .packages.b.block_override.advisories==["STUB:1"]
      and .packages.c=={version:"1",sha:"local"}' "$HOST_ALLOW_FILE" >/dev/null
    [[ $(stat -c %a "$HOST_ALLOW_FILE") == 600 ]]
    cp "$HOST_ALLOW_FILE" "$work/$variant.pins"
    diff -u - "$events" <<'EVENTS'
a@1 HOST_ALLOW_WRITE op=follow entries=4
a@1 REPLACED old_pin=@0 new_pin=@1 origin_host=alpha generation=2026-03-01T00:00:00Z
b@1 HOST_ALLOW_WRITE op=follow entries=4
EVENTS
    echo "ok - $variant preview, offset-aware replacement, refresh, local ownership and audit order"

    # Simulate a non-cooperating edit between the ledger and pin renames.
    # Roll back only our mark, leaving the concurrent writer's bytes intact.
    stage_beside() {
      if [[ $1 == "$HOST_ALLOW_FILE" ]] && jq -e '.origins.alpha.applied | index("d@1") != null' "$ledger" >/dev/null; then
        printf '%s\n' '{"packages":{"d":{"version":"9"}}}' >"$HOST_ALLOW_FILE"
      fi
      mktemp "$1.XXXXXX"
    }
    printf '%s\n' '{"packages":{"d":{"version":"0"}}}' >"$HOST_ALLOW_FILE"
    cp "$ledger" "$work/prior"
    statement=("$stamp" digest '[]' '{}' '[]' ready d 1 npm '' '' '')
    rc=0
    follow_apply_generation unused 0 alpha "$HOST_ALLOW_FILE" STUB statement 2>"$work/err" || rc=$?
    [[ $rc == 1 && $(wc -l <"$events") == 3 ]] && grep -q 'cannot publish d@1' "$work/err" || fail 'changed host store'
    cmp "$ledger" "$work/prior"
    jq -e '.packages.d.version=="9"' "$HOST_ALLOW_FILE" >/dev/null
    echo "ok - $variant concurrent change survives and leaves the grant retryable"
  )

  (
    local scenario
    printf '%s\n' '{"packages":{}}' >"$HOST_ALLOW_FILE"
    cp "$HOST_ALLOW_FILE" "$work/no-grants"
    statement=("$stamp" digest '[]' '{}' '[]' ready d 1 npm '' '' '')
    write_host_allow_entry_locked() {
      jq -e '.origins.alpha.applied==["x@1","d@1"]' "$ledger" >/dev/null || return 1
      touch "$work/seen-mark"
      if [[ $scenario == concurrent ]]; then
        jq '.origins.beta={accepted:"2026-03-01T00:00:02Z",applied:["other@1"]}' "$ledger" >"$work/external"
        cp "$work/external" "$ledger"
      fi
      return 1
    }
    for scenario in formatted concurrent; do
      printf '{\n  "origins": {"alpha":{"accepted":"%s","applied":["x@1"]}},\n  "ext":9007199254740993\n}\n\n' "$stamp" >"$ledger"
      cp "$ledger" "$work/original"
      rm -f "$work/seen-mark"
      rc=0
      follow_apply_generation unused 0 alpha "$HOST_ALLOW_FILE" STUB statement 2>"$work/err" || rc=$?
      [[ $rc == 1 && -e $work/seen-mark ]] || fail "$scenario rollback"
      cmp "$HOST_ALLOW_FILE" "$work/no-grants"
      if [[ $scenario == concurrent ]]; then
        cmp "$ledger" "$work/external"
        grep -q 'operator repair/import required' "$work/err"
      else
        cmp "$ledger" "$work/original"
      fi
    done
    echo "ok - $variant rollback restores exact bytes and preserves intervening ledger edits"
  )

  (
    local report observed='' after='{"origins":{"alpha":{"block_overrides":{"z":["D"],"a":["B","A"]}}}}'
    follow_prepare_report report alpha "$valid" "$after" preview
    [[ $report == $'  would-set-block-override a from alpha: B,A\n  would-set-block-override z from alpha: D\n' ]]
    follow_prepare_report report alpha "$after" "$valid" committed
    [[ -z $report ]]
    rm -f "$ledger"
    follow_publish_state "$ledger" "$valid" observed alpha "$stamp"
    [[ $observed == "$valid" && $(stat -c %a "$ledger") == 600 ]]
    printf '%s\n' "$valid" >"$ledger"
    cp "$ledger" "$work/original"
    rc=0
    follow_publish_state "$ledger" "$valid" observed alpha "$stamp" 2>"$work/err" || rc=$?
    [[ $rc == 1 ]] || fail 'stale ledger snapshot accepted'
    cmp "$ledger" "$work/original"
    statement=("$stamp" digest '[]' '{"npm:q@1":{"advisories":[],"wait":true}}' '[]')
    if [[ $variant == standalone ]]; then
      follow_report_jq() { printf 'partial report'; return 1; }
      rc=0
      follow_apply_generation unused 0 alpha "$HOST_ALLOW_FILE" STUB statement 2>"$work/err" || rc=$?
      [[ $rc == 1 ]] && grep -q 'cannot compare ledger' "$work/err" || fail 'jq failure'
      if grep -q 'partial report' "$work/err"; then fail 'partial jq output'; fi
      cmp "$ledger" "$work/original"
    else
      export REAL_CORE=$CORE_EXE FAULT TARGET
      CORE_EXE=$work/publication-skew
      cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/env bash
set -eu
if [[ $1 != "$TARGET" ]]; then exec "$REAL_CORE" "$@"; fi
if [[ $FAULT == late ]]; then "$REAL_CORE" "$@"; exit 3; fi
cat >/dev/null
case $FAULT in
  silent) exit 0 ;;
  short) printf 'partial\0'; exit 0 ;;
  refused) exit 1 ;;
  extra) printf 'extra\0' ;;
esac
if [[ $1 == run-follow-report ]]; then
  printf '%s\0' follow-report "$2" "$3" 'incorrect' end
else
  if [[ $FAULT == stamp ]]; then set -- "$1" "$2" "$3" other; fi
  printf '%s\0' follow-published "$3" "$4" end
fi
STUB
      chmod +x "$CORE_EXE"
      local dry expected
      for TARGET in run-follow-report run-follow-publish; do
        for dry in 1 0; do
          if [[ $TARGET == run-follow-publish && $dry == 1 ]]; then continue; fi
          for FAULT in silent short extra wrong late refused stamp; do
            expected=100
            if [[ $TARGET == run-follow-publish && $FAULT == refused ]]; then expected=1; fi
            rc=0
            (follow_apply_generation unused "$dry" alpha "$HOST_ALLOW_FILE" STUB statement) >"$work/out" 2>"$work/err" || rc=$?
            [[ $rc == "$expected" && ! -s $work/out ]] || fail "$TARGET $dry $FAULT rc=$rc"
            if grep -Eq '^followed |would-follow-|incorrect' "$work/err"; then fail 'unconfirmed report'; fi
            if [[ $TARGET == run-follow-publish && $FAULT == late ]]; then
              jq -e '.origins.alpha.closure_allowances["npm:q@1"].wait' "$ledger" >/dev/null
              cp "$work/original" "$ledger"
            else
              cmp "$ledger" "$work/original"
            fi
          done
        done
      done
      # Losing the receipt after a mark must neither start the pin write nor undo the mark.
      TARGET=run-follow-publish FAULT=late
      statement=("$stamp" digest '[]' '{}' '[]' ready d 1 npm '' '' '')
      printf '%s\n' '{"packages":{}}' >"$HOST_ALLOW_FILE"
      rc=0
      (follow_apply_generation unused 0 alpha "$HOST_ALLOW_FILE" STUB statement) 2>"$work/err" || rc=$?
      [[ $rc == 100 ]] && grep -q 'publication unconfirmed' "$work/err" || fail 'lost receipt'
      jq -e '.origins.alpha.applied==["x@1","d@1"]' "$ledger" >/dev/null
      cmp "$HOST_ALLOW_FILE" "$work/no-grants"
    fi
    echo "ok - $variant first publication, stale snapshot, report and publication failures"
  )

  if [[ $variant == built ]]; then
    (
      export REAL_CORE=$CORE_EXE FAULT
      CORE_EXE=$work/pin-skew
      cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/env bash
set -eu
if [[ $1 != run-follow-pin ]]; then exec "$REAL_CORE" "$@"; fi
mapfile -d '' -t frame < <("$REAL_CORE" "$@")
case $FAULT in
  silent) exit 0 ;;
  short) printf 'follow-pin\0'; exit 0 ;;
  late) ;;
  extra) printf 'extra\0' ;;
  origin) frame[6]=$(jq -c '.followed_from="other"' <<<"${frame[6]}") ;;
  override) frame[6]=$(jq -c '.block_override={}' <<<"${frame[6]}") ;;
  sha) frame[6]=$(jq -c '.sha="other"' <<<"${frame[6]}") ;;
  skipped) frame[3]=keep; frame[6]="" ;;
  *) frame[FAULT]=wrong ;;
esac
printf '%s\0' "${frame[@]}"
if [[ $FAULT == late ]]; then exit 3; fi
STUB
      chmod +x "$CORE_EXE"
      statement=("$stamp" digest '[]' '{}' '[]' ready d 1 npm '' '' '')
      printf '%s\n' "$valid" >"$ledger"
      printf '%s\n' '{"packages":{}}' >"$HOST_ALLOW_FILE"
      cp "$HOST_ALLOW_FILE" "$work/before"
      for FAULT in silent short extra late origin override sha skipped 0 1 2 3 4 5 6 7 8; do
        rc=0
        (follow_apply_generation unused 0 alpha "$HOST_ALLOW_FILE" STUB statement) >"$work/out" 2>"$work/err" || rc=$?
        [[ $rc == 100 && ! -s $work/out && $(cat "$ledger") == "$valid" ]] &&
          grep -q 'dispatcher unusable' "$work/err" || fail "pin $FAULT rc=$rc"
        cmp "$HOST_ALLOW_FILE" "$work/before"
      done
      echo 'ok - broken pin replies stop before marking or writing'
    )
  fi

  if [[ $variant == built ]]; then
    export REAL_CORE=$CORE_EXE FAULT
    CORE_EXE=$work/skew
    cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/env bash
set -eu
if [[ $1 != run-follow-ledger || ( $FAULT == commit && -z $4 ) ]]; then exec "$REAL_CORE" "$@"; fi
mapfile -d '' -t frame < <("$REAL_CORE" "$@")
case $FAULT in
  silent) exit 0 ;;
  short) printf 'follow-ledger\0'; exit 0 ;;
  extra) printf 'extra\0' ;;
  late) ;;
  commit) frame[4]=new ;;
  *) frame[FAULT]=wrong ;;
esac
printf '%s\0' "${frame[@]}"
if [[ $FAULT == late ]]; then exit 3; fi
STUB
    chmod +x "$CORE_EXE"
    statement=("$stamp" digest '[]' '{}' '[]')
    printf '%s\n' "$valid" >"$ledger"
    for FAULT in silent short extra late 0 1 2 3 4 5 6 commit; do
      rc=0
      (follow_apply_generation unused 0 alpha "$HOST_ALLOW_FILE" STUB statement) >"$work/out" 2>"$work/err" || rc=$?
      [[ $rc == 100 && ! -s $work/out && $(cat "$ledger") == "$valid" ]] &&
        grep -q 'dispatcher unusable' "$work/err" || fail "$FAULT rc=$rc"
    done
    echo 'ok - broken replies at either read cannot advance the ledger'
    cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/env bash
set -eu
if [[ $1 != run-follow-edit || $2 != "$STAGE" ]]; then exec "$REAL_CORE" "$@"; fi
mapfile -d '' -t frame < <("$REAL_CORE" "$@")
case $FAULT in
  silent) exit 0 ;;
  short) printf 'follow-edit\0'; exit 0 ;;
  extra) printf 'extra\0' ;;
  late) ;;
  header) frame[0]=wrong ;;
  op) frame[1]=wrong ;;
  host) frame[2]=other ;;
  document) frame[3]+=' {}' ;;
  changed) frame[3]=$(jq -c '.granted=["npm:wrong@1"]' <<<"${frame[3]}") ;;
esac
printf '%s\0' "${frame[@]}"
if [[ $FAULT == late ]]; then exit 3; fi
STUB
  else
    # A failed standalone producer can emit a partial result. The caller
    # must neither publish it nor blame a compiled sibling that isn't there.
    jq() {
      if [[ ${FUNCNAME[1]} == follow_prepare_edit && ${op:-} == "$STAGE" ]]; then
        printf '{}\n'
        return 5
      fi
      command jq "$@"
    }
  fi
  local -a faults=(silent short extra late header op host document changed)
  local expected=100 diagnostic='dispatcher unusable'
  if [[ $variant == standalone ]]; then
    faults=(partial)
    expected=1
    diagnostic='cannot prepare ledger edit with jq'
  fi
  printf '%s\n' "$valid" >"$ledger"
  printf '%s\n' '{"packages":{"b":{"version":"1","followed_generation":"2026-03-02T00:00:00Z"}}}' >"$HOST_ALLOW_FILE"
  cp "$HOST_ALLOW_FILE" "$work/before"
  export STAGE
  for STAGE in reset apply refuse snapshot; do
    statement=("$stamp" digest '[]' '{}' '[]')
    case $STAGE in
      reset) statement[0]=2026-03-02T00:00:00Z ;;
      apply) statement+=(ready c 1 npm '' '' '') ;;
      refuse) statement+=(ready b 2 npm '' '' '') ;;
    esac
    for FAULT in "${faults[@]}"; do
      rc=0
      (follow_apply_generation unused 0 alpha "$HOST_ALLOW_FILE" STUB statement) >"$work/out" 2>"$work/err" || rc=$?
      [[ $rc == "$expected" && ! -s $work/out && $(cat "$ledger") == "$valid" ]] &&
        grep -q "$diagnostic" "$work/err" || fail "$variant $STAGE/$FAULT rc=$rc"
      cmp "$HOST_ALLOW_FILE" "$work/before"
    done
  done
  echo "ok - $variant failed edits stop before publication with exit $expected"
)
exercise built
exercise standalone
cmp "$work/built.result" "$work/standalone.result"
cmp "$work/built.marks" "$work/standalone.marks"
cmp "$work/built.pins" "$work/standalone.pins"
cmp "$work/built.collected" "$work/standalone.collected"
