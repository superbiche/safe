#!/usr/bin/env bash
# Synthetic documents before and after the signing step. Real GPG and
# operator checks are exercised in host_allow_follow and private_registry_follow.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: no live statements, keys or stores.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/core"
work=$SAFE_TEST_ROOT/tmp
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }

exercise() (
  local variant=$1 layout stage dir doc dest kind rc fault
  local stamp=2026-03-01T04:05:06+01:00
  layout=$(safe_test_layout "$ROOT" "$work/$variant" --roots-under "$work/$variant-roots" --strict-env)
  set -- --no-init --version
  source "$layout/safe-run" >/dev/null
  if [[ $variant == standalone ]]; then CORE_EXE=$layout/absent; fi
  if [[ $variant == built ]]; then
    for startup in init skip; do
      for op in sign private-sign signer-add signer-remove preview follow private-preview private-follow import; do
        rc=0
        { "$CORE_EXE" run-transfer "$startup" "$op" "$work/refused" >"$work/out" 2>"$work/diag" || rc=$?; read -r answer; } <<<caller
        [[ $rc == 2 && $answer == caller && ! -s $work/out && ! -s $work/diag && ! -e $work/refused ]]
      done
    done
    [[ ! -e $CONFIG_DIR && ! -e $AUDIT_LOG ]]
    echo 'ok - retired transfer modes refuse before startup or caller input'
    rc=0
    { PATH=/missing "$CORE_EXE" run host-allow export --sign --out "$work/refused" >"$work/out" 2>"$work/diag" || rc=$?; read -r answer; } <<<caller
    [[ $rc == 102 && $answer == caller && ! -s $work/out && ! -e $work/refused ]]
    grep -q 'interactive operator terminal' "$work/diag"
    echo 'ok - native signing refuses before creating output and preserves caller stdin'
  fi
  cd "$layout"
  stage=stage
  dir='link/../output dir'
  mkdir -p "$stage" nested/leaf
  ln -s nested/leaf link
  mkdir "$dir"
  doc=$(jq -cn '{schema:"safe-host-allow-export/1",exported:"2026-03-01",
    packages:{z:{sha:("x"*160000)},a:{sha:"<tag>&",n:9007199254740993}},
    install_allowances:[],closure_allowances:[]}')
  prepare_signed_host "$doc" end "$stamp" "$stage"
  jq -e --arg stamp "$stamp" '.schema=="safe-host-allow-export/2" and .host=="end" and .exported_at==$stamp
    and (.packages|keys_unsorted)==["z","a"] and (.packages.z.sha|length)==160000' "$stage/export.json" >/dev/null
  cp "$stage/export.json" "$work/$variant.json"
  publish() { publish_signed_pair "$stage" "$dir" "$kind" end retry; }
  refuse() {
    rc=0
    publish >out 2>err || rc=$?
    [[ $rc == "$1" && ! -s out && -s err ]] && ! grep -q 'signed export: ' err || fail "$variant: expected $1, got $rc"
  }
  for kind in host-allow private-registries; do
    dest="$dir/$kind.end.json"
    if [[ $kind == private-registries ]]; then
      printf '{"schema":"safe-private-registries-export/2","host":"end","exported_at":"%s","registries":{}}\n\n' "$stamp" >"$stage/export.json"
    fi
    printf 'synthetic signature\r\n\n' >"$stage/export.json.asc"
    cp "$stage/export.json" doc.ref
    cp "$stage/export.json.asc" sig.ref
    {
      publish >out 2>err
      read -r line
      [[ $line == untouched ]]
    } <<<untouched
    [[ ! -s out && -f "nested/output dir/$kind.end.json" && ! -e 'output dir' ]]
    grep -q 'signed export: ' err
    cmp doc.ref "$dest"
    cmp sig.ref "$dest.asc"
    [[ $(stat -c %a "$dest") == 600 && $(stat -c %a "$dest.asc") == 600 ]]
    cp doc.ref "$stage/export.json"
    printf 'other signature' >"$stage/export.json.asc"
    rm "$dest"
    mkdir "$dest"
    refuse 1
    cmp sig.ref "$dest.asc"
    rmdir "$dest"
    cp doc.ref "$dest"
    rm "$dest.asc"
    for fault in directory symlink fifo; do
      case $fault in
        directory) mkdir "$dest.asc" ;;
        symlink) ln -s "$layout/sig.ref" "$dest.asc" ;;
        fifo) mkfifo "$dest.asc" ;;
      esac
      refuse 1
      cmp doc.ref "$dest"
      if [[ $fault == directory ]]; then rmdir "$dest.asc"; else rm "$dest.asc"; fi
    done
    : >"$stage/export.json.asc"
    refuse 1
    [[ ! -e $dest.asc && -z $(find "$dir" -name '.safe-publish.*' -print -quit) ]]
  done
  echo "ok - $variant exact bytes, file order, relative destination, modes and failed publication"
  if [[ $variant == standalone ]]; then
    # A failed second rename must not announce success or undo a grant.
    printf 'new signature' >"$stage/export.json.asc"
    printf 'previous' >"$dest"
    mv() {
      if [[ ${!#} == "$dest" ]]; then return 1; fi
      command mv "$@"
    }
    refuse 1
    [[ $(<"$dest.asc") == 'new signature' && $(<"$dest") == previous ]]
    grep -q 'mismatched pair' err
    return 0
  fi

  export REAL_CORE=$CORE_EXE FAULT
  CORE_EXE="$layout/skew"
  cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/env bash
set -eu
[[ $1 == run-signed-export ]] || exit 2
if [[ $FAULT == silent ]]; then cat >/dev/null; exit 0; fi
if [[ $FAULT == late ]]; then "$REAL_CORE" "$@"; exit 3; fi
if [[ $2 == prepare ]]; then
  mapfile -d '' -t frame < <("$REAL_CORE" "$@")
  case $FAULT in
    body) frame[1]=$(jq '.host="other"' <<<"${frame[1]}") ;;
    order) frame[1]=$(jq '.packages |= (to_entries|reverse|from_entries)' <<<"${frame[1]}") ;;
  esac
else
  cat >/dev/null
  frame=(published "$3" "$4" end)
  if [[ $FAULT == kind ]]; then frame[1]=private-registries; fi
  if [[ $FAULT == host ]]; then frame[2]=other; fi
fi
case $FAULT in
  header) frame[0]=other ;;
  short) frame=(only) ;;
  extra) frame+=(extra) ;;
esac
printf '%s\0' "${frame[@]}"
STUB
  chmod +x "$CORE_EXE"
  for FAULT in silent header short extra late body order; do
    rc=0
    (prepare_signed_host "$doc" end "$stamp" "$stage") >out 2>err || rc=$?
    [[ $rc == 100 && ! -s out ]] || fail "prepare $FAULT rc=$rc"
  done
  kind=host-allow
  dest="$dir/$kind.end.json"
  echo previous >"$dest"
  echo previous >"$dest.asc"
  cp "$work/built.json" "$stage/export.json"
  echo signature >"$stage/export.json.asc"
  for FAULT in silent header short extra kind host noop; do
    if [[ $FAULT == noop ]]; then refuse 1; else refuse 100; fi
    [[ $(<"$dest") == previous && $(<"$dest.asc") == previous ]]
  done
  FAULT=late
  refuse 100
  grep -q "publication unconfirmed" err
  cmp "$stage/export.json" "$dest"
  cmp "$stage/export.json.asc" "$dest.asc"
  echo 'ok - broken replies never report success, including after both renames'
)
exercise built
exercise standalone
cmp "$work/built.json" "$work/standalone.json"

# A lost receipt may follow publication. Neither another attempt nor a
# second private-registry pass is safe, even if the child exited zero.
(
  layout=$(safe_test_layout "$ROOT" "$work/transfers" --roots-under "$work/roots" --strict-env)
  set -- --no-init --version
  source "$layout/safe-run" >/dev/null
  export REAL_CORE=$CORE_EXE LOG="$work/calls" FAULT
  CORE_EXE="$work/skew-transfer"
  cat > "$CORE_EXE" <<'STUB'
#!/usr/bin/env bash
if [[ $1 == run-transfer-check ]]; then
  echo "$2" >>"$LOG.check"
  case $FAULT in
    check-late) "$REAL_CORE" "$@" || exit 3; exit 1 ;;
    check-*)
      cat >/dev/null
      case $FAULT in
        check-silent) ;;
        check-short) printf '%s\0' run-transfer-check/1 "$2" ;;
        check-header) printf '%s\0' stale "$2" 0 end ;;
        check-verb) printf '%s\0' run-transfer-check/1 other 0 end ;;
        check-code) printf '%s\0' run-transfer-check/1 "$2" 00 end ;;
        check-extra) printf '%s\0' run-transfer-check/1 "$2" 0 end extra ;;
      esac
      exit 0 ;;
  esac
  exec "$REAL_CORE" "$@"
fi
if [[ $1 != run-transfer ]]; then exec "$REAL_CORE" "$@"; fi
printf '%s\n' "$3" >> "$LOG"
verb=$3 code=0 body='' header=run-transfer/2
if [[ $verb == private-export ]]; then
  header=run-transfer/1
  body='{"schema":"safe-private-registries-export/2","host":"fixture","exported_at":"2026-12-10T00:00:00Z","registries":{}}'
else
  [[ $2 == checked-init || $2 == checked-skip ]] || exit 2
  [[ /proc/$$/fd/0 -ef "$LOG.input" ]] || exit 3
fi
case $FAULT in
  silent) exit 0 ;;
  old) header=run-transfer/1 ;;
  operator) code=102 ;;
  error) code=1 ;;
  verb)
    case $verb in
      import) verb=import-preview ;;
      import-preview) verb=import ;;
      follow) verb=preview ;;
      private-follow) verb=private-preview ;;
      private-preview) verb=private-follow ;;
      signer-add) verb=signer-remove ;;
      signer-remove) verb=signer-add ;;
      *) verb=follow ;;
    esac ;;
  body) body=unexpected ;;
  extra) body=${body%\}},'"pins":{}}' ;;
  code) code=4 ;;
esac
digest=$(printf '%s' "$body" | sha256sum)
[[ $FAULT != checksum ]] || digest=broken
printf '%s\0' "$header" "$verb" "$code" "$body" "${digest%% *}" end
[[ $FAULT != late ]] || exit 1
STUB
  chmod +x "$CORE_EXE"
  echo caller >"$LOG.input"
  for verb in sign private-sign private-export import import-preview preview follow private-preview private-follow signer-add signer-remove; do
    for FAULT in silent verb body checksum code late extra old operator error good \
        check-silent check-short check-header check-verb check-code check-extra check-late; do
      [[ $FAULT != extra || $verb == private-export ]] || continue
      if [[ $verb == private-export && $FAULT != @(silent|verb|body|checksum|code|late|extra) ]]; then continue; fi
      : > "$LOG"
      : > "$LOG.check"
      want=100
      case $FAULT in
        good) want=0 ;;
        error) want=1 ;;
        operator) case $verb in import|sign|private-sign|signer-add|signer-remove) want=102 ;; esac ;;
      esac
      rc=0
      {
        (run_host_transfer "$verb" "$work/dir") > "$work/out" 2>"$work/diag" || rc=$?
        read -r word
      } <"$LOG.input"
      [[ $rc == "$want" && ! -s $work/out && $(<"$LOG") == "$verb" && $word == caller ]] || fail "$verb $FAULT rc=$rc"
      [[ $verb == private-export || $(<"$LOG.check") == "$verb" ]] || fail "$verb $FAULT checker replay"
      if [[ $want == 100 ]]; then grep -q 'BLOCKED' "$work/diag"; fi
    done
  done
  echo 'ok - broken signing and follow receipts stop without replay'
)
