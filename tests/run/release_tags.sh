#!/usr/bin/env bash
# Git output fixtures. release_follow.sh exercises real tags and signatures.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: no local tags, installs or keyrings.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/tests/lib/safe-core.sh"
safe_core_test_prepare "$ROOT" "$SAFE_TEST_ROOT/core"
work=$SAFE_TEST_ROOT/tmp
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }

exercise() (
  local variant=$1 layout stage tag commit oid fixture_refs rc mode best payload signature
  layout=$(safe_test_layout "$ROOT" "$work/$variant" --roots-under "$work/$variant-roots" --strict-env)
  # The dispatcher resolves its own directory from $0, even when sourced.
  BASH_ARGV0="$layout/./safe"
  source "$layout/safe" --help >/dev/null
  [[ $CORE_EXE == "$layout/safe-core" && -x $CORE_EXE ]] || fail 'wrong core'
  if [[ $variant == standalone ]]; then CORE_EXE=$layout/missing; fi
  stage="$work/$variant-stage"
  mkdir "$stage"
  RELEASE_FOLLOW_STAGING=$stage
  RELEASE_FOLLOW_DRY_RUN=1
  RELEASE_FOLLOW_GIT_PATH=git
  RELEASE_FOLLOW_CHECKOUT=$stage
  SAFE_VERSION=1.2.3
  tag=v1.10.0
  printf -v commit '%040x' 12
  printf -v oid '%040x' 99
  local list_rc=0
  release_follow_clean_git_env() {
    case $4 in
      for-each-ref) printf '%s' "$fixture_refs"; return "$list_rc" ;;
      cat-file)
        if [[ $5 == tag && $6 == "$oid" ]]; then cat "$stage/fixture"
        elif [[ $5 == -t && $6 == "$commit" ]]; then printf 'commit\n'
        else return 1; fi ;;
      *) return 1 ;;
    esac
  }
  select_is() {
    fixture_refs=$1
    best=stale
    release_follow_select_tag best
    [[ $best == "$2" ]] || fail "$variant wrong tag $best"
  }
  select_is '' ''
  select_is $'v1.2.3\nv1.2.1\nv2.00.0\nv2.3.4-rc1\nv1.2.34+build\nv01.3.4\n2.0.0\n' ''
  select_is $'v1.9.9\nv1.10.0\nv1.2.99\nv1.3.1\n' "$tag"
  select_is $'v2.0.0\nv18446744073709551616.0.0\n' v18446744073709551616.0.0
  select_is $'v1.2.9007199254740992\nv1.2.9007199254740993\n' v1.2.9007199254740993
  printf -v fixture_refs '%0160000d\n%s\n' 0 "$tag"
  select_is "$fixture_refs" "$tag"
  list_rc=3
  if release_follow_select_tag best; then fail 'partial Git output accepted'; fi
  list_rc=0
  printf -v payload 'object %s\ntype commit\ntag %s\ntagger test\n\n%0160000d\377\r\n\n' "$commit" "$tag" 0
  signature=$'-----BEGIN PGP SIGNATURE-----\n\nabc\n-----END PGP SIGNATURE-----'
  printf '%s%s' "$payload" "$signature" >"$stage/fixture"
  {
    release_follow_tag_metadata "$tag" "$oid" "$commit"
    cmp "$RELEASE_FOLLOW_TAG_PAYLOAD" <(printf '%s' "$payload")
    cmp "$RELEASE_FOLLOW_TAG_SIGNATURE" <(printf '%s' "$signature")
    read -r line
    [[ $line == untouched ]]
  } <<<untouched
  if release_follow_tag_metadata v1.9.0 "$oid" "$commit"; then fail 'wrong name'; fi
  if release_follow_tag_metadata "$tag" "$oid" "$oid"; then fail 'wrong commit'; fi
  local bad
  for bad in "${payload/type commit/type tag}$signature" "$payload" "${payload}tag $tag"$'\n'"$signature"; do
    printf '%s' "$bad" >"$stage/fixture"
    if release_follow_tag_metadata "$tag" "$oid" "$commit"; then fail 'malformed metadata'; fi
  done
  printf '%s\0%s' "$payload" "$signature" >"$stage/fixture"
  if release_follow_tag_metadata "$tag" "$oid" "$commit"; then fail 'NUL in tag'; fi
  echo "ok - $variant stable selection, failed listing, exact target, name, payload and signature"
  [[ $variant == built ]] || return 0
  export REAL_CORE=$CORE_EXE FAULT
  CORE_EXE=$stage/skew
  cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/env bash
set -eu
case $FAULT in
  silent) cat >/dev/null; exit 0 ;;
  late) "$REAL_CORE" "$@"; exit 3 ;;
  short) printf 'release-tag\0end\0'; exit 0 ;;
esac
mapfile -d '' -t frame < <("$REAL_CORE" "$@")
case $FAULT in
  header) frame[0]=other ;;
  mode) frame[1]=other ;;
  drop) frame[2]='' ;;
  redirect) frame[2]=v3.0.0; if [[ $2 == metadata ]]; then frame[2]=4; fi ;;
  extra) frame+=(extra) ;;
esac
printf '%s\0' "${frame[@]}"
STUB
  chmod +x "$CORE_EXE"
  printf '%s%s' "$payload" "$signature" >"$stage/fixture"
  rm -f -- "$stage/tag.payload" "$stage/tag.signature"
  for FAULT in silent short late header mode drop redirect extra; do
    for mode in select metadata; do
      rc=0
      (
        if [[ $mode == select ]]; then release_follow_select_tag best
        else release_follow_tag_metadata "$tag" "$oid" "$commit"; fi
      ) >"$work/out" 2>"$work/err" || rc=$?
      [[ $rc == 1 && ! -s $work/out && ! -e $stage/tag.payload && ! -e $stage/tag.signature ]] || fail "$mode $FAULT rc=$rc"
      grep -q 'release tag parser unusable' "$work/err" && grep -q 'operator override:' "$work/err" || fail "no recovery for $mode $FAULT"
    done
  done
  echo 'ok - broken replies refuse with the manual path before splitting tag bytes'
)
exercise built
exercise standalone
