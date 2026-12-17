#!/usr/bin/env bash
# Check extracted metadata and complete Git tree listings in both layouts.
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
  local variant=$1 layout stage rc contents
  layout=$(safe_test_layout "$ROOT" "$work/$variant" --roots-under "$work/$variant-roots" --strict-env)
  BASH_ARGV0="$layout/./safe"
  source "$layout/safe" --help >/dev/null
  [[ $CORE_EXE == "$layout/safe-core" && -x $CORE_EXE && $SAFE_ROOT_CONFIG == "$work/"* ]] || fail 'wrong layout'
  if [[ $variant == standalone ]]; then CORE_EXE=$layout/missing; fi
  stage="$work/$variant-stage"
  mkdir "$stage"
  RELEASE_FOLLOW_DRY_RUN=1
  RELEASE_FOLLOW_HOME=$SAFE_ROOT_HOME
  RELEASE_FOLLOW_CHECKOUT="$stage/release checkout"
  RELEASE_FOLLOW_CANDIDATE_COMMIT=HEAD
  RELEASE_FOLLOW_GIT_PATH=/usr/bin/git
  local version=1.2.3 repo=$RELEASE_FOLLOW_CHECKOUT
  check() { release_follow_archive "$stage" "$version"; }
  refuse() {
    rc=0
    check >"$stage/out" 2>"$stage/err" || rc=$?
    contents=$(cat "$stage/err")
    [[ $rc == 1 && ! -s $stage/out && $contents == *"$1"* &&
       $contents == *'operator override:'* && $contents != *private-marker* ]] ||
      fail "$variant expected $1, got rc=$rc $contents"
  }
  git init -q "$repo"
  printf ' \t1.\n2.\v3\f\r' >"$stage/VERSION"
  cp "$stage/VERSION" "$repo/"
  touch "$repo/end" "$repo/rc=0" "$repo/.gitattributes.txt" "$repo/"$'name\n.gitattributes'
  git -C "$repo" add -f .
  RELEASE_FOLLOW_CANDIDATE_COMMIT=$(git -C "$repo" write-tree)
  { check; read -r line; [[ $line == untouched ]]; } <<<untouched
  local nested="$repo/"$'private-marker\t\n\377'
  mkdir "$nested"
  touch "$nested/.gitattributes"
  git -C "$repo" add -f .
  RELEASE_FOLLOW_CANDIDATE_COMMIT=$(git -C "$repo" write-tree)
  refuse 'contains .gitattributes'
  RELEASE_FOLLOW_CANDIDATE_COMMIT=missing
  refuse 'cannot enumerate'

  # A producer can fail even after returning complete, plausible names.
  local git_rc=0
  release_follow_clean_git_env() {
    [[ $1 == /usr/bin/git && $2 == -C && $3 == "$repo" && ${*:4} == 'ls-tree -r -z --name-only missing' ]] || return 88
    cat "$stage/list"
    return "$git_rc"
  }
  printf 'VERSION\0' >"$stage/list"
  check
  git_rc=2
  refuse 'cannot enumerate'
  git_rc=0
  for list in '' 'VERSION' 'VERSION\0unfinished' 'VERSION\0\0' 'src/VERSION\0' 'rc=0\0'; do
    printf '%b' "$list" >"$stage/list"
    refuse 'cannot enumerate'
  done
  printf '%160000s1.2.3\n' '' >"$stage/VERSION"
  awk 'BEGIN{printf "VERSION%c",0;for(i=0;i<20000;i++) printf "pkg/file%d%c",i,0}' >"$stage/list"
  check
  { printf '.gitattributes\0'; cat "$stage/list"; } >"$stage/large"
  mv "$stage/large" "$stage/list"
  refuse 'contains .gitattributes'
  printf 'VERSION\0' >"$stage/list"
  printf '1.2.4\n' >"$stage/VERSION"
  refuse 'VERSION does not match v1.2.3'
  printf '1.2.\0%s' 3 >"$stage/VERSION"
  refuse 'no readable VERSION'
  rm "$stage/VERSION"
  refuse 'no readable VERSION'
  ln -s "$repo/VERSION" "$stage/VERSION"
  refuse 'no readable VERSION'
  rm "$stage/VERSION"
  mkfifo "$stage/VERSION"
  refuse 'no readable VERSION'
  rm "$stage/VERSION"
  echo "ok - $variant version bytes, literal paths, large and incomplete trees"
  [[ $variant == built ]] || exit 0
  printf '1.2.3\n' >"$stage/VERSION"
  export REAL_CORE=$CORE_EXE FAULT
  CORE_EXE=$stage/stub
  cat >"$CORE_EXE" <<'STUB'
#!/usr/bin/env bash
set -eu
mapfile -d '' -t fields < <("$REAL_CORE" "$@")
case $FAULT in
  silent) exit 0 ;;
  failed) exit 1 ;;
  late) printf '%s\0' "${fields[@]}"; exit 3 ;;
  short) printf '%s\0' "${fields[@]:0:3}"; exit 0 ;;
  extra) fields+=(extra) ;;
  header) fields[0]=other ;;
  version) fields[1]=1.2.4 ;;
  decision) fields[2]=attributes ;;
  allow) fields[2]=ok ;;
esac
printf '%s\0' "${fields[@]}"
STUB
  chmod +x "$CORE_EXE"
  for FAULT in silent failed late short extra header version decision allow; do
    if [[ $FAULT == allow ]]; then printf '.gitattributes\0' >>"$stage/list"; fi
    refuse 'release archive parser unusable'
  done
  echo 'ok - broken replies cannot allow an archive or change its refusal'
)
exercise built
exercise standalone
