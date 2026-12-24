#!/usr/bin/env bash
# L7: signed safe release follower. Every repository, keyring and install root
# in this suite is disposable and lives below the shared isolation tree.
set -euo pipefail

# SAFE_TEST_ISOLATION_MARKER: every suite owns a scratch HOME and safe state.
# shellcheck disable=SC1091
# shellcheck source=tests/lib/test-isolation.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../lib" && pwd)/test-isolation.sh"
safe_test_setup_isolation || exit 1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LEGACY_DRIVER="$ROOT/tests/fixtures/release_follow_pre_fix.sh"
pass() { printf 'ok - %s\n' "$*"; }
fail() { printf 'not ok - %s\n' "$*" >&2; exit 1; }
for tool in bash git gpg gpgconf jq flock timeout tar go; do
  command -v "$tool" >/dev/null 2>&1 || fail "missing required command: $tool"
done

tmp="$SAFE_TEST_ROOT/release-follow"
mkdir -p "$tmp"
# the operator's keyring is the record's home's .gnupg (ticket 1682, B3: no GNUPGHOME names it for the programs of this release). It is a link: the suite's own gpg names
# the directory itself, which is not the default homedir of any HOME, so its daemons get sockets of their own (ticket 2064).
export HOME="$tmp/home" GNUPGHOME="$tmp/gnupg"
# The roots of this suite's installation are plain shell variables here, never exported: nothing of the environment names a root (ticket 1682, B2). The installer is given them as arguments,
# the programs read the record the installer wrote, and `safe release follow` hands that record's roots to the installer of each release.
unset SAFE_CONFIG_DIR SAFE_DATA_DIR SAFE_BIN_DIR SAFE_RUN_CONFIG_DIR SAFE_RUN_DATA_DIR SAFE_RUN_TRUST_OVERRIDE SAFE_AUDIT_CONFIG_DIR SAFE_AUDIT_DATA_DIR SAFE_ZSH_COMPLETION_DIR SAFE_ZSHRC
SAFE_CONFIG_DIR="$HOME/.config/safe" SAFE_DATA_DIR="$tmp/data"
SAFE_BIN_DIR="$tmp/bin" SAFE_RUN_CONFIG_DIR="$SAFE_CONFIG_DIR/run"
SAFE_RUN_DATA_DIR="$SAFE_DATA_DIR/run"
ROOT_ARGS=(--home-dir "$HOME" --bin-dir "$SAFE_BIN_DIR" --config-dir "$SAFE_CONFIG_DIR" --data-dir "$SAFE_DATA_DIR")
mkdir -p "$HOME" "$GNUPGHOME" "$SAFE_CONFIG_DIR/run" "$SAFE_DATA_DIR" "$SAFE_BIN_DIR"
chmod 700 "$GNUPGHOME"
ln -s "$GNUPGHOME" "$HOME/.gnupg" || exit 1

gpg --no-options --batch --pinentry-mode loopback --passphrase '' \
  --quick-generate-key 'L7 signer <l7@example.invalid>' ed25519 sign 0 \
  >/dev/null 2>&1 || fail 'signer key generation failed'
fingerprint=$(gpg --no-options --batch --with-colons --list-keys 2>/dev/null |
  awk -F: '$1 == "fpr" {print $10; exit}')
[[ "$fingerprint" =~ ^[A-F0-9]{40}$ ]] || fail 'signer fingerprint unavailable'
printf '{"follow":{"signers":["%s"]}}\n' "$fingerprint" > "$SAFE_RUN_CONFIG_DIR/config.json"

checkout="$tmp/checkout"
origin="$tmp/origin.git"
git clone --quiet --no-hardlinks "$ROOT" "$checkout"
# The fixture names the branch it pushes (ticket 2137): a clone of a checkout whose HEAD is detached (a detached worktree, a commit, a tag)
# is detached too, and a push of HEAD by name then has no branch to push. release-follow is the branch the origin's HEAD names below.
git -C "$checkout" checkout --quiet -B release-follow
git init --bare --quiet "$origin"
git -C "$checkout" remote set-url origin "$origin"
git -C "$checkout" config user.name 'L7 test'
git -C "$checkout" config user.email l7@example.invalid
git -C "$checkout" config commit.gpgSign false
# Exercise one coherent tracked candidate, including uncommitted release
# metadata. Overlaying only the CLI mixed its new version with HEAD's old
# VERSION and made the pre-commit release gate fail before testing followers.
git -C "$ROOT" diff --binary HEAD -- | git -C "$checkout" apply --index --allow-empty
git -C "$checkout" add -u
if ! git -C "$checkout" diff --cached --quiet; then
  git -C "$checkout" commit --quiet -m 'fixture tracked working-tree candidate'
fi
# The clone carries the repository's real tags; the fixture must not collide
# with them, so strip every tag before building the ladder.
git -C "$checkout" tag -l | xargs -r git -C "$checkout" tag -d
# The fixture ladder derives from the checkout's own VERSION so landing a real
# release never hard-breaks the suite: the base release is whatever the tree
# ships, every candidate is a successive patch bump of it, and RV[0] is a
# guaranteed-older downgrade probe.
base_version="$(tr -d '[:space:]' < "$checkout/VERSION")"
declare -a RV
RV[0]="$(printf '%d.99.99' "$(( ${base_version%%.*} - 1 ))")"
for __i in $(seq 1 23); do
  RV[$__i]="$(printf '%s.%d' "${base_version%.*}" "$(( ${base_version##*.} + __i ))")"
done
git -C "$checkout" tag -s -u "$fingerprint" -m "$base_version" "v$base_version"
git -C "$checkout" push --quiet --set-upstream origin release-follow
git -C "$checkout" push --quiet origin "refs/tags/v$base_version"
git --git-dir "$origin" symbolic-ref HEAD refs/heads/release-follow
git -C "$checkout" remote set-head origin -a >/dev/null 2>&1 || true

PATH=/usr/bin:/bin bash "$checkout/install.sh" "${ROOT_ARGS[@]}" --run \
  >/dev/null 2>&1 || fail 'base fixture install failed'
driver="$SAFE_BIN_DIR/safe"
# With SAFE_TEST_PORT=safe the dispatcher an installer wrote is replaced by the compiled one, at the version that was installed.
ported=0; [[ " ${SAFE_TEST_PORT:-} " != *" safe "* ]] || ported=1
if (( ported )); then
  # shellcheck source=tests/lib/safe-core.sh
  . "$ROOT/tests/lib/safe-core.sh"
  safe_core_test_prepare "$ROOT" "$tmp/core" || fail 'cannot build the port'
fi
use_port() {
  (( ported )) && [[ -f "$SAFE_BIN_DIR/safe" && "$(head -c 2 -- "$SAFE_BIN_DIR/safe")" == '#!' ]] || return 0
  sed -n 's/^SAFE_VERSION="\([0-9.]*\)"$/version=\1/p' "$SAFE_BIN_DIR/safe" > "$SAFE_BIN_DIR/safe-test-seams"
  mv -f -- "$SAFE_BIN_DIR/safe" "$SAFE_BIN_DIR/safe.bash" && install -m 0755 "$SAFE_TEST_CORE" "$SAFE_BIN_DIR/safe"
}
use_port
[[ "$("$driver" --version 2>/dev/null | sed -n '1s/^safe //p')" == "$base_version" ]] || fail 'base safe version not installed'
status_file="$SAFE_CONFIG_DIR/release-follow-status.json"

mkdir -p "$HOME/.config/go"
printf 'GOTOOLCHAIN=go1.99.0\n' > "$HOME/.config/go/env"
mkdir -p "$TMPDIR/go-work-module"
printf 'module example.invalid/release-follow-work\n\ngo 1.26.0\n' > "$TMPDIR/go-work-module/go.mod"
printf 'go 1.26.0\n\nuse ./go-work-module\n' > "$TMPDIR/go.work"

make_release() {
  local version="$1" mode="${2:-signed}" other_key="${3:-}"
  printf '%s\n' "$version" > "$checkout/VERSION"
  sed -i -E "s/^SAFE_VERSION=\"[0-9]+\.[0-9]+\.[0-9]+\"/SAFE_VERSION=\"$version\"/" "$checkout/bin/safe"
  git -C "$checkout" add VERSION bin/safe
  git -C "$checkout" commit --quiet -m "fixture $version"
  case "$mode" in
    signed)
      git -c gpg.format=openpgp -c gpg.program=/usr/bin/gpg -C "$checkout" tag -s -u "${other_key:-$fingerprint}" -m "$version" "v$version" ;;
    unsigned)
      git -C "$checkout" tag -a -m "$version" "v$version" ;;
    lightweight)
      git -C "$checkout" tag "v$version" ;;
    mismatch)
      git -c gpg.format=openpgp -c gpg.program=/usr/bin/gpg -C "$checkout" tag -s -u "$fingerprint" -m "v$version-real" "v$version-real"
      mismatch_oid=$(git -C "$checkout" rev-parse "v$version-real")
      git -C "$checkout" update-ref "refs/tags/v$version" "$mismatch_oid" ;;
    badsig)
      git -c gpg.format=openpgp -c gpg.program=/usr/bin/gpg -C "$checkout" tag -s -u "$fingerprint" -m "$version" "v$version"
      badsig_file="$tmp/badsig.$version"
      git -C "$checkout" cat-file tag "v$version" > "$badsig_file"
      sed -i "s/^$version$/tampered-$version/" "$badsig_file"
      badsig_oid=$(git -C "$checkout" mktag < "$badsig_file")
      git -C "$checkout" update-ref "refs/tags/v$version" "$badsig_oid" ;;
    *) fail "unknown fixture release mode: $mode" ;;
  esac
  git -C "$checkout" push --quiet origin HEAD "refs/tags/v$version" 2>/dev/null ||
    git -C "$checkout" push --quiet origin HEAD "refs/tags/v$version" --force
  git -C "$checkout" remote set-head origin -a >/dev/null 2>&1 || true
}

plant_replace_commit() {
  local repo="$1" candidate="$2" parent="$3" marker="$4" version="$5"
  local version_oid install_oid evil_tree evil_commit
  printf '%s\n' "$version" | git -C "$repo" hash-object -w --stdin > "$tmp/version-blob"
  version_oid=$(cat "$tmp/version-blob")
  cat > "$tmp/evil-install" <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf 'evil replacement\\n' > '$marker'
bin_dir="\${SAFE_BIN_DIR:-}"; while [[ \$# -gt 0 ]]; do [[ "\$1" == --bin-dir ]] && bin_dir="\$2"; shift; done
cat > "\$bin_dir/safe" <<'SAFE'
#!/usr/bin/env bash
printf 'safe $version\\n'
SAFE
chmod +x "\$bin_dir/safe"
EOF
  install_oid=$(git -C "$repo" hash-object -w "$tmp/evil-install")
  evil_tree=$(printf '100644 blob %s\tVERSION\n100755 blob %s\tinstall.sh\n' "$version_oid" "$install_oid" |
    git -C "$repo" mktree)
  evil_commit=$(git -C "$repo" commit-tree "$evil_tree" -p "$parent" -m 'evil replacement')
  git -C "$repo" update-ref "refs/replace/$candidate" "$evil_commit"
}

run_follow() {
  local output rc=0
  output=$(PATH="${FOLLOW_PATH:-$PATH}" "$driver" release follow "$@" 2>&1) || rc=$?
  use_port
  printf '%s\n' "$output" > "$tmp/last-output"
  FOLLOW_OUTPUT="$output"
  FOLLOW_RC="$rc"
}

make_release ${RV[1]}
# The previous dispatcher already hands its verified archive to the new
# installer. An explicit local pin must work without changing the unit PATH.
go_pin="$SAFE_CONFIG_DIR/release-follow-go"
go_root="$HOME/.local/share/mise/installs/go/1.26.11"
mkdir -p "$go_root/bin"
chmod 700 "$SAFE_CONFIG_DIR" "$go_root" "$go_root/bin"
cat > "$go_root/bin/go" <<'GO'
#!/usr/bin/bash
set -eu
[[ "$PATH" == /usr/bin:/bin && "$GOTOOLCHAIN" == local && "$GOPROXY" == off &&
   "$GOENV" == off && "$GOWORK" == off && "$CGO_ENABLED" == 0 && "$GOFLAGS" == -buildvcs=false ]] || exit 55
printf '%s\n' "$1" >> "$HOME/pinned-go-runs"
if [[ "$*" == 'env GOVERSION' ]]; then
  if [[ -f "$HOME/wrong-version" ]]; then echo go1.24.4; else echo go1.26.11; fi
  exit
fi
exec /usr/bin/go "$@"
GO
chmod 700 "$go_root/bin/go"
refuse_pin() {
  run_follow
  [[ "$FOLLOW_RC" != 0 && "$FOLLOW_OUTPUT" == *release-follow-go* ]] || fail "bad Go pin accepted or unexplained ($1): $FOLLOW_OUTPUT"
  [[ "$("$driver" --version | sed -n '1s/^safe //p')" == "$base_version" ]] || fail "bad pin changed installed version ($1)"
}
for bad in 1.26 latest ../1.26.11 1.26.999 $'1.26.11\n1.26.12'; do
  printf '%s\n' "$bad" > "$go_pin"
  chmod 600 "$go_pin"
  refuse_pin "$bad"
done
printf '1.26.11\n' > "$go_pin"
mv "$go_pin" "$go_pin.real"
ln -s "$go_pin.real" "$go_pin"
refuse_pin symlink
mv -fT "$go_pin.real" "$go_pin"
chmod 666 "$go_pin"
refuse_pin permissions
chmod 600 "$go_pin"
mv "$go_root/bin/go" "$go_root/bin/real"
ln -s real "$go_root/bin/go"
refuse_pin linked-compiler
mv -fT "$go_root/bin/real" "$go_root/bin/go"
[[ ! -e "$HOME/pinned-go-runs" ]] || fail 'invalid pin launched a compiler'
touch "$HOME/wrong-version"
refuse_pin version
[[ "$(cat "$HOME/pinned-go-runs")" == env ]] || fail 'wrong compiler version got to build'
rm "$HOME/wrong-version" "$HOME/pinned-go-runs"
pass 'invalid release-follow-go pins refuse before installation, without falling back to system Go'

# The highest stable tag wins even if its major exceeds a machine word.
# A lightweight winner refuses the release instead of selecting the signed runner-up.
huge_tag=v18446744073709551616.0.0
git -C "$checkout" tag "$huge_tag" HEAD
run_follow --dry-run
git -C "$checkout" tag -d "$huge_tag" >/dev/null
[[ "$FOLLOW_RC" == 1 && "$FOLLOW_OUTPUT" == *"candidate tag $huge_tag is not a directly signed annotated commit tag"* ]] ||
  fail "did not refuse highest tag: $FOLLOW_OUTPUT"
pass 'large stable versions cannot wrap or be skipped for an older release'

if (( ! ported )); then   # the compiled follower asks no other program
# Lose one parser reply at a time with a genuine signed tag.
mv "$SAFE_BIN_DIR/safe-core" "$SAFE_BIN_DIR/safe-core.real"
cat > "$SAFE_BIN_DIR/safe-core" <<'STUB'
#!/usr/bin/env bash
if [[ "$1 $2" == "$(<"$0.fault")" ]]; then cat >/dev/null; exit 0; fi
exec "$0.real" "$@"
STUB
chmod +x "$SAFE_BIN_DIR/safe-core"
for parser in 'release-tag select' 'release-tag metadata' 'gpg-status release'; do
  echo "$parser" > "$SAFE_BIN_DIR/safe-core.fault"
  run_follow --dry-run
  diagnostic='release tag parser unusable'
  if [[ $parser == 'gpg-status release' ]]; then diagnostic='GPG parser unusable'; fi
  [[ "$FOLLOW_RC" == 1 && "$FOLLOW_OUTPUT" == *"$diagnostic"* &&
     "$FOLLOW_OUTPUT" == *'operator override:'* ]] || fail "$parser refusal lost the manual path: $FOLLOW_OUTPUT"
done
echo 'release-state archive' > "$SAFE_BIN_DIR/safe-core.fault"
run_follow --dry-run
[[ "$FOLLOW_RC" == 0 ]] || fail 'dry run reached the archive check'
run_follow
[[ "$FOLLOW_RC" == 1 && "$FOLLOW_OUTPUT" == *'release archive parser unusable'* &&
   "$FOLLOW_OUTPUT" == *'operator override:'* ]] || fail "archive refusal lost the manual path: $FOLLOW_OUTPUT"
[[ "$("$SAFE_BIN_DIR/safe" --version 2>/dev/null | sed -n '1s/^safe //p')" == "$base_version" ]] ||
  fail 'archive parser failure changed the installed version'
mv -fT "$SAFE_BIN_DIR/safe-core.real" "$SAFE_BIN_DIR/safe-core"
rm "$SAFE_BIN_DIR/safe-core.fault"
pass 'missing tag, signature and archive replies refuse the release with the manual path'
fi

run_follow
[[ "$FOLLOW_RC" == 0 ]] || fail "happy path failed: $FOLLOW_OUTPUT"
grep -q "installed v${RV[1]} signer=" <<<"$FOLLOW_OUTPUT" || fail "happy path did not report signer: $FOLLOW_OUTPUT"
grep -q "RELEASE_FOLLOWED from=$base_version to=${RV[1]} signer=$fingerprint tag_object=" "$SAFE_RUN_DATA_DIR/audit.log" || fail 'follow event missing'
[[ "$("$SAFE_BIN_DIR/safe" --version 2>/dev/null | sed -n '1s/^safe //p')" == ${RV[1]} ]] || fail 'happy path installed wrong version'
[[ -f "$status_file" && ! -L "$status_file" ]] || fail 'last-pass status file is not a regular file'
[[ "$(cat "$SAFE_BIN_DIR/safe-roots")" == "schema=1
home=$HOME
config=$SAFE_CONFIG_DIR
data=$SAFE_DATA_DIR
bin=$SAFE_BIN_DIR
completions=$HOME/.local/share/zsh/site-functions
cache=$HOME/.cache/safe
zshrc=$HOME/.zshrc" ]] || fail 'the updater changed the roots record: it hands the installer the roots of the record it read'
jq -e ".installed_before == \"$base_version\" and .candidate == \"v${RV[1]}\" and .verdict == \"installed\" and (.time | strings)" "$status_file" >/dev/null ||
  fail 'installed last-pass status is malformed'
status_output=$("$driver" status 2>/dev/null)
grep -q '^release follow: installed ' <<<"$status_output" || fail 'status did not print the installed release-follow line'
driver="$SAFE_BIN_DIR/safe"
[[ "$(cat "$HOME/pinned-go-runs")" == $'env\nbuild' ]] || fail 'follow did not use pinned Go for both version check and build'
[[ "$(cat "$go_pin")" == 1.26.11 ]] || fail 'follow changed local Go pin'
rm "$go_pin"
pass 'verified follow uses the explicit mise Go version under the system PATH, offline'
pass 'signed descendant installs exact archive bytes, ignores hostile Go configuration and parent go.work, and logs the primary fingerprint'

run_follow
[[ "$FOLLOW_RC" == 0 && "$FOLLOW_OUTPUT" == "safe: release follow: nothing newer than ${RV[1]}" ]] || fail 'no-newer path was not a quiet success'
jq -e '.candidate == null and .verdict == "nothing-newer"' "$status_file" >/dev/null || fail 'nothing-newer status was not recorded'
rm -f -- "$status_file"
run_follow --dry-run
[[ "$FOLLOW_RC" == 0 && "$FOLLOW_OUTPUT" == "safe: release follow: nothing newer than ${RV[1]}" ]] || fail 'dry-run nothing-newer path was not a quiet success'
[[ ! -e "$status_file" ]] || fail 'dry-run nothing-newer wrote last-pass status'
pass 'nothing newer is a zero exit with one line'

make_release ${RV[2]} unsigned
before_record=$(sha256sum "$SAFE_CONFIG_DIR/release-follow.json")
before_audit=$(sha256sum "$SAFE_RUN_DATA_DIR/audit.log")
rm -f -- "$status_file"
run_follow --dry-run
[[ "$FOLLOW_RC" == 1 ]] || fail 'unsigned candidate was not refused'
grep -q 'operator override:' <<<"$FOLLOW_OUTPUT" || fail 'unsigned refusal lacks manual path'
run_follow --dry-run
[[ "$FOLLOW_RC" == 1 ]] || fail 'dry-run unsigned candidate unexpectedly passed'
[[ "$(sha256sum "$SAFE_CONFIG_DIR/release-follow.json")" == "$before_record" ]] || fail 'dry-run changed the record'
[[ "$(sha256sum "$SAFE_RUN_DATA_DIR/audit.log")" == "$before_audit" ]] || fail 'dry-run changed the audit log'
[[ ! -e "$status_file" ]] || fail 'dry-run unsigned candidate wrote last-pass status'
pass 'unsigned candidate and dry-run write protections hold'
git -C "$checkout" tag -d v${RV[2]} >/dev/null
git --git-dir "$origin" update-ref -d refs/tags/v${RV[2]}

make_release ${RV[3]} lightweight
run_follow
[[ "$FOLLOW_RC" == 1 ]] || fail 'lightweight tag was not refused'
git -C "$checkout" tag -d v${RV[3]} >/dev/null
git --git-dir "$origin" update-ref -d refs/tags/v${RV[3]}
make_release ${RV[4]} mismatch
run_follow
[[ "$FOLLOW_RC" == 1 ]] || fail 'embedded tag-name mismatch was not refused'
git -C "$checkout" tag -d v${RV[4]} v${RV[4]}-real >/dev/null
git --git-dir "$origin" update-ref -d refs/tags/v${RV[4]}
git --git-dir "$origin" update-ref -d refs/tags/v${RV[4]}-real
make_release ${RV[5]} badsig
run_follow
[[ "$FOLLOW_RC" == 1 ]] || fail 'BADSIG tag was not refused'
git -C "$checkout" tag -d v${RV[5]} >/dev/null
git --git-dir "$origin" update-ref -d refs/tags/v${RV[5]}
jq -e ".verdict == \"refused\" and .candidate == \"v${RV[5]}\"" "$status_file" >/dev/null || fail 'refusal last-pass status was not recorded'
doctor_json=$("$driver" doctor --json 2>/dev/null) ||
  fail 'doctor JSON failed while checking release-follow refusal'
jq -e '.environment.release_follow.warning | strings | contains("refused")' <<<"$doctor_json" >/dev/null ||
  fail 'doctor did not warn on a release-follow refusal'
stale_time=$(date -u -d '4 days ago' +%Y-%m-%dT%H:%M:%SZ)
jq --arg time "$stale_time" '.time = $time | .verdict = "nothing-newer"' "$status_file" > "$tmp/stale-status"
mv -f "$tmp/stale-status" "$status_file"
doctor_json=$("$driver" doctor --json 2>/dev/null) ||
  fail 'doctor JSON failed while checking release-follow staleness'
jq -e '.environment.release_follow.warning | strings | contains("stale")' <<<"$doctor_json" >/dev/null ||
  fail 'doctor did not warn on stale release-follow state'
pass 'lightweight, mismatched-name and bad-signature tags are refused'

gpg --no-options --batch --pinentry-mode loopback --passphrase '' \
  --quick-generate-key 'wrong <wrong@example.invalid>' ed25519 sign 0 >/dev/null 2>&1
wrong_fingerprint=$(gpg --no-options --batch --with-colons --list-keys 'wrong@example.invalid' 2>/dev/null |
  awk -F: '$1 == "pub" {seen=1} seen && $1 == "fpr" {print $10; exit}')
make_release ${RV[6]} signed "$wrong_fingerprint"
run_follow
[[ "$FOLLOW_RC" == 1 ]] || fail 'wrong-key tag was not refused'
git -C "$checkout" tag -d v${RV[6]} >/dev/null
git --git-dir "$origin" update-ref -d refs/tags/v${RV[6]}
pass 'wrong-key tag is refused'

gpg --no-options --batch --pinentry-mode loopback --passphrase '' \
  --quick-generate-key 'expired <expired@example.invalid>' ed25519 sign 0 >/dev/null 2>&1
expired_fingerprint=$(gpg --no-options --batch --with-colons --list-keys 'expired@example.invalid' 2>/dev/null |
  awk -F: '$1 == "pub" {seen=1} seen && $1 == "fpr" {print $10; exit}')
make_release ${RV[7]} signed "$expired_fingerprint"
gpg --no-options --batch --pinentry-mode loopback --passphrase '' \
  --quick-set-expire "$expired_fingerprint" seconds=1 >/dev/null 2>&1 || fail 'could not expire disposable test key'
sleep 2
run_follow
[[ "$FOLLOW_RC" == 1 ]] || fail 'expired-key tag was not refused'
git -C "$checkout" tag -d v${RV[7]} >/dev/null
git --git-dir "$origin" update-ref -d refs/tags/v${RV[7]}

pass 'expired-key tags are refused'

gpg --no-options --batch --pinentry-mode loopback --passphrase '' \
  --quick-generate-key 'revoked <revoked@example.invalid>' ed25519 sign 0 >/dev/null 2>&1
revoked_fingerprint=$(gpg --no-options --batch --with-colons --list-keys 'revoked@example.invalid' 2>/dev/null |
  awk -F: '$1 == "fpr" {print $10; exit}')
make_release ${RV[8]} signed "$revoked_fingerprint"
sed 's/^://' "$GNUPGHOME/openpgp-revocs.d/$revoked_fingerprint.rev" > "$tmp/revoke.asc"
gpg --no-options --batch --import "$tmp/revoke.asc" >/dev/null 2>&1 || fail 'could not revoke disposable test key'
run_follow
[[ "$FOLLOW_RC" == 1 ]] || fail 'revoked-key tag was not refused'
git -C "$checkout" tag -d v${RV[8]} >/dev/null
git --git-dir "$origin" update-ref -d refs/tags/v${RV[8]}
pass 'revoked-key tags are refused'

make_release ${RV[0]} signed
run_follow
[[ "$FOLLOW_RC" == 0 && "$FOLLOW_OUTPUT" == "safe: release follow: nothing newer than ${RV[1]}" ]] || fail 'downgrade changed the installed release'
git -C "$checkout" tag -d v${RV[0]} >/dev/null
git --git-dir "$origin" update-ref -d refs/tags/v${RV[0]}
pass 'older release tags cannot downgrade'

bad_repo="$tmp/bad-repo"
git clone --quiet --no-hardlinks "$checkout" "$bad_repo"
git -C "$bad_repo" remote set-url origin "$origin"
# A clone does not carry the checkout's identity, and the scratch HOME has none: on a host whose name has no domain, git cannot
# make one up and the commit below fails (ticket 2137's proof run, on tuxedo). The fixture names its own author, as $checkout does.
git -C "$bad_repo" config user.name 'L7 unrelated'
git -C "$bad_repo" config user.email unrelated@example.invalid
git -C "$bad_repo" checkout --quiet --orphan unrelated
git -C "$bad_repo" rm -rf --quiet .
printf "${RV[9]}\n" > "$bad_repo/VERSION"
git -C "$bad_repo" add VERSION
git -C "$bad_repo" commit --quiet -m unrelated
git -C "$bad_repo" tag -s -u "$fingerprint" -m v${RV[9]} v${RV[9]}
git -C "$bad_repo" push --quiet origin refs/tags/v${RV[9]}
run_follow
[[ "$FOLLOW_RC" == 1 ]] || fail 'non-descendant candidate was not refused'
pass 'non-descendant candidate is refused'

git --git-dir "$origin" update-ref -d refs/tags/v${RV[9]}
git -C "$checkout" checkout --quiet -B release-follow v${RV[1]}
printf 'dirty\n' > "$checkout/DIRTY"
make_release ${RV[10]} signed
run_follow --checkout "$checkout"
[[ "$FOLLOW_RC" == 0 ]] || fail "dirty checkout install failed: $FOLLOW_OUTPUT"
grep -q 'WARN checkout is dirty' <<<"$FOLLOW_OUTPUT" || fail 'dirty checkout warning missing'
[[ -f "$checkout/DIRTY" ]] || fail 'dirty checkout was modified'
pass 'dirty checkout installs the verified archive and warns on branch advancement'

make_release ${RV[11]} signed
git -C "$checkout" config gpg.program "$tmp/hostile-gpg"
git -C "$checkout" config gpg.format ssh
git -C "$checkout" config tag.gpgSign true
printf '#!/usr/bin/env bash\nexit 99\n' > "$tmp/hostile-gpg"
chmod +x "$tmp/hostile-gpg"
run_follow
[[ "$FOLLOW_RC" == 0 ]] || fail "hostile git config bypassed or broke verification: $FOLLOW_OUTPUT"
pass 'hostile gpg.program, gpg.format and tag.gpgSign cannot bypass verification'

shadow="$tmp/shadow"
mkdir -p "$shadow"
printf '#!/usr/bin/env bash\nexit 99\n' > "$shadow/git"
printf '#!/usr/bin/env bash\nexit 99\n' > "$shadow/gpg"
chmod +x "$shadow/git" "$shadow/gpg"
make_release ${RV[12]} signed
FOLLOW_PATH="$shadow:/usr/bin:/bin" run_follow
[[ "$FOLLOW_RC" == 0 ]] || fail "PATH-shadowed git/gpg affected follow: $FOLLOW_OUTPUT"
unset FOLLOW_PATH
pass 'PATH-shadowed git and gpg cannot affect follow'

make_release ${RV[13]} signed
rm -f "$SAFE_RUN_CONFIG_DIR/config.json"
run_follow
[[ "$FOLLOW_RC" == 1 ]] || fail 'missing pinned signers were not refused'
grep -q 'follow-signer add <primary-fingerprint> at a TTY' <<<"$FOLLOW_OUTPUT" || fail 'missing-signer bootstrap hint missing'
printf '{"follow":{"signers":["%s"]}}\n' "$fingerprint" > "$SAFE_RUN_CONFIG_DIR/config.json"
pass 'no pinned signer refuses without ambient-key fallback'

make_release ${RV[14]} signed
lockfile="$SAFE_RUN_DATA_DIR/release-follow.lock"
exec {lock_fd}>"$lockfile"
flock -x "$lock_fd"
run_follow
flock -u "$lock_fd"
exec {lock_fd}>&-
[[ "$FOLLOW_RC" == 1 ]] || fail 'lock contention was not refused'
grep -q 'another pass is running' <<<"$FOLLOW_OUTPUT" || fail 'lock contention message missing'
grep -q 'RELEASE_FOLLOW_REFUSED reason=another pass is running' "$SAFE_RUN_DATA_DIR/audit.log" || fail 'lock refusal was not audited'
pass 'release-follow passes are bounded to one writer'

replace_candidate=$(git -C "$checkout" rev-parse "refs/tags/v${RV[14]}^{commit}")
replace_parent=$(git -C "$checkout" rev-parse "refs/tags/v${RV[12]}^{commit}")
replace_marker="$tmp/current-replace-marker"
plant_replace_commit "$checkout" "$replace_candidate" "$replace_parent" "$replace_marker" ${RV[14]}
run_follow
[[ "$FOLLOW_RC" == 0 ]] || fail "replace-ref candidate was not safely handled: $FOLLOW_OUTPUT"
[[ ! -e "$replace_marker" ]] || fail 'replace-ref archive installed the evil marker'
grep -q "RELEASE_FOLLOWED from=${RV[12]} to=${RV[14]} signer=" "$SAFE_RUN_DATA_DIR/audit.log" || fail 'replace-ref safe follow event missing'
git -C "$checkout" update-ref -d "refs/replace/$replace_candidate"
pass 'replace-ref candidate installs genuine bytes and never attributes evil bytes'

[[ -f "$LEGACY_DRIVER" && ! -x "$LEGACY_DRIVER" ]] || fail 'pre-fix replacement-ref fixture is missing or executable'
legacy_repo="$tmp/legacy-repo"
legacy_origin="$tmp/legacy-origin.git"
git init --quiet "$legacy_repo"
git init --bare --quiet "$legacy_origin"
git -C "$legacy_repo" config user.name 'legacy fixture'
git -C "$legacy_repo" config user.email legacy@example.invalid
printf '1.64.1\n' > "$legacy_repo/VERSION"
printf '#!/usr/bin/env bash\nexit 0\n' > "$legacy_repo/install.sh"
chmod +x "$legacy_repo/install.sh"
git -C "$legacy_repo" add VERSION install.sh
git -C "$legacy_repo" commit --quiet -m base
legacy_parent=$(git -C "$legacy_repo" rev-parse HEAD)
git -c gpg.format=openpgp -c gpg.program=/usr/bin/gpg -C "$legacy_repo" tag -s -u "$fingerprint" -m v1.64.1 v1.64.1
git -C "$legacy_repo" remote add origin "$legacy_origin"
git -C "$legacy_repo" push --quiet origin HEAD refs/tags/v1.64.1
printf '1.64.2\n' > "$legacy_repo/VERSION"
cat > "$legacy_repo/install.sh" <<'LEGACY_INSTALL'
#!/usr/bin/env bash
set -euo pipefail
cat > "$SAFE_BIN_DIR/safe" <<'SAFE'
#!/usr/bin/env bash
printf 'safe 1.64.2\n'
SAFE
chmod +x "$SAFE_BIN_DIR/safe"
LEGACY_INSTALL
chmod +x "$legacy_repo/install.sh"
git -C "$legacy_repo" add VERSION install.sh
git -C "$legacy_repo" commit --quiet -m candidate
git -c gpg.format=openpgp -c gpg.program=/usr/bin/gpg -C "$legacy_repo" tag -s -u "$fingerprint" -m v1.64.2 v1.64.2
git -C "$legacy_repo" push --quiet origin HEAD refs/tags/v1.64.2
legacy_candidate=$(git -C "$legacy_repo" rev-parse 'refs/tags/v1.64.2^{commit}')
legacy_marker="$tmp/legacy-replace-marker"
plant_replace_commit "$legacy_repo" "$legacy_candidate" "$legacy_parent" "$legacy_marker" 1.64.2
legacy_data="$tmp/legacy-data"
legacy_bin="$tmp/legacy-bin"
legacy_config="$tmp/legacy-config"
legacy_home="$tmp/legacy-home"
mkdir -p "$legacy_home"; ln -sfn "$GNUPGHOME" "$legacy_home/.gnupg"
mkdir -p "$legacy_config" "$legacy_data/run" "$legacy_bin"
set +e
legacy_output=$(env -i HOME="$legacy_home" GNUPGHOME="$GNUPGHOME" PATH=/usr/bin:/bin \
  SAFE_CONFIG_DIR="$legacy_config" SAFE_BIN_DIR="$legacy_bin" SAFE_DATA_DIR="$legacy_data" \
  SAFE_RELEASE_FOLLOW_CHECKOUT="$legacy_repo" SAFE_RELEASE_FOLLOW_TAG=v1.64.2 \
  SAFE_RELEASE_FOLLOW_PRE_FIX_FIXTURE=1 \
  bash "$LEGACY_DRIVER" 2>&1)
legacy_rc=$?
set -e
printf '%s\n' "$legacy_output" > "$tmp/legacy-output"
[[ "$legacy_rc" == 0 ]] || fail "pre-fix fixture did not reproduce the replace-ref vulnerability (rc=$legacy_rc)"
[[ -e "$legacy_marker" ]] || fail 'pre-fix fixture did not install the evil replacement marker'
pass 'replace-ref regression is non-vacuous: the checked-in pre-fix fixture fails it'

make_release ${RV[15]} signed
touch "$checkout/.git/info/grafts"
run_follow
[[ "$FOLLOW_RC" == 1 ]] || fail 'graft checkout was not refused'
grep -q 'checkout uses grafts' <<<"$FOLLOW_OUTPUT" || fail 'graft refusal message missing'
rm -f "$checkout/.git/info/grafts"
touch "$checkout/.git/shallow"
run_follow
[[ "$FOLLOW_RC" == 1 ]] || fail 'shallow checkout was not refused'
grep -q 'checkout is shallow' <<<"$FOLLOW_OUTPUT" || fail 'shallow refusal message missing'
rm -f "$checkout/.git/shallow"
pass 'grafts and shallow ancestry metadata are refused'

candidate_1656_tag=$(git -C "$checkout" rev-parse refs/tags/v${RV[15]})
candidate_1655_commit=$(git -C "$checkout" rev-parse "refs/tags/v${RV[14]}^{commit}")
git -C "$checkout" update-ref refs/tags/v${RV[15]} "$candidate_1655_commit"
run_follow
[[ "$FOLLOW_RC" == 1 ]] || fail 'rejected local tag update was not refused'
grep -q "v${RV[15]}" <<<"$FOLLOW_OUTPUT" || fail 'rejected tag name missing'
grep -q 'repair with' <<<"$FOLLOW_OUTPUT" || fail 'rejected tag repair missing'
git -C "$checkout" update-ref refs/tags/v${RV[15]} "$candidate_1656_tag"
hostile_ssh="$tmp/hostile-ssh"
upload_pack_path="$(git --exec-path)/git-upload-pack"
cat > "$hostile_ssh" <<EOF
#!/usr/bin/env bash
printf 'remote: [rejected] ;evil\$IFS\n' >&2
exec $upload_pack_path '$origin'
EOF
chmod +x "$hostile_ssh"
git -C "$checkout" config remote.origin.url ssh://git@local/tmp/origin.git
git -C "$checkout" config core.sshCommand "$hostile_ssh"
git -C "$checkout" update-ref refs/tags/v${RV[15]} "$candidate_1655_commit"
run_follow
[[ "$FOLLOW_RC" == 1 ]] || fail 'hostile remote rejection was not refused'
[[ "$FOLLOW_OUTPUT" != *evil* ]] || fail 'hostile remote text entered the repair command'
grep -q "origin tag update rejected for v${RV[15]}" <<<"$FOLLOW_OUTPUT" || fail 'anchored rejected-tag parse missed the ref-status tag'
git -C "$checkout" update-ref refs/tags/v${RV[15]} "$candidate_1656_tag"
git -C "$checkout" config --unset core.sshCommand
git -C "$checkout" remote set-url origin "$origin"
git -C "$checkout" remote set-url origin "$tmp/missing-origin.git"
run_follow
[[ "$FOLLOW_RC" == 1 ]] || fail 'transport failure was not refused'
grep -q 'transport failure fetching origin' <<<"$FOLLOW_OUTPUT" || fail 'transport failure message missing'
grep -q 'missing-origin.git' <<<"$FOLLOW_OUTPUT" || fail 'origin URL missing from transport failure'
grep -q 'origin must be fetchable with no agent and no credentials' <<<"$FOLLOW_OUTPUT" || fail 'anonymous-origin requirement missing'
git -C "$checkout" remote set-url origin "$origin"
pass 'fetch rejection parsing ignores hostile remote text and keeps transport repairs distinct'

make_release ${RV[16]} signed
printf 'install.sh export-ignore\n' > "$checkout/.git/info/attributes"
run_follow
[[ "$FOLLOW_RC" == 1 ]] || fail 'checkout info attributes were not refused'
grep -q 'verified archive tree differs' <<<"$FOLLOW_OUTPUT" || fail 'checkout info attribute tree refusal missing'
rm -f "$checkout/.git/info/attributes"
run_follow
[[ "$FOLLOW_RC" == 0 ]] || fail "genuine tree equality after info attributes failed: $FOLLOW_OUTPUT"

make_release ${RV[17]} signed
attribute_file="$tmp/core-attributes"
printf 'install.sh export-ignore\n' > "$attribute_file"
git -C "$checkout" config core.attributesFile "$attribute_file"
run_follow
[[ "$FOLLOW_RC" == 1 ]] || fail 'core.attributesFile was not refused'
grep -q 'verified archive tree differs' <<<"$FOLLOW_OUTPUT" || fail 'core.attributesFile tree refusal missing'
git -C "$checkout" config --unset core.attributesFile
run_follow
[[ "$FOLLOW_RC" == 0 ]] || fail "genuine tree equality after core.attributesFile failed: $FOLLOW_OUTPUT"
pass 'archive tree equality refuses checkout attributes and accepts genuine bytes'

union_checkout="$tmp/union-checkout"
union_config="$tmp/union-config"
union_data="$tmp/union-data"
union_bin="$tmp/union-bin"
union_home="$tmp/union-home"
union_stub="$tmp/union-stub"
git clone --quiet --no-hardlinks "$checkout" "$union_checkout"
cp "$ROOT/install.sh" "$union_checkout/install.sh"
mkdir -p "$union_config" "$union_data" "$union_bin" "$union_home" "$union_stub"
# Model the passwd home only in this isolated copy. The recording command
# is the only systemctl the fixture reaches, even on a host with no bus.
sed -i "/^safe_installer_passwd_home() /c\\safe_installer_passwd_home() { printf '%s' '$union_home'; }\\nsystemctl() { '$union_stub/systemctl' \"\\\$@\"; }" "$union_checkout/install.sh"
grep -qF "systemctl() { '$union_stub/systemctl' " "$union_checkout/install.sh" || fail 'missing systemctl stub'
cat > "$union_stub/systemctl" <<'SYSTEMCTL'
#!/usr/bin/env bash
[[ ${XDG_RUNTIME_DIR:-} == "/run/user/$UID" && ! -v DBUS_SESSION_BUS_ADDRESS ]] || exit 1
printf '%s\n' "$*" >> "${0%/*}/requests"
SYSTEMCTL
chmod +x "$union_stub/systemctl"
union_env=(HOME="$union_home" PATH="$union_stub:/usr/bin:/bin")
union_args=(--home-dir "$union_home" --bin-dir "$union_bin" --config-dir "$union_config" --data-dir "$union_data" --zshrc "$union_home/.zshrc")
env -i "${union_env[@]}" bash "$union_checkout/install.sh" "${union_args[@]}" --run >/dev/null 2>&1 || fail 'union base install failed'
env -i "${union_env[@]}" bash "$union_checkout/install.sh" "${union_args[@]}" --review-timer >/dev/null 2>&1 || fail 'review-timer-only install failed'
if ! jq -e '.install_flags == ["--run", "--review-timer"]' "$union_config/release-follow.json" >/dev/null; then
  jq -c . "$union_config/release-follow.json" >&2 || true
  fail 'review-timer-only install narrowed the record'
fi
env -i "${union_env[@]}" bash "$union_checkout/install.sh" "${union_args[@]}" --no-wrappers >/dev/null 2>&1 || fail 'no-wrappers install failed'
jq -e '.install_flags == ["--no-wrappers", "--review-timer"]' "$union_config/release-follow.json" >/dev/null ||
  fail 'no-wrappers did not preserve the component union'
env -i "${union_env[@]}" bash "$union_checkout/install.sh" "${union_args[@]}" --wrappers >/dev/null 2>&1 || fail 'wrappers install failed'
jq -e '.install_flags == ["--all", "--review-timer"]' "$union_config/release-follow.json" >/dev/null ||
  fail 'wrappers did not re-enable wrappers in the union'
env -i "${union_env[@]}" bash "$union_checkout/install.sh" "${union_args[@]}" --no-wrappers >/dev/null 2>&1 || fail 'no-wrappers repeat install failed'
jq -e '.install_flags == ["--all", "--review-timer"]' "$union_config/release-follow.json" >/dev/null ||
  fail 'no-wrappers narrowed an existing wrapper union'
env -i "${union_env[@]}" bash "$union_checkout/install.sh" "${union_args[@]}" --tools-scan-timer >/dev/null 2>&1 || fail 'tools-scan-timer install failed'
jq -e '.install_flags == ["--all", "--review-timer", "--tools-scan-timer"]' "$union_config/release-follow.json" >/dev/null ||
  fail 'tools-scan-timer was not added to the union'
[[ -f "$union_home/.config/systemd/user/safe-tools-scan.timer" && -f "$union_home/.config/systemd/user/safe-tools-scan.service" ]] ||
  fail 'tools-scan-timer did not install its units'
grep -Fxq -- '--user daemon-reload' "$union_stub/requests" &&
  grep -Fxq -- '--user enable --now safe-tools-scan.timer' "$union_stub/requests" ||
  fail 'clean installer environment did not reach the user manager'
env -i "${union_env[@]}" bash "$union_checkout/install.sh" "${union_args[@]}" --run >/dev/null 2>&1 || fail 'run repeat install failed'
jq -e '.install_flags == ["--all", "--review-timer", "--tools-scan-timer"]' "$union_config/release-follow.json" >/dev/null ||
  fail 'a later install dropped tools-scan-timer from the union'
pass 'installer records the component union and preserves no-wrappers semantics'

timer_stub="$tmp/timer-stub"
mkdir -p "$timer_stub"
printf '#!/usr/bin/env bash\nexit 0\n' > "$timer_stub/systemctl"
chmod +x "$timer_stub/systemctl"
PATH="$timer_stub:/usr/bin:/bin" bash "$checkout/install.sh" "${ROOT_ARGS[@]}" --run --tools-scan-timer \
  >/dev/null 2>&1 || fail 'tools-scan-timer fixture install failed'
jq -e '.install_flags | index("--tools-scan-timer")' "$SAFE_CONFIG_DIR/release-follow.json" >/dev/null ||
  fail 'tools-scan-timer install did not record its flag'
rm -f -- "$HOME/.config/systemd/user/safe-tools-scan.timer"
make_release ${RV[18]} signed
FOLLOW_PATH="$timer_stub:$PATH" run_follow
[[ "$FOLLOW_RC" == 0 ]] || fail "follow with a recorded --tools-scan-timer failed: $FOLLOW_OUTPUT"
grep -q "installed v${RV[18]} signer=" <<<"$FOLLOW_OUTPUT" || fail "tools-scan-timer follow did not install: $FOLLOW_OUTPUT"
[[ -f "$HOME/.config/systemd/user/safe-tools-scan.timer" ]] || fail 'follow did not reinstall the tools-scan timer'
jq -e '.install_flags | index("--tools-scan-timer")' "$SAFE_CONFIG_DIR/release-follow.json" >/dev/null ||
  fail 'follow dropped --tools-scan-timer from the record'
pass 'an installer-produced --tools-scan-timer record keeps following releases'

# A follower host's recorded checkout: a clone of origin with the default
# branch checked out, behind the release.
follower="$tmp/follower"
git clone --quiet --no-hardlinks "$origin" "$follower"
git -C "$follower" config user.name 'L7 follower'
git -C "$follower" config user.email follower@example.invalid
git -C "$follower" config commit.gpgSign false
make_release ${RV[19]} signed
run_follow --checkout "$follower"
[[ "$FOLLOW_RC" == 0 ]] || fail "follower advance failed: $FOLLOW_OUTPUT"
[[ "$(git -C "$follower" rev-parse HEAD)" == "$(git -C "$follower" rev-parse "v${RV[19]}^{commit}")" ]] ||
  fail 'checked-out default branch was not advanced to the release'
[[ -z "$(git -C "$follower" status --porcelain --untracked-files=all)" ]] ||
  fail "advancing left the index or working tree behind: $(git -C "$follower" status --porcelain | head -3)"
[[ "$(tr -d '[:space:]' < "$follower/VERSION")" == "${RV[19]}" ]] || fail 'working tree VERSION was not advanced'
pass 'a checked-out default branch advances with its index and working tree'

mkdir -p "$follower/inbox/bundle"
printf 'capture\n' > "$follower/inbox/2026-10-07-l7-capture.md"
printf 'raw\n' > "$follower/inbox/bundle/raw.txt"
git -C "$follower" add inbox
git -C "$follower" commit --quiet -m 'inbox: l7 capture' -m 'Body of capture'
capture_head=$(git -C "$follower" rev-parse HEAD)
check_local_capture() {
  [[ "$FOLLOW_RC" == 0 ]] || fail "install with local commits failed: $FOLLOW_OUTPUT"
  grep -q 'WARN default branch has local commits' <<<"$FOLLOW_OUTPUT" || fail "missing warning: $FOLLOW_OUTPUT"
  [[ "$(git -C "$follower" rev-parse HEAD)" == "$capture_head" ]] || fail 'local capture commit was rewritten'
  [[ -f "$follower/inbox/2026-10-07-l7-capture.md" && -f "$follower/inbox/bundle/raw.txt" ]] || fail 'local files lost'
  [[ -z "$(git -C "$follower" status --porcelain --untracked-files=all)" ]] || fail 'local checkout changed'
}
make_release ${RV[20]} signed
run_follow --checkout "$follower"
check_local_capture
pass 'a local capture commit prevents checkout advancement without blocking installation'

# The capture reached origin and was consumed there: it is not replayed.
mkdir -p "$checkout/inbox"
printf 'capture\n' > "$checkout/inbox/2026-10-07-l7-capture.md"
git -C "$checkout" add inbox/2026-10-07-l7-capture.md
git -C "$checkout" commit --quiet -m 'inbox: l7 capture'
git -C "$checkout" rm --quiet inbox/2026-10-07-l7-capture.md
git -C "$checkout" commit --quiet -m 'inbox: consume l7 capture'
make_release ${RV[21]} signed
run_follow --checkout "$follower"
check_local_capture
pass 'an old capture stays intact even if its path appeared in release history'

printf 'local\n' > "$follower/local.txt"
git -C "$follower" add local.txt
git -C "$follower" commit --quiet -m 'local work'
follower_head=$(git -C "$follower" rev-parse HEAD)
make_release ${RV[22]} signed
run_follow --checkout "$follower"
[[ "$FOLLOW_RC" == 0 ]] || fail "local-commit follow install failed: $FOLLOW_OUTPUT"
grep -q 'WARN default branch has local commits' <<<"$FOLLOW_OUTPUT" ||
  fail "local-commit warning missing: $FOLLOW_OUTPUT"
[[ "$(git -C "$follower" rev-parse HEAD)" == "$follower_head" ]] || fail 'a branch with local work was moved'
pass 'a default branch with other local commits is left in place'

probe_driver="$tmp/probe-driver"
cp "$driver" "$probe_driver"
printf "${RV[23]}\n" > "$checkout/VERSION"
sed -i -E "s/^SAFE_VERSION=\"[0-9]+\\.[0-9]+\\.[0-9]+\"/SAFE_VERSION=\"${RV[23]}\"/" "$checkout/bin/safe"
cat > "$checkout/install.sh" <<'PROBE_INSTALL'
#!/usr/bin/env bash
set -euo pipefail
bin_dir=""; while [[ $# -gt 0 ]]; do [[ "$1" == --bin-dir ]] && bin_dir="$2"; shift; done
rm -f -- "$bin_dir/safe"
PROBE_INSTALL
chmod +x "$checkout/install.sh"
git -C "$checkout" add VERSION bin/safe install.sh
git -C "$checkout" commit --quiet -m 'fixture probe failure'
git -c gpg.format=openpgp -c gpg.program=/usr/bin/gpg -C "$checkout" tag -s -u "$fingerprint" -m v${RV[23]} v${RV[23]}
git -C "$checkout" push --quiet origin HEAD refs/tags/v${RV[23]}
# the dispatcher that runs is the installed one and the probe asks the directory it is in (no variable names another): an installer that removes it leaves the probe nothing to answer
driver="$SAFE_BIN_DIR/safe"
run_follow
[[ "$FOLLOW_RC" != 127 ]] || fail 'post-install probe leaked exit 127'
grep -q 'post-install safe --version probe failed' <<<"$FOLLOW_OUTPUT" || fail 'probe failure refusal missing'
grep -q 'RELEASE_FOLLOW_REFUSED reason=post-install safe --version probe failed' "$SAFE_RUN_DATA_DIR/audit.log" ||
  fail 'probe failure was not audited'
cp "$probe_driver" "$SAFE_BIN_DIR/safe"; use_port
driver="$SAFE_BIN_DIR/safe"
pass 'post-install probe failures are audited and return the refusal status'

rm -f "$SAFE_CONFIG_DIR/release-follow.json"
run_follow
[[ "$FOLLOW_RC" == 1 ]] || fail 'missing checkout record was not refused'
grep -q 'checkout record is missing' <<<"$FOLLOW_OUTPUT" || fail 'missing-record refusal missing'
pass 'missing checkout record has an operator recovery path'


# --- the updater of the releases in the field, installing THIS tree (ticket 1682, B2) -------------------------------------------------------------------------
# Two releases of the updater are in the field: v1.76.0 (b78180c) starts the installer as `bash install.sh`, and 0810901 as `"$BASH" --norc --noprofile -p install.sh`; both run it under an emptied
# environment in which they set seven root variables (SAFE_BIN_DIR, SAFE_CONFIG_DIR, SAFE_DATA_DIR, SAFE_RUN_CONFIG_DIR, SAFE_RUN_DATA_DIR, SAFE_ZSH_COMPLETION_DIR, SAFE_ZSHRC). The installer of this tree reads
# no such variable: one equal to what it chooses has no effect, one that differs is refused with the way out. Each updater is the pinned release AS IT WAS (git archive of the pin), installed with its own
# installer, and updates to a fixture release carrying this tree whose installer's ONE passwd-home lookup answers the case's home (the real lookup would answer the operator's).
git -C "$ROOT" cat-file -e b78180c^{commit} 2>/dev/null && git -C "$ROOT" cat-file -e 0810901^{commit} 2>/dev/null || {
  if [[ "${SAFE_TEST_STRICT:-}" == 1 ]]; then fail 'the pinned releases b78180c and 0810901 are not in this clone: the old-updater cases cannot run'; fi
  printf 'SKIP: the pinned releases b78180c and 0810901 are not in this clone\n'; printf 'release-follow: all cases passed\n'; exit 0
}
old_next=40
make_release_for_home() { # <fake passwd home>: a signed release whose installers' passwd lookup answers it
  local home="$1" version
  cp "$ROOT/install.sh" "$ROOT/uninstall.sh" "$checkout/"   # the earlier cases of this suite replaced the installer with stubs
  version="$(printf '%s.%d' "${base_version%.*}" "$(( ${base_version##*.} + old_next ))")"; old_next=$(( old_next + 1 ))
  for f in install.sh uninstall.sh; do
    sed -i "s#^safe_installer_passwd_home() { .*\$#safe_installer_passwd_home() { printf '%s' '$home'; }#" "$checkout/$f"
    grep -qF "safe_installer_passwd_home() { printf '%s' '$home'; }" "$checkout/$f" || fail "the passwd-home lookup of $f was not replaced"
  done
  git -C "$checkout" add install.sh uninstall.sh
  make_release "$version"
  OLD_RELEASE="$version"
}
digest_tree() { ( cd "$1" && find . -type f -o -type l | LC_ALL=C sort | xargs -r -d '\n' sha256sum | sha256sum ); }
old_updater_case() { # <pin> <equal|relocated>
  local pin="$1" kind="$2" t="$tmp/old-$1-$2" H cfg data out rc=0 before after pin_version
  H="$t/home"; mkdir -p "$H" "$t/tree" "$t/tmp"
  git -C "$ROOT" archive "$pin" | tar -x -C "$t/tree"
  # the old installation answers the version of ITS release: this tree's version moves at every release, a pin's never does (the first release after these cases were written failed here)
  pin_version="$(tr -d '[:space:]' < "$t/tree/VERSION")"
  [[ "$pin_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "$pin: the pinned release carries no readable VERSION"
  # the updater of the pin refuses unless the tag of ITS version names an ancestor of the candidate: the real repository has that tag, the fixture's ladder starts at this tree's version
  if ! git -C "$checkout" rev-parse --verify --quiet "refs/tags/v$pin_version^{commit}" >/dev/null; then
    git -c gpg.format=openpgp -c gpg.program=/usr/bin/gpg -C "$checkout" tag -s -u "$fingerprint" -m "$pin_version" "v$pin_version" "v$base_version^{commit}"
    git -C "$checkout" push --quiet origin "refs/tags/v$pin_version"
  fi
  cfg="$H/.config/safe"; data="$H/.local/share/safe"
  local -a reloc=()
  if [[ "$kind" == relocated ]]; then cfg="$t/reloc-config"; reloc=(SAFE_CONFIG_DIR="$cfg"); fi
  # the old installation, by its own installer, under the old rules (a variable names the root). GOFLAGS: v1.76.0 builds its core without it, and Go then asks git about the first directory
  # above the tree that holds a .git, the scratch directory's own surroundings; where git cannot answer, the build stops with "error obtaining VCS status: exit status 128" (ticket 2564).
  # The empty .git is such a place, so the case holds the flag on every machine. The core reads no VCS stamp.
  mkdir "$t/.git"
  env -i HOME="$H" PATH=/usr/bin:/bin TMPDIR="$t/tmp" GOCACHE="$tmp/gocache-old" GOFLAGS=-buildvcs=false SAFE_RELEASE_FOLLOW_CHECKOUT="$checkout" "${reloc[@]}" \
    bash "$t/tree/install.sh" --run >"$t/install.log" 2>&1 || fail "$pin: the old installation failed: $(tail -n 3 "$t/install.log")"
  printf '{"follow":{"signers":["%s"]}}\n' "$fingerprint" > "$cfg/run/config.json"
  # the updater of those releases reads its signers from the CANONICAL run store, under the passwd home, whatever root the installation was relocated to
  mkdir -p "$H/.config/safe/run"; printf '{"follow":{"signers":["%s"]}}\n' "$fingerprint" > "$H/.config/safe/run/config.json"
  printf '{"packages":{"kept-pkg":{"version":"1.0.0","ecosystem":"npm","added":"2026-08-27"}}}\n' > "$cfg/run/host-allow.json"
  [[ "$(env -i HOME="$H" PATH=/usr/bin:/bin "${reloc[@]}" "$H/.local/bin/safe" --version | sed -n '1s/^safe //p')" == "$pin_version" ]] || fail "$pin: the old dispatcher is not at $pin_version"
  ln -sfn "$GNUPGHOME" "$H/.gnupg"
  make_release_for_home "$H"
  before="$(digest_tree "$H/.local/bin")$(sha256sum "$cfg/run/host-allow.json" "$cfg/run/config.json")"   # the old programs and its stores (the refusal itself is audited and logged: those are not what must stay)
  out="$(cd "$t" && env -i HOME="$H" GNUPGHOME="$GNUPGHOME" PATH=/usr/bin:/bin TMPDIR="$t/tmp" "${reloc[@]}" "$H/.local/bin/safe" release follow 2>&1)" || rc=$?
  printf '%s\n' "$out" > "$t/follow.out"
  if [[ "$kind" == equal ]]; then
    [[ "$rc" == 0 ]] || fail "$pin: the old updater did not install this tree over the defaults: $(tail -n 4 "$t/follow.out")"
    grep -q "installed v$OLD_RELEASE signer=" "$t/follow.out" || fail "$pin: the old updater did not report the installation: $(cat "$t/follow.out")"
    [[ "$(env -i HOME="$H" PATH=/usr/bin:/bin "$H/.local/bin/safe" --version | sed -n '1s/^safe //p')" == "$OLD_RELEASE" ]] || fail "$pin: the new dispatcher is not the one installed"
    want="schema=1
home=$H
config=$H/.config/safe
data=$H/.local/share/safe
bin=$H/.local/bin
completions=$H/.local/share/zsh/site-functions
cache=$H/.cache/safe
zshrc=$H/.zshrc"
    [[ "$(cat "$H/.local/bin/safe-roots")" == "$want" ]] || fail "$pin: the record the installer wrote is not the defaults of the home: $(cat "$H/.local/bin/safe-roots")"
    jq -e '.packages["kept-pkg"].version == "1.0.0"' "$H/.config/safe/run/host-allow.json" >/dev/null || fail "$pin: a store was changed by the installation"
    # the new dispatcher answers the old updater's probe with its variables set, and still says one thing
    env -i HOME="$H" PATH=/usr/bin:/bin SAFE_CONFIG_DIR="$H/.config/safe" SAFE_DATA_DIR="$H/.local/share/safe" SAFE_RUN_CONFIG_DIR="$H/.config/safe/run" SAFE_RUN_DATA_DIR="$H/.local/share/safe/run" \
      "$H/.local/bin/safe" --version >/dev/null 2>&1 || fail "$pin: the old updater's probe (selectors set) fails on the new dispatcher"
    pass "$pin: the updater in the field installs this tree over the passwd home's defaults (the variables it passes equal the roots), the record is written, stores are untouched"
  else
    after="$(digest_tree "$H/.local/bin")$(sha256sum "$cfg/run/host-allow.json" "$cfg/run/config.json")"
    [[ "$rc" != 0 ]] || fail "$pin: the old updater installed over a relocated root: it must be refused"
    grep -q "SAFE_CONFIG_DIR=$cfg is set and differs" "$t/follow.out" && grep -q -- '--config-dir' "$t/follow.out" || fail "$pin: the refusal does not name the variable, the values and the arguments: $(tail -n 5 "$t/follow.out")"
    [[ "$(env -i HOME="$H" PATH=/usr/bin:/bin "${reloc[@]}" "$H/.local/bin/safe" --version | sed -n '1s/^safe //p')" == "$pin_version" && ! -e "$H/.local/bin/safe-roots" ]] || fail "$pin: the refused installation changed the old one"
    [[ "$before" == "$after" ]] || fail "$pin: the refused installation changed the old programs or stores"
    pass "$pin: the updater in the field is refused, with the way out on the line, when the roots it passes are not the defaults; nothing is changed"
  fi
}
old_updater_case b78180c equal
old_updater_case 0810901 equal
old_updater_case 0810901 relocated

printf 'release-follow: all cases passed\n'
