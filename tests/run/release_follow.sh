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
# A program that is still Bash in this tree is not in the binary yet, and the version of safe asks all three: the fixture's binary answers for it.
if [[ -f "$checkout/bin/safe-run" || -f "$checkout/bin/safe-audit" ]]; then
  cat > "$checkout/cmd/safe-core/zz_fixture.go" <<'GO'
package main

import (
	"fmt"

	"github.com/superbiche/safe/internal/host"
)

func init() {
	for _, name := range []string{"safe-run", "safe-audit"} {
		if programs[name] == nil {
			programs[name] = func(h *host.Host, _ string, _ []string) int { fmt.Fprintln(h.Stdout, name, h.Version); return 0 }
		}
	}
}
GO
  git -C "$checkout" add cmd/safe-core/zz_fixture.go
fi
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
  git -C "$checkout" add VERSION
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
completions=$HOME/.local/share/bash-completion/completions
cache=$HOME/.cache/safe
zshrc=$HOME/.zshrc" ]] || fail 'the updater changed the roots record: it hands the installer the roots of the record it read'
jq -e ".installed_before == \"$base_version\" and .candidate == \"v${RV[1]}\" and .verdict == \"installed\" and (.time | strings)" "$status_file" >/dev/null ||
  fail 'installed last-pass status is malformed'
status_output=$("$driver" status 2>/dev/null)
grep -q '^release follow: installed ' <<<"$status_output" || fail 'status did not print the installed release-follow line'
driver="$SAFE_BIN_DIR/safe"
[[ "$(cat "$HOME/pinned-go-runs")" == $'env\nbuild' ]] || fail 'follow did not use pinned Go for both version check and build'
[[ "$(cat "$go_pin")" == 1.26.11 ]] || fail 'follow changed local Go pin'
mv "$go_pin" "$go_pin.kept"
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
# Every release builds with an empty cache, which this suite needs to see twice only (with a pin above, without one here). From now on the pinned Go keeps one.
sed -i "s#^exec /usr/bin/go#export GOCACHE='$tmp/gocache'; exec /usr/bin/go#" "$go_root/bin/go"
mv "$go_pin.kept" "$go_pin"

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

# The home is not the one of the user's service manager, so the installer writes the units and starts nothing.
PATH=/usr/bin:/bin bash "$checkout/install.sh" "${ROOT_ARGS[@]}" --run --tools-scan-timer \
  >/dev/null 2>&1 || fail 'tools-scan-timer fixture install failed'
jq -e '.install_flags | index("--tools-scan-timer")' "$SAFE_CONFIG_DIR/release-follow.json" >/dev/null ||
  fail 'tools-scan-timer install did not record its flag'
rm -f -- "$HOME/.config/systemd/user/safe-tools-scan.timer"
make_release ${RV[18]} signed
run_follow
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
cat > "$checkout/install.sh" <<'PROBE_INSTALL'
#!/usr/bin/env bash
set -euo pipefail
bin_dir=""; while [[ $# -gt 0 ]]; do [[ "$1" == --bin-dir ]] && bin_dir="$2"; shift; done
rm -f -- "$bin_dir/safe"
PROBE_INSTALL
chmod +x "$checkout/install.sh"
git -C "$checkout" add VERSION install.sh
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
cp "$probe_driver" "$SAFE_BIN_DIR/safe"
driver="$SAFE_BIN_DIR/safe"
pass 'post-install probe failures are audited and return the refusal status'

rm -f "$SAFE_CONFIG_DIR/release-follow.json"
run_follow
[[ "$FOLLOW_RC" == 1 ]] || fail 'missing checkout record was not refused'
grep -q 'checkout record is missing' <<<"$FOLLOW_OUTPUT" || fail 'missing-record refusal missing'
pass 'missing checkout record has an operator recovery path'


# --- the updater of the last Bash release, installing this tree ------------------------------------------------------------------------------------------------
# Machines on 1.81.1 come here by their own `safe release follow`: that dispatcher verifies the tag, unpacks the release and starts its install.sh with the roots of its record as arguments, an
# emptied environment, the system PATH and the checkout in a variable. The old release is itself, by its own installer, from a git archive of its commit.
old=79dfe2f8b86e8f915e0b02f462508c2f25408776 old_version=1.81.1
git -C "$ROOT" cat-file -e "$old^{commit}" 2>/dev/null || {
  if [[ "${SAFE_TEST_STRICT:-}" == 1 ]]; then fail "the release $old_version is not in this clone: the upgrade cases cannot run"; fi
  printf 'SKIP: the release %s is not in this clone\n' "$old_version"; printf 'release-follow: all cases passed\n'; exit 0
}
cp "$ROOT/install.sh" "$checkout/"   # the case above replaced it
git -C "$checkout" add install.sh
# The updater refuses a candidate that does not descend from the tag of its own version. The real repository has that tag; this ladder starts later.
git -C "$checkout" rev-parse --verify --quiet "refs/tags/v$old_version^{commit}" >/dev/null || {
  git -c gpg.format=openpgp -c gpg.program=/usr/bin/gpg -C "$checkout" tag -s -u "$fingerprint" -m "$old_version" "v$old_version" "v$base_version^{commit}"
  git -C "$checkout" push --quiet origin "refs/tags/v$old_version"
}
mkdir -p "$tmp/old-tree"
git -C "$ROOT" archive "$old" | tar -x -C "$tmp/old-tree"
upgrade_version="$(printf '%s.%d' "${base_version%.*}" "$(( ${base_version##*.} + 40 ))")"
make_release "$upgrade_version"

stores() { # <directory>...: every file and what it holds, but for the logs, the state of the updater and what a release installs
  find "$@" -type f ! -path '*/release-follow*' ! -path '*/release-state*' ! -path '*/skills/*' ! -name '*.log' ! -name '*.lock' ! -name '*.zsh' -exec sha256sum {} + | LC_ALL=C sort -k 2
}

upgrade_case() { # <usual|other|direct>: by the old updater with the usual or other roots, or by the new install.sh started over the old installation
  local kind="$1" t="$tmp/upgrade-$1" H bin cfg data rc=0 want run name unit
  H="$t/home" bin="$t/home/.local/bin" cfg="$t/home/.config/safe" data="$t/home/.local/share/safe"
  mkdir -p "$H/.local/bin" "$t/tmp"
  if [[ "$kind" == other ]]; then cfg="$t/config" data="$t/data"; fi
  run=(env -i HOME="$H" PATH="$bin:/usr/bin:/bin" TMPDIR="$t/tmp")
  # What was there before safe: a uvx that uv put at the path of the link, a yarn of the operator's, and the start file of their shell.
  printf '#!/bin/sh\necho the real uvx\n' > "$bin/uvx"; printf '#!/bin/sh\necho mine\n' > "$bin/yarn"; chmod +x "$bin/uvx" "$bin/yarn"
  printf 'export EDITOR=vi\n' > "$H/.zshrc"
  # The scratch home is not the passwd home, which 1.81.1 wants to be told.
  "${run[@]}" GOCACHE="$tmp/gocache-old" SAFE_RELEASE_FOLLOW_CHECKOUT="$checkout" \
    bash "$tmp/old-tree/install.sh" --home-dir "$H" --config-dir "$cfg" --data-dir "$data" --all --review-timer --tools-scan-timer >"$t/install.log" 2>&1 || fail "$kind: the old installation failed: $(tail -n 3 "$t/install.log")"
  [[ "$("${run[@]}" "$bin/safe" --version | head -n 1)" == "safe $old_version" && "$(head -c 2 "$bin/safe")" == '#!' ]] || fail "$kind: the old dispatcher is not the Bash one of $old_version"
  [[ -e "$H/.local/share/zsh/site-functions/_safe" && -L "$bin/uvx" && -e "$H/.config/systemd/user/safe-tools-scan.timer" ]] || fail "$kind: the old installation lacks what this case is about"
  # The configuration already says where the real uvx is.
  jq -e --arg u "$bin/uvx.original" '.runners.uvx_real == $u' "$cfg/run/config.json" >/dev/null || fail "$kind: the old installation did not record the real uvx: $(cat "$cfg/run/config.json")"
  jq --arg s "$fingerprint" '.follow = {signers: [$s]}' "$cfg/run/config.json" > "$t/config.json" && cp "$t/config.json" "$cfg/run/config.json"
  printf '{"packages":{"kept-pkg":{"version":"1.0.0","ecosystem":"npm","added":"2026-08-27"}}}\n' > "$cfg/run/host-allow.json"
  printf '{"schema":1,"packages":{"npm:kept":{"version":"2.0.0"}},"approvals":{}}\n' > "$cfg/run/install-known.json"
  mkdir -p "$data/run"; printf '2026-08-27T00:00:00Z | kept line\n' >> "$data/run/audit.log"
  cp "$data/run/audit.log" "$t/audit.before"; stores "$cfg" "$data" > "$t/stores.before"
  ln -sfn "$GNUPGHOME" "$H/.gnupg"
  if [[ "$kind" == usual ]]; then   # the operator's pinned Go, for the new installer to find by the arguments the old updater gives it
    mkdir -p "$H/.local/share/mise/installs/go"
    cp -a "$go_root" "$H/.local/share/mise/installs/go/"
    printf '1.26.11\n' > "$cfg/release-follow-go"; chmod 600 "$cfg/release-follow-go"; chmod 700 "$cfg"
  fi
  # The one root that moves: the completion of zsh, which no program of safe has any more.
  want="$(sed "s#^completions=$H/.local/share/zsh/site-functions\$#completions=$H/.local/share/bash-completion/completions#" "$bin/safe-roots")"
  if [[ "$kind" == direct ]]; then
    "${run[@]}" "$checkout/install.sh" --home-dir "$H" >"$t/follow.out" 2>&1 || rc=$?
  else
    "${run[@]}" "$bin/safe" release follow >"$t/follow.out" 2>&1 || rc=$?
    grep -q "installed v$upgrade_version signer=$fingerprint" "$t/follow.out" || fail "$kind: no word of the installation: $(cat "$t/follow.out")"
  fi
  [[ "$rc" == 0 ]] || fail "$kind: $old_version was not replaced by this tree: $(tail -n 6 "$t/follow.out")"
  [[ "$("${run[@]}" "$bin/safe" --version | head -n 1)" == "safe $upgrade_version" ]] || fail "$kind: the dispatcher installed is not the new one"
  [[ "$(cat "$bin/safe-roots")" == "$want" ]] || fail "$kind: the upgrade changed the roots record: $(cat "$bin/safe-roots")"
  for name in safe safe-run safe-audit; do [[ "$(readlink "$bin/$name")" == safe-core ]] || fail "$kind: $name is not the one binary"; done
  [[ ! -e "$bin/safe-gate-lib.sh" && ! -e "$data/install-wrappers.zsh" ]] || fail "$kind: files of the Bash programs were left"
  for name in npm pnpm pnpx bun pip pip3 uv cargo go composer mise; do
    [[ "$(sed -n 2p "$bin/$name")" == "# safe-gate-wrapper v1 tool=$name" ]] || fail "$kind: the $name wrapper is gone"
  done
  [[ "$("$bin/yarn")" == mine ]] || fail "$kind: a file of the operator's was replaced by a wrapper"
  for name in npx bunx uvx; do [[ "$(readlink -f "$bin/$name")" == "$bin/safe-core" ]] || fail "$kind: $name does not lead to safe-run"; done
  [[ "$("$bin/uvx.original")" == 'the real uvx' && "$(jq -r .runners.uvx_real "$cfg/run/config.json")" == "$bin/uvx.original" ]] || fail "$kind: the real uvx is lost: $(cat "$cfg/run/config.json")"
  [[ "$(cat "$cfg/runner-links")" == $'npx\nbunx\nuvx' ]] || fail "$kind: the list of the runner links: $(cat "$cfg/runner-links")"
  # A command that installs nothing goes through the wrapper to the tool.
  mkdir -p "$t/real"; printf '#!/bin/sh\necho "the real npm: $*"\n' > "$t/real/npm"; chmod +x "$t/real/npm"
  [[ "$(env -i HOME="$H" PATH="$bin:$t/real:/usr/bin:/bin" TMPDIR="$t/tmp" npm view left-pad 2>"$t/npm.err")" == 'the real npm: view left-pad' ]] || fail "$kind: npm does not answer through its wrapper: $(cat "$t/npm.err")"
  # The completion of bash is there, the one of zsh is gone, and so are the lines that loaded it.
  [[ -s "$H/.local/share/bash-completion/completions/safe" && ! -e "$H/.local/share/zsh/site-functions/_safe" ]] || fail "$kind: the completions"
  grep -qx 'export EDITOR=vi' "$H/.zshrc" && ! grep -qi safe "$H/.zshrc" || fail "$kind: the start file of zsh: $(cat "$H/.zshrc")"
  for name in safe-host-allow-review safe-tools-scan; do
    unit="$H/.config/systemd/user/$name"
    [[ -s "$unit.timer" ]] && grep -F "$bin/" "$unit.service" | grep -q '^ExecStart=' || fail "$kind: the units of $name: $(cat "$unit".*)"
  done
  # The operator's stores and records: the same bytes. The new release may add files, and lines at the end of a log.
  stores "$cfg" "$data" > "$t/stores.after"
  [[ -z "$(LC_ALL=C comm -23 "$t/stores.before" "$t/stores.after")" ]] || fail "$kind: stores were changed: $(diff "$t/stores.before" "$t/stores.after")"
  cmp -s "$t/audit.before" <(head -c "$(stat -c %s "$t/audit.before")" "$data/run/audit.log") || fail "$kind: the audit log lost lines: $(cat "$data/run/audit.log")"
  "${run[@]}" "$bin/safe" doctor --json >"$t/doctor.json" 2>"$t/doctor.err" || true
  jq -e '.environment.install_wrappers | .runner_links_healthy and .gate_wrappers.npm == "installed" and .gate_wrappers.mise == "installed"' "$t/doctor.json" >/dev/null || fail "$kind: doctor: $(jq -c .environment.install_wrappers "$t/doctor.json") $(cat "$t/doctor.err")"
  jq -e --arg c "$checkout" '.checkout == $c and .install_flags == ["--all","--review-timer","--tools-scan-timer"]' "$cfg/release-follow.json" >/dev/null || fail "$kind: the next release would not be found: $(cat "$cfg/release-follow.json")"
  [[ -z "$(find "$H/.cache" -maxdepth 1 -name 'safe-build.*')" ]] || fail "$kind: the build was left behind"
  [[ "$kind" != usual || "$(cat "$H/pinned-go-runs")" == $'env\nbuild' ]] || fail 'the pinned Go did not build the release'
  # The new updater does not go back: the release it came from is the newest one now.
  git --git-dir "$origin" update-ref -d "refs/tags/v$upgrade_version"; git -C "$checkout" tag -d "v$upgrade_version" >/dev/null
  rc=0; "${run[@]}" "$bin/safe" release follow >"$t/again.out" 2>&1 || rc=$?
  git -c gpg.format=openpgp -c gpg.program=/usr/bin/gpg -C "$checkout" tag -s -u "$fingerprint" -m "$upgrade_version" "v$upgrade_version"; git -C "$checkout" push --quiet origin "refs/tags/v$upgrade_version"
  [[ "$("${run[@]}" "$bin/safe" --version | head -n 1)" == "safe $upgrade_version" ]] || fail "$kind: the new updater went back ($rc): $(cat "$t/again.out")"
  if [[ "$kind" == direct ]]; then name="install.sh over $old_version"; else name="$old_version upgrades itself to this tree ($kind roots)"; fi
  pass "$name: one binary, the same roots, wrappers, links, timers and stores, the completion of bash, and no way back"
}
upgrade_case usual
upgrade_case other
upgrade_case direct

printf 'release-follow: all cases passed\n'
