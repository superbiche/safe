#!/usr/bin/bash -p
# Builds the program of safe from this checkout and hands it the command line. What gets installed, and what is refused, is in internal/setup.
set -euo pipefail

# A shell started without -p has taken functions and options from its caller. The first line above starts one with it.
[[ $- == *p* ]] || exec /usr/bin/bash --norc --noprofile -p "${BASH_SOURCE[0]}" "$@"

# The tools are the system's. The caller's PATH only finds Go, and is theirs again for the program.
caller_path=${PATH-}
export PATH=/usr/bin:/bin
die() { printf 'install: %s; nothing was changed\n' "${1//[[:cntrl:]]/?}" >&2; exit 1; }
for tool in readlink mkdir mktemp rm stat; do type -P "$tool" >/dev/null || die "missing system tool in /usr/bin and /bin: $tool (package coreutils)"; done
here=$(readlink -f -- "${BASH_SOURCE[0]}"); here=${here%/*}

verb=self-install home="" bin="" config="" cache=""
checkout=${SAFE_RELEASE_FOLLOW_CHECKOUT-}   # how the releases up to 1.81.1 say --checkout
unset SAFE_RELEASE_FOLLOW_CHECKOUT SAFE_RELEASE_FOLLOW_FLAGS_JSON
words=("$@")
for ((i = 0; i < $#; i++)); do
  value=${words[i + 1]-}
  case ${words[i]} in
    --home-dir) home=$value ;; --bin-dir) bin=$value ;; --config-dir) config=$value ;; --go-cache-dir) cache=$value ;; --checkout) checkout=$value ;;
    --uninstall) verb=self-uninstall ;;
  esac
done
[[ $home == /* ]] || home=$(unset HOME; printf %s ~)   # the home the system gives this user, whatever HOME says

# The installed program knows what it installed. A relative path is for the program built below to refuse.
installed=${bin:-$home/.local/bin}/safe-core
if [[ $verb == self-uninstall && $installed == /* && -x $installed ]] && "$installed" "$verb" --help >/dev/null 2>&1; then
  PATH=$caller_path exec "$installed" "$verb" "$@"
fi

is_wrapper() { local line=""; { IFS= read -r line && IFS= read -r line; } < "$1" 2>/dev/null || true; [[ $line == '# safe-gate-wrapper v1 tool=go' ]]; }
owned() { [[ ! -L $1 && -O $1 ]] && (( (8#$(stat -c %a -- "$1") & 022) == 0 )); }
# Built under the home, where a program may run: /tmp can be mounted without that right. Go keeps its counters there too. The program removes this directory.
mkdir -p -- "$home/.cache"
scratch=$(mktemp -d -- "$home/.cache/safe-build.XXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
go_env=(HOME="$home" XDG_CONFIG_HOME="$scratch" GOPATH="${cache:-$home/go}" GOCACHE="${cache:-$home/.cache}/go-build" GOENV=off GOTOOLCHAIN=local GOWORK=off GOPROXY=off GOFLAGS=-buildvcs=false CGO_ENABLED=0)
go="" go_path=$caller_path
pin=${config:-$home/.config/safe}/release-follow-go
if [[ -n $checkout && ( -e $pin || -L $pin ) ]]; then
  # A release that is followed runs under the system PATH. The operator can name one Go that mise installed, by its version and nothing else.
  version=""
  owned "${pin%/*}" && owned "$pin" && [[ -f $pin ]] && IFS= read -r version < "$pin" && [[ $version =~ ^1\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] \
    && [[ $(stat -c %s -- "$pin") == $((${#version} + 1)) ]] ||
    die "release-follow-go: $pin must be your own file, in your own directory, writable by you alone, with one exact Go version (1.MINOR.PATCH and a newline); correct it, or remove it to use the system's Go"
  root=$home/.local/share/mise/installs/go/$version go=$root/bin/go go_path=$PATH
  [[ -f $go && -x $go && $(readlink -e -- "$go") == "$go" ]] && owned "$root" && owned "$root/bin" && owned "$go" && ! is_wrapper "$go" \
    && [[ $(env -i PATH="$go_path" "${go_env[@]}" "$go" env GOVERSION) == "go$version" ]] ||
    die "release-follow-go: no Go $version of your own at $root; install it with mise, or correct $pin"
else
  while [[ -z $go ]] && IFS= read -r -d : dir; do
    [[ $dir != /* || ! -f $dir/go || ! -x $dir/go ]] || is_wrapper "$dir/go" || go=$dir/go
  done <<< "$caller_path:"
  [[ -n $go ]] || die "missing dependency: go"
fi

safe_version=$(< "$here/VERSION")
(cd -- "$here" && env -i PATH="$go_path" TMPDIR="$scratch" "${go_env[@]}" "$go" build -trimpath -ldflags "-X main.version=${safe_version//[[:space:]]/}" -o "$scratch/safe-core" ./cmd/safe-core) ||
  die "the build failed. It runs offline with $go alone, so a message above about a module or a toolchain to download means that go.mod asks for a newer Go"
PATH=$caller_path exec "$scratch/safe-core" "$verb" --checkout "${checkout:-$here}" "$@"
