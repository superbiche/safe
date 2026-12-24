#!/usr/bin/env bash
# The tarballs of packages that bundle others, for the suites whose npm is a stand-in (ticket 2601): shared helper, not a suite.
#
#   sourced:  npm_bundles_lock <dir>   reads a lockfile on stdin and prints it with, for every artifact that carries bundled entries,
#             the integrity of a tarball that holds them as the lockfile states them; the tarball is put in <dir>. The bytes are a
#             function of the lockfile alone, so a baseline and a target that agree give one integrity.
#             An entry's "x-tarball" member says what the tarball holds instead, and is not printed: {"name": ..., "version": ...}
#             for another package.json, "absent" for a directory with none.
#   run:      npm-bundles.sh <dir> pack <name>@<version> ... --pack-destination=<where> ...   what the stand-in npm does for `npm pack`:
#             the tarball of <dir>, or npm's error when it has none.

npm_bundles_file() { printf '%s/%s.tgz' "$1" "${2//\//+}"; }

npm_bundles_integrity() { # <file>
  local hex
  hex="$(sha512sum < "$1")"
  # shellcheck disable=SC2059 # the format IS the bytes
  printf 'sha512-%s' "$(printf "$(printf '%s' "${hex%% *}" | sed 's/../\\x&/g')" | base64 -w0)"
}

npm_bundles_lock() {
  local dir="$1" lock covers cover root spec work member holds
  lock="$(cat)"
  mkdir -p "${dir}" || return 1
  covers="$(jq -c '.packages as $p
    | def member: .inBundle == true and (has("resolved") | not) and .link != true;
      def root($k): ($k | split("/node_modules/")[:-1] | join("/node_modules/")) as $up
        | if ($p[$up] // null) == null then null elif ($p[$up] | member) then root($up) else $up end;
      def named($k): .name // ($k | split("node_modules/") | last);
      [$p | to_entries[] | .key as $k | select(.value | member) | root($k) as $r | select($r != null and ($p[$r] | has("resolved")))
        | {root: $r, member: $k[(($r | length) + 1):], holds: (.value["x-tarball"] // {name: (.value | named($k)), version: .value.version})}]
      | group_by(.root)[] | .[0].root as $r | {root: $r, spec: "\($p[$r] | named($r))@\($p[$r].version)", members: map({member, holds})}' <<<"${lock}")" || return 1
  while IFS= read -r cover; do
    [[ -n "${cover}" ]] || continue
    root="$(jq -r '.root' <<<"${cover}")"; spec="$(jq -r '.spec' <<<"${cover}")"
    work="$(mktemp -d)" || return 1
    mkdir "${work}/package"
    jq -cn --arg s "${spec}" '{name: ($s | sub("@[^@]*$"; "")), version: ($s | sub("^.*@"; ""))}' > "${work}/package/package.json"
    while IFS=$'\t' read -r member holds; do
      mkdir -p "${work}/package/${member}"
      if [[ "${holds}" == '"absent"' ]]; then : > "${work}/package/${member}/index.js"; else printf '%s\n' "${holds}" > "${work}/package/${member}/package.json"; fi
    done < <(jq -r '.members[] | "\(.member)\t\(.holds | tojson)"' <<<"${cover}")
    tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --mode=u=rwX,go=rX -C "${work}" -cf - package | gzip -n > "$(npm_bundles_file "${dir}" "${spec}")"
    rm -rf "${work}"
    lock="$(jq -c --arg r "${root}" --arg i "$(npm_bundles_integrity "$(npm_bundles_file "${dir}" "${spec}")")" '.packages[$r].integrity = $i' <<<"${lock}")" || return 1
  done <<<"${covers}"
  jq -c 'del(.packages[]["x-tarball"])' <<<"${lock}"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  dir="$1" spec="${3:-}" where=""
  for arg in "$@"; do [[ "${arg}" != --pack-destination=* ]] || where="${arg#*=}"; done
  tarball="$(npm_bundles_file "${dir}" "${spec}")"
  if [[ -z "${where}" || ! -f "${tarball}" ]]; then printf 'npm error code E404\nnpm error 404 %s is not in this registry.\n' "${spec}" >&2; exit 1; fi
  name="${spec#@}"; name="${name%@*}-${spec##*@}"
  cp -- "${tarball}" "${where}/${name//\//-}.tgz"
fi
