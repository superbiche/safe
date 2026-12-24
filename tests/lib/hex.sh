#!/usr/bin/env bash
# Bytes from their hexadecimal digits, for the suites (tickets 2414, 3777): shared helper, not a suite. Bash alone: the usual hex dumper comes with vim, which
# a supported host need not have, and older coreutils' `basenc --base16 -d` refuses the lower case digits sha512sum and git print.

# hex_bytes <digits>: the bytes the digits name, on stdout. An odd count or another character is an error with nothing written: a fixture made of
# half a hash must not look like one.
hex_bytes() {
  local digits="$1" escaped="" i
  if (( ${#digits} % 2 )) || [[ "${digits}" == *[!0123456789abcdefABCDEF]* ]]; then
    printf 'hex_bytes: not pairs of hexadecimal digits: %q\n' "${digits}" >&2
    return 1
  fi
  for (( i = 0; i < ${#digits}; i += 2 )); do escaped+="\\x${digits:i:2}"; done
  printf '%b' "${escaped}"
}

# sha512_integrity <text>: the integrity a lockfile states for an artifact whose bytes are <text>
sha512_integrity() {
  local digest
  digest="$(printf '%s' "$1" | sha512sum)" || return 1
  printf 'sha512-%s' "$(hex_bytes "${digest%% *}" | base64 -w0)"
}
