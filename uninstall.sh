#!/usr/bin/bash -p
# Removes safe: "install.sh --uninstall", which starts the installed program, or builds it when there is none.
set -euo pipefail
[[ $- == *p* ]] || exec /usr/bin/bash --norc --noprofile -p "${BASH_SOURCE[0]}" "$@"
here=$(PATH=/usr/bin:/bin readlink -f -- "${BASH_SOURCE[0]}")
exec /usr/bin/bash --norc --noprofile -p "${here%/*}/install.sh" --uninstall "$@"
