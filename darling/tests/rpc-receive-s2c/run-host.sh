#!/bin/sh
set -eu
if [ "$(uname -s):$(uname -m)" != Linux:x86_64 ]; then
    echo 'BLOCKED: receive controls require Linux x86_64' >&2
    exit 2
fi
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
server=${1:?matching darlingserver source is required}
source=${2:-"$here/../../.."}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-s2c-receive.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/include/darling" "$work/include/sys/_types" "$work/generated/darlingserver"
ln -s "$source/darling/src/libsystem_kernel/emulation/include" "$work/include/darling/emulation"
# Only platform declarations unused by this native receive fixture are supplied
# locally; the complete production provider header is included unchanged.
printf '#include <sys/uio.h>\n' > "$work/include/sys/_types/_iovec_t.h"
printf '\n' > "$work/include/rtsig.h"
set -- -D_GNU_SOURCE -std=gnu11 -O1 -g -Wall -Wextra -Werror \
    -Wno-unused-function -Wno-int-conversion -Wno-sign-compare \
    -I"$work/include" -I"$work/generated" -I"$server/include"
python3 "$server/scripts/generate-rpc-wrappers.py" \
    "$work/generated/darlingserver/rpc.h" "$work/rpc-internal.h" "$work/rpc.c" '"darlingserver/rpc.h"'
# Compile the actual generated client with the same provider in one translation
# unit, including its second inclusion of the shared received-rights helpers.
"${CC:-cc}" "$@" -Wno-unused-variable -Wno-unused-label -Wno-attributes \
    -include "$here/host.c" -c "$work/rpc.c" -o "$work/rpc.o"
"${CC:-cc}" "$@" "$here/host.c" -o "$work/test"
timeout 20 "$work/test"
