#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
emulation="$here/../../src/libsystem_kernel/emulation"
server=${1:?matching darlingserver source directory is required}
compiler=${2:-cc}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-credential-client.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/include/darling" "$work/generated/darlingserver" "$work/darwin-errno/sys"
ln -s "$emulation/include" "$work/include/darling/emulation"
ln -s "$here/../../../bsd/sys/errno.h" "$work/darwin-errno/sys/errno.h"
python3 "$server/scripts/generate-rpc-wrappers.py" \
    "$work/generated/darlingserver/rpc.h" "$work/rpc-internal.h" \
    "$work/rpc.c" darlingserver/rpc.h

set -- -std=c11 -Wall -Wextra -Werror -g \
    -I"$work/include" -isystem "$work/generated" -isystem "$server/include"
if [ "${CREDENTIAL_CLIENT_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer
fi
# Keep strict diagnostics for the adapters and test. The unchanged errno table
# has duplicate alias initializers and a signed comparison on native compilers.
# Use this checkout's public Darwin errno constants, not the Linux host values.
"$compiler" "$@" -isystem "$work/darwin-errno" -D__DARWIN_UNIX03=1 \
    -Wno-override-init -Wno-sign-compare \
    -c "$emulation/src/conversion/errno.c" -o "$work/errno.o"
for source in getuid geteuid getgid getegid setuid seteuid setgid setegid settid issetugid; do
    set -- "$@" "$emulation/src/xnu_syscall/bsd/impl/unistd/$source.c"
done
"$compiler" "$@" "$work/errno.o" "$here/client.c" -o "$work/test"
"$work/test"
